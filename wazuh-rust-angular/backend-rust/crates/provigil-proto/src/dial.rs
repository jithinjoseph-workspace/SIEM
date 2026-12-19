//! How every agent reaches the manager: the gRPC channel, and name lookups that keep working when
//! names cannot be looked up. An isolated PC reaches the manager's address and nothing else, no DNS
//! server either: the address the name had last is used, and kept on disk for a restart. The
//! certificate is checked against the name all the same.

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::TcpStream;
use tonic::transport::{Channel, Endpoint};

pub type Cert = rustls::pki_types::CertificateDer<'static>;

/// With an address remembered, a lookup may take this long (a gRPC connection has 5 s in all).
const LOOKUP_LIMIT: Duration = Duration::from_secs(2);

struct Known {
    file: Option<PathBuf>,
    hosts: BTreeMap<String, Vec<IpAddr>>,
}

static KNOWN: Mutex<Known> = Mutex::new(Known { file: None, hosts: BTreeMap::new() });

/// Reads the remembered addresses from `file` and keeps them there. Call once at the agent's start.
pub fn remember_in(file: PathBuf) {
    let saved: BTreeMap<String, Vec<IpAddr>> = std::fs::read(&file).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let mut k = KNOWN.lock().unwrap();
    for (h, a) in saved {
        k.hosts.entry(h).or_insert(a);
    }
    k.file = Some(file);
}

fn known(host: &str) -> Option<Vec<IpAddr>> {
    KNOWN.lock().unwrap().hosts.get(host).filter(|a| !a.is_empty()).cloned()
}

fn keep(host: &str, found: &[IpAddr]) {
    let mut k = KNOWN.lock().unwrap();
    // a DNS server may turn the order each time: no write for that
    let mut sorted = found.to_vec();
    sorted.sort();
    if k.hosts.get(host) == Some(&sorted) {
        return;
    }
    k.hosts.insert(host.to_string(), sorted);
    if let (Some(f), Ok(b)) = (&k.file, serde_json::to_vec(&k.hosts)) {
        let tmp = f.with_extension("tmp");
        let _ = std::fs::write(&tmp, b).and_then(|_| std::fs::rename(&tmp, f));
    }
}

/// The addresses of `host`, or the ones it had last when it cannot be looked up.
pub async fn lookup(host: &str) -> io::Result<Vec<IpAddr>> {
    lookup_with(host, async { tokio::net::lookup_host((host, 0)).await.map(|a| a.map(|a| a.ip()).collect()) }).await
}

async fn lookup_with(host: &str, dns: impl std::future::Future<Output = io::Result<Vec<IpAddr>>>) -> io::Result<Vec<IpAddr>> {
    if let Ok(ip) = host.parse() {
        return Ok(vec![ip]);
    }
    let last = known(host);
    let found = match &last {
        Some(_) => tokio::time::timeout(LOOKUP_LIMIT, dns).await.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into())),
        None => dns.await,
    };
    match (found, last) {
        (Ok(a), _) if !a.is_empty() => {
            keep(host, &a);
            Ok(a)
        }
        (_, Some(a)) => Ok(a),
        (Ok(_), None) => Err(io::Error::new(io::ErrorKind::NotFound, format!("{host} has no address"))),
        (Err(e), None) => Err(e),
    }
}

/// A connection to the first address of `host` that takes one.
pub async fn connect(host: &str, port: u16) -> io::Result<TcpStream> {
    let host = host.trim_matches(['[', ']']);
    let addrs: Vec<SocketAddr> = lookup(host).await?.into_iter().map(|ip| SocketAddr::new(ip, port)).collect();
    TcpStream::connect(&addrs[..]).await
}

/// [`lookup`] for a `reqwest` client (`ClientBuilder::dns_resolver`).
pub struct Names;

impl reqwest::dns::Resolve for Names {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let found = lookup(name.as_str()).await?;
            Ok(Box::new(found.into_iter().map(|ip| SocketAddr::new(ip, 0))) as reqwest::dns::Addrs)
        })
    }
}

/// The certificates of a PEM file; an error when there is none.
pub fn certs(file: &std::path::Path) -> Result<Vec<Cert>, String> {
    use rustls::pki_types::pem::PemObject;
    let pem = std::fs::read(file).map_err(|e| e.to_string())?;
    let c: Vec<Cert> = Cert::pem_slice_iter(&pem).collect::<Result<_, _>>().map_err(|e| e.to_string())?;
    if c.is_empty() { Err("no certificate in it".into()) } else { Ok(c) }
}

/// The channel to a `grpc://` (plain) or `grpcs://` (TLS) address.
pub fn channel(url: &str, insecure: bool, ca: &[Cert]) -> Result<Channel, String> {
    let (tls, rest) = match url.split_once("://") {
        Some(("grpc", r)) => (false, r),
        Some(("grpcs", r)) => (true, r),
        _ => return Err(format!("not a gRPC address: {url}")),
    };
    // pings find a connection that went dead without closing (a stale NAT or balancer flow)
    let endpoint = Endpoint::from_shared(format!("http://{rest}"))
        .map_err(|e| format!("{url}: {e}"))?
        .http2_keep_alive_interval(Duration::from_secs(30))
        .keep_alive_timeout(Duration::from_secs(10))
        .keep_alive_while_idle(true)
        .connect_timeout(Duration::from_secs(5));
    if !tls {
        return Ok(endpoint.connect_with_connector_lazy(tower::service_fn(|uri: tonic::transport::Uri| async move {
            let tcp = connect(uri.host().unwrap_or_default(), uri.port_u16().unwrap_or(80)).await?;
            Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(tcp))
        })));
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?;
    let mut cfg = if insecure {
        builder.dangerous().with_custom_certificate_verifier(Arc::new(AnyCert(provider))).with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        roots.add_parsable_certificates(ca.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    Ok(endpoint.connect_with_connector_lazy(tower::service_fn(move |uri: tonic::transport::Uri| {
        let tls = tls.clone();
        async move {
            let host = uri.host().unwrap_or_default().trim_matches(['[', ']']).to_string();
            let tcp = connect(&host, uri.port_u16().unwrap_or(443)).await?;
            let name = rustls::pki_types::ServerName::try_from(host).map_err(std::io::Error::other)?;
            Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(tls.connect(name, tcp).await?))
        }
    })))
}

/// `tls_insecure`: any certificate is accepted (the handshake signatures are still checked).
#[derive(Debug)]
struct AnyCert(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_last_address_is_used_when_the_name_cannot_be_looked_up() {
        let d = std::env::temp_dir().join(format!("pv-dial-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("manager-addresses.json");
        let (host, ip): (_, IpAddr) = ("soc.test.invalid", "203.0.113.9".parse().unwrap());
        let down = || async { Err(io::ErrorKind::HostUnreachable.into()) };
        remember_in(f.clone());
        assert!(lookup_with(host, down()).await.is_err(), "never looked up before");
        assert_eq!(lookup_with(host, async { Ok(vec![ip]) }).await.unwrap(), [ip]);
        assert_eq!(lookup_with(host, down()).await.unwrap(), [ip]);
        // after a restart, from the disk
        KNOWN.lock().unwrap().hosts.clear();
        assert!(lookup_with(host, down()).await.is_err());
        remember_in(f);
        assert_eq!(lookup_with(host, down()).await.unwrap(), [ip]);
        // a lookup that hangs does not use up the connection's time
        let t = std::time::Instant::now();
        assert_eq!(lookup_with(host, std::future::pending()).await.unwrap(), [ip]);
        assert!(t.elapsed() < Duration::from_secs(4));
        // a new address replaces the old one
        let new: IpAddr = "203.0.113.10".parse().unwrap();
        lookup_with(host, async { Ok(vec![new]) }).await.unwrap();
        assert_eq!(lookup_with(host, down()).await.unwrap(), [new]);
        assert_eq!(lookup("198.51.100.7").await.unwrap(), ["198.51.100.7".parse::<IpAddr>().unwrap()]);
        let _ = std::fs::remove_dir_all(&d);
    }
}
