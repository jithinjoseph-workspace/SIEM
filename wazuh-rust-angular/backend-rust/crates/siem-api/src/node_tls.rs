//! Node certificates (specs/provigil-encryption.md, E2). A CA of its own for the data lake and AI
//! nodes (`data/tls/nodes/`, made at the first start, never replaced), apart from the agent CA, so
//! an agent's certificate is never accepted by a database and a node's never by the agent gateway.
//!
//! - A node makes its own key; it sends only a certificate request, signed with its node key
//!   (`POST /api/cluster/cert`, nodes.rs). The master signs it for the node's registered address
//!   only, whatever the request names: one year, server and client use (nodes talk to each other).
//! - The master's own client certificate (`client.crt.pem`, `client.key.pem`), for mutual TLS to
//!   the nodes, renewed with 30 days left (at start and daily).

use std::path::PathBuf;

use chrono::{Datelike, Duration, Utc};
use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose};
use tracing::{error, info};

pub const NODE_CA_CN: &str = "ProVigil Node CA";
const VALID_DAYS: i64 = 365;
pub const RENEW_DAYS: i64 = 30;

pub fn dir() -> PathBuf {
    crate::data_file_path("tls").join("nodes")
}

/// A node or master certificate's fields: `hosts` as its names, one year from yesterday.
fn leaf(cn: &str, hosts: &[String], server: bool) -> Result<CertificateParams, String> {
    let mut p = CertificateParams::new(hosts.to_vec()).map_err(|e| e.to_string())?;
    p.distinguished_name.push(DnType::CommonName, cn);
    p.is_ca = IsCa::NoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = if server { vec![ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth] } else { vec![ExtendedKeyUsagePurpose::ClientAuth] };
    let (from, to) = (Utc::now() - Duration::days(1), Utc::now() + Duration::days(VALID_DAYS));
    p.not_before = rcgen::date_time_ymd(from.year(), from.month() as u8, from.day() as u8);
    p.not_after = rcgen::date_time_ymd(to.year(), to.month() as u8, to.day() as u8);
    Ok(p)
}

/// The node CA (created at the first call): certificate, key, PEM.
pub fn ca() -> Result<(rcgen::Certificate, KeyPair, String), String> {
    let d = dir();
    crate::agent_tls::load_named_ca(&d, NODE_CA_CN)?;
    provigil_agent_server::tls::read_named_ca(&d, NODE_CA_CN)
}

/// Signs a node's certificate request for `hosts` (its registered address), whatever the request
/// itself names: the certificate's PEM.
pub fn sign_request(csr_pem: &str, cn: &str, hosts: &[String]) -> Result<String, String> {
    let mut csr = rcgen::CertificateSigningRequestParams::from_pem(csr_pem).map_err(|e| format!("not a certificate request: {e}"))?;
    csr.params = leaf(cn, hosts, true)?;
    let (ca, key, _) = ca()?;
    csr.signed_by(&ca, &key).map(|c| c.pem()).map_err(|e| e.to_string())
}

/// Seconds a certificate (PEM) is still valid; negative once expired, None if unreadable.
pub fn seconds_left(pem: &str) -> Option<i64> {
    let p = CertificateParams::from_ca_cert_pem(pem).ok()?;
    Some(p.not_after.unix_timestamp() - Utc::now().timestamp())
}

/// The master's client certificate for the nodes, made or renewed when under 30 days are left:
/// (certificate file, key file).
pub fn client_identity() -> Result<(PathBuf, PathBuf), String> {
    let d = dir();
    let (cert_file, key_file) = (d.join("client.crt.pem"), d.join("client.key.pem"));
    let left = std::fs::read_to_string(&cert_file).ok().and_then(|p| seconds_left(&p));
    if left.is_some_and(|s| s > RENEW_DAYS * 86_400) && key_file.exists() {
        return Ok((cert_file, key_file));
    }
    let (ca, ca_key, _) = ca()?;
    let key = KeyPair::generate().map_err(|e| e.to_string())?;
    let cert = leaf("provigil-master", &[], false)?.signed_by(&key, &ca, &ca_key).map_err(|e| e.to_string())?;
    // the key file is made anew with restricted rights, then the certificate that goes with it
    let _ = std::fs::remove_file(&key_file);
    crate::agent_tls::write_private(&key_file, key.serialize_pem().as_bytes())?;
    std::fs::write(&cert_file, cert.pem()).map_err(|e| format!("{}: {e}", cert_file.display()))?;
    info!("Node client certificate {} (valid {VALID_DAYS} days)", if left.is_some() { "renewed" } else { "created" });
    Ok((cert_file, key_file))
}

/// At start and once a day: the node CA and the master's client certificate.
pub fn spawn() {
    tokio::spawn(async {
        loop {
            if let Err(e) = tokio::task::spawn_blocking(client_identity).await.unwrap_or_else(|e| Err(e.to_string())) {
                error!("Node certificates: {e}");
            }
            tokio::time::sleep(std::time::Duration::from_secs(86_400)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_node_certificate_names_only_its_registered_address() {
        // a request that asks for other names
        let node_key = KeyPair::generate().unwrap();
        let mut asked = CertificateParams::new(vec!["evil.example".to_string(), "10.9.9.9".to_string()]).unwrap();
        asked.distinguished_name.push(DnType::CommonName, "whatever");
        let csr = asked.serialize_request(&node_key).unwrap().pem().unwrap();

        let ca_key = KeyPair::generate().unwrap();
        let ca = provigil_agent_server::tls::named_ca_params(NODE_CA_CN).self_signed(&ca_key).unwrap();
        let mut req = rcgen::CertificateSigningRequestParams::from_pem(&csr).unwrap();
        req.params = leaf("lake-1", &["192.168.1.20".to_string()], true).unwrap();
        let pem = req.signed_by(&ca, &ca_key).unwrap().pem();

        let got = CertificateParams::from_ca_cert_pem(&pem).unwrap();
        assert_eq!(got.subject_alt_names, vec![rcgen::SanType::IpAddress("192.168.1.20".parse().unwrap())]);
        let left = seconds_left(&pem).unwrap();
        assert!(left > 360 * 86_400 && left <= 366 * 86_400, "{left}");
        // the node's own key is in the certificate: the master never sees the private key
        assert!(pem.contains("BEGIN CERTIFICATE") && !pem.contains("PRIVATE"));
        assert!(rcgen::CertificateSigningRequestParams::from_pem("not a request").is_err());
    }

    /// What provigil-node.sh sends: `openssl genpkey` P-256 and `openssl req -new` (no trailing newline).
    const OPENSSL_CSR: &str = "-----BEGIN CERTIFICATE REQUEST-----
MIHNMHUCAQAwEzERMA8GA1UEAwwIbm9kZS1hYmMwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAATTRrMFj7iqxqzrHilGyZ/tTWR8TUcKuLmR2oMxZ7UIOr6zyUExMdJ1
EEk0ALCW2LKSBFII+uisoWikmYm2uAlHoAAwCgYIKoZIzj0EAwIDSAAwRQIgY68E
heCfJTR7zefLukQbkm/OFC5ZD5eU6FA4s6MaWfgCIQCbqjyHXvjL2tx5abSp1fQy
Zr062GvdzKmf56Kwmz5gHg==
-----END CERTIFICATE REQUEST-----";

    #[test]
    fn an_openssl_request_is_accepted() {
        let ca_key = KeyPair::generate().unwrap();
        let ca = provigil_agent_server::tls::named_ca_params(NODE_CA_CN).self_signed(&ca_key).unwrap();
        let mut req = rcgen::CertificateSigningRequestParams::from_pem(OPENSSL_CSR).unwrap();
        req.params = leaf("lake-1", &["10.0.0.7".to_string()], true).unwrap();
        let cert = req.signed_by(&ca, &ca_key).unwrap().pem();
        // OpenSSL (what ClickHouse uses) accepts the chain and the purpose, where it is installed
        let d = tempfile::tempdir().unwrap();
        let (ca_file, cert_file) = (d.path().join("ca.pem"), d.path().join("node.pem"));
        std::fs::write(&ca_file, ca.pem()).unwrap();
        std::fs::write(&cert_file, &cert).unwrap();
        for purpose in ["sslserver", "sslclient"] {
            if let Ok(out) = std::process::Command::new("openssl").args(["verify", "-purpose", purpose, "-CAfile"]).arg(&ca_file).arg(&cert_file).output() {
                assert!(String::from_utf8_lossy(&out.stdout).contains(": OK"), "{purpose}: {}", String::from_utf8_lossy(&out.stderr));
            }
        }
    }

    /// A server like a node's ClickHouse (TLS 1.3, client certificate required, node CA), answering
    /// one HTTP request with 200: what it saw (protocol, cipher, client CN), or the handshake error.
    async fn node_server(ca: &rcgen::Certificate, ca_key: &KeyPair) -> (u16, tokio::task::JoinHandle<Result<String, String>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_rustls::rustls::{self, pki_types::{CertificateDer, PrivateKeyDer}};
        let key = KeyPair::generate().unwrap();
        let cert = leaf("lake-1", &["127.0.0.1".to_string()], true).unwrap().signed_by(&key, ca, ca_key).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(roots.into(), provider.clone()).build().unwrap();
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![CertificateDer::from(cert.der().to_vec())], PrivateKeyDer::try_from(key.serialize_der()).unwrap())
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.map_err(|e| e.to_string())?;
            let mut buf = vec![0u8; 8192];
            let _ = tls.read(&mut buf).await;
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
            let _ = tls.shutdown().await;
            let (_, s) = tls.get_ref();
            let peer = s.peer_certificates().and_then(|c| c.first()).map(|c| CertificateParams::from_ca_cert_der(c).unwrap().distinguished_name.get(&DnType::CommonName).cloned());
            Ok(format!("{:?} {:?} {:?}", s.protocol_version(), s.negotiated_cipher_suite().map(|c| c.suite()), peer))
        });
        (port, task)
    }

    #[tokio::test]
    async fn the_master_reaches_a_node_clickhouse_over_mutual_tls() {
        let ca_key = KeyPair::generate().unwrap();
        let ca = provigil_agent_server::tls::named_ca_params(NODE_CA_CN).self_signed(&ca_key).unwrap();
        let d = tempfile::tempdir().unwrap();
        let client_key = KeyPair::generate().unwrap();
        let client = leaf("provigil-master", &[], false).unwrap().signed_by(&client_key, &ca, &ca_key).unwrap();
        std::fs::write(d.path().join("ca.crt.pem"), ca.pem()).unwrap();
        std::fs::write(d.path().join("client.crt.pem"), client.pem()).unwrap();
        std::fs::write(d.path().join("client.key.pem"), client_key.serialize_pem()).unwrap();
        provigil_common::clickhouse::tls::set_default_dir(d.path().to_path_buf());

        let (port, server) = node_server(&ca, &ca_key).await;
        provigil_common::clickhouse::connect(&format!("https://127.0.0.1:{port}"), "default", "x").query("SELECT 1").execute().await.unwrap();
        let seen = server.await.unwrap().unwrap();
        for want in ["TLSv1_3", "TLS13_AES_256_GCM_SHA384", "provigil-master"] {
            assert!(seen.contains(want), "{seen}");
        }

        // a server whose certificate another CA signed is refused before any request is sent
        let other_key = KeyPair::generate().unwrap();
        let other = provigil_agent_server::tls::named_ca_params("Someone Else").self_signed(&other_key).unwrap();
        let (port, server) = node_server(&other, &other_key).await;
        let err = provigil_common::clickhouse::connect(&format!("https://127.0.0.1:{port}"), "default", "x").query("SELECT 1").execute().await;
        assert!(matches!(err, Err(clickhouse::error::Error::Network(_))), "{err:?}");
        assert!(server.await.unwrap().is_err());
    }

    #[test]
    fn client_certificate_is_client_only() {
        let p = leaf("provigil-master", &[], false).unwrap();
        assert_eq!(p.extended_key_usages, vec![ExtendedKeyUsagePurpose::ClientAuth]);
        assert!(p.subject_alt_names.is_empty());
    }
}
