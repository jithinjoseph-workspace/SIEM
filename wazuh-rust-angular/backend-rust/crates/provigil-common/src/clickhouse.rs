use clickhouse::Client;

pub const ENV_CLICKHOUSE_URL:      &str = "CLICKHOUSE_URL";
pub const ENV_CLICKHOUSE_DB:       &str = "CLICKHOUSE_DB";
pub const ENV_CLICKHOUSE_USER:     &str = "CLICKHOUSE_USER";
pub const ENV_CLICKHOUSE_PASSWORD: &str = "CLICKHOUSE_PASSWORD";

pub const DEFAULT_CLICKHOUSE_URL:  &str = "http://localhost:8123";
pub const DEFAULT_CLICKHOUSE_DB:   &str = "ndr";
pub const DEFAULT_CLICKHOUSE_USER: &str = "ndr";

#[derive(Debug, Clone)]
pub struct ClickHouseConfig {
    pub url:      String,
    pub database: String,
    pub user:     String,
    pub password: String,
}

impl ClickHouseConfig {
    pub fn from_env() -> Self {
        let url      = std::env::var(ENV_CLICKHOUSE_URL)
            .unwrap_or_else(|_| DEFAULT_CLICKHOUSE_URL.to_string());
        let database = std::env::var(ENV_CLICKHOUSE_DB)
            .unwrap_or_else(|_| DEFAULT_CLICKHOUSE_DB.to_string());
        let user     = std::env::var(ENV_CLICKHOUSE_USER)
            .unwrap_or_else(|_| DEFAULT_CLICKHOUSE_USER.to_string());
        let password = password();
        if password.is_empty() {
            tracing::error!("CLICKHOUSE_PASSWORD not set — connection will likely fail");
        }
        Self { url, database, user, password }
    }

    pub fn build_client(&self) -> Client {
        connect(&self.url, &self.user, &self.password).with_database(&self.database)
    }
}

/// The ClickHouse password (specs/provigil-encryption.md, E5): `CLICKHOUSE_PASSWORD`, else the file
/// `CLICKHOUSE_PASSWORD_FILE` names (a Docker secret), else the systemd credential
/// `clickhouse_password` (`LoadCredentialEncrypted=`: encrypted on disk with the machine's TPM key,
/// given to this service alone). Empty when none is set.
pub fn password() -> String {
    password_from(
        std::env::var(ENV_CLICKHOUSE_PASSWORD).ok(),
        std::env::var("CLICKHOUSE_PASSWORD_FILE").ok(),
        std::env::var("CREDENTIALS_DIRECTORY").ok(),
    )
}

fn password_from(env: Option<String>, file: Option<String>, credentials: Option<String>) -> String {
    if let Some(p) = env.filter(|p| !p.is_empty()) {
        return p;
    }
    let path = file.filter(|f| !f.is_empty()).map(std::path::PathBuf::from).or_else(|| credentials.map(|d| std::path::PathBuf::from(d).join("clickhouse_password")).filter(|p| p.is_file()));
    let Some(path) = path else { return String::new() };
    match std::fs::read_to_string(&path) {
        Ok(s) => s.trim_end_matches(['\r', '\n']).to_string(),
        Err(e) => {
            tracing::error!("ClickHouse password file {}: {e}", path.display());
            String::new()
        }
    }
}

/// The one way every ProVigil service connects to ClickHouse (specs/provigil-encryption.md, E3a):
/// the URL, user and password; an empty password is not sent. An `https://` URL (a ClickHouse
/// on another machine, E3) gets mutual TLS 1.3; `http://` stays plain for loopback.
pub fn connect(url: &str, user: &str, password: &str) -> Client {
    let base = if url.starts_with("https://") {
        match tls::client() {
            Ok(c) => c,
            Err(e) => {
                // Fail closed: the default client refuses https, so nothing goes out in the clear.
                tracing::error!("ClickHouse TLS not set up ({e}); {url} will not connect");
                Client::default()
            }
        }
    } else {
        Client::default()
    };
    let c = base.with_url(url).with_user(user);
    if password.is_empty() {
        c
    } else {
        c.with_password(password)
    }
}

/// Mutual TLS to ClickHouse: TLS 1.3 only, AES-256-GCM first then ChaCha20-Poly1305, the server
/// checked against the ProVigil Node CA, and the master's client certificate re-read whenever
/// its file changes (it is renewed while services run).
pub mod tls {
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, SystemTime};

    use hyper_util::client::legacy::{connect::HttpConnector, Client as HyperClient};
    use hyper_util::rt::TokioExecutor;
    use rustls::crypto::{ring, CryptoProvider};
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use rustls::sign::CertifiedKey;
    use rustls::{ClientConfig, RootCertStore, SignatureScheme};

    pub const ENV_CA: &str = "CLICKHOUSE_CA";
    pub const ENV_CERT: &str = "CLICKHOUSE_CERT";
    pub const ENV_KEY: &str = "CLICKHOUSE_KEY";
    static DEFAULT_DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

    /// Where the Node CA (`ca.crt.pem`) and the client certificate (`client.crt.pem`,
    /// `client.key.pem`) are when the environment does not name them: siem-api's node_tls dir.
    pub fn set_default_dir(dir: PathBuf) {
        let _ = DEFAULT_DIR.set(dir);
    }

    fn file(env: &str, name: &str) -> PathBuf {
        std::env::var(env)
            .map(PathBuf::from)
            .unwrap_or_else(|_| DEFAULT_DIR.get().cloned().unwrap_or_else(|| PathBuf::from("data/tls/nodes")).join(name))
    }

    pub fn provider() -> CryptoProvider {
        CryptoProvider {
            cipher_suites: vec![ring::cipher_suite::TLS13_AES_256_GCM_SHA384, ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256],
            ..ring::default_provider()
        }
    }

    pub fn config() -> Result<ClientConfig, String> {
        let ca = file(ENV_CA, "ca.crt.pem");
        let mut roots = RootCertStore::empty();
        for c in CertificateDer::pem_file_iter(&ca).map_err(|e| format!("{}: {e}", ca.display()))? {
            roots.add(c.map_err(|e| format!("{}: {e}", ca.display()))?).map_err(|e| format!("{}: {e}", ca.display()))?;
        }
        if roots.is_empty() {
            return Err(format!("{}: no certificate", ca.display()));
        }
        let provider = Arc::new(provider());
        let identity = FileIdentity { cert: file(ENV_CERT, "client.crt.pem"), key: file(ENV_KEY, "client.key.pem"), provider: provider.clone(), cache: Mutex::new(None) };
        identity.load()?; // a missing or broken identity is reported at start, not at the first query
        Ok(ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_client_cert_resolver(Arc::new(identity)))
    }

    pub(super) fn client() -> Result<clickhouse::Client, String> {
        let mut http = HttpConnector::new();
        http.set_keepalive(Some(Duration::from_secs(60)));
        http.enforce_http(false);
        let https = hyper_rustls::HttpsConnectorBuilder::new().with_tls_config(config()?).https_only().enable_http1().wrap_connector(http);
        // ClickHouse closes idle connections after 3 s; same 2 s as the crate's own client.
        let hyper = HyperClient::builder(TokioExecutor::new()).pool_idle_timeout(Duration::from_secs(2)).build(https);
        Ok(clickhouse::Client::with_http_client(hyper))
    }

    #[derive(Debug)]
    struct FileIdentity {
        cert: PathBuf,
        key: PathBuf,
        provider: Arc<CryptoProvider>,
        cache: Mutex<Option<(SystemTime, Arc<CertifiedKey>)>>,
    }

    impl FileIdentity {
        fn load(&self) -> Result<Arc<CertifiedKey>, String> {
            let stamp = std::fs::metadata(&self.cert).and_then(|m| m.modified()).map_err(|e| format!("{}: {e}", self.cert.display()))?;
            let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
            if let Some((t, k)) = cache.as_ref() {
                if *t == stamp {
                    return Ok(k.clone());
                }
            }
            let certs = CertificateDer::pem_file_iter(&self.cert)
                .and_then(|i| i.collect::<Result<Vec<_>, _>>())
                .map_err(|e| format!("{}: {e}", self.cert.display()))?;
            let key = PrivateKeyDer::from_pem_file(&self.key).map_err(|e| format!("{}: {e}", self.key.display()))?;
            let signer = self.provider.key_provider.load_private_key(key).map_err(|e| format!("{}: {e}", self.key.display()))?;
            let k = Arc::new(CertifiedKey::new(certs, signer));
            k.keys_match().map_err(|e| format!("{} does not match {}: {e}", self.key.display(), self.cert.display()))?;
            *cache = Some((stamp, k.clone()));
            Ok(k)
        }
    }

    impl rustls::client::ResolvesClientCert for FileIdentity {
        fn resolve(&self, _hints: &[&[u8]], _schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
            match self.load() {
                Ok(k) => Some(k),
                Err(e) => {
                    tracing::error!("ClickHouse client certificate: {e}");
                    // Keep the last good identity while a renewal is half-written.
                    self.cache.lock().ok().and_then(|c| c.as_ref().map(|(_, k)| k.clone()))
                }
            }
        }
        fn has_certs(&self) -> bool {
            true
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_password_comes_from_the_environment_a_file_or_a_systemd_credential() {
        use super::password_from;
        let d = std::env::temp_dir().join(format!("pv-ch-pass-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("secret"), "from-file\n").unwrap();
        std::fs::write(d.join("clickhouse_password"), "from-credential").unwrap();
        let (file, creds) = (Some(d.join("secret").display().to_string()), Some(d.display().to_string()));
        assert_eq!(password_from(Some("env".into()), file.clone(), creds.clone()), "env");
        assert_eq!(password_from(Some(String::new()), file.clone(), creds.clone()), "from-file");
        assert_eq!(password_from(None, None, creds), "from-credential");
        assert_eq!(password_from(None, Some(d.join("missing").display().to_string()), None), "");
        assert_eq!(password_from(None, None, Some(d.join("nothing-here").display().to_string())), "");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Every service's ClickHouse connection goes through `connect` (tests may build their own).
    #[test]
    fn no_other_production_code_builds_a_clickhouse_client() {
        let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let mut found = Vec::new();
        let mut dirs: Vec<std::path::PathBuf> = std::fs::read_dir(crates).unwrap().flatten().map(|e| e.path().join("src")).filter(|p| p.is_dir()).collect();
        while let Some(d) = dirs.pop() {
            for e in std::fs::read_dir(&d).unwrap().flatten() {
                let p = e.path();
                if p.is_dir() {
                    dirs.push(p);
                } else if p.extension().is_some_and(|x| x == "rs") && !p.ends_with("provigil-common/src/clickhouse.rs") {
                    let text = std::fs::read_to_string(&p).unwrap_or_default();
                    let code = text.split("#[cfg(test)]").next().unwrap_or("");
                    if code.contains("Client::default()") && code.contains("clickhouse") {
                        found.push(p.display().to_string());
                    }
                }
            }
        }
        assert!(found.is_empty(), "build ClickHouse clients with provigil_common::clickhouse::connect: {found:?}");
    }
}
