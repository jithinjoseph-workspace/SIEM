//! Agent self-enrollment with the ProVigil manager.
//!
//! An agent without an identity (no `client.keys`, no `SIEM_AGENT_ID`)
//! calls `POST <manager>/api/v1/agents/enroll` with its name, group and the
//! tenant's agent key (`X-Tenant-Key`). The manager returns an agent id that
//! is unique across every tenant, and the agent stores it in `client.keys`
//! (`ID NAME IP KEY`), so later starts reuse it. Re-enrolling the same name
//! in the same tenant gives the same id back.
//!
//! The tenant key comes from `SIEM_TENANT_KEY` / `PROVIGIL_TENANT_KEY` or from
//! `"tenant_key"` in `agent-config.json`; it is exported as
//! `SIEM_TENANT_KEY` so every request the agent sends carries it.

use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Enrollment {
    pub agent_id: String,
    pub agent_name: String,
    pub ip: String,
    pub raw_key: String,
    pub tenant_id: String,
}

/// The tenant agent key from the environment or a parsed `agent-config.json`.
pub fn tenant_key(config_json: Option<&serde_json::Value>) -> Option<String> {
    std::env::var("SIEM_TENANT_KEY")
        .ok()
        .or_else(|| std::env::var("PROVIGIL_TENANT_KEY").ok())
        .or_else(|| config_json.and_then(|v| v.get("tenant_key")).and_then(|v| v.as_str()).map(str::to_string))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Makes the tenant key visible to the HTTP senders (they read `SIEM_TENANT_KEY`).
pub fn export_tenant_key(key: Option<&str>) {
    if let Some(k) = key {
        if std::env::var("SIEM_TENANT_KEY").map(|v| v.trim().is_empty()).unwrap_or(true) {
            std::env::set_var("SIEM_TENANT_KEY", k);
        }
    }
}

/// The agent's own key (its client.keys line), sent as `X-Agent-Key` when it
/// fetches its commands.
pub fn export_agent_key(key: &str) {
    if !key.trim().is_empty() {
        std::env::set_var("SIEM_AGENT_KEY", key.trim());
    }
}

/// Valid agent names: letters, digits, '.', '_', '-' (anything else becomes '-').
pub fn sanitize_name(name: &str) -> String {
    let s: String = name
        .trim()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') { c } else { '-' })
        .take(128)
        .collect();
    if s.len() < 2 { format!("agent-{s}") } else { s }
}

/// The manager's CA certificate, when none is named in `SIEM_CA_FILE` (install.sh puts it here).
const CA_FILE: &str = "/opt/provigil-agent/etc/ca.pem";

/// A client for the manager: it also trusts the manager's private CA.
pub fn http_builder() -> reqwest::ClientBuilder {
    with_ca(reqwest::Client::builder().use_rustls_tls(), &ca_file()).dns_resolver(std::sync::Arc::new(provigil_proto::dial::Names))
}

fn ca_file() -> String {
    std::env::var("SIEM_CA_FILE").unwrap_or_else(|_| CA_FILE.to_string())
}

/// The manager's private CA for gRPC; none when it has a public certificate only.
pub fn manager_ca() -> Vec<provigil_proto::dial::Cert> {
    provigil_proto::dial::certs(std::path::Path::new(&ca_file())).unwrap_or_default()
}

/// A missing or bad file adds nothing: an HTTPS manager with a private CA is then refused.
fn with_ca(b: reqwest::ClientBuilder, file: &str) -> reqwest::ClientBuilder {
    let pem = match std::fs::read(file) {
        Ok(pem) => pem,
        Err(e) => {
            tracing::debug!("No CA certificate {file}: {e}");
            return b;
        }
    };
    match reqwest::Certificate::from_pem(&pem) {
        Ok(c) => b.add_root_certificate(c),
        Err(e) => {
            tracing::error!("CA certificate {file} not usable: {e}");
            b
        }
    }
}

/// One enrollment request.
pub async fn enroll(
    manager_url: &str,
    name: &str,
    groups: &str,
    os_type: &str,
    tenant_key: Option<&str>,
) -> Result<Enrollment, String> {
    let client = http_builder().timeout(Duration::from_secs(15)).build().map_err(|e| e.to_string())?;
    let url = format!("{}/api/v1/agents/enroll", manager_url.trim_end_matches('/'));
    let mut req = client.post(&url).json(&serde_json::json!({
        "name": sanitize_name(name),
        "groups": groups,
        "os_type": os_type,
    }));
    if let Some(k) = tenant_key {
        req = req.header("X-Tenant-Key", k);
    }
    let resp = req.send().await.map_err(|e| format!("{url}: {e}"))?;
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.unwrap_or_default();
    if !status.is_success() {
        let msg = body.get("message").and_then(|v| v.as_str()).unwrap_or("");
        return Err(format!("{url}: HTTP {status} {msg}"));
    }
    let field = |k: &str| body.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let e = Enrollment {
        agent_id: field("agent_id"),
        agent_name: field("agent_name"),
        ip: field("agent_ip"),
        raw_key: field("raw_key"),
        tenant_id: field("tenant_id"),
    };
    if e.agent_id.is_empty() {
        return Err(format!("{url}: no agent_id in reply"));
    }
    Ok(e)
}

/// Enrolls, retrying every 30 s until the manager answers (an agent cannot
/// report anything without an id). A rejected tenant key is retried too:
/// it may be fixed on the manager side without reinstalling.
pub async fn enroll_until_done(manager_url: &str, name: &str, groups: &str, os_type: &str, tenant_key: Option<&str>) -> Enrollment {
    loop {
        match enroll(manager_url, name, groups, os_type, tenant_key).await {
            Ok(e) => {
                tracing::info!("Enrolled with manager: agent id {} ('{}') in tenant '{}'", e.agent_id, e.agent_name, e.tenant_id);
                return e;
            }
            Err(err) => {
                tracing::warn!("Enrollment failed ({err}); retrying in 30s");
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        }
    }
}

/// Stores the identity as a `client.keys` line (`ID NAME IP KEY`).
pub fn write_client_keys(path: &Path, e: &Enrollment) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let ip = if e.ip.is_empty() { "any" } else { &e.ip };
    std::fs::write(path, format!("{} {} {} {}\n", e.agent_id, e.agent_name, ip, e.raw_key))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o640));
    }
    Ok(())
}

// ───────────────────────── deactivation ─────────────────────────

/// The agent's state on the manager: Some(true) active, Some(false)
/// deactivated, None when the manager cannot be reached.
#[allow(dead_code)]
pub async fn agent_state(manager_url: &str, agent_id: &str) -> Option<bool> {
    let client = http_builder().timeout(Duration::from_secs(10)).build().ok()?;
    let url = format!("{}/api/v1/agent/state?agent_id={}", manager_url.trim_end_matches('/'), agent_id);
    let body: serde_json::Value = client.get(&url).send().await.ok()?.json().await.ok()?;
    match body.get("state").and_then(|v| v.as_str()) {
        Some("deactivated") => Some(false),
        Some(_) => Some(true),
        None => None,
    }
}

/// A deactivated agent stays dormant here (no collectors, nothing sent) and
/// checks once a minute; it continues as soon as it is reactivated. When the
/// manager cannot be reached the agent starts normally (uploads are refused
/// with 410 if it is in fact deactivated).
#[allow(dead_code)]
pub async fn wait_until_active(manager_url: &str, agent_id: &str) {
    let mut announced = false;
    while agent_state(manager_url, agent_id).await == Some(false) {
        if !announced {
            tracing::warn!("Agent {agent_id} is deactivated on the manager: monitoring stopped, waiting to be reactivated");
            announced = true;
        }
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
    if announced {
        tracing::info!("Agent {agent_id} was reactivated: starting monitoring");
    }
}

/// Stops the agent after the manager deactivated it. The service manager
/// (systemd Restart=always / Windows service recovery) starts it again, and
/// the new process waits dormant in wait_until_active.
#[allow(dead_code)]
pub fn stop_deactivated(agent_id: &str) -> ! {
    tracing::warn!("Agent {agent_id} was deactivated by the manager: stopping all monitoring");
    std::process::exit(3)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(sanitize_name("web server #1"), "web-server--1");
        assert_eq!(sanitize_name("x"), "agent-x");
        assert_eq!(sanitize_name("linux-node-01"), "linux-node-01");
    }

    #[test]
    fn ca_file_problems_do_not_stop_the_client() {
        let dir = std::env::temp_dir();
        assert!(with_ca(reqwest::Client::builder(), "/nonexistent/ca.pem").build().is_ok());
        let bad = dir.join(format!("agent-ca-test-{}.pem", std::process::id()));
        std::fs::write(&bad, "not a certificate").unwrap();
        assert!(with_ca(reqwest::Client::builder(), bad.to_str().unwrap()).build().is_ok());
        let _ = std::fs::remove_file(&bad);
    }

    #[test]
    fn key_from_config() {
        let v = serde_json::json!({ "tenant_key": " tk_abc " });
        if std::env::var("SIEM_TENANT_KEY").is_err() && std::env::var("PROVIGIL_TENANT_KEY").is_err() {
            assert_eq!(tenant_key(Some(&v)).as_deref(), Some("tk_abc"));
        }
    }
}
