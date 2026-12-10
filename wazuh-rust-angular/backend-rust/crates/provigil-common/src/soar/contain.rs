//! Containment through the customer's own tools (specs/soar-containment.md):
//!
//! - `edr_isolate`: network-isolate the host in the EDR: Microsoft Defender for Endpoint,
//!   CrowdStrike Falcon (contain), SentinelOne (disconnect).
//! - `nac_quarantine`: Cisco ISE (apply an ANC policy) or Aruba ClearPass (change of authorisation
//!   with a quarantine enforcement profile).
//! - `switch_port_shutdown`: SNMP finds the switch port the host is on (ARP → MAC → bridge port
//!   → ifIndex) and sets its ifAdminStatus down.
//!
//! The host is the alert's internal address (`config.target`: `internal` (default), `src`, `dst`).
//! TLS: `ca_cert` (PEM) and `tls_insecure` as the other on-premises integrations.
//! Each returns (success, detail); the integration is the tenant's first enabled one of its kind
//! (or `config.integration_id`).

use std::net::IpAddr;
use std::time::Duration;

use chrono::Utc;
use reqwest::Client;
use serde_json::{json, Value};

use super::{SoarContext, SoarNativePlaybook, SoarStore};

pub const ACTIONS: [&str; 3] = ["edr_isolate", "nac_quarantine", "switch_port_shutdown"];
const EDR: [&str; 3] = ["defender_endpoint", "crowdstrike", "sentinelone"];
const NAC: [&str; 2] = ["cisco_ise", "clearpass"];
const SWITCH: [&str; 2] = ["cisco", "snmp"];

fn private(ip: &str) -> bool {
    ip.parse::<IpAddr>().is_ok_and(|a| !super::is_public(a))
}

/// The address to contain: the alert's internal host unless the playbook says otherwise.
pub fn target(ctx: &SoarContext, config: &Value) -> Option<String> {
    // a SIEM alert: the host whose agent raised it
    let agent_ip = ctx.alert.as_ref().and_then(|a| a["agent"]["ip"].as_str()).filter(|ip| ip.parse::<IpAddr>().is_ok()).map(String::from);
    let pick = match config["target"].as_str().unwrap_or("internal") {
        "internal" if agent_ip.is_some() => agent_ip.unwrap_or_default(),
        "src" => ctx.src_ip.clone(),
        "dst" => ctx.dst_ip.clone(),
        _ => [&ctx.src_ip, &ctx.dst_ip].into_iter().find(|ip| private(ip)).cloned().unwrap_or_default(),
    };
    (!pick.is_empty() && pick.parse::<IpAddr>().is_ok()).then_some(pick)
}

fn http(cfg: &Value) -> Client {
    // on-premises NAC appliances often have their own certificate: the admin gives its CA, or
    // turns checking off for a lab device (the integration form's TLS fields)
    let mut b = Client::builder()
        .timeout(Duration::from_secs(20))
        .danger_accept_invalid_certs(cfg["tls_insecure"] == json!("true") || cfg["tls_insecure"] == json!(true));
    if let Some(cert) = cfg["ca_cert"].as_str().filter(|c| !c.trim().is_empty()).and_then(|c| reqwest::Certificate::from_pem(c.as_bytes()).ok()) {
        b = b.add_root_certificate(cert);
    }
    b.build().unwrap_or_default()
}

async fn first_of(store: &dyn SoarStore, tenant: &str, kinds: &[&str], config: &Value) -> Option<(String, Value)> {
    let want = config["integration_id"].as_str().filter(|s| !s.is_empty());
    let pin = config["vendor"].as_str().filter(|s| !s.is_empty());
    store
        .soar_get_integrations(tenant)
        .await
        .into_iter()
        .filter(|i| i["enabled"] == json!(true))
        .filter(|i| i["type"].as_str().is_some_and(|t| kinds.contains(&t) && pin.map_or(true, |p| p == t)))
        .find(|i| want.map_or(true, |w| i["id"].as_str() == Some(w)))
        .map(|i| (i["type"].as_str().unwrap_or("").to_string(), i["config"].clone()))
}

/// Runs one containment action; `None` when `pb.action_type` is not one of them.
pub async fn run(store: &dyn SoarStore, pb: &SoarNativePlaybook, config: &Value, ctx: &SoarContext) -> Option<(bool, String)> {
    let kinds: &[&str] = match pb.action_type.as_str() {
        "edr_isolate" => &EDR,
        "nac_quarantine" => &NAC,
        "switch_port_shutdown" => &SWITCH,
        _ => return None,
    };
    let Some(ip) = target(ctx, config) else {
        return Some((false, "no internal host address on this alert to contain".into()));
    };
    let Some((kind, ic)) = first_of(store, &pb.tenant_id, kinds, config).await else {
        return Some((false, format!("no enabled integration for {} ({})", pb.action_type, kinds.join(", "))));
    };
    let comment = format!("ProVigil playbook \"{}\": {} {} (score {:.0})", pb.name, ctx.severity, ctx.community_id, ctx.score);
    let r = match kind.as_str() {
        "defender_endpoint" => defender_isolate(&ic, &ip, &comment).await,
        "crowdstrike" => crowdstrike_contain(&ic, &ip).await,
        "sentinelone" => sentinelone_disconnect(&ic, &ip).await,
        "cisco_ise" => ise_anc(&ic, &ip).await,
        "clearpass" => clearpass_coa(&ic, &ip).await,
        _ => switch_port_down(&ic, &ip).await,
    };
    Some(match r {
        Ok(d) => (true, d),
        Err(e) => (false, format!("{kind}: {e}")),
    })
}

fn check(r: &reqwest::Response, what: &str) -> Result<(), String> {
    if r.status().is_success() { Ok(()) } else { Err(format!("{what}: HTTP {}", r.status())) }
}

// ── EDR ──────────────────────────────────────────────────────────────────────────────────────

/// Defender for Endpoint: app token (client credentials), the machine seen with the IP in the last
/// 15 minutes, then full isolation.
async fn defender_isolate(ic: &Value, ip: &str, comment: &str) -> Result<String, String> {
    let (dir, id, secret) = (s(ic, "tenant_id"), s(ic, "client_id"), s(ic, "client_secret"));
    if dir.is_empty() || id.is_empty() || secret.is_empty() {
        return Err("directory (tenant) id, client id and client secret are needed".into());
    }
    let c = http(ic);
    let tok: Value = c
        .post(format!("https://login.microsoftonline.com/{dir}/oauth2/v2.0/token"))
        .form(&[("grant_type", "client_credentials"), ("client_id", id), ("client_secret", secret), ("scope", "https://api.securitycenter.microsoft.com/.default")])
        .send().await.map_err(|e| e.to_string())?
        .json().await.map_err(|e| e.to_string())?;
    let token = tok["access_token"].as_str().ok_or_else(|| format!("token refused: {}", tok["error_description"].as_str().unwrap_or("no access_token")))?;
    let api = ic["api_url"].as_str().filter(|u| !u.is_empty()).unwrap_or("https://api.securitycenter.microsoft.com");
    let ts = Utc::now().format("%Y-%m-%dT%H:%M:%SZ");
    let r = c.get(format!("{api}/api/machines/findbyip(ip='{ip}',timestamp={ts})")).bearer_auth(token).send().await.map_err(|e| e.to_string())?;
    check(&r, "machine lookup")?;
    let found: Value = r.json().await.map_err(|e| e.to_string())?;
    let machines = found["value"].as_array().cloned().unwrap_or_default();
    let m = match machines.as_slice() {
        [m] => m,
        [] => return Err(format!("no Defender machine seen with {ip} in the last 15 minutes")),
        many => return Err(format!("{} Defender machines were seen with {ip}; isolate by hand to pick the right one", many.len())),
    };
    let mid = m["id"].as_str().unwrap_or("");
    let r = c.post(format!("{api}/api/machines/{mid}/isolate")).bearer_auth(token).json(&json!({ "Comment": comment, "IsolationType": "Full" })).send().await.map_err(|e| e.to_string())?;
    check(&r, "isolate")?;
    Ok(format!("Defender isolated {} ({ip}, machine {mid})", m["computerDnsName"].as_str().unwrap_or("host")))
}

/// CrowdStrike Falcon: OAuth2 token, the device with this local IP, then network containment.
async fn crowdstrike_contain(ic: &Value, ip: &str) -> Result<String, String> {
    let base = s(ic, "base_url").trim_end_matches('/');
    let base = if base.is_empty() { "https://api.crowdstrike.com" } else { base };
    let c = http(ic);
    let tok: Value = c.post(format!("{base}/oauth2/token")).form(&[("client_id", s(ic, "client_id")), ("client_secret", s(ic, "client_secret"))])
        .send().await.map_err(|e| e.to_string())?.json().await.map_err(|e| e.to_string())?;
    let token = tok["access_token"].as_str().ok_or("token refused (client id / secret)")?;
    let r = c.get(format!("{base}/devices/queries/devices/v1")).query(&[("filter", format!("local_ip:'{ip}'"))]).bearer_auth(token).send().await.map_err(|e| e.to_string())?;
    check(&r, "device lookup")?;
    let ids: Vec<String> = r.json::<Value>().await.map_err(|e| e.to_string())?["resources"].as_array().cloned().unwrap_or_default().iter().filter_map(|v| v.as_str().map(String::from)).collect();
    let id = one(&ids, ip, "Falcon device")?;
    let r = c.post(format!("{base}/devices/entities/devices-actions/v2")).query(&[("action_name", "contain")]).bearer_auth(token).json(&json!({ "ids": [id] })).send().await.map_err(|e| e.to_string())?;
    check(&r, "contain")?;
    Ok(format!("CrowdStrike contained device {id} ({ip})"))
}

/// SentinelOne: the agent whose interface has exactly this address, then disconnect from network.
async fn sentinelone_disconnect(ic: &Value, ip: &str) -> Result<String, String> {
    let base = s(ic, "base_url").trim_end_matches('/');
    if base.is_empty() || s(ic, "api_token").is_empty() {
        return Err("management URL and API token are needed".into());
    }
    let c = http(ic);
    let auth = format!("ApiToken {}", s(ic, "api_token"));
    let r = c.get(format!("{base}/web/api/v2.1/agents")).query(&[("networkInterfaceInet__contains", ip), ("limit", "50")]).header("Authorization", &auth).send().await.map_err(|e| e.to_string())?;
    check(&r, "agent lookup")?;
    let agents = r.json::<Value>().await.map_err(|e| e.to_string())?["data"].as_array().cloned().unwrap_or_default();
    // "contains" also matches 10.0.0.10 for 10.0.0.1: keep exact addresses only
    let ids: Vec<String> = agents
        .iter()
        .filter(|a| a["networkInterfaces"].as_array().is_some_and(|n| n.iter().any(|i| i["inet"].as_array().is_some_and(|x| x.iter().any(|v| v.as_str() == Some(ip))))))
        .filter_map(|a| a["id"].as_str().map(String::from))
        .collect();
    let id = one(&ids, ip, "SentinelOne agent")?;
    let r = c.post(format!("{base}/web/api/v2.1/agents/actions/disconnect")).header("Authorization", &auth).json(&json!({ "filter": { "ids": [id] } })).send().await.map_err(|e| e.to_string())?;
    check(&r, "disconnect")?;
    Ok(format!("SentinelOne disconnected agent {id} ({ip}) from the network"))
}

fn one<'a>(ids: &'a [String], ip: &str, what: &str) -> Result<&'a String, String> {
    match ids {
        [id] => Ok(id),
        [] => Err(format!("no {what} has {ip}")),
        many => Err(format!("{} {what}s have {ip}; contain by hand to pick the right one", many.len())),
    }
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("").trim()
}

// ── NAC ──────────────────────────────────────────────────────────────────────────────────────

/// Cisco ISE: apply the ANC policy (e.g. a quarantine policy) to the endpoint by IP (ERS API).
async fn ise_anc(ic: &Value, ip: &str) -> Result<String, String> {
    let (host, policy) = (s(ic, "host"), s(ic, "policy"));
    if host.is_empty() || policy.is_empty() {
        return Err("ISE host and ANC policy name are needed".into());
    }
    let body = json!({ "OperationAdditionalData": { "additionalData": [{ "name": "ipAddress", "value": ip }, { "name": "policyName", "value": policy }] } });
    let r = http(ic)
        .put(format!("https://{host}:9060/ers/config/ancendpoint/apply"))
        .basic_auth(s(ic, "username"), Some(s(ic, "password")))
        .header("Accept", "application/json")
        .json(&body)
        .send().await.map_err(|e| e.to_string())?;
    check(&r, "ANC apply")?;
    Ok(format!("Cisco ISE applied ANC policy {policy} to {ip}"))
}

/// Aruba ClearPass: OAuth2 token, then a change of authorisation for the session with this IP
/// using the quarantine enforcement profile.
async fn clearpass_coa(ic: &Value, ip: &str) -> Result<String, String> {
    let (host, profile) = (s(ic, "host"), s(ic, "enforcement_profile"));
    if host.is_empty() || profile.is_empty() {
        return Err("ClearPass host and quarantine enforcement profile are needed".into());
    }
    let c = http(ic);
    let tok: Value = c.post(format!("https://{host}/api/oauth")).json(&json!({ "grant_type": "client_credentials", "client_id": s(ic, "client_id"), "client_secret": s(ic, "client_secret") }))
        .send().await.map_err(|e| e.to_string())?.json().await.map_err(|e| e.to_string())?;
    let token = tok["access_token"].as_str().ok_or("token refused (client id / secret)")?;
    let r = c.post(format!("https://{host}/api/session-action/coa/ip/{ip}")).bearer_auth(token).json(&json!({ "enforcement_profile": [profile] })).send().await.map_err(|e| e.to_string())?;
    check(&r, "change of authorisation")?;
    Ok(format!("ClearPass applied {profile} to the session of {ip}"))
}

// ── Switch port ──────────────────────────────────────────────────────────────────────────────

const ARP: &str = "1.3.6.1.2.1.4.22.1.2"; // ipNetToMediaPhysAddress.<ifIndex>.<ip>
const FDB: &str = "1.3.6.1.2.1.17.4.3.1.2"; // dot1dTpFdbPort.<mac>
const QFDB: &str = "1.3.6.1.2.1.17.7.1.2.2.1.2"; // dot1qTpFdbPort.<vlan>.<mac>
const BASEPORT: &str = "1.3.6.1.2.1.17.1.4.1.2"; // dot1dBasePortIfIndex.<port>
const ADMIN: &str = "1.3.6.1.2.1.2.2.1.7"; // ifAdminStatus.<ifIndex>

async fn walk(host: &str, community: &str, oid: &str) -> Result<String, String> {
    let o = tokio::process::Command::new("snmpwalk").args(["-v2c", "-c", community, "-On", "-Cc", host, oid]).output().await.map_err(|e| format!("snmpwalk: {e}"))?;
    if !o.status.success() {
        return Err(format!("snmpwalk {oid}: {}", String::from_utf8_lossy(&o.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&o.stdout).into_owned())
}

/// The MAC (as dotted decimal "0.80.86.1.2.3") an ARP walk gives for `ip`.
pub fn mac_of(arp: &str, ip: &str) -> Option<String> {
    let suffix = format!(".{ip} ");
    arp.lines().find(|l| l.contains(&suffix)).and_then(|l| {
        let hex = l.split_once("STRING:")?.1.trim();
        let bytes: Vec<String> = hex.split(|c: char| c == ' ' || c == ':').filter(|b| !b.is_empty()).map(|b| u8::from_str_radix(b, 16).map(|v| v.to_string())).collect::<Result<_, _>>().ok()?;
        (bytes.len() == 6).then(|| bytes.join("."))
    })
}

/// The bridge port a forwarding-table walk (plain or VLAN-aware) gives for `mac`.
pub fn port_of(fdb: &str, mac: &str) -> Option<u64> {
    let suffix = format!(".{mac} ");
    fdb.lines().find(|l| l.contains(&suffix)).and_then(|l| l.rsplit(':').next()?.trim().parse().ok()).filter(|p| *p > 0)
}

/// The value of `<oid>.<index>` in a walk (an INTEGER).
pub fn value_at(walk: &str, oid: &str, index: u64) -> Option<u64> {
    let key = format!(".{oid}.{index} ");
    walk.lines().find(|l| l.starts_with(&key)).and_then(|l| l.rsplit(':').next()?.trim().parse().ok())
}

async fn switch_port_down(ic: &Value, ip: &str) -> Result<String, String> {
    let host = s(ic, "host");
    let community = ic["community"].as_str().unwrap_or("private");
    if host.is_empty() {
        return Err("switch address is needed".into());
    }
    // the ARP table may live on a router (`arp_host`); the MAC table is the access switch's own
    let arp_host = Some(s(ic, "arp_host")).filter(|h| !h.is_empty()).unwrap_or(host);
    let arp_community = ic["arp_community"].as_str().filter(|c| !c.is_empty()).unwrap_or(community);
    let mac = mac_of(&walk(arp_host, arp_community, ARP).await?, ip).ok_or_else(|| format!("{ip} is not in the ARP table of {arp_host}"))?;
    let mut port = port_of(&walk(host, community, QFDB).await.unwrap_or_default(), &mac);
    if port.is_none() {
        port = port_of(&walk(host, community, FDB).await?, &mac);
    }
    let port = port.ok_or_else(|| format!("{ip} ({mac}) is not in the MAC table of {host}"))?;
    let ifindex = value_at(&walk(host, community, BASEPORT).await?, BASEPORT, port).ok_or_else(|| format!("bridge port {port} has no ifIndex"))?;
    // never shut a port many hosts sit behind (an uplink): the host would not be the only one cut off
    let fdb = walk(host, community, QFDB).await.unwrap_or_default();
    let fdb = if fdb.trim().is_empty() { walk(host, community, FDB).await.unwrap_or_default() } else { fdb };
    let behind = fdb.lines().filter(|l| l.rsplit(':').next().and_then(|p| p.trim().parse::<u64>().ok()) == Some(port)).count();
    let max = ic["max_macs_on_port"].as_u64().unwrap_or(2) as usize;
    if behind > max {
        return Err(format!("port {ifindex} has {behind} MAC addresses behind it (an uplink or a hub); not shut"));
    }
    let oid = format!("{ADMIN}.{ifindex}");
    let o = tokio::process::Command::new("snmpset").args(["-v2c", "-c", community, host, &oid, "i", "2"]).output().await.map_err(|e| format!("snmpset: {e}"))?;
    if !o.status.success() {
        return Err(format!("snmpset: {}", String::from_utf8_lossy(&o.stderr).trim()));
    }
    Ok(format!("switch {host} port ifIndex {ifindex} (bridge port {port}, {ip}) shut down; set ifAdminStatus.{ifindex} to 1 to bring it back"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_internal_host_is_contained() {
        let ctx = SoarContext { src_ip: "203.0.113.9".into(), dst_ip: "10.1.2.3".into(), ..Default::default() };
        assert_eq!(target(&ctx, &json!({})).as_deref(), Some("10.1.2.3"));
        assert_eq!(target(&ctx, &json!({"target": "src"})).as_deref(), Some("203.0.113.9"));
        let outside = SoarContext { src_ip: "203.0.113.9".into(), dst_ip: "198.51.100.1".into(), ..Default::default() };
        assert_eq!(target(&outside, &json!({})), None, "nothing internal to contain");
        let siem = SoarContext { src_ip: "10.9.9.9".into(), alert: Some(json!({"agent": {"ip": "10.0.0.7"}})), ..Default::default() };
        assert_eq!(target(&siem, &json!({})).as_deref(), Some("10.0.0.7"), "the agent's host");
    }

    #[test]
    fn snmp_port_lookup() {
        let arp = ".1.3.6.1.2.1.4.22.1.2.5.10.1.2.3 = Hex-STRING: 00 50 56 0A 0B 0C \n.1.3.6.1.2.1.4.22.1.2.5.10.1.2.30 = Hex-STRING: 00 50 56 FF FF FF \n";
        let mac = mac_of(arp, "10.1.2.3").unwrap();
        assert_eq!(mac, "0.80.86.10.11.12");
        assert_eq!(mac_of(arp, "10.1.2.4"), None);
        let qfdb = ".1.3.6.1.2.1.17.7.1.2.2.1.2.10.0.80.86.10.11.12 = INTEGER: 7\n.1.3.6.1.2.1.17.7.1.2.2.1.2.10.0.80.86.255.255.255 = INTEGER: 24\n";
        assert_eq!(port_of(qfdb, &mac), Some(7));
        let base = ".1.3.6.1.2.1.17.1.4.1.2.7 = INTEGER: 10107\n.1.3.6.1.2.1.17.1.4.1.2.70 = INTEGER: 1\n";
        assert_eq!(value_at(base, BASEPORT, 7), Some(10107));
    }
}
