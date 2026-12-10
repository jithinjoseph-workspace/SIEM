//! Asset coverage (specs/asset-coverage.md): every device the client has, from four places:
//! the network sensors (`assets`), the endpoint agents (`siem_agents`), Active Directory
//! computers (`siem_ad_objects`) and the client's own inventory (`siem_asset_inventory`, CSV).
//! Each device is managed (has an agent), in AD only (domain member without an agent), or
//! unmanaged (seen only on the wire); the inventory adds owner, business criticality and zone.
//! Zones: an inventory row for the IP, else the most specific inventory CIDR, else the sensor's
//! subnet role.
//!
//! `GET /api/v1/assets/coverage`, `GET|POST /api/v1/assets/inventory` (POST: tenant admin, CSV),
//! `POST /api/v1/assets/users` (tenant admin, CSV of users for clients without AD).

use std::collections::{HashMap, HashSet};

use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::tenancy::{self, AuthCtx};
use crate::AppState;

pub const DDL: &str = "CREATE TABLE IF NOT EXISTS siem_asset_inventory (target String, name String, owner String, criticality UInt8, zone String, notes String, imported_at UInt64) \
     ENGINE = ReplacingMergeTree(imported_at) ORDER BY (target, name) TTL toDateTime(imported_at) + INTERVAL 400 DAY";
const MAX_ROWS: usize = 50_000;

#[derive(clickhouse::Row, Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct InvRow {
    /// an IP address or a CIDR
    pub target: String,
    pub name: String,
    pub owner: String,
    /// 0 unknown, 1 low … 5 critical
    pub criticality: u8,
    pub zone: String,
    pub notes: String,
    pub imported_at: u64,
}

// ───────────────────────── CSV ─────────────────────────

/// One CSV line into fields: commas, double quotes, "" inside quotes.
pub fn csv_fields(line: &str) -> Vec<String> {
    let (mut out, mut cur, mut q) = (Vec::new(), String::new(), false);
    let mut it = line.chars().peekable();
    while let Some(c) = it.next() {
        match (c, q) {
            ('"', true) if it.peek() == Some(&'"') => { cur.push('"'); it.next(); }
            ('"', _) => q = !q,
            (',', false) => out.push(std::mem::take(&mut cur).trim().to_string()),
            _ => cur.push(c),
        }
    }
    out.push(cur.trim().to_string());
    out
}

/// CSV text with a header row into maps of lower-case header → value.
pub fn csv_rows(text: &str) -> Result<Vec<HashMap<String, String>>, String> {
    let mut lines = text.lines().map(|l| l.trim_end_matches('\r')).filter(|l| !l.trim().is_empty());
    let head: Vec<String> = csv_fields(lines.next().ok_or("The file is empty")?.trim_start_matches('\u{feff}'))
        .into_iter().map(|h| h.to_lowercase().replace(' ', "_")).collect();
    let rows: Vec<_> = lines.map(|l| head.iter().cloned().zip(csv_fields(l)).collect::<HashMap<_, _>>()).collect();
    if rows.len() > MAX_ROWS {
        return Err(format!("At most {MAX_ROWS} rows"));
    }
    Ok(rows)
}

fn flag(v: Option<&String>) -> u8 {
    matches!(v.map(|s| s.trim().to_lowercase()).as_deref(), Some("1" | "yes" | "y" | "true" | "x")) as u8
}

/// Asset CSV: `ip` (an address or a CIDR) and any of name, owner, criticality (1–5 or
/// low/medium/high/critical), zone, notes.
pub fn parse_inventory(text: &str, now: u64) -> Result<Vec<InvRow>, String> {
    let mut out = Vec::new();
    for (i, r) in csv_rows(text)?.into_iter().enumerate() {
        let target = r.get("ip").or(r.get("cidr")).or(r.get("address")).cloned().unwrap_or_default();
        if parse_net(&target).is_none() {
            return Err(format!("Row {}: '{}' is not an IP address or CIDR", i + 2, target));
        }
        let crit = r.get("criticality").map(|s| s.to_lowercase()).unwrap_or_default();
        let criticality = match crit.as_str() {
            "critical" => 5, "high" => 4, "medium" => 3, "low" => 1,
            s => s.parse::<u8>().unwrap_or(0).min(5),
        };
        let g = |k: &str| r.get(k).cloned().unwrap_or_default();
        out.push(InvRow { target, name: g("name"), owner: g("owner"), criticality, zone: g("zone"), notes: g("notes"), imported_at: now });
    }
    Ok(out)
}

/// Users CSV for clients without AD: `user` (or sam / username) and any of email, name,
/// title, department, privileged, service, executive, enabled (yes/no; enabled defaults yes).
pub fn parse_users(text: &str, now: u64) -> Result<Vec<crate::ad::AdObject>, String> {
    let mut out = Vec::new();
    for (i, r) in csv_rows(text)?.into_iter().enumerate() {
        let sam = r.get("user").or(r.get("sam")).or(r.get("username")).cloned().unwrap_or_default();
        if sam.is_empty() {
            return Err(format!("Row {}: the user column is empty", i + 2));
        }
        let g = |k: &str| r.get(k).cloned().unwrap_or_default();
        out.push(crate::ad::AdObject {
            kind: "user".into(),
            dn: format!("csv:{}", sam.to_lowercase()),
            sam,
            upn: g("email"),
            display: g("name"),
            title: g("title"),
            department: g("department"),
            ou: "imported".into(),
            privileged: flag(r.get("privileged")),
            service: flag(r.get("service")),
            executive: flag(r.get("executive")),
            enabled: if r.get("enabled").map(|s| s.trim().is_empty()).unwrap_or(true) { 1 } else { flag(r.get("enabled")) },
            synced_at: now,
            ..Default::default()
        });
    }
    Ok(out)
}

// ───────────────────────── matching ─────────────────────────

/// IPv4 address or CIDR → (network, prefix length).
pub fn parse_net(s: &str) -> Option<(u32, u8)> {
    let (ip, len) = match s.trim().split_once('/') {
        Some((a, l)) => (a, l.parse::<u8>().ok().filter(|l| *l <= 32)?),
        None => (s.trim(), 32),
    };
    let ip: std::net::Ipv4Addr = ip.parse().ok()?;
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
    Some((u32::from(ip) & mask, len))
}

/// The inventory row for an address: its own row, else the most specific CIDR holding it.
pub fn inventory_for<'a>(ip: &str, inv: &'a [InvRow]) -> Option<&'a InvRow> {
    let (addr, _) = parse_net(ip)?;
    inv.iter()
        .filter_map(|r| parse_net(&r.target).map(|(n, l)| (r, n, l)))
        .filter(|(_, n, l)| {
            let mask = if *l == 0 { 0 } else { u32::MAX << (32 - l) };
            addr & mask == *n
        })
        .max_by_key(|(_, _, l)| *l)
        .map(|(r, _, _)| r)
}

/// "PC01$", "pc01.corp.local", "PC01" → "pc01".
pub fn short(name: &str) -> String {
    name.trim().trim_end_matches('$').split('.').next().unwrap_or("").to_lowercase()
}

#[derive(clickhouse::Row, Deserialize, Debug, Default, Clone)]
pub struct WireAsset {
    pub ip: String,
    pub hostname: String,
    pub custom_name: String,
    pub device_type: String,
    pub os_guess: String,
    pub last_seen: u32,
    pub subnet_role: String,
}

pub struct AgentLite {
    pub id: String,
    pub name: String,
    pub ip: String,
    pub os: String,
}

/// One device per IP or name, from the four sources.
pub fn merge(wire: &[WireAsset], agents: &[AgentLite], ad: &[crate::ad::AdObject], inv: &[InvRow]) -> Vec<Value> {
    let agent_by_ip: HashMap<&str, &AgentLite> = agents.iter().filter(|a| parse_net(&a.ip).is_some()).map(|a| (a.ip.as_str(), a)).collect();
    let agent_by_name: HashMap<String, &AgentLite> = agents.iter().map(|a| (short(&a.name), a)).collect();
    let ad_by_name: HashMap<String, &crate::ad::AdObject> = ad.iter().filter(|o| o.kind == "computer").map(|o| (short(&o.sam), o)).collect();
    let (mut used_agents, mut used_ad, mut used_inv) = (HashSet::new(), HashSet::new(), HashSet::new());
    let mut out = Vec::new();

    let mut device = |ip: &str, name: &str, wire: Option<&WireAsset>, agent: Option<&AgentLite>, adc: Option<&crate::ad::AdObject>, out: &mut Vec<Value>| {
        let inv_row = if ip.is_empty() { None } else { inventory_for(ip, inv) };
        if let Some(r) = inv_row.filter(|r| parse_net(&r.target).map(|(_, l)| l == 32).unwrap_or(false)) {
            used_inv.insert(r.target.clone());
        }
        let status = if agent.is_some() { "managed" } else if adc.is_some() { "ad_only" } else { "unmanaged" };
        let zone = inv_row.map(|r| r.zone.clone()).filter(|z| !z.is_empty()).or(wire.map(|w| w.subnet_role.clone())).unwrap_or_default();
        out.push(json!({
            "ip": ip, "name": name, "status": status,
            "on_wire": wire.is_some(), "agent": agent.map(|a| &a.id), "in_ad": adc.is_some(),
            "os": agent.map(|a| a.os.clone()).filter(|s| !s.is_empty()).or(adc.map(|o| o.os.clone()).filter(|s| !s.is_empty())).or(wire.map(|w| w.os_guess.clone())).unwrap_or_default(),
            "device_type": wire.map(|w| w.device_type.as_str()).unwrap_or(""),
            "last_seen": wire.map(|w| w.last_seen).unwrap_or(0),
            "zone": zone,
            "owner": inv_row.map(|r| r.owner.as_str()).unwrap_or(""),
            "criticality": inv_row.map(|r| r.criticality).unwrap_or(0),
        }));
    };

    for w in wire {
        let name = [&w.custom_name, &w.hostname].into_iter().find(|s| !s.is_empty()).cloned().unwrap_or_default();
        let agent = agent_by_ip.get(w.ip.as_str()).copied().or_else(|| (!name.is_empty()).then(|| agent_by_name.get(&short(&name)).copied()).flatten());
        let adc = (!name.is_empty()).then(|| ad_by_name.get(&short(&name)).copied()).flatten()
            .or_else(|| agent.and_then(|a| ad_by_name.get(&short(&a.name)).copied()));
        if let Some(a) = agent { used_agents.insert(a.id.clone()); }
        if let Some(o) = adc { used_ad.insert(short(&o.sam)); }
        device(&w.ip, &name, Some(w), agent, adc, &mut out);
    }
    for a in agents.iter().filter(|a| !used_agents.contains(&a.id)) {
        let adc = ad_by_name.get(&short(&a.name)).copied();
        if let Some(o) = adc { used_ad.insert(short(&o.sam)); }
        let ip = if parse_net(&a.ip).is_some() { a.ip.as_str() } else { "" };
        device(ip, &a.name, None, Some(a), adc, &mut out);
    }
    for o in ad.iter().filter(|o| o.kind == "computer" && o.enabled == 1 && !used_ad.contains(&short(&o.sam))) {
        device("", o.sam.trim_end_matches('$'), None, None, Some(o), &mut out);
    }
    // inventory addresses never seen anywhere
    for r in inv.iter().filter(|r| parse_net(&r.target).map(|(_, l)| l == 32).unwrap_or(false) && !used_inv.contains(&r.target)) {
        out.push(json!({ "ip": r.target, "name": r.name, "status": "not_seen", "on_wire": false, "agent": null, "in_ad": false,
            "os": "", "device_type": "", "last_seen": 0, "zone": r.zone, "owner": r.owner, "criticality": r.criticality }));
    }
    out
}

// ───────────────────────── storage ─────────────────────────

pub async fn inventory(state: &AppState, tenant: &str) -> Vec<InvRow> {
    state.db.tenant_client(tenant)
        .query("SELECT ?fields FROM siem_asset_inventory FINAL WHERE imported_at = (SELECT max(imported_at) FROM siem_asset_inventory)")
        .fetch_all::<InvRow>().await.unwrap_or_default()
}

async fn wire(state: &AppState, tenant: &str) -> Vec<WireAsset> {
    // the network sensors' table; absent for clients without NDR
    state.db.tenant_client(tenant)
        .query("SELECT ip, hostname, custom_name, toString(device_type) AS device_type, os_guess, toUInt32(last_seen) AS last_seen, subnet_role \
                FROM assets FINAL WHERE ip != '' AND ip != '0.0.0.0' AND NOT startsWith(ip, 'fe80') AND NOT startsWith(ip, '169.254.') \
                AND last_seen > now() - INTERVAL 30 DAY LIMIT 100000")
        .fetch_all::<WireAsset>().await.unwrap_or_default()
}

// ───────────────────────── API ─────────────────────────

fn err(code: StatusCode, m: impl Into<String>) -> Response {
    (code, Json(json!({ "status": "error", "message": m.into() }))).into_response()
}

/// `GET /api/v1/assets/coverage`
pub async fn get_coverage(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>) -> Response {
    let tenant = ctx.scope();
    let agents: Vec<AgentLite> = state.db.fetch_agents(&tenant).await.unwrap_or_default().into_iter()
        .map(|r| AgentLite { id: r.id, name: r.name, ip: r.ip, os: r.os }).collect();
    let (w, ad, inv) = tokio::join!(wire(&state, &tenant), crate::ad::objects(&state, &tenant), inventory(&state, &tenant));
    let devices = merge(&w, &agents, &ad, &inv);
    let count = |s: &str| devices.iter().filter(|d| d["status"] == s).count();
    Json(json!({
        "status": "ok",
        "summary": { "total": devices.len(), "managed": count("managed"), "ad_only": count("ad_only"), "unmanaged": count("unmanaged"), "not_seen": count("not_seen") },
        "devices": devices,
    })).into_response()
}

/// `GET /api/v1/assets/inventory`
pub async fn get_inventory(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>) -> Response {
    Json(json!({ "status": "ok", "rows": inventory(&state, &ctx.scope()).await })).into_response()
}

#[derive(Deserialize)]
pub struct CsvBody {
    csv: String,
}

/// `POST /api/v1/assets/inventory` `{csv}`: replaces the inventory.
pub async fn post_inventory(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, axum::extract::Json(b): axum::extract::Json<CsvBody>) -> Response {
    let tenant = ctx.scope();
    if !ctx.can_manage(&tenant) {
        return tenancy::forbidden();
    }
    let rows = match parse_inventory(&b.csv, chrono::Utc::now().timestamp_micros().max(0) as u64) {
        Ok(r) => r,
        Err(e) => return err(StatusCode::BAD_REQUEST, e),
    };
    match write(&state, &tenant, "siem_asset_inventory", &rows).await {
        Ok(()) => Json(json!({ "status": "ok", "imported": rows.len() })).into_response(),
        Err(e) => err(StatusCode::SERVICE_UNAVAILABLE, e),
    }
}

/// `POST /api/v1/assets/users` `{csv}`: users for clients without AD. They join the latest
/// directory read; an AD read keeps imported users that AD does not have.
pub async fn post_users(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, axum::extract::Json(b): axum::extract::Json<CsvBody>) -> Response {
    let tenant = ctx.scope();
    if !ctx.can_manage(&tenant) {
        return tenancy::forbidden();
    }
    // seconds, like the AD read's stamp
    let now = chrono::Utc::now().timestamp().max(0) as u64;
    let users = match parse_users(&b.csv, now) {
        Ok(u) => u,
        Err(e) => return err(StatusCode::BAD_REQUEST, e),
    };
    let names: HashSet<String> = users.iter().map(|u| u.sam.to_lowercase()).collect();
    // the new batch: what the directory had (minus earlier imports and same-name users) plus the import
    let mut batch: Vec<_> = crate::ad::objects(&state, &tenant).await.into_iter()
        .filter(|o| !o.dn.starts_with("csv:") && !(o.kind == "user" && names.contains(&o.sam.to_lowercase())))
        .map(|mut o| { o.synced_at = now; o })
        .collect();
    let n = users.len();
    batch.extend(users);
    match write(&state, &tenant, "siem_ad_objects", &batch).await {
        Ok(()) => Json(json!({ "status": "ok", "imported": n })).into_response(),
        Err(e) => err(StatusCode::SERVICE_UNAVAILABLE, e),
    }
}

async fn write<T: clickhouse::Row + Serialize>(state: &AppState, tenant: &str, table: &str, rows: &[T]) -> Result<(), String> {
    let mut ins = state.db.tenant_client(tenant).insert(table).map_err(|e| e.to_string())?;
    for r in rows {
        ins.write(r).await.map_err(|e| e.to_string())?;
    }
    ins.end().await.map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_quotes_and_headers() {
        assert_eq!(csv_fields(r#"a, "b, c" ,"say ""hi""""#), ["a", "b, c", r#"say "hi""#]);
        let inv = parse_inventory("\u{feff}IP,Name,Owner,Criticality,Zone\r\n10.0.0.5,db1,Finance,critical,DC\n10.1.0.0/16,,,,OT\n", 7).unwrap();
        assert_eq!(inv.len(), 2);
        assert_eq!((inv[0].criticality, inv[0].zone.as_str(), inv[0].owner.as_str()), (5, "DC", "Finance"));
        assert!(parse_inventory("ip\nnot-an-ip\n", 1).unwrap_err().contains("Row 2"));
        let u = parse_users("user,title,privileged,enabled\njsmith,CFO,yes,\nold,,no,no\n", 1).unwrap();
        assert_eq!((u[0].privileged, u[0].enabled, u[1].enabled), (1, 1, 0));
        assert_eq!(u[0].dn, "csv:jsmith");
    }

    #[test]
    fn most_specific_cidr_wins() {
        let r = |t: &str, z: &str| InvRow { target: t.into(), zone: z.into(), ..Default::default() };
        let inv = [r("10.0.0.0/8", "corp"), r("10.1.0.0/16", "OT"), r("10.1.2.3", "plc")];
        assert_eq!(inventory_for("10.1.2.3", &inv).unwrap().zone, "plc");
        assert_eq!(inventory_for("10.1.9.9", &inv).unwrap().zone, "OT");
        assert_eq!(inventory_for("10.9.9.9", &inv).unwrap().zone, "corp");
        assert!(inventory_for("192.168.1.1", &inv).is_none());
    }

    #[test]
    fn coverage_statuses() {
        let w = |ip: &str, h: &str| WireAsset { ip: ip.into(), hostname: h.into(), subnet_role: "Servers".into(), ..Default::default() };
        let wire = [w("10.0.0.1", "pc01.corp.local"), w("10.0.0.2", "PC02"), w("10.0.0.3", "")];
        let agents = [AgentLite { id: "001".into(), name: "PC01".into(), ip: "10.0.0.99".into(), os: "Windows 11".into() },
                      AgentLite { id: "002".into(), name: "laptop7".into(), ip: "any".into(), os: "".into() }];
        let c = |n: &str| crate::ad::AdObject { kind: "computer".into(), sam: format!("{n}$"), enabled: 1, ..Default::default() };
        let ad = [c("PC01"), c("PC02"), c("OLDPC")];
        let inv = [InvRow { target: "10.0.0.3".into(), zone: "DMZ".into(), criticality: 4, ..Default::default() },
                   InvRow { target: "10.0.0.50".into(), name: "spare".into(), ..Default::default() }];
        let d = merge(&wire, &agents, &ad, &inv);
        let st = |name_or_ip: &str| d.iter().find(|x| x["name"] == name_or_ip || x["ip"] == name_or_ip).map(|x| x["status"].as_str().unwrap().to_string()).unwrap();
        assert_eq!(st("10.0.0.1"), "managed");        // agent matched by name, not IP
        assert_eq!(st("10.0.0.2"), "ad_only");
        assert_eq!(st("10.0.0.3"), "unmanaged");
        assert_eq!(st("laptop7"), "managed");         // agent never seen on the wire
        assert_eq!(st("OLDPC"), "ad_only");           // AD only, never seen
        assert_eq!(st("10.0.0.50"), "not_seen");      // inventory only
        let dmz = d.iter().find(|x| x["ip"] == "10.0.0.3").unwrap();
        assert_eq!((dmz["zone"].as_str(), dmz["criticality"].as_u64()), (Some("DMZ"), Some(4)));
        assert_eq!(d.iter().find(|x| x["ip"] == "10.0.0.1").unwrap()["zone"], "Servers");
        assert_eq!(d.len(), 6);
    }
}
