//! Microsoft cloud activity beyond Graph (specs/microsoft-connector.md, part 2):
//!
//! * Office 365 Management Activity API, with the Microsoft 365 connector's Entra app (it also
//!   needs ActivityFeed.Read on "Office 365 Management APIs"): Exchange, SharePoint / OneDrive and
//!   general (Teams, Power Platform…) audit records, every 5 minutes with the Graph sources. They
//!   are events like the sign-ins (archived, searchable, ProVigil rules), and four checks raise
//!   alerts: mail forwarded by an inbox rule or mailbox setting (930010), mailbox access given to
//!   someone else (930011), mass file download (930012), anonymous sharing link (930013).
//! * Azure NSG and VNet flow logs: a tenant admin gives a read-only SAS address of each flow-log
//!   container; every 10 minutes the blobs changed in the last 3 hours are read and finished and
//!   denied flows go to `ndr_events` (source `azure`, event `conn`), where the network detections,
//!   the network map and the reports already look.
//!
//! `GET|PUT /api/siem/connectors/azure-flows` (tenant admin).

use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::Duration;

use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Duration as ChronoDuration, SecondsFormat, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::microsoft::{insert, now_secs, parse_time, s, seen, Config, SourceState};
use crate::tenancy::{self, AuthCtx};
use crate::AppState;

// ───────────────────────── Office 365 Management Activity API ─────────────────────────

pub const CONTENT_TYPES: [(&str, &str); 3] = [("Audit.Exchange", "exchange"), ("Audit.SharePoint", "sharepoint"), ("Audit.General", "general")];
/// Content shows up late (often 30-60 minutes): each read starts this far before the cursor.
const O365_LAG_HOURS: i64 = 2;
/// Files downloaded by one user in one read that count as a mass download.
const MASS_DOWNLOAD: usize = 200;

fn manage_url() -> String {
    std::env::var("MS_MANAGE_URL").unwrap_or_else(|_| "https://manage.office.com".into())
}

fn http() -> &'static reqwest::Client {
    crate::microsoft::graph_http()
}

async fn o365_get(url: &str, bearer: &str) -> Result<(Value, Option<String>), String> {
    let r = http().get(url).bearer_auth(bearer).send().await.map_err(|e| e.to_string())?;
    let status = r.status();
    let next = r.headers().get("NextPageUri").and_then(|v| v.to_str().ok()).map(String::from);
    let v: Value = r.json().await.unwrap_or_default();
    if status.is_success() {
        return Ok((v, next));
    }
    let msg = v["error"]["message"].as_str().unwrap_or("").to_string();
    Err(match status.as_u16() {
        401 | 403 => format!("permission missing ({status}): give the app ActivityFeed.Read on Office 365 Management APIs. {msg}"),
        _ => format!("{status}: {msg}"),
    })
}

/// Starts the subscription (once; "already enabled" is fine).
async fn subscribe(base: &str, bearer: &str, ct: &str) -> Result<(), String> {
    let r = http().post(format!("{base}/subscriptions/start?contentType={ct}")).bearer_auth(bearer).header("Content-Length", "0").send().await.map_err(|e| e.to_string())?;
    let status = r.status();
    let body = r.text().await.unwrap_or_default();
    if status.is_success() || body.contains("AF20024") {
        return Ok(());
    }
    Err(if status.as_u16() == 401 || status.as_u16() == 403 {
        format!("permission missing ({status}): give the app ActivityFeed.Read on Office 365 Management APIs")
    } else {
        format!("subscription {ct}: {status} {}", body.chars().take(200).collect::<String>())
    })
}

fn o365_time(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%dT%H:%M:%S").to_string()
}

/// Records of one content type from the cursor on, new content blobs only. Returns (records, new cursor).
async fn read_content(base: &str, bearer: &str, key: &(String, String), ct: &str, cursor: Option<DateTime<Utc>>) -> Result<(Vec<Value>, DateTime<Utc>), String> {
    let now = Utc::now();
    // the API keeps 7 days and takes windows of at most 24 hours
    let floor = now - ChronoDuration::days(7) + ChronoDuration::minutes(10);
    let mut from = (cursor.unwrap_or(now - ChronoDuration::hours(24)) - ChronoDuration::hours(O365_LAG_HOURS)).max(floor);
    let sent: std::collections::HashSet<String> = seen().lock().unwrap().get(key).map(|m| m.keys().cloned().collect()).unwrap_or_default();
    let (mut out, mut ids) = (Vec::new(), Vec::new());
    while from < now {
        let to = (from + ChronoDuration::hours(24)).min(now);
        let mut url = Some(format!("{base}/subscriptions/content?contentType={ct}&startTime={}&endTime={}", o365_time(from), o365_time(to)));
        let mut pages = 0;
        while let Some(u) = url.take() {
            let (list, next) = o365_get(&u, bearer).await?;
            for c in list.as_array().into_iter().flatten() {
                let id = s(&c["contentId"]);
                if id.is_empty() || sent.contains(&id) || ids.iter().any(|(i, _)| *i == id) {
                    continue;
                }
                let (records, _) = o365_get(c["contentUri"].as_str().unwrap_or(""), bearer).await?;
                out.extend(records.as_array().cloned().unwrap_or_default());
                ids.push((id, now));
            }
            pages += 1;
            url = next.filter(|_| pages < 50);
        }
        from = to;
    }
    let mut g = seen().lock().unwrap();
    let m = g.entry(key.clone()).or_default();
    m.extend(ids);
    m.retain(|_, t| *t >= now - ChronoDuration::hours(O365_LAG_HOURS + 1));
    Ok((out, now))
}

/// "1.2.3.4:5678", "[2001:db8::1]:443" → the address.
pub fn client_ip(v: &str) -> String {
    let v = v.trim();
    if let Some(rest) = v.strip_prefix('[') {
        return rest.split(']').next().unwrap_or("").to_string();
    }
    if v.matches(':').count() == 1 {
        return v.split(':').next().unwrap_or("").to_string();
    }
    v.to_string()
}

/// An audit record as a manager-style event (`data.microsoft` is the record).
pub fn o365_event(r: &Value, kind: &str, agent: &str) -> Value {
    let ip = client_ip(&s(&r["ClientIP"]));
    let user = s(&r["UserId"]);
    let mut m = r.as_object().cloned().unwrap_or_default();
    m.insert("source".into(), json!(format!("o365_{kind}")));
    let mut data = Map::new();
    data.insert("microsoft".into(), Value::Object(m));
    if !ip.is_empty() {
        data.insert("srcip".into(), json!(ip));
    }
    if !user.is_empty() {
        data.insert("dstuser".into(), json!(user));
    }
    let t = s(&r["CreationTime"]);
    let t = parse_time(&t).or_else(|| parse_time(&format!("{t}Z"))).unwrap_or_else(Utc::now);
    json!({
        "timestamp": t.format("%Y-%m-%dT%H:%M:%S%.3f%z").to_string(),
        "agent": { "id": agent, "name": "Microsoft 365" },
        "manager": { "name": "provigil" },
        "location": format!("microsoft:o365_{kind}"),
        "decoder": { "name": "microsoft_o365" },
        "full_log": format!("Microsoft 365 {}: {} by {user} from {ip} on {} ({})", s(&r["Workload"]), s(&r["Operation"]), s(&r["ObjectId"]), s(&r["ResultStatus"])),
        "data": Value::Object(data),
    })
}

fn param(r: &Value, name: &str) -> String {
    r["Parameters"].as_array().into_iter().flatten().find(|p| p["Name"].as_str().is_some_and(|n| n.eq_ignore_ascii_case(name))).map(|p| s(&p["Value"])).unwrap_or_default()
}

/// (rule, level, description, user, ip, record) of the records that need an alert.
pub fn o365_findings(records: &[Value]) -> Vec<(u32, u8, String, String, String, Value)> {
    let mut out = Vec::new();
    let mut downloads: HashMap<String, (usize, String, Value)> = HashMap::new();
    for r in records {
        let op = s(&r["Operation"]);
        let user = s(&r["UserId"]);
        let ip = client_ip(&s(&r["ClientIP"]));
        match op.as_str() {
            "New-InboxRule" | "Set-InboxRule" => {
                let to: Vec<String> = ["ForwardTo", "RedirectTo", "ForwardAsAttachmentTo"].iter().map(|k| param(r, k)).filter(|v| !v.is_empty()).collect();
                if !to.is_empty() {
                    out.push((930010, 12, format!("Inbox rule forwards {user}'s mail to {}", to.join(", ")), user, ip, r.clone()));
                }
            }
            "Set-Mailbox" => {
                let to = [param(r, "ForwardingSmtpAddress"), param(r, "ForwardingAddress")].into_iter().find(|v| !v.is_empty());
                if let Some(to) = to {
                    let target = s(&r["ObjectId"]);
                    out.push((930010, 12, format!("Mailbox {target} forwards mail to {to} (set by {user})"), user, ip, r.clone()));
                }
            }
            "Add-MailboxPermission" | "Add-RecipientPermission" | "Add-MailboxFolderPermission" => {
                let rights = [param(r, "AccessRights"), param(r, "User"), param(r, "Trustee")].into_iter().filter(|v| !v.is_empty()).collect::<Vec<_>>().join(" ");
                out.push((930011, 10, format!("Mailbox {} opened to another user by {user}: {rights}", s(&r["ObjectId"])), user, ip, r.clone()));
            }
            "AnonymousLinkCreated" => {
                out.push((930013, 8, format!("Anyone-with-the-link sharing created by {user} on {}", s(&r["ObjectId"])), user, ip, r.clone()));
            }
            "FileDownloaded" | "FileSyncDownloadedFull" => {
                let e = downloads.entry(user.to_lowercase()).or_insert_with(|| (0, ip.clone(), r.clone()));
                e.0 += 1;
            }
            _ => {}
        }
    }
    for (user, (n, ip, r)) in downloads.into_iter().filter(|(_, (n, _, _))| *n >= MASS_DOWNLOAD) {
        out.push((930012, 10, format!("{user} downloaded {n} files from SharePoint / OneDrive in a few minutes"), user, ip, r));
    }
    out
}

fn o365_alert(f: &(u32, u8, String, String, String, Value), agent: &str, kind: &str) -> siem_core::Alert {
    let (rule, level, desc, user, ip, r) = f;
    let mitre = match rule {
        930010 => Some(("T1114.003", "collection")),
        930011 => Some(("T1098.002", "persistence")),
        930012 => Some(("T1530", "collection")),
        _ => Some(("T1567", "exfiltration")),
    };
    let mut data = HashMap::new();
    let mut m = r.as_object().cloned().unwrap_or_default();
    m.insert("source".into(), json!(format!("o365_{kind}")));
    data.insert("microsoft".into(), Value::Object(m));
    siem_core::Alert {
        id: uuid::Uuid::new_v4(),
        timestamp: Utc::now(),
        rule: siem_core::RuleAlertInfo {
            id: *rule,
            level: *level,
            description: desc.clone(),
            groups: vec!["microsoft".into(), "office365".into(), kind.into()],
            mitre: mitre.map(|(t, tac)| siem_core::MitreAttack { id: t.into(), tactic: tac.into(), technique: String::new() }),
        },
        agent: siem_core::AgentAlertInfo { id: agent.into(), name: "Microsoft 365".into(), ip: String::new() },
        manager: None,
        decoder: None,
        full_log: desc.clone(),
        decoded: siem_core::DecodedFields {
            decoder_name: "microsoft_o365".into(),
            src_ip: (!ip.is_empty()).then(|| ip.clone()),
            dst_ip: None,
            src_port: None,
            dst_port: None,
            user: (!user.is_empty()).then(|| user.clone()),
            program_name: None,
            process_id: None,
            file_path: None,
            action: Some(s(&r["Operation"])),
            status: None,
            extra: HashMap::new(),
        },
        location: format!("microsoft:o365_{kind}"),
        data,
    }
}

/// Called by the Microsoft 365 connector's run, after the Graph sources.
pub(crate) async fn run_o365(state: &AppState, cfg: &Config, agent: &str, before: &HashMap<String, SourceState>) {
    let tenant = &cfg.tenant_id;
    // the Management API wants the directory id (GUID), not a domain
    if uuid::Uuid::parse_str(&cfg.azure_tenant).is_err() {
        return;
    }
    let bearer = crate::microsoft::token_for(&cfg.azure_tenant, &cfg.client_id, &crate::secrets::open(&cfg.secret), &format!("{}/.default", manage_url())).await;
    let base = format!("{}/api/v1.0/{}/activity/feed", manage_url(), cfg.azure_tenant);
    for (ct, kind) in CONTENT_TYPES {
        let source = format!("o365_{kind}");
        let mut st = before.get(&source).cloned().unwrap_or(SourceState { tenant_id: tenant.clone(), source: source.clone(), cursor: String::new(), last_run: 0, last_ok: 0, last_error: String::new(), fetched: 0, updated_at: 0 });
        st.last_run = now_secs();
        st.updated_at = now_secs();
        let res = match &bearer {
            Ok(b) => match subscribe(&base, b, ct).await {
                Ok(()) => read_content(&base, b, &(tenant.clone(), source.clone()), ct, parse_time(&st.cursor)).await,
                Err(e) => Err(e),
            },
            Err(e) => Err(e.clone()),
        };
        match res {
            Ok((records, cursor)) => {
                st.cursor = cursor.to_rfc3339_opts(SecondsFormat::Secs, true);
                st.last_ok = now_secs();
                st.last_error.clear();
                st.fetched += records.len() as u64;
                if !records.is_empty() {
                    let alerts: Vec<siem_core::Alert> = o365_findings(&records).iter().map(|f| tenancy::tag_alert(o365_alert(f, agent, kind), tenant)).collect();
                    if !alerts.is_empty() {
                        let js = alerts.iter().map(|a| serde_json::to_value(a).unwrap_or_default()).collect();
                        crate::provigil_manager::deliver(state, alerts, js).await;
                    }
                    crate::provigil_manager::on_events(state.clone(), records.iter().map(|r| o365_event(r, kind, agent)).collect()).await;
                }
            }
            Err(e) => {
                tracing::warn!("microsoft connector of '{tenant}', {source}: {e}");
                st.last_error = e;
            }
        }
        if let Err(e) = insert(state, "ms_connector_state", &st).await {
            tracing::warn!("microsoft connector state not saved: {e}");
        }
    }
}

// ───────────────────────── Azure NSG / VNet flow logs ─────────────────────────

pub const DDL: &str = "CREATE TABLE IF NOT EXISTS siem_azure_flows (id String, doc String, version UInt64) ENGINE = ReplacingMergeTree(version) ORDER BY id";
/// Blobs changed this long ago or less are read (a flow-log blob covers one hour).
const RECENT_HOURS: i64 = 3;

#[derive(Serialize, Deserialize, Clone, Default, Debug)]
pub struct Container {
    #[serde(default)]
    pub name: String,
    /// https://account.blob.core.windows.net/insights-logs-…?sv=…&sig=… (sealed)
    #[serde(default)]
    pub sas_url: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub last_run: i64,
    #[serde(default)]
    pub flows: u64,
    #[serde(default)]
    pub last_error: String,
}

#[derive(Serialize, Deserialize, Clone, Default, Debug)]
struct FlowSettings {
    #[serde(default)]
    containers: Vec<Container>,
}

/// Records already sent per blob (name → count), blobs of the last hours only.
#[derive(Serialize, Deserialize, Clone, Default, Debug)]
struct FlowState {
    #[serde(default)]
    done: HashMap<String, (usize, i64)>,
}

/// One flow as an `ndr_events` row.
#[derive(clickhouse::Row, Serialize, Debug, Clone, PartialEq)]
pub struct FlowRow {
    pub timestamp: u32,
    pub source: String,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: String,
    pub event_type: String,
    pub community_id: String,
    pub raw: String,
    pub tenant_id: String,
    pub sensor_id: String,
}

/// A flow tuple of an NSG (version 1 or 2) or VNet flow log. Finished flows (state E, or
/// version 1 allowed) and denied flows; begin and continuing tuples are skipped (the end
/// tuple carries the totals, as Zeek writes a connection when it closes).
pub fn flow_tuple(t: &str, vnet: bool, rule: &str, tenant: &str, sensor: &str) -> Option<FlowRow> {
    let f: Vec<&str> = t.split(',').collect();
    if f.len() < 8 {
        return None;
    }
    let ts: u64 = f[0].parse().ok()?;
    let ts = if ts > 10_000_000_000 { ts / 1000 } else { ts };
    let proto = match f[5] {
        "T" | "6" => "tcp",
        "U" | "17" => "udp",
        "1" => "icmp",
        _ => "other",
    };
    // NSG: decision A/D at 7, state at 8 (version 2); VNet: state B/C/E/D at 7
    let (denied, state) = if vnet { (f[7] == "D", f[7]) } else { (f[7] == "D", f.get(8).copied().unwrap_or("")) };
    if !denied && !(state == "E" || state.is_empty()) {
        return None;
    }
    // both formats: packets / bytes from source at 9 / 10, from destination at 11 / 12
    let n = |i: usize| f.get(i).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    let raw = json!({ "conn_state": if denied { "REJ" } else { "SF" }, "orig_bytes": n(10), "resp_bytes": n(12),
        "orig_pkts": n(9), "resp_pkts": n(11), "direction": f[6], "rule": rule, "cloud": "azure" });
    Some(FlowRow {
        timestamp: ts as u32,
        source: "azure".into(),
        src_ip: f[1].into(),
        dst_ip: f[2].into(),
        src_port: f[3].parse().unwrap_or(0),
        dst_port: f[4].parse().unwrap_or(0),
        proto: proto.into(),
        event_type: "conn".into(),
        community_id: String::new(),
        raw: raw.to_string(),
        tenant_id: tenant.into(),
        sensor_id: sensor.into(),
    })
}

/// The flows of one flow-log blob's records (`records[skip..]`).
pub fn blob_flows(doc: &Value, skip: usize, tenant: &str, sensor: &str) -> (Vec<FlowRow>, usize) {
    let records = doc["records"].as_array().cloned().unwrap_or_default();
    let mut out = Vec::new();
    for r in records.iter().skip(skip) {
        // NSG: properties.flows[].flows[].flowTuples; VNet: flowRecords.flows[].flowGroups[].flowTuples
        if let Some(fl) = r["properties"]["flows"].as_array() {
            for g in fl {
                let rule = s(&g["rule"]);
                for x in g["flows"].as_array().into_iter().flatten() {
                    out.extend(x["flowTuples"].as_array().into_iter().flatten().filter_map(|t| flow_tuple(t.as_str()?, false, &rule, tenant, sensor)));
                }
            }
        }
        for fl in r["flowRecords"]["flows"].as_array().into_iter().flatten() {
            let rule = s(&fl["aclID"]);
            for g in fl["flowGroups"].as_array().into_iter().flatten() {
                let rule = if s(&g["rule"]).is_empty() { rule.clone() } else { s(&g["rule"]) };
                out.extend(g["flowTuples"].as_array().into_iter().flatten().filter_map(|t| flow_tuple(t.as_str()?, true, &rule, tenant, sensor)));
            }
        }
    }
    (out, records.len())
}

/// (name, last modified) of a container listing page, and the next marker.
pub fn parse_listing(xml: &str) -> (Vec<(String, i64)>, Option<String>) {
    static B: OnceLock<Regex> = OnceLock::new();
    static N: OnceLock<Regex> = OnceLock::new();
    let b = B.get_or_init(|| Regex::new(r"(?s)<Blob>.*?<Name>(.*?)</Name>.*?<Last-Modified>(.*?)</Last-Modified>.*?</Blob>").expect("regex"));
    let n = N.get_or_init(|| Regex::new(r"<NextMarker>([^<]+)</NextMarker>").expect("regex"));
    let blobs = b.captures_iter(xml)
        .map(|c| (c[1].replace("&amp;", "&"), DateTime::parse_from_rfc2822(&c[2]).map(|d| d.timestamp()).unwrap_or(0)))
        .collect();
    (blobs, n.captures(xml).map(|c| c[1].to_string()))
}

fn split_sas(url: &str) -> Option<(String, String)> {
    let (base, q) = url.split_once('?')?;
    (base.starts_with("https://") && q.contains("sig=")).then(|| (base.trim_end_matches('/').to_string(), q.to_string()))
}

async fn doc<T: for<'de> Deserialize<'de> + Default>(state: &AppState, tenant: &str, id: &str) -> T {
    let rows = state.db.tenant_client(tenant).query("SELECT doc FROM siem_azure_flows FINAL WHERE id = ? LIMIT 1").bind(id).fetch_all::<String>().await.unwrap_or_default();
    rows.first().and_then(|d| serde_json::from_str(d).ok()).unwrap_or_default()
}

async fn put<T: Serialize>(state: &AppState, tenant: &str, id: &str, v: &T) -> Result<(), String> {
    state.db.tenant_client(tenant)
        .query("INSERT INTO siem_azure_flows (id, doc, version) VALUES (?, ?, ?)")
        .bind(id).bind(serde_json::to_string(v).unwrap_or_default()).bind(Utc::now().timestamp_micros().max(0) as u64)
        .execute().await.map_err(|e| e.to_string())
}

async fn read_container(state: &AppState, tenant: &str, c: &Container, done: &mut HashMap<String, (usize, i64)>) -> Result<u64, String> {
    let (base, sas) = split_sas(&crate::secrets::open(&c.sas_url)).ok_or("The SAS address is not valid")?;
    let since = Utc::now().timestamp() - RECENT_HOURS * 3600;
    let mut marker: Option<String> = None;
    let mut recent = Vec::new();
    // shortcut: lists the whole container each run (no date prefix in flow-log paths); fine for weeks of logs, use Event Grid if containers grow huge.
    for _ in 0..200 {
        let mut url = format!("{base}?restype=container&comp=list&maxresults=5000&{sas}");
        if let Some(m) = &marker {
            url.push_str(&format!("&marker={}", urlencoding(m)));
        }
        let xml = http().get(&url).send().await.map_err(|e| e.to_string())?.error_for_status().map_err(|e| e.to_string())?.text().await.map_err(|e| e.to_string())?;
        let (blobs, next) = parse_listing(&xml);
        recent.extend(blobs.into_iter().filter(|(n, t)| *t >= since && n.ends_with(".json")));
        match next {
            Some(n) => marker = Some(n),
            None => break,
        }
    }
    let sensor = format!("azure:{}", c.name);
    let mut total = 0;
    for (name, modified) in recent {
        let skip = done.get(&name).map(|d| d.0).unwrap_or(0);
        if done.get(&name).is_some_and(|d| d.1 == modified) {
            continue;
        }
        let url = format!("{base}/{}?{sas}", name.split('/').map(urlencoding).collect::<Vec<_>>().join("/"));
        let body: Value = http().get(&url).send().await.map_err(|e| e.to_string())?.error_for_status().map_err(|e| e.to_string())?.json().await.map_err(|e| e.to_string())?;
        let (rows, n) = blob_flows(&body, skip, tenant, &sensor);
        if !rows.is_empty() {
            let mut ins = state.db.tenant_client(tenant).insert("ndr_events").map_err(|e| e.to_string())?;
            for r in &rows {
                ins.write(r).await.map_err(|e| e.to_string())?;
            }
            ins.end().await.map_err(|e| e.to_string())?;
        }
        total += rows.len() as u64;
        done.insert(name, (n, modified));
    }
    done.retain(|_, d| d.1 >= since - 3600);
    Ok(total)
}

fn urlencoding(s: &str) -> String {
    s.bytes().map(|b| match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'=' => (b as char).to_string(),
        _ => format!("%{b:02X}"),
    }).collect()
}

async fn run_flows(state: &AppState, tenant: &str) {
    let mut set: FlowSettings = doc(state, tenant, "settings").await;
    if !set.containers.iter().any(|c| c.enabled) {
        return;
    }
    let mut st: FlowState = doc(state, tenant, "state").await;
    for c in set.containers.iter_mut().filter(|c| c.enabled) {
        c.last_run = Utc::now().timestamp();
        match read_container(state, tenant, c, &mut st.done).await {
            Ok(n) => {
                c.flows += n;
                c.last_error.clear();
            }
            Err(e) => {
                tracing::warn!("azure flow logs of '{tenant}', {}: {e}", c.name);
                c.last_error = e;
            }
        }
    }
    let _ = put(state, tenant, "state", &st).await;
    let _ = put(state, tenant, "settings", &set).await;
}

pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(600)).await;
            for t in crate::predictions::tenant_ids(&state) {
                run_flows(&state, &t).await;
            }
        }
    });
}

fn public(c: &Container) -> Value {
    json!({ "name": c.name, "sas_set": !c.sas_url.is_empty(), "sas_url": "", "enabled": c.enabled, "last_run": c.last_run, "flows": c.flows, "last_error": c.last_error })
}

/// `GET /api/siem/connectors/azure-flows`
pub async fn get_flows(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>) -> Response {
    let tenant = ctx.scope();
    if !ctx.can_manage(&tenant) {
        return tenancy::forbidden();
    }
    let set: FlowSettings = doc(&state, &tenant, "settings").await;
    Json(json!({ "status": "ok", "containers": set.containers.iter().map(public).collect::<Vec<_>>() })).into_response()
}

/// `PUT /api/siem/connectors/azure-flows` `{containers: [{name, sas_url, enabled}]}`: an empty
/// SAS address keeps the stored one (matched by name).
pub async fn put_flows(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, axum::extract::Json(b): axum::extract::Json<Value>) -> Response {
    let tenant = ctx.scope();
    if !ctx.can_manage(&tenant) {
        return tenancy::forbidden();
    }
    let old: FlowSettings = doc(&state, &tenant, "settings").await;
    let mut out = Vec::new();
    for c in b["containers"].as_array().into_iter().flatten().take(20) {
        let name = s(&c["name"]).trim().to_string();
        if name.is_empty() {
            return (StatusCode::BAD_REQUEST, Json(json!({ "status": "error", "message": "Every container needs a name" }))).into_response();
        }
        let prev = old.containers.iter().find(|o| o.name == name).cloned().unwrap_or_default();
        let sas = s(&c["sas_url"]).trim().to_string();
        let sas_url = if sas.is_empty() {
            prev.sas_url.clone()
        } else if split_sas(&sas).is_some() {
            crate::secrets::seal(&sas)
        } else {
            return (StatusCode::BAD_REQUEST, Json(json!({ "status": "error", "message": format!("'{name}': give the container's https SAS address (with sig=)") }))).into_response();
        };
        out.push(Container { name, sas_url, enabled: c["enabled"].as_bool().unwrap_or(true), ..prev });
    }
    let set = FlowSettings { containers: out };
    match put(&state, &tenant, "settings", &set).await {
        Ok(()) => Json(json!({ "status": "ok", "containers": set.containers.iter().map(public).collect::<Vec<_>>() })).into_response(),
        Err(e) => (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "status": "error", "message": e }))).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn o365_checks() {
        let rule = json!({ "Operation": "New-InboxRule", "UserId": "bob@corp.com", "ClientIP": "203.0.113.7:51544",
            "Parameters": [{ "Name": "ForwardTo", "Value": "x@evil.example" }, { "Name": "Name", "Value": "." }] });
        let plain = json!({ "Operation": "New-InboxRule", "UserId": "bob@corp.com", "Parameters": [{ "Name": "MoveToFolder", "Value": "Archive" }] });
        let mut recs = vec![rule, plain, json!({ "Operation": "Set-Mailbox", "UserId": "admin@corp.com", "ObjectId": "ceo", "Parameters": [{ "Name": "ForwardingSmtpAddress", "Value": "smtp:x@evil.example" }] })];
        recs.extend((0..MASS_DOWNLOAD).map(|_| json!({ "Operation": "FileDownloaded", "UserId": "Eve@corp.com", "ClientIP": "[2001:db8::5]:443" })));
        let f = o365_findings(&recs);
        let rules: Vec<u32> = f.iter().map(|x| x.0).collect();
        assert_eq!(rules, [930010, 930010, 930012], "{f:?}");
        assert_eq!(f[0].4, "203.0.113.7");
        assert_eq!(f[2].4, "2001:db8::5");
        let ev = o365_event(&recs[0], "exchange", "ms365-x");
        assert_eq!(ev["location"], "microsoft:o365_exchange");
        assert_eq!(ev["data"]["srcip"], "203.0.113.7");
    }

    #[test]
    fn flow_logs() {
        let nsg = json!({ "records": [{ "properties": { "Version": 2, "flows": [{ "rule": "DefaultRule_DenyAllInBound", "flows": [{ "mac": "x", "flowTuples": [
            "1700000000,10.0.0.4,13.107.21.200,44931,443,T,O,A,B,,,,",
            "1700000000,10.0.0.4,13.107.21.200,44931,443,T,O,A,E,7,1200,5,3400",
            "1700000001,198.51.100.9,10.0.0.4,50000,22,T,I,D,B,,,,"] }] }] } }] });
        let (rows, n) = blob_flows(&nsg, 0, "t", "azure:x");
        assert_eq!((rows.len(), n), (2, 1));
        assert_eq!((rows[0].dst_port, rows[0].proto.as_str()), (443, "tcp"));
        assert!(rows[0].raw.contains("\"orig_bytes\":1200") && rows[0].raw.contains("\"SF\""));
        assert!(rows[1].raw.contains("REJ"));
        assert!(blob_flows(&nsg, 1, "t", "s").0.is_empty(), "records already sent are skipped");
        let vnet = json!({ "records": [{ "flowRecords": { "flows": [{ "aclID": "a", "flowGroups": [{ "rule": "r", "flowTuples": [
            "1700000000123,10.1.0.4,10.2.0.5,1000,3389,6,O,E,NX,3,300,4,400", "1700000000123,10.1.0.4,10.2.0.5,1000,3389,6,O,C,NX,1,1,1,1"] }] }] } }] });
        let (v, _) = blob_flows(&vnet, 0, "t", "s");
        assert_eq!(v.len(), 1);
        assert_eq!((v[0].timestamp, v[0].dst_port), (1_700_000_000, 3389));
        assert!(v[0].raw.contains("\"resp_bytes\":400"));
    }

    #[test]
    fn listing_and_sas() {
        let xml = "<EnumerationResults><Blobs><Blob><Name>resourceId=/X/y=2024/m=01/PT1H.json</Name><Properties><Last-Modified>Tue, 14 Nov 2023 22:13:20 GMT</Last-Modified></Properties></Blob></Blobs><NextMarker>abc</NextMarker></EnumerationResults>";
        let (b, n) = parse_listing(xml);
        assert_eq!(b, [("resourceId=/X/y=2024/m=01/PT1H.json".to_string(), 1_700_000_000)]);
        assert_eq!(n.as_deref(), Some("abc"));
        assert!(split_sas("https://a.blob.core.windows.net/c?sv=1&sig=x").is_some());
        assert!(split_sas("http://a/c?sig=x").is_none());
        assert_eq!(client_ip("1.2.3.4"), "1.2.3.4");
    }
}
