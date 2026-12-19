//! Process tree of a Windows alert (EDR step 3): the alert's process, the processes that
//! started it and the ones it started, each with what it did (network, files, registry,
//! DNS, ...) and the alerts raised on it. Built from the Sysmon events ClickHouse already keeps for the agent
//! (`siem_events` of the caller's tenant), around the alert's time: nothing new is stored.
//!
//! `GET /api/v1/agents/:id/process-tree?guid=<Sysmon ProcessGuid>&at=<alert time, ms>`
//! (the agent's tenant is checked by the auth layer, like every `/api/v1/agents/:id` route).

use std::collections::{HashMap, HashSet};

use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::tenancy::AuthCtx;
use crate::AppState;

/// Process starts and ends read: from 24 h before the alert (its ancestors) to 1 h after
/// (what it started then).
const BEFORE_MS: u64 = 24 * 3600 * 1000;
const AFTER_MS: u64 = 3600 * 1000;
/// Around the start time in a process's GUID: how far its start event may be (the endpoint's clock, a late event).
const EARLIER_MS: u64 = 10 * 60 * 1000;
const LATER_MS: u64 = 3600 * 1000;
/// `multiSearchAny` takes no more.
const MAX_NEEDLES: usize = 255;
/// How far back a kill looks for what the process started, before the window above.
const OLDER_START_MS: u64 = 6 * 24 * 3600 * 1000;
/// Bounds of one tree, so a busy host cannot make it slow or big. The newest links are kept: they
/// hold the alert's process (a developer's PC starts 90,000 processes a day).
const MAX_LINKS: u64 = 1_000_000;
const MAX_ANCESTORS: usize = 32;
const MAX_DESCENDANTS: usize = 300;
const MAX_ACTIVITY: u64 = 5_000;
const SAMPLES_PER_NODE: usize = 25;
const MAX_ALERTS: u64 = 100;

/// The agent's Sysmon events in the window, with their event data (`d`). Add a text search for what
/// is looked for (a GUID, `parentProcessGuid`): it saves reading the JSON of a day's events. Not for
/// the channel's name: nearly every event has it, and the search alone took 8 s on 450,000 events.
// shortcut: siem_events is ordered by (timestamp, agent_id), so this reads the tenant's whole
// 25 h window; when trees get slow on big tenants, keep Sysmon events in their own table
// ordered by (agent_id, timestamp).
const SYSMON: &str = "SELECT timestamp, JSONExtractString(raw_metadata, 'data_json') AS d FROM siem_events \
     WHERE timestamp >= ? AND timestamp <= ? AND agent_id = ? AND location = 'EventChannel' \
     AND JSONExtractString(JSONExtractString(raw_metadata, 'data_json'), 'win', 'system', 'channel') = 'Microsoft-Windows-Sysmon/Operational'";

fn ed(k: &str) -> String {
    format!("JSONExtractString(d, 'win', 'eventdata', '{k}')")
}

/// Process starts only, after [`SYSMON`].
const A_START: &str = "AND position(raw_metadata, 'parentProcessGuid') > 0";

/// Events naming one of the GUIDs bound next, after [`SYSMON`].
fn naming(guids: &[String]) -> &'static str {
    if guids.len() <= MAX_NEEDLES { "AND multiSearchAny(raw_metadata, ?)" } else { "AND notEmpty(?)" }
}

const EVENT_ID: &str = "trim(BOTH '\"' FROM JSONExtractRaw(d, 'win', 'system', 'eventID'))";

#[derive(clickhouse::Row, Deserialize, Clone, Debug, Default)]
pub struct Start {
    pub ts: u64,
    pub event_id: String,
    pub guid: String,
    pub parent_guid: String,
    pub pid: String,
    pub image: String,
    pub command_line: String,
    pub user: String,
    pub hashes: String,
    pub parent_pid: String,
    pub parent_image: String,
    pub parent_command_line: String,
    pub parent_user: String,
}

#[derive(clickhouse::Row, Deserialize, Clone, Debug)]
pub struct Activity {
    pub ts: u64,
    pub event_id: String,
    pub guid: String,
    pub detail: String,
}

/// ProVigil doubles the backslashes of Windows event data.
fn undouble(s: &str) -> String {
    s.replace("\\\\", "\\")
}

fn kind(event_id: &str) -> &'static str {
    match event_id {
        "3" => "network",
        "22" => "dns",
        "2" | "11" | "15" | "23" | "26" | "29" => "file",
        "12" | "13" | "14" => "registry",
        "7" => "image_load",
        "8" => "remote_thread",
        "10" => "process_access",
        "17" | "18" => "pipe",
        "25" => "tampering",
        _ => "other",
    }
}

fn node(s: &Start, role: &str, depth: usize, ended: Option<u64>) -> Value {
    json!({
        "guid": s.guid, "parent_guid": s.parent_guid, "pid": s.pid.parse::<u64>().ok(),
        "image": undouble(&s.image), "command_line": undouble(&s.command_line), "user": undouble(&s.user),
        "hashes": s.hashes, "started": s.ts, "ended": ended, "role": role, "depth": depth, "known": true,
    })
}

/// The tree in display order (ancestors from the oldest, the alert's process, then what it
/// started, depth first by start time). A process started before the window is shown from
/// what its child's start event says about it (`known: false`).
pub fn assemble(focal: &str, starts: &[Start], ends: &HashMap<String, u64>) -> Vec<Value> {
    let by_guid: HashMap<&str, &Start> = starts.iter().map(|s| (s.guid.as_str(), s)).collect();
    let mut children: HashMap<&str, Vec<&Start>> = HashMap::new();
    for s in starts {
        children.entry(s.parent_guid.as_str()).or_default().push(s);
    }
    // ancestors, nearest first
    let mut chain: Vec<&Start> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::from([focal]);
    let mut cur = by_guid.get(focal).copied();
    while let Some(c) = cur {
        let Some(p) = by_guid.get(c.parent_guid.as_str()).copied().filter(|p| seen.insert(p.guid.as_str())) else { break };
        if chain.len() == MAX_ANCESTORS {
            break;
        }
        chain.push(p);
        cur = Some(p);
    }
    let mut out: Vec<Value> = Vec::new();
    // the oldest ancestor's parent, from its start event
    let oldest = chain.last().copied().or_else(|| by_guid.get(focal).copied());
    if let Some(o) = oldest.filter(|o| !o.parent_guid.is_empty() && !o.parent_image.is_empty() && !seen.contains(o.parent_guid.as_str())) {
        out.push(json!({
            "guid": o.parent_guid, "parent_guid": "", "pid": o.parent_pid.parse::<u64>().ok(),
            "image": undouble(&o.parent_image), "command_line": undouble(&o.parent_command_line), "user": undouble(&o.parent_user),
            "hashes": "", "started": null, "ended": ends.get(&o.parent_guid), "role": "ancestor", "depth": 0, "known": false,
        }));
    }
    for a in chain.iter().rev() {
        let d = out.len();
        out.push(node(a, "ancestor", d, ends.get(&a.guid).copied()));
    }
    let depth = out.len();
    match by_guid.get(focal) {
        Some(f) => out.push(node(f, "focal", depth, ends.get(focal).copied())),
        None => out.push(json!({ "guid": focal, "parent_guid": "", "pid": null, "image": "", "command_line": "", "user": "",
            "hashes": "", "started": null, "ended": ends.get(focal), "role": "focal", "depth": depth, "known": false })),
    }
    // descendants, depth first
    fn push_children<'a>(stack: &mut Vec<(&'a Start, usize)>, children: &HashMap<&str, Vec<&'a Start>>, guid: &str, d: usize) {
        let mut c: Vec<&Start> = children.get(guid).cloned().unwrap_or_default();
        // popped earliest first
        c.sort_by_key(|s| std::cmp::Reverse(s.ts));
        stack.extend(c.into_iter().map(|s| (s, d)));
    }
    let mut stack: Vec<(&Start, usize)> = Vec::new();
    push_children(&mut stack, &children, focal, depth + 1);
    let mut n = 0;
    while let Some((s, d)) = stack.pop() {
        if n == MAX_DESCENDANTS || !seen.insert(s.guid.as_str()) {
            continue;
        }
        n += 1;
        out.push(node(s, "descendant", d, ends.get(&s.guid).copied()));
        push_children(&mut stack, &children, &s.guid, d + 1);
    }
    out
}

/// Who started whom: time, process, parent.
type Link = (u64, String, String);

/// The processes of one tree out of all the agent started: the alert's, its ancestors and what it
/// started, level by level.
fn family(focal: &str, links: &[Link]) -> Vec<String> {
    let parent: HashMap<&str, &str> = links.iter().map(|(_, g, p)| (g.as_str(), p.as_str())).collect();
    let mut children: HashMap<&str, Vec<(u64, &str)>> = HashMap::new();
    for (ts, g, p) in links {
        children.entry(p.as_str()).or_default().push((*ts, g.as_str()));
    }
    let mut seen: HashSet<&str> = HashSet::from([focal]);
    let mut out: Vec<String> = vec![focal.to_string()];
    let mut cur = focal;
    while let Some(p) = parent.get(cur).copied().filter(|p| out.len() <= MAX_ANCESTORS && seen.insert(*p)) {
        out.push(p.to_string());
        cur = p;
    }
    let most = out.len() + MAX_DESCENDANTS;
    let mut next = std::collections::VecDeque::from([focal]);
    while let Some(g) = next.pop_front() {
        let mut c = children.remove(g).unwrap_or_default();
        c.sort_unstable();
        for (_, c) in c {
            if out.len() == most {
                return out;
            }
            if seen.insert(c) {
                out.push(c.to_string());
                next.push_back(c);
            }
        }
    }
    out
}

/// Adds each process's activity: counts per kind and the first samples.
pub fn attach_activity(nodes: &mut [Value], activity: &[Activity]) {
    let mut per: HashMap<&str, Vec<&Activity>> = HashMap::new();
    for a in activity {
        per.entry(a.guid.as_str()).or_default().push(a);
    }
    for n in nodes.iter_mut() {
        let guid = n["guid"].as_str().unwrap_or("").to_string();
        let list = per.get(guid.as_str()).cloned().unwrap_or_default();
        let mut counts: HashMap<&str, u64> = HashMap::new();
        for a in &list {
            *counts.entry(kind(&a.event_id)).or_default() += 1;
        }
        let samples: Vec<Value> = list.iter().take(SAMPLES_PER_NODE).map(|a| json!({ "ts": a.ts, "kind": kind(&a.event_id), "event_id": a.event_id, "detail": undouble(&a.detail) })).collect();
        n["activity"] = json!({ "counts": counts, "samples": samples });
    }
}

/// The columns of a [`Start`] read from the Sysmon events.
fn start_columns() -> String {
    format!(
        "timestamp AS ts, {EVENT_ID} AS event_id, {} AS guid, {} AS parent_guid, {} AS pid, {} AS image, {} AS command_line, {} AS user, {} AS hashes, {} AS parent_pid, {} AS parent_image, {} AS parent_command_line, {} AS parent_user",
        ed("processGuid"), ed("parentProcessGuid"), ed("processId"), ed("image"), ed("commandLine"), ed("user"), ed("hashes"), ed("parentProcessId"), ed("parentImage"), ed("parentCommandLine"), ed("parentUser"),
    )
}

/// A process start, for a kill: process, parent, PID, program.
type Started = (String, String, String, String);

/// How much the process list of one kill may take in the agent's command.
const MAX_KILL_ARGS: usize = 16 * 1024;

/// When a process started (Unix seconds), from its Sysmon GUID
/// (`{machine-<low>-<high>-...}`, the endpoint's own clock).
pub fn guid_start(guid: &str) -> Option<u64> {
    let mut p = guid.trim_matches(['{', '}']).split('-').skip(1);
    let (low, high) = (p.next()?, p.next()?);
    let s = u64::from_str_radix(&format!("{high}{low}"), 16).ok().filter(|_| low.len() == 4 && high.len() == 4)?;
    // 2020 or later: else it is not a Sysmon GUID
    (s > 1_577_836_800).then_some(s)
}

/// `child=<pid>|<start>|<program>` for what process `guid` started, level by level. By GUID, as a
/// process id is used again within minutes. Not the desktop: it holds all the user's programs.
fn kill_args(guid: &str, starts: &[Started]) -> Vec<String> {
    let mut children: HashMap<&str, Vec<&Started>> = HashMap::new();
    for s in starts {
        children.entry(s.1.as_str()).or_default().push(s);
    }
    let mut seen: HashSet<&str> = HashSet::from([guid]);
    let mut next = std::collections::VecDeque::from([guid]);
    let (mut out, mut size) = (Vec::new(), 0);
    while let Some(g) = next.pop_front() {
        for (c, _, pid, image) in children.remove(g).unwrap_or_default() {
            let name = image.rsplit('\\').next().unwrap_or("");
            if !seen.insert(c) || name.eq_ignore_ascii_case("explorer.exe") {
                continue;
            }
            next.push_back(c);
            let (Ok(pid), Some(start), false) = (pid.parse::<u32>(), guid_start(c), name.is_empty()) else { continue };
            let arg = format!("child={pid}|{start}|{name}");
            size += arg.len();
            if size > MAX_KILL_ARGS {
                return out;
            }
            out.push(arg);
        }
    }
    out
}

/// What process `guid` started on the agent until now, as arguments of kill-process. Needed when
/// the process itself has closed: then nothing on the endpoint says who its children are.
pub async fn started_by(state: &AppState, ctx: &AuthCtx, agent_id: &str, guid: &str) -> Result<Vec<String>, clickhouse::error::Error> {
    let now = chrono::Utc::now().timestamp_millis().max(0) as u64;
    // from its start (the endpoint's clock may be off by some minutes), as far back as the tree looks
    let from = guid_start(guid).map_or(now.saturating_sub(BEFORE_MS), |s| (s * 1000).saturating_sub(EARLIER_MS)).max(now.saturating_sub(BEFORE_MS + OLDER_START_MS));
    let sql = format!("SELECT {} AS guid, {} AS parent_guid, {} AS pid, {} AS image FROM ({SYSMON} {A_START}) WHERE {EVENT_ID} = '1' ORDER BY timestamp DESC LIMIT ?", ed("processGuid"), ed("parentProcessGuid"), ed("processId"), ed("image"));
    let starts = state.db.tenant_client(&ctx.scope()).query(&sql).bind(from).bind(now).bind(agent_id).bind(MAX_LINKS).fetch_all::<Started>().await?;
    Ok(kill_args(guid, &starts))
}

#[derive(Deserialize)]
pub struct TreeQuery {
    guid: String,
    at: Option<u64>,
}

/// A Sysmon ProcessGuid: `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`.
pub fn valid_guid(g: &str) -> bool {
    g.len() <= 40 && g.len() >= 32 && g.chars().all(|c| c.is_ascii_hexdigit() || matches!(c, '-' | '{' | '}'))
}

pub async fn get(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Path(agent_id): Path<String>, Query(q): Query<TreeQuery>) -> Response {
    let err = |code: StatusCode, m: &str| (code, Json(json!({ "status": "error", "message": m }))).into_response();
    let guid = q.guid.trim().to_string();
    if !valid_guid(&guid) {
        return err(StatusCode::BAD_REQUEST, "A Sysmon process GUID is required");
    }
    let now = chrono::Utc::now().timestamp_millis().max(0) as u64;
    let at = q.at.unwrap_or(now).min(now);
    let (from, to) = (at.saturating_sub(BEFORE_MS), at + AFTER_MS);
    let client = state.db.tenant_client(&ctx.scope());
    let unreadable = |e: clickhouse::error::Error| {
        tracing::warn!("process tree of agent {agent_id}: {e}");
        err(StatusCode::SERVICE_UNAVAILABLE, "The agent's events cannot be read right now")
    };
    // the process and the ones that started it, each read at the time its GUID tells
    let one = format!("SELECT {} FROM ({SYSMON} AND position(raw_metadata, ?) > 0) WHERE event_id = '1' AND guid = ? LIMIT 1", start_columns());
    let mut chain: Vec<Start> = Vec::new();
    let mut next = guid.clone();
    while let Some(s) = guid_start(&next).filter(|_| chain.len() <= MAX_ANCESTORS && !chain.iter().any(|c| c.guid == next)) {
        let (a, b) = ((s * 1000).saturating_sub(EARLIER_MS), s * 1000 + LATER_MS);
        match client.query(&one).bind(a).bind(b).bind(&agent_id).bind(&next).bind(&next).fetch_optional::<Start>().await {
            Ok(Some(p)) => {
                next = p.parent_guid.clone();
                chain.push(p);
            }
            Ok(None) => break,
            Err(e) => return unreadable(e),
        }
    }
    // then who started whom since, and the whole start and end of this tree's processes
    let since = guid_start(&guid).map_or(from, |s| (s * 1000).saturating_sub(EARLIER_MS).clamp(from, to));
    let links_sql = format!("SELECT timestamp AS ts, {} AS guid, {} AS parent_guid FROM ({SYSMON} {A_START}) WHERE {EVENT_ID} = '1' ORDER BY ts DESC LIMIT ?", ed("processGuid"), ed("parentProcessGuid"));
    let links = match client.query(&links_sql).bind(since).bind(to).bind(&agent_id).bind(MAX_LINKS).fetch_all::<Link>().await {
        Ok(r) => r,
        Err(e) => return unreadable(e),
    };
    let mut tree = family(&guid, &links);
    for c in chain.iter().flat_map(|c| [&c.guid, &c.parent_guid]).filter(|g| !g.is_empty()) {
        if !tree.contains(c) {
            tree.push(c.clone());
        }
    }
    let starts_sql = format!("SELECT {} FROM ({SYSMON} {}) WHERE event_id IN ('1', '5') AND has(?, guid) ORDER BY ts", start_columns(), naming(&tree));
    let rows = match client.query(&starts_sql).bind(from).bind(to).bind(&agent_id).bind(&tree).bind(&tree).fetch_all::<Start>().await {
        Ok(r) => r,
        Err(e) => return unreadable(e),
    };
    let (mut starts, ends): (Vec<Start>, Vec<Start>) = rows.into_iter().partition(|r| r.event_id == "1");
    let ends: HashMap<String, u64> = ends.into_iter().map(|e| (e.guid, e.ts)).collect();
    // the ones that run since before the window (a service since boot, an open browser)
    chain.retain(|c| !starts.iter().any(|s| s.guid == c.guid));
    starts.append(&mut chain);
    let mut nodes = assemble(&guid, &starts, &ends);
    // still unknown: its name and PID from any of its own events in the window
    if let Some(f) = nodes.iter_mut().find(|n| n["role"] == "focal" && n["known"] == false) {
        let q = format!("SELECT {} AS image, {} AS pid FROM ({SYSMON} AND position(raw_metadata, ?) > 0) WHERE {} = ? AND image != '' LIMIT 1", ed("image"), ed("processId"), ed("processGuid"));
        if let Ok(Some((image, pid))) = client.query(&q).bind(from).bind(to).bind(&agent_id).bind(&guid).bind(&guid).fetch_optional::<(String, String)>().await {
            f["image"] = undouble(&image).into();
            f["pid"] = pid.parse::<u64>().ok().into();
        }
    }
    let guids: Vec<String> = nodes.iter().filter_map(|n| n["guid"].as_str().map(String::from)).collect();
    let activity_sql = format!(
        "SELECT timestamp AS ts, {EVENT_ID} AS event_id, if({p} != '', {p}, {sp}) AS guid, \
         multiIf(event_id = '3', concat({dip}, ':', {dport}, if({dhost} != '', concat(' (', {dhost}, ')'), '')), \
                 event_id IN ('2', '11', '15', '23', '26', '29'), {tf}, \
                 event_id IN ('12', '13', '14'), concat({to}, if({det} != '', concat(' = ', {det}), '')), \
                 event_id = '22', concat({qn}, if({qr} != '', concat(' -> ', {qr}), '')), \
                 event_id = '7', {il}, event_id IN ('8', '10'), {ti}, event_id IN ('17', '18'), {pn}, '') AS detail \
         FROM ({SYSMON} {}) WHERE event_id NOT IN ('1', '5') AND has(?, guid) ORDER BY ts LIMIT ?",
        naming(&guids),
        p = ed("processGuid"), sp = ed("sourceProcessGuid"), dip = ed("destinationIp"), dport = ed("destinationPort"), dhost = ed("destinationHostname"),
        tf = ed("targetFilename"), to = ed("targetObject"), det = ed("details"), qn = ed("queryName"), qr = ed("queryResults"),
        il = ed("imageLoaded"), ti = ed("targetImage"), pn = ed("pipeName"),
    );
    let activity = client.query(&activity_sql).bind(from).bind(to).bind(&agent_id).bind(&guids).bind(&guids).bind(MAX_ACTIVITY).fetch_all::<Activity>().await.unwrap_or_else(|e| {
        tracing::warn!("process activity of agent {agent_id}: {e}");
        Vec::new()
    });
    attach_activity(&mut nodes, &activity);
    // the alerts raised on any process of the tree, the highest first
    let of = |k: &str| format!("JSONExtractString(alert_json, 'data', 'win', 'eventdata', '{k}')");
    let alerts_sql = format!(
        "SELECT ?fields FROM siem_alerts WHERE timestamp >= ? AND timestamp <= ? AND agent_id = ? AND location = 'EventChannel' {} \
         AND (has(?, {}) OR has(?, {})) ORDER BY rule_level DESC, timestamp DESC LIMIT ?",
        if guids.len() <= MAX_NEEDLES { "AND multiSearchAny(alert_json, ?)" } else { "AND notEmpty(?)" }, of("processGuid"), of("sourceProcessGuid"),
    );
    let rows = client.query(&alerts_sql).bind(from).bind(to).bind(&agent_id).bind(&guids).bind(&guids).bind(&guids).bind(MAX_ALERTS).fetch_all::<crate::db::ClickHouseAlertRow>().await.unwrap_or_else(|e| {
        tracing::warn!("process alerts of agent {agent_id}: {e}");
        Vec::new()
    });
    let mut alerts: Vec<siem_core::Alert> = rows.into_iter().map(|r| crate::tenancy::tag_alert(r.to_alert(), &ctx.scope())).collect();
    crate::incidents::attach(&state, &ctx.scope(), &mut alerts).await;
    let found = nodes.iter().any(|n| n["role"] == "focal" && n["known"] == true);
    Json(json!({ "agent_id": agent_id, "guid": guid, "from": from, "to": to, "found": found, "processes": links.len(), "nodes": nodes, "alerts": alerts })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn start(ts: u64, guid: &str, parent: &str, image: &str) -> Start {
        Start { ts, event_id: "1".into(), guid: guid.into(), parent_guid: parent.into(), pid: ts.to_string(), image: image.into(), parent_image: format!("parent-of-{image}"), parent_user: "PC\\\\owner".into(), ..Default::default() }
    }

    #[test]
    fn a_kill_names_what_the_process_started() {
        // 0x6A20_0000 = 2026-06-03
        let g = |n: u32| format!("{{11111111-{:04x}-6a20-0000-00000000{n:04x}}}", n);
        assert_eq!(guid_start(&g(5)), Some(0x6a20_0005));
        assert_eq!(guid_start("{11111111-0000-0000-0000-000000000000}"), None);
        let s = |n, parent, pid: &str, image: &str| (g(n), g(parent), pid.to_string(), format!(r"C:\\Windows\\{image}"));
        let starts = [s(1, 0, "10", "sh.exe"), s(2, 1, "11", "ps.exe"), s(3, 2, "10", "ping.exe"), s(4, 1, "12", "explorer.exe"), s(5, 4, "13", "word.exe"), s(6, 9, "14", "other.exe")];
        let at = |n: u32| 0x6a20_0000u64 + u64::from(n);
        assert_eq!(kill_args(&g(1), &starts), [format!("child=11|{}|ps.exe", at(2)), format!("child=10|{}|ping.exe", at(3))]);
        assert!(kill_args(&g(6), &starts).is_empty());
    }

    #[test]
    fn tree_has_ancestors_focal_and_descendants_in_order() {
        let starts = vec![
            start(1, "e", "w", "C:\\\\Windows\\\\explorer.exe"),
            start(2, "c", "e", "cmd.exe"),
            start(3, "p", "c", "powershell.exe"),
            start(5, "who", "p", "whoami.exe"),
            start(4, "net", "p", "net.exe"),
            start(6, "x", "net", "net1.exe"),
            start(7, "other", "e", "notepad.exe"),
            // a loop in bad data must not hang
            start(8, "l1", "l2", "a.exe"),
            start(9, "l2", "l1", "b.exe"),
        ];
        let ends = HashMap::from([("who".to_string(), 10)]);
        let t = assemble("p", &starts, &ends);
        let row = |n: &Value| (n["guid"].as_str().unwrap().to_string(), n["role"].as_str().unwrap().to_string(), n["depth"].as_u64().unwrap());
        let rows: Vec<_> = t.iter().map(row).collect();
        assert_eq!(rows, [
            ("w".into(), "ancestor".into(), 0), ("e".into(), "ancestor".into(), 1), ("c".into(), "ancestor".into(), 2),
            ("p".into(), "focal".into(), 3), ("net".into(), "descendant".into(), 4), ("x".into(), "descendant".into(), 5), ("who".into(), "descendant".into(), 4),
        ]);
        assert_eq!(t[0]["known"], false, "explorer's parent is only known from explorer's start");
        assert_eq!(t[0]["user"], "PC\\owner", "its user too");
        assert_eq!(t[1]["image"], "C:\\Windows\\explorer.exe", "backslashes un-doubled");
        assert_eq!(t[6]["ended"], 10);
        assert_eq!(assemble("l1", &starts, &HashMap::new()).len(), 2, "loop: l2 and l1 once each");
        let unknown = assemble("zz", &starts, &HashMap::new());
        assert_eq!((unknown.len(), unknown[0]["known"].as_bool()), (1, Some(false)));
    }

    #[test]
    fn a_tree_is_found_among_any_number_of_other_processes() {
        let l = |ts: u64, g: &str, p: &str| (ts, g.to_string(), p.to_string());
        let mut links: Vec<Link> = (0..100_000).map(|i| l(i, &format!("git{i}"), "ide")).collect();
        links.extend([l(100_001, "bash", "claude"), l(100_002, "head", "bash"), l(100_003, "curl", "bash"), l(100_004, "sub", "head"), l(5, "claude", "ide"), l(6, "l1", "l2"), l(7, "l2", "l1")]);
        assert_eq!(family("bash", &links), ["bash", "claude", "ide", "head", "curl", "sub"]);
        assert_eq!(family("l1", &links), ["l1", "l2"], "a loop in bad data");
        assert_eq!(family("ide", &links).len(), 1 + MAX_DESCENDANTS);
        assert_eq!(family("unknown", &links), ["unknown"]);
    }

    #[test]
    fn activity_is_counted_per_process() {
        let mut t = assemble("p", &[start(1, "p", "c", "powershell.exe")], &HashMap::new());
        let a = |id: &str, d: &str| Activity { ts: 2, event_id: id.into(), guid: "p".into(), detail: d.into() };
        attach_activity(&mut t, &[a("3", "1.2.3.4:443"), a("3", "5.6.7.8:80"), a("13", "HKLM\\\\Run\\\\x = y"), a("22", "evil.com")]);
        let f = t.iter().find(|n| n["role"] == "focal").unwrap();
        assert_eq!(f["activity"]["counts"]["network"], 2);
        assert_eq!(f["activity"]["counts"]["registry"], 1);
        assert_eq!(f["activity"]["samples"][2]["detail"], "HKLM\\Run\\x = y");
        assert!(valid_guid("{a1b2c3d4-0000-1111-2222-333344445555}") && !valid_guid("x' OR 1=1"));
    }
}
