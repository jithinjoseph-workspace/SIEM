use clickhouse::Client;
use serde::{Deserialize, Serialize};
use siem_core::{Agent, AgentStatus, Alert, RawEvent};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::{error, info, warn};

#[derive(Debug, Clone, clickhouse::Row, Serialize, Deserialize)]
pub struct ClickHouseEventRow {
    pub id: String,
    pub timestamp: u64,
    pub agent_id: String,
    pub source: String,
    pub location: String,
    pub message: String,
    pub raw_metadata: String,
    /// see [`host_community_id`]; last, like the column it was added as
    #[serde(default)]
    pub community_id: String,
}

#[derive(Debug, Clone, clickhouse::Row, Serialize, Deserialize)]
pub struct ClickHouseAlertRow {
    pub id: String,
    pub timestamp: u64,
    pub agent_id: String,
    pub agent_name: String,
    pub agent_ip: String,
    pub rule_id: u32,
    pub rule_level: u8,
    pub rule_description: String,
    pub mitre_id: String,
    pub mitre_tactic: String,
    pub mitre_technique: String,
    pub full_log: String,
    pub src_ip: String,
    pub dst_ip: String,
    pub user: String,
    pub location: String,
    /// The whole alert (groups, decoded fields, FIM data...), so the pages that
    /// read history from ClickHouse see what the live alert had. Empty in older rows.
    #[serde(default)]
    pub alert_json: String,
}

/// Counts of a time window: events (and of its last hour), alerts per rule level (and of the last hour).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct WindowCounts {
    pub events: u64,
    pub events_1h: u64,
    pub alerts_1h: u64,
    /// Alerts per rule level (0..=16).
    pub levels: [u64; 17],
}

impl WindowCounts {
    pub fn alerts(&self) -> u64 {
        self.levels.iter().sum()
    }
    /// Alerts with a level in `lo..=hi`.
    pub fn band(&self, lo: u8, hi: u8) -> u64 {
        self.levels[lo.min(16) as usize..=hi.min(16) as usize]
            .iter()
            .sum()
    }
    pub fn critical(&self) -> u64 {
        self.band(12, 16)
    }
    pub fn high(&self) -> u64 {
        self.band(8, 11)
    }
    pub fn medium(&self) -> u64 {
        self.band(4, 7)
    }
    pub fn low(&self) -> u64 {
        self.band(0, 3)
    }
    pub fn add_alert(&mut self, level: u8, last_hour: bool) {
        self.levels[level.min(16) as usize] += 1;
        self.alerts_1h += last_hour as u64;
    }
    pub fn merge(&mut self, o: &WindowCounts) {
        self.events += o.events;
        self.events_1h += o.events_1h;
        self.alerts_1h += o.alerts_1h;
        for (a, b) in self.levels.iter_mut().zip(o.levels) {
            *a += b;
        }
    }
}

/// Network (NDR) figures of a tenant, from the sensors' `ndr_events` and the engine's `ndr_hits`.
#[derive(clickhouse::Row, serde::Deserialize, Debug, Default, Clone, PartialEq)]
pub struct NdrCounts {
    pub events: u64,
    pub events_1h: u64,
    /// Events of Agent-Z (flows and protocols) and of Agent-S (signatures).
    pub agent_z: u64,
    pub agent_s: u64,
    pub alerts_1h: u64,
    pub critical: u64,
    pub high: u64,
    pub medium: u64,
    pub low: u64,
}

impl NdrCounts {
    pub fn merge(&mut self, o: &NdrCounts) {
        self.events += o.events;
        self.events_1h += o.events_1h;
        self.agent_z += o.agent_z;
        self.agent_s += o.agent_s;
        self.alerts_1h += o.alerts_1h;
        self.critical += o.critical;
        self.high += o.high;
        self.medium += o.medium;
        self.low += o.low;
    }
    pub fn alerts(&self) -> u64 {
        self.critical + self.high + self.medium + self.low
    }
}

const NDR_SEVERITIES: &str = "countIf(lower(toString(severity)) = 'critical') AS critical, countIf(lower(toString(severity)) = 'high') AS high, \
    countIf(lower(toString(severity)) = 'medium') AS medium, countIf(lower(toString(severity)) = 'low') AS low";

/// An alert column the history pages group by (a fixed column name, never caller input).
#[derive(Debug, Clone, Copy)]
pub enum AlertField {
    SrcIp,
    DstIp,
}

impl AlertField {
    fn column(self) -> &'static str {
        match self {
            Self::SrcIp => "src_ip",
            Self::DstIp => "dst_ip",
        }
    }
}

/// The protocol an event is counted under (dashboard protocol chart), as ClickHouse
/// computes it; [`event_protocol`] is the same for the in-memory window.
const PROTOCOL_SQL: &str = "multiIf(\
    positionCaseInsensitive(location, 'ssh') > 0 OR positionCaseInsensitive(message, 'ssh') > 0, 'SSH', \
    positionCaseInsensitive(location, 'http') > 0 OR positionCaseInsensitive(message, 'http') > 0, 'HTTP', \
    positionCaseInsensitive(location, 'tls') > 0 OR positionCaseInsensitive(location, 'ssl') > 0 OR positionCaseInsensitive(message, 'tls') > 0, 'TLS', \
    positionCaseInsensitive(location, 'dns') > 0 OR positionCaseInsensitive(message, 'dns') > 0, 'DNS', \
    positionCaseInsensitive(location, 'smb') > 0 OR positionCaseInsensitive(message, 'smb') > 0, 'SMB', \
    positionCaseInsensitive(location, 'syslog') > 0, 'SYSLOG', 'TCP/IP')";
/// `(minutes ago, from an agent, events)` as [SIEM, EDR], each 60 minutes, oldest first.
fn per_minute(rows: &[(u64, u8, u64)]) -> [Vec<u64>; 2] {
    let mut out = [vec![0u64; 60], vec![0u64; 60]];
    for &(ago, edr, n) in rows.iter().filter(|r| r.0 < 60) {
        out[usize::from(edr == 1)][59 - ago as usize] += n;
    }
    out
}

#[cfg(test)]
#[test]
fn events_per_minute_of_siem_and_edr() {
    let [siem, edr] = per_minute(&[(0, 0, 5), (0, 1, 7), (59, 1, 2), (60, 1, 9)]);
    assert_eq!((siem[59], siem.iter().sum::<u64>()), (5, 5));
    assert_eq!((edr[59], edr[0], edr.iter().sum::<u64>()), (7, 2, 9));
}

/// Events from network sensors (flows, Zeek).
const NETWORK_SQL: &str = "position(source, 'network') > 0 OR position(location, 'flow') > 0 OR position(location, 'zeek') > 0";

pub fn event_protocol(location: &str, message: &str) -> &'static str {
    let (l, m) = (location.to_lowercase(), message.to_lowercase());
    let any = |w: &str| l.contains(w) || m.contains(w);
    if any("ssh") {
        "SSH"
    } else if any("http") {
        "HTTP"
    } else if l.contains("tls") || l.contains("ssl") || m.contains("tls") {
        "TLS"
    } else if any("dns") {
        "DNS"
    } else if any("smb") {
        "SMB"
    } else if l.contains("syslog") {
        "SYSLOG"
    } else {
        "TCP/IP"
    }
}

pub fn event_is_network(source: &str, location: &str) -> bool {
    source.contains("network") || location.contains("flow") || location.contains("zeek")
}

/// Columns added to an existing table (every tenant database, at start and provisioning).
pub const ADDED_COLUMNS: [&str; 12] = [
    "ALTER TABLE siem_alerts ADD COLUMN IF NOT EXISTS alert_json String DEFAULT ''",
    // the flow hash Zeek and Suricata write: joins a host's network event to the sensor's record
    "ALTER TABLE siem_events ADD COLUMN IF NOT EXISTS community_id String DEFAULT ''",
    "ALTER TABLE siem_events ADD INDEX IF NOT EXISTS idx_community_id community_id TYPE bloom_filter GRANULARITY 4",
    // what proves an XDR incident (corroboration.rs): link, confidence, the program, the evidence
    "ALTER TABLE xdr_incidents ADD COLUMN IF NOT EXISTS link LowCardinality(String) DEFAULT ''",
    "ALTER TABLE xdr_incidents ADD COLUMN IF NOT EXISTS confidence UInt8 DEFAULT 0",
    "ALTER TABLE xdr_incidents ADD COLUMN IF NOT EXISTS process String DEFAULT ''",
    "ALTER TABLE xdr_incidents ADD COLUMN IF NOT EXISTS evidence String DEFAULT ''",
    // lookups of one alert or one agent: without these each read the whole table (sorted by level and
    // time, or id), per new case or per agent; with 1,000 agents that was most of ClickHouse's CPU
    // (load test 2026-12-03). New parts get them; old ones as they merge.
    "ALTER TABLE siem_alerts ADD INDEX IF NOT EXISTS idx_id id TYPE bloom_filter GRANULARITY 4",
    // the manager's alert id as a column: an index on the JSON expression was never matched
    "ALTER TABLE siem_alerts ADD COLUMN IF NOT EXISTS manager_alert_id String MATERIALIZED JSONExtractString(alert_json, 'data', 'wazuh_alert_id')",
    "ALTER TABLE siem_alerts ADD INDEX IF NOT EXISTS idx_manager_alert_id_col manager_alert_id TYPE bloom_filter GRANULARITY 4",
    "ALTER TABLE siem_events ADD INDEX IF NOT EXISTS idx_agent_id agent_id TYPE bloom_filter GRANULARITY 4",
    "ALTER TABLE siem_vulnerability_state ADD INDEX IF NOT EXISTS idx_agent_id agent_id TYPE bloom_filter GRANULARITY 4",
];

/// The Community ID of a host network event (Sysmon event 3: protocol, addresses and ports), so it
/// can be joined to the NDR sensor's record of the same connection; empty for any other event.
pub fn host_community_id(message: &str) -> String {
    if !message.contains("\"eventID\":\"3\"") || !message.contains("Sysmon") {
        return String::new();
    }
    let Ok(v) = serde_json::from_str::<serde_json::Value>(message) else { return String::new() };
    let d = &v["win"]["eventdata"];
    let f = |k: &str| d[k].as_str().unwrap_or_default();
    provigil_common::community_id::from_fields(f("protocol"), f("sourceIp"), f("sourcePort"), f("destinationIp"), f("destinationPort"))
        .unwrap_or_default()
}

#[derive(Debug, Clone, clickhouse::Row, Serialize, Deserialize)]
pub struct ClickHouseUserRow {
    pub id: String,
    pub tenant_id: String,
    pub username: String,
    pub email: String,
    pub role: String,
    pub permissions: String,
    pub mfa_enabled: u8,
    pub active: u8,
    pub password_hash: String,
    pub created_at: u64,
}

#[derive(Debug, Clone, clickhouse::Row, Serialize, Deserialize)]
pub struct ClickHouseTenantRow {
    pub id: String,
    pub name: String,
    pub plan: String,
    pub features: String,
    pub active: u8,
    pub ai_enabled: u8,
    pub created_at: u64,
}

impl ClickHouseAlertRow {
    pub fn to_alert(&self) -> Alert {
        if !self.alert_json.is_empty() {
            if let Ok(a) = serde_json::from_str::<Alert>(&self.alert_json) {
                return a;
            }
        }
        Alert {
            id: uuid::Uuid::parse_str(&self.id).unwrap_or_else(|_| uuid::Uuid::new_v4()),
            timestamp: chrono::DateTime::from_timestamp_millis(self.timestamp as i64)
                .unwrap_or_else(chrono::Utc::now),
            rule: siem_core::RuleAlertInfo {
                id: self.rule_id,
                level: self.rule_level,
                description: self.rule_description.clone(),
                groups: Vec::new(),
                mitre: if !self.mitre_id.is_empty() {
                    Some(siem_core::MitreAttack {
                        id: self.mitre_id.clone(),
                        tactic: self.mitre_tactic.clone(),
                        technique: self.mitre_technique.clone(),
                    })
                } else {
                    None
                },
            },
            agent: siem_core::AgentAlertInfo {
                id: self.agent_id.clone(),
                name: self.agent_name.clone(),
                ip: self.agent_ip.clone(),
            },
            manager: Some(siem_core::ManagerAlertInfo {
                name: "provigil-manager".to_string(),
            }),
            decoder: None,
            full_log: self.full_log.clone(),
            decoded: siem_core::DecodedFields {
                decoder_name: String::new(),
                src_ip: if !self.src_ip.is_empty() {
                    Some(self.src_ip.clone())
                } else {
                    None
                },
                dst_ip: if !self.dst_ip.is_empty() {
                    Some(self.dst_ip.clone())
                } else {
                    None
                },
                src_port: None,
                dst_port: None,
                user: if !self.user.is_empty() {
                    Some(self.user.clone())
                } else {
                    None
                },
                program_name: None,
                process_id: None,
                file_path: None,
                action: None,
                status: None,
                extra: std::collections::HashMap::new(),
            },
            location: self.location.clone(),
            data: std::collections::HashMap::new(),
        }
    }
}

impl ClickHouseEventRow {
    pub fn to_raw_event(&self) -> RawEvent {
        let meta: std::collections::HashMap<String, String> =
            serde_json::from_str(&self.raw_metadata).unwrap_or_default();
        let src = match self.source.as_str() {
            "syslog" => siem_core::EventSource::Syslog,
            "windows_event" => siem_core::EventSource::WindowsEvent,
            "fim" => siem_core::EventSource::Fim,
            "registry" => siem_core::EventSource::Registry,
            "syscollector" => siem_core::EventSource::Syscollector,
            "sca" => siem_core::EventSource::Sca,
            "auth" => siem_core::EventSource::Auth,
            "network" => siem_core::EventSource::Network,
            "active_response" => siem_core::EventSource::ActiveResponse,
            other => siem_core::EventSource::Custom(other.to_string()),
        };
        RawEvent {
            id: uuid::Uuid::parse_str(&self.id).unwrap_or_else(|_| uuid::Uuid::new_v4()),
            timestamp: chrono::DateTime::from_timestamp_millis(self.timestamp as i64)
                .unwrap_or_else(chrono::Utc::now),
            agent_id: self.agent_id.clone(),
            source: src,
            location: self.location.clone(),
            message: self.message.clone(),
            metadata: meta,
        }
    }
}

/// The SOAR tables of the NDR schema (ndr/config/clickhouse/init.sql), created
/// in `ndr` and in each tenant database when missing (a SIEM-only install, or a
/// tenant provisioned here: the replicated `ndr.soar_*` cannot be cloned with `AS`).
pub const SOAR_DDL: [&str; 5] = [
    "CREATE TABLE IF NOT EXISTS soar_integrations (id String, name String, type String, config String, enabled UInt8 DEFAULT 1, tenant_id String DEFAULT 'default', created_at DateTime DEFAULT now()) ENGINE = ReplacingMergeTree(created_at) ORDER BY id",
    "CREATE TABLE IF NOT EXISTS soar_native_playbooks (id String DEFAULT toString(generateUUIDv4()), name String, description String DEFAULT '', enabled UInt8 DEFAULT 1, cond_field String, cond_op String, cond_value String, action_type String, action_config String, run_count UInt64 DEFAULT 0, last_run Nullable(DateTime), created_at DateTime DEFAULT now(), updated_at DateTime DEFAULT now(), tenant_id String DEFAULT 'default') ENGINE = ReplacingMergeTree(updated_at) ORDER BY (tenant_id, id)",
    "CREATE TABLE IF NOT EXISTS soar_playbook_runs (id String DEFAULT toString(generateUUIDv4()), playbook_id String, playbook_name String, hit_id String, status String, detail String, created_at DateTime DEFAULT now(), tenant_id String DEFAULT 'default') ENGINE = MergeTree ORDER BY (tenant_id, created_at) TTL created_at + INTERVAL 90 DAY",
    "CREATE TABLE IF NOT EXISTS soar_cases (id String DEFAULT toString(generateUUIDv4()), case_number String DEFAULT '', priority String DEFAULT 'P2', title String, description String DEFAULT '', severity String DEFAULT 'MEDIUM', status String DEFAULT 'New', assigned_to String DEFAULT '', src_ip String DEFAULT '', dst_ip String DEFAULT '', community_id String DEFAULT '', hit_ids Array(String) DEFAULT [], tags Array(String) DEFAULT [], created_at DateTime DEFAULT now(), updated_at DateTime DEFAULT now(), closed_at Nullable(DateTime), tenant_id String DEFAULT 'default') ENGINE = ReplacingMergeTree(updated_at) ORDER BY (tenant_id, id)",
    "CREATE TABLE IF NOT EXISTS soar_case_comments (id String DEFAULT toString(generateUUIDv4()), case_id String, author String, comment String, created_at DateTime DEFAULT now(), tenant_id String DEFAULT 'default') ENGINE = MergeTree ORDER BY (tenant_id, case_id, created_at) TTL created_at + INTERVAL 730 DAY",
];

/// A client database's own ClickHouse user (E5).
pub fn tenant_user(db: &str) -> String {
    format!("pv_{db}")
}

/// What a client database's user may do: everything inside its database, read the shared threat
/// intelligence, nothing else (no other database, no users, no files or URLs).
pub const TENANT_GRANTS: &str = "SELECT, INSERT, ALTER, CREATE TABLE, CREATE VIEW, DROP TABLE, DROP VIEW, TRUNCATE, OPTIMIZE, SHOW TABLES, SHOW COLUMNS";

/// The statements that create (or update) `db`'s user with `password`; `ON CLUSTER` on a cluster.
pub fn tenant_user_sql(db: &str, password: &str, cluster: Option<&str>) -> Vec<String> {
    let u = tenant_user(db);
    let on = cluster.map(|c| format!(" ON CLUSTER `{}`", c.replace('`', ""))).unwrap_or_default();
    vec![
        format!("CREATE USER IF NOT EXISTS `{u}`{on} IDENTIFIED WITH sha256_password BY '{password}' DEFAULT DATABASE `{db}`"),
        format!("ALTER USER `{u}`{on} IDENTIFIED WITH sha256_password BY '{password}' DEFAULT DATABASE `{db}`"),
        format!("GRANT{on} {TENANT_GRANTS} ON `{db}`.* TO `{u}`"),
        format!("GRANT{on} SELECT ON `{}`.`threat_intel` TO `{u}`", crate::tenancy::DEFAULT_DB),
    ]
}

/// Runs one schema statement on this deployment's ClickHouse (`provigil_common::ddl`, specs/
/// provigil-nodes.md N4): unchanged on a single server, on the whole cluster with copied tables, and
/// for a split table on its local and Distributed parts. Every statement is tried (an older install's
/// split table may lack its local part); the first error is returned.
pub async fn run_ddl(c: &Client, sql: &str) -> Result<(), clickhouse::error::Error> {
    let mut first = None;
    for s in provigil_common::ddl::statements(sql) {
        if let Err(e) = c.query(&s).execute().await {
            first.get_or_insert(e);
        }
    }
    first.map_or(Ok(()), Err)
}

/// The SIEM analyst features' tables (one JSON document per row; a new
/// `version` replaces a row): suppressions, triage state, retrospective scans,
/// and the threat prediction history.
pub const ANALYST_DDL: [&str; 49] = [
    // the vulnerability scanner's current results, streamed (vulnerability.rs)
    crate::vulnerability::DDL,
    // each agent's intent dossier (intent_store.rs)
    crate::intent_store::DDL,
    // the intent engine's executed actions, audit log and simulation overrides (intent_store.rs)
    crate::intent_store::EXTRAS_DDL,
    // the Risk Fabric and Deception settings (engine_docs.rs)
    crate::engine_docs::DDL,
    // the security posture per day and today's hourly points (posture.rs)
    crate::posture::DDL[0],
    crate::posture::DDL[1],
    // the full case view: details, journey, attachments (case_detail.rs)
    crate::case_detail::DDL[0],
    crate::case_detail::DDL[1],
    crate::case_detail::DDL[2],
    // EDR tamper protection: the tenant's setting and each agent's lock state (tamper.rs)
    crate::tamper::DDL,
    crate::soar_identity::DDL,
    // names of network segments (segments.rs)
    crate::segments::DDL,
    // EDR live response requests and their results (live_response.rs)
    crate::live_response::DDL[0],
    crate::live_response::DDL[1],
    // what the tenant's compliance audits count (compliance.rs)
    crate::compliance::DDL,
    // the tenant's case settings: per rule, and the risk incidents' thresholds (incidents.rs)
    crate::incidents::SETTINGS_DDL,
    // the AI Copilot's conversations and incident reports (copilot.rs)
    crate::copilot::DDL[0],
    crate::copilot::DDL[1],
    crate::decisions::DDL,
    crate::case_ai::DDL,
    crate::intel::WATCHLIST_DDL,
    crate::new_sites::DDL,
    crate::response::DDL[0],
    crate::response::DDL[1],
    "CREATE TABLE IF NOT EXISTS siem_swarm_matches (id String, doc String, version UInt64) ENGINE = ReplacingMergeTree(version) ORDER BY id",
    crate::org_memory::DDL,
    // per-tenant alert e-mail settings and report schedule
    crate::alert_mail::DDL,
    crate::tenant_reports::DDL,
    // Active Directory connector (ad.rs)
    crate::ad::DDL[0],
    crate::ad::DDL[1],
    crate::asset_coverage::DDL,
    crate::passive_vuln::DDL[0],
    crate::passive_vuln::DDL[1],
    crate::taxii::DDL,
    crate::ms_activity::DDL,
    crate::ticket_sync::DDL,
    crate::scanner_import::DDL,
    crate::dashboards::DDL,
    crate::dashboards::OVERVIEW_DDL,
    crate::connectors::DDL,
    crate::ueba_users::DDL,
    // each agent's latest SCA results, for the compliance audit (posture_store.rs); the
    // rest of an agent's state (inventory, FIM, rootcheck) is read from provigil-db, not copied
    crate::posture_store::DDL[0],
    crate::posture_store::DDL[1],
    "CREATE TABLE IF NOT EXISTS siem_yara_rules (id String, doc String, version UInt64) ENGINE = ReplacingMergeTree(version) ORDER BY id",
    // what analysts do on the triage / suppression pages (siem-analyst-insight), 30 days
    "CREATE TABLE IF NOT EXISTS siem_analyst_actions (ts UInt64, user String, action LowCardinality(String), rec_id String, verdict LowCardinality(String), source LowCardinality(String), confidence UInt8) ENGINE = MergeTree ORDER BY (user, ts) TTL toDateTime(ts) + INTERVAL 30 DAY",
    "CREATE TABLE IF NOT EXISTS siem_suppressions (id String, doc String, version UInt64) ENGINE = ReplacingMergeTree(version) ORDER BY id",
    "CREATE TABLE IF NOT EXISTS siem_analyst_state (id String, doc String, version UInt64) ENGINE = ReplacingMergeTree(version) ORDER BY id",
    "CREATE TABLE IF NOT EXISTS siem_retro_scans (id String, doc String, version UInt64) ENGINE = ReplacingMergeTree(version) ORDER BY id",
    "CREATE TABLE IF NOT EXISTS siem_threat_predictions (id String, attack_type String, doc String, predicted_at DateTime DEFAULT now()) ENGINE = MergeTree ORDER BY predicted_at TTL predicted_at + INTERVAL 90 DAY",
];

/// How long events and alerts are kept, in days (0: for ever):
/// `SIEM_EVENTS_RETENTION_DAYS` (90) and `SIEM_ALERTS_RETENTION_DAYS` (365).
pub fn retention_days() -> (u32, u32) {
    let get = |k: &str, d: u32| {
        std::env::var(k)
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(d)
    };
    (
        // raw events are for hunting and correlation (look-backs of hours, retro scans of days); alerts stay
        get("SIEM_EVENTS_RETENTION_DAYS", 7),
        get("SIEM_ALERTS_RETENTION_DAYS", 365),
    )
}

/// The storage policy with a `warm` volume (the ClickHouse config `provigil-storage.xml`); its hot
/// volume is named `default`, so a table on the default policy may switch to it.
pub const TIERED_POLICY: &str = "provigil_tiered";

/// The TTL clause of a `create_table_query` (without `TTL `), as ClickHouse prints it.
fn ttl_clause(create: &str) -> Option<&str> {
    let rest = &create[create.find(" TTL ")? + 5..];
    Some(rest.find(" SETTINGS ").map_or(rest, |i| &rest[..i]).trim())
}

/// The ALTERs giving `db.table` (its `create` query) a retention of `days` (0: for ever), moving
/// rows to the warm volume after `move_at` days; empty when it has it already.
fn retention_sql(db: &str, table: &str, days: u32, move_at: Option<u32>, create: &str) -> Vec<String> {
    let t = format!("`{db}`.`{table}`");
    let mut out = Vec::new();
    // a policy cannot be switched back: the move needs it, nothing else does
    let move_at = move_at.filter(|_| days > 0);
    if move_at.is_some() && !create.contains(&format!("storage_policy = '{TIERED_POLICY}'")) {
        out.push(format!("ALTER TABLE {t} MODIFY SETTING storage_policy = '{TIERED_POLICY}'"));
    }
    let at = |d: u32| format!("toDateTime(intDiv(timestamp, 1000)) + toIntervalDay({d})");
    let want = match (days, move_at) {
        (0, _) => None,
        (d, Some(m)) => Some(format!("{} TO VOLUME 'warm', {}", at(m), at(d))),
        (d, None) => Some(at(d)),
    };
    match (ttl_clause(create), want) {
        (Some(_), None) => out.push(format!("ALTER TABLE {t} REMOVE TTL")),
        (have, Some(w)) if have != Some(w.as_str()) => out.push(format!("ALTER TABLE {t} MODIFY TTL {w}")),
        _ => {}
    }
    out
}

/// Gives siem_events and siem_alerts of `ndr` and every tenant database their retention.
/// A new tenant's tables are copies of `ndr`'s, so they get it too. After a change
/// ClickHouse drops the old rows in the background (one rewrite of the table's parts).
pub async fn apply_retention(root: &Client) {
    // while archiving is on, the archive drops archived days; the TTL only backs it up later
    let margin = crate::archive::hot_margin(root).await;
    let plus = |d: u32| if d == 0 { 0 } else { d + margin };
    // a client's own policy (retention.rs) wins over the global days
    let policies = crate::retention::policies(root).await;
    let tiered = crate::retention::tiered(root).await;
    let rows = root
        // a split table's data and retention are in its `_local` table (provigil_common::ddl)
        .query("SELECT database, name, create_table_query FROM system.tables WHERE name IN ('siem_events', 'siem_alerts', 'siem_events_local', 'siem_alerts_local') AND engine != 'Distributed' AND (database = ? OR startsWith(database, 'ndr_'))")
        .bind(crate::tenancy::DEFAULT_DB)
        .fetch_all::<(String, String, String)>()
        .await;
    let rows = match rows {
        Ok(r) => r,
        Err(e) => return warn!("Retention not applied: {e}"),
    };
    let mut changed = 0;
    let mut no_warm = false;
    for (db, table, create) in &rows {
        let d = crate::retention::days(&policies, db, 0);
        let hot = if table.starts_with("siem_events") { d.events } else { d.alerts };
        // without the warm volume the warm days stay on the hot disk: still searchable, never lost
        no_warm |= d.warm > 0 && !tiered;
        let move_at = (d.warm > 0 && tiered && hot > 0).then_some(hot);
        let days = plus(if hot == 0 { 0 } else { hot + d.warm });
        let sqls = retention_sql(db, table, days, move_at, create);
        if sqls.is_empty() {
            continue;
        }
        let mut ok = true;
        for sql in sqls {
            if let Err(e) = run_ddl(root, &sql).await {
                warn!("Retention of {db}.{table} not set ({sql}): {e}");
                ok = false;
                break;
            }
        }
        changed += ok as usize;
    }
    if no_warm {
        warn!("Retention: warm days are set but ClickHouse has no '{TIERED_POLICY}' storage policy (provigil-storage.xml): the warm days stay on the hot disk");
    }
    let (events, alerts) = retention_days();
    info!("Retention: events {} days, alerts {} days, warm {} days by default (0 = kept for ever), {} client policies; {changed} of {} table(s) changed", plus(events), plus(alerts), crate::retention::warm_days(), policies.len(), rows.len());
}

/// A Replicated* table whose Keeper metadata is gone (Keeper started over, as on
/// 2026-10-20) stays read-only for good: every insert fails. Its data is still on
/// disk, and `SYSTEM RESTORE REPLICA` rebuilds the metadata from it. Only tried
/// while Keeper is connected; on a table whose metadata exists it just fails.
pub async fn restore_lost_replicas(root: &Client) -> Vec<String> {
    let connected = root
        .query("SELECT count() FROM system.zookeeper_connection")
        .fetch_one::<u64>()
        .await
        .unwrap_or(0)
        > 0;
    if !connected {
        return Vec::new();
    }
    let readonly = root
        .query("SELECT database, table FROM system.replicas WHERE is_readonly")
        .fetch_all::<(String, String)>()
        .await
        .unwrap_or_default();
    let mut restored = Vec::new();
    for (db, table) in readonly {
        let name = format!("`{}`.`{}`", db.replace('`', ""), table.replace('`', ""));
        match root
            .query(&format!("SYSTEM RESTORE REPLICA {name}"))
            .execute()
            .await
        {
            Ok(()) => {
                warn!("{name} had lost its Keeper metadata (read-only); restored from the data on disk");
                restored.push(format!("{db}.{table}"));
            }
            Err(e) => warn!("{name} is read-only and could not be restored: {e}"),
        }
    }
    restored
}

/// The tables the per-tenant documents live in (never user input).
#[derive(Clone, Copy)]
pub enum DocTable {
    Suppressions,
    AnalystState,
    RetroScans,
    /// Alerts that other organisations reported too (swarm.rs)
    SwarmMatches,
    /// The hash-chained decision records (decisions.rs)
    Decisions,
    /// IP blocks and host isolations (response.rs)
    Blocks,
    Isolations,
    /// The tenant's own threat indicators (intel.rs)
    Watchlist,
    /// The investigation of each SOAR case (case_ai.rs), id = case id
    CaseInvestigations,
    /// The YARA rule set the agents get (yara_edr.rs), id "current", default tenant
    YaraRules,
}

impl DocTable {
    fn name(self) -> &'static str {
        match self {
            DocTable::Suppressions => "siem_suppressions",
            DocTable::AnalystState => "siem_analyst_state",
            DocTable::RetroScans => "siem_retro_scans",
            DocTable::SwarmMatches => "siem_swarm_matches",
            DocTable::Decisions => "siem_decisions",
            DocTable::Blocks => "siem_blocks",
            DocTable::Isolations => "siem_isolations",
            DocTable::Watchlist => "siem_intel_watchlist",
            DocTable::CaseInvestigations => "siem_case_investigations",
            DocTable::YaraRules => "siem_yara_rules",
        }
    }
}

/// An unchanged agent's `siem_agents` row is written again this often.
const AGENT_ROW_EVERY: Duration = Duration::from_secs(60);
/// Queued `siem_agents` rows go out together this often (ClickHouse makes a part per insert).
const AGENT_ROW_FLUSH: Duration = Duration::from_secs(1);
/// Rows of one `siem_agents` INSERT.
const AGENT_ROW_CHUNK: usize = 1000;

/// The `siem_agents` rows on their way to ClickHouse ([`ClickHouseDb::save_agent_row`]).
#[derive(Default)]
struct AgentRows {
    /// Per agent, what was last queued: status, name, IP, version, and when.
    last: HashMap<String, (AgentStatus, String, String, String, Instant)>,
    /// Per agent, the newest row to write and its tenant.
    queued: HashMap<String, (String, Agent)>,
    writer_started: bool,
}

impl AgentRows {
    /// Queues the row when it changed or its last one is [`AGENT_ROW_EVERY`] old.
    fn offer(&mut self, tenant: &str, a: &Agent, now: Instant) {
        let same = self.last.get(&a.id).is_some_and(|(status, name, ip, version, at)| {
            *status == a.status && *name == a.name && *ip == a.ip && *version == a.version && now.duration_since(*at) < AGENT_ROW_EVERY
        });
        if !same {
            self.last.insert(a.id.clone(), (a.status.clone(), a.name.clone(), a.ip.clone(), a.version.clone(), now));
            self.queued.insert(a.id.clone(), (tenant.to_string(), a.clone()));
        }
    }
}

#[derive(Clone)]
pub struct ClickHouseDb {
    client: Client,
    /// Client without a default database (`db.table` names, DDL).
    root: Client,
    is_available: Arc<AtomicBool>,
    agent_rows: Arc<Mutex<AgentRows>>,
    /// Each client database's own ClickHouse user and its password (E5), set up when the client's
    /// tables are; the password is made at each start and kept only here.
    tenant_users: Arc<std::sync::RwLock<HashMap<String, String>>>,
}

/// The statements of a ClickHouse SQL script: `--` comments dropped, split
/// on `;` outside string literals.
fn sql_statements(sql: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote = false;
    let mut chars = sql.chars().peekable();
    while let Some(c) = chars.next() {
        if quote {
            cur.push(c);
            if c == '\\' {
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            } else if c == '\'' {
                quote = false;
            }
        } else if c == '\'' {
            quote = true;
            cur.push(c);
        } else if c == '-' && chars.peek() == Some(&'-') {
            while chars.peek().is_some_and(|&n| n != '\n') {
                chars.next();
            }
        } else if c == ';' {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    out.push(cur);
    out.into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// The global `ndr` schema of the NDR install (`<INSTALL_DIR>/config/clickhouse/init.sql`,
/// which the ClickHouse container only loads on a fresh volume): auth-service reads
/// `ndr.settings`, `ndr.announcements`, ... from it. Idempotent (IF NOT EXISTS).
async fn apply_ndr_init_sql(root: &Client) {
    let dir = std::env::var("INSTALL_DIR").unwrap_or_else(|_| ".".into());
    let paths = [
        format!("{dir}/config/clickhouse/init.sql"),
        "./config/clickhouse/init.sql".into(),
        "../../ndr/config/clickhouse/init.sql".into(),
    ];
    let Some((path, sql)) = paths
        .iter()
        .find_map(|p| std::fs::read_to_string(p).ok().map(|s| (p.clone(), s)))
    else {
        warn!("NDR init.sql not found (INSTALL_DIR={dir}); global ndr tables such as ndr.settings may be missing");
        return;
    };
    let (mut ok, mut failed) = (0, 0);
    for stmt in sql_statements(&sql) {
        match root.query(&stmt).execute().await {
            Ok(_) => ok += 1,
            Err(e) => {
                failed += 1;
                warn!(
                    "init.sql statement failed: {}: {e}",
                    stmt.lines().next().unwrap_or("")
                );
            }
        }
    }
    info!("Global ndr schema from {path}: {ok} statements applied, {failed} failed");
}

impl ClickHouseDb {
    pub async fn init() -> Self {
        let url =
            std::env::var("CLICKHOUSE_URL").unwrap_or_else(|_| "http://localhost:8123".into());
        let user = std::env::var("CLICKHOUSE_USER").unwrap_or_else(|_| "default".into());
        let password = provigil_common::clickhouse::password();
        let database = std::env::var("CLICKHOUSE_DB").unwrap_or_else(|_| "ndr".into());

        info!(
            "Initializing ClickHouse connection: url={}, database={}",
            url, database
        );

        let root_client = provigil_common::clickhouse::connect(&url, &user, &password)
            .with_compression(clickhouse::Compression::None);

        let is_available = Arc::new(AtomicBool::new(false));

        // Attempt to create database if it doesn't exist
        match run_ddl(&root_client, &format!("CREATE DATABASE IF NOT EXISTS {}", database)).await
        {
            Ok(_) => {
                info!("Database '{}' verified on ClickHouse", database);
            }
            Err(e) => {
                warn!("ClickHouse is not currently reachable at {}: {}. Running in-memory mode until ClickHouse becomes available.", url, e);
                return Self {
                    client: root_client.clone().with_database(database),
                    root: root_client,
                    is_available,
                    agent_rows: Default::default(),
                    tenant_users: Default::default(),
                };
            }
        };

        if database == "ndr" {
            apply_ndr_init_sql(&root_client).await;
        }

        // Ensure global ndr.tenants table schema has ai_enabled and updated_at columns
        let _ = run_ddl(&root_client, &"ALTER TABLE ndr.tenants ADD COLUMN IF NOT EXISTS ai_enabled UInt8 DEFAULT 1").await;
        let _ = run_ddl(&root_client, &"ALTER TABLE ndr.tenants ADD COLUMN IF NOT EXISTS updated_at DateTime DEFAULT now()").await;
        // the licensed modules: the sign-in service writes them at its first start (an older
        // install made only by the NDR engine's migration, so a SIEM-only install lacked it)
        let _ = run_ddl(&root_client, &"ALTER TABLE ndr.tenants ADD COLUMN IF NOT EXISTS features String DEFAULT 'ndr,ai'").await;

        let client = root_client.clone().with_database(&database);

        // Create siem_events table
        let create_events_sql = r#"
            CREATE TABLE IF NOT EXISTS siem_events (
                id String,
                timestamp UInt64,
                agent_id LowCardinality(String),
                source LowCardinality(String),
                location String,
                message String,
                raw_metadata String
            ) ENGINE = MergeTree()
            PARTITION BY toDate(toDateTime(intDiv(timestamp, 1000), 'UTC'))
            ORDER BY (timestamp, agent_id)
            SETTINGS ttl_only_drop_parts = 1;
        "#;

        // Create siem_alerts table
        let create_alerts_sql = r#"
            CREATE TABLE IF NOT EXISTS siem_alerts (
                id String,
                timestamp UInt64,
                agent_id LowCardinality(String),
                agent_name LowCardinality(String),
                agent_ip String,
                rule_id UInt32,
                rule_level UInt8,
                rule_description String,
                mitre_id LowCardinality(String),
                mitre_tactic LowCardinality(String),
                mitre_technique LowCardinality(String),
                full_log String,
                src_ip String,
                dst_ip String,
                user String,
                location String
            ) ENGINE = MergeTree()
            PARTITION BY toDate(toDateTime(intDiv(timestamp, 1000), 'UTC'))
            ORDER BY (rule_level, timestamp)
            SETTINGS ttl_only_drop_parts = 1;
        "#;

        if let Err(e) = run_ddl(&client, &create_events_sql).await {
            error!("Failed to create siem_events table: {}", e);
            return Self {
                client,
                root: root_client,
                is_available,
                agent_rows: Default::default(),
                tenant_users: Default::default(),
            };
        }

        if let Err(e) = run_ddl(&client, &create_alerts_sql).await {
            error!("Failed to create siem_alerts table: {}", e);
            return Self {
                client,
                root: root_client,
                is_available,
                agent_rows: Default::default(),
                tenant_users: Default::default(),
            };
        }

        // Create xdr_incidents table for cross-source NDR + SIEM correlation
        let create_incidents_sql = r#"
            CREATE TABLE IF NOT EXISTS xdr_incidents (
                incident_id String,
                timestamp UInt64,
                title String,
                severity LowCardinality(String),
                host_ip String,
                agent_id LowCardinality(String),
                agent_name LowCardinality(String),
                attacker_ip String,
                ndr_threat_id String,
                siem_alert_id String,
                ndr_signature String,
                siem_rule_description String,
                status LowCardinality(String)
            ) ENGINE = MergeTree()
            ORDER BY (timestamp, host_ip);
        "#;
        let _ = run_ddl(&client, &create_incidents_sql).await;

        // the platform's threat indicators, shared with the NDR engine
        use provigil_common::threat_intel::collector;
        let _ = run_ddl(&client, collector::TABLE_DDL).await;
        if collector::table_ttl_is_old(&crate::sigma::common_config().build_client()).await {
            if let Err(e) = run_ddl(&client, collector::TABLE_TTL).await {
                warn!("threat intel: the indicators' expiry rule not updated: {e}");
            }
        }
        // the batches of the daemons' streams already stored: a replay skips them
        let _ = run_ddl(&client, &"CREATE TABLE IF NOT EXISTS siem_stream_marks (source LowCardinality(String), first_seq UInt64, last_seq UInt64, at DateTime DEFAULT now()) ENGINE = MergeTree ORDER BY (source, last_seq) TTL at + INTERVAL 7 DAY").await;
        let _ = run_ddl(&client, crate::activity::DDL).await;

        // Remaining SIEM data tables: every tenant database gets a copy of them.
        // active responses, vulnerability detections, queued agent commands
        crate::persist::ensure_tables(&root_client, &database).await;
        let create_flows_sql = r#"
            CREATE TABLE IF NOT EXISTS ndr_network_flows (
                id UUID DEFAULT generateUUIDv4(),
                timestamp DateTime64(3, 'UTC'),
                proto LowCardinality(String),
                src_ip String,
                src_port UInt16,
                dst_ip String,
                dst_port UInt16,
                bytes_in UInt64,
                bytes_out UInt64,
                duration_ms UInt32,
                service LowCardinality(String),
                app_proto LowCardinality(String)
            ) ENGINE = MergeTree()
            PARTITION BY toYYYYMM(timestamp)
            ORDER BY (timestamp, src_ip, dst_ip)
            TTL toDateTime(timestamp) + INTERVAL 30 DAY;
        "#;
        let _ = run_ddl(&client, &create_flows_sql).await;
        let create_threats_sql = r#"
            CREATE TABLE IF NOT EXISTS ndr_threats (
                id UUID DEFAULT generateUUIDv4(),
                timestamp DateTime64(3, 'UTC'),
                signature String,
                category LowCardinality(String),
                severity UInt8,
                src_ip String,
                dst_ip String,
                dst_port UInt16,
                proto LowCardinality(String),
                mitre_id LowCardinality(String),
                payload_snippet String CODEC(ZSTD)
            ) ENGINE = MergeTree()
            PARTITION BY toYYYYMM(timestamp)
            ORDER BY (severity, timestamp, src_ip)
            TTL toDateTime(timestamp) + INTERVAL 180 DAY;
        "#;
        let _ = run_ddl(&client, &create_threats_sql).await;

        // Create siem_agents table for persistent agent storage in ClickHouse
        let create_agents_sql = r#"
            CREATE TABLE IF NOT EXISTS siem_agents (
                id String,
                tenant_id LowCardinality(String),
                name String,
                ip String,
                os String,
                version String,
                status LowCardinality(String),
                last_keepalive UInt64,
                os_type LowCardinality(String)
            ) ENGINE = ReplacingMergeTree(last_keepalive)
            ORDER BY (id);
        "#;
        let _ = run_ddl(&client, &create_agents_sql).await;

        // Create tenant_agent_keys table for persistent tenant key mapping in ClickHouse
        let create_keys_sql = r#"
            CREATE TABLE IF NOT EXISTS tenant_agent_keys (
                tenant_id LowCardinality(String),
                agent_key String,
                created_at UInt64
            ) ENGINE = ReplacingMergeTree()
            ORDER BY (tenant_id);
        "#;
        let _ = run_ddl(&client, &create_keys_sql).await;

        // Global agent registry: every enrolled agent of every tenant. Ids are
        // unique across tenants and never reused (deleted agents keep their row
        // with deleted = 1).
        let create_registry_sql = r#"
            CREATE TABLE IF NOT EXISTS agent_registry (
                agent_id String,
                name String,
                tenant_id LowCardinality(String),
                groups String,
                os_type LowCardinality(String),
                deleted UInt8,
                enrolled_at UInt64,
                updated_at UInt64
            ) ENGINE = ReplacingMergeTree(updated_at)
            ORDER BY (agent_id);
        "#;
        let _ = run_ddl(&client, &create_registry_sql).await;
        // Deactivated agents keep their row (disabled = 1) and stop reporting.
        let _ = run_ddl(&client, &"ALTER TABLE agent_registry ADD COLUMN IF NOT EXISTS disabled UInt8 DEFAULT 0").await;

        for sql in SOAR_DDL
            .iter()
            .chain(ANALYST_DDL.iter())
            .chain(crate::xdr_engine::DDL.iter())
            .chain(ADDED_COLUMNS.iter())
        {
            if let Err(e) = run_ddl(&client, &sql).await {
                warn!("SOAR table not created: {e}");
            }
        }

        info!("SIEM tables ready in '{}' (siem_events, siem_alerts, siem_agents, xdr_incidents, threat_intel, agent_registry, tenant_agent_keys, soar_*)", database);
        restore_lost_replicas(&root_client).await;
        apply_retention(&root_client).await;
        is_available.store(true, Ordering::SeqCst);

        Self {
            client,
            root: root_client,
            is_available,
            agent_rows: Default::default(),
            tenant_users: Default::default(),
        }
    }

    /// Client bound to a tenant's database (`ndr` for the default tenant). A client's queries run as
    /// that client's own ClickHouse user, which can reach no other client's database (E5); before
    /// the user is set up (the first seconds after start), and for the default tenant, the service user.
    pub fn tenant_client(&self, tenant_id: &str) -> Client {
        let db = crate::tenancy::tenant_db_name(tenant_id);
        let user = self.tenant_users.read().unwrap_or_else(|p| p.into_inner()).get(&db).cloned();
        match user {
            Some(password) => self.root.clone().with_user(tenant_user(&db)).with_password(password).with_database(db),
            None => self.root.clone().with_database(db),
        }
    }

    /// Creates or updates the client database's own user with a new password, granted that
    /// database only (and reading the shared threat intelligence). On a cluster, on every node.
    pub async fn ensure_tenant_user(&self, db: &str) -> Result<(), String> {
        if db == crate::tenancy::DEFAULT_DB {
            return Ok(());
        }
        let password = hex::encode(rand::random::<[u8; 32]>());
        for sql in tenant_user_sql(db, &password, provigil_common::ddl::cluster()) {
            self.root.query(&sql).execute().await.map_err(|e| format!("{}: {e}", sql.split(" IDENTIFIED").next().unwrap_or(&sql)))?;
        }
        self.tenant_users.write().unwrap_or_else(|p| p.into_inner()).insert(db.to_string(), password);
        Ok(())
    }

    /// The last `n` batches stored of a daemon's stream, (first, last) sequence.
    pub async fn stream_marks(&self, source: &str, n: usize) -> Vec<(u64, u64)> {
        if !self.is_connected() {
            return Vec::new();
        }
        self.client
            .query(&format!("SELECT first_seq, last_seq FROM siem_stream_marks WHERE source = ? ORDER BY last_seq DESC LIMIT {n}"))
            .bind(source)
            .fetch_all::<(u64, u64)>()
            .await
            .unwrap_or_else(|e| {
                warn!("stream marks of {source} not read (a replay may store lines twice): {e}");
                Vec::new()
            })
    }

    pub async fn add_stream_mark(&self, source: &str, first: u64, last: u64) {
        if !self.is_connected() {
            return;
        }
        let r = self.client.query("INSERT INTO siem_stream_marks (source, first_seq, last_seq) VALUES (?, ?, ?)").bind(source).bind(first).bind(last).execute().await;
        if let Err(e) = r {
            warn!("stream mark of {source} not stored (a replay may store lines twice): {e}");
        }
    }

    /// Stores a document (a new version replaces the row with the same id).
    pub async fn put_doc(
        &self,
        tenant_id: &str,
        t: DocTable,
        id: &str,
        doc: &str,
    ) -> Result<(), String> {
        let version = chrono::Utc::now().timestamp_micros().max(0) as u64;
        self.tenant_client(tenant_id)
            .query(&format!(
                "INSERT INTO {} (id, doc, version) VALUES (?, ?, ?)",
                t.name()
            ))
            .bind(id)
            .bind(doc)
            .bind(version)
            .execute()
            .await
            .map_err(|e| e.to_string())
    }

    /// Many documents in one insert.
    pub async fn put_docs(&self, tenant_id: &str, t: DocTable, docs: &[(String, String)]) -> Result<(), String> {
        #[derive(clickhouse::Row, serde::Serialize)]
        struct DocRow<'a> {
            id: &'a str,
            doc: &'a str,
            version: u64,
        }
        let version = chrono::Utc::now().timestamp_micros().max(0) as u64;
        let mut ins = self.tenant_client(tenant_id).insert(t.name()).map_err(|e| e.to_string())?;
        for (id, doc) in docs {
            ins.write(&DocRow { id, doc, version }).await.map_err(|e| e.to_string())?;
        }
        ins.end().await.map_err(|e| e.to_string())
    }

    /// The latest version of every document, newest first.
    pub async fn docs(
        &self,
        tenant_id: &str,
        t: DocTable,
        limit: u32,
    ) -> Result<Vec<String>, String> {
        self.tenant_client(tenant_id)
            .query(&format!(
                "SELECT doc FROM {} FINAL ORDER BY version DESC LIMIT {limit}",
                t.name()
            ))
            .fetch_all::<String>()
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn doc(
        &self,
        tenant_id: &str,
        t: DocTable,
        id: &str,
    ) -> Result<Option<String>, String> {
        let rows = self
            .tenant_client(tenant_id)
            .query(&format!(
                "SELECT doc FROM {} FINAL WHERE id = ? LIMIT 1",
                t.name()
            ))
            .bind(id)
            .fetch_all::<String>()
            .await
            .map_err(|e| e.to_string())?;
        Ok(rows.into_iter().next())
    }

    pub async fn delete_doc(&self, tenant_id: &str, t: DocTable, id: &str) -> Result<(), String> {
        self.tenant_client(tenant_id)
            .query(&format!(
                "ALTER TABLE {} DELETE WHERE id = ? SETTINGS mutations_sync = 1",
                t.name()
            ))
            .bind(id)
            .execute()
            .await
            .map_err(|e| e.to_string())
    }

    /// Creates the tenant's database and its data tables (cloned from
    /// `ndr`), like the NDR tenant provisioning.
    pub async fn provision_tenant_db(&self, tenant_id: &str) -> Result<String, String> {
        if !self.is_connected() {
            return Err("ClickHouse is not available".into());
        }
        let db = crate::tenancy::tenant_db_name(tenant_id);
        if db == crate::tenancy::DEFAULT_DB {
            return Ok(db);
        }
        run_ddl(&self.root, &format!("CREATE DATABASE IF NOT EXISTS `{db}`")).await
            .map_err(|e| format!("CREATE DATABASE {db}: {e}"))?;
        // without its own user the client's queries keep running as the service user
        if let Err(e) = self.ensure_tenant_user(&db).await {
            error!("Client database {db}: own ClickHouse user not set up, its queries run as the service user: {e}");
        }
        for t in crate::tenancy::TENANT_TABLES {
            let r = run_ddl(&self.root, &format!(
                    "CREATE TABLE IF NOT EXISTS `{db}`.`{t}` AS `{}`.`{t}`",
                    crate::tenancy::DEFAULT_DB
                )).await;
            if let Err(e) = r {
                // siem_events / siem_alerts / xdr_incidents always exist (created
                // at startup); the NDR tables only when init.sql was loaded.
                if matches!(*t, "siem_events" | "siem_alerts" | "xdr_incidents") {
                    return Err(format!("CREATE TABLE {db}.{t}: {e}"));
                }
                warn!("Skipping {}.{}: {}", db, t, e);
            }
        }
        let tc = self.tenant_client(tenant_id);
        for sql in SOAR_DDL
            .iter()
            .chain(ANALYST_DDL.iter())
            .chain(crate::xdr_engine::DDL.iter())
            .chain(ADDED_COLUMNS.iter())
        {
            if let Err(e) = run_ddl(&tc, &sql).await {
                warn!("SOAR table not created in {db}: {e}");
            }
        }
        tracing::debug!(
            "Provisioned tenant database '{}' ({} tables)",
            db,
            crate::tenancy::TENANT_TABLES.len()
        );
        Ok(db)
    }

    /// Client without a default database (fully qualified table names).
    /// The main database (CLICKHOUSE_DB): `tenant_agent_keys`, `deploy_tokens`, the tables the
    /// gateway reads too.
    pub fn main(&self) -> &Client {
        &self.client
    }

    pub fn root(&self) -> &Client {
        &self.root
    }

    pub fn is_connected(&self) -> bool {
        self.is_available.load(Ordering::SeqCst)
    }

    pub async fn insert_event(&self, event: &RawEvent) {
        self.insert_events(std::slice::from_ref(event)).await;
    }

    /// One INSERT per tenant for the whole batch (ClickHouse makes a part per insert).
    /// The tenants whose rows could not be written (empty when ClickHouse is not in use).
    pub async fn insert_events(&self, events: &[RawEvent]) -> Vec<String> {
        let mut failed = Vec::new();
        if !self.is_connected() {
            return failed;
        }
        let mut by_tenant: std::collections::BTreeMap<&str, Vec<ClickHouseEventRow>> =
            std::collections::BTreeMap::new();
        for event in events {
            let source_str = serde_json::to_string(&event.source)
                .unwrap_or_default()
                .trim_matches('"')
                .to_string();
            let row = ClickHouseEventRow {
                id: event.id.to_string(),
                timestamp: event.timestamp.timestamp_millis() as u64,
                agent_id: event.agent_id.clone(),
                source: source_str,
                location: event.location.clone(),
                message: event.message.clone(),
                raw_metadata: serde_json::to_string(&event.metadata).unwrap_or_default(),
                community_id: host_community_id(&event.message),
            };
            let tenant = event
                .metadata
                .get("tenant_id")
                .map(|s| s.as_str())
                .unwrap_or(crate::tenancy::DEFAULT_TENANT);
            by_tenant.entry(tenant).or_default().push(row);
        }
        for (tenant, rows) in by_tenant {
            let client = self.tenant_client(tenant);
            let mut insert = match client.insert("siem_events") {
                Ok(ins) => ins,
                Err(e) => {
                    warn!("ClickHouse insert handle error: {}", e);
                    failed.push(tenant.to_string());
                    continue;
                }
            };
            let mut ok = true;
            for row in &rows {
                if let Err(e) = insert.write(row).await {
                    warn!("Failed to stream event to ClickHouse: {}", e);
                    ok = false;
                    break;
                }
            }
            if ok {
                if let Err(e) = insert.end().await {
                    warn!("Failed to commit event to ClickHouse: {}", e);
                    ok = false;
                }
            }
            if !ok {
                failed.push(tenant.to_string());
            }
        }
        failed
    }

    /// false when ClickHouse is in use and the row could not be written.
    pub async fn insert_alert(&self, alert: &Alert) -> bool {
        self.insert_alerts(std::slice::from_ref(alert))
            .await
            .is_empty()
    }

    /// One INSERT per tenant for the whole batch. The tenants whose rows
    /// could not be written (empty when ClickHouse is not in use).
    pub async fn insert_alerts(&self, alerts: &[Alert]) -> Vec<String> {
        let mut failed = Vec::new();
        if !self.is_connected() {
            return failed;
        }
        let mut by_tenant: std::collections::BTreeMap<String, Vec<ClickHouseAlertRow>> =
            std::collections::BTreeMap::new();
        for alert in alerts {
            let tenant = alert
                .data
                .get("tenant_id")
                .and_then(|v| v.as_str())
                .unwrap_or(crate::tenancy::DEFAULT_TENANT)
                .to_string();
            by_tenant
                .entry(tenant)
                .or_default()
                .push(Self::alert_row(alert));
        }
        for (tenant, rows) in by_tenant {
            let client = self.tenant_client(&tenant);
            let mut insert = match client.insert("siem_alerts") {
                Ok(ins) => ins,
                Err(e) => {
                    warn!("ClickHouse insert handle error: {}", e);
                    failed.push(tenant);
                    continue;
                }
            };
            let mut ok = true;
            for row in &rows {
                if let Err(e) = insert.write(row).await {
                    warn!("Failed to stream alert to ClickHouse: {}", e);
                    ok = false;
                    break;
                }
            }
            if ok {
                if let Err(e) = insert.end().await {
                    warn!("Failed to commit alert to ClickHouse: {}", e);
                    ok = false;
                }
            }
            if !ok {
                failed.push(tenant);
            }
        }
        failed
    }

    fn alert_row(alert: &Alert) -> ClickHouseAlertRow {
        ClickHouseAlertRow {
            id: alert.id.to_string(),
            timestamp: alert.timestamp.timestamp_millis() as u64,
            agent_id: alert.agent.id.clone(),
            agent_name: alert.agent.name.clone(),
            agent_ip: alert.agent.ip.clone(),
            rule_id: alert.rule.id,
            rule_level: alert.rule.level,
            rule_description: alert.rule.description.clone(),
            mitre_id: alert
                .rule
                .mitre
                .as_ref()
                .map(|m| m.id.clone())
                .unwrap_or_default(),
            mitre_tactic: alert
                .rule
                .mitre
                .as_ref()
                .map(|m| m.tactic.clone())
                .unwrap_or_default(),
            mitre_technique: alert
                .rule
                .mitre
                .as_ref()
                .map(|m| m.technique.clone())
                .unwrap_or_default(),
            full_log: alert.full_log.clone(),
            src_ip: alert.decoded.src_ip.clone().unwrap_or_default(),
            dst_ip: alert.decoded.dst_ip.clone().unwrap_or_default(),
            user: alert.decoded.user.clone().unwrap_or_default(),
            location: alert.location.clone(),
            alert_json: serde_json::to_string(alert).unwrap_or_default(),
        }
    }

    /// A tenant's alerts since `since_ms` (newest first, at most `limit`): the
    /// history the dashboard, MITRE, compliance, FIM and report pages read.
    pub async fn alerts_since(
        &self,
        tenant_id: &str,
        since_ms: u64,
        limit: usize,
    ) -> Option<Vec<Alert>> {
        if !self.is_connected() {
            return None;
        }
        match self
            .tenant_client(tenant_id)
            .query("SELECT ?fields FROM siem_alerts WHERE timestamp >= ? ORDER BY timestamp DESC LIMIT ?")
            .bind(since_ms)
            .bind(limit as u64)
            .fetch_all::<ClickHouseAlertRow>()
            .await
        {
            Ok(rows) => Some(rows.iter().map(|r| r.to_alert()).collect()),
            Err(e) => {
                warn!("Failed to query alerts from ClickHouse: {}", e);
                None
            }
        }
    }

    /// A tenant's alerts since `since_ms` whose stored alert contains `needle` (ClickHouse
    /// filters them, so only those rows are sent), newest first, at most `limit`.
    pub async fn alerts_since_containing(
        &self,
        tenant_id: &str,
        since_ms: u64,
        limit: usize,
        needle: &str,
    ) -> Option<Vec<Alert>> {
        if !self.is_connected() {
            return None;
        }
        self.tenant_client(tenant_id)
            .query("SELECT ?fields FROM siem_alerts WHERE timestamp >= ? AND position(alert_json, ?) > 0 ORDER BY timestamp DESC LIMIT ?")
            .bind(since_ms)
            .bind(needle)
            .bind(limit as u64)
            .fetch_all::<ClickHouseAlertRow>()
            .await
            .map_err(|e| warn!("Failed to query alerts from ClickHouse: {}", e))
            .ok()
            .map(|rows| rows.iter().map(|r| r.to_alert()).collect())
    }

    /// A tenant's file and registry changes since `since_ms`: how many per kind (added, modified, deleted).
    pub async fn fim_counts(&self, tenant_id: &str, since_ms: u64) -> Option<Vec<(String, u64)>> {
        if !self.is_connected() {
            return None;
        }
        self.tenant_client(tenant_id)
            .query("SELECT JSONExtractString(alert_json, 'data', 'syscheck', 'event') AS v, count() AS n FROM siem_alerts WHERE timestamp >= ? AND position(alert_json, '\"syscheck\"') > 0 GROUP BY v")
            .bind(since_ms)
            .fetch_all()
            .await
            .map_err(|e| warn!("Failed to count file changes in ClickHouse: {}", e))
            .ok()
    }

    /// Counts of a tenant's window, computed by ClickHouse (no rows are sent).
    pub async fn window_counts(
        &self,
        tenant_id: &str,
        since_ms: u64,
        hour_ago_ms: u64,
    ) -> Option<WindowCounts> {
        if !self.is_connected() {
            return None;
        }
        #[derive(clickhouse::Row, serde::Deserialize)]
        struct Ev {
            events: u64,
            events_1h: u64,
        }
        #[derive(clickhouse::Row, serde::Deserialize)]
        struct Level {
            level: u8,
            n: u64,
            n_1h: u64,
        }
        let c = self.tenant_client(tenant_id);
        let ev = c
            .query("SELECT count() AS events, countIf(timestamp >= ?) AS events_1h FROM siem_events WHERE timestamp >= ?")
            .bind(hour_ago_ms)
            .bind(since_ms)
            .fetch_one::<Ev>();
        let al = c
            .query("SELECT rule_level AS level, count() AS n, countIf(timestamp >= ?) AS n_1h FROM siem_alerts WHERE timestamp >= ? GROUP BY rule_level")
            .bind(hour_ago_ms)
            .bind(since_ms)
            .fetch_all::<Level>();
        match tokio::join!(ev, al) {
            (Ok(e), Ok(levels)) => {
                let mut w = WindowCounts {
                    events: e.events,
                    events_1h: e.events_1h,
                    ..Default::default()
                };
                for l in levels {
                    w.levels[l.level.min(16) as usize] += l.n;
                    w.alerts_1h += l.n_1h;
                }
                Some(w)
            }
            (Err(e), _) | (_, Err(e)) => {
                warn!("Failed to count events/alerts in ClickHouse: {}", e);
                None
            }
        }
    }

    /// Alerts per (rule id, description) since `since_ms`, most frequent first.
    pub async fn top_rules(
        &self,
        tenant_id: &str,
        since_ms: u64,
        limit: usize,
    ) -> Option<Vec<(u32, String, u64)>> {
        if !self.is_connected() {
            return None;
        }
        #[derive(clickhouse::Row, serde::Deserialize)]
        struct R {
            rule_id: u32,
            rule_description: String,
            n: u64,
        }
        self.tenant_client(tenant_id)
            .query("SELECT rule_id, rule_description, count() AS n FROM siem_alerts WHERE timestamp >= ? GROUP BY rule_id, rule_description ORDER BY n DESC LIMIT ?")
            .bind(since_ms)
            .bind(limit as u64)
            .fetch_all::<R>()
            .await
            .map_err(|e| warn!("Failed to group alerts by rule in ClickHouse: {}", e))
            .ok()
            .map(|rows| rows.into_iter().map(|r| (r.rule_id, r.rule_description, r.n)).collect())
    }

    /// Alerts per non-empty value of `field` since `since_ms`, most frequent first.
    pub async fn top_values(
        &self,
        tenant_id: &str,
        since_ms: u64,
        field: AlertField,
        limit: usize,
    ) -> Option<Vec<(String, u64)>> {
        if !self.is_connected() {
            return None;
        }
        #[derive(clickhouse::Row, serde::Deserialize)]
        struct R {
            v: String,
            n: u64,
        }
        let c = field.column();
        self.tenant_client(tenant_id)
            .query(&format!("SELECT {c} AS v, count() AS n FROM siem_alerts WHERE timestamp >= ? AND {c} != '' GROUP BY v ORDER BY n DESC LIMIT ?"))
            .bind(since_ms)
            .bind(limit as u64)
            .fetch_all::<R>()
            .await
            .map_err(|e| warn!("Failed to group alerts by {c} in ClickHouse: {}", e))
            .ok()
            .map(|rows| rows.into_iter().map(|r| (r.v, r.n)).collect())
    }

    /// Alerts per MITRE technique id since `since_ms`: (id, alerts, highest level).
    pub async fn mitre_counts(
        &self,
        tenant_id: &str,
        since_ms: u64,
    ) -> Option<Vec<(String, u64, u8)>> {
        if !self.is_connected() {
            return None;
        }
        #[derive(clickhouse::Row, serde::Deserialize)]
        struct R {
            mitre_id: String,
            n: u64,
            max_level: u8,
        }
        self.tenant_client(tenant_id)
            .query("SELECT mitre_id, count() AS n, max(rule_level) AS max_level FROM siem_alerts WHERE timestamp >= ? AND mitre_id != '' GROUP BY mitre_id")
            .bind(since_ms)
            .fetch_all::<R>()
            .await
            .map_err(|e| warn!("Failed to group alerts by MITRE technique in ClickHouse: {}", e))
            .ok()
            .map(|rows| rows.into_iter().map(|r| (r.mitre_id, r.n, r.max_level)).collect())
    }

    /// Events since `since_ms` per protocol (most frequent first), and how many came from network sensors.
    pub async fn event_breakdown(
        &self,
        tenant_id: &str,
        since_ms: u64,
    ) -> Option<(Vec<(String, u64)>, u64)> {
        if !self.is_connected() {
            return None;
        }
        #[derive(clickhouse::Row, serde::Deserialize)]
        struct R {
            proto: String,
            n: u64,
            network: u64,
        }
        let q = format!("SELECT {PROTOCOL_SQL} AS proto, count() AS n, countIf({NETWORK_SQL}) AS network FROM siem_events WHERE timestamp >= ? GROUP BY proto ORDER BY n DESC");
        self.tenant_client(tenant_id)
            .query(&q)
            .bind(since_ms)
            .fetch_all::<R>()
            .await
            .map_err(|e| warn!("Failed to group events by protocol in ClickHouse: {}", e))
            .ok()
            .map(|rows| {
                let network = rows.iter().map(|r| r.network).sum();
                (rows.into_iter().map(|r| (r.proto, r.n)).collect(), network)
            })
    }

    /// The tenant's network figures of the last `hours` (and of the last hour).
    pub async fn ndr_counts(&self, tenant_id: &str, hours: u32) -> Option<NdrCounts> {
        if !self.is_connected() {
            return None;
        }
        self.tenant_client(tenant_id)
            .query(&format!(
                "SELECT events, events_1h, agent_z, agent_s, alerts_1h, critical, high, medium, low FROM \
                 (SELECT count() AS events, countIf(timestamp > now() - INTERVAL 1 HOUR) AS events_1h, countIf(source = 'agent-z') AS agent_z, countIf(source = 'agent-s') AS agent_s \
                  FROM ndr_events WHERE timestamp > now() - toIntervalHour(?)) AS e CROSS JOIN \
                 (SELECT countIf(timestamp > now() - INTERVAL 1 HOUR) AS alerts_1h, {NDR_SEVERITIES} \
                  FROM ndr_hits FINAL WHERE timestamp > now() - toIntervalHour(?)) AS h"
            ))
            .bind(hours)
            .bind(hours)
            .fetch_one()
            .await
            .map_err(|e| warn!("Failed to count network events in ClickHouse: {}", e))
            .ok()
    }

    /// The tenant's network alerts per source or destination IP of the last `hours`, most frequent first.
    pub async fn ndr_top_values(&self, tenant_id: &str, hours: u32, field: AlertField, limit: usize) -> Option<Vec<(String, u64)>> {
        let c = field.column();
        self.ndr_pairs(tenant_id, &format!("SELECT {c} AS v, count() AS n FROM ndr_hits FINAL WHERE timestamp > now() - toIntervalHour(?) AND {c} != '' GROUP BY v ORDER BY n DESC LIMIT {limit}"), hours).await
    }

    /// The tenant's network events per protocol of the last `hours`, most frequent first.
    pub async fn ndr_protocols(&self, tenant_id: &str, hours: u32) -> Option<Vec<(String, u64)>> {
        self.ndr_pairs(tenant_id, "SELECT upper(toString(event_type)) AS v, count() AS n FROM ndr_events WHERE source = 'agent-z' AND timestamp > now() - toIntervalHour(?) AND event_type != '' GROUP BY v ORDER BY n DESC", hours).await
    }

    async fn ndr_pairs(&self, tenant_id: &str, sql: &str, hours: u32) -> Option<Vec<(String, u64)>> {
        if !self.is_connected() {
            return None;
        }
        self.tenant_client(tenant_id)
            .query(sql)
            .bind(hours)
            .fetch_all()
            .await
            .map_err(|e| warn!("Failed to group network events in ClickHouse: {}", e))
            .ok()
    }

    /// [`Self::alert_buckets`] of the tenant's network alerts.
    pub async fn ndr_alert_buckets(&self, tenant_id: &str, now_ms: u64, bucket_ms: u64, buckets: usize) -> Option<Vec<[u64; 4]>> {
        let sql = format!(
            "SELECT intDiv(? - toUInt64(toUnixTimestamp(timestamp)) * 1000, ?) AS ago, {NDR_SEVERITIES} \
             FROM ndr_hits FINAL WHERE timestamp > toDateTime(intDiv(?, 1000)) AND timestamp <= toDateTime(intDiv(?, 1000)) GROUP BY ago"
        );
        self.buckets(&sql, tenant_id, now_ms, bucket_ms, buckets).await
    }

    /// Alerts in `buckets` time slices of `bucket_ms` ending at `now_ms`, oldest first:
    /// [critical 12+, high 8-11, medium 4-7, low 0-3] per slice.
    pub async fn alert_buckets(&self, tenant_id: &str, now_ms: u64, bucket_ms: u64, buckets: usize) -> Option<Vec<[u64; 4]>> {
        let sql = "SELECT intDiv(? - timestamp, ?) AS ago, countIf(rule_level >= 12) AS critical, countIf(rule_level BETWEEN 8 AND 11) AS high, \
                 countIf(rule_level BETWEEN 4 AND 7) AS medium, countIf(rule_level <= 3) AS low \
                 FROM siem_alerts WHERE timestamp > ? AND timestamp <= ? GROUP BY ago";
        self.buckets(sql, tenant_id, now_ms, bucket_ms, buckets).await
    }

    async fn buckets(&self, sql: &str, tenant_id: &str, now_ms: u64, bucket_ms: u64, buckets: usize) -> Option<Vec<[u64; 4]>> {
        if !self.is_connected() {
            return None;
        }
        #[derive(clickhouse::Row, serde::Deserialize)]
        struct R {
            ago: u64,
            critical: u64,
            high: u64,
            medium: u64,
            low: u64,
        }
        let since = now_ms.saturating_sub(bucket_ms * buckets as u64);
        let rows = self
            .tenant_client(tenant_id)
            .query(sql)
            .bind(now_ms)
            .bind(bucket_ms.max(1))
            .bind(since)
            .bind(now_ms)
            .fetch_all::<R>()
            .await
            .map_err(|e| warn!("Failed to bucket alerts in ClickHouse: {}", e))
            .ok()?;
        let mut out = vec![[0u64; 4]; buckets];
        for r in rows {
            if let Some(slot) = (r.ago as usize)
                .checked_add(1)
                .and_then(|a| buckets.checked_sub(a))
            {
                out[slot] = [r.critical, r.high, r.medium, r.low];
            }
        }
        Some(out)
    }

    /// The last 60 minutes' events per minute, oldest first: from log sources (SIEM), from agents (EDR).
    pub async fn ingest_per_minute(&self, tenant_id: &str, now_ms: u64) -> Option<[Vec<u64>; 2]> {
        if !self.is_connected() {
            return None;
        }
        let since = now_ms.saturating_sub(60 * 60_000);
        let rows = self
            .tenant_client(tenant_id)
            // agents have a number as id, log sources ingest-..., fwd-... and the like
            .query("SELECT intDiv(? - timestamp, 60000) AS ago, toUInt8(match(agent_id, '^[0-9]+$')) AS edr, count() AS n FROM siem_events WHERE timestamp > ? AND timestamp <= ? GROUP BY ago, edr")
            .bind(now_ms)
            .bind(since)
            .bind(now_ms)
            .fetch_all::<(u64, u8, u64)>()
            .await
            .map_err(|e| warn!("Failed to count the last hour's events in ClickHouse: {}", e))
            .ok()?;
        Some(per_minute(&rows))
    }

    /// Events in `buckets` time slices of `bucket_ms` ending at `now_ms`, oldest first.
    pub async fn event_buckets(
        &self,
        tenant_id: &str,
        now_ms: u64,
        bucket_ms: u64,
        buckets: usize,
    ) -> Option<Vec<u64>> {
        if !self.is_connected() {
            return None;
        }
        #[derive(clickhouse::Row, serde::Deserialize)]
        struct R {
            ago: u64,
            n: u64,
        }
        let since = now_ms.saturating_sub(bucket_ms * buckets as u64);
        let rows = self
            .tenant_client(tenant_id)
            .query("SELECT intDiv(? - timestamp, ?) AS ago, count() AS n FROM siem_events WHERE timestamp > ? AND timestamp <= ? GROUP BY ago")
            .bind(now_ms)
            .bind(bucket_ms.max(1))
            .bind(since)
            .bind(now_ms)
            .fetch_all::<R>()
            .await
            .map_err(|e| warn!("Failed to bucket events in ClickHouse: {}", e))
            .ok()?;
        let mut out = vec![0u64; buckets];
        for r in rows {
            if let Some(slot) = (r.ago as usize)
                .checked_add(1)
                .and_then(|a| buckets.checked_sub(a))
            {
                out[slot] = r.n;
            }
        }
        Some(out)
    }

    /// The newest alerts since `since_ms` (newest first, at most `limit`); with `ip`, only
    /// those whose source or destination is that IP.
    pub async fn recent_alerts(
        &self,
        tenant_id: &str,
        since_ms: u64,
        limit: usize,
        ip: Option<&str>,
    ) -> Option<Vec<Alert>> {
        if !self.is_connected() {
            return None;
        }
        let ip = ip.unwrap_or("");
        self.tenant_client(tenant_id)
            .query("SELECT ?fields FROM siem_alerts WHERE timestamp >= ? AND (? = '' OR src_ip = ? OR dst_ip = ?) ORDER BY timestamp DESC LIMIT ?")
            .bind(since_ms)
            .bind(ip)
            .bind(ip)
            .bind(ip)
            .bind(limit as u64)
            .fetch_all::<ClickHouseAlertRow>()
            .await
            .map_err(|e| warn!("Failed to query alerts from ClickHouse: {}", e))
            .ok()
            .map(|rows| rows.iter().map(|r| r.to_alert()).collect())
    }

    /// Per compliance tag of the ProVigil rules (`pci_dss`, `hipaa`, ...): the alerts since
    /// `since_ms` that carry it and how many distinct requirements they name.
    pub async fn compliance_tag_counts(
        &self,
        tenant_id: &str,
        since_ms: u64,
        tags: &[&'static str],
    ) -> Option<Vec<(&'static str, u64, u64)>> {
        if !self.is_connected() {
            return None;
        }
        let mut out = Vec::new();
        for &tag in tags {
            #[derive(clickhouse::Row, serde::Deserialize)]
            struct R {
                alerts: u64,
                requirements: u64,
            }
            let r = self
                .tenant_client(tenant_id)
                .query(
                    "SELECT count() AS alerts, uniqExactArray(JSONExtract(alert_json, 'data', 'wazuh_rule', ?, 'Array(String)')) AS requirements \
                     FROM siem_alerts WHERE timestamp >= ? AND JSONHas(alert_json, 'data', 'wazuh_rule', ?)",
                )
                .bind(tag)
                .bind(since_ms)
                .bind(tag)
                .fetch_one::<R>()
                .await
                .map_err(|e| warn!("Failed to count {tag} alerts in ClickHouse: {}", e))
                .ok()?;
            out.push((tag, r.alerts, r.requirements));
        }
        Some(out)
    }

    /// One event of the tenant by id.
    pub async fn event_by_id(&self, tenant_id: &str, id: &str) -> Option<siem_core::RawEvent> {
        if !self.is_connected() {
            return None;
        }
        self.tenant_client(tenant_id)
            .query("SELECT ?fields FROM siem_events WHERE id = ? LIMIT 1")
            .bind(id)
            .fetch_all::<ClickHouseEventRow>()
            .await
            .ok()?
            .first()
            .map(|r| r.to_raw_event())
    }

    /// One alert of the tenant by id.
    pub async fn alert_by_id(&self, tenant_id: &str, id: &str) -> Option<Alert> {
        self.tenant_client(tenant_id)
            .query("SELECT ?fields FROM siem_alerts WHERE id = ? LIMIT 1")
            .bind(id)
            .fetch_all::<ClickHouseAlertRow>()
            .await
            .ok()?
            .first()
            .map(|r| r.to_alert())
    }

    /// A tenant's events since `since_ms` (newest first, at most `limit`).
    pub async fn events_since(
        &self,
        tenant_id: &str,
        since_ms: u64,
        limit: usize,
    ) -> Option<Vec<siem_core::RawEvent>> {
        if !self.is_connected() {
            return None;
        }
        self.tenant_client(tenant_id)
            .query("SELECT ?fields FROM siem_events WHERE timestamp >= ? ORDER BY timestamp DESC LIMIT ?")
            .bind(since_ms)
            .bind(limit as u64)
            .fetch_all::<ClickHouseEventRow>()
            .await
            .map_err(|e| warn!("Failed to query events from ClickHouse: {}", e))
            .ok()
            .map(|rows| rows.iter().map(|r| r.to_raw_event()).collect())
    }

    /// Totals of a tenant: (events, alerts, critical 12-15, high 8-11, medium 4-7, low 0-3).
    pub async fn tenant_totals(&self, tenant_id: &str) -> Option<(u64, u64, u64, u64, u64, u64)> {
        if !self.is_connected() {
            return None;
        }
        #[derive(clickhouse::Row, serde::Deserialize)]
        struct Totals {
            events: u64,
            alerts: u64,
            critical: u64,
            high: u64,
            medium: u64,
            low: u64,
        }
        // a scalar subquery is Nullable: RowBinary would carry a null-flag byte
        let q = "SELECT toUInt64(ifNull((SELECT count() FROM siem_events), 0)) AS events, count() AS alerts, \
                 countIf(rule_level >= 12) AS critical, countIf(rule_level BETWEEN 8 AND 11) AS high, \
                 countIf(rule_level BETWEEN 4 AND 7) AS medium, countIf(rule_level <= 3) AS low FROM siem_alerts";
        match self
            .tenant_client(tenant_id)
            .query(q)
            .fetch_one::<Totals>()
            .await
        {
            Ok(t) => Some((t.events, t.alerts, t.critical, t.high, t.medium, t.low)),
            Err(e) => {
                warn!("Failed to query totals from ClickHouse: {}", e);
                None
            }
        }
    }

    /// The newest alerts of these levels, of every stored one; `q`: a text in the log, the rule,
    /// its MITRE technique, the agent or an IP ("" = all).
    pub async fn fetch_alerts(
        &self,
        tenant_id: &str,
        limit: usize,
        levels: std::ops::RangeInclusive<u8>,
        q: &str,
    ) -> Option<Vec<ClickHouseAlertRow>> {
        if !self.is_connected() {
            return None;
        }

        const TEXT: [&str; 11] = [
            "full_log", "rule_description", "toString(rule_id)", "mitre_id", "mitre_tactic", "mitre_technique", "agent_name", "agent_ip", "src_ip", "dst_ip", "user",
        ];
        let search = if q.is_empty() { String::new() } else { format!(" AND ({})", TEXT.map(|c| format!("positionCaseInsensitiveUTF8({c}, ?) > 0")).join(" OR ")) };
        let query = format!(
            "SELECT ?fields FROM siem_alerts WHERE rule_level BETWEEN {} AND {}{search} ORDER BY timestamp DESC LIMIT {limit}",
            levels.start(), levels.end()
        );
        let mut query = self.tenant_client(tenant_id).query(&query);
        if !q.is_empty() {
            for _ in TEXT {
                query = query.bind(q);
            }
        }

        match query.fetch_all::<ClickHouseAlertRow>().await {
            Ok(rows) => Some(rows),
            Err(e) => {
                warn!("Failed to query alerts from ClickHouse: {}", e);
                None
            }
        }
    }

    /// How often a rule fired for one program (`image`, as the alert has it; "" = any) on one agent
    /// in the last 7 days, and on how many days.
    pub async fn alert_repeats(&self, tenant_id: &str, rule_id: u32, agent_id: &str, image: &str) -> Option<(u64, u64)> {
        if !self.is_connected() {
            return None;
        }
        let since = chrono::Utc::now().timestamp_millis().max(0) as u64 - 7 * 86_400_000;
        self.tenant_client(tenant_id)
            .query("SELECT count(), uniqExact(intDiv(timestamp, 86400000)) FROM siem_alerts WHERE timestamp >= ? AND rule_id = ? AND agent_id = ? AND (? = '' OR JSONExtractString(alert_json, 'data', 'win', 'eventdata', 'image') = ?)")
            .bind(since).bind(rule_id).bind(agent_id).bind(image).bind(image)
            .fetch_one::<(u64, u64)>()
            .await
            .map_err(|e| warn!("Failed to count earlier alerts: {e}"))
            .ok()
    }

    /// One alert; `at`, its time (ms), keeps the search to one day's data (ids have no index).
    pub async fn fetch_alert(&self, tenant_id: &str, id: &str, at: u64) -> Option<ClickHouseAlertRow> {
        if !self.is_connected() {
            return None;
        }
        self.tenant_client(tenant_id)
            .query("SELECT ?fields FROM siem_alerts WHERE id = ? AND timestamp BETWEEN ? AND ? LIMIT 1")
            .bind(id).bind(at.saturating_sub(1000)).bind(at.saturating_add(1000))
            .fetch_optional::<ClickHouseAlertRow>()
            .await
            .unwrap_or_else(|e| {
                warn!("Failed to read alert {id} from ClickHouse: {e}");
                None
            })
    }

    pub async fn fetch_events(
        &self,
        tenant_id: &str,
        limit: usize,
        source: &str,
        q: &str,
        restore: Option<(&str, &str)>,
    ) -> Option<Vec<ClickHouseEventRow>> {
        if !self.is_connected() {
            return None;
        }
        // source: the console's filter names ("windowsevent", "fim", "registry"...) against the
        // stored source ("windows_event", "fim"...); q: an agent ID, a host name or any text;
        // restore: (db, id) of a restore from the archive (restore.rs), read instead of the live events
        let (client, table) = match restore {
            Some((db, id)) => (self.root().clone(), format!("`{db}`.`{}`", crate::restore::events_table(id))),
            None => (self.tenant_client(tenant_id), "siem_events".to_string()),
        };
        let query = format!(
            "SELECT * FROM {table} WHERE (? = '' OR positionCaseInsensitive(replaceAll(source, '_', ''), ?) > 0 \
             OR (? = 'registry' AND source = 'fim' AND positionCaseInsensitive(message, 'registry') > 0)) \
             AND (? = '' OR agent_id = ? OR positionCaseInsensitive(message, ?) > 0 OR positionCaseInsensitive(raw_metadata, ?) > 0 OR positionCaseInsensitive(location, ?) > 0) \
             ORDER BY timestamp DESC LIMIT {}",
            limit.min(1000)
        );

        match client
            .query(&query)
            .bind(source).bind(source).bind(source)
            .bind(q).bind(q).bind(q).bind(q).bind(q)
            .fetch_all::<ClickHouseEventRow>()
            .await
        {
            Ok(rows) => Some(rows),
            Err(e) => {
                warn!("Failed to query events from ClickHouse: {}", e);
                None
            }
        }
    }

    pub async fn insert_incident(&self, tenant_id: &str, inc: &ClickHouseIncidentRow) {
        if !self.is_connected() {
            return;
        }
        let mut insert = match self.tenant_client(tenant_id).insert("xdr_incidents") {
            Ok(ins) => ins,
            Err(e) => {
                warn!("ClickHouse insert handle error for xdr_incidents: {}", e);
                return;
            }
        };
        if let Err(e) = insert.write(inc).await {
            warn!("Failed to stream incident to ClickHouse: {}", e);
            return;
        }
        let _ = insert.end().await;
    }

    /// `raw_metadata` of the agent's latest syscollector event in its tenant database.
    pub async fn fetch_latest_inventory(&self, tenant_id: &str, agent_id: &str) -> Option<String> {
        if !self.is_connected()
            || !agent_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        {
            return None;
        }
        #[derive(clickhouse::Row, Deserialize)]
        struct Row {
            raw_metadata: String,
        }
        let q = format!(
            "SELECT raw_metadata FROM siem_events WHERE agent_id = '{agent_id}' AND source = 'syscollector' AND position(raw_metadata, 'inventory_json') > 0 ORDER BY timestamp DESC LIMIT 1"
        );
        self.tenant_client(tenant_id)
            .query(&q)
            .fetch_optional::<Row>()
            .await
            .ok()
            .flatten()
            .map(|r| r.raw_metadata)
    }

    pub async fn fetch_incidents(
        &self,
        tenant_id: &str,
        limit: usize,
    ) -> Option<Vec<ClickHouseIncidentRow>> {
        if !self.is_connected() {
            return None;
        }
        let query = format!(
            "SELECT * FROM xdr_incidents ORDER BY timestamp DESC LIMIT {}",
            limit
        );
        match self
            .tenant_client(tenant_id)
            .query(&query)
            .fetch_all::<ClickHouseIncidentRow>()
            .await
        {
            Ok(rows) => Some(rows),
            Err(e) => {
                warn!("Failed to query incidents from ClickHouse: {}", e);
                None
            }
        }
    }

    pub async fn insert_or_update_agent(&self, tenant_id: &str, agent: &Agent) {
        if self.is_connected() {
            self.insert_agents(tenant_id, std::slice::from_ref(agent)).await;
        }
    }

    /// One INSERT of these agents' rows, strictly into the tenant's database.
    async fn insert_agents(&self, tenant_id: &str, agents: &[Agent]) {
        let values: Vec<String> = agents
            .iter()
            .map(|agent| {
                let status_str = match agent.status {
                    AgentStatus::Active => "Active",
                    AgentStatus::Disconnected => "Disconnected",
                    AgentStatus::Pending => "Pending",
                };
                format!(
                    "('{}', '{}', '{}', '{}', '{}', '{}', fromUnixTimestamp64Milli({}), '{}')",
                    crate::archive::sql_str(&agent.id),
                    crate::archive::sql_str(&agent.name),
                    crate::archive::sql_str(&agent.ip),
                    crate::archive::sql_str(&agent.os),
                    crate::archive::sql_str(&agent.version),
                    status_str,
                    agent.last_keepalive.timestamp_millis(),
                    crate::archive::sql_str(&agent.os_type),
                )
            })
            .collect();
        let sql = format!("INSERT INTO siem_agents (id, name, ip, os, version, status, last_keepalive, os_type) VALUES {}", values.join(", "));
        if let Err(e) = self.tenant_client(tenant_id).query(&sql).execute().await {
            warn!("{} siem_agents row(s) of tenant '{tenant_id}' not stored: {e}", agents.len());
        }
    }

    /// The agent's `siem_agents` row, written in the background: at most every 60 s, or right
    /// away when its status, name, IP or version changed. Never waits for ClickHouse.
    pub fn save_agent_row(&self, tenant_id: &str, agent: &Agent) {
        if !self.is_connected() {
            return;
        }
        let start_writer = {
            let mut rows = self.agent_rows.lock().unwrap();
            rows.offer(tenant_id, agent, Instant::now());
            !std::mem::replace(&mut rows.writer_started, true)
        };
        if start_writer {
            let db = self.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(AGENT_ROW_FLUSH).await;
                    db.flush_agent_rows().await;
                }
            });
        }
    }

    /// Writes the queued rows: one INSERT per tenant and chunk.
    pub(crate) async fn flush_agent_rows(&self) {
        let queued = std::mem::take(&mut self.agent_rows.lock().unwrap().queued);
        let mut by_tenant: BTreeMap<String, Vec<Agent>> = BTreeMap::new();
        for (tenant, agent) in queued.into_values() {
            by_tenant.entry(tenant).or_default().push(agent);
        }
        for (tenant, agents) in by_tenant {
            for chunk in agents.chunks(AGENT_ROW_CHUNK) {
                self.insert_agents(&tenant, chunk).await;
            }
        }
    }

    pub async fn fetch_agents(&self, tenant_id: &str) -> Option<Vec<ClickHouseAgentRow>> {
        if !self.is_connected() {
            return None;
        }
        let client = self.tenant_client(tenant_id);
        let query = "SELECT id, name, ip, os, version, status, toUnixTimestamp64Milli(last_keepalive) AS last_keepalive, os_type FROM siem_agents FINAL ORDER BY id";
        match client.query(query).fetch_all::<ClickHouseAgentRow>().await {
            Ok(rows) => Some(rows),
            Err(e) => {
                warn!("Failed to query agents for tenant '{}': {}", tenant_id, e);
                None
            }
        }
    }

    pub async fn delete_agent(&self, tenant_id: &str, agent_id: &str) {
        if !self.is_connected() {
            return;
        }
        // a row still queued must not bring the agent back
        {
            let mut rows = self.agent_rows.lock().unwrap();
            rows.queued.remove(agent_id);
            rows.last.remove(agent_id);
        }
        let c = self.tenant_client(tenant_id);
        // the agent's state: its fleet row, vulnerabilities, tamper protection state (its
        // SCA rows: posture_store::forget); alerts, events, cases and live response results
        // stay as the tenant's history until their retention ends
        for (sql, id) in [
            (
                "ALTER TABLE siem_agents DELETE WHERE id = ?",
                agent_id.to_string(),
            ),
            (
                "DELETE FROM siem_vulnerability_state WHERE agent_id = ?",
                agent_id.to_string(),
            ),
            (
                "DELETE FROM siem_tamper WHERE id = ?",
                format!("agent:{agent_id}"),
            ),
        ] {
            if let Err(e) = c.query(sql).bind(id).execute().await {
                tracing::warn!("removed agent {agent_id}: {sql}: {e}");
            }
        }
    }

    pub async fn save_tenant_agent_key(&self, tenant_id: &str, key: &str) {
        if !self.is_connected() {
            return;
        }
        let row = ClickHouseAgentKeyRow {
            tenant_id: tenant_id.to_string(),
            agent_key: key.to_string(),
            created_at: chrono::Utc::now().timestamp_millis() as u64,
        };
        if let Ok(mut insert) = self.client.insert("tenant_agent_keys") {
            if insert.write(&row).await.is_ok() {
                let _ = insert.end().await;
            }
        }
    }

    /// Registry rows in one insert (removals.rs); Err when ClickHouse did not take them.
    pub async fn upsert_agent_registry_rows(&self, rows: &[AgentRegistryRow]) -> Result<(), String> {
        if !self.is_connected() || rows.is_empty() {
            return Ok(());
        }
        let mut insert = self.client.insert("agent_registry").map_err(|e| e.to_string())?;
        for r in rows {
            insert.write(r).await.map_err(|e| e.to_string())?;
        }
        insert.end().await.map_err(|e| e.to_string())
    }

    /// One statement of the tenant's database with a list bound (`has(?, column)`).
    pub async fn execute_with_list(&self, tenant_id: &str, sql: &str, list: &[String]) -> Result<(), String> {
        if !self.is_connected() || list.is_empty() {
            return Ok(());
        }
        self.tenant_client(tenant_id).query(sql).bind(list).execute().await.map_err(|e| e.to_string())
    }

    /// Writes (or replaces) an agent's registry row.
    pub async fn upsert_agent_registry(&self, row: &AgentRegistryRow) {
        if !self.is_connected() {
            return;
        }
        match self.client.insert("agent_registry") {
            Ok(mut insert) => {
                if let Err(e) = insert.write(row).await {
                    warn!("agent_registry write for {} failed: {}", row.agent_id, e);
                    return;
                }
                if let Err(e) = insert.end().await {
                    warn!("agent_registry commit for {} failed: {}", row.agent_id, e);
                }
            }
            Err(e) => warn!("agent_registry insert handle: {}", e),
        }
    }

    /// Every registry row (latest version of each agent, deleted ones included).
    pub async fn fetch_agent_registry(&self) -> Option<Vec<AgentRegistryRow>> {
        if !self.is_connected() {
            return None;
        }
        match self
            .client
            .query("SELECT ?fields FROM agent_registry FINAL")
            .fetch_all::<AgentRegistryRow>()
            .await
        {
            Ok(rows) => Some(rows),
            Err(e) => {
                warn!("Failed to load agent_registry: {}", e);
                None
            }
        }
    }

    pub async fn fetch_tenant_agent_keys(&self) -> Option<Vec<ClickHouseAgentKeyRow>> {
        if !self.is_connected() {
            return None;
        }
        match self
            .client
            .query("SELECT * FROM tenant_agent_keys FINAL")
            .fetch_all::<ClickHouseAgentKeyRow>()
            .await
        {
            Ok(rows) => Some(rows),
            Err(_) => None,
        }
    }
}

#[derive(Debug, Clone, clickhouse::Row, Serialize, Deserialize)]
pub struct ClickHouseAgentRow {
    pub id: String,
    pub name: String,
    pub ip: String,
    pub os: String,
    pub version: String,
    pub status: String,
    pub last_keepalive: i64,
    pub os_type: String,
}

/// `agent_registry` row (one per enrolled agent, across all tenants).
#[derive(Debug, Clone, clickhouse::Row, Serialize, Deserialize)]
pub struct AgentRegistryRow {
    pub agent_id: String,
    pub name: String,
    pub tenant_id: String,
    pub groups: String,
    pub os_type: String,
    pub deleted: u8,
    pub enrolled_at: u64,
    pub updated_at: u64,
    /// 1 = deactivated: the agent is told to stop and its data is refused.
    pub disabled: u8,
}

#[derive(Debug, Clone, clickhouse::Row, Serialize, Deserialize)]
pub struct ClickHouseAgentKeyRow {
    pub tenant_id: String,
    pub agent_key: String,
    pub created_at: u64,
}

#[derive(Debug, Clone, clickhouse::Row, Serialize, Deserialize)]
pub struct ClickHouseIncidentRow {
    pub incident_id: String,
    pub timestamp: u64,
    pub title: String,
    pub severity: String,
    pub host_ip: String,
    pub agent_id: String,
    pub agent_name: String,
    pub attacker_ip: String,
    pub ndr_threat_id: String,
    pub siem_alert_id: String,
    pub ndr_signature: String,
    pub siem_rule_description: String,
    pub status: String,
    /// connection, remote-party or decisive (empty for incidents made before evidence links)
    #[serde(default)]
    pub link: String,
    #[serde(default)]
    pub confidence: u8,
    /// the program that made the flagged connection
    #[serde(default)]
    pub process: String,
    /// JSON: the network detection, the program and user, the backing host alerts
    #[serde(default)]
    pub evidence: String,
}

#[cfg(test)]
mod tests {
    /// A client's user reaches its own database and the shared threat intelligence only (E5).
    #[test]
    fn a_client_user_is_granted_its_database_only() {
        let v = super::tenant_user_sql("ndr_acme", "p4ss", None);
        assert_eq!(v[0], "CREATE USER IF NOT EXISTS `pv_ndr_acme` IDENTIFIED WITH sha256_password BY 'p4ss' DEFAULT DATABASE `ndr_acme`");
        assert_eq!(v[1], "ALTER USER `pv_ndr_acme` IDENTIFIED WITH sha256_password BY 'p4ss' DEFAULT DATABASE `ndr_acme`");
        assert_eq!(v[2], format!("GRANT {} ON `ndr_acme`.* TO `pv_ndr_acme`", super::TENANT_GRANTS));
        assert_eq!(v[3], "GRANT SELECT ON `ndr`.`threat_intel` TO `pv_ndr_acme`");
        assert_eq!(v.len(), 4);
        // nothing that reaches past the database: users, files, URLs, other servers, the whole server
        for p in ["ACCESS", "USER", "FILE", "URL", "REMOTE", "S3", "SYSTEM", "SOURCES", "ALL", "DATABASE"] {
            assert!(!super::TENANT_GRANTS.split(", ").any(|g| g.split(' ').any(|w| w == p)), "{p}");
        }
        let c = super::tenant_user_sql("ndr_acme", "p4ss", Some("ndr_cluster"));
        assert!(c[0].starts_with("CREATE USER IF NOT EXISTS `pv_ndr_acme` ON CLUSTER `ndr_cluster` IDENTIFIED"));
        assert!(c[2].starts_with("GRANT ON CLUSTER `ndr_cluster` SELECT"));
    }

    #[test]
    fn sql_statements_skip_comment_semicolons() {
        let s = super::sql_statements(
            "-- a; b\nCREATE x (a String, -- c; d\n b String DEFAULT 'x;y');\nINSERT 1;",
        );
        assert_eq!(
            s,
            vec!["CREATE x (a String, \n b String DEFAULT 'x;y')", "INSERT 1"]
        );
    }

    /// Against a ClickHouse with provigil-storage.xml (PV_WARM_CH=http://127.0.0.1:18123):
    /// `cargo test --bin siem-api db::tests::warm_tier_end_to_end -- --ignored`
    #[tokio::test]
    #[ignore]
    async fn warm_tier_end_to_end() {
        let Ok(url) = std::env::var("PV_WARM_CH") else { return };
        let root = clickhouse::Client::default().with_url(url);
        for q in [
            "DROP DATABASE IF EXISTS ndr_pvwarm",
            "CREATE DATABASE ndr_pvwarm",
            "CREATE TABLE ndr_pvwarm.siem_events (id String, timestamp UInt64) ENGINE = MergeTree PARTITION BY toDate(toDateTime(intDiv(timestamp, 1000), 'UTC')) ORDER BY timestamp TTL toDateTime(intDiv(timestamp, 1000)) + toIntervalDay(7) SETTINGS ttl_only_drop_parts = 1",
            "INSERT INTO ndr_pvwarm.siem_events SELECT toString(number), (toUnixTimestamp(now()) - number * 3600) * 1000 FROM numbers(120)",
        ] {
            root.query(q).execute().await.unwrap();
        }
        std::env::set_var("SIEM_EVENTS_RETENTION_DAYS", "1");
        std::env::set_var("SIEM_WARM_DAYS", "3");
        assert!(crate::retention::tiered(&root).await);
        let create = || async { root.query("SELECT create_table_query FROM system.tables WHERE database = 'ndr_pvwarm' AND name = 'siem_events'").fetch_one::<String>().await.unwrap() };
        super::apply_retention(&root).await;
        let c = create().await;
        assert!(c.contains("toIntervalDay(1) TO VOLUME 'warm', toDateTime(intDiv(timestamp, 1000)) + toIntervalDay(4)") && c.contains("storage_policy = 'provigil_tiered'"), "{c}");
        assert!(super::retention_sql("ndr_pvwarm", "siem_events", 4, Some(1), &c).is_empty(), "a second run changes nothing");
        root.query("SYSTEM START MOVES").execute().await.unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        let warm: u64 = root.query("SELECT count() FROM system.parts WHERE database = 'ndr_pvwarm' AND active AND disk_name = 'warm'").fetch_one().await.unwrap();
        assert!(warm > 0, "older days moved to the warm disk");
        let n: u64 = root.query("SELECT count() FROM ndr_pvwarm.siem_events").fetch_one().await.unwrap();
        assert_eq!(n, 96, "4 days searchable (hot + warm), older dropped");
        root.query("DROP DATABASE ndr_pvwarm").execute().await.unwrap();
    }

    #[test]
    fn retention_only_when_it_changes() {
        let none = "CREATE TABLE ndr.siem_events (`id` String, `timestamp` UInt64) ENGINE = MergeTree ORDER BY (timestamp, agent_id) SETTINGS index_granularity = 8192";
        let ninety = "CREATE TABLE ndr.siem_events (`id` String, `timestamp` UInt64) ENGINE = MergeTree ORDER BY (timestamp, agent_id) TTL toDateTime(intDiv(timestamp, 1000)) + toIntervalDay(90) SETTINGS index_granularity = 8192";
        // as ClickHouse 24.8 prints a table with the warm move
        let tiered = "CREATE TABLE ndr.siem_events (`id` String, `timestamp` UInt64) ENGINE = MergeTree ORDER BY timestamp TTL toDateTime(intDiv(timestamp, 1000)) + toIntervalDay(7) TO VOLUME 'warm', toDateTime(intDiv(timestamp, 1000)) + toIntervalDay(90) SETTINGS ttl_only_drop_parts = 1, index_granularity = 8192, storage_policy = 'provigil_tiered'";
        let r = |days, m, c| super::retention_sql("ndr", "siem_events", days, m, c);
        assert_eq!(r(90, None, none), vec!["ALTER TABLE `ndr`.`siem_events` MODIFY TTL toDateTime(intDiv(timestamp, 1000)) + toIntervalDay(90)"]);
        assert!(r(90, None, ninety).is_empty(), "already set");
        assert!(r(30, None, ninety)[0].contains("toIntervalDay(30)"));
        assert_eq!(r(0, None, ninety), vec!["ALTER TABLE `ndr`.`siem_events` REMOVE TTL"]);
        assert!(r(0, None, none).is_empty(), "kept for ever already");
        // the warm move: the policy first, then the TTL
        assert_eq!(
            r(90, Some(7), ninety),
            vec![
                "ALTER TABLE `ndr`.`siem_events` MODIFY SETTING storage_policy = 'provigil_tiered'".to_string(),
                "ALTER TABLE `ndr`.`siem_events` MODIFY TTL toDateTime(intDiv(timestamp, 1000)) + toIntervalDay(7) TO VOLUME 'warm', toDateTime(intDiv(timestamp, 1000)) + toIntervalDay(90)".to_string(),
            ]
        );
        assert!(r(90, Some(7), tiered).is_empty(), "already tiered");
        // warm switched off: the move goes, the policy stays
        assert_eq!(r(90, None, tiered), vec!["ALTER TABLE `ndr`.`siem_events` MODIFY TTL toDateTime(intDiv(timestamp, 1000)) + toIntervalDay(90)"]);
        // the same hot days without the move are not "already set"
        assert_eq!(r(7, None, tiered).len(), 1);
    }
}

#[cfg(test)]
mod community_id_tests {
    use super::host_community_id;

    #[test]
    fn a_sysmon_network_event_gets_the_flow_id_others_none() {
        let net = r#"{"win":{"system":{"providerName":"Microsoft-Windows-Sysmon","eventID":"3"},"eventdata":{"protocol":"tcp","sourceIp":"128.232.110.120","sourcePort":"34855","destinationIp":"66.35.250.204","destinationPort":"80","image":"C:\\x.exe"}}}"#;
        assert_eq!(host_community_id(net), "1:LQU9qZlK+B5F3KDmev6m5PMibrg=");
        let process = net.replace("\"eventID\":\"3\"", "\"eventID\":\"1\"");
        assert_eq!(host_community_id(&process), "");
        assert_eq!(host_community_id("plain syslog line"), "");
    }
}

#[cfg(test)]
mod agent_row_tests {
    use super::*;

    fn agent(id: &str) -> Agent {
        Agent { id: id.into(), name: "pc".into(), ip: "10.0.0.1".into(), os: "w".into(), version: "1".into(), status: AgentStatus::Active, last_keepalive: chrono::Utc::now(), os_type: "windows".into() }
    }

    /// Whether the row was queued; takes it off the queue.
    fn taken(rows: &mut AgentRows) -> bool {
        !std::mem::take(&mut rows.queued).is_empty()
    }

    #[test]
    fn at_most_every_60_s_or_on_a_change() {
        let mut rows = AgentRows::default();
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut a = agent("1");
        rows.offer("t", &a, t0);
        assert!(taken(&mut rows), "the first keepalive writes");
        rows.offer("t", &a, at(10));
        rows.offer("t", &a, at(59));
        assert!(!taken(&mut rows), "nothing within 60 s");
        rows.offer("t", &a, at(60));
        assert!(taken(&mut rows), "60 s later");
        a.last_keepalive += chrono::Duration::seconds(1);
        rows.offer("t", &a, at(61));
        assert!(!taken(&mut rows), "a newer keepalive alone is no change");

        type Change = fn(&mut Agent);
        let changes: [Change; 4] = [|a| a.status = AgentStatus::Disconnected, |a| a.name = "other".into(), |a| a.ip = "10.0.0.2".into(), |a| a.version = "2".into()];
        for (i, change) in changes.iter().enumerate() {
            change(&mut a);
            rows.offer("t", &a, at(62 + i as u64));
            assert!(taken(&mut rows), "change {i} writes at once");
        }
    }

    #[test]
    fn the_newest_row_of_an_agent_goes_out_once() {
        let mut rows = AgentRows::default();
        let t0 = Instant::now();
        let mut a = agent("1");
        rows.offer("t", &a, t0);
        a.status = AgentStatus::Disconnected;
        rows.offer("t", &a, t0);
        assert_eq!(rows.queued.len(), 1);
        assert_eq!(rows.queued["1"].1.status, AgentStatus::Disconnected);
    }
}

