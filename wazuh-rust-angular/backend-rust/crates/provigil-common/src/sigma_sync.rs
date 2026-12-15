// Sigma community rules: SigmaHQ on GitHub -> ndr.sigma_rules, shared by the SIEM and the NDR engine.
// siem-api runs it daily (siem-api/src/sigma.rs); "Sync now" in either console page runs it at once.
// License: Apache-2.0

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::time::Duration;

use anyhow::{anyhow, bail, Context};
use clickhouse::Client;
use tracing::{info, warn};

use crate::detection::parse_rule_content;
use crate::sync_status::{self, SyncStatus};

/// The whole repository in one download. Its file-listing API gives at most 1,000 files per folder and
/// 60 calls an hour, which silently lost half of the rules.
const SIGMAHQ_ZIP: &str = "https://codeload.github.com/SigmaHQ/sigma/zip/refs/heads/master";
/// The folders we take, with every folder below them.
const FOLDERS: [&str; 4] = ["rules/network/", "rules/linux/", "rules/windows/", "rules/cloud/azure/"];
/// A rule file is a few KB; nothing larger is read.
const MAX_RULE_BYTES: u64 = 256 * 1024;

pub const STATUS: &str = "sigma";
pub const EVERY_SECS: i64 = 24 * 3600;

/// Rules permanently blocked from import regardless of DB state.
pub const GLOBAL_RULE_BLOCKLIST: &[&str] = &[
    "1fc0809e-06bf-4de3-ad52-25e5263b7623", // Publicly Accessible RDP Service (noisy)
];

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Synced {
    /// Usable rules in SigmaHQ's folders.
    pub found: usize,
    pub added: usize,
    pub updated: usize,
}

struct Rule {
    id: String,
    name: String,
    content: String,
}

struct Stored {
    content: String,
    enabled: u8,
    created_at: u32,
    community: bool,
}

/// Fetches SigmaHQ's rules now: new ones are added (switched on), changed ones replaced; a rule an
/// admin switched off stays off. The outcome is recorded for the console either way.
pub async fn sync_now(ch: &Client) -> anyhow::Result<Synced> {
    let now = chrono::Utc::now().timestamp();
    let before = sync_status::all(ch).await.unwrap_or_default().into_iter().find(|s| s.source == STATUS).unwrap_or_default();
    let result = fetch_and_save(ch).await;
    let status = match &result {
        Ok(s) => SyncStatus { last_ok: now, items: s.found as u64, added: s.added as u64, updated: s.updated as u64, error: String::new(), ..before },
        Err(e) => SyncStatus { error: format!("{e:#}"), ..before },
    };
    sync_status::record(ch, &SyncStatus { source: STATUS.into(), last_try: now, every: EVERY_SECS, ..status }).await;
    result
}

async fn fetch_and_save(ch: &Client) -> anyhow::Result<Synced> {
    let repaired = normalize_community_rule_scope(ch).await?;
    if repaired > 0 {
        info!("sigma_sync: {repaired} community rules moved to every client's scope");
    }
    let http = reqwest::Client::builder().user_agent("ProVigil (SigmaHQ community rules sync)").timeout(Duration::from_secs(300)).build()?;
    let resp = http.get(SIGMAHQ_ZIP).send().await.context("SigmaHQ not reached")?;
    if !resp.status().is_success() {
        bail!("SigmaHQ answered HTTP {}", resp.status().as_u16());
    }
    let zip = resp.bytes().await.context("SigmaHQ download broken off")?;
    let rules = tokio::task::spawn_blocking(move || read_rules(&zip)).await??;

    // a failed lookup stops the sync: treating every rule as new would switch rules an admin turned off back on
    let stored = stored_rules(ch).await?;
    let now = chrono::Utc::now().timestamp() as u32;
    let mut rows = Vec::new();
    let mut s = Synced { found: rules.len(), ..Default::default() };
    for r in rules {
        match change(&r, stored.get(&r.id)) {
            Change::None => {}
            Change::Add => {
                s.added += 1;
                rows.push(Row::community(r, 1, now, now));
            }
            Change::Update { enabled, created_at } => {
                s.updated += 1;
                rows.push(Row::community(r, enabled, created_at, now));
            }
        }
    }
    // one INSERT per 500 rules: one part each, not one per rule
    for chunk in rows.chunks(500) {
        insert(ch, chunk).await.context("rules not stored")?;
    }
    s.updated += repaired;
    Ok(s)
}

enum Change {
    None,
    Add,
    Update { enabled: u8, created_at: u32 },
}

fn change(r: &Rule, stored: Option<&Stored>) -> Change {
    match stored {
        None => Change::Add,
        // a client's own rule with the same id is never overwritten
        Some(s) if !s.community || s.content == r.content => Change::None,
        Some(s) => Change::Update { enabled: s.enabled, created_at: s.created_at },
    }
}

/// The rules of the wanted folders, each id once. A wanted folder without any rule is an error: SigmaHQ
/// moved it, and a sync that quietly brings less must not count as a good one.
fn read_rules(zip: &[u8]) -> anyhow::Result<Vec<Rule>> {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(zip)).context("SigmaHQ's answer is not a ZIP file")?;
    let mut out = Vec::new();
    let mut ids = HashSet::new();
    let mut per_folder = [0usize; FOLDERS.len()];
    let mut unusable = 0;
    for i in 0..archive.len() {
        let file = archive.by_index(i)?;
        // "sigma-master/rules/windows/...": the first folder is the branch's
        let Some(path) = file.name().ok().and_then(|n| n.split_once('/').map(|(_, p)| p.to_string())) else { continue };
        let Some(folder) = FOLDERS.iter().position(|f| path.starts_with(f)) else { continue };
        if !path.ends_with(".yml") || file.size() > MAX_RULE_BYTES {
            continue;
        }
        let mut content = String::new();
        if file.take(MAX_RULE_BYTES).read_to_string(&mut content).is_err() {
            unusable += 1;
            continue;
        }
        match parse_rule_content(&content) {
            Ok(r) if r.id.is_empty() => unusable += 1,
            Ok(r) => {
                per_folder[folder] += 1;
                if !GLOBAL_RULE_BLOCKLIST.contains(&r.id.as_str()) && ids.insert(r.id.clone()) {
                    out.push(Rule { id: r.id, name: r.title, content });
                }
            }
            Err(e) => {
                unusable += 1;
                tracing::debug!("sigma_sync: {path} not usable: {e}");
            }
        }
    }
    if let Some(i) = per_folder.iter().position(|n| *n == 0) {
        return Err(anyhow!("no rules in SigmaHQ's folder {}", FOLDERS[i]));
    }
    if unusable > 0 {
        warn!("sigma_sync: {unusable} SigmaHQ rule files cannot be used by this engine");
    }
    Ok(out)
}

// ── ClickHouse ───────────────────────────────────────────────────────────────

#[derive(serde::Serialize, clickhouse::Row)]
struct Row {
    id: String,
    name: String,
    content: String,
    tenant_id: String,
    source: String,
    enabled: u8,
    created_at: u32,
    updated_at: u32,
}

impl Row {
    fn community(r: Rule, enabled: u8, created_at: u32, updated_at: u32) -> Self {
        Row { id: r.id, name: r.name, content: r.content, tenant_id: "*".into(), source: "community".into(), enabled, created_at, updated_at }
    }
}

async fn stored_rules(ch: &Client) -> anyhow::Result<HashMap<String, Stored>> {
    let rows = ch
        .query("SELECT id, content, enabled, toUInt32(created_at), source FROM ndr.sigma_rules FINAL")
        .fetch_all::<(String, String, u8, u32, String)>()
        .await?;
    Ok(rows.into_iter().map(|(id, content, enabled, created_at, source)| (id, Stored { content, enabled, created_at, community: source == "community" })).collect())
}

async fn insert(ch: &Client, rows: &[Row]) -> Result<(), clickhouse::error::Error> {
    let mut ins = ch.insert("ndr.sigma_rules")?;
    for r in rows {
        ins.write(r).await?;
    }
    ins.end().await
}

pub(crate) async fn normalize_community_rule_scope(ch: &Client) -> anyhow::Result<usize> {
    let n: u64 = ch.query("SELECT count() FROM ndr.sigma_rules FINAL WHERE source = 'community' AND tenant_id != '*'").fetch_one().await?;
    if n > 0 {
        ch.query(
            "INSERT INTO ndr.sigma_rules (id, name, content, tenant_id, source, enabled, created_at, updated_at) \
             SELECT id, name, content, '*', 'community', enabled, created_at, now() FROM ndr.sigma_rules FINAL WHERE source = 'community' AND tenant_id != '*'",
        )
        .execute()
        .await?;
    }
    Ok(n as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn rule(id: &str) -> String {
        format!("title: T {id}\nid: {id}\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\nlevel: high\n")
    }

    fn archive(files: &[(&str, String)]) -> Vec<u8> {
        let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (name, text) in files {
            z.start_file(format!("sigma-master/{name}"), zip::write::SimpleFileOptions::default()).unwrap();
            z.write_all(text.as_bytes()).unwrap();
        }
        z.finish().unwrap().into_inner()
    }

    #[test]
    fn every_folder_level_is_read_and_a_missing_folder_is_an_error() {
        let mut files = vec![
            ("rules/windows/builtin/security/account_management/a.yml", rule("a")),
            ("rules/windows/process_creation/b.yml", rule("b")),
            ("rules/windows/process_creation/b2.yml", rule("b")),
            ("rules/linux/auditd/execve/c.yml", rule("c")),
            ("rules/network/zeek/d.yml", rule("d")),
            ("rules/network/zeek/blocked.yml", rule(GLOBAL_RULE_BLOCKLIST[0])),
            ("rules/windows/broken.yml", "title: [".into()),
            ("rules/macos/x.yml", rule("x")),
            ("rules-emerging-threats/y.yml", rule("y")),
        ];
        assert!(read_rules(&archive(&files)).err().unwrap().to_string().contains("rules/cloud/azure/"));
        files.push(("rules/cloud/azure/signin_logs/e.yml", rule("e")));
        let mut ids: Vec<String> = read_rules(&archive(&files)).unwrap().into_iter().map(|r| r.id).collect();
        ids.sort();
        assert_eq!(ids, ["a", "b", "c", "d", "e"]);
        assert!(read_rules(b"404: Not Found").is_err());
    }

    #[test]
    fn a_changed_rule_keeps_its_switch_and_a_clients_own_rule_is_left_alone() {
        let r = Rule { id: "a".into(), name: "A".into(), content: "new".into() };
        let s = |content: &str, community| Stored { content: content.into(), enabled: 0, created_at: 7, community };
        assert!(matches!(change(&r, None), Change::Add));
        assert!(matches!(change(&r, Some(&s("new", true))), Change::None));
        assert!(matches!(change(&r, Some(&s("old", true))), Change::Update { enabled: 0, created_at: 7 }));
        assert!(matches!(change(&r, Some(&s("old", false))), Change::None));
    }

    /// The real SigmaHQ download and the real feeds into a throwaway ClickHouse with an empty `ndr`
    /// database. Run: CLICKHOUSE_URL=... cargo test live_sync -- --ignored --nocapture
    #[tokio::test]
    #[ignore]
    async fn live_sync_stores_the_whole_rule_set_and_the_feeds() {
        let ch = crate::clickhouse::ClickHouseConfig::from_env().build_client();
        for q in [
            "CREATE TABLE IF NOT EXISTS ndr.settings (key String, value String, updated_at DateTime DEFAULT now()) ENGINE = ReplacingMergeTree(updated_at) ORDER BY key",
            "CREATE TABLE IF NOT EXISTS ndr.sigma_rules (id String, name String, content String, enabled UInt8 DEFAULT 1, tenant_id String DEFAULT 'default', source String DEFAULT 'custom', created_at DateTime DEFAULT now(), updated_at DateTime DEFAULT now()) ENGINE = ReplacingMergeTree(updated_at) ORDER BY id",
            crate::threat_intel::collector::TABLE_DDL,
        ] {
            ch.query(q).execute().await.unwrap();
        }
        let first = sync_now(&ch).await.unwrap();
        let again = sync_now(&ch).await.unwrap();
        println!("sigma: {} rules, {} added, then {} added and {} updated", first.found, first.added, again.added, again.updated);
        assert!(first.found > 2_000 && again.added + again.updated == 0);
        crate::threat_intel::collector::collect_due(&ch).await.unwrap();
        for s in crate::sync_status::all(&ch).await.unwrap() {
            println!("{}: {} items, {} added, needs key: {}, error: {:?}", s.source, s.items, s.added, s.needs_key, s.error);
        }
    }
}
