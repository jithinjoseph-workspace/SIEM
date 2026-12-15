//! When each outside source (the SigmaHQ rules, each threat feed) was last fetched, what came and
//! what went wrong. One `ndr.settings` value per source, so siem-api (which fetches), the NDR engine
//! and the console read the same, also after a restart.

use clickhouse::Client;
use serde::{Deserialize, Serialize};

const PREFIX: &str = "sync:";
/// Not more often than this after a failure.
const RETRY_SECS: i64 = 3600;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SyncStatus {
    pub source: String,
    /// Unix seconds; 0 = never.
    pub last_try: i64,
    pub last_ok: i64,
    /// Seconds between two fetches.
    pub every: i64,
    /// Entries in the last good answer, and how many of them were new or changed here.
    pub items: u64,
    pub added: u64,
    pub updated: u64,
    /// Why the last fetch failed; empty when it worked.
    pub error: String,
    /// The source needs an API key nobody entered: switched off, not broken.
    pub needs_key: bool,
}

impl SyncStatus {
    pub fn due(&self, now: i64) -> bool {
        now - self.last_ok >= self.every && now - self.last_try >= RETRY_SECS.min(self.every)
    }
}

/// Every recorded source, by name.
pub async fn all(ch: &Client) -> Result<Vec<SyncStatus>, clickhouse::error::Error> {
    let rows = ch.query("SELECT value FROM ndr.settings FINAL WHERE startsWith(key, ?) ORDER BY key").bind(PREFIX).fetch_all::<String>().await?;
    Ok(rows.iter().filter_map(|v| serde_json::from_str(v).ok()).collect())
}

pub async fn record(ch: &Client, s: &SyncStatus) {
    let value = serde_json::to_string(s).unwrap_or_default();
    if let Err(e) = ch.query("INSERT INTO ndr.settings (key, value) VALUES (?, ?)").bind(format!("{PREFIX}{}", s.source)).bind(value).execute().await {
        tracing::warn!("sync status of {} not saved: {e}", s.source);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn due_after_the_interval_and_a_failure_waits_an_hour() {
        let now = 1_800_000_000;
        let s = |last_ok, last_try, every| SyncStatus { last_ok, last_try, every, ..Default::default() };
        assert!(s(0, 0, 86_400).due(now), "never fetched");
        assert!(!s(now - 3600, now - 3600, 86_400).due(now));
        assert!(s(now - 86_400, now - 86_400, 86_400).due(now));
        assert!(!s(now - 90_000, now - 600, 86_400).due(now), "failed 10 minutes ago");
        assert!(s(now - 90_000, now - 3600, 86_400).due(now), "failed an hour ago");
    }
}
