//! Which logs each computer actually sends, for Red Swarm: a round the rules catch is only
//! Defended when the computer sends the log the attack shows up in (a Windows event channel, a
//! Linux program's lines). Read from the stored events of the last 7 days once a day, and from the
//! new ones every 10 minutes.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use crate::AppState;

const REFRESH: Duration = Duration::from_secs(10 * 60);
/// Reading the 7 days takes minutes of a small server, so only this often.
const FULL_READS: Duration = Duration::from_secs(24 * 3600);

/// agent id -> the log sources it sent lately; None until the first read worked.
static SEEN: RwLock<Option<HashMap<String, HashSet<String>>>> = RwLock::new(None);

/// Whether the computer sent the log lately; None while not known (no read yet).
pub fn sent(agent_id: &str, source: &str) -> Option<bool> {
    let seen = SEEN.read().unwrap();
    Some(seen.as_ref()?.get(agent_id).is_some_and(|s| s.contains(source)))
}

/// The program of a syslog line (`Nov 18 10:00:01 host sshd[1]:`, or with an ISO time).
/// No `?` in it: the ClickHouse client reads `?` as a query argument (`{0,1}` instead).
const PROGRAM: &str = "regexpExtract(message, '^[A-Za-z0-9:.+-]+( +[0-9]+ [0-9:]+){0,1} [^ ]+ ([A-Za-z0-9_./-]+)[^A-Za-z0-9_./ -]', 2)";

/// The log sources each computer of `db` sent since `since` (ms).
fn sources_query(db: &str, since: u64) -> String {
    format!(
        "SELECT DISTINCT agent_id, if(location = 'EventChannel', JSONExtractString(message, 'win', 'system', 'channel'), {PROGRAM}) AS src \
         FROM `{db}`.siem_events WHERE timestamp > {since} AND src != ''"
    )
}

/// Every tenant's events table (`ndr`, `ndr_<tenant>`), from ClickHouse itself: at start the
/// agents' tenants are not loaded yet, and a read of the default tenant alone found no computer.
const TENANT_DBS: &str = "SELECT database FROM system.tables WHERE name = 'siem_events' AND (database = 'ndr' OR startsWith(database, 'ndr_'))";

/// What was sent since `since` (ms).
async fn read(state: &AppState, since: u64) -> Option<HashMap<String, HashSet<String>>> {
    let dbs: Vec<String> = match state.db.root().query(TENANT_DBS).fetch_all().await {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!("Red Swarm: tenant databases not listed: {e}");
            return None;
        }
    };
    let mut seen: HashMap<String, HashSet<String>> = HashMap::new();
    for db in dbs {
        match state.db.root().query(&sources_query(&db, since)).fetch_all::<(String, String)>().await {
            Ok(rows) => rows.into_iter().for_each(|(a, s)| {
                seen.entry(a).or_default().insert(s);
            }),
            // a tenant without events yet has no table: nothing sent
            Err(e) if e.to_string().contains("UNKNOWN_TABLE") || e.to_string().contains("UNKNOWN_DATABASE") => {}
            Err(e) => {
                tracing::warn!("Red Swarm: log sources of {db} not read: {e}");
                return None;
            }
        }
    }
    Some(seen)
}

/// Adds what `new` saw to what is known.
fn merge(seen: &mut HashMap<String, HashSet<String>>, new: HashMap<String, HashSet<String>>) {
    for (agent, sources) in new {
        seen.entry(agent).or_default().extend(sources);
    }
}

/// Reads the log sources now and every 10 minutes, and gives Red Swarm the check.
pub fn spawn(state: AppState) {
    if !state.db.is_connected() {
        return;
    }
    state.redswarm.set_source_check(Arc::new(sent));
    tokio::spawn(async move {
        let mut full: Option<std::time::Instant> = None;
        let mut last = chrono::Utc::now();
        loop {
            let now = chrono::Utc::now();
            let all = full.is_none_or(|t| t.elapsed() >= FULL_READS);
            // an hour again: events of an agent that was behind come late
            let since = if all { now - chrono::Duration::days(7) } else { last - chrono::Duration::hours(1) };
            // a failed read keeps the last good one, and the next one reads from there
            if let Some(s) = read(&state, since.timestamp_millis() as u64).await {
                tracing::info!("Red Swarm: log sources of {} computer(s) read", s.len());
                last = now;
                if all {
                    full = Some(std::time::Instant::now());
                    *SEEN.write().unwrap() = Some(s);
                } else {
                    merge(SEEN.write().unwrap().get_or_insert_default(), s);
                }
            }
            tokio::time::sleep(REFRESH).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_query_has_no_stray_argument_marks() {
        // a `?` made every read fail with "unbound query argument"
        assert!(!sources_query("ndr_acm", 1).contains('?'));
    }

    #[test]
    fn new_sources_are_added_to_the_known_ones() {
        let m = |a: &str, s: &[&str]| HashMap::from([(a.to_string(), s.iter().map(|x| x.to_string()).collect::<HashSet<_>>())]);
        let mut seen = m("1", &["Security"]);
        merge(&mut seen, m("1", &["System"]));
        merge(&mut seen, m("2", &["sshd"]));
        assert_eq!((seen["1"].len(), seen["2"].len()), (2, 1));
    }

    /// Against the local ClickHouse (`cargo test -- --ignored`): through the same client siem-api uses.
    #[tokio::test]
    #[ignore]
    async fn reads_programs_and_channels_from_clickhouse() {
        let c = clickhouse::Client::default().with_url("http://localhost:8123");
        let q = format!(
            "SELECT {PROGRAM} FROM (SELECT arrayJoin(['Nov 18 10:00:01 web01 sshd[4102]: Failed', 'Nov  8 10:00:01 web01 kernel: x', '2026-11-18T10:00:01.123+00:00 web01 sudo:  bob', 'INFO --- logging']) AS message)"
        );
        let got: Vec<String> = c.query(&q).fetch_all().await.unwrap();
        assert_eq!(got, ["sshd", "kernel", "sudo", ""]);
        let since = (chrono::Utc::now() - chrono::Duration::days(7)).timestamp_millis() as u64;
        let rows: Vec<(String, String)> = c.query(&sources_query("ndr_acm", since)).fetch_all().await.unwrap();
        assert!(rows.iter().any(|(_, s)| s == "Security"), "a Windows PC's Security log: {rows:?}");
        // every tenant's table is found without the agents' tenants (not loaded yet at start)
        let dbs: Vec<String> = c.query(TENANT_DBS).fetch_all().await.unwrap();
        assert!(dbs.contains(&"ndr".to_string()) && dbs.contains(&"ndr_acm".to_string()), "{dbs:?}");
        assert!(dbs.iter().all(|d| d == "ndr" || d.starts_with("ndr_")), "no backup copies: {dbs:?}");
    }
}
