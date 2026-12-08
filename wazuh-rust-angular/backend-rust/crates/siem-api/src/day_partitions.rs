//! Retention phase R0 (specs/provigil-retention.md): `siem_events` and `siem_alerts` partitioned by
//! day, so expiry drops whole days (`ttl_only_drop_parts`), and the archive reads one day and drops
//! it from the hot disk after archiving. New tables get the partition in their CREATE (db.rs). This
//! module moves the existing tables over, in the background, once. The old table stays live until the
//! swap, and every step can be repeated after a restart:
//!
//! 1. `<t>_byday` (the partitioned copy) and `<t>_stage` are created.
//! 2. Day by day, the day's rows go into `<t>_stage`, and `REPLACE PARTITION` puts them in
//!    `<t>_byday` (whole and atomic, so a repeat replaces instead of doubling). The day's row count is
//!    recorded. Days past the retention are skipped.
//! 3. Merges on `<t>` stop, and its parts are recorded. Days whose count changed (new events) are
//!    replaced again from exactly those parts. `EXCHANGE TABLES` swaps the copy in. The rows that came
//!    in after the snapshot (parts not in the list) are copied over. A crash between that copy and its
//!    progress row can repeat those few seconds of rows: the one known limit.
//! 4. The old table and the stage are dropped.
//!
//! Tables split over data lake shards (`_local` + Distributed) and copied tables with a fixed copy
//! path are left as they are (logged); they keep deleting by TTL.

use clickhouse::Client;
use tracing::{info, warn};

pub const PARTITION: &str = "toDate(toDateTime(intDiv(timestamp, 1000), 'UTC'))";
const TABLES: [&str; 2] = ["siem_events", "siem_alerts"];
const STATE_DDL: [&str; 2] = [
    "CREATE TABLE IF NOT EXISTS {DB}.day_partition_migrations (db String, tbl String, step String, parts String, updated_at UInt64) ENGINE = ReplacingMergeTree(updated_at) ORDER BY (db, tbl)",
    "CREATE TABLE IF NOT EXISTS {DB}.day_partition_days (db String, tbl String, day Date, rows UInt64, updated_at UInt64) ENGINE = ReplacingMergeTree(updated_at) ORDER BY (db, tbl, day)",
];

fn now_ms() -> u64 {
    chrono::Utc::now().timestamp_millis() as u64
}

/// The partitioned copy of a table's CREATE (from `system.tables.create_table_query`), named `new`.
/// None when the table cannot be copied this way (a fixed copy path).
pub fn partitioned_create(create: &str, db: &str, new: &str) -> Option<String> {
    let engine = create.find(" ENGINE = ")?;
    let tail = &create[engine..];
    if tail.starts_with(" ENGINE = Replicated") && !tail[..tail.find(')').unwrap_or(tail.len())].contains("{uuid}") {
        return None;
    }
    let cols = create.find(" (")?;
    let mut out = format!("CREATE TABLE IF NOT EXISTS `{db}`.`{new}`{}", &create[cols..]);
    let order = out.find(" ORDER BY ")?;
    out.insert_str(order, &format!(" PARTITION BY {PARTITION}"));
    if let Some(s) = out.find(" SETTINGS ") {
        out.insert_str(s + " SETTINGS ".len(), "ttl_only_drop_parts = 1, ");
    } else {
        out.push_str(" SETTINGS ttl_only_drop_parts = 1");
    }
    Some(out)
}

fn day_range_ms(day: &str) -> Option<(u64, u64)> {
    let d = chrono::NaiveDate::parse_from_str(day, "%Y-%m-%d").ok()?;
    let start = d.and_hms_opt(0, 0, 0)?.and_utc().timestamp_millis() as u64;
    Some((start, start + 86_400_000))
}

fn db() -> &'static str {
    crate::tenancy::DEFAULT_DB
}

async fn state(root: &Client, d: &str, tbl: &str) -> Option<(String, String)> {
    root.query(&format!("SELECT step, parts FROM `{}`.day_partition_migrations FINAL WHERE db = ? AND tbl = ?", db()))
        .bind(d)
        .bind(tbl)
        .fetch_optional::<(String, String)>()
        .await
        .ok()
        .flatten()
}

async fn set_state(root: &Client, d: &str, tbl: &str, step: &str, parts: &str) -> Result<(), String> {
    root.query(&format!("INSERT INTO `{}`.day_partition_migrations (db, tbl, step, parts, updated_at) VALUES (?, ?, ?, ?, ?)", db()))
        .bind(d)
        .bind(tbl)
        .bind(step)
        .bind(parts)
        .bind(now_ms())
        .execute()
        .await
        .map_err(|e| format!("progress not saved: {e}"))
}

async fn exec(root: &Client, sql: &str) -> Result<(), String> {
    root.query(&provigil_common::ddl::on_cluster(sql)).execute().await.map_err(|e| format!("{e}"))
}

/// Rows per day of `t` (from `oldest` on), optionally only in `parts`.
async fn day_counts(root: &Client, d: &str, t: &str, oldest: &str, parts: Option<&str>) -> Result<Vec<(String, u64)>, String> {
    let only = parts.map(|p| format!(" AND _part IN ({p})")).unwrap_or_default();
    root.query(&format!("SELECT toString({PARTITION}) AS day, count() FROM `{d}`.`{t}` WHERE {PARTITION} >= toDate(?){only} GROUP BY day ORDER BY day"))
        .bind(oldest)
        .fetch_all::<(String, u64)>()
        .await
        .map_err(|e| e.to_string())
}

async fn copied(root: &Client, d: &str, t: &str) -> std::collections::HashMap<String, u64> {
    root.query(&format!("SELECT toString(day), rows FROM `{}`.day_partition_days FINAL WHERE db = ? AND tbl = ?", db()))
        .bind(d)
        .bind(t)
        .fetch_all::<(String, u64)>()
        .await
        .unwrap_or_default()
        .into_iter()
        .collect()
}

/// One day of `src` (optionally only from `parts`) replaces that day in `dst`, through `stage`.
async fn replace_day(root: &Client, d: &str, src: &str, dst: &str, stage: &str, day: &str, parts: Option<&str>) -> Result<u64, String> {
    let (a, b) = day_range_ms(day).ok_or("bad day")?;
    let only = parts.map(|p| format!(" AND _part IN ({p})")).unwrap_or_default();
    exec(root, &format!("TRUNCATE TABLE `{d}`.`{stage}`")).await?;
    root.query(&format!("INSERT INTO `{d}`.`{stage}` SELECT * FROM `{d}`.`{src}` WHERE timestamp >= {a} AND timestamp < {b}{only} SETTINGS max_threads = 2, max_insert_threads = 1"))
        .execute()
        .await
        .map_err(|e| e.to_string())?;
    let n: u64 = root.query(&format!("SELECT count() FROM `{d}`.`{stage}`")).fetch_one().await.map_err(|e| e.to_string())?;
    root.query(&format!("ALTER TABLE `{d}`.`{dst}` REPLACE PARTITION ID '{}' FROM `{d}`.`{stage}`", day.replace('-', ""))).execute().await.map_err(|e| e.to_string())?;
    root.query(&format!("INSERT INTO `{}`.day_partition_days (db, tbl, day, rows, updated_at) VALUES (?, ?, ?, ?, ?)", db()))
        .bind(d)
        .bind(src)
        .bind(day)
        .bind(n)
        .bind(now_ms())
        .execute()
        .await
        .map_err(|e| e.to_string())?;
    Ok(n)
}

pub(crate) async fn ensure_state(root: &Client) -> Result<(), String> {
    for ddl in STATE_DDL {
        root.query(&provigil_common::ddl::on_cluster(ddl.replace("{DB}", &format!("`{}`", db())))).execute().await.map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Moves one table over (resumable).
pub(crate) async fn migrate(root: &Client, d: &str, tbl: &str, create: &str, keep_days: u32) -> Result<(), String> {
    let (byday, stage) = (format!("{tbl}_byday"), format!("{tbl}_stage"));
    let mut st = state(root, d, tbl).await.unwrap_or_default();
    if st.0 == "done" {
        return Ok(());
    }
    // a restart during the swap: did it happen? (the live table then has the partition)
    if st.0 == "swapping" {
        let pkey: String = root.query("SELECT partition_key FROM system.tables WHERE database = ? AND name = ?").bind(d).bind(tbl).fetch_one().await.map_err(|e| e.to_string())?;
        if !pkey.is_empty() {
            set_state(root, d, tbl, "swapped", &st.1).await?;
            st.0 = "swapped".into();
        }
    }
    let oldest = (chrono::Utc::now().date_naive() - chrono::Duration::days(keep_days as i64 + 1)).to_string();
    if st.0 != "swapped" {
        // 1-2: the copy, while the old table stays live
        if st.0.is_empty() {
            let sql = partitioned_create(create, d, &byday).ok_or("a fixed copy path: left as it is")?;
            exec(root, &sql).await?;
            set_state(root, d, tbl, "copy", "").await?;
            info!("day partitions: copying {d}.{tbl} into a table partitioned by day");
        }
        exec(root, &format!("CREATE TABLE IF NOT EXISTS `{d}`.`{stage}` AS `{d}`.`{byday}`")).await?;
        let done = copied(root, d, tbl).await;
        for (day, n) in day_counts(root, d, tbl, &oldest, None).await? {
            if done.get(&day) != Some(&n) {
                replace_day(root, d, tbl, &byday, &stage, &day, None).await?;
            }
        }
        // 3: the final catch-up from a fixed set of parts, then the swap
        exec(root, &format!("SYSTEM STOP MERGES `{d}`.`{tbl}`")).await?;
        let res: Result<String, String> = async {
            let parts: Vec<String> = root
                .query("SELECT name FROM system.parts WHERE database = ? AND table = ? AND active")
                .bind(d)
                .bind(tbl)
                .fetch_all()
                .await
                .map_err(|e| e.to_string())?;
            let list = parts.iter().map(|p| format!("'{p}'")).collect::<Vec<_>>().join(",");
            let list = if list.is_empty() { "''".to_string() } else { list };
            let done = copied(root, d, tbl).await;
            for (day, n) in day_counts(root, d, tbl, &oldest, Some(&list)).await? {
                if done.get(&day) != Some(&n) {
                    replace_day(root, d, tbl, &byday, &stage, &day, Some(&list)).await?;
                }
            }
            set_state(root, d, tbl, "swapping", &list).await?;
            let cluster = provigil_common::ddl::cluster().map(|c| format!(" ON CLUSTER `{c}`")).unwrap_or_default();
            exec(root, &format!("EXCHANGE TABLES `{d}`.`{tbl}` AND `{d}`.`{byday}`{cluster}")).await?;
            set_state(root, d, tbl, "swapped", &list).await?;
            Ok(list)
        }
        .await;
        if let Err(e) = res {
            // still before the swap: the old table goes on as it was
            if state(root, d, tbl).await.map(|s| s.0) != Some("swapped".into()) {
                let _ = exec(root, &format!("SYSTEM START MERGES `{d}`.`{tbl}`")).await;
            }
            return Err(e);
        }
    }
    // the rows that came in after the parts were listed (now in `<t>_byday`, the old table)
    let list = state(root, d, tbl).await.unwrap_or_default().1;
    root.query(&format!("INSERT INTO `{d}`.`{tbl}` SELECT * FROM `{d}`.`{byday}` WHERE _part NOT IN ({list})"))
        .execute()
        .await
        .map_err(|e| e.to_string())?;
    set_state(root, d, tbl, "done", "").await?;
    exec(root, &format!("DROP TABLE IF EXISTS `{d}`.`{stage}`")).await?;
    exec(root, &format!("DROP TABLE IF EXISTS `{d}`.`{byday}`")).await?;
    info!("day partitions: {d}.{tbl} is partitioned by day");
    Ok(())
}

/// Every unpartitioned `siem_events` / `siem_alerts` of `ndr` and the client databases (at start, in the background).
pub fn spawn(root: Client) {
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        if let Err(e) = ensure_state(&root).await {
            return warn!("day partitions: progress table not created: {e}");
        }
        // tables already swapped but not finished, and tables never started
        let rows = root
            .query("SELECT database, name, create_table_query, partition_key FROM system.tables WHERE name IN ('siem_events', 'siem_alerts') AND engine != 'Distributed' AND (database = ? OR startsWith(database, 'ndr_'))")
            .bind(crate::tenancy::DEFAULT_DB)
            .fetch_all::<(String, String, String, String)>()
            .await
            .unwrap_or_default();
        let policies = crate::retention::policies(&root).await;
        for (db, tbl, create, pkey) in rows {
            let started = state(&root, &db, &tbl).await.is_some_and(|s| s.0 == "swapping" || s.0 == "swapped");
            if !pkey.is_empty() && !started {
                continue;
            }
            let d = crate::retention::days(&policies, &db, 0);
            let keep = d.searchable(if tbl == TABLES[0] { d.events } else { d.alerts });
            let keep = if keep == 0 { 3650 } else { keep };
            if let Err(e) = migrate(&root, &db, &tbl, &create, keep).await {
                warn!("day partitions: {db}.{tbl} not moved yet: {e}");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partitioned_copy_of_a_create() {
        let c = "CREATE TABLE ndr.siem_events (`id` String, `timestamp` UInt64) ENGINE = MergeTree ORDER BY (timestamp, agent_id) TTL toDateTime(intDiv(timestamp, 1000)) + toIntervalDay(90) SETTINGS index_granularity = 8192";
        assert_eq!(
            partitioned_create(c, "ndr", "siem_events_premig").unwrap(),
            "CREATE TABLE IF NOT EXISTS `ndr`.`siem_events_premig` (`id` String, `timestamp` UInt64) ENGINE = MergeTree PARTITION BY toDate(toDateTime(intDiv(timestamp, 1000), 'UTC')) ORDER BY (timestamp, agent_id) TTL toDateTime(intDiv(timestamp, 1000)) + toIntervalDay(90) SETTINGS ttl_only_drop_parts = 1, index_granularity = 8192"
        );
        let r = "CREATE TABLE ndr_a.siem_alerts (`id` String) ENGINE = ReplicatedMergeTree('/clickhouse/tables/{uuid}/{shard}', '{replica}') ORDER BY (rule_level, timestamp)";
        assert!(partitioned_create(r, "ndr_a", "x").unwrap().ends_with("ORDER BY (rule_level, timestamp) SETTINGS ttl_only_drop_parts = 1"));
        let fixed = "CREATE TABLE ndr.siem_events (`id` String) ENGINE = ReplicatedMergeTree('/clickhouse/tables/all/ndr/siem_events', '{replica}') ORDER BY id";
        assert!(partitioned_create(fixed, "ndr", "x").is_none());
    }

    #[test]
    fn day_bounds() {
        assert_eq!(day_range_ms("2026-12-08"), Some((1_796_688_000_000, 1_796_774_400_000)));
    }
}
