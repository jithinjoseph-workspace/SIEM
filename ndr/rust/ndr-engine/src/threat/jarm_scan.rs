//! Asks the outside TLS servers a client's computers talk to for their JARM fingerprint, and raises
//! an alert when it is a known attack tool's (specs/ndr-jarm.md). Only for clients that switched it
//! on: the engine connects to those servers itself, and their owner can notice that.

use super::jarm;
use crate::storage::clickhouse::{NdrHit, TlsServer};
use crate::storage::ClickhouseStorage;
use futures_util::StreamExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Servers asked at the same time, per client.
const AT_ONCE: usize = 8;

pub fn spawn_jarm_scanner(ch: Arc<ClickhouseStorage>, is_leader: Arc<AtomicBool>) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(90)).await;
        loop {
            if is_leader.load(Ordering::Relaxed) {
                let tenants = ch.get_all_tenant_ids_with_ndr().await;
                futures_util::stream::iter(tenants)
                    .for_each_concurrent(super::tenant_scan_concurrency(), |t| scan_tenant(&ch, t))
                    .await;
            }
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
}

async fn scan_tenant(ch: &ClickhouseStorage, tenant: String) {
    if !ch.jarm_enabled(&tenant).await {
        return;
    }
    match ch.tls_servers_to_check(&tenant).await {
        Ok(servers) => futures_util::stream::iter(servers).for_each_concurrent(AT_ONCE, |s| check(ch, &tenant, s)).await,
        Err(e) => tracing::warn!("JARM: could not load the TLS servers of {tenant}: {e}"),
    }
}

async fn check(ch: &ClickhouseStorage, tenant: &str, server: TlsServer) {
    let (ip, port) = (server.ip.as_str(), server.port);
    if !ip.parse().is_ok_and(provigil_common::soar::is_public) {
        return;
    }
    let fingerprint = jarm::fingerprint(ip, port).await.unwrap_or_default();
    let known = jarm::lookup(&fingerprint);
    if let Some(k) = known {
        let listed = match ch.threat_intel_lists_ip(ip).await {
            Ok(l) => l,
            Err(e) => return tracing::warn!("JARM: threat intelligence not readable, {ip}:{port} is checked again later: {e}"),
        };
        if let Some(hit) = alert(tenant, &server, &fingerprint, k, listed) {
            // not saved as checked, so the next round tries again
            if let Err(e) = ch.insert_hit_for_tenant(hit, tenant).await {
                return tracing::warn!("JARM: alert for {ip}:{port} not stored: {e}");
            }
        }
    }
    if let Err(e) = ch.store_jarm_observation(tenant, ip, port, &fingerprint, known.map_or("", |k| k.tool)).await {
        tracing::warn!("JARM: {ip}:{port} not stored: {e}");
    }
}

/// A match is a hint, not proof: other software can answer the same way. So it is MEDIUM alone, HIGH
/// when threat intelligence lists the address too, and nothing when ordinary servers share the
/// fingerprint and nothing else speaks against this one.
fn alert(tenant: &str, server: &TlsServer, fingerprint: &str, known: &jarm::Known, listed: bool) -> Option<NdrHit> {
    if known.shared && !listed {
        return None;
    }
    let (ip, port, tool) = (&server.ip, server.port, known.tool);
    let mut reasons = vec![
        format!("The TLS server {ip}:{port} answers like {tool} (JARM fingerprint {fingerprint})"),
        "This is a hint, not proof: other software can have the same fingerprint".to_string(),
        format!("Computers that connected to it in the last 24 hours: {} (first ones: {})", server.client_count, server.clients.join(", ")),
    ];
    if listed {
        reasons.push("Threat intelligence lists this address as well".to_string());
    }
    let now = chrono::Utc::now().timestamp() as u32;
    let (score, severity) = if listed { (85.0, "HIGH") } else { (55.0, "MEDIUM") };
    Some(NdrHit {
        timestamp: now,
        community_id: format!("jarm:{ip}:{port}"),
        src_ip: server.clients.first().cloned().unwrap_or_default(),
        dst_ip: ip.clone(),
        score,
        severity: severity.to_string(),
        tags: vec!["jarm".to_string(), "c2".to_string(), "tls".to_string()],
        sigma_hits: vec![],
        threat_intel: listed as u8,
        src_country: String::new(),
        dst_country: String::new(),
        tenant_id: tenant.to_string(),
        correlation_status: "jarm_match".to_string(),
        agent_z_details: format!("TLS server answers like {tool}"),
        agent_s_details: String::new(),
        corroborated_at: 0,
        agent_s_rule_id: String::new(),
        agent_s_category: String::new(),
        updated_at: now,
        sensor_id: server.sensor_id.clone(),
        reasons,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_match_is_a_hint_and_intel_makes_it_high() {
        let server = TlsServer { ip: "203.0.113.9".into(), port: 443, clients: vec!["10.0.0.5".into()], client_count: 1, sensor_id: "s1".into() };
        let entry = |shared| jarm::KNOWN.iter().find(|k| k.shared == shared).unwrap();
        let hit = |shared, listed| alert("acm", &server, "f", entry(shared), listed);

        let alone = hit(false, false).unwrap();
        assert_eq!((alone.severity.as_str(), alone.score, alone.threat_intel), ("MEDIUM", 55.0, 0));
        assert_eq!((alone.src_ip.as_str(), alone.dst_ip.as_str(), alone.sensor_id.as_str()), ("10.0.0.5", "203.0.113.9", "s1"));
        assert!(alone.reasons.iter().any(|r| r.contains("not proof")));
        let both = hit(false, true).unwrap();
        assert_eq!((both.severity.as_str(), both.threat_intel), ("HIGH", 1));
        assert!(hit(true, false).is_none());
        assert_eq!(hit(true, true).unwrap().severity, "HIGH");
    }

    /// Against a real ClickHouse (CLICKHOUSE_URL) with the tables of init.sql; its own client only.
    #[tokio::test]
    #[ignore]
    async fn servers_are_due_once_and_keep_their_first_day() {
        let ch = ClickhouseStorage::new();
        let (tenant, db) = ("jarmtest", "ndr_jarmtest");
        for sql in [
            format!("CREATE DATABASE IF NOT EXISTS {db}"),
            format!("CREATE TABLE IF NOT EXISTS {db}.settings (key String, value String, updated_at DateTime DEFAULT now()) ENGINE = ReplacingMergeTree(updated_at) ORDER BY key"),
            format!("CREATE TABLE IF NOT EXISTS {db}.ndr_events (timestamp DateTime, src_ip String, dst_ip String, dst_port UInt16, event_type LowCardinality(String), sensor_id LowCardinality(String)) ENGINE = MergeTree ORDER BY timestamp"),
            format!("INSERT INTO {db}.ndr_events VALUES (now(), '10.0.0.5', '203.0.113.9', 8444, 'ssl', 's1'), (now(), '10.0.0.5', '10.0.0.9', 443, 'tls', 's1')"),
        ] {
            crate::storage::clickhouse::run_ddl(&ch.client, &sql).await.unwrap();
        }
        assert!(!ch.jarm_enabled(tenant).await);
        ch.save_setting_by_tenant("jarm_enabled", "1", tenant).await.unwrap();
        assert!(ch.jarm_enabled(tenant).await);

        let due = ch.tls_servers_to_check(tenant).await.unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!((due[0].ip.as_str(), due[0].port, due[0].client_count, due[0].sensor_id.as_str()), ("203.0.113.9", 8444, 1, "s1"));
        assert_eq!(due[0].clients, ["10.0.0.5"]);
        assert!(!ch.threat_intel_lists_ip("203.0.113.9").await.unwrap());

        let known = &jarm::KNOWN[0];
        ch.store_jarm_observation(tenant, "203.0.113.9", 8444, known.fingerprint, known.tool).await.unwrap();
        let first = ch.get_jarm_observations(tenant, &[]).await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
        ch.store_jarm_observation(tenant, "203.0.113.9", 8444, "", "").await.unwrap();
        assert!(ch.tls_servers_to_check(tenant).await.unwrap().is_empty());
        let list = ch.get_jarm_observations(tenant, &["s1".to_string()]).await.unwrap();
        assert_eq!((list.len(), &list[0]["match"], &list[0]["shared"]), (1, &serde_json::json!(known.tool), &serde_json::json!(false)));
        assert_eq!(list[0]["first_seen"], first[0]["first_seen"]);
        assert!(list[0]["last_checked"].as_u64() > first[0]["last_checked"].as_u64());
        assert!(ch.get_jarm_observations(tenant, &["other".to_string()]).await.unwrap().is_empty());
    }
}
