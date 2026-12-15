// "Sync now" for the SigmaHQ community rules; the daily sync is siem-api's (provigil_common::sigma_sync).

use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::info;

use super::DetectionEngine;
pub use provigil_common::sigma_sync::{Synced, GLOBAL_RULE_BLOCKLIST};

/// Called by the admin API to trigger an immediate sync.
pub async fn sync_now(
    rules_dir: &str,
    redis_url: &str,
    engine:    &Arc<RwLock<DetectionEngine>>,
    ch:        &Arc<crate::storage::ClickhouseStorage>,
) -> anyhow::Result<Synced> {
    let synced = provigil_common::sigma_sync::sync_now(&ch.client).await?;
    if synced.added + synced.updated > 0 {
        reload_engine(rules_dir, redis_url, engine, ch).await;
    }
    Ok(synced)
}

// ── Internal ──────────────────────────────────────────────────────────────────

async fn reload_engine(
    rules_dir: &str,
    redis_url: &str,
    engine:    &Arc<RwLock<DetectionEngine>>,
    ch:        &Arc<crate::storage::ClickhouseStorage>,
) {
    let (new_rules, overrides) = crate::api::load_rules_from_clickhouse(ch, rules_dir).await;
    let count                  = new_rules.len();
    engine.write().await.set_rules(new_rules, overrides);
    info!("sigma_sync: NDR engine reloaded with {} rules", count);

    if let Ok(client) = redis::Client::open(redis_url) {
        if let Ok(mut conn) = client.get_multiplexed_async_connection().await {
            let _: Result<(), _> = redis::cmd("PUBLISH")
                .arg("system:reload_rules")
                .arg("sigma_updater")
                .query_async(&mut conn)
                .await;
        }
    }
}
