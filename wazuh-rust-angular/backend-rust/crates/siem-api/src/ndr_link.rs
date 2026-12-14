//! The NDR engine's questions about responses (provigil-common soar/handoff.rs): the client's
//! guardrails and approvals (decisions.rs), and what only this server does: firewalls, clouds,
//! switches and PC agents (response.rs). An approved NDR playbook action goes back to the engine.

use std::time::Duration;

use provigil_common::soar::handoff::{self, Answer, Ask, TO_NDR, TO_SIEM};
use serde_json::{json, Value};

use crate::{decisions, response, AppState};

pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        loop {
            let question = match crate::tenancy::valkey() {
                Some(mut c) => handoff::next(&mut c, TO_SIEM).await.unwrap_or_else(|e| {
                    tracing::debug!("NDR questions not read: {e}");
                    None
                }),
                None => None,
            };
            let Some((id, q)) = question else {
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            };
            let state = state.clone();
            tokio::spawn(async move {
                let a = answer(&state, q).await;
                if let Some(mut c) = crate::tenancy::valkey() {
                    handoff::reply(&mut c, TO_SIEM, &id, &a).await;
                }
            });
        }
    });
}

async fn answer(state: &AppState, q: Ask) -> Answer {
    let failed = |e: String| ("failed".to_string(), e);
    match q {
        Ask::Gate { playbook, hit } => crate::soar::gate_network_hit(state, &playbook, &hit).await.map(|()| String::new()),
        Ask::Manual { tenant, user, action, ip } => decisions::gate_manual(state, &user, &tenant, &action, &ip, json!({ "ip": ip, "with": "sensor" })).await.map_err(|e| ("denied".into(), e)),
        Ask::Block { tenant, ip, hours, by, reason } => response::block(state, &tenant, &ip, hours, "firewall", None, &by, &reason).await.map(|(_, d)| d).map_err(failed),
        Ask::Isolate { tenant, ip, enforcement, vlan, by, reason } => response::isolate(state, &tenant, &ip, enforcement.as_deref(), vlan, "", &by, &reason, None).await.map(|(_, d)| d).map_err(failed),
        Ask::RunApproved { .. } => Err(failed("only the NDR engine runs this".into())),
    }
}

/// Runs a held action on a network detection once an admin approved it: the engine does it.
pub async fn run_approved(tenant: &str, params: &Value, reason: &str) -> Result<String, String> {
    let hit = serde_json::from_value(params["network"].clone()).map_err(|e| e.to_string())?;
    let mut c = crate::tenancy::valkey().ok_or("Nothing was done: Valkey is not connected, so the NDR engine could not be asked")?;
    let q = Ask::RunApproved { tenant: tenant.into(), playbook_id: params["playbook_id"].as_str().unwrap_or("").into(), hit };
    handoff::ask(&mut c, TO_NDR, &q).await.map(|d| format!("{d} ({reason})")).map_err(|(_, e)| e)
}
