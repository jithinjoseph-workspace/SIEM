pub mod actions;
pub mod conditions;
pub mod firewall;
pub mod respond;
pub mod switch;

// Re-export shared types from provigil-common — no duplication.
pub use provigil_common::soar::{
    SoarNativePlaybook,
    SoarPlaybookRun,
    ActiveBlock,
    DeviceIsolation,
    SoarContext,
    SoarStore,
};

use crate::api::AppState;
use crate::correlator::CorrelationHit;
use crate::scoring::RiskResult;
use crate::enrichment::EnrichmentData;
use std::time::{Duration, Instant};

const SOAR_DEDUPE_WINDOW_SECS: u64 = 1800;

const PRIMARY_INCIDENT_TAGS: &[&str] = &[
    "dns-beaconing", "port-scan", "lateral-movement", "credential-stuffing", "slow-scan",
    "beaconing", "threat-intel", "ids-alert", "abnormal-rst", "data-staging",
    "internal-recon", "volume-anomaly", "new-external-contact", "icmp-flood",
    "abnormal-hours", "nxdomain-flood", "dns-tunneling", "tls-cert-anomaly",
    "protocol-misuse", "large-volume-exfil", "sensitive-country",
    "ip-conflict", "sigma", "dga", "doh-evasion", "malicious-domain",
    "c2", "nonstandard-port", "new-listening-port", "long-session", "new-port",
    "kerberoasting", "kerberos-bruteforce", "kerberos-user-enum", "ntlm-spray", "rdp-bruteforce",
    "rdp-from-internet", "risky-mail-attachment", "remote-access-tool", "ot-critical-command", "ot-new-control-command",
];

fn primary_incident_tag(tags: &[String]) -> String {
    for canonical in PRIMARY_INCIDENT_TAGS {
        if let Some(tag) = tags.iter().find(|t| t.as_str() == *canonical) {
            return tag.clone();
        }
    }

    tags.iter()
        .find(|t| !t.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| "alert".to_string())
}

/// Return a direction-independent representation of a network flow.
///
/// One alert can describe the request while another describes the reply. Those
/// are still one incident, so SOAR de-duplication must not create a distinct
/// key simply because source and destination were reversed.
fn canonical_endpoint_pair<'a>(first: &'a str, second: &'a str) -> (&'a str, &'a str) {
    if first <= second { (first, second) } else { (second, first) }
}

pub fn incident_key_for_hit(
    tenant_id: &str,
    hit: &CorrelationHit,
    risk: &RiskResult,
) -> String {
    let (src, dst) = match hit.source.as_str() {
        "agent-s" => (
            hit.agent_s.source_ip.clone().unwrap_or_default(),
            hit.agent_s.dest_ip.clone().unwrap_or_default(),
        ),
        _ => (
            hit.agent_z.source_ip.clone().or_else(|| hit.agent_s.source_ip.clone()).unwrap_or_default(),
            hit.agent_z.dest_ip.clone().or_else(|| hit.agent_s.dest_ip.clone()).unwrap_or_default(),
        ),
    };

    let (endpoint_a, endpoint_b) = canonical_endpoint_pair(&src, &dst);
    let tag = primary_incident_tag(&risk.tags);
    format!("soar:{}:{}:{}:{}", tenant_id, endpoint_a, endpoint_b, tag)
}

/// Claims the right to act on an incident for the dedupe window. Shared by every engine through
/// Valkey, so the same incident does not act once per engine. Falls back to this engine's memory
/// only when Valkey cannot be reached.
pub async fn should_fire_soar_for_incident(state: &AppState, incident_key: &str) -> bool {
    let mut rc = state.redis_mux.clone();
    let claimed: Result<Option<String>, _> = redis::cmd("SET")
        .arg(format!("soar_fire:{incident_key}"))
        .arg(1)
        .arg("NX")
        .arg("EX")
        .arg(SOAR_DEDUPE_WINDOW_SECS)
        .query_async(&mut rc)
        .await;
    match claimed {
        Ok(got) => got.is_some(),
        Err(_) => claim_in_this_engine(state, incident_key),
    }
}

fn claim_in_this_engine(state: &AppState, incident_key: &str) -> bool {
    let now = Instant::now();
    let mut should_fire = true;

    if let Some(mut last) = state.soar_dedupe.get_mut(incident_key) {
        if last.elapsed() < Duration::from_secs(SOAR_DEDUPE_WINDOW_SECS) {
            should_fire = false;
        } else {
            *last = now;
        }
    } else {
        state.soar_dedupe.insert(incident_key.to_string(), now);
    }

    should_fire
}

pub async fn execute_native_playbooks(
    state: &AppState,
    hit: CorrelationHit,
    risk: RiskResult,
    enrichment: EnrichmentData,
    tenant_id: &str,
) {
    use provigil_common::modules::{client_has, SOAR};
    let modules = crate::api::get_effective_features(state, tenant_id).await;
    if !client_has(&modules, SOAR) {
        return;
    }
    let playbooks = match state.ch_storage.get_native_playbooks(tenant_id).await {
        Ok(p) => p,
        Err(_) => return,
    };

    // Build context once — shared by both condition evaluation and action execution.
    let mut ctx = conditions::build_soar_context(&hit, &risk, &enrichment, tenant_id);
    ctx.modules = modules;

    // Decide which playbooks this hit triggers first. The incident is claimed only if one does: an
    // alert that matches no playbook must not block the next alert for the same incident.
    let mut triggered = Vec::new();
    for pb in playbooks {
        // one that needs a module the licence no longer has stays, but does not run
        if pb.enabled != 1 || provigil_common::soar::needs::of(&pb, &ctx.modules).is_some() { continue; }
        if provigil_common::soar::conditions::evaluate_condition(&pb, &ctx) {
            triggered.push(pb);
        }
    }
    if triggered.is_empty() {
        return;
    }

    let incident_key = incident_key_for_hit(tenant_id, &hit, &risk);
    if !should_fire_soar_for_incident(state, &incident_key).await {
        return;
    }

    let action_types: Vec<&str> = triggered.iter().map(|pb| pb.action_type.as_str()).collect();
    for (pb, run) in triggered.iter().zip(actions_to_run(&action_types)) {
        if !run {
            continue;
        }
        if respond::slow(pb) {
            let (ch, pb, ctx) = (state.ch_storage.clone(), pb.clone(), ctx.clone());
            tokio::spawn(async move { run_playbook(&ch, &pb, &ctx).await });
        } else {
            run_playbook(&state.ch_storage, pb, &ctx).await;
        }
    }
}

/// The guardrails first, then the action; one that is held or refused is in the runs too.
async fn run_playbook(ch: &crate::storage::clickhouse::ClickhouseStorage, pb: &SoarNativePlaybook, ctx: &SoarContext) {
    if let Err((status, detail)) = respond::gate(pb, ctx).await {
        let run = SoarPlaybookRun {
            id: uuid::Uuid::new_v4().to_string(),
            playbook_id: pb.id.clone(),
            playbook_name: pb.name.clone(),
            hit_id: ctx.community_id.clone(),
            status,
            detail,
            created_at: chrono::Utc::now().to_rfc3339(),
            tenant_id: pb.tenant_id.clone(),
        };
        if let Err(e) = ch.soar_insert_run(&run).await {
            tracing::warn!("Playbook run of {} not recorded: {e}", pb.name);
        }
        return;
    }
    provigil_common::soar::actions::execute_action(ch, pb, ctx).await;
}

/// Which of the playbooks that matched one alert run. One alert creates at most one case: the second
/// `create_case` playbook used to create another. Other actions (evidence, notify) all still run.
pub fn actions_to_run(action_types: &[&str]) -> Vec<bool> {
    let mut case_created = false;
    action_types.iter().map(|action| {
        let creates_case = *action == "create_case";
        let run = !(creates_case && case_created);
        case_created |= creates_case && run;
        run
    }).collect()
}

#[cfg(test)]
mod playbook_run_tests {
    use super::actions_to_run;

    #[test]
    fn one_alert_creates_one_case_and_other_actions_still_run() {
        assert_eq!(actions_to_run(&["create_case", "create_case"]), vec![true, false]);
        assert_eq!(actions_to_run(&["create_case", "collect_evidence", "create_case"]), vec![true, true, false]);
        assert_eq!(actions_to_run(&["block_ip", "create_case"]), vec![true, true]);
        assert_eq!(actions_to_run(&[]), Vec::<bool>::new());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::correlator::session::CorrelationHit;
    use crate::normalizer::{EventSource, NormalizedEvent};
    use serde_json::json;

    #[test]
    fn incident_key_is_stable_for_same_attacker_target_group() {
        let base_event = |source: EventSource| NormalizedEvent {
            source_ip: Some("10.0.0.5".into()),
            source_port: None,
            dest_ip: Some("8.8.8.8".into()),
            dest_port: None,
            proto: None,
            network_protocol: None,
            community_id: None,
            event_source: source,
            log_source: None,
            timestamp: 0,
            uid: None,
            conn_state: None,
            event_type: None,
            alert: None,
            raw: json!({}),
            is_malicious: false,
            src_country_code: String::new(),
            dst_country_code: String::new(),
            src_asn_org: String::new(),
            dst_asn_org: String::new(),
            direction: String::new(),
        };

        let hit_a = CorrelationHit {
            community_id: "cid-1".into(),
            agent_z: base_event(EventSource::Zeek),
            agent_s: base_event(EventSource::Suricata),
            hit_time: 0,
            source: "agent-z+agent-s".into(),
        };

        let hit_b = CorrelationHit {
            community_id: "cid-2".into(),
            agent_z: base_event(EventSource::Zeek),
            agent_s: base_event(EventSource::Suricata),
            hit_time: 0,
            source: "agent-z+agent-s".into(),
        };

        let risk_a = RiskResult {
            score: 80.0,
            severity: crate::scoring::Severity::High,
            tags: vec!["beaconing".into()],
            reasons: vec![],
        };
        let risk_b = RiskResult {
            score: 80.0,
            severity: crate::scoring::Severity::High,
            tags: vec!["beaconing".into()],
            reasons: vec![],
        };

        assert_eq!(incident_key_for_hit("tenant", &hit_a, &risk_a), incident_key_for_hit("tenant", &hit_b, &risk_b));
    }

    #[test]
    fn incident_key_stays_stable_when_tag_order_changes() {
        let base_event = |source: EventSource| NormalizedEvent {
            source_ip: Some("10.0.0.5".into()),
            source_port: None,
            dest_ip: Some("8.8.8.8".into()),
            dest_port: None,
            proto: None,
            network_protocol: None,
            community_id: None,
            event_source: source,
            log_source: None,
            timestamp: 0,
            uid: None,
            conn_state: None,
            event_type: None,
            alert: None,
            raw: json!({}),
            is_malicious: false,
            src_country_code: String::new(),
            dst_country_code: String::new(),
            src_asn_org: String::new(),
            dst_asn_org: String::new(),
            direction: String::new(),
        };

        let hit = CorrelationHit {
            community_id: "cid-3".into(),
            agent_z: base_event(EventSource::Zeek),
            agent_s: base_event(EventSource::Suricata),
            hit_time: 0,
            source: "agent-z+agent-s".into(),
        };

        let risk_a = RiskResult {
            score: 75.0,
            severity: crate::scoring::Severity::High,
            tags: vec!["ids-alert".into(), "threat-intel".into()],
            reasons: vec![],
        };
        let risk_b = RiskResult {
            score: 90.0,
            severity: crate::scoring::Severity::High,
            tags: vec!["threat-intel".into(), "ids-alert".into()],
            reasons: vec![],
        };

        assert_eq!(incident_key_for_hit("tenant", &hit, &risk_a), incident_key_for_hit("tenant", &hit, &risk_b));
    }

    #[test]
    fn incident_key_stays_stable_when_flow_direction_reverses() {
        let event = |source: EventSource, src: &str, dst: &str| NormalizedEvent {
            source_ip: Some(src.into()),
            source_port: None,
            dest_ip: Some(dst.into()),
            dest_port: None,
            proto: None,
            network_protocol: None,
            community_id: None,
            event_source: source,
            log_source: None,
            timestamp: 0,
            uid: None,
            conn_state: None,
            event_type: None,
            alert: None,
            raw: json!({}),
            is_malicious: false,
            src_country_code: String::new(),
            dst_country_code: String::new(),
            src_asn_org: String::new(),
            dst_asn_org: String::new(),
            direction: String::new(),
        };
        let forward = CorrelationHit {
            community_id: "cid-forward".into(),
            agent_z: event(EventSource::Zeek, "172.25.86.150", "162.243.103.246"),
            agent_s: event(EventSource::Suricata, "172.25.86.150", "162.243.103.246"),
            hit_time: 0,
            source: "agent-z+agent-s".into(),
        };
        let reverse = CorrelationHit {
            community_id: "cid-reverse".into(),
            agent_z: event(EventSource::Zeek, "162.243.103.246", "172.25.86.150"),
            agent_s: event(EventSource::Suricata, "162.243.103.246", "172.25.86.150"),
            hit_time: 0,
            source: "agent-z+agent-s".into(),
        };
        let risk = RiskResult {
            score: 80.0,
            severity: crate::scoring::Severity::High,
            tags: vec!["threat-intel".into()],
            reasons: vec![],
        };

        assert_eq!(
            incident_key_for_hit("tenant", &forward, &risk),
            incident_key_for_hit("tenant", &reverse, &risk),
        );
    }

    #[test]
    fn incident_key_differs_by_primary_tag_and_tenant() {
        let base_event = |source: EventSource| NormalizedEvent {
            source_ip: Some("10.0.0.5".into()),
            source_port: None,
            dest_ip: Some("8.8.8.8".into()),
            dest_port: None,
            proto: None,
            network_protocol: None,
            community_id: None,
            event_source: source,
            log_source: None,
            timestamp: 0,
            uid: None,
            conn_state: None,
            event_type: None,
            alert: None,
            raw: json!({}),
            is_malicious: false,
            src_country_code: String::new(),
            dst_country_code: String::new(),
            src_asn_org: String::new(),
            dst_asn_org: String::new(),
            direction: String::new(),
        };

        let hit = CorrelationHit {
            community_id: "cid-4".into(),
            agent_z: base_event(EventSource::Zeek),
            agent_s: base_event(EventSource::Suricata),
            hit_time: 0,
            source: "agent-z+agent-s".into(),
        };

        let beacon = RiskResult {
            score: 80.0,
            severity: crate::scoring::Severity::High,
            tags: vec!["beaconing".into()],
            reasons: vec![],
        };
        let scan = RiskResult {
            score: 80.0,
            severity: crate::scoring::Severity::High,
            tags: vec!["port-scan".into()],
            reasons: vec![],
        };

        assert_ne!(incident_key_for_hit("tenant-a", &hit, &beacon), incident_key_for_hit("tenant-a", &hit, &scan));
        assert_ne!(incident_key_for_hit("tenant-a", &hit, &beacon), incident_key_for_hit("tenant-b", &hit, &beacon));
    }
}
