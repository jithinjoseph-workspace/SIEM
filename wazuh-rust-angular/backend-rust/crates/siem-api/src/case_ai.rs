//! Case investigation: when a SOAR case opens (or an analyst asks), the SIEM
//! gathers the evidence about its attacker IP, host and user (investigate.rs),
//! works out what the logins show (failures, and a success after them), and
//! gives a verdict: by rules always, and by the tenant's AI when it has one
//! (recommend only; nothing is changed). Kept per tenant
//! (`siem_case_investigations`, id = case id) and noted on the case.
//!
//! `GET /api/soar/cases/:id/investigation`, `POST` to run it again.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::db::DocTable;
use crate::tenancy::AuthCtx;
use crate::AppState;

pub const DDL: &str = "CREATE TABLE IF NOT EXISTS siem_case_investigations (id String, doc String, version UInt64) ENGINE = ReplacingMergeTree(version) ORDER BY id";

const DAYS: u32 = 7;

fn now() -> u64 {
    chrono::Utc::now().timestamp().max(0) as u64
}

/// What the evidence says, for the verdict.
#[derive(Debug, Default, Clone, Serialize)]
pub struct Facts {
    pub alerts: u64,
    pub max_level: u64,
    pub failed_logins: u64,
    pub successful_logins: u64,
    /// a successful login from the attacker after its first failure
    pub success_after_failures: bool,
    pub success_users: Vec<String>,
    pub intel_hits: u64,
    pub swarm_matches: u64,
    pub critical_vulns: u64,
    pub known_exploited_vulns: u64,
    pub previous_cases: u64,
    /// earlier decisions on the same things: "False positive", "Confirmed incident"...
    pub precedents: Vec<String>,
    /// triage verdicts on the same source: "benign", "suspicious"...
    pub triage: Vec<String>,
    pub public_source: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Verdict {
    /// compromised | malicious | attack_attempt | likely_benign | needs_review
    pub label: String,
    pub confidence: u8,
    pub summary: String,
    pub reasons: Vec<String>,
    #[serde(default)]
    pub next_steps: Vec<String>,
}

const LABELS: [&str; 5] = ["compromised", "malicious", "attack_attempt", "likely_benign", "needs_review"];

/// The verdict the evidence supports, without AI.
pub fn rule_verdict(f: &Facts) -> Verdict {
    let mut reasons = Vec::new();
    if f.failed_logins > 0 {
        reasons.push(format!("{} failed login(s) from the source", f.failed_logins));
    }
    if f.successful_logins > 0 {
        reasons.push(format!("{} successful login(s) from the source{}", f.successful_logins, if f.success_users.is_empty() { String::new() } else { format!(" ({})", f.success_users.join(", ")) }));
    }
    if f.intel_hits > 0 {
        reasons.push(format!("listed by {} threat intel source(s)", f.intel_hits));
    }
    if f.swarm_matches > 0 {
        reasons.push("other organisations reported the same attacker (threat swarm)".into());
    }
    if f.known_exploited_vulns > 0 {
        reasons.push(format!("the host has {} actively exploited CVE(s) (CISA KEV)", f.known_exploited_vulns));
    } else if f.critical_vulns > 0 {
        reasons.push(format!("the host has {} critical CVE(s)", f.critical_vulns));
    }
    reasons.push(format!("{} alert(s) in {DAYS} days, highest level {}", f.alerts, f.max_level));
    let benign_before = f.precedents.iter().any(|p| p == "False positive" || p == "Hidden as benign noise") || f.triage.iter().any(|t| t == "benign");
    let v = |label: &str, confidence: u8, summary: &str, next: &[&str], reasons: Vec<String>| Verdict {
        label: label.into(),
        confidence,
        summary: summary.into(),
        reasons,
        next_steps: next.iter().map(|s| s.to_string()).collect(),
    };
    if f.success_after_failures && f.failed_logins >= 3 {
        return v("compromised", 85, "A login succeeded after repeated failures from the same source: the account is probably compromised.",
            &["Disable or reset the account that logged in", "Isolate the host and check what ran after the login", "Block the source IP"], reasons);
    }
    if f.intel_hits > 0 || f.swarm_matches > 0 {
        let c = if f.successful_logins > 0 { 85 } else { 75 };
        return v("malicious", c, "The source is a known attacker.", &["Block the source IP", "Check every host it reached"], reasons);
    }
    if f.failed_logins >= 5 || f.max_level >= 10 {
        return v("attack_attempt", 70, "Attack activity with no sign that it succeeded.",
            &["Block the source IP if it keeps trying", "Make sure the targeted accounts have strong passwords / MFA"], reasons);
    }
    if benign_before && f.max_level < 10 {
        let mut r = reasons;
        r.push("the team decided the same activity was benign before".into());
        return v("likely_benign", 65, "The same activity was judged benign before.", &["Close the case if nothing else changed"], r);
    }
    if f.successful_logins > 0 && f.failed_logins == 0 && f.max_level < 7 && !f.public_source {
        return v("likely_benign", 60, "Ordinary successful logins from an internal source.", &["Confirm the user expected these logins"], reasons);
    }
    v("needs_review", 40, "The evidence is not conclusive.", &["Review the timeline in the investigation"], reasons)
}

/// The JSON object in an AI reply, if it is a usable verdict.
pub fn ai_verdict(reply: &str) -> Option<Verdict> {
    let (a, b) = (reply.find('{')?, reply.rfind('}')?);
    let v: Verdict = serde_json::from_str(reply.get(a..=b)?).ok()?;
    (LABELS.contains(&v.label.as_str()) && v.confidence <= 100 && !v.summary.trim().is_empty()).then_some(v)
}

const SYSTEM: &str = "You are a Tier-2 SOC analyst investigating one SOAR case of the ProVigil SIEM. \
Decide only from the evidence given; do not invent facts. Distinguish an attack that failed, an attack \
that succeeded (for example a successful login after many failures), a known malicious source, and normal \
activity (an ordinary user login). Answer with one JSON object and nothing else: \
{\"label\": \"compromised|malicious|attack_attempt|likely_benign|needs_review\", \"confidence\": 0-100, \
\"summary\": \"one or two sentences\", \"reasons\": [\"...\"], \"next_steps\": [\"...\"]}";

/// A second look at an AI verdict: the strongest case against it, and whether it still holds.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Challenge {
    pub points: Vec<String>,
    pub holds: bool,
    /// 0-100: how sure the reviewer is that the verdict holds
    pub confidence: u8,
    #[serde(default)]
    pub alternative: String,
}

const CHALLENGE: &str = "You review another SOC analyst's verdict on a SOAR case of the ProVigil SIEM. Argue the strongest case AGAINST the verdict, only from the evidence given: what it may have missed, other explanations, missing data. Then decide whether the verdict still holds. Answer with one JSON object and nothing else: {\"points\": [\"...\"], \"holds\": true|false, \"confidence\": 0-100, \"alternative\": \"the other explanation, or empty\"}";

pub fn ai_challenge(reply: &str) -> Option<Challenge> {
    let (a, b) = (reply.find('{')?, reply.rfind('}')?);
    let c: Challenge = serde_json::from_str(reply.get(a..=b)?).ok()?;
    (c.confidence <= 100 && !c.points.is_empty()).then_some(c)
}

/// AI calls per tenant and hour (`SIEM_CASE_AI_PER_HOUR`, default 30).
pub(crate) fn ai_allowed(tenant: &str) -> bool {
    static USED: Mutex<Option<HashMap<String, (u64, u32)>>> = Mutex::new(None);
    let limit = std::env::var("SIEM_CASE_AI_PER_HOUR").ok().and_then(|v| v.parse().ok()).unwrap_or(30u32);
    let hour = now() / 3600;
    let mut g = USED.lock().unwrap();
    let e = g.get_or_insert_with(HashMap::new).entry(tenant.to_string()).or_insert((hour, 0));
    if e.0 != hour {
        *e = (hour, 0);
    }
    if e.1 >= limit {
        return false;
    }
    e.1 += 1;
    true
}

#[derive(clickhouse::Row, Deserialize)]
struct Case {
    case_number: String,
    title: String,
    severity: String,
    src_ip: String,
    community_id: String,
    hit_ids: Vec<String>,
}

#[derive(clickhouse::Row, Deserialize)]
struct FirstAlert {
    agent_id: String,
    user: String,
}

#[derive(clickhouse::Row, Deserialize)]
struct Logins {
    fails: u64,
    oks: u64,
    first_fail: u64,
    last_ok: u64,
    ok_users: Vec<String>,
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or(0)
}

/// Investigates the tenant's case and stores the result.
pub async fn investigate_case(state: &AppState, tenant: &str, case_id: &str) -> Result<Value, String> {
    let tc = state.db.tenant_client(tenant);
    let case = tc
        .query("SELECT case_number, title, severity, src_ip, community_id, hit_ids FROM soar_cases FINAL WHERE id = ? LIMIT 1")
        .bind(case_id)
        .fetch_optional::<Case>()
        .await
        .map_err(|e| e.to_string())?
        .ok_or("Case not found")?;
    // the case's first alert: the one it was opened from (community_id), else the first of its
    // alerts (an incident, or a case given its alerts)
    let first_id = if case.community_id.is_empty() { case.hit_ids.first().cloned().unwrap_or_default() } else { case.community_id.clone() };
    let first = if first_id.is_empty() {
        None
    } else {
        // by our id, else by the manager's: two lookups, each on its own index (ClickHouse does
        // not combine two indexes for an OR, which read the whole table per new case)
        let by = |col: &'static str| {
            tc.query(&format!("SELECT agent_id, user FROM siem_alerts WHERE {col} = ? ORDER BY timestamp LIMIT 1"))
                .bind(first_id.clone())
                .fetch_optional::<FirstAlert>()
        };
        match by("id").await {
            Ok(Some(a)) => Some(a),
            _ => by("manager_alert_id").await.ok().flatten(),
        }
    };

    // ── the evidence about each subject ──
    let mut subjects: Vec<(&str, String)> = Vec::new();
    if !case.src_ip.is_empty() {
        subjects.push(("source", case.src_ip.clone()));
    }
    if let Some(a) = &first {
        if !a.agent_id.is_empty() && a.agent_id != "000" {
            subjects.push(("host", a.agent_id.clone()));
        }
        if !a.user.is_empty() {
            subjects.push(("user", a.user.clone()));
        }
    }
    if subjects.is_empty() {
        return Err("The case has no source IP, host or user to investigate".into());
    }
    let mut evidence: Vec<(String, String, Value)> = Vec::new();
    // the case's own alerts and the events around them; the whole period when it has no alerts
    let window = crate::investigate::case_window(state, tenant, case_id).await;
    for (role, value) in &subjects {
        evidence.push((role.to_string(), value.clone(), crate::investigate::run_for_case(state, tenant, value, DAYS, window).await));
    }
    let src = evidence.iter().find(|e| e.0 == "source").map(|e| &e.2);
    let host = evidence.iter().find(|e| e.0 == "host").map(|e| &e.2);

    // ── the facts ──
    let mut f = Facts { public_source: case.src_ip.parse::<std::net::IpAddr>().is_ok_and(provigil_common::soar::is_public), ..Default::default() };
    for (_, _, e) in &evidence {
        f.alerts = f.alerts.max(n(&e["summary"]["alerts"]));
        f.max_level = f.max_level.max(n(&e["summary"]["max_level"]));
        for m in e["memory"].as_array().into_iter().flatten() {
            f.precedents.extend(m["outcome"].as_str().map(String::from));
        }
        for t in e["triage"].as_array().into_iter().flatten() {
            f.triage.extend(t["verdict"].as_str().map(String::from));
        }
        f.previous_cases = f.previous_cases.max(e["cases"].as_array().map_or(0, |c| c.iter().filter(|c| c["id"] != json!(case_id)).count() as u64));
    }
    if let Some(e) = src {
        f.intel_hits = e["intel"].as_array().map_or(0, |i| i.iter().filter(|x| x["value"] == json!(case.src_ip)).map(|x| x["hits"].as_array().map_or(0, |h| h.len() as u64)).sum());
        f.swarm_matches = e["swarm"].as_array().map_or(0, |s| s.len() as u64);
    }
    if let Some(e) = host {
        let vulns = e["host"]["vulnerabilities"].as_array().cloned().unwrap_or_default();
        f.critical_vulns = vulns.iter().filter(|v| v["severity"].as_str().is_some_and(|s| s.eq_ignore_ascii_case("critical"))).count() as u64;
        f.known_exploited_vulns = vulns.iter().filter(|v| v["known_exploited"] == json!(true)).count() as u64;
    }
    if !case.src_ip.is_empty() {
        let since = (chrono::Utc::now().timestamp_millis().max(0) as u64).saturating_sub(DAYS as u64 * 86_400_000);
        const FAIL: &str = "positionCaseInsensitive(JSONExtractRaw(alert_json, 'rule', 'groups'), 'authentication_fail') > 0";
        const OK: &str = "positionCaseInsensitive(JSONExtractRaw(alert_json, 'rule', 'groups'), 'authentication_success') > 0";
        let l = tc
            .query(&format!(
                "SELECT countIf({FAIL}) AS fails, countIf({OK}) AS oks, minIf(timestamp, {FAIL}) AS first_fail, maxIf(timestamp, {OK}) AS last_ok, \
                 groupUniqArrayIf(5)(user, {OK} AND user != '') AS ok_users FROM siem_alerts WHERE timestamp >= ? AND src_ip = ?"
            ))
            .bind(since)
            .bind(&case.src_ip)
            .fetch_one::<Logins>()
            .await
            .map_err(|e| e.to_string())?;
        f.failed_logins = l.fails;
        f.successful_logins = l.oks;
        f.success_after_failures = l.fails > 0 && l.oks > 0 && l.last_ok > l.first_fail;
        f.success_users = l.ok_users;
    }
    let rules = rule_verdict(&f);

    // ── the AI's view, when the tenant has one ──
    let timeline: Vec<Value> = evidence.iter().flat_map(|e| e.2["timeline"].as_array().cloned().unwrap_or_default()).take(40).collect();
    let mut ai_note = String::new();
    let mut challenge: Option<Challenge> = None;
    let ai = if !crate::ai_assist::tenant_ai_enabled(state, tenant) {
        ai_note = "AI is switched off for this tenant".into();
        None
    } else {
        let providers = crate::ai_assist::providers(state, "threat").await;
        if providers.is_empty() {
            ai_note = "No AI provider is configured (Settings > AI Configuration)".into();
            None
        } else if !ai_allowed(tenant) {
            ai_note = "The hourly AI budget for case investigations is used up".into();
            None
        } else {
            let prompt = json!({
                "case": { "number": case.case_number, "title": case.title, "severity": case.severity, "source_ip": case.src_ip },
                "subjects": subjects.iter().map(|(r, v)| json!({ "role": r, "value": v })).collect::<Vec<_>>(),
                "facts": f,
                "rule_based_verdict": rules,
                "geo": src.map(|e| e["geo"].clone()),
                "threat_intel": src.map(|e| e["intel"].clone()),
                "top_rules": evidence.iter().map(|e| e.2["summary"]["top_rules"].clone()).collect::<Vec<_>>(),
                "techniques": evidence.iter().map(|e| e.2["summary"]["techniques"].clone()).collect::<Vec<_>>(),
                "timeline": timeline.iter().map(|t| json!({ "type": t["type"], "title": t["title"], "detail": t["detail"] })).collect::<Vec<_>>(),
            });
            match siem_ai::generate(&providers, SYSTEM, &prompt.to_string()).await {
                Ok(r) => match ai_verdict(&r.text) {
                    Some(v) => {
                        // the challenge: same evidence, the verdict to argue against (a second call within the budget)
                        if ai_allowed(tenant) {
                            let ask = json!({ "verdict": v, "evidence": prompt });
                            if let Ok(c) = siem_ai::generate(&providers, CHALLENGE, &ask.to_string()).await {
                                challenge = ai_challenge(&c.text);
                            }
                        }
                        Some((v, r.model))
                    }
                    None => {
                        ai_note = "The AI answer was not a usable verdict".into();
                        None
                    }
                },
                Err(e) => {
                    ai_note = format!("The AI did not answer: {e}");
                    None
                }
            }
        }
    };

    let doc = json!({
        "case_id": case_id,
        "case_number": case.case_number,
        "investigated_at": now(),
        "subjects": subjects.iter().map(|(r, v)| json!({ "role": r, "value": v })).collect::<Vec<_>>(),
        "facts": f,
        "verdict": ai.as_ref().map(|(v, _)| v.clone()).unwrap_or_else(|| rules.clone()),
        "verdict_source": if ai.is_some() { "ai" } else { "rules" },
        "rule_verdict": rules,
        "ai": ai.as_ref().map(|(v, m)| json!({ "verdict": v, "model": m })),
        "challenge": challenge,
        "ai_note": ai_note,
        "geo": src.map(|e| e["geo"].clone()),
        "intel": src.map(|e| e["intel"].clone()).unwrap_or(json!([])),
        "evidence": evidence.iter().map(|(r, v, e)| json!({ "role": r, "value": v, "kind": e["kind"], "summary": e["summary"], "cases": e["cases"], "memory": e["memory"], "host": e["host"] })).collect::<Vec<_>>(),
        "timeline": timeline,
    });
    state.db.put_doc(tenant, DocTable::CaseInvestigations, case_id, &doc.to_string()).await?;
    let v = &doc["verdict"];
    let note = format!(
        "[AI Investigator] {} ({}% , by {}): {} Reasons: {}",
        v["label"].as_str().unwrap_or("").replace('_', " "),
        v["confidence"],
        if ai.is_some() { "AI" } else { "rules" },
        v["summary"].as_str().unwrap_or(""),
        v["reasons"].as_array().map(|r| r.iter().filter_map(|x| x.as_str()).take(4).collect::<Vec<_>>().join("; ")).unwrap_or_default()
    );
    use provigil_common::soar::SoarStore;
    crate::soar::store(state).soar_add_comment(case_id, "AI Investigator", &note, tenant).await;
    Ok(doc)
}

/// New cases investigated at the same time; the others wait, so a burst of cases does not take the
/// database from the events being stored. An analyst's own request does not wait.
/// shortcut: one queue for all clients, first come first served; one per client when a client's burst delays others
static NEW_CASES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

/// A new case: investigated once its alert is stored (a few seconds).
pub fn spawn_for_new_case(state: AppState, tenant: String, case_id: String) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let _turn = NEW_CASES.acquire().await;
        if let Err(e) = investigate_case(&state, &tenant, &case_id).await {
            tracing::warn!("case investigation {case_id} ({tenant}): {e}");
        }
    });
}

fn bad(code: StatusCode, m: &str) -> Response {
    (code, Json(json!({ "status": "error", "message": m }))).into_response()
}

const EXPLAIN: &str = "You are a senior SOC analyst of the ProVigil SIEM explaining findings to a colleague. From the JSON given (an investigation result or a SOAR case with its alerts and verdict), explain in plain words, only from that data: 1) What happened, in time order. 2) How serious it is and why (cite the alerts, hosts, addresses, ATT&CK techniques). 3) Why the verdict was reached, and what could make it wrong. 4) What to do next, as short numbered steps. Say plainly when the data is not enough. No preamble, at most 350 words, plain text.";

/// The evidence sent to the AI is clipped to this many characters.
const EXPLAIN_MAX: usize = 14_000;

/// `POST /api/v1/siem/explain` `{ "kind": "investigation"|"case", "data": {...} }`: a plain-language
/// explanation by the tenant's AI (tenant AI switch and hourly budget respected).
pub async fn explain(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Json(p): Json<Value>) -> Response {
    let t = ctx.scope();
    if !crate::ai_assist::tenant_ai_enabled(&state, &t) {
        return Json(json!({ "status": "error", "message": "AI is turned off for this tenant." })).into_response();
    }
    let providers = crate::ai_assist::providers(&state, "chat").await;
    if providers.is_empty() {
        return Json(json!({ "status": "error", "message": "No AI provider is configured." })).into_response();
    }
    if !ai_allowed(&t) {
        return (StatusCode::TOO_MANY_REQUESTS, Json(json!({ "status": "error", "message": "The hourly AI budget is used up; try again later." }))).into_response();
    }
    let kind = if p["kind"].as_str() == Some("case") { "SOAR case" } else { "investigation" };
    let data: String = p["data"].to_string().chars().take(EXPLAIN_MAX).collect();
    match siem_ai::generate_long(&providers, EXPLAIN, &format!("The {kind}:\n{data}"), 1200).await {
        Ok(r) => Json(json!({ "status": "ok", "explanation": r.text.trim(), "model": r.model })).into_response(),
        Err(e) => Json(json!({ "status": "error", "message": format!("The AI did not answer: {e}") })).into_response(),
    }
}

/// `GET /api/soar/cases/:id/investigation`
pub async fn get(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Path(id): Path<String>) -> Response {
    match state.db.doc(&ctx.scope(), DocTable::CaseInvestigations, &id).await {
        Ok(Some(d)) => {
            let mut doc = serde_json::from_str::<Value>(&d).unwrap_or_default();
            // written before the real alert count (it gave the 500 listed as the count): redo it once
            if is_stale(&doc) {
                if let Ok(fresh) = investigate_case(&state, &ctx.scope(), &id).await {
                    doc = fresh;
                }
            }
            Json(json!({ "status": "ok", "investigation": doc })).into_response()
        }
        Ok(None) => Json(json!({ "status": "none" })).into_response(),
        Err(e) => bad(StatusCode::SERVICE_UNAVAILABLE, &e),
    }
}

/// An investigation whose evidence has no `alerts_listed` counted only the alerts it listed.
fn is_stale(doc: &Value) -> bool {
    doc["evidence"].as_array().is_some_and(|ev| ev.iter().any(|e| e["summary"].is_object() && e["summary"].get("alerts_listed").is_none()))
}

/// `POST /api/soar/cases/:id/investigation`: investigate (again) now.
pub async fn run(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Path(id): Path<String>) -> Response {
    match investigate_case(&state, &ctx.scope(), &id).await {
        Ok(d) => Json(json!({ "status": "ok", "investigation": d })).into_response(),
        Err(e) if e == "Case not found" => bad(StatusCode::NOT_FOUND, &e),
        Err(e) => bad(StatusCode::UNPROCESSABLE_ENTITY, &e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_investigations_are_redone() {
        assert!(is_stale(&json!({ "evidence": [{ "summary": { "alerts": 500 } }] })));
        assert!(!is_stale(&json!({ "evidence": [{ "summary": { "alerts": 812, "alerts_listed": 500 } }] })));
        assert!(!is_stale(&json!({ "evidence": [{ "summary": null }] })), "a failed investigation has no summary");
    }

    #[test]
    fn logins_decide_the_verdict() {
        let brute = Facts { alerts: 40, max_level: 10, failed_logins: 40, public_source: true, ..Default::default() };
        assert_eq!(rule_verdict(&brute).label, "attack_attempt", "many failures, no success");
        let broke_in = Facts { successful_logins: 1, success_after_failures: true, success_users: vec!["admin".into()], ..brute.clone() };
        let v = rule_verdict(&broke_in);
        assert_eq!(v.label, "compromised");
        assert!(v.reasons.iter().any(|r| r.contains("admin")));
        let normal = Facts { alerts: 2, max_level: 3, successful_logins: 2, ..Default::default() };
        assert_eq!(rule_verdict(&normal).label, "likely_benign", "an internal user logging in");
        let known = Facts { alerts: 1, max_level: 5, intel_hits: 2, public_source: true, ..Default::default() };
        assert_eq!(rule_verdict(&known).label, "malicious");
        let fp_before = Facts { alerts: 3, max_level: 7, precedents: vec!["False positive".into()], public_source: true, ..Default::default() };
        assert_eq!(rule_verdict(&fp_before).label, "likely_benign");
        assert_eq!(rule_verdict(&Facts { alerts: 1, max_level: 5, public_source: true, ..Default::default() }).label, "needs_review");
    }

    #[test]
    fn ai_reply_parsing() {
        let r = "Here you go:\n{\"label\": \"attack_attempt\", \"confidence\": 80, \"summary\": \"Brute force, no success.\", \"reasons\": [\"40 failures\"], \"next_steps\": [\"block\"]}";
        assert_eq!(ai_verdict(r).unwrap().label, "attack_attempt");
        assert!(ai_verdict("{\"label\": \"pwned\", \"confidence\": 80, \"summary\": \"x\", \"reasons\": []}").is_none(), "unknown label");
        assert!(ai_verdict("{\"label\": \"malicious\", \"confidence\": 180, \"summary\": \"x\", \"reasons\": []}").is_none(), "confidence over 100");
        assert!(ai_verdict("no json").is_none());
    }
}

#[cfg(test)]
mod challenge_tests {
    #[test]
    fn a_challenge_reply_is_read_and_an_empty_one_refused() {
        let c = super::ai_challenge("x {\"points\": [\"only one event\"], \"holds\": false, \"confidence\": 40, \"alternative\": \"admin task\"} y").unwrap();
        assert!(!c.holds && c.confidence == 40 && c.alternative == "admin task");
        assert!(super::ai_challenge("{\"points\": [], \"holds\": true, \"confidence\": 90}").is_none());
    }
}
