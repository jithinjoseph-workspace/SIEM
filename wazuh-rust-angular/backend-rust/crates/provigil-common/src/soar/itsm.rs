//! Ticketing (ITSM): a SOAR action or a case opens a ticket in the client's Jira or ServiceNow.
//!
//! - **Jira** (Cloud or Data Center): `POST {base_url}/rest/api/2/issue`. Cloud signs in with the
//!   account's email and an API token (basic); Data Center with a personal access token (bearer,
//!   when no email is set). Integration config: `base_url, email, api_token, project_key,
//!   issue_type` (default "Task").
//! - **ServiceNow**: `POST {instance_url}/api/now/table/incident` with a user and password (basic).
//!   Config: `instance_url, username, password, assignment_group` (optional, a group's sys_id or name).
//!
//! Returns the ticket's key and its link. One way only: the ticket's own status is not read back.
//! shortcut: no status sync from the ITSM back to the case; add a poll of the ticket when a client asks.

use reqwest::Client;
use serde_json::{json, Value};
use std::time::Duration;

/// What a ticket says.
#[derive(Debug, Clone, Default)]
pub struct Ticket {
    pub summary: String,
    pub description: String,
    /// CRITICAL | HIGH | MEDIUM | LOW | INFO
    pub severity: String,
    /// Our case number or alert id, so the ticket points back.
    pub reference: String,
}

/// A created ticket: its key (Jira `SOC-12`, ServiceNow `INC0010001`) and its link.
#[derive(Debug, Clone, PartialEq)]
pub struct Created {
    pub key: String,
    pub url: String,
}

fn s<'a>(c: &'a Value, k: &str) -> &'a str {
    c[k].as_str().map(str::trim).unwrap_or("")
}

fn base(url: &str) -> Result<String, String> {
    let u = url.trim().trim_end_matches('/');
    if !u.starts_with("https://") && !u.starts_with("http://") {
        return Err("The ticketing URL must start with https://".into());
    }
    Ok(u.to_string())
}

fn http() -> Client {
    Client::builder().timeout(Duration::from_secs(20)).build().unwrap_or_default()
}

/// Jira's priority name for a severity (Jira's default scheme).
pub fn jira_priority(sev: &str) -> &'static str {
    match sev {
        "CRITICAL" => "Highest",
        "HIGH" => "High",
        "MEDIUM" => "Medium",
        "LOW" => "Low",
        _ => "Lowest",
    }
}

/// ServiceNow's (impact, urgency) for a severity: 1 high, 2 medium, 3 low.
pub fn snow_impact_urgency(sev: &str) -> (u8, u8) {
    match sev {
        "CRITICAL" => (1, 1),
        "HIGH" => (2, 1),
        "MEDIUM" => (2, 2),
        _ => (3, 3),
    }
}

/// The Jira issue body (fields only; no priority when the config says `no_priority`, since some
/// projects do not have the priority field on their screen).
pub fn jira_body(cfg: &Value, t: &Ticket) -> Value {
    let mut fields = json!({
        "project": { "key": s(cfg, "project_key") },
        "issuetype": { "name": if s(cfg, "issue_type").is_empty() { "Task" } else { s(cfg, "issue_type") } },
        "summary": t.summary.chars().take(250).collect::<String>(),
        "description": format!("{}\n\nProVigil reference: {}", t.description, t.reference),
        "labels": ["provigil", "security"],
    });
    if cfg["no_priority"] != json!(true) {
        fields["priority"] = json!({ "name": jira_priority(&t.severity) });
    }
    json!({ "fields": fields })
}

pub fn snow_body(cfg: &Value, t: &Ticket) -> Value {
    let (impact, urgency) = snow_impact_urgency(&t.severity);
    let mut b = json!({
        "short_description": t.summary.chars().take(160).collect::<String>(),
        "description": format!("{}\n\nProVigil reference: {}", t.description, t.reference),
        "impact": impact.to_string(),
        "urgency": urgency.to_string(),
        "category": "security",
        "correlation_id": t.reference,
        "correlation_display": "ProVigil",
    });
    if !s(cfg, "assignment_group").is_empty() {
        b["assignment_group"] = json!(s(cfg, "assignment_group"));
    }
    b
}

async fn check(url: &str) -> Result<(), String> {
    super::check_url(url).await
}

/// Opens a Jira issue.
pub async fn jira_create(cfg: &Value, t: &Ticket) -> Result<Created, String> {
    let b = base(s(cfg, "base_url"))?;
    if s(cfg, "project_key").is_empty() || s(cfg, "api_token").is_empty() {
        return Err("Jira needs base_url, project_key and api_token".into());
    }
    let url = format!("{b}/rest/api/2/issue");
    check(&url).await?;
    let req = http().post(&url).json(&jira_body(cfg, t));
    let req = if s(cfg, "email").is_empty() { req.bearer_auth(s(cfg, "api_token")) } else { req.basic_auth(s(cfg, "email"), Some(s(cfg, "api_token"))) };
    let r = req.send().await.map_err(|e| format!("Jira request failed: {e}"))?;
    let status = r.status();
    let v: Value = r.json().await.unwrap_or_default();
    match v["key"].as_str() {
        Some(k) if status.is_success() => Ok(Created { key: k.to_string(), url: format!("{b}/browse/{k}") }),
        _ => Err(format!("Jira refused ({status}): {}", jira_error(&v))),
    }
}

fn jira_error(v: &Value) -> String {
    let mut m: Vec<String> = v["errorMessages"].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)).collect();
    if let Some(o) = v["errors"].as_object() {
        m.extend(o.iter().map(|(k, x)| format!("{k}: {}", x.as_str().unwrap_or(""))));
    }
    if m.is_empty() { "no reason given".into() } else { m.join("; ") }
}

/// Opens a ServiceNow incident.
pub async fn snow_create(cfg: &Value, t: &Ticket) -> Result<Created, String> {
    let b = base(s(cfg, "instance_url"))?;
    if s(cfg, "username").is_empty() || s(cfg, "password").is_empty() {
        return Err("ServiceNow needs instance_url, username and password".into());
    }
    let url = format!("{b}/api/now/table/incident");
    check(&url).await?;
    let r = http()
        .post(&url)
        .basic_auth(s(cfg, "username"), Some(s(cfg, "password")))
        .header("Accept", "application/json")
        .json(&snow_body(cfg, t))
        .send()
        .await
        .map_err(|e| format!("ServiceNow request failed: {e}"))?;
    let status = r.status();
    let v: Value = r.json().await.unwrap_or_default();
    match (v["result"]["number"].as_str(), v["result"]["sys_id"].as_str()) {
        (Some(n), Some(id)) if status.is_success() => Ok(Created { key: n.to_string(), url: format!("{b}/nav_to.do?uri=incident.do?sys_id={id}") }),
        _ => Err(format!("ServiceNow refused ({status}): {}", v["error"]["message"].as_str().or(v["error"]["detail"].as_str()).unwrap_or("no reason given"))),
    }
}

/// Opens a ticket on the integration of `kind` ("jira" or "servicenow").
pub async fn create(kind: &str, cfg: &Value, t: &Ticket) -> Result<Created, String> {
    match kind {
        "jira" => jira_create(cfg, t).await,
        "servicenow" => snow_create(cfg, t).await,
        k => Err(format!("{k} is not a ticketing integration")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t() -> Ticket {
        Ticket { summary: "Brute force on DC01".into(), description: "12 failed logons".into(), severity: "HIGH".into(), reference: "INC-2026-7".into() }
    }

    #[test]
    fn jira_issue_fields() {
        let b = jira_body(&json!({ "project_key": "SOC" }), &t());
        assert_eq!(b["fields"]["project"]["key"], "SOC");
        assert_eq!(b["fields"]["issuetype"]["name"], "Task");
        assert_eq!(b["fields"]["priority"]["name"], "High");
        assert!(b["fields"]["description"].as_str().unwrap().ends_with("ProVigil reference: INC-2026-7"));
        assert!(jira_body(&json!({ "project_key": "SOC", "no_priority": true }), &t())["fields"]["priority"].is_null());
    }

    #[test]
    fn servicenow_incident_fields() {
        let b = snow_body(&json!({ "assignment_group": "SecOps" }), &t());
        assert_eq!((b["impact"].as_str(), b["urgency"].as_str()), (Some("2"), Some("1")));
        assert_eq!(b["assignment_group"], "SecOps");
        assert_eq!(b["correlation_id"], "INC-2026-7");
        assert!(snow_body(&json!({}), &t())["assignment_group"].is_null());
    }

    #[test]
    fn urls_and_missing_settings() {
        assert!(base("ftp://x").is_err());
        assert_eq!(base("https://acme.atlassian.net/").unwrap(), "https://acme.atlassian.net");
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        assert!(rt.block_on(jira_create(&json!({ "base_url": "https://x.example" }), &t())).unwrap_err().contains("needs"));
        assert!(rt.block_on(snow_create(&json!({ "instance_url": "https://x.example" }), &t())).unwrap_err().contains("needs"));
        assert!(rt.block_on(create("pagerduty", &json!({}), &t())).is_err());
    }
}
