//! SOAR identity and mail actions (playbook actions and manual ones from the SOAR page):
//!
//! - **Entra ID** (Microsoft Graph, the client's Microsoft 365 connector app): disable a user
//!   (`accountEnabled = false`), enable it again, revoke its sign-in sessions (refresh tokens).
//! - **On-premises Active Directory**: the `disable-account` response program on a domain
//!   controller's agent (`net user <name> /active:no` there changes the domain account).
//! - **Email quarantine** (Microsoft 365): the message, found in the mailbox by its
//!   Internet-Message-ID, moves to Recoverable Items (out of the user's sight, kept); a restore
//!   moves it back to the inbox. Each one is a row of `siem_email_quarantine`.
//!
//! The user and the message come from the playbook (`user`, `mailbox` + `message_id`) or the
//! alert (Defender evidence, the sign-in's user, the Windows event's target user). Whether an
//! action runs at once or waits for an admin is decisions.rs's (`gate_action`).

use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Extension, Json,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::tenancy::AuthCtx;
use crate::AppState;

pub const DDL: &str = "CREATE TABLE IF NOT EXISTS siem_email_quarantine (id String, mailbox String, message_id String, internet_message_id String, subject String, sender String, status String, reason String, by String, at UInt64, version UInt64) ENGINE = ReplacingMergeTree(version) ORDER BY id";

/// The playbook actions this module runs.
pub const ACTIONS: [&str; 4] = ["entra_disable_user", "entra_revoke_sessions", "ad_disable_user", "quarantine_email"];

fn now() -> u64 {
    chrono::Utc::now().timestamp().max(0) as u64
}

fn reply(code: StatusCode, m: impl Into<String>) -> Response {
    (code, Json(json!({ "status": if code.is_success() { "ok" } else { "error" }, "message": m.into() }))).into_response()
}

// ───────────────────────── who and what, from the alert ─────────────────────────

fn str_at<'a>(v: &'a Value, path: &str) -> Option<&'a str> {
    v.pointer(path).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
}

/// The user an identity action is about: the playbook's `user`, else the alert's.
pub fn alert_user(alert: &Value, config: &Value) -> Option<String> {
    if let Some(u) = str_at(config, "/user") {
        return Some(u.to_string());
    }
    let evidence = alert.pointer("/data/microsoft/evidence").and_then(Value::as_array).and_then(|e| {
        e.iter().find_map(|x| str_at(x, "/userAccount/userPrincipalName").or_else(|| str_at(x, "/userAccount/accountName")))
    });
    [
        evidence,
        str_at(alert, "/data/microsoft/userPrincipalName"),
        str_at(alert, "/data/dstuser"),
        str_at(alert, "/data/win/eventdata/targetUserName"),
        str_at(alert, "/data/srcuser"),
        str_at(alert, "/data/win/eventdata/subjectUserName"),
    ]
    .into_iter()
    .flatten()
    .find(|u| *u != "-" && !u.ends_with('$'))
    .map(String::from)
}

/// A user principal name Graph may be called with (it goes into the URL path).
pub fn valid_upn(u: &str) -> bool {
    let mut parts = u.splitn(2, '@');
    let (Some(name), Some(domain)) = (parts.next(), parts.next()) else { return false };
    !name.is_empty()
        && domain.contains('.')
        && u.len() <= 254
        && u.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | '\'' | '+'))
}

/// A message to quarantine: (mailbox, Internet-Message-ID, subject, sender).
#[derive(Debug, Clone, PartialEq)]
pub struct Mail {
    pub mailbox: String,
    pub internet_message_id: String,
    pub subject: String,
    pub sender: String,
}

/// The playbook's `mailbox` + `message_id`, else each analysed message in the Defender alert's evidence.
pub fn alert_mails(alert: &Value, config: &Value) -> Vec<Mail> {
    if let (Some(m), Some(id)) = (str_at(config, "/mailbox"), str_at(config, "/message_id")) {
        return vec![Mail { mailbox: m.into(), internet_message_id: id.into(), subject: String::new(), sender: String::new() }];
    }
    alert
        .pointer("/data/microsoft/evidence")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|x| {
            Some(Mail {
                mailbox: str_at(x, "/recipientEmailAddress")?.to_string(),
                internet_message_id: str_at(x, "/internetMessageId")?.to_string(),
                subject: str_at(x, "/subject").unwrap_or("").to_string(),
                sender: str_at(x, "/senderEmailAddress").or_else(|| str_at(x, "/p1Sender/emailAddress")).unwrap_or("").to_string(),
            })
        })
        .collect()
}

/// An Internet-Message-ID as Graph's OData filter takes it (`<...@...>`, quotes doubled).
pub fn message_filter(id: &str) -> Option<String> {
    let id = id.trim();
    (id.len() <= 998 && id.contains('@') && !id.chars().any(|c| c.is_control())).then(|| format!("internetMessageId eq '{}'", id.replace('\'', "''")))
}

// ───────────────────────── Graph ─────────────────────────

async fn graph(state: &AppState, tenant: &str, method: reqwest::Method, path: &str, body: Option<Value>, query: &[(&str, &str)]) -> Result<Value, String> {
    let token = crate::microsoft::graph_token(state, tenant).await?;
    let mut req = crate::microsoft::graph_http().request(method, format!("{}{path}", crate::microsoft::graph_base())).bearer_auth(token).query(query);
    if let Some(b) = body {
        req = req.json(&b);
    }
    let r = req.send().await.map_err(|e| format!("Microsoft Graph: {e}"))?;
    let status = r.status();
    let v: Value = r.json().await.unwrap_or(Value::Null);
    if status.is_success() {
        return Ok(v);
    }
    let msg = v["error"]["message"].as_str().unwrap_or("no reason given");
    Err(match status.as_u16() {
        403 => format!("Microsoft refused (403): the connector's app needs the permission for this action (User.ReadWrite.All, User.RevokeSessions.All or Mail.ReadWrite, admin consent): {msg}"),
        404 => format!("Not found in Microsoft 365 (404): {msg}"),
        _ => format!("Microsoft Graph {status}: {msg}"),
    })
}

pub async fn entra_set_enabled(state: &AppState, tenant: &str, upn: &str, enabled: bool) -> Result<String, String> {
    if !valid_upn(upn) {
        return Err(format!("{upn} is not a user principal name (name@domain)"));
    }
    graph(state, tenant, reqwest::Method::PATCH, &format!("/users/{upn}"), Some(json!({ "accountEnabled": enabled })), &[]).await?;
    Ok(format!("Entra ID user {upn} {}", if enabled { "enabled" } else { "disabled" }))
}

pub async fn entra_revoke(state: &AppState, tenant: &str, upn: &str) -> Result<String, String> {
    if !valid_upn(upn) {
        return Err(format!("{upn} is not a user principal name (name@domain)"));
    }
    graph(state, tenant, reqwest::Method::POST, &format!("/users/{upn}/revokeSignInSessions"), None, &[]).await?;
    Ok(format!("Sign-in sessions of {upn} revoked: it has to sign in again everywhere"))
}

#[derive(Debug, Clone, Serialize, Deserialize, clickhouse::Row)]
pub struct Quarantined {
    pub id: String,
    pub mailbox: String,
    pub message_id: String,
    pub internet_message_id: String,
    pub subject: String,
    pub sender: String,
    /// quarantined | restored
    pub status: String,
    pub reason: String,
    pub by: String,
    pub at: u64,
    pub version: u64,
}

async fn store_row(state: &AppState, tenant: &str, row: &Quarantined) -> Result<(), String> {
    let mut ins = state.db.tenant_client(tenant).insert("siem_email_quarantine").map_err(|e| e.to_string())?;
    ins.write(row).await.map_err(|e| e.to_string())?;
    ins.end().await.map_err(|e| e.to_string())
}

/// Moves the message out of the mailbox into Recoverable Items and records it.
pub async fn quarantine(state: &AppState, tenant: &str, m: &Mail, by: &str, reason: &str) -> Result<String, String> {
    if !valid_upn(&m.mailbox) {
        return Err(format!("{} is not a mailbox address", m.mailbox));
    }
    let filter = message_filter(&m.internet_message_id).ok_or("Not an Internet-Message-ID")?;
    let found = graph(state, tenant, reqwest::Method::GET, &format!("/users/{}/messages", m.mailbox), None, &[("$filter", &filter), ("$select", "id,subject,from")]).await?;
    let list = found["value"].as_array().cloned().unwrap_or_default();
    if list.is_empty() {
        return Err(format!("The message is not in {}'s mailbox (already deleted or never delivered)", m.mailbox));
    }
    let mut moved = 0;
    for msg in &list {
        let Some(id) = msg["id"].as_str() else { continue };
        let r = graph(state, tenant, reqwest::Method::POST, &format!("/users/{}/messages/{id}/move", m.mailbox), Some(json!({ "destinationId": "recoverableitemsdeletions" })), &[]).await?;
        let row = Quarantined {
            id: uuid::Uuid::new_v4().simple().to_string(),
            mailbox: m.mailbox.clone(),
            message_id: r["id"].as_str().unwrap_or(id).to_string(),
            internet_message_id: m.internet_message_id.clone(),
            subject: if m.subject.is_empty() { msg["subject"].as_str().unwrap_or("").to_string() } else { m.subject.clone() },
            sender: if m.sender.is_empty() { msg["from"]["emailAddress"]["address"].as_str().unwrap_or("").to_string() } else { m.sender.clone() },
            status: "quarantined".into(),
            reason: reason.chars().take(300).collect(),
            by: by.into(),
            at: now(),
            version: chrono::Utc::now().timestamp_micros().max(0) as u64,
        };
        if let Err(e) = store_row(state, tenant, &row).await {
            tracing::warn!("email quarantine of {} not recorded: {e}", m.mailbox);
        }
        moved += 1;
    }
    Ok(format!("{moved} message(s) moved out of {}'s mailbox (Recoverable Items; restore from the SOAR page)", m.mailbox))
}

// ───────────────────────── one action ─────────────────────────

/// Runs identity or mail action `action` for `alert`: the run's detail, or why it did not run.
pub async fn run(state: &AppState, tenant: &str, action: &str, alert: &Value, config: &Value, by: &str) -> Result<String, String> {
    match action {
        "entra_disable_user" | "entra_revoke_sessions" => {
            let user = alert_user(alert, config).ok_or("The alert names no user, and the playbook sets none")?;
            if crate::decisions::is_protected_account(state, tenant, &user).await {
                return Err(format!("{user} is a protected account: never disabled"));
            }
            if action == "entra_disable_user" {
                let d = entra_set_enabled(state, tenant, &user, false).await?;
                // disabling alone leaves the tokens it already has: revoke them too
                Ok(match entra_revoke(state, tenant, &user).await {
                    Ok(_) => format!("{d}; its sessions revoked"),
                    Err(e) => format!("{d}; sessions not revoked: {e}"),
                })
            } else {
                entra_revoke(state, tenant, &user).await
            }
        }
        "ad_disable_user" => {
            let user = alert_user(alert, config).ok_or("The alert names no user, and the playbook sets none")?;
            let agent = config["dc_agent_id"].as_str().map(str::trim).filter(|a| !a.is_empty()).ok_or("The playbook names no domain controller agent (dc_agent_id)")?;
            let name = siem_active_response::edr::account_name(&user)?;
            if crate::decisions::is_protected_account(state, tenant, &name).await {
                return Err(format!("{name} is a protected account: never disabled"));
            }
            crate::provigil_manager::disable_account(agent, &name, false).await?;
            Ok(format!("Disable of account {name} sent to domain controller agent {agent}"))
        }
        "quarantine_email" => {
            let mails = alert_mails(alert, config);
            if mails.is_empty() {
                return Err("The alert names no email message (Defender evidence), and the playbook sets none".into());
            }
            let reason = format!("{} ({})", alert["rule"]["description"].as_str().unwrap_or("playbook"), by);
            let mut out = Vec::new();
            for m in mails.iter().take(50) {
                out.push(match quarantine(state, tenant, m, by, &reason).await {
                    Ok(d) => d,
                    Err(e) => format!("{}: {e}", m.mailbox),
                });
            }
            Ok(out.join("; "))
        }
        a => Err(format!("{a} is not an identity or mail action")),
    }
}

// ───────────────────────── API ─────────────────────────

/// `GET /api/v1/soar/email-quarantine`: the client's quarantined (and restored) messages.
pub async fn list(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>) -> Response {
    if !ctx.has_permission("soar") {
        return crate::tenancy::forbidden();
    }
    match state.db.tenant_client(&ctx.scope()).query("SELECT ?fields FROM siem_email_quarantine FINAL ORDER BY at DESC LIMIT 500").fetch_all::<Quarantined>().await {
        Ok(rows) => Json(json!({ "items": rows })).into_response(),
        Err(e) => reply(StatusCode::SERVICE_UNAVAILABLE, format!("The quarantine cannot be read: {e}")),
    }
}

/// `POST /api/v1/soar/email-quarantine/:id/restore`: the message back to the inbox (tenant admin).
pub async fn restore(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Path(id): Path<String>) -> Response {
    let tenant = ctx.scope();
    if !ctx.can_manage(&tenant) {
        return reply(StatusCode::FORBIDDEN, "Only a tenant admin restores quarantined email");
    }
    let row: Option<Quarantined> = state.db.tenant_client(&tenant).query("SELECT ?fields FROM siem_email_quarantine FINAL WHERE id = ?").bind(&id).fetch_optional().await.ok().flatten();
    let Some(mut row) = row else { return reply(StatusCode::NOT_FOUND, "No such quarantined message") };
    if row.status != "quarantined" {
        return reply(StatusCode::BAD_REQUEST, "This message was already restored");
    }
    if let Err(e) = graph(&state, &tenant, reqwest::Method::POST, &format!("/users/{}/messages/{}/move", row.mailbox, row.message_id), Some(json!({ "destinationId": "inbox" })), &[]).await {
        return reply(StatusCode::BAD_GATEWAY, e);
    }
    row.status = "restored".into();
    row.by = ctx.username.clone();
    row.at = now();
    row.version = chrono::Utc::now().timestamp_micros().max(0) as u64;
    if let Err(e) = store_row(&state, &tenant, &row).await {
        return reply(StatusCode::OK, format!("Restored to the inbox, but not recorded: {e}"));
    }
    reply(StatusCode::OK, format!("Restored to {}'s inbox", row.mailbox))
}

#[derive(Deserialize)]
pub struct IdentityBody {
    /// disable | enable | revoke
    action: String,
    /// entra | ad
    provider: String,
    user: String,
    #[serde(default)]
    agent_id: Option<String>,
}

/// `POST /api/v1/soar/identity`: a tenant admin disables, enables or signs out a user by hand
/// (recorded as a decision; protected accounts refused).
pub async fn manual(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Json(b): Json<IdentityBody>) -> Response {
    let tenant = ctx.scope();
    if !ctx.can_manage(&tenant) {
        return reply(StatusCode::FORBIDDEN, "Only a tenant admin acts on user accounts");
    }
    let user = b.user.trim().to_string();
    let action = format!("{}_{}_user", b.provider, b.action);
    // enabling an account again always works, as lifting a block does
    if b.action != "enable" {
        let tool = if b.provider == "ad" { "ad_disable_user" } else { "entra_disable_user" };
        if let Some(lacks) = provigil_common::soar::needs::action(tool, &crate::licence::modules_of(&state, &tenant)) {
            return reply(StatusCode::FORBIDDEN, provigil_common::soar::needs::refusal("This action", &lacks));
        }
    }
    if let Err(m) = crate::decisions::gate_action(&state, &tenant, &ctx.username, &action, &user, false, json!({ "manual": true, "user": user, "agent_id": b.agent_id })).await {
        return reply(StatusCode::FORBIDDEN, m.1);
    }
    let r = match (b.provider.as_str(), b.action.as_str()) {
        ("entra", "disable") => entra_set_enabled(&state, &tenant, &user, false).await,
        ("entra", "enable") => entra_set_enabled(&state, &tenant, &user, true).await,
        ("entra", "revoke") => entra_revoke(&state, &tenant, &user).await,
        ("ad", "disable" | "enable") => match (b.agent_id.as_deref().map(str::trim).filter(|a| !a.is_empty()), siem_active_response::edr::account_name(&user)) {
            (None, _) => Err("Pick the domain controller's agent".into()),
            (_, Err(e)) => Err(e),
            (Some(agent), Ok(name)) => crate::provigil_manager::disable_account(agent, &name, b.action == "enable").await.map(|_| format!("{} of {name} sent to agent {agent}", if b.action == "enable" { "Enable" } else { "Disable" })),
        },
        _ => Err("Unknown action: provider entra or ad; action disable, enable or revoke (Entra only)".into()),
    };
    tracing::info!("SOAR identity: {} {} {user} by {}: {r:?}", b.provider, b.action, ctx.username);
    match r {
        Ok(d) => reply(StatusCode::OK, d),
        Err(e) => reply(StatusCode::BAD_GATEWAY, e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_user_comes_from_the_playbook_then_the_alert() {
        let defender = json!({ "data": { "microsoft": { "evidence": [{ "deviceDnsName": "pc1" }, { "userAccount": { "userPrincipalName": "jo@corp.com" } }] } } });
        assert_eq!(alert_user(&defender, &json!({})).as_deref(), Some("jo@corp.com"));
        assert_eq!(alert_user(&defender, &json!({ "user": "ann@corp.com" })).as_deref(), Some("ann@corp.com"));
        let win = json!({ "data": { "win": { "eventdata": { "targetUserName": "jo", "subjectUserName": "DC01$" } } } });
        assert_eq!(alert_user(&win, &json!({})).as_deref(), Some("jo"));
        let machine = json!({ "data": { "win": { "eventdata": { "targetUserName": "-", "subjectUserName": "DC01$" } } } });
        assert_eq!(alert_user(&machine, &json!({})), None, "machine accounts and '-' are not users");
    }

    #[test]
    fn principal_names() {
        assert!(valid_upn("jo.smith@corp.onmicrosoft.com"));
        assert!(!valid_upn("jo"));
        assert!(!valid_upn("jo@corp"));
        assert!(!valid_upn("jo@corp.com/../../groups"));
        assert!(!valid_upn("jo smith@corp.com"));
    }

    #[test]
    fn messages_from_defender_evidence() {
        let a = json!({ "data": { "microsoft": { "evidence": [
            { "@odata.type": "#microsoft.graph.security.analyzedMessageEvidence", "recipientEmailAddress": "jo@corp.com", "internetMessageId": "<a1@evil.example>", "subject": "Invoice", "senderEmailAddress": "x@evil.example" },
            { "userAccount": { "userPrincipalName": "jo@corp.com" } }
        ] } } });
        let m = alert_mails(&a, &json!({}));
        assert_eq!(m, vec![Mail { mailbox: "jo@corp.com".into(), internet_message_id: "<a1@evil.example>".into(), subject: "Invoice".into(), sender: "x@evil.example".into() }]);
        assert_eq!(alert_mails(&a, &json!({ "mailbox": "ann@corp.com", "message_id": "<b@x.y>" }))[0].mailbox, "ann@corp.com");
        assert!(alert_mails(&json!({}), &json!({})).is_empty());
        assert_eq!(message_filter("<it's@x.y>").unwrap(), "internetMessageId eq '<it''s@x.y>'");
        assert!(message_filter("no-at-sign").is_none());
    }
}
