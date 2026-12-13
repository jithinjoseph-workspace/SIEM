//! Support requests (`ndr.support_messages` + `ndr.support_replies`):
//! - Analysts / users submit tickets and follow up in-thread or mark resolved.
//! - Tenant admins manage org tickets, add internal notes, forward to super admin, or submit direct platform tickets.
//! - Super admins triage escalated tenant tickets and `default` client tickets.

use axum::extract::{Extension, Path, State};
use axum::Json;
use serde_json::{json, Value};
use std::time::Duration;
use tokio::sync::OnceCell;

use crate::tenancy::AuthCtx;
use crate::AppState;

static SCHEMA_READY: OnceCell<()> = OnceCell::const_new();

const SELECT: &str = "SELECT id, tenant_id, sender_username, sender_role, subject, category, message, \
    status, admin_reply, replied_by, forwarded, forwarded_by, deleted, \
    priority, context_ref, assigned_to, resolved_by, reply_count, \
    toString(created_at) AS created_at, toString(activity_at) AS updated_at, \
    if(isNull(replied_at), '', toString(assumeNotNull(replied_at))) AS replied_at, \
    if(isNull(forwarded_at), '', toString(assumeNotNull(forwarded_at))) AS forwarded_at \
    FROM ndr.support_messages FINAL";
const TIMEOUT: Duration = Duration::from_secs(8);

#[derive(clickhouse::Row, serde::Deserialize)]
struct Row {
    id: String,
    tenant_id: String,
    sender_username: String,
    sender_role: String,
    subject: String,
    category: String,
    message: String,
    status: String,
    admin_reply: String,
    replied_by: String,
    forwarded: u8,
    forwarded_by: String,
    deleted: u8,
    priority: String,
    context_ref: String,
    assigned_to: String,
    resolved_by: String,
    reply_count: u32,
    created_at: String,
    updated_at: String,
    replied_at: String,
    forwarded_at: String,
}

#[derive(clickhouse::Row, serde::Deserialize)]
struct ReplyRow {
    id: String,
    ticket_id: String,
    tenant_id: String,
    author_username: String,
    author_role: String,
    body: String,
    is_internal: u8,
    created_at: String,
}

fn to_json(r: Row) -> Value {
    json!({
        "id": r.id, "tenant_id": r.tenant_id, "sender_username": r.sender_username, "sender_role": r.sender_role,
        "subject": r.subject, "category": r.category, "message": r.message, "status": r.status,
        "admin_reply": r.admin_reply, "replied_by": r.replied_by, "forwarded": r.forwarded,
        "forwarded_by": r.forwarded_by, "deleted": r.deleted,
        "priority": if r.priority.is_empty() { "normal" } else { &r.priority },
        "context_ref": r.context_ref, "assigned_to": r.assigned_to, "resolved_by": r.resolved_by,
        "reply_count": r.reply_count,
        "created_at": r.created_at, "updated_at": r.updated_at, "replied_at": r.replied_at, "forwarded_at": r.forwarded_at,
    })
}

fn reply_to_json(r: ReplyRow) -> Value {
    json!({
        "id": r.id,
        "ticket_id": r.ticket_id,
        "tenant_id": r.tenant_id,
        "author_username": r.author_username,
        "author_role": r.author_role,
        "body": r.body,
        "is_internal": r.is_internal == 1,
        "created_at": r.created_at,
    })
}

fn is_super(ctx: &AuthCtx) -> bool {
    ctx.role == "super_admin" || ctx.role == "admin"
}

/// Who may review, answer or delete a request: the super admin a forwarded request or one of the
/// `default` client; a tenant admin their own client's.
fn can_manage(ctx: &AuthCtx, tenant_id: &str, forwarded: u8) -> bool {
    if is_super(ctx) {
        return forwarded == 1 || tenant_id == "default";
    }
    ctx.role == "tenant_admin" && ctx.tenant_id == tenant_id
}

fn can_view(ctx: &AuthCtx, tenant_id: &str, sender: &str, forwarded: u8) -> bool {
    can_manage(ctx, tenant_id, forwarded) || (ctx.tenant_id == tenant_id && ctx.username == sender)
}

fn error(m: impl Into<String>) -> Json<Value> {
    Json(json!({ "status": "error", "message": m.into() }))
}

fn utc_now() -> String {
    chrono::Utc::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

fn normalize_priority(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "low" => "low",
        "high" => "high",
        "urgent" | "critical" => "urgent",
        _ => "normal",
    }
}

fn normalize_status(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "open" => Some("open"),
        "reviewed" => Some("reviewed"),
        "in_progress" | "in progress" => Some("in_progress"),
        "replied" => Some("replied"),
        "resolved" => Some("resolved"),
        "closed" => Some("closed"),
        _ => None,
    }
}

async fn ensure_schema(state: &AppState) {
    // a failed start is tried again on the next request
    let ready = SCHEMA_READY
        .get_or_try_init(|| async {
            let db = state.db.root();
            let ddls = [
                "ALTER TABLE ndr.support_messages ADD COLUMN IF NOT EXISTS priority String DEFAULT 'normal'",
                "ALTER TABLE ndr.support_messages ADD COLUMN IF NOT EXISTS context_ref String DEFAULT ''",
                "ALTER TABLE ndr.support_messages ADD COLUMN IF NOT EXISTS assigned_to String DEFAULT ''",
                "ALTER TABLE ndr.support_messages ADD COLUMN IF NOT EXISTS resolved_by String DEFAULT ''",
                "ALTER TABLE ndr.support_messages ADD COLUMN IF NOT EXISTS reply_count UInt32 DEFAULT 0",
                // updated_at is the table's version column, which ClickHouse never lets an UPDATE change
                "ALTER TABLE ndr.support_messages ADD COLUMN IF NOT EXISTS activity_at DateTime DEFAULT updated_at",
                "CREATE TABLE IF NOT EXISTS ndr.support_replies (
                    id String,
                    ticket_id String,
                    tenant_id String,
                    author_username String,
                    author_role String,
                    body String,
                    is_internal UInt8 DEFAULT 0,
                    created_at DateTime DEFAULT now()
                ) ENGINE = MergeTree()
                ORDER BY (ticket_id, created_at, id)",
            ];
            for sql in ddls {
                tokio::time::timeout(TIMEOUT, db.query(&provigil_common::ddl::on_cluster(sql)).execute())
                    .await
                    .map_err(|_| "timed out".to_string())?
                    .map_err(|e| e.to_string())?;
            }
            Ok::<(), String>(())
        })
        .await;
    if let Err(e) = ready {
        tracing::warn!("support tables: {e}");
    }
}

/// `GET /api/support/messages`
pub async fn list(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>) -> Json<Value> {
    ensure_schema(&state).await;
    let db = state.db.root();
    let q = if is_super(&ctx) {
        db.query(&format!("{SELECT} WHERE deleted = 0 AND (forwarded = 1 OR tenant_id = 'default') ORDER BY activity_at DESC"))
    } else if ctx.role == "tenant_admin" {
        db.query(&format!("{SELECT} WHERE tenant_id = ? AND deleted = 0 ORDER BY activity_at DESC")).bind(&ctx.tenant_id)
    } else {
        db.query(&format!("{SELECT} WHERE tenant_id = ? AND sender_username = ? AND deleted = 0 ORDER BY activity_at DESC"))
            .bind(&ctx.tenant_id)
            .bind(&ctx.username)
    };
    match tokio::time::timeout(TIMEOUT, q.fetch_all::<Row>()).await {
        Ok(Ok(rows)) => Json(json!({ "status": "ok", "messages": rows.into_iter().map(to_json).collect::<Vec<_>>() })),
        Ok(Err(e)) => Json(json!({ "status": "error", "message": e.to_string(), "messages": [] })),
        Err(_) => Json(json!({ "status": "error", "message": "Support messages request timed out", "messages": [] })),
    }
}

/// `GET /api/support/stats`
pub async fn stats(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>) -> Json<Value> {
    ensure_schema(&state).await;
    let db = state.db.root();
    let q = if is_super(&ctx) {
        db.query(&format!("{SELECT} WHERE deleted = 0 AND (forwarded = 1 OR tenant_id = 'default')"))
    } else if ctx.role == "tenant_admin" {
        db.query(&format!("{SELECT} WHERE tenant_id = ? AND deleted = 0")).bind(&ctx.tenant_id)
    } else {
        db.query(&format!("{SELECT} WHERE tenant_id = ? AND sender_username = ? AND deleted = 0"))
            .bind(&ctx.tenant_id)
            .bind(&ctx.username)
    };
    match tokio::time::timeout(TIMEOUT, q.fetch_all::<Row>()).await {
        Ok(Ok(rows)) => {
            let total = rows.len();
            let open = rows.iter().filter(|r| r.status == "open" || r.status == "forwarded").count();
            let in_progress = rows.iter().filter(|r| r.status == "reviewed" || r.status == "in_progress").count();
            let replied = rows.iter().filter(|r| r.status == "replied").count();
            let resolved = rows.iter().filter(|r| r.status == "resolved" || r.status == "closed").count();
            let urgent = rows.iter().filter(|r| (r.priority == "urgent" || r.priority == "high") && r.status != "resolved" && r.status != "closed").count();
            let forwarded = rows.iter().filter(|r| r.forwarded == 1).count();
            Json(json!({
                "status": "ok",
                "stats": {
                    "total": total, "open": open, "in_progress": in_progress,
                    "replied": replied, "resolved": resolved, "urgent": urgent, "forwarded": forwarded
                }
            }))
        }
        Ok(Err(e)) => error(e.to_string()),
        Err(_) => error("Support stats request timed out"),
    }
}

/// `POST /api/support/messages` `{subject, category, message, priority?, context_ref?}`
pub async fn create(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Json(p): Json<Value>) -> Json<Value> {
    ensure_schema(&state).await;
    let subject = p["subject"].as_str().unwrap_or("").trim();
    let category = p["category"].as_str().unwrap_or("General").trim();
    let message = p["message"].as_str().unwrap_or("").trim();
    let priority = normalize_priority(p["priority"].as_str().unwrap_or("normal"));
    let context_ref = p["context_ref"].as_str().unwrap_or("").trim();
    if subject.is_empty() || message.is_empty() {
        return error("Subject and message are required");
    }
    if subject.len() > 300 || message.len() > 20_000 || category.len() > 100 || context_ref.len() > 300 {
        return error("Subject, category, context or message is too long");
    }
    let id = uuid::Uuid::new_v4().to_string();
    // Tenant admins submitting a ticket escalate directly to the super admin queue.
    let direct_escalate: u8 = if ctx.role == "tenant_admin" { 1 } else { 0 };
    let fwd_by = if direct_escalate == 1 { ctx.username.as_str() } else { "" };
    let q = state
        .db
        .root()
        .query("INSERT INTO ndr.support_messages (id, tenant_id, sender_username, sender_role, subject, category, message, priority, context_ref, forwarded, forwarded_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id)
        .bind(&ctx.tenant_id)
        .bind(&ctx.username)
        .bind(&ctx.role)
        .bind(subject)
        .bind(if category.is_empty() { "General" } else { category })
        .bind(message)
        .bind(priority)
        .bind(context_ref)
        .bind(direct_escalate)
        .bind(fwd_by);
    match tokio::time::timeout(TIMEOUT, q.execute()).await {
        Ok(Ok(())) => Json(json!({ "status": "ok", "id": id, "message": "Support request sent" })),
        Ok(Err(e)) => error(e.to_string()),
        Err(_) => error("Support request timed out"),
    }
}

/// The request's (tenant, sender, forwarded), or the error answer.
async fn scope(state: &AppState, id: &str, what: &str) -> Result<(String, String, u8), Json<Value>> {
    let q = state.db.root().query("SELECT tenant_id, sender_username, forwarded FROM ndr.support_messages FINAL WHERE id = ? AND deleted = 0 LIMIT 1").bind(id);
    match tokio::time::timeout(TIMEOUT, q.fetch_all::<(String, String, u8)>()).await {
        Ok(Ok(rows)) => rows.into_iter().next().ok_or_else(|| error("Support message not found")),
        Ok(Err(e)) => Err(error(e.to_string())),
        Err(_) => Err(error(format!("Support {what} timed out"))),
    }
}

async fn mutate(state: &AppState, sql: &str, binds: &[&str], what: &str) -> Result<(), Json<Value>> {
    let mut q = state.db.root().query(sql);
    for b in binds {
        q = q.bind(*b);
    }
    match tokio::time::timeout(TIMEOUT, q.execute()).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(error(e.to_string())),
        Err(_) => Err(error(format!("Support {what} timed out"))),
    }
}

/// `GET /api/support/messages/:id/thread`
pub async fn thread(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Path(id): Path<String>) -> Json<Value> {
    ensure_schema(&state).await;
    let (tenant, sender, fwd) = match scope(&state, &id, "thread").await {
        Ok(s) => s,
        Err(e) => return e,
    };
    if !can_view(&ctx, &tenant, &sender, fwd) {
        return error("Forbidden");
    }
    let manager = can_manage(&ctx, &tenant, fwd) || is_super(&ctx) || ctx.role == "tenant_admin";
    let sql = if manager {
        "SELECT id, ticket_id, tenant_id, author_username, author_role, body, is_internal, toString(created_at) AS created_at \
         FROM ndr.support_replies WHERE ticket_id = ? ORDER BY created_at ASC"
    } else {
        "SELECT id, ticket_id, tenant_id, author_username, author_role, body, is_internal, toString(created_at) AS created_at \
         FROM ndr.support_replies WHERE ticket_id = ? AND is_internal = 0 ORDER BY created_at ASC"
    };
    let q = state.db.root().query(sql).bind(&id);
    match tokio::time::timeout(TIMEOUT, q.fetch_all::<ReplyRow>()).await {
        Ok(Ok(rows)) => {
            let mut replies: Vec<Value> = rows.into_iter().map(reply_to_json).collect();
            // Backfill legacy single `admin_reply` if no thread rows exist yet.
            if replies.is_empty() {
                let leg = state.db.root()
                    .query("SELECT admin_reply, replied_by, if(isNull(replied_at), '', toString(assumeNotNull(replied_at))) AS replied_at FROM ndr.support_messages FINAL WHERE id = ? LIMIT 1")
                    .bind(&id);
                if let Ok(Ok(legacy)) = tokio::time::timeout(TIMEOUT, leg.fetch_all::<(String, String, String)>()).await {
                    if let Some((body, by, at)) = legacy.into_iter().next() {
                        if !body.trim().is_empty() {
                            replies.push(json!({
                                "id": format!("legacy-{id}"),
                                "ticket_id": id,
                                "tenant_id": tenant,
                                "author_username": if by.is_empty() { "admin" } else { &by },
                                "author_role": "admin",
                                "body": body,
                                "is_internal": false,
                                "created_at": at,
                            }));
                        }
                    }
                }
            }
            Json(json!({ "status": "ok", "replies": replies }))
        }
        Ok(Err(e)) => error(e.to_string()),
        Err(_) => error("Support thread request timed out"),
    }
}

/// `POST /api/support/messages/:id/review`
pub async fn review(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Path(id): Path<String>) -> Json<Value> {
    ensure_schema(&state).await;
    let (tenant, _, fwd) = match scope(&state, &id, "lookup").await {
        Ok(s) => s,
        Err(e) => return e,
    };
    if !can_manage(&ctx, &tenant, fwd) {
        return error("Forbidden");
    }
    match mutate(&state, "ALTER TABLE ndr.support_messages UPDATE status = 'reviewed', activity_at = toDateTime(?, 'UTC') WHERE id = ? SETTINGS mutations_sync=1", &[&utc_now(), &id], "review").await {
        Ok(()) => Json(json!({ "status": "ok", "message": "Support request marked reviewed" })),
        Err(e) => e,
    }
}

/// `POST /api/support/messages/:id/reply` `{reply, is_internal?}`
pub async fn reply(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Path(id): Path<String>, Json(p): Json<Value>) -> Json<Value> {
    ensure_schema(&state).await;
    let text = p["reply"].as_str().unwrap_or("").trim();
    if text.is_empty() {
        return error("Reply is required");
    }
    if text.len() > 20_000 {
        return error("Reply is too long");
    }
    let (tenant, sender, fwd) = match scope(&state, &id, "lookup").await {
        Ok(s) => s,
        Err(e) => return e,
    };
    let manager = can_manage(&ctx, &tenant, fwd);
    let requester = ctx.tenant_id == tenant && ctx.username == sender;
    if !manager && !requester {
        return error("Forbidden");
    }
    let is_internal: u8 = if manager && p["is_internal"].as_bool().unwrap_or(false) { 1 } else { 0 };
    let reply_id = uuid::Uuid::new_v4().to_string();
    let now = utc_now();

    let ins = state
        .db
        .root()
        .query("INSERT INTO ndr.support_replies (id, ticket_id, tenant_id, author_username, author_role, body, is_internal) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(&reply_id)
        .bind(&id)
        .bind(&tenant)
        .bind(&ctx.username)
        .bind(&ctx.role)
        .bind(text)
        .bind(is_internal);

    if let Err(e) = tokio::time::timeout(TIMEOUT, ins.execute()).await.map_err(|_| error("Reply timed out")).and_then(|r| r.map_err(|e| error(e.to_string()))) {
        return e;
    }

    let update_res = if is_internal == 1 {
        mutate(
            &state,
            "ALTER TABLE ndr.support_messages UPDATE reply_count = reply_count + 1, activity_at = toDateTime(?, 'UTC') WHERE id = ? SETTINGS mutations_sync=1",
            &[&now, &id],
            "reply",
        )
        .await
    } else if manager {
        mutate(
            &state,
            "ALTER TABLE ndr.support_messages UPDATE admin_reply = ?, replied_by = ?, replied_at = toDateTime(?, 'UTC'), status = 'replied', reply_count = reply_count + 1, activity_at = toDateTime(?, 'UTC') WHERE id = ? SETTINGS mutations_sync=1",
            &[text, &ctx.username, &now, &now, &id],
            "reply",
        )
        .await
    } else {
        mutate(
            &state,
            "ALTER TABLE ndr.support_messages UPDATE status = 'open', reply_count = reply_count + 1, activity_at = toDateTime(?, 'UTC') WHERE id = ? SETTINGS mutations_sync=1",
            &[&now, &id],
            "reply",
        )
        .await
    };

    match update_res {
        Ok(()) => Json(json!({ "status": "ok", "id": reply_id, "message": if is_internal == 1 { "Internal note added" } else { "Reply sent" } })),
        Err(e) => e,
    }
}

/// `POST /api/support/messages/:id/status` `{status?, priority?, assigned_to?}`
pub async fn update_status(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Path(id): Path<String>, Json(p): Json<Value>) -> Json<Value> {
    ensure_schema(&state).await;
    let (tenant, sender, fwd) = match scope(&state, &id, "status").await {
        Ok(s) => s,
        Err(e) => return e,
    };
    let manager = can_manage(&ctx, &tenant, fwd);
    let requester = ctx.tenant_id == tenant && ctx.username == sender;
    if !manager && !requester {
        return error("Forbidden");
    }

    let now = utc_now();
    if let Some(raw_status) = p["status"].as_str() {
        let Some(status) = normalize_status(raw_status) else {
            return error("Invalid status");
        };
        if !manager && status != "resolved" && status != "open" {
            return error("Only managers can set this status");
        }
        let resolved_by = if status == "resolved" || status == "closed" { ctx.username.as_str() } else { "" };
        if let Err(e) = mutate(
            &state,
            "ALTER TABLE ndr.support_messages UPDATE status = ?, resolved_by = ?, activity_at = toDateTime(?, 'UTC') WHERE id = ? SETTINGS mutations_sync=1",
            &[status, resolved_by, &now, &id],
            "status",
        )
        .await
        {
            return e;
        }
    }

    if manager {
        if let Some(raw_prio) = p["priority"].as_str() {
            let prio = normalize_priority(raw_prio);
            if let Err(e) = mutate(
                &state,
                "ALTER TABLE ndr.support_messages UPDATE priority = ?, activity_at = toDateTime(?, 'UTC') WHERE id = ? SETTINGS mutations_sync=1",
                &[prio, &now, &id],
                "priority",
            )
            .await
            {
                return e;
            }
        }
        if let Some(assigned) = p["assigned_to"].as_str() {
            let assigned = assigned.trim();
            if assigned.len() <= 100 {
                if let Err(e) = mutate(
                    &state,
                    "ALTER TABLE ndr.support_messages UPDATE assigned_to = ?, activity_at = toDateTime(?, 'UTC') WHERE id = ? SETTINGS mutations_sync=1",
                    &[assigned, &now, &id],
                    "assign",
                )
                .await
                {
                    return e;
                }
            }
        }
    }

    Json(json!({ "status": "ok", "message": "Ticket updated" }))
}

/// `POST /api/support/messages/:id/forward`: a tenant admin passes a request to the super admin.
pub async fn forward(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Path(id): Path<String>, body: Option<Json<Value>>) -> Json<Value> {
    ensure_schema(&state).await;
    if ctx.role != "tenant_admin" {
        return error("Only tenant admins can forward support requests");
    }
    let (tenant, _, _) = match scope(&state, &id, "lookup").await {
        Ok(s) => s,
        Err(e) => return e,
    };
    if tenant != ctx.tenant_id {
        return error("Forbidden");
    }
    let now = utc_now();
    if let Some(Json(p)) = body {
        let note = p["note"].as_str().unwrap_or("").trim();
        if !note.is_empty() && note.len() <= 5000 {
            let rid = uuid::Uuid::new_v4().to_string();
            let _ = state.db.root()
                .query("INSERT INTO ndr.support_replies (id, ticket_id, tenant_id, author_username, author_role, body, is_internal) VALUES (?, ?, ?, ?, ?, ?, 1)")
                .bind(&rid)
                .bind(&id)
                .bind(&tenant)
                .bind(&ctx.username)
                .bind(&ctx.role)
                .bind(format!("Escalation note: {note}"))
                .execute()
                .await;
        }
    }
    let sql = "ALTER TABLE ndr.support_messages UPDATE forwarded = 1, forwarded_by = ?, forwarded_at = toDateTime(?, 'UTC'), status = 'forwarded', activity_at = toDateTime(?, 'UTC') WHERE id = ? SETTINGS mutations_sync=1";
    match mutate(&state, sql, &[&ctx.username, &now, &now, &id], "forward").await {
        Ok(()) => Json(json!({ "status": "ok", "message": "Support request forwarded to super admin" })),
        Err(e) => e,
    }
}

/// `DELETE /api/support/messages/:id` (kept, marked deleted)
pub async fn delete(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Path(id): Path<String>) -> Json<Value> {
    ensure_schema(&state).await;
    let (tenant, _, fwd) = match scope(&state, &id, "delete").await {
        Ok(s) => s,
        Err(e) => return e,
    };
    if !can_manage(&ctx, &tenant, fwd) {
        return error("Forbidden");
    }
    match mutate(&state, "ALTER TABLE ndr.support_messages UPDATE deleted = 1, status = 'deleted' WHERE id = ? SETTINGS mutations_sync=1", &[&id], "delete").await {
        Ok(()) => Json(json!({ "status": "ok", "message": "Support request deleted" })),
        Err(e) => e,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(role: &str, tenant: &str) -> AuthCtx {
        AuthCtx { username: "u".into(), role: role.into(), tenant_id: tenant.into(), permissions: vec![], features: vec![], requested_tenant: None }
    }

    #[test]
    fn who_manages_a_request() {
        assert!(can_manage(&ctx("super_admin", "default"), "acm", 1), "forwarded: the super admin");
        assert!(!can_manage(&ctx("super_admin", "default"), "acm", 0), "not forwarded: the client's own admin");
        assert!(can_manage(&ctx("super_admin", "default"), "default", 0), "the default client's: the super admin");
        assert!(can_manage(&ctx("tenant_admin", "acm"), "acm", 0));
        assert!(!can_manage(&ctx("tenant_admin", "acm"), "other", 1), "never another client's");
        assert!(!can_manage(&ctx("analyst", "acm"), "acm", 0), "analysts only ask");
    }

    #[test]
    fn requester_can_view_own_ticket() {
        assert!(can_view(&ctx("analyst", "acm"), "acm", "u", 0));
        assert!(!can_view(&ctx("analyst", "acm"), "acm", "other", 0));
    }

    /// Every step of a request against real tables (a throwaway ClickHouse: PV_BENCH_CLICKHOUSE).
    #[tokio::test]
    #[ignore]
    async fn a_request_from_question_to_resolved() {
        let state = crate::test_state::state().await;
        // as ndr/config/clickhouse/init.sql makes it: updated_at is the version column
        for sql in ["CREATE DATABASE IF NOT EXISTS ndr", "CREATE TABLE IF NOT EXISTS ndr.support_messages (id String DEFAULT toString(generateUUIDv4()), tenant_id String, sender_username String, sender_role String, subject String, category String DEFAULT 'General', message String, status String DEFAULT 'open', admin_reply String DEFAULT '', replied_by String DEFAULT '', forwarded UInt8 DEFAULT 0, forwarded_by String DEFAULT '', deleted UInt8 DEFAULT 0, created_at DateTime DEFAULT now(), updated_at DateTime DEFAULT now(), replied_at Nullable(DateTime), forwarded_at Nullable(DateTime)) ENGINE = ReplacingMergeTree(updated_at) ORDER BY id"] {
            state.db.root().query(sql).execute().await.unwrap();
        }
        let t = format!("supporttest{}", std::process::id());
        let who = |role: &str, name: &str| Extension(AuthCtx { username: name.into(), ..ctx(role, &t) });
        let st = || State(state.clone());
        let (ann, boss) = (|| who("analyst", "ann"), || who("tenant_admin", "boss"));
        let made = create(st(), ann(), Json(json!({ "subject": "s", "message": "m", "priority": "high" }))).await.0;
        let id = made["id"].as_str().expect(&made.to_string()).to_string();
        let id_path = || Path(id.clone());
        let mut steps = vec![
            review(st(), boss(), id_path()).await.0,
            reply(st(), boss(), id_path(), Json(json!({ "reply": "note", "is_internal": true }))).await.0,
            reply(st(), boss(), id_path(), Json(json!({ "reply": "answer" }))).await.0,
            reply(st(), ann(), id_path(), Json(json!({ "reply": "thanks" }))).await.0,
            forward(st(), boss(), id_path(), Some(Json(json!({ "note": "please look" })))).await.0,
            update_status(st(), boss(), id_path(), Json(json!({ "status": "resolved", "priority": "low", "assigned_to": "boss" }))).await.0,
        ];
        let seen = list(st(), ann()).await.0;
        let for_ann = thread(st(), ann(), id_path()).await.0;
        let for_boss = thread(st(), boss(), id_path()).await.0;
        let other = thread(st(), who("analyst", "eve"), id_path()).await.0;
        steps.push(delete(st(), boss(), id_path()).await.0);
        for s in &steps {
            assert_eq!(s["status"], "ok", "{s}");
        }
        let m = &seen["messages"][0];
        assert_eq!((&m["status"], &m["priority"], &m["reply_count"], &m["admin_reply"]), (&json!("resolved"), &json!("low"), &json!(3), &json!("answer")), "{seen}");
        assert_eq!(for_ann["replies"].as_array().unwrap().len(), 2, "internal notes stay with the admins");
        assert_eq!(for_boss["replies"].as_array().unwrap().len(), 4);
        assert_eq!(other["status"], "error");
    }
}
