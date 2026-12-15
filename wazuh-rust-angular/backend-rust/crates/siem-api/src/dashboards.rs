//! Custom dashboards (specs/custom-dashboards.md): each user builds dashboards from widgets
//! (a number, a top 10 or a timeline over alerts, events or network events), arranged by
//! drag and drop in the console. A dashboard is private to its owner unless shared with the
//! client's other users. Widget queries are built here from fixed field lists; values from the
//! console are only ever bound as parameters.
//!
//! `GET /api/v1/dashboards`, `PUT /api/v1/dashboards/:id`, `DELETE /api/v1/dashboards/:id`,
//! `POST /api/v1/dashboards/widget-data`.

use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::tenancy::AuthCtx;
use crate::AppState;

pub const DDL: &str = "CREATE TABLE IF NOT EXISTS siem_dashboards (id String, doc String, version UInt64) ENGINE = ReplacingMergeTree(version) ORDER BY id";
pub const OVERVIEW_DDL: &str = "CREATE TABLE IF NOT EXISTS siem_overview_layouts (id String, doc String, version UInt64) ENGINE = ReplacingMergeTree(version) ORDER BY id";
const MAX_WIDGETS: usize = 40;
const MAX_OVERVIEW_LAYOUT_BYTES: usize = 256 * 1024;
const MAX_DASHBOARDS: u32 = 500;

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Widget {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub title: String,
    /// count | top | timeline
    #[serde(default)]
    pub kind: String,
    /// alerts | events | network
    #[serde(default)]
    pub source: String,
    /// grouping field (top)
    #[serde(default)]
    pub field: String,
    #[serde(default)]
    pub hours: u32,
    #[serde(default)]
    pub filter_field: String,
    #[serde(default)]
    pub filter_value: String,
    /// alerts only: lowest rule level
    #[serde(default)]
    pub min_level: u8,
    /// columns of a 4-column grid (1-4) and rows (1-2)
    #[serde(default)]
    pub w: u8,
    #[serde(default)]
    pub h: u8,
}

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Dashboard {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub shared: bool,
    #[serde(default)]
    pub widgets: Vec<Widget>,
    #[serde(default)]
    pub updated: String,
}

/// (table, time column expression, time filter, groupable fields) of a widget source.
/// The time filter takes (hours, offset): from `hours + offset` to `offset` hours ago.
fn source(name: &str) -> Option<(&'static str, &'static str, fn(u32, u32) -> String, &'static [&'static str])> {
    fn ms(h: u32, off: u32) -> String {
        let at = |x: u32| format!("toUInt64(toUnixTimestamp(now() - INTERVAL {x} HOUR)) * 1000");
        format!("timestamp >= {} AND timestamp < {}", at(h + off), at(off))
    }
    fn dt(h: u32, off: u32) -> String {
        format!("timestamp >= now() - INTERVAL {} HOUR AND timestamp < now() - INTERVAL {off} HOUR", h + off)
    }
    match name {
        "alerts" => Some(("siem_alerts", "toDateTime(intDiv(timestamp, 1000))", ms, &[
            "agent_name", "rule_id", "rule_level", "rule_description", "mitre_tactic", "mitre_technique", "src_ip", "dst_ip", "user", "location",
        ])),
        "events" => Some(("siem_events", "toDateTime(intDiv(timestamp, 1000))", ms, &["agent_id", "source", "location"])),
        "network" => Some(("ndr_events", "timestamp", dt, &["src_ip", "dst_ip", "dst_port", "event_type", "proto", "source", "sensor_id"])),
        _ => None,
    }
}

/// The SQL of a widget and the values to bind, or why it can't run.
/// `offset`: hours to shift the window back (the previous period of a number).
pub(crate) fn widget_sql(w: &Widget, offset: u32) -> Result<(String, Vec<String>), String> {
    let (table, ts, since, fields) = source(&w.source).ok_or("unknown source")?;
    let hours = w.hours.clamp(1, 24 * 90);
    let mut wh = vec![since(hours, offset)];
    let mut binds = Vec::new();
    if !w.filter_field.is_empty() {
        if !fields.contains(&w.filter_field.as_str()) {
            return Err(format!("can't filter {} on '{}'", w.source, w.filter_field));
        }
        wh.push(format!("toString({}) = ?", w.filter_field));
        binds.push(w.filter_value.clone());
    }
    if w.source == "alerts" && w.min_level > 0 {
        wh.push(format!("rule_level >= {}", w.min_level.min(16)));
    }
    let wh = wh.join(" AND ");
    let sql = match w.kind.as_str() {
        "count" => format!("SELECT '' AS key, count() AS value FROM {table} WHERE {wh}"),
        "top" => {
            if !fields.contains(&w.field.as_str()) {
                return Err(format!("can't group {} by '{}'", w.source, w.field));
            }
            format!("SELECT toString({f}) AS key, count() AS value FROM {table} WHERE {wh} AND toString({f}) != '' GROUP BY key ORDER BY value DESC LIMIT 10", f = w.field)
        }
        "timeline" => {
            let bucket = if hours <= 48 { "toStartOfHour" } else { "toStartOfDay" };
            format!("SELECT toString({bucket}({ts})) AS key, count() AS value FROM {table} WHERE {wh} GROUP BY key ORDER BY key")
        }
        _ => return Err("unknown widget kind".into()),
    };
    Ok((sql, binds))
}

#[derive(clickhouse::Row, Deserialize, Serialize)]
struct Point {
    key: String,
    value: u64,
}

fn err(code: StatusCode, m: impl Into<String>) -> Response {
    (code, Json(json!({ "status": "error", "message": m.into() }))).into_response()
}

async fn all(state: &AppState, tenant: &str) -> Vec<Dashboard> {
    state.db.tenant_client(tenant)
        .query(&format!("SELECT doc FROM siem_dashboards FINAL ORDER BY version DESC LIMIT {MAX_DASHBOARDS}"))
        .fetch_all::<String>().await.unwrap_or_default()
        .iter().filter_map(|d| serde_json::from_str(d).ok()).collect()
}

/// `GET /api/v1/dashboards`: the user's own dashboards and those shared with them.
pub async fn list(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>) -> Response {
    let tenant = ctx.scope();
    let mine: Vec<Dashboard> = all(&state, &tenant).await.into_iter().filter(|d| d.owner == ctx.username || d.shared).collect();
    Json(json!({ "status": "ok", "dashboards": mine, "user": ctx.username })).into_response()
}

/// `PUT /api/v1/dashboards/:id` (`new` makes one): the owner or a client admin may change it.
pub async fn put(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Path(id): Path<String>, Json(mut d): Json<Dashboard>) -> Response {
    let tenant = ctx.scope();
    let old = all(&state, &tenant).await.into_iter().find(|o| o.id == id);
    match &old {
        Some(o) if o.owner != ctx.username && !ctx.can_manage(&tenant) => return err(StatusCode::FORBIDDEN, "Only the owner can change this dashboard"),
        None if id != "new" => return err(StatusCode::NOT_FOUND, "No such dashboard"),
        _ => {}
    }
    d.name = d.name.trim().chars().take(80).collect();
    if d.name.is_empty() {
        return err(StatusCode::BAD_REQUEST, "The dashboard needs a name");
    }
    if d.widgets.len() > MAX_WIDGETS {
        return err(StatusCode::BAD_REQUEST, format!("At most {MAX_WIDGETS} widgets"));
    }
    for w in d.widgets.iter_mut() {
        if let Err(e) = widget_sql(w, 0) {
            return err(StatusCode::BAD_REQUEST, format!("Widget '{}': {e}", w.title));
        }
        if w.id.is_empty() {
            w.id = uuid::Uuid::new_v4().to_string();
        }
        w.title = w.title.chars().take(80).collect();
        (w.w, w.h) = (w.w.clamp(1, 4), w.h.clamp(1, 2));
    }
    d.id = old.as_ref().map(|o| o.id.clone()).unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    d.owner = old.map(|o| o.owner).unwrap_or_else(|| ctx.username.clone());
    d.updated = chrono::Utc::now().to_rfc3339();
    let r = state.db.tenant_client(&tenant)
        .query("INSERT INTO siem_dashboards (id, doc, version) VALUES (?, ?, ?)")
        .bind(&d.id).bind(serde_json::to_string(&d).unwrap_or_default())
        .bind(chrono::Utc::now().timestamp_micros().max(0) as u64)
        .execute().await;
    match r {
        Ok(()) => Json(json!({ "status": "ok", "dashboard": d })).into_response(),
        Err(e) => err(StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
    }
}

/// `DELETE /api/v1/dashboards/:id`
pub async fn remove(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Path(id): Path<String>) -> Response {
    let tenant = ctx.scope();
    let Some(d) = all(&state, &tenant).await.into_iter().find(|o| o.id == id) else {
        return err(StatusCode::NOT_FOUND, "No such dashboard");
    };
    if d.owner != ctx.username && !ctx.can_manage(&tenant) {
        return err(StatusCode::FORBIDDEN, "Only the owner can delete this dashboard");
    }
    let r = state.db.tenant_client(&tenant)
        .query("ALTER TABLE siem_dashboards DELETE WHERE id = ? SETTINGS mutations_sync = 1")
        .bind(&id).execute().await;
    match r {
        Ok(()) => Json(json!({ "status": "ok" })).into_response(),
        Err(e) => err(StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
    }
}

/// `POST /api/v1/dashboards/widget-data` `{widget}` → `{points: [{key, value}], previous}`;
/// for a number, `previous` is the same count one period earlier.
pub async fn widget_data(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Json(w): Json<Widget>) -> Response {
    let page = match w.source.as_str() {
        "network" => "alerts|dashboard",
        "events" => "siem-logs|siem-alerts|siem-dashboard",
        _ => "siem-alerts|siem-dashboard",
    };
    if !ctx.has_permission(page) {
        return err(StatusCode::FORBIDDEN, "Your user has no permission for this widget's data");
    }
    let (sql, binds) = match widget_sql(&w, 0) {
        Ok(x) => x,
        Err(e) => return err(StatusCode::BAD_REQUEST, e),
    };
    let client = state.db.tenant_client(&ctx.scope());
    let run = |sql: String| {
        let mut q = client.query(&sql);
        for b in &binds {
            q = q.bind(b);
        }
        q.fetch_all::<Point>()
    };
    let points = match run(sql.clone()).await {
        Ok(p) => p,
        Err(e) => return err(StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
    };
    let mut previous = Value::Null;
    if w.kind == "count" {
        // the period before, as long as this one
        let prev = widget_sql(&w, w.hours.clamp(1, 24 * 90)).map(|x| x.0).unwrap_or_default();
        if let Ok(p) = run(prev).await {
            previous = json!(p.first().map(|x| x.value).unwrap_or(0));
        }
    }
    Json(json!({ "status": "ok", "points": points, "previous": previous })).into_response()
}

/// `GET /api/v1/overview-layout`: returns the current user's saved Overview CMS layout, or `null`.
pub async fn get_overview_layout(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>) -> Response {
    let tenant = ctx.scope();
    let doc: Option<String> = state.db.tenant_client(&tenant)
        .query("SELECT doc FROM siem_overview_layouts FINAL WHERE id = ? LIMIT 1")
        .bind(&ctx.username)
        .fetch_optional()
        .await
        .ok()
        .flatten();
    let layout: Value = doc
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .unwrap_or(Value::Null);
    Json(json!({ "status": "ok", "layout": layout })).into_response()
}

/// `PUT /api/v1/overview-layout`: persists the current user's Overview CMS layout in ClickHouse.
pub async fn put_overview_layout(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthCtx>,
    Json(payload): Json<Value>,
) -> Response {
    let layout = payload.get("layout").cloned().unwrap_or(payload);
    if !layout.is_object() {
        return err(StatusCode::BAD_REQUEST, "layout must be a JSON object");
    }
    let serialized = serde_json::to_string(&layout).unwrap_or_default();
    if serialized.len() > MAX_OVERVIEW_LAYOUT_BYTES {
        return err(StatusCode::PAYLOAD_TOO_LARGE, "overview layout exceeds size limit");
    }
    let tenant = ctx.scope();
    let r = state.db.tenant_client(&tenant)
        .query("INSERT INTO siem_overview_layouts (id, doc, version) VALUES (?, ?, ?)")
        .bind(&ctx.username)
        .bind(&serialized)
        .bind(chrono::Utc::now().timestamp_micros().max(0) as u64)
        .execute()
        .await;
    match r {
        Ok(()) => Json(json!({ "status": "ok", "layout": layout })).into_response(),
        Err(e) => err(StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
    }
}

/// `DELETE /api/v1/overview-layout`: removes the user's custom Overview layout to revert to default.
pub async fn delete_overview_layout(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>) -> Response {
    let tenant = ctx.scope();
    let r = state.db.tenant_client(&tenant)
        .query("ALTER TABLE siem_overview_layouts DELETE WHERE id = ? SETTINGS mutations_sync = 1")
        .bind(&ctx.username)
        .execute()
        .await;
    match r {
        Ok(()) => Json(json!({ "status": "ok" })).into_response(),
        Err(e) => err(StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(kind: &str, source: &str, field: &str) -> Widget {
        Widget { kind: kind.into(), source: source.into(), field: field.into(), hours: 24, ..Default::default() }
    }

    #[test]
    fn widget_queries_only_use_listed_fields() {
        assert!(widget_sql(&w("top", "alerts", "rule_description"), 0).unwrap().0.contains("GROUP BY key"));
        assert!(widget_sql(&w("top", "alerts", "full_log); DROP TABLE x; --"), 0).is_err());
        assert!(widget_sql(&w("top", "secrets", "x"), 0).is_err());
        let mut f = w("count", "network", "");
        f.filter_field = "dst_port".into();
        f.filter_value = "' OR 1=1".into();
        let (sql, binds) = widget_sql(&f, 0).unwrap();
        assert!(sql.contains("toString(dst_port) = ?") && binds == vec!["' OR 1=1".to_string()]);
        f.filter_field = "raw".into();
        assert!(widget_sql(&f, 0).is_err());
        assert!(widget_sql(&Widget { hours: 72, ..w("timeline", "events", "") }, 0).unwrap().0.contains("toStartOfDay"));
    }
}
