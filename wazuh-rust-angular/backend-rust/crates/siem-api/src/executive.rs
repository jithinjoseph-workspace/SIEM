//! Executive comparison (specs/access-reports.md): the client's key figures for a period next
//! to the same figures for an earlier period of the same length (by default the one just
//! before; or one ending on a date the user picks).
//!
//! `GET /api/v1/executive/compare?days=7&earlier=YYYY-MM-DD` (`earlier`: the end of the earlier
//! period, exclusive). Figures: alerts (all, high = level 10–12, critical = 13+), hosts with high
//! alerts, network detections (all, high or critical), cases opened and closed, mean hours to
//! close, posture score on the last day, top 5 rules.

use axum::extract::{Extension, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{Duration, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::tenancy::AuthCtx;
use crate::AppState;

#[derive(clickhouse::Row, Deserialize, Serialize, Default)]
struct AlertFigures {
    alerts: u64,
    high: u64,
    critical: u64,
    hosts_high: u64,
}

#[derive(clickhouse::Row, Deserialize, Serialize, Default)]
struct NetFigures {
    detections: u64,
    serious: u64,
}

#[derive(clickhouse::Row, Deserialize, Serialize, Default)]
struct CaseFigures {
    opened: u64,
    closed: u64,
    hours_to_close: f64,
}

#[derive(clickhouse::Row, Deserialize, Serialize)]
struct Top {
    rule: String,
    count: u64,
}

#[derive(Serialize, Default)]
struct Period {
    from: String,
    to: String,
    #[serde(flatten)]
    alerts: AlertFigures,
    #[serde(flatten)]
    network: NetFigures,
    #[serde(flatten)]
    cases: CaseFigures,
    posture: Option<f64>,
    top_rules: Vec<Top>,
}

#[derive(Deserialize)]
pub struct Q {
    days: Option<u32>,
    earlier: Option<String>,
}

/// (from, to) of both periods: `to` is exclusive; the current period ends now (tomorrow's date).
pub(crate) fn windows(days: u32, earlier: Option<NaiveDate>, today: NaiveDate) -> ((NaiveDate, NaiveDate), (NaiveDate, NaiveDate)) {
    let d = Duration::days(days.clamp(1, 366) as i64);
    let to = today + Duration::days(1);
    let eto = earlier.filter(|e| *e <= to - d).unwrap_or(to - d);
    ((to - d, to), (eto - d, eto))
}

async fn period(state: &AppState, tenant: &str, from: NaiveDate, to: NaiveDate) -> Period {
    let c = state.db.tenant_client(tenant);
    let (f, t) = (from.to_string(), to.to_string());
    let ms = "timestamp >= toUInt64(toUnixTimestamp(toDateTime(?))) * 1000 AND timestamp < toUInt64(toUnixTimestamp(toDateTime(?))) * 1000";
    let alerts = c.query(&format!(
        "SELECT count() AS alerts, countIf(rule_level BETWEEN 10 AND 12) AS high, countIf(rule_level >= 13) AS critical, \
                uniqExactIf(agent_name, rule_level >= 10) AS hosts_high FROM siem_alerts WHERE {ms}"))
        .bind(&f).bind(&t).fetch_one::<AlertFigures>().await.unwrap_or_default();
    let network = c.query(
        "SELECT count() AS detections, countIf(severity IN ('high', 'critical')) AS serious FROM ndr_hits \
         WHERE timestamp >= toDateTime(?) AND timestamp < toDateTime(?)")
        .bind(&f).bind(&t).fetch_one::<NetFigures>().await.unwrap_or_default();
    let cases = c.query(
        "SELECT countIf(created_at >= toDateTime(?) AND created_at < toDateTime(?)) AS opened, \
                countIf(closed_at >= toDateTime(?) AND closed_at < toDateTime(?)) AS closed, \
                ifNotFinite(avgIf(dateDiff('second', created_at, assumeNotNull(closed_at)) / 3600, closed_at >= toDateTime(?) AND closed_at < toDateTime(?)), 0) AS hours_to_close \
         FROM soar_cases FINAL")
        .bind(&f).bind(&t).bind(&f).bind(&t).bind(&f).bind(&t)
        .fetch_one::<CaseFigures>().await.unwrap_or_default();
    let top_rules = c.query(&format!(
        "SELECT rule_description AS rule, count() AS count FROM siem_alerts WHERE {ms} AND rule_level >= 7 \
         GROUP BY rule ORDER BY count DESC LIMIT 5"))
        .bind(&f).bind(&t).fetch_all::<Top>().await.unwrap_or_default();
    let last = (to - Duration::days(1)).to_string();
    let posture = crate::posture::stored_days(state, tenant, 400).await.into_iter()
        .filter(|d| d.day.as_str() <= last.as_str() && d.day.as_str() >= f.as_str())
        .last().map(|d| d.posture.score);
    Period { from: f, to: t, alerts, network, cases, posture, top_rules }
}

/// `GET /api/v1/executive/compare`
pub async fn compare(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Query(q): Query<Q>) -> Response {
    let earlier = match q.earlier.as_deref().filter(|s| !s.is_empty()) {
        Some(s) => match NaiveDate::parse_from_str(s, "%Y-%m-%d") {
            Ok(d) => Some(d),
            Err(_) => return (StatusCode::BAD_REQUEST, Json(json!({ "status": "error", "message": "earlier: a date as YYYY-MM-DD" }))).into_response(),
        },
        None => None,
    };
    let tenant = ctx.scope();
    let (cur, old) = windows(q.days.unwrap_or(7), earlier, Utc::now().date_naive());
    let (a, b) = tokio::join!(period(&state, &tenant, cur.0, cur.1), period(&state, &tenant, old.0, old.1));
    Json(json!({ "status": "ok", "current": a, "earlier": b })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn periods() {
        let d = |s: &str| NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap();
        let today = d("2026-12-09");
        assert_eq!(windows(7, None, today), ((d("2026-12-03"), d("2026-12-10")), (d("2026-11-26"), d("2026-12-03"))));
        assert_eq!(windows(30, Some(d("2026-06-01")), today).1, (d("2026-05-02"), d("2026-06-01")));
        // an earlier end inside the current period falls back to the period just before
        assert_eq!(windows(7, Some(d("2026-12-08")), today).1, (d("2026-11-26"), d("2026-12-03")));
    }
}
