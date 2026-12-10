//! Vulnerability scanner import (specs/scanner-import.md): a Tenable / Nessus `.nessus` file or a
//! CSV export of Tenable, Qualys or Rapid7 (columns found by their usual names; Qualys' lines
//! before the header are skipped). Each import replaces that scanner's previous one. Findings
//! with a CVE are kept, with CISA KEV from the intel feeds; the Vulnerabilities and asset pages
//! show them next to the agents' and the network's findings.
//! `POST /api/v1/vulnerabilities/import` `{filename, content_base64, scanner?}` (tenant admin),
//! `GET /api/v1/vulnerabilities/imported`.

use std::collections::{HashMap, HashSet};

use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine;
use quick_xml::events::Event;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::asset_coverage::csv_fields;
use crate::tenancy::{self, AuthCtx};
use crate::AppState;

pub const DDL: &str = "CREATE TABLE IF NOT EXISTS siem_scanner_vulns (scanner LowCardinality(String), ip String, host String, port String, cve String, title String, score Float32, severity String, kev UInt8, imported_at UInt64) \
     ENGINE = ReplacingMergeTree(imported_at) ORDER BY (scanner, ip, cve, port) TTL toDateTime(imported_at) + INTERVAL 180 DAY";
const MAX_ROWS: usize = 500_000;

#[derive(clickhouse::Row, Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
pub struct ScanRow {
    pub scanner: String,
    pub ip: String,
    pub host: String,
    pub port: String,
    pub cve: String,
    pub title: String,
    pub score: f32,
    pub severity: String,
    pub kev: u8,
    pub imported_at: u64,
}

fn cves(s: &str) -> Vec<String> {
    s.split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .map(|c| c.trim().to_uppercase())
        .filter(|c| c.starts_with("CVE-") && c.len() >= 13)
        .collect()
}

fn severity_of(score: f32, given: &str) -> String {
    let g = given.trim().to_lowercase();
    let named = match g.as_str() {
        "critical" | "5" => "CRITICAL",
        "high" | "4" => "HIGH",
        "medium" | "moderate" | "3" => "MEDIUM",
        "low" | "2" | "1" => "LOW",
        _ => "",
    };
    if !named.is_empty() {
        return named.into();
    }
    match score {
        s if s >= 9.0 => "CRITICAL",
        s if s >= 7.0 => "HIGH",
        s if s >= 4.0 => "MEDIUM",
        s if s > 0.0 => "LOW",
        _ => "",
    }
    .into()
}

/// A `.nessus` (v2) file.
pub fn parse_nessus(xml: &str) -> Result<Vec<ScanRow>, String> {
    let mut r = quick_xml::Reader::from_str(xml);
    let mut out = Vec::new();
    let (mut host, mut ip, mut fqdn) = (String::new(), String::new(), String::new());
    let mut item: Option<(String, String, String, String, f32, Vec<String>)> = None; // port, title, sev, risk, score, cves
    let mut tag_name = String::new();
    let mut path: Vec<String> = Vec::new();
    let attr = |e: &quick_xml::events::BytesStart, k: &[u8]| e.attributes().flatten().find(|a| a.key.as_ref() == k).map(|a| a.unescape_value().map(|v| v.into_owned()).unwrap_or_else(|_| String::from_utf8_lossy(&a.value).into_owned())).unwrap_or_default();
    loop {
        match r.read_event().map_err(|e| format!("Not a readable .nessus file: {e}"))? {
            Event::Start(e) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                match name.as_str() {
                    "ReportHost" => {
                        host = attr(&e, b"name");
                        ip.clear();
                        fqdn.clear();
                    }
                    "ReportItem" => item = Some((attr(&e, b"port"), attr(&e, b"pluginName"), attr(&e, b"severity"), String::new(), 0.0, Vec::new())),
                    "tag" => tag_name = attr(&e, b"name"),
                    _ => {}
                }
                path.push(name);
            }
            Event::Text(t) => {
                let v = t.unescape().map(|c| c.into_owned()).unwrap_or_default();
                match (path.last().map(String::as_str), item.as_mut()) {
                    (Some("tag"), _) if tag_name == "host-ip" => ip = v.trim().into(),
                    (Some("tag"), _) if tag_name == "host-fqdn" => fqdn = v.trim().into(),
                    (Some("cve"), Some(i)) => i.5.extend(cves(&v)),
                    (Some("risk_factor"), Some(i)) => i.3 = v.trim().into(),
                    (Some("cvss3_base_score"), Some(i)) => i.4 = v.trim().parse().unwrap_or(i.4),
                    (Some("cvss_base_score"), Some(i)) if i.4 == 0.0 => i.4 = v.trim().parse().unwrap_or(0.0),
                    _ => {}
                }
            }
            Event::End(e) => {
                if e.name().as_ref() == b"ReportItem" {
                    if let Some((port, title, sev, risk, score, cs)) = item.take() {
                        let addr = if ip.is_empty() { host.clone() } else { ip.clone() };
                        let name = if fqdn.is_empty() { host.clone() } else { fqdn.clone() };
                        for c in cs {
                            out.push(ScanRow { scanner: "tenable".into(), ip: addr.clone(), host: name.clone(), port: port.clone(), cve: c, title: title.clone(), score, severity: severity_of(score, if risk.is_empty() { &sev } else { &risk }), ..Default::default() });
                        }
                    }
                }
                path.pop();
            }
            Event::Eof => break,
            _ => {}
        }
        if out.len() > MAX_ROWS {
            return Err(format!("At most {MAX_ROWS} findings"));
        }
    }
    Ok(out)
}

const IP: [&str; 7] = ["ip", "ip address", "host ip", "asset ip address", "ip_address", "ipv4", "host"];
const HOST: [&str; 8] = ["dns", "dns name", "fqdn", "hostname", "host name", "asset names", "asset name", "netbios"];
const CVE: [&str; 6] = ["cve", "cve id", "cves", "cve ids", "vulnerability cve ids", "cve-id"];
const TITLE: [&str; 6] = ["title", "plugin name", "vulnerability title", "name", "vulnerability", "synopsis"];
const SCORE: [&str; 10] = ["cvss v3.0 base score", "cvss3 base score", "cvss3 base", "cvss v3 base score", "cvss3.1 base", "vulnerability cvss v3 score", "cvss v3 score", "cvss base score", "cvss score", "cvss"];
const SEV: [&str; 4] = ["severity", "risk", "risk factor", "vulnerability severity level"];
const PORT: [&str; 2] = ["port", "service port"];

fn norm(h: &str) -> String {
    h.trim().trim_start_matches('\u{feff}').to_lowercase().replace('_', " ").split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A CSV export of Tenable, Qualys or Rapid7.
pub fn parse_csv(text: &str, scanner: &str) -> Result<Vec<ScanRow>, String> {
    let lines: Vec<&str> = text.lines().map(|l| l.trim_end_matches('\r')).collect();
    let find = |head: &[String], names: &[&str]| names.iter().find_map(|n| head.iter().position(|h| h == n));
    // the header: the first line with an address column and a CVE column
    let (hi, head) = lines.iter().enumerate().take(50).find_map(|(i, l)| {
        let h: Vec<String> = csv_fields(l).iter().map(|x| norm(x)).collect();
        (find(&h, &IP).is_some() && find(&h, &CVE).is_some()).then_some((i, h))
    }).ok_or("No header with an IP and a CVE column found")?;
    let (ip, cve) = (find(&head, &IP).unwrap_or(0), find(&head, &CVE).unwrap_or(0));
    let (host, title, score, sev, port) = (find(&head, &HOST), find(&head, &TITLE), find(&head, &SCORE), find(&head, &SEV), find(&head, &PORT));
    let mut out = Vec::new();
    for l in &lines[hi + 1..] {
        if l.trim().is_empty() {
            continue;
        }
        let f = csv_fields(l);
        let g = |i: Option<usize>| i.and_then(|i| f.get(i)).cloned().unwrap_or_default();
        let sc: f32 = g(score).parse().unwrap_or(0.0);
        for c in cves(&g(Some(cve))) {
            out.push(ScanRow { scanner: scanner.into(), ip: g(Some(ip)), host: g(host), port: g(port), cve: c, title: g(title), score: sc, severity: severity_of(sc, &g(sev)), ..Default::default() });
        }
        if out.len() > MAX_ROWS {
            return Err(format!("At most {MAX_ROWS} findings"));
        }
    }
    Ok(out)
}

/// The scanner a CSV comes from, by its header words.
fn guess_scanner(text: &str) -> &'static str {
    let head = text.lines().take(50).collect::<Vec<_>>().join(" ").to_lowercase();
    if head.contains("qualys") || head.contains("qid") {
        "qualys"
    } else if head.contains("asset ip address") || head.contains("vulnerability cve ids") || head.contains("rapid7") || head.contains("nexpose") {
        "rapid7"
    } else {
        "tenable"
    }
}

#[derive(Deserialize)]
pub struct ImportBody {
    filename: String,
    content_base64: String,
    #[serde(default)]
    scanner: String,
}

fn err(code: StatusCode, m: impl Into<String>) -> Response {
    (code, Json(json!({ "status": "error", "message": m.into() }))).into_response()
}

/// `POST /api/v1/vulnerabilities/import`
pub async fn post_import(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, axum::extract::Json(b): axum::extract::Json<ImportBody>) -> Response {
    let tenant = ctx.scope();
    if !ctx.can_manage(&tenant) {
        return tenancy::forbidden();
    }
    let bytes = match base64::engine::general_purpose::STANDARD.decode(b.content_base64.trim()) {
        Ok(v) => v,
        Err(_) => return err(StatusCode::BAD_REQUEST, "The file is not base64"),
    };
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let nessus = b.filename.to_lowercase().ends_with(".nessus") || text.trim_start().starts_with("<?xml") && text.contains("NessusClientData");
    let scanner = if !b.scanner.is_empty() { b.scanner.to_lowercase() } else if nessus { "tenable".into() } else { guess_scanner(&text).into() };
    if !matches!(scanner.as_str(), "tenable" | "qualys" | "rapid7") {
        return err(StatusCode::BAD_REQUEST, "scanner must be tenable, qualys or rapid7");
    }
    let sc = scanner.clone();
    let parsed = tokio::task::spawn_blocking(move || if nessus { parse_nessus(&text) } else { parse_csv(&text, &sc) }).await;
    let mut rows = match parsed {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return err(StatusCode::BAD_REQUEST, e),
        Err(_) => return err(StatusCode::BAD_REQUEST, "Could not read the file"),
    };
    let at = chrono::Utc::now().timestamp_micros().max(0) as u64;
    let mut seen = HashSet::new();
    let mut kev: HashMap<String, u8> = HashMap::new();
    rows.retain(|r| seen.insert((r.ip.clone(), r.cve.clone(), r.port.clone())));
    for r in rows.iter_mut() {
        r.scanner = scanner.clone();
        r.imported_at = at;
        r.kev = *kev.entry(r.cve.clone()).or_insert_with(|| crate::intel::lookup(&r.cve).iter().any(|h| h.source == "cisa_kev") as u8);
    }
    let res = async {
        let mut ins = state.db.tenant_client(&tenant).insert("siem_scanner_vulns").map_err(|e| e.to_string())?;
        for r in &rows {
            ins.write(r).await.map_err(|e| e.to_string())?;
        }
        ins.end().await.map_err(|e| e.to_string())
    }
    .await;
    match res {
        Ok(()) => Json(json!({ "status": "ok", "scanner": scanner, "imported": rows.len(), "hosts": rows.iter().map(|r| &r.ip).collect::<HashSet<_>>().len() })).into_response(),
        Err(e) => err(StatusCode::SERVICE_UNAVAILABLE, e),
    }
}

/// `GET /api/v1/vulnerabilities/imported`: each scanner's latest import.
pub async fn get_imported(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>) -> Json<serde_json::Value> {
    let rows = state
        .db
        .tenant_client(&ctx.scope())
        .query("SELECT ?fields FROM siem_scanner_vulns FINAL WHERE (scanner, imported_at) IN (SELECT scanner, max(imported_at) FROM siem_scanner_vulns GROUP BY scanner) ORDER BY kev DESC, score DESC LIMIT 20000")
        .fetch_all::<ScanRow>()
        .await
        .unwrap_or_default();
    Json(json!({ "status": "ok", "findings": rows }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nessus_file() {
        let x = r#"<?xml version="1.0" ?><NessusClientData_v2><Report name="r"><ReportHost name="srv1"><HostProperties><tag name="host-ip">10.0.0.5</tag><tag name="host-fqdn">srv1.corp.local</tag></HostProperties>
            <ReportItem port="443" severity="4" pluginName="Apache 2.4.x &lt; 2.4.50"><cve>CVE-2021-41773</cve><cve>CVE-2021-42013</cve><cvss3_base_score>9.8</cvss3_base_score><risk_factor>Critical</risk_factor></ReportItem>
            <ReportItem port="0" severity="0" pluginName="OS Identification"></ReportItem></ReportHost></Report></NessusClientData_v2>"#;
        let r = parse_nessus(x).unwrap();
        assert_eq!(r.len(), 2);
        assert_eq!((r[0].ip.as_str(), r[0].host.as_str(), r[0].port.as_str(), r[0].score, r[0].severity.as_str()), ("10.0.0.5", "srv1.corp.local", "443", 9.8, "CRITICAL"));
        assert_eq!(r[0].title, "Apache 2.4.x < 2.4.50");
        assert_eq!(r[1].cve, "CVE-2021-42013");
    }

    #[test]
    fn csv_exports() {
        let qualys = "\"Scan Results\",\"\"\n\"Company\",\"Corp\"\n\n\"IP\",\"DNS\",\"QID\",\"Title\",\"Severity\",\"Port\",\"CVE ID\",\"CVSS3.1 Base\"\n\"10.0.0.7\",\"web1\",\"38173\",\"SSL weak\",\"3\",\"443\",\"CVE-2016-2183, CVE-2016-6329\",\"7.5\"\n";
        assert_eq!(guess_scanner(qualys), "qualys");
        let r = parse_csv(qualys, "qualys").unwrap();
        assert_eq!(r.len(), 2);
        assert_eq!((r[0].ip.as_str(), r[0].host.as_str(), r[0].severity.as_str(), r[1].cve.as_str()), ("10.0.0.7", "web1", "MEDIUM", "CVE-2016-6329"));
        let rapid7 = "Asset IP Address,Asset Names,Vulnerability Title,Vulnerability CVE IDs,Vulnerability CVSS V3 Score,Service Port\n10.0.0.9,db1,MySQL old,CVE-2020-14812,4.9,3306\n10.0.0.9,db1,No CVE here,,5.0,3306\n";
        assert_eq!(guess_scanner(rapid7), "rapid7");
        let r = parse_csv(rapid7, "rapid7").unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!((r[0].score, r[0].severity.as_str(), r[0].port.as_str()), (4.9, "MEDIUM", "3306"));
        assert!(parse_csv("a,b\n1,2\n", "tenable").is_err());
    }
}
