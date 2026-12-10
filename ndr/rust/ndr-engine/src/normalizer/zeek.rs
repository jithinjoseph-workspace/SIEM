// NDR Engine — Zeek Log Normalizer
// Field mapping concepts from Malcolm's 1200_zeek_mutate.conf (public domain, CC0).
// Zero code copied — all logic freshly implemented. License: Apache-2.0

use serde_json::Value;
use super::{NormalizedEvent, EventSource};
use std::time::{SystemTime, UNIX_EPOCH};

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}

/// Normalise a raw Zeek JSON event from Vector into our canonical model.
/// Zeek conn.log TSV is pre-parsed by Vector into JSON fields.
pub fn normalize_zeek(raw: &Value) -> Option<NormalizedEvent> {
    // Malcolm maps id.orig_h → source.ip; Vector renames it to src_ip
    let source_ip = raw.get("src_ip")
        .or_else(|| raw.get("id.orig_h"))
        .and_then(|v| v.as_str())
        .map(String::from);

    let dest_ip = raw.get("dst_ip")
        .or_else(|| raw.get("id.resp_h"))
        .and_then(|v| v.as_str())
        .map(String::from);

    // Ports may arrive as strings (TSV origin) or integers
    let source_port = raw.get("src_port")
        .or_else(|| raw.get("id.orig_p"))
        .and_then(|v| {
            v.as_u64().map(|n| n as u16)
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        });

    let dest_port = raw.get("dst_port")
        .or_else(|| raw.get("id.resp_p"))
        .and_then(|v| {
            v.as_u64().map(|n| n as u16)
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        });

    let proto = raw.get("proto")
        .and_then(|v| v.as_str())
        .map(|s| s.to_lowercase());

    // Malcolm: network.protocol ← Zeek service field (e.g. "http", "dns", "ssl")
    // or_else must run AFTER filtering so an empty network_protocol falls through to service
    let network_protocol = raw.get("network_protocol")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty() && *s != "-")
        .or_else(|| raw.get("service").and_then(|v| v.as_str()).filter(|s| !s.is_empty() && *s != "-"))
        .map(|s| s.to_lowercase());

    let uid = raw.get("uid")
        .and_then(|v| v.as_str())
        .map(String::from);

    let conn_state = raw.get("conn_state")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty() && *s != "-")
        .map(String::from);

    // log_source helps the drop filter (stats, capture_loss, etc.)
    // Prefer explicit tag from Vector/Filebeat; fall back to field-presence inference
    // when the pipeline doesn't add log_type or _path (common for conn.log entries).
    let log_source = raw.get("log_type")
        .or_else(|| raw.get("_path"))
        .and_then(|v| v.as_str())
        .map(String::from)
        .or_else(|| {
            // Infer Zeek log type from field signatures exclusive to each log type
            if raw.get("conn_state").is_some() || raw.get("history").is_some() {
                Some("conn".to_string())
            } else if raw.get("query").is_some() || raw.get("qtype_name").is_some() {
                Some("dns".to_string())
            } else if raw.get("method").is_some() && raw.get("uri").is_some() {
                Some("http".to_string())
            } else if raw.get("server_name").is_some() || raw.get("cipher").is_some() {
                Some("ssl".to_string())
            } else if raw.get("mime_type").is_some() || raw.get("fuid").is_some() {
                Some("files".to_string())
            } else if raw.get("name").is_some() && raw.get("peer").is_some() {
                Some("weird".to_string())
            } else {
                None
            }
        });

    // Zeek writes a Community ID in conn.log only. For http/dns/ssl/... it is computed from the
    // record's addresses and ports, so they share their connection's id and match an agent's id
    // for the same connection; Zeek's uid only where there are no addresses (files.log).
    let community_id = raw.get("community_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty() && *s != "-")
        .map(String::from)
        .or_else(|| {
            let p = proto.clone().or_else(|| match log_source.as_deref()? {
                "dns" => Some("udp".to_string()),
                "http" | "ssl" | "ssh" | "smtp" | "ftp" | "rdp" | "smb_mapping" | "smb_files" | "ntlm"
                | "dce_rpc" | "mysql" | "socks" | "modbus" | "dnp3" | "s7comm" | "s7comm_plus" | "cotp" | "enip" => Some("tcp".to_string()),
                "snmp" | "sip" | "radius" | "bacnet" | "bacnet_discovery" | "bacnet_property" | "cip_io" => Some("udp".to_string()),
                _ => None,
            })?;
            let ip = |s: &Option<String>| s.as_deref()?.parse().ok();
            provigil_common::community_id::community_id(&p, ip(&source_ip)?, source_port?, ip(&dest_ip)?, dest_port?)
        })
        .or_else(|| uid.clone());

    // Zeek ts is a Unix float (seconds.microseconds)
    let timestamp = raw.get("ts")
        .and_then(|v| v.as_f64())
        .map(|f| (f * 1000.0) as u64)
        .unwrap_or_else(now_ms);

    Some(NormalizedEvent {
        source_ip,
        source_port,
        dest_ip,
        dest_port,
        proto,
        network_protocol,
        community_id,
        event_source: EventSource::Zeek,
        log_source,
        timestamp,
        uid,
        conn_state,
        event_type: None,
        alert: None,
        raw: raw.clone(),
        is_malicious: false,
        src_country_code: String::new(),
        dst_country_code: String::new(),
        src_asn_org:      String::new(),
        dst_asn_org:      String::new(),
        direction:        String::new(),
    })
}

/// The fields worth showing for each protocol log (Zeek writes nested names flat, "certificate.subject";
/// Suricata nests them, "alert.signature": both are looked up). SNMP's community string is left
/// out on purpose: it is a password.
const SUMMARY_FIELDS: &[(&str, &[&str])] = &[
    ("conn", &["service", "duration", "orig_bytes", "resp_bytes", "conn_state"]),
    ("dns", &["query", "qtype_name", "rcode_name", "answers", "dns.rrname"]),
    ("http", &["method", "host", "uri", "status_code", "user_agent", "http.hostname", "http.url"]),
    ("ssl", &["server_name", "version", "validation_status"]),
    ("tls", &["tls.sni", "tls.version"]),
    ("files", &["mime_type", "filename", "sha256"]),
    ("fileinfo", &["fileinfo.filename", "fileinfo.sha256"]),
    ("alert", &["alert.signature", "alert.category"]),
    ("flow", &["app_proto", "flow.state"]),
    ("weird", &["name", "addl"]),
    ("dhcp", &["host_name", "assigned_addr", "mac"]),
    ("quic", &["server_name", "version"]),
    ("software", &["software_type", "name", "unparsed_version"]),
    ("rdp", &["cookie", "result", "security_protocol", "client_name"]),
    ("ssh", &["auth_success", "client", "server"]),
    ("smb_files", &["action", "path", "name"]),
    ("smb_mapping", &["path", "share_type"]),
    ("kerberos", &["request_type", "client", "service", "success", "error_msg"]),
    ("ntlm", &["domainname", "username", "hostname", "success"]),
    ("dce_rpc", &["endpoint", "operation"]),
    ("smtp", &["mailfrom", "rcptto", "subject"]),
    ("ftp", &["user", "command", "arg", "reply_code"]),
    ("x509", &["certificate.subject", "certificate.issuer", "certificate.not_valid_after"]),
    ("notice", &["note", "msg"]),
    ("sip", &["method", "uri", "status_msg"]),
    ("snmp", &["version", "display_string"]),
    ("tunnel", &["tunnel_type", "action"]),
    ("socks", &["version", "status"]),
    ("radius", &["username", "result"]),
    ("mysql", &["cmd", "arg", "success"]),
    ("pe", &["machine", "os", "subsystem"]),
    ("modbus", &["func", "exception"]),
    ("dnp3", &["fc_request", "fc_reply", "iin"]),
    ("s7comm", &["rosctr_name", "function_name", "subfunction_name", "error_code"]),
    ("s7comm_plus", &["opcode_name", "function_name"]),
    ("cotp", &["pdu_name"]),
    ("bacnet", &["bvlc_function", "pdu_type", "pdu_service", "result_code"]),
    ("bacnet_discovery", &["pdu_service", "object_type", "vendor"]),
    ("bacnet_property", &["pdu_service", "object_type", "property", "value"]),
    ("enip", &["enip_command", "enip_status"]),
    ("cip", &["cip_service", "cip_status", "class_name"]),
    ("cip_identity", &["vendor_name", "product_name", "device_type_name"]),
    ("cip_io", &["connection_id", "data_length"]),
];

/// One line with the key fields of an event of log `log` ("rdp", "kerberos", "s7comm"...):
/// `field=value` pairs, empty and "-" values left out, at most 240 characters.
pub fn summary(log: &str, raw: &Value) -> String {
    let Some((_, fields)) = SUMMARY_FIELDS.iter().find(|(l, _)| *l == log) else { return String::new() };
    let text = |v: &Value| match v {
        Value::String(s) => s.clone(),
        Value::Array(a) => a.iter().map(|x| x.as_str().map(String::from).unwrap_or_else(|| x.to_string())).collect::<Vec<_>>().join(","),
        Value::Null => String::new(),
        other => other.to_string(),
    };
    let out = fields
        .iter()
        .filter_map(|f| {
            let v = raw.get(*f).or_else(|| raw.pointer(&format!("/{}", f.replace('.', "/"))))?;
            let s = text(v);
            (!s.is_empty() && s != "-").then(|| format!("{}={s}", f.rsplit('.').next().unwrap_or(f)))
        })
        .collect::<Vec<_>>()
        .join("  ");
    out.chars().take(240).collect()
}

#[cfg(test)]
mod summary_tests {
    use super::summary;
    use serde_json::json;

    #[test]
    fn key_fields_of_each_protocol_flat_or_nested() {
        assert_eq!(summary("rdp", &json!({"cookie": "admin", "result": "Success", "client_name": "-"})), "cookie=admin  result=Success");
        assert_eq!(summary("kerberos", &json!({"request_type": "TGS", "client": "bob/CORP", "service": ["krbtgt/CORP", "x"], "success": true})), "request_type=TGS  client=bob/CORP  service=krbtgt/CORP,x  success=true");
        assert_eq!(summary("x509", &json!({"certificate.subject": "CN=a"})), "subject=CN=a", "Zeek's flat dotted names");
        assert_eq!(summary("alert", &json!({"alert": {"signature": "ET X", "category": "C"}})), "signature=ET X  category=C", "Suricata's nested ones");
        assert_eq!(summary("snmp", &json!({"version": "2c", "community": "secret"})), "version=2c", "the community string is never shown");
        assert_eq!(summary("unknown_log", &json!({"a": 1})), "");
        assert_eq!(summary("smtp", &json!({"subject": "x".repeat(500)})).chars().count(), 240);
    }
}

#[cfg(test)]
mod community_id_tests {
    use super::normalize_zeek;
    use serde_json::json;

    const REF: &str = "1:LQU9qZlK+B5F3KDmev6m5PMibrg=";

    #[test]
    fn logs_without_one_get_their_connections_id_files_keep_the_uid() {
        let addr = |path: &str| json!({"_path": path, "uid": "Cabc", "id.orig_h": "128.232.110.120", "id.orig_p": 34855, "id.resp_h": "66.35.250.204", "id.resp_p": 80});
        // conn.log carries it: kept as written
        let mut conn = addr("conn"); conn["community_id"] = json!("1:given="); conn["proto"] = json!("tcp");
        assert_eq!(normalize_zeek(&conn).unwrap().community_id.as_deref(), Some("1:given="));
        // http.log has no community_id: computed from its addresses (TCP), same as the connection's
        assert_eq!(normalize_zeek(&addr("http")).unwrap().community_id.as_deref(), Some(REF));
        // dns.log defaults to UDP: a different id from the TCP one
        let dns = normalize_zeek(&addr("dns")).unwrap().community_id.unwrap();
        assert!(dns.starts_with("1:") && dns != REF);
        // files.log has no addresses: Zeek's uid
        assert_eq!(normalize_zeek(&json!({"_path": "files", "uid": "Cabc"})).unwrap().community_id.as_deref(), Some("Cabc"));
    }
}
