//! What each address of this engine needs from the user: a page permission with a level, or an
//! admin. The same table siem-api has (its page_rules.rs), with the shared rule of provigil-common
//! access.rs (specs/provigil-modules-and-roles.md, "Roles"). The longest matching rule counts; an
//! address without one is refused, and the test below fails for a route that has none.

use provigil_common::access::{page, Level::*, Need, Need::*, Rule, ADMIN, ANYONE, OPEN, PLATFORM};
use provigil_common::modules::{self, SOAR, THREAT_INTEL};

use super::AuthClaims;

/// Figures that several NDR pages show.
const FIGURES: &str = "dashboard|alerts|logs|live|network-map|assets|evidence|health|ai-activity|ai-report|intel";
const ALERTS: &str = "alerts|dashboard";
/// Blocks and isolation here are the sensor's: NDR alone has them, from the Alerts or SOAR page.
const RESPOND: &str = "alerts|soar";
const EVIDENCE: &str = "evidence|alerts|soar";
const AI: &str = "ai-activity|ai-report|alerts|dashboard|evidence";

pub static RULES: &[Rule] = provigil_common::access_rules! {
    // ── every signed-in user ──
    "/api/tenant/features" => (Anyone, Platform);
    "/api/announcements" => (Anyone, Platform);
    "/api/announcements/:id/read" => ANYONE;
    "/api/support" => ANYONE;
    "/api/overview-layout" => ANYONE;
    "/api/agent-status" => OPEN;
    "/api/scale-status" => OPEN;
    "/api/interfaces" => OPEN;
    "/api/sensor-keys" => OPEN;
    "/api/settings" => OPEN;
    "/api/aria/status" => OPEN;
    // where addresses are, for any map: nothing changes
    "/api/geo-lookup" => ANYONE;

    // ── the platform, and a client's own administration ──
    "/api/admin" => PLATFORM;
    "/api/admin/active-sessions" => ADMIN;
    "/api/admin/sessions" => ADMIN;
    "/api/admin/version" => ADMIN;
    "/api/admin/apply-update" => ADMIN;
    "/api/license" => PLATFORM;
    "/api/licenses" => PLATFORM;
    "/api/settings/smtp" => PLATFORM;
    "/api/settings/ai" => PLATFORM;
    "/api/settings/trusted-cloud" => PLATFORM;
    "/api/storage" => (Admin, Platform);
    "/api/monitor" => (Admin, Platform);
    // one list for all clients
    "/api/doh-providers" => (Admin, Platform);
    "/api/sensors" => ADMIN;
    "/api/sensor/control" => ADMIN;
    // the sensor beside the server ([`refusal`]: the default client's)
    "/api/interface" => page("setup", View, Full);
    "/api/start" => page("setup", Full, Full);
    "/api/stop" => page("setup", Full, Full);

    // ── pages ──
    "/api/stats" => page(FIGURES, View, Full);
    "/api/severity" => page(FIGURES, View, Full);
    "/api/protocols" => page(FIGURES, View, Full);
    "/api/top-ips" => page(FIGURES, View, Full);
    "/api/export" => page(ALERTS, View, Full);
    "/api/events" => page("logs|live|dashboard", View, Full);
    "/api/export-logs" => page("logs|live", View, Full);
    "/api/events/by-cid" => page("logs|live|evidence|alerts|soar", View, Full);
    "/api/hits" => page("alerts|dashboard|network-map|assets", View, Full);
    "/api/entity-scores" => page(ALERTS, View, Full);
    "/api/incidents" => page("alerts", View, Work);
    "/api/triage" => page("alerts", View, Work);
    "/api/ml" => page("alerts", Work, Full);
    // the preview of a model counts alerts, it changes nothing
    "/api/ml/custom-models/preview" => page("alerts", Work, Full);
    "/api/threat-map" => page("alerts|intel|dashboard", View, Full);
    "/api/threat-intel-map" => page("alerts|intel|dashboard", View, Full);
    "/api/ai-suppressions" => page("alerts|ai-activity", View, Full);
    "/api/trusted-domains" => page("alerts", View, Full);
    "/api/network-map" => page("network-map|alerts|assets", View, Full);
    "/api/assets" => page("assets|alerts|network-map", View, Work);
    "/api/assets/subnet-roles" => page("assets|network-map", View, Full);
    "/api/ipam" => page("assets|network-map", View, Full);
    "/api/rules" => page("rules|retrospective|alerts|dashboard", View, Full);
    "/api/retrospective" => page("retrospective", Full, Full);
    // the Rules page shows which rules fired
    "/api/retrospective/fired-rules" => page("rules|retrospective", View, Full);
    "/api/honeypots" => page("honeypots", View, Full);
    "/api/tls-servers" => page("alerts", View, Full);
    "/api/tls-servers/setting" => ADMIN;
    "/api/evidence" => page(EVIDENCE, View, Work);
    "/api/arkime" => page(EVIDENCE, View, Work);
    // the recorded traffic itself
    "/api/arkime/pcap" => page(EVIDENCE, Work, Work);
    "/api/pcap" => page(EVIDENCE, Work, Work);
    "/api/aria" => page(AI, View, View);
    "/api/ai-activity" => page("ai-activity", View, Full);
    "/api/threat" => page(AI, View, Full);

    // ── response and Threat Intelligence ──
    "/api/soar" => page("soar", View, Full);
    "/api/soar/cases" => page("soar", View, Work);
    "/api/soar/jira" => page("soar", Work, Work);
    "/api/soar/integrations" => page("soar", Full, Full);
    "/api/blocks" => page(RESPOND, View, Work);
    "/api/isolations" => page(RESPOND, View, Work);
    "/api/isolate" => page(RESPOND, View, Work);
    "/api/unisolate" => page(RESPOND, View, Work);
    "/api/threat-intel" => page("intel", View, Full);
};

/// The live stream carries alerts and traffic: the pages that show them.
pub const LIVE: &str = "alerts|live|dashboard|logs";

/// What the sensors, their installer and the sign-in page call without a user's token; each checks
/// its own key. The live stream checks the user itself (websocket.rs).
pub fn is_public(path: &str) -> bool {
    matches!(
        path.trim_end_matches('/'),
        "/api/health" | "/ws" | "/api/ingest" | "/api/install-sensor.sh" | "/api/uninstall-sensor.sh" | "/api/client-errors"
            | "/api/sensor/pcap-uploader.py" | "/api/sensor/register" | "/api/sensor/heartbeat" | "/api/sensor/checkin" | "/api/sensor/command"
    ) || super::is_sensor_pcap_path(path)
}

/// Why the caller may not use `path`, as the 403 body; None when they may. Every address here is
/// the NDR module's (checked before), these two products' need their own module as well.
pub fn refusal(read: bool, path: &str, claims: &AuthClaims) -> Option<String> {
    let under = |prefix: &str| path == prefix || path.strip_prefix(prefix).is_some_and(|r| r.starts_with('/'));
    let module = if under("/api/soar") { Some(SOAR) } else { under("/api/threat-intel").then_some(THREAT_INTEL) };
    if let Some(m) = module.filter(|m| !modules::allows(&claims.role, &claims.features, m)) {
        return Some(modules::refusal(m));
    }
    // an admin of another client must not stop the sensor beside the server
    let own_sensor = !read && ["/api/interface", "/api/start", "/api/stop"].iter().any(|p| under(p));
    let need = if own_sensor && claims.tenant_id != "default" { Some(Need::Platform) } else { provigil_common::access::need(RULES, read, path) };
    provigil_common::access::refusal(&claims.role, &claims.permissions, need)
}

#[cfg(test)]
mod tests {
    use super::*;
    use provigil_common::access::role_defaults;

    fn claims(role: &str, features: &[&str], permissions: Vec<String>) -> AuthClaims {
        serde_json::from_value(serde_json::json!({
            "sub": "u", "role": role, "tenant_id": "t", "features": features, "permissions": permissions,
            "sensor_ids": [], "exp": 1, "iat": 1, "jti": "j", "ai_enabled": true,
        })).expect("claims")
    }

    fn given(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn every_route_has_a_rule() {
        let mut routes = 0;
        for part in include_str!("../main.rs").split(".route(").skip(1) {
            let Some(path) = part.trim_start().strip_prefix('"').and_then(|p| p.split('"').next()) else { continue };
            routes += 1;
            let asked = path.split('/').map(|s| if s.starts_with(':') { "x1" } else { s }).collect::<Vec<_>>().join("/");
            assert!(
                is_public(&asked) || provigil_common::access::need(RULES, true, &asked).is_some(),
                "{path}: write down who may use it (page_rules.rs)"
            );
        }
        assert!(routes > 170, "the routes were not found: {routes}");
    }

    #[test]
    fn only_the_sensors_own_addresses_are_public() {
        for p in ["/api/sensor/checkin", "/api/ingest", "/api/pcap/upload", "/ws"] {
            assert!(is_public(p), "{p}");
        }
        for p in ["/api/sensor-keys", "/api/sensors/assign", "/api/sensor/control", "/api/ingestx", "/api/pcap/abc", "/wsx"] {
            assert!(!is_public(p), "{p} needs a user");
        }
    }

    #[test]
    fn roles() {
        let all = ["ndr", "soar", "threat_intel"];
        // (path, reading?, senior analyst, analyst, viewer)
        let table = [
            ("/api/hits", true, true, true, true),
            ("/api/triage/7/apply", false, true, true, false),
            ("/api/rules", true, true, true, true),
            ("/api/rules/7/toggle", false, true, false, false),
            ("/api/rules/reload", false, true, false, false),
            ("/api/assets/10.0.0.1", false, true, true, false),
            ("/api/assets/subnet-roles", false, true, false, false),
            ("/api/ml/hosts", true, true, true, false),
            ("/api/ml/custom-models", false, true, false, false),
            ("/api/retrospective/scan", false, true, false, false),
            ("/api/honeypots", true, true, false, false),
            ("/api/blocks", true, true, true, true),
            ("/api/blocks/manual", false, true, true, false),
            ("/api/isolate", false, true, true, false),
            ("/api/soar/cases/7/status", false, true, true, false),
            ("/api/soar/native/playbooks", false, true, false, false),
            ("/api/soar/integrations", true, true, false, false),
            ("/api/threat-intel", true, true, true, true),
            ("/api/threat-intel/add", false, true, false, false),
            ("/api/pcap/abc", true, true, true, false),
            ("/api/settings", true, true, true, true),
            // the admin's: thresholds, the sensor, lists of the whole platform
            ("/api/settings", false, false, false, false),
            ("/api/start", false, false, false, false),
            ("/api/interface", false, false, false, false),
            ("/api/sensor/control", false, false, false, false),
            ("/api/doh-providers", false, false, false, false),
            ("/api/not-written-down", true, false, false, false),
        ];
        for (path, read, senior, analyst, viewer) in table {
            let got = ["senior_analyst", "analyst", "viewer"].map(|r| refusal(read, path, &claims(r, &all, role_defaults(r))).is_none());
            assert_eq!(got, [senior, analyst, viewer], "{path} reading: {read}");
        }
    }

    #[test]
    fn the_servers_own_sensor_is_the_default_clients() {
        let mut admin = claims("tenant_admin", &["ndr"], vec![]);
        for p in ["/api/start", "/api/stop", "/api/interface"] {
            admin.tenant_id = "t".into();
            assert!(refusal(false, p, &admin).is_some(), "{p}: another client's admin");
            admin.tenant_id = "default".into();
            assert!(refusal(false, p, &admin).is_none(), "{p}");
        }
        assert!(refusal(false, "/api/sensor/control", &admin).is_none() && refusal(false, "/api/settings", &admin).is_none());
        assert!(refusal(false, "/api/doh-providers", &admin).is_some(), "one list for all clients");
    }

    #[test]
    fn responses_need_soar_and_feeds_need_threat_intel() {
        let refused = |p: &str, c: &AuthClaims| refusal(true, p, c).unwrap_or_default();
        let ndr_only = claims("analyst", &["ndr"], given(&["all"]));
        for p in ["/api/soar/native/playbooks", "/api/threat-intel/watchlist"] {
            assert!(refused(p, &ndr_only).contains("MODULE_NOT_LICENSED"), "{p}");
            assert!(refused(p, &claims("tenant_admin", &["ndr"], vec![])).contains("MODULE_NOT_LICENSED"), "{p}: an admin has no more modules than the licence");
            assert!(refused(p, &claims("analyst", &["ndr", "soar", "threat_intel"], given(&["alerts"]))).contains("PERMISSION_DENIED"), "{p}");
        }
        // the sensor's own blocks and isolations: NDR alone, with the Alerts or the SOAR page
        for p in ["/api/blocks", "/api/blocks/manual", "/api/isolations", "/api/isolate", "/api/unisolate"] {
            for permission in ["alerts", "soar"] {
                assert!(refusal(false, p, &claims("analyst", &["ndr"], given(&[permission]))).is_none(), "{p}");
            }
            assert!(refused(p, &claims("analyst", &["ndr"], given(&["network"]))).contains("PERMISSION_DENIED"), "{p}");
        }
        for p in ["/api/hits", "/api/threat-intel-map", "/api/threat-map"] {
            assert!(refusal(true, p, &ndr_only).is_none(), "{p}: NDR's own");
        }
    }
}
