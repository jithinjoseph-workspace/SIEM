//! What each address of this server needs from the user: a page permission with a level, or an
//! admin (provigil-common access.rs; specs/provigil-modules-and-roles.md, "Roles"). The licence is
//! checked apart (tenancy.rs `required_module`). The longest matching rule counts, and an address
//! without one is refused: the test below fails when a new route has no rule.
//!
//! `view` opens an address to users who may look at the page. `Work` changes are what analysts do
//! with alerts, cases and responses; everything else that changes something is `Full`.

use axum::http::Method;
use provigil_common::access::{page, Level::*, Need, Need::*, Rule, ADMIN, ANYONE, OPEN, PLATFORM};

/// The Overview page and its widgets: figures of every product the client has.
const OVERVIEW: &str = "dashboard|siem-dashboard|alerts|assets|siem-alerts|siem-agents|siem-vulnerabilities|siem-compliance|siem-fim|siem-active-response";
const ALERTS: &str = "siem-alerts|siem-dashboard";
const RESPOND: &str = "siem-active-response|siem-agents";
const INTEL: &str = "siem-alerts|intel";
/// Investigating: alerts, also from a case.
const INVESTIGATE: &str = "siem-alerts|soar";

pub static RULES: &[Rule] = provigil_common::access_rules! {
    // ── every signed-in user ──
    "/api/tenant/features" => OPEN;
    "/api/announcements" => OPEN;
    "/api/announcements/:id/read" => ANYONE;
    "/api/support" => ANYONE;
    "/api/settings" => OPEN;
    "/api/agent-status" => OPEN;
    "/api/scale-status" => OPEN;
    "/api/leader/status" => OPEN;
    "/api/kafka/status" => OPEN;
    "/api/monitor/kafka" => OPEN;
    "/api/interfaces" => OPEN;
    "/api/sensor-keys" => OPEN;
    "/api/sensor" => ADMIN;
    "/api/license" => (Anyone, Platform);
    // their own dashboards and page layout
    "/api/v1/dashboards" => ANYONE;
    // (widget-data checks the permission of the widget's source itself)
    "/api/v1/overview-layout" => ANYONE;
    "/api/aria/status" => OPEN;

    // ── the platform, and a client's own administration ──
    "/api/admin" => PLATFORM;
    "/api/admin/active-sessions" => ADMIN;
    "/api/admin/sessions" => ADMIN;
    "/api/admin/site-location" => ADMIN;
    "/api/admin/version" => ADMIN;
    "/api/admin/apply-update" => ADMIN;
    "/api/license/generate" => PLATFORM;
    "/api/license/installer" => PLATFORM;
    "/api/licenses" => PLATFORM;
    "/api/cluster" => PLATFORM;
    "/api/settings/smtp" => PLATFORM;
    "/api/settings/ai" => PLATFORM;
    "/api/v1/manager" => PLATFORM;
    "/api/v1/swarm" => ADMIN;
    "/api/v1/swarm/status" => page(INTEL, View, Full);
    "/api/v1/swarm/matches" => page(INTEL, View, Full);
    "/api/v1/tenant" => ADMIN;
    // deploying agents is given on its own
    "/api/v1/tenant/agent-key" => (Page("siem-agent-deploy", Full), Admin);
    "/api/v1/deploy" => page("siem-agent-deploy", Full, Full);
    "/api/v1/endpoint-policies" => ADMIN;
    "/api/v1/syslog" => ADMIN;
    "/api/siem/ingest-keys" => page("siem-sources", Full, Full);
    "/api/siem/connectors" => page("siem-sources", Full, Full);
    "/api/siem/connectors/azure-flows" => ADMIN;
    "/api/siem/retention" => ADMIN;
    "/api/siem/archive" => ADMIN;
    "/api/siem/sources" => page("siem-sources", View, Full);
    "/api/sources" => page("siem-sources", View, Full);
    "/api/v1/siem/history-import" => page("siem-sources", Full, Full);
    "/api/v1/reports/schedule" => ADMIN;

    // ── Overview ──
    "/api/dashboard" => page(OVERVIEW, View, Full);
    "/api/siem/dashboard" => page(OVERVIEW, View, Full);
    "/api/stats" => page(OVERVIEW, View, Full);
    "/api/severity" => page(OVERVIEW, View, Full);
    "/api/hits" => page(OVERVIEW, View, Full);
    "/api/top-ips" => page(OVERVIEW, View, Full);
    "/api/threat-map" => page("alerts|siem-alerts", View, Full);
    "/api/threat-intel-map" => page("alerts|siem-alerts", View, Full);
    "/api/v1/stats" => page("dashboard|siem-dashboard|siem-alerts|siem-logs", View, Full);
    "/api/v1/reports" => page("executive|dashboard|siem-dashboard|ueba", View, Full);
    "/api/v1/executive" => page("executive", View, Full);
    "/api/v1/audit" => page("executive", View, Full);

    // ── SIEM ──
    "/api/v1/alerts" => page(ALERTS, View, Work);
    // the live stream checks the permission itself and says so (handle_ws_socket)
    "/ws" => ANYONE;
    "/api/ws" => ANYONE;
    "/api/v1/events" => page("siem-logs|siem-dashboard|siem-alerts", View, Full);
    "/api/events" => page("siem-logs|siem-dashboard|siem-alerts", View, Full);
    "/api/v1/siem/triage" => page("siem-alerts", View, Work);
    "/api/v1/siem/suppressions" => page("siem-alerts", Work, Full);
    "/api/v1/siem/ai-activity" => page("siem-alerts", Work, Full);
    "/api/v1/siem/memory" => page("siem-alerts", Work, Work);
    "/api/v1/siem/insights" => page("siem-alerts", View, Full);
    "/api/v1/siem/insights/team" => ADMIN;
    "/api/v1/siem/investigate" => page(INVESTIGATE, Work, Work);
    "/api/v1/siem/explain" => page(INVESTIGATE, Work, Work);
    "/api/v1/siem/copilot" => page(INVESTIGATE, Work, Work);
    "/api/v1/ai" => page(INVESTIGATE, Work, Work);
    // the assistant on every page reads the alerts; asking changes nothing
    "/api/aria" => page("alerts|siem-alerts", View, View);
    "/api/v1/posture" => page("siem-alerts", View, Full);
    "/api/v1/rules" => page("siem-rules|siem-alerts|siem-dashboard", View, Full);
    "/api/rules" => page("siem-rules|siem-alerts|siem-dashboard", View, Full);
    "/api/v1/siem/sigma" => page("siem-rules", View, Full);
    "/api/v1/siem/retrospective" => page("siem-rules", Full, Full);
    "/api/trusted-domains" => page("alerts|siem-alerts", View, Full);
    "/api/honeypots" => page("honeypots", View, Full);
    "/api/v1/simulate" => page("siem-rules", Full, Full);
    "/api/v1/logtest" => page("siem-logtest", View, Work);
    "/api/v1/parsers" => page("siem-parsers", View, Full);
    "/api/v1/mitre" => page("siem-mitre", View, Full);
    "/api/v1/siem/predictions" => page("siem-mitre", View, Full);
    "/api/v1/redswarm" => page("siem-mitre", Full, Full);
    "/api/v1/siem/collectors" => page("siem-collectors", View, Full);
    "/api/v1/siem/collector-images" => page("siem-collectors", View, Full);
    "/api/v1/siem/decisions" => page("siem-alerts", Full, Full);
    // approving and the policy: the admin (decisions.rs asks for the client's own)
    "/api/v1/siem/decisions/policy" => ADMIN;
    "/api/v1/siem/decisions/:id/approve" => ADMIN;
    "/api/v1/siem/decisions/:id/reject" => ADMIN;

    // ── XDR: network and host alerts ──
    "/api/v1/xdr" => page("alerts|siem-alerts", View, Work);
    "/api/xdr" => page("alerts|siem-alerts", View, Full);
    // the rules pages and the retrospective scans show it too
    "/api/xdr/rule-health" => page("alerts|siem-alerts|rules|siem-rules|retrospective", View, Full);

    // ── EDR ──
    // without `siem-agents` the list holds the collectors and their computers only (get_agents)
    "/api/v1/agents" => page("siem-agents|siem-collectors", View, Full);
    "/api/agents" => page("siem-agents|siem-collectors", View, Full);
    "/agents" => page("siem-agents", View, Full);
    "/api/v1/agents/:id" => page("siem-agents", View, Full);
    "/api/agents/:id" => page("siem-agents", View, Full);
    "/api/v1/agents/:id/vulnerabilities" => page("siem-vulnerabilities", View, Full);
    "/api/v1/agents/:id/syscollector/packages" => page("siem-vulnerabilities", View, Full);
    "/api/v1/agents/:id/sca" => page("siem-compliance", View, Full);
    "/api/v1/agents/:id/fim" => page("siem-fim", View, Full);
    // investigating an alert
    "/api/v1/agents/:id/process-tree" => page("siem-alerts", View, Work);
    // a shell on the computer, and the files fetched with it
    "/api/v1/agents/:id/live-response" => page("siem-agents", Full, Full);
    // block, isolate, stop a process, quarantine a file
    "/api/v1/agent/commands" => page(RESPOND, Work, Work);
    "/api/v1/active-response" => page("siem-active-response", View, Work);
    "/api/v1/intent" => page(RESPOND, Work, Work);
    "/api/v1/risk-fabric" => page(RESPOND, Work, Work);
    "/api/v1/deception" => page("siem-agents", View, Full);
    "/api/v1/edr" => page("siem-agents", View, Full);
    "/api/v1/segments" => page("siem-agents|siem-vulnerabilities", View, Full);
    "/api/v1/groups" => page("siem-agents|siem-vulnerabilities|siem-agent-deploy", View, Full);
    "/api/v1/assets" => page("siem-agents", View, Full);
    "/api/v1/vulnerabilities" => page("siem-vulnerabilities", View, Full);
    // the Asset Coverage page shows and imports them
    "/api/v1/vulnerabilities/import" => page("siem-vulnerabilities|siem-agents", View, Full);
    "/api/v1/vulnerabilities/imported" => page("siem-vulnerabilities|siem-agents", View, Full);
    "/api/v1/vulnerabilities/passive" => page("siem-vulnerabilities|siem-agents", View, Full);
    "/api/v1/compliance" => page("siem-compliance", View, Full);
    "/api/v1/fim" => page("siem-fim", View, Full);
    "/api/v1/syscheck" => page("siem-fim", View, Full);
    "/syscheck" => page("siem-fim", View, Full);

    // ── SOAR ──
    "/api/soar" => page("soar", View, Full);
    "/api/soar/cases" => page("soar", View, Work);
    "/api/soar/integrations" => page("soar", Full, Full);
    "/api/v1/soar" => page("soar", View, Work);
    "/api/v1/siem/incidents" => page("soar", View, Full);
    "/api/blocks" => page("soar", View, Work);
    "/api/isolations" => page("soar", View, Work);
    "/api/isolate" => page("soar", View, Work);
    "/api/unisolate" => page("soar", View, Work);

    // ── Threat Intelligence ──
    "/api/v1/siem/intel" => page(INTEL, View, Full);
    // an analyst puts an address on the watch list when closing a case
    "/api/v1/siem/intel/watchlist" => page(INTEL, View, Work);
    "/api/v1/siem/intel/taxii" => ADMIN;
    "/api/threat-intel" => page(INTEL, View, Full);
    "/api/v1/threat-intel" => page(INTEL, View, Full);

    // ── UEBA ──
    "/api/v1/ueba" => page("ueba", View, Full);
    "/api/v1/ad" => page("ueba", View, Full);
    "/api/v1/ad/settings" => ADMIN;
};

pub fn need(method: &Method, path: &str) -> Option<Need> {
    provigil_common::access::need(RULES, matches!(*method, Method::GET | Method::HEAD), path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use provigil_common::access::{role_defaults, refusal};

    fn may(role: &str, m: Method, path: &str) -> bool {
        refusal(role, &role_defaults(role), need(&m, path)).is_none()
    }

    /// Every route of main.rs and of the engines nested there is public (agents, sign-in) or has a rule.
    #[test]
    fn every_route_has_a_rule() {
        let main = include_str!("main.rs");
        let mut routes = 0;
        for part in main.split(".route(").skip(1).chain(main.split(".nest_service(").skip(1)) {
            let Some(path) = part.trim_start().strip_prefix('"').and_then(|p| p.split('"').next()).filter(|p| p.starts_with('/')) else { continue };
            routes += 1;
            let asked = path.split('/').map(|s| if s.starts_with(':') { "x1" } else { s }).collect::<Vec<_>>().join("/");
            let public = [Method::GET, Method::POST].iter().any(|m| crate::tenancy::is_public(m, &asked));
            assert!(public || need(&Method::GET, &asked).is_some(), "{path}: write down who may use it (page_rules.rs)");
        }
        assert!(routes > 350, "the routes were not found: {routes}");
    }

    /// The owner's table: what each role starts with, on the server.
    #[test]
    fn roles() {
        let (get, post) = (Method::GET, Method::POST);
        // (path, method, senior analyst, analyst, viewer)
        let table: &[(&str, &Method, bool, bool, bool)] = &[
            ("/api/v1/alerts", &get, true, true, true),
            ("/api/v1/siem/triage", &get, true, true, true),
            ("/api/v1/siem/triage/r1/dismiss", &post, true, true, false),
            ("/api/v1/siem/suppressions", &get, true, true, false),
            ("/api/v1/siem/suppressions", &post, true, false, false),
            ("/api/v1/siem/copilot", &post, true, true, false),
            ("/api/v1/events", &get, true, true, true),
            ("/api/rules", &get, true, true, true),
            ("/api/rules/7/toggle", &post, true, false, false),
            ("/api/v1/parsers", &get, true, false, false),
            ("/api/v1/logtest", &post, true, true, false),
            ("/api/v1/redswarm/status", &get, true, false, false),
            ("/api/v1/siem/predictions", &get, true, true, true),
            ("/api/v1/siem/retrospective/scans", &get, true, false, false),
            ("/api/v1/siem/decisions", &get, true, false, false),
            ("/api/v1/siem/decisions/d1/approve", &post, false, false, false),
            ("/api/v1/agents", &get, true, true, true),
            ("/api/v1/agents/042/deactivate", &post, true, false, false),
            ("/api/v1/agents/042/live-response", &post, true, false, false),
            ("/api/v1/agents/042/live-response/r1/download", &get, true, false, false),
            ("/api/v1/agent/commands", &post, true, true, false),
            ("/api/v1/active-response/actions", &post, true, true, false),
            ("/api/v1/intent/summary", &get, true, true, false),
            ("/api/soar/cases", &get, true, true, true),
            ("/api/soar/cases/c1/status", &Method::PUT, true, true, false),
            ("/api/soar/native/playbooks", &get, true, true, true),
            ("/api/soar/native/playbooks", &post, true, false, false),
            ("/api/soar/integrations", &get, true, false, false),
            ("/api/blocks/manual", &post, true, true, false),
            ("/api/isolate", &post, true, true, false),
            ("/api/v1/siem/intel/lookup", &get, true, true, true),
            ("/api/v1/siem/intel/import", &post, true, false, false),
            ("/api/v1/ueba/users", &get, true, true, false),
            ("/api/xdr/engine/settings", &Method::PUT, true, false, false),
            ("/api/v1/executive/compare", &get, false, false, false),
            ("/api/v1/tenant/agent-key", &get, false, false, false),
            ("/api/v1/dashboards", &get, true, true, true),
            ("/api/support/messages", &post, true, true, true),
            ("/api/admin/health", &get, false, false, false),
            ("/api/not-written-down", &get, false, false, false),
        ];
        for (path, method, senior, analyst, viewer) in table {
            let got = ["senior_analyst", "analyst", "viewer"].map(|r| may(r, (*method).clone(), path));
            assert_eq!(got, [*senior, *analyst, *viewer], "{method} {path}");
        }
        assert!(may("tenant_admin", get.clone(), "/api/v1/tenant/agent-key") && !may("tenant_admin", get.clone(), "/api/admin/health"));
        assert!(may("super_admin", get, "/api/admin/health"));
    }
}
