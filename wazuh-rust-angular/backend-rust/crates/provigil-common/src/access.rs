//! Who may do what inside the modules a client has (modules.rs): page permissions with a level,
//! and the defaults of each role. One rule for every server (specs/provigil-modules-and-roles.md).
//!
//! A permission is stored as `alerts:view`, `alerts:work` or `alerts`. The plain name is Full: that
//! is how every user had it before levels existed.

/// What a user may do on a page. `Work`: handle alerts, cases and responses. `Full`: also the setup
/// (rules, playbooks, integrations).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    View,
    Work,
    Full,
}

impl Level {
    fn name(self) -> &'static str {
        match self {
            Level::View => "view",
            Level::Work => "work",
            Level::Full => "full",
        }
    }
}

/// The roles a client admin gives; a super admin also gives `tenant_admin` and `super_admin`.
pub const CLIENT_ROLES: [&str; 3] = ["senior_analyst", "analyst", "viewer"];

/// The EDR pages' permissions. They keep their `siem-` names from when EDR was part of SIEM, so
/// the pages already given to users stay given; the `edr` suite grants them, `siem` does not.
const EDR_PERMISSIONS: [&str; 5] = ["siem-agents", "siem-vulnerabilities", "siem-compliance", "siem-fim", "siem-active-response"];

pub fn is_platform(role: &str) -> bool {
    matches!(role, "super_admin" | "admin")
}

pub fn is_admin(role: &str) -> bool {
    is_platform(role) || role == "tenant_admin"
}

/// The level this user has for permission `key`; None: not the page. Admins have every page of
/// their licence, a suite (`siem`, `edr`) or `all` its pages, and a viewer never more than View.
pub fn level(role: &str, permissions: &[String], key: &str) -> Option<Level> {
    if is_admin(role) {
        return Some(Level::Full);
    }
    // deploying agents is granted on its own, never by a suite
    let suite = match key {
        "siem-agent-deploy" => "",
        k if EDR_PERMISSIONS.contains(&k) => "edr",
        k if k.starts_with("siem") => "siem",
        _ => "",
    };
    let best = permissions
        .iter()
        .filter_map(|p| {
            let (name, level) = match p.trim().split_once(':') {
                None => (p.trim(), Level::Full),
                Some((n, "work")) => (n, Level::Work),
                // an unknown level never gives more than looking
                Some((n, _)) => (n, Level::View),
            };
            let name = if name == "network" { "network-map" } else { name };
            (name == key || name == "all" || (!suite.is_empty() && name == suite)).then_some(level)
        })
        .max()?;
    Some(if role == "viewer" { Level::View } else { best })
}

/// Whether the user has one of `keys` ("siem-alerts|alerts") at `need` or above.
pub fn allows(role: &str, permissions: &[String], keys: &str, need: Level) -> bool {
    keys.split('|').any(|k| level(role, permissions, k) >= Some(need))
}

/// What an address needs.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Need {
    /// any signed-in user: their own settings, support, announcements, product status
    Anyone,
    /// one of these permissions, at this level
    Page(&'static str, Level),
    /// the client's admin (or the platform's)
    Admin,
    /// the platform's admin
    Platform,
}

/// An address (`:x` is any one part; everything below it too), what reading and changing it need.
pub struct Rule(pub &'static str, pub Need, pub Need);

/// For the tables of [`crate::access_rules`]: what reading needs, what changing needs.
pub const fn page(keys: &'static str, read: Level, change: Level) -> (Need, Need) {
    (Need::Page(keys, read), Need::Page(keys, change))
}
/// Anyone signed in reads, an admin changes.
pub const OPEN: (Need, Need) = (Need::Anyone, Need::Admin);
pub const ANYONE: (Need, Need) = (Need::Anyone, Need::Anyone);
pub const ADMIN: (Need, Need) = (Need::Admin, Need::Admin);
pub const PLATFORM: (Need, Need) = (Need::Platform, Need::Platform);

/// A server's table of rules: `"/api/x" => page("x", View, Full);`
#[macro_export]
macro_rules! access_rules {
    ($($path:literal => $need:expr;)*) => {
        &[$({
            const N: ($crate::access::Need, $crate::access::Need) = $need;
            $crate::access::Rule($path, N.0, N.1)
        }),*]
    };
}

/// What `path` needs: the longest rule that matches. None: nobody wrote a rule for it.
pub fn need(rules: &[Rule], read: bool, path: &str) -> Option<Need> {
    let path: Vec<&str> = path.trim_matches('/').split('/').collect();
    rules
        .iter()
        .filter_map(|r| {
            let parts: Vec<&str> = r.0.trim_matches('/').split('/').collect();
            let fits = parts.len() <= path.len() && parts.iter().zip(&path).all(|(a, b)| a.starts_with(':') || a == b);
            // of two as long, the one with fewer wildcards
            fits.then(|| (parts.len(), parts.iter().filter(|p| !p.starts_with(':')).count(), r))
        })
        .max_by_key(|(len, literal, _)| (*len, *literal))
        .map(|(_, _, r)| if read { r.1 } else { r.2 })
}

/// Why this user may not, for the 403 answer; None: they may. An address without a rule is refused.
pub fn refusal(role: &str, permissions: &[String], need: Option<Need>) -> Option<String> {
    let why = match need {
        Some(Need::Anyone) => return None,
        Some(Need::Page(keys, at)) => {
            if allows(role, permissions, keys, at) {
                return None;
            }
            let names = keys.replace('|', "' or '");
            if allows(role, permissions, keys, Level::View) {
                format!("You can look here, but not do this: it needs '{names}' at level {}", at.name())
            } else {
                format!("Missing permission '{names}'")
            }
        }
        Some(Need::Admin) if is_admin(role) => return None,
        Some(Need::Admin) => "Only your organisation's admin can do this".into(),
        Some(Need::Platform) if is_platform(role) => return None,
        Some(Need::Platform) => "Platform admins only".into(),
        None => "This address is not open to the console".into(),
    };
    Some(serde_json::json!({ "status": "error", "code": "PERMISSION_DENIED", "message": why }).to_string())
}

/// What a new user of a role gets: (permission, senior analyst, analyst, viewer). The table in the
/// spec ("Roles"); the licence still decides which of them mean anything.
type Defaults = (&'static str, Option<Level>, Option<Level>, Option<Level>);
const DEFAULTS: [Defaults; 30] = {
    const F: Option<Level> = Some(Level::Full);
    const W: Option<Level> = Some(Level::Work);
    const V: Option<Level> = Some(Level::View);
    const NO: Option<Level> = None;
    [
        ("dashboard", F, W, V),
        ("alerts", F, W, V),
        ("logs", F, W, V),
        ("live", F, W, V),
        ("network-map", F, W, V),
        ("assets", F, W, V),
        ("rules", F, V, NO),
        ("retrospective", F, NO, NO),
        ("honeypots", F, NO, NO),
        ("evidence", F, W, NO),
        ("health", F, V, V),
        ("ai-activity", F, W, NO),
        ("ai-report", F, W, NO),
        ("intel", F, V, V),
        ("soar", F, W, V),
        ("siem-dashboard", F, W, V),
        ("siem-alerts", F, W, V),
        ("siem-console", F, W, V),
        ("siem-logs", F, W, NO),
        ("siem-collectors", F, V, NO),
        ("siem-rules", F, V, NO),
        ("siem-parsers", F, NO, NO),
        ("siem-logtest", F, W, NO),
        ("siem-mitre", F, V, V),
        ("siem-agents", F, V, V),
        ("siem-vulnerabilities", F, V, V),
        ("siem-compliance", F, V, V),
        ("siem-fim", F, W, NO),
        ("siem-active-response", F, W, NO),
        ("ueba", F, W, NO),
    ]
};

/// The permissions a new user of `role` starts with, as they are stored.
pub fn role_defaults(role: &str) -> Vec<String> {
    DEFAULTS
        .iter()
        .filter_map(|(key, senior, analyst, viewer)| {
            let level = match role {
                "senior_analyst" => senior,
                "viewer" => viewer,
                _ => analyst,
            };
            level.map(|l| if l == Level::Full { key.to_string() } else { format!("{key}:{}", l.name()) })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use Level::*;

    fn p(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn levels() {
        let l = |list: &[&str], key: &str| level("analyst", &p(list), key);
        assert_eq!(l(&["alerts"], "alerts"), Some(Full), "a user from before levels keeps everything");
        assert_eq!(l(&["alerts:work"], "alerts"), Some(Work));
        assert_eq!(l(&["alerts:view", " alerts:work "], "alerts"), Some(Work), "the higher one");
        assert_eq!(l(&["alerts:fulll"], "alerts"), Some(View), "an unknown level only looks");
        assert_eq!(l(&["alertsx", "rules"], "alerts"), None);
        assert_eq!(l(&["siem:view"], "siem-rules"), Some(View), "a suite gives its level");
        assert_eq!((l(&["siem"], "siem-agents"), l(&["edr"], "siem-agents"), l(&["edr"], "siem-alerts")), (None, Some(Full), None));
        assert_eq!((l(&["siem", "edr"], "siem-agent-deploy"), l(&["siem"], "ueba"), l(&["siem"], "dashboard")), (None, None, None));
        assert_eq!(l(&["all"], "honeypots"), Some(Full));
        assert_eq!(level("viewer", &p(&["alerts", "all"]), "alerts"), Some(View), "a viewer only looks, whatever was ticked");
        assert_eq!(level("tenant_admin", &[], "rules"), Some(Full));
        assert!(allows("analyst", &p(&["alerts:view", "soar:work"]), "alerts|soar", Work));
        assert!(!allows("analyst", &p(&["alerts:view"]), "alerts|soar", Work));
    }

    #[test]
    fn the_longest_rule_wins_and_no_rule_is_a_refusal() {
        let rules = [
            Rule("/api/agents", Need::Page("agents", View), Need::Page("agents", Full)),
            Rule("/api/agents/:id/fim", Need::Page("fim", View), Need::Page("fim", Work)),
            Rule("/api/agents/import/fim", Need::Admin, Need::Admin),
        ];
        assert_eq!(need(&rules, true, "/api/agents/"), Some(Need::Page("agents", View)));
        assert_eq!(need(&rules, false, "/api/agents/7"), Some(Need::Page("agents", Full)));
        assert_eq!(need(&rules, false, "/api/agents/7/fim/x"), Some(Need::Page("fim", Work)));
        assert_eq!(need(&rules, true, "/api/agents/import/fim"), Some(Need::Admin), "a name beats a wildcard");
        assert_eq!(need(&rules, true, "/api/agentsx"), None);
        let refused = |role: &str, list: &[&str], n| refusal(role, &p(list), n).unwrap_or_default();
        assert!(refused("super_admin", &[], None).contains("not open"), "no rule: nobody");
        assert!(refused("analyst", &["fim:view"], Some(Need::Page("fim", Work))).contains("You can look"));
        assert!(refused("analyst", &[], Some(Need::Page("fim|x", View))).contains("Missing permission 'fim' or 'x'"));
        assert!(refused("analyst", &["all"], Some(Need::Admin)).contains("admin"));
        assert!(refused("tenant_admin", &[], Some(Need::Platform)).contains("Platform"));
        assert_eq!(refused("tenant_admin", &[], Some(Need::Admin)), "");
    }

    /// The defaults are the table the owner agreed to (specs/provigil-modules-and-roles.md).
    #[test]
    fn role_defaults_follow_the_table() {
        let has = |role: &str, key: &str| level(role, &role_defaults(role), key);
        assert_eq!((has("senior_analyst", "siem-parsers"), has("analyst", "siem-parsers"), has("viewer", "siem-parsers")), (Some(Full), None, None));
        assert_eq!((has("senior_analyst", "soar"), has("analyst", "soar"), has("viewer", "soar")), (Some(Full), Some(Work), Some(View)));
        assert_eq!((has("analyst", "siem-active-response"), has("viewer", "siem-active-response")), (Some(Work), None), "analysts may block");
        assert!(role_defaults("viewer").iter().all(|x| x.ends_with(":view")));
        for key in ["executive", "siem-agent-deploy"] {
            assert_eq!(has("senior_analyst", key), None, "{key} is given by hand");
        }
    }
}
