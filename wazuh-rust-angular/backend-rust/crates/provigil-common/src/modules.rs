//! The product modules a client may use (its licence, or its settings where no licence is
//! installed), as the sign-in token carries them in `features`. One rule for every server:
//! super admins may use everything, and a client has what its list names; an empty list is
//! nothing. (Until 2026-12-15 empty meant everything: the sign-in service then filled those in.)

pub const SIEM: &str = "siem";
pub const NDR: &str = "ndr";
pub const SOAR: &str = "soar";
pub const THREAT_INTEL: &str = "threat_intel";
pub const AI: &str = "ai";
/// The endpoint agent (fleet, inventory, FIM, configuration checks, vulnerabilities, response).
/// Until 2026-12-10 it was part of `siem`.
pub const EDR: &str = "edr";
/// When EDR became a module of its own (2026-12-10 00:00 UTC, Unix seconds).
pub const EDR_SINCE: u64 = 1_796_860_800;
/// Users and entities: unusual sign-ins, Active Directory. Until 2026-12-15 it was part of `siem`
/// and of `ndr`.
pub const UEBA: &str = "ueba";
/// When UEBA became a module of its own (2026-12-15 00:00 UTC, Unix seconds).
pub const UEBA_SINCE: u64 = 1_797_292_800;
pub const ALL: [&str; 7] = [NDR, SIEM, EDR, SOAR, THREAT_INTEL, UEBA, AI];
/// The list of a client without limits.
pub fn all() -> Vec<String> {
    ALL.map(str::to_string).to_vec()
}

/// Why a licence without modules is not issued.
pub const NO_MODULES: &str = "Choose at least one module for this client first: a licence without modules opens nothing";

/// A licence's modules as they are today: one issued before EDR (UEBA) was a module of its own
/// also covers it when it names the module it was part of. One without a list, from before an empty
/// list meant nothing (the same day as UEBA), covers every module.
pub fn with_split_modules(mut features: Vec<String>, issued_at: u64) -> Vec<String> {
    if features.is_empty() && issued_at < UEBA_SINCE {
        return all();
    }
    for (module, since, part_of) in [(EDR, EDR_SINCE, &[SIEM][..]), (UEBA, UEBA_SINCE, &[SIEM, NDR])] {
        let has = |m: &str| features.iter().any(|f| f.trim() == m);
        if issued_at < since && !has(module) && part_of.iter().any(|m| has(m)) {
            features.push(module.to_string());
        }
    }
    features
}

/// Whether a caller with this role and these features may use `module`.
pub fn allows(role: &str, features: &[String], module: &str) -> bool {
    role == "super_admin" || client_has(features, module)
}

/// Whether a client with these features (no role: background work for the client) has `module`.
pub fn client_has(features: &[String], module: &str) -> bool {
    features.iter().any(|f| f.trim() == module)
}

/// The answer a server gives when a module is not in the client's licence (HTTP 403).
/// `module` may name alternatives, "ndr|siem".
pub fn refusal(module: &str) -> String {
    let name = names(module);
    serde_json::json!({ "status": "error", "code": "MODULE_NOT_LICENSED", "module": module,
        "message": format!("{name} is not part of this organisation's licence") }).to_string()
}

/// A module's name for people; alternatives ("ndr|siem") as "NDR or SIEM".
pub fn names(module: &str) -> String {
    module
        .split('|')
        .map(|m| match m {
            SIEM => "SIEM",
            NDR => "NDR",
            EDR => "EDR",
            SOAR => "SOAR",
            THREAT_INTEL => "Threat Intelligence",
            AI => "AI",
            UEBA => "UEBA",
            other => other,
        })
        .collect::<Vec<_>>()
        .join(" or ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn the_rule() {
        assert!(allows("analyst", &f(&["siem", "soar"]), SOAR));
        assert!(!allows("analyst", &f(&["siem", "soar"]), NDR));
        assert!(!allows("tenant_admin", &f(&["ndr"]), SIEM));
        assert!(allows("super_admin", &f(&["ndr"]), SIEM), "super admins use everything");
        assert!(ALL.iter().all(|m| !allows("tenant_admin", &[], m) && !client_has(&[], m)), "an empty list is nothing");
        assert!(allows("super_admin", &[], NDR));
        assert!(allows("analyst", &f(&[" ndr "]), NDR), "spaces from a comma list are ignored");
        assert!(client_has(&f(&["siem", "ai"]), AI) && !client_has(&f(&["siem"]), AI));
        assert!(refusal(NDR).contains("MODULE_NOT_LICENSED") && refusal(NDR).contains("NDR is not part"));
        assert!(refusal("ndr|siem").contains("NDR or SIEM is not part"));
    }

    #[test]
    fn old_licences_keep_modules_split_off_later() {
        let now = |list: &[&str], at: u64| with_split_modules(f(list), at);
        assert_eq!(now(&["siem"], EDR_SINCE - 1), f(&["siem", "edr", "ueba"]), "issued before EDR was split off");
        assert_eq!(now(&["siem"], EDR_SINCE), f(&["siem", "ueba"]), "a licence since then says EDR itself");
        assert_eq!(now(&["ndr"], UEBA_SINCE - 1), f(&["ndr", "ueba"]), "UEBA was part of NDR too");
        assert_eq!(now(&["siem", "ndr"], UEBA_SINCE), f(&["siem", "ndr"]), "a new licence says UEBA itself");
        assert_eq!(now(&["edr", "soar"], 1), f(&["edr", "soar"]), "never part of these");
        assert_eq!(now(&["siem", "edr", "ueba"], 1), f(&["siem", "edr", "ueba"]), "no duplicate");
        assert_eq!(now(&[], UEBA_SINCE - 1), all(), "no list meant every module then");
        assert_eq!(now(&[], UEBA_SINCE), f(&[]), "and means nothing since");
    }
}
