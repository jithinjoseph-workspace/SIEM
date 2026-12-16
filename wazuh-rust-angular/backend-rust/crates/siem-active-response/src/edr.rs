//! The endpoint responses the console adds to the upstream (not in upstream 4.14.7):
//! kill-process, quarantine-file and isolate-host. What they may touch is
//! decided here, apart from the Windows calls, so it is tested on any OS.

use std::net::Ipv4Addr;

use serde_json::Value;

/// One `extra_args` item `key=value` (whole, spaces included: a path can hold them).
pub fn extra_arg(input: &Value, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    input["parameters"]["extra_args"].as_array()?.iter().find_map(|a| a.as_str()?.strip_prefix(prefix.as_str()).map(String::from))
}

/// Whether `extra_args` holds the bare item `flag`.
pub fn has_extra_flag(input: &Value, flag: &str) -> bool {
    input["parameters"]["extra_args"].as_array().is_some_and(|args| args.iter().any(|a| a.as_str() == Some(flag)))
}

/// A JSON string literal (for the result lines the programs log).
pub fn json_str(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn norm(p: &str) -> String {
    p.trim().replace('/', "\\").to_lowercase()
}

/// Windows processes whose end crashes or locks the machine (when they run from System32).
const CRITICAL: [&str; 8] = ["smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "lsaiso.exe", "svchost.exe"];

/// Why the process must not be killed; None when it may be.
pub fn kill_refusal(pid: u32, image: &str, system_root: &str) -> Option<String> {
    if pid <= 4 {
        return Some(format!("PID {pid} is the system itself"));
    }
    let image = norm(image);
    let (dir, name) = image.rsplit_once('\\').unwrap_or(("", image.as_str()));
    if name == "provigil-agent.exe" || name == "wazuh-agent.exe" {
        return Some("it is the agent itself".into());
    }
    // a copy elsewhere (an svchost.exe in Temp) is fair game: masquerading malware
    if CRITICAL.contains(&name) && dir == format!("{}\\system32", norm(system_root).trim_end_matches('\\')) {
        return Some(format!("{name} is a critical Windows process"));
    }
    None
}

/// A process to end, as the manager names it. A process id is used again within minutes, so the
/// program and the start time say whether it is still the same process.
#[derive(Clone, Debug, PartialEq)]
pub struct Wanted {
    pub pid: u32,
    /// Unix seconds.
    pub start: Option<u64>,
    /// Full path or file name.
    pub image: Option<String>,
}

/// A running process; `start` in Unix milliseconds.
#[derive(Clone, Debug, PartialEq)]
pub struct Proc {
    pub pid: u32,
    pub parent: u32,
    pub start: u64,
    pub image: String,
}

/// Sysmon's start time has whole seconds.
const START_SLACK_MS: u64 = 2000;

impl Wanted {
    pub fn is(&self, p: &Proc) -> bool {
        self.pid == p.pid && self.start.is_none_or(|s| p.start.abs_diff(s * 1000) <= START_SLACK_MS) && self.image.as_deref().is_none_or(|i| image_matches(i, &p.image))
    }
}

/// `want` names the running program: its full path or just its file name.
pub fn image_matches(want: &str, image: &str) -> bool {
    let want = want.trim();
    want.eq_ignore_ascii_case(image) || want.eq_ignore_ascii_case(file_name(image))
}

pub fn file_name(image: &str) -> &str {
    image.rsplit(['\\', '/']).next().unwrap_or(image)
}

/// The process of a kill request (`pid=`, `image=`, `start=`) and what it started as the
/// manager's events tell (`child=<pid>|<start>|<image>`, any number).
pub fn kill_request(input: &Value) -> Result<(Wanted, Vec<Wanted>), String> {
    let pid = extra_arg(input, "pid").and_then(|p| p.trim().parse().ok()).ok_or("A process id (pid=<n>) is required")?;
    let root = Wanted { pid, start: extra_arg(input, "start").and_then(|s| s.trim().parse().ok()), image: extra_arg(input, "image").filter(|i| !i.trim().is_empty()) };
    let args = input["parameters"]["extra_args"].as_array().cloned().unwrap_or_default();
    let children = args
        .iter()
        .filter_map(|a| {
            // all three are needed: a child is only ended when it is surely the same process
            let mut f = a.as_str()?.strip_prefix("child=")?.splitn(3, '|');
            let (pid, start, image) = (f.next()?.parse().ok()?, f.next()?.parse().ok()?, f.next().filter(|i| !i.is_empty())?);
            Some(Wanted { pid, start: Some(start), image: Some(image.to_string()) })
        })
        .collect();
    Ok((root, children))
}

/// The desktop: everything the user opened is its child, so its children are never ended with it.
pub fn is_desktop(image: &str) -> bool {
    file_name(image).eq_ignore_ascii_case("explorer.exe")
}

/// The running processes started by one of `family` (process id, start), not in it yet. A parent id
/// alone is not proof: a child older than its parent belongs to an earlier process with that id.
pub fn children_of(family: &[(u32, u64)], running: &[Proc]) -> Vec<Proc> {
    running
        .iter()
        .filter(|p| !family.contains(&(p.pid, p.start)) && family.iter().any(|(pid, start)| *pid == p.parent && p.start >= *start))
        .cloned()
        .collect()
}

/// What a kill did.
#[derive(Debug, Default)]
pub struct Outcome {
    pub root: Option<Wanted>,
    /// The process asked for was still running.
    pub root_running: bool,
    pub killed: Vec<Proc>,
    /// Processes left running, with the reason.
    pub refused: Vec<String>,
}

impl Outcome {
    /// `success`, `gone` (nothing of it was running any more) or `failed`, and the sentence shown.
    pub fn summary(&self) -> (&'static str, String) {
        let named = |p: &Proc| format!("{} ({})", file_name(&p.image), p.pid);
        let root = self.root.as_ref().map(|r| format!("{} ({})", r.image.as_deref().map_or("process", file_name), r.pid)).unwrap_or_default();
        let is_root = |p: &&Proc| self.root.as_ref().is_some_and(|r| r.is(p));
        let others: Vec<String> = self.killed.iter().filter(|p| !is_root(p)).map(named).collect();
        let started = match others.len() {
            0 => String::new(),
            n => format!("{n} process{} it started: {}", if n == 1 { "" } else { "es" }, others.join(", ")),
        };
        let mut text = match (self.killed.iter().find(is_root), others.is_empty()) {
            (Some(p), true) => format!("Ended {}", named(p)),
            (Some(p), false) => format!("Ended {} and {started}", named(p)),
            (None, false) if !self.root_running => format!("{root} had already closed; ended {started}"),
            (None, false) => format!("Ended {started}"),
            (None, true) if self.refused.is_empty() => format!("{root} had already closed, and nothing it started was found running"),
            (None, true) => String::new(),
        };
        if !self.refused.is_empty() {
            let left = self.refused.join("; ");
            text = if text.is_empty() { format!("Not ended: {left}") } else { format!("{text}. Not ended: {left}") };
        }
        let status = if !self.refused.is_empty() { "failed" } else if self.killed.is_empty() { "gone" } else { "success" };
        (status, text)
    }
}

/// Why the file must not be quarantined; None when it may be.
pub fn quarantine_refusal(path: &str, system_root: &str, agent_home: &str) -> Option<String> {
    let p = norm(path);
    let b = p.as_bytes();
    if !(b.len() > 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\') {
        return Some("a full path (C:\\...) is required".into());
    }
    if p.split('\\').any(|c| c == ".." || c == ".") {
        return Some("the path has relative parts".into());
    }
    let root = format!("{}\\", norm(system_root).trim_end_matches('\\'));
    if p.starts_with(&root) && !p.starts_with(&format!("{root}temp\\")) {
        return Some("it is inside the Windows directory".into());
    }
    let home = format!("{}\\", norm(agent_home).trim_end_matches('\\'));
    if p.starts_with(&home) {
        return Some("it is one of the agent's own files".into());
    }
    None
}

fn range(a: u32, b: u32) -> String {
    if a == b { Ipv4Addr::from(a).to_string() } else { format!("{}-{}", Ipv4Addr::from(a), Ipv4Addr::from(b)) }
}

/// The IPv4 ranges an isolated host may not reach: all but `allow` (the manager) and loopback.
pub fn isolation_ranges(allow: &[Ipv4Addr]) -> Vec<String> {
    let mut keep: Vec<(u32, u32)> = allow.iter().map(|a| (u32::from(*a), u32::from(*a))).collect();
    keep.push((0x7f00_0000, 0x7fff_ffff));
    keep.sort();
    let mut out = Vec::new();
    let mut next: u64 = 0;
    for (a, b) in keep {
        if a as u64 > next {
            out.push(range(next as u32, a - 1));
        }
        next = next.max(b as u64 + 1);
    }
    if next <= u32::MAX as u64 {
        out.push(range(next as u32, u32::MAX));
    }
    out
}

pub const ISOLATION_RULE: &str = "PROVIGIL EDR HOST ISOLATION";

/// The `netsh advfirewall firewall add rule` arguments of an isolation, both directions:
/// TCP, UDP but DHCP, ICMP, for IPv4 (but `allow`) and IPv6 (but ::1). A block rule
/// wins over every allow rule, so the host keeps only the manager (and an address lease).
pub fn isolation_rules(allow: &[Ipv4Addr]) -> Vec<Vec<String>> {
    let v4 = isolation_ranges(allow).join(",");
    let v6 = "::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".to_string();
    let sets = [
        (v4.clone(), "TCP", None),
        (v4.clone(), "UDP", Some("1-66,69-65535")),
        (v4, "ICMPv4", None),
        (v6.clone(), "TCP", None),
        (v6.clone(), "UDP", Some("1-545,548-65535")),
        (v6, "ICMPv6", None),
    ];
    let mut rules = Vec::new();
    for dir in ["in", "out"] {
        for (ips, proto, ports) in &sets {
            let mut r: Vec<String> = ["advfirewall", "firewall", "add", "rule"].map(String::from).to_vec();
            r.push(format!("name=\"{ISOLATION_RULE}\""));
            r.push(format!("dir={dir}"));
            r.push("action=block".into());
            r.push(format!("protocol={proto}"));
            r.push(format!("remoteip={ips}"));
            if let Some(p) = ports {
                r.push(format!("remoteport={p}"));
            }
            rules.push(r);
        }
    }
    rules
}

/// The quarantine record (`quarantine\<id>.json`).
pub fn quarantine_record(id: &str, path: &str, sha256: &str, size: u64, at: &str) -> String {
    format!(
        "{{\"id\":{},\"path\":{},\"sha256\":{},\"size\":{size},\"quarantined_at\":{}}}",
        json_str(id),
        json_str(path),
        json_str(sha256),
        json_str(at)
    )
}

/// `reg query ...\FirewallPolicy\<profile> /v EnableFirewall`: whether the profile is on
/// (None: no value). The registry, unlike `netsh ... show state`, reads the same in every language.
pub fn firewall_enabled(reg_output: &str) -> Option<bool> {
    reg_output.lines().find_map(|l| {
        let mut t = l.split_whitespace();
        (t.next()? == "EnableFirewall" && t.next()? == "REG_DWORD").then(|| t.next().map(|v| v != "0x0"))?
    })
}

/// A quarantine id is ours (a file name in `quarantine\`, never a path).
pub fn valid_quarantine_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_kill_names_the_process_and_what_it_started() {
        let ps = r"C:\Windows\System32\powershell.exe";
        let input = serde_json::json!({ "parameters": { "extra_args": ["pid=19020", "start=1000", format!("image={ps}"), format!("child=44524|1001|{ps}"), "child=7", "child=8|x|a.exe", "child=9|5|"] } });
        let (root, children) = kill_request(&input).unwrap();
        assert_eq!(root, Wanted { pid: 19020, start: Some(1000), image: Some(ps.into()) });
        assert_eq!(children, [Wanted { pid: 44524, start: Some(1001), image: Some(ps.into()) }], "incomplete ones are left out");
        assert!(kill_request(&serde_json::json!({ "parameters": { "extra_args": [] } })).is_err());

        let p = |pid, parent, start, image: &str| Proc { pid, parent, start, image: image.into() };
        assert!(root.is(&p(19020, 1, 1_000_900, ps)));
        assert!(!root.is(&p(19020, 1, 1_300_000, ps)), "the id is used again by the same program");
        assert!(!root.is(&p(19020, 1, 1_000_900, "git.exe")), "by another");
        let all = [p(5, 4, 100, "a"), p(6, 5, 90, "older than its parent"), p(7, 5, 110, "b"), p(8, 7, 120, "c")];
        assert_eq!(children_of(&[(5, 100)], &all), [all[2].clone()]);
        assert!(is_desktop(r"C:\Windows\explorer.exe") && !is_desktop(ps));

        let mut o = Outcome { root: Some(root), root_running: false, killed: vec![p(44524, 19020, 1_001_000, ps)], refused: vec![] };
        assert_eq!(o.summary(), ("success", "powershell.exe (19020) had already closed; ended 1 process it started: powershell.exe (44524)".into()));
        o.killed.clear();
        assert_eq!(o.summary().0, "gone");
        o.refused.push("lsass.exe (9): it is a critical Windows process".into());
        assert_eq!(o.summary(), ("failed", "Not ended: lsass.exe (9): it is a critical Windows process".into()));
    }

    fn msg(args: &str) -> Value {
        let m = format!(r#"{{"version":1,"origin":{{}},"command":"add","parameters":{{"extra_args":{args}}}}}"#);
        serde_json::from_str(&m).unwrap()
    }

    #[test]
    fn extra_args_keep_spaces() {
        let j = msg(r#"["path=C:\\Program Files\\x y.exe","release","pid=42"]"#);
        assert_eq!(extra_arg(&j, "path").as_deref(), Some(r"C:\Program Files\x y.exe"));
        assert_eq!(extra_arg(&j, "pid").as_deref(), Some("42"));
        assert_eq!(extra_arg(&j, "id"), None);
        assert!(has_extra_flag(&j, "release") && !has_extra_flag(&j, "pid"));
    }

    #[test]
    fn kill_spares_the_system_and_the_agent() {
        let root = r"C:\Windows";
        assert!(kill_refusal(4, r"C:\x.exe", root).is_some());
        assert!(kill_refusal(900, r"C:\Windows\System32\lsass.exe", root).is_some());
        assert!(kill_refusal(900, r"c:\windows\system32\SVCHOST.EXE", root).is_some());
        assert!(kill_refusal(900, r"C:\Program Files (x86)\ossec-agent\wazuh-agent.exe", root).is_some());
        // the masquerading copy is killed
        assert!(kill_refusal(900, r"C:\Users\a\AppData\Local\Temp\svchost.exe", root).is_none());
        assert!(kill_refusal(900, r"C:\Users\a\Downloads\mimikatz.exe", root).is_none());
    }

    #[test]
    fn quarantine_spares_windows_and_the_agent() {
        let (root, home) = (r"C:\Windows", r"C:\Program Files (x86)\ossec-agent");
        assert!(quarantine_refusal(r"C:\Windows\System32\kernel32.dll", root, home).is_some());
        assert!(quarantine_refusal(r"C:\Program Files (x86)\ossec-agent\wazuh-agent.exe", root, home).is_some());
        assert!(quarantine_refusal(r"evil.exe", root, home).is_some());
        assert!(quarantine_refusal(r"C:\Users\a\..\..\Windows\System32\x.dll", root, home).is_some());
        assert!(quarantine_refusal(r"C:\Windows\Temp\dropper.exe", root, home).is_none());
        assert!(quarantine_refusal(r"C:\Users\a\Downloads\invoice.pdf.exe", root, home).is_none());
        assert!(valid_quarantine_id("20261027120000123-4242") && !valid_quarantine_id(r"..\x") && !valid_quarantine_id(""));
    }

    #[test]
    fn firewall_state_from_the_registry() {
        let out = |v: &str| format!("\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\...\\PublicProfile\r\n    EnableFirewall    REG_DWORD    {v}\r\n\r\n");
        assert_eq!(firewall_enabled(&out("0x1")), Some(true));
        assert_eq!(firewall_enabled(&out("0x0")), Some(false));
        assert_eq!(firewall_enabled("ERROR: The system was unable to find the specified registry key or value."), None);
    }

    #[test]
    fn isolation_keeps_only_the_manager() {
        let m: Ipv4Addr = "192.168.1.10".parse().unwrap();
        assert_eq!(isolation_ranges(&[m]), ["0.0.0.0-126.255.255.255", "128.0.0.0-192.168.1.9", "192.168.1.11-255.255.255.255"]);
        // the manager on this host, or at the ends of the space
        assert_eq!(isolation_ranges(&["127.0.0.1".parse().unwrap()]), ["0.0.0.0-126.255.255.255", "128.0.0.0-255.255.255.255"]);
        assert_eq!(isolation_ranges(&["0.0.0.0".parse().unwrap(), "255.255.255.255".parse().unwrap()]), ["0.0.0.1-126.255.255.255", "128.0.0.0-255.255.255.254"]);
        let rules = isolation_rules(&[m]);
        assert_eq!(rules.len(), 12);
        assert!(rules.iter().all(|r| r.contains(&"action=block".to_string()) && r.iter().any(|a| a.starts_with("remoteip="))));
        assert!(!rules.iter().any(|r| r.iter().any(|a| a.contains("192.168.1.10,") || a.ends_with("-192.168.1.10"))));
    }
}

/// The account name `disable-account` acts on: a UPN (`jo@corp.com`) or `DOMAIN\jo` becomes `jo`.
/// Refused: names `net user` could read as options or that are not account names, built-in
/// accounts (disabling them locks admins out or breaks Kerberos), and computer accounts (`name$`).
pub fn account_name(raw: &str) -> Result<String, String> {
    let t = raw.trim();
    let t = t.rsplit('\\').next().unwrap_or(t);
    let t = t.split('@').next().unwrap_or(t).trim();
    if t.is_empty() || t.len() > 20 {
        return Err("An account name of 1 to 20 characters is required (user=<name>)".into());
    }
    if t.starts_with(['/', '-']) || t.ends_with('$') || !t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) {
        return Err(format!("{t} is not a user account name"));
    }
    if ["administrator", "krbtgt", "guest", "defaultaccount", "wdagutilityaccount"].contains(&t.to_ascii_lowercase().as_str()) {
        return Err(format!("{t} is a built-in account: never disabled"));
    }
    Ok(t.to_string())
}

#[cfg(test)]
mod account_tests {
    use super::account_name;

    #[test]
    fn names() {
        assert_eq!(account_name("jo@corp.com").unwrap(), "jo");
        assert_eq!(account_name("CORP\\jo.smith").unwrap(), "jo.smith");
        assert!(account_name("/delete").is_err());
        assert!(account_name("DC01$").is_err());
        assert!(account_name("krbtgt").is_err());
        assert!(account_name("Administrator").is_err());
        assert!(account_name("jo smith").is_err());
        assert!(account_name("").is_err());
    }
}
