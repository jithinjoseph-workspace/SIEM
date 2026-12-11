//! Firewall and network-device logs through the shipped ruleset (specs/provigil-collector-ova.md
//! L2): every sample of the device test files in `ruleset/testing/tests` must be read by the
//! expected decoder and raise the expected rule at the expected level, as a collector hands it on.
//!
//! One logtest session per device file (a session loads the whole ruleset). A section whose
//! expected rule is a frequency rule raises it only on its last samples, so the samples of a
//! section count as passed when its last one gives the expected rule; a section that does not is
//! run once more on a fresh session (state from other sections, such as "10 ASA errors in two
//! minutes", changes the answer) before it counts as failed.
//!
//!   cargo test -p provigil-analysisd --test firewall_samples -- --nocapture

use std::path::{Path, PathBuf};

use provigil_analysisd::engine::EngineSettings;
use provigil_analysisd::logtest::{Logtest, Settings};
use provigil_analysisd::rules::RuleSettings;

/// The test files of firewalls, VPN gateways, load balancers and other network devices.
const DEVICES: &[&str] = &[
    "checkpoint_smart1", "cisco_asa", "cisco_ftd", "cisco_ios", "f5_big_ip", "firewalld", "fortiauth", "fortiddos",
    "fortigate", "huawei_usg", "iptables", "junos", "netscreen", "paloalto", "pfsense", "pix", "SonicWall", "sophos_fw",
];

/// One `[section]`: its "pass" samples and what the last must give.
struct Section {
    name: String,
    logs: Vec<String>,
    rule: String,
    level: String,
    decoder: String,
}

/// The sections of one `.ini` file: `[name]`, `log N pass|fail = <line>`, `rule`, `alert`,
/// `decoder`. "fail" samples (the suite's known misses) and samples cut short with "..." are left
/// out; returns them counted.
fn sections(path: &Path) -> (Vec<Section>, usize) {
    let mut out: Vec<Section> = Vec::new();
    let mut left_out = 0;
    for line in std::fs::read_to_string(path).unwrap().lines() {
        let t = line.trim();
        if t.starts_with('[') && t.ends_with(']') {
            out.push(Section { name: t[1..t.len() - 1].to_string(), logs: Vec::new(), rule: String::new(), level: String::new(), decoder: String::new() });
            continue;
        }
        let (Some((k, v)), Some(s)) = (t.split_once(" = "), out.last_mut()) else { continue };
        match k.split_whitespace().collect::<Vec<_>>().as_slice() {
            ["log", _, "pass"] if !v.trim_end().ends_with("...") => s.logs.push(v.to_string()),
            ["log", _, _] => left_out += 1,
            ["rule"] => s.rule = v.trim().into(),
            ["alert"] => s.level = v.trim().into(),
            ["decoder"] => s.decoder = v.trim().into(),
            _ => {}
        }
    }
    out.retain(|s| !s.logs.is_empty());
    (out, left_out)
}

fn text(j: Option<&provigil_json::Json>) -> String {
    j.and_then(|v| v.as_str().map(|s| s.into_owned()).or_else(|| v.as_f64().map(|n| n.to_string()))).unwrap_or_default()
}

/// A logtest client holding one session.
struct Client {
    lt: Logtest,
    token: String,
}

impl Client {
    /// A fresh session for the next sample.
    fn reset(&mut self) {
        if !self.token.is_empty() {
            self.lt.request(format!("{{\"parameters\":{{\"token\":\"{}\"}},\"command\":\"remove_session\"}}", self.token).as_bytes());
            self.token.clear();
        }
    }

    /// One sample: rule id, rule level, decoder name, decoder parent.
    fn send(&mut self, log: &str) -> [String; 4] {
        let event: String = provigil_json::Json::string(log).print_unformatted().into_iter().map(char::from).collect();
        let tok = if self.token.is_empty() { String::new() } else { format!(",\"token\":\"{}\"", self.token) };
        let req = format!("{{\"parameters\":{{\"location\":\"stdin\",\"log_format\":\"syslog\",\"event\":{event}{tok}}},\"command\":\"log_processing\"}}");
        let answer = self.lt.request(req.as_bytes());
        let j = provigil_json::parse(&answer).expect("logtest answers JSON");
        let data = j.get("data");
        if self.token.is_empty() {
            self.token = text(data.and_then(|d| d.get("token")));
        }
        let out = data.and_then(|d| d.get("output"));
        let (rule, dec) = (out.and_then(|o| o.get("rule")), out.and_then(|o| o.get("decoder")));
        [text(rule.and_then(|r| r.get("id"))), text(rule.and_then(|r| r.get("level"))), text(dec.and_then(|d| d.get("name"))), text(dec.and_then(|d| d.get("parent")))]
    }

    /// The answer to a section's last sample, all its samples sent in order.
    fn run(&mut self, s: &Section) -> [String; 4] {
        let mut last = Default::default();
        for l in &s.logs {
            last = self.send(l);
        }
        last
    }
}

fn expected(s: &Section, got: &[String; 4]) -> bool {
    got[0] == s.rule && (s.level.is_empty() || got[1] == s.level) && (s.decoder.is_empty() || got[2] == s.decoder || got[3] == s.decoder)
}

#[test]
fn device_samples_decode_and_alert() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let home: PathBuf = root.join("data/manager");
    let mut c = Client {
        lt: Logtest::new(Settings {
            enabled: true,
            threads: 1,
            max_sessions: 2,
            session_timeout: 900,
            config_file: PathBuf::from("etc/ossec.conf"),
            engine: EngineSettings { rules: RuleSettings { home, ..RuleSettings::default() }, ..EngineSettings::default() },
        }),
        token: String::new(),
    };
    let (mut total, mut left_out, mut retried) = (0, 0, 0);
    let mut failures = Vec::new();
    for dev in DEVICES {
        let (list, skipped) = sections(&root.join(format!("ruleset/testing/tests/{dev}.ini")));
        left_out += skipped;
        c.reset();
        let (mut ok, mut n) = (0, 0);
        for s in &list {
            n += s.logs.len();
            let mut got = c.run(s);
            if !expected(s, &got) {
                // on its own: no state from the file's other sections
                retried += 1;
                c.reset();
                got = c.run(s);
                c.reset();
            }
            if expected(s, &got) {
                ok += s.logs.len();
            } else {
                failures.push(format!(
                    "{dev} [{}]: expected rule {} level {} decoder {}, got rule {} level {} decoder {} (parent {})\n    {}",
                    s.name, s.rule, s.level, s.decoder, got[0], got[1], got[2], got[3], s.logs.last().unwrap().chars().take(160).collect::<String>()
                ));
            }
        }
        total += n;
        println!("{dev:<18} {ok:>4} / {n}");
    }
    for f in &failures {
        println!("FAIL {f}");
    }
    println!("{left_out} samples left out (known misses, cut short); {retried} sections run again on their own");
    assert!(total > 300, "the device test files were read ({total} samples)");
    assert!(failures.is_empty(), "{} device sections wrong (see the output)", failures.len());
}
