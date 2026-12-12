//! The Windows collector's forwarding state per computer (specs/provigil-collector-ova.md W3):
//! every few minutes `wecutil gr` for each ProVigil subscription, sent as one `wef_status` event,
//! so the Collectors page shows computers that reach the collector but fail (access denied, a
//! certificate refused) and not only those whose events arrive.
//!
//! It also repairs one case: a computer that dropped its subscriptions after a long time without
//! the collector signs in again but takes none up until the Windows Event Collector service
//! restarts (specs/provigil-collector-ova.md R1). A computer Inactive with no heartbeat for
//! `STUCK_AFTER` restarts the service, at most once per `RESTART_EVERY`: a computer that is only
//! switched off costs a restart of a few seconds, during which computers keep their events.

use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use serde_json::{json, Value};

use crate::buffer::EventBuffer;

/// How often the state is read and sent.
const EVERY: Duration = Duration::from_secs(300);
/// The subscriptions install-collector.ps1 creates.
const PREFIX: &str = "ProVigil-";
/// A computer Inactive with no heartbeat this long may be stuck (heartbeats come every 15 minutes).
const STUCK_AFTER: Duration = Duration::from_secs(3600);
/// At most one service restart in this time.
const RESTART_EVERY: Duration = Duration::from_secs(6 * 3600);

/// One computer's state in one subscription, as `wecutil gr` prints it.
#[derive(Debug, Default, PartialEq)]
pub struct Source {
    pub computer: String,
    /// Active, Inactive, Trying, Disabled
    pub state: String,
    pub last_error: i64,
    pub message: String,
    pub heartbeat: String,
}

/// The computers of one `wecutil gr <subscription>` output: the names under `EventSources:`,
/// each followed by its `Key: value` lines, indented deeper.
pub fn parse(out: &str) -> Vec<Source> {
    let mut list: Vec<Source> = Vec::new();
    let mut in_sources = false;
    // the indent of the computer name lines
    let mut name_indent: Option<usize> = None;
    for line in out.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if t.eq_ignore_ascii_case("EventSources:") {
            in_sources = true;
            continue;
        }
        if !in_sources {
            continue;
        }
        // a name has no "Key: value" (a heartbeat time has colons, but after "Key: ")
        if !t.contains(": ") && !t.ends_with(':') && name_indent.is_none_or(|i| indent <= i) {
            name_indent = Some(indent);
            list.push(Source { computer: t.to_string(), ..Default::default() });
            continue;
        }
        let (Some((k, v)), Some(s)) = (t.split_once(':'), list.last_mut()) else { continue };
        let v = v.trim();
        match k.trim() {
            "RunTimeStatus" => s.state = v.to_string(),
            "LastError" => s.last_error = v.parse().unwrap_or(0),
            "ErrorMessage" => s.message = v.chars().take(500).collect(),
            "LastHeartbeatTime" => s.heartbeat = v.to_string(),
            _ => {}
        }
    }
    list
}

/// The first computer that may be stuck at `now` (the collector's local time, as `wecutil` prints
/// heartbeats): Inactive, with no heartbeat or none for `STUCK_AFTER`.
pub fn stuck(sources: &[Source], now: chrono::NaiveDateTime) -> Option<&Source> {
    let limit = chrono::Duration::from_std(STUCK_AFTER).unwrap_or_default();
    sources.iter().find(|s| {
        s.state.eq_ignore_ascii_case("Inactive")
            && chrono::NaiveDateTime::parse_from_str(&s.heartbeat, "%Y-%m-%dT%H:%M:%S%.f").map_or(true, |h| now - h > limit)
    })
}

/// Starts the reader (Windows only; a collector without the Event Collector service sends empty states).
pub fn spawn(buffer: Arc<EventBuffer>, agent: Value, running: fn() -> bool) -> Option<JoinHandle<()>> {
    #[cfg(windows)]
    {
        crate::thread("wef status".into(), move || {
            // first read a minute after start: subscriptions are set up by then
            let mut wait = Duration::from_secs(60);
            let mut restarted: Option<std::time::Instant> = None;
            while running() {
                let step = Duration::from_secs(2);
                std::thread::sleep(step);
                wait = wait.saturating_sub(step);
                if wait.is_zero() {
                    wait = EVERY;
                    start_collector_service();
                    if let Some((ev, sources)) = read(&agent) {
                        buffer.push(ev);
                        let due = restarted.is_none_or(|t| t.elapsed() >= RESTART_EVERY);
                        if let Some(s) = stuck(&sources, chrono::Local::now().naive_local()).filter(|_| due) {
                            tracing::warn!(computer = %s.computer, heartbeat = %s.heartbeat, "A computer has been Inactive for over an hour; restarting the Windows Event Collector service so it can take its subscriptions up again");
                            restarted = Some(std::time::Instant::now());
                            restart_collector_service();
                        }
                    }
                }
            }
        })
        .map_err(|e| tracing::error!(error = %e, "Forwarding state thread not started"))
        .ok()
    }
    #[cfg(not(windows))]
    {
        let _ = (buffer, agent, running);
        None
    }
}

#[cfg(windows)]
fn wecutil(args: &[&str]) -> Option<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let o = std::process::Command::new("wecutil").args(args).creation_flags(CREATE_NO_WINDOW).output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).into_owned())
}

/// The `wef_status` event and the computers in it (every computer of every ProVigil subscription);
/// `None` without the service.
#[cfg(windows)]
fn read(agent: &Value) -> Option<(Value, Vec<Source>)> {
    let subs = wecutil(&["es"])?;
    let (mut rows, mut all) = (Vec::new(), Vec::new());
    for id in subs.lines().map(str::trim).filter(|l| l.starts_with(PREFIX)) {
        let Some(out) = wecutil(&["gr", id]) else { continue };
        for s in parse(&out) {
            rows.push(json!({ "subscription": id, "computer": s.computer, "state": s.state, "last_error": s.last_error, "message": s.message, "heartbeat": s.heartbeat }));
            all.push(s);
        }
    }
    Some((json!({ "event_type": "wef_status", "timestamp": chrono::Utc::now().to_rfc3339(), "agent": agent, "sources": rows }), all))
}

/// Starts the Windows Event Collector service when it is stopped: an agent that ended between the
/// stop and the start of a restart left it so, and no computer could send its events.
#[cfg(windows)]
fn start_collector_service() {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    // `net start` fails at once when the service is already running
    if std::process::Command::new("net").args(["start", "Wecsvc"]).creation_flags(CREATE_NO_WINDOW).output().is_ok_and(|o| o.status.success()) {
        tracing::warn!("The Windows Event Collector service was stopped; started it");
    }
}

/// Restarts the Windows Event Collector service (the agent runs as SYSTEM).
#[cfg(windows)]
fn restart_collector_service() {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    for verb in ["stop", "start"] {
        match std::process::Command::new("net").args([verb, "Wecsvc"]).creation_flags(CREATE_NO_WINDOW).output() {
            Ok(o) if o.status.success() => {}
            r => tracing::warn!(verb, result = ?r.map(|o| o.status), "Windows Event Collector service not restarted"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // the layout Microsoft documents for `wecutil gr`, with an active and a failing computer
    const OUT: &str = "Subscription: ProVigil-Security\r
\tRunTimeStatus: Active\r
\tLastError: 0\r
\tEventSources:\r
\t\tLIBIN_MANI\r
\t\t\tRunTimeStatus: Active\r
\t\t\tLastError: 0\r
\t\t\tLastHeartbeatTime: 2026-12-10T20:09:53.895\r
\t\tpc-17.corp.local\r
\t\t\tRunTimeStatus: Inactive\r
\t\t\tLastError: 5\r
\t\t\tErrorMessage: <f:WSManFault Code=\"5\">Access is denied.</f:WSManFault>\r
\t\t\tErrorTime: 2026-12-10T19:00:00.000\r
\t\t\tNextRetryTime: 2026-12-10T19:05:00.000\r
";

    #[test]
    fn sources_and_their_state() {
        let s = parse(OUT);
        assert_eq!(s.len(), 2);
        assert_eq!(s[0], Source { computer: "LIBIN_MANI".into(), state: "Active".into(), last_error: 0, message: String::new(), heartbeat: "2026-12-10T20:09:53.895".into() });
        assert_eq!((s[1].computer.as_str(), s[1].state.as_str(), s[1].last_error), ("pc-17.corp.local", "Inactive", 5));
        assert!(s[1].message.contains("Access is denied"));
    }

    #[test]
    fn a_computer_inactive_for_over_an_hour_may_be_stuck() {
        let at = |t: &str| chrono::NaiveDateTime::parse_from_str(t, "%Y-%m-%dT%H:%M:%S").unwrap();
        let src = |state: &str, hb: &str| Source { computer: "pc".into(), state: state.into(), heartbeat: hb.into(), ..Default::default() };
        let now = at("2026-12-11T15:30:00");
        // inactive since 00:09: stuck
        assert!(stuck(&[src("Inactive", "2026-12-11T00:09:11.422")], now).is_some());
        // inactive for 20 minutes: not yet; active long ago: not stuck (heartbeats come every 15 min)
        assert!(stuck(&[src("Inactive", "2026-12-11T15:10:00.000"), src("Active", "2026-12-11T01:00:00.000")], now).is_none());
        // inactive and never a heartbeat: stuck
        assert!(stuck(&[src("Inactive", "")], now).is_some());
        // the real layout: pc-17 has no heartbeat line
        assert_eq!(stuck(&parse(OUT), now).map(|s| s.computer.as_str()), Some("pc-17.corp.local"));
    }

    #[test]
    fn a_subscription_without_sources() {
        assert!(parse("Subscription: ProVigil-System\r\n\tRunTimeStatus: Active\r\n\tLastError: 0\r\n").is_empty());
        assert!(parse("").is_empty());
    }
}
