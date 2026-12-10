//! Collector mode: one computer (a Windows VM per site) gathers the logs of the others and sends
//! them on, so those computers need no agent of their own (SIEM only; EDR still needs one each).
//! - Windows computers send their event logs here through Windows Event Forwarding (a Group
//!   Policy); they arrive in this computer's Forwarded Events log, read as `forwarded_windows`
//!   (`wevt.rs`). The server files each event under the computer named in it.
//! - Linux computers and network devices send syslog (rsyslog, syslog-ng, ...) to this computer's
//!   UDP and TCP listeners, read as `forwarded_syslog` with the sender's address.
//!
//! Set up in the local configuration (`"collector": {"enabled": true}`); a group cannot turn it on.
//! Use with `"buffer": {"disabled": true}` and a larger `buffer_max_events`: hundreds of computers
//! send more than one computer's event pace.

use std::io::{BufRead, BufReader};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tracing::{info, warn};

use crate::buffer::EventBuffer;

/// A syslog message longer than this is cut.
const MAX_LINE: usize = 64 * 1024;
/// Open TCP senders at most; more are closed at once.
const MAX_TCP: usize = 2_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct CollectorConfig {
    pub enabled: bool,
    /// Read the Forwarded Events log (Windows Event Forwarding).
    pub forwarded_events: bool,
    /// Syslog ports; 0 turns that listener off.
    pub syslog_udp_port: u16,
    pub syslog_tcp_port: u16,
    /// Senders allowed to send syslog: addresses or IPv4 networks (`10.1.0.0/16`); empty: any.
    pub syslog_allow: Vec<String>,
    /// This computer is a ProVigil collector appliance (the Collector OVA): endpoint parts stay
    /// off whatever a group sets (`AgentConfig::appliance_parts`).
    pub appliance: bool,
}

impl Default for CollectorConfig {
    fn default() -> Self {
        Self { enabled: false, forwarded_events: true, syslog_udp_port: 514, syslog_tcp_port: 514, syslog_allow: Vec::new(), appliance: false }
    }
}

/// Starts the collector's readers (nothing when it is off).
pub fn spawn(c: &CollectorConfig, reconnect: Duration, bookmark_dir: &Path, buffer: Arc<EventBuffer>, agent: Value, running: fn() -> bool) -> Vec<JoinHandle<()>> {
    if !c.enabled {
        return Vec::new();
    }
    info!(forwarded_events = c.forwarded_events, udp = c.syslog_udp_port, tcp = c.syslog_tcp_port, "Collector mode on");
    let mut threads = Vec::new();
    if c.forwarded_events {
        threads.extend(crate::wevt::spawn_forwarded(reconnect, bookmark_dir, buffer.clone(), agent.clone(), running));
    }
    let allow = Arc::new(c.syslog_allow.clone());
    if c.syslog_udp_port != 0 {
        let (b, a, al, port) = (buffer.clone(), agent.clone(), allow.clone(), c.syslog_udp_port);
        threads.extend(crate::thread("collector udp".into(), move || udp(port, &b, &a, &al, running)).ok());
    }
    if c.syslog_tcp_port != 0 {
        let port = c.syslog_tcp_port;
        threads.extend(crate::thread("collector tcp".into(), move || tcp(port, buffer, agent, allow, running)).ok());
    }
    threads
}

/// Whether `ip` may send: no list, an address on it, or inside one of its IPv4 networks.
pub fn allowed(allow: &[String], ip: IpAddr) -> bool {
    allow.is_empty()
        || allow.iter().any(|a| match a.trim().split_once('/') {
            None => a.trim().parse::<IpAddr>().ok() == Some(ip),
            Some((net, bits)) => match (net.parse::<std::net::Ipv4Addr>(), bits.parse::<u32>(), ip) {
                (Ok(net), Ok(bits @ 0..=32), IpAddr::V4(ip)) => {
                    let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
                    u32::from(net) & mask == u32::from(ip) & mask
                }
                _ => false,
            },
        })
}

/// One syslog message as the event sent on; `None` for an empty one.
pub fn syslog_event(line: &str, peer: IpAddr, agent: &Value) -> Option<Value> {
    // RFC 6587 octet counting ("123 <34>...") when a sender uses it
    let line = match line.split_once(' ') {
        Some((n, rest)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) && rest.starts_with('<') => rest,
        _ => line,
    };
    let line = line.trim_matches(|c: char| c == '\0' || c.is_whitespace());
    if line.is_empty() {
        return None;
    }
    let line = &line[..line.floor_char_boundary(MAX_LINE)];
    Some(json!({
        "event_type": "forwarded_syslog",
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "agent": agent,
        "location": format!("syslog:{peer}"),
        "peer": peer.to_string(),
        "message": line,
    }))
}

fn push(buffer: &EventBuffer, text: &str, peer: IpAddr, agent: &Value) {
    for l in text.lines() {
        if let Some(ev) = syslog_event(l, peer, agent) {
            buffer.push(ev);
        }
    }
}

fn udp(port: u16, buffer: &EventBuffer, agent: &Value, allow: &[String], running: fn() -> bool) {
    let sock = match UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], port))) {
        Ok(s) => s,
        Err(e) => return warn!(port, error = %e, "Collector: syslog UDP port not opened"),
    };
    let _ = sock.set_read_timeout(Some(Duration::from_secs(1)));
    info!(port, "Collector: syslog UDP listening");
    let mut buf = vec![0u8; 65_535];
    while running() {
        if let Ok((n, from)) = sock.recv_from(&mut buf) {
            if allowed(allow, from.ip()) {
                push(buffer, &String::from_utf8_lossy(&buf[..n]), from.ip(), agent);
            }
        }
    }
}

fn tcp(port: u16, buffer: Arc<EventBuffer>, agent: Value, allow: Arc<Vec<String>>, running: fn() -> bool) {
    let listener = match TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], port))) {
        Ok(l) => l,
        Err(e) => return warn!(port, error = %e, "Collector: syslog TCP port not opened"),
    };
    let _ = listener.set_nonblocking(true);
    info!(port, "Collector: syslog TCP listening");
    let open = Arc::new(AtomicUsize::new(0));
    while running() {
        match listener.accept() {
            Ok((stream, from)) => {
                if !allowed(&allow, from.ip()) || open.load(Ordering::Relaxed) >= MAX_TCP {
                    continue; // dropped: closed
                }
                open.fetch_add(1, Ordering::Relaxed);
                let (b, a, o) = (buffer.clone(), agent.clone(), open.clone());
                let started = crate::thread(format!("collector tcp {from}"), move || {
                    tcp_sender(stream, from.ip(), &b, &a, running);
                    o.fetch_sub(1, Ordering::Relaxed);
                });
                if started.is_err() {
                    open.fetch_sub(1, Ordering::Relaxed);
                }
            }
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
    }
}

/// One sender's newline-separated messages until it closes or the agent stops.
fn tcp_sender(stream: TcpStream, peer: IpAddr, buffer: &EventBuffer, agent: &Value, running: fn() -> bool) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
    let mut r = BufReader::new(stream);
    let mut line = Vec::new();
    while running() {
        match r.read_until(b'\n', &mut line) {
            Ok(0) => break,
            Ok(_) if line.ends_with(b"\n") || line.len() >= MAX_LINE => {
                push(buffer, &String::from_utf8_lossy(&line), peer, agent);
                line.clear();
            }
            Ok(_) => {}
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                if line.len() >= MAX_LINE {
                    push(buffer, &String::from_utf8_lossy(&line), peer, agent);
                    line.clear();
                }
            }
            Err(_) => break,
        }
    }
    if !line.is_empty() {
        push(buffer, &String::from_utf8_lossy(&line), peer, agent);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_list() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(allowed(&[], ip("8.8.8.8")), "no list: any");
        let l = vec!["10.1.0.0/16".to_string(), "192.168.5.9".to_string()];
        assert!(allowed(&l, ip("10.1.200.3")));
        assert!(!allowed(&l, ip("10.2.0.1")));
        assert!(allowed(&l, ip("192.168.5.9")));
        assert!(!allowed(&l, ip("192.168.5.10")));
        assert!(allowed(&["0.0.0.0/0".into()], ip("1.2.3.4")));
        assert!(!allowed(&["10.0.0.0/33".into()], ip("10.0.0.1")), "a bad network allows nothing");
    }

    #[test]
    fn syslog_events() {
        let a = json!({"id": "007", "name": "wec01"});
        let peer: IpAddr = "10.1.2.3".parse().unwrap();
        let e = syslog_event("<34>Oct 11 22:14:15 web1 sshd[42]: Failed password\r", peer, &a).unwrap();
        assert_eq!(e["event_type"], "forwarded_syslog");
        assert_eq!(e["peer"], "10.1.2.3");
        assert_eq!(e["message"], "<34>Oct 11 22:14:15 web1 sshd[42]: Failed password");
        assert_eq!(e["agent"]["id"], "007");
        // octet counting stripped; a plain number that starts a message is kept
        assert_eq!(syslog_event("52 <13>1 2026-12-10T10:00:00Z h app - - - hi", peer, &a).unwrap()["message"], "<13>1 2026-12-10T10:00:00Z h app - - - hi");
        assert_eq!(syslog_event("404 not found", peer, &a).unwrap()["message"], "404 not found");
        assert!(syslog_event(" \0\n", peer, &a).is_none());
    }

    #[test]
    fn udp_and_tcp_listeners() {
        use std::io::Write;
        use std::sync::atomic::AtomicBool;
        static RUN: AtomicBool = AtomicBool::new(true);
        fn running() -> bool {
            RUN.load(Ordering::SeqCst)
        }
        let free = || TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let (up, tp) = (free(), free());
        let buffer = Arc::new(EventBuffer::new(1000));
        let c = CollectorConfig { enabled: true, forwarded_events: false, syslog_udp_port: up, syslog_tcp_port: tp, syslog_allow: vec!["127.0.0.1".into()], appliance: false };
        let threads = spawn(&c, Duration::from_secs(5), Path::new("bookmarks"), buffer.clone(), json!({"id": "007"}), running);
        std::thread::sleep(Duration::from_millis(300));
        UdpSocket::bind("127.0.0.1:0").unwrap().send_to(b"<13>udp one\n<13>udp two", ("127.0.0.1", up)).unwrap();
        let mut s = TcpStream::connect(("127.0.0.1", tp)).unwrap();
        s.write_all(b"<13>tcp one\n<13>tcp two\n").unwrap();
        drop(s);
        let mut got = Vec::new();
        for _ in 0..50 {
            got.extend(buffer.drain_batch(100).into_iter().map(|e| e["message"].as_str().unwrap().to_string()));
            if got.len() >= 4 {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        RUN.store(false, Ordering::SeqCst);
        threads.into_iter().for_each(|t| t.join().unwrap());
        got.sort();
        assert_eq!(got, ["<13>tcp one", "<13>tcp two", "<13>udp one", "<13>udp two"]);
    }
}
