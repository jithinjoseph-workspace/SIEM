//! Collector mode: one computer (a Windows VM per site) gathers the logs of the others and sends
//! them on, so those computers need no agent of their own (SIEM only; EDR still needs one each).
//! - Windows computers send their event logs here through Windows Event Forwarding (a Group
//!   Policy); they arrive in this computer's Forwarded Events log, read as `forwarded_windows`
//!   (`wevt.rs`). The server files each event under the computer named in it.
//! - Linux computers and network devices send syslog (rsyslog, syslog-ng, ...) to this computer's
//!   UDP and TCP listeners, read as `forwarded_syslog` with the sender's address.
//!
//! - TLS syslog (RFC 5425, port 6514) when a server certificate is set, optionally requiring
//!   client certificates from a CA; each sender is held to `syslog_max_eps_per_sender`.
//!
//! Set up in the local configuration (`"collector": {"enabled": true}`); a group cannot turn it on.
//! Use with `"buffer": {"disabled": true}` and a larger `buffer_max_events`: hundreds of computers
//! send more than one computer's event pace.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read};
use std::net::{IpAddr, SocketAddr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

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
    /// TLS syslog port (6514); used only with `tls_cert` and `tls_key`. 0 turns it off.
    pub syslog_tls_port: u16,
    /// The appliance's server certificate (PEM chain) and key, for TLS syslog and (C2) WEF.
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    /// CA (PEM) whose client certificates TLS senders must show; none: any TLS sender.
    pub tls_client_ca: Option<PathBuf>,
    /// Messages per second one sender address may send; more are dropped (counted, logged).
    pub syslog_max_eps_per_sender: u32,
    /// This computer is a ProVigil collector appliance (the Collector OVA): endpoint parts stay
    /// off whatever a group sets (`AgentConfig::appliance_parts`).
    pub appliance: bool,
}

impl Default for CollectorConfig {
    fn default() -> Self {
        Self { enabled: false, forwarded_events: true, syslog_udp_port: 514, syslog_tcp_port: 514, syslog_allow: Vec::new(), syslog_tls_port: 6514, tls_cert: None, tls_key: None, tls_client_ca: None, syslog_max_eps_per_sender: 5_000, appliance: false }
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
        threads.extend(crate::wef_status::spawn(buffer.clone(), agent.clone(), running));
    }
    let ctx = Arc::new(Ctx { buffer, agent, allow: c.syslog_allow.clone(), limits: Limits::new(c.syslog_max_eps_per_sender) });
    if c.syslog_udp_port != 0 {
        let (x, port) = (ctx.clone(), c.syslog_udp_port);
        threads.extend(crate::thread("collector udp".into(), move || udp(port, &x, running)).ok());
    }
    if c.syslog_tcp_port != 0 {
        let (x, port) = (ctx.clone(), c.syslog_tcp_port);
        threads.extend(crate::thread("collector tcp".into(), move || tcp(port, x, None, running)).ok());
    }
    if let (Some(cert), Some(key), port @ 1..) = (&c.tls_cert, &c.tls_key, c.syslog_tls_port) {
        match tls_server_config(cert, key, c.tls_client_ca.as_deref()) {
            Ok(tls) => threads.extend(crate::thread("collector tls".into(), move || tcp(port, ctx, Some(tls), running)).ok()),
            Err(e) => warn!(error = %e, "Collector: TLS syslog not started"),
        }
    }
    threads
}

/// What every listener shares: where events go, who may send, the per-sender limits.
struct Ctx {
    buffer: Arc<EventBuffer>,
    agent: Value,
    allow: Vec<String>,
    limits: Limits,
}

/// Messages per second per sender address (token buckets), and what was dropped.
pub struct Limits {
    eps: f64,
    senders: Mutex<HashMap<IpAddr, (f64, Instant)>>,
    dropped: AtomicU64,
    reported: Mutex<Instant>,
}

/// Senders remembered at most; beyond it the table starts again (a flood of spoofed addresses
/// cannot grow memory).
const MAX_SENDERS: usize = 100_000;

impl Limits {
    pub fn new(eps: u32) -> Self {
        Self { eps: f64::from(eps.max(1)), senders: Mutex::default(), dropped: AtomicU64::new(0), reported: Mutex::new(Instant::now()) }
    }

    /// Whether `ip` may send one more message at `now`.
    pub fn allow(&self, ip: IpAddr, now: Instant) -> bool {
        let ok = {
            let mut m = self.senders.lock().unwrap_or_else(|e| e.into_inner());
            if m.len() >= MAX_SENDERS && !m.contains_key(&ip) {
                m.clear();
            }
            let (tokens, at) = m.entry(ip).or_insert((self.eps, now));
            *tokens = (*tokens + now.saturating_duration_since(*at).as_secs_f64() * self.eps).min(self.eps);
            *at = now;
            let ok = *tokens >= 1.0;
            if ok {
                *tokens -= 1.0;
            }
            ok
        };
        if !ok {
            let n = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
            let mut r = self.reported.lock().unwrap_or_else(|e| e.into_inner());
            if now.saturating_duration_since(*r) >= Duration::from_secs(60) {
                *r = now;
                warn!(dropped_total = n, eps = self.eps, "Collector: senders over their messages per second; messages dropped");
            }
        }
        ok
    }

    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

/// A TLS server configuration from PEM files: the certificate chain and key, and when `client_ca`
/// is set, client certificates from that CA required (TLS 1.2 and 1.3 only).
pub fn tls_server_config(cert: &Path, key: &Path, client_ca: Option<&Path>) -> Result<Arc<rustls::ServerConfig>, String> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let read = |p: &Path| std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()));
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&read(cert)?).collect::<Result<_, _>>().map_err(|e| format!("{}: {e}", cert.display()))?;
    let key = PrivateKeyDer::from_pem_slice(&read(key)?).map_err(|e| format!("{}: {e}", key.display()))?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions().map_err(|e| e.to_string())?;
    let builder = match client_ca {
        None => builder.with_no_client_auth(),
        Some(ca) => {
            let mut roots = rustls::RootCertStore::empty();
            for c in CertificateDer::pem_slice_iter(&read(ca)?) {
                roots.add(c.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
            }
            let v = rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider).build().map_err(|e| e.to_string())?;
            builder.with_client_cert_verifier(v)
        }
    };
    builder.with_single_cert(certs, key).map(Arc::new).map_err(|e| e.to_string())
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

fn push(x: &Ctx, text: &str, peer: IpAddr) {
    for l in text.lines() {
        if let Some(ev) = syslog_event(l, peer, &x.agent) {
            if x.limits.allow(peer, Instant::now()) {
                x.buffer.push(ev);
            }
        }
    }
}

fn udp(port: u16, x: &Ctx, running: fn() -> bool) {
    let sock = match UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], port))) {
        Ok(s) => s,
        Err(e) => return warn!(port, error = %e, "Collector: syslog UDP port not opened"),
    };
    let _ = sock.set_read_timeout(Some(Duration::from_secs(1)));
    info!(port, "Collector: syslog UDP listening");
    let mut buf = vec![0u8; 65_535];
    while running() {
        if let Ok((n, from)) = sock.recv_from(&mut buf) {
            if allowed(&x.allow, from.ip()) {
                push(x, &String::from_utf8_lossy(&buf[..n]), from.ip());
            }
        }
    }
}

/// TCP syslog, or TLS syslog with `tls`.
fn tcp(port: u16, x: Arc<Ctx>, tls: Option<Arc<rustls::ServerConfig>>, running: fn() -> bool) {
    let listener = match TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], port))) {
        Ok(l) => l,
        Err(e) => return warn!(port, error = %e, "Collector: syslog TCP port not opened"),
    };
    let _ = listener.set_nonblocking(true);
    info!(port, tls = tls.is_some(), "Collector: syslog TCP listening");
    let open = Arc::new(AtomicUsize::new(0));
    while running() {
        match listener.accept() {
            Ok((stream, from)) => {
                if !allowed(&x.allow, from.ip()) || open.load(Ordering::Relaxed) >= MAX_TCP {
                    continue; // dropped: closed
                }
                open.fetch_add(1, Ordering::Relaxed);
                let (x, o, tls) = (x.clone(), open.clone(), tls.clone());
                let started = crate::thread(format!("collector tcp {from}"), move || {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
                    match tls.map(rustls::ServerConnection::new) {
                        None => tcp_sender(stream, from.ip(), &x, running),
                        Some(Ok(conn)) => tcp_sender(rustls::StreamOwned::new(conn, stream), from.ip(), &x, running),
                        Some(Err(e)) => warn!(error = %e, "Collector: TLS session not started"),
                    }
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
fn tcp_sender(stream: impl Read, peer: IpAddr, x: &Ctx, running: fn() -> bool) {
    let mut r = BufReader::new(stream);
    let mut line = Vec::new();
    while running() {
        match r.read_until(b'\n', &mut line) {
            Ok(0) => break,
            Ok(_) if line.ends_with(b"\n") || line.len() >= MAX_LINE => {
                push(x, &String::from_utf8_lossy(&line), peer);
                line.clear();
            }
            Ok(_) => {}
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                if line.len() >= MAX_LINE {
                    push(x, &String::from_utf8_lossy(&line), peer);
                    line.clear();
                }
            }
            Err(_) => break,
        }
    }
    if !line.is_empty() {
        push(x, &String::from_utf8_lossy(&line), peer);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpStream;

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
        // Windows reserves port ranges per protocol: a free TCP port may be refused for UDP
        let up = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let tp = free();
        let buffer = Arc::new(EventBuffer::new(1000));
        let c = CollectorConfig { forwarded_events: false, syslog_udp_port: up, syslog_tcp_port: tp, syslog_allow: vec!["127.0.0.1".into()], syslog_tls_port: 0, enabled: true, ..Default::default() };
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

    /// Load test (C7): syslog over TCP from 8 senders into the collector, drained as the gateway
    /// would. `cargo test --release -p provigil-agent syslog_load -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn syslog_load() {
        use std::io::Write;
        use std::sync::atomic::{AtomicBool, AtomicUsize};
        static RUN: AtomicBool = AtomicBool::new(true);
        fn running() -> bool {
            RUN.load(Ordering::SeqCst)
        }
        const SENDERS: usize = 8;
        const PER_SENDER: usize = 250_000;
        let tp = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        // the collector's buffer: unpaced, spooled to disk past 200,000 in memory
        let dir = tempfile::tempdir().unwrap();
        let buffer = Arc::new(EventBuffer::new(200_000).with_spool(dir.path(), 4 << 30, 86_400));
        let c = CollectorConfig { forwarded_events: false, syslog_udp_port: 0, syslog_tcp_port: tp, syslog_tls_port: 0, enabled: true, syslog_max_eps_per_sender: u32::MAX, ..Default::default() };
        let threads = spawn(&c, Duration::from_secs(5), Path::new("bookmarks"), buffer.clone(), json!({"id": "007"}), running);
        std::thread::sleep(Duration::from_millis(300));
        let got = Arc::new(AtomicUsize::new(0));
        let drain = {
            let (b, got) = (buffer.clone(), got.clone());
            std::thread::spawn(move || {
                while got.load(Ordering::SeqCst) < SENDERS * PER_SENDER && running() {
                    let n = b.drain_batch(5000).len();
                    got.fetch_add(n, Ordering::SeqCst);
                    if n == 0 {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
            })
        };
        let line = "<134>1 2026-12-10T10:00:00Z fw-01 filterlog 1234 - - 5,,,1000000103,igb0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,10.1.2.3,10.9.8.7,51514,443,0,S,1234567890,,64240,,mss;sackOK;TS;nop;wscale\n";
        let t0 = Instant::now();
        let senders: Vec<_> = (0..SENDERS).map(|_| std::thread::spawn(move || {
            let mut s = std::io::BufWriter::new(TcpStream::connect(("127.0.0.1", tp)).unwrap());
            for _ in 0..PER_SENDER {
                s.write_all(line.as_bytes()).unwrap();
            }
        })).collect();
        senders.into_iter().for_each(|t| t.join().unwrap());
        let sent = t0.elapsed().as_secs_f64();
        let deadline = Instant::now() + Duration::from_secs(120);
        while got.load(Ordering::SeqCst) < SENDERS * PER_SENDER && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        let secs = t0.elapsed().as_secs_f64();
        let n = got.load(Ordering::SeqCst);
        RUN.store(false, Ordering::SeqCst);
        drain.join().unwrap();
        threads.into_iter().for_each(|t| t.join().unwrap());
        println!("syslog_load: {n} of {} events in {secs:.2} s = {:.0} EPS (sent in {sent:.2} s = {:.0} EPS received)", SENDERS * PER_SENDER, n as f64 / secs, (SENDERS * PER_SENDER) as f64 / sent);
        assert_eq!(n, SENDERS * PER_SENDER, "every event received over TCP");
    }

    #[test]
    fn per_sender_limit() {
        let l = Limits::new(3);
        let (a, b): (IpAddr, IpAddr) = ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap());
        let t0 = Instant::now();
        assert_eq!((0..5).filter(|_| l.allow(a, t0)).count(), 3, "a burst of the limit, then dropped");
        assert!(l.allow(b, t0), "another sender has its own budget");
        assert!(l.allow(a, t0 + Duration::from_secs(1)), "refilled after a second");
        assert_eq!(l.dropped(), 2);
    }

    /// TLS syslog with client certificates (test certificates in tests/certs, made for these tests
    /// only: a throwaway CA, `localhost` server, `pc-01.corp.local` client).
    #[test]
    fn tls_syslog_needs_a_client_certificate() {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
        use std::io::Write;
        use std::sync::atomic::AtomicBool;
        static RUN: AtomicBool = AtomicBool::new(true);
        fn running() -> bool {
            RUN.load(Ordering::SeqCst)
        }
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/certs");
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let buffer = Arc::new(EventBuffer::new(1000));
        let c = CollectorConfig {
            enabled: true, forwarded_events: false, syslog_udp_port: 0, syslog_tcp_port: 0, syslog_tls_port: port,
            tls_cert: Some(dir.join("server.pem")), tls_key: Some(dir.join("server.key")), tls_client_ca: Some(dir.join("ca.pem")),
            ..Default::default()
        };
        if let Err(e) = tls_server_config(&dir.join("server.pem"), &dir.join("server.key"), Some(&dir.join("ca.pem"))) {
            panic!("server TLS: {e}");
        }
        let threads = spawn(&c, Duration::from_secs(5), Path::new("bookmarks"), buffer.clone(), json!({"id": "007"}), running);
        std::thread::sleep(Duration::from_millis(300));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from_pem_file(dir.join("ca.pem")).unwrap()).unwrap();
        let client = |with_cert: bool| {
            let b = rustls::ClientConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions().unwrap().with_root_certificates(roots.clone());
            let cfg = if with_cert {
                let chain = vec![CertificateDer::from_pem_file(dir.join("client.pem")).unwrap()];
                b.with_client_auth_cert(chain, PrivateKeyDer::from_pem_file(dir.join("client.key")).unwrap()).unwrap()
            } else {
                b.with_no_client_auth()
            };
            let conn = rustls::ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap()).unwrap();
            let mut s = rustls::StreamOwned::new(conn, TcpStream::connect(("127.0.0.1", port)).unwrap());
            let _ = s.write_all(if with_cert { b"<13>over tls\n" } else { b"<13>no certificate\n" });
            // a clean close: read what the server sends (session tickets) until it closes, else
            // Windows resets the connection and the server loses unread data
            s.conn.send_close_notify();
            let _ = s.flush();
            let _ = s.sock.shutdown(std::net::Shutdown::Write);
            let _ = s.read_to_end(&mut Vec::new());
        };
        client(false);
        client(true);
        let mut got = Vec::new();
        for _ in 0..50 {
            got.extend(buffer.drain_batch(100).into_iter().map(|e| e["message"].as_str().unwrap().to_string()));
            if !got.is_empty() {
                std::thread::sleep(Duration::from_millis(300));
                got.extend(buffer.drain_batch(100).into_iter().map(|e| e["message"].as_str().unwrap().to_string()));
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        RUN.store(false, Ordering::SeqCst);
        threads.into_iter().for_each(|t| t.join().unwrap());
        assert_eq!(got, ["<13>over tls"], "only the sender with a client certificate gets through");
    }
}
