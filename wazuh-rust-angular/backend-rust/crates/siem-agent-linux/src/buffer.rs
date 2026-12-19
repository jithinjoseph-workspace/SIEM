use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use siem_core::RawEvent;
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};

use crate::grpc_transport::{batch_id, GrpcTransport, SendFail};

/// Events of one batch, and of one file on disk.
const BATCH: usize = 50;
/// Disk space the waiting events may take; beyond it the oldest go.
const SPOOL_MAX_BYTES: u64 = 512 * 1024 * 1024;
/// Refusals of one batch in a row before the others go first.
const REFUSALS: u32 = 5;
const RETRY_AFTER: Duration = Duration::from_secs(2);

/// Thread-safe client buffer with flow control, disk-persisted spooling, and manager dispatch
pub struct AgentBuffer {
    tx: mpsc::Sender<RawEvent>,
    dropped_count: Arc<AtomicUsize>,
    capacity: usize,
    spool: Arc<Spool>,
}

impl AgentBuffer {
    /// Initialize standard agent buffer with default spool directory
    pub fn new(
        manager_url: String,
        capacity: usize,
        events_per_second: usize,
        lifecycle: Arc<crate::lifecycle::LifecycleCoordinator>,
    ) -> (Self, tokio::task::JoinHandle<()>) {
        let failover = Arc::new(crate::failover::Failover::new(vec![manager_url], 3, Duration::from_secs(2)));
        Self::new_with_failover(
            failover,
            capacity,
            events_per_second,
            lifecycle,
            default_spool_dir(),
            None,
        )
    }

    /// Initialize agent buffer with an explicit spool directory (used in production or unit tests)
    #[allow(dead_code)]
    pub fn new_with_spool(
        manager_url: String,
        capacity: usize,
        events_per_second: usize,
        lifecycle: Arc<crate::lifecycle::LifecycleCoordinator>,
        spool_dir: PathBuf,
    ) -> (Self, tokio::task::JoinHandle<()>) {
        let failover = Arc::new(crate::failover::Failover::new(vec![manager_url], 3, Duration::from_secs(2)));
        Self::new_with_failover(
            failover,
            capacity,
            events_per_second,
            lifecycle,
            spool_dir,
            None,
        )
    }

    /// Initialize agent buffer with multi-manager failover and central group config hot-reload
    pub fn new_with_failover(
        failover: Arc<crate::failover::Failover>,
        capacity: usize,
        events_per_second: usize,
        lifecycle: Arc<crate::lifecycle::LifecycleCoordinator>,
        spool_dir: PathBuf,
        mut group_rx: Option<tokio::sync::watch::Receiver<crate::group_config::DynamicGroupConfig>>,
    ) -> (Self, tokio::task::JoinHandle<()>) {
        let (tx, mut rx) = mpsc::channel::<RawEvent>(capacity);
        let dropped_count = Arc::new(AtomicUsize::new(0));

        let spool = Arc::new(Spool::open(&spool_dir, SPOOL_MAX_BYTES, Arc::clone(&dropped_count)));
        let disk = Arc::clone(&spool);

        let worker = tokio::spawn(async move {
            let client = crate::enroll::http_builder()
                .timeout(Duration::from_secs(5))
                .default_headers(tenant_headers())
                .build()
                .unwrap_or_default();

            let mut manager = failover.current_url();
            let mut grpc = GrpcTransport::new(&manager).ok();

            info!(
                "AgentBuffer: Initialized with capacity {}, spool directory '{}', active manager '{}'",
                capacity,
                spool_dir.display(),
                manager
            );

            let mut delay_between_flushes = Duration::from_millis(
                if events_per_second > 0 {
                    (1000 / events_per_second).max(5) as u64
                } else {
                    10
                },
            );

            let mut refusals = 0u32;

            loop {
                // Dynamic hot-reload: adapt EPS limit when central group configuration changes
                if let Some(ref mut rx) = group_rx {
                    if rx.has_changed().unwrap_or(false) {
                        let new_eps = rx.borrow_and_update().events_per_second;
                        if new_eps > 0 {
                            delay_between_flushes = Duration::from_millis((1000 / new_eps).max(5) as u64);
                            info!("AgentBuffer: Hot-reloaded events_per_second to {}", new_eps);
                        }
                    }
                }

                if lifecycle.is_terminated() {
                    // Flush any remaining in-memory events to disk spool before terminating
                    let n = to_disk(&mut rx, &disk);
                    if n > 0 {
                        info!("AgentBuffer: Spooled {} pending events to disk on shutdown.", n);
                    }
                    break;
                }

                // If agent is deactivated/dormant, pause sending
                if !lifecycle.is_active() {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    continue;
                }

                // gRPC goes to the manager in use, like everything else
                let current = failover.current_url();
                if current != manager {
                    manager = current;
                    grpc = GrpcTransport::new(&manager).ok();
                }

                // what waits on disk goes first
                let (file, events) = match disk.oldest() {
                    Some((name, events)) => (Some(name), events),
                    None => (None, next_batch(&mut rx).await),
                };
                if events.is_empty() {
                    if let Some(name) = &file {
                        disk.remove(name);
                    }
                    tokio::time::sleep(delay_between_flushes).await;
                    continue;
                }

                let answer = deliver(&client, &manager, &events, grpc.as_ref()).await;
                if let Answer::Sent = answer {
                    refusals = 0;
                    failover.report_success();
                    if let Some(name) = &file {
                        disk.remove(name);
                    }
                    debug!("AgentBuffer: Sent {} events to the manager", events.len());
                    tokio::time::sleep(delay_between_flushes).await;
                    continue;
                }

                // not taken: everything waits on disk, in the order it came
                match (&answer, &file) {
                    (_, None) => {
                        disk.write(&events);
                        refusals = 0;
                    }
                    (Answer::Refused(_), Some(name)) => {
                        refusals += 1;
                        if refusals >= REFUSALS {
                            refusals = 0;
                            disk.to_the_back(name);
                        }
                    }
                    _ => {}
                }
                to_disk(&mut rx, &disk);

                match answer {
                    Answer::Refused(410) => {
                        failover.report_success();
                        warn!("AgentBuffer: Manager returned 410 GONE (agent deactivated or dormant). Updating state...");
                        let state = lifecycle.fetch_state().await;
                        lifecycle.set_state(state.unwrap_or(crate::lifecycle::AgentLifecycleState::Dormant));
                    }
                    Answer::Refused(404) => {
                        failover.report_success();
                        warn!("AgentBuffer: Manager returned 404 NOT FOUND. Checking agent lifecycle state...");
                        if lifecycle.fetch_state().await == Some(crate::lifecycle::AgentLifecycleState::Decommissioned) {
                            warn!("AgentBuffer: Agent is confirmed deleted in registry. Executing decommission...");
                            lifecycle.set_state(crate::lifecycle::AgentLifecycleState::Decommissioned);
                        }
                    }
                    Answer::Refused(code) => {
                        warn!("AgentBuffer: Manager refused a batch for now (HTTP {}); it waits on disk.", code);
                        if code >= 500 {
                            failover.report_failure().await;
                        }
                    }
                    Answer::Down(e) => {
                        debug!("AgentBuffer: Manager not reached ({}); events wait on disk.", e);
                        failover.report_failure().await;
                    }
                    Answer::Sent => {}
                }
                tokio::time::sleep(RETRY_AFTER).await;
            }
        });

        (
            Self {
                tx,
                dropped_count,
                capacity,
                spool,
            },
            worker,
        )
    }

    /// Push an event into the local buffer. If memory queue is full, spools to disk instead of dropping.
    pub async fn push(&self, event: RawEvent) -> bool {
        match self.tx.try_send(event) {
            Ok(_) => true,
            Err(tokio::sync::mpsc::error::TrySendError::Full(ev)) => {
                // In-memory channel full: Spool directly to disk to prevent data loss
                self.spool.write(&[ev])
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => false,
        }
    }

    #[allow(dead_code)]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    #[allow(dead_code)]
    pub fn dropped_events(&self) -> usize {
        self.dropped_count.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub fn mock(capacity: usize) -> (Self, tokio::sync::mpsc::Receiver<siem_core::RawEvent>) {
        let (tx, rx) = tokio::sync::mpsc::channel::<siem_core::RawEvent>(capacity);
        let dropped_count = Arc::new(AtomicUsize::new(0));
        let dir = std::env::temp_dir().join(format!("test_spool_{}", uuid::Uuid::new_v4()));
        (
            Self {
                tx,
                spool: Arc::new(Spool::open(&dir, SPOOL_MAX_BYTES, Arc::clone(&dropped_count))),
                dropped_count,
                capacity,
            },
            rx,
        )
    }
}

/// Up to [`BATCH`] events, waiting a moment for the first.
async fn next_batch(rx: &mut mpsc::Receiver<RawEvent>) -> Vec<RawEvent> {
    let mut batch = Vec::new();
    if let Ok(Some(e)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await {
        batch.push(e);
        while batch.len() < BATCH {
            let Ok(e) = rx.try_recv() else { break };
            batch.push(e);
        }
    }
    batch
}

/// Puts the events waiting in memory on disk: how many.
fn to_disk(rx: &mut mpsc::Receiver<RawEvent>, disk: &Spool) -> usize {
    let events: Vec<RawEvent> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
    events.chunks(BATCH).for_each(|c| {
        disk.write(c);
    });
    events.len()
}

/// What the manager said to a batch.
#[derive(Debug, PartialEq)]
enum Answer {
    Sent,
    /// Not now: an HTTP status.
    Refused(u16),
    Down(String),
}

/// Sends a batch. One too large, or with an event the manager cannot read (413, 400, 422), is halved
/// until that event is alone; only it is dropped, as sending it again can never work.
async fn deliver(client: &reqwest::Client, manager: &str, events: &[RawEvent], grpc: Option<&GrpcTransport>) -> Answer {
    let mut parts = vec![events];
    while let Some(part) = parts.pop() {
        match send(client, manager, part, grpc).await {
            Answer::Sent => {}
            Answer::Refused(400 | 413 | 422) if part.len() > 1 => {
                let (a, b) = part.split_at(part.len() / 2);
                parts.push(b);
                parts.push(a);
            }
            Answer::Refused(c @ (400 | 413 | 422)) => {
                error!("AgentBuffer: The manager cannot take this event (HTTP {}), dropping it: {}", c, part[0].location);
            }
            other => return other,
        }
    }
    Answer::Sent
}

/// One request: over gRPC, or HTTPS when that does not get through.
async fn send(client: &reqwest::Client, manager: &str, events: &[RawEvent], grpc: Option<&GrpcTransport>) -> Answer {
    let key = std::env::var("SIEM_AGENT_KEY").unwrap_or_default();
    let key_trim = key.trim();
    let agent_id = std::env::var("SIEM_AGENT_ID").unwrap_or_default();
    let id = batch_id(events);

    let mut refused = None;
    if let Some(g) = grpc {
        if g.is_available().await {
            let json_events: Vec<String> = events.iter().filter_map(|e| serde_json::to_string(e).ok()).collect();
            match g.send_events(&agent_id, key_trim, json_events, id.clone()).await {
                Ok(_) => return Answer::Sent,
                Err(SendFail::Busy(_)) => return Answer::Refused(429),
                // HTTPS says which refusal it is
                Err(SendFail::Refused(e)) => refused = Some((g, e)),
                Err(SendFail::Down(_)) => {}
            }
        }
    }

    let endpoint = format!("{}/api/v1/events/ingest", manager.trim_end_matches('/'));
    let mut req = client.post(endpoint).json(&serde_json::json!({ "agent_id": agent_id.trim(), "batch_id": id, "events": events }));
    if !key_trim.is_empty() {
        req = req
            .header("x-agent-key", key_trim)
            .header("authorization", format!("Bearer {}", key_trim));
    }
    if !agent_id.trim().is_empty() {
        req = req.header("x-agent-id", agent_id.trim());
    }

    match req.send().await {
        Ok(res) if res.status().is_success() => {
            // refused over gRPC, taken over HTTPS: something between does not pass gRPC
            if let Some((g, e)) = refused {
                g.report_failure(&e).await;
            }
            Answer::Sent
        }
        Ok(res) => Answer::Refused(res.status().as_u16()),
        Err(e) => Answer::Down(e.to_string()),
    }
}

/// The events waiting on disk: one compressed file per batch, oldest first by name.
pub struct Spool {
    dir: PathBuf,
    max_bytes: u64,
    dropped: Arc<AtomicUsize>,
    files: Mutex<Files>,
}

#[derive(Default)]
struct Files {
    /// name -> disk space
    sizes: BTreeMap<String, u64>,
    bytes: u64,
    /// keeps the names of one moment apart
    count: u64,
}

/// The disk space of a file: whole blocks.
fn blocks(len: u64) -> u64 {
    len.div_ceil(4096) * 4096
}

impl Files {
    fn add(&mut self, name: String, len: u64) {
        self.sizes.insert(name, blocks(len));
        self.bytes += blocks(len);
    }

    fn forget(&mut self, name: &str) {
        self.bytes -= self.sizes.remove(name).unwrap_or(0);
    }

    /// Sorts after every name given before.
    fn name(&mut self) -> String {
        self.count += 1;
        let mut now = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0);
        // the clock was set back
        if let Some(last) = self.sizes.keys().next_back().and_then(|n| n.get(6..25)).and_then(|n| n.parse().ok()) {
            now = now.max(last);
        }
        format!("spool_{now:019}_{:012}.gz", self.count)
    }
}

impl Spool {
    /// With the files of a previous run.
    pub fn open(dir: &Path, max_bytes: u64, dropped: Arc<AtomicUsize>) -> Self {
        let mut files = Files::default();
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.ends_with(".gz") {
                files.add(name, e.metadata().map_or(0, |m| m.len()));
            } else if name.starts_with("spool_") && name.ends_with(".tmp") {
                let _ = std::fs::remove_file(e.path());
            }
        }
        // the numbers go on after the previous run's
        files.count = files.sizes.keys().filter_map(|n| n.get(26..38)?.parse().ok()).max().unwrap_or(0);
        Self { dir: dir.to_path_buf(), max_bytes, dropped, files: Mutex::new(files) }
    }

    /// Writes one batch; over the size limit the oldest files go. `false`: not written, counted as
    /// dropped.
    pub fn write(&self, events: &[RawEvent]) -> bool {
        if events.is_empty() {
            return true;
        }
        let mut f = self.files.lock().unwrap();
        let name = f.name();
        let len = match self.put(&name, events) {
            Ok(len) => len,
            Err(e) => {
                self.lost(events.len(), &format!("not written to '{}': {e}", self.dir.display()));
                return false;
            }
        };
        f.add(name, len);
        while f.bytes > self.max_bytes && f.sizes.len() > 1 {
            let Some(oldest) = f.sizes.keys().next().cloned() else { break };
            let n = self.read(&oldest).map_or(0, |e| e.len());
            let _ = std::fs::remove_file(self.dir.join(&oldest));
            f.forget(&oldest);
            self.lost(n, "the space for waiting events is full, the oldest go");
        }
        true
    }

    /// Under its name only when complete: a stop halfway leaves no damaged file there.
    fn put(&self, name: &str, events: &[RawEvent]) -> std::io::Result<u64> {
        std::fs::create_dir_all(&self.dir)?;
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&serde_json::to_vec(events)?)?;
        let bytes = enc.finish()?;
        let tmp = self.dir.join(name).with_extension("tmp");
        let done = std::fs::write(&tmp, &bytes).and_then(|_| std::fs::rename(&tmp, self.dir.join(name)));
        if done.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        done.map(|_| bytes.len() as u64)
    }

    fn read(&self, name: &str) -> std::io::Result<Vec<RawEvent>> {
        let file = std::fs::File::open(self.dir.join(name))?;
        Ok(serde_json::from_reader(std::io::BufReader::new(GzDecoder::new(file)))?)
    }

    /// The oldest batch; a damaged file is dropped and the next one taken.
    pub fn oldest(&self) -> Option<(String, Vec<RawEvent>)> {
        loop {
            let name = self.files.lock().unwrap().sizes.keys().next()?.clone();
            match self.read(&name) {
                Ok(events) => return Some((name, events)),
                Err(e) => {
                    warn!("AgentBuffer: '{}' cannot be read, dropping it: {}", name, e);
                    self.remove(&name);
                }
            }
        }
    }

    pub fn remove(&self, name: &str) {
        let _ = std::fs::remove_file(self.dir.join(name));
        self.files.lock().unwrap().forget(name);
    }

    /// After all the others: the manager keeps refusing it.
    fn to_the_back(&self, name: &str) {
        let mut f = self.files.lock().unwrap();
        let new = f.name();
        if std::fs::rename(self.dir.join(name), self.dir.join(&new)).is_ok() {
            let size = f.sizes.get(name).copied().unwrap_or(0);
            f.forget(name);
            f.add(new, size);
        }
    }

    fn lost(&self, n: usize, why: &str) {
        let before = self.dropped.fetch_add(n, Ordering::Relaxed);
        if before == 0 || before / 100 != (before + n) / 100 {
            warn!("AgentBuffer: {} events dropped so far ({}).", before + n, why);
        }
    }
}

/// Default spool directory path for Linux
pub fn default_spool_dir() -> PathBuf {
    let opt_dir = Path::new("/opt/provigil-agent/queue");
    if opt_dir.is_dir() || Path::new("/opt/provigil-agent").is_dir() {
        opt_dir.to_path_buf()
    } else {
        PathBuf::from("data/queue")
    }
}

/// Default headers for manager requests: the tenant agent key from
/// `SIEM_TENANT_KEY` (sent as `X-Tenant-Key`) puts this agent in that tenant.
fn tenant_headers() -> reqwest::header::HeaderMap {
    let mut h = reqwest::header::HeaderMap::new();
    if let Ok(k) = std::env::var("SIEM_TENANT_KEY") {
        let cleaned = k.trim().trim_matches(|c| c == '\'' || c == '"').trim();
        if !cleaned.is_empty() {
            if let Ok(v) = reqwest::header::HeaderValue::from_str(cleaned) {
                h.insert("x-tenant-key", v);
            }
        }
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::failover::Failover;
    use crate::lifecycle::LifecycleCoordinator;
    use siem_core::EventSource;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct Dir(PathBuf);

    impl Dir {
        fn new() -> Self {
            Dir(std::env::temp_dir().join(format!("pv-spool-{}", uuid::Uuid::new_v4())))
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn ev(m: &str) -> RawEvent {
        RawEvent::new("7", EventSource::Syslog, "test", m)
    }

    fn spool(d: &Dir, max: u64) -> Spool {
        Spool::open(&d.0, max, Arc::default())
    }

    fn has(m: &[String], want: &str) -> bool {
        m.iter().any(|m| m == want)
    }

    /// Takes every file: their messages in order.
    fn drain(s: &Spool) -> Vec<String> {
        let mut out = Vec::new();
        while let Some((name, e)) = s.oldest() {
            out.extend(e.into_iter().map(|e| e.message));
            s.remove(&name);
        }
        out
    }

    #[test]
    fn files_keep_their_order_over_a_restart() {
        let d = Dir::new();
        let s = spool(&d, u64::MAX);
        assert!(s.oldest().is_none());
        assert!(s.write(&[ev("a"), ev("b")]) && s.write(&[ev("c")]));
        // a file of an earlier agent version (its name form), older than these
        let first = s.files.lock().unwrap().sizes.keys().next().unwrap().clone();
        std::fs::copy(d.0.join(first), d.0.join("spool_1700000000000000000.gz")).unwrap();
        std::fs::write(d.0.join("spool_1.tmp"), "half").unwrap();
        let s = spool(&d, u64::MAX);
        assert!(s.write(&[ev("d")]));
        assert_eq!(drain(&s), ["a", "b", "a", "b", "c", "d"]);
        assert_eq!((s.files.lock().unwrap().bytes, std::fs::read_dir(&d.0).unwrap().count()), (0, 0));
    }

    #[test]
    fn a_damaged_file_does_not_stop_the_others() {
        let d = Dir::new();
        std::fs::create_dir_all(&d.0).unwrap();
        std::fs::write(d.0.join("spool_1700000000000000000.gz"), "not gzip").unwrap();
        std::fs::write(d.0.join("spool_1700000000000000001.gz"), "").unwrap();
        let s = spool(&d, u64::MAX);
        s.write(&[ev("good")]);
        assert_eq!(drain(&s), ["good"]);
    }

    #[test]
    fn the_oldest_go_when_the_space_is_full() {
        let d = Dir::new();
        let s = spool(&d, 3 * 4096);
        for i in 0..10 {
            s.write(&[ev(&i.to_string()), ev("x")]);
        }
        assert_eq!(std::fs::read_dir(&d.0).unwrap().count(), 3);
        assert_eq!(s.dropped.load(Ordering::Relaxed), 14);
        assert_eq!(drain(&s), ["7", "x", "8", "x", "9", "x"]);
    }

    type Taken = Arc<Mutex<Vec<(String, Vec<String>)>>>;

    /// An HTTP manager: `answer` gives the status for a request's events. With the batches it took
    /// (id, messages).
    async fn manager(answer: impl Fn(&[String]) -> u16 + Send + Sync + 'static) -> (String, Taken) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let (taken, answer) = (Taken::default(), Arc::new(answer));
        let t = taken.clone();
        tokio::spawn(async move {
            while let Ok((mut c, _)) = l.accept().await {
                let (t, answer) = (t.clone(), answer.clone());
                tokio::spawn(async move {
                    let (mut b, mut chunk) = (Vec::new(), [0u8; 8192]);
                    let body = loop {
                        let n = c.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        b.extend_from_slice(&chunk[..n]);
                        let text = String::from_utf8_lossy(&b).to_lowercase();
                        let Some(end) = text.find("\r\n\r\n") else { continue };
                        let len: usize = text.split("content-length: ").nth(1).and_then(|r| r.split("\r\n").next()?.parse().ok()).unwrap_or(0);
                        if b.len() >= end + 4 + len {
                            break b.split_off(end + 4);
                        }
                    };
                    let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
                    let m: Vec<String> = v["events"].as_array().into_iter().flatten().map(|e| e["message"].as_str().unwrap().to_string()).collect();
                    let code = answer(&m);
                    if code == 200 {
                        t.lock().unwrap().push((v["batch_id"].as_str().unwrap_or_default().to_string(), m));
                    }
                    let _ = c.write_all(format!("HTTP/1.1 {code} x\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").as_bytes()).await;
                });
            }
        });
        (url, taken)
    }

    #[tokio::test]
    async fn only_the_event_that_can_never_be_taken_is_dropped() {
        let (url, taken) = manager(|m| if has(m, "bad") { 400 } else if m.len() > 4 { 413 } else { 200 }).await;
        let mut events: Vec<RawEvent> = (0..20).map(|i| ev(&i.to_string())).collect();
        events.insert(7, ev("bad"));
        assert_eq!(deliver(&reqwest::Client::new(), &url, &events, None).await, Answer::Sent);
        let got: Vec<String> = taken.lock().unwrap().iter().flat_map(|(_, m)| m.clone()).collect();
        assert_eq!(got, (0..20).map(|i| i.to_string()).collect::<Vec<_>>());
    }

    #[tokio::test]
    async fn a_batch_sent_again_has_the_same_id() {
        let (url, taken) = manager(|_| 200).await;
        let d = Dir::new();
        let s = spool(&d, u64::MAX);
        let events = [ev("a"), ev("b")];
        s.write(&events);
        let (_, back) = s.oldest().unwrap();
        let c = reqwest::Client::new();
        deliver(&c, &url, &events, None).await;
        deliver(&c, &url, &back, None).await;
        let t = taken.lock().unwrap();
        assert!(!t[0].0.is_empty() && t[0].0 == t[1].0, "{t:?}");
    }

    fn start(urls: Vec<String>, d: &Dir) -> AgentBuffer {
        let life = Arc::new(LifecycleCoordinator::new("7".into(), urls[0].clone()));
        let failover = Arc::new(Failover::new(urls, 3, Duration::from_millis(10)));
        AgentBuffer::new_with_failover(failover, 100, 500, life, d.0.clone(), None).0
    }

    async fn until(what: &str, f: impl Fn() -> bool) {
        for _ in 0..1200 {
            if f() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{what}: not within a minute");
    }

    #[tokio::test]
    async fn a_batch_refused_again_and_again_lets_the_others_pass() {
        let (url, taken) = manager(|m| if has(m, "stuck") { 503 } else { 200 }).await;
        let d = Dir::new();
        spool(&d, u64::MAX).write(&[ev("stuck")]);
        let b = start(vec![url], &d);
        b.push(ev("live")).await;
        until("the live event", || taken.lock().unwrap().iter().any(|(_, m)| has(m, "live"))).await;
        assert_eq!(b.dropped_events(), 0);
        assert!(std::fs::read_dir(&d.0).unwrap().count() >= 1, "the refused one is kept");
    }

    /// A gRPC manager, with the events it took; its first `busy` answers are "come back later".
    async fn grpc_manager(busy: u32) -> (String, Arc<Mutex<Vec<String>>>) {
        use provigil_proto::*;
        use std::sync::atomic::AtomicU32;
        use tonic::{Request, Response, Status};
        struct M(Arc<Mutex<Vec<String>>>, AtomicU32);
        #[tonic::async_trait]
        impl AgentService for M {
            async fn events(&self, r: Request<EventsRequest>) -> Result<Response<EventsReply>, Status> {
                if self.1.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1)).is_ok() {
                    return Err(Status::resource_exhausted("come back later"));
                }
                let e = r.into_inner().events_json;
                self.0.lock().unwrap().extend(e.iter().map(|e| serde_json::from_str::<RawEvent>(e).unwrap().message));
                Ok(Response::new(EventsReply { accepted: e.len() as u32 }))
            }
            async fn enroll(&self, _: Request<EnrollRequest>) -> Result<Response<EnrollReply>, Status> {
                Err(Status::unimplemented(""))
            }
            async fn keepalive(&self, _: Request<KeepaliveRequest>) -> Result<Response<KeepaliveReply>, Status> {
                Err(Status::unimplemented(""))
            }
            async fn result(&self, _: Request<ResultRequest>) -> Result<Response<Empty>, Status> {
                Err(Status::unimplemented(""))
            }
            async fn config(&self, _: Request<ConfigRequest>) -> Result<Response<ConfigReply>, Status> {
                Err(Status::unimplemented(""))
            }
            async fn yara(&self, _: Request<YaraRequest>) -> Result<Response<YaraReply>, Status> {
                Err(Status::unimplemented(""))
            }
            async fn upgrade(&self, _: Request<UpgradeChunkRequest>) -> Result<Response<ChunkStream>, Status> {
                Err(Status::unimplemented(""))
            }
        }
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("grpc://{}", l.local_addr().unwrap());
        let taken = Arc::new(Mutex::new(Vec::new()));
        let svc = AgentServiceServer::new(M(taken.clone(), busy.into()));
        let incoming = tonic::transport::server::TcpIncoming::from_listener(l, true, None).unwrap();
        tokio::spawn(tonic::transport::Server::builder().add_service(svc).serve_with_incoming(incoming));
        (url, taken)
    }

    #[tokio::test]
    async fn grpc_follows_the_manager_in_use() {
        let (second, taken) = grpc_manager(0).await;
        let d = Dir::new();
        // nothing listens on the first one; HTTPS cannot work with these addresses
        let b = start(vec!["grpc://127.0.0.1:1".into(), second], &d);
        b.push(ev("moved")).await;
        until("the event on the second manager", || has(&taken.lock().unwrap(), "moved")).await;
    }

    #[tokio::test]
    async fn come_back_later_is_not_a_broken_connection() {
        let (url, taken) = grpc_manager(4).await;
        let (g, c, events) = (GrpcTransport::new(&url).unwrap(), reqwest::Client::new(), [ev("a")]);
        for _ in 0..4 {
            assert_eq!(send(&c, &url, &events, Some(&g)).await, Answer::Refused(429));
        }
        assert_eq!(send(&c, &url, &events, Some(&g)).await, Answer::Sent, "still on gRPC after 4 refusals");
        assert_eq!(*taken.lock().unwrap(), ["a"]);
    }
}
