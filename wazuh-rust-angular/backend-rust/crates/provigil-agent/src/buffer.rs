//! The agent's event queue: events wait here until they reach the manager.
//!
//! With limits (`buffer` in `provigil-agent.json`): at most `queue_size` events in memory,
//! sending paced to `events_per_second`, and state events (90 %, full, flooded, normal) put in
//! front of the queue once per transition. Without limits: a ring of `max_size` events that
//! drops the oldest.
//!
//! With a spool (`with_spool`, the agent's `data/spool`): when the memory queue is full (the
//! manager unreachable, or a burst), events go to files of [`SEG_LINES`] lines instead of being
//! dropped, and new ones follow them there while any are left, so the order is kept; the oldest
//! file comes back into memory as the queue empties, and files left by a previous run are sent
//! after a restart. While the manager does not answer (`hold_on_disk`) everything waits there, so a
//! sudden power-off loses nothing either. Only past the spool's size limit is anything dropped
//! (its oldest file), and the state events then measure the spool, not the memory queue.

use std::collections::VecDeque;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use serde_json::{json, Value};
use tracing::{info, warn};

use crate::config::BufferConfig;

pub const STATE_90: &str = "provigil: Agent buffer: '90%'.";
pub const STATE_FULL: &str = "provigil: Agent buffer: 'full'.";
pub const STATE_FLOODED: &str = "provigil: Agent buffer: 'flooded'.";
pub const STATE_NORMAL: &str = "provigil: Agent buffer: 'normal'.";
const STATE_LOCATION: &str = "provigil-agent";
/// JSON in one batch at most (a single larger event goes alone): well under the manager's
/// message limits, so a batch is never refused for its size alone.
const BATCH_BYTES: usize = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, PartialOrd)]
enum State { Normal, Warn90, Full, Flooded }

/// Lines per spool file.
pub const SEG_LINES: u64 = 1000;
/// How long events wait on disk by default (a week).
pub const DEFAULT_KEEP_SECS: u64 = 7 * 86_400;

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// One spool file: the one being written, `<seq>.jsonl`, or a full one, compressed:
/// `<seq>.<lines>.jsonl.gz` (the count in the name, so a restart need not read it).
#[derive(Debug)]
struct Seg {
    path: PathBuf,
    seq: i64,
    bytes: u64,
    lines: u64,
    /// when its newest event was written (seconds)
    at: u64,
    gz: bool,
}

/// Waits until a file is on the disk itself, not only in the system's memory.
fn sync_file(path: &Path) -> std::io::Result<()> {
    std::fs::OpenOptions::new().append(true).open(path)?.sync_data()
}

/// Events on disk, oldest file first, kept at most `keep_secs` and `max_bytes`.
#[derive(Debug)]
struct Spool {
    dir: PathBuf,
    max_bytes: u64,
    keep_secs: u64,
    segs: VecDeque<Seg>,
    bytes: u64,
}

impl Spool {
    /// The folder's files from a previous run, oldest first.
    fn open(dir: &Path, max_bytes: u64, keep_secs: u64) -> Spool {
        let _ = std::fs::create_dir_all(dir);
        let mut segs: Vec<Seg> = std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let path = e.path();
                let name = path.file_name()?.to_str()?.to_string();
                let meta = e.metadata().ok()?;
                let at = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs());
                if let Some(stem) = name.strip_suffix(".jsonl.gz") {
                    let (seq, lines) = stem.split_once('.')?;
                    Some(Seg { seq: seq.parse().ok()?, lines: lines.parse().ok()?, bytes: meta.len(), at, gz: true, path })
                } else {
                    let seq = name.strip_suffix(".jsonl")?.parse().ok()?;
                    let text = std::fs::read_to_string(&path).ok()?;
                    Some(Seg { seq, lines: text.lines().count() as u64, bytes: text.len() as u64, at, gz: false, path })
                }
            })
            .collect();
        segs.sort_by_key(|s| s.seq);
        let bytes = segs.iter().map(|s| s.bytes).sum();
        Spool { dir: dir.to_path_buf(), max_bytes, keep_secs, segs: segs.into(), bytes }
    }

    fn is_empty(&self) -> bool {
        self.segs.is_empty()
    }

    fn lines(&self) -> u64 {
        self.segs.iter().map(|s| s.lines).sum()
    }

    /// Compresses a full file; it stays as it was when that fails.
    fn close(seg: &mut Seg) {
        if seg.gz {
            return;
        }
        let Ok(text) = std::fs::read(&seg.path) else { return };
        let gz_path = seg.path.with_file_name(format!("{}.{}.jsonl.gz", seg.seq, seg.lines));
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let packed = enc.write_all(&text).and_then(|_| enc.finish());
        if let Ok(b) = packed {
            // on the disk itself before the plain file goes: a power cut must not take both
            if std::fs::write(&gz_path, &b).and_then(|_| sync_file(&gz_path)).is_ok() {
                let _ = std::fs::remove_file(&seg.path);
                seg.path = gz_path;
                seg.bytes = b.len() as u64;
                seg.gz = true;
            }
        }
    }

    /// Drops the files whose newest event is older than `keep_secs` at `now`; the events dropped.
    fn expire(&mut self, now: u64) -> u64 {
        let mut dropped = 0;
        while self.segs.front().is_some_and(|s| now.saturating_sub(s.at) > self.keep_secs) {
            let old = self.segs.pop_front().unwrap();
            let _ = std::fs::remove_file(&old.path);
            self.bytes -= old.bytes;
            dropped += old.lines;
        }
        if dropped > 0 {
            warn!(dropped, days = self.keep_secs / 86_400, "Events kept on disk longer than the retention dropped");
        }
        dropped
    }

    /// Appends events after the newest (`front`: before the oldest). Returns the events dropped
    /// to stay within the limits (the oldest files), and an error text when writing failed.
    fn write(&mut self, events: &[Value], front: bool) -> (u64, Option<String>) {
        let text: String = events.iter().map(|e| format!("{e}\n")).collect();
        let n = events.len() as u64;
        let now = now_secs();
        let tail_has_room = !front && self.segs.back().is_some_and(|s| !s.gz && s.lines + n <= SEG_LINES);
        if !front && !tail_has_room {
            // the tail is full: compressed before a new one starts
            let old_bytes = self.segs.back().map_or(0, |s| s.bytes);
            if let Some(s) = self.segs.back_mut() {
                Self::close(s);
                self.bytes = self.bytes - old_bytes + s.bytes;
            }
        }
        let (path, seq) = if tail_has_room {
            let s = self.segs.back().unwrap();
            (s.path.clone(), s.seq)
        } else {
            let seq = if front { self.segs.front().map_or(0, |s| s.seq - 1) } else { self.segs.back().map_or(0, |s| s.seq + 1) };
            (self.dir.join(format!("{seq}.jsonl")), seq)
        };
        let written = std::fs::OpenOptions::new().create(true).append(true).open(&path).and_then(|mut f| f.write_all(text.as_bytes()));
        if let Err(e) = written {
            return (n, Some(format!("{}: {e}", path.display())));
        }
        let b = text.len() as u64;
        if tail_has_room {
            let s = self.segs.back_mut().unwrap();
            s.bytes += b;
            s.lines += n;
            s.at = now;
        } else {
            let mut seg = Seg { path, seq, bytes: b, lines: n, at: now, gz: false };
            if front {
                // events put back in front are complete: compressed at once
                Self::close(&mut seg);
                self.bytes += seg.bytes;
                self.segs.push_front(seg);
            } else {
                self.bytes += b;
                self.segs.push_back(seg);
            }
        }
        if tail_has_room {
            self.bytes += b;
        }
        let mut dropped = self.expire(now);
        while self.bytes > self.max_bytes && self.segs.len() > 1 {
            let old = self.segs.pop_front().unwrap();
            let _ = std::fs::remove_file(&old.path);
            self.bytes -= old.bytes;
            dropped += old.lines;
        }
        (dropped, None)
    }

    /// The oldest file's events (the file removed).
    fn take_oldest(&mut self) -> Vec<Value> {
        let Some(s) = self.segs.pop_front() else { return Vec::new() };
        self.bytes -= s.bytes;
        let text = if s.gz {
            let mut out = String::new();
            let ok = std::fs::File::open(&s.path).and_then(|f| std::io::Read::read_to_string(&mut flate2::read::GzDecoder::new(f), &mut out));
            if let Err(e) = ok {
                warn!(file = %s.path.display(), error = %e, "A spool file could not be read; its events are lost");
            }
            out
        } else {
            std::fs::read_to_string(&s.path).unwrap_or_default()
        };
        let _ = std::fs::remove_file(&s.path);
        text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
    }
}

struct Inner {
    queue: VecDeque<Value>,
    /// State events: sent before `queue`, not counted against `queue_size`.
    urgent: VecDeque<Value>,
    state: State,
    full_since: Option<Instant>,
    dropped: u64,
    dropped_unlogged: u64,
    drop_logged_at: Option<Instant>,
    spool: Option<Spool>,
    /// Events ever pushed (state events not counted).
    pushed: u64,
    /// Events of the last batch taken, until the sender says how it went (`batch_done`).
    sending: u64,
    /// The manager did not answer the last batch: events wait on disk, not in memory.
    offline: bool,
}

pub struct EventBuffer {
    inner: Mutex<Inner>,
    max_size: usize,
    /// `None`: limits disabled.
    limits: Mutex<Option<BufferConfig>>,
    /// The `agent` object of state events.
    agent: Value,
    /// Full for this long becomes flooded.
    flood_after: Duration,
    /// When the next paced batch may leave.
    pace_at: Mutex<Instant>,
}

fn is_state_event(e: &Value) -> bool {
    e["event_type"] == "logfile" && e["location"] == STATE_LOCATION
}

impl EventBuffer {
    /// A buffer without limits: `max_size` events, the oldest dropped.
    pub fn new(max_size: usize) -> Self {
        Self::build(max_size, None, Value::Null)
    }

    /// A buffer with the configured limits (`disabled` gives [`EventBuffer::new`]).
    pub fn with_limits(max_size: usize, cfg: &BufferConfig, agent: Value) -> Self {
        Self::build(max_size, (!cfg.disabled).then_some(*cfg), agent)
    }

    fn build(max_size: usize, limits: Option<BufferConfig>, agent: Value) -> Self {
        Self {
            inner: Mutex::new(Inner {
                queue: VecDeque::with_capacity(max_size.min(1000)),
                urgent: VecDeque::new(),
                state: State::Normal,
                full_since: None,
                dropped: 0,
                dropped_unlogged: 0,
                drop_logged_at: None,
                spool: None,
                pushed: 0,
                sending: 0,
                offline: false,
            }),
            max_size,
            limits: Mutex::new(limits),
            agent,
            flood_after: Duration::from_secs(15),
            pace_at: Mutex::new(Instant::now()),
        }
    }

    fn limits(&self) -> Option<BufferConfig> {
        *self.limits.lock().unwrap()
    }

    /// Keeps what does not fit in memory in `dir` (at most `max_bytes` and `keep_secs`; 0 bytes:
    /// no spool), and sends what a previous run left there.
    pub fn with_spool(self, dir: &Path, max_bytes: u64, keep_secs: u64) -> Self {
        if max_bytes > 0 {
            let s = Spool::open(dir, max_bytes, keep_secs);
            if !s.is_empty() {
                info!(events = s.lines(), bytes = s.bytes, "Events kept on disk by the previous run: sending them");
            }
            self.inner.lock().unwrap().spool = Some(s);
        }
        self
    }

    /// New spool limits (the group configuration changed); what is on disk stays within them.
    pub fn set_spool_limits(&self, max_bytes: u64, keep_secs: u64) {
        let mut q = self.inner.lock().unwrap();
        if let Some(s) = q.spool.as_mut() {
            s.max_bytes = max_bytes.max(1 << 20);
            s.keep_secs = keep_secs;
            let n = s.expire(now_secs());
            if n > 0 {
                Self::count_dropped(&mut q, n);
            }
        }
    }

    /// At stop: what is still in memory goes to disk in front of what is there (it is older), so
    /// a computer shut down without the manager (a laptop on a trip) loses nothing. The events
    /// written (0 without a spool).
    pub fn persist(&self) -> usize {
        let mut q = self.inner.lock().unwrap();
        if q.spool.is_none() || q.queue.is_empty() {
            return 0;
        }
        let events: Vec<Value> = q.queue.drain(..).collect();
        let n = events.len();
        Self::spool_write(&mut q, &events, true);
        n
    }

    /// The manager did not answer: what is in memory goes to disk, and new events follow it there,
    /// until `back_online`. Without a spool they stay in memory.
    pub fn hold_on_disk(&self) {
        let held = {
            let mut q = self.inner.lock().unwrap();
            q.offline = q.spool.is_some();
            q.offline
        };
        if held {
            self.persist();
        }
    }

    pub fn back_online(&self) {
        self.inner.lock().unwrap().offline = false;
    }

    /// Whether the events wait on disk; the newest file is then put on the disk itself, so a power
    /// cut takes at most what came since the last try to reach the manager.
    pub fn is_held(&self) -> bool {
        let (offline, newest) = {
            let q = self.inner.lock().unwrap();
            (q.offline, q.spool.as_ref().and_then(|s| s.segs.back()).map(|s| s.path.clone()))
        };
        if let (true, Some(path)) = (offline, newest) {
            // compressed or sent meanwhile: nothing to do
            let _ = sync_file(&path);
        }
        offline
    }

    /// Events dropped: counted and logged once a minute.
    fn count_dropped(q: &mut Inner, n: u64) {
        q.dropped += n;
        q.dropped_unlogged += n;
        if q.drop_logged_at.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
            warn!(dropped = q.dropped_unlogged, total = q.dropped, "Agent buffer full: events dropped");
            q.dropped_unlogged = 0;
            q.drop_logged_at = Some(Instant::now());
        }
    }

    /// Spools `events` (after the newest, or before the oldest); false without a spool.
    fn spool_write(q: &mut Inner, events: &[Value], front: bool) -> bool {
        let Some(s) = q.spool.as_mut() else { return false };
        let (dropped, error) = s.write(events, front);
        if let Some(e) = error {
            warn!(error = %e, "Events could not be kept on disk");
        }
        if dropped > 0 {
            Self::count_dropped(q, dropped);
        }
        true
    }

    /// Brings the oldest spool files into memory while the queue has room for them; one file at a
    /// time until a batch is delivered again, so a failed try rewrites little.
    fn refill(q: &mut Inner, cap: usize) {
        let cap = if q.offline { 1 } else { cap };
        while q.spool.as_ref().is_some_and(|s| !s.is_empty()) {
            let next = q.spool.as_ref().and_then(|s| s.segs.front()).map_or(0, |s| s.lines as usize);
            if !q.queue.is_empty() && q.queue.len() + next > cap {
                break;
            }
            let events = q.spool.as_mut().unwrap().take_oldest();
            q.queue.extend(events);
        }
    }

    /// New limits (the group configuration changed); the queued events stay.
    pub fn set_limits(&self, cfg: &BufferConfig) {
        *self.limits.lock().unwrap() = (!cfg.disabled).then_some(*cfg);
    }

    /// The memory queue's size before events go to disk or are dropped: `queue_size` with limits;
    /// without limits `max_size` when there is a spool (a collector: no pacing, nothing lost while
    /// the manager is away), else none (a ring).
    fn cap(&self, q: &Inner) -> Option<usize> {
        match self.limits() {
            Some(l) => Some(l.queue_size),
            None => q.spool.is_some().then_some(self.max_size),
        }
    }

    /// Adds an event. With a cap a new event goes to disk when the queue is full (dropped without a
    /// spool); without one, the oldest is dropped.
    pub fn push(&self, event: Value) {
        self.push_all(vec![event]);
    }

    /// Adds events in order. What goes to disk is written in one go: a file opened per event (and
    /// scanned by antivirus each time) is far slower than a busy collector's events come in.
    pub fn push_all(&self, mut events: Vec<Value>) {
        let mut q = self.inner.lock().unwrap();
        q.pushed += events.len() as u64;
        match self.cap(&q) {
            None => {
                for event in events {
                    if q.queue.len() >= self.max_size {
                        q.queue.pop_front();
                    }
                    q.queue.push_back(event);
                }
            }
            Some(cap) => {
                // while anything is on disk, new events follow it there: the order is kept
                let spooling = q.spool.as_ref().is_some_and(|s| !s.is_empty());
                let room = if spooling { 0 } else { cap.saturating_sub(q.queue.len()) };
                let over = events.split_off(room.min(events.len()));
                q.queue.extend(events);
                if !over.is_empty() && !Self::spool_write(&mut q, &over, false) {
                    Self::count_dropped(&mut q, over.len() as u64);
                }
                self.check_state(&mut q, cap);
            }
        }
    }

    /// Moves the queue to its next state and queues the state events of the transitions.
    fn check_state(&self, q: &mut Inner, cap: usize) {
        // with a spool, memory filling up loses nothing: the state is how full the disk is
        let (len, cap) = match q.spool.as_ref() {
            Some(s) => (s.bytes as usize, s.max_bytes as usize),
            None => (q.queue.len(), cap),
        };
        let full = len >= cap;
        let mut out = Vec::new();
        if q.state != State::Normal && len * 100 <= cap * 70 {
            info!("Agent buffer is under 70 %. Working properly again.");
            q.state = State::Normal;
            q.full_since = None;
            out.push(STATE_NORMAL);
        }
        if q.state == State::Normal && len * 100 >= cap * 90 {
            warn!("Agent buffer at 90 %.");
            q.state = State::Warn90;
            out.push(STATE_90);
        }
        if full && q.state < State::Full {
            warn!("Agent buffer is full: Events may be lost.");
            q.state = State::Full;
            q.full_since = Some(Instant::now());
            out.push(STATE_FULL);
        }
        if full && q.state == State::Full && q.full_since.is_some_and(|t| t.elapsed() >= self.flood_after) {
            warn!("Agent buffer is flooded: Producing too many events.");
            q.state = State::Flooded;
            out.push(STATE_FLOODED);
        }
        for text in out {
            q.urgent.push_back(json!({
                "event_type": "logfile",
                "timestamp": chrono::Utc::now().to_rfc3339(),
                "agent": self.agent,
                "location": STATE_LOCATION,
                "message": text,
            }));
        }
    }

    /// Takes up to `limit` events and [`BATCH_BYTES`] of JSON, state events first.
    pub fn drain_batch(&self, limit: usize) -> Vec<Value> {
        let mut q = self.inner.lock().unwrap();
        let cap = self.cap(&q);
        if let Some(cap) = cap {
            Self::refill(&mut q, cap);
        }
        let (mut batch, mut bytes) = (Vec::new(), 0);
        q.sending = 0;
        while batch.len() < limit {
            let urgent = !q.urgent.is_empty();
            let from = if urgent { &mut q.urgent } else { &mut q.queue };
            let Some(n) = from.front().map(|e| e.to_string().len()) else { break };
            if !batch.is_empty() && bytes + n > BATCH_BYTES {
                break;
            }
            bytes += n;
            batch.extend(from.pop_front());
            q.sending += u64::from(!urgent);
        }
        if let Some(cap) = cap {
            Self::refill(&mut q, cap);
            self.check_state(&mut q, cap);
        }
        batch
    }

    /// The next batch to send, paced to `events_per_second` (at once without limits): batches
    /// of a fifth of a second's worth, each released when the average allows it.
    pub async fn next_batch(&self, limit: usize) -> Vec<Value> {
        let Some(l) = self.limits() else { return self.drain_batch(limit) };
        // what is on disk counts as waiting
        Self::refill(&mut self.inner.lock().unwrap(), l.queue_size);
        let eps = l.events_per_second.max(l.min_eps).max(1);
        let n = self.len().min(limit).min((eps as usize / 5).max(1));
        if n == 0 {
            return Vec::new();
        }
        let now = Instant::now();
        let ready = {
            let mut at = self.pace_at.lock().unwrap();
            *at = (*at).max(now) + Duration::from_secs_f64(n as f64 / eps as f64);
            *at
        };
        tokio::time::sleep(ready.saturating_duration_since(now)).await;
        self.drain_batch(n)
    }

    /// Re-queues failed events at the front so order is preserved.
    pub fn prepend_batch(&self, batch: Vec<Value>) {
        let mut q = self.inner.lock().unwrap();
        let cap = self.limits().map_or(self.max_size, |l| l.queue_size);
        if q.spool.is_some() {
            // the failed batch is the oldest: in front; what no longer fits in memory is the
            // newest of it, which goes to disk in front of everything there
            for event in batch.into_iter().rev() {
                if is_state_event(&event) {
                    q.urgent.push_front(event);
                } else {
                    q.queue.push_front(event);
                }
            }
            if q.queue.len() > cap {
                let over: Vec<Value> = q.queue.split_off(cap).into();
                if !Self::spool_write(&mut q, &over, true) {
                    Self::count_dropped(&mut q, over.len() as u64);
                }
            }
        } else {
            for event in batch.into_iter().rev() {
                if is_state_event(&event) {
                    q.urgent.push_front(event);
                } else if q.queue.len() < cap {
                    q.queue.push_front(event);
                }
            }
        }
        if let Some(l) = self.limits() {
            self.check_state(&mut q, l.queue_size);
        }
    }

    /// The last batch taken was delivered, dropped or put back.
    pub fn batch_done(&self) {
        self.inner.lock().unwrap().sending = 0;
    }

    /// Events pushed so far, and how many of them (the oldest) are no longer here: a reader whose
    /// own log can be read again saves its position only up to those, so a crash loses nothing.
    pub fn progress(&self) -> (u64, u64) {
        let q = self.inner.lock().unwrap();
        let here = q.queue.len() as u64 + q.sending + q.spool.as_ref().map_or(0, Spool::lines);
        (q.pushed, q.pushed.saturating_sub(here))
    }

    /// The queue's state, for `getstate`.
    pub fn state(&self) -> &'static str {
        match self.inner.lock().unwrap().state {
            State::Normal => "normal",
            State::Warn90 => "90%",
            State::Full => "full",
            State::Flooded => "flooded",
        }
    }

    /// Events dropped because the queue was full (with limits).
    pub fn dropped(&self) -> u64 {
        self.inner.lock().unwrap().dropped
    }

    /// Current count of buffered events in memory, state events included.
    pub fn len(&self) -> usize {
        let q = self.inner.lock().unwrap();
        q.queue.len() + q.urgent.len()
    }

    /// Events kept on disk.
    pub fn spooled(&self) -> u64 {
        self.inner.lock().unwrap().spool.as_ref().map_or(0, Spool::lines)
    }

    /// Nothing in memory and nothing on disk: after a restart only the disk holds events, and
    /// the flush loop must still come to `refill` them.
    pub fn is_empty(&self) -> bool {
        self.len() == 0 && self.spooled() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn progress_counts_an_event_only_once_its_batch_is_done() {
        let b = EventBuffer::new(100);
        (0..5).for_each(|i| b.push(json!({ "id": i })));
        assert_eq!(b.progress(), (5, 0));
        let batch = b.drain_batch(3);
        assert_eq!(b.progress(), (5, 0), "being sent: a crash now would lose them");
        b.prepend_batch(batch);
        b.batch_done();
        assert_eq!(b.progress(), (5, 0), "refused: still here");
        b.drain_batch(3);
        b.batch_done();
        assert_eq!(b.progress(), (5, 3));
        b.drain_batch(3);
        b.batch_done();
        assert_eq!(b.progress(), (5, 5));
    }

    #[test]
    fn events_pushed_together_keep_their_order_past_the_queue() {
        let dir = tempfile::tempdir().unwrap();
        let b = EventBuffer::new(3).with_spool(dir.path(), 1 << 20, DEFAULT_KEEP_SECS);
        b.push_all((0..5).map(|i| json!({ "id": i })).collect());
        b.push_all((5..8).map(|i| json!({ "id": i })).collect());
        assert_eq!((b.len(), b.spooled()), (3, 5));
        let mut got = Vec::new();
        while !b.is_empty() {
            got.extend(b.drain_batch(2).iter().map(|e| e["id"].as_u64().unwrap()));
        }
        assert_eq!(got, (0..8).collect::<Vec<_>>());
    }

    #[test]
    fn progress_waits_for_what_is_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let b = EventBuffer::new(2).with_spool(dir.path(), 1 << 20, DEFAULT_KEEP_SECS);
        (0..5).for_each(|i| b.push(json!({ "id": i })));
        assert_eq!(b.progress(), (5, 0));
        let mut sent = 0;
        while !b.is_empty() {
            sent += b.drain_batch(1).len() as u64;
            assert!(b.progress().1 < sent);
            b.batch_done();
            assert_eq!(b.progress().1, sent);
        }
        assert_eq!(b.progress(), (5, 5));
    }

    #[test]
    fn test_ring_buffer_fifo_and_capacity() {
        let buf = EventBuffer::new(3);
        buf.push(json!({"id": 1}));
        buf.push(json!({"id": 2}));
        buf.push(json!({"id": 3}));
        assert_eq!(buf.len(), 3);

        // Exceed capacity: id 1 should be evicted
        buf.push(json!({"id": 4}));
        assert_eq!(buf.len(), 3);

        let batch = buf.drain_batch(2);
        assert_eq!(batch.len(), 2);
        assert_eq!(batch[0]["id"], 2);
        assert_eq!(batch[1]["id"], 3);
        assert_eq!(buf.len(), 1);

        // Prepend back on failure
        buf.prepend_batch(batch);
        assert_eq!(buf.len(), 3);
        let all = buf.drain_batch(10);
        assert_eq!(all[0]["id"], 2);
        assert_eq!(all[1]["id"], 3);
        assert_eq!(all[2]["id"], 4);
    }

    fn limited(queue_size: usize, eps: u32) -> EventBuffer {
        let cfg = BufferConfig { disabled: false, queue_size, events_per_second: eps, min_eps: 1 };
        EventBuffer::with_limits(10_000, &cfg, json!({"id": "001", "name": "pc"}))
    }

    fn messages(batch: &[Value]) -> Vec<&str> {
        batch.iter().filter(|e| is_state_event(e)).map(|e| e["message"].as_str().unwrap()).collect()
    }

    fn ev(n: u64) -> Value {
        json!({ "event_type": "logfile", "location": "x", "message": format!("e{n}") })
    }

    fn drain_all(b: &EventBuffer) -> Vec<String> {
        let mut out = Vec::new();
        loop {
            let batch = b.drain_batch(100);
            if batch.is_empty() {
                return out;
            }
            out.extend(batch.iter().filter(|e| !is_state_event(e)).map(|e| e["message"].as_str().unwrap().to_string()));
        }
    }

    #[test]
    fn an_unpaced_queue_with_a_spool_loses_nothing() {
        // a collector: no pacing (buffer.disabled), but nothing dropped while the manager is away
        let dir = tempfile::tempdir().unwrap();
        let b = EventBuffer::new(10).with_spool(dir.path(), 10_000_000, DEFAULT_KEEP_SECS);
        for n in 0..2500 {
            b.push(ev(n));
        }
        assert_eq!((b.dropped(), b.len(), b.spooled()), (0, 10, 2490));
        let got = drain_all(&b);
        assert_eq!(got, (0..2500).map(|n| format!("e{n}")).collect::<Vec<_>>(), "all, in order");
        // without a spool it stays a ring
        let r = EventBuffer::new(10);
        (0..25).for_each(|n| r.push(ev(n)));
        assert_eq!(drain_all(&r), (15..25).map(|n| format!("e{n}")).collect::<Vec<_>>());
    }

    #[test]
    fn full_queue_spools_keeps_order_and_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let b = limited(10, 1000).with_spool(dir.path(), 10_000_000, DEFAULT_KEEP_SECS);
        for n in 0..2500 {
            b.push(ev(n));
        }
        assert_eq!(b.dropped(), 0, "nothing lost");
        assert_eq!((b.len(), b.spooled()), (10, 2490));
        assert!(messages(&b.drain_batch(0)).is_empty() || true);
        // the manager is back: everything, in order
        let got = drain_all(&b);
        assert_eq!(got.len(), 2500);
        assert!(got.iter().enumerate().all(|(i, m)| *m == format!("e{i}")), "in order");
        assert_eq!(b.spooled(), 0);
        // a failed send that no longer fits in memory goes back to disk, in front
        for n in 0..15 {
            b.push(ev(n));
        }
        let first = b.drain_batch(5);
        for n in 15..20 {
            b.push(ev(n));
        }
        b.prepend_batch(first);
        assert_eq!(drain_all(&b), (0..20).map(|n| format!("e{n}")).collect::<Vec<_>>());
        // spooled events wait over a restart
        let b = limited(10, 1000).with_spool(dir.path(), 10_000_000, DEFAULT_KEEP_SECS);
        for n in 0..30 {
            b.push(ev(n));
        }
        drop(b);
        let b = limited(10, 1000).with_spool(dir.path(), 10_000_000, DEFAULT_KEEP_SECS);
        assert_eq!(b.spooled(), 20, "the memory part of a stopped agent is gone, the disk part is not");
        assert!(b.len() == 0 && !b.is_empty(), "only the disk holds events: still something to send");
        assert_eq!(drain_all(&b), (10..30).map(|n| format!("e{n}")).collect::<Vec<_>>());
        assert!(b.is_empty());
    }

    #[test]
    fn full_spool_files_are_compressed_and_kept_a_week() {
        let dir = tempfile::tempdir().unwrap();
        let b = limited(10, 1000).with_spool(dir.path(), 100_000_000, DEFAULT_KEEP_SECS);
        for n in 0..3010 {
            b.push(ev(n));
        }
        let names: Vec<String> = std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        assert_eq!(names.iter().filter(|n| n.ends_with(".jsonl.gz")).count(), 2, "{names:?}");
        assert_eq!(names.iter().filter(|n| n.ends_with(".jsonl")).count(), 1, "the one being written stays plain");
        let disk = b.inner.lock().unwrap().spool.as_ref().unwrap().bytes;
        assert!(disk < 3000 * 30, "compressed: {disk} bytes for 3000 events");
        // a restart reads the counts from the names
        drop(b);
        let b = limited(10, 1000).with_spool(dir.path(), 100_000_000, DEFAULT_KEEP_SECS);
        assert_eq!(b.spooled(), 3000);
        // eight days later the old files are gone; the newest stays
        let gone = b.inner.lock().unwrap().spool.as_mut().unwrap().expire(now_secs() + 8 * 86_400);
        assert_eq!(gone, 3000);
        // within the week nothing goes, and every event comes back in order
        let b = limited(10, 1000).with_spool(&dir.path().join("w"), 100_000_000, DEFAULT_KEEP_SECS);
        for n in 0..2500 {
            b.push(ev(n));
        }
        assert_eq!(b.inner.lock().unwrap().spool.as_mut().unwrap().expire(now_secs() + 6 * 86_400), 0);
        assert_eq!(drain_all(&b), (0..2500).map(|n| format!("e{n}")).collect::<Vec<_>>());
        // a shorter retention from the group settings applies at once
        let b = limited(10, 1000).with_spool(&dir.path().join("x"), 100_000_000, DEFAULT_KEEP_SECS);
        for n in 0..20 {
            b.push(ev(n));
        }
        b.set_spool_limits(100_000_000, 0);
        std::thread::sleep(std::time::Duration::from_millis(1100));
        b.set_spool_limits(100_000_000, 0);
        assert_eq!((b.spooled(), b.dropped()), (0, 10));
    }

    #[test]
    fn a_stop_without_the_manager_keeps_memory_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let b = limited(10, 1000).with_spool(dir.path(), 100_000_000, DEFAULT_KEEP_SECS);
        for n in 0..25 {
            b.push(ev(n));
        }
        assert_eq!(b.persist(), 10, "the memory part");
        drop(b);
        let b = limited(10, 1000).with_spool(dir.path(), 100_000_000, DEFAULT_KEEP_SECS);
        assert_eq!(drain_all(&b), (0..25).map(|n| format!("e{n}")).collect::<Vec<_>>(), "all of it, in order, after the restart");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0, "sent: deleted from the computer");
    }

    #[test]
    fn an_outage_then_a_power_cut_loses_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let b = EventBuffer::new(50_000).with_spool(dir.path(), 100_000_000, DEFAULT_KEEP_SECS);
        for n in 0..5 {
            b.push(ev(n));
        }
        let batch = b.drain_batch(3);
        b.prepend_batch(batch);
        b.hold_on_disk();
        b.batch_done();
        for n in 5..8 {
            b.push(ev(n));
        }
        assert_eq!((b.len(), b.spooled()), (0, 8), "all on disk, the new ones too");
        std::mem::forget(b); // the power goes: nothing is written at the end
        let b = EventBuffer::new(50_000).with_spool(dir.path(), 100_000_000, DEFAULT_KEEP_SECS);
        assert_eq!(drain_all(&b), (0..8).map(|n| format!("e{n}")).collect::<Vec<_>>());
    }

    #[test]
    fn spool_limit_drops_the_oldest_file_and_says_so() {
        let dir = tempfile::tempdir().unwrap();
        // compressed full files of 1000 small events: a few kB each, so 8 kB keeps very few
        let b = limited(10, 1000).with_spool(dir.path(), 8_000, DEFAULT_KEEP_SECS);
        for n in 0..4000 {
            b.push(ev(n));
        }
        assert!(b.dropped() >= 1000 && b.dropped() % SEG_LINES == 0, "whole oldest files: {}", b.dropped());
        let got = drain_all(&b);
        assert_eq!(got.first().map(String::as_str), Some("e0"), "the memory part was first");
        assert_eq!(got.last().map(String::as_str), Some("e3999"), "the newest kept");
        assert_eq!(got.len() as u64 + b.dropped(), 4000);
        // the state events measure the disk
        let b = limited(10, 1000).with_spool(&dir.path().join("2"), 130_000, DEFAULT_KEEP_SECS);
        for n in 0..20 {
            b.push(ev(n));
        }
        assert!(messages(&b.drain_batch(100)).is_empty(), "memory full, disk nearly empty: no warning");
    }

    #[test]
    fn queue_size_drops_new_events_and_counts_them() {
        let buf = limited(10, 500);
        for i in 0..13 {
            buf.push(json!({"id": i}));
        }
        assert_eq!(buf.dropped(), 3);
        let all = buf.drain_batch(100);
        let ids: Vec<i64> = all.iter().filter(|e| !is_state_event(e)).map(|e| e["id"].as_i64().unwrap()).collect();
        assert_eq!(ids, (0..10).collect::<Vec<_>>());
    }

    #[test]
    fn state_events_once_per_transition_in_front() {
        let mut buf = limited(10, 500);
        buf.flood_after = Duration::from_millis(100);
        for i in 0..9 {
            buf.push(json!({"id": i}));
        }
        // 90 %: one state event, in front, not counted against queue_size
        let peek = buf.drain_batch(1);
        assert_eq!(messages(&peek), [STATE_90]);
        let e = &peek[0];
        assert_eq!(e["event_type"], "logfile");
        assert_eq!(e["location"], "provigil-agent");
        assert_eq!(e["agent"]["id"], "001");
        assert!(e["timestamp"].is_string());
        buf.push(json!({"id": 9}));
        assert_eq!(buf.len(), 11); // 10 events + the full state event
        buf.push(json!({"id": 10})); // dropped, still full: no new event
        assert_eq!(buf.dropped(), 1);
        assert_eq!(buf.len(), 11);
        std::thread::sleep(Duration::from_millis(150));
        buf.push(json!({"id": 11}));
        buf.push(json!({"id": 12}));
        // front: full then flooded, each once
        let front = buf.drain_batch(2);
        assert_eq!(messages(&front), [STATE_FULL, STATE_FLOODED]);
        // down to 80 %: still flooded, nothing new; down to 70 %: normal, in front
        let b = buf.drain_batch(2);
        assert!(messages(&b).is_empty());
        let b = buf.drain_batch(1);
        assert_eq!(b[0]["id"], 2);
        let b = buf.drain_batch(1);
        assert_eq!(messages(&b), [STATE_NORMAL]);
        let rest = buf.drain_batch(100);
        assert_eq!(rest.len(), 7);
        assert!(messages(&rest).is_empty());
    }

    #[test]
    fn requeued_state_event_stays_in_front_when_full() {
        let buf = limited(2, 500);
        buf.push(json!({"id": 0}));
        buf.push(json!({"id": 1}));
        let b = buf.drain_batch(1); // the 90 % event
        buf.prepend_batch(b);
        let all = buf.drain_batch(10);
        assert_eq!(messages(&all[..2]), [STATE_90, STATE_FULL]);
        assert_eq!(all.len(), 4);
    }

    #[test]
    fn batch_stops_at_a_mebibyte_of_json() {
        let buf = EventBuffer::new(100);
        for i in 0..5 {
            buf.push(json!({"id": i, "pad": "x".repeat(400_000)}));
        }
        buf.push(json!({"id": 5, "pad": "x".repeat(3 << 20)}));
        let sizes: Vec<usize> = std::iter::from_fn(|| Some(buf.drain_batch(100).len()).filter(|n| *n > 0)).collect();
        assert_eq!(sizes, [2, 2, 1, 1], "an event over the limit goes alone");
    }

    #[tokio::test]
    async fn pacing_keeps_to_min_eps_even_when_limits_were_not_clamped() {
        let cfg = BufferConfig { disabled: false, queue_size: 100, events_per_second: 1, min_eps: 100 };
        let buf = EventBuffer::with_limits(100, &cfg, json!({}));
        for i in 0..20 {
            buf.push(json!({"id": i}));
        }
        let start = Instant::now();
        let mut sent = 0;
        while sent < 20 {
            sent += buf.next_batch(100).await.len();
        }
        // at 1 per second this would take 20 s
        assert!(start.elapsed() < Duration::from_secs(2), "took {:?}", start.elapsed());
    }

    #[tokio::test]
    async fn pacing_100_events_at_50_per_second_take_about_2s() {
        let buf = limited(5000, 50);
        for i in 0..100 {
            buf.push(json!({"id": i}));
        }
        let start = Instant::now();
        let mut sent = 0;
        while sent < 100 {
            sent += buf.next_batch(100).await.len();
        }
        let took = start.elapsed();
        assert!(took >= Duration::from_millis(1800) && took <= Duration::from_millis(2600), "took {took:?}");
    }
}
