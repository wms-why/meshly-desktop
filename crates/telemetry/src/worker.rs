//! The telemetry worker: one `rune::task::serve` thread with its own tokio runtime, a queue, and
//! the only HTTP client that is allowed to carry diagnostics (it has no cookie jar at all).
//!
//! Batching rules:
//!
//! * flush when 20 events are queued or every 30 s, whichever comes first;
//! * one flush in flight — a periodic flush that finds the lock taken simply leaves the queue for
//!   the next one, while a panic's synchronous flush waits for it;
//! * a flush splits the queue into ordered requests that each respect the shared
//!   `tests/contracts/telemetry-limits.json` event and row caps (row mapping: a non-usage event is
//!   one row, a usage event is one row per key in its `n` map); an event that alone exceeds a cap
//!   is dropped and counted;
//! * 5 s timeout per request; a failed chunk is dropped (no disk spool, no retry storm) and counted
//!   once as a `telemetry/flush_failed` error, and the remaining chunks still go out;
//! * the usage accumulator is flushed as one event every 5 minutes, on quit, and from the panic
//!   hook, then reset.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use rune::Waker;
use tokio::runtime::Runtime;

use crate::kinds::{ErrorCode, ErrorSrc, usage};
use crate::wire::{AppBlock, Envelope, Payload, Record, SCHEMA};
use crate::{Command, Event, Options, deliver};

pub(crate) const THREAD: &str = "meshly-telemetry";
const USER_AGENT: &str = concat!("meshly-desktop/", env!("CARGO_PKG_VERSION"));

pub(crate) struct Queue {
    pub events: Vec<Record>,
    pub usage: BTreeMap<&'static str, u64>,
    pub last_flush: Instant,
    pub last_usage: Instant,
}

pub(crate) struct Shared {
    pub app: crate::wire::AppInfo,
    pub options: Options,
    pub session: String,
    pub started: Instant,
    pub install: Mutex<Option<String>>,
    /// The ingest origin, shared with the `Telemetry` handle: the Preferences Worker URL can change
    /// it without a restart.
    base_url: Arc<Mutex<String>>,
    pub enabled: Arc<AtomicBool>,
    pub queue: Mutex<Queue>,
    /// Built lazily on the worker thread (`Worker::ensure_runtime`), never on the frame thread:
    /// constructing reqwest's TLS/proxy stack can take hundreds of milliseconds on macOS.
    http: OnceLock<Result<reqwest::Client, String>>,
    flush_lock: tokio::sync::Mutex<()>,
    inbox: Arc<Mutex<Vec<Event>>>,
    waker: Arc<Mutex<Option<Waker>>>,
}

impl Shared {
    pub(crate) fn new(
        app: crate::wire::AppInfo,
        options: Options,
        base_url: Arc<Mutex<String>>,
        enabled: bool,
        inbox: Arc<Mutex<Vec<Event>>>,
        waker: Arc<Mutex<Option<Waker>>>,
    ) -> Arc<Shared> {
        let now = Instant::now();
        Arc::new(Shared {
            app,
            options,
            base_url,
            session: uuid::Uuid::new_v4().to_string(),
            started: now,
            install: Mutex::new(None),
            enabled: Arc::new(AtomicBool::new(enabled)),
            queue: Mutex::new(Queue {
                events: Vec::new(),
                usage: BTreeMap::new(),
                last_flush: now,
                last_usage: now,
            }),
            http: OnceLock::new(),
            flush_lock: tokio::sync::Mutex::new(()),
            inbox,
            waker,
        })
    }

    fn ingest_origin(&self) -> String {
        self.base_url
            .lock()
            .map(|url| url.clone())
            .unwrap_or_else(|_| crate::DEFAULT_BASE_URL.to_owned())
    }

    pub(crate) fn now_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    pub(crate) fn emit(&self, event: Event) {
        deliver(&self.inbox, &self.waker, event);
    }

    /// Queues one record, deduplicating errors that repeat within this session and dropping the
    /// oldest event once the session's cap is reached.
    pub(crate) fn push(&self, record: Record) {
        let Ok(mut queue) = self.queue.lock() else {
            return;
        };
        if let Record::Error { src, code, .. } = &record
            && let Some(existing) = queue
                .events
                .iter_mut()
                .rev()
                .find_map(|queued| match queued {
                    Record::Error {
                        src: s, code: c, n, ..
                    } if s == src && c == code => Some(n),
                    _ => None,
                })
        {
            *existing += 1;
            return;
        }
        if queue.events.len() >= self.options.max_events {
            queue.events.remove(0);
        }
        queue.events.push(record);
    }

    pub(crate) fn add_usage(&self, key: &'static str) {
        if !usage::is_known(key) {
            return;
        }
        let Ok(mut queue) = self.queue.lock() else {
            return;
        };
        if !queue.usage.contains_key(key) && queue.usage.len() >= self.options.max_usage_keys {
            return;
        }
        *queue.usage.entry(key).or_insert(0) += 1;
    }

    /// Moves the accumulator into a `usage` event, then resets it.
    fn fold_usage(&self) {
        let Ok(mut queue) = self.queue.lock() else {
            return;
        };
        queue.last_usage = Instant::now();
        if queue.usage.is_empty() {
            return;
        }
        let counts = std::mem::take(&mut queue.usage);
        let at = self.now_ms();
        if queue.events.len() >= self.options.max_events {
            queue.events.remove(0);
        }
        queue.events.push(Record::Usage { at, counts });
    }

    fn should_flush(&self) -> bool {
        let Ok(queue) = self.queue.lock() else {
            return false;
        };
        queue.events.len() >= self.options.flush_events
            || queue.last_flush.elapsed() >= self.options.flush_interval
    }

    fn should_flush_usage(&self) -> bool {
        let Ok(queue) = self.queue.lock() else {
            return false;
        };
        !queue.usage.is_empty() && queue.last_usage.elapsed() >= self.options.usage_interval
    }
}

/// Splits the queued events into ordered request chunks, each within the event and row caps.
/// Returns `(chunks, oversized)`; an event that alone exceeds a cap is not put in any chunk so the
/// caller can drop and count it.
fn chunk_events(
    events: Vec<Record>,
    limits: &crate::limits::Limits,
) -> (Vec<Vec<Record>>, Vec<Record>) {
    let mut chunks: Vec<Vec<Record>> = Vec::new();
    let mut chunk: Vec<Record> = Vec::new();
    let mut chunk_rows = 0usize;
    let mut oversized: Vec<Record> = Vec::new();
    for record in events {
        let rows = crate::limits::event_rows(&record);
        if rows > limits.max_rows_per_request || limits.max_events_per_request == 0 {
            oversized.push(record);
            continue;
        }
        let next_events = chunk.len() + 1;
        let next_rows = chunk_rows + rows;
        if !chunk.is_empty()
            && (next_events > limits.max_events_per_request
                || next_rows > limits.max_rows_per_request)
        {
            chunks.push(std::mem::take(&mut chunk));
            chunk_rows = 0;
        }
        chunk.push(record);
        chunk_rows += rows;
    }
    if !chunk.is_empty() {
        chunks.push(chunk);
    }
    (chunks, oversized)
}

/// Flushes the queue as one or more bounded requests. `wait` is the synchronous (panic / shutdown)
/// path: it waits for an in-flight flush, while the periodic path skips this tick instead of
/// stacking flushes.
async fn flush(shared: Arc<Shared>, wait: bool) {
    let _guard = if wait {
        match shared.flush_lock.try_lock() {
            Ok(guard) => guard,
            Err(_) => {
                match tokio::time::timeout(Duration::from_millis(1500), shared.flush_lock.lock())
                    .await
                {
                    Ok(guard) => guard,
                    Err(_) => return,
                }
            }
        }
    } else {
        match shared.flush_lock.try_lock() {
            Ok(guard) => guard,
            Err(_) => return,
        }
    };

    let events = {
        let Ok(mut queue) = shared.queue.lock() else {
            return;
        };
        queue.last_flush = Instant::now();
        std::mem::take(&mut queue.events)
    };
    if events.is_empty() {
        return;
    }
    let limits = crate::limits::limits();
    let (chunks, oversized) = chunk_events(events, limits);
    for record in oversized {
        let rows = crate::limits::event_rows(&record);
        failed(
            &shared,
            std::slice::from_ref(&record),
            format!(
                "telemetry event of {rows} row(s) exceeds the per-request cap of {}",
                limits.max_rows_per_request
            ),
        );
    }
    if chunks.is_empty() {
        return;
    }
    let install = shared.install.lock().ok().and_then(|slot| slot.clone());
    let base = shared.ingest_origin();
    let url = format!("{}/api/telemetry", base.trim_end_matches('/'));
    let client = match shared.http.get() {
        Some(Ok(client)) => client,
        Some(Err(error)) => {
            let dropped: Vec<Record> = chunks.into_iter().flatten().collect();
            failed(
                &shared,
                &dropped,
                format!("telemetry HTTP client unavailable: {error}"),
            );
            return;
        }
        None => {
            let dropped: Vec<Record> = chunks.into_iter().flatten().collect();
            failed(
                &shared,
                &dropped,
                "telemetry HTTP client is not initialized".to_owned(),
            );
            return;
        }
    };
    for chunk in chunks {
        let count = chunk.len();
        let envelope = Envelope {
            schema: SCHEMA,
            install: install.as_deref(),
            session: &shared.session,
            app: AppBlock {
                version: &shared.app.version,
                os: &shared.app.os,
                arch: &shared.app.arch,
            },
            events: chunk.iter().map(Payload::from).collect(),
        };
        let body = match serde_json::to_vec(&envelope) {
            Ok(body) => body,
            Err(error) => {
                failed(
                    &shared,
                    &chunk,
                    format!("could not encode a telemetry batch: {error}"),
                );
                continue;
            }
        };
        let response = tokio::time::timeout(
            shared.options.request_timeout,
            client
                .post(&url)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body)
                .send(),
        )
        .await;
        match response {
            Ok(Ok(response)) if response.status().is_success() => {
                shared.emit(Event::Flushed { events: count });
            }
            Ok(Ok(response)) => failed(
                &shared,
                &chunk,
                format!("ingest answered HTTP {}", response.status().as_u16()),
            ),
            Ok(Err(error)) => failed(&shared, &chunk, error.to_string()),
            Err(_) => failed(&shared, &chunk, "request timed out".to_owned()),
        }
    }
}

/// Drops a failed chunk and counts one `telemetry/flush_failed`. The chunk is *not* requeued: a
/// telemetry endpoint that is down must not turn into a retry storm. A chunk that was nothing but
/// a `flush_failed` error is not re-counted, so a permanently broken endpoint cannot feed itself.
fn failed(shared: &Shared, dropped: &[Record], reason: String) {
    let only_flush_failure = dropped.iter().all(|record| {
        matches!(
            record,
            Record::Error {
                src: ErrorSrc::Telemetry,
                code: ErrorCode::FlushFailed,
                ..
            }
        )
    });
    if !only_flush_failure {
        shared.push(Record::Error {
            at: shared.now_ms(),
            src: ErrorSrc::Telemetry,
            code: ErrorCode::FlushFailed,
            n: 1,
            detail: crate::scrub::scrub(&reason),
        });
    }
    shared.emit(Event::FlushFailed(reason));
}

async fn flush_usage(shared: Arc<Shared>) {
    shared.fold_usage();
    flush(shared, false).await;
}

/// The worker: one serve thread, one runtime built lazily on it, one ticker task.
pub(crate) struct Worker {
    shared: Arc<Shared>,
    runtime: Option<Runtime>,
}

impl Worker {
    pub(crate) fn new(shared: Arc<Shared>) -> Worker {
        Worker {
            shared,
            runtime: None,
        }
    }

    pub(crate) fn handle(&mut self, command: Command) {
        match command {
            Command::SetEnabled(on) => {
                self.shared.enabled.store(on, Ordering::Relaxed);
                if !on {
                    // Turning diagnostics off must also forget what was already collected: the
                    // queue holds no identifiers, but the user asked for none of it to be sent.
                    if let Ok(mut queue) = self.shared.queue.lock() {
                        queue.events.clear();
                        queue.usage.clear();
                    }
                } else {
                    // Enabling builds the runtime/client on this worker thread and resets the
                    // interval clocks after that slow setup, so the first event is not treated as
                    // overdue.
                    self.ensure_runtime();
                    if let Ok(mut queue) = self.shared.queue.lock() {
                        let now = Instant::now();
                        queue.last_flush = now;
                        queue.last_usage = now;
                    }
                }
            }
            other => {
                if !self.shared.enabled.load(Ordering::Relaxed) {
                    // A panic / quit / explicit flush that arrives while diagnostics are off is
                    // still *acknowledged*: the panic hook (or a quit path) must never wait on a
                    // worker that is going to drop the command.
                    if let Command::Panic { ack, .. }
                    | Command::Flush { ack }
                    | Command::Shutdown { ack } = other
                        && let Some(ack) = ack
                    {
                        let _ = ack.send(());
                    }
                    return;
                }
                self.ensure_runtime();
                match other {
                    // Handled above, before this arm; kept exhaustive explicitly.
                    Command::SetEnabled(_) => {}
                    // `at` is always 0: the session event is the process start, by definition.
                    Command::Session => self.shared.push(Record::Session { at: 0 }),
                    Command::Install(id) => {
                        if let Ok(mut slot) = self.shared.install.lock() {
                            *slot = id;
                        }
                    }
                    Command::Usage(key) => self.shared.add_usage(key),
                    Command::Error { src, code, detail } => {
                        if !code.allows(src) {
                            return;
                        }
                        // `meshly-core` writes names into its error prose ("expose \"photos\": …"),
                        // and a service name is a red line. For the two engine sources the *code* is
                        // the whole signal: no free text travels, scrubbed or not.
                        let detail = match src {
                            ErrorSrc::EngineControl | ErrorSrc::EngineConsumer => String::new(),
                            _ => crate::scrub::scrub(&detail),
                        };
                        self.shared.push(Record::Error {
                            at: self.shared.now_ms(),
                            src,
                            code,
                            n: 1,
                            detail,
                        });
                        if self.shared.should_flush() {
                            self.spawn_flush();
                        }
                    }
                    Command::Timing { name, ms, ok, via } => {
                        let via = via.filter(|_| name.allows_via());
                        self.shared.push(Record::Timing {
                            at: self.shared.now_ms(),
                            name,
                            ms,
                            ok,
                            via,
                        });
                        if self.shared.should_flush() {
                            self.spawn_flush();
                        }
                    }
                    Command::Panic {
                        location,
                        msg,
                        thread,
                        ack,
                    } => {
                        // `location` is produced by this crate as `basename:line` — not free text,
                        // so it is not passed through the scrubber (which would read it as
                        // `host:port`).
                        self.shared.push(Record::Panic {
                            at: self.shared.now_ms(),
                            location,
                            msg: crate::scrub::scrub(&msg),
                            thread,
                        });
                        self.block_flush(true, true, ack);
                    }
                    Command::Flush { ack } => self.block_flush(true, true, ack),
                    Command::Shutdown { ack } => {
                        // On quit the accumulator is flushed even though the 5-minute timer has
                        // not fired.
                        self.block_flush(true, true, ack);
                    }
                }
            }
        }
    }

    /// Queues a routine batch flush onto the runtime without blocking this command loop. The
    /// `flush_lock` means a second threshold/ticker tick skips instead of stacking requests, and a
    /// panic or explicit flush can still run its synchronous path while a routine one is in flight.
    fn spawn_flush(&mut self) {
        let Some(runtime) = self.runtime.as_ref() else {
            return;
        };
        let shared = Arc::clone(&self.shared);
        runtime.spawn(async move {
            flush(shared, false).await;
        });
    }

    fn block_flush(
        &mut self,
        fold_usage: bool,
        wait: bool,
        ack: Option<std::sync::mpsc::SyncSender<()>>,
    ) {
        let Some(runtime) = self.runtime.as_ref() else {
            if let Some(ack) = ack {
                let _ = ack.send(());
            }
            return;
        };
        let shared = Arc::clone(&self.shared);
        runtime.block_on(async move {
            if fold_usage {
                shared.fold_usage();
            }
            flush(shared, wait).await;
        });
        if let Some(ack) = ack {
            let _ = ack.send(());
        }
    }

    fn ensure_runtime(&mut self) {
        if self.runtime.is_some() {
            return;
        }
        let Ok(runtime) = Runtime::new() else {
            return;
        };
        // The HTTP client is built here, on the telemetry worker thread. Doing it in `Shared::new`
        // ran synchronously inside `Telemetry::attach` on the UI frame thread and also started the
        // interval clock before TLS/proxy setup finished, so the first event was already overdue
        // and triggered a synchronous block_flush (splitting batches and starving the inbox).
        if self.shared.http.get().is_none() {
            let built = reqwest::Client::builder()
                .timeout(self.shared.options.request_timeout)
                .user_agent(USER_AGENT)
                // No `cookie_store`, no `cookies` feature: this client cannot carry the account
                // session even if one exists in the process.
                .build()
                .map_err(|error| error.to_string());
            let _ = self.shared.http.set(built);
        }
        if let Ok(mut queue) = self.shared.queue.lock() {
            let now = Instant::now();
            queue.last_flush = now;
            queue.last_usage = now;
        }
        let shared = Arc::clone(&self.shared);
        runtime.spawn(async move {
            let tick = shared
                .options
                .flush_interval
                .min(Duration::from_secs(1))
                .max(Duration::from_millis(25));
            loop {
                tokio::time::sleep(tick).await;
                if !shared.enabled.load(Ordering::Relaxed) {
                    continue;
                }
                if shared.should_flush_usage() {
                    flush_usage(Arc::clone(&shared)).await;
                } else if shared.should_flush() {
                    flush(Arc::clone(&shared), false).await;
                }
            }
        });
        self.runtime = Some(runtime);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::AppInfo;

    fn disabled_worker() -> Worker {
        let options = Options {
            enabled: false,
            ..Options::default()
        };
        let shared = Shared::new(
            AppInfo {
                version: "0.1.0".to_owned(),
                os: "macos".to_owned(),
                arch: "aarch64".to_owned(),
            },
            options.clone(),
            Arc::new(Mutex::new(options.base_url)),
            false,
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(Mutex::new(None)),
        );
        Worker::new(shared)
    }

    /// A panic that reaches a disabled worker must be acknowledged, not swallowed: the panic hook
    /// is waiting on that ack, and a crash in an opted-out install must not be delayed.
    #[test]
    fn a_panic_while_disabled_is_acknowledged_at_once() {
        let mut worker = disabled_worker();
        let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
        let started = Instant::now();
        worker.handle(Command::Panic {
            location: "lib.rs:1".to_owned(),
            msg: "boom".to_owned(),
            thread: "worker",
            ack: Some(ack_tx),
        });
        ack_rx
            .recv_timeout(Duration::from_millis(500))
            .expect("the ack arrives");
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "no two-second wait while disabled"
        );
        let queue = worker.shared.queue.lock().expect("queue");
        assert!(queue.events.is_empty(), "a disabled worker records nothing");
    }

    #[test]
    fn a_flush_or_shutdown_while_disabled_is_acknowledged_at_once() {
        for command in [
            Command::Flush { ack: None },
            Command::Shutdown { ack: None },
        ] {
            let mut worker = disabled_worker();
            let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
            let command = match command {
                Command::Flush { .. } => Command::Flush { ack: Some(ack_tx) },
                _ => Command::Shutdown { ack: Some(ack_tx) },
            };
            worker.handle(command);
            ack_rx
                .recv_timeout(Duration::from_millis(500))
                .expect("the ack arrives");
        }
    }

    use crate::kinds::Timing;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::AtomicU16;

    struct FakeIngest {
        base_url: String,
        requests: Arc<Mutex<Vec<serde_json::Value>>>,
        status: Arc<AtomicU16>,
        stop: Arc<AtomicBool>,
    }

    impl FakeIngest {
        fn start() -> FakeIngest {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            listener.set_nonblocking(true).expect("nonblocking");
            let addr = listener.local_addr().expect("addr");
            let requests = Arc::new(Mutex::new(Vec::new()));
            let status = Arc::new(AtomicU16::new(204));
            let stop = Arc::new(AtomicBool::new(false));
            let thread_requests = Arc::clone(&requests);
            let thread_status = Arc::clone(&status);
            let thread_stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !thread_stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let requests = Arc::clone(&thread_requests);
                            let status = thread_status.load(Ordering::Relaxed);
                            std::thread::spawn(move || {
                                let mut buffer = Vec::new();
                                let mut chunk = [0u8; 4096];
                                let mut head_end = None;
                                let mut content_len = 0usize;
                                loop {
                                    let read = match stream.read(&mut chunk) {
                                        Ok(0) | Err(_) => break,
                                        Ok(read) => read,
                                    };
                                    buffer.extend_from_slice(&chunk[..read]);
                                    if head_end.is_none()
                                        && let Some(pos) = buffer
                                            .windows(4)
                                            .position(|window| window == b"\r\n\r\n")
                                    {
                                        head_end = Some(pos + 4);
                                        let head = String::from_utf8_lossy(&buffer[..pos]);
                                        for line in head.lines() {
                                            if let Some((name, value)) = line.split_once(':')
                                                && name.eq_ignore_ascii_case("content-length")
                                            {
                                                content_len = value.trim().parse().unwrap_or(0);
                                            }
                                        }
                                    }
                                    if let Some(end) = head_end
                                        && buffer.len() >= end + content_len
                                    {
                                        break;
                                    }
                                }
                                if let Some(end) = head_end
                                    && buffer.len() >= end + content_len
                                    && let Ok(body) = serde_json::from_slice::<serde_json::Value>(
                                        &buffer[end..end + content_len],
                                    )
                                {
                                    requests.lock().unwrap().push(body);
                                }
                                let reason = if status == 204 {
                                    "No Content"
                                } else {
                                    "Server Error"
                                };
                                let response = format!(
                                    "HTTP/1.1 {status} {reason}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                                );
                                let _ = stream.write_all(response.as_bytes());
                            });
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });
            FakeIngest {
                base_url: format!("http://{addr}"),
                requests,
                status,
                stop,
            }
        }

        fn set_status(&self, status: u16) {
            self.status.store(status, Ordering::Relaxed);
        }

        fn bodies(&self) -> Vec<serde_json::Value> {
            self.requests.lock().unwrap().clone()
        }
    }

    impl Drop for FakeIngest {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
        }
    }

    fn shared_for(server: &FakeIngest, options: Options) -> Arc<Shared> {
        let shared = Shared::new(
            crate::wire::AppInfo {
                version: "0.1.0".to_owned(),
                os: "macos".to_owned(),
                arch: "aarch64".to_owned(),
            },
            options,
            Arc::new(Mutex::new(server.base_url.clone())),
            true,
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(Mutex::new(None)),
        );
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .expect("client");
        let _ = shared.http.set(Ok(client));
        shared
    }

    fn full_queue(limits: &crate::limits::Limits) -> Vec<Record> {
        let max_events = limits.max_events_per_request;
        let max_rows = limits.max_rows_per_request;
        let keys = limits.max_usage_keys_per_event;
        let spread = keys.saturating_sub(1);
        let extra_needed = if max_rows > max_events && spread > 0 {
            (max_rows - max_events).div_ceil(spread)
        } else {
            0
        };
        let usage_events = extra_needed.max(2).min(max_events);
        let usage_template: BTreeMap<&'static str, u64> = (0..keys)
            .map(|key| {
                let key: &'static str = Box::leak(format!("test.usage.key.{key}").into_boxed_str());
                (key, 1)
            })
            .collect();
        let mut usage_at = vec![false; max_events];
        for usage in 0..usage_events {
            usage_at[(usage * max_events) / usage_events] = true;
        }
        let mut events = Vec::with_capacity(max_events);
        for (index, is_usage) in usage_at.into_iter().enumerate() {
            let at = index as u64;
            if is_usage {
                events.push(Record::Usage {
                    at,
                    counts: usage_template.clone(),
                });
            } else if index == 1 {
                events.push(Record::Session { at });
            } else {
                events.push(Record::Timing {
                    at,
                    name: Timing::StoreLoad,
                    ms: at,
                    ok: true,
                    via: None,
                });
            }
        }
        events
    }

    fn json_rows(body: &serde_json::Value) -> usize {
        body["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|event| {
                if event["t"] == "usage" {
                    event["n"].as_object().unwrap().len()
                } else {
                    1
                }
            })
            .sum()
    }

    #[test]
    fn a_full_queue_with_usage_events_becomes_several_bounded_requests_in_order() {
        let server = FakeIngest::start();
        let shared = shared_for(&server, Options::default());
        let limits = crate::limits::limits();
        let events = full_queue(limits);
        {
            let mut queue = shared.queue.lock().unwrap();
            queue.events = events.clone();
        }
        let runtime = Runtime::new().expect("runtime");
        runtime.block_on(flush(Arc::clone(&shared), true));

        let bodies = server.bodies();
        assert!(bodies.len() > 1, "the queue did not fit one request");
        let mut sent = Vec::new();
        for body in &bodies {
            let batch = body["events"].as_array().unwrap();
            assert!(
                batch.len() <= limits.max_events_per_request,
                "a request exceeded the event cap: {}",
                batch.len()
            );
            assert!(
                json_rows(body) <= limits.max_rows_per_request,
                "a request exceeded the row cap: {}",
                json_rows(body)
            );
            sent.extend(batch.iter().cloned());
        }
        let expected: Vec<serde_json::Value> = events
            .iter()
            .map(|record| serde_json::to_value(Payload::from(record)).unwrap())
            .collect();
        assert_eq!(sent, expected, "events were dropped or reordered");
    }

    #[test]
    fn an_event_that_alone_exceeds_the_row_cap_is_dropped_and_counted() {
        let server = FakeIngest::start();
        let shared = shared_for(&server, Options::default());
        let limits = crate::limits::limits();
        let counts: BTreeMap<&'static str, u64> = (0..=limits.max_rows_per_request)
            .map(|key| {
                let key: &'static str =
                    Box::leak(format!("test.oversized.key.{key}").into_boxed_str());
                (key, 1)
            })
            .collect();
        let oversized = Record::Usage { at: 0, counts };
        let normal = Record::Timing {
            at: 1,
            name: Timing::StoreLoad,
            ms: 1,
            ok: true,
            via: None,
        };
        {
            let mut queue = shared.queue.lock().unwrap();
            queue.events = vec![oversized, normal];
        }
        let runtime = Runtime::new().expect("runtime");
        runtime.block_on(flush(Arc::clone(&shared), true));

        let bodies = server.bodies();
        assert_eq!(bodies.len(), 1, "only the fitting event is sent");
        let sent = bodies[0]["events"].as_array().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0]["t"], "timing");
        let queue = shared.queue.lock().unwrap();
        assert!(
            queue.events.iter().any(|record| matches!(
                record,
                Record::Error {
                    src: ErrorSrc::Telemetry,
                    code: ErrorCode::FlushFailed,
                    ..
                }
            )),
            "the dropped event was not counted"
        );
    }

    #[test]
    fn a_failed_chunk_does_not_abort_the_remaining_chunks() {
        let server = FakeIngest::start();
        server.set_status(500);
        let shared = shared_for(&server, Options::default());
        let limits = crate::limits::limits();
        let events = full_queue(limits);
        {
            let mut queue = shared.queue.lock().unwrap();
            queue.events = events;
        }
        let runtime = Runtime::new().expect("runtime");
        runtime.block_on(flush(Arc::clone(&shared), true));

        let bodies = server.bodies();
        assert!(bodies.len() > 1, "the flush stopped at the first failure");
        let queue = shared.queue.lock().unwrap();
        let failures = queue.events.iter().find_map(|record| match record {
            Record::Error {
                src: ErrorSrc::Telemetry,
                code: ErrorCode::FlushFailed,
                n,
                ..
            } => Some(*n),
            _ => None,
        });
        assert_eq!(
            failures,
            Some(bodies.len() as u64),
            "each failure is counted"
        );
    }
}
