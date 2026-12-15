//! The telemetry worker: one `rune::task::serve` thread with its own tokio runtime, a queue, and
//! the only HTTP client that is allowed to carry diagnostics (it has no cookie jar at all).
//!
//! Batching rules:
//!
//! * flush when 20 events are queued or every 30 s, whichever comes first;
//! * one request in flight — a periodic flush that finds the lock taken simply leaves the queue
//!   for the next one, while a panic's synchronous flush waits for it;
//! * 5 s timeout; a failed batch is dropped (no disk spool, no retry storm) and counted once as a
//!   `telemetry/flush_failed` error;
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

/// Queues one batch. `wait` is the synchronous (panic / shutdown) path: it waits for an in-flight
/// request, while the periodic path skips this tick instead of stacking requests.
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
    let count = events.len();
    let install = shared.install.lock().ok().and_then(|slot| slot.clone());
    let envelope = Envelope {
        schema: SCHEMA,
        install: install.as_deref(),
        session: &shared.session,
        app: AppBlock {
            version: &shared.app.version,
            os: &shared.app.os,
            arch: &shared.app.arch,
        },
        events: events.iter().map(Payload::from).collect(),
    };
    let body = match serde_json::to_vec(&envelope) {
        Ok(body) => body,
        Err(error) => {
            shared.emit(Event::FlushFailed(format!(
                "could not encode a telemetry batch: {error}"
            )));
            return;
        }
    };
    let base = shared.ingest_origin();
    let url = format!("{}/api/telemetry", base.trim_end_matches('/'));
    let client = match shared.http.get() {
        Some(Ok(client)) => client,
        Some(Err(error)) => {
            failed(
                &shared,
                &events,
                format!("telemetry HTTP client unavailable: {error}"),
            );
            return;
        }
        None => {
            failed(
                &shared,
                &events,
                "telemetry HTTP client is not initialized".to_owned(),
            );
            return;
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
            &events,
            format!("ingest answered HTTP {}", response.status().as_u16()),
        ),
        Ok(Err(error)) => failed(&shared, &events, error.to_string()),
        Err(_) => failed(&shared, &events, "request timed out".to_owned()),
    }
}

/// Drops a failed batch and counts one `telemetry/flush_failed`. The batch is *not* requeued: a
/// telemetry endpoint that is down must not turn into a retry storm. A batch that was nothing but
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
}
