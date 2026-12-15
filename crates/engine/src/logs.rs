//! The process-wide log output side: one `tracing` subscriber, one stderr stream, one rolling UTC
//! file writer and one streaming viewer actor.
//!
//! The Tauri client ran the core as a sidecar and read its stdout and stderr. In process there is
//! no sidecar — but `meshly-core`'s libraries log through `tracing` throughout, and its binaries
//! are the only place that ever installed a subscriber. So the app installs one subscriber for the
//! whole process at startup, and every line — meshly-core's, the engine's own lifecycle lines and
//! the app's page logs — is formatted once and sent to two places:
//!
//! * diagnostics on `stderr` (never `stdout`: `--list-scenes`, `--stories` and `--script` own it),
//!   printed on the calling thread so a panic/crash still shows the last line;
//! * a rolling daily UTC file `<config_dir>/meshly-desktop/logs/meshly-YYYY-MM-DD.log`, kept for
//!   seven days, written by the one writer thread `meshly-log-file`.
//!
//! # Output and display are separate
//!
//! The output side is always active, whether or not the UI is showing logs. It keeps no permanent
//! in-memory inbox: when no viewer is open, a record only goes to stderr and (when enabled) the
//! rolling file. A viewer is opened lazily by the log dialog: the writer actor flushes all queued
//! records first, reads the newest valid lines back from disk (newest file first, walking back
//! across days, respecting a session clear watermark), sends one [`ViewerSnapshot`], and then
//! streams subsequent records over a bounded channel so there is no gap and no duplicate.
//!
//! # Span context is part of the message
//!
//! `tracing-subscriber` 0.3.23's `Format<Full>` writes the entered span scope in front of every
//! event (`span_name: message`), and the format has no knob to omit it. No code in the desktop or
//! meshly-core enters a span today; if one is ever added, every record emitted inside it carries
//! that prefix in stderr, the file, the dialog and the clipboard alike. The test
//! `an_event_inside_a_span_keeps_the_span_prefix` pins this so a subscriber bump that changes the
//! formatter's behaviour is noticed.
//!
//! # Tests and tooling
//!
//! Headless/tooling runs disable the file sink and default stderr to `WARN+` (an explicit
//! `RUST_LOG` always wins). Test builds never write to the developer's config directory; tests
//! that exercise disk persistence construct an isolated [`LogActor`] over a temporary directory.
//! If another subscriber already owns `tracing`, [`capture_error`] reports why instead of
//! panicking, while the engine's direct lines and the file writer still work.

use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender, TryRecvError};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rune::Waker;

use crate::LogLevel;

/// Where a record came from: the app's own code, the engine wrapper, or meshly-core and its
/// dependencies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogSource {
    App,
    Engine,
    Core,
}

/// One captured line. `seq` is the stable row key the dialog's virtual list uses, `at` is when the
/// event was written, and `message` is the event text without level, target or time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogRecord {
    pub seq: u64,
    pub at: SystemTime,
    pub source: LogSource,
    pub level: LogLevel,
    pub target: String,
    pub message: String,
}

/// What an open viewer receives after the writer has flushed everything queued before it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ViewerSnapshot {
    /// The newest `limit` valid records on disk, oldest first.
    pub records: Vec<LogRecord>,
    /// Why history could not be read at all (file sink disabled or directory unreadable), when
    /// that is the case. A persistent write-path failure is also surfaced here, alongside the
    /// readable records: the two paths are independent.
    pub file_error: Option<String>,
    /// Individual day files that could not be read, formatted as `path: error`. Records from the
    /// other days are still present; this is a partial notice, not an unavailable history.
    pub skipped_files: Vec<String>,
}

/// The receiver half of an open viewer: one backfill snapshot plus a live bounded stream.
pub struct Viewer {
    pub snapshot: Receiver<ViewerSnapshot>,
    pub live: Receiver<LogRecord>,
}

impl Viewer {
    /// Takes the backfill snapshot, if the writer has finished it.
    pub fn try_snapshot(&self) -> Option<ViewerSnapshot> {
        self.snapshot.try_recv().ok()
    }

    /// Takes every live record queued since the last poll.
    pub fn try_records(&self) -> Vec<LogRecord> {
        let mut out = Vec::new();
        while let Ok(record) = self.live.try_recv() {
            out.push(record);
        }
        out
    }
}

/// The one install attempt. `None` until the first [`install`] / [`install_without_file`]; `Err`
/// holds the reason capture is unavailable.
static INSTALLED: OnceLock<Result<(), String>> = OnceLock::new();

/// Monotonic row key for live records. Never reused, so an append never rekeys an existing
/// virtual row.
static NEXT_SEQ: AtomicU64 = AtomicU64::new(1);

/// History snapshots get their own disjoint key space, starting high enough that no live key can
/// ever collide with one while each space stays monotonic.
static NEXT_HISTORY_SEQ: AtomicU64 = AtomicU64::new(1 << 62);

/// How many commands may queue for the writer before later best-effort records are dropped.
const FILE_CHANNEL_CAPACITY: usize = 4096;

/// How many live records may queue for one open viewer before later live lines are dropped.
const VIEWER_CHANNEL_CAPACITY: usize = 4096;

/// How long a control command may wait for a slot in the writer queue before degrading.
const CONTROL_SEND_TIMEOUT: Duration = Duration::from_millis(250);

/// How long shutdown may wait to queue its command and for the writer's ack, in total.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// How many records a failed write path skips before retrying the open.
const WRITE_RETRY_RECORDS: u32 = 8;

/// Consecutive write-path failures before a failure is surfaced to the UI and log stream.
const WRITE_ERROR_THRESHOLD: u32 = 3;

/// How much of a log file is read per backwards tail-reading step.
const TAIL_READ_CHUNK: u64 = 64 * 1024;

/// One writer actor command. `Record` is sent with `try_send`; control commands wait at most
/// `CONTROL_SEND_TIMEOUT` so a stalled disk cannot block the UI thread, while ordinary sends
/// still preserve FIFO ordering against already-queued records.
enum LogCommand {
    Record {
        record: LogRecord,
        /// The unified line already formatted at emit time, reused by the file writer.
        formatted: Option<String>,
    },
    SetFileDir(PathBuf),
    OpenViewer {
        waker: Waker,
        limit: usize,
        reply_tx: Sender<ViewerSnapshot>,
        live_tx: SyncSender<LogRecord>,
    },
    CloseViewer,
    ClearViewer,
    ProcessPending,
    Flush(Sender<()>),
    #[cfg(test)]
    Barrier(Sender<()>),
    Shutdown(Sender<()>),
}

/// Control fallbacks shared by the sender side and the actor loop. They only receive work when
/// the bounded command channel was too full to accept a `send_timeout` in time.
#[derive(Default)]
struct PendingControls {
    close: AtomicBool,
    clear: AtomicBool,
    dir: Mutex<Option<PathBuf>>,
}

/// The global writer actor, lazily started on the first record or install.
struct Global {
    tx: SyncSender<LogCommand>,
    join: Mutex<Option<JoinHandle<()>>>,
    pending: Arc<PendingControls>,
}

static GLOBAL: OnceLock<Global> = OnceLock::new();

/// Console threshold for engine-direct lines (which bypass the tracing filter). 0 = off,
/// 1 = ERROR, 2 = WARN, 3 = INFO, 4 = DEBUG/TRACE.
static CONSOLE_MAX: AtomicU8 = AtomicU8::new(3);

/// The default filter for a normal app run: the core's own targets and the desktop's at `INFO+`,
/// third-party crates only when they complain. `RUST_LOG` overrides it.
const DEFAULT_FILTER: &str = "meshly_app=info,meshly_net=info,meshly_store=info,meshly_telemetry=info,meshly_updater=info,meshly_engine=info,meshly_core_client=info,meshly_core_common=info,meshly_core_server=info,iroh=warn";

/// Headless/tooling default: only warnings and errors reach stderr unless `RUST_LOG` is set.
const HEADLESS_FILTER: &str = "warn";

/// The reason a snapshot reports when the file sink is intentionally disabled.
const FILE_DISABLED: &str = "file logging is disabled in this run";

/// Installs the one global subscriber and (in a normal app run) the rolling file sink.
///
/// Idempotent: every call after the first returns the first attempt's outcome. `main` calls this
/// early, before `app().run()`, and `State::setup` calls it again safely.
pub fn install() -> Result<(), String> {
    let normal = !rune::is_headless() && !cfg!(test);
    let dir = if normal { default_log_dir() } else { None };
    install_with(dir, default_filter_for_mode())
}

/// Installs the bus without a file sink. Kept for tests and tooling; idempotent with [`install`].
pub fn install_without_file() -> Result<(), String> {
    install_with(None, default_filter_for_mode())
}

fn default_filter_for_mode() -> &'static str {
    if !cfg!(test) && rune::is_headless() {
        HEADLESS_FILTER
    } else {
        DEFAULT_FILTER
    }
}

fn install_with(file_dir: Option<PathBuf>, default_filter: &'static str) -> Result<(), String> {
    INSTALLED
        .get_or_init(|| install_inner(file_dir, default_filter))
        .clone()
}

/// Why capture is unavailable, when another `tracing` subscriber owns the process.
pub fn capture_error() -> Option<String> {
    match INSTALLED.get() {
        Some(Err(reason)) => Some(reason.clone()),
        _ => None,
    }
}

fn install_inner(file_dir: Option<PathBuf>, default_filter: &'static str) -> Result<(), String> {
    if let Some(dir) = file_dir.clone() {
        configure_global_dir(dir);
    }

    let filter_text = std::env::var("RUST_LOG")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| default_filter.to_owned());
    CONSOLE_MAX.store(
        filter_level_rank(&filter_text, "meshly_engine").unwrap_or(3),
        Ordering::Relaxed,
    );

    let filter = tracing_subscriber::EnvFilter::try_new(&filter_text)
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default_filter));
    let subscriber = fmt_subscriber(filter, Writers);
    tracing::subscriber::set_global_default(subscriber)
        .map_err(|error| format!("another tracing subscriber is installed ({error})"))
}

/// Builds the one formatter configuration shared by the installed subscriber and the span-context
/// pin test. Time, level, target, file and thread columns are off because [`Line`] adds them once
/// in the unified format; `Format<Full>` still writes entered span names ahead of the fields.
fn fmt_subscriber<W>(
    filter: tracing_subscriber::EnvFilter,
    writer: W,
) -> impl tracing::Subscriber + Send + Sync + 'static
where
    W: for<'a> tracing_subscriber::fmt::MakeWriter<'a> + Send + Sync + 'static,
{
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(false)
        .with_writer(writer)
        .with_level(false)
        .with_target(false)
        .without_time()
        .with_thread_names(false)
        .with_thread_ids(false)
        .with_file(false)
        .with_line_number(false)
        .finish()
}

/// `tracing` asks for a writer per event, with the event's metadata, and drops it when the event is
/// written — so the write itself is buffered and the drop is the flush, newline included.
struct Writers;

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Writers {
    type Writer = Line;

    fn make_writer(&'a self) -> Self::Writer {
        Line {
            level: LogLevel::Info,
            target: String::new(),
            at: SystemTime::now(),
            bytes: Vec::new(),
        }
    }

    fn make_writer_for(&'a self, meta: &tracing::Metadata<'_>) -> Self::Writer {
        Line {
            level: level_of(*meta.level()),
            target: meta.target().to_owned(),
            at: SystemTime::now(),
            bytes: Vec::new(),
        }
    }
}

/// One formatted event in progress. `fmt` writes UTF-8 in arbitrary pieces, so the buffer is raw
/// bytes; `String::from_utf8_lossy` runs exactly once in [`Line::finished`] (called by `Drop`),
/// which keeps a multi-byte character split across `write()` calls intact.
struct Line {
    level: LogLevel,
    target: String,
    at: SystemTime,
    bytes: Vec<u8>,
}

impl Line {
    fn finished(&self) -> Option<LogRecord> {
        let text = String::from_utf8_lossy(&self.bytes);
        finished(self.at, self.level, &self.target, &text)
    }
}

impl io::Write for Line {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for Line {
    fn drop(&mut self) {
        let Some(record) = self.finished() else {
            return;
        };
        // The subscriber has already applied the mode-aware / `RUST_LOG` filter; this record is
        // enabled, so print it on the calling thread and deliver it to the writer actor.
        emit(record, true);
    }
}

/// One event's record: the trailing newline `fmt` writes is not part of it, and a blank event is
/// not a record.
fn finished(at: SystemTime, level: LogLevel, target: &str, text: &str) -> Option<LogRecord> {
    let message = text.trim_end();
    if message.is_empty() {
        return None;
    }
    let target = if target.is_empty() {
        "meshly_engine"
    } else {
        target
    };
    Some(LogRecord {
        seq: next_seq(),
        at,
        source: source_of(target),
        level,
        target: target.to_owned(),
        message: message.to_owned(),
    })
}

fn next_seq() -> u64 {
    NEXT_SEQ.fetch_add(1, Ordering::Relaxed)
}

fn next_history_seq() -> u64 {
    NEXT_HISTORY_SEQ.fetch_add(1, Ordering::Relaxed)
}

/// The engine's own lifecycle line. It bypasses `tracing` so it survives both another subscriber
/// owning the process and a `RUST_LOG` filter that silences everything; only its console echo is
/// gated by the configured threshold.
pub(crate) fn engine(level: LogLevel, message: impl Into<String>) {
    let record = LogRecord {
        seq: next_seq(),
        at: SystemTime::now(),
        source: LogSource::Engine,
        level,
        target: "meshly_engine".to_owned(),
        message: message.into(),
    };
    let print = console_allows(record.level);
    emit(record, print);
}

/// Prints one unified line to stderr on the calling thread, then hands the record to the writer
/// actor. `stderr`, never `stdout`: headless tooling owns `stdout`.
fn emit(mut record: LogRecord, print_console: bool) {
    record.message = redact_uuids(&record.message);
    let formatted = if print_console {
        let line = format_file_line(&record);
        eprint!("{line}");
        Some(line)
    } else {
        None
    };
    let _ = global().tx.try_send(LogCommand::Record { record, formatted });
}

fn global() -> &'static Global {
    GLOBAL.get_or_init(|| spawn_global(None))
}

fn spawn_global(dir: Option<PathBuf>) -> Global {
    let (tx, rx) = mpsc::sync_channel(FILE_CHANNEL_CAPACITY);
    let pending = Arc::new(PendingControls::default());
    let actor_pending = Arc::clone(&pending);
    let join = std::thread::Builder::new()
        .name("meshly-log-file".to_owned())
        .spawn(move || actor_loop(rx, dir, actor_pending));
    let (tx_handle, join) = match join {
        Ok(handle) => (tx, Some(handle)),
        Err(_) => (tx, None),
    };
    Global {
        tx: tx_handle,
        join: Mutex::new(join),
        pending,
    }
}

enum ControlSendError {
    Timeout(LogCommand),
    Disconnected,
}

/// Bounded-wait equivalent of the blocking `SyncSender::send` for control commands: poll for a
/// slot up to `timeout` and hand the command back so the caller can degrade instead of hanging.
fn send_timeout(
    tx: &SyncSender<LogCommand>,
    mut command: LogCommand,
    timeout: Duration,
) -> Result<(), ControlSendError> {
    let deadline = Instant::now() + timeout;
    loop {
        match tx.try_send(command) {
            Ok(()) => return Ok(()),
            Err(mpsc::TrySendError::Full(returned)) => {
                command = returned;
                let now = Instant::now();
                if now >= deadline {
                    return Err(ControlSendError::Timeout(command));
                }
                let remaining = deadline.saturating_duration_since(now);
                std::thread::sleep(remaining.min(Duration::from_millis(1)));
            }
            Err(mpsc::TrySendError::Disconnected(_)) => {
                return Err(ControlSendError::Disconnected);
            }
        }
    }
}

fn configure_global_dir(dir: PathBuf) {
    let global = global();
    match send_timeout(
        &global.tx,
        LogCommand::SetFileDir(dir),
        CONTROL_SEND_TIMEOUT,
    ) {
        Ok(()) => {}
        Err(ControlSendError::Timeout(LogCommand::SetFileDir(dir))) => {
            if let Ok(mut slot) = global.pending.dir.lock() {
                *slot = Some(dir);
            }
            let _ = global.tx.try_send(LogCommand::ProcessPending);
        }
        Err(_) => {}
    }
}

fn send_close(tx: &SyncSender<LogCommand>, pending: &PendingControls) {
    match send_timeout(tx, LogCommand::CloseViewer, CONTROL_SEND_TIMEOUT) {
        Ok(()) => {}
        Err(ControlSendError::Timeout(_)) => {
            pending.close.store(true, Ordering::Release);
            let _ = tx.try_send(LogCommand::ProcessPending);
        }
        Err(ControlSendError::Disconnected) => {}
    }
}

fn send_clear(tx: &SyncSender<LogCommand>, pending: &PendingControls) {
    match send_timeout(tx, LogCommand::ClearViewer, CONTROL_SEND_TIMEOUT) {
        Ok(()) => {}
        Err(ControlSendError::Timeout(_)) => {
            pending.clear.store(true, Ordering::Release);
            let _ = tx.try_send(LogCommand::ProcessPending);
        }
        Err(ControlSendError::Disconnected) => {}
    }
}

/// Opens a streaming viewer on the global bus: the writer flushes queued records, sends a
/// [`ViewerSnapshot`] with up to `limit` newest lines from disk, then streams live records.
pub fn open_viewer(waker: Waker, limit: usize) -> Viewer {
    open_viewer_on(&global().tx, waker, limit)
}

fn open_viewer_on(tx: &SyncSender<LogCommand>, waker: Waker, limit: usize) -> Viewer {
    let (snapshot_tx, snapshot_rx) = mpsc::channel();
    let (live_tx, live_rx) = mpsc::sync_channel(VIEWER_CHANNEL_CAPACITY);
    let viewer = Viewer {
        snapshot: snapshot_rx,
        live: live_rx,
    };
    let command = LogCommand::OpenViewer {
        waker,
        limit,
        reply_tx: snapshot_tx.clone(),
        live_tx,
    };
    match send_timeout(tx, command, CONTROL_SEND_TIMEOUT) {
        Ok(()) => {}
        Err(ControlSendError::Timeout(_)) => {
            let _ = snapshot_tx.send(ViewerSnapshot {
                records: Vec::new(),
                file_error: Some("the log writer is busy".to_owned()),
                skipped_files: Vec::new(),
            });
        }
        Err(ControlSendError::Disconnected) => {
            let _ = snapshot_tx.send(ViewerSnapshot {
                records: Vec::new(),
                file_error: Some("the log writer is unavailable".to_owned()),
                skipped_files: Vec::new(),
            });
        }
    }
    viewer
}

/// Waits until the global writer has processed every command queued before this call, including
/// formatting and dispatching all earlier records to an open viewer. Returns `true` when the
/// writer acknowledged within `timeout` (or when no global writer has started, so nothing is
/// queued); `false` when the queue stayed full or the writer did not answer in time.
pub fn flush(timeout: Duration) -> bool {
    let Some(global) = GLOBAL.get() else {
        return true;
    };
    let deadline = Instant::now() + timeout;
    let (ack_tx, ack_rx) = mpsc::channel();
    if send_timeout(&global.tx, LogCommand::Flush(ack_tx), timeout).is_err() {
        return false;
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    ack_rx.recv_timeout(remaining).is_ok()
}

/// Stops live delivery to the active viewer immediately.
pub fn close_viewer() {
    if let Some(global) = GLOBAL.get() {
        send_close(&global.tx, &global.pending);
    }
}

/// Advances the session-only clear watermark to the writer's current position, without touching
/// files on disk. Reopening the viewer in this process stays cleared; a restart reads history
/// again.
pub fn clear_viewer() {
    if let Some(global) = GLOBAL.get() {
        send_clear(&global.tx, &global.pending);
    }
}

/// Requests shutdown within one deadline: queues `Shutdown` with a bounded send and waits for
/// the actor's ack for the rest of it. Returns whether the actor acknowledged.
fn request_shutdown(tx: &SyncSender<LogCommand>, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    let (ack_tx, ack_rx) = mpsc::channel();
    if send_timeout(tx, LogCommand::Shutdown(ack_tx), timeout).is_err() {
        return false;
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    ack_rx.recv_timeout(remaining).is_ok()
}

/// Flushes queued records and stops the global writer thread cleanly. Wired into app quit paths.
/// If the writer did not accept the command or did not acknowledge within the bound, the handle
/// is dropped without joining: the quit path must never hang on a stuck disk.
pub fn shutdown() {
    let Some(global) = GLOBAL.get() else {
        return;
    };
    let acknowledged = request_shutdown(&global.tx, SHUTDOWN_TIMEOUT);
    let handle = global
        .join
        .lock()
        .ok()
        .and_then(|mut slot| slot.take());
    if acknowledged
        && let Some(handle) = handle
    {
        let _ = handle.join();
    }
}

fn level_of(level: tracing::Level) -> LogLevel {
    match level {
        tracing::Level::ERROR => LogLevel::Error,
        tracing::Level::WARN => LogLevel::Warn,
        tracing::Level::INFO => LogLevel::Info,
        tracing::Level::DEBUG | tracing::Level::TRACE => LogLevel::Debug,
    }
}

fn level_name(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Error => "ERROR",
        LogLevel::Warn => "WARN",
        LogLevel::Info => "INFO",
        LogLevel::Debug => "DEBUG",
    }
}

fn source_name(source: LogSource) -> &'static str {
    match source {
        LogSource::App => "app",
        LogSource::Engine => "engine",
        LogSource::Core => "core",
    }
}

fn parse_level_name(name: &str) -> Option<LogLevel> {
    match name.trim() {
        "ERROR" => Some(LogLevel::Error),
        "WARN" => Some(LogLevel::Warn),
        "INFO" => Some(LogLevel::Info),
        "DEBUG" => Some(LogLevel::Debug),
        _ => None,
    }
}

fn parse_source_name(name: &str) -> Option<LogSource> {
    match name {
        "app" => Some(LogSource::App),
        "engine" => Some(LogSource::Engine),
        "core" => Some(LogSource::Core),
        _ => None,
    }
}

/// Classifies a `tracing` target: meshly-core and the network/TLS crates it uses are `Core`, the
/// engine wrapper's own lines are `Engine`, and everything else (the desktop's crates) is `App`.
fn source_of(target: &str) -> LogSource {
    let root = target.split("::").next().unwrap_or(target);
    let core_crate = ["iroh", "quinn", "rustls", "hyper", "reqwest"]
        .iter()
        .any(|name| {
            root == *name || root.strip_prefix(name).is_some_and(|rest| rest.starts_with('_'))
        });
    if target == "meshly_core" || target.starts_with("meshly_core_") || core_crate {
        LogSource::Core
    } else if root == "meshly_engine" {
        LogSource::Engine
    } else {
        LogSource::App
    }
}

// --- Console thresholds for engine-direct lines ---------------------------------------------

fn level_rank(level: LogLevel) -> u8 {
    match level {
        LogLevel::Error => 1,
        LogLevel::Warn => 2,
        LogLevel::Info => 3,
        LogLevel::Debug => 4,
    }
}

fn parse_rank(name: &str) -> Option<u8> {
    match name.trim().to_ascii_lowercase().as_str() {
        "off" => Some(0),
        "error" => Some(1),
        "warn" | "warning" => Some(2),
        "info" => Some(3),
        "debug" | "trace" => Some(4),
        _ => None,
    }
}

/// The most verbose rank enabled for `target` by an `EnvFilter` directive string.
fn filter_level_rank(filter: &str, target: &str) -> Option<u8> {
    let mut global: Option<u8> = None;
    let mut best_target: Option<(usize, u8)> = None;
    for directive in filter.split(',') {
        let directive = directive.trim();
        if directive.is_empty() {
            continue;
        }
        if let Some((name, level)) = directive.split_once('=') {
            let Some(rank) = parse_rank(level) else { continue };
            let name = name.trim();
            let matches = target == name
                || target
                    .strip_prefix(name)
                    .is_some_and(|rest| rest.starts_with("::"));
            if matches && best_target.is_none_or(|(len, _)| name.len() >= len) {
                best_target = Some((name.len(), rank));
            }
        } else if let Some(rank) = parse_rank(directive) {
            global = Some(rank);
        }
    }
    best_target.map(|(_, rank)| rank).or(global)
}

fn console_allows(level: LogLevel) -> bool {
    let max = CONSOLE_MAX.load(Ordering::Relaxed);
    max != 0 && level_rank(level) <= max
}

// --- The writer actor ------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Watermark {
    day: i64,
    offset: u64,
    seq: u64,
}

struct ActiveViewer {
    tx: SyncSender<LogRecord>,
    waker: Waker,
    /// Records the bounded live channel refused since the last delivered record.
    dropped: u64,
}

struct Actor {
    dir: Option<PathBuf>,
    file: Option<File>,
    current_day: Option<i64>,
    current_offset: u64,
    /// Persistent write-path failure surfaced to the UI after repeated consecutive failures.
    file_error: Option<String>,
    /// Consecutive write-path failures (open or append), reset by a successful write.
    write_failures: u32,
    /// Records still to skip before retrying the file open after a failure.
    retry_in: u32,
    viewer: Option<ActiveViewer>,
    watermark: Option<Watermark>,
    /// Highest `seq` among records this actor has actually processed as `Record`. Used for the
    /// session clear watermark so future records (which are longer-lived monotonic `seq`s) stream.
    max_live_seq: u64,
}

/// One isolated writer actor, for tests and embedders that want their own sink instead of the
/// process-global one. `LogActor` is the same actor `meshly-log-file` runs for the global bus.
pub struct LogActor {
    tx: SyncSender<LogCommand>,
    join: Option<JoinHandle<()>>,
    pending: Arc<PendingControls>,
}

/// Alias used in architecture notes for the isolated writer.
pub type LogSink = LogActor;

impl LogActor {
    /// Starts an isolated actor. `dir: None` disables file writing (for in-memory streaming tests).
    pub fn start(dir: Option<PathBuf>) -> Self {
        let (tx, rx) = mpsc::sync_channel(FILE_CHANNEL_CAPACITY);
        let pending = Arc::new(PendingControls::default());
        let actor_pending = Arc::clone(&pending);
        let join = std::thread::Builder::new()
            .name("meshly-log-file".to_owned())
            .spawn(move || actor_loop(rx, dir, actor_pending))
            .ok();
        LogActor { tx, join, pending }
    }

    /// Sends a record best-effort, the same way the global bus does.
    pub fn publish(&self, record: LogRecord) {
        let mut record = record;
        record.message = redact_uuids(&record.message);
        let _ = self.tx.try_send(LogCommand::Record {
            record,
            formatted: None,
        });
    }

    pub fn open_viewer(&self, waker: Waker, limit: usize) -> Viewer {
        open_viewer_on(&self.tx, waker, limit)
    }

    pub fn close_viewer(&self) {
        send_close(&self.tx, &self.pending);
    }

    pub fn clear_viewer(&self) {
        send_clear(&self.tx, &self.pending);
    }

    /// Flushes every queued record, stops the writer loop and joins the thread. A failed send or
    /// ack drops the handle instead of joining, so a stuck writer cannot hang the caller.
    pub fn shutdown(&mut self) {
        let Some(join) = self.join.take() else { return };
        if request_shutdown(&self.tx, SHUTDOWN_TIMEOUT) {
            let _ = join.join();
        }
    }
}

fn actor_loop(rx: Receiver<LogCommand>, dir: Option<PathBuf>, pending: Arc<PendingControls>) {
    let mut actor = Actor {
        dir,
        file: None,
        current_day: None,
        current_offset: 0,
        file_error: None,
        write_failures: 0,
        retry_in: 0,
        viewer: None,
        watermark: None,
        max_live_seq: 0,
    };
    'outer: loop {
        loop {
            match rx.try_recv() {
                Ok(command) => {
                    if actor.handle(command, &pending) {
                        break 'outer;
                    }
                }
                Err(TryRecvError::Empty) => {
                    // Only apply fallbacks once everything queued before them has been handled.
                    actor.apply_pending(&pending);
                    break;
                }
                Err(TryRecvError::Disconnected) => {
                    actor.apply_pending(&pending);
                    break 'outer;
                }
            }
        }
        match rx.recv() {
            Ok(command) => {
                if actor.handle(command, &pending) {
                    break 'outer;
                }
            }
            Err(_) => break 'outer,
        }
    }
    actor.flush();
}

impl Actor {
    /// Applies one command; returns `true` when the actor should stop (shutdown).
    fn handle(&mut self, command: LogCommand, pending: &PendingControls) -> bool {
        match command {
            LogCommand::Record { record, formatted } => self.record(record, formatted),
            LogCommand::SetFileDir(dir) => self.set_dir(dir),
            LogCommand::OpenViewer {
                waker,
                limit,
                reply_tx,
                live_tx,
            } => {
                // A timed-out clear/close falls back to `pending`; apply it before the history
                // read and viewer attach so the reopened viewer sees the cleared baseline.
                self.apply_pending(pending);
                self.open_viewer(waker, limit, reply_tx, live_tx)
            }
            LogCommand::CloseViewer => self.viewer = None,
            LogCommand::ClearViewer => self.clear(),
            LogCommand::ProcessPending => self.apply_pending(pending),
            LogCommand::Flush(ack) => {
                self.flush();
                let _ = ack.send(());
            }
            #[cfg(test)]
            LogCommand::Barrier(ack) => {
                let _ = ack.send(());
            }
            LogCommand::Shutdown(ack) => {
                self.flush();
                let _ = ack.send(());
                return true;
            }
        }
        false
    }

    fn apply_pending(&mut self, pending: &PendingControls) {
        if let Ok(mut slot) = pending.dir.lock() {
            if let Some(dir) = slot.take() {
                self.set_dir(dir);
            }
        }
        if pending.clear.swap(false, Ordering::AcqRel) {
            self.clear();
        }
        if pending.close.swap(false, Ordering::AcqRel) {
            self.viewer = None;
        }
    }

    fn set_dir(&mut self, dir: PathBuf) {
        if self.dir.as_deref() != Some(dir.as_path()) {
            self.flush();
            self.file = None;
            self.current_day = None;
            self.current_offset = 0;
            self.file_error = None;
            self.write_failures = 0;
            self.retry_in = 0;
            self.dir = Some(dir);
        }
    }

    fn flush(&mut self) {
        if let Some(file) = self.file.as_mut() {
            let _ = file.flush();
        }
    }

    fn record(&mut self, record: LogRecord, formatted: Option<String>) {
        self.max_live_seq = self.max_live_seq.max(record.seq);
        self.write_file(&record, formatted.as_deref());
        self.send_live(record);
    }

    fn write_file(&mut self, record: &LogRecord, formatted: Option<&str>) {
        if self.retry_in > 0 {
            self.retry_in -= 1;
            return;
        }
        let Some(dir) = self.dir.clone() else {
            return;
        };
        let (day, date) = date_of(record.at);
        if self.current_day != Some(day) || self.file.is_none() {
            self.flush();
            self.file = None;
            let path = dir.join(format!("meshly-{date}.log"));
            match open_file(&dir, &path) {
                Ok((opened, len)) => {
                    self.file = Some(opened);
                    self.current_day = Some(day);
                    self.current_offset = len;
                    self.retry_in = 0;
                    cleanup_old(&dir, day);
                }
                Err(error) => {
                    self.record_write_failure(format!(
                        "could not open {}: {error}",
                        path.display()
                    ));
                    return;
                }
            }
        }
        let fallback;
        let line = if let Some(line) = formatted {
            line
        } else {
            fallback = format_file_line(record);
            &fallback
        };
        let result = match self.file.as_mut() {
            Some(file) => file.write_all(line.as_bytes()),
            None => return,
        };
        match result {
            Ok(()) => {
                self.current_offset += line.len() as u64;
                self.write_failures = 0;
                self.file_error = None;
            }
            Err(error) => {
                self.file = None;
                self.record_write_failure(format!("could not write the log file: {error}"));
            }
        }
    }

    /// Counts one failure, schedules the next open retry a few records later, and only surfaces
    /// the reason after repeated consecutive failures.
    fn record_write_failure(&mut self, reason: String) {
        self.file = None;
        self.retry_in = WRITE_RETRY_RECORDS;
        self.write_failures = self.write_failures.saturating_add(1);
        if self.write_failures >= WRITE_ERROR_THRESHOLD {
            self.report_failure(reason);
        }
    }

    fn report_failure(&mut self, reason: String) {
        if self.file_error.is_some() {
            return;
        }
        self.file_error = Some(reason.clone());
        let record = LogRecord {
            seq: next_seq(),
            at: SystemTime::now(),
            source: LogSource::Engine,
            level: LogLevel::Warn,
            target: "meshly_engine::logs".to_owned(),
            message: format!("log file unavailable: {reason}"),
        };
        eprint!("{}", format_file_line(&record));
        self.send_live(record);
    }

    fn send_live(&mut self, record: LogRecord) {
        if self.viewer.is_none() {
            return;
        }
        if let Some(watermark) = self.watermark
            && record.seq <= watermark.seq
        {
            return;
        }
        let Some(viewer) = self.viewer.as_mut() else {
            return;
        };
        let mut wake = false;
        if viewer.dropped > 0 {
            let dropped = viewer.dropped;
            let notice = LogRecord {
                seq: next_seq(),
                at: SystemTime::now(),
                source: LogSource::Engine,
                level: LogLevel::Warn,
                target: "meshly_engine::logs".to_owned(),
                message: format!("{dropped} log line(s) dropped while the dialog was busy"),
            };
            if viewer.tx.try_send(notice).is_err() {
                viewer.dropped = dropped.saturating_add(1);
                return;
            }
            viewer.dropped = 0;
            wake = true;
        }
        match viewer.tx.try_send(record) {
            Ok(()) => wake = true,
            Err(_) => viewer.dropped = viewer.dropped.saturating_add(1),
        }
        if wake {
            (viewer.waker)();
        }
    }

    fn open_viewer(
        &mut self,
        waker: Waker,
        limit: usize,
        reply_tx: Sender<ViewerSnapshot>,
        live_tx: SyncSender<LogRecord>,
    ) {
        self.flush();
        let mut snapshot = read_history(&self.dir, limit, self.watermark);
        if snapshot.file_error.is_none()
            && let Some(error) = &self.file_error
        {
            snapshot.file_error = Some(error.clone());
        }
        self.viewer = Some(ActiveViewer {
            tx: live_tx,
            waker: waker.clone(),
            dropped: 0,
        });
        let _ = reply_tx.send(snapshot);
        waker();
    }

    fn clear(&mut self) {
        let day = self
            .current_day
            .or_else(|| self.dir.as_ref().and_then(|dir| latest_log_day(dir)))
            .unwrap_or_else(|| date_of(SystemTime::now()).0);
        let offset = if self.current_day == Some(day) && self.file.is_some() {
            self.current_offset
        } else if let Some(dir) = &self.dir {
            let date = date_of_day(day);
            std::fs::metadata(dir.join(format!("meshly-{date}.log")))
                .map(|meta| meta.len())
                .unwrap_or(0)
        } else {
            0
        };
        self.watermark = Some(Watermark {
            day,
            offset,
            seq: self.max_live_seq,
        });
    }
}

fn open_file(dir: &Path, path: &Path) -> io::Result<(File, u64)> {
    #[cfg(unix)]
    let mut dir_builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        dir_builder.recursive(true).mode(0o700);
        // `mode` applies only to directories this call creates; an existing directory keeps its
        // permissions.
        dir_builder.create(dir)?;
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir)?;

    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        options.mode(0o600);
        let file = options.open(path)?;
        // A log file left by an older build was created 0644; tighten it on every open so the
        // record of what this process did is owner-only even after an upgrade.
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        let len = file.metadata()?.len();
        return Ok((file, len));
    }
    #[cfg(not(unix))]
    {
        let file = options.open(path)?;
        let len = file.metadata()?.len();
        Ok((file, len))
    }
}

/// Removes files older than the seven days ending today (today plus the previous six). Only our
/// own `meshly-YYYY-MM-DD.log` names are touched.
fn cleanup_old(dir: &Path, today: i64) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Some(day) = entry.file_name().to_str().and_then(parse_log_day) else {
            continue;
        };
        if day < today - 6 {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

fn latest_log_day(dir: &Path) -> Option<i64> {
    let entries = std::fs::read_dir(dir).ok()?;
    entries
        .flatten()
        .filter_map(|entry| entry.file_name().to_str().and_then(parse_log_day))
        .max()
}

fn parse_log_day(name: &str) -> Option<i64> {
    let date = name.strip_prefix("meshly-")?.strip_suffix(".log")?;
    let mut parts = date.split('-');
    let year = parts.next()?.parse::<i64>().ok()?;
    let month = parts.next()?.parse::<u32>().ok()?;
    let day = parts.next()?.parse::<u32>().ok()?;
    if parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some(days_from_civil(year, month, day))
}

/// Reads at most the newest `need` valid records from `path`, respecting `lower_bound` as a byte
/// offset and never emitting a partial line across a chunk or watermark boundary. Records come
/// back newest first with `seq == 0`; `read_history` assigns history keys after reversing.
fn read_tail_records(path: &Path, need: usize, lower_bound: u64) -> io::Result<Vec<LogRecord>> {
    if need == 0 {
        return Ok(Vec::new());
    }
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let bound = lower_bound.min(len);
    if bound >= len {
        return Ok(Vec::new());
    }
    let mut pos = len;
    let mut buf: Vec<u8> = Vec::new();
    let mut records = Vec::new();
    while pos > bound && records.len() < need {
        let read_len = (pos - bound).min(TAIL_READ_CHUNK) as usize;
        pos -= read_len as u64;
        let mut chunk = vec![0u8; read_len];
        file.seek(SeekFrom::Start(pos))?;
        file.read_exact(&mut chunk)?;
        if buf.is_empty() {
            buf = chunk;
        } else {
            let mut combined = Vec::with_capacity(chunk.len() + buf.len());
            combined.extend_from_slice(&chunk);
            combined.extend_from_slice(&buf);
            buf = combined;
        }
        let starts_at_boundary = if pos == 0 {
            true
        } else {
            let mut previous = [0u8; 1];
            file.seek(SeekFrom::Start(pos - 1))?;
            file.read_exact(&mut previous)?;
            previous[0] == b'\n'
        };
        records = parse_tail_records(&buf, starts_at_boundary, need);
    }
    Ok(records)
}

/// Parses complete `\n`-terminated lines from the end of `buf`, newest first. A trailing
/// unterminated line is ignored, and a partial first line at the oldest edge of the buffer is
/// skipped unless `starts_at_boundary` says the buffer begins at a real line start.
fn parse_tail_records(buf: &[u8], starts_at_boundary: bool, limit: usize) -> Vec<LogRecord> {
    let mut records = Vec::new();
    if buf.is_empty() || limit == 0 {
        return records;
    }
    let mut cursor = buf.len();
    if buf[cursor - 1] != b'\n' {
        match buf[..cursor].iter().rposition(|&byte| byte == b'\n') {
            Some(index) => cursor = index + 1,
            None => return records,
        }
    }
    while cursor > 0 && records.len() < limit {
        let content_end = cursor - 1;
        let (start, next_cursor) = match buf[..content_end].iter().rposition(|&byte| byte == b'\n') {
            Some(index) => (index + 1, index + 1),
            None => (0, 0),
        };
        if start == 0 && !starts_at_boundary {
            break;
        }
        let raw = &buf[start..content_end];
        if !raw.is_empty() {
            let line = String::from_utf8_lossy(raw);
            let line = line.trim_end_matches('\r');
            if !line.is_empty() {
                if let Some(record) = parse_file_line(line) {
                    records.push(record);
                }
            }
        }
        cursor = next_cursor;
    }
    records
}

fn read_history(
    dir: &Option<PathBuf>,
    limit: usize,
    watermark: Option<Watermark>,
) -> ViewerSnapshot {
    let Some(dir) = dir else {
        return ViewerSnapshot {
            records: Vec::new(),
            file_error: Some(FILE_DISABLED.to_owned()),
            skipped_files: Vec::new(),
        };
    };
    if limit == 0 {
        return ViewerSnapshot {
            records: Vec::new(),
            file_error: None,
            skipped_files: Vec::new(),
        };
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return ViewerSnapshot {
                records: Vec::new(),
                file_error: None,
                skipped_files: Vec::new(),
            };
        }
        Err(error) => {
            return ViewerSnapshot {
                records: Vec::new(),
                file_error: Some(format!("could not read {}: {error}", dir.display())),
                skipped_files: Vec::new(),
            };
        }
    };
    let mut files: Vec<(i64, PathBuf)> = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name();
            let day = name.to_str().and_then(parse_log_day)?;
            Some((day, entry.path()))
        })
        .collect();
    files.sort_by(|a, b| b.0.cmp(&a.0));

    let mut newest_first = Vec::new();
    let mut skipped_files = Vec::new();
    for (day, path) in files {
        if newest_first.len() >= limit {
            break;
        }
        if let Some(watermark) = watermark
            && day < watermark.day
        {
            break;
        }
        let lower_bound = match watermark {
            Some(watermark) if day == watermark.day => watermark.offset,
            _ => 0,
        };
        let need = limit - newest_first.len();
        match read_tail_records(&path, need, lower_bound) {
            Ok(records) => newest_first.extend(records),
            Err(error) => skipped_files.push(format!("{}: {error}", path.display())),
        }
    }
    newest_first.truncate(limit);
    newest_first.reverse();
    for record in &mut newest_first {
        record.seq = next_history_seq();
    }
    ViewerSnapshot {
        records: newest_first,
        file_error: None,
        skipped_files,
    }
}

// --- Unified single-line format -------------------------------------------------------------

/// One record in the single-line format shared by disk files, stderr and clipboard copy:
/// `YYYY-MM-DDTHH:MM:SS.mmmZ LEVEL [source] target: message\n`, with `\r` / `\n` escaped inside
/// the message so every record is one physical line.
/// Replaces UUID-shaped identifiers in a log message. `meshly-core` and third-party crates do not
/// know about the desktop's "a public uuid never reaches a log line" rule, so the bus enforces it
/// at the boundary for every record, engine-written or captured.
fn redact_uuids(message: &str) -> String {
    const HALF: &str = "<uuid>";
    let bytes = message.as_bytes();
    let is_hex = |b: u8| b.is_ascii_hexdigit();
    let is_uuid_byte = |b: u8| is_hex(b) || b == b'-';
    let mut out = String::with_capacity(message.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if index + 36 <= bytes.len()
            && is_uuid_at(bytes, index)
            && (index == 0 || !is_uuid_byte(bytes[index - 1]))
            && (index + 36 == bytes.len() || !is_uuid_byte(bytes[index + 36]))
        {
            out.push_str(HALF);
            index += 36;
            continue;
        }
        let Some(ch) = message[index..].chars().next() else {
            break;
        };
        out.push(ch);
        index += ch.len_utf8();
    }
    out
}

fn is_uuid_at(bytes: &[u8], start: usize) -> bool {
    let candidate = &bytes[start..start + 36];
    for (offset, byte) in candidate.iter().enumerate() {
        let expected = matches!(offset, 8 | 13 | 18 | 23);
        if expected {
            if *byte != b'-' {
                return false;
            }
        } else if !byte.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

pub fn format_file_line(record: &LogRecord) -> String {
    format!(
        "{} {:<5} [{}] {}: {}\n",
        rfc3339(record.at),
        level_name(record.level),
        source_name(record.source),
        record.target,
        escape_message(&record.message),
    )
}

/// Parses one line written by [`format_file_line`] back into a [`LogRecord`]. The `seq` is set to
/// `0`; the writer assigns fresh monotonic keys when a snapshot is loaded.
pub fn parse_file_line(line: &str) -> Option<LogRecord> {
    let line = line.trim_end_matches(['\r', '\n']);
    let (timestamp, rest) = line.split_once(' ')?;
    let at = parse_rfc3339(timestamp)?;
    let level_text = rest.get(..5)?;
    let level = parse_level_name(level_text)?;
    if rest.as_bytes().get(5) != Some(&b' ') {
        return None;
    }
    let rest = rest.get(6..)?;
    let rest = rest.strip_prefix('[')?;
    let (source, rest) = rest.split_once(']')?;
    let source = parse_source_name(source)?;
    let rest = rest.strip_prefix(' ')?;
    let (target, message) = rest.split_once(": ")?;
    if target.is_empty() {
        return None;
    }
    Some(LogRecord {
        seq: 0,
        at,
        source,
        level,
        target: target.to_owned(),
        message: unescape_message(message),
    })
}

fn escape_message(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    for ch in message.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            ch if (ch as u32) < 0x20 || ch == '\u{7f}' => {
                out.push_str(&format!("\\x{:02x}", ch as u32));
            }
            _ => out.push(ch),
        }
    }
    out
}

fn unescape_message(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    let mut chars = message.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.peek().copied() {
            Some('r') => {
                chars.next();
                out.push('\r');
            }
            Some('n') => {
                chars.next();
                out.push('\n');
            }
            Some('\\') => {
                chars.next();
                out.push('\\');
            }
            Some('x') => {
                let mut probe = chars.clone();
                probe.next();
                let first = probe.next().and_then(|digit| digit.to_digit(16));
                let second = probe.next().and_then(|digit| digit.to_digit(16));
                if let (Some(high), Some(low)) = (first, second) {
                    chars.next();
                    chars.next();
                    chars.next();
                    out.push(char::from((high * 16 + low) as u8));
                } else {
                    out.push('\\');
                }
            }
            _ => out.push('\\'),
        }
    }
    out
}

fn rfc3339(at: SystemTime) -> String {
    let (_, date) = date_of(at);
    format!("{date}T{}Z", format_clock(at))
}

fn parse_rfc3339(text: &str) -> Option<SystemTime> {
    let bytes = text.as_bytes();
    if bytes.len() != 24
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'.'
        || bytes[23] != b'Z'
    {
        return None;
    }
    let year = text.get(0..4)?.parse::<i64>().ok()?;
    let month = text.get(5..7)?.parse::<u32>().ok()?;
    let day = text.get(8..10)?.parse::<u32>().ok()?;
    let hour = text.get(11..13)?.parse::<i64>().ok()?;
    let minute = text.get(14..16)?.parse::<i64>().ok()?;
    let second = text.get(17..19)?.parse::<i64>().ok()?;
    let millis = text.get(20..23)?.parse::<i64>().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..24).contains(&hour)
        || !(0..60).contains(&minute)
        || !(0..60).contains(&second)
        || !(0..1000).contains(&millis)
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + minute * 60 + second)?;
    let ms = secs.checked_mul(1000)?.checked_add(millis)?;
    if ms >= 0 {
        UNIX_EPOCH.checked_add(Duration::from_millis(ms as u64))
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_millis(ms.unsigned_abs()))
    }
}

/// `HH:MM:SS.mmm` in UTC, the clock column the app's dialog shows.
pub fn format_clock(at: SystemTime) -> String {
    let (_, _, millis, secs_of_day) = split_time(at);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    format!("{hour:02}:{minute:02}:{second:02}.{millis:03}")
}

fn epoch_ms(at: SystemTime) -> i64 {
    match at.duration_since(UNIX_EPOCH) {
        Ok(elapsed) => i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX),
        Err(error) => i64::try_from(error.duration().as_millis())
            .unwrap_or(i64::MAX)
            .saturating_neg(),
    }
}

fn split_time(at: SystemTime) -> (i64, (i64, u32, u32), u32, i64) {
    let ms = epoch_ms(at);
    let secs = ms.div_euclid(1000);
    let millis = ms.rem_euclid(1000) as u32;
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    (days, civil_from_days(days), millis, secs_of_day)
}

fn date_of(at: SystemTime) -> (i64, String) {
    let (days, (year, month, day), _, _) = split_time(at);
    (days, format!("{year:04}-{month:02}-{day:02}"))
}

fn date_of_day(days: i64) -> String {
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}")
}

/// Days since 1970-01-01 to a proleptic Gregorian `(year, month, day)`, Howard Hinnant's civil
/// calendar algorithm (no leap-second or timezone table needed for UTC).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (y + i64::from(m <= 2), m, d)
}

/// The inverse of [`civil_from_days`], for the rolling file's cleanup.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if month > 2 { month - 3 } else { month + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + day as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

/// `<config_dir>/meshly-desktop/logs`, mirroring the platform directory `meshly-store` uses for
/// `settings.json`.
fn default_log_dir() -> Option<PathBuf> {
    let config_dir = if cfg!(target_os = "macos") {
        PathBuf::from(std::env::var_os("HOME")?).join("Library/Application Support")
    } else if cfg!(target_os = "windows") {
        PathBuf::from(std::env::var_os("APPDATA")?)
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))?
    };
    Some(config_dir.join("meshly-desktop").join("logs"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "meshly-logs-{tag}-{}-{}",
            std::process::id(),
            next_seq()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp log dir");
        dir
    }

    fn noop_waker() -> Waker {
        std::sync::Arc::new(|| {})
    }

    fn record(seq: u64, at: SystemTime, level: LogLevel, source: LogSource, message: &str) -> LogRecord {
        LogRecord {
            seq,
            at,
            source,
            level,
            target: "meshly_app".to_owned(),
            message: message.to_owned(),
        }
    }

    fn wait_snapshot(viewer: &Viewer) -> ViewerSnapshot {
        viewer
            .snapshot
            .recv_timeout(Duration::from_secs(5))
            .expect("viewer snapshot")
    }

    fn wait_live(viewer: &Viewer, count: usize) -> Vec<LogRecord> {
        let mut out = Vec::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while out.len() < count {
            match viewer.live.recv_timeout(Duration::from_millis(50)) {
                Ok(record) => out.push(record),
                Err(mpsc::RecvTimeoutError::Timeout) if std::time::Instant::now() < deadline => {}
                Err(error) => panic!("live record {}/{count}: {error}", out.len()),
            }
        }
        out
    }

    /// Blocks until the isolated actor has handled every command queued before this barrier.
    fn barrier(actor: &LogActor) {
        let (ack_tx, ack_rx) = mpsc::channel();
        actor
            .tx
            .send(LogCommand::Barrier(ack_tx))
            .expect("barrier command");
        ack_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("actor barrier ack");
    }

    #[test]
    fn a_level_maps_onto_the_panes_own() {
        assert_eq!(level_of(tracing::Level::ERROR), LogLevel::Error);
        assert_eq!(level_of(tracing::Level::WARN), LogLevel::Warn);
        assert_eq!(level_of(tracing::Level::INFO), LogLevel::Info);
        assert_eq!(level_of(tracing::Level::TRACE), LogLevel::Debug);
    }

    #[test]
    fn a_line_buffers_utf8_until_finished_and_never_splits_a_character() {
        let mut line = Line {
            level: LogLevel::Warn,
            target: "meshly_core_client::run".to_owned(),
            at: UNIX_EPOCH + Duration::from_millis(1_700_000_000_123),
            bytes: Vec::new(),
        };
        // "你好" is six UTF-8 bytes; split in the middle of both characters.
        line.write_all(&[0xe4, 0xbd]).unwrap();
        line.write_all(&[0xa0, 0xe5, 0xa5]).unwrap();
        line.write_all(&[0xbd, b'\n']).unwrap();
        let record = line.finished().expect("non-blank line");
        assert_eq!(record.message, "你好");
        assert!(!record.message.contains('\u{fffd}'));
    }

    #[test]
    fn a_blank_event_is_not_a_line() {
        let at = UNIX_EPOCH;
        assert_eq!(finished(at, LogLevel::Info, "meshly_app", "\n"), None);
        assert_eq!(finished(at, LogLevel::Info, "meshly_app", "  "), None);
        let record =
            finished(at, LogLevel::Info, "meshly_app", "hello\n").expect("a non-blank event");
        assert_eq!(record.level, LogLevel::Info);
        assert_eq!(record.target, "meshly_app");
        assert_eq!(record.source, LogSource::App);
        assert_eq!(record.message, "hello");
    }

    #[test]
    fn a_target_names_its_source() {
        assert_eq!(source_of("meshly_core_client::run"), LogSource::Core);
        assert_eq!(source_of("meshly_core_common::invite"), LogSource::Core);
        assert_eq!(source_of("iroh::endpoint"), LogSource::Core);
        assert_eq!(source_of("quinn_proto"), LogSource::Core);
        assert_eq!(source_of("rustls::client"), LogSource::Core);
        assert_eq!(source_of("hyper_util"), LogSource::Core);
        assert_eq!(source_of("reqwest::async_impl"), LogSource::Core);
        assert_eq!(source_of("meshly_engine"), LogSource::Engine);
        assert_eq!(source_of("meshly_engine::logs"), LogSource::Engine);
        assert_eq!(source_of("meshly_app"), LogSource::App);
        assert_eq!(source_of("meshly_app::system"), LogSource::App);
        assert_eq!(source_of("meshly_net"), LogSource::App);
        assert_eq!(source_of("meshly_store"), LogSource::App);
    }

    #[test]
    fn the_file_line_is_utc_padded_and_round_trips() {
        let at = UNIX_EPOCH + Duration::from_millis(1_577_880_000_123);
        let record = LogRecord {
            seq: 42,
            at,
            source: LogSource::Core,
            level: LogLevel::Info,
            target: "meshly_core_client::run".to_owned(),
            message: "message".to_owned(),
        };
        assert_eq!(
            format_file_line(&record),
            "2020-01-01T12:00:00.123Z INFO  [core] meshly_core_client::run: message\n"
        );
        let parsed = parse_file_line(format_file_line(&record).trim_end()).expect("parsable");
        assert_eq!(parsed.at, record.at);
        assert_eq!(parsed.source, record.source);
        assert_eq!(parsed.level, record.level);
        assert_eq!(parsed.target, record.target);
        assert_eq!(parsed.message, record.message);
        assert_eq!(format_clock(record.at), "12:00:00.123");
    }

    #[test]
    fn a_message_escapes_newlines_and_round_trips() {
        let record = LogRecord {
            seq: 1,
            at: UNIX_EPOCH + Duration::from_millis(1),
            source: LogSource::App,
            level: LogLevel::Debug,
            target: "meshly_app::state".to_owned(),
            message: "first\r\nsecond\nthird \\ done".to_owned(),
        };
        let line = format_file_line(&record);
        assert_eq!(line.matches('\n').count(), 1, "strictly one physical line");
        assert!(line.contains("first\\r\\nsecond\\nthird \\\\ done"));
        let parsed = parse_file_line(&line).expect("parsable");
        assert_eq!(parsed.message, record.message);
        for malformed in [
            "",
            "not a line",
            "2020-01-01T12:00:00.123Z NOPE  [app] meshly_app: x",
            "2020-01-01T12:00:00.123Z INFO  [nope] meshly_app: x",
        ] {
            assert!(parse_file_line(malformed).is_none(), "{malformed:?}");
        }
    }

    #[test]
    fn a_log_file_name_round_trips_through_the_calendar() {
        let day = days_from_civil(2024, 2, 29);
        assert_eq!(civil_from_days(day), (2024, 2, 29));
        assert_eq!(parse_log_day("meshly-2024-02-29.log"), Some(day));
        assert_eq!(parse_log_day("other.log"), None);
        assert_eq!(parse_log_day("meshly-2024-13-01.log"), None);
    }

    #[test]
    fn a_disabled_file_sink_reports_the_error_but_still_streams_live() {
        let actor = LogActor::start(None);
        let viewer = actor.open_viewer(noop_waker(), 100);
        let snapshot = wait_snapshot(&viewer);
        assert!(snapshot.records.is_empty());
        assert!(snapshot.file_error.is_some());
        let record = record(1, UNIX_EPOCH + Duration::from_secs(5), LogLevel::Warn, LogSource::App, "live");
        actor.publish(record.clone());
        assert_eq!(wait_live(&viewer, 1)[0].message, "live");
        actor.close_viewer();
    }

    #[test]
    fn the_actor_writes_rotates_cleans_and_escapes_lines() {
        let dir = temp_dir("write");
        let day1 = days_from_civil(2024, 1, 1);
        let day2 = days_from_civil(2024, 1, 2);
        let at = |day: i64, ms: u64| UNIX_EPOCH + Duration::from_secs((day * 86_400) as u64) + Duration::from_millis(ms);
        // An expired file and a kept file: cleanup runs when the writer opens today's file.
        let expired = dir.join("meshly-2023-12-20.log");
        let kept = dir.join("meshly-2023-12-28.log");
        let unrelated = dir.join("notes.log");
        std::fs::write(&expired, "old").unwrap();
        std::fs::write(&kept, "kept").unwrap();
        std::fs::write(&unrelated, "not ours").unwrap();

        let mut actor = LogActor::start(Some(dir.clone()));
        actor.publish(record(1, at(day1, 0), LogLevel::Info, LogSource::Engine, "day one\nsecond line"));
        actor.publish(record(2, at(day2, 0), LogLevel::Warn, LogSource::Core, "day two"));
        let viewer = actor.open_viewer(noop_waker(), 10);
        let snapshot = wait_snapshot(&viewer);
        assert_eq!(snapshot.file_error, None);
        assert_eq!(snapshot.records.len(), 2);
        assert_eq!(snapshot.records[0].message, "day one\nsecond line");
        assert_eq!(snapshot.records[1].message, "day two");
        assert_eq!(snapshot.records[1].source, LogSource::Core);

        let day1_file = dir.join("meshly-2024-01-01.log");
        let day2_file = dir.join("meshly-2024-01-02.log");
        let day1_text = std::fs::read_to_string(&day1_file).expect("day one file");
        assert_eq!(day1_text.matches('\n').count(), 1, "{day1_text:?}");
        assert!(day1_text.contains(" INFO  [engine] meshly_app: day one\\nsecond line\n"));
        assert!(std::fs::read_to_string(&day2_file).unwrap().contains(" WARN  [core] meshly_app: day two\n"));
        assert!(!expired.exists(), "expired day removed");
        assert!(kept.exists(), "six-day-old day kept");
        assert!(unrelated.exists(), "foreign files untouched");
        actor.shutdown();
    }

    #[test]
    fn open_viewer_flushes_pending_reads_tail_across_days_and_streams_without_gaps() {
        let dir = temp_dir("viewer");
        let day1 = days_from_civil(2024, 1, 1);
        let day2 = days_from_civil(2024, 1, 2);
        let at = |day: i64, sec: u64| UNIX_EPOCH + Duration::from_secs((day * 86_400 + sec as i64) as u64);
        let mut actor = LogActor::start(Some(dir));
        for (seq, day, sec, msg) in [
            (1, day1, 1, "a"),
            (2, day1, 2, "b"),
            (3, day1, 3, "c"),
            (4, day2, 1, "d"),
            (5, day2, 2, "e"),
        ] {
            actor.publish(record(seq, at(day, sec), LogLevel::Info, LogSource::App, msg));
        }
        // Tail of 3 newest lines walks back from day2 into day1.
        let viewer = actor.open_viewer(noop_waker(), 3);
        let snapshot = wait_snapshot(&viewer);
        let messages: Vec<&str> = snapshot.records.iter().map(|r| r.message.as_str()).collect();
        assert_eq!(messages, ["c", "d", "e"]);

        // Live records follow the snapshot with no duplicates and no gap.
        actor.publish(record(6, at(day2, 3), LogLevel::Info, LogSource::App, "f"));
        actor.publish(record(7, at(day2, 4), LogLevel::Info, LogSource::App, "g"));
        let live = wait_live(&viewer, 2);
        let messages: Vec<&str> = live.iter().map(|r| r.message.as_str()).collect();
        assert_eq!(messages, ["f", "g"]);

        // Closing stops live delivery immediately; later records still reach disk.
        actor.close_viewer();
        actor.publish(record(8, at(day2, 5), LogLevel::Info, LogSource::App, "after close"));
        // Waiting for a fresh viewer proves the close command was processed before the record.
        let tail = actor.open_viewer(noop_waker(), 1);
        assert_eq!(wait_snapshot(&tail).records[0].message, "after close");
        assert!(
            !viewer.live.try_recv().is_ok_and(|record| record.message == "after close"),
            "closed viewer receives no live record"
        );
        actor.shutdown();
    }

    #[test]
    fn clear_advances_the_watermark_without_deleting_disk_history_and_restart_recovers() {
        let dir = temp_dir("clear");
        let day = days_from_civil(2024, 1, 3);
        let at = |sec: u64| UNIX_EPOCH + Duration::from_secs((day * 86_400 + sec as i64) as u64);
        let mut actor = LogActor::start(Some(dir.clone()));
        actor.publish(record(1, at(1), LogLevel::Info, LogSource::App, "before a"));
        actor.publish(record(2, at(2), LogLevel::Info, LogSource::App, "before b"));
        let viewer = actor.open_viewer(noop_waker(), 10);
        assert_eq!(wait_snapshot(&viewer).records.len(), 2);
        actor.close_viewer();
        actor.clear_viewer();
        actor.publish(record(3, at(3), LogLevel::Info, LogSource::App, "after clear"));
        let reopened = actor.open_viewer(noop_waker(), 10);
        let snapshot = wait_snapshot(&reopened);
        let messages: Vec<&str> = snapshot.records.iter().map(|r| r.message.as_str()).collect();
        assert_eq!(messages, ["after clear"], "pre-clear records hidden in this session");

        // Disk still holds the full history; a fresh process/actor reads all of it.
        let text = std::fs::read_to_string(dir.join("meshly-2024-01-03.log")).expect("log file");
        assert!(text.contains("before a") && text.contains("before b") && text.contains("after clear"));
        let fresh = LogActor::start(Some(dir));
        let fresh_viewer = fresh.open_viewer(noop_waker(), 10);
        let fresh_messages: Vec<String> = wait_snapshot(&fresh_viewer)
            .records
            .into_iter()
            .map(|r| r.message)
            .collect();
        assert_eq!(fresh_messages, ["before a", "before b", "after clear"]);
        actor.shutdown();
    }

    #[test]
    fn a_pending_clear_applies_before_a_reopened_viewer_reads_history() {
        let dir = temp_dir("pending-clear-open");
        let day = days_from_civil(2024, 9, 1);
        let at = UNIX_EPOCH + Duration::from_secs((day * 86_400) as u64);
        let path = dir.join("meshly-2024-09-01.log");
        let text = format!(
            "{}{}",
            format_file_line(&record(1, at + Duration::from_secs(1), LogLevel::Info, LogSource::App, "pre a")),
            format_file_line(&record(2, at + Duration::from_secs(2), LogLevel::Info, LogSource::App, "pre b")),
        );
        std::fs::write(&path, text).expect("pre-clear day file");

        let mut actor = Actor {
            dir: Some(dir.clone()),
            file: None,
            current_day: None,
            current_offset: 0,
            file_error: None,
            write_failures: 0,
            retry_in: 0,
            viewer: None,
            watermark: None,
            max_live_seq: 0,
        };
        let pending = PendingControls::default();
        pending.clear.store(true, Ordering::Release);
        let (reply_tx, reply_rx) = mpsc::channel();
        let (live_tx, _live_rx) = mpsc::sync_channel(VIEWER_CHANNEL_CAPACITY);
        let stopped = actor.handle(
            LogCommand::OpenViewer {
                waker: noop_waker(),
                limit: 10,
                reply_tx,
                live_tx,
            },
            &pending,
        );
        assert!(!stopped);
        let snapshot = reply_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("viewer snapshot");
        assert!(
            snapshot.records.is_empty(),
            "pending clear hides pre-clear history before the read: {:?}",
            snapshot.records
        );
        assert!(
            !pending.clear.load(Ordering::Acquire),
            "the pending clear was consumed before opening"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_tail_read_returns_only_the_newest_lines_of_a_large_file() {
        let dir = temp_dir("tail");
        let day = days_from_civil(2024, 5, 1);
        let at = UNIX_EPOCH + Duration::from_secs((day * 86_400) as u64);
        let path = dir.join("meshly-2024-05-01.log");
        let total = 200_000u64;
        {
            let file = File::create(&path).expect("large log file");
            let mut writer = std::io::BufWriter::new(file);
            for n in 1..=total {
                let message = format!("tail line {n} — 多字节");
                let line = format_file_line(&record(
                    n,
                    at + Duration::from_millis(n % 1000),
                    LogLevel::Info,
                    LogSource::App,
                    &message,
                ));
                writer.write_all(line.as_bytes()).expect("write line");
            }
            writer.flush().expect("flush large file");
        }
        let mut actor = LogActor::start(Some(dir.clone()));
        let viewer = actor.open_viewer(noop_waker(), 50);
        let snapshot = wait_snapshot(&viewer);
        assert_eq!(snapshot.file_error, None);
        assert_eq!(snapshot.records.len(), 50);
        for (i, record) in snapshot.records.iter().enumerate() {
            let expected = total - 49 + i as u64;
            assert_eq!(record.message, format!("tail line {expected} — 多字节"));
        }
        for pair in snapshot.records.windows(2) {
            assert!(pair[0].seq < pair[1].seq, "history keys stay increasing");
        }
        actor.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_partial_first_line_at_a_chunk_boundary_is_skipped() {
        let valid = format_file_line(&record(
            1,
            UNIX_EPOCH + Duration::from_millis(1),
            LogLevel::Info,
            LogSource::App,
            "complete",
        ));
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0xe4, 0xbd, 0xa0]);
        buf.extend_from_slice(b"partial old line\n");
        buf.extend_from_slice(valid.as_bytes());
        buf.extend_from_slice(b"unterminated tail");
        let records = parse_tail_records(&buf, false, 10);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].message, "complete");
    }

    #[test]
    fn live_viewer_drops_notice_once_delivery_resumes() {
        let mut actor = LogActor::start(None);
        let viewer = actor.open_viewer(noop_waker(), 10);
        let _ = wait_snapshot(&viewer);
        let dropped = 100u64;
        let first_round = VIEWER_CHANNEL_CAPACITY as u64;
        let published_before_trigger = first_round + dropped;
        let at = UNIX_EPOCH + Duration::from_secs(10);
        for seq in 1..=published_before_trigger {
            actor
                .tx
                .send(LogCommand::Record {
                    record: record(seq, at, LogLevel::Info, LogSource::App, &format!("line {seq}")),
                    formatted: None,
                })
                .expect("queued record");
        }
        barrier(&actor);

        let delivered_before = viewer.try_records();
        assert_eq!(delivered_before.len(), VIEWER_CHANNEL_CAPACITY);

        // Draining frees the channel; the next record first injects the drop notice.
        let trigger_seq = published_before_trigger + 1;
        actor.publish(record(
            trigger_seq,
            at,
            LogLevel::Info,
            LogSource::App,
            "trigger",
        ));
        barrier(&actor);
        let resumed = viewer.try_records();
        assert_eq!(resumed.len(), 2, "one notice plus the trigger record");
        let notice = &resumed[0];
        assert_eq!(notice.source, LogSource::Engine);
        assert_eq!(notice.level, LogLevel::Warn);
        assert_eq!(notice.target, "meshly_engine::logs");
        assert_eq!(
            notice.message,
            format!("{dropped} log line(s) dropped while the dialog was busy")
        );
        assert_eq!(resumed[1].seq, trigger_seq);
        assert_eq!(resumed[1].message, "trigger");

        let delivered_real = delivered_before.len() as u64
            + resumed.iter().filter(|record| record.target != "meshly_engine::logs").count() as u64;
        assert_eq!(delivered_real + dropped, trigger_seq);
        assert_eq!(trigger_seq, published_before_trigger + 1);
        actor.shutdown();
    }

    #[test]
    fn a_live_record_published_during_a_snapshot_never_shares_a_history_key() {
        let dir = temp_dir("seq");
        let day = days_from_civil(2024, 6, 1);
        let at = UNIX_EPOCH + Duration::from_secs((day * 86_400) as u64);
        let path = dir.join("meshly-2024-06-01.log");
        {
            let file = File::create(&path).expect("log file");
            let mut writer = std::io::BufWriter::new(file);
            for n in 1..=20_000u64 {
                let message = format!("history {n}");
                let line = format_file_line(&record(
                    n,
                    at + Duration::from_millis(n % 1000),
                    LogLevel::Info,
                    LogSource::Core,
                    &message,
                ));
                writer.write_all(line.as_bytes()).expect("write line");
            }
            writer.flush().expect("flush");
        }
        let mut actor = LogActor::start(Some(dir.clone()));
        let viewer = actor.open_viewer(noop_waker(), 200);
        let live = record(
            next_seq(),
            at + Duration::from_secs(1),
            LogLevel::Warn,
            LogSource::Engine,
            "live while snapshot",
        );
        actor.publish(live.clone());
        let snapshot = wait_snapshot(&viewer);
        let live_records = wait_live(&viewer, 1);

        let mut keys = std::collections::HashSet::new();
        for record in snapshot.records.iter().chain(live_records.iter()) {
            assert!(keys.insert(record.seq), "duplicate seq key {}", record.seq);
        }
        assert!(snapshot.records.iter().all(|record| record.seq >= 1 << 62));
        assert!(live.seq < 1 << 62);
        assert_eq!(keys.len(), snapshot.records.len() + live_records.len());
        actor.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shutdown_flushes_every_queued_record_before_returning() {
        let dir = temp_dir("shutdown");
        let day = days_from_civil(2024, 1, 4);
        let at = UNIX_EPOCH + Duration::from_secs((day * 86_400) as u64);
        let mut actor = LogActor::start(Some(dir.clone()));
        let total = 500;
        for seq in 1..=total {
            actor.publish(record(seq, at, LogLevel::Info, LogSource::App, &format!("line {seq}")));
        }
        actor.shutdown();
        let text = std::fs::read_to_string(dir.join("meshly-2024-01-04.log")).expect("log file");
        let lines = text.lines().count();
        assert_eq!(lines, total as usize);
        for seq in [1, total / 2, total] {
            assert!(text.contains(&format!("line {seq}")), "missing line {seq}");
        }
    }

    #[test]
    fn send_timeout_returns_timeout_when_the_channel_is_full() {
        let (tx, rx) = mpsc::sync_channel::<LogCommand>(1);
        tx.send(LogCommand::ProcessPending).expect("fill the channel");
        let start = Instant::now();
        let result = send_timeout(&tx, LogCommand::CloseViewer, Duration::from_millis(40));
        let elapsed = start.elapsed();
        assert!(matches!(result, Err(ControlSendError::Timeout(_))));
        assert!(elapsed >= Duration::from_millis(35), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(1), "bounded wait: {elapsed:?}");
        drop(rx);
    }

    #[test]
    fn shutdown_returns_promptly_when_the_writer_thread_has_exited() {
        let mut actor = LogActor::start(None);
        let (ack_tx, ack_rx) = mpsc::channel();
        actor
            .tx
            .send(LogCommand::Shutdown(ack_tx))
            .expect("shutdown command");
        ack_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("actor acknowledged shutdown");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !actor.join.as_ref().expect("join handle").is_finished() {
            assert!(Instant::now() < deadline, "writer thread did not exit");
            std::thread::sleep(Duration::from_millis(1));
        }
        let start = Instant::now();
        actor.shutdown();
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "shutdown waited for an already-exited writer: {:?}",
            start.elapsed()
        );
    }

    #[cfg(unix)]
    #[test]
    fn history_is_readable_while_the_write_path_fails() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = temp_dir("write-failure");
        let day = days_from_civil(2024, 7, 1);
        let at = UNIX_EPOCH + Duration::from_secs((day * 86_400) as u64);
        let path = dir.join("meshly-2024-07-01.log");
        let pre = record(
            1,
            at + Duration::from_secs(1),
            LogLevel::Info,
            LogSource::App,
            "before failure",
        );
        std::fs::write(&path, format_file_line(&pre)).expect("prewrite log");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444))
            .expect("make read-only");
        let mut actor = LogActor::start(Some(dir.clone()));
        actor.publish(record(
            2,
            at + Duration::from_secs(2),
            LogLevel::Warn,
            LogSource::App,
            "write fails",
        ));
        barrier(&actor);
        let viewer = actor.open_viewer(noop_waker(), 10);
        let snapshot = wait_snapshot(&viewer);
        assert_eq!(snapshot.records.len(), 1, "history survives: {snapshot:?}");
        assert_eq!(snapshot.records[0].message, "before failure");
        assert_eq!(snapshot.file_error, None, "one failure is below the surface threshold");

        // Restoring write access lets the backoff retry recover the sink without a new process.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("restore permissions");
        let total = WRITE_RETRY_RECORDS + 4;
        for n in 0..total {
            actor.publish(record(
                10 + n as u64,
                at + Duration::from_secs(10 + n as u64),
                LogLevel::Info,
                LogSource::App,
                &format!("recovered {n}"),
            ));
        }
        barrier(&actor);
        actor.shutdown();
        let text = std::fs::read_to_string(&path).expect("log file");
        assert!(
            text.contains(&format!("recovered {}", total - 1)),
            "retry after backoff reopened the file: {text:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn an_unreadable_day_file_is_skipped_and_named() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = temp_dir("skip-file");
        let day1 = days_from_civil(2024, 7, 1);
        let day2 = days_from_civil(2024, 7, 2);
        let at = |day: i64| UNIX_EPOCH + Duration::from_secs((day * 86_400) as u64);
        let blocked = dir.join("meshly-2024-07-01.log");
        let readable = dir.join("meshly-2024-07-02.log");
        std::fs::write(
            &blocked,
            format_file_line(&record(1, at(day1), LogLevel::Info, LogSource::App, "hidden day")),
        )
        .expect("blocked day file");
        std::fs::write(
            &readable,
            format_file_line(&record(2, at(day2), LogLevel::Info, LogSource::App, "today")),
        )
        .expect("readable day file");
        std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o000))
            .expect("make unreadable");
        let mut actor = LogActor::start(Some(dir.clone()));
        let viewer = actor.open_viewer(noop_waker(), 10);
        let snapshot = wait_snapshot(&viewer);
        assert_eq!(snapshot.file_error, None, "partial read is not unavailable history");
        let messages: Vec<&str> = snapshot
            .records
            .iter()
            .map(|record| record.message.as_str())
            .collect();
        assert_eq!(messages, ["today"]);
        assert_eq!(snapshot.skipped_files.len(), 1, "{:?}", snapshot.skipped_files);
        assert!(
            snapshot.skipped_files[0].contains("meshly-2024-07-01.log"),
            "names the skipped file: {:?}",
            snapshot.skipped_files
        );
        std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o600))
            .expect("restore permissions");
        actor.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn log_files_and_directories_are_private_on_unix() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = temp_dir("perms");
        let day = days_from_civil(2024, 8, 1);
        let at = UNIX_EPOCH + Duration::from_secs((day * 86_400) as u64);

        let target = root.join("new-logs");
        let mut actor = LogActor::start(Some(target.clone()));
        actor.publish(record(1, at, LogLevel::Info, LogSource::App, "private"));
        barrier(&actor);
        actor.shutdown();
        let dir_mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "new log directory");
        let file = target.join("meshly-2024-08-01.log");
        let file_mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600, "new log file");

        // Existing permissions are never chmod-ed by opening or appending.
        let existing = root.join("existing-logs");
        std::fs::create_dir_all(&existing).expect("existing dir");
        std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o755))
            .expect("existing dir mode");
        let existing_file = existing.join("meshly-2024-08-01.log");
        let old = record(1, at, LogLevel::Info, LogSource::App, "old");
        std::fs::write(&existing_file, format_file_line(&old)).expect("existing file");
        std::fs::set_permissions(&existing_file, std::fs::Permissions::from_mode(0o644))
            .expect("existing file mode");
        let mut actor = LogActor::start(Some(existing.clone()));
        actor.publish(record(2, at, LogLevel::Info, LogSource::App, "append"));
        barrier(&actor);
        actor.shutdown();
        assert_eq!(
            std::fs::metadata(&existing).unwrap().permissions().mode() & 0o777,
            0o755,
            "existing directory keeps its mode"
        );
        assert_eq!(
            std::fs::metadata(&existing_file).unwrap().permissions().mode() & 0o777,
            0o644,
            "existing file keeps its mode"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_message_escapes_control_characters_and_round_trips() {
        let message = "esc:\u{1b} nul:\u{0} del:\u{7f} tab:\t";
        let record = record(
            1,
            UNIX_EPOCH + Duration::from_millis(1),
            LogLevel::Info,
            LogSource::App,
            message,
        );
        let line = format_file_line(&record);
        assert_eq!(line.matches('\n').count(), 1, "strictly one physical line");
        assert!(
            !line
                .chars()
                .any(|ch| ch == '\u{1b}' || ch == '\u{0}' || ch == '\u{7f}' || ch == '\t'),
            "no raw control bytes: {line:?}"
        );
        assert!(line.contains("\\x1b") && line.contains("\\x00") && line.contains("\\x7f"));
        let parsed = parse_file_line(&line).expect("parsable");
        assert_eq!(parsed.message, message);
    }

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
        type Writer = CaptureWriter;

        fn make_writer(&'a self) -> Self::Writer {
            CaptureWriter(Arc::clone(&self.0))
        }
    }

    impl io::Write for CaptureWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .expect("capture lock")
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn an_event_inside_a_span_keeps_the_span_prefix() {
        let capture = Capture::default();
        let subscriber = fmt_subscriber(
            tracing_subscriber::EnvFilter::new("meshly_app=info"),
            capture.clone(),
        );
        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!(target: "meshly_app", "pinned_span");
            let _entered = span.enter();
            tracing::info!(target: "meshly_app", "inside a span");
        });
        let text = String::from_utf8(capture.0.lock().expect("capture lock").clone())
            .expect("utf8 capture");
        assert_eq!(text, "pinned_span: inside a span\n");
    }
    #[test]
    fn a_uuid_is_redacted_from_every_record() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let actor = LogActor::start(None);
        let viewer = actor.open_viewer(noop_waker(), 100);
        let _ = wait_snapshot(&viewer);
        let uuid = "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70";
        engine(LogLevel::Info, format!("serving https://{uuid}.meshly.example"));
        let live = wait_live(&viewer, 1);
        let record = live
            .iter()
            .find(|record| record.message.contains("serving"))
            .expect("the line");
        assert!(!record.message.contains(uuid), "{}", record.message);
        assert!(record.message.contains("<uuid>"), "{}", record.message);
        actor.shutdown();
    }

    #[cfg(unix)]
    #[test]
    fn a_log_file_is_created_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = temp_dir("perms");
        let day = days_from_civil(2024, 8, 1);
        let at = UNIX_EPOCH + Duration::from_secs((day * 86_400) as u64);
        let target = root.join("new-logs");
        let mut actor = LogActor::start(Some(target.clone()));
        actor.publish(record(1, at, LogLevel::Info, LogSource::App, "private"));
        barrier(&actor);
        actor.shutdown();
        let entries: Vec<_> = std::fs::read_dir(&target).unwrap().flatten().collect();
        assert_eq!(entries.len(), 1, "one daily log file");
        let mode = entries[0].metadata().unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "a log file is owner-only");
        let _ = std::fs::remove_dir_all(&root);
    }

}
