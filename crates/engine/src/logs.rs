//! The process-wide log bus: one `tracing` subscriber, one in-memory inbox, one rolling file sink.
//!
//! The Tauri client ran the core as a sidecar and read its stdout and stderr. In process there is
//! no stderr — but `meshly-core`'s libraries log through `tracing` throughout, and its binaries are
//! the only place that ever installed a subscriber. So the app installs one subscriber for the whole
//! process at startup, and every line — meshly-core's, the engine's own lifecycle lines and the
//! app's page logs — lands in the same inbox the log dialog drains.
//!
//! # One bus, always on
//!
//! `tracing`'s global subscriber can be set once per process, while the engine thread starts and
//! stops as often as the user likes. The old sink was a slot pointed at the running engine, so
//! every line was dropped while the engine was stopped. This bus has no slot: records queue in one
//! global inbox until the app drains them, and a waker asks for a frame when they arrive. The
//! engine's own lines are written straight into the bus (they must not be silenced by a filter),
//! while app and core lines arrive through the subscriber's writer.
//!
//! # The rolling file
//!
//! In production the bus also appends each line to `<config_dir>/meshly-desktop/logs/
//! meshly-YYYY-MM-DD.log`, rotating at UTC midnight and keeping the newest seven days. A dedicated
//! thread owns every directory and file call, so the frame thread never blocks on disk. The file
//! writer is fed by a bounded channel with `try_send`: if the thread stalls behind a slow disk the
//! channel fills and later file lines are dropped, keeping the in-memory dialog unaffected — the
//! file is best-effort, the dialog is not. A sink that cannot be opened or written reports one
//! warning line in memory and then stops; it can never take the in-memory log down with it. Headless
//! and tooling runs install the bus without the file sink.
//!
//! If something else already installed a subscriber (an embedder, a test harness), [`install`] says
//! why capture is unavailable instead of panicking. The engine's own direct lines and the dialog's
//! warning line still work.

use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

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

/// The one install attempt. `None` until the first [`install`]; `Err` holds the reason capture is
/// unavailable.
static INSTALLED: OnceLock<Result<(), String>> = OnceLock::new();

/// Records waiting for the app's next drain.
static INBOX: Mutex<Vec<LogRecord>> = Mutex::new(Vec::new());

/// The frame wake-up attached by `State::setup`; replaced on a live edit.
static WAKER: Mutex<Option<Waker>> = Mutex::new(None);

/// Monotonic row key. Never reused, so an append never rekeys an existing virtual row.
static NEXT_SEQ: AtomicU64 = AtomicU64::new(1);

/// How many records may queue for the file writer before later file lines are dropped.
const FILE_CHANNEL_CAPACITY: usize = 4096;

/// The file writer's channel, when file logging is on.
static FILE_SINK: Mutex<Option<SyncSender<LogRecord>>> = Mutex::new(None);

/// Whether the file sink has already reported its one failure, so a broken disk cannot flood the
/// in-memory log.
static FILE_FAILED: AtomicBool = AtomicBool::new(false);

/// In a test build the bus only accepts records published from a thread that opted in, so a
/// background task left running by one test cannot inject a line into another test's dialog.
#[cfg(feature = "test-support")]
mod test_support {
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};
    use std::thread::ThreadId;

    static THREADS: OnceLock<Mutex<HashSet<ThreadId>>> = OnceLock::new();

    /// Accepts records published on the calling thread from now on.
    pub fn begin() {
        let set = THREADS.get_or_init(|| Mutex::new(HashSet::new()));
        if let Ok(mut threads) = set.lock() {
            threads.insert(std::thread::current().id());
        }
    }

    /// Whether the current thread may publish. Before any test opts in, every thread may.
    pub fn allowed() -> bool {
        let Some(set) = THREADS.get() else {
            return true;
        };
        set.lock()
            .map(|threads| threads.contains(&std::thread::current().id()))
            .unwrap_or(false)
    }
}

/// The default filter: the core's own targets and the desktop's, third-party crates only when they
/// complain. `RUST_LOG` overrides it, as it does for the CLI.
const DEFAULT_FILTER: &str = "meshly_app=info,meshly_net=info,meshly_store=info,meshly_telemetry=info,meshly_updater=info,meshly_engine=info,meshly_core_client=info,meshly_core_common=info,meshly_core_server=info,iroh=warn";

/// Installs the one global subscriber and the rolling file sink.
///
/// Idempotent: every call after the first returns the first attempt's outcome. The app calls this
/// from `State::setup`, not from engine start, so lines are captured for the whole process.
pub fn install() -> Result<(), String> {
    install_with(default_log_dir())
}

/// Installs the bus without a file sink: for headless/tooling runs and tests, which must not leave
/// log files behind, while still giving the in-memory dialog real records.
pub fn install_without_file() -> Result<(), String> {
    install_with(None)
}

fn install_with(file_dir: Option<PathBuf>) -> Result<(), String> {
    INSTALLED
        .get_or_init(|| install_inner(file_dir))
        .clone()
}

/// Why capture is unavailable, when another `tracing` subscriber owns the process.
pub fn capture_error() -> Option<String> {
    match INSTALLED.get() {
        Some(Err(reason)) => Some(reason.clone()),
        _ => None,
    }
}

/// Points the bus's wake-up at the app. Safe to call after a live edit: the same threads keep
/// running and only the waker changes.
pub fn attach(waker: Waker) {
    if let Ok(mut slot) = WAKER.lock() {
        *slot = Some(waker);
    }
}

/// Takes every record queued since the previous drain, oldest first.
pub fn drain() -> Vec<LogRecord> {
    match INBOX.lock() {
        Ok(mut queued) => std::mem::take(&mut *queued),
        Err(poisoned) => std::mem::take(&mut *poisoned.into_inner()),
    }
}

/// The engine's own lifecycle line. It goes straight into the bus rather than through a `tracing`
/// macro so it survives both another subscriber owning the process and a `RUST_LOG` filter that
/// silences everything.
pub(crate) fn engine(level: LogLevel, message: impl Into<String>) {
    publish(LogRecord {
        seq: NEXT_SEQ.fetch_add(1, Ordering::Relaxed),
        at: SystemTime::now(),
        source: LogSource::Engine,
        level,
        target: "meshly_engine".to_owned(),
        message: message.into(),
    });
}

fn install_inner(file_dir: Option<PathBuf>) -> Result<(), String> {
    // A headless run, a script or a cargo test must never write into the developer's config
    // directory; the app also passes `None` through `install_without_file` in those runs.
    if !rune::is_headless() && !cfg!(test)
        && let Some(dir) = file_dir
    {
        start_file_sink(dir);
    }

    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(DEFAULT_FILTER));
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(filter)
        // The dialog shows text, not terminal escapes; it supplies the level, source and time
        // columns itself, so the event body is the clean message alone.
        .with_ansi(false)
        .with_writer(Writers)
        .with_level(false)
        .with_target(false)
        .without_time()
        .with_thread_names(false)
        .with_thread_ids(false)
        .with_file(false)
        .with_line_number(false)
        .finish();
    tracing::subscriber::set_global_default(subscriber)
        .map_err(|error| format!("another tracing subscriber is installed ({error})"))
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
            line: String::new(),
        }
    }

    fn make_writer_for(&'a self, meta: &tracing::Metadata<'_>) -> Self::Writer {
        Line {
            level: level_of(*meta.level()),
            target: meta.target().to_owned(),
            at: SystemTime::now(),
            line: String::new(),
        }
    }
}

struct Line {
    level: LogLevel,
    target: String,
    at: SystemTime,
    line: String,
}

impl io::Write for Line {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        // `fmt` writes UTF-8 in pieces; `from_utf8_lossy` cannot fail, and a replacement character
        // in a log line is better than dropping the line.
        let _ = self.line.write_str(&String::from_utf8_lossy(bytes));
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for Line {
    fn drop(&mut self) {
        let Some(record) = finished(self.at, self.level, &self.target, &self.line) else {
            return;
        };
        publish(record);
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
        seq: NEXT_SEQ.fetch_add(1, Ordering::Relaxed),
        at,
        source: source_of(target),
        level,
        target: target.to_owned(),
        message: message.to_owned(),
    })
}

/// Opts the calling thread in to the process-wide bus for this test process. Only compiled with
/// the `test-support` feature, so shipped binaries have no such switch.
#[cfg(feature = "test-support")]
pub fn begin_test_capture() {
    test_support::begin();
}

/// Queues a record in memory, hands it to the file thread when one is running, and asks for a
/// frame. Shared with the tests: it holds no global slot tied to an engine run.
fn publish(record: LogRecord) {
    #[cfg(feature = "test-support")]
    if !test_support::allowed() {
        return;
    }
    if let Ok(mut queued) = INBOX.lock() {
        queued.push(record.clone());
    }
    let sink = FILE_SINK.lock().ok().and_then(|slot| slot.clone());
    if let Some(sink) = sink {
        // Best-effort: a full channel (a stalled disk) drops the file line, not the in-memory
        // record, and a closed channel means the writer stopped after reporting its failure.
        let _ = sink.try_send(record);
    }
    // The waker is cloned out before it is called: it belongs to the app, and calling into foreign
    // code with our own lock held is how a deadlock starts.
    let wake = WAKER.lock().ok().and_then(|slot| slot.clone());
    if let Some(wake) = wake {
        wake();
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

// --- The rolling file sink -------------------------------------------------------------------

fn start_file_sink(dir: PathBuf) {
    let (tx, rx) = mpsc::sync_channel(FILE_CHANNEL_CAPACITY);
    let spawned = std::thread::Builder::new()
        .name("meshly-log-file".to_owned())
        .spawn(move || file_thread(dir, rx));
    match spawned {
        Ok(_) => {
            if let Ok(mut slot) = FILE_SINK.lock() {
                *slot = Some(tx);
            }
        }
        Err(error) => report_file_failure(format!("could not start the log writer thread: {error}")),
    }
}

fn file_thread(dir: PathBuf, rx: Receiver<LogRecord>) {
    let mut current_day: Option<i64> = None;
    let mut file: Option<File> = None;
    while let Ok(record) = rx.recv() {
        let (day, date) = date_of(record.at);
        if current_day != Some(day) || file.is_none() {
            let path = dir.join(format!("meshly-{date}.log"));
            match open_file(&dir, &path) {
                Ok(opened) => {
                    file = Some(opened);
                    current_day = Some(day);
                    cleanup_old(&dir, day);
                }
                Err(error) => {
                    report_file_failure(format!("could not open {}: {error}", path.display()));
                    return;
                }
            }
        }
        let line = file_line(&record);
        if let Some(file) = file.as_mut()
            && let Err(error) = file.write_all(line.as_bytes())
        {
            report_file_failure(format!("could not write the log file: {error}"));
            return;
        }
    }
}

fn open_file(dir: &Path, path: &Path) -> io::Result<File> {
    std::fs::create_dir_all(dir)?;
    OpenOptions::new().create(true).append(true).open(path)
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

fn report_file_failure(reason: String) {
    if FILE_FAILED.swap(true, Ordering::Relaxed) {
        return;
    }
    // No file send here: the writer just failed, and this warning exists to reach the in-memory
    // log exactly once.
    let record = LogRecord {
        seq: NEXT_SEQ.fetch_add(1, Ordering::Relaxed),
        at: SystemTime::now(),
        source: LogSource::Engine,
        level: LogLevel::Warn,
        target: "meshly_engine::logs".to_owned(),
        message: format!("log file unavailable: {reason}"),
    };
    if let Ok(mut queued) = INBOX.lock() {
        queued.push(record);
    }
    let wake = WAKER.lock().ok().and_then(|slot| slot.clone());
    if let Some(wake) = wake {
        wake();
    }
}

/// The line the rolling file holds: RFC3339 UTC with milliseconds, the level padded to five
/// columns, then `target: message`.
fn file_line(record: &LogRecord) -> String {
    format!(
        "{} {:<5} {}: {}\n",
        rfc3339(record.at),
        level_name(record.level),
        record.target,
        record.message,
    )
}

fn rfc3339(at: SystemTime) -> String {
    let (_, date) = date_of(at);
    format!("{date}T{}Z", format_clock(at))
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
/// `settings.json`. The app normally calls [`install_without_file`] for tooling runs itself; this
/// is the production directory.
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
    use std::time::Duration;

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn a_level_maps_onto_the_panes_own() {
        assert_eq!(level_of(tracing::Level::ERROR), LogLevel::Error);
        assert_eq!(level_of(tracing::Level::WARN), LogLevel::Warn);
        assert_eq!(level_of(tracing::Level::INFO), LogLevel::Info);
        assert_eq!(level_of(tracing::Level::TRACE), LogLevel::Debug);
    }

    #[test]
    fn a_written_line_is_queued_and_wakes_the_frame() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let woke = std::sync::Arc::new(AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&woke);
        attach(std::sync::Arc::new(move || flag.store(true, Ordering::Relaxed)) as Waker);
        let _ = drain();

        let mut line = Line {
            level: LogLevel::Warn,
            target: "meshly_core_client::run".to_owned(),
            at: UNIX_EPOCH + Duration::from_millis(1_700_000_000_123),
            line: String::new(),
        };
        line.write_all(b"dialing\n").expect("a String cannot fail");
        drop(line);

        let records = drain();
        let record = records
            .iter()
            .find(|record| record.target == "meshly_core_client::run")
            .expect("the line is queued");
        assert_eq!(record.level, LogLevel::Warn);
        assert_eq!(record.source, LogSource::Core);
        assert_eq!(record.message, "dialing");
        assert_eq!(record.at, UNIX_EPOCH + Duration::from_millis(1_700_000_000_123));
        assert!(record.seq > 0);
        assert!(woke.load(Ordering::Relaxed), "the app is asked for a frame");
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
    fn the_drain_takes_every_queued_record() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _ = drain();
        engine(LogLevel::Info, "one");
        engine(LogLevel::Warn, "two");
        let records = drain();
        let messages: Vec<&str> = records
            .iter()
            .filter(|record| record.target == "meshly_engine")
            .map(|record| record.message.as_str())
            .collect();
        assert!(messages.contains(&"one"), "{messages:?}");
        assert!(messages.contains(&"two"), "{messages:?}");
        let seqs: Vec<u64> = records.iter().map(|record| record.seq).collect();
        let mut sorted = seqs.clone();
        sorted.sort_unstable();
        assert_eq!(seqs, sorted, "seq is monotonic");
        assert!(drain().is_empty(), "a drain empties the inbox");
    }

    #[test]
    fn the_file_line_is_utc_with_a_padded_level() {
        let record = LogRecord {
            seq: 1,
            at: UNIX_EPOCH + Duration::from_millis(1_577_880_000_123),
            source: LogSource::Core,
            level: LogLevel::Info,
            target: "meshly_core_client::run".to_owned(),
            message: "message".to_owned(),
        };
        assert_eq!(
            file_line(&record),
            "2020-01-01T12:00:00.123Z INFO  meshly_core_client::run: message\n"
        );
        assert_eq!(format_clock(record.at), "12:00:00.123");
    }

    #[test]
    fn a_log_file_name_round_trips_through_the_calendar() {
        let day = days_from_civil(2024, 2, 29);
        assert_eq!(civil_from_days(day), (2024, 2, 29));
        assert_eq!(parse_log_day("meshly-2024-02-29.log"), Some(day));
        assert_eq!(parse_log_day("other.log"), None);
        assert_eq!(parse_log_day("meshly-2024-13-01.log"), None);
    }
}
