//! The log pane's source: `meshly-core`'s own `tracing` lines, forwarded as [`EngineEvent::Log`].
//!
//! The Tauri client ran the core as a sidecar and read its stdout and stderr. In process there is
//! no stderr — but `meshly-core`'s libraries log through `tracing` throughout, and its binaries are
//! the only place that ever installed a subscriber. So the engine installs one, with a writer that
//! turns every event into an [`EngineEvent::Log`], and the app owns the ring buffer the pane draws.
//!
//! # The sink is a slot, not a subscriber per run
//!
//! `tracing`'s global subscriber can be set once per process, while the engine thread starts and
//! stops as often as the user likes. So the subscriber is installed on the first start and writes
//! into a slot: [`begin`] points the slot at the running engine's inbox, [`end`] empties it. With no
//! engine running the lines are dropped — a stopped engine has no pane to fill, and queueing them
//! would hand the next start a backlog from a previous run.
//!
//! If something else already installed a subscriber (an embedder, a test harness), [`begin`] says
//! so and the engine carries on without capture: the pane's header explains that the engine is not
//! publishing lines, rather than showing a stale or empty log that looks broken.

use std::fmt::Write as _;
use std::io;
use std::sync::{Arc, Mutex, OnceLock};

use rune::Waker;

use crate::{EngineEvent, LogLevel};

/// Where the installed subscriber writes: the inbox and waker of the engine that is running now.
#[derive(Clone)]
struct Sink {
    inbox: Arc<Mutex<Vec<EngineEvent>>>,
    waker: Arc<Mutex<Option<Waker>>>,
}

static SINK: Mutex<Option<Sink>> = Mutex::new(None);

/// The one install attempt. `None` until the first [`begin`]; `Err` holds the reason capture is
/// unavailable.
static INSTALLED: OnceLock<Result<(), String>> = OnceLock::new();

/// The default filter: everything `meshly-core` says at info, third-party crates only when they
/// complain. `RUST_LOG` overrides it, as it does for the CLI.
const DEFAULT_FILTER: &str = "meshly_core_client=info,meshly_core_common=info,meshly_core_server=info,iroh=warn";

/// Points the subscriber at this engine's inbox, installing it on the first call.
///
/// Returns the reason capture is unavailable when another `tracing` subscriber owns the process.
pub(crate) fn begin(inbox: &Arc<Mutex<Vec<EngineEvent>>>, waker: &Arc<Mutex<Option<Waker>>>) -> Result<(), String> {
    *SINK.lock().unwrap_or_else(|poison| poison.into_inner()) =
        Some(Sink { inbox: Arc::clone(inbox), waker: Arc::clone(waker) });
    INSTALLED.get_or_init(install).clone()
}

/// Stops forwarding: the next start re-points the slot at its own inbox.
pub(crate) fn end() {
    *SINK.lock().unwrap_or_else(|poison| poison.into_inner()) = None;
}

fn install() -> Result<(), String> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(DEFAULT_FILTER));
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(filter)
        // A pane shows text, not terminal escapes; the app decides how a level is coloured.
        .with_ansi(false)
        .with_writer(Writers)
        // The pane supplies the level column; the line itself is `target: message`, the shape a
        // reader can grep and hand back to whoever asked for the log.
        .with_level(false)
        .with_target(true)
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
        Line { level: LogLevel::Info, line: String::new() }
    }

    fn make_writer_for(&'a self, meta: &tracing::Metadata<'_>) -> Self::Writer {
        Line { level: level_of(*meta.level()), line: String::new() }
    }
}

struct Line {
    level: LogLevel,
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
        let Some((level, line)) = finished(self.level, &self.line) else {
            return;
        };
        let sink = SINK.lock().unwrap_or_else(|poison| poison.into_inner()).clone();
        if let Some(sink) = sink {
            emit(&sink, level, line);
        }
    }
}

/// One event's text as a line: the trailing newline `fmt` writes is not part of it, and a blank
/// event is not a line.
fn finished(level: LogLevel, text: &str) -> Option<(LogLevel, String)> {
    let line = text.trim_end();
    (!line.is_empty()).then(|| (level, line.to_owned()))
}

/// Queues one line and asks for a frame. Shared with the tests: it holds no global state, so the
/// tests can exercise it without racing the engine thread's own sink.
fn emit(sink: &Sink, level: LogLevel, line: String) {
    if let Ok(mut queued) = sink.inbox.lock() {
        queued.push(EngineEvent::Log { level, line });
    }
    // The waker is cloned out before it is called: it belongs to the app, and calling into foreign
    // code with our own lock held is how a deadlock starts.
    let wake = sink.waker.lock().ok().and_then(|slot| slot.clone());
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    #[test]
    fn a_level_maps_onto_the_panes_own() {
        assert_eq!(level_of(tracing::Level::ERROR), LogLevel::Error);
        assert_eq!(level_of(tracing::Level::WARN), LogLevel::Warn);
        assert_eq!(level_of(tracing::Level::INFO), LogLevel::Info);
        assert_eq!(level_of(tracing::Level::TRACE), LogLevel::Debug);
    }

    #[test]
    fn a_written_line_is_queued_and_wakes_the_frame() {
        // A local sink, not the process-wide one: other tests start engines in parallel.
        let inbox = Arc::new(Mutex::new(Vec::new()));
        let woke = Arc::new(Mutex::new(false));
        let flag = Arc::clone(&woke);
        let waker = Arc::new(Mutex::new(Some(Arc::new(move || *flag.lock().expect("flag") = true) as Waker)));
        let sink = Sink { inbox: Arc::clone(&inbox), waker };

        let mut line = Line { level: LogLevel::Warn, line: String::new() };
        line.write_all(b"meshly_core_client::run: dialing\n").expect("a String cannot fail");
        let (level, text) = finished(line.level, &line.line).expect("a line");
        emit(&sink, level, text);

        assert_eq!(
            inbox.lock().expect("inbox").as_slice(),
            &[EngineEvent::Log {
                level: LogLevel::Warn,
                line: "meshly_core_client::run: dialing".to_owned()
            }]
        );
        assert!(*woke.lock().expect("woke"), "the app is asked for a frame");
    }

    #[test]
    fn a_blank_event_is_not_a_line() {
        assert_eq!(finished(LogLevel::Info, "\n"), None);
        assert_eq!(finished(LogLevel::Info, "  "), None);
        assert_eq!(
            finished(LogLevel::Info, "meshly_core_client: hello\n"),
            Some((LogLevel::Info, "meshly_core_client: hello".to_owned()))
        );
    }
}
