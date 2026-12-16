//! Diagnostics telemetry for `meshly-desktop`.
//!
//! **One thread, no session, no identifiers.** A [`Telemetry`] handle is held by `State`; it owns
//! a [`rune::task::serve`] worker (`meshly-telemetry`) with its own tokio runtime and a **separate,
//! cookieless** `reqwest::Client` — diagnostics never carry the account session that
//! `meshly-net`'s jar holds. Nothing in this crate ever blocks or awaits on a frame thread.
//!
//! # What is collected
//!
//! Five event kinds, and nothing else:
//!
//! | `t` | carries |
//! |---|---|
//! | `session` | one per process start; the denominator for version distribution |
//! | `panic` | a scrubbed message, `file.rs:line` (basename only), `main` or `worker` |
//! | `error` | a closed `(src, code)` pair, an occurrence count, a scrubbed short detail |
//! | `timing` | a closed set of named durations in milliseconds, `ok`, optional `via` |
//! | `usage` | **counts only** for a closed set of feature keys, with no timestamps |
//!
//! # The one persistent identifier
//!
//! [`crate`]'s `install` id is the **only** persistent identifier in the whole system. It is a
//! random UUID v4 created once and stored in the desktop app's JSON document by `meshly-store` —
//! the crate that owns the filesystem; this crate only ever receives the string. It is never
//! derived from the Iroh NodeID, the identity key, the machine or the account. The server
//! deduplicates version distribution by it, so a device that starts the app twice is one device,
//! not two. Opting out (`MESHLY_DIAGNOSTICS=0`, or the Preferences row) stops every request, so
//! `install` is never sent either.
//!
//! # Red lines
//!
//! * No NodeID, service name, `shared_secret`, group token, pairing payload, account or user id,
//!   e-mail, IP address, port, absolute path, file contents or tunnel traffic, in any field.
//! * **The engine's error prose is never sent.** `meshly-core` writes names into its messages
//!   (`expose "photos": …`, `duplicate service name: …`), so an `engine.control` or
//!   `engine.consumer` error carries the `(src, code)` pair and an empty `detail`. Free text exists
//!   only for `net`, `updater` and `store`, and even there it is scrubbed before it is queued.
//!   Do not add a detail to the two engine sources: the code is the signal.
//! * A free-text field is scrubbed ([`scrub`]) before it is queued, not on the way out.
//! * Usage keys are compile-time constants ([`kinds::usage`]); anything else is dropped here.
//! * Telemetry failures are silent: a log-pane [`Event`] at most, never a dialog, never a frame.
//! * No disk spool, no retry storm: a failed chunk is dropped and counted.
//! * A queued flush is split into ordered requests within the shared `/api/telemetry` limits
//!   (`tests/contracts/telemetry-limits.json`): no request exceeds the event cap or the row cap,
//!   where a `session`, `panic`, `error` or `timing` event is one row and a `usage` event is one
//!   row per key in its `n` map. An event that alone exceeds a cap is dropped and counted, never
//!   sent.
//!
//! # Wiring
//!
//! `crates/app` translates its own `EngineEvent` / `meshly-net` / `meshly-updater` /
//! `meshly-store` observations into [`Telemetry::usage`], [`Telemetry::error`] and
//! [`Telemetry::timing`] calls. The updater and store workers report their own durations through
//! the process-wide [`record_timing`] / [`record_error`] helpers so they need no handle on the UI's
//! `State`.

#![forbid(unsafe_code)]

pub mod kinds;
pub mod limits;
mod panic_hook;
pub mod scrub;
mod wire;
mod worker;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use rune::Waker;

use crate::kinds::{ErrorCode, ErrorSrc, Timing, Via};

pub use panic_hook::{install_panic_hook, set_crash_record_sink};
pub use wire::AppInfo;

/// Default ingest origin, mirroring the placeholder `meshly-net` falls back to.
///
/// The app never relies on this: it points the worker at the origin it actually talks to
/// (`Telemetry::set_base_url`). The constant exists so the crate is usable on its own in a test and
/// so the two crates cannot drift to different defaults. Production origins are injected at build
/// time via `MESHLY_DEFAULT_WEB_URL`; the committed fallback is an inert `.invalid` placeholder.
pub const DEFAULT_BASE_URL: &str = match option_env!("MESHLY_DEFAULT_WEB_URL") {
    Some(url) => url,
    None => "https://meshly.invalid",
};

/// The environment variable that turns diagnostics off at startup.
pub const OPT_OUT_ENV: &str = "MESHLY_DIAGNOSTICS";

/// Where the user's opt-out preference lives in the store document (`None` = enabled).
pub const ENABLED_KEY: &str = "diagnostics";

/// Everything that can be tuned, with the spec's defaults.
#[derive(Clone, Debug)]
pub struct Options {
    pub base_url: String,
    /// Whether the worker starts enabled. [`Telemetry::from_env`] clears it for an opt-out.
    pub enabled: bool,
    /// Flush at this many queued events …
    pub flush_events: usize,
    /// … or after this long.
    pub flush_interval: Duration,
    /// How often the usage accumulator becomes one `usage` event.
    pub usage_interval: Duration,
    /// One request's ceiling.
    pub request_timeout: Duration,
    /// Session cap; the oldest event is dropped.
    pub max_events: usize,
    /// Distinct usage keys per session.
    pub max_usage_keys: usize,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            base_url: DEFAULT_BASE_URL.to_owned(),
            enabled: true,
            flush_events: 20,
            flush_interval: Duration::from_secs(30),
            usage_interval: Duration::from_secs(300),
            request_timeout: Duration::from_secs(5),
            max_events: limits::limits().max_events_per_request,
            max_usage_keys: limits::limits().max_usage_keys_per_event,
        }
    }
}

/// What the worker tells the app (for the log only — never a dialog).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A request landed.
    Flushed { events: usize },
    /// A request was dropped. The message is the transport's own; it has already been scrubbed of
    /// anything the URL could contain.
    FlushFailed(String),
}

/// Commands queued from the frame thread to the telemetry worker.
#[derive(Debug)]
pub(crate) enum Command {
    Session,
    Install(Option<String>),
    Usage(&'static str),
    Error {
        src: ErrorSrc,
        code: ErrorCode,
        detail: String,
    },
    Timing {
        name: Timing,
        ms: u64,
        ok: bool,
        via: Option<Via>,
    },
    Panic {
        location: String,
        msg: String,
        thread: &'static str,
        ack: Option<mpsc::SyncSender<()>>,
    },
    Flush {
        ack: Option<mpsc::SyncSender<()>>,
    },
    Shutdown {
        ack: Option<mpsc::SyncSender<()>>,
    },
    SetEnabled(bool),
}

/// Hard bound on queued telemetry commands and on events waiting for the frame thread.
const TELEMETRY_JOB_CAPACITY: usize = 1024;
const TELEMETRY_EVENT_CAPACITY: usize = 256;

struct Link {
    jobs: mpsc::SyncSender<Command>,
    enabled: Arc<AtomicBool>,
    inbox: Arc<Mutex<Vec<Event>>>,
}

/// The process-wide sink the panic hook and the updater/store workers report through. The first
/// [`Telemetry`] handle to start a worker installs it; a second one replaces it. With no handle
/// (a unit test, a headless tooling run) every helper is a no-op.
static SINK: Mutex<Option<std::sync::Weak<Link>>> = Mutex::new(None);

fn with_link(f: impl FnOnce(&Link)) {
    let _ = with_link_result(f);
}

/// Like [`with_link`], but tells the caller whether a live link was found.
fn with_link_result<T>(f: impl FnOnce(&Link) -> T) -> Option<T> {
    let slot = SINK.lock().ok()?;
    let link = slot.as_ref().and_then(std::sync::Weak::upgrade)?;
    Some(f(&link))
}

fn send_global(command: Command) {
    with_link(|link| {
        if link.enabled.load(Ordering::Relaxed) {
            let _ = link.jobs.try_send(command);
        }
    });
}

/// The handle `State` owns. Cheap to construct; the thread, runtime and HTTP client appear on the
/// first command, which the app sends from `setup` (never in `init`, before the window is up).
pub struct Telemetry {
    app: AppInfo,
    options: Options,
    enabled: bool,
    link: Option<Arc<Link>>,
    /// The install id and the session event, held until a worker exists. A disabled install never
    /// starts a thread at all, so a `cargo test` run spawns no telemetry worker.
    pending_install: Option<Option<String>>,
    pending_session: bool,
    /// The ingest origin, shared with the worker so `set_base_url` takes effect on the next flush
    /// without a restart.
    base_url: Arc<Mutex<String>>,
    /// The frame waker, held on the handle so attaching while disabled stores the waker without
    /// starting a worker thread.
    waker: Arc<Mutex<Option<Waker>>>,
}

impl std::fmt::Debug for Telemetry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Telemetry")
            .field("app", &self.app)
            .field("enabled", &self.enabled)
            .finish_non_exhaustive()
    }
}

impl Telemetry {
    pub fn new(app: AppInfo, options: Options) -> Telemetry {
        let enabled = options.enabled;
        let base_url = Arc::new(Mutex::new(options.base_url.clone()));
        Telemetry {
            app,
            options,
            enabled,
            link: None,
            pending_install: None,
            pending_session: false,
            base_url,
            waker: Arc::new(Mutex::new(None)),
        }
    }

    /// The app's default: [`Options::default`], with [`OPT_OUT_ENV`] honoured.
    pub fn from_env(app: AppInfo) -> Telemetry {
        Telemetry::new(
            app,
            Options {
                enabled: !opted_out(),
                ..Options::default()
            },
        )
    }

    /// Points the next worker at `base_url` (tests use a loopback server).
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Telemetry {
        let base_url = base_url.into();
        self.options.base_url = base_url.clone();
        self.base_url = Arc::new(Mutex::new(base_url));
        self
    }

    /// Points a *running* worker at another origin: the app calls this when the Preferences
    /// connection changes, so diagnostics follow the same meshly-web the rest of the app talks to
    /// instead of the build's default. The next flush uses it; a custom origin with no
    /// `/api/telemetry` answers 404 and the failed chunk is dropped, silently.
    pub fn set_base_url(&mut self, base_url: impl Into<String>) {
        let base_url = base_url.into();
        self.options.base_url = base_url.clone();
        if let Ok(mut slot) = self.base_url.lock() {
            *slot = base_url;
        }
    }

    /// The origin the worker posts to right now (`set_base_url` updates it).
    pub fn base_url(&self) -> String {
        self.base_url
            .lock()
            .map(|url| url.clone())
            .unwrap_or_else(|_| self.options.base_url.clone())
    }

    /// The `install` id from the store document. It is the only persistent identifier this crate
    /// knows, and it is never derived here: the caller hands it over.
    pub fn install(&mut self, id: impl Into<Option<String>>) {
        let id = id.into();
        if self.link.is_some() {
            self.send(Command::Install(id));
        } else {
            self.pending_install = Some(id);
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Test seam: whether a worker thread has been linked.
    #[doc(hidden)]
    pub fn has_worker(&self) -> bool {
        self.link.is_some()
    }

    /// Turns diagnostics on or off. Off clears the queue and usage accumulator, so nothing
    /// collected before the switch is ever sent.
    pub fn set_enabled(&mut self, on: bool) {
        self.enabled = on;
        if self.link.is_none() {
            if !on {
                // Nothing was ever queued: drop what was waiting for a worker.
                self.pending_install = None;
                self.pending_session = false;
            }
            return;
        }
        self.send(Command::SetEnabled(on));
        if on {
            self.replay_pending();
        }
    }

    /// One event per process start. Send it from `setup`, after the install id landed.
    pub fn session(&mut self) {
        if !self.enabled {
            return;
        }
        if self.link.is_some() {
            self.send(Command::Session);
        } else {
            self.pending_session = true;
        }
    }

    pub fn usage(&mut self, key: &'static str) {
        if self.enabled && kinds::usage::is_known(key) {
            self.send(Command::Usage(key));
        }
    }

    pub fn error(&mut self, src: ErrorSrc, code: ErrorCode, detail: impl Into<String>) {
        if self.enabled && code.allows(src) {
            self.send(Command::Error {
                src,
                code,
                detail: detail.into(),
            });
        }
    }

    pub fn timing(&mut self, name: Timing, ms: u64, ok: bool, via: Option<Via>) {
        if self.enabled {
            self.send(Command::Timing {
                name,
                ms,
                ok,
                via: via.filter(|_| name.allows_via()),
            });
        }
    }

    /// Asks for everything queued (including the usage accumulator) to go out now, without waiting.
    pub fn flush(&mut self) {
        self.send(Command::Flush { ack: None });
    }

    /// Quit path: flush the accumulator and the queue. Best effort, never blocks a frame.
    pub fn shutdown(&mut self) {
        self.send(Command::Shutdown { ack: None });
    }

    /// Drains what the worker reported. Never blocks.
    pub fn poll(&mut self) -> Vec<Event> {
        let Some(link) = self.link.as_ref() else {
            return Vec::new();
        };
        link.inbox
            .lock()
            .map(|mut queued| std::mem::take(&mut *queued))
            .unwrap_or_default()
    }

    /// Attaches Rune's frame waker. Safe to call again after a live edit.
    ///
    /// A disabled handle stores the waker but starts no thread: an opted-out or self-hosted
    /// install has no telemetry worker at all until diagnostics are actually enabled and used.
    pub fn attach(&mut self, waker: Waker) {
        if let Ok(mut slot) = self.waker.lock() {
            *slot = Some(waker);
        }
        if self.enabled && self.link.is_none() {
            self.ensure_link();
        }
    }

    fn send(&mut self, command: Command) {
        // The switch itself must reach a live worker when turning off; everything else is
        // diagnostics traffic and is dropped before a thread can be created while disabled.
        if !self.enabled && !matches!(command, Command::SetEnabled(_)) {
            return;
        }
        if self.link.is_none() {
            if !self.enabled {
                return;
            }
            self.ensure_link();
        }
        if let Some(link) = self.link.as_ref() {
            let _ = link.jobs.try_send(command);
        }
    }

    fn ensure_link(&mut self) {
        if self.link.is_some() || !self.enabled {
            return;
        }
        let inbox = Arc::new(Mutex::new(Vec::new()));
        let waker = Arc::clone(&self.waker);
        let shared = worker::Shared::new(
            self.app.clone(),
            self.options.clone(),
            Arc::clone(&self.base_url),
            self.enabled,
            Arc::clone(&inbox),
            Arc::clone(&waker),
        );
        let enabled = Arc::clone(&shared.enabled);
        let (jobs, jobs_rx) = mpsc::sync_channel(TELEMETRY_JOB_CAPACITY);
        let mut worker = worker::Worker::new(shared);
        let served = rune::task::serve(worker::THREAD, jobs_rx, move |command: Command| {
            worker.handle(command);
            std::ops::ControlFlow::Continue(())
        });
        if served.is_err() {
            return;
        }
        let link = Arc::new(Link {
            jobs,
            enabled,
            inbox,
        });
        if let Ok(mut slot) = SINK.lock() {
            *slot = Some(Arc::downgrade(&link));
        }
        self.link = Some(link);
        // The install id and the session event come first, in that order, whatever command
        // happened to start the worker.
        self.replay_pending();
    }

    /// Sends what was waiting for a worker: `install` before `session`, so the server always sees
    /// the id a session belongs to.
    fn replay_pending(&mut self) {
        if !self.enabled {
            return;
        }
        let Some(link) = self.link.as_ref() else {
            return;
        };
        if let Some(id) = self.pending_install.take() {
            let _ = link.jobs.try_send(Command::Install(id));
        }
        if std::mem::take(&mut self.pending_session) {
            let _ = link.jobs.try_send(Command::Session);
        }
    }
}

impl Drop for Telemetry {
    fn drop(&mut self) {
        if let Some(link) = self.link.as_ref() {
            let _ = link.jobs.try_send(Command::Shutdown { ack: None });
        }
    }
}

/// `MESHLY_DIAGNOSTICS=0` / `off` / `false` disables everything at startup.
pub fn opted_out() -> bool {
    match std::env::var(OPT_OUT_ENV) {
        Ok(raw) => matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "0" | "off" | "false" | "no"
        ),
        Err(_) => false,
    }
}

/// Queues one event for the app and asks for a frame. The waker is cloned out before it is called:
/// calling into foreign code while holding our own lock is how a deadlock starts.
pub(crate) fn deliver(inbox: &Mutex<Vec<Event>>, waker: &Mutex<Option<Waker>>, event: Event) {
    if let Ok(mut queued) = inbox.lock() {
        if queued.len() >= TELEMETRY_EVENT_CAPACITY {
            queued.remove(0);
        }
        queued.push(event);
    }
    let wake = waker.lock().ok().and_then(|slot| slot.clone());
    if let Some(wake) = wake {
        wake();
    }
}

// --- Process-wide helpers for the updater / store / net workers --------------------------------

/// Records one usage count without a [`Telemetry`] handle (used by workers that have no frame).
pub fn record_usage(key: &'static str) {
    if kinds::usage::is_known(key) {
        send_global(Command::Usage(key));
    }
}

/// Records one error without a [`Telemetry`] handle.
pub fn record_error(src: ErrorSrc, code: ErrorCode, detail: impl Into<String>) {
    if code.allows(src) {
        send_global(Command::Error {
            src,
            code,
            detail: detail.into(),
        });
    }
}

/// Records one duration without a [`Telemetry`] handle.
pub fn record_timing(name: Timing, ms: u64, ok: bool, via: Option<Via>) {
    send_global(Command::Timing {
        name,
        ms,
        ok,
        via: via.filter(|_| name.allows_via()),
    });
}

/// Asks for a flush without a [`Telemetry`] handle.
pub fn request_flush() {
    send_global(Command::Flush { ack: None });
}

/// The panic hook calls this: queue the panic and wait up to two seconds for the queued batches to
/// land, because a panicking process may exit before an asynchronous flush would ever run.
pub(crate) fn record_panic(msg: &str, location: &str, thread: &'static str) {
    // Only wait when there is a live worker that will actually send something. A headless run,
    // `cargo test`, an opted-out install, or a panic before `setup` has no link (or has one that
    // is disabled), and a crash there must not be delayed by a second for nothing.
    let pending = with_link_result(|link| {
        if !link.enabled.load(Ordering::Relaxed) {
            return None;
        }
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        let sent = link.jobs.try_send(Command::Panic {
            location: location.to_owned(),
            msg: msg.to_owned(),
            thread,
            ack: Some(ack_tx),
        });
        sent.is_ok().then_some(ack_rx)
    });
    let Some(ack_rx) = pending.flatten() else {
        return;
    };
    // Two seconds is the ceiling: a hung endpoint delays the panic message, never the exit.
    let _ = ack_rx.recv_timeout(Duration::from_secs(2));
}

/// Milliseconds between two [`Instant`]s, saturated to `u64`.
pub fn elapsed_ms(from: Instant, to: Instant) -> u64 {
    u64::try_from(to.saturating_duration_since(from).as_millis()).unwrap_or(u64::MAX)
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_event_inbox_is_bounded_and_keeps_the_newest_failure() {
        let inbox = Arc::new(Mutex::new(Vec::new()));
        let waker = Arc::new(Mutex::new(None));
        for index in 0..(TELEMETRY_EVENT_CAPACITY + 20) {
            deliver(&inbox, &waker, Event::FlushFailed(format!("failure-{index}")));
        }
        let queued = inbox.lock().expect("inbox");
        assert!(queued.len() <= TELEMETRY_EVENT_CAPACITY, "{}", queued.len());
        assert_eq!(
            queued.last(),
            Some(&Event::FlushFailed(format!(
                "failure-{}",
                TELEMETRY_EVENT_CAPACITY + 19
            )))
        );
    }
}
