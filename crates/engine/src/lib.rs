//! The engine: the typed command/event surface between the desktop UI and `meshly-core`, plus the
//! thread that runs `meshly-core` **in process**.
//!
//! This crate is the only place in the tree that names `meshly-core`. `app` sees [`Command`],
//! [`EngineEvent`], [`Phase`], [`EngineStatus`] and the [`Engine`] handle; it never names a
//! meshly-core type, never reads `identity.key`, and never opens a socket.
//!
//! # Shape
//!
//! ```text
//! UI thread (Rune, one frame at a time)
//!   │  Engine::start / stop / send(Command)         ▲  Engine::poll drains EngineEvent
//!   ▼                                              │  (woken by the Waker from AppSpec::setup)
//! rune::task::serve thread, named meshly-engine
//!   │  loads the identity through meshly-core, then drives
//!   ▼
//! tokio runtime (its own threads) ── meshly_core_client::run(config, cancel, events)
//!   │                                    │
//!   └── try_send(ClientEvent) ───────────┘   translated into EngineEvent, one wake per batch
//! ```
//!
//! * **The UI thread never blocks.** `start`, `stop`, `send` push a `Send` value onto a
//!   `std::sync::mpsc` channel and return; `poll` drains a queue of already-translated events.
//!   The identity read, the iroh endpoint and every dial happen on the engine thread.
//! * **One frame per batch.** The engine thread pushes into [`Engine`]'s inbox and calls the
//!   Rune waker once per event; `poll` takes the whole queue in one go, so a burst of status
//!   changes costs one frame.
//! * **Status is authoritative, phase is not replayable.** `meshly-core` pushes into a bounded
//!   channel with `try_send`: a dropped snapshot is fine (the next one is whole), a dropped phase
//!   is not. The channel is therefore sized for bursts ([`CLIENT_EVENT_BUFFER`]).
//! * **Identity is meshly-core's.** [`node_id`] is the same call the CLI's `id` makes, so the
//!   NodeID the Overview card shows is the string `meshly-core-client id` prints for the same
//!   identity file — including generating and persisting it on first run. That form is 64-char
//!   lowercase hex (iroh prints public keys as hex); `meshly-core-client id --base32` prints the
//!   unpadded base32 form of the same key, and the engine accepts either wherever a NodeID is
//!   read back in.
//!
//! # What M1 does and does not do
//!
//! There is no sign-in and no settings screen yet, so nothing supplies a control plane (a server
//! NodeID plus a group token). [`EngineConfig::control`] is `None` in the app; the engine then
//! loads the identity, reports [`Phase::Running`] with the real NodeID and a control phase of
//! [`ControlPhase::NotConfigured`], and dials nothing. A configured control plane runs the whole
//! `meshly_core_client::run` loop in process — the same path M4's sign-in will use.
//!
//! The status plumbing is real end to end even though the Services rows that draw it are M2:
//! [`EngineStatus`] carries the control-plane session and one row per consumer with its phase,
//! transport, bound port and last error.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use rune::Waker;

use meshly_core_client as core_client;

/// How many `ClientEvent`s the engine thread may queue for the UI before `meshly-core` drops
/// them. Upstream asks embedders for a generous buffer: a dropped `Status` is recoverable (the
/// next snapshot carries everything), a dropped `Phase` is not replayed.
const CLIENT_EVENT_BUFFER: usize = 256;

/// The serve thread's name (visible in a sampling profiler and in `sample`/`perf` output).
const ENGINE_THREAD: &str = "meshly-engine";

/// The tokio runtime's worker threads. Named apart from the serve thread so neither is mistaken
/// for the frame thread.
const IO_THREAD: &str = "meshly-engine-io";

// --- Identity ---------------------------------------------------------------------------------

/// A failed identity read: a permissions problem, a truncated key, or no config directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityError(String);

impl IdentityError {
    pub fn message(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for IdentityError {}

/// This host's NodeID for `identity_path` (or meshly-core's default
/// `<config_dir>/meshly-core/identity.key` when `None`), in exactly the form `meshly-core-client
/// id` prints it (lowercase hex with iroh 1.x: `PublicKey`'s `Display`).
///
/// The same call [`Engine`] makes, so the GUI and the CLI cannot disagree: a missing identity is
/// generated and persisted here. Blocking (one file read); the app only calls it from the engine
/// thread, or in a test.
pub fn node_id(identity_path: Option<&Path>) -> Result<String, IdentityError> {
    core_client::node_id(identity_path).map_err(|error| IdentityError(format!("{error:#}")))
}

// --- Shared contract types --------------------------------------------------------------------

/// A meshly node identity: the public half of `identity.key`, rendered the way meshly-core prints
/// it for the CLI.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId(String);

impl NodeId {
    /// Wraps an already-formatted NodeID (the engine formats it; nothing else should).
    pub fn new(formatted: impl Into<String>) -> NodeId {
        NodeId(formatted.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Where a tunnel's bytes go once it is up: a direct QUIC path to the peer, or through the
/// relay server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Direct,
    Relay,
}

impl Transport {
    /// The i18n key suffix the UI uses for this transport.
    pub fn key(self) -> &'static str {
        match self {
            Transport::Direct => "direct",
            Transport::Relay => "relay",
        }
    }
}

/// The consumer half of one service: what the UI's row toggle turns on and off.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ConsumerPhase {
    /// Configured but not started, or stopped by the user.
    #[default]
    Idle,
    /// Resolving the peer and opening the tunnel.
    Dialing,
    /// Up; `local_port` says where it bound.
    Live,
    /// Last attempt failed. The UI keeps the row editable and shows the reason.
    Failed,
}

/// The engine's lifecycle, which is what the Overview card and the toolbar badge read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Phase {
    /// Nothing running. The state a fresh app starts in, and where `stop` leaves it.
    #[default]
    Stopped,
    /// Loading the identity (and, when a control plane is configured, binding the endpoint).
    Starting,
    /// Identity loaded. `node_id` is the identity the Overview card shows; whether the tunnel
    /// side is also up is [`ControlPhase`]'s answer, not this one's.
    Running { node_id: NodeId },
    /// Cancellation was observed; teardown is in progress.
    Stopping,
    /// Could not start, or the engine died. The string is the engine's own message.
    Failed(String),
}

impl Phase {
    pub fn node_id(&self) -> Option<&NodeId> {
        match self {
            Phase::Running { node_id } => Some(node_id),
            _ => None,
        }
    }

    /// Whether the engine is doing something: `start` is a no-op and Stop is offered in these.
    pub fn is_running(&self) -> bool {
        matches!(self, Phase::Starting | Phase::Running { .. })
    }
}

/// The dedupe key for a service row: the same `(id, service)` pair the Tauri client used, so a
/// cloud row and a direct row for one tunnel collapse into a single consumer toggle.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ServiceKey {
    pub id: String,
    pub service: String,
}

impl ServiceKey {
    pub fn new(id: impl Into<String>, service: impl Into<String>) -> ServiceKey {
        ServiceKey { id: id.into(), service: service.into() }
    }
}

/// Commands the UI sends to the engine. Every variant is `Send`, cheap to clone, and answered
/// by one or more [`EngineEvent`]s rather than a return value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Load (or create) the identity, and join the control plane if one is configured.
    Start,
    /// Leave the mesh and drop every tunnel. The identity stays on disk.
    Stop,
    /// Replace the service tables and (re)start the engine with them. The tables are this
    /// crate's own typed rows; `app` never names a meshly-core config type.
    Apply(Services),
    /// Turn one consumer row on or off.
    SetConsumer { key: ServiceKey, enabled: bool },
    /// Decode a pairing payload (pasted text or a decoded image) into direct-connection rows.
    PairText { payload: String },
    /// Decode a pairing image (file picker, drag-and-drop, or clipboard).
    PairImage { png: Vec<u8> },
}

/// Events the engine pushes to the UI. Batched per frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EngineEvent {
    Phase(Phase),
    /// The whole runtime status, replacing the previous one. Emitted once per actual change,
    /// plus once on start and once on stop; `meshly-core` never sends one on a timer.
    Status(EngineStatus),
    Consumer { key: ServiceKey, phase: ConsumerPhase, transport: Option<Transport>, local_port: Option<u16> },
    /// Byte counters for a live tunnel. M2 draws these as the row's `Live<T>` traffic line.
    Traffic { key: ServiceKey, up: u64, down: u64 },
    /// The config could not be built or did not validate, so nothing was started. The string is
    /// meshly-core's own message.
    ConfigError(String),
    /// A decoded pairing payload. `ignored` counts entries dropped because they described a dsh
    /// host, which this client deliberately does not offer (a fixed product decision).
    Paired { direct: usize, ignored: usize },
    /// A line for the log pane, already formatted by the engine.
    Log { level: LogLevel, line: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
}

// --- Status -----------------------------------------------------------------------------------

/// The control-plane session, as `meshly-core` reports it.
///
/// [`ControlPhase::NotConfigured`] is this crate's addition: no server NodeID and group token are
/// known (no sign-in yet), so nothing was dialled. The rest mirror `meshly-core`'s own states.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ControlPhase {
    /// No control plane in the config: the engine has nothing to register with.
    #[default]
    NotConfigured,
    /// Configured, not (yet) registered.
    Unregistered,
    /// Registering, or re-registering after a dropped session.
    Registering,
    /// The control plane accepted this host; consumers can resolve it.
    Registered,
    /// The session dropped and the engine is retrying with a backoff.
    Reconnecting,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ControlStatus {
    pub phase: ControlPhase,
    pub last_registered_at_ms: Option<i64>,
    pub last_heartbeat_at_ms: Option<i64>,
    /// The engine's message for the most recent failure, if the last transition failed.
    pub last_error: Option<String>,
}

/// One consumer row's state. Keyed by service name in [`EngineStatus::consumers`]: the control
/// plane reports a service by name, and M2 joins the `(id, service)` [`ServiceKey`] row onto it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConsumerStatus {
    pub phase: ConsumerPhase,
    /// The path the most recent successful dial took. The engine clears it on a non-live
    /// transition, so `None` means "not known right now", never "direct" by assumption.
    pub transport: Option<Transport>,
    /// The address the local forwarder actually bound (`local_bind` may have asked for port 0).
    pub local_addr: Option<String>,
    /// The port from `local_addr`, parsed once here so a view never parses an address.
    pub local_port: Option<u16>,
    /// `tcp` for a `[[consume]]` entry, `ssh` for an `[[ssh_forward]]` one.
    pub kind: Option<String>,
    pub last_attempt_at_ms: Option<i64>,
    pub last_success_at_ms: Option<i64>,
    pub last_error: Option<String>,
    pub forwarded_streams: u64,
}

/// Everything the status plumbing carries: the control plane plus one row per consumer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EngineStatus {
    pub control: ControlStatus,
    pub consumers: BTreeMap<String, ConsumerStatus>,
}

// --- Configuration ----------------------------------------------------------------------------

/// Where the engine's identity lives and which control plane to join.
///
/// M1 has one source for this: the app passes [`EngineConfig::default`], so `identity_path` is
/// meshly-core's own default and `control` is `None`. A test (or M4's sign-in) fills it in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EngineConfig {
    /// The identity key file. `None` means `<config_dir>/meshly-core/identity.key`, the path
    /// `meshly-core-client` uses — the GUI must not pick its own.
    pub identity_path: Option<PathBuf>,
    /// The control plane to join. `None` until the Preferences section (M2) or sign-in (M4)
    /// supplies one.
    pub control: Option<ControlPlane>,
    /// The service tables this run publishes and consumes (M2).
    pub services: Services,
}

/// The engine's five service tables, in this crate's own types. `app` fills these from its store;
/// [`root_config`] turns them into meshly-core's `RootConfig`, and the *table* a row lands in is
/// the encoding of its kind (`ssh` forward vs plain consume).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Services {
    /// `[[expose]]`: a local TCP service published to the group.
    pub expose: Vec<ExposeRow>,
    /// `[[static]]`: a local folder published over HTTP.
    pub statics: Vec<StaticRow>,
    /// `[[ssh]]`: a local sshd published to the group.
    pub ssh: Vec<SshRow>,
    /// `[[consume]]`: a peer's service forwarded to a local port.
    pub consume: Vec<ConsumeRow>,
    /// `[[ssh_forward]]`: a peer's SSH service forwarded to a local port.
    pub ssh_forward: Vec<SshForwardRow>,
}

impl Services {
    pub fn is_empty(&self) -> bool {
        self.expose.is_empty()
            && self.statics.is_empty()
            && self.ssh.is_empty()
            && self.consume.is_empty()
            && self.ssh_forward.is_empty()
    }
}

/// One `[[expose]]` row. Addresses stay strings here: the engine parses them, so `app` never
/// names a meshly-core type and a bad address surfaces as the engine's own message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExposeRow {
    pub name: String,
    pub local_addr: String,
    pub shared_secret: String,
}

/// One `[[static]]` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaticRow {
    pub name: String,
    pub root_dir: PathBuf,
    pub allow_directory_listing: bool,
    pub shared_secret: String,
}

/// One `[[ssh]]` row (provider side).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshRow {
    pub name: String,
    pub local_addr: String,
    pub shared_secret: String,
    pub user: Option<String>,
    pub keepalive_secs: Option<u64>,
}

/// One `[[consume]]` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsumeRow {
    pub name: String,
    pub local_bind: String,
    pub shared_secret: String,
}

/// One `[[ssh_forward]]` row (consumer side).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshForwardRow {
    pub name: String,
    pub local_bind: String,
    pub shared_secret: String,
    pub user: Option<String>,
    pub keepalive_secs: Option<u64>,
}

/// The test seam's sink: every [`BuiltTables`] the engine thread built, in order.
pub type SpySink = Arc<Mutex<Vec<BuiltTables>>>;

/// The worker thread's handle on that sink, installable after the thread started.
type SpySlot = Arc<Mutex<Option<SpySink>>>;

/// The tables the engine actually built, read back out of the `RootConfig` it handed to
/// `meshly_core_client::run`.
///
/// This is a **test seam**: it is recorded on the engine thread and read through
/// [`Engine::spy`], never rendered and never part of `State`, so a test can prove which table a
/// row landed in without the UI being able to fake it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BuiltTables {
    pub server_node_id: Option<String>,
    pub expose: Vec<String>,
    pub static_services: Vec<String>,
    pub ssh: Vec<String>,
    pub consume: Vec<String>,
    pub ssh_forward: Vec<String>,
    /// Whether `RootConfig::validate()` accepted it.
    pub validated: bool,
    /// Why it was rejected, when it was.
    pub error: Option<String>,
}

/// A control plane: the server's NodeID and the group token every client in the group shares.
#[derive(Clone, PartialEq, Eq)]
pub struct ControlPlane {
    /// The server's NodeID as meshly-web hands it out (base32 or 64-character hex).
    pub server_node_id: String,
    /// Shared group token. Never drawn, never logged: [`fmt::Debug`] prints `…` for it.
    pub group_token: String,
}

impl fmt::Debug for ControlPlane {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlPlane")
            .field("server_node_id", &self.server_node_id)
            .field("group_token", &"…")
            .finish()
    }
}

// --- The engine handle ------------------------------------------------------------------------

/// The engine handle the UI holds in its `State`.
///
/// Cheap to construct and cheap to call: everything slow lives on the serve thread. `poll` is the
/// only method that touches the UI thread's state, and it only moves already-translated events.
pub struct Engine {
    config: EngineConfig,
    phase: Phase,
    /// The identity's NodeID once it has been loaded. Kept across `stop`: the identity file is
    /// still on disk, and the card keeps showing it.
    node_id: Option<NodeId>,
    status: EngineStatus,
    /// The last config rejection, shown on the Services page until the next apply.
    config_error: Option<String>,
    /// Test seam: every [`BuiltTables`] the engine thread built, in order.
    spy: Option<SpySink>,
    link: Option<Link>,
}

/// The channel pair between the UI thread and the serve thread, created once and kept.
struct Link {
    jobs: mpsc::Sender<Job>,
    inbox: Arc<Mutex<Vec<EngineEvent>>>,
    waker: Arc<Mutex<Option<Waker>>>,
    /// The test seam's sink, shared with the worker thread.
    spy: SpySlot,
}

impl Link {
    fn send(&self, job: Job) -> bool {
        self.jobs.send(job).is_ok()
    }
}

/// What the UI thread asks the serve thread to do. `Send`, no references.
enum Job {
    Start(EngineConfig),
    /// Stop whatever is running, then start with these tables.
    Apply(EngineConfig),
    Stop,
}

impl Default for Engine {
    fn default() -> Self {
        Engine::new()
    }
}

impl fmt::Debug for Engine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Engine")
            .field("phase", &self.phase)
            .field("node_id", &self.node_id)
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

impl Engine {
    /// A stopped engine with no identity loaded and no thread yet: constructing one does no I/O.
    pub fn new() -> Engine {
        Engine {
            config: EngineConfig::default(),
            phase: Phase::Stopped,
            node_id: None,
            status: EngineStatus::default(),
            config_error: None,
            spy: None,
            link: None,
        }
    }

    /// Records every table the engine builds into `sink` (a test seam; nothing in `State` or a
    /// view can read it).
    pub fn spy(&mut self, sink: SpySink) {
        self.spy = Some(Arc::clone(&sink));
        if let Some(link) = self.link.as_ref()
            && let Ok(mut slot) = link.spy.lock()
        {
            *slot = Some(sink);
        }
    }

    /// The last config rejection, if the last apply could not start.
    pub fn config_error(&self) -> Option<&str> {
        self.config_error.as_deref()
    }

    /// Replaces the service tables and (re)starts the engine with them. (`Engine::apply` stays
    /// what it was in M1: applying one already-built event to the cached state.)
    ///
    /// A running engine is torn down first — `run` is cancelled and joined, so its endpoint and
    /// every consumer it opened are gone before the new config binds anything.
    pub fn apply_services(&mut self, services: Services) {
        self.config.services = services;
        self.config_error = None;
        let config = self.config.clone();
        if !self.send_job(Job::Apply(config)) {
            self.phase = Phase::Failed(FAILED_THREAD.to_owned());
            return;
        }
        self.phase = Phase::Starting;
    }

    /// The config the next [`Engine::start`] uses.
    pub fn config(&self) -> &EngineConfig {
        &self.config
    }

    /// Replaces the config. Takes effect on the next start; a running engine is left alone.
    pub fn configure(&mut self, config: EngineConfig) {
        self.config = config;
    }

    /// What the UI renders. Reads the cached phase only: never blocks.
    pub fn phase(&self) -> &Phase {
        &self.phase
    }

    /// The NodeID to show on the identity card, if the identity has been loaded.
    pub fn node_id(&self) -> Option<&NodeId> {
        self.node_id.as_ref()
    }

    /// The control plane and consumer status. Replaced wholesale by each `Status` event.
    pub fn status(&self) -> &EngineStatus {
        &self.status
    }

    /// Whether a start is in flight or done: the Overview button offers Stop in those phases.
    pub fn is_running(&self) -> bool {
        self.phase.is_running()
    }

    /// Attaches the waker `AppSpec::setup` hands the app, so an event from the engine thread can
    /// ask for a frame. Idempotent: `rune dev` re-runs `setup` after a live edit.
    pub fn attach(&mut self, waker: Waker) {
        self.ensure_link();
        if let Some(link) = self.link.as_ref()
            && let Ok(mut slot) = link.waker.lock()
        {
            *slot = Some(waker);
        }
    }

    /// Starts the engine (a no-op while one is starting, running or stopping).
    pub fn start(&mut self) {
        if self.is_running() {
            return;
        }
        let config = self.config.clone();
        if !self.send_job(Job::Start(config)) {
            self.phase = Phase::Failed(FAILED_THREAD.to_owned());
            return;
        }
        self.phase = Phase::Starting;
    }

    /// Stops the engine (a no-op when it is already stopped).
    ///
    /// This also fires while the handle says `Stopping` — a restart's teardown can leave the
    /// handle there while the worker is already bringing the *new* run up, and a Stop the user
    /// asked for in that window must not be dropped.
    pub fn stop(&mut self) {
        if matches!(self.phase, Phase::Stopped) {
            return;
        }
        self.phase = Phase::Stopping;
        if !self.send_job(Job::Stop) {
            self.phase = Phase::Stopped;
        }
    }

    /// Sends a command. `Start`, `Stop` and `Apply` are real; M3's pairing commands have no
    /// engine-side handler yet and are dropped rather than half-applied. `SetConsumer` is a
    /// toggle the store owns: M2 applies the whole table with [`Engine::apply`] instead of
    /// mutating one row of a running engine.
    pub fn send(&mut self, command: Command) {
        match command {
            Command::Start => self.start(),
            Command::Stop => self.stop(),
            Command::Apply(services) => self.apply_services(services),
            Command::SetConsumer { .. } | Command::PairText { .. } | Command::PairImage { .. } => {}
        }
    }

    /// Takes every event the engine thread has produced since the last call.
    ///
    /// Called from the app's `poll`, on the UI thread, between frames: it moves already-built
    /// values and never blocks. Returns whether anything changed.
    pub fn poll(&mut self) -> bool {
        let events = match self.link.as_ref() {
            Some(link) => link
                .inbox
                .lock()
                .map(|mut queued| std::mem::take(&mut *queued))
                .unwrap_or_default(),
            None => return false,
        };
        let mut changed = false;
        for event in events {
            changed |= self.apply_changed(event);
        }
        changed
    }

    /// Applies one event. Called from `poll`; public so a test can drive the state machine
    /// without a thread.
    pub fn apply(&mut self, event: EngineEvent) {
        let _ = self.apply_changed(event);
    }

    /// Drains events until the engine leaves [`Phase::Starting`]/[`Phase::Stopping`], or
    /// `timeout` elapses.
    ///
    /// For `--scene` and tests, which run before the first frame: `--snap` and `--tree` capture
    /// frame 0, so a scene that started the engine has to wait for the identity read instead of
    /// racing it. A view, a handler and `poll` must never call this.
    pub fn wait_settled(&mut self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            self.poll();
            if !matches!(self.phase, Phase::Starting | Phase::Stopping) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    fn apply_changed(&mut self, event: EngineEvent) -> bool {
        match event {
            EngineEvent::Phase(phase) => {
                let mut changed = self.phase != phase;
                // A stopped engine has no session and no rows, whatever arrived a moment earlier.
                // Doing this here rather than only on the worker thread makes the handle
                // self-consistent even when the engine's own final events and ours interleave.
                if matches!(phase, Phase::Stopped) {
                    let idle = idle_status(self.config.control.is_some());
                    changed |= self.status != idle;
                    self.status = idle;
                }
                if let Phase::Running { node_id } = &phase
                    && self.node_id.as_ref() != Some(node_id)
                {
                    self.node_id = Some(node_id.clone());
                    changed = true;
                }
                self.phase = phase;
                changed
            }
            EngineEvent::Status(status) => {
                let changed = self.status != status;
                self.status = status;
                changed
            }
            EngineEvent::Consumer { key, phase, transport, local_port } => {
                let row = self.status.consumers.entry(key.service).or_default();
                let changed = row.phase != phase || row.transport != transport;
                row.phase = phase;
                row.transport = transport;
                if local_port.is_some() {
                    row.local_port = local_port;
                }
                changed
            }
            // Traffic counts are per-frame `Live<T>` values (M2) and the rest arrive with the
            // milestones that render them; dropping them here keeps the state honest.
            EngineEvent::ConfigError(message) => {
                let changed = self.config_error.as_deref() != Some(message.as_str());
                self.config_error = Some(message);
                changed
            }
            EngineEvent::Traffic { .. } | EngineEvent::Paired { .. } | EngineEvent::Log { .. } => false,
        }
    }

    fn send_job(&mut self, job: Job) -> bool {
        self.ensure_link();
        self.link.as_ref().is_some_and(|link| link.send(job))
    }

    fn ensure_link(&mut self) {
        if self.link.is_some() {
            return;
        }
        let (jobs, jobs_rx) = mpsc::channel();
        let inbox = Arc::new(Mutex::new(Vec::new()));
        let waker = Arc::new(Mutex::new(None));
        let spy: SpySlot = Arc::new(Mutex::new(self.spy.clone()));
        let mut worker = Worker {
            inbox: Arc::clone(&inbox),
            waker: Arc::clone(&waker),
            spy: Arc::clone(&spy),
            runtime: None,
            running: None,
            control: false,
        };
        let served = rune::task::serve(ENGINE_THREAD, jobs_rx, move |job: Job| {
            worker.handle(job);
            ControlFlow::Continue(())
        });
        if served.is_ok() {
            self.link = Some(Link { jobs, inbox, waker, spy });
        }
    }
}

const FAILED_THREAD: &str = "the engine thread could not be started";

// --- The serve thread -------------------------------------------------------------------------

/// Everything the serve thread owns. Dropped when the UI drops the last [`Engine`] (the job
/// channel disconnects), which is where a quit without Stop cancels `run` and lets it close its
/// endpoint instead of being cancelled mid-flight by the runtime.
struct Worker {
    inbox: Arc<Mutex<Vec<EngineEvent>>>,
    waker: Arc<Mutex<Option<Waker>>>,
    /// The test seam's sink (see [`BuiltTables`]).
    spy: SpySlot,
    runtime: Option<tokio::runtime::Runtime>,
    running: Option<Running>,
    /// Whether the config this run started with named a control plane. Decides what
    /// [`ControlPhase`] a stopped engine reports.
    control: bool,
}

enum Running {
    /// The identity is loaded; no control plane is configured, so nothing is on the network.
    IdentityOnly,
    /// `meshly_core_client::run` is driving on our runtime.
    Tunnels {
        cancel: core_client::CancellationToken,
        /// Joins the `run` future; `Ok(())` after a clean teardown.
        driven: tokio::task::JoinHandle<Result<(), String>>,
        /// Drains `ClientEvent`s into the inbox until the engine closes its channel.
        pump: tokio::task::JoinHandle<()>,
    },
}

impl Worker {
    fn handle(&mut self, job: Job) {
        match job {
            Job::Start(config) => self.start(config, false),
            Job::Apply(config) => {
                // A restart must not leave the previous endpoint, thread or consumers behind:
                // `stop` cancels `run` and joins it before anything new binds.
                self.stop();
                self.start(config, true);
            }
            Job::Stop => self.stop(),
        }
    }

    fn start(&mut self, config: EngineConfig, apply: bool) {
        if self.running.is_some() {
            return;
        }
        self.emit(EngineEvent::Phase(Phase::Starting));
        self.control = config.control.is_some();
        let identity = match node_id(config.identity_path.as_deref()) {
            Ok(node_id) => NodeId::new(node_id),
            Err(error) => {
                self.emit(EngineEvent::Phase(Phase::Failed(error.to_string())));
                return;
            }
        };
        self.emit(EngineEvent::Phase(Phase::Running { node_id: identity }));
        self.emit(EngineEvent::Status(idle_status(self.control)));

        // `Start` with no control plane is M1's identity-only path: nothing to dial, nothing to
        // validate. `Apply` is a request to bring tunnels up, so it builds the tables and says
        // why it could not.
        if config.control.is_none() && !apply {
            self.running = Some(Running::IdentityOnly);
            return;
        }

        let root = match root_config(&config) {
            Ok(root) => root,
            Err(message) => {
                self.record(BuiltTables {
                    error: Some(message.clone()),
                    ..BuiltTables::default()
                });
                self.reject(message);
                return;
            }
        };
        let mut built = BuiltTables::from_root(&root);
        if apply {
            // An apply is a request to bring tunnels up, so the config has to be complete:
            // `validate()` is what says it is not (no control plane, no services, an empty
            // secret, a missing static root, a reserved service name …).
            if config.control.is_none() {
                built.error = Some(NO_CONTROL_PLANE.to_owned());
                self.record(built);
                self.reject(NO_CONTROL_PLANE.to_owned());
                return;
            }
            if let Err(error) = root.validate() {
                let message = format!("{error}");
                built.error = Some(message.clone());
                self.record(built);
                self.reject(message);
                return;
            }
            built.validated = true;
        }
        self.record(built);

        let Some(control) = config.control.clone() else {
            return;
        };

        if let Err(error) = self.ensure_runtime() {
            self.emit(EngineEvent::Phase(Phase::Failed(error)));
            return;
        }
        let handle = match self.runtime.as_ref() {
            Some(runtime) => runtime.handle().clone(),
            None => {
                self.emit(EngineEvent::Phase(Phase::Failed(FAILED_RUNTIME.to_owned())));
                return;
            }
        };

        let (events, mut received) = tokio::sync::mpsc::channel(CLIENT_EVENT_BUFFER);
        let inbox = Arc::clone(&self.inbox);
        let waker = Arc::clone(&self.waker);
        let pump = handle.spawn(async move {
            while let Some(event) = received.recv().await {
                if let Some(event) = translate(event) {
                    deliver(&inbox, &waker, event);
                }
            }
        });

        let cancel = core_client::CancellationToken::new();
        let token = cancel.clone();
        let _ = control;
        let driven = handle.spawn(async move {
            // `anyhow::Result` down to a `String` here: the UI shows the engine's message, and
            // this crate takes no dependency on `anyhow` for one type.
            core_client::run(root, token, events).await.map_err(|error| format!("{error:#}"))
        });
        self.running = Some(Running::Tunnels { cancel, driven, pump });
    }

    /// A config the engine would not accept: nothing was started, and the UI keeps the rows so
    /// the user can fix them and apply again.
    fn reject(&self, message: String) {
        self.emit(EngineEvent::ConfigError(message));
        self.emit(EngineEvent::Phase(Phase::Stopped));
    }

    fn record(&self, tables: BuiltTables) {
        let sink = self.spy.lock().ok().and_then(|slot| slot.clone());
        if let Some(sink) = sink
            && let Ok(mut recorded) = sink.lock()
        {
            recorded.push(tables);
        }
    }

    fn stop(&mut self) {
        let mut ending = EngineEvent::Phase(Phase::Stopped);
        match self.running.take() {
            None | Some(Running::IdentityOnly) => {}
            Some(Running::Tunnels { cancel, driven, pump }) => {
                        cancel.cancel();
                        let outcome = match self.runtime.as_ref() {
                    // Waits for `run` to abort and join its tasks and close the endpoint: the
                    // contract says nothing it started outlives that future.
                    Some(runtime) => {
                        let outcome = runtime.block_on(driven);
                        // The channel closes with `run`; this delivers the last events (including
                        // the engine's own Stopped) before the UI sees ours.
                        let _ = runtime.block_on(pump);
                        outcome
                    }
                    None => Ok(Ok(())),
                };
                ending = match outcome {
                    Ok(Ok(())) => EngineEvent::Phase(Phase::Stopped),
                    Ok(Err(message)) => EngineEvent::Phase(Phase::Failed(message)),
                    Err(error) => {
                        EngineEvent::Phase(Phase::Failed(format!("engine task: {error}")))
                    }
                };
            }
        }
        // A stopped engine has no session and no rows, whatever it reported a moment ago; a
        // failed one has no session either, so the control line never outlives the phase.
        self.emit(EngineEvent::Status(idle_status(self.control)));
        self.emit(ending);
    }

    fn ensure_runtime(&mut self) -> Result<(), String> {
        if self.runtime.is_some() {
            return Ok(());
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .thread_name(IO_THREAD)
            .enable_all()
            .build()
            .map_err(|error| format!("tokio runtime: {error}"))?;
        self.runtime = Some(runtime);
        Ok(())
    }

    fn emit(&self, event: EngineEvent) {
        deliver(&self.inbox, &self.waker, event);
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let Some(Running::Tunnels { cancel, driven, pump }) = self.running.take() else {
            return;
        };
        cancel.cancel();
        if let Some(runtime) = self.runtime.as_ref() {
            let _ = runtime.block_on(driven);
            let _ = runtime.block_on(pump);
        }
    }
}

const FAILED_RUNTIME: &str = "the engine runtime is unavailable";

/// Queues `event` for the UI thread and wakes it. Called on the engine thread (and on the tokio
/// runtime's threads by the pump task); never on the frame thread.
fn deliver(inbox: &Mutex<Vec<EngineEvent>>, waker: &Mutex<Option<Waker>>, event: EngineEvent) {
    if let Ok(mut queued) = inbox.lock() {
        queued.push(event);
    }
    // Clone the waker out before calling it: it belongs to the app, and calling into foreign
    // code with our own lock held is how a deadlock starts.
    let wake = waker.lock().ok().and_then(|slot| slot.clone());
    if let Some(wake) = wake {
        wake();
    }
}

fn idle_status(control: bool) -> EngineStatus {
    EngineStatus {
        control: ControlStatus {
            phase: if control { ControlPhase::Unregistered } else { ControlPhase::NotConfigured },
            ..ControlStatus::default()
        },
        consumers: BTreeMap::new(),
    }
}

/// The engine's own config type, built here and nowhere else: `app` never mirrors a field name.
///
/// The *table* is the encoding of a row's kind: a consumer row whose kind is `ssh` is already in
/// [`Services::ssh_forward`], a published SSH server in [`Services::ssh`]. `validate()` runs on
/// the result — M2 has services, so a config can now be complete — and its message is what the UI
/// shows when it is not.
fn root_config(config: &EngineConfig) -> Result<meshly_core_common::config::RootConfig, String> {
    use meshly_core_common::config as core_config;

    let services = &config.services;
    let mut root = core_config::RootConfig {
        common: core_config::CommonConfig {
            identity_path: config.identity_path.clone(),
            ..core_config::CommonConfig::default()
        },
        server_node_id: config.control.as_ref().map(|control| control.server_node_id.clone()),
        group_token: config.control.as_ref().map(|control| control.group_token.clone()),
        ..core_config::RootConfig::default()
    };

    for row in &services.expose {
        root.expose.push(core_config::ExposeConfig {
            name: row.name.clone(),
            local_addr: addr("expose", &row.name, &row.local_addr)?,
            shared_secret: row.shared_secret.clone(),
        });
    }
    for row in &services.statics {
        root.static_services.push(core_config::StaticConfig {
            name: row.name.clone(),
            root_dir: row.root_dir.clone(),
            allow_directory_listing: row.allow_directory_listing,
            shared_secret: row.shared_secret.clone(),
        });
    }
    for row in &services.ssh {
        root.ssh.push(core_config::SshExposeConfig {
            name: row.name.clone(),
            local_addr: addr("ssh", &row.name, &row.local_addr)?,
            shared_secret: row.shared_secret.clone(),
            keepalive_secs: row.keepalive_secs,
            user: row.user.clone(),
        });
    }
    for row in &services.consume {
        root.consume.push(core_config::ConsumeConfig {
            name: row.name.clone(),
            local_bind: addr("consume", &row.name, &row.local_bind)?,
            shared_secret: row.shared_secret.clone(),
        });
    }
    for row in &services.ssh_forward {
        root.ssh_forward.push(core_config::SshForwardConfig {
            name: row.name.clone(),
            local_bind: addr("ssh_forward", &row.name, &row.local_bind)?,
            shared_secret: row.shared_secret.clone(),
            keepalive_secs: row.keepalive_secs,
            user: row.user.clone(),
        });
    }
    Ok(root)
}

fn addr(table: &str, name: &str, raw: &str) -> Result<std::net::SocketAddr, String> {
    raw.parse::<std::net::SocketAddr>()
        .map_err(|_| format!("{table} {name:?}: {raw:?} is not a host:port address"))
}

impl BuiltTables {
    /// Reads the tables back out of the config the engine is about to run, so a test asserts on
    /// what meshly-core received rather than on what `app` asked for.
    fn from_root(root: &meshly_core_common::config::RootConfig) -> BuiltTables {
        BuiltTables {
            server_node_id: root.server_node_id.clone(),
            expose: root.expose.iter().map(|row| row.name.clone()).collect(),
            static_services: root.static_services.iter().map(|row| row.name.clone()).collect(),
            ssh: root.ssh.iter().map(|row| row.name.clone()).collect(),
            consume: root.consume.iter().map(|row| row.name.clone()).collect(),
            ssh_forward: root.ssh_forward.iter().map(|row| row.name.clone()).collect(),
            validated: false,
            error: None,
        }
    }
}

const NO_CONTROL_PLANE: &str =
    "no control plane: add a server NodeID and group token under Preferences → Self-hosted control plane";

// --- Translation from meshly-core --------------------------------------------------------------

/// One `ClientEvent` into the event the UI understands. `Registered` crosses as a status change,
/// not a phase: the phase already carries the NodeID, and a registration repeats on reconnect.
fn translate(event: core_client::ClientEvent) -> Option<EngineEvent> {
    match event {
        core_client::ClientEvent::Phase(phase) => translate_phase(phase).map(EngineEvent::Phase),
        core_client::ClientEvent::Status(status) => {
            Some(EngineEvent::Status(translate_status(status)))
        }
    }
}

fn translate_phase(phase: core_client::ClientPhase) -> Option<Phase> {
    match phase {
        core_client::ClientPhase::Starting => Some(Phase::Starting),
        core_client::ClientPhase::EndpointBound { node_id } => {
            Some(Phase::Running { node_id: NodeId::new(node_id) })
        }
        core_client::ClientPhase::Registered => None,
        core_client::ClientPhase::Stopping => Some(Phase::Stopping),
        core_client::ClientPhase::Stopped => Some(Phase::Stopped),
    }
}

fn translate_status(status: core_client::RuntimeSnapshot) -> EngineStatus {
    EngineStatus {
        control: ControlStatus {
            phase: translate_control(status.control.state),
            last_registered_at_ms: status.control.last_registered_at_ms,
            last_heartbeat_at_ms: status.control.last_heartbeat_at_ms,
            last_error: status.control.last_error,
        },
        consumers: status
            .consumers
            .into_iter()
            .map(|(name, row)| {
                let row = ConsumerStatus {
                    phase: translate_consumer(row.state),
                    transport: row.mode.as_deref().and_then(transport),
                    local_port: row.local_addr.as_deref().and_then(port),
                    local_addr: row.local_addr,
                    kind: row.kind,
                    last_attempt_at_ms: row.last_attempt_at_ms,
                    last_success_at_ms: row.last_success_at_ms,
                    last_error: row.last_error,
                    forwarded_streams: row.forwarded_streams,
                };
                (name, row)
            })
            .collect(),
    }
}

fn translate_control(state: core_client::ControlState) -> ControlPhase {
    match state {
        core_client::ControlState::Unregistered => ControlPhase::Unregistered,
        core_client::ControlState::Registering => ControlPhase::Registering,
        core_client::ControlState::Registered => ControlPhase::Registered,
        core_client::ControlState::Reconnecting => ControlPhase::Reconnecting,
    }
}

fn translate_consumer(state: core_client::ConsumerState) -> ConsumerPhase {
    match state {
        core_client::ConsumerState::Idle => ConsumerPhase::Idle,
        core_client::ConsumerState::Dialing => ConsumerPhase::Dialing,
        core_client::ConsumerState::Live => ConsumerPhase::Live,
        core_client::ConsumerState::Failed => ConsumerPhase::Failed,
    }
}

fn transport(mode: &str) -> Option<Transport> {
    match mode {
        "direct" => Some(Transport::Direct),
        "relay" => Some(Transport::Relay),
        _ => None,
    }
}

/// The port out of a bound address (`127.0.0.1:42871`, `[::1]:42871`). `None` for anything else,
/// so a view never has to parse an address itself.
fn port(addr: &str) -> Option<u16> {
    addr.rsplit_once(':')?.1.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_identity(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("meshly-engine-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir.join("identity.key")
    }

    fn snapshot(state: core_client::ControlState, mode: Option<&str>) -> core_client::RuntimeSnapshot {
        let mut consumers = BTreeMap::new();
        consumers.insert(
            "web".to_owned(),
            core_client::ConsumerStatus {
                state: core_client::ConsumerState::Live,
                kind: Some("tcp".to_owned()),
                mode: mode.map(str::to_owned),
                local_addr: Some("127.0.0.1:42871".to_owned()),
                last_error: Some("earlier".to_owned()),
                forwarded_streams: 3,
                ..core_client::ConsumerStatus::default()
            },
        );
        core_client::RuntimeSnapshot {
            control: core_client::ControlStatus {
                state,
                last_registered_at_ms: Some(7),
                ..core_client::ControlStatus::default()
            },
            consumers,
        }
    }

    #[test]
    fn a_fresh_engine_is_stopped_and_has_no_node_id() {
        let engine = Engine::new();
        assert_eq!(engine.phase(), &Phase::Stopped);
        assert!(engine.node_id().is_none(), "nothing is read before start");
        assert_eq!(engine.status().control.phase, ControlPhase::NotConfigured);
        assert!(!engine.is_running());
    }

    #[test]
    fn a_running_phase_carries_the_node_id_the_overview_shows() {
        let mut engine = Engine::new();
        engine.apply(EngineEvent::Phase(Phase::Running { node_id: NodeId::new("meshly-node") }));
        assert_eq!(engine.node_id().map(NodeId::as_str), Some("meshly-node"));
        assert!(engine.is_running());
    }

    #[test]
    fn the_node_id_survives_a_stop() {
        let mut engine = Engine::new();
        engine.apply(EngineEvent::Phase(Phase::Running { node_id: NodeId::new("meshly-node") }));
        engine.apply(EngineEvent::Phase(Phase::Stopped));
        assert_eq!(engine.phase(), &Phase::Stopped);
        assert_eq!(
            engine.node_id().map(NodeId::as_str),
            Some("meshly-node"),
            "the identity file is still there; the card keeps showing it"
        );
    }

    #[test]
    fn service_keys_dedupe_by_id_and_service() {
        let a = ServiceKey::new("dev-1", "web");
        let b = ServiceKey::new("dev-1", "web");
        let c = ServiceKey::new("dev-1", "ssh");
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn a_snapshot_becomes_the_whole_status() {
        let status = translate_status(snapshot(core_client::ControlState::Registering, Some("relay")));
        assert_eq!(status.control.phase, ControlPhase::Registering);
        assert_eq!(status.control.last_registered_at_ms, Some(7));
        let web = &status.consumers["web"];
        assert_eq!(web.phase, ConsumerPhase::Live);
        assert_eq!(web.transport, Some(Transport::Relay));
        assert_eq!(web.local_port, Some(42871));
        assert_eq!(web.kind.as_deref(), Some("tcp"));
        assert_eq!(web.forwarded_streams, 3);
        assert_eq!(web.last_error.as_deref(), Some("earlier"));
    }

    #[test]
    fn every_control_state_and_mode_translates() {
        for (state, phase) in [
            (core_client::ControlState::Unregistered, ControlPhase::Unregistered),
            (core_client::ControlState::Registering, ControlPhase::Registering),
            (core_client::ControlState::Registered, ControlPhase::Registered),
            (core_client::ControlState::Reconnecting, ControlPhase::Reconnecting),
        ] {
            assert_eq!(translate_control(state), phase);
        }
        assert_eq!(translate_consumer(core_client::ConsumerState::Idle), ConsumerPhase::Idle);
        assert_eq!(translate_consumer(core_client::ConsumerState::Dialing), ConsumerPhase::Dialing);
        assert_eq!(translate_consumer(core_client::ConsumerState::Live), ConsumerPhase::Live);
        assert_eq!(translate_consumer(core_client::ConsumerState::Failed), ConsumerPhase::Failed);
        assert_eq!(transport("direct"), Some(Transport::Direct));
        assert_eq!(transport("relay"), Some(Transport::Relay));
        assert_eq!(transport(""), None, "an unknown path is unknown, not direct");
    }

    #[test]
    fn a_bound_address_gives_up_its_port() {
        assert_eq!(port("127.0.0.1:42871"), Some(42871));
        assert_eq!(port("[::1]:42871"), Some(42871));
        assert_eq!(port("127.0.0.1:0"), Some(0));
        assert_eq!(port("unix:/tmp/socket"), None);
    }

    #[test]
    fn registered_is_a_status_change_not_a_phase() {
        assert_eq!(translate_phase(core_client::ClientPhase::Registered), None);
        assert_eq!(
            translate_phase(core_client::ClientPhase::EndpointBound { node_id: "n".to_owned() }),
            Some(Phase::Running { node_id: NodeId::new("n") })
        );
    }

    #[test]
    fn a_status_event_replaces_the_previous_one() {
        let mut engine = Engine::new();
        engine.apply(EngineEvent::Status(translate_status(snapshot(
            core_client::ControlState::Registering,
            Some("direct"),
        ))));
        assert_eq!(engine.status().consumers.len(), 1);
        engine.apply(EngineEvent::Status(idle_status(false)));
        assert_eq!(engine.status().control.phase, ControlPhase::NotConfigured);
        assert!(engine.status().consumers.is_empty(), "a stopped engine has no rows");
    }

    #[test]
    fn a_consumer_event_merges_by_service_name() {
        let mut engine = Engine::new();
        engine.apply(EngineEvent::Consumer {
            key: ServiceKey::new("dev-1", "web"),
            phase: ConsumerPhase::Dialing,
            transport: None,
            local_port: None,
        });
        engine.apply(EngineEvent::Consumer {
            key: ServiceKey::new("dev-1", "web"),
            phase: ConsumerPhase::Live,
            transport: Some(Transport::Direct),
            local_port: Some(8080),
        });
        let web = &engine.status().consumers["web"];
        assert_eq!(web.phase, ConsumerPhase::Live);
        assert_eq!(web.transport, Some(Transport::Direct));
        assert_eq!(web.local_port, Some(8080));
        assert_eq!(engine.status().consumers.len(), 1, "one row per service");
    }

    /// The engine's own end-to-end path, without a control plane: it loads the identity on its
    /// own thread, reports it, and stops cleanly when asked.
    #[test]
    fn the_engine_loads_its_identity_on_its_own_thread() {
        let identity = temp_identity("identity");
        let expected = node_id(Some(&identity)).expect("node id");

        let mut engine = Engine::new();
        engine.configure(EngineConfig { identity_path: Some(identity.clone()), ..EngineConfig::default() });
        engine.start();
        assert_eq!(engine.phase(), &Phase::Starting, "the UI reacts before the thread answers");
        assert!(engine.wait_settled(Duration::from_secs(10)), "the engine settles");

        assert_eq!(engine.node_id().map(NodeId::as_str), Some(expected.as_str()));
        assert_eq!(engine.status().control.phase, ControlPhase::NotConfigured);
        assert!(engine.is_running());

        engine.stop();
        assert!(engine.wait_settled(Duration::from_secs(10)));
        assert_eq!(engine.phase(), &Phase::Stopped);
        assert_eq!(engine.node_id().map(NodeId::as_str), Some(expected.as_str()));
        assert_eq!(engine.status().control.phase, ControlPhase::NotConfigured);
    }

    /// A configured control plane goes through `meshly_core_client::run` in process: an iroh
    /// endpoint binds, the control loop starts, and a stop joins the engine (upstream's contract:
    /// nothing outlives `run`).
    ///
    /// The server NodeID is a second, never-started identity, so the dial goes to a real peer that
    /// does not answer and the test needs no server: the first registration attempt is what proves
    /// the endpoint bound and the engine ran, and it moves the control phase to `Registering` (or
    /// straight to `Reconnecting` when the dial fails at once).
    #[test]
    fn a_configured_control_plane_runs_in_process_and_stops_cleanly() {
        let identity = temp_identity("tunnels");
        let expected = node_id(Some(&identity)).expect("node id");
        let server = node_id(Some(&temp_identity("absent-server"))).expect("server node id");
        assert_ne!(server, expected, "the control plane must not be this host itself");

        let mut engine = Engine::new();
        engine.configure(EngineConfig {
            identity_path: Some(identity),
            control: Some(ControlPlane { server_node_id: server, group_token: "test-group-token".to_owned() }),
            ..EngineConfig::default()
        });
        engine.start();
        let deadline = Instant::now() + Duration::from_secs(30);
        while !matches!(
            engine.status().control.phase,
            ControlPhase::Registering | ControlPhase::Reconnecting
        ) {
            engine.poll();
            if let Phase::Failed(message) = engine.phase() {
                panic!("the engine failed before it tried to register: {message}");
            }
            assert!(
                Instant::now() < deadline,
                "no registration attempt after 30s: {:?}",
                engine.status()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(engine.node_id().map(NodeId::as_str), Some(expected.as_str()));

        engine.stop();
        assert!(engine.wait_settled(Duration::from_secs(30)), "stop joins run: {:?}", engine);
        assert_eq!(engine.phase(), &Phase::Stopped, "a clean stop, not a failure: {:?}", engine);
        assert_eq!(engine.status().control.phase, ControlPhase::Unregistered);
    }

    // --- M2: the service tables ---------------------------------------------------------------

    fn tables() -> Services {
        Services {
            expose: vec![ExposeRow {
                name: "tcp".to_owned(),
                local_addr: "127.0.0.1:8080".to_owned(),
                shared_secret: "s3cret".to_owned(),
            }],
            statics: vec![StaticRow {
                name: "files".to_owned(),
                root_dir: std::env::temp_dir(),
                allow_directory_listing: true,
                shared_secret: "s3cret".to_owned(),
            }],
            ssh: vec![SshRow {
                name: "shell".to_owned(),
                local_addr: "127.0.0.1:22".to_owned(),
                shared_secret: "s3cret".to_owned(),
                user: Some("ubuntu".to_owned()),
                keepalive_secs: Some(15),
            }],
            consume: vec![ConsumeRow {
                name: "web".to_owned(),
                local_bind: "127.0.0.1:0".to_owned(),
                shared_secret: "s3cret".to_owned(),
            }],
            ssh_forward: vec![SshForwardRow {
                name: "peer-shell".to_owned(),
                local_bind: "127.0.0.1:0".to_owned(),
                shared_secret: "s3cret".to_owned(),
                user: Some("root".to_owned()),
                keepalive_secs: None,
            }],
        }
    }

    fn config_with(services: Services) -> EngineConfig {
        EngineConfig {
            identity_path: None,
            control: Some(ControlPlane {
                server_node_id: "b".repeat(64),
                group_token: "group".to_owned(),
            }),
            services,
        }
    }

    #[test]
    fn the_five_tables_land_in_the_five_engine_sections() {
        let root = root_config(&config_with(tables())).expect("the tables build");
        let built = BuiltTables::from_root(&root);
        assert_eq!(built.expose, ["tcp"]);
        assert_eq!(built.static_services, ["files"]);
        assert_eq!(built.ssh, ["shell"]);
        assert_eq!(built.consume, ["web"]);
        assert_eq!(built.ssh_forward, ["peer-shell"]);
        assert_eq!(root.ssh[0].user.as_deref(), Some("ubuntu"));
        assert_eq!(root.ssh[0].keepalive_secs, Some(15));
        assert_eq!(root.ssh_forward[0].user.as_deref(), Some("root"));
        assert!(root.static_services[0].allow_directory_listing);
        assert_eq!(root.consume[0].local_bind.port(), 0);
        root.validate().expect("a complete client config validates");
    }

    #[test]
    fn an_ssh_consumer_row_is_an_ssh_forward_not_a_consume() {
        let services = Services {
            consume: Vec::new(),
            ssh_forward: vec![SshForwardRow {
                name: "shell".to_owned(),
                local_bind: "127.0.0.1:0".to_owned(),
                shared_secret: "s3cret".to_owned(),
                user: None,
                keepalive_secs: None,
            }],
            ..Services::default()
        };
        let root = root_config(&config_with(services)).expect("build");
        assert!(root.consume.is_empty(), "a kind = ssh row must not land in [[consume]]");
        assert_eq!(root.ssh_forward.len(), 1);
    }

    #[test]
    fn a_bad_address_names_its_table_and_row() {
        let services = Services {
            consume: vec![ConsumeRow {
                name: "web".to_owned(),
                local_bind: "localhost".to_owned(),
                shared_secret: "s3cret".to_owned(),
            }],
            ..Services::default()
        };
        let error = root_config(&config_with(services)).expect_err("an address without a port is refused");
        assert!(error.contains("consume"), "{error}");
        assert!(error.contains("web"), "{error}");
    }

    #[test]
    fn validation_surfaces_the_engines_own_message() {
        // No control plane and no services at all: M1's config, which M2 now refuses to start.
        let root = root_config(&EngineConfig::default()).expect("build");
        let error = root.validate().expect_err("a config with no services is invalid");
        assert!(format!("{error}").contains("[[expose]]"), "{error}");

        // An empty secret is refused too, loudly.
        let services = Services {
            consume: vec![ConsumeRow {
                name: "web".to_owned(),
                local_bind: "127.0.0.1:0".to_owned(),
                shared_secret: String::new(),
            }],
            ..Services::default()
        };
        let root = root_config(&config_with(services)).expect("build");
        assert!(root.validate().is_err());

        // One name may be declared once across all five tables (one ALPN per service).
        let services = Services {
            consume: vec![ConsumeRow {
                name: "web".to_owned(),
                local_bind: "127.0.0.1:0".to_owned(),
                shared_secret: "s3cret".to_owned(),
            }],
            ssh_forward: vec![SshForwardRow {
                name: "web".to_owned(),
                local_bind: "127.0.0.1:0".to_owned(),
                shared_secret: "s3cret".to_owned(),
                user: None,
                keepalive_secs: None,
            }],
            ..Services::default()
        };
        let root = root_config(&config_with(services)).expect("build");
        let error = root.validate().expect_err("a duplicate service name is refused");
        assert!(format!("{error}").contains("duplicate service name"), "{error}");
    }

    /// The seam the app test reads: applying records exactly the tables the engine built, and an
    /// apply that cannot start says why instead of pretending.
    #[test]
    fn an_apply_records_the_built_tables_and_rejects_an_incomplete_config() {
        let identity = temp_identity("apply");
        let sink = Arc::new(Mutex::new(Vec::new()));
        let mut engine = Engine::new();
        engine.spy(Arc::clone(&sink));
        engine.configure(EngineConfig {
            identity_path: Some(identity),
            ..EngineConfig::default()
        });

        // No control plane: nothing can go live, and the engine says so.
        engine.apply_services(tables());
        assert!(engine.wait_settled(Duration::from_secs(10)));
        assert_eq!(engine.phase(), &Phase::Stopped);
        assert!(engine.config_error().is_some_and(|message| message.contains("control plane")));
        {
            let recorded = sink.lock().expect("spy");
            assert_eq!(recorded.len(), 1);
            assert_eq!(recorded[0].consume, ["web"]);
            assert_eq!(recorded[0].ssh_forward, ["peer-shell"]);
            assert!(!recorded[0].validated);
        }

        // With one, the same tables validate and the engine starts.
        engine.configure(EngineConfig {
            identity_path: engine.config().identity_path.clone(),
            control: Some(ControlPlane {
                server_node_id: node_id(Some(&temp_identity("apply-server"))).expect("server node id"),
                group_token: "group".to_owned(),
            }),
            services: Services {
                // Keep the test hermetic: one consumer row, no static root to check.
                statics: Vec::new(),
                ..tables()
            },
        });
        engine.apply_services(engine.config().services.clone());
        let deadline = Instant::now() + Duration::from_secs(30);
        while sink.lock().map(|recorded| recorded.len()).unwrap_or(0) < 2 {
            engine.poll();
            assert!(Instant::now() < deadline, "the apply never built a config: {:?}", engine);
            std::thread::sleep(Duration::from_millis(5));
        }
        {
            let recorded = sink.lock().expect("spy");
            assert!(recorded[1].validated, "{:?}", recorded[1]);
            assert_eq!(recorded[1].static_services, Vec::<String>::new());
            assert_eq!(recorded[1].consume, ["web"]);
        }
        engine.stop();
        assert!(engine.wait_settled(Duration::from_secs(30)));
    }
}
