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
//! tokio runtime (its own threads) ── meshly_core_client::run(config, options, cancel, events)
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
//!
//! # Pairing
//!
//! [`Command::PairText`], [`Command::PairImage`] and [`Command::PairFile`] hand a payload to the
//! engine thread, decode it with `meshly_core_client::pair` — the codec the CLI's `pair decode`
//! runs — and answer with [`EngineEvent::Paired`]. The decode is a [`Job`] of its own, not a step
//! of `Start`: a fresh install has no control plane and no services yet, and pairing is exactly how
//! it gets them.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use rune::Waker;

use meshly_core_client as core_client;

mod client;
use client::ConfigEditBridge;
pub mod logs;
mod share;

pub use share::{
    ServiceShareBundle, ServiceShareRequest, ShareGroupCredential, encode_service_share,
};

/// How many `ClientEvent`s the engine thread may queue for the UI before `meshly-core` drops
/// them. Upstream asks embedders for a generous buffer: a dropped `Status` is recoverable (the
/// next snapshot carries everything), a dropped `Phase` is not replayed.
const CLIENT_EVENT_BUFFER: usize = 256;

/// Hard bound on engine events waiting for the frame thread. A minimised window stops draining,
/// and a busy desktop must not grow this queue without limit; snapshots (status and per-consumer
/// rows) are merged in place instead of appended, so the newest state always survives.
const ENGINE_EVENT_CAPACITY: usize = 512;

/// Hard bound on queued engine jobs. The UI never blocks on a full queue.
const ENGINE_JOB_CAPACITY: usize = 128;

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

/// A fresh public uuid (`https://{uuid}.{base domain}`) for a row the user just published.
///
/// meshly-core's own generator — canonical lowercase v4, hyphenated — because the server indexes
/// the reverse map with exactly this string: a locally invented format would be refused at the
/// `Publish` frame, or worse, reachable through two spellings. The identifier is not a credential
/// (it is the address a visitor uses) but it is not a log line either; see [`ExposeRow`]'s `Debug`.
pub fn new_public_uuid() -> String {
    meshly_core_proto::uuid::new_public_uuid()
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
        ServiceKey {
            id: id.into(),
            service: service.into(),
        }
    }
}

/// Commands the UI sends to the engine. Every variant is `Send`, cheap to clone, and answered
/// by one or more [`EngineEvent`]s rather than a return value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Load (or create) the identity, validate this config, and join the control plane when a
    /// group is joined. A config that cannot start comes back as `ConfigError` plus
    /// `Phase::Failed`, with the running state untouched.
    Start,
    /// Leave the mesh and drop every tunnel. The identity stays on disk.
    Stop,
    /// Replace the service tables and refresh the engine with them. Validation happens before the
    /// previous run is torn down, so a refused refresh leaves it running. The tables are this
    /// crate's own typed rows; `app` never names a meshly-core config type.
    Apply(Services),
    /// Turn one consumer row on or off.
    SetConsumer { key: ServiceKey, enabled: bool },
    /// Decode a pasted pairing payload. Answered by one [`EngineEvent::Paired`].
    PairText { payload: String },
    /// Decode a pairing image the clipboard handed us: PNG or JPEG bytes, exactly as copied.
    PairImage { png: Vec<u8> },
    /// Decode a pairing image from a file the user picked or dropped. The engine opens the file,
    /// so a frame never does that I/O.
    PairFile { path: PathBuf },
    /// Accept the identity a [`EngineEvent::TofuMismatch`] warned about: fetch the discovery
    /// document once more, check that it really offers `node_id`, pin it in `server-cache.json` and
    /// reconnect. Runs on the engine thread — the frame thread never touches the cache.
    TrustServer { url: String, node_id: String },
    /// Initiator: send one same-account remote exposure-config edit through the live control
    /// session of `group`. Answered by [`EngineEvent::ConfigEditResult`].
    ConfigEdit {
        group: String,
        target_node_id: String,
        request_id: String,
        base_revision: u64,
        /// Compact JSON edit payload (`{"schemaVersion":1,"ops":[...]}`).
        payload: String,
    },
    /// Validate candidate service tables against the current engine config without touching the
    /// running services. Answered by [`EngineEvent::ServicesValidated`].
    ValidateServices { token: u64, services: Services },
    /// Activate a previously validated candidate token (after the store commit succeeded).
    /// Answered by [`EngineEvent::PreparedActivated`].
    ActivatePrepared { token: u64 },
    /// Discard a validated candidate token without activating it.
    DiscardPrepared { token: u64 },
}

/// Events the engine pushes to the UI. Batched per frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EngineEvent {
    Phase(Phase),
    /// The whole runtime status, replacing the previous one. Emitted once per actual change,
    /// plus once on start and once on stop; `meshly-core` never sends one on a timer.
    ///
    /// Boxed: a status is the whole runtime's snapshot, and an event enum pays for its largest
    /// arm on every other variant.
    Status(Box<EngineStatus>),
    Consumer {
        key: ServiceKey,
        phase: ConsumerPhase,
        transport: Option<Transport>,
        local_port: Option<u16>,
    },
    /// The config could not be built or did not validate, so nothing was started. The string is
    /// meshly-core's own message.
    ///
    /// Carries the worker's authoritative state, mirroring [`EngineEvent::ConfigWarning`]: `Some`
    /// is the refusal the job ended with, and `None` says the engine holds no refusal (the job
    /// accepted a config, or the user's edit cleared it). The worker emits it before every
    /// [`EngineEvent::Done`], so a refusal from an earlier job cannot outlive the job that
    /// superseded it.
    ConfigError(Option<String>),
    /// The config was accepted and the engine is running, but part of it cannot act yet: a
    /// service row with no group joined is staged, not registered. An advisory — the phase stays
    /// [`Phase::Running`] — and the string is the engine's own sentence.
    ///
    /// Carries the worker's authoritative state: `Some` is the staging sentence for the run that
    /// is current, and `None` says there is no staging to report (a grouped run, a refused start,
    /// or a stopped engine). The worker emits it before every [`EngineEvent::Done`], so a warning
    /// from an earlier job cannot outlive the run that produced it. A refused apply leaves the
    /// running config in place, so its staging warning, if any, stays.
    ConfigWarning(Option<String>),
    /// The answer to a [`Command::PairText`], [`Command::PairImage`] or [`Command::PairFile`]:
    /// the decoded invite, or the codec's own message.
    Imported(ImportOutcome),
    /// The control plane answered with a NodeID that is not the one this install pinned.
    ///
    /// meshly-core is fail-closed here and refuses to start, so the engine is stopped in a safe
    /// state until the user decides: `cached` is the fingerprint on disk, `candidate` the one the
    /// server offers now. Nothing is written until [`Command::TrustServer`].
    TofuMismatch {
        url: String,
        cached: String,
        candidate: String,
    },
    /// The answer to [`Command::TrustServer`]: the pin moved and the engine is reconnecting.
    Trusted { url: String, node_id: String },
    /// The answer to [`Command::TrustServer`] when the pin was **not** moved; the string is why.
    TrustRefused(String),
    /// A same-account peer asked this target to edit its exposure config. The app validates the
    /// local opt-in switch, revision and payload and answers through
    /// [`Engine::respond_config_edit`].
    ConfigEditRequest(ConfigEditRequest),
    /// The answer to [`Command::ConfigEdit`].
    ConfigEditResult(ConfigEditResult),
    /// The answer to [`Command::ValidateServices`].
    ServicesValidated {
        token: u64,
        result: Result<(), String>,
    },
    /// The answer to [`Command::ActivatePrepared`].
    PreparedActivated {
        token: u64,
        result: Result<(), String>,
    },
    /// The worker finished the job numbered `job`. Tooling only ([`Engine::wait_settled`]): the UI
    /// has no use for it, and `poll` reports it as no visual change.
    Done {
        job: u64,
    },
}

impl EngineEvent {
    /// [`EngineEvent::Status`] without the boxing at the call site.
    pub fn status(status: EngineStatus) -> EngineEvent {
        EngineEvent::Status(Box::new(status))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
}

// --- Config edit (G4) -------------------------------------------------------------------------

/// Contract error kinds for config-edit, in this crate's own vocabulary. The app never sees a
/// `meshly-core` type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConfigEditErrorKind {
    NotAuthorized,
    TargetOffline,
    CapabilityUnsupported,
    Disabled,
    StaleRevision,
    InvalidPayload,
    InvalidConfig,
    TooLarge,
    PersistFailed,
    RateLimited,
    InternalError,
}

impl ConfigEditErrorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotAuthorized => "not_authorized",
            Self::TargetOffline => "target_offline",
            Self::CapabilityUnsupported => "capability_unsupported",
            Self::Disabled => "disabled",
            Self::StaleRevision => "stale_revision",
            Self::InvalidPayload => "invalid_payload",
            Self::InvalidConfig => "invalid_config",
            Self::TooLarge => "too_large",
            Self::PersistFailed => "persist_failed",
            Self::RateLimited => "rate_limited",
            Self::InternalError => "internal_error",
        }
    }

    fn from_core(kind: core_client::ConfigEditErrorKind) -> Self {
        use core_client::ConfigEditErrorKind as K;
        match kind {
            K::NotAuthorized => Self::NotAuthorized,
            K::TargetOffline => Self::TargetOffline,
            K::CapabilityUnsupported => Self::CapabilityUnsupported,
            K::Disabled => Self::Disabled,
            K::StaleRevision => Self::StaleRevision,
            K::InvalidPayload => Self::InvalidPayload,
            K::InvalidConfig => Self::InvalidConfig,
            K::TooLarge => Self::TooLarge,
            K::PersistFailed => Self::PersistFailed,
            K::RateLimited => Self::RateLimited,
            K::InternalError => Self::InternalError,
        }
    }

    fn to_core(self) -> core_client::ConfigEditErrorKind {
        use core_client::ConfigEditErrorKind as K;
        match self {
            Self::NotAuthorized => K::NotAuthorized,
            Self::TargetOffline => K::TargetOffline,
            Self::CapabilityUnsupported => K::CapabilityUnsupported,
            Self::Disabled => K::Disabled,
            Self::StaleRevision => K::StaleRevision,
            Self::InvalidPayload => K::InvalidPayload,
            Self::InvalidConfig => K::InvalidConfig,
            Self::TooLarge => K::TooLarge,
            Self::PersistFailed => K::PersistFailed,
            Self::RateLimited => K::RateLimited,
            Self::InternalError => K::InternalError,
        }
    }
}

/// One config-edit error, sanitized and bounded. Never carries secrets, uuids or the payload.
#[derive(Clone, PartialEq, Eq)]
pub struct ConfigEditError {
    pub kind: ConfigEditErrorKind,
    pub message: Option<String>,
    pub current_revision: Option<u64>,
}

impl fmt::Debug for ConfigEditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigEditError")
            .field("kind", &self.kind)
            .field("message", &self.message)
            .field("current_revision", &self.current_revision)
            .finish()
    }
}

impl ConfigEditError {
    pub fn new(kind: ConfigEditErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: Some(message.into().chars().take(256).collect()),
            current_revision: None,
        }
    }

    pub fn stale(current_revision: u64) -> Self {
        Self {
            kind: ConfigEditErrorKind::StaleRevision,
            message: Some("exposure configuration revision is stale".to_owned()),
            current_revision: Some(current_revision),
        }
    }

    fn from_core(error: core_client::ConfigEditError) -> Self {
        Self {
            kind: ConfigEditErrorKind::from_core(error.kind),
            message: error.message,
            current_revision: error.current_revision,
        }
    }
}

/// Response a target app hands back to the core client for one forwarded request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigEditResponse {
    pub ok: bool,
    pub new_revision: Option<u64>,
    pub error: Option<ConfigEditError>,
}

impl ConfigEditResponse {
    pub fn ok(new_revision: u64) -> Self {
        Self {
            ok: true,
            new_revision: Some(new_revision),
            error: None,
        }
    }

    pub fn failed(error: ConfigEditError) -> Self {
        Self {
            ok: false,
            new_revision: None,
            error: Some(error),
        }
    }

    fn into_core(
        self,
        request_id: String,
        base_revision: u64,
    ) -> core_client::ConfigEditResponse {
        if self.ok {
            if self.error.is_none()
                && self.new_revision == base_revision.checked_add(1)
            {
                return core_client::ConfigEditResponse {
                    request_id,
                    ok: true,
                    new_revision: self.new_revision,
                    error: None,
                };
            }
        } else if self.new_revision.is_none()
            && let Some(error) = self.error.as_ref()
        {
            let valid_revision = if error.kind == ConfigEditErrorKind::StaleRevision {
                error.current_revision.is_some()
            } else {
                error.current_revision.is_none()
            };
            if valid_revision {
                return core_client::ConfigEditResponse {
                    request_id,
                    ok: false,
                    new_revision: None,
                    error: Some(core_client::ConfigEditError {
                        kind: error.kind.to_core(),
                        message: error.message.clone(),
                        current_revision: error.current_revision,
                    }),
                };
            }
        }
        core_client::ConfigEditResponse {
            request_id,
            ok: false,
            new_revision: None,
            error: Some(core_client::ConfigEditError::new(
                core_client::ConfigEditErrorKind::InternalError,
                "config-edit handler returned an invalid response",
            )),
        }
    }
}

/// One forwarded remote-edit request, owned by this crate. The payload is compact JSON text;
/// `Debug` never prints it.
#[derive(Clone, PartialEq, Eq)]
pub struct ConfigEditRequest {
    pub request_id: String,
    pub actor_node_id: String,
    pub base_revision: u64,
    pub payload: String,
}

impl fmt::Debug for ConfigEditRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigEditRequest")
            .field("request_id", &self.request_id)
            .field("actor_node_id", &self.actor_node_id)
            .field("base_revision", &self.base_revision)
            .field("payload", &"<redacted>")
            .finish()
    }
}

/// The initiator-side answer to [`Command::ConfigEdit`], owned by this crate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigEditResult {
    pub request_id: String,
    pub ok: bool,
    pub new_revision: Option<u64>,
    pub error: Option<ConfigEditError>,
}

impl ConfigEditResult {
    fn from_core(result: core_client::ConfigEditResult) -> Self {
        Self {
            request_id: result.request_id,
            ok: result.ok,
            new_revision: result.new_revision,
            error: result.error.map(ConfigEditError::from_core),
        }
    }

    fn local_error(
        request_id: impl Into<String>,
        kind: ConfigEditErrorKind,
        message: impl Into<String>,
    ) -> Self {
        Self {
            request_id: request_id.into(),
            ok: false,
            new_revision: None,
            error: Some(ConfigEditError::new(kind, message)),
        }
    }
}

// --- Invites ----------------------------------------------------------------------------------

/// The service name a dsh host publishes under. Such a payload is a perfectly good tunnel — a
/// browser on this machine talks to dsh through it — but the **session window** the Tauri client
/// offered alongside it is out of scope here (a fixed product decision: no dsh), so the row comes
/// through with [`ServiceInviteRow::dsh`] set and the app offers no launch entry for it.
pub const DSH_SERVICE: &str = "dsh";

/// The control plane every invite code carries, in this crate's own types.
///
/// The NodeID is canonical 64-lowercase-hex: the codec accepts hex in either case and unpadded
/// base32, and normalises once so nothing downstream has to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvitedServer {
    pub node_id: String,
    /// Discovery URL, when the server has a domain.
    pub url: Option<String>,
    /// Direct `ip:port` dial hints, for a server without a domain.
    pub addrs: Vec<String>,
    /// Custom iroh relay URL.
    pub relay: Option<String>,
    /// A human-readable name from the code.
    pub label: Option<String>,
}

/// One decoded invite code.
///
/// The codec is `meshly_core_proto::invite`'s — the same one `meshly import` runs — so there is
/// one implementation of the `meshly2.` schema and its validation rules. Decoding happens on
/// the engine thread: a QR photograph costs a few milliseconds of CPU and must never cost a frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportedInvite {
    /// A control plane, and nothing else: `meshly2.` with `kind = "server"`.
    Server(InvitedServer),
    /// A control plane plus one group to join.
    Group(GroupInviteRow),
    /// A control plane plus one service to consume.
    Service(ServiceInviteRow),
}

/// A `kind = "group"` code: the server, and the name + password of one group.
#[derive(Clone, PartialEq, Eq)]
pub struct GroupInviteRow {
    pub server: InvitedServer,
    pub group: String,
    /// The group password. A bearer credential: [`fmt::Debug`] prints `…` for it.
    pub password: String,
}

/// A `kind = "service"` code.
#[derive(Clone, PartialEq, Eq)]
pub struct ServiceInviteRow {
    pub server: InvitedServer,
    /// The group to join with a derived password, when the code uses the `[[join]]` form.
    pub group: Option<String>,
    pub password: Option<String>,
    /// The legacy `group_token` form; mutually exclusive with `group` + `password`.
    pub group_token: Option<String>,
    pub service: String,
    /// The per-service secret. Optional with a derived group (the group `data_key` is the key),
    /// mandatory with a legacy `group_token`.
    pub secret: Option<String>,
    /// The code's suggested `local_bind`. The codec refused any suggestion that would leave
    /// loopback, so this is safe to use as-is.
    pub bind: Option<String>,
    /// The service is [`DSH_SERVICE`]: the row is a plain tunnel, and no launch entry is offered.
    pub dsh: bool,
}

impl fmt::Debug for GroupInviteRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupInviteRow")
            .field("server", &self.server)
            .field("group", &self.group)
            .field("password", &"\u{2026}")
            .finish()
    }
}

impl fmt::Debug for ServiceInviteRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceInviteRow")
            .field("server", &self.server)
            .field("group", &self.group)
            .field("password", &self.password.as_ref().map(|_| "\u{2026}"))
            .field("group_token", &self.group_token.as_ref().map(|_| "\u{2026}"))
            .field("service", &self.service)
            .field("secret", &self.secret.as_ref().map(|_| "\u{2026}"))
            .field("bind", &self.bind)
            .field("dsh", &self.dsh)
            .finish()
    }
}

/// What an import command decoded to.
///
/// The invite is boxed because an event is a one-shot message, not a table: an enum whose largest
/// arm is a whole service code would make every `EngineEvent` that size.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportOutcome {
    /// A code the app can act on.
    Invite(Box<ImportedInvite>),
    /// It did not decode. The message is the codec's own, or the file's own for a picked file,
    /// and is shown to the user as-is.
    Failed(String),
}

/// Everything an import command can hand the engine thread.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ImportInput {
    Text(String),
    Image(Vec<u8>),
    File(PathBuf),
}

/// The text of an import input: pasted code, the QR code inside an image, or a file holding either.
fn read_invite(input: ImportInput) -> Result<String, String> {
    match input {
        ImportInput::Text(text) => Ok(text),
        ImportInput::Image(png) => crate::qr_text(&png),
        ImportInput::File(path) => {
            let bytes = std::fs::read(&path).map_err(|error| format!("{}: {error}", path.display()))?;
            // Text first (a code saved from a terminal), then the QR image inside it — the same
            // order `meshly import` uses for a path.
            match std::str::from_utf8(&bytes) {
                Ok(text) if meshly_core_proto::invite::looks_like_invite(text) => {
                    Ok(text.to_owned())
                }
                _ => crate::qr_text(&bytes),
            }
        }
    }
}

/// The QR text inside an image, or the sentence a user can act on.
fn qr_text(bytes: &[u8]) -> Result<String, String> {
    core_client::pair::decode_image_text(bytes).map_err(|error| error.to_string())
}

/// Decodes one import input into this crate's own invite type. Runs on the engine thread.
fn decode_invite(input: ImportInput) -> ImportOutcome {
    let text = match read_invite(input) {
        Ok(text) => text,
        Err(message) => return ImportOutcome::Failed(message),
    };
    match meshly_core_proto::invite::decode_invite(&text) {
        Ok(payload) => ImportOutcome::Invite(Box::new(translate_invite(payload))),
        Err(error) => ImportOutcome::Failed(error.to_string()),
    }
}

/// One `meshly_core_proto::invite::InvitePayload` into this crate's own shape.
fn translate_invite(payload: meshly_core_proto::invite::InvitePayload) -> ImportedInvite {
    use meshly_core_proto::invite::InvitePayload;
    // `decode_invite` has already validated the NodeID; the fallback keeps this function total
    // rather than panicking on a value the codec would have refused.
    let server = |node_id: &str, url: Option<String>, addrs: Vec<String>, relay: Option<String>, label: Option<String>| InvitedServer {
        node_id: meshly_core_proto::discovery::normalize_node_id(node_id)
            .unwrap_or_else(|| node_id.to_owned()),
        url,
        addrs,
        relay,
        label,
    };
    match payload {
        InvitePayload::Server(row) => ImportedInvite::Server(server(
            &row.srv,
            row.url,
            row.addrs.iter().map(ToString::to_string).collect(),
            row.relay,
            row.label,
        )),
        InvitePayload::Group(row) => ImportedInvite::Group(GroupInviteRow {
            server: server(
                &row.srv,
                row.url,
                row.addrs.iter().map(ToString::to_string).collect(),
                row.relay,
                row.label.clone(),
            ),
            group: row.group,
            password: row.password,
        }),
        InvitePayload::Service(row) => ImportedInvite::Service(ServiceInviteRow {
            // A service code names the control plane but carries no dial hints: the service is
            // what the user is after, and the hints are the server-level code's business.
            server: server(&row.srv, row.url, Vec::new(), None, row.label),
            dsh: row.svc == DSH_SERVICE,
            group: row.group,
            password: row.password,
            group_token: row.grp,
            service: row.svc,
            secret: row.sec,
            bind: row.bind,
        }),
    }
}

// --- Status -----------------------------------------------------------------------------------

/// The control-plane session, as `meshly-core` reports it.
///
/// [`ControlPhase::NotConfigured`] is this crate's addition: no group credential is in the
/// config, so there is no session to open and nothing was dialled. The rest mirror
/// `meshly-core`'s own states.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ControlPhase {
    /// No group joined: the engine has nothing to register with. Service rows may still be
    /// configured — they are staged until a group arrives.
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

/// One joined group's credential: a password (derived scope key) or a legacy token.
#[derive(Clone, PartialEq, Eq)]
pub enum GroupCredential {
    Password(String),
    Token(String),
}

impl fmt::Debug for GroupCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GroupCredential::Password(_) => f.write_str("GroupCredential::Password(\u{2026})"),
            GroupCredential::Token(_) => f.write_str("GroupCredential::Token(\u{2026})"),
        }
    }
}

/// One joined group, in this crate's own types.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinedGroup {
    pub name: String,
    pub credential: GroupCredential,
}

impl JoinedGroup {
    /// The redacted scope-key prefix this local manual group reports to meshly-web.
    ///
    /// A password group derives the same `g1:<64 hex>` scope key meshly-core uses, then redacts it
    /// with meshly-core-proto's own `redact_scope_key` (the first 10 characters, never the full
    /// key). A legacy token group has no derived key: `redact_scope_key` would collapse it to
    /// `<redacted>`, which is not a useful group identity, so legacy token groups are omitted
    /// (`None`) rather than reporting the token or a placeholder. The password and the full key
    /// never leave this function.
    pub fn reported_scope_key_prefix(&self) -> Option<String> {
        let GroupCredential::Password(password) = &self.credential else {
            return None;
        };
        let scope_key = meshly_core_proto::derive_scope_key(&self.name, password).ok()?;
        Some(meshly_core_proto::redact_scope_key(&scope_key))
    }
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

/// One service advertised by a peer in a joined group.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveredService {
    pub name: String,
    pub kind: Option<String>,
    pub requires_service_secret: bool,
}

/// One online peer in a joined group, as the server's discovery snapshot reports it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveredPeer {
    /// Canonical 64-character lowercase hex NodeID.
    pub node_id: String,
    pub label: Option<String>,
    pub services: Vec<DiscoveredService>,
    /// Same-account target advertised config-edit and reported editable. Only such a peer may
    /// show the remote exposure-config edit affordance.
    pub config_editable: bool,
    /// The target's last reported exposure revision (advisory; present only when editable).
    pub config_revision: Option<u64>,
}

/// Per-group connection + discovery status. The app never sees a meshly-core type.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GroupStatus {
    /// `"derived"` (name + password) or `"legacy"` (raw group token).
    pub kind: String,
    /// Redacted scope-key prefix; the full key is never exposed.
    pub scope_key_prefix: String,
    pub control_phase: ControlPhase,
    pub last_error: Option<String>,
    pub peers: Vec<DiscoveredPeer>,
}

/// P6 sign-in status, mirrored without the raw token.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthStatus {
    pub signed_in: bool,
    pub source: Option<String>,
    pub user_id: Option<String>,
    pub plan: Option<String>,
    pub scopes: Vec<String>,
    pub expires_at: Option<i64>,
    pub warning: Option<String>,
}

/// Where one public (`uuid`) endpoint stands, as meshly-core reports it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PublisherPhase {
    /// Declared in the config, not yet acknowledged by the server.
    #[default]
    Pending,
    /// The server answered; `public_url` is live.
    Published,
    /// The server refused (an old server, a uuid collision). Group access is unaffected.
    Failed,
}

/// One public endpoint, keyed by **service name** (the same name the row carries).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PublisherRow {
    pub phase: PublisherPhase,
    /// The authoritative `https://{uuid}.{base domain}` from the server's own acknowledgement.
    /// Never assembled here: the base domain is the server's to name.
    pub public_url: Option<String>,
    pub last_error: Option<String>,
}

/// `public_url` embeds the service's public uuid, which is the address a stranger can reach and
/// must not be printed by a `Debug` line or a panic message.
impl fmt::Debug for PublisherRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublisherRow")
            .field("phase", &self.phase)
            .field("public_url", &self.public_url.as_ref().map(|_| "\u{2026}"))
            .field("last_error", &self.last_error)
            .finish()
    }
}

/// Everything the status plumbing carries: the control plane plus one row per consumer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EngineStatus {
    pub control: ControlStatus,
    /// The control plane this run resolved, and how (see [`ConnectionStatus`]).
    pub connection: ConnectionStatus,
    pub consumers: BTreeMap<String, ConsumerStatus>,
    /// Per-group state and discovery, keyed by local group name.
    pub groups: BTreeMap<String, GroupStatus>,
    /// Public (`uuid`) endpoints, keyed by service name. A service without a uuid has no row.
    pub publishers: BTreeMap<String, PublisherRow>,
    /// P6 entitlement/auth status; default is signed out.
    pub auth: AuthStatus,
}

// --- Configuration ----------------------------------------------------------------------------

/// Where the engine's identity lives and which control plane to join.
///
/// M1 has one source for this: the app passes [`EngineConfig::default`], so `identity_path` is
/// meshly-core's own default and `control` is `None`. A test (or M4's sign-in) fills it in.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct EngineConfig {
    /// The identity key file. `None` means `<config_dir>/meshly-core/identity.key`, the path
    /// `meshly-core-client` uses — the GUI must not pick its own.
    pub identity_path: Option<PathBuf>,
    /// The control plane to join. Defaults to the official one, which needs no configuration.
    pub server: ServerTarget,
    /// The legacy single group token (the pre-`[[join]]` credential form). Stored in the keychain,
    /// never in the document; `groups` supersedes it.
    pub group_token: Option<String>,
    /// Node groups to join (P6/P7). Empty keeps the legacy single `group_token` path.
    pub groups: Vec<JoinedGroup>,
    /// P6 entitlement token for managed relay/publish. Never logged; `Debug` redacts it.
    pub auth_token: Option<String>,
    /// The service tables this run publishes and consumes (M2).
    pub services: Services,
    /// Whether this run must stay off the network entirely.
    ///
    /// A headless run (`--snap`, `--tree`, `--script`, `cargo test`) renders, measures and asserts;
    /// it must not put a discovery request on the wire. With this set the config is still built and
    /// validated — a test sees exactly the tables a real run would send — but nothing is dialled.
    /// `State` fills it from `rune::is_headless()`; the engine's own default is a real run.
    pub offline: bool,
}

impl fmt::Debug for EngineConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EngineConfig")
            .field("identity_path", &self.identity_path)
            .field("server", &self.server)
            .field(
                "group_token",
                &self.group_token.as_ref().map(|_| "\u{2026}"),
            )
            .field("groups", &self.groups)
            .field("auth_token", &self.auth_token.as_ref().map(|_| "\u{2026}"))
            .field("services", &self.services)
            .field("offline", &self.offline)
            .finish()
    }
}

impl EngineConfig {
    /// Whether this config names a group to join: a `[[join]]` credential or the legacy token.
    ///
    /// This — never a service table — is what decides whether `meshly-core`'s client can run at
    /// all: `init_groups` has nothing to derive a scope key from without one. A service row on its
    /// own is configuration, not work: the engine stays up with the identity and says what is not
    /// registered, instead of refusing to start.
    pub fn has_group(&self) -> bool {
        !self.groups.is_empty()
            || self
                .group_token
                .as_deref()
                .is_some_and(|token| !token.trim().is_empty())
    }
}

/// The engine's five service tables, in this crate's own types. `app` fills these from its store;
/// [`client_config`] turns them into meshly-core's `ClientConfig`, and the *table* a row lands in is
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

    /// How many rows the five tables hold, for the one sentence an inert config earns.
    pub fn len(&self) -> usize {
        self.expose.len()
            + self.statics.len()
            + self.ssh.len()
            + self.consume.len()
            + self.ssh_forward.len()
    }
}

/// One `[[expose]]` row. Addresses stay strings here: the engine parses them, so `app` never
/// names a meshly-core type and a bad address surfaces as the engine's own message.
#[derive(Clone, PartialEq, Eq)]
pub struct ExposeRow {
    pub name: String,
    pub local_addr: String,
    pub shared_secret: String,
    /// Groups this service is visible to; empty = the only joined group.
    pub groups: Vec<String>,
    /// Public publishing identifier; `None` = group-only, reachable through the HMAC handshake
    /// alone. Set, the server relays `https://{uuid}.{base domain}` to this service.
    pub uuid: Option<String>,
}

/// One `[[static]]` row.
#[derive(Clone, PartialEq, Eq)]
pub struct StaticRow {
    pub name: String,
    pub root_dir: PathBuf,
    pub allow_directory_listing: bool,
    pub shared_secret: String,
    /// Groups this service is visible to; empty = the only joined group.
    pub groups: Vec<String>,
    /// Public publishing identifier; `None` = group-only (see [`ExposeRow::uuid`]).
    pub uuid: Option<String>,
}

// A `uuid` is the address a stranger can reach: it is the only part of a published service that is
// safe to hand out, which is exactly why a log line (or a panic's `Debug`) must not hand it out. The
// derived `Debug` would print it verbatim, so these two rows redact it the way `EngineConfig`
// redacts its entitlement token. It stays in `PartialEq`: two rows differing only by uuid are two
// different publishes.
impl fmt::Debug for ExposeRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExposeRow")
            .field("name", &self.name)
            .field("local_addr", &self.local_addr)
            .field("shared_secret", &"\u{2026}")
            .field("groups", &self.groups)
            .field("uuid", &self.uuid.as_ref().map(|_| "\u{2026}"))
            .finish()
    }
}

impl fmt::Debug for StaticRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticRow")
            .field("name", &self.name)
            .field("root_dir", &self.root_dir)
            .field("allow_directory_listing", &self.allow_directory_listing)
            .field("shared_secret", &"\u{2026}")
            .field("groups", &self.groups)
            .field("uuid", &self.uuid.as_ref().map(|_| "\u{2026}"))
            .finish()
    }
}

/// One `[[ssh]]` row (provider side).
#[derive(Clone, PartialEq, Eq)]
pub struct SshRow {
    pub name: String,
    pub local_addr: String,
    pub shared_secret: String,
    pub user: Option<String>,
    pub keepalive_secs: Option<u64>,
    /// Groups this service is visible to; empty = the only joined group.
    pub groups: Vec<String>,
}

impl fmt::Debug for SshRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshRow")
            .field("name", &self.name)
            .field("local_addr", &self.local_addr)
            .field("shared_secret", &"\u{2026}")
            .field("user", &self.user)
            .field("keepalive_secs", &self.keepalive_secs)
            .field("groups", &self.groups)
            .finish()
    }
}

/// One `[[consume]]` row.
#[derive(Clone, PartialEq, Eq)]
pub struct ConsumeRow {
    pub name: String,
    pub local_bind: String,
    pub shared_secret: String,
    /// Group to resolve the provider in; `None` = the only joined group.
    pub group: Option<String>,
}

impl fmt::Debug for ConsumeRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsumeRow")
            .field("name", &self.name)
            .field("local_bind", &self.local_bind)
            .field("shared_secret", &"\u{2026}")
            .field("group", &self.group)
            .finish()
    }
}

/// One `[[ssh_forward]]` row (consumer side).
#[derive(Clone, PartialEq, Eq)]
pub struct SshForwardRow {
    pub name: String,
    pub local_bind: String,
    pub shared_secret: String,
    pub user: Option<String>,
    pub keepalive_secs: Option<u64>,
    /// Group to resolve the provider in; `None` = the only joined group.
    pub group: Option<String>,
}

impl fmt::Debug for SshForwardRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshForwardRow")
            .field("name", &self.name)
            .field("local_bind", &self.local_bind)
            .field("shared_secret", &"\u{2026}")
            .field("user", &self.user)
            .field("keepalive_secs", &self.keepalive_secs)
            .field("group", &self.group)
            .finish()
    }
}

/// The test seam's sink: every [`BuiltTables`] the engine thread built, in order.
pub type SpySink = Arc<Mutex<Vec<BuiltTables>>>;

/// The worker thread's handle on that sink, installable after the thread started.
type SpySlot = Arc<Mutex<Option<SpySink>>>;

/// The tables the engine actually built, read back out of the `ClientConfig` it handed to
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
    /// Joined group names (never credentials).
    pub groups: Vec<String>,
    /// Whether an entitlement token was supplied. Never the token itself.
    pub has_auth_token: bool,
    /// Whether `ClientConfig::validate()` accepted it.
    pub validated: bool,
    /// Why it was rejected, or why its tables could not be built at all: a config with no group
    /// is recorded without validation, so `validated == false` alone does not mean "refused".
    pub error: Option<String>,
}

/// The control plane a build with no override resolves from.
///
/// meshly-core's own default, surfaced here so the app can *name* it (a placeholder, a status line)
/// without naming meshly-core: this crate is the only one that may.
pub fn default_server_url() -> String {
    meshly_core_proto::defaults::default_server_url()
}

/// Where the engine's control plane comes from, in this crate's own types.
///
/// The two modes are one setting, not two features. Official needs nothing typed: meshly-core
/// resolves the identity from the build's default discovery URL, so a fresh install connects
/// without a NodeID anywhere in the UI. Self-hosted is the same protocol against a server this
/// user runs — the code does not fork, only the target does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerTarget {
    /// meshly's own control plane, discovered by meshly-core.
    Official {
        /// Resolve from this discovery URL instead of the build's default (staging, a mirror).
        url_override: Option<String>,
        /// Region tag, for a document that offers several servers.
        region: Option<String>,
    },
    /// A server this user runs. `url`, `node_id`, or both: URL discovery, identity-only, or
    /// discovery with a hard pin (the strictest combination meshly-core supports).
    SelfHosted {
        url: Option<String>,
        node_id: Option<String>,
        addrs: Vec<String>,
        relay_url: Option<String>,
    },
}

impl Default for ServerTarget {
    fn default() -> Self {
        // The zero-configuration default: official, no overrides.
        ServerTarget::Official {
            url_override: None,
            region: None,
        }
    }
}

impl ServerTarget {
    /// `"official"` or `"self_hosted"`, the words the status document and the UI use.
    pub fn mode(&self) -> &'static str {
        match self {
            ServerTarget::Official { .. } => "official",
            ServerTarget::SelfHosted { .. } => "self_hosted",
        }
    }

    /// The discovery URL this target resolves from, when it has one.
    pub fn url(&self) -> Option<&str> {
        match self {
            ServerTarget::Official { url_override, .. } => url_override.as_deref(),
            ServerTarget::SelfHosted { url, .. } => url.as_deref(),
        }
    }

    /// The NodeID this target pins, when it pins one.
    pub fn node_id(&self) -> Option<&str> {
        match self {
            ServerTarget::Official { .. } => None,
            ServerTarget::SelfHosted { node_id, .. } => node_id.as_deref(),
        }
    }

    /// Whether the official account service may be used. Self-hosted means zero official traffic.
    pub fn uses_cloud(&self) -> bool {
        matches!(self, ServerTarget::Official { .. })
    }
}

/// The control plane meshly-core resolved, and how — the passthrough of its own resolution.
///
/// Empty `source`/`trust` mean "not resolved yet": the engine has not started a run, or the run
/// has not got that far. They are the same words the CLI's `server status` prints, so one
/// vocabulary covers both.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConnectionStatus {
    /// `official` or `self_hosted`, from the config: always known.
    pub mode: String,
    /// `live`, `cached` or `static`.
    pub source: String,
    /// `pinned_by_config`, `verified_signature`, `tofu_first_use` or `tofu_matched`. A mismatch
    /// never reaches this field: it stops the engine and becomes [`EngineEvent::TofuMismatch`].
    pub trust: String,
    /// The discovery URL in effect, if any.
    pub url: Option<String>,
    /// The NodeID in effect (canonical 64 lowercase hex), once one is known.
    pub node_id: Option<String>,
}

impl ConnectionStatus {
    /// What the config says, before any resolution: the mode, and whatever it already pins.
    fn from_target(target: &ServerTarget) -> ConnectionStatus {
        ConnectionStatus {
            mode: target.mode().to_owned(),
            source: String::new(),
            trust: String::new(),
            url: target.url().map(str::to_owned),
            node_id: target.node_id().map(str::to_owned),
        }
    }

    /// Whether meshly-core has told us anything yet.
    pub fn is_resolved(&self) -> bool {
        !self.source.is_empty()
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
    /// The last config rejection, shown on the Services page until the next apply or edit. The
    /// worker is the authority: every job ends with a [`EngineEvent::ConfigError`] carrying its
    /// current value, `None` included, so a stale refusal cannot survive the job after it.
    config_error: Option<String>,
    /// The last "running, but not serving" advisory. The worker is the authority: every job ends
    /// with a [`EngineEvent::ConfigWarning`] carrying its current value, `None` included, so a
    /// stale staged warning cannot survive the run that produced it.
    config_warning: Option<String>,
    /// The last import answer, until [`Engine::take_imported`] hands it to the app. An import
    /// command always produces exactly one, so the field is a slot rather than a queue.
    imported: Option<ImportOutcome>,
    /// The most recent TOFU mismatch, until the app shows it or the pin moves. Cleared by
    /// [`EngineEvent::Trusted`].
    tofu: Option<EngineEvent>,
    /// Why the last [`Command::TrustServer`] was refused, until the next attempt.
    trust_error: Option<String>,
    /// The number of the last job sent, and the last one the worker finished. Together they are
    /// what [`Engine::wait_settled`] waits for: a job is settled when *it* is done, not when the
    /// phase happens to look quiet (an apply's teardown and its start both move the phase).
    next_job: u64,
    done_job: u64,
    /// Test seam: every [`BuiltTables`] the engine thread built, in order.
    spy: Option<SpySink>,
    /// Whether the config-edit target handler is installed (advertised as `"config-edit"`).
    config_edit_installed: bool,
    /// This target's local opt-in + exposure revision advertised to the control plane.
    config_edit_editable: bool,
    config_edit_revision: u64,
    /// Upper bound on waiting for the app to answer one forwarded request.
    config_edit_timeout: Duration,
    /// Forwarded target requests waiting for the app.
    config_edit_requests: VecDeque<ConfigEditRequest>,
    /// Outbound edit answers waiting for the app.
    config_edit_results: Vec<ConfigEditResult>,
    /// Answers the app gave through [`Engine::respond_config_edit`] (inspection/test seam).
    config_edit_responses: Vec<(String, ConfigEditResponse)>,
    /// `ValidateServices` answers waiting for the app.
    services_validated: Vec<(u64, Result<(), String>)>,
    /// `ActivatePrepared` answers waiting for the app.
    prepared_activated: Vec<(u64, Result<(), String>)>,
    /// Candidate configs validated by the app, keyed by token.
    prepared_configs: BTreeMap<u64, EngineConfig>,
    /// Candidate configs whose activation job is in flight (applied on success).
    activating_configs: BTreeMap<u64, EngineConfig>,
    link: Option<Link>,
}

/// The channel pair between the UI thread and the serve thread, created once and kept.
struct Link {
    jobs: mpsc::SyncSender<Job>,
    inbox: Arc<Mutex<Vec<EngineEvent>>>,
    waker: Arc<Mutex<Option<Waker>>>,
    /// The test seam's sink, shared with the worker thread.
    spy: SpySlot,
    /// Config-edit state/responder bridge, shared with the control loop.
    config_edit: Arc<ConfigEditBridge>,
}

impl Link {
    fn send(&self, job: Job) -> bool {
        self.jobs.try_send(job).is_ok()
    }
}

/// What the UI thread asks the serve thread to do. `Send`, no references.
enum Job {
    /// Start the engine with `config`.
    Start {
        job: u64,
        config: EngineConfig,
    },
    /// Stop whatever is running, then start with `config`.
    Apply {
        job: u64,
        config: EngineConfig,
    },
    Stop {
        job: u64,
    },
    /// The document was edited after a refusal: drop the worker's copy of it, so the authoritative
    /// `ConfigError(None)` emitted before `Done` does not resurrect the old message.
    ClearConfigError {
        job: u64,
    },
    /// Decode an invite code or image, and answer with [`EngineEvent::Imported`]. Independent of
    /// [`Job::Start`]: decoding needs no engine and no control plane.
    Pair {
        job: u64,
        input: ImportInput,
    },
    /// Pin the identity a TOFU warning named, then reconnect with `config`.
    ///
    /// The config travels with the job so the worker can act on its own: the frame thread never
    /// touches `server-cache.json`, and never builds a tokio runtime to fetch a document.
    TrustServer {
        job: u64,
        url: String,
        node_id: String,
        config: EngineConfig,
    },
    ConfigEdit {
        job: u64,
        target_node_id: String,
        request_id: String,
        base_revision: u64,
        payload: String,
    },
    ValidateServices {
        job: u64,
        token: u64,
        config: EngineConfig,
    },
    ActivatePrepared {
        job: u64,
        token: u64,
    },
    DiscardPrepared {
        job: u64,
        token: u64,
    },
    RefreshPeers {
        job: u64,
    },
}

impl Job {
    /// The handle's sequence number for this job. The worker names it when it finishes, which is
    /// what makes [`Engine::wait_settled`] mean "that job is done" rather than "the phase moved".
    fn id(&self) -> u64 {
        match *self {
            Job::Start { job, .. }
            | Job::Apply { job, .. }
            | Job::Stop { job }
            | Job::ClearConfigError { job }
            | Job::Pair { job, .. }
            | Job::TrustServer { job, .. }
            | Job::ConfigEdit { job, .. }
            | Job::ValidateServices { job, .. }
            | Job::ActivatePrepared { job, .. }
            | Job::DiscardPrepared { job, .. }
            | Job::RefreshPeers { job, .. } => job,
        }
    }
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
            config_warning: None,
            imported: None,
            tofu: None,
            trust_error: None,
            next_job: 0,
            done_job: 0,
            spy: None,
            config_edit_installed: false,
            config_edit_editable: false,
            config_edit_revision: 0,
            config_edit_timeout: Duration::from_secs(12),
            config_edit_requests: VecDeque::new(),
            config_edit_results: Vec::new(),
            config_edit_responses: Vec::new(),
            services_validated: Vec::new(),
            prepared_activated: Vec::new(),
            prepared_configs: BTreeMap::new(),
            activating_configs: BTreeMap::new(),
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

    /// Installs the config-edit target handler (advertises the core capability and accepts
    /// same-account forwarded requests). Without this, no capability is advertised and no
    /// request is accepted — the pre-G4 behaviour.
    pub fn install_config_edit_handler(&mut self) {
        self.config_edit_installed = true;
        if let Some(link) = self.link.as_ref() {
            link.config_edit.set_installed(true);
        }
    }

    /// Whether the config-edit target handler is installed.
    pub fn config_edit_handler_installed(&self) -> bool {
        self.config_edit_installed
    }

    /// Publishes this target's local config-edit state (`editable` = opt-in switch; `revision` =
    /// persisted exposure revision) to the live control session. Call on startup and whenever
    /// either changes.
    pub fn set_config_edit_state(&mut self, editable: bool, revision: u64) {
        self.config_edit_editable = editable;
        self.config_edit_revision = revision;
        if let Some(link) = self.link.as_ref() {
            link.config_edit.set_state(editable, revision);
        }
    }

    /// The last target state set through [`Engine::set_config_edit_state`].
    pub fn config_edit_state(&self) -> (bool, u64) {
        (self.config_edit_editable, self.config_edit_revision)
    }

    /// Test/tooling bound on how long the target waits for the app to answer a forwarded request.
    pub fn set_config_edit_timeout(&mut self, timeout: Duration) {
        self.config_edit_timeout = timeout;
        if let Some(link) = self.link.as_ref() {
            link.config_edit.set_timeout(timeout);
        }
    }

    /// Answers one forwarded [`ConfigEditRequest`]. Returns whether a live pending request
    /// received it (late answers after timeout/drop are ignored and still recorded for tests).
    pub fn respond_config_edit(&mut self, request_id: &str, response: ConfigEditResponse) -> bool {
        self.config_edit_responses
            .push((request_id.to_owned(), response.clone()));
        match self.link.as_ref() {
            Some(link) => link.config_edit.respond(request_id, response),
            None => false,
        }
    }

    /// Drained forwarded target requests waiting for the app.
    pub fn take_config_edit_requests(&mut self) -> Vec<ConfigEditRequest> {
        self.config_edit_requests.drain(..).collect()
    }

    /// Drained initiator results waiting for the app.
    pub fn take_config_edit_results(&mut self) -> Vec<ConfigEditResult> {
        std::mem::take(&mut self.config_edit_results)
    }

    /// Drained validate-only answers.
    pub fn take_services_validated(&mut self) -> Vec<(u64, Result<(), String>)> {
        std::mem::take(&mut self.services_validated)
    }

    /// Drained activation answers.
    pub fn take_prepared_activated(&mut self) -> Vec<(u64, Result<(), String>)> {
        std::mem::take(&mut self.prepared_activated)
    }

    /// Drained recorded `respond_config_edit` answers (inspection/test seam).
    pub fn take_config_edit_responses(&mut self) -> Vec<(String, ConfigEditResponse)> {
        std::mem::take(&mut self.config_edit_responses)
    }

    /// Sends one outbound same-account config edit through the live session of `group`.
    pub fn config_edit(
        &mut self,
        _group: impl Into<String>,
        target_node_id: impl Into<String>,
        request_id: impl Into<String>,
        base_revision: u64,
        payload: impl Into<String>,
    ) -> bool {
        let job = self.next_job();
        self.send_job(Job::ConfigEdit {
            job,
            target_node_id: target_node_id.into(),
            request_id: request_id.into(),
            base_revision,
            payload: payload.into(),
        })
    }

    /// Validates candidate service tables against this engine's current settings without tearing
    /// down the running services. Answers through [`Engine::take_services_validated`]. `token` is
    /// chosen by the caller (the store's prepared-edit token) and is echoed on activation.
    pub fn validate_services(&mut self, token: u64, services: Services) -> bool {
        let mut config = self.config.clone();
        config.services = services;
        self.prepared_configs.insert(token, config.clone());
        if self.prepared_configs.len() > 16 {
            let oldest = *self.prepared_configs.keys().next().unwrap_or(&token);
            self.prepared_configs.remove(&oldest);
        }
        let job = self.next_job();
        if !self.send_job(Job::ValidateServices { job, token, config }) {
            self.services_validated
                .push((token, Err(FAILED_THREAD.to_owned())));
            return false;
        }
        true
    }

    /// Activates a previously validated candidate token. The store commit must already have
    /// succeeded; on refusal the caller rolls the store back.
    pub fn activate_prepared(&mut self, token: u64) -> bool {
        if let Some(config) = self.prepared_configs.remove(&token) {
            self.activating_configs.insert(token, config);
            self.config_error = None;
            self.config_warning = None;
        }
        let job = self.next_job();
        if !self.send_job(Job::ActivatePrepared { job, token }) {
            self.prepared_activated
                .push((token, Err(FAILED_THREAD.to_owned())));
            return false;
        }
        self.phase = Phase::Starting;
        true
    }

    /// Drops a validated candidate token without applying it.
    pub fn discard_prepared(&mut self, token: u64) {
        self.prepared_configs.remove(&token);
        let job = self.next_job();
        let _ = self.send_job(Job::DiscardPrepared { job, token });
    }

    /// Refreshes discovered peers for one group (or every group when `None`) through the live
    /// control session. The updated status arrives as a normal status snapshot.
    pub fn refresh_peers(&mut self, _group: Option<String>) -> bool {
        let job = self.next_job();
        self.send_job(Job::RefreshPeers { job })
    }

    /// The last config rejection, if the last start or apply could not start.
    pub fn config_error(&self) -> Option<&str> {
        self.config_error.as_deref()
    }

    /// Drops the last rejection. Called when the document is edited: the message was about the
    /// configuration that was refused, not the one the user is now changing.
    ///
    /// The worker owns the refusal it emitted, so the clear has to reach it too — otherwise the
    /// next job's authoritative `ConfigError` would bring the old message back. When nothing is
    /// outstanding no job is sent, so an ordinary edit costs nothing.
    pub fn clear_config_error(&mut self) {
        if self.config_error.is_none() {
            return;
        }
        self.config_error = None;
        let job = self.next_job();
        let _ = self.send_job(Job::ClearConfigError { job });
    }

    /// Why part of the accepted config is not acting, if it is not: services staged with no group
    /// joined. Distinct from [`Engine::config_error`] — the engine is running.
    pub fn config_warning(&self) -> Option<&str> {
        self.config_warning.as_deref()
    }

    /// Takes the last pairing answer, if one arrived since the previous call.
    ///
    /// The app's `poll` calls this right after [`Engine::poll`]: a decoded payload is state the app
    /// owns (a row, a keychain write), not something the engine can cache for it.
    pub fn take_imported(&mut self) -> Option<ImportOutcome> {
        self.imported.take()
    }

    /// Takes the TOFU warning that arrived since the previous call, if any.
    ///
    /// Always an [`EngineEvent::TofuMismatch`]. The engine stays stopped while the app shows it:
    /// the only way past is [`Engine::trust_server`], which is the user's decision to make.
    pub fn take_tofu_mismatch(&mut self) -> Option<(String, String, String)> {
        match self.tofu.take() {
            Some(EngineEvent::TofuMismatch {
                url,
                cached,
                candidate,
            }) => Some((url, cached, candidate)),
            _ => None,
        }
    }

    /// The warning currently outstanding, without taking it: the banner reads it every frame.
    pub fn tofu_mismatch(&self) -> Option<(&str, &str, &str)> {
        match self.tofu.as_ref() {
            Some(EngineEvent::TofuMismatch {
                url,
                cached,
                candidate,
            }) => Some((url, cached, candidate)),
            _ => None,
        }
    }

    /// Why the last trust attempt was refused, if it was.
    pub fn trust_error(&self) -> Option<&str> {
        self.trust_error.as_deref()
    }

    /// Accepts the identity a TOFU warning named: pin it, then reconnect.
    ///
    /// Nothing happens on this thread. The worker fetches the document, checks that it really
    /// offers the approved NodeID, writes `server-cache.json` and restarts the engine; the frame
    /// thread only hands over the decision.
    pub fn trust_server(&mut self, url: impl Into<String>, node_id: impl Into<String>) {
        self.trust_error = None;
        let config = self.config.clone();
        let job = self.next_job();
        if !self.send_job(Job::TrustServer {
            job,
            url: url.into(),
            node_id: node_id.into(),
            config,
        }) {
            self.phase = Phase::Failed(FAILED_THREAD.to_owned());
        }
    }

    /// Drops the outstanding warning without pinning anything (the user dismissed it).
    pub fn dismiss_tofu_mismatch(&mut self) {
        self.tofu = None;
    }

    /// The connection as the config describes it, with whatever has been resolved so far.
    fn idle_connection(&self) -> ConnectionStatus {
        ConnectionStatus::from_target(&self.config.server)
    }

    /// Whether this run has a control-plane session to open: a group credential, never a service
    /// table. The same predicate as the worker's, so the idle badge cannot disagree with it.
    fn dialling(&self) -> bool {
        self.config.has_group()
    }

    /// Replaces the service tables and refreshes the engine with them. (`Engine::apply` stays
    /// what it was in M1: applying one already-built event to the cached state.)
    ///
    /// Validation happens **before** the running engine is torn down: a config it will not accept
    /// comes back as `ConfigError` and the configuration that was working keeps running. An
    /// accepted refresh cancels and joins `run` — its endpoint and every consumer it opened are
    /// gone — before the new config binds anything. With no group joined there is no `run` to
    /// replace: the rows are recorded and `ConfigWarning` says they are not registered.
    pub fn apply_services(&mut self, services: Services) {
        self.config.services = services;
        self.config_error = None;
        self.config_warning = None;
        let config = self.config.clone();
        let job = self.next_job();
        if !self.send_job(Job::Apply { job, config }) {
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
        self.config_error = None;
        self.config_warning = None;
        let config = self.config.clone();
        let job = self.next_job();
        if !self.send_job(Job::Start { job, config }) {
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
        let job = self.next_job();
        if !self.send_job(Job::Stop { job }) {
            self.phase = Phase::Stopped;
        }
    }

    /// Stops the engine and waits at most `timeout` for the worker to finish teardown.
    ///
    /// Exit path only (quit / relaunch), never a frame: ordinary Stop stays asynchronous so the
    /// UI thread never waits on I/O. Waiting here lets the endpoint release its port before the
    /// process exits or the relaunch helper starts the next instance.
    pub fn stop_blocking(&mut self, timeout: Duration) -> bool {
        if self.link.is_none() {
            self.phase = Phase::Stopped;
            return true;
        }
        self.phase = Phase::Stopping;
        let target = self.next_job();
        if !self.send_job(Job::Stop { job: target }) {
            self.phase = Phase::Stopped;
            return true;
        }
        let deadline = Instant::now() + timeout;
        loop {
            self.poll();
            if self.done_job >= target {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// Sends a command. `Start`, `Stop`, `Apply` and the three pairing commands are real;
    /// `SetConsumer` is a toggle the store owns, and M2 applies the whole table with
    /// [`Engine::apply_services`] instead of mutating one row of a running engine.
    pub fn send(&mut self, command: Command) {
        match command {
            Command::Start => self.start(),
            Command::Stop => self.stop(),
            Command::Apply(services) => self.apply_services(services),
            Command::SetConsumer { .. } => {}
            Command::PairText { payload } => self.import(ImportInput::Text(payload)),
            Command::PairImage { png } => self.import(ImportInput::Image(png)),
            Command::PairFile { path } => self.import(ImportInput::File(path)),
            Command::TrustServer { url, node_id } => self.trust_server(url, node_id),
            Command::ConfigEdit {
                group,
                target_node_id,
                request_id,
                base_revision,
                payload,
            } => {
                self.config_edit(group, target_node_id, request_id, base_revision, payload);
            }
            Command::ValidateServices { token, services } => {
                self.validate_services(token, services);
            }
            Command::ActivatePrepared { token } => {
                self.activate_prepared(token);
            }
            Command::DiscardPrepared { token } => self.discard_prepared(token),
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
        let target = self.next_job;
        loop {
            self.poll();
            // The *job* has to finish, not just its first phase event: an apply's teardown emits a
            // phase before its start does, and a refused apply is only refused after the tables
            // were built. A handle that never sent a job is trivially settled.
            if self.done_job >= target && !matches!(self.phase, Phase::Starting | Phase::Stopping) {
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
                    let idle = idle_status(self.idle_connection(), self.dialling());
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
                let changed = self.status != *status;
                self.status = *status;
                changed
            }
            EngineEvent::Consumer {
                key,
                phase,
                transport,
                local_port,
            } => {
                let row = self.status.consumers.entry(key.service).or_default();
                let changed = row.phase != phase || row.transport != transport;
                row.phase = phase;
                row.transport = transport;
                if local_port.is_some() {
                    row.local_port = local_port;
                }
                changed
            }
            EngineEvent::Imported(outcome) => {
                // Always a change, even for the same payload twice: a re-imported row is a state
                // the app has to write (a rotated secret), not a value the engine can dedupe.
                self.imported = Some(outcome);
                true
            }
            // Both are changes the app has to act on (a warning card, a reconnect), and both are
            // one-shot: the app takes them, so repeated reports of the same mismatch keep counting.
            EngineEvent::TofuMismatch { .. } => {
                self.tofu = Some(event.clone());
                true
            }
            EngineEvent::Trusted { .. } => {
                self.tofu = None;
                true
            }
            EngineEvent::TrustRefused(message) => {
                let changed = self.trust_error.as_deref() != Some(message.as_str());
                self.trust_error = Some(message);
                changed
            }
            // The two config events are independent and each carries the worker's authoritative
            // state for the job that just finished: they never clear each other, because a
            // refused apply can leave a staged identity-only run in place, and the worker emits
            // both current values before `Done`.
            EngineEvent::ConfigError(error) => match error {
                Some(message) => {
                    let changed = self.config_error.as_deref() != Some(message.as_str());
                    self.config_error = Some(message);
                    changed
                }
                None => {
                    let changed = self.config_error.is_some();
                    self.config_error = None;
                    changed
                }
            },
            EngineEvent::ConfigWarning(warning) => match warning {
                Some(message) => {
                    let changed = self.config_warning.as_deref() != Some(message.as_str());
                    self.config_warning = Some(message);
                    changed
                }
                None => {
                    let changed = self.config_warning.is_some();
                    self.config_warning = None;
                    changed
                }
            },
            EngineEvent::ConfigEditRequest(request) => {
                self.config_edit_requests.push_back(request);
                true
            }
            EngineEvent::ConfigEditResult(result) => {
                self.config_edit_results.push(result);
                true
            }
            EngineEvent::ServicesValidated { token, result } => {
                if result.is_err() {
                    self.prepared_configs.remove(&token);
                }
                self.services_validated.push((token, result));
                true
            }
            EngineEvent::PreparedActivated { token, result } => {
                match &result {
                    Ok(()) => {
                        if let Some(config) = self.activating_configs.remove(&token) {
                            self.config = config;
                        }
                    }
                    Err(_) => {
                        // A refused activation leaves the previous services configured.
                        self.prepared_configs.remove(&token);
                        self.activating_configs.remove(&token);
                    }
                }
                self.prepared_activated.push((token, result));
                true
            }
            EngineEvent::Done { job } => {
                self.done_job = self.done_job.max(job);
                false
            }
        }
    }

    fn send_job(&mut self, job: Job) -> bool {
        self.ensure_link();
        self.link.as_ref().is_some_and(|link| link.send(job))
    }

    /// The number for the next job. Bumped before the send: a job the link refuses keeps its
    /// number unused rather than reusing one the worker may already have finished.
    fn next_job(&mut self) -> u64 {
        self.next_job += 1;
        self.next_job
    }

    /// Queues a pairing decode. A dead engine thread is an answer too: the card says so instead of
    /// waiting forever for a payload nobody will read.
    fn import(&mut self, input: ImportInput) {
        let job = self.next_job();
        if !self.send_job(Job::Pair { job, input }) {
            self.imported = Some(ImportOutcome::Failed(FAILED_THREAD.to_owned()));
        }
    }

    fn ensure_link(&mut self) {
        if self.link.is_some() {
            return;
        }
        let (jobs, jobs_rx) = mpsc::sync_channel(ENGINE_JOB_CAPACITY);
        let inbox = Arc::new(Mutex::new(Vec::new()));
        let waker = Arc::new(Mutex::new(None));
        let spy: SpySlot = Arc::new(Mutex::new(self.spy.clone()));
        let config_edit = ConfigEditBridge::new(
            self.config_edit_editable,
            self.config_edit_revision,
            self.config_edit_installed,
            self.config_edit_timeout,
            Arc::clone(&inbox),
            Arc::clone(&waker),
        );
        let mut worker = Worker {
            inbox: Arc::clone(&inbox),
            waker: Arc::clone(&waker),
            spy: Arc::clone(&spy),
            runtime: None,
            running: None,
            connection: ConnectionStatus::default(),
            dialling: false,
            error: None,
            warning: None,
            config: None,
            node_id: None,
            config_edit: Arc::clone(&config_edit),
            command_tx: None,
            prepared: BTreeMap::new(),
        };
        let served = rune::task::serve(ENGINE_THREAD, jobs_rx, move |job: Job| {
            worker.handle(job);
            ControlFlow::Continue(())
        });
        if served.is_ok() {
            self.link = Some(Link {
                jobs,
                inbox,
                waker,
                spy,
                config_edit,
            });
        }
    }
}

const FAILED_THREAD: &str = "the engine thread could not be started";

// --- The serve thread -------------------------------------------------------------------------

/// Everything the serve thread owns. Dropped when the UI drops the last [`Engine`] (the job
/// channel disconnects), which is where a quit without Stop cancels `run` and lets it close its
/// endpoint instead of being cancelled mid-flight by the runtime.
struct PreparedActivation {
    config: EngineConfig,
    client: Option<CoreConfig>,
}

struct Worker {
    inbox: Arc<Mutex<Vec<EngineEvent>>>,
    waker: Arc<Mutex<Option<Waker>>>,
    /// The test seam's sink (see [`BuiltTables`]).
    spy: SpySlot,
    runtime: Option<tokio::runtime::Runtime>,
    running: Option<Running>,
    /// Target state + forwarded-request responders, shared with the UI handle.
    config_edit: Arc<ConfigEditBridge>,
    /// Command channel to the running meshly-core client; `None` when no run is live.
    command_tx: Option<tokio::sync::mpsc::UnboundedSender<core_client::ClientCommand>>,
    /// Validated candidate configs waiting for activation, keyed by token.
    prepared: BTreeMap<u64, PreparedActivation>,
    /// The connection a stopped engine reports: the one the last *started* config named.
    connection: ConnectionStatus,
    /// Whether the last started config had a group credential to register with: an engine with
    /// nothing to join is `NotConfigured` rather than "unregistered", which would claim a session
    /// it never tried to open.
    dialling: bool,
    /// The refusal the last config job ended with, if any. The worker owns it so every job can
    /// emit the authoritative value before `Done`: a job that accepts a config clears a refusal an
    /// earlier job left behind.
    error: Option<String>,
    /// The staging advisory for the current run, if any. The worker owns this so every job can
    /// emit the authoritative value before `Done`: a job that stages nothing clears a warning an
    /// earlier job left behind.
    warning: Option<String>,
    /// The config the running (or last) engine was started with, so `TrustServer` can reconnect
    /// without the app resending it.
    config: Option<EngineConfig>,
    /// The identity the last start loaded. Kept so a refused apply can put the phase back where
    /// it was — the handle optimistically said `Starting` when it queued the job.
    node_id: Option<NodeId>,
}

enum Running {
    /// The identity is loaded; no control plane is configured, so nothing is on the network.
    IdentityOnly,
    /// `meshly_core_client::run` is driving on our runtime.
    Tunnels {
        cancel: core_client::CancellationToken,
        /// Joins the `run` future and the pump that drains its events; `Ok(())` after a clean
        /// teardown. The pump is awaited inside this task, so the run's terminal events are
        /// always delivered after every event core queued.
        driven: tokio::task::JoinHandle<Result<(), String>>,
        /// Set by the driven task when `run` has returned and its final events were delivered,
        /// so the next job reaps the finished handle instead of refusing to start.
        completed: Arc<AtomicBool>,
    },
}

impl Worker {
    fn handle(&mut self, job: Job) {
        // A run that ended between jobs (startup failure, TOFU mismatch) left its handle in
        // `running`; reap it before the next command so Start/Stop sees the truth.
        self.reap_finished();
        let id = job.id();
        match job {
            Job::Start { config, .. } => self.start(config, None),
            Job::Apply { config, .. } => {
                // Build and validate before the teardown: a refresh that cannot start must leave
                // the running configuration exactly as it was. An apply with no group still
                // passes — `start` runs identity-only, records the tables and says what is not
                // registered. The validated value is what `start` then runs, so the pre-check and
                // the run cannot disagree about a config the filesystem changed underneath.
                match self.prepare(&config) {
                    Err(refusal) => {
                        let (built, message) = *refusal;
                        self.refuse_apply(built, message);
                    }
                    Ok(prepared) => {
                        // A restart must not leave the previous endpoint, thread or consumers
                        // behind: `stop` cancels `run` and joins it before anything new binds.
                        self.stop();
                        self.start(config, prepared);
                    }
                }
            }
            Job::Stop { .. } => self.stop(),
            Job::ClearConfigError { .. } => self.error = None,
            Job::Pair { input, .. } => self.emit(EngineEvent::Imported(decode_invite(input))),
            Job::TrustServer {
                url,
                node_id,
                config,
                ..
            } => self.trust_server(url, node_id, config),
            Job::ConfigEdit {
                target_node_id,
                request_id,
                base_revision,
                payload,
                ..
            } => {
                self.send_config_edit_command(
                    target_node_id,
                    request_id,
                    base_revision,
                    payload,
                );
            }
            Job::ValidateServices { token, config, .. } => {
                let result = match self.prepare(&config) {
                    Ok(client) => {
                        self.prepared
                            .insert(token, PreparedActivation { config, client });
                        if self.prepared.len() > 16 {
                            let oldest = *self.prepared.keys().next().unwrap_or(&token);
                            self.prepared.remove(&oldest);
                        }
                        Ok(())
                    }
                    Err(refusal) => {
                        let (_, message) = *refusal;
                        Err(message)
                    }
                };
                self.emit(EngineEvent::ServicesValidated { token, result });
            }
            Job::ActivatePrepared { token, .. } => {
                let result = match self.prepared.remove(&token) {
                    Some(prepared) => {
                        self.stop();
                        self.start(prepared.config, prepared.client);
                        Ok(())
                    }
                    None => Err("no validated configuration for that token".to_owned()),
                };
                self.emit(EngineEvent::PreparedActivated { token, result });
            }
            Job::DiscardPrepared { token, .. } => {
                self.prepared.remove(&token);
            }
            Job::RefreshPeers { .. } => {
                let _ = self.send_command(core_client::ClientCommand::RefreshPeers);
            }
        }
        // The authority on both config facts: the job says what the engine now holds, `None`
        // included, so a refusal or warning from the job before this one cannot be re-applied
        // forever by the handle.
        self.emit(EngineEvent::ConfigError(self.error.clone()));
        self.emit(EngineEvent::ConfigWarning(self.warning.clone()));
        // Last, after every event the job produced: the handle's `wait_settled` is what reads it.
        self.emit(EngineEvent::Done { job: id });
    }

    fn send_command(&mut self, command: core_client::ClientCommand) -> bool {
        match self.command_tx.as_ref() {
            Some(tx) => tx.send(command).is_ok(),
            None => false,
        }
    }

    /// Outbound config edit: validate locally, then hand it to meshly-core's command channel.
    /// Core runs it off the heartbeat/control loop and emits `ClientEvent::ConfigEditResult`,
    /// which the pump translates into the engine's own result event with the request id intact.
    fn send_config_edit_command(
        &mut self,
        target_node_id: String,
        request_id: String,
        base_revision: u64,
        payload: String,
    ) {
        if let Err(error) = meshly_core_proto::config_edit::validate_request_id(&request_id) {
            let message = error.message.unwrap_or_else(|| "invalid request_id".to_owned());
            self.emit(EngineEvent::ConfigEditResult(ConfigEditResult::local_error(
                request_id,
                ConfigEditErrorKind::InvalidPayload,
                message,
            )));
            return;
        }
        let payload_value: serde_json::Value = match serde_json::from_str(&payload) {
            Ok(value) => value,
            Err(_) => {
                self.emit(EngineEvent::ConfigEditResult(ConfigEditResult::local_error(
                    request_id,
                    ConfigEditErrorKind::InvalidPayload,
                    "payload is not valid JSON",
                )));
                return;
            }
        };
        let command = core_client::ClientCommand::ConfigEdit {
            target_node_id,
            request_id: request_id.clone(),
            base_revision,
            payload: payload_value,
        };
        if !self.send_command(command) {
            self.emit(EngineEvent::ConfigEditResult(ConfigEditResult::local_error(
                request_id,
                ConfigEditErrorKind::TargetOffline,
                "no live control session",
            )));
        }
    }

    /// Brings `config` up. `prepared` is the client config an apply already built and validated
    /// *before* it tore the old run down: `meshly-core` is handed that exact value, so a config
    /// that passed the pre-check cannot fail a second one behind a dead tunnel.
    fn start(&mut self, config: EngineConfig, prepared: Option<CoreConfig>) {
        if self.running.is_some() {
            return;
        }
        self.command_tx = None;
        self.config_edit.cancel_pending();
        // This job decides afresh what is refused and what is staged; the previous job's answer
        // is not this run's.
        self.error = None;
        self.warning = None;
        self.emit(EngineEvent::Phase(Phase::Starting));
        // Local until a run actually exists. A refused config must not leave the idle status
        // claiming a session the engine never tried to open, so the worker's `connection` and
        // `dialling` are only replaced where `running` is.
        let connection = ConnectionStatus::from_target(&config.server);
        // A group credential — not a service table — opens a control-plane session: meshly-core's
        // client refuses to run without one (`init_groups` has nothing to derive), and a service
        // with no group has nobody to register with. Services describe what a joined group
        // registers; they never decide whether the engine runs.
        let dialling = config.has_group();
        self.config = Some(config.clone());
        let identity = match node_id(config.identity_path.as_deref()) {
            Ok(node_id) => NodeId::new(node_id),
            Err(error) => {
                self.log(LogLevel::Error, format!("identity: {error}"));
                self.emit(EngineEvent::Phase(Phase::Failed(error.to_string())));
                return;
            }
        };
        self.log(LogLevel::Info, format!("identity loaded: {identity}"));
        self.node_id = Some(identity.clone());
        self.emit(EngineEvent::Phase(Phase::Running { node_id: identity }));

        if !dialling {
            // Identity-only. The service rows are still this document's configuration: record
            // them — the test seam sees exactly what a run would send — and say plainly that
            // nothing is registered yet, instead of refusing the whole start over a missing
            // group.
            self.stage_services(&config);
            let status = idle_status(connection.clone(), dialling);
            self.connection = connection;
            self.dialling = dialling;
            self.running = Some(Running::IdentityOnly);
            // Only now is this config's idle status the engine's own: a refused config below
            // must not leave the handle claiming a session it never tried to open.
            self.emit(EngineEvent::Status(Box::new(status)));
            return;
        }

        let (client, prevalidated) = match prepared {
            Some(client) => (client, true),
            None => match client_config(&config) {
                Ok(client) => (client, false),
                Err(message) => {
                    self.record(BuiltTables {
                        error: Some(message.clone()),
                        ..BuiltTables::default()
                    });
                    self.reject(message);
                    return;
                }
            },
        };
        let mut built = BuiltTables::from_client_config(&client);
        built.has_auth_token = config
            .auth_token
            .as_deref()
            .is_some_and(|token| !token.trim().is_empty());
        // Every start is a request to bring this config up, not just an apply: `validate()` is
        // what says whether it can (an empty secret, a missing static root, a reserved service
        // name, a contradictory control plane …). A refused start says so and stops. An apply
        // already ran this exact check on this exact value, so it is not run twice.
        if !prevalidated && let Err(error) = client.validate() {
            let message = format!("{error}");
            built.error = Some(message.clone());
            self.record(built);
            self.reject(message);
            return;
        }
        built.validated = true;
        self.record(built);

        if config.offline {
            // Headless: the tables above are what matters, and a screenshot must not open a
            // socket (or write a TOFU pin into the reviewer's own config directory).
            self.log(
                LogLevel::Info,
                "headless run: control plane not dialled".to_owned(),
            );
            let status = idle_status(connection.clone(), dialling);
            self.connection = connection;
            self.dialling = dialling;
            self.running = Some(Running::IdentityOnly);
            self.emit(EngineEvent::Status(Box::new(status)));
            return;
        }

        self.log(
            LogLevel::Info,
            format!(
                "control plane: {} ({})",
                connection.mode,
                connection
                    .url
                    .as_deref()
                    .or(connection.node_id.as_deref())
                    .unwrap_or("meshly-core's default discovery URL")
            ),
        );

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

        // The run is accepted and the runtime is up, so this idle status belongs to it; emit it
        // before anything is spawned so no core event can arrive ahead of it.
        let status = idle_status(connection.clone(), dialling);
        let idle = status.clone();
        self.connection = connection;
        self.dialling = dialling;
        self.emit(EngineEvent::Status(Box::new(status)));

        let (events, mut received) = tokio::sync::mpsc::channel(CLIENT_EVENT_BUFFER);
        let inbox = Arc::clone(&self.inbox);
        let waker = Arc::clone(&self.waker);

        let cancel = core_client::CancellationToken::new();
        let token = cancel.clone();
        let cancel_check = cancel.clone();
        let completed = Arc::new(AtomicBool::new(false));
        let done = Arc::clone(&completed);
        let failure_inbox = Arc::clone(&self.inbox);
        let failure_waker = Arc::clone(&self.waker);
        let auth = match config.auth_token.as_deref().map(str::trim) {
            Some(token) if !token.is_empty() => {
                core_client::auth::AuthCredential::Bearer(token.to_owned())
            }
            _ => core_client::auth::AuthCredential::None,
        };
        let (command_tx, commands) = tokio::sync::mpsc::unbounded_channel();
        self.command_tx = Some(command_tx);
        let config_edit = self
            .config_edit
            .installed()
            .then(|| client::build_endpoint(Arc::clone(&self.config_edit)));
        let driven = handle.spawn(async move {
            // The pump drains core's event channel into the inbox. It is awaited inside this
            // task, after `run` has returned and dropped its sender, so every event core queued
            // (`ClientPhase::Starting` included) reaches the inbox before this run's terminal
            // events: a late `Starting` must never land after `Phase::Failed`.
            let pump = tokio::spawn(async move {
                while let Some(event) = received.recv().await {
                    if let Some(event) = translate(event) {
                        deliver(&inbox, &waker, event);
                    }
                }
            });
            let outcome = client::run(
                client, auth, config_edit, commands, token, events,
            )
            .await;
            // `run` has returned and dropped its sender, so the pump has nothing left to wait
            // for: join it before delivering the terminal events below.
            let _ = pump.await;
            // `anyhow::Error` down to a `String` here: the UI shows the engine's message, and no
            // other part of this crate names an error type. The one exception is the TOFU verdict,
            // which is a *decision* the user has to make rather than a sentence to read: it is
            // taken apart here, on the engine thread, before the message is flattened.
            let cancelled = cancel_check.is_cancelled();
            let events = match &outcome {
                Ok(()) => Vec::new(),
                Err(error) => failure_events(error, cancelled),
            };
            done.store(true, Ordering::Release);
            if !cancelled {
                for event in events {
                    deliver(&failure_inbox, &failure_waker, event);
                }
                if let Err(error) = &outcome {
                    logs::engine(LogLevel::Error, format!("engine failed: {error:#}"));
                    deliver(
                        &failure_inbox,
                        &failure_waker,
                        EngineEvent::Status(Box::new(idle)),
                    );
                }
            }
            outcome.map_err(|error| format!("{error:#}"))
        });
        self.running = Some(Running::Tunnels {
            cancel,
            driven,
            completed,
        });
    }

    /// Takes a finished driven task out of `running` so the next job sees an idle worker.
    fn reap_finished(&mut self) {
        let finished = matches!(
            self.running.as_ref(),
            Some(Running::Tunnels { completed, .. }) if completed.load(Ordering::Acquire)
        );
        if !finished {
            return;
        }
        let Some(Running::Tunnels { driven, .. }) = self.running.take() else {
            return;
        };
        if let Some(runtime) = self.runtime.as_ref() {
            let _ = runtime.block_on(driven);
        }
    }

    /// Pins the identity the user approved, then reconnects with the config that failed.
    ///
    /// Everything slow happens here: a blocking HTTP fetch on a private runtime, a read-modify-write
    /// of `server-cache.json`, then the restart. The document is fetched again rather than carried
    /// from the mismatch, and the approved NodeID must be the one it still offers — the user
    /// approved a fingerprint, not "whatever the server says next".
    fn trust_server(&mut self, url: String, node_id: String, config: EngineConfig) {
        match pin_server(&url, &node_id) {
            Ok(()) => {
                self.log(
                    LogLevel::Info,
                    format!("pinned {url} to {node_id}; reconnecting"),
                );
                self.emit(EngineEvent::Trusted {
                    url: url.clone(),
                    node_id: node_id.clone(),
                });
                // The failed run is still `Running::Tunnels` with a finished future: tear it down
                // (which is also what reports the failure) and start again on the new pin.
                self.stop();
                self.start(config, None);
            }
            Err(message) => {
                self.log(LogLevel::Error, format!("trust refused: {message}"));
                self.emit(EngineEvent::TrustRefused(message));
            }
        }
    }

    /// A config the engine would not accept: nothing was started, and the Overview card carries
    /// the reason while the Services page keeps the rows so the user can fix them.
    fn reject(&mut self, message: String) {
        // A refused config stages nothing: the warning belongs to the run this start did not make.
        self.warning = None;
        self.error = Some(message.clone());
        self.log(LogLevel::Warn, format!("start refused: {message}"));
        self.emit(EngineEvent::Phase(Phase::Failed(message)));
    }

    /// Builds and validates the config an apply would run, **before** the running engine is torn
    /// down. `Err` is the refusal, with the tables it got as far as building; `Ok(None)` means
    /// there is no group credential — nothing will run, so nothing can be refused, and `start`
    /// stages the tables instead.
    fn prepare(
        &self,
        config: &EngineConfig,
    ) -> Result<Option<CoreConfig>, Box<(BuiltTables, String)>> {
        if !config.has_group() {
            return Ok(None);
        }
        let client = match client_config(config) {
            Ok(client) => client,
            Err(message) => {
                let built = BuiltTables {
                    error: Some(message.clone()),
                    ..BuiltTables::default()
                };
                return Err(Box::new((built, message)));
            }
        };
        let mut built = BuiltTables::from_client_config(&client);
        built.has_auth_token = config
            .auth_token
            .as_deref()
            .is_some_and(|token| !token.trim().is_empty());
        match client.validate() {
            Ok(()) => Ok(Some(client)),
            Err(error) => {
                let message = format!("{error}");
                built.error = Some(message.clone());
                Err(Box::new((built, message)))
            }
        }
    }

    /// A refresh the engine refused. The previous run, if any, keeps going: the message is the
    /// whole answer, and the phase goes back to what it was — the handle said `Starting` when it
    /// queued the job.
    fn refuse_apply(&mut self, built: BuiltTables, message: String) {
        // The previous run keeps going untouched, so its staging advisory stays: only the refusal
        // is new. Both are emitted together before `Done`.
        self.error = Some(message.clone());
        self.record(built);
        self.log(LogLevel::Warn, format!("apply refused: {message}"));
        match self.node_id.clone() {
            Some(node_id) if self.running.is_some() => {
                self.emit(EngineEvent::Phase(Phase::Running { node_id }));
            }
            _ => self.emit(EngineEvent::Phase(Phase::Failed(message))),
        }
    }

    /// Records the tables of a config that cannot dial (no group), and warns when something is
    /// staged. They are the tables a run *would* send; **nothing is validated** — there is nothing
    /// to refuse a config that will not register anything, so a bad row is caught by the grouped
    /// apply that follows, not here.
    fn stage_services(&mut self, config: &EngineConfig) {
        if config.services.is_empty() {
            return;
        }
        let mut built = match client_config(config) {
            Ok(client) => BuiltTables::from_client_config(&client),
            Err(message) => BuiltTables {
                error: Some(message),
                ..BuiltTables::default()
            },
        };
        built.has_auth_token = config
            .auth_token
            .as_deref()
            .is_some_and(|token| !token.trim().is_empty());
        let problem = built.error.clone();
        self.record(built);

        // Note the wording: `has_group()` is false both when no group is named *and* when its
        // credential never reached the keychain, so the sentence names the credential, not the row.
        let count = config.services.len();
        let message = match problem {
            Some(error) => format!("no group credential is loaded — {error}"),
            None => format!(
                "no group credential is loaded, so {count} configured service{} {} not active — \
                 join a group, then apply again",
                if count == 1 { "" } else { "s" },
                if count == 1 { "is" } else { "are" },
            ),
        };
        self.log(LogLevel::Warn, message.clone());
        self.warning = Some(message);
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
        // A stopped engine stages nothing, whatever the run before it staged.
        self.warning = None;
        self.command_tx = None;
        self.config_edit.cancel_pending();
        let mut ending = EngineEvent::Phase(Phase::Stopped);
        match self.running.take() {
            None | Some(Running::IdentityOnly) => {}
            Some(Running::Tunnels { cancel, driven, .. }) => {
                cancel.cancel();
                let outcome = match self.runtime.as_ref() {
                    // Waits for `run` to abort and join its tasks and close the endpoint: the
                    // contract says nothing it started outlives that future. The pump is awaited
                    // inside this task, so core's last events (Stopping/Stopped included) are
                    // already in the inbox when this returns.
                    Some(runtime) => runtime.block_on(driven),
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
        match &ending {
            EngineEvent::Phase(Phase::Failed(message)) => {
                self.log(LogLevel::Error, format!("engine failed: {message}"));
            }
            _ => self.log(LogLevel::Info, "engine stopped".to_owned()),
        }
        // The phase first, the status last. The handle resets its own idle status when it sees
        // `Stopped` — from the config it is holding, which a refused apply may have replaced — and
        // the run that actually existed has the last word on what it was dialling.
        self.emit(ending);
        // A stopped engine has no session and no rows, whatever it reported a moment ago; a
        // failed one has no session either, so the control line never outlives the phase.
        self.emit(EngineEvent::Status(Box::new(idle_status(
            self.connection.clone(),
            self.dialling,
        ))));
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

    /// One of the engine's own lines, through the same process-wide bus the dialog drains. Not
    /// through `tracing`: these are the engine's own account of what it did, and they must appear
    /// even when `RUST_LOG` silences everything or another subscriber owns the process.
    fn log(&self, level: LogLevel, line: String) {
        logs::engine(level, line);
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let Some(Running::Tunnels { cancel, driven, .. }) = self.running.take() else {
            return;
        };
        cancel.cancel();
        if let Some(runtime) = self.runtime.as_ref() {
            let _ = runtime.block_on(driven);
        }
    }
}

const FAILED_RUNTIME: &str = "the engine runtime is unavailable";

/// Queues `event` for the UI thread and wakes it. Called on the engine thread (and on the tokio
/// runtime's threads by the pump task); never on the frame thread.
fn deliver(inbox: &Mutex<Vec<EngineEvent>>, waker: &Mutex<Option<Waker>>, event: EngineEvent) {
    if let Ok(mut queued) = inbox.lock() {
        push_bounded(&mut queued, event);
    }
    // Clone the waker out before calling it: it belongs to the app, and calling into foreign
    // code with our own lock held is how a deadlock starts.
    let wake = waker.lock().ok().and_then(|slot| slot.clone());
    if let Some(wake) = wake {
        wake();
    }
}

/// Adds one event under the hard queue bound, merging the newest state snapshot instead of
/// letting a minimised window accumulate old reports.
fn push_bounded(queued: &mut Vec<EngineEvent>, event: EngineEvent) {
    let merge = match &event {
        EngineEvent::Status(_) => Some(0u8),
        EngineEvent::ConfigError(_) => Some(1),
        EngineEvent::ConfigWarning(_) => Some(2),
        EngineEvent::Consumer { .. } => None,
        _ => None,
    };
    match merge {
        Some(_) => {
            let same = |existing: &EngineEvent| {
                matches!(
                    (&event, existing),
                    (EngineEvent::Status(_), EngineEvent::Status(_))
                        | (EngineEvent::ConfigError(_), EngineEvent::ConfigError(_))
                        | (EngineEvent::ConfigWarning(_), EngineEvent::ConfigWarning(_))
                )
            };
            if let Some(slot) = queued.iter_mut().find(|existing| same(existing)) {
                *slot = event;
                return;
            }
        }
        None => {
            if let EngineEvent::Consumer { key, .. } = &event {
                let key = key.clone();
                if let Some(slot) = queued.iter_mut().find(|existing| {
                    matches!(existing, EngineEvent::Consumer { key: k, .. } if *k == key)
                }) {
                    *slot = event;
                    return;
                }
            }
        }
    }
    if queued.len() >= ENGINE_EVENT_CAPACITY {
        queued.remove(0);
    }
    queued.push(event);
}

/// The status of an engine that is not on the network: no session, no rows, and the control plane
/// as the config describes it (`dialling` says whether this run has anything to register).
fn idle_status(connection: ConnectionStatus, dialling: bool) -> EngineStatus {
    EngineStatus {
        control: ControlStatus {
            phase: if dialling {
                ControlPhase::Unregistered
            } else {
                ControlPhase::NotConfigured
            },
            ..ControlStatus::default()
        },
        connection,
        consumers: BTreeMap::new(),
        groups: BTreeMap::new(),
        publishers: BTreeMap::new(),
        auth: AuthStatus::default(),
    }
}

/// The engine's own config type, built here and nowhere else: `app` never mirrors a field name.
///
/// The *table* is the encoding of a row's kind: a consumer row whose kind is `ssh` is already in
/// [`Services::ssh_forward`], a published SSH server in [`Services::ssh`]. `validate()` runs on
/// the result — M2 has services, so a config can now be complete — and its message is what the UI
/// shows when it is not.
/// meshly-core's own client config: the value `meshly_core_client::run` receives.
type CoreConfig = meshly_core_config::config::ClientConfig;

fn client_config(config: &EngineConfig) -> Result<CoreConfig, String> {
    use meshly_core_config::config as core_config;

    let services = &config.services;
    let mut client = core_config::ClientConfig {
        common: core_config::CommonConfig {
            identity_path: config.identity_path.clone(),
            ..core_config::CommonConfig::default()
        },
        // The control plane, as a target meshly-core can resolve. Official with no overrides is
        // `None`: no `[server]` block at all, which is the zero-configuration default and what
        // makes meshly-core fetch its own discovery URL.
        server: server_target(&config.server)?,
        ..core_config::ClientConfig::default()
    };

    if config.groups.is_empty() {
        client.group_token = config.group_token.clone();
    } else {
        // `meshly-core`'s `[[join]]` carries passwords only. A legacy token is
        // a single global scope: one token group may use it, mixed/multiple
        // token groups cannot be represented and are rejected loudly.
        let mut join = Vec::new();
        let mut legacy_token: Option<String> = None;
        for group in &config.groups {
            match &group.credential {
                GroupCredential::Password(password) => join.push(core_config::JoinGroupConfig {
                    name: group.name.clone(),
                    password: password.clone(),
                }),
                GroupCredential::Token(token) => {
                    if legacy_token.is_some() {
                        return Err(
                            "only one legacy token group can be joined at a time".to_owned()
                        );
                    }
                    legacy_token = Some(token.clone());
                }
            }
        }
        if legacy_token.is_some() && !join.is_empty() {
            return Err("a legacy token group cannot be combined with password groups".to_owned());
        }
        client.group_token = legacy_token;
        client.join = join;
    }

    for row in &services.expose {
        let _ = public_uuid("expose", &row.name, row.uuid.as_deref())?;
        client.expose.push(core_config::ExposeConfig {
            name: row.name.clone(),
            local_addr: addr("expose", &row.name, &row.local_addr)?,
            shared_secret: secret(&row.shared_secret),
            groups: row.groups.clone(),
        });
    }
    for row in &services.statics {
        if !row.root_dir.exists() {
            return Err(format!(
                "static {:?}: root_dir {} does not exist",
                row.name,
                row.root_dir.display()
            ));
        }
        if !row.root_dir.is_dir() {
            return Err(format!(
                "static {:?}: root_dir {} is not a directory",
                row.name,
                row.root_dir.display()
            ));
        }
        let _ = public_uuid("static", &row.name, row.uuid.as_deref())?;
        client.static_services.push(core_config::StaticConfig {
            name: row.name.clone(),
            root_dir: row.root_dir.clone(),
            allow_directory_listing: row.allow_directory_listing,
            shared_secret: secret(&row.shared_secret),
            groups: row.groups.clone(),
        });
    }
    // One uuid is one public endpoint. Two services sharing it would make the server's reverse
    // map ambiguous, and the two names are what a user can act on, so the sentence names them
    // rather than echoing the identifier. The pinned meshly-core no longer accepts a public uuid
    // in its client config, so this remains a local validation of the desktop document.
    let mut published: Vec<(&str, &str, &str)> = Vec::new();
    for (table, name, uuid) in services
        .expose
        .iter()
        .map(|row| ("expose", row.name.as_str(), row.uuid.as_deref()))
        .chain(
            services
                .statics
                .iter()
                .map(|row| ("static", row.name.as_str(), row.uuid.as_deref())),
        )
    {
        let Some(uuid) = uuid else { continue };
        if let Some((previous_table, previous_name, _)) =
            published.iter().find(|(_, _, seen)| *seen == uuid)
        {
            return Err(format!(
                "{table} {name:?}: that public identifier is already used by \
                 {previous_table} {previous_name:?} — each uuid is one endpoint"
            ));
        }
        published.push((table, name, uuid));
    }
    for row in &services.ssh {
        client.ssh.push(core_config::SshExposeConfig {
            name: row.name.clone(),
            local_addr: addr("ssh", &row.name, &row.local_addr)?,
            shared_secret: secret(&row.shared_secret),
            keepalive_secs: row.keepalive_secs,
            user: row.user.clone(),
            groups: row.groups.clone(),
        });
    }
    for row in &services.consume {
        client.consume.push(core_config::ConsumeConfig {
            name: row.name.clone(),
            local_bind: addr("consume", &row.name, &row.local_bind)?,
            shared_secret: secret(&row.shared_secret),
            group: row.group.clone(),
            node_id: None,
            addrs: Vec::new(),
            relay_url: None,
        });
    }
    for row in &services.ssh_forward {
        client.ssh_forward.push(core_config::SshForwardConfig {
            name: row.name.clone(),
            local_bind: addr("ssh_forward", &row.name, &row.local_bind)?,
            shared_secret: secret(&row.shared_secret),
            keepalive_secs: row.keepalive_secs,
            user: row.user.clone(),
            group: row.group.clone(),
            node_id: None,
            addrs: Vec::new(),
            relay_url: None,
        });
    }
    Ok(client)
}

/// This crate's [`ServerTarget`] as meshly-core's `[server]` table.
///
/// Official with no overrides is `None` — the absence of the table is the zero-configuration
/// default, and "official, but from this URL / this region" is a table with no identity in it,
/// which `validate_server_target` explicitly allows (a region selects among the official
/// document's servers).
fn server_target(
    target: &ServerTarget,
) -> Result<Option<meshly_core_config::config::ServerTargetConfig>, String> {
    match target {
        ServerTarget::Official {
            url_override,
            region,
        } => {
            if url_override.is_none() && region.is_none() {
                return Ok(None);
            }
            Ok(Some(meshly_core_config::config::ServerTargetConfig {
                url: url_override.clone(),
                node_id: None,
                region: region.clone(),
                addrs: Vec::new(),
                relay_url: None,
            }))
        }
        ServerTarget::SelfHosted {
            url,
            node_id,
            addrs,
            relay_url,
        } => {
            let mut parsed = Vec::with_capacity(addrs.len());
            for raw in addrs {
                let raw = raw.trim();
                if raw.is_empty() {
                    continue;
                }
                parsed.push(raw.parse::<std::net::SocketAddr>().map_err(|_| {
                    format!("the self-hosted server's dial hint {raw:?} is not an ip:port address")
                })?);
            }
            if url.is_none() && node_id.is_none() {
                return Err(
                    "self-hosted mode has no server: paste an invite code, or fill in the \
                     server URL or its NodeID under Preferences → Connection"
                        .to_owned(),
                );
            }
            Ok(Some(meshly_core_config::config::ServerTargetConfig {
                url: url.clone(),
                node_id: node_id.clone(),
                region: None,
                addrs: parsed,
                relay_url: relay_url.clone(),
            }))
        }
    }
}

/// An empty or whitespace-only service secret means "use the group data key".
fn secret(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// A row's public uuid, checked by meshly-core's own validator before it reaches the config.
///
/// Upstream validates again (and rejects duplicates) when the config is loaded, but its message
/// names a TOML table and a line the user never wrote: this layer is what the UI shows. No uuid
/// parser of our own — the canonical form is meshly-core's to define, and one implementation means
/// one answer for input the UI generated itself.
fn public_uuid(table: &str, name: &str, raw: Option<&str>) -> Result<Option<String>, String> {
    let Some(raw) = raw else { return Ok(None) };
    meshly_core_proto::uuid::validate_public_uuid(raw).map_err(|_| {
        format!(
            "{table} {name:?}: the public identifier must be a 36-character lowercase v4 uuid \
             (for example 3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70)"
        )
    })?;
    Ok(Some(raw.to_owned()))
}

fn addr(table: &str, name: &str, raw: &str) -> Result<std::net::SocketAddr, String> {
    raw.parse::<std::net::SocketAddr>()
        .map_err(|_| format!("{table} {name:?}: {raw:?} is not a host:port address"))
}

impl BuiltTables {
    /// Reads the tables back out of the config the engine is about to run, so a test asserts on
    /// what meshly-core received rather than on what `app` asked for.
    fn from_client_config(client: &meshly_core_config::config::ClientConfig) -> BuiltTables {
        BuiltTables {
            // The control-plane NodeID meshly-core will dial: the config's own pin, or the one its
            // `[server]` table names. Official mode resolves it at startup, so it is `None` here
            // until that happens — which is exactly what the spy should say.
            server_node_id: client
                .resolved_server_target()
                .node_id
                .or(client.server_node_id.clone()),
            expose: client.expose.iter().map(|row| row.name.clone()).collect(),
            static_services: client
                .static_services
                .iter()
                .map(|row| row.name.clone())
                .collect(),
            ssh: client.ssh.iter().map(|row| row.name.clone()).collect(),
            consume: client.consume.iter().map(|row| row.name.clone()).collect(),
            ssh_forward: client
                .ssh_forward
                .iter()
                .map(|row| row.name.clone())
                .collect(),
            groups: if client.join.is_empty() {
                client.group_token
                    .iter()
                    .map(|_| "default".to_owned())
                    .collect()
            } else {
                client.join.iter().map(|group| group.name.clone()).collect()
            },
            has_auth_token: false,
            validated: false,
            error: None,
        }
    }
}

/// The events a non-cancelled `run` failure leaves for the UI: a TOFU mismatch is a decision
/// (surface it, then report the safe stopped state), every other startup failure is `Failed`.
fn failure_events(error: &anyhow::Error, cancelled: bool) -> Vec<EngineEvent> {
    if cancelled {
        return Vec::new();
    }
    match tofu_mismatch(error) {
        Some((url, cached, candidate)) => vec![
            EngineEvent::TofuMismatch {
                url,
                cached,
                candidate,
            },
            EngineEvent::Phase(Phase::Stopped),
        ],
        None => vec![EngineEvent::Phase(Phase::Failed(format!("{error:#}")))],
    }
}

/// The TOFU verdict inside a failed run, if that is what stopped it.
///
/// `run` reports a startup failure as one `anyhow` error with context layers; the verdict is a
/// typed `DiscoveryError` somewhere in that chain. Downcasting the chain is what lets the UI show a
/// decision instead of a sentence — and only this verdict: every other failure stays prose.
fn tofu_mismatch(error: &anyhow::Error) -> Option<(String, String, String)> {
    error.chain().find_map(|cause| {
        match cause.downcast_ref::<meshly_core_proto::discovery::DiscoveryError>() {
            Some(meshly_core_proto::discovery::DiscoveryError::TofuMismatch {
                url,
                cached,
                candidate,
            }) => Some((url.clone(), cached.clone(), candidate.clone())),
            _ => None,
        }
    })
}

/// Fetch `url`'s discovery document, check it offers `node_id`, and pin it as trust-on-first-use.
///
/// The pin lands in the same `server-cache.json` the engine reads at startup, next to the document
/// that produced it, so the next launch (which may be offline) dials exactly what was approved.
/// Blocking: engine thread only.
fn pin_server(url: &str, node_id: &str) -> Result<(), String> {
    use meshly_core_proto::discovery::{
        CacheTrustKind, ServerCache, ServerCacheEntry, now_unix_secs,
    };

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("tokio runtime: {error}"))?;
    let (document, etag) = runtime
        .block_on(core_client::discovery::fetch_document(url))
        .map_err(|error| format!("{error:#}"))?;
    let selection = document
        .resolve_server(None)
        .map_err(|error| format!("{error}"))?;
    if selection.node_id != node_id {
        return Err(format!(
            "{url} now offers {}, not the {node_id} that was approved; nothing was pinned",
            selection.node_id
        ));
    }

    let path = ServerCache::default_path().map_err(|error| format!("{error}"))?;
    let mut cache = ServerCache::load(&path).map_err(|error| format!("{error}"))?;
    cache.record(
        url,
        ServerCacheEntry {
            pinned_node_id: selection.node_id.clone(),
            // A human comparing two fingerprints is trust-on-first-use, never a signature.
            trust_kind: CacheTrustKind::Tofu,
            etag,
            fetched_at: now_unix_secs(),
            server_id: Some(selection.id),
            document,
        },
    );
    cache
        .save(&path)
        .map_err(|error| format!("{}: {error}", path.display()))
}

// --- Translation from meshly-core --------------------------------------------------------------

/// One `ClientEvent` into the event the UI understands. `Registered` crosses as a status change,
/// not a phase: the phase already carries the NodeID, and a registration repeats on reconnect.
fn translate(event: core_client::ClientEvent) -> Option<EngineEvent> {
    match event {
        core_client::ClientEvent::Phase(phase) => translate_phase(phase).map(EngineEvent::Phase),
        core_client::ClientEvent::Status(status) => {
            Some(EngineEvent::Status(Box::new(translate_status(status))))
        }
        core_client::ClientEvent::ConfigEditResult(result) => {
            Some(EngineEvent::ConfigEditResult(ConfigEditResult::from_core(result)))
        }
    }
}

fn translate_phase(phase: core_client::ClientPhase) -> Option<Phase> {
    match phase {
        core_client::ClientPhase::Starting => Some(Phase::Starting),
        core_client::ClientPhase::EndpointBound { node_id } => Some(Phase::Running {
            node_id: NodeId::new(node_id),
        }),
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
        // meshly-core's own resolution, passed through as-is: the same words `meshly server
        // status` prints, so one vocabulary covers the CLI and the UI.
        connection: ConnectionStatus {
            mode: status.control_plane.mode,
            source: status.control_plane.source,
            trust: status.control_plane.trust,
            url: status.control_plane.url,
            node_id: status.control_plane.node_id,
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
        groups: status
            .groups
            .into_iter()
            .map(|(name, group)| {
                let group = GroupStatus {
                    kind: group.kind,
                    scope_key_prefix: group.scope_key_prefix,
                    control_phase: translate_control(group.control.state),
                    last_error: group.control.last_error,
                    peers: group
                        .peers
                        .into_iter()
                        .map(|peer| DiscoveredPeer {
                            node_id: peer.node_id,
                            label: (!peer.label.is_empty()).then_some(peer.label),
                            config_editable: peer.config_editable,
                            config_revision: peer.config_revision,
                            services: peer
                                .services
                                .into_iter()
                                .map(|service| DiscoveredService {
                                    name: service.name,
                                    kind: (!service.kind.is_empty()).then_some(service.kind),
                                    requires_service_secret: service.requires_service_secret,
                                })
                                .collect(),
                        })
                        .collect(),
                };
                (name, group)
            })
            .collect(),
        // The pinned meshly-core no longer reports public endpoints; keep the existing
        // desktop status map empty until public publishing is redesigned per service.
        publishers: BTreeMap::new(),
        auth: AuthStatus {
            signed_in: status.auth.signed_in,
            source: status.auth.source,
            user_id: status.auth.user_id,
            plan: status.auth.plan,
            scopes: status.auth.scopes,
            expires_at: status.auth.expires_at,
            warning: status.auth.warning,
        },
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
        core_client::ConsumerState::Deferred => ConsumerPhase::Idle,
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

    /// The log viewer is process-global; tests that open one take turns.
    static LOG_VIEWER_LOCK: Mutex<()> = Mutex::new(());

    fn open_test_viewer() -> logs::Viewer {
        let waker: Waker = std::sync::Arc::new(|| {});
        let viewer = logs::open_viewer(waker, 100);
        let _ = viewer
            .snapshot
            .recv_timeout(Duration::from_secs(5))
            .expect("viewer snapshot");
        viewer
    }

    fn expect_live_message(viewer: &logs::Viewer, needle: &str) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match viewer.live.recv_timeout(Duration::from_millis(50)) {
                Ok(record) if record.target == "meshly_engine" && record.message.contains(needle) => {
                    return;
                }
                Ok(_) => {}
                Err(_) if Instant::now() < deadline => {}
                Err(error) => panic!("no live engine line containing {needle:?}: {error}"),
            }
        }
    }

    fn temp_identity(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("meshly-engine-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir.join("identity.key")
    }

    fn snapshot(
        state: core_client::ControlState,
        mode: Option<&str>,
    ) -> core_client::RuntimeSnapshot {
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
            ..core_client::RuntimeSnapshot::default()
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
        engine.apply(EngineEvent::Phase(Phase::Running {
            node_id: NodeId::new("meshly-node"),
        }));
        assert_eq!(engine.node_id().map(NodeId::as_str), Some("meshly-node"));
        assert!(engine.is_running());
    }

    #[test]
    fn the_node_id_survives_a_stop() {
        let mut engine = Engine::new();
        engine.apply(EngineEvent::Phase(Phase::Running {
            node_id: NodeId::new("meshly-node"),
        }));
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
        let status = translate_status(snapshot(
            core_client::ControlState::Registering,
            Some("relay"),
        ));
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
            (
                core_client::ControlState::Unregistered,
                ControlPhase::Unregistered,
            ),
            (
                core_client::ControlState::Registering,
                ControlPhase::Registering,
            ),
            (
                core_client::ControlState::Registered,
                ControlPhase::Registered,
            ),
            (
                core_client::ControlState::Reconnecting,
                ControlPhase::Reconnecting,
            ),
        ] {
            assert_eq!(translate_control(state), phase);
        }
        assert_eq!(
            translate_consumer(core_client::ConsumerState::Idle),
            ConsumerPhase::Idle
        );
        assert_eq!(
            translate_consumer(core_client::ConsumerState::Deferred),
            ConsumerPhase::Idle
        );
        assert_eq!(
            translate_consumer(core_client::ConsumerState::Dialing),
            ConsumerPhase::Dialing
        );
        assert_eq!(
            translate_consumer(core_client::ConsumerState::Live),
            ConsumerPhase::Live
        );
        assert_eq!(
            translate_consumer(core_client::ConsumerState::Failed),
            ConsumerPhase::Failed
        );
        assert_eq!(transport("direct"), Some(Transport::Direct));
        assert_eq!(transport("relay"), Some(Transport::Relay));
        assert_eq!(
            transport(""),
            None,
            "an unknown path is unknown, not direct"
        );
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
            translate_phase(core_client::ClientPhase::EndpointBound {
                node_id: "n".to_owned()
            }),
            Some(Phase::Running {
                node_id: NodeId::new("n")
            })
        );
    }

    #[test]
    fn a_status_event_replaces_the_previous_one() {
        let mut engine = Engine::new();
        engine.apply(EngineEvent::Status(Box::new(translate_status(snapshot(
            core_client::ControlState::Registering,
            Some("direct"),
        )))));
        assert_eq!(engine.status().consumers.len(), 1);
        engine.apply(EngineEvent::Status(Box::new(idle_status(
            ConnectionStatus::default(),
            false,
        ))));
        assert_eq!(engine.status().control.phase, ControlPhase::NotConfigured);
        assert!(
            engine.status().consumers.is_empty(),
            "a stopped engine has no rows"
        );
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
        let _guard = LOG_VIEWER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let identity = temp_identity("identity");
        let expected = node_id(Some(&identity)).expect("node id");
        logs::close_viewer();
        let viewer = open_test_viewer();

        let mut engine = Engine::new();
        engine.configure(EngineConfig {
            identity_path: Some(identity.clone()),
            ..EngineConfig::default()
        });
        engine.start();
        assert_eq!(
            engine.phase(),
            &Phase::Starting,
            "the UI reacts before the thread answers"
        );
        assert!(
            engine.wait_settled(Duration::from_secs(10)),
            "the engine settles"
        );

        assert_eq!(
            engine.node_id().map(NodeId::as_str),
            Some(expected.as_str())
        );
        assert_eq!(engine.status().control.phase, ControlPhase::NotConfigured);
        assert!(engine.is_running());

        // The engine's own lines stream through the process-wide bus to the active viewer, whether
        // or not anything installed the tracing subscriber (another test may have taken it).
        expect_live_message(&viewer, &format!("identity loaded: {expected}"));

        engine.stop();
        assert!(engine.wait_settled(Duration::from_secs(10)));
        assert_eq!(engine.phase(), &Phase::Stopped);
        assert_eq!(
            engine.node_id().map(NodeId::as_str),
            Some(expected.as_str())
        );
        assert_eq!(engine.status().control.phase, ControlPhase::NotConfigured);
        expect_live_message(&viewer, "engine stopped");
        logs::close_viewer();
    }

    /// A configured control plane goes through `meshly_core_client::run` in process: an iroh
    /// endpoint binds, the control loop starts, and a stop joins the engine (upstream's contract:
    /// nothing outlives `run`).
    ///
    /// The test starts a local QUIC endpoint that accepts the control ALPN and never answers: the
    /// first registration attempt is what proves the endpoint bound and the engine ran, and it
    /// moves the control phase to `Registering` (or straight to `Reconnecting` when the dial fails
    /// at once).
    #[test]
    fn a_configured_control_plane_runs_in_process_and_stops_cleanly() {
        use iroh::endpoint::presets;
        use iroh::protocol::{AcceptError, ProtocolHandler, Router};

        #[derive(Debug)]
        struct AcceptControl;
        impl ProtocolHandler for AcceptControl {
            async fn accept(
                &self,
                conn: iroh::endpoint::Connection,
            ) -> Result<(), AcceptError> {
                while let Ok((_send, _recv)) = conn.accept_bi().await {}
                Ok(())
            }
        }

        struct ServerGuard {
            stop: Option<std::sync::mpsc::Sender<()>>,
            thread: Option<std::thread::JoinHandle<()>>,
        }
        impl ServerGuard {
            fn stop_and_join(&mut self) {
                if let Some(stop) = self.stop.take() {
                    let _ = stop.send(());
                }
                if let Some(thread) = self.thread.take() {
                    let _ = thread.join();
                }
            }
            fn finish(mut self) {
                self.stop_and_join();
            }
        }
        impl Drop for ServerGuard {
            fn drop(&mut self) {
                self.stop_and_join();
            }
        }

        let (ready_tx, ready_rx) =
            std::sync::mpsc::channel::<(String, String)>();
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let server_thread = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("server runtime");
            runtime.block_on(async move {
                let endpoint = iroh::Endpoint::builder(presets::Minimal)
                    .secret_key(iroh::SecretKey::generate())
                    .bind()
                    .await
                    .expect("bind test control endpoint");
                let server = endpoint.id().to_string();
                let bound = endpoint
                    .bound_sockets()
                    .into_iter()
                    .find(|socket| socket.is_ipv4())
                    .expect("test control endpoint bound no IPv4 socket");
                let router = Router::builder(endpoint.clone())
                    .accept(meshly_core_proto::alpn::alpn_control(), AcceptControl)
                    .spawn();
                ready_tx
                    .send((server, format!("127.0.0.1:{}", bound.port())))
                    .ok();
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = stop_rx.recv();
                })
                .await;
                router.shutdown().await.ok();
                endpoint.close().await;
            });
        });
        let server_guard = ServerGuard {
            stop: Some(stop_tx),
            thread: Some(server_thread),
        };
        let (server, socket) = ready_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("test control endpoint ready");

        let identity = temp_identity("tunnels");
        let expected = node_id(Some(&identity)).expect("node id");
        assert_ne!(server, expected, "the control plane must not be this host itself");

        let mut engine = Engine::new();
        engine.configure(EngineConfig {
            identity_path: Some(identity),
            server: ServerTarget::SelfHosted {
                url: None,
                node_id: Some(server),
                addrs: vec![socket],
                relay_url: None,
            },
            group_token: Some("test-group-token".to_owned()),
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
        assert_eq!(
            engine.node_id().map(NodeId::as_str),
            Some(expected.as_str())
        );

        engine.stop();
        assert!(
            engine.wait_settled(Duration::from_secs(30)),
            "stop joins run: {:?}",
            engine
        );
        assert_eq!(
            engine.phase(),
            &Phase::Stopped,
            "a clean stop, not a failure: {:?}",
            engine
        );
        assert_eq!(engine.status().control.phase, ControlPhase::Unregistered);
        server_guard.finish();
    }

    // --- M2: the service tables ---------------------------------------------------------------

    fn tables() -> Services {
        Services {
            expose: vec![ExposeRow {
                name: "tcp".to_owned(),
                local_addr: "127.0.0.1:8080".to_owned(),
                shared_secret: "s3cret".to_owned(),
                groups: Vec::new(),
                uuid: None,
            }],
            statics: vec![StaticRow {
                name: "files".to_owned(),
                root_dir: std::env::temp_dir(),
                allow_directory_listing: true,
                shared_secret: "s3cret".to_owned(),
                groups: Vec::new(),
                uuid: None,
            }],
            ssh: vec![SshRow {
                name: "shell".to_owned(),
                local_addr: "127.0.0.1:22".to_owned(),
                shared_secret: "s3cret".to_owned(),
                user: Some("ubuntu".to_owned()),
                keepalive_secs: Some(15),
                groups: Vec::new(),
            }],
            consume: vec![ConsumeRow {
                name: "web".to_owned(),
                local_bind: "127.0.0.1:0".to_owned(),
                shared_secret: "s3cret".to_owned(),
                group: None,
            }],
            ssh_forward: vec![SshForwardRow {
                name: "peer-shell".to_owned(),
                local_bind: "127.0.0.1:0".to_owned(),
                shared_secret: "s3cret".to_owned(),
                user: Some("root".to_owned()),
                keepalive_secs: None,
                group: None,
            }],
        }
    }

    // --- connection model ----------------------------------------------------------------------

    /// The zero-configuration default: official, and *no* `[server]` table at all, which is what
    /// makes meshly-core fetch its own discovery URL without a NodeID typed anywhere.
    #[test]
    fn the_official_default_adds_no_server_table() {
        let client = client_config(&EngineConfig::default()).expect("build");
        assert!(client.server.is_none(), "{:?}", client.server);
        assert!(client.server_node_id.is_none(), "the legacy key stays unused");
        assert!(client.resolved_server_target().uses_discovery());
        assert_eq!(
            client.resolved_server_target().mode,
            meshly_core_config::config::ServerTargetMode::Official
        );
    }

    /// Official, but from somewhere else: an override is a table with no identity in it.
    #[test]
    fn an_official_override_names_a_url_and_pins_nothing() {
        let config = EngineConfig {
            server: ServerTarget::Official {
                url_override: Some("https://control.staging.meshly.example".to_owned()),
                region: Some("eu".to_owned()),
            },
            ..EngineConfig::default()
        };
        let client = client_config(&config).expect("build");
        let table = client.server.as_ref().expect("a table");
        assert_eq!(
            table.url.as_deref(),
            Some("https://control.staging.meshly.example")
        );
        assert_eq!(table.region.as_deref(), Some("eu"));
        assert_eq!(table.node_id, None);
        let target = client.resolved_server_target();
        assert_eq!(
            target.mode,
            meshly_core_config::config::ServerTargetMode::SelfHosted,
            "a URL means discovery, whatever the mode that named it"
        );
    }

    /// Self-hosted: identity-only, discovery, and both with dial hints.
    #[test]
    fn a_self_hosted_target_keeps_its_pin_and_hints() {
        let mut config = EngineConfig {
            server: ServerTarget::SelfHosted {
                url: None,
                node_id: Some("8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c".to_owned()),
                addrs: vec!["203.0.113.7:11204".to_owned()],
                relay_url: Some("https://relay.mycorp.com".to_owned()),
            },
            ..EngineConfig::default()
        };
        let client = client_config(&config).expect("build");
        let target = client.resolved_server_target();
        assert_eq!(
            target.mode,
            meshly_core_config::config::ServerTargetMode::SelfHosted
        );
        assert_eq!(
            target.node_id.as_deref(),
            Some("8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c")
        );
        assert_eq!(target.addrs, vec!["203.0.113.7:11204".parse().unwrap()]);
        assert!(!target.uses_discovery(), "identity-only dials no HTTP");

        // A bad hint is refused with the address in the sentence, not a parse panic.
        config.server = ServerTarget::SelfHosted {
            url: None,
            node_id: Some("8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c".to_owned()),
            addrs: vec!["not-an-address".to_owned()],
            relay_url: None,
        };
        let error = client_config(&config).expect_err("a bad hint");
        assert!(error.contains("not-an-address"), "{error}");
    }

    /// Self-hosted with nothing filled in is the one config that cannot start, and the sentence
    /// names what to do rather than a field.
    #[test]
    fn self_hosted_with_no_server_says_what_to_do() {
        let config = EngineConfig {
            server: ServerTarget::SelfHosted {
                url: None,
                node_id: None,
                addrs: Vec::new(),
                relay_url: None,
            },
            ..EngineConfig::default()
        };
        let error = client_config(&config).expect_err("nothing to dial");
        assert!(error.contains("paste an invite code"), "{error}");
    }

    /// The control plane meshly-core resolved is passed through verbatim: the UI shows the same
    /// words `meshly server status` prints.
    #[test]
    fn the_resolved_control_plane_reaches_the_status() {
        let mut snapshot = core_client::RuntimeSnapshot::default();
        snapshot.control_plane.mode = "self_hosted".to_owned();
        snapshot.control_plane.source = "cached".to_owned();
        snapshot.control_plane.trust = "tofu_matched".to_owned();
        snapshot.control_plane.url = Some("https://mesh.mycorp.com".to_owned());
        snapshot.control_plane.node_id = Some("b".repeat(64));

        let status = translate_status(snapshot);
        assert_eq!(status.connection.mode, "self_hosted");
        assert_eq!(status.connection.source, "cached");
        assert_eq!(status.connection.trust, "tofu_matched");
        assert!(status.connection.is_resolved());
        assert_eq!(
            status.connection.url.as_deref(),
            Some("https://mesh.mycorp.com")
        );

        // Before a run, the config's own answer: the mode, and no resolution yet.
        let idle = ConnectionStatus::from_target(&ServerTarget::default());
        assert_eq!(idle.mode, "official");
        assert!(!idle.is_resolved(), "nothing has been asked yet");
    }

    /// A TOFU verdict is pulled out of the error chain, and nothing else is.
    #[test]
    fn a_tofu_mismatch_is_recognised_inside_the_error_chain() {
        let error = anyhow::Error::new(meshly_core_proto::discovery::DiscoveryError::TofuMismatch {
            url: "https://mesh.mycorp.com".to_owned(),
            cached: "a".repeat(64),
            candidate: "b".repeat(64),
        })
        .context("resolve the control plane");
        let (url, cached, candidate) = tofu_mismatch(&error).expect("the verdict");
        assert_eq!(url, "https://mesh.mycorp.com");
        assert_eq!(cached, "a".repeat(64));
        assert_eq!(candidate, "b".repeat(64));

        // Every other failure stays a sentence: a transient outage is not a decision.
        let plain = anyhow::anyhow!("the endpoint is down");
        assert!(tofu_mismatch(&plain).is_none());
    }

    /// The decoded invite, for the assertions below.
    fn invite(outcome: ImportOutcome) -> ImportedInvite {
        match outcome {
            ImportOutcome::Invite(invite) => *invite,
            other => panic!("expected an invite: {other:?}"),
        }
    }

    /// The three `meshly2.` invite kinds decode into this crate's own types; legacy `meshly1.` is rejected.
    #[test]
    fn every_invite_kind_decodes() {
        use meshly_core_proto::invite::{GroupInvite, InvitePayload, ServerInvite, encode};

        let server = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
        let code = encode(&InvitePayload::Server(ServerInvite {
            url: Some("https://mesh.mycorp.com".to_owned()),
            label: Some("Company Homelab".to_owned()),
            ..ServerInvite::new(server)
        }))
        .expect("encode");
        match invite(decode_invite(ImportInput::Text(code))) {
            ImportedInvite::Server(row) => {
                assert_eq!(row.node_id, server);
                assert_eq!(row.url.as_deref(), Some("https://mesh.mycorp.com"));
                assert_eq!(row.label.as_deref(), Some("Company Homelab"));
            }
            other => panic!("expected a server invite: {other:?}"),
        }

        let group = GroupInvite {
            v: 2,
            srv: server.to_owned(),
            url: None,
            addrs: Vec::new(),
            relay: None,
            group: "homelab".to_owned(),
            password: "group-password".to_owned(),
            label: None,
        };
        let code = encode(&InvitePayload::Group(group)).expect("encode");
        match invite(decode_invite(ImportInput::Text(code))) {
            ImportedInvite::Group(row) => {
                assert_eq!(row.group, "homelab");
                assert_eq!(row.password, "group-password");
                assert_eq!(row.server.node_id, server);
                // The secret never reaches a `Debug` line, which is what a log or a panic prints.
                let debug = format!("{row:?}");
                assert!(!debug.contains("group-password"), "{debug}");
            }
            other => panic!("expected a group invite: {other:?}"),
        }

        // A `meshly2.` service invite carrying the legacy group-token field (`grp`) decodes as a
        // service row, exactly as `meshly import` treats it.
        let service = core_client::PairingPayload::new(
            server,
            "legacy-group-token",
            "dsh",
            "legacy-secret",
            Some("127.0.0.1:19093".into()),
            None,
        )
        .expect("payload")
        .encode()
        .expect("encode");
        match invite(decode_invite(ImportInput::Text(service))) {
            ImportedInvite::Service(row) => {
                assert_eq!(row.service, "dsh");
                assert!(row.dsh, "the app must not offer a session window");
                assert_eq!(row.group_token.as_deref(), Some("legacy-group-token"));
                assert_eq!(row.secret.as_deref(), Some("legacy-secret"));
            }
            other => panic!("expected a service invite: {other:?}"),
        }

        // The removed `meshly1.` decoder is rejected instead of being guessed at.
        let legacy = "meshly1.e30".to_owned();
        assert!(!meshly_core_proto::invite::looks_like_invite(&legacy));
        assert!(matches!(
            decode_invite(ImportInput::Text(legacy)),
            ImportOutcome::Failed(_)
        ));
    }

    /// A server that cannot be reached refuses the trust, and says why, instead of pinning a guess.
    #[test]
    fn trusting_an_unreachable_server_is_refused() {
        let mut engine = Engine::new();
        engine.trust_server("http://127.0.0.1:1", "b".repeat(64));
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            engine.poll();
            if let Some(message) = engine.trust_error() {
                assert!(!message.is_empty());
                break;
            }
            assert!(
                Instant::now() < deadline,
                "no answer to the trust attempt: {engine:?}"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn config_with(services: Services) -> EngineConfig {
        EngineConfig {
            identity_path: None,
            server: ServerTarget::SelfHosted {
                url: None,
                node_id: Some("b".repeat(64)),
                addrs: Vec::new(),
                relay_url: None,
            },
            group_token: Some("group".to_owned()),
            groups: Vec::new(),
            auth_token: None,
            services,
            offline: true,
        }
    }

    #[test]
    fn a_multi_group_config_builds_with_an_empty_shared_secret() {
        let config = EngineConfig {
            identity_path: None,
            server: ServerTarget::SelfHosted {
                url: None,
                node_id: Some("b".repeat(64)),
                addrs: Vec::new(),
                relay_url: None,
            },
            group_token: None,
            groups: vec![JoinedGroup {
                name: "homelab".to_owned(),
                credential: GroupCredential::Password("pw".to_owned()),
            }],
            auth_token: None,
            offline: true,
            services: Services {
                expose: vec![ExposeRow {
                    name: "web".to_owned(),
                    local_addr: "127.0.0.1:8080".to_owned(),
                    shared_secret: "  ".to_owned(),
                    groups: Vec::new(),
                    uuid: None,
                }],
                ..Services::default()
            },
        };
        let client = client_config(&config).expect("multi-group build");
        assert_eq!(client.join.len(), 1);
        assert_eq!(client.join[0].name, "homelab");
        assert_eq!(client.join[0].password, "pw");
        assert!(
            client.group_token.is_none(),
            "groups replace the legacy token"
        );
        assert_eq!(
            client.expose[0].shared_secret, None,
            "empty means the group data key"
        );
        client.validate()
            .expect("a password group makes an empty secret valid");
        let built = BuiltTables::from_client_config(&client);
        assert_eq!(built.groups, ["homelab"]);
        assert!(!built.has_auth_token);
    }

    #[test]
    fn a_legacy_token_group_uses_the_single_token_slot() {
        let config = EngineConfig {
            server: ServerTarget::SelfHosted {
                url: None,
                node_id: Some("b".repeat(64)),
                addrs: Vec::new(),
                relay_url: None,
},
            group_token: None,
            groups: vec![JoinedGroup {
                name: "old".to_owned(),
                credential: GroupCredential::Token("legacy-token".to_owned()),
            }],
            ..EngineConfig::default()
        };
        let client = client_config(&config).expect("legacy token build");
        assert_eq!(client.group_token.as_deref(), Some("legacy-token"));
        assert!(client.join.is_empty());

        let mixed = EngineConfig {
            groups: vec![
                JoinedGroup {
                    name: "old".to_owned(),
                    credential: GroupCredential::Token("legacy-token".to_owned()),
                },
                JoinedGroup {
                    name: "home".to_owned(),
                    credential: GroupCredential::Password("pw".to_owned()),
                },
            ],
            ..config
        };
        assert!(
            client_config(&mixed).is_err(),
            "a legacy token cannot be mixed with password groups"
        );
    }

    #[test]
    fn group_and_auth_status_translate_faithfully() {
        let mut groups = BTreeMap::new();
        groups.insert(
            "homelab".to_owned(),
            core_client::GroupStatus {
                name: "homelab".to_owned(),
                kind: "derived".to_owned(),
                scope_key_prefix: "g1:01234567".to_owned(),
                has_data_key: true,
                control: core_client::ControlStatus {
                    state: core_client::ControlState::Registered,
                    ..core_client::ControlStatus::default()
                },
                peers: vec![core_client::PeerStatus {
                    node_id: "ab".repeat(32),
                    label: "box".to_owned(),
                    services: vec![core_client::PeerServiceStatus {
                        name: "web".to_owned(),
                        kind: "tcp".to_owned(),
                        requires_service_secret: true,
                    }],
                    config_editable: false,
                    config_revision: None,
                }],
            },
        );
        let snapshot = core_client::RuntimeSnapshot {
            groups,
            auth: core_client::status::AuthStatus {
                signed_in: true,
                source: Some("file".to_owned()),
                user_id: Some("user-1".to_owned()),
                plan: Some("pro".to_owned()),
                scopes: vec!["meshly.core.relay".to_owned()],
                expires_at: Some(123),
                warning: Some("soon".to_owned()),
            },
            ..core_client::RuntimeSnapshot::default()
        };
        let status = translate_status(snapshot);
        let group = &status.groups["homelab"];
        assert_eq!(group.control_phase, ControlPhase::Registered);
        assert_eq!(group.scope_key_prefix, "g1:01234567");
        assert_eq!(group.peers[0].label.as_deref(), Some("box"));
        assert_eq!(group.peers[0].services[0].name, "web");
        assert!(group.peers[0].services[0].requires_service_secret);
        assert!(status.auth.signed_in);
        assert_eq!(status.auth.plan.as_deref(), Some("pro"));
        assert_eq!(status.auth.scopes, ["meshly.core.relay"]);
        assert_eq!(status.auth.warning.as_deref(), Some("soon"));
    }

    #[test]
    fn a_password_group_reports_only_its_redacted_scope_key_prefix() {
        let group = JoinedGroup {
            name: "homelab".to_owned(),
            credential: GroupCredential::Password("password-secret".to_owned()),
        };
        let full = meshly_core_proto::derive_scope_key("homelab", "password-secret")
            .expect("a valid name and password derive");
        let expected = meshly_core_proto::redact_scope_key(&full);
        let prefix = group
            .reported_scope_key_prefix()
            .expect("a derived group has a prefix");
        assert!(prefix.starts_with("g1:"), "{prefix}");
        assert_eq!(prefix, expected, "reuses meshly-core's redaction rule");
        assert_eq!(prefix.chars().count(), 10, "the redacted prefix is short");
        assert!(prefix.len() < full.len(), "never the full scope key");
        assert!(!prefix.contains("password-secret"));
        assert!(!format!("{group:?}").contains("password-secret"));
        assert!(!format!("{group:?}").contains(&full));

        let legacy = JoinedGroup {
            name: "old".to_owned(),
            credential: GroupCredential::Token("legacy-token-secret".to_owned()),
        };
        assert_eq!(
            legacy.reported_scope_key_prefix(),
            None,
            "a token group has no derived prefix and is omitted"
        );
        assert!(!format!("{legacy:?}").contains("legacy-token-secret"));
    }

    #[test]
    fn engine_config_and_group_credentials_redact_their_secrets() {
        let config = EngineConfig {
            server: ServerTarget::SelfHosted {
                url: None,
                node_id: Some("b".repeat(64)),
                addrs: Vec::new(),
                relay_url: None,
},
            group_token: Some("legacy-token-secret".to_owned()),
            groups: vec![JoinedGroup {
                name: "homelab".to_owned(),
                credential: GroupCredential::Password("password-secret".to_owned()),
            }],
            auth_token: Some("entitlement-secret".to_owned()),
            ..EngineConfig::default()
        };
        let debug = format!("{config:?}");
        for secret in [
            "legacy-token-secret",
            "password-secret",
            "entitlement-secret",
        ] {
            assert!(!debug.contains(secret), "{secret} leaked: {debug}");
        }
        assert!(debug.contains("homelab"));
        let credential = format!("{:?}", config.groups[0].credential);
        assert!(!credential.contains("password-secret"));
    }

    /// A published row's uuid is not a credential but it is the address a stranger can reach, so
    /// neither `Debug` nor an error message may print it. Both rows redact it, and the shared
    /// secret with it.
    #[test]
    fn a_published_row_keeps_its_uuid_and_secret_out_of_debug_and_errors() {
        const UUID: &str = "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70";
        let services = Services {
            expose: vec![ExposeRow {
                name: "tcp".to_owned(),
                local_addr: "127.0.0.1:8080".to_owned(),
                shared_secret: "s3cret".to_owned(),
                groups: Vec::new(),
                uuid: Some(UUID.to_owned()),
            }],
            statics: vec![StaticRow {
                name: "files".to_owned(),
                root_dir: std::env::temp_dir(),
                allow_directory_listing: false,
                shared_secret: "s3cret".to_owned(),
                groups: Vec::new(),
                uuid: Some(UUID.to_owned()),
            }],
            ..Services::default()
        };
        let debug = format!("{services:?}");
        assert!(!debug.contains(UUID), "a uuid is never printed: {debug}");
        assert!(!debug.contains("s3cret"), "nor a service secret: {debug}");
        assert!(debug.contains("files") && debug.contains("tcp"), "{debug}");

        let error = client_config(&config_with(services))
            .expect_err("both rows name the same endpoint");
        assert!(!error.contains(UUID), "nor in a refusal: {error}");
    }

    #[test]
    fn the_five_tables_land_in_the_five_engine_sections() {
        let client = client_config(&config_with(tables())).expect("the tables build");
        let built = BuiltTables::from_client_config(&client);
        assert_eq!(built.expose, ["tcp"]);
        assert_eq!(built.static_services, ["files"]);
        assert_eq!(built.ssh, ["shell"]);
        assert_eq!(built.consume, ["web"]);
        assert_eq!(built.ssh_forward, ["peer-shell"]);
        assert_eq!(client.ssh[0].user.as_deref(), Some("ubuntu"));
        assert_eq!(client.ssh[0].keepalive_secs, Some(15));
        assert_eq!(client.ssh_forward[0].user.as_deref(), Some("root"));
        assert!(client.static_services[0].allow_directory_listing);
        assert_eq!(client.consume[0].local_bind.port(), 0);
        client.validate().expect("a complete client config validates");
    }

    #[test]
    fn a_public_uuid_is_validated_locally_without_entering_the_core_config() {
        const UUID: &str = "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70";
        let services = Services {
            expose: vec![ExposeRow {
                name: "tcp".to_owned(),
                local_addr: "127.0.0.1:8080".to_owned(),
                shared_secret: "s3cret".to_owned(),
                groups: Vec::new(),
                uuid: Some(UUID.to_owned()),
            }],
            statics: vec![StaticRow {
                name: "files".to_owned(),
                root_dir: std::env::temp_dir(),
                allow_directory_listing: false,
                shared_secret: "s3cret".to_owned(),
                groups: Vec::new(),
                uuid: None,
            }],
            ..Services::default()
        };
        let client = client_config(&config_with(services)).expect("the tables build");
        assert_eq!(client.expose[0].name, "tcp");
        assert_eq!(client.static_services[0].name, "files");
        client.validate()
            .expect("a validated local uuid still yields a valid core config");
    }

    #[test]
    fn a_malformed_or_duplicated_public_uuid_is_refused_with_a_sentence() {
        let row = |uuid: &str| StaticRow {
            name: "files".to_owned(),
            root_dir: std::env::temp_dir(),
            allow_directory_listing: false,
            shared_secret: "s3cret".to_owned(),
            groups: Vec::new(),
            uuid: Some(uuid.to_owned()),
        };
        for bad in [
            "not-a-uuid",
            // Uppercase is a second spelling of the same endpoint, so it is refused.
            "3F2A1C9E-7B4D-4A10-9C2E-6F8B1D3A5C70",
            "3f2a1c9e7b4d4a109c2e6f8b1d3a5c70",
        ] {
            let error = client_config(&config_with(Services {
                statics: vec![row(bad)],
                ..Services::default()
            }))
            .expect_err("a malformed uuid is refused");
            assert!(error.contains("static"), "{error}");
            assert!(error.contains("files"), "{error}");
            assert!(
                error.contains("36-character lowercase v4 uuid"),
                "the message says what a uuid has to look like: {error}"
            );
            assert!(!error.contains(bad), "the message does not echo the value");
        }

        // One uuid is one endpoint: two rows cannot share it.
        let shared = "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70";
        let error = client_config(&config_with(Services {
            expose: vec![ExposeRow {
                name: "tcp".to_owned(),
                local_addr: "127.0.0.1:8080".to_owned(),
                shared_secret: "s3cret".to_owned(),
                groups: Vec::new(),
                uuid: Some(shared.to_owned()),
            }],
            statics: vec![row(shared)],
            ..Services::default()
        }))
        .expect_err("a duplicate uuid is refused");
        assert!(error.contains("\"files\""), "{error}");
        assert!(error.contains("expose \"tcp\""), "the earlier row is named: {error}");
        assert!(!error.contains(shared), "the message does not echo the value");
    }

    #[test]
    fn a_static_root_must_exist_and_be_a_directory() {
        let missing = temp_identity("missing-static-root").with_file_name("root-never-created");
        let row = |name: &str, root: PathBuf| StaticRow {
            name: name.to_owned(),
            root_dir: root,
            allow_directory_listing: false,
            shared_secret: "s3cret".to_owned(),
            groups: Vec::new(),
            uuid: None,
        };
        let error = client_config(&config_with(Services {
            statics: vec![row("files", missing.clone())],
            ..Services::default()
        }))
        .expect_err("a missing static root is refused");
        assert!(error.contains("does not exist"), "{error}");
        assert!(error.contains("files"), "{error}");
        assert!(error.contains(&missing.display().to_string()), "{error}");

        let file = temp_identity("file-static-root");
        std::fs::write(&file, b"not a directory").expect("create file");
        let error = client_config(&config_with(Services {
            statics: vec![row("files", file)],
            ..Services::default()
        }))
        .expect_err("a file static root is refused");
        assert!(error.contains("not a directory"), "{error}");
        assert!(error.contains("files"), "{error}");

        let client = client_config(&config_with(Services {
            statics: vec![row("files", std::env::temp_dir())],
            ..Services::default()
        }))
        .expect("an existing directory builds");
        client.validate().expect("an existing directory validates");
    }

    #[test]
    fn public_endpoint_status_stays_empty_with_the_current_core() {
        let snapshot = snapshot(core_client::ControlState::Registered, None);
        let status = translate_status(snapshot);
        assert!(
            status.publishers.is_empty(),
            "the pinned meshly-core no longer reports public endpoints"
        );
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
                group: None,
            }],
            ..Services::default()
        };
        let client = client_config(&config_with(services)).expect("build");
        assert!(
            client.consume.is_empty(),
            "a kind = ssh row must not land in [[consume]]"
        );
        assert_eq!(client.ssh_forward.len(), 1);
    }

    #[test]
    fn a_bad_address_names_its_table_and_row() {
        let services = Services {
            consume: vec![ConsumeRow {
                name: "web".to_owned(),
                local_bind: "localhost".to_owned(),
                shared_secret: "s3cret".to_owned(),
                group: None,
            }],
            ..Services::default()
        };
        let error =
            client_config(&config_with(services)).expect_err("an address without a port is refused");
        assert!(error.contains("consume"), "{error}");
        assert!(error.contains("web"), "{error}");
    }

    #[test]
    fn validation_surfaces_the_engines_own_message() {
        // No control plane and no services at all: the core's group-less startup config is valid.
        let client = client_config(&EngineConfig::default()).expect("build");
        client
            .validate()
            .expect("a config with no services validates on the current core");

        // An empty secret is refused too, loudly.
        let services = Services {
            consume: vec![ConsumeRow {
                name: "web".to_owned(),
                local_bind: "127.0.0.1:0".to_owned(),
                shared_secret: String::new(),
                group: None,
            }],
            ..Services::default()
        };
        let client = client_config(&config_with(services)).expect("build");
        let error = client.validate().expect_err("an empty secret is refused");
        assert!(format!("{error}").contains("shared_secret"), "{error}");

        // One name may be declared once across all five tables (one ALPN per service).
        let services = Services {
            consume: vec![ConsumeRow {
                name: "web".to_owned(),
                local_bind: "127.0.0.1:0".to_owned(),
                shared_secret: "s3cret".to_owned(),
                group: None,
            }],
            ssh_forward: vec![SshForwardRow {
                name: "web".to_owned(),
                local_bind: "127.0.0.1:0".to_owned(),
                shared_secret: "s3cret".to_owned(),
                user: None,
                keepalive_secs: None,
                group: None,
            }],
            ..Services::default()
        };
        let client = client_config(&config_with(services)).expect("build");
        let error = client
            .validate()
            .expect_err("a duplicate service name is refused");
        assert!(format!("{error}").contains("web"), "{error}");
    }

    /// The seam the app test reads: an apply records exactly the tables the engine built. Without
    /// a group the engine keeps running with the identity and stages them — services are not a
    /// prerequisite for the client to be up.
    #[test]
    fn an_apply_without_a_group_stages_the_tables_and_keeps_the_engine_running() {
        let identity = temp_identity("apply-no-group");
        let sink = Arc::new(Mutex::new(Vec::new()));
        let mut engine = Engine::new();
        engine.spy(Arc::clone(&sink));
        engine.configure(EngineConfig {
            identity_path: Some(identity),
            groups: Vec::new(),
            auth_token: None,
            offline: true,
            ..EngineConfig::default()
        });

        engine.apply_services(tables());
        assert!(engine.wait_settled(Duration::from_secs(10)));
        assert!(
            matches!(engine.phase(), Phase::Running { .. }),
            "a service with no group must not stop the client: {:?}",
            engine.phase()
        );
        assert_eq!(
            engine.status().control.phase,
            ControlPhase::NotConfigured,
            "no group means no session, not a failed one"
        );
        assert_eq!(engine.config_error(), None, "the engine accepted it");
        assert!(
            engine
                .config_warning()
                .is_some_and(|message| message.contains("no group credential is loaded")
                    && message.contains("not active")
                    && message.contains("join a group, then apply again")),
            "the rows are staged, and the engine says so: {:?}",
            engine.config_warning()
        );
        {
            let recorded = sink.lock().expect("spy");
            assert_eq!(recorded.len(), 1);
            assert_eq!(recorded[0].expose, ["tcp"]);
            assert_eq!(recorded[0].consume, ["web"]);
            assert_eq!(recorded[0].ssh_forward, ["peer-shell"]);
            assert!(
                !recorded[0].validated,
                "staged tables are not a validated run"
            );
            assert_eq!(recorded[0].error, None);
        }
        engine.stop();
        assert!(engine.wait_settled(Duration::from_secs(10)));
    }

    /// With a group, the same tables validate and the engine records a run it will drive.
    #[test]
    fn an_apply_with_a_group_validates_and_records_the_tables() {
        let sink = Arc::new(Mutex::new(Vec::new()));
        let mut engine = Engine::new();
        engine.spy(Arc::clone(&sink));
        engine.configure(EngineConfig {
            identity_path: Some(temp_identity("apply-group")),
            server: ServerTarget::SelfHosted {
                url: None,
                node_id: Some(node_id(Some(&temp_identity("apply-server")))
                    .expect("server node id")),
                addrs: Vec::new(),
                relay_url: None,
            },
            group_token: Some("group".to_owned()),
            groups: Vec::new(),
            auth_token: None,
            services: Services {
                // Keep the test hermetic: one consumer row, no static root to check.
                statics: Vec::new(),
                ..tables()
            },
            // No discovery request from a test: the tables are what this asserts.
            offline: true,
        });

        engine.apply_services(engine.config().services.clone());
        let deadline = Instant::now() + Duration::from_secs(30);
        while sink.lock().map(|recorded| recorded.len()).unwrap_or(0) < 1 {
            engine.poll();
            assert!(
                Instant::now() < deadline,
                "the apply never built a config: {:?}",
                engine
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        {
            let recorded = sink.lock().expect("spy");
            assert!(recorded[0].validated, "{:?}", recorded[0]);
            assert_eq!(recorded[0].static_services, Vec::<String>::new());
            assert_eq!(recorded[0].consume, ["web"]);
        }
        engine.stop();
        assert!(engine.wait_settled(Duration::from_secs(30)));
    }

    /// A refused refresh is a message, not a teardown: the configuration that was running keeps
    /// running, and the phase goes back to `Running`.
    #[test]
    fn a_refused_apply_keeps_the_running_config() {
        let sink = Arc::new(Mutex::new(Vec::new()));
        let mut engine = Engine::new();
        engine.spy(Arc::clone(&sink));
        engine.configure(EngineConfig {
            identity_path: Some(temp_identity("apply-refused")),
            group_token: Some("group".to_owned()),
            services: Services {
                statics: Vec::new(),
                ..tables()
            },
            offline: true,
            ..EngineConfig::default()
        });
        engine.apply_services(engine.config().services.clone());
        assert!(engine.wait_settled(Duration::from_secs(10)));
        assert!(matches!(engine.phase(), Phase::Running { .. }));
        let started = sink.lock().expect("spy").len();

        // A required service secret that is empty is refused by validation.
        engine.configure(EngineConfig {
            identity_path: engine.config().identity_path.clone(),
            group_token: Some("group".to_owned()),
            services: Services {
                statics: vec![StaticRow {
                    name: "gone".to_owned(),
                    root_dir: std::env::temp_dir(),
                    allow_directory_listing: false,
                    shared_secret: String::new(),
                    groups: Vec::new(),
                    uuid: None,
                }],
                ..Services::default()
            },
            offline: true,
            ..EngineConfig::default()
        });
        engine.apply_services(engine.config().services.clone());
        assert!(engine.wait_settled(Duration::from_secs(10)));
        assert!(
            matches!(engine.phase(), Phase::Running { .. }),
            "the refused refresh must not stop the old run: {:?}",
            engine.phase()
        );
        assert!(
            engine
                .config_error()
                .is_some_and(|message| message.contains("shared_secret")),
            "{:?}",
            engine.config_error()
        );
        {
            let recorded = sink.lock().expect("spy");
            assert_eq!(
                recorded.len(),
                started + 1,
                "the refused config is recorded once"
            );
            assert!(!recorded.last().expect("a record").validated);
        }
        engine.stop();
        assert!(engine.wait_settled(Duration::from_secs(10)));
    }

    /// A manual Start is a request to bring this configuration up, so it validates exactly like an
    /// apply and refuses with the engine's own message.
    #[test]
    fn a_manual_start_validates_the_config() {
        let sink = Arc::new(Mutex::new(Vec::new()));
        let mut engine = Engine::new();
        engine.spy(Arc::clone(&sink));
        engine.configure(EngineConfig {
            identity_path: Some(temp_identity("manual-start")),
            group_token: Some("group".to_owned()),
            services: Services {
                statics: vec![StaticRow {
                    name: "gone".to_owned(),
                    root_dir: std::env::temp_dir(),
                    allow_directory_listing: false,
                    shared_secret: String::new(),
                    groups: Vec::new(),
                    uuid: None,
                }],
                ..Services::default()
            },
            offline: true,
            ..EngineConfig::default()
        });

        engine.start();
        assert!(engine.wait_settled(Duration::from_secs(10)));
        assert!(
            matches!(engine.phase(), Phase::Failed(message) if message.contains("shared_secret")),
            "the refusal carries the engine's own message: {:?}",
            engine.phase()
        );
        assert!(
            engine
                .config_error()
                .is_some_and(|message| message.contains("shared_secret")),
            "{:?}",
            engine.config_error()
        );
        assert_eq!(sink.lock().expect("spy").len(), 1);
        assert!(!sink.lock().expect("spy")[0].validated);
    }

    /// A refused start opened no session, so the handle's status cannot claim one: it keeps what
    /// the last run that actually started reported.
    #[test]
    fn a_refused_start_does_not_claim_an_unregistered_session() {
        let mut engine = Engine::new();
        engine.configure(EngineConfig {
            identity_path: Some(temp_identity("refused-start-status")),
            group_token: Some("group".to_owned()),
            services: Services {
                statics: vec![StaticRow {
                    name: "gone".to_owned(),
                    root_dir: std::env::temp_dir(),
                    allow_directory_listing: false,
                    shared_secret: String::new(),
                    groups: Vec::new(),
                    uuid: None,
                }],
                ..Services::default()
            },
            offline: true,
            ..EngineConfig::default()
        });

        engine.start();
        assert!(engine.wait_settled(Duration::from_secs(10)));
        assert!(
            matches!(engine.phase(), Phase::Failed(message) if message.contains("shared_secret")),
            "the refusal carries the engine's own message: {:?}",
            engine.phase()
        );
        assert!(engine.config_error().is_some());
        assert_ne!(
            engine.status().control.phase,
            ControlPhase::Unregistered,
            "a refused start never dialled, so no status may say unregistered"
        );
        assert_eq!(
            engine.status().control.phase,
            ControlPhase::NotConfigured,
            "nothing has run yet, so the handle keeps the idle status it started with"
        );
    }

    /// Joining a group replaces the identity-only run: the same tables become a validated run and
    /// the staging warning goes with the state that produced it.
    #[test]
    fn a_grouped_apply_clears_the_staged_warning() {
        let sink = Arc::new(Mutex::new(Vec::new()));
        let mut engine = Engine::new();
        engine.spy(Arc::clone(&sink));
        engine.configure(EngineConfig {
            identity_path: Some(temp_identity("staged-then-group")),
            services: Services {
                // No static root to check: one consumer row is the whole table.
                statics: Vec::new(),
                ..tables()
            },
            offline: true,
            ..EngineConfig::default()
        });
        engine.apply_services(engine.config().services.clone());
        assert!(engine.wait_settled(Duration::from_secs(10)));
        assert!(matches!(engine.phase(), Phase::Running { .. }));
        assert!(
            engine.config_warning().is_some(),
            "with no group there is nothing to register"
        );
        assert_eq!(engine.config_error(), None);

        // The same tables, now with a group: a validated run, not a staged one.
        let mut grouped = engine.config().clone();
        grouped.server = ServerTarget::SelfHosted {
            url: None,
            node_id: Some(node_id(Some(&temp_identity("staged-server"))).expect("server node id")),
            addrs: Vec::new(),
            relay_url: None,
        };
        grouped.group_token = Some("group".to_owned());
        engine.configure(grouped);
        engine.apply_services(engine.config().services.clone());
        assert!(engine.wait_settled(Duration::from_secs(30)));
        assert!(matches!(engine.phase(), Phase::Running { .. }));
        assert_eq!(
            engine.config_warning(),
            None,
            "the grouped run replaced the staged one"
        );
        assert_eq!(engine.config_error(), None);
        assert!(
            sink.lock()
                .expect("spy")
                .last()
                .expect("a record")
                .validated,
            "the grouped apply records a validated run"
        );

        engine.stop();
        assert!(engine.wait_settled(Duration::from_secs(30)));
    }

    /// The worker owns the warning, not the inbox order: a grouped apply queued before the staged
    /// job was polled still ends with no warning, even though the staged `ConfigWarning` was
    /// sitting unread when the grouped job was sent.
    #[test]
    fn a_grouped_apply_clears_a_staged_warning_that_was_never_polled() {
        let mut engine = Engine::new();
        engine.configure(EngineConfig {
            identity_path: Some(temp_identity("staged-unpolled")),
            services: Services {
                statics: Vec::new(),
                ..tables()
            },
            offline: true,
            ..EngineConfig::default()
        });
        // Job one stages the tables and queues its warning; nothing polls it away yet.
        engine.apply_services(engine.config().services.clone());

        // Queue the grouped apply while that warning is still in the inbox.
        let mut grouped = engine.config().clone();
        grouped.server = ServerTarget::SelfHosted {
            url: None,
            node_id: Some(
                node_id(Some(&temp_identity("unpolled-server"))).expect("server node id"),
            ),
            addrs: Vec::new(),
            relay_url: None,
        };
        grouped.group_token = Some("group".to_owned());
        engine.configure(grouped);
        engine.apply_services(engine.config().services.clone());

        assert!(engine.wait_settled(Duration::from_secs(30)));
        assert!(matches!(engine.phase(), Phase::Running { .. }));
        assert_eq!(
            engine.config_warning(),
            None,
            "the grouped run's authoritative 'nothing staged' clears the unpolled warning"
        );
        assert_eq!(engine.config_error(), None);

        engine.stop();
        assert!(engine.wait_settled(Duration::from_secs(30)));
    }

    /// The same authority covers the refusal: a refused start whose events were never polled cannot
    /// leave "Apply refused" on a grouped run the engine then accepted.
    #[test]
    fn a_grouped_apply_clears_a_refusal_that_was_never_polled() {
        let mut engine = Engine::new();
        engine.configure(EngineConfig {
            identity_path: Some(temp_identity("refused-unpolled")),
            group_token: Some("group".to_owned()),
            services: Services {
                statics: vec![StaticRow {
                    name: "gone".to_owned(),
                    root_dir: std::env::temp_dir(),
                    allow_directory_listing: false,
                    shared_secret: String::new(),
                    groups: Vec::new(),
                    uuid: None,
                }],
                ..Services::default()
            },
            offline: true,
            ..EngineConfig::default()
        });
        // Job one is refused; its events stay in the inbox because nothing polls yet.
        engine.start();

        // Queue a grouped run the engine accepts while that refusal is still unread.
        let mut grouped = engine.config().clone();
        grouped.services = Services {
            statics: Vec::new(),
            ..tables()
        };
        grouped.server = ServerTarget::SelfHosted {
            url: None,
            node_id: Some(
                node_id(Some(&temp_identity("unpolled-grouped-server"))).expect("server node id"),
            ),
            addrs: Vec::new(),
            relay_url: None,
        };
        engine.configure(grouped);
        engine.apply_services(engine.config().services.clone());

        assert!(engine.wait_settled(Duration::from_secs(30)));
        assert!(matches!(engine.phase(), Phase::Running { .. }));
        assert_eq!(
            engine.config_error(),
            None,
            "the grouped run's authoritative 'no refusal' clears the unpolled one"
        );
        assert_eq!(engine.config_warning(), None);

        engine.stop();
        assert!(engine.wait_settled(Duration::from_secs(30)));
    }

    /// A refused apply leaves the previous run untouched, so it leaves that run's staging advisory
    /// in place too: the user still has to know nothing it configures is being served.
    #[test]
    fn a_refused_apply_keeps_the_staging_warning_of_the_running_config() {
        let mut engine = Engine::new();
        engine.configure(EngineConfig {
            identity_path: Some(temp_identity("staged-then-refused")),
            services: Services {
                statics: Vec::new(),
                ..tables()
            },
            offline: true,
            ..EngineConfig::default()
        });
        engine.apply_services(engine.config().services.clone());
        assert!(engine.wait_settled(Duration::from_secs(10)));
        assert!(matches!(engine.phase(), Phase::Running { .. }));
        assert!(
            engine.config_warning().is_some(),
            "the identity-only run stages its tables"
        );
        assert_eq!(engine.config_error(), None);

        // A grouped config that validation refuses, while the identity-only run stays up.
        let mut refused = engine.config().clone();
        refused.server = ServerTarget::SelfHosted {
            url: None,
            node_id: Some(
                node_id(Some(&temp_identity("refused-apply-server"))).expect("server node id"),
            ),
            addrs: Vec::new(),
            relay_url: None,
        };
        refused.group_token = Some("group".to_owned());
        refused.services = Services {
            statics: vec![StaticRow {
                name: "gone".to_owned(),
                root_dir: std::env::temp_dir(),
                allow_directory_listing: false,
                shared_secret: String::new(),
                groups: Vec::new(),
                uuid: None,
            }],
            ..Services::default()
        };
        engine.configure(refused);
        engine.apply_services(engine.config().services.clone());
        assert!(engine.wait_settled(Duration::from_secs(10)));
        assert!(
            matches!(engine.phase(), Phase::Running { .. }),
            "the refused apply must leave the previous run in place: {:?}",
            engine.phase()
        );
        assert!(
            engine
                .config_error()
                .is_some_and(|message| message.contains("shared_secret")),
            "{:?}",
            engine.config_error()
        );
        assert!(
            engine.config_warning().is_some(),
            "the run that is still up is still staging its services: {:?}",
            engine.config_warning()
        );

        engine.stop();
        assert!(engine.wait_settled(Duration::from_secs(10)));
    }

    /// Clearing a refusal reaches the worker too: a later job's authoritative `ConfigError` must
    /// not resurrect a refusal the user already dismissed by editing the document.
    #[test]
    fn clearing_a_refusal_clears_the_workers_copy() {
        let mut engine = Engine::new();
        engine.configure(EngineConfig {
            identity_path: Some(temp_identity("cleared-refusal")),
            group_token: Some("group".to_owned()),
            services: Services {
                statics: vec![StaticRow {
                    name: "gone".to_owned(),
                    root_dir: std::env::temp_dir(),
                    allow_directory_listing: false,
                    shared_secret: String::new(),
                    groups: Vec::new(),
                    uuid: None,
                }],
                ..Services::default()
            },
            offline: true,
            ..EngineConfig::default()
        });
        engine.start();
        assert!(engine.wait_settled(Duration::from_secs(10)));
        assert!(engine.config_error().is_some());

        engine.clear_config_error();
        assert_eq!(engine.config_error(), None, "the handle drops it at once");
        assert!(engine.wait_settled(Duration::from_secs(10)));
        assert_eq!(engine.config_error(), None);

        // Any later job re-emits the worker's state; the cleared refusal stays gone.
        engine.stop();
        assert!(engine.wait_settled(Duration::from_secs(10)));
        assert_eq!(engine.config_error(), None);
    }

    // --- M3: pairing ---------------------------------------------------------------------------

    /// The payload a provider's QR code carries, built by the engine's own codec — the same one
    /// `meshly-core-client pair decode` runs, so this is not a fixture this crate made up.
    fn sample() -> core_client::PairingPayload {
        core_client::PairingPayload::new(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "group-token",
            "web",
            "per-service-secret",
            Some("127.0.0.1:19090".into()),
            Some("macbook web".into()),
        )
        .expect("a legal payload")
    }

    /// What the payload becomes once decoded: every field carried over, `dsh` false for `web`.
    ///
    /// `PairingPayload` is the legacy `group_token` form, so the decoded row carries `group_token`
    /// and no derived group — exactly what `meshly import` writes for the same code.
    fn sample_row() -> ServiceInviteRow {
        ServiceInviteRow {
            server: InvitedServer {
                node_id: sample().srv,
                url: None,
                addrs: Vec::new(),
                relay: None,
                label: Some("macbook web".to_owned()),
            },
            group: None,
            password: None,
            group_token: Some(sample().grp),
            service: "web".to_owned(),
            secret: Some(sample().sec),
            bind: Some("127.0.0.1:19090".to_owned()),
            dsh: false,
        }
    }

    /// The decoded service row, for the assertions below.
    fn service_row(outcome: ImportOutcome) -> ServiceInviteRow {
        match outcome {
            ImportOutcome::Invite(invite) => match *invite {
                ImportedInvite::Service(row) => row,
                other => panic!("expected a service invite: {other:?}"),
            },
            other => panic!("expected a service invite: {other:?}"),
        }
    }

    /// A PNG of the payload's QR code, byte-for-byte what a clipboard paste or a screenshot holds.
    fn png(payload: &core_client::PairingPayload) -> Vec<u8> {
        let mut bytes = std::io::Cursor::new(Vec::new());
        payload
            .to_image()
            .expect("a QR code")
            .write_to(&mut bytes, image::ImageFormat::Png)
            .expect("PNG encoding");
        bytes.into_inner()
    }

    /// Drains the engine until it answers a pairing command.
    fn wait_paired(engine: &mut Engine) -> ImportOutcome {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            engine.poll();
            if let Some(outcome) = engine.take_imported() {
                return outcome;
            }
            assert!(Instant::now() < deadline, "no pairing answer: {engine:?}");
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// Pairing needs no engine, no identity and no control plane: a payload decodes into the row a
    /// consumer needs, on the engine thread, from text alone.
    #[test]
    fn a_pasted_payload_decodes_into_a_consumer_row() {
        let mut engine = Engine::new();
        engine.send(Command::PairText {
            payload: sample().encode().expect("encode"),
        });
        assert_eq!(
            service_row(wait_paired(&mut engine)),
            sample_row(),
            "text and payload agree field for field"
        );
    }

    /// The image path and the text path agree: a photographed QR is the same payload, decoded by
    /// the same rules (M3's own acceptance criterion).
    #[test]
    fn an_image_decodes_to_the_same_row_as_the_text() {
        let mut engine = Engine::new();
        engine.send(Command::PairImage {
            png: png(&sample()),
        });
        assert_eq!(
            service_row(wait_paired(&mut engine)),
            sample_row(),
            "text and payload agree field for field"
        );
    }

    /// A file the user picked or dropped is read on the engine thread, never on a frame — and a
    /// path that cannot be read says so instead of failing silently.
    #[test]
    fn a_picked_file_is_read_on_the_engine_thread() {
        let path =
            std::env::temp_dir().join(format!("meshly-engine-pair-{}.png", std::process::id()));
        std::fs::write(&path, png(&sample())).expect("write the QR");

        let mut engine = Engine::new();
        engine.send(Command::PairFile { path: path.clone() });
        assert_eq!(
            service_row(wait_paired(&mut engine)),
            sample_row(),
            "text and payload agree field for field"
        );

        let missing = path.with_extension("missing.png");
        engine.send(Command::PairFile {
            path: missing.clone(),
        });
        match wait_paired(&mut engine) {
            ImportOutcome::Failed(message) => {
                assert!(
                    message.contains(&missing.display().to_string()),
                    "{message}"
                )
            }
            other => panic!("a missing file must fail: {other:?}"),
        }
        let _ = std::fs::remove_file(&path);
    }

    /// A payload for a dsh host still becomes a row — the tunnel is real — but it is marked, so the
    /// app offers no launch entry for it. That is the whole of this client's dsh story.
    #[test]
    fn a_dsh_payload_is_a_row_with_no_launch_entry() {
        let payload = core_client::PairingPayload::new(
            sample().srv,
            sample().grp,
            DSH_SERVICE,
            sample().sec,
            None,
            Some("macbook dsh".into()),
        )
        .expect("a legal payload");

        let mut engine = Engine::new();
        engine.send(Command::PairText {
            payload: payload.encode().expect("encode"),
        });
        let row = service_row(wait_paired(&mut engine));
        assert!(
            row.dsh,
            "the app needs to know not to offer a session window"
        );
        assert_eq!(row.service, DSH_SERVICE);
        assert_eq!(row.bind, None, "the payload suggested no address");
    }

    /// Anything that is not a payload is the codec's own message, not a guess: the prefix check and
    /// the QR check are the ones `meshly-core-client` makes.
    #[test]
    fn a_payload_that_is_not_one_says_why() {
        let mut engine = Engine::new();
        engine.send(Command::PairText {
            payload: "hello".to_owned(),
        });
        match wait_paired(&mut engine) {
            ImportOutcome::Failed(message) => assert!(message.contains("meshly2."), "{message}"),
            other => panic!("a stray string is not an invite code: {other:?}"),
        }

        engine.send(Command::PairImage {
            png: b"not a png".to_vec(),
        });
        match wait_paired(&mut engine) {
            ImportOutcome::Failed(message) => assert!(!message.is_empty(), "the codec's message"),
            other => panic!("bytes that are not an image are not a code: {other:?}"),
        }
    }
    /// A startup failure inside `run` must reach the UI as `Failed`, not leave the handle stuck in
    /// `Running`; the worker also has to reap the finished task so a later Start is accepted.
    #[test]
    fn a_startup_failure_reaches_the_ui_and_clears_the_worker() {
        let identity = temp_identity("startup-failure");
        let mut engine = Engine::new();
        engine.configure(EngineConfig {
            identity_path: Some(identity),
            server: ServerTarget::SelfHosted {
                url: Some("http://127.0.0.1:1".to_owned()),
                node_id: None,
                addrs: Vec::new(),
                relay_url: None,
            },
            group_token: Some("group".to_owned()),
            ..EngineConfig::default()
        });
        engine.start();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            engine.poll();
            if matches!(engine.phase(), Phase::Failed(_)) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "startup failure never reached the UI: {:?}",
                engine.phase()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            matches!(engine.phase(), Phase::Failed(message) if !message.is_empty()),
            "{:?}",
            engine.phase()
        );
        // The worker reaped the finished run: another Start is accepted (and fails again the same
        // way) instead of being ignored because `running` was never cleared.
        engine.start();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            engine.poll();
            if matches!(engine.phase(), Phase::Failed(_)) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the second start was stuck: {:?}",
                engine.phase()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(engine.stop_blocking(Duration::from_secs(5)));
        assert_eq!(engine.phase(), &Phase::Stopped);
    }

    /// TOFU is a decision, not a failure sentence: the mismatch surfaces and the engine leaves the
    /// running phase for `Stopped`; every other error becomes `Failed`.
    #[test]
    fn a_tofu_mismatch_failure_maps_to_stopped_after_the_decision() {
        let error = anyhow::Error::new(meshly_core_proto::discovery::DiscoveryError::TofuMismatch {
            url: "https://mesh.mycorp.com".to_owned(),
            cached: "a".repeat(64),
            candidate: "b".repeat(64),
        })
        .context("resolve the control plane");
        let events = failure_events(&error, false);
        assert!(
            events
                .iter()
                .any(|event| matches!(event, EngineEvent::TofuMismatch { .. })),
            "{events:?}"
        );
        assert!(
            events
                .iter()
                .any(|event| matches!(event, EngineEvent::Phase(Phase::Stopped))),
            "{events:?}"
        );
        assert!(!events.iter().any(|event| matches!(event, EngineEvent::Phase(Phase::Failed(_)))));
        assert!(failure_events(&error, true).is_empty(), "a cancelled run is Stop's to report");

        let plain = anyhow::anyhow!("the endpoint is down");
        assert!(matches!(
            failure_events(&plain, false).as_slice(),
            [EngineEvent::Phase(Phase::Failed(message))] if message.contains("endpoint is down")
        ));
    }

    #[test]
    fn the_event_inbox_is_bounded_and_merges_latest_snapshots() {
        let inbox = Arc::new(Mutex::new(Vec::new()));
        let waker = Arc::new(Mutex::new(None));
        for index in 0..(ENGINE_EVENT_CAPACITY + 32) {
            let mut status = idle_status(
                ConnectionStatus {
                    url: Some(format!("https://{index}.example")),
                    ..ConnectionStatus::default()
                },
                false,
            );
            status.control.last_registered_at_ms = Some(index as i64);
            deliver(&inbox, &waker, EngineEvent::Status(Box::new(status)));
        }
        {
            let queued = inbox.lock().expect("inbox");
            let statuses: Vec<_> = queued
                .iter()
                .filter_map(|event| match event {
                    EngineEvent::Status(status) => status.control.last_registered_at_ms,
                    _ => None,
                })
                .collect();
            assert_eq!(
                statuses,
                vec![(ENGINE_EVENT_CAPACITY + 31) as i64],
                "only the newest status snapshot remains"
            );
        }
        for index in 0..(ENGINE_EVENT_CAPACITY * 2) {
            deliver(&inbox, &waker, EngineEvent::Done { job: index as u64 });
        }
        assert!(inbox.lock().expect("inbox").len() <= ENGINE_EVENT_CAPACITY);
    }

    #[test]
    fn stop_blocking_waits_for_the_worker_and_is_bounded() {
        let mut idle = Engine::new();
        assert!(idle.stop_blocking(Duration::from_millis(50)));
        assert_eq!(idle.phase(), &Phase::Stopped);

        let mut engine = Engine::new();
        engine.configure(EngineConfig {
            identity_path: Some(temp_identity("stop-blocking")),
            ..EngineConfig::default()
        });
        engine.start();
        assert!(engine.wait_settled(Duration::from_secs(10)));
        assert!(matches!(engine.phase(), Phase::Running { .. }));
        assert!(engine.stop_blocking(Duration::from_secs(5)));
        assert_eq!(engine.phase(), &Phase::Stopped);
    }

    #[test]
    fn rows_and_publisher_urls_never_print_secrets_or_uuids() {
        let debug = format!("{:?}", tables());
        assert!(!debug.contains("s3cret"), "{debug}");
        let uuid = "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70";
        let row = PublisherRow {
            phase: PublisherPhase::Published,
            public_url: Some(format!("https://{uuid}.meshly.example")),
            last_error: None,
        };
        let debug = format!("{row:?}");
        assert!(!debug.contains(uuid), "{debug}");
    }


    // --- Config edit (G4) --------------------------------------------------------------------

    fn wait_config_edit_results(engine: &mut Engine) -> Vec<ConfigEditResult> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            engine.poll();
            let results = engine.take_config_edit_results();
            if !results.is_empty() {
                return results;
            }
            assert!(Instant::now() < deadline, "timed out waiting for config-edit result");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn config_edit_target_handler_is_opt_in_and_state_is_tracked() {
        let mut engine = Engine::new();
        assert!(!engine.config_edit_handler_installed());
        assert_eq!(engine.config_edit_state(), (false, 0));
        engine.set_config_edit_state(true, 7);
        assert_eq!(engine.config_edit_state(), (true, 7));
        engine.install_config_edit_handler();
        assert!(engine.config_edit_handler_installed());
    }

    #[test]
    fn config_edit_bridge_forwards_request_and_sends_the_app_response() {
        let inbox = Arc::new(Mutex::new(Vec::new()));
        let waker = Arc::new(Mutex::new(None));
        let bridge = ConfigEditBridge::new(
            true,
            7,
            true,
            Duration::from_secs(1),
            Arc::clone(&inbox),
            Arc::clone(&waker),
        );
        let request = core_client::ConfigEditRequest {
            from_node_id: "a".repeat(64),
            request_id: "req-1".to_owned(),
            base_revision: 7,
            payload: serde_json::json!({
                "schemaVersion": 1,
                "ops": [{"op": "delete", "table": "ssh", "name": "old"}]
            }),
        };
        let handler_bridge = Arc::clone(&bridge);
        let dispatched = std::thread::spawn(move || {
            crate::client::handle_request(&handler_bridge, request)
        });
        let event = loop {
            if let Some(event) = inbox.lock().expect("inbox").pop() {
                break event;
            }
            std::thread::sleep(Duration::from_millis(2));
        };
        let EngineEvent::ConfigEditRequest(forwarded) = event else {
            panic!("expected ConfigEditRequest, got {event:?}");
        };
        assert_eq!(forwarded.request_id, "req-1");
        assert_eq!(forwarded.actor_node_id, "a".repeat(64));
        assert_eq!(forwarded.base_revision, 7);
        assert!(forwarded.payload.contains("old"));
        assert!(!format!("{forwarded:?}").contains("old"));
        assert!(bridge.respond("req-1", ConfigEditResponse::ok(8)));
        let response = dispatched.join().expect("handler thread");
        assert!(response.ok);
        assert_eq!(response.new_revision, Some(8));
        assert_eq!(response.request_id, "req-1");
    }

    #[test]
    fn config_edit_bridge_absence_timeout_and_drop_are_safe_errors() {
        let inbox = Arc::new(Mutex::new(Vec::new()));
        let waker = Arc::new(Mutex::new(None));
        let request = |id: &str| core_client::ConfigEditRequest {
            from_node_id: "a".repeat(64),
            request_id: id.to_owned(),
            base_revision: 0,
            payload: serde_json::json!({
                "schemaVersion": 1,
                "ops": [{"op": "delete", "table": "ssh", "name": "a"}]
            }),
        };
        // No handler installed: capability_unsupported, no event emitted.
        let absent = ConfigEditBridge::new(
            false,
            0,
            false,
            Duration::from_millis(50),
            Arc::clone(&inbox),
            Arc::clone(&waker),
        );
        let response = crate::client::handle_request(&absent, request("req-absent"));
        assert!(!response.ok);
        assert_eq!(
            response.error.expect("error").kind,
            core_client::ConfigEditErrorKind::CapabilityUnsupported
        );
        assert!(inbox.lock().expect("inbox").is_empty());

        // Timeout: no app answer becomes internal_error and drops the pending entry.
        let slow = ConfigEditBridge::new(
            true,
            0,
            true,
            Duration::from_millis(20),
            Arc::clone(&inbox),
            Arc::clone(&waker),
        );
        let response = crate::client::handle_request(&slow, request("req-slow"));
        assert!(!response.ok);
        assert_eq!(
            response.error.expect("error").kind,
            core_client::ConfigEditErrorKind::InternalError
        );
        assert!(!slow.respond("req-slow", ConfigEditResponse::ok(1)));
        inbox.lock().expect("inbox").clear();

        // Dropped responder channel: internal_error, never a panic.
        let dropped = ConfigEditBridge::new(
            true,
            0,
            true,
            Duration::from_secs(1),
            Arc::clone(&inbox),
            Arc::clone(&waker),
        );
        let handler_bridge = Arc::clone(&dropped);
        let handle = std::thread::spawn(move || {
            crate::client::handle_request(&handler_bridge, request("req-drop"))
        });
        loop {
            if inbox.lock().expect("inbox").pop().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        dropped.cancel_pending();
        let response = handle.join().expect("handler thread");
        assert!(!response.ok);
        assert_eq!(
            response.error.expect("error").kind,
            core_client::ConfigEditErrorKind::InternalError
        );
    }

    #[test]
    fn validate_only_does_not_interrupt_running_services_and_activate_applies() {
        let sink = Arc::new(Mutex::new(Vec::new()));
        let mut engine = Engine::new();
        engine.spy(Arc::clone(&sink));
        engine.configure(EngineConfig {
            identity_path: Some(temp_identity("config-edit-validate")),
            group_token: Some("group".to_owned()),
            offline: true,
            services: Services::default(),
            ..EngineConfig::default()
        });
        engine.start();
        assert!(engine.wait_settled(Duration::from_secs(10)));
        assert!(matches!(engine.phase(), Phase::Running { .. }));
        let before = sink.lock().expect("spy").len();

        let candidate = Services {
            statics: Vec::new(),
            ..tables()
        };
        assert!(engine.validate_services(41, candidate));
        let deadline = Instant::now() + Duration::from_secs(10);
        let result = loop {
            engine.poll();
            if let Some((_, result)) = engine
                .take_services_validated()
                .into_iter()
                .find(|(token, _)| *token == 41)
            {
                break result;
            }
            assert!(Instant::now() < deadline, "validation never answered");
            std::thread::sleep(Duration::from_millis(5));
        };
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(
            sink.lock().expect("spy").len(),
            before,
            "validate-only must not tear down or rebuild the run"
        );
        assert!(matches!(engine.phase(), Phase::Running { .. }));
        assert!(engine.is_running());

        // An invalid candidate is refused without touching the running state.
        let mut bad = Services {
            statics: Vec::new(),
            ..tables()
        };
        bad.expose[0].local_addr = "not-an-address".to_owned();
        assert!(engine.validate_services(42, bad));
        let deadline = Instant::now() + Duration::from_secs(10);
        let result = loop {
            engine.poll();
            if let Some((_, result)) = engine
                .take_services_validated()
                .into_iter()
                .find(|(token, _)| *token == 42)
            {
                break result;
            }
            assert!(Instant::now() < deadline, "validation never answered");
            std::thread::sleep(Duration::from_millis(5));
        };
        assert!(result.is_err());

        // Activating the valid token applies the new tables and keeps the engine running.
        assert!(engine.activate_prepared(41));
        let deadline = Instant::now() + Duration::from_secs(10);
        let result = loop {
            engine.poll();
            if let Some((_, result)) = engine
                .take_prepared_activated()
                .into_iter()
                .find(|(token, _)| *token == 41)
            {
                break result;
            }
            assert!(Instant::now() < deadline, "activation never answered");
            std::thread::sleep(Duration::from_millis(5));
        };
        assert!(result.is_ok(), "{result:?}");
        assert!(engine.wait_settled(Duration::from_secs(10)));
        assert!(matches!(engine.phase(), Phase::Running { .. }));
        let recorded = sink.lock().expect("spy");
        assert!(recorded.len() > before, "activation started a new run");
        assert_eq!(recorded.last().expect("run").expose, ["tcp"]);
        drop(recorded);
        engine.stop();
        assert!(engine.wait_settled(Duration::from_secs(10)));
    }

    #[test]
    fn outbound_config_edit_maps_local_validation_and_core_results() {
        let mut engine = Engine::new();
        engine.configure(EngineConfig {
            identity_path: Some(temp_identity("config-edit-outbound")),
            offline: true,
            ..EngineConfig::default()
        });
        // Invalid request id and malformed payload are local invalid_payload results.
        assert!(engine.config_edit("group", "b".repeat(64), "bad id!", 0, "{}"));
        let results = wait_config_edit_results(&mut engine);
        assert_eq!(results[0].error.as_ref().expect("error").kind, ConfigEditErrorKind::InvalidPayload);
        assert!(engine.config_edit("group", "b".repeat(64), "req-1", 0, "not json"));
        let results = wait_config_edit_results(&mut engine);
        assert_eq!(results[0].error.as_ref().expect("error").kind, ConfigEditErrorKind::InvalidPayload);

        // Without a live group control handle, a well-formed request is target_offline.
        let payload = serde_json::json!({
            "schemaVersion": 1,
            "ops": [{"op": "delete", "table": "ssh", "name": "old"}]
        })
        .to_string();
        assert!(engine.config_edit("group", "b".repeat(64), "req-2", 0, payload));
        let results = wait_config_edit_results(&mut engine);
        assert_eq!(results[0].request_id, "req-2");
        assert_eq!(results[0].error.as_ref().expect("error").kind, ConfigEditErrorKind::TargetOffline);

        // Successful and stale core results map without leaking core types.
        let ok = ConfigEditResult::from_core(core_client::ConfigEditResult {
            request_id: "req-ok".to_owned(),
            ok: true,
            new_revision: Some(8),
            error: None,
        });
        assert!(ok.ok);
        assert_eq!(ok.new_revision, Some(8));
        let stale = ConfigEditResult::from_core(core_client::ConfigEditResult {
            request_id: "req-stale".to_owned(),
            ok: false,
            new_revision: None,
            error: Some(core_client::ConfigEditError::stale_revision(8)),
        });
        let error = stale.error.expect("error");
        assert_eq!(error.kind, ConfigEditErrorKind::StaleRevision);
        assert_eq!(error.current_revision, Some(8));
    }

    #[test]
    fn discovered_peer_translates_config_edit_advertisement() {
        let mut groups = BTreeMap::new();
        groups.insert(
            "account".to_owned(),
            core_client::GroupStatus {
                name: "account".to_owned(),
                kind: "derived".to_owned(),
                scope_key_prefix: "u1:01234567".to_owned(),
                has_data_key: true,
                control: core_client::ControlStatus {
                    state: core_client::ControlState::Registered,
                    ..core_client::ControlStatus::default()
                },
                peers: vec![core_client::PeerStatus {
                    node_id: "ab".repeat(32),
                    label: "laptop".to_owned(),
                    services: Vec::new(),
                    config_editable: true,
                    config_revision: Some(12),
                }],
            },
        );
        let status = translate_status(core_client::RuntimeSnapshot {
            groups,
            ..core_client::RuntimeSnapshot::default()
        });
        let peer = &status.groups["account"].peers[0];
        assert!(peer.config_editable);
        assert_eq!(peer.config_revision, Some(12));
    }

}
