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
//!
//! # Pairing
//!
//! [`Command::PairText`], [`Command::PairImage`] and [`Command::PairFile`] hand a payload to the
//! engine thread, decode it with `meshly_core_client::pair` — the codec the CLI's `pair decode`
//! runs — and answer with [`EngineEvent::Paired`]. The decode is a [`Job`] of its own, not a step
//! of `Start`: a fresh install has no control plane and no services yet, and pairing is exactly how
//! it gets them.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use rune::Waker;

use meshly_core_client as core_client;

mod logs;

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

/// A fresh public uuid (`https://{uuid}.{base domain}`) for a row the user just published.
///
/// meshly-core's own generator — canonical lowercase v4, hyphenated — because the server indexes
/// the reverse map with exactly this string: a locally invented format would be refused at the
/// `Publish` frame, or worse, reachable through two spellings. The identifier is not a credential
/// (it is the address a visitor uses) but it is not a log line either; see [`ExposeRow`]'s `Debug`.
pub fn new_public_uuid() -> String {
    meshly_core_common::uuid::new_public_uuid()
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
    /// Load (or create) the identity, and join the control plane if one is configured.
    Start,
    /// Leave the mesh and drop every tunnel. The identity stays on disk.
    Stop,
    /// Replace the service tables and (re)start the engine with them. The tables are this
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
}

/// Events the engine pushes to the UI. Batched per frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EngineEvent {
    Phase(Phase),
    /// The whole runtime status, replacing the previous one. Emitted once per actual change,
    /// plus once on start and once on stop; `meshly-core` never sends one on a timer.
    Status(EngineStatus),
    Consumer {
        key: ServiceKey,
        phase: ConsumerPhase,
        transport: Option<Transport>,
        local_port: Option<u16>,
    },
    /// The config could not be built or did not validate, so nothing was started. The string is
    /// meshly-core's own message.
    ConfigError(String),
    /// The answer to a [`Command::PairText`], [`Command::PairImage`] or [`Command::PairFile`]:
    /// either the row to add or the codec's own message.
    Paired(PairOutcome),
    /// A line for the log pane, already formatted by the engine.
    Log {
        level: LogLevel,
        line: String,
    },
    /// The worker finished the job numbered `job`. Tooling only ([`Engine::wait_settled`]): the UI
    /// has no use for it, and `poll` reports it as no visual change.
    Done {
        job: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
}

// --- Pairing ----------------------------------------------------------------------------------

/// The service name a dsh host publishes under. Such a payload is a perfectly good tunnel — a
/// browser on this machine talks to dsh through it — but the **session window** the Tauri client
/// offered alongside it is out of scope here (a fixed product decision: no dsh), so the row comes
/// through with [`PairedService::dsh`] set and the app offers no launch entry for it.
pub const DSH_SERVICE: &str = "dsh";

/// One decoded pairing payload, in the shape a direct-connection row needs.
///
/// The codec is `meshly_core_client::pair`'s — the same one `meshly-core-client pair decode`
/// runs — so there is one implementation of the payload version and its validation rules, not a
/// second one in this tree. It is decoded on the engine thread: a QR photograph costs a few
/// milliseconds of CPU and must never cost a frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairedService {
    /// The **control plane's** server NodeID, not the provider's: the engine resolves the provider
    /// by service name, so this is the row's identity anchor and the pair of `group_token`.
    pub server: String,
    /// The group token every client in the group shares. A payload carries it so that a consumer
    /// with nothing configured yet can be set up from the code alone.
    pub group: String,
    /// The service to consume, already validated as a legal service name.
    pub service: String,
    /// The per-service shared secret. This is what a re-pairing after a rotation actually changes.
    pub secret: String,
    /// The payload's suggested `local_bind`, when it carried one. The codec refused any suggestion
    /// that would leave loopback, so this is safe to use as-is.
    pub bind: Option<String>,
    /// Free-text hint for the human, e.g. `"macbook dsh"`.
    pub label: Option<String>,
    /// The payload publishes [`DSH_SERVICE`]: the row is a plain tunnel, and no launch entry is
    /// offered for it.
    pub dsh: bool,
}

impl From<core_client::PairingPayload> for PairedService {
    fn from(payload: core_client::PairingPayload) -> PairedService {
        PairedService {
            dsh: payload.svc == DSH_SERVICE,
            server: payload.srv,
            group: payload.grp,
            service: payload.svc,
            secret: payload.sec,
            bind: payload.bind,
            label: payload.label,
        }
    }
}

/// What a pairing command decoded to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PairOutcome {
    /// A payload that decodes to exactly one service: the row the app adds.
    Entry(PairedService),
    /// It did not decode. The message is the codec's own, or the file's own for a picked file,
    /// and is shown to the user as-is.
    Failed(String),
}

/// Everything a pairing command can hand the engine thread.
#[derive(Clone, Debug, PartialEq, Eq)]
enum PairInput {
    Text(String),
    Image(Vec<u8>),
    File(PathBuf),
}

/// Decodes one pairing input. Runs on the engine thread; never on a frame.
fn decode_pairing(input: PairInput) -> PairOutcome {
    // Both decoders return `PairError`, whose message is already the sentence a user can act on
    // ("not a meshly pairing payload", "no QR code could be decoded from the image"); a picked
    // file can fail before that, and then the read's own error is the message.
    let decoded = match input {
        PairInput::Text(text) => core_client::decode(&text).map_err(|error| error.to_string()),
        PairInput::Image(png) => core_client::decode_image(&png).map_err(|error| error.to_string()),
        PairInput::File(path) => std::fs::read(&path)
            .map_err(|error| format!("{}: {error}", path.display()))
            .and_then(|bytes| core_client::decode_image(&bytes).map_err(|error| error.to_string())),
    };
    match decoded {
        Ok(payload) => PairOutcome::Entry(payload.into()),
        Err(message) => PairOutcome::Failed(message),
    }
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
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublisherRow {
    pub phase: PublisherPhase,
    /// The authoritative `https://{uuid}.{base domain}` from the server's own acknowledgement.
    /// Never assembled here: the base domain is the server's to name.
    pub public_url: Option<String>,
    pub last_error: Option<String>,
}

/// Everything the status plumbing carries: the control plane plus one row per consumer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EngineStatus {
    pub control: ControlStatus,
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
    /// The control plane to join. `None` until the Preferences section (M2) or sign-in (M4)
    /// supplies one.
    pub control: Option<ControlPlane>,
    /// Node groups to join (P6/P7). Empty keeps the legacy single `group_token` path.
    pub groups: Vec<JoinedGroup>,
    /// P6 entitlement token for managed relay/publish. Never logged; `Debug` redacts it.
    pub auth_token: Option<String>,
    /// The service tables this run publishes and consumes (M2).
    pub services: Services,
}

impl fmt::Debug for EngineConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EngineConfig")
            .field("identity_path", &self.identity_path)
            .field("control", &self.control)
            .field("groups", &self.groups)
            .field("auth_token", &self.auth_token.as_ref().map(|_| "\u{2026}"))
            .field("services", &self.services)
            .finish()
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
            .field("shared_secret", &self.shared_secret.as_str().len())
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
            .field("shared_secret", &self.shared_secret.as_str().len())
            .field("groups", &self.groups)
            .field("uuid", &self.uuid.as_ref().map(|_| "\u{2026}"))
            .finish()
    }
}

/// One `[[ssh]]` row (provider side).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshRow {
    pub name: String,
    pub local_addr: String,
    pub shared_secret: String,
    pub user: Option<String>,
    pub keepalive_secs: Option<u64>,
    /// Groups this service is visible to; empty = the only joined group.
    pub groups: Vec<String>,
}

/// One `[[consume]]` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsumeRow {
    pub name: String,
    pub local_bind: String,
    pub shared_secret: String,
    /// Group to resolve the provider in; `None` = the only joined group.
    pub group: Option<String>,
}

/// One `[[ssh_forward]]` row (consumer side).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshForwardRow {
    pub name: String,
    pub local_bind: String,
    pub shared_secret: String,
    pub user: Option<String>,
    pub keepalive_secs: Option<u64>,
    /// Group to resolve the provider in; `None` = the only joined group.
    pub group: Option<String>,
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
    /// The last pairing answer, until [`Engine::take_paired`] hands it to the app. A pairing
    /// command always produces exactly one, so the field is a slot rather than a queue.
    paired: Option<PairOutcome>,
    /// Log lines since the app last drained them: `meshly-core`'s own, plus the lifecycle lines
    /// this crate emits (identity loaded, apply refused …).
    logs: Vec<(LogLevel, String)>,
    /// The number of the last job sent, and the last one the worker finished. Together they are
    /// what [`Engine::wait_settled`] waits for: a job is settled when *it* is done, not when the
    /// phase happens to look quiet (an apply's teardown and its start both move the phase).
    next_job: u64,
    done_job: u64,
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
    /// Decode a pairing payload, pasted or in an image, and answer with [`EngineEvent::Paired`].
    /// Independent of [`Job::Start`]: pairing needs no engine and no control plane to decode.
    Pair {
        job: u64,
        input: PairInput,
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
            | Job::Pair { job, .. } => job,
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
            paired: None,
            logs: Vec::new(),
            next_job: 0,
            done_job: 0,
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

    /// Takes the last pairing answer, if one arrived since the previous call.
    ///
    /// The app's `poll` calls this right after [`Engine::poll`]: a decoded payload is state the app
    /// owns (a row, a keychain write), not something the engine can cache for it.
    pub fn take_paired(&mut self) -> Option<PairOutcome> {
        self.paired.take()
    }

    /// Takes the log lines that arrived since the previous call. The app owns the ring buffer and
    /// the pane; the engine only formats.
    pub fn take_logs(&mut self) -> Vec<(LogLevel, String)> {
        std::mem::take(&mut self.logs)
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

    /// Sends a command. `Start`, `Stop`, `Apply` and the three pairing commands are real;
    /// `SetConsumer` is a toggle the store owns, and M2 applies the whole table with
    /// [`Engine::apply_services`] instead of mutating one row of a running engine.
    pub fn send(&mut self, command: Command) {
        match command {
            Command::Start => self.start(),
            Command::Stop => self.stop(),
            Command::Apply(services) => self.apply_services(services),
            Command::SetConsumer { .. } => {}
            Command::PairText { payload } => self.pair(PairInput::Text(payload)),
            Command::PairImage { png } => self.pair(PairInput::Image(png)),
            Command::PairFile { path } => self.pair(PairInput::File(path)),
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
            EngineEvent::Paired(outcome) => {
                // Always a change, even for the same payload twice: a re-paired row is a state the
                // app has to write (a rotated secret), not a value the engine can dedupe.
                self.paired = Some(outcome);
                true
            }
            EngineEvent::ConfigError(message) => {
                let changed = self.config_error.as_deref() != Some(message.as_str());
                self.config_error = Some(message);
                changed
            }
            EngineEvent::Done { job } => {
                self.done_job = self.done_job.max(job);
                false
            }
            EngineEvent::Log { level, line } => {
                // The pane's own buffer: the engine keeps the lines until the app drains them, so
                // one that arrives between two frames is not lost. A line is a change: the pane
                // has to repaint to show it.
                self.logs.push((level, line));
                true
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
    fn pair(&mut self, input: PairInput) {
        let job = self.next_job();
        if !self.send_job(Job::Pair { job, input }) {
            self.paired = Some(PairOutcome::Failed(FAILED_THREAD.to_owned()));
        }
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
            self.link = Some(Link {
                jobs,
                inbox,
                waker,
                spy,
            });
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
        let id = job.id();
        match job {
            Job::Start { config, .. } => self.start(config, false),
            Job::Apply { config, .. } => {
                // A restart must not leave the previous endpoint, thread or consumers behind:
                // `stop` cancels `run` and joins it before anything new binds.
                self.stop();
                self.start(config, true);
            }
            Job::Stop { .. } => self.stop(),
            Job::Pair { input, .. } => self.emit(EngineEvent::Paired(decode_pairing(input))),
        }
        // Last, after every event the job produced: the handle's `wait_settled` is what reads it.
        self.emit(EngineEvent::Done { job: id });
    }

    fn start(&mut self, config: EngineConfig, apply: bool) {
        if self.running.is_some() {
            return;
        }
        // From here on `meshly-core`'s own lines land in the inbox, before the first phase event.
        if let Err(reason) = logs::begin(&self.inbox, &self.waker) {
            self.log(
                LogLevel::Warn,
                format!("logs are not being captured: {reason}"),
            );
        }
        self.emit(EngineEvent::Phase(Phase::Starting));
        self.control = config.control.is_some();
        let identity = match node_id(config.identity_path.as_deref()) {
            Ok(node_id) => NodeId::new(node_id),
            Err(error) => {
                self.log(LogLevel::Error, format!("identity: {error}"));
                self.emit(EngineEvent::Phase(Phase::Failed(error.to_string())));
                return;
            }
        };
        self.log(LogLevel::Info, format!("identity loaded: {identity}"));
        self.emit(EngineEvent::Phase(Phase::Running { node_id: identity }));
        self.emit(EngineEvent::Status(idle_status(self.control)));

        // `Start` with no control plane is M1's identity-only path: nothing to dial, nothing to
        // validate. `Apply` is a request to bring tunnels up, so it builds the tables and says
        // why it could not.
        if config.control.is_none() && !apply {
            self.log(
                LogLevel::Info,
                "no control plane configured: nothing to dial".to_owned(),
            );
            self.running = Some(Running::IdentityOnly);
            return;
        }

        let client = match client_config(&config) {
            Ok(client) => client,
            Err(message) => {
                self.record(BuiltTables {
                    error: Some(message.clone()),
                    ..BuiltTables::default()
                });
                self.reject(message);
                return;
            }
        };
        let mut built = BuiltTables::from_client_config(&client);
        built.has_auth_token = config
            .auth_token
            .as_deref()
            .is_some_and(|token| !token.trim().is_empty());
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
            if let Err(error) = client.validate() {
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
        self.log(
            LogLevel::Info,
            format!("control plane: {}", control.server_node_id),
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
        let auth = match config.auth_token.as_deref().map(str::trim) {
            Some(token) if !token.is_empty() => {
                core_client::auth::AuthCredential::Bearer(token.to_owned())
            }
            _ => core_client::auth::AuthCredential::None,
        };
        let driven = handle.spawn(async move {
            // `anyhow::Result` down to a `String` here: the UI shows the engine's message, and
            // this crate takes no dependency on `anyhow` for one type.
            core_client::run_with_auth(client, auth, token, events)
                .await
                .map_err(|error| format!("{error:#}"))
        });
        self.running = Some(Running::Tunnels {
            cancel,
            driven,
            pump,
        });
    }

    /// A config the engine would not accept: nothing was started, and the UI keeps the rows so
    /// the user can fix them and apply again.
    fn reject(&self, message: String) {
        self.log(LogLevel::Warn, format!("apply refused: {message}"));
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
            Some(Running::Tunnels {
                cancel,
                driven,
                pump,
            }) => {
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
        match &ending {
            EngineEvent::Phase(Phase::Failed(message)) => {
                self.log(LogLevel::Error, format!("engine failed: {message}"));
            }
            _ => self.log(LogLevel::Info, "engine stopped".to_owned()),
        }
        logs::end();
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

    /// One of the engine's own lines, in the shape the pane shows its captured ones (`target:
    /// message`). Not through `tracing`: these are the engine's own account of what it did, and
    /// they must appear even when `RUST_LOG` silences everything.
    fn log(&self, level: LogLevel, line: String) {
        self.emit(EngineEvent::Log {
            level,
            line: format!("meshly_engine: {line}"),
        });
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        // The sink points at this worker's inbox; the next start re-points it. Doing this first
        // means a line logged mid-teardown is dropped rather than queued for nobody.
        logs::end();
        let Some(Running::Tunnels {
            cancel,
            driven,
            pump,
        }) = self.running.take()
        else {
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
            phase: if control {
                ControlPhase::Unregistered
            } else {
                ControlPhase::NotConfigured
            },
            ..ControlStatus::default()
        },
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
fn client_config(config: &EngineConfig) -> Result<meshly_core_common::config::ClientConfig, String> {
    use meshly_core_common::config as core_config;

    let services = &config.services;
    let mut client = core_config::ClientConfig {
        common: core_config::CommonConfig {
            identity_path: config.identity_path.clone(),
            ..core_config::CommonConfig::default()
        },
        server_node_id: config
            .control
            .as_ref()
            .map(|control| control.server_node_id.clone()),
        ..core_config::ClientConfig::default()
    };

    if config.groups.is_empty() {
        client.group_token = config
            .control
            .as_ref()
            .map(|control| control.group_token.clone());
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
        client.expose.push(core_config::ExposeConfig {
            name: row.name.clone(),
            local_addr: addr("expose", &row.name, &row.local_addr)?,
            shared_secret: secret(&row.shared_secret),
            groups: row.groups.clone(),
            uuid: public_uuid("expose", &row.name, row.uuid.as_deref())?,
        });
    }
    for row in &services.statics {
        client.static_services.push(core_config::StaticConfig {
            name: row.name.clone(),
            root_dir: row.root_dir.clone(),
            allow_directory_listing: row.allow_directory_listing,
            shared_secret: secret(&row.shared_secret),
            groups: row.groups.clone(),
            uuid: public_uuid("static", &row.name, row.uuid.as_deref())?,
        });
    }
    // One uuid is one public endpoint. Two services sharing it would make the server's reverse
    // map ambiguous (upstream refuses it too), and the two names are what a user can act on, so the
    // sentence names them rather than echoing the identifier.
    let mut published: Vec<(&str, &str, &str)> = Vec::new();
    for (table, name, uuid) in client
        .expose
        .iter()
        .map(|row| ("expose", row.name.as_str(), row.uuid.as_deref()))
        .chain(
            client.static_services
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
        });
    }
    Ok(client)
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
    meshly_core_common::uuid::validate_public_uuid(raw).map_err(|_| {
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
    fn from_client_config(client: &meshly_core_common::config::ClientConfig) -> BuiltTables {
        BuiltTables {
            server_node_id: client.server_node_id.clone(),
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

const NO_CONTROL_PLANE: &str = "no control plane: add a server NodeID and group token under Preferences → Self-hosted control plane";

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
        // The key is the service name: that is what a published row and its status agree on, and
        // it is the only identity both sides have. `PublisherStatus::uuid` is deliberately not
        // mirrored — the row's own document already holds it.
        publishers: status
            .publishers
            .into_iter()
            .map(|(name, publisher)| {
                let row = PublisherRow {
                    phase: translate_publisher(publisher.state),
                    public_url: publisher.public_url,
                    last_error: publisher.last_error,
                };
                (name, row)
            })
            .collect(),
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

fn translate_publisher(state: core_client::PublisherState) -> PublisherPhase {
    match state {
        core_client::PublisherState::Pending => PublisherPhase::Pending,
        core_client::PublisherState::Published => PublisherPhase::Published,
        core_client::PublisherState::Failed => PublisherPhase::Failed,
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
        engine.apply(EngineEvent::Status(translate_status(snapshot(
            core_client::ControlState::Registering,
            Some("direct"),
        ))));
        assert_eq!(engine.status().consumers.len(), 1);
        engine.apply(EngineEvent::Status(idle_status(false)));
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
        let identity = temp_identity("identity");
        let expected = node_id(Some(&identity)).expect("node id");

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

        // The log pane's source: the engine's own lines arrive as events, whether or not anything
        // installed the tracing subscriber (another test may have taken it).
        let lines: Vec<String> = engine
            .take_logs()
            .into_iter()
            .map(|(_, line)| line)
            .collect();
        assert!(
            lines.contains(&format!("meshly_engine: identity loaded: {expected}")),
            "the identity read is logged: {lines:?}"
        );

        engine.stop();
        assert!(engine.wait_settled(Duration::from_secs(10)));
        assert_eq!(engine.phase(), &Phase::Stopped);
        assert_eq!(
            engine.node_id().map(NodeId::as_str),
            Some(expected.as_str())
        );
        assert_eq!(engine.status().control.phase, ControlPhase::NotConfigured);
        let lines: Vec<String> = engine
            .take_logs()
            .into_iter()
            .map(|(_, line)| line)
            .collect();
        assert!(
            lines.contains(&"meshly_engine: engine stopped".to_owned()),
            "the stop is logged: {lines:?}"
        );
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
        assert_ne!(
            server, expected,
            "the control plane must not be this host itself"
        );

        let mut engine = Engine::new();
        engine.configure(EngineConfig {
            identity_path: Some(identity),
            control: Some(ControlPlane {
                server_node_id: server,
                group_token: "test-group-token".to_owned(),
            }),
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

    fn config_with(services: Services) -> EngineConfig {
        EngineConfig {
            identity_path: None,
            control: Some(ControlPlane {
                server_node_id: "b".repeat(64),
                group_token: "group".to_owned(),
            }),
            groups: Vec::new(),
            auth_token: None,
            services,
        }
    }

    #[test]
    fn a_multi_group_config_builds_with_an_empty_shared_secret() {
        let config = EngineConfig {
            identity_path: None,
            control: Some(ControlPlane {
                server_node_id: "b".repeat(64),
                group_token: String::new(),
            }),
            groups: vec![JoinedGroup {
                name: "homelab".to_owned(),
                credential: GroupCredential::Password("pw".to_owned()),
            }],
            auth_token: None,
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
            control: Some(ControlPlane {
                server_node_id: "b".repeat(64),
                group_token: String::new(),
            }),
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
    fn engine_config_and_group_credentials_redact_their_secrets() {
        let config = EngineConfig {
            control: Some(ControlPlane {
                server_node_id: "b".repeat(64),
                group_token: "legacy-token-secret".to_owned(),
            }),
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
    fn a_public_uuid_reaches_the_config_and_a_group_only_row_stays_none() {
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
        assert_eq!(
            client.expose[0].uuid.as_deref(),
            Some(UUID),
            "the uuid is the config's public endpoint"
        );
        assert_eq!(
            client.static_services[0].uuid, None,
            "no uuid means group-only, exactly as before"
        );
        client.validate()
            .expect("a public endpoint on a client config validates");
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
    fn public_endpoint_status_translates_through_the_three_phases() {
        let mut snapshot = snapshot(core_client::ControlState::Registered, None);
        snapshot.publishers = BTreeMap::from([
            (
                "files".to_owned(),
                core_client::PublisherStatus {
                    state: core_client::PublisherState::Published,
                    uuid: Some("3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70".to_owned()),
                    public_url: Some("https://3f2a1c9e.example.test".to_owned()),
                    last_error: None,
                },
            ),
            (
                "tcp".to_owned(),
                core_client::PublisherStatus {
                    state: core_client::PublisherState::Pending,
                    ..core_client::PublisherStatus::default()
                },
            ),
            (
                "photos".to_owned(),
                core_client::PublisherStatus {
                    state: core_client::PublisherState::Failed,
                    last_error: Some("the server does not relay".to_owned()),
                    ..core_client::PublisherStatus::default()
                },
            ),
        ]);

        let status = translate_status(snapshot);
        assert_eq!(status.publishers.len(), 3, "keyed by service name");
        let files = &status.publishers["files"];
        assert_eq!(files.phase, PublisherPhase::Published);
        assert_eq!(files.public_url.as_deref(), Some("https://3f2a1c9e.example.test"));
        assert_eq!(files.last_error, None);
        assert_eq!(status.publishers["tcp"].phase, PublisherPhase::Pending);
        let photos = &status.publishers["photos"];
        assert_eq!(photos.phase, PublisherPhase::Failed);
        assert_eq!(photos.last_error.as_deref(), Some("the server does not relay"));
        assert_eq!(
            photos.public_url, None,
            "a refused endpoint has no URL to show"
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
        // No control plane and no services at all: M1's config, which M2 now refuses to start.
        let client = client_config(&EngineConfig::default()).expect("build");
        let error = client
            .validate()
            .expect_err("a config with no services is invalid");
        assert!(format!("{error}").contains("[[expose]]"), "{error}");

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
        assert!(client.validate().is_err());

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
        assert!(
            format!("{error}").contains("duplicate service name"),
            "{error}"
        );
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
            groups: Vec::new(),
            auth_token: None,
            ..EngineConfig::default()
        });

        // No control plane: nothing can go live, and the engine says so.
        engine.apply_services(tables());
        assert!(engine.wait_settled(Duration::from_secs(10)));
        assert_eq!(engine.phase(), &Phase::Stopped);
        assert!(
            engine
                .config_error()
                .is_some_and(|message| message.contains("control plane"))
        );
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
                server_node_id: node_id(Some(&temp_identity("apply-server")))
                    .expect("server node id"),
                group_token: "group".to_owned(),
            }),
            groups: Vec::new(),
            auth_token: None,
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
            assert!(
                Instant::now() < deadline,
                "the apply never built a config: {:?}",
                engine
            );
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
    fn sample_row() -> PairedService {
        PairedService {
            server: sample().srv,
            group: sample().grp,
            service: "web".to_owned(),
            secret: sample().sec,
            bind: Some("127.0.0.1:19090".to_owned()),
            label: Some("macbook web".to_owned()),
            dsh: false,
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
    fn wait_paired(engine: &mut Engine) -> PairOutcome {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            engine.poll();
            if let Some(outcome) = engine.take_paired() {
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
        assert_eq!(wait_paired(&mut engine), PairOutcome::Entry(sample_row()));
    }

    /// The image path and the text path agree: a photographed QR is the same payload, decoded by
    /// the same rules (M3's own acceptance criterion).
    #[test]
    fn an_image_decodes_to_the_same_row_as_the_text() {
        let mut engine = Engine::new();
        engine.send(Command::PairImage {
            png: png(&sample()),
        });
        assert_eq!(wait_paired(&mut engine), PairOutcome::Entry(sample_row()));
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
        assert_eq!(wait_paired(&mut engine), PairOutcome::Entry(sample_row()));

        let missing = path.with_extension("missing.png");
        engine.send(Command::PairFile {
            path: missing.clone(),
        });
        match wait_paired(&mut engine) {
            PairOutcome::Failed(message) => {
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
        match wait_paired(&mut engine) {
            PairOutcome::Entry(row) => {
                assert!(
                    row.dsh,
                    "the app needs to know not to offer a session window"
                );
                assert_eq!(row.service, DSH_SERVICE);
                assert_eq!(row.bind, None, "the payload suggested no address");
            }
            other => panic!("a dsh payload is still a row: {other:?}"),
        }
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
            PairOutcome::Failed(message) => assert!(message.contains("meshly1."), "{message}"),
            other => panic!("a stray string is not a payload: {other:?}"),
        }

        engine.send(Command::PairImage {
            png: b"not a png".to_vec(),
        });
        match wait_paired(&mut engine) {
            PairOutcome::Failed(message) => assert!(!message.is_empty(), "the codec's message"),
            other => panic!("bytes that are not an image are not a payload: {other:?}"),
        }
    }
}
