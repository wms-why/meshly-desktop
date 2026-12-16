//! The app's single state: one struct, one `view(state, cx)`, no per-widget state anywhere else
//! (Rune's rule — a component that keeps state holds it here, and handlers get `&mut State`).
//!
//! What lives where:
//!
//! * [`State::tab`] — which shell tab is showing. **Never** gated on sign-in; that is a product
//!   rule, not a convenience (see `docs/parity-checklist.md`, "Shell").
//! * [`State::sidebar`] — the leading pane's own state (`PaneState` owns width, collapse and the
//!   drag maths; the view hands it to `SplitView` by `&mut`).
//! * [`State::engine`] — the typed engine handle. It owns the only channel to the engine thread;
//!   `poll` below drains what that thread produced, so the tabs read cached values and nothing
//!   else.
//! * [`State::net`] — the meshly-web client: the browser sign-in handoff, the session, the devices
//!   and the cloud rows, all on its own thread. [`sync_net`] is where its news lands in this state
//!   (the cookie into the keychain, the cloud rows into `cloud`).
//! * [`State::store`] — the persisted document (theme, locale, worker URL, the service tables and
//!   the self-hosted control plane's server NodeID). The UI reads the theme and locale from here
//!   so there is exactly one source of truth.
//! * [`State::secrets`] — the in-memory copy of what the keychain holds, keyed by
//!   [`meshly_store::secret_reference`]. Secrets are **never** written into the document.
//! * [`State::io`] — the handle to the store's worker thread: every file write and every keychain
//!   call goes out as a job, and the answers come back through `poll`.
//! * [`State::forms`] — the text fields' [`TextEdit`]s and the toggles the Services and Preferences
//!   forms own.
//! * [`State::pair`] — what the pairing card last reported. The decode runs on the engine thread;
//!   [`poll`] turns the answer into a direct row and the card's sentence.
//!
//! Threading: everything in here is touched on the UI thread only. `Engine` and `StoreIo` hold
//! `Send` handles whose worker threads live in `rune::task::serve`; the values they hand back
//! arrive through [`poll`], on this thread, between frames.

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};

use rune::{ColorScheme, TextEdit, Tx, Waker};
use rune_kit::shell::PaneState;

use meshly_engine::logs::{LogRecord, LogSource};
use meshly_engine::{
    Command, ConfigEditError, ConfigEditErrorKind, ConfigEditResponse, ConfigEditResult,
    ConnectionStatus, ConsumeRow, ConsumerPhase, ControlPhase, DiscoveredPeer, Engine,
    EngineConfig, ExposeRow, GroupCredential, GroupStatus, ImportOutcome, ImportedInvite,
    JoinedGroup, LogLevel, Phase, ServerTarget, ServiceInviteRow, ServiceShareBundle,
    ServiceShareRequest, Services, ShareGroupCredential, SshForwardRow, SshRow, StaticRow,
};
use meshly_net::{
    ApiError, Client, Device, Endpoint, EndpointError, ReportedGroup, ServiceRow, Session,
    SignInPhase,
};
use meshly_store::{
    ConfigEditError as StoreConfigEditError, ConfigEditErrorKind as StoreConfigEditKind,
    ConnectionMode,
    ConnectionSettings, DirectConnection, ExposeService, GroupSecretKind, MemorySecrets,
    PreparedConfigEdit, SecretScope, SecretStore, SelfHostedSettings, ServiceKind, SshServer,
    StaticFolder, Store, StoreEvent, StoreIo, StoredGroup, Theme, generate_secret, is_valid_addr,
    is_valid_group_name, is_valid_service_name, normalize_node_id, secret_reference, service_key,
};
use meshly_telemetry::kinds::{ErrorCode, ErrorSrc, Timing, Via, usage};
use meshly_telemetry::{Event as TelemetryEvent, Options as TelemetryOptions, Telemetry};
use meshly_updater::{DEFAULT_RELEASES_URL, Updater};

use crate::i18n::{self, t, tf};
use crate::system::{SavedShare, System, TrayAction};

/// How many log records the in-memory ring keeps. A file sink rolls the full history separately;
/// the dialog's ring is the live tail a person scrolls and copies.
pub const LOG_CAPACITY: usize = 2000;

/// How long the exit path waits for the engine to finish teardown (releasing its endpoint and
/// local ports) before the process quits or a relaunch helper takes over. Exit only.
const EXIT_STOP_TIMEOUT: Duration = Duration::from_secs(5);

/// The log dialog's opening size (and resizable fallback), in points.
pub const LOGS_DIALOG_SIZE: [f32; 2] = [860.0, 560.0];

/// How long the `overview` scene waits for the engine to load the identity. `--snap` and `--tree`
/// capture frame 0, where the read would still be in flight; a scene is startup code, not a frame.
const ENGINE_SETTLE: Duration = Duration::from_secs(5);

/// How close to expiry an entitlement token is renewed.
///
/// A day, not the last minute: a laptop that sleeps through the night must find a valid token when
/// it wakes, and a token that lapses while the app is open drops relay and public publishing in the
/// middle of a session.
pub const ENTITLEMENT_RENEW_WINDOW_SECS: i64 = 24 * 60 * 60;

/// How long a failed or empty mint rests before it is tried again.
///
/// A deployment with no signing key answers 503 to every mint, and an offline network answers
/// nothing at all; without a backoff the frame loop would ask sixty times a second.
pub const ENTITLEMENT_RETRY_COOLDOWN: Duration = Duration::from_secs(60);

/// The shell's four tabs, in sidebar order.
///
/// Devices is the only tab whose *contents* will need a session in M4; it renders (and says so)
/// without one, exactly like the other three.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Tab {
    #[default]
    Overview,
    Services,
    Devices,
    Preferences,
}

impl Tab {
    /// Sidebar order.
    pub const ALL: [Tab; 4] = [Tab::Overview, Tab::Services, Tab::Devices, Tab::Preferences];

    /// The retained-identity key of this tab's nav row. Stable strings, not indices: `--tree` and
    /// the headless tests find rows by key, and so will future scripts.
    pub fn nav_key(self) -> &'static str {
        match self {
            Tab::Overview => "nav-overview",
            Tab::Services => "nav-services",
            Tab::Devices => "nav-devices",
            Tab::Preferences => "nav-preferences",
        }
    }

    /// The retained-identity key of the tab's page root, so a test can prove the page changed
    /// rather than guessing from a heading.
    pub fn page_key(self) -> &'static str {
        match self {
            Tab::Overview => "page-overview",
            Tab::Services => "page-services",
            Tab::Devices => "page-devices",
            Tab::Preferences => "page-preferences",
        }
    }

    /// The scene name that starts on this tab (`--scene services`).
    pub fn scene(self) -> &'static str {
        match self {
            Tab::Overview => "overview",
            Tab::Services => "services",
            Tab::Devices => "devices",
            Tab::Preferences => "preferences",
        }
    }
}

/// The text fields and toggles the forms own. Rune's `TextEdit` is the field's state; the view
/// hands it to `TextInput::new(&edit)` and the handler gives it back with `on_edit`.
#[derive(Default)]
pub struct Forms {
    pub direct_node: TextEdit,
    pub direct_service: TextEdit,
    pub direct_bind: TextEdit,
    pub direct_user: TextEdit,
    /// Index into `ServiceKind`: 0 tcp, 1 static, 2 ssh.
    pub direct_kind: usize,
    pub static_name: TextEdit,
    pub static_dir: TextEdit,
    pub static_listing: bool,
    pub expose_name: TextEdit,
    pub expose_addr: TextEdit,
    pub ssh_name: TextEdit,
    pub ssh_addr: TextEdit,
    pub ssh_user: TextEdit,
    pub ssh_keepalive: TextEdit,
    /// Official mode: the advanced overrides (staging, a mirror) for the two origins.
    pub connection_web: TextEdit,
    pub connection_server_url: TextEdit,
    /// Self-hosted mode: the discovery URL, the NodeID, and the dial hints.
    pub connection_url: TextEdit,
    pub connection_node: TextEdit,
    pub connection_addrs: TextEdit,
    pub connection_relay: TextEdit,
    /// The legacy group token, when the server still hands one out instead of a `[[join]]`
    /// password. Goes to the keychain, never the document.
    pub legacy_token: TextEdit,
    /// The pairing card's payload field. Cleared when a payload imports, kept when it does not: a
    /// failed decode must not cost the user the paste.
    pub pair_payload: TextEdit,
    /// The name the Devices page registers this Host under.
    pub register_name: TextEdit,
    /// A joined group's display name and its password/legacy token. The secret goes to the
    /// keychain, never the document.
    pub group_name: TextEdit,
    pub group_secret: TextEdit,
    /// Index into `GroupSecretKind`: 0 password, 1 legacy token.
    pub group_kind: usize,
}

/// Which published table a row belongs to: one name for the three kinds, shared by the shell (the
/// row's a11y key prefix, its public block) and the share panel (which secret, which rows).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PublishKind {
    /// `[[expose]]`: a local TCP service.
    Expose,
    /// `[[static]]`: a static folder served over HTTP.
    Static,
    /// `[[ssh]]`: a local sshd.
    Ssh,
}

impl PublishKind {
    /// The a11y key prefix a row's controls are selected by (`expose-0-share`).
    pub fn prefix(self) -> &'static str {
        match self {
            PublishKind::Expose => "expose",
            PublishKind::Static => "static",
            PublishKind::Ssh => "ssh",
        }
    }

    /// The keychain scope the row's `shared_secret` is filed under.
    pub fn scope(self) -> SecretScope {
        match self {
            PublishKind::Expose => SecretScope::Expose,
            PublishKind::Static => SecretScope::Static,
            PublishKind::Ssh => SecretScope::Ssh,
        }
    }
}

/// Why a service share cannot be produced right now. Each is a *next step the user can take*, not
/// a failure: the panel stays open and says which one is missing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShareUnavailable {
    /// No control-plane NodeID yet: nothing has resolved the server this install talks to.
    MissingServer,
    /// No group credential: no joined group with a loaded secret, and no legacy group token.
    MissingGroup,
    /// The codec refused the invite. Its own sentence, because that is what has to be fixed.
    Error(String),
}

/// A ready share: meshly-core's code and CLI line, plus the QR as pixels so the view draws the same
/// texture every frame instead of re-uploading one.
pub struct ShareReady {
    pub bundle: ServiceShareBundle,
    pub pixels: rune::Pixels,
}

/// One published service's share panel, open until it is closed or its row goes away.
///
/// It holds labels, never credentials: the password or token is looked up again from the keychain
/// map each time the code is rebuilt, and it lives in the bundle for exactly as long as it takes to
/// encode.
pub struct SharePanel {
    /// Which published table the row is in.
    pub kind: PublishKind,
    /// The row's published name.
    pub service: String,
    /// The group credentials the invite could carry, by the words the selector shows.
    pub groups: Vec<String>,
    /// Which of them is selected.
    pub selected: usize,
    /// The code, when everything needed is there.
    pub ready: Option<ShareReady>,
    /// Why there is no code, when there is none.
    pub unavailable: Option<ShareUnavailable>,
    /// What the last save did, in the shell's own words.
    pub save_notice: Option<String>,
    /// A hash of everything the bundle was built from. Re-encoding a QR every frame would be
    /// wasted work and a new texture per frame; the panel rebuilds only when this changes.
    stamp: u64,
    /// The stamp of the encode task currently running off the frame thread, if any.
    pub pending: Option<u64>,
}

/// One group credential the invite could carry, with the word the selector shows for it.
struct ShareCandidate {
    label: String,
    credential: ShareGroupCredential,
}

/// What [`State::resolve_share`] decided, before it becomes panel state.
struct ShareResolution {
    labels: Vec<String>,
    selected: usize,
    /// The request to encode off the frame thread, when everything needed is present.
    request: Option<ServiceShareRequest>,
    /// The reason there is no request, when a required half is missing.
    unavailable: Option<ShareUnavailable>,
}

/// The first-run checklist's three steps, derived — never stored.
///
/// Each step is something the app already knows: the engine's phase, whether the control plane it
/// uses is actually reached (an account session in official mode, a registered group in
/// self-hosted), and whether any service row exists at all.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OnboardingStatus {
    pub engine_running: bool,
    pub control_connected: bool,
    pub has_service: bool,
}

impl OnboardingStatus {
    /// How many steps there are — the denominator the card's progress line uses.
    pub const STEPS: usize = 3;

    pub fn is_complete(&self) -> bool {
        self.engine_running && self.control_connected && self.has_service
    }

    pub fn completed_count(&self) -> usize {
        [
            self.engine_running,
            self.control_connected,
            self.has_service,
        ]
        .into_iter()
        .filter(|done| *done)
        .count()
    }
}

/// What the last connection change did, so the Connection card's own line can say so.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum WorkerUrlState {
    /// Untouched since the page opened.
    #[default]
    Quiet,
    /// Stored and in effect.
    Saved,
    /// Back to the build's default.
    Reset,
    /// Refused; the network side is unchanged.
    Invalid(EndpointError),
}


/// Where a pairing image came from. The clipboard hands bytes; a picker or a drop hands a path, and
/// the engine reads those bytes itself so no frame does file I/O.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PairImage {
    Bytes(Vec<u8>),
    Path(PathBuf),
}

/// What the pairing card says under its controls. `Quiet` is the fresh state: an idle card shows its
/// own hint and nothing else.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum PairState {
    #[default]
    Quiet,
    /// The engine thread is decoding.
    Reading,
    /// The code was applied. `edit` is what changed on the way.
    Added(ImportEdit),
    /// Import was pressed with neither a payload nor an image.
    Empty,
    /// It did not decode: the message is the engine's codec's own, shown as-is.
    Failed(String),
}

/// Which of the three invite shapes an import applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportKind {
    Server,
    Group,
    Service,
}

impl ImportKind {
    /// The word the card's sentence uses.
    pub fn as_str(self) -> &'static str {
        match self {
            ImportKind::Server => "server",
            ImportKind::Group => "group",
            ImportKind::Service => "service",
        }
    }
}

/// What one import changed, so the card can say each part in its own sentence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportEdit {
    pub kind: ImportKind,
    /// The group or service name, or the server's label / address: what the sentence names.
    pub name: String,
    /// A row for this `(server, service)` already existed: its secret was replaced and the address
    /// this user already chose was kept.
    pub refreshed: bool,
    /// This install had no self-hosted server yet, so the code's was adopted: the code alone was
    /// enough to make the row usable.
    pub adopted: bool,
    /// The code names a **different** self-hosted server than the configured one. Nothing was
    /// applied: the card offers an explicit switch.
    pub conflict: bool,
    /// The service is a dsh host. The row is a plain tunnel, and no session window is offered for
    /// it — this client has none, by decision.
    pub dsh: bool,
}

impl ImportEdit {
    /// Whether the import wrote anything.
    pub fn applied(&self) -> bool {
        !self.conflict
    }
}

/// The control plane a TOFU check refused: what is pinned, and what the server offers now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TofuWarning {
    pub url: String,
    /// The fingerprint on disk (canonical 64 lowercase hex).
    pub cached: String,
    /// The fingerprint the server serves now.
    pub candidate: String,
}

/// Where a merged consume row came from. M2 has direct rows only; M4 adds the cloud source, and
/// the merge already handles both (see [`merge_rows`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowSource {
    Direct,
    Cloud,
}

/// One row of the unified "what this device consumes" list, after the merge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    /// `serviceKey(id, service)` — the one identity a row has, whatever its source.
    pub key: String,
    pub id: String,
    pub service: String,
    pub kind: ServiceKind,
    pub target_node_id: String,
    pub local_bind: String,
    pub user: Option<String>,
    pub keepalive_secs: Option<u64>,
    pub source: RowSource,
}

/// A cloud row, as M4's `/api/me/services` will hand it over. Declared now so the merge is
/// written once and M4 only fills the list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloudRow {
    pub device_id: String,
    pub service: String,
    pub kind: ServiceKind,
    pub target_node_id: String,
    pub local_bind: String,
}

/// Merges the two row sources into one list, de-duplicated by `serviceKey(id, service)`.
///
/// Cloud rows come first (the Tauri client's order), and a direct row that names the same
/// `(id, service)` pair as a cloud row is dropped rather than shown twice.
pub fn merge_rows(cloud: &[CloudRow], direct: &[DirectConnection]) -> Vec<Candidate> {
    let mut out: Vec<Candidate> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for row in cloud {
        let key = service_key(&row.device_id, &row.service);
        if seen.contains(&key) {
            continue;
        }
        seen.push(key.clone());
        out.push(Candidate {
            key,
            id: row.device_id.clone(),
            service: row.service.clone(),
            kind: row.kind,
            target_node_id: row.target_node_id.clone(),
            local_bind: row.local_bind.clone(),
            user: None,
            keepalive_secs: None,
            source: RowSource::Cloud,
        });
    }
    for row in direct {
        let key = row.key();
        if seen.contains(&key) {
            continue;
        }
        seen.push(key.clone());
        out.push(Candidate {
            key,
            id: row.id.clone(),
            service: row.service.clone(),
            kind: row.kind,
            target_node_id: row.target_node_id.clone(),
            local_bind: row.local_bind.clone(),
            user: row.user.clone(),
            keepalive_secs: row.keepalive_secs,
            source: RowSource::Direct,
        });
    }
    out
}

/// One `/api/me/services` row as a consume row: the cloud carries the identity, this device picks
/// the local address (the same friendly defaults a typed row gets) and the keychain holds the
/// secret.
pub fn cloud_row(row: &ServiceRow) -> CloudRow {
    let kind = match row.kind.as_str() {
        "static" => ServiceKind::Static,
        "ssh" => ServiceKind::Ssh,
        // The engine's data plane is a byte bridge for every kind, so a kind this build does not
        // know is still consumable as plain tcp.
        _ => ServiceKind::Tcp,
    };
    CloudRow {
        device_id: row.device_id.clone(),
        service: row.service.clone(),
        kind,
        target_node_id: row.target_node_id.clone(),
        local_bind: default_local_bind(&row.service, kind),
    }
}

/// Everything the app knows. Cheap to construct (`State::new`), never sent anywhere.
/// One draft op in the remote-edit initiator editor. Only contract-allowlisted editable fields
/// are ever placed in `payload`.
#[derive(Clone, PartialEq)]
pub struct ConfigEditDraftOp {
    pub table: String,
    pub kind: String,
    pub name: String,
    payload: serde_json::Value,
}

impl std::fmt::Debug for ConfigEditDraftOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigEditDraftOp")
            .field("table", &self.table)
            .field("kind", &self.kind)
            .field("name", &self.name)
            .finish()
    }
}

/// Initiator-side editor for one editable discovered peer's three exposure tables.
pub struct ConfigEditEditor {
    pub group: String,
    pub target_node_id: String,
    pub label: String,
    pub base_revision: u64,
    /// 0 = expose, 1 = static, 2 = ssh.
    pub table: usize,
    pub name: TextEdit,
    pub local_addr: TextEdit,
    pub root_dir: TextEdit,
    pub enabled: bool,
    pub allow_directory_listing: bool,
    pub user: TextEdit,
    pub keepalive: TextEdit,
    pub ops: Vec<ConfigEditDraftOp>,
    pub pending_request_id: Option<String>,
    pub notice: Option<String>,
}

impl ConfigEditEditor {
    fn new(group: String, target_node_id: String, label: String, base_revision: u64) -> Self {
        Self {
            group,
            target_node_id,
            label,
            base_revision,
            table: 0,
            name: TextEdit::new(String::new()),
            local_addr: TextEdit::new(String::new()),
            root_dir: TextEdit::new(String::new()),
            enabled: true,
            allow_directory_listing: false,
            user: TextEdit::new(String::new()),
            keepalive: TextEdit::new(String::new()),
            ops: Vec::new(),
            pending_request_id: None,
            notice: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RemoteEditStage {
    Preparing,
    Validating,
    Committing,
    Activating,
    RollingBack,
}

struct PendingRemoteEdit {
    token: u64,
    request_id: String,
    stage: RemoteEditStage,
    base_store: Store,
    base_revision: u64,
    new_revision: Option<u64>,
    new_secrets: Vec<(String, String)>,
    deleted_secrets: Vec<String>,
    committed_store: Option<Store>,
}

impl PendingRemoteEdit {
    fn respond_failure(&self, engine: &mut Engine, error: ConfigEditError) {
        engine.respond_config_edit(
            &self.request_id,
            ConfigEditResponse::failed(error),
        );
    }
}

pub struct State {
    pub tab: Tab,
    /// Index into `i18n::I18N.locales()`; `state.locale` is the *resolved* choice, not the stored
    /// string, so a view can switch on it without parsing.
    pub locale: usize,
    pub sidebar: PaneState,
    pub engine: Engine,
    pub net: Client,
    pub store: Store,
    /// The store's worker thread: file writes and keychain calls, never the frame thread.
    pub io: StoreIo,
    /// In-memory secrets, keyed by [`meshly_store::secret_reference`]. Never serialized.
    pub secrets: BTreeMap<String, String>,
    /// The static rows whose public uuid is drawn in the clear, by service name. A display choice,
    /// not a document key: a fresh launch starts masked, which is the safe default for an address
    /// a stranger can reach.
    pub public_revealed: BTreeSet<String>,
    /// One published service's share panel, while it is open. At most one: a code names one service.
    pub share: Option<SharePanel>,
    /// The config the engine is running no longer matches the store: Apply & Start says so.
    pub dirty: bool,
    /// The last thing a form refused to do, in the engine's or this crate's own words.
    pub notice: Option<String>,
    /// What the pairing card last said: the row it added, or why it could not.
    pub pair: PairState,
    /// The TOFU warning the engine reported, until the user trusts the new fingerprint or
    /// dismisses it. Drawn on Overview and Preferences, and the only way past a fail-closed
    /// mismatch.
    pub tofu: Option<TofuWarning>,
    /// An import that names a different self-hosted server than the configured one: nothing was
    /// applied, and the card offers the explicit switch that would.
    pub pending_import: Option<ImportedInvite>,
    pub forms: Forms,
    /// Cloud rows from `/api/me/services`, rebuilt whenever the net thread's list changes. The
    /// merge in [`State::candidates`] treats them exactly like typed rows.
    pub cloud: Vec<CloudRow>,
    /// What the Devices page says about the last registration (the new id, or the server's
    /// refusal). Cleared by the next attempt.
    pub register_notice: Option<String>,
    /// The device id whose name is being edited in the row itself, if any. One row at a time: two
    /// open editors would make "Save" ambiguous.
    pub device_rename: Option<String>,
    /// What the rename field holds. A single field rather than one per row, for the same reason.
    pub device_rename_input: TextEdit,
    /// The device id a Remove press is waiting on. One at a time, and never together with a rename.
    pub device_delete_confirm: Option<String>,
    /// What the Devices section's own line says about the last rename or delete.
    pub device_notice: Option<String>,
    /// Whether a rename or delete is on the wire, so its answer (either event, or the failure) is
    /// what the section's line will be about.
    pub device_pending: bool,
    /// Target-side: the one remote edit currently being validated/committed/applied, if any.
    pending_remote_edit: Option<PendingRemoteEdit>,
    /// Initiator-side editor for a chosen editable same-account peer.
    pub config_edit: Option<ConfigEditEditor>,
    /// Monotonic token/request-id counters for config edits.
    config_edit_token: u64,
    config_edit_seq: u64,
    /// Whether the keychain's stored session cookie has been handed to the net client. It is
    /// handed over once per launch: a later read (after the cloud rows appear) must not restart a
    /// session that is already running.
    pub session_restored: bool,
    /// What the Worker URL field last did.
    pub worker: WorkerUrlState,
    /// The `(email, node_id)` the entitlement sync is about: the token held, or the attempt on the
    /// wire. A different account or a different device is a different question, and resets the
    /// retry cooldown with it.
    pub entitlement_key: Option<(String, String)>,
    /// A mint is on the wire. Set when the command goes out, cleared when the net thread answers —
    /// with a token, with an empty answer (503) or with an expired session.
    pub entitlement_in_flight: bool,
    /// [`Client::mint_settled`] as it stood when that attempt was sent. The difference is what says
    /// "the answer to *this* mint arrived", so an unrelated settle cannot end the wait — and it is
    /// recorded when the mint is queued rather than read in `sync_net`, which is what lets a test
    /// inject the net events and observe the same transition a real poll makes.
    pub entitlement_settled_seen: u64,
    /// When a failed or empty mint may be retried. An `Instant`, because the cooldown is a wait
    /// this process measured, not a wall-clock deadline.
    pub entitlement_retry_at: Option<Instant>,
    /// Whether this launch's engine start has been decided: auto-started once, or taken over by
    /// the user. A manual start, stop or Apply sets it, so auto-start never overrides a person.
    pub auto_start_done: bool,
    /// The captured log records, oldest first, capped at [`LOG_CAPACITY`]. Filled only while the
    /// log dialog is open (or by a `--scene logs` fixture); closed means zero log work per frame.
    pub logs: VecDeque<LogRecord>,
    /// Bumped on every append and on clear, so the virtual list rekeys only when the list really
    /// changed (an append-only growth reads only the new tail).
    pub logs_version: u64,
    /// Bumped when the dialog is cleared or closed, so an in-flight snapshot from before that
    /// boundary is ignored instead of repopulating a cleared dialog.
    pub logs_generation: u64,
    /// The generation the active viewer was opened in.
    pub logs_viewer_generation: u64,
    /// Whether the log dialog is open. Closed by default so no page draws log lines.
    pub logs_open: bool,
    /// Whether the open viewer is still waiting for its disk backfill snapshot.
    pub logs_loading: bool,
    /// Why the rolling log file history could not be read, shown as a warning banner.
    pub logs_file_error: Option<String>,
    /// Individual day files skipped while reading history (a partial notice, not an error).
    pub logs_skipped_files: Vec<String>,
    /// Why `tracing` capture is unavailable, read once when the dialog opens.
    pub logs_capture_error: Option<String>,
    /// The active lazy log viewer while the dialog is open.
    pub logs_viewer: Option<meshly_engine::logs::Viewer>,
    /// The frame wake-up stored during `setup`, handed to the log viewer when the dialog opens.
    pub waker: Option<Waker>,
    /// The dialog's dragged offset from centred, owned by the state so it survives a frame.
    pub logs_offset: [f32; 2],
    /// The dialog's resized size, owned by the state so it survives a frame.
    pub logs_size: [f32; 2],
    /// Everything outside the window: the launch-at-login registration, the tray, notifications.
    pub system: System,
    /// GitHub Releases self-updater: checks, downloads, verifies, and swaps the bundle/binary.
    pub updater: Updater,
    /// Whether this *build and process* may send diagnostics at all.
    ///
    /// Fixed at construction: a `MESHLY_DIAGNOSTICS=0` opt-out, a headless run or a test never
    /// sends, and no control in the UI can override that. The two gates the user and the
    /// connection can move — the Preferences toggle and the connection mode — are applied on top
    /// in [`State::effective_diagnostics`]. `pub(crate)` so a test can model a build that may send.
    pub(crate) diagnostics_allowed: bool,
    /// Whether this build and process may report local manual groups to meshly-web. Fixed at
    /// construction: a headless run, capture or test never sends, and a test can set it to model a
    /// real build without opening a socket. `pub(crate)` for that seam.
    pub(crate) group_reports_allowed: bool,
    /// Diagnostics telemetry: a closed set of counters, durations and scrubbed crash reports on
    /// its own thread. Silent by construction — its failures reach the log, never a dialog.
    pub telemetry: Telemetry,
    /// Start instants for the durations telemetry reports, plus the consumer successes already
    /// counted. In memory only; nothing here is persisted or sent.
    pub telemetry_timing: TelemetryTiming,
}

/// The small amount of state [`State::sync_telemetry`] needs to turn frame-to-frame transitions
/// into `timing` events. Every field is an `Instant` or an engine timestamp the engine itself
/// reported; none of them ever leaves the process.
#[derive(Default)]
pub struct TelemetryTiming {
    /// When the app asked the engine to start.
    engine_start: Option<Instant>,
    /// When the control plane was first seen registering.
    control_register: Option<Instant>,
    /// When the browser handoff was started.
    signin: Option<Instant>,
    /// The `last_success_at_ms` already counted per consumer, so one dial is one timing.
    dial_seen: BTreeMap<String, i64>,
    /// Consumers already counted as failed, so a persistent failure is one error, not one a frame.
    failed_consumers: BTreeSet<String>,
    /// The last `meshly-net` error already reported, and the updater's.
    last_net_error: Option<String>,
    last_updater_error: Option<String>,
    /// `store.load`, measured in `State::new` (the only place it happens). Emitted on the first
    /// `poll`, after `setup` has queued the `session` event, so the session stays first.
    store_load: Option<(u64, bool)>,
}

impl State {
    /// The starting state: persisted preferences, this machine's language, nothing connected.
    ///
    /// Runs before the first frame (`AppSpec::init`), so blocking here is fine — it is a small
    /// JSON read and the i18n catalog is already in the binary. The keychain is **not** touched
    /// here: `setup` asks the worker thread for the secrets, so no prompt can appear before the
    /// window is up.
    pub fn new() -> State {
        let path = Store::default_path().unwrap_or_else(|| PathBuf::from("settings.json"));
        // `store.load` is timed here rather than in the store worker: the document is read once,
        // before any worker exists, so this is the only place the duration is observable.
        let load_started = Instant::now();
        let loaded = Store::load_from(&path);
        let load_ok = loaded.is_ok();
        let load_ms = elapsed_ms(load_started);
        let (mut store, legacy) = loaded.unwrap_or_default();
        if tooling_run() {
            // `--snap` / `--tree` / `--script` pass `--theme`, which only sets the *system*
            // appearance. A stored preference would silently override the capture, so a tooling
            // run follows the system, and writes nothing.
            store.theme = Theme::System;
        }
        let mut state = State::with_store(
            store,
            path,
            Arc::new(meshly_store::KeychainSecrets::system()),
        );
        state.telemetry_timing.store_load = Some((load_ms, load_ok));
        for secret in legacy {
            // A Tauri-era document's plaintext secret is moved into the keychain and dropped
            // from the document by the next save.
            state
                .secrets
                .insert(secret.reference.clone(), secret.secret.clone());
            state.io.write_secret(&secret.reference, &secret.secret);
        }
        state
    }

    /// The same state with an explicit document, path and secret store — the seam every test and
    /// the headless tooling use so a run never touches the developer's own settings or keychain.
    pub fn with_store(mut store: Store, path: PathBuf, secrets: Arc<dyn SecretStore>) -> State {
        // The install id is diagnostics telemetry's only persistent identifier: a random UUID v4
        // the store owns, generated here if the document predates the key.
        let install_id = store.ensure_install_id().to_owned();
        // Diagnostics are off in a headless run (`--snap`, `--tree`, `cargo test`) and when the
        // user opted out with the environment variable. The Preferences row and the connection
        // mode are the two movable gates, applied per launch and on every change.
        let diagnostics_allowed =
            !meshly_telemetry::opted_out() && !rune::is_headless() && !cfg!(test);
        let uses_cloud = store.connection.uses_cloud();
        let diagnostics = diagnostics_allowed && uses_cloud && store.diagnostics_enabled();
        // The web origin is the user's override (official mode only), else the build's default:
        // both live in `meshly-net`, so no view and no fixture spells a domain. Diagnostics post to
        // the same origin as the rest of the app — a self-hoster's telemetry must not go to the
        // official deployment.
        let endpoint = match store.connection.web_url_override.as_deref() {
            Some(url) if !url.trim().is_empty() => Endpoint::new(url.trim()),
            _ => Endpoint::default(),
        };
        let mut telemetry = Telemetry::new(
            meshly_telemetry::AppInfo::current(crate::VERSION),
            TelemetryOptions { enabled: diagnostics, ..TelemetryOptions::default() },
        )
        .with_base_url(endpoint.normalized().to_owned());
        telemetry.install(Some(install_id));
        let locale = i18n::initial_locale(store.locale.as_deref());
        i18n::set_locale(locale);
        i18n::install_labels();
        let mut forms = Forms::default();
        forms.connection_web.text = store
            .connection
            .web_url_override
            .clone()
            .unwrap_or_default();
        forms.connection_server_url.text = store
            .connection
            .server_url_override
            .clone()
            .unwrap_or_default();
        forms.connection_url.text = store.connection.self_hosted.url.clone().unwrap_or_default();
        forms.connection_node.text = store
            .connection
            .self_hosted
            .node_id
            .clone()
            .unwrap_or_default();
        forms.connection_addrs.text = store.connection.self_hosted.addrs.join(", ");
        forms.connection_relay.text = store
            .connection
            .self_hosted
            .relay_url
            .clone()
            .unwrap_or_default();
        // Self-hosted mode talks to no official deployment at all: every outbound cloud worker
        // is switched off here, before any command, so a launch restores no cookie, sends no
        // probe, and opens no update check against GitHub Releases.
        let mut net = Client::new(endpoint);
        let mut updater = Updater::new(crate::VERSION);
        if !uses_cloud {
            net.set_enabled(false);
            updater.set_enabled(false);
        }
        let mut state = State {
            tab: Tab::Overview,
            locale,
            // Wide enough for "Preferences" plus its icon, and never narrower than the word.
            sidebar: PaneState::new(232.0).range(196.0, 360.0),
            engine: Engine::new(),
            net,
            io: StoreIo::new(path, secrets),
            store,
            secrets: BTreeMap::new(),
            public_revealed: BTreeSet::new(),
            share: None,
            dirty: false,
            notice: None,
            pair: PairState::Quiet,
            tofu: None,
            pending_import: None,
            forms,
            cloud: Vec::new(),
            register_notice: None,
            device_rename: None,
            device_rename_input: TextEdit::new(String::new()),
            device_delete_confirm: None,
            device_notice: None,
            device_pending: false,
            pending_remote_edit: None,
            config_edit: None,
            config_edit_token: 1,
            config_edit_seq: 1,
            session_restored: false,
            entitlement_key: None,
            entitlement_in_flight: false,
            entitlement_settled_seen: 0,
            entitlement_retry_at: None,
            auto_start_done: false,
            worker: WorkerUrlState::Quiet,
            logs: VecDeque::new(),
            logs_version: 0,
            logs_generation: 0,
            logs_viewer_generation: 0,
            logs_open: false,
            logs_loading: false,
            logs_file_error: None,
            logs_skipped_files: Vec::new(),
            logs_capture_error: None,
            logs_viewer: None,
            waker: None,
            logs_offset: [0.0, 0.0],
            logs_size: LOGS_DIALOG_SIZE,
            system: System::new(),
            updater,
            telemetry,
            diagnostics_allowed,
            group_reports_allowed: unattended_network_allowed(),
            telemetry_timing: TelemetryTiming::default(),
        };
        state.engine.install_config_edit_handler();
        state.engine.set_config_edit_state(
            state.store.allow_same_account_edits(),
            state.store.config_edit_revision(),
        );
        state
    }

    /// A state whose document and secrets live in memory: no keychain, no prompt, and the file it
    /// would write goes to the temp directory rather than next to the binary.
    pub fn in_memory() -> State {
        State::with_store(
            Store::default(),
            std::env::temp_dir().join(format!(
                "meshly-desktop-in-memory-{}.json",
                std::process::id()
            )),
            Arc::new(MemorySecrets::new()),
        )
    }

    /// The theme preference as Rune's own enum. `ColorScheme::System` is a real state, not a copy
    /// of whatever the OS reports right now: it re-resolves whenever the OS appearance changes.
    pub fn scheme(&self) -> ColorScheme {
        match self.store.theme {
            Theme::Light => ColorScheme::Light,
            Theme::Dark => ColorScheme::Dark,
            Theme::System => ColorScheme::System,
        }
    }

    /// Whether this frame paints dark, given what the OS currently reports.
    pub fn is_dark(&self, system_dark: bool) -> bool {
        meshly_theme::resolve(self.scheme(), system_dark)
    }

    /// Picks a theme from the Preferences control.
    pub fn set_theme(&mut self, theme: Theme) {
        self.store.theme = theme;
        self.telemetry.usage(usage::PREFS_THEME);
        self.persist();
    }

    /// Picks a language from the Preferences control. Returns whether anything changed, so the
    /// caller can tell Rune about it in the same turn.
    pub fn set_locale(&mut self, index: usize) -> bool {
        if !i18n::set_locale(index) {
            return false;
        }
        self.locale = index;
        self.store.locale = Some(i18n::I18N.info().id().to_owned());
        self.telemetry.usage(usage::PREFS_LOCALE);
        self.persist();
        true
    }

    /// Whether launch checks GitHub Releases silently in the background.
    pub fn auto_check_updates(&self) -> bool {
        self.store.auto_check_updates()
    }

    /// Toggles automatic launch update checks.
    pub fn set_auto_check_updates(&mut self, on: bool) {
        self.store.check_updates = if on { None } else { Some(false) };
        self.persist();
    }

    /// Whether diagnostics are on right now.
    ///
    /// The effective answer, not the stored preference: a self-hosted install sends nothing to the
    /// official deployment — telemetry is traffic like any other — so it reads as off there even
    /// with the Preferences row turned on.
    pub fn diagnostics_enabled(&self) -> bool {
        self.telemetry.is_enabled()
    }

    /// Whether diagnostics *may* be sent: the process-wide opt-outs, the user's choice, and the
    /// connection mode.
    ///
    /// One predicate for every place that can move a gate, so a launch, a Preferences toggle and a
    /// connection switch cannot disagree about what "on" means.
    pub fn effective_diagnostics(&self) -> bool {
        self.diagnostics_allowed
            && self.store.connection.uses_cloud()
            && self.store.diagnostics_enabled()
    }

    /// Pushes [`State::effective_diagnostics`] into the telemetry worker.
    ///
    /// Switching to a new server turns it off *now* (the worker clears its queue, so nothing
    /// collected earlier is sent later); switching back re-enables it if the user still wants it,
    /// and replays the `session` event the server needs to count this device.
    pub fn apply_diagnostics(&mut self) {
        let on = self.effective_diagnostics();
        if self.telemetry.is_enabled() == on {
            return;
        }
        tracing::info!(
            "diagnostics telemetry {}",
            if on { "enabled" } else { "disabled" }
        );
        self.telemetry.set_enabled(on);
        if on {
            self.telemetry.session();
        }
    }

    /// Applies `connection.uses_cloud()` to every outbound cloud worker in one place.
    ///
    /// The launch path, a Preferences mode switch and an adopted self-hosted invite all come
    /// through here so `net`, telemetry and the updater cannot disagree about whether official
    /// traffic is allowed.
    pub fn sync_cloud_gates(&mut self) {
        let cloud = self.store.connection.uses_cloud();
        self.net.set_enabled(cloud);
        self.updater.set_enabled(cloud);
        self.apply_diagnostics();
    }

    /// The Preferences row "Send crash and error reports". Stored as `Some(false)` only, so a
    /// document that never touched the row and a document that turned it back on are the same.
    ///
    /// The row records the preference; whether anything is actually sent is
    /// [`State::effective_diagnostics`]'s answer, which is why turning it on while self-hosted
    /// stores the choice without sending a byte.
    pub fn set_diagnostics_enabled(&mut self, on: bool) {
        self.store.diagnostics = if on { None } else { Some(false) };
        self.apply_diagnostics();
        self.persist();
    }

    /// Starts an interactive update check against GitHub Releases.
    pub fn check_updates(&mut self) {
        if !self.store.connection.uses_cloud() {
            return;
        }
        tracing::info!("checking for updates");
        self.telemetry.usage(usage::UPDATE_CHECK);
        self.updater.check();
    }

    /// Downloads, verifies, and installs the available update.
    pub fn install_update(&mut self) {
        if !self.store.connection.uses_cloud() {
            return;
        }
        tracing::info!("installing the available update");
        self.telemetry.usage(usage::UPDATE_INSTALL);
        self.updater.install();
    }

    /// Opens the release notes / download page in the system browser.
    pub fn open_update_release(&self) {
        if !self.store.connection.uses_cloud() {
            return;
        }
        let url = self
            .updater
            .available()
            .map(|info| info.release_url.as_str())
            .unwrap_or(DEFAULT_RELEASES_URL);
        if let Err(error) = meshly_net::open_browser(url) {
            tracing::warn!("could not open the release page: {error}");
        }
    }

    // --- Remote exposure-config editing (G4) --------------------------------------------------

    /// Whether same-account devices may edit this target's three exposure tables (default off).
    pub fn allow_same_account_config_edits(&self) -> bool {
        self.store.allow_same_account_edits()
    }

    /// Turns the target opt-in switch on/off, persists it and immediately publishes the new
    /// `ConfigEditState` (editable=false stops advertisement without waiting for a reconnect).
    pub fn set_allow_same_account_config_edits(&mut self, on: bool) {
        if self.store.allow_same_account_edits() == on {
            return;
        }
        self.store.set_allow_same_account_edits(on);
        self.engine.set_config_edit_state(on, self.store.config_edit_revision());
        self.persist();
    }

    /// Advances the exposure revision for an accepted local table change and pushes the new state.
    fn advance_exposure_revision(&mut self) -> bool {
        match self.store.advance_config_revision() {
            Ok(_) => {
                self.engine.set_config_edit_state(
                    self.store.allow_same_account_edits(),
                    self.store.config_edit_revision(),
                );
                true
            }
            Err(error) => {
                self.set_notice(error.message);
                false
            }
        }
    }

    /// Whether a discovered peer may show the remote exposure-config edit affordance: the target
    /// advertised editable AND this core session is authenticated (the server only marks
    /// same-account account-group peers editable; manual and anonymous sessions are never
    /// authenticated and never show the affordance).
    pub fn config_edit_peer_editable(&self, _group: &GroupStatus, peer: &DiscoveredPeer) -> bool {
        peer.config_editable && self.engine.status().auth.signed_in
    }

    /// Opens the initiator editor for one editable discovered peer using its advertised revision.
    pub fn config_edit_open(
        &mut self,
        group: &str,
        target_node_id: &str,
        label: &str,
        base_revision: u64,
    ) {
        self.config_edit = Some(ConfigEditEditor::new(
            group.to_owned(),
            target_node_id.to_owned(),
            label.to_owned(),
            base_revision,
        ));
    }

    /// Closes the initiator editor (pending outbound edits are left to answer and ignored).
    pub fn config_edit_close(&mut self) {
        self.config_edit = None;
    }

    /// Adds an `expose` upsert op to the editor draft, carrying only allowed fields.
    pub fn config_edit_add_expose(&mut self, name: &str, local_addr: &str, enabled: bool) -> bool {
        let Some(editor) = self.config_edit.as_mut() else {
            return false;
        };
        editor.ops.push(ConfigEditDraftOp {
            table: "expose".to_owned(),
            kind: "upsert".to_owned(),
            name: name.to_owned(),
            payload: serde_json::json!({
                "op": "upsert",
                "table": "expose",
                "row": {
                    "name": name,
                    "local_addr": local_addr,
                    "enabled": enabled,
                }
            }),
        });
        true
    }

    /// Adds a `static` upsert op to the editor draft, carrying only allowed fields.
    pub fn config_edit_add_static(
        &mut self,
        name: &str,
        root_dir: &str,
        allow_directory_listing: bool,
    ) -> bool {
        let Some(editor) = self.config_edit.as_mut() else {
            return false;
        };
        editor.ops.push(ConfigEditDraftOp {
            table: "static".to_owned(),
            kind: "upsert".to_owned(),
            name: name.to_owned(),
            payload: serde_json::json!({
                "op": "upsert",
                "table": "static",
                "row": {
                    "name": name,
                    "root_dir": root_dir,
                    "allow_directory_listing": allow_directory_listing,
                }
            }),
        });
        true
    }

    /// Adds an `ssh` upsert op to the editor draft, carrying only allowed fields.
    #[allow(clippy::too_many_arguments)]
    pub fn config_edit_add_ssh(
        &mut self,
        name: &str,
        local_addr: &str,
        enabled: bool,
        user: Option<&str>,
        keepalive_secs: Option<u64>,
    ) -> bool {
        let Some(editor) = self.config_edit.as_mut() else {
            return false;
        };
        let mut row = serde_json::Map::new();
        row.insert("name".into(), serde_json::Value::String(name.to_owned()));
        row.insert(
            "local_addr".into(),
            serde_json::Value::String(local_addr.to_owned()),
        );
        row.insert("enabled".into(), serde_json::Value::Bool(enabled));
        if let Some(user) = user {
            row.insert("user".into(), serde_json::Value::String(user.to_owned()));
        }
        if let Some(secs) = keepalive_secs {
            row.insert("keepalive_secs".into(), serde_json::Value::from(secs));
        }
        editor.ops.push(ConfigEditDraftOp {
            table: "ssh".to_owned(),
            kind: "upsert".to_owned(),
            name: name.to_owned(),
            payload: serde_json::json!({
                "op": "upsert",
                "table": "ssh",
                "row": serde_json::Value::Object(row),
            }),
        });
        true
    }

    /// Adds a `delete` op to the editor draft.
    pub fn config_edit_delete(&mut self, table: &str, name: &str) -> bool {
        if !matches!(table, "expose" | "static" | "ssh") {
            return false;
        }
        let Some(editor) = self.config_edit.as_mut() else {
            return false;
        };
        editor.ops.push(ConfigEditDraftOp {
            table: table.to_owned(),
            kind: "delete".to_owned(),
            name: name.to_owned(),
            payload: serde_json::json!({
                "op": "delete",
                "table": table,
                "name": name,
            }),
        });
        true
    }

    /// Removes one draft op by index.
    pub fn config_edit_remove_op(&mut self, index: usize) -> bool {
        let Some(editor) = self.config_edit.as_mut() else {
            return false;
        };
        if index >= editor.ops.len() {
            return false;
        }
        editor.ops.remove(index);
        true
    }

    /// Adds the row named by the editor form's current fields as a draft op.
    pub fn config_edit_add_from_form(&mut self) -> bool {
        let Some(editor) = self.config_edit.as_ref() else {
            return false;
        };
        let name = trimmed(&editor.name);
        let table = editor.table;
        let local_addr = trimmed(&editor.local_addr);
        let root_dir = trimmed(&editor.root_dir);
        let user = trimmed(&editor.user);
        let keepalive = trimmed(&editor.keepalive).parse::<u64>().ok();
        let enabled = editor.enabled;
        let listing = editor.allow_directory_listing;
        let ok = match table {
            0 => self.config_edit_add_expose(&name, &local_addr, enabled),
            1 => self.config_edit_add_static(&name, &root_dir, listing),
            _ => self.config_edit_add_ssh(
                &name,
                &local_addr,
                enabled,
                (!user.is_empty()).then_some(user.as_str()),
                keepalive,
            ),
        };
        if ok
            && let Some(editor) = self.config_edit.as_mut()
        {
            editor.name.text.clear();
            editor.local_addr.text.clear();
            editor.root_dir.text.clear();
            editor.user.text.clear();
            editor.keepalive.text.clear();
        }
        ok
    }

    /// Removes the draft row with the form's current name from the selected table.
    pub fn config_edit_delete_from_form(&mut self) -> bool {
        let Some(editor) = self.config_edit.as_ref() else {
            return false;
        };
        let name = trimmed(&editor.name);
        let table = match editor.table {
            0 => "expose",
            1 => "static",
            _ => "ssh",
        };
        let ok = self.config_edit_delete(table, &name);
        if ok && let Some(editor) = self.config_edit.as_mut() {
            editor.name.text.clear();
        }
        ok
    }

    /// The compact JSON payload the editor's draft ops would send right now. Only
    /// contract-allowlisted editable fields are included (never secrets, uuids or groups).
    pub fn config_edit_payload_json(&self) -> Option<String> {
        let editor = self.config_edit.as_ref()?;
        let ops: Vec<serde_json::Value> =
            editor.ops.iter().map(|op| op.payload.clone()).collect();
        serde_json::to_string(&serde_json::json!({
            "schemaVersion": 1,
            "ops": ops,
        }))
        .ok()
    }

    /// Builds one `ConfigEdit` payload from the draft ops and sends it through the live group
    /// session with the editor's `base_revision`. Only contract-allowlisted editable fields are
    /// ever put in the payload (never secrets, uuids or groups).
    pub fn config_edit_send(&mut self) -> bool {
        let Some(editor) = self.config_edit.as_ref() else {
            return false;
        };
        if editor.pending_request_id.is_some() {
            return false;
        }
        if editor.ops.is_empty() {
            if let Some(editor) = self.config_edit.as_mut() {
                editor.notice = Some(t!("config_edit.error.empty").to_owned());
            }
            return false;
        }
        let payload_text = match self.config_edit_payload_json() {
            Some(text) => text,
            None => {
                if let Some(editor) = self.config_edit.as_mut() {
                    editor.notice = Some(t!("config_edit.error.invalid_payload").to_owned());
                }
                return false;
            }
        };
        let seq = self.config_edit_seq;
        self.config_edit_seq = self.config_edit_seq.wrapping_add(1);
        let request_id = format!("ui-{}-{}", std::process::id(), seq);
        let Some(editor) = self.config_edit.as_mut() else {
            return false;
        };
        let group = editor.group.clone();
        let target = editor.target_node_id.clone();
        let base_revision = editor.base_revision;
        editor.pending_request_id = Some(request_id.clone());
        editor.notice = None;
        self.engine
            .config_edit(group, target, request_id, base_revision, payload_text)
    }

    fn handle_engine_config_edit_result(&mut self, result: ConfigEditResult) -> bool {
        let message = if result.ok {
            let revision = result.new_revision.unwrap_or(0);
            if let Some(editor) = self.config_edit.as_mut() {
                editor.base_revision = revision;
                editor.pending_request_id = None;
                editor.ops.clear();
                editor.notice = Some(tf!(
                    "config_edit.sent",
                    "revision" => revision.to_string()
                ));
            }
            self.engine.refresh_peers(None);
            Some(tf!("config_edit.sent", "revision" => revision.to_string()))
        } else if let Some(error) = result.error.as_ref() {
            let message = config_edit_error_message(error);
            if let Some(editor) = self.config_edit.as_mut() {
                editor.pending_request_id = None;
                if error.kind == ConfigEditErrorKind::StaleRevision
                    && let Some(current) = error.current_revision
                {
                    editor.base_revision = current;
                }
                editor.notice = Some(message.clone());
            }
            Some(message)
        } else {
            None
        };
        if let Some(message) = message {
            self.notice = Some(message);
            true
        } else {
            false
        }
    }

    fn handle_store_config_edit_prepared(
        &mut self,
        token: u64,
        result: Result<Box<PreparedConfigEdit>, StoreConfigEditError>,
    ) -> bool {
        let Some(pending) = self.pending_remote_edit.as_ref() else {
            self.io.discard_config_edit(token);
            return false;
        };
        if pending.token != token || pending.stage != RemoteEditStage::Preparing {
            self.io.discard_config_edit(token);
            return false;
        }
        match result {
            Ok(prepared) => {
                let services = self.services_from_store(&prepared.new_store, &prepared.new_secrets);
                let Some(pending) = self.pending_remote_edit.as_mut() else {
                    return false;
                };
                pending.new_revision = Some(prepared.new_revision);
                pending.new_secrets = prepared.new_secrets.clone();
                pending.deleted_secrets = prepared.deleted_secrets.clone();
                pending.stage = RemoteEditStage::Validating;
                self.engine.validate_services(token, services);
            }
            Err(error) => {
                let mapped = engine_config_edit_error(error);
                if let Some(pending) = self.pending_remote_edit.take() {
                    pending.respond_failure(&mut self.engine, mapped);
                }
                // Nothing was persisted.
            }
        }
        true
    }

    fn handle_store_config_edit_committed(
        &mut self,
        token: u64,
        result: Result<Box<Store>, StoreConfigEditError>,
    ) -> bool {
        let Some(pending) = self.pending_remote_edit.as_ref() else {
            return false;
        };
        if pending.token != token || pending.stage != RemoteEditStage::Committing {
            return false;
        }
        match result {
            Ok(store) => {
                let new_secrets = pending.new_secrets.clone();
                for (reference, secret) in new_secrets {
                    self.secrets.insert(reference, secret);
                }
                if let Some(pending) = self.pending_remote_edit.as_mut() {
                    pending.committed_store = Some(*store);
                    pending.new_revision = Some(
                        pending
                            .committed_store
                            .as_ref()
                            .map(|store| store.config_edit_revision())
                            .unwrap_or(pending.base_revision + 1),
                    );
                    pending.stage = RemoteEditStage::Activating;
                }
                self.engine.activate_prepared(token);
            }
            Err(error) => {
                self.engine.discard_prepared(token);
                let mapped = engine_config_edit_error(error);
                if let Some(pending) = self.pending_remote_edit.take() {
                    pending.respond_failure(&mut self.engine, mapped);
                }
            }
        }
        true
    }

    fn handle_store_config_edit_rolled_back(
        &mut self,
        token: u64,
        result: Result<(), StoreConfigEditError>,
    ) -> bool {
        let Some(pending) = self.pending_remote_edit.as_ref() else {
            return false;
        };
        if pending.token != token || pending.stage != RemoteEditStage::RollingBack {
            return false;
        }
        let Some(pending) = self.pending_remote_edit.take() else {
            return false;
        };
        for (reference, _) in &pending.new_secrets {
            self.secrets.remove(reference);
        }
        self.store = pending.base_store.clone();
        let error = match result {
            Ok(()) => ConfigEditError::new(
                ConfigEditErrorKind::PersistFailed,
                "engine activation failed and the edit was rolled back",
            ),
            Err(_) => ConfigEditError::new(
                ConfigEditErrorKind::PersistFailed,
                "engine activation and rollback both failed",
            ),
        };
        pending.respond_failure(&mut self.engine, error);
        true
    }

    fn handle_engine_services_validated(&mut self, token: u64, result: Result<(), String>) -> bool {
        let Some(pending) = self.pending_remote_edit.as_ref() else {
            return false;
        };
        if pending.token != token || pending.stage != RemoteEditStage::Validating {
            return false;
        }
        match result {
            Ok(()) => {
                if let Some(pending) = self.pending_remote_edit.as_mut() {
                    pending.stage = RemoteEditStage::Committing;
                }
                self.io.commit_config_edit(token);
            }
            Err(_) => {
                self.io.discard_config_edit(token);
                self.engine.discard_prepared(token);
                let error = ConfigEditError::new(
                    ConfigEditErrorKind::InvalidConfig,
                    "resulting exposure configuration failed local validation",
                );
                if let Some(pending) = self.pending_remote_edit.take() {
                    pending.respond_failure(&mut self.engine, error);
                }
            }
        }
        true
    }

    fn handle_engine_prepared_activated(
        &mut self,
        token: u64,
        result: Result<(), String>,
    ) -> bool {
        let Some(pending) = self.pending_remote_edit.as_ref() else {
            return false;
        };
        if pending.token != token || pending.stage != RemoteEditStage::Activating {
            return false;
        }
        match result {
            Ok(()) => {
                let Some(pending) = self.pending_remote_edit.take() else {
                    return false;
                };
                let revision = pending
                    .committed_store
                    .as_ref()
                    .map(|store| store.config_edit_revision())
                    .unwrap_or(pending.base_revision + 1);
                if let Some(store) = pending.committed_store.as_ref() {
                    self.store = (*store).clone();
                }
                for reference in &pending.deleted_secrets {
                    self.secrets.remove(reference);
                }
                self.io.confirm_config_edit(token);
                self.dirty = false;
                self.engine.set_config_edit_state(
                    self.store.allow_same_account_edits(),
                    self.store.config_edit_revision(),
                );
                self.engine.respond_config_edit(
                    &pending.request_id,
                    ConfigEditResponse::ok(revision),
                );
                if let Some(editor) = self.config_edit.as_mut() {
                    // If an editor is open for a peer, refresh on next discover; keep notice.
                    editor.notice = None;
                }
                self.notice = Some(tf!(
                    "config_edit.received",
                    "revision" => revision.to_string()
                ));
            }
            Err(_) => {
                self.io.rollback_config_edit(token);
                if let Some(pending) = self.pending_remote_edit.as_mut() {
                    pending.stage = RemoteEditStage::RollingBack;
                }
            }
        }
        true
    }

    /// Processes forwarded target requests, outbound initiator answers, validate/activation
    /// answers and store-worker config-edit events. Never blocks and never touches disk here.
    fn sync_config_edit_events(&mut self) -> bool {
        let mut changed = false;
        for request in self.engine.take_config_edit_requests() {
            changed = true;
            if self.pending_remote_edit.is_some() {
                self.engine.respond_config_edit(
                    &request.request_id,
                    ConfigEditResponse::failed(ConfigEditError::new(
                        ConfigEditErrorKind::InternalError,
                        "another remote edit is already in progress",
                    )),
                );
                continue;
            }
            if !self.store.allow_same_account_edits() {
                self.engine.respond_config_edit(
                    &request.request_id,
                    ConfigEditResponse::failed(ConfigEditError::new(
                        ConfigEditErrorKind::Disabled,
                        "same-account config editing is disabled",
                    )),
                );
                continue;
            }
            if request.base_revision != self.store.config_edit_revision() {
                self.engine.respond_config_edit(
                    &request.request_id,
                    ConfigEditResponse::failed(ConfigEditError::stale(
                        self.store.config_edit_revision(),
                    )),
                );
                continue;
            }
            let payload: serde_json::Value = match serde_json::from_str(&request.payload) {
                Ok(value) => value,
                Err(_) => {
                    self.engine.respond_config_edit(
                        &request.request_id,
                        ConfigEditResponse::failed(ConfigEditError::new(
                            ConfigEditErrorKind::InvalidPayload,
                            "payload is not valid JSON",
                        )),
                    );
                    continue;
                }
            };
            let token = self.config_edit_token;
            self.config_edit_token = self.config_edit_token.wrapping_add(1);
            let base_store = self.store.clone();
            self.pending_remote_edit = Some(PendingRemoteEdit {
                token,
                request_id: request.request_id.clone(),
                stage: RemoteEditStage::Preparing,
                base_store,
                base_revision: request.base_revision,
                new_revision: None,
                new_secrets: Vec::new(),
                deleted_secrets: Vec::new(),
                committed_store: None,
            });
            self.io.prepare_config_edit(
                token,
                &self.store,
                request.base_revision,
                &request.actor_node_id,
                &request.request_id,
                payload,
            );
        }
        for result in self.engine.take_config_edit_results() {
            changed |= self.handle_engine_config_edit_result(result);
        }
        for (token, result) in self.engine.take_services_validated() {
            changed |= self.handle_engine_services_validated(token, result);
        }
        for (token, result) in self.engine.take_prepared_activated() {
            changed |= self.handle_engine_prepared_activated(token, result);
        }
        changed
    }

    fn services_from_store(&self, store: &Store, extra_secrets: &[(String, String)]) -> Services {
        let secret_for = |reference: String| -> String {
            extra_secrets
                .iter()
                .find(|(r, _)| *r == reference)
                .map(|(_, secret)| secret.clone())
                .or_else(|| self.secrets.get(&reference).cloned())
                .unwrap_or_default()
        };
        let mut services = Services::default();
        for row in &store.expose {
            if !row.enabled {
                continue;
            }
            services.expose.push(ExposeRow {
                name: row.name.clone(),
                local_addr: row.local_addr.clone(),
                shared_secret: secret_for(secret_reference(SecretScope::Expose, "", &row.name)),
                groups: Vec::new(),
                uuid: row.uuid.clone(),
            });
        }
        for row in &store.statics {
            services.statics.push(StaticRow {
                name: row.name.clone(),
                root_dir: PathBuf::from(&row.root_dir),
                allow_directory_listing: row.allow_directory_listing,
                shared_secret: secret_for(secret_reference(SecretScope::Static, "", &row.name)),
                groups: Vec::new(),
                uuid: row.uuid.clone(),
            });
        }
        for row in &store.ssh {
            if !row.enabled {
                continue;
            }
            services.ssh.push(SshRow {
                name: row.name.clone(),
                local_addr: row.local_addr.clone(),
                shared_secret: secret_for(secret_reference(SecretScope::Ssh, "", &row.name)),
                user: row.user.clone(),
                keepalive_secs: row.keepalive_secs,
                groups: Vec::new(),
            });
        }
        for row in self.candidates() {
            if !self.is_enabled(&row.key) {
                continue;
            }
            let secret = self
                .secret(&secret_reference(SecretScope::Consume, &row.id, &row.service))
                .unwrap_or_default()
                .to_owned();
            if row.kind == ServiceKind::Ssh {
                services.ssh_forward.push(SshForwardRow {
                    name: row.service.clone(),
                    local_bind: row.local_bind.clone(),
                    shared_secret: secret,
                    user: row.user.clone(),
                    keepalive_secs: row.keepalive_secs,
                    group: None,
                });
            } else {
                services.consume.push(ConsumeRow {
                    name: row.service.clone(),
                    local_bind: row.local_bind.clone(),
                    shared_secret: secret,
                    group: None,
                });
            }
        }
        services
    }

    // --- Persistence --------------------------------------------------------------------------

    /// Writes the document through the worker thread. Never blocks; never called per frame.
    ///
    /// A tooling run (`--snap`, `--tree`, `--script`) writes nothing: capturing a screenshot must
    /// not change the settings of whoever ran it.
    pub fn persist(&mut self) {
        if tooling_run() {
            return;
        }
        self.io.save(&self.store);
    }

    /// Sets the visible notice and records it as a warning in the log bus.
    fn set_notice(&mut self, message: impl Into<String>) {
        let message = message.into();
        tracing::warn!("{message}");
        self.notice = Some(message);
    }

    /// Marks the engine's running config stale and writes the document.
    fn touch(&mut self) {
        self.dirty = true;
        // The last refusal was about the configuration that was edited away, not this one.
        self.engine.clear_config_error();
        self.persist();
    }

    /// Every keychain reference the current document needs.
    pub fn secret_references(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .candidates()
            .iter()
            .map(|row| secret_reference(SecretScope::Consume, &row.id, &row.service))
            .collect();
        out.extend(
            self.store
                .expose
                .iter()
                .map(|row| secret_reference(SecretScope::Expose, "", &row.name)),
        );
        out.extend(
            self.store
                .statics
                .iter()
                .map(|row| secret_reference(SecretScope::Static, "", &row.name)),
        );
        out.extend(
            self.store
                .ssh
                .iter()
                .map(|row| secret_reference(SecretScope::Ssh, "", &row.name)),
        );
        out.push(secret_reference(SecretScope::ControlPlane, "", ""));
        out.extend(
            self.store
                .groups
                .iter()
                .map(|group| secret_reference(SecretScope::Group, "", &group.name)),
        );
        out.push(entitlement_reference());
        out.push(session_reference());
        out
    }

    /// The secret for one row, if it is known (generated here or read back from the keychain).
    pub fn secret(&self, reference: &str) -> Option<&str> {
        self.secrets.get(reference).map(String::as_str)
    }

    /// Generates (or regenerates) one row's secret: kept in memory, filed in the keychain by the
    /// worker thread, and **never** written into the document.
    pub fn generate_secret(&mut self, reference: &str) {
        let secret = generate_secret();
        self.io.write_secret(reference, &secret);
        self.secrets.insert(reference.to_owned(), secret);
        self.dirty = true;
        // The refusal on screen was about the document before this secret existed.
        self.engine.clear_config_error();
    }

    // --- Rows ---------------------------------------------------------------------------------

    /// The merged consume list: cloud rows (M4) plus direct rows, one row per service key.
    pub fn candidates(&self) -> Vec<Candidate> {
        merge_rows(&self.cloud, &self.store.direct)
    }

    /// Whether one merged row is switched on (`enabled-services`).
    pub fn is_enabled(&self, key: &str) -> bool {
        self.store.enabled.get(key).copied().unwrap_or(false)
    }

    /// The switch: writes `enabled-services` and marks the config dirty.
    pub fn set_enabled(&mut self, key: &str, on: bool) {
        // Resolve the kind from the *merged* row list: a cloud row of kind `ssh` is an ssh
        // consumer just as a typed one is, and counting it as tcp would skew the counters.
        let ssh = self
            .candidates()
            .iter()
            .any(|row| row.key == key && row.kind == ServiceKind::Ssh);
        let usage_key = match (on, ssh) {
            (true, true) => usage::CONSUMER_ENABLE_SSH,
            (true, false) => usage::CONSUMER_ENABLE_TCP,
            (false, true) => usage::CONSUMER_DISABLE_SSH,
            (false, false) => usage::CONSUMER_DISABLE_TCP,
        };
        self.telemetry.usage(usage_key);
        self.store.enabled.insert(key.to_owned(), on);
        self.touch();
    }

    /// Adds a direct connection from the form. Returns whether it was accepted; a refusal says
    /// why in `notice` rather than adding a row the engine would reject later.
    pub fn add_direct(&mut self) -> bool {
        let service = trimmed(&self.forms.direct_service);
        let kind = ServiceKind::from_index(self.forms.direct_kind);
        if !is_valid_service_name(&service) {
            self.set_notice(t!("services.error.service").to_owned());
            return false;
        }
        let Some(node) = normalize_node_id(&self.forms.direct_node.text) else {
            self.set_notice(t!("services.error.node").to_owned());
            return false;
        };
        let bind = {
            let typed = trimmed(&self.forms.direct_bind);
            if typed.is_empty() {
                default_local_bind(&service, kind)
            } else {
                typed
            }
        };
        if !is_valid_addr(&bind) {
            self.set_notice(t!("services.error.addr").to_owned());
            return false;
        }
        let user = {
            let typed = trimmed(&self.forms.direct_user);
            (!typed.is_empty()).then_some(typed)
        };
        let id = DirectConnection::make_id(&node, &service);
        if self.store.direct.iter().any(|row| row.id == id) {
            self.set_notice(t!("services.error.duplicate").to_owned());
            return false;
        }
        let row = DirectConnection {
            id,
            service: service.clone(),
            kind,
            target_node_id: node,
            local_bind: bind,
            user,
            keepalive_secs: None,
            created_at: 0,
        };
        let key = row.key();
        let reference = secret_reference(SecretScope::Consume, &row.id, &row.service);
        self.store.direct.push(row);
        // The GUI generates the secret; the user hands a copy to whoever runs the provider.
        self.generate_secret(&reference);
        self.set_enabled(&key, true);
        // Every field is cleared, so the next row starts from the form's own defaults rather
        // than from this row's values.
        self.forms.direct_node.text.clear();
        self.forms.direct_service.text.clear();
        self.forms.direct_user.text.clear();
        self.forms.direct_bind.text.clear();
        self.telemetry.usage(usage::SERVICE_ADD);
        self.notice = None;
        true
    }

    /// Removes a direct connection and its secret.
    pub fn remove_direct(&mut self, index: usize) {
        if index >= self.store.direct.len() {
            return;
        }
        let row = self.store.direct.remove(index);
        self.telemetry.usage(usage::SERVICE_REMOVE);
        self.store.enabled.remove(&row.key());
        let reference = secret_reference(SecretScope::Consume, &row.id, &row.service);
        self.secrets.remove(&reference);
        self.io.delete_secret(&reference);
        self.touch();
    }

    /// Adds a local TCP service from the form: a port on this machine, published by name.
    ///
    /// Like every published row it gets its own HMAC secret at once — generated here, filed in the
    /// keychain, never in the document — and starts enabled, because adding a row is the user
    /// asking for it to be published.
    pub fn add_expose(&mut self) -> bool {
        let name = trimmed(&self.forms.expose_name);
        let addr = trimmed(&self.forms.expose_addr);
        if !is_valid_service_name(&name) {
            self.set_notice(t!("services.error.service").to_owned());
            return false;
        }
        if !is_valid_addr(&addr) {
            self.set_notice(t!("services.error.addr").to_owned());
            return false;
        }
        if self.has_published_service(&name) {
            self.set_notice(t!("services.error.duplicate").to_owned());
            return false;
        }
        if !self.advance_exposure_revision() {
            return false;
        }
        self.store.expose.push(ExposeService {
            name: name.clone(),
            local_addr: addr,
            enabled: true,
            uuid: None,
        });
        self.generate_secret(&secret_reference(SecretScope::Expose, "", &name));
        self.forms.expose_name.text.clear();
        self.forms.expose_addr.text.clear();
        self.telemetry.usage(usage::SERVICE_ADD);
        self.notice = None;
        // The row has to outlive the process, not just the session: quitting before Apply & Start
        // must not lose it while its keychain secret stays behind as an orphan.
        self.touch();
        true
    }

    /// Removes a local TCP service and its secret.
    pub fn remove_expose(&mut self, index: usize) {
        if index >= self.store.expose.len() {
            return;
        }
        if !self.advance_exposure_revision() {
            return;
        }
        let row = self.store.expose.remove(index);
        self.public_revealed.remove(&row.name);
        self.close_share_for(PublishKind::Expose, &row.name);
        self.telemetry.usage(usage::SERVICE_REMOVE);
        let reference = secret_reference(SecretScope::Expose, "", &row.name);
        self.secrets.remove(&reference);
        self.io.delete_secret(&reference);
        self.touch();
    }

    /// Switches one local TCP service on or off. The row, its secret and its uuid stay in the
    /// document: off means "do not hand this table to the engine", not "forget it".
    pub fn toggle_expose(&mut self, index: usize) {
        if index >= self.store.expose.len() {
            return;
        }
        if !self.advance_exposure_revision() {
            return;
        }
        let Some(row) = self.store.expose.get_mut(index) else {
            return;
        };
        row.enabled = !row.enabled;
        let (name, enabled) = (row.name.clone(), row.enabled);
        // A switched-off row is not published, so a code for it would name something the server
        // does not know: the panel goes with it.
        if !enabled {
            self.close_share_for(PublishKind::Expose, &name);
        }
        self.touch();
    }

    /// Whether `name` is already published by *any* of the three kinds.
    ///
    /// meshly-core registers a published service by name, and `EngineStatus::publishers` — what a
    /// row's public block reads — is keyed by it, so two rows called `web` would share one status
    /// line and one public endpoint. The check is therefore across all three tables, not per table.
    pub fn has_published_service(&self, name: &str) -> bool {
        self.store.expose.iter().any(|row| row.name == name)
            || self.store.statics.iter().any(|row| row.name == name)
            || self.store.ssh.iter().any(|row| row.name == name)
    }

    /// Adds a static folder from the form.
    pub fn add_static(&mut self) -> bool {
        let name = trimmed(&self.forms.static_name);
        let dir = trimmed(&self.forms.static_dir);
        if !is_valid_service_name(&name) {
            self.set_notice(t!("services.error.service").to_owned());
            return false;
        }
        if dir.is_empty() {
            self.set_notice(t!("services.error.dir").to_owned());
            return false;
        }
        if self.has_published_service(&name) {
            self.set_notice(t!("services.error.duplicate").to_owned());
            return false;
        }
        let listing = self.forms.static_listing;
        if !self.advance_exposure_revision() {
            return false;
        }
        self.store.statics.push(StaticFolder {
            name: name.clone(),
            root_dir: dir,
            allow_directory_listing: listing,
            uuid: None,
        });
        self.generate_secret(&secret_reference(SecretScope::Static, "", &name));
        self.forms.static_name.text.clear();
        self.forms.static_dir.text.clear();
        self.forms.static_listing = false;
        self.telemetry.usage(usage::SERVICE_ADD);
        self.notice = None;
        // Persisted at once, like every other row: the secret is already in the keychain, so a
        // quit before Apply must not leave it there with no row naming it.
        self.touch();
        true
    }

    /// Removes a static folder and its secret.
    pub fn remove_static(&mut self, index: usize) {
        if index >= self.store.statics.len() {
            return;
        }
        if !self.advance_exposure_revision() {
            return;
        }
        let row = self.store.statics.remove(index);
        self.public_revealed.remove(&row.name);
        self.close_share_for(PublishKind::Static, &row.name);
        self.telemetry.usage(usage::SERVICE_REMOVE);
        let reference = secret_reference(SecretScope::Static, "", &row.name);
        self.secrets.remove(&reference);
        self.io.delete_secret(&reference);
        self.touch();
    }

    // --- Public publishing --------------------------------------------------------------------

    /// Publishes one static folder on the internet: a row with no uuid gets one from
    /// meshly-core's own generator, a row that has one keeps it (re-publishing is idempotent, so
    /// the address a user may already have shared does not change under them).
    ///
    /// The uuid lives in the document: it has to reach `ClientConfig`, and it is not a credential.
    /// The endpoint appears on the next Apply & Start, like every other table change.
    pub fn publish_static(&mut self, index: usize) {
        let needs_uuid = self
            .store
            .statics
            .get(index)
            .is_some_and(|row| row.uuid.is_none());
        if needs_uuid && !self.advance_exposure_revision() {
            return;
        }
        let Some(row) = self.store.statics.get_mut(index) else {
            return;
        };
        if row.uuid.is_none() {
            row.uuid = Some(meshly_engine::new_public_uuid());
        }
        // A uuid just generated is shown at once: the user pressed Publish to get one, and hiding
        // it would make the button look like it did nothing.
        self.public_revealed.insert(row.name.clone());
        self.touch();
    }

    /// Stops publishing one static folder. The uuid goes, so the endpoint disappears on the next
    /// Apply & Start; group access is untouched.
    pub fn unpublish_static(&mut self, index: usize) {
        let has_uuid = self
            .store
            .statics
            .get(index)
            .is_some_and(|row| row.uuid.is_some());
        if !has_uuid {
            return;
        }
        if !self.advance_exposure_revision() {
            return;
        }
        let Some(row) = self.store.statics.get_mut(index) else {
            return;
        };
        row.uuid = None;
        self.public_revealed.remove(&row.name);
        self.touch();
    }

    /// [`State::publish_static`], for a local TCP service: the same mint, the same idempotence, the
    /// same "shows at once" reveal.
    pub fn publish_expose(&mut self, index: usize) {
        let needs_uuid = self
            .store
            .expose
            .get(index)
            .is_some_and(|row| row.uuid.is_none());
        if needs_uuid && !self.advance_exposure_revision() {
            return;
        }
        let Some(row) = self.store.expose.get_mut(index) else {
            return;
        };
        if row.uuid.is_none() {
            row.uuid = Some(meshly_engine::new_public_uuid());
        }
        self.public_revealed.insert(row.name.clone());
        self.touch();
    }

    /// [`State::unpublish_static`], for a local TCP service.
    pub fn unpublish_expose(&mut self, index: usize) {
        let has_uuid = self
            .store
            .expose
            .get(index)
            .is_some_and(|row| row.uuid.is_some());
        if !has_uuid {
            return;
        }
        if !self.advance_exposure_revision() {
            return;
        }
        let Some(row) = self.store.expose.get_mut(index) else {
            return;
        };
        row.uuid = None;
        self.public_revealed.remove(&row.name);
        self.touch();
    }

    /// Shows or hides one published row's uuid. Display state only: neither the document nor the
    /// engine knows about it, so it never marks the config dirty.
    ///
    /// Keyed by the row **name** rather than by a table and an index, because a published service
    /// name is unique across the three kinds ([`State::has_published_service`]) and one map then
    /// serves a static folder and a local TCP service alike.
    pub fn toggle_uuid_visibility(&mut self, name: &str) {
        if !self.public_revealed.remove(name) {
            self.public_revealed.insert(name.to_owned());
        }
    }

    /// Whether one static row's uuid is drawn in the clear.
    pub fn uuid_revealed(&self, name: &str) -> bool {
        self.public_revealed.contains(name)
    }

    // --- Share codes --------------------------------------------------------------------------

    /// Opens the share panel for one published row and builds its code at once.
    ///
    /// One panel at a time: a code names exactly one service, and two open panels would be two
    /// codes the user cannot tell apart.
    pub fn open_share(&mut self, kind: PublishKind, name: &str) {
        self.share = Some(SharePanel {
            kind,
            service: name.to_owned(),
            groups: Vec::new(),
            selected: 0,
            ready: None,
            unavailable: None,
            save_notice: None,
            stamp: 0,
            pending: None,
        });
        self.refresh_share();
    }

    /// Closes the share panel. Nothing secret survives it: the panel owns no credential.
    pub fn close_share(&mut self) {
        self.share = None;
    }

    /// Picks which joined group's credential the invite carries.
    pub fn select_share_group(&mut self, index: usize) {
        if let Some(panel) = self.share.as_mut()
            && index < panel.groups.len()
        {
            panel.selected = index;
            panel.save_notice = None;
        }
        self.refresh_share();
    }

    /// Rebuilds the open panel's code when one of its inputs changed. Returns whether it did.
    ///
    /// Called from [`poll`] every frame while a panel is open, so the check itself has to be cheap:
    /// it hashes the *inputs* (the resolved NodeID and URL, the group credentials, the row's
    /// secret) and re-encodes only when that hash moves.
    pub fn refresh_share(&mut self) -> bool {
        let Some(panel) = self.share.as_ref() else {
            return false;
        };
        let kind = panel.kind;
        let service = panel.service.clone();
        let candidates = self.share_candidates();
        // Clamp before hashing: when a group goes away, the old index would be hashed into a
        // stamp the rebuilt panel no longer stores, and the next frame would encode a second time.
        let selected = panel.selected.min(candidates.len().saturating_sub(1));
        let stamp = self.share_stamp(kind, &service, selected, &candidates);
        if stamp == panel.stamp && panel.ready.is_some() == panel.unavailable.is_none() {
            return false;
        }
        if panel.pending == Some(stamp) {
            return false;
        }
        let resolution = self.resolve_share(kind, &service, selected, candidates);
        let mut request = None;
        if let Some(panel) = self.share.as_mut() {
            panel.groups = resolution.labels;
            panel.selected = resolution.selected;
            panel.stamp = stamp;
            // The code below is a different one, so a "Saved to …" from the previous code would
            // now be pointing at the wrong file.
            panel.save_notice = None;
            match (resolution.unavailable, resolution.request) {
                (Some(reason), _) => {
                    panel.ready = None;
                    panel.unavailable = Some(reason);
                    panel.pending = None;
                }
                (None, Some(share_request)) => {
                    // A credential or the server changed: the old code must not stay on screen
                    // while the new one is being encoded off the frame thread.
                    panel.ready = None;
                    panel.unavailable = None;
                    panel.pending = Some(stamp);
                    request = Some((stamp, share_request));
                }
                (None, None) => {
                    panel.ready = None;
                    panel.unavailable = Some(ShareUnavailable::MissingGroup);
                    panel.pending = None;
                }
            }
        }
        if let Some((stamp, request)) = request {
            self.system.encode_share(stamp, request);
        }
        true
    }

    /// Applies one encode result if it still belongs to the open panel's latest request.
    pub fn apply_share_result(
        &mut self,
        stamp: u64,
        result: Result<ShareReady, ShareUnavailable>,
    ) -> bool {
        let Some(panel) = self.share.as_mut() else {
            return false;
        };
        if panel.pending != Some(stamp) {
            return false;
        }
        panel.pending = None;
        match result {
            Ok(ready) => {
                panel.ready = Some(ready);
                panel.unavailable = None;
            }
            Err(reason) => {
                panel.ready = None;
                panel.unavailable = Some(reason);
            }
        }
        true
    }

    /// Scene-startup helper: waits for the open panel's background encode to answer. Blocking, so
    /// scenes only (never a frame); mirrors `Engine::wait_settled` for the headless captures.
    pub fn wait_for_share(&mut self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            let _ = self.system.poll();
            for (stamp, result) in self.system.take_share_results() {
                let _ = self.apply_share_result(stamp, result);
            }
            if let Some(panel) = self.share.as_ref()
                && panel.pending.is_none()
                && (panel.ready.is_some() || panel.unavailable.is_some())
            {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// Writes one share's QR PNG to `path`, off the frame thread.
    ///
    /// The dialog has already asked where and the person has already said yes; the write itself is
    /// file I/O, so it goes to a task and answers through the same inbox the login item uses.
    ///
    /// `kind`, `service` and `png` are snapshotted by the caller at the moment the Save button was
    /// pressed, not read from [`State::share`] here: the OS dialog is asynchronous, so by the time
    /// it answers the user may have opened another panel's row. The tag travels with the write so
    /// the answer can only land on the panel that asked for it.
    pub fn save_share_png(
        &mut self,
        kind: PublishKind,
        service: String,
        path: PathBuf,
        png: Vec<u8>,
    ) {
        // Clear a previous "Saved to …" only on the panel this write belongs to.
        if let Some(panel) = self.share.as_mut()
            && panel.kind == kind
            && panel.service == service
        {
            panel.save_notice = None;
        }
        self.system
            .write_file(path, png, SavedShare { kind, service });
    }

    /// The write's answer, on the frame thread.
    ///
    /// `false` when the open panel is not the one that asked: a save that finishes after the user
    /// moved to another row must not put this file's path on that row's card.
    pub fn apply_share_saved(&mut self, tag: SavedShare, result: Result<PathBuf, String>) -> bool {
        let Some(panel) = self.share.as_mut() else {
            return false;
        };
        if panel.kind != tag.kind || panel.service != tag.service {
            return false;
        }
        panel.save_notice = Some(match result {
            Ok(path) => tf!("services.share.saved", "path" => path.display().to_string()),
            Err(error) => {
                tracing::warn!("could not save the share image: {error}");
                tf!("services.share.save_failed", "error" => error)
            }
        });
        true
    }

    /// Closes the panel when its row is removed or stops being published.
    fn close_share_for(&mut self, kind: PublishKind, name: &str) {
        if self
            .share
            .as_ref()
            .is_some_and(|panel| panel.kind == kind && panel.service == name)
        {
            self.share = None;
        }
    }

    /// Whether the engine's cached connection is about the target this install is configured for.
    ///
    /// Two leftovers make this check necessary, and both would put the wrong server in a code.
    /// The document keeps `connection.self_hosted` after a switch back to official, so reading it
    /// directly names a server this install no longer dials. And the engine's last status survives
    /// a mode switch, a new URL or a new pin until the next Apply & Start, so an official
    /// resolution is still sitting there when the target has become self-hosted. A status is only
    /// evidence about the current target when the mode, the URL and the pinned identity all agree
    /// with it.
    fn engine_connection_matches_target(&self, target: &ServerTarget) -> bool {
        let connection = &self.engine.status().connection;
        connection.mode == target.mode()
            && target
                .url()
                .is_none_or(|url| connection.url.as_deref() == Some(url))
            && target
                .node_id()
                .is_none_or(|node| connection.node_id.as_deref() == Some(node))
    }

    /// The control-plane NodeID the invite must name: the target's own pin, or what the engine
    /// resolved *for this target*. Never a literal, and never another mode's server — a code
    /// naming somebody else's control plane is worse than no code at all.
    fn share_server_node(&self) -> Option<String> {
        let target = self.server_target();
        let pinned = target.node_id().map(str::to_owned);
        let resolved = if self.engine_connection_matches_target(&target) {
            self.engine.status().connection.node_id.clone()
        } else {
            None
        };
        pinned
            .or(resolved)
            .map(|node| node.trim().to_owned())
            .filter(|node| !node.is_empty())
    }

    /// The discovery URL the invite should carry: the target's own, or the engine's resolution of
    /// it (the same rule as [`State::share_server_node`]).
    fn share_server_url(&self) -> Option<String> {
        let target = self.server_target();
        let configured = target.url().map(str::to_owned);
        let resolved = if self.engine_connection_matches_target(&target) {
            self.engine.status().connection.url.clone()
        } else {
            None
        };
        configured
            .or(resolved)
            .map(|url| url.trim().to_owned())
            .filter(|url| !url.is_empty())
    }

    /// Every group credential the invite could carry, in the order Preferences lists them.
    ///
    /// A joined group whose secret is not in the keychain yet cannot be offered — an invite with an
    /// empty password is one the codec refuses. With no joined group at all, the legacy group token
    /// is the only credential there is, and it is what a self-hosted server without `[[join]]`
    /// hands out.
    fn share_candidates(&self) -> Vec<ShareCandidate> {
        let mut candidates: Vec<ShareCandidate> = Vec::new();
        for group in &self.store.groups {
            let reference = secret_reference(SecretScope::Group, "", &group.name);
            let Some(secret) = self.secret(&reference) else {
                continue;
            };
            if secret.trim().is_empty() {
                continue;
            }
            let credential = match group.kind {
                GroupSecretKind::Password => ShareGroupCredential::Password {
                    group: group.name.clone(),
                    password: secret.to_owned(),
                },
                GroupSecretKind::Token => ShareGroupCredential::LegacyToken(secret.to_owned()),
            };
            candidates.push(ShareCandidate {
                label: group.name.clone(),
                credential,
            });
        }
        if candidates.is_empty()
            && let Some(token) = self.legacy_group_token()
        {
            candidates.push(ShareCandidate {
                label: t!("services.share.group_token").to_owned(),
                credential: ShareGroupCredential::LegacyToken(token),
            });
        }
        candidates
    }

    /// A hash of everything the code is built from. Cheap enough for a frame, and deliberately not
    /// the values themselves: nothing here is printed or stored.
    fn share_stamp(
        &self,
        kind: PublishKind,
        service: &str,
        selected: usize,
        candidates: &[ShareCandidate],
    ) -> u64 {
        let mut hasher = DefaultHasher::new();
        kind.prefix().hash(&mut hasher);
        service.hash(&mut hasher);
        selected.hash(&mut hasher);
        self.share_server_node().hash(&mut hasher);
        self.share_server_url().hash(&mut hasher);
        for candidate in candidates {
            candidate.label.hash(&mut hasher);
            // The discriminant first, so the two shapes can never collide even if their payloads
            // hash alike; then the credential itself, which is what a rebuild must react to.
            std::mem::discriminant(&candidate.credential).hash(&mut hasher);
            match &candidate.credential {
                ShareGroupCredential::Password { group, password } => {
                    group.hash(&mut hasher);
                    password.hash(&mut hasher);
                }
                ShareGroupCredential::LegacyToken(token) => token.hash(&mut hasher),
            }
        }
        self.secret(&secret_reference(kind.scope(), "", service))
            .hash(&mut hasher);
        self.share_bind(kind, service).hash(&mut hasher);
        hasher.finish()
    }

    /// The consumer's suggested local port: a loopback address is a useful hint, anything else is
    /// refused by the codec, so it is not sent.
    fn share_bind(&self, kind: PublishKind, service: &str) -> Option<String> {
        match kind {
            PublishKind::Expose => self
                .store
                .expose
                .iter()
                .find(|row| row.name == service)
                .map(|row| row.local_addr.clone())
                .filter(|addr| is_loopback_addr(addr)),
            PublishKind::Static | PublishKind::Ssh => None,
        }
    }

    /// The request the panel's row describes, or the reason there is none yet.
    fn resolve_share(
        &self,
        kind: PublishKind,
        service: &str,
        selected: usize,
        candidates: Vec<ShareCandidate>,
    ) -> ShareResolution {
        let labels: Vec<String> = candidates.iter().map(|c| c.label.clone()).collect();
        let selected = selected.min(labels.len().saturating_sub(1));
        let Some(node) = self.share_server_node() else {
            return ShareResolution {
                labels,
                selected,
                request: None,
                unavailable: Some(ShareUnavailable::MissingServer),
            };
        };
        let Some(candidate) = candidates.into_iter().nth(selected) else {
            return ShareResolution {
                labels,
                selected,
                request: None,
                unavailable: Some(ShareUnavailable::MissingGroup),
            };
        };
        let request = ServiceShareRequest {
            server_node_id: node,
            server_url: self.share_server_url(),
            group: candidate.credential,
            service: service.to_owned(),
            shared_secret: self
                .secret(&secret_reference(kind.scope(), "", service))
                .map(str::to_owned),
            bind: self.share_bind(kind, service),
            label: Some(service.to_owned()),
        };
        ShareResolution {
            labels,
            selected,
            request: Some(request),
            unavailable: None,
        }
    }

    /// Adds a published SSH server from the form.
    pub fn add_ssh(&mut self) -> bool {
        let name = trimmed(&self.forms.ssh_name);
        let addr = trimmed(&self.forms.ssh_addr);
        if !is_valid_service_name(&name) {
            self.set_notice(t!("services.error.service").to_owned());
            return false;
        }
        if !is_valid_addr(&addr) {
            self.set_notice(t!("services.error.addr").to_owned());
            return false;
        }
        if self.has_published_service(&name) {
            self.set_notice(t!("services.error.duplicate").to_owned());
            return false;
        }
        let user = {
            let typed = trimmed(&self.forms.ssh_user);
            (!typed.is_empty()).then_some(typed)
        };
        let keepalive = trimmed(&self.forms.ssh_keepalive).parse::<u64>().ok();
        if !self.advance_exposure_revision() {
            return false;
        }
        self.store.ssh.push(SshServer {
            name: name.clone(),
            local_addr: addr,
            user,
            keepalive_secs: keepalive,
            enabled: true,
        });
        self.generate_secret(&secret_reference(SecretScope::Ssh, "", &name));
        self.forms.ssh_name.text.clear();
        self.forms.ssh_user.text.clear();
        self.forms.ssh_keepalive.text.clear();
        self.telemetry.usage(usage::SERVICE_ADD);
        self.notice = None;
        // Same rule as the other two published kinds: the row is the document's from the moment it
        // is accepted, and its keychain secret belongs to it.
        self.touch();
        true
    }

    /// Switches one published SSH server on or off. Same rule as `toggle_expose`: the row, its
    /// secret and its address stay in the document, and off only means "do not hand this to the
    /// engine" — plus the share panel, which would otherwise offer a code for a service the server
    /// does not know.
    pub fn toggle_ssh(&mut self, index: usize) {
        if index >= self.store.ssh.len() {
            return;
        }
        if !self.advance_exposure_revision() {
            return;
        }
        let Some(row) = self.store.ssh.get_mut(index) else {
            return;
        };
        row.enabled = !row.enabled;
        let (name, enabled) = (row.name.clone(), row.enabled);
        if !enabled {
            self.close_share_for(PublishKind::Ssh, &name);
        }
        self.touch();
    }

    /// Removes a published SSH server and its secret.
    pub fn remove_ssh(&mut self, index: usize) {
        if index >= self.store.ssh.len() {
            return;
        }
        if !self.advance_exposure_revision() {
            return;
        }
        let row = self.store.ssh.remove(index);
        self.close_share_for(PublishKind::Ssh, &row.name);
        self.telemetry.usage(usage::SERVICE_REMOVE);
        let reference = secret_reference(SecretScope::Ssh, "", &row.name);
        self.secrets.remove(&reference);
        self.io.delete_secret(&reference);
        self.touch();
    }

    // --- Pairing ------------------------------------------------------------------------------

    /// The pairing card's Import button: the codec lives on the engine thread, so the payload goes
    /// out as a command and the answer arrives through [`poll`].
    pub fn import_pair_text(&mut self) {
        let payload = trimmed(&self.forms.pair_payload);
        self.import_pair_payload(payload);
    }

    /// A payload dropped on the card as text: the same path as the field, without a trip through it.
    pub fn import_pair_payload(&mut self, payload: String) {
        if payload.is_empty() {
            self.pair = PairState::Empty;
            return;
        }
        self.pair = PairState::Reading;
        self.telemetry.usage(usage::PAIR_TEXT);
        self.engine.send(Command::PairText { payload });
    }

    /// A pairing image the user pasted, picked or dropped. Bytes come from the clipboard, a path
    /// from a picker or a drop; either way the engine does the decoding and any file read.
    pub fn import_pair_image(&mut self, image: PairImage) {
        self.pair = PairState::Reading;
        match image {
            PairImage::Bytes(png) => {
                self.telemetry.usage(usage::PAIR_IMAGE);
                self.engine.send(Command::PairImage { png })
            }
            PairImage::Path(path) => {
                self.telemetry.usage(usage::PAIR_FILE);
                self.engine.send(Command::PairFile { path })
            }
        }
    }

    /// Turns the engine's import answer into state the app owns. Called from [`poll`], between
    /// frames: no I/O happens here beyond queueing the keychain write.
    pub fn apply_import_report(&mut self, outcome: ImportOutcome) -> bool {
        self.pair = match outcome {
            ImportOutcome::Failed(message) => PairState::Failed(message),
            ImportOutcome::Invite(invite) => {
                PairState::Added(self.import_invite(*invite, false))
            }
        };
        // A report is always news, even when it says the same thing as last time: a re-import that
        // replaced a rotated secret is a change the card has to redraw.
        true
    }

    /// Applies one invite code: the control plane first, then whatever the code also carries.
    ///
    /// `switch` is the explicit "yes, replace the configured server" the conflict sentence offers.
    /// Without it, a code naming a **different** self-hosted server is refused and held in
    /// [`State::pending_import`]: silently repointing the control plane would abandon every service
    /// this install already consumes, which is exactly what §5.3 forbids.
    pub fn import_invite(&mut self, invite: ImportedInvite, switch: bool) -> ImportEdit {
        let (kind, name, server) = match &invite {
            ImportedInvite::Server(server) => (
                ImportKind::Server,
                server
                    .label
                    .clone()
                    .or_else(|| server.url.clone())
                    .unwrap_or_else(|| short_node(&server.node_id)),
                server.clone(),
            ),
            ImportedInvite::Group(row) => (ImportKind::Group, row.group.clone(), row.server.clone()),
            ImportedInvite::Service(row) => {
                (ImportKind::Service, row.service.clone(), row.server.clone())
            }
        };

        if !switch && self.import_conflicts(&server) {
            self.pending_import = Some(invite);
            return ImportEdit {
                kind,
                name,
                refreshed: false,
                adopted: false,
                conflict: true,
                dsh: false,
            };
        }
        self.pending_import = None;

        let adopted = self.adopt_server(&server);
        let mut edit = ImportEdit {
            kind,
            name: name.clone(),
            refreshed: false,
            adopted,
            conflict: false,
            dsh: false,
        };
        match invite {
            ImportedInvite::Server(_) => {}
            ImportedInvite::Group(row) => {
                self.store_group(&row.group, &row.password, GroupSecretKind::Password);
            }
            ImportedInvite::Service(row) => {
                edit.refreshed = self.apply_service(&row);
                edit.dsh = row.dsh;
            }
        }
        // The engine is told once, after the document and the keychain are in their final state:
        // a running engine picks the new control plane up on the next apply, which the caller
        // triggers (or `poll`'s own apply path does when the user presses Apply & Start).
        self.forms.pair_payload.text.clear();
        self.touch();
        edit
    }

    /// Applies the import the conflict sentence was holding, replacing the configured server.
    pub fn switch_to_pending_server(&mut self) -> bool {
        let Some(invite) = self.pending_import.take() else {
            return false;
        };
        self.pair = PairState::Added(self.import_invite(invite, true));
        self.apply();
        true
    }

    /// Drops the held import without changing anything.
    pub fn dismiss_pending_import(&mut self) {
        self.pending_import = None;
        self.pair = PairState::Quiet;
    }

    /// Whether `server` is a **different** self-hosted control plane than the configured one.
    ///
    /// Official (or an install with nothing self-hosted yet) never conflicts: adopting the code's
    /// server is the whole point. Two configurations are the same server when the NodeIDs match,
    /// or — for a URL-only self-hosted config, which has no identity to compare — when the URLs do.
    fn import_conflicts(&self, server: &meshly_engine::InvitedServer) -> bool {
        if !matches!(self.store.connection.mode, ConnectionMode::SelfHosted) {
            return false;
        }
        let configured = &self.store.connection.self_hosted;
        match (configured.node_id.as_deref(), configured.url.as_deref()) {
            (Some(node), _) => !node.eq_ignore_ascii_case(&server.node_id),
            (None, Some(url)) => match server.url.as_deref() {
                Some(incoming) => !same_origin(url, incoming),
                // A URL-only config and an identity-only code: no evidence they are the same
                // server, so the safe answer is "different".
                None => true,
            },
            // Self-hosted with nothing filled in: nothing to conflict with.
            (None, None) => false,
        }
    }

    /// Writes the invite's control plane into the document. Returns whether it was newly adopted
    /// (which is what the card's "this code configured your server" line reports).
    fn adopt_server(&mut self, server: &meshly_engine::InvitedServer) -> bool {
        let adopted = !matches!(self.store.connection.mode, ConnectionMode::SelfHosted);
        let previous = self.store.connection.self_hosted.clone();
        self.store.connection.mode = ConnectionMode::SelfHosted;
        self.store.connection.self_hosted = SelfHostedSettings {
            url: server.url.clone().or(previous.url),
            node_id: Some(server.node_id.clone()),
            addrs: if server.addrs.is_empty() {
                previous.addrs
            } else {
                server.addrs.clone()
            },
            relay_url: server.relay.clone().or(previous.relay_url),
            label: server.label.clone().or(previous.label),
        };
        // The forms follow the document, so opening Preferences shows what just arrived.
        self.forms.connection_url.text = self
            .store
            .connection
            .self_hosted
            .url
            .clone()
            .unwrap_or_default();
        self.forms.connection_node.text = server.node_id.clone();
        self.forms.connection_addrs.text = self.store.connection.self_hosted.addrs.join(", ");
        self.forms.connection_relay.text = self
            .store
            .connection
            .self_hosted
            .relay_url
            .clone()
            .unwrap_or_default();
        // Self-hosted means the account service, diagnostics and the updater are not used at all,
        // from this instant: every outbound cloud gate follows the connection mode.
        self.sync_cloud_gates();
        self.reset_entitlement_sync();
        self.session_restored = true;
        adopted
    }

    /// Joins one group: the name in the document, the credential only in the keychain.
    ///
    /// A group that is already joined is updated in place, and its kind is set to the one this
    /// credential really is — a legacy token replacing a password must not keep the old label.
    fn store_group(&mut self, name: &str, secret: &str, kind: GroupSecretKind) {
        let reference = secret_reference(SecretScope::Group, "", name);
        self.io.write_secret(&reference, secret);
        self.secrets.insert(reference, secret.to_owned());
        match self.store.groups.iter_mut().find(|group| group.name == name) {
            Some(existing) => existing.kind = kind,
            None => self.store.groups.push(StoredGroup {
                name: name.to_owned(),
                kind,
            }),
        }
        self.report_local_groups();
    }

    /// Writes one service invite: its group credential and one direct row. Returns whether the row
    /// already existed (a re-import that replaced the secret).
    fn apply_service(&mut self, row: &ServiceInviteRow) -> bool {
        // The credential halves are mutually exclusive in the codec: a derived group password, or
        // the legacy token every client of the group shares.
        if let (Some(group), Some(password)) = (row.group.as_deref(), row.password.as_deref()) {
            self.store_group(group, password, GroupSecretKind::Password);
        } else if let Some(token) = row.group_token.as_deref() {
            let reference = secret_reference(SecretScope::ControlPlane, "", "");
            self.io.write_secret(&reference, token);
            self.secrets.insert(reference, token.to_owned());
        }

        let id = DirectConnection::make_id(&row.server.node_id, &row.service);
        let existing = self.store.direct.iter().any(|connection| connection.id == id);
        if !existing {
            self.store.direct.push(DirectConnection {
                id: id.clone(),
                service: row.service.clone(),
                // A code carries no kind: a service invite is a tcp service, the same default the
                // Tauri client used. An ssh forward has a user and a keepalive, so it is added by
                // hand.
                kind: ServiceKind::Tcp,
                target_node_id: row.server.node_id.clone(),
                local_bind: row
                    .bind
                    .clone()
                    .unwrap_or_else(|| default_local_bind(&row.service, ServiceKind::Tcp)),
                user: None,
                keepalive_secs: None,
                created_at: 0,
            });
        } else if let Some(bind) = row.bind.as_deref() {
            // A re-import keeps the address this user already chose: a running tunnel may be bound
            // to it, and the code's suggestion is only a suggestion.
            let _ = bind;
        }
        // The consumer pipeline reads a row's secret from the keychain, not from the document.
        let reference = secret_reference(SecretScope::Consume, &id, &row.service);
        match row.secret.as_deref() {
            Some(secret) => {
                self.io.write_secret(&reference, secret);
                self.secrets.insert(reference, secret.to_owned());
            }
            None => {
                // A derived-group code may omit the per-service secret: the group `data_key` is
                // the key, so the row carries none.
                self.secrets.remove(&reference);
                self.io.delete_secret(&reference);
            }
        }
        self.set_enabled(&service_key(&id, &row.service), true);
        existing
    }

    /// The TOFU warning the engine reported, if one is outstanding.
    pub fn tofu_warning(&self) -> Option<&TofuWarning> {
        self.tofu.as_ref()
    }

    /// Takes the engine's TOFU verdict into this state. Returns whether anything changed.
    pub fn sync_tofu(&mut self) -> bool {
        let mut changed = false;
        if let Some((url, cached, candidate)) = self.engine.take_tofu_mismatch() {
            if self.tofu.as_ref() != Some(&TofuWarning {
                url: url.clone(),
                cached: cached.clone(),
                candidate: candidate.clone(),
            }) {
                tracing::warn!(
                    "control plane identity changed for {url}: pinned {cached}, offered {candidate}"
                );
            }
            changed |= self.tofu.as_ref() != Some(&TofuWarning {
                url: url.clone(),
                cached: cached.clone(),
                candidate: candidate.clone(),
            });
            self.tofu = Some(TofuWarning {
                url,
                cached,
                candidate,
            });
        }
        changed
    }

    /// Accepts the fingerprint the warning named: the engine pins it and reconnects.
    ///
    /// The decision, not the work: the engine thread fetches the document, checks it still offers
    /// the approved identity, writes `server-cache.json` and restarts.
    pub fn trust_server(&mut self) {
        let Some(warning) = self.tofu.clone() else {
            return;
        };
        tracing::info!(
            "trusting {} pinned to {}",
            warning.url,
            warning.candidate
        );
        self.engine.trust_server(warning.url, warning.candidate);
    }

    /// Dismisses the warning without pinning anything. The engine stays stopped, and the next start
    /// reports the mismatch again — the state is unchanged, only the card is out of the way.
    pub fn dismiss_tofu_warning(&mut self) {
        tracing::info!("dismissed the server identity warning");
        self.tofu = None;
        self.engine.dismiss_tofu_mismatch();
    }

    // --- Account (meshly-web) -----------------------------------------------------------------

    /// The session, as the last probe settled it.
    pub fn session(&self) -> &Session {
        self.net.session()
    }

    /// Where the browser handoff is.
    pub fn sign_in_phase(&self) -> &SignInPhase {
        self.net.sign_in_phase()
    }

    /// The devices meshly.example knows about, for the Devices page.
    pub fn devices(&self) -> &[Device] {
        self.net.devices()
    }

    /// The read-only manual groups `meshly-web` reports this account reported.
    pub fn groups(&self) -> &[meshly_net::GroupRow] {
        self.net.groups()
    }

    /// The last call's failure, in the words the account blocks show.
    pub fn account_error(&self) -> Option<String> {
        self.net.error().map(ToString::to_string)
    }

    /// The keychain reference the session cookie is filed under.
    pub fn session_secret(&self) -> Option<&str> {
        self.secret(&session_reference())
    }

    /// Opens the browser and starts the loopback handoff. Nothing in this app draws a password
    /// field: sign-in happens where the password and the OAuth consent live.
    pub fn start_sign_in(&mut self) {
        tracing::info!("starting browser sign-in");
        self.register_notice = None;
        // A 401 during a renewal arms a cooldown for `(email, node_id)`. Signing in again is the
        // user saying the session is fresh, so the same account must be allowed to mint at once
        // instead of waiting out the previous attempt's minute.
        self.reset_entitlement_sync();
        self.telemetry.usage(usage::SIGNIN_START);
        self.telemetry_timing.signin = Some(Instant::now());
        self.net.sign_in();
    }

    /// Starts the engine and starts the `engine.start` stopwatch. Every caller (the Apply button,
    /// the tray, the Overview card) goes through these two so the duration is measured once.
    pub fn start_engine(&mut self) {
        tracing::info!("starting engine");
        // Whatever starts the engine — this button, the tray, Apply & Start, the launch itself —
        // the launch-time decision is now made, so a late `SecretsReady` cannot start it again.
        self.auto_start_done = true;
        // A start that is not Apply & Start has to hand the engine the document's config first:
        // `auto_start = false`, or a Start pressed before the keychain answered, would otherwise
        // start with `EngineConfig::default()` — `ServerTarget::Official` and no services, which
        // in self-hosted mode is the wrong server entirely.
        if !self.engine.is_running() {
            self.engine.configure(self.engine_config());
        }
        self.telemetry.usage(usage::ENGINE_START);
        self.telemetry_timing.engine_start = Some(Instant::now());
        self.engine.start();
    }

    /// Stops the engine.
    pub fn stop_engine(&mut self) {
        tracing::info!("stopping engine");
        // Stopping before the secrets landed is a decision too: auto-start must not undo it.
        self.auto_start_done = true;
        self.telemetry.usage(usage::ENGINE_STOP);
        self.telemetry_timing.engine_start = None;
        self.engine.stop();
    }

    /// Stops the engine for process exit, waiting at most `timeout` for the endpoint and local
    /// ports to be released. Quit/relaunch only; the frame thread otherwise stays asynchronous.
    pub fn stop_engine_blocking(&mut self, timeout: Duration) -> bool {
        tracing::info!("stopping engine for exit");
        self.auto_start_done = true;
        self.telemetry.usage(usage::ENGINE_STOP);
        self.telemetry_timing.engine_start = None;
        self.engine.stop_blocking(timeout)
    }

    /// Applies the document's service tables and starts the engine: Apply & Start.
    pub fn apply_and_start(&mut self) {
        self.apply();
        self.telemetry.usage(usage::ENGINE_START);
        self.telemetry_timing.engine_start = Some(Instant::now());
    }

    /// Abandons a handoff that is waiting for the browser.
    pub fn cancel_sign_in(&mut self) {
        tracing::info!("cancelling sign-in");
        self.net.cancel_sign_in();
    }

    /// Points the browser at the login URL again (a closed tab, the wrong browser).
    pub fn reopen_sign_in(&mut self) {
        tracing::info!("reopening the sign-in browser");
        self.net.reopen();
    }

    /// Signs out on the server, drops the jar and erases the stored cookie.
    ///
    /// The cloud rows and the devices list go with the session; the switches in
    /// `enabled-services` stay, keyed by `serviceKey`, so signing back in restores the same rows.
    pub fn sign_out(&mut self) {
        tracing::info!("signing out");
        self.register_notice = None;
        self.device_notice = None;
        self.close_device_editing();
        self.reset_entitlement_sync();
        self.clear_entitlement();
        self.telemetry.usage(usage::SIGNOUT);
        self.telemetry_timing.signin = None;
        self.net.sign_out();
    }

    /// Whether a silent entitlement renewal is on the wire right now.
    pub fn entitlement_refreshing(&self) -> bool {
        self.entitlement_in_flight
    }

    /// Forgets the current sync: the cooldown, the in-flight flag and the key it was about. Used
    /// when the session, the account or the device changes — and by a manual Refresh, which is the
    /// retry affordance a failed mint leaves the user.
    fn reset_entitlement_sync(&mut self) {
        self.entitlement_key = None;
        self.entitlement_in_flight = false;
        self.entitlement_retry_at = None;
    }

    /// Keeps one entitlement token in the keychain for the signed-in account and this device.
    ///
    /// Returns whether a mint went out. `now_unix` is the wall clock the token's `expires_at` is
    /// measured against and `now` is the monotonic clock the retry cooldown runs on — passing both
    /// is what makes the renewal window and the backoff testable without a network or a sleep.
    ///
    /// The two clocks answer different questions on purpose: a token expiring is a fact about the
    /// server's clock, while "may I ask again yet" is a fact about this process's patience.
    pub fn sync_entitlement_at(&mut self, now_unix: i64, now: Instant) -> bool {
        // Self-hosted means no official traffic at all, including this one.
        if !self.store.connection.uses_cloud() {
            return false;
        }
        let Some(account) = self.net.session().account() else {
            return false;
        };
        let Some(node) = self.engine.node_id().map(|id| id.as_str().to_owned()) else {
            return false;
        };
        let key = (account.email.clone(), node.clone());
        if self.entitlement_key.as_ref() != Some(&key) {
            // A different account or a different device is a different question: the old cooldown
            // was about something that no longer applies.
            self.entitlement_key = Some(key);
            self.entitlement_in_flight = false;
            self.entitlement_retry_at = None;
        }
        if self.entitlement_in_flight {
            return false;
        }
        if !self.entitlement_needs_mint(now_unix, &node) {
            return false;
        }
        if self.entitlement_retry_at.is_some_and(|at| now < at) {
            return false;
        }
        self.entitlement_retry_at = None;
        self.entitlement_in_flight = true;
        self.entitlement_settled_seen = self.net.mint_settled();
        self.net.mint_token(node);
        true
    }

    /// Whether the token held is for this device and far enough from expiry.
    fn entitlement_needs_mint(&self, now_unix: i64, node: &str) -> bool {
        // A token expiring within the renewal window is renewed before it lapses.
        match self.net.entitlement() {
            None => true,
            Some(row) => {
                row.node_id != node
                    || row.expires_at <= now_unix.saturating_add(ENTITLEMENT_RENEW_WINDOW_SECS)
            }
        }
    }

    /// The mint that was on the wire has answered.
    ///
    /// The cooldown clears only when the token in hand now satisfies the renewal check for this
    /// device — not merely when a token exists. `sync_entitlement_at` mints when the token expires
    /// within the window, so a still-expiring token (a transient renewal failure that preserved it,
    /// or a server issuing short-lived tokens) would otherwise be "settled" by a `None` cooldown
    /// and asked for again on the very next frame, sixty times a second.
    pub(crate) fn settle_entitlement_mint(&mut self, now_unix: i64, now: Instant) {
        self.entitlement_in_flight = false;
        let satisfied = self
            .engine
            .node_id()
            .is_some_and(|id| !self.entitlement_needs_mint(now_unix, id.as_str()));
        self.entitlement_retry_at = if satisfied {
            None
        } else {
            Some(now + ENTITLEMENT_RETRY_COOLDOWN)
        };
    }

    /// Asks meshly.example again for the session, the devices and the cloud rows.
    pub fn refresh_account(&mut self) {
        // A manual Refresh is also the retry affordance after a transient mint failure or a plan
        // upgrade, so forget the "already asked" marker and let `sync_net` mint again.
        self.reset_entitlement_sync();
        self.net.refresh();
    }

    /// Registers this Host under the name typed on the Devices page. The NodeID is the engine's
    /// own, never re-typed: the identity the engine loaded is the one the engine dials with.
    pub fn register_host(&mut self) -> bool {
        self.register_notice = None;
        let Some(node) = self.engine.node_id().map(|id| id.as_str().to_owned()) else {
            let message = t!("devices.register.node.missing").to_owned();
            tracing::warn!("{message}");
            self.register_notice = Some(message);
            return false;
        };
        let name = trimmed(&self.forms.register_name);
        if name.is_empty() {
            let message = t!("devices.register.name.required").to_owned();
            tracing::warn!("{message}");
            self.register_notice = Some(message);
            return false;
        }
        self.net.register(name, node);
        true
    }

    /// The longest device name the server accepts (`registerDevice`'s rule, mirrored so a rename
    /// is refused here with a sentence instead of a round trip that answers `name`).
    pub const DEVICE_NAME_MAX: usize = 64;

    /// Opens the inline rename field for one device.
    ///
    /// Opening one closes a pending delete confirmation and the other rows' editors: a name being
    /// typed and a removal being confirmed for the same account is two answers to one question.
    pub fn start_rename_device(&mut self, id: &str, current_name: &str) {
        self.device_notice = None;
        self.device_delete_confirm = None;
        self.device_rename = Some(id.to_owned());
        self.device_rename_input = TextEdit::new(current_name.to_owned());
    }

    pub fn cancel_rename_device(&mut self) {
        self.device_rename = None;
    }

    /// Saves the name in the field. `false` when nothing was sent: a name the server would refuse,
    /// a name the row already has, or a row that is gone.
    ///
    /// The server owns the rule, and this repeats it so an obviously bad name is answered with a
    /// sentence in the section instead of a round trip that says `name` in JSON.
    pub fn submit_rename_device(&mut self) -> bool {
        self.device_notice = None;
        let Some(id) = self.device_rename.clone() else {
            return false;
        };
        let name = trimmed(&self.device_rename_input);
        if name.is_empty() || name.chars().count() > Self::DEVICE_NAME_MAX {
            let message = t!("devices.rename.invalid").to_owned();
            tracing::warn!("{message}");
            self.device_notice = Some(message);
            return false;
        }
        let current = self
            .devices()
            .iter()
            .find(|device| device.id == id)
            .map(|device| device.name.clone());
        match current {
            // The row left the list under the editor (a refresh, a delete elsewhere): close
            // instead of renaming something that is no longer drawn.
            None => {
                self.device_rename = None;
                false
            }
            // The name is what the row already says: nothing to send, and closing is the whole
            // answer. `false` so a caller can tell this from a rename that went out.
            Some(current) if current == name => {
                self.device_rename = None;
                false
            }
            Some(_) => {
                self.net.rename_device(id, name);
                self.device_rename = None;
                self.device_pending = true;
                true
            }
        }
    }

    /// Asks for a confirmation before a removal. The first press never deletes anything.
    pub fn request_delete_device(&mut self, id: &str) {
        self.device_notice = None;
        self.device_rename = None;
        self.device_delete_confirm = Some(id.to_owned());
    }

    pub fn cancel_delete_device(&mut self) {
        self.device_delete_confirm = None;
    }

    /// Removes the device the confirmation is about. `false` when there was nothing to confirm.
    pub fn confirm_delete_device(&mut self) -> bool {
        self.device_notice = None;
        let Some(id) = self.device_delete_confirm.take() else {
            return false;
        };
        self.net.delete_device(id);
        self.device_pending = true;
        true
    }

    /// Drops any in-progress rename and any pending deletion, with no notice: used where the whole
    /// page is going away (a sign-out, a mode switch), not where one action finished.
    pub fn close_device_editing(&mut self) {
        self.device_rename = None;
        self.device_delete_confirm = None;
        self.device_pending = false;
    }

    /// Whether this row is the machine the app is running on.
    ///
    /// Both sides are the canonical 64-character lowercase hex NodeID — the engine's own identity
    /// and the one `/api/me/devices` stored — so equality is the whole test. Only a running engine
    /// knows its NodeID, which is the honest answer: before it starts, the app does not know who
    /// it is, and nothing is warned about.
    pub fn is_current_host_device(&self, device: &Device) -> bool {
        self.engine
            .node_id()
            .is_some_and(|node| node.as_str() == device.node_id.as_str())
    }

    /// Closes the Devices page's editing state when its row is no longer in the list.
    ///
    /// One check covers all four ways a row can go: a delete the server accepted, a session that
    /// expired (the list is emptied in the same batch), a self-hosted switch, and a refresh that
    /// dropped it. An editor or a confirmation must never outlive the row it is about.
    fn reconcile_device_editing(&mut self) -> bool {
        let devices = self.net.devices();
        let rename_orphaned = self
            .device_rename
            .as_ref()
            .is_some_and(|id| !devices.iter().any(|device| &device.id == id));
        let confirm_orphaned = self
            .device_delete_confirm
            .as_ref()
            .is_some_and(|id| !devices.iter().any(|device| &device.id == id));
        if !rename_orphaned && !confirm_orphaned {
            return false;
        }
        self.close_device_editing();
        true
    }

    /// Moves the net thread's news into this state: the session cookie into the keychain, the cloud
    /// rows into [`State::cloud`], a registration into [`State::register_notice`].
    ///
    /// Called from [`poll`], so it runs between frames and does no I/O of its own: both writes go
    /// out as jobs to the store worker.
    pub fn sync_net(&mut self) -> bool {
        let mut changed = self.net.poll();
        let signed_in_event = self.net.take_signed_in_event();
        if signed_in_event {
            // A handoff, a restored cookie or a refresh just answered with a session: the web's
            // read-only group list is rebuilt from what this desktop reports.
            self.report_local_groups();
        }
        // A mint that was on the wire has answered: a token, an empty answer, an expired session or
        // a transient failure each settle exactly one attempt.
        if self.entitlement_in_flight && self.net.mint_settled() != self.entitlement_settled_seen {
            self.settle_entitlement_mint(unix_now(), Instant::now());
            changed = true;
        }
        if let Some(cookie) = self.net.take_cookie() {
            let reference = session_reference();
            match cookie {
                Some(header) => {
                    tracing::info!("session cookie updated");
                    self.secrets.insert(reference.clone(), header.clone());
                    self.io.write_secret(&reference, &header);
                }
                None => {
                    tracing::info!("session cookie cleared");
                    self.secrets.remove(&reference);
                    self.io.delete_secret(&reference);
                }
            }
            changed = true;
        }
        let cloud: Vec<CloudRow> = self.net.services().iter().map(cloud_row).collect();
        if cloud != self.cloud {
            self.cloud = cloud;
            // A row that just arrived may already have a secret in the keychain (shared out of
            // band); the read is a job, and it is what makes the row usable without a click.
            let references = self.secret_references();
            self.io.read_secrets(references);
            changed = true;
        }
        if let Some(id) = self.net.take_registered() {
            tracing::info!("device registered: {id}");
            self.register_notice = Some(tf!("devices.register.done", "id" => id));
            self.forms.register_name.text.clear();
            changed = true;
        }
        if let Some((_, name)) = self.net.take_device_renamed() {
            tracing::info!("device renamed to {name}");
            self.device_pending = false;
            self.device_notice = Some(tf!("devices.rename.done", "name" => name));
            changed = true;
        }
        if self.net.take_device_deleted().is_some() {
            tracing::info!("device removed");
            self.device_pending = false;
            self.device_notice = Some(t!("devices.delete.done").to_owned());
            changed = true;
        }
        // A mutation that answered with an error never produces one of the events above, so its
        // failure is the section's line instead — read from the device call's own channel, so a
        // refresh or a mint that failed meanwhile is not reported as this rename's reason.
        if let Some(error) = self.net.take_device_error() {
            tracing::warn!("device change failed: {error}");
            self.device_pending = false;
            self.device_notice = Some(error.to_string());
            changed = true;
        }
        // An expired session empties the device list, so any editor or confirmation left for a row
        // that is no longer drawn would be answering a question about nothing.
        if self.net.session_expired()
            && (self.device_pending
                || self.device_rename.is_some()
                || self.device_delete_confirm.is_some())
        {
            self.close_device_editing();
            changed = true;
        }
        changed |= self.reconcile_device_editing();
        if let Some(entitlement) = self.net.take_entitlement_update() {
            let token = match entitlement {
                Some(token) => {
                    let reference = entitlement_reference();
                    self.secrets.insert(reference.clone(), token.clone());
                    self.io.write_secret(&reference, &token);
                    Some(token)
                }
                None => {
                    self.clear_entitlement();
                    None
                }
            };
            // An already-running engine keeps its config until the next Apply. A sign-in (or
            // sign-out) must take effect immediately, but only the auth token may change here:
            // preserve the control plane, joined groups and the services the running engine has,
            // so unsaved form edits are not swept into the restart.
            if self.engine.is_running()
                && self.store.connection.uses_cloud()
                && self.engine.config().auth_token != token
            {
                let services = self.engine.config().services.clone();
                let mut config = self.engine.config().clone();
                config.auth_token = token;
                self.engine.configure(config);
                self.engine.apply_services(services);
            }
            changed = true;
        }
        // Keep the token current in the background. Never in a capture, a script or a test: those
        // draw and assert, and a mint is a network call to the official deployment.
        if unattended_network_allowed() {
            changed |= self.sync_entitlement_at(unix_now(), Instant::now());
        }
        changed
    }

    // --- Diagnostics telemetry ----------------------------------------------------------------

    /// Turns the frame-to-frame transitions `poll` has just observed into telemetry events.
    ///
    /// This is the whole wiring: `crates/engine` is untouched, and every duration is read off a
    /// timestamp the engine already publishes or an `Instant` this state took when it queued the
    /// command. Nothing here blocks, awaits or allocates an identifier — a detail string is the
    /// only free text, and the telemetry crate scrubs it before it is queued.
    pub fn sync_telemetry(
        &mut self,
        phase_before: &Phase,
        control_before: ControlPhase,
        signin_before: &SignInPhase,
    ) -> bool {
        if !self.telemetry.is_enabled() {
            self.telemetry_timing = TelemetryTiming::default();
            return false;
        }

        // `store.load`, deferred from `State::new` so the session event goes out first.
        if let Some((ms, ok)) = self.telemetry_timing.store_load.take() {
            self.telemetry.timing(Timing::StoreLoad, ms, ok, None);
        }

        // `engine.start`: from the app's Start (or Apply & Start) to the engine being up.
        if let Some(started) = self.telemetry_timing.engine_start {
            match self.engine.phase().clone() {
                Phase::Running { .. } => {
                    self.telemetry.timing(Timing::EngineStart, elapsed_ms(started), true, None);
                    self.telemetry_timing.engine_start = None;
                }
                Phase::Failed(message) => {
                    self.telemetry.timing(Timing::EngineStart, elapsed_ms(started), false, None);
                    // No detail: `meshly-core`'s prose can carry a service name.
                    self.telemetry.error(ErrorSrc::EngineControl, control_code(&message), String::new());
                    self.telemetry_timing.engine_start = None;
                }
                _ => {}
            }
        }

        // `control.register`: the first Registering snapshot to the first Registered one.
        let control_now = self.engine.status().control.phase;
        if control_now != control_before {
            match control_now {
                ControlPhase::Registering => {
                    self.telemetry_timing
                        .control_register
                        .get_or_insert_with(Instant::now);
                }
                ControlPhase::Registered => {
                    if let Some(started) = self.telemetry_timing.control_register.take() {
                        self.telemetry.timing(Timing::ControlRegister, elapsed_ms(started), true, None);
                    }
                }
                ControlPhase::Reconnecting => {
                    self.telemetry_timing.control_register = None;
                    // `last_error` is meshly-core's own prose, which names services. The code is
                    // the whole signal for an engine error; no free text goes out.
                    self.telemetry.error(ErrorSrc::EngineControl, ErrorCode::Reconnecting, String::new());
                }
                _ => {}
            }
        }

        // `consumer.dial`: the engine publishes both timestamps, so the duration is its own.
        for (service, row) in &self.engine.status().consumers {
            if let Some(success) = row.last_success_at_ms
                && self.telemetry_timing.dial_seen.get(service) != Some(&success)
            {
                self.telemetry_timing.dial_seen.insert(service.clone(), success);
                if let Some(attempt) = row.last_attempt_at_ms
                    && success >= attempt
                {
                    let via = match row.transport {
                        Some(meshly_engine::Transport::Direct) => Some(Via::Direct),
                        Some(meshly_engine::Transport::Relay) => Some(Via::Relay),
                        None => None,
                    };
                    let ms = u64::try_from(success - attempt).unwrap_or(u64::MAX);
                    self.telemetry.timing(Timing::ConsumerDial, ms, true, via);
                }
            }
            if row.phase == ConsumerPhase::Failed {
                if self.telemetry_timing.failed_consumers.insert(service.clone()) {
                    let detail = row.last_error.clone().unwrap_or_default();
                    // The message picks the code; it is never sent (a service name lives in it).
                    self.telemetry.error(
                        ErrorSrc::EngineConsumer,
                        consumer_code(&detail),
                        String::new(),
                    );
                }
            } else {
                self.telemetry_timing.failed_consumers.remove(service);
            }
        }

        // `signin.handoff`: the loopback round-trip, from Sign in to a session (or a failure).
        let signin_now = self.net.sign_in_phase().clone();
        if &signin_now != signin_before {
            match &signin_now {
                SignInPhase::Failed(reason) => {
                    if let Some(started) = self.telemetry_timing.signin.take() {
                        self.telemetry.timing(Timing::SigninHandoff, elapsed_ms(started), false, None);
                        self.telemetry.usage(usage::SIGNIN_FAIL);
                    }
                    let code = if reason.to_ascii_lowercase().contains("unauthor")
                        || reason.contains("401")
                    {
                        ErrorCode::Unauthorized
                    } else {
                        ErrorCode::Transport
                    };
                    self.telemetry.error(ErrorSrc::Net, code, reason.clone());
                }
                SignInPhase::Idle if self.net.session().signed_in() => {
                    if let Some(started) = self.telemetry_timing.signin.take() {
                        self.telemetry.timing(Timing::SigninHandoff, elapsed_ms(started), true, None);
                        self.telemetry.usage(usage::SIGNIN_OK);
                    }
                }
                _ => {}
            }
        }

        // An ordinary API failure (`meshly-net`'s own message), once per distinct message.
        if let Some(error) = self.net.error() {
            let message = error.to_string();
            if self.telemetry_timing.last_net_error.as_deref() != Some(message.as_str()) {
                let code = match error {
                    ApiError::Unauthorized => ErrorCode::Unauthorized,
                    ApiError::Status(_) => ErrorCode::HttpStatus,
                    ApiError::Refused { .. } => ErrorCode::Refused,
                    ApiError::Transport(_) => ErrorCode::Transport,
                    ApiError::Decode(_) => ErrorCode::Decode,
                };
                self.telemetry.error(ErrorSrc::Net, code, message.clone());
                self.telemetry_timing.last_net_error = Some(message);
            }
        } else {
            self.telemetry_timing.last_net_error = None;
        }

        // The updater's phase is a mirror, so a failure is reported when its message changes.
        if let meshly_updater::UpdatePhase::Failed { message, .. } = self.updater.phase() {
            if self.telemetry_timing.last_updater_error.as_deref() != Some(message.as_str()) {
                self.telemetry.error(ErrorSrc::Updater, updater_code(message), message.clone());
                self.telemetry_timing.last_updater_error = Some(message.clone());
            }
        } else {
            self.telemetry_timing.last_updater_error = None;
        }

        // The engine's phase being `Failed` is an error too; `phase_before` keeps it to the
        // transition, the same rule the notification uses.
        if matches!(self.engine.phase(), Phase::Failed(_))
            && !matches!(phase_before, Phase::Failed(_))
            && let Phase::Failed(message) = self.engine.phase()
        {
            // Code only, again: `Phase::Failed` is meshly-core's prose.
            self.telemetry
                .error(ErrorSrc::EngineControl, control_code(message), String::new());
        }
        // Nothing here changes a pixel: the log gets a line only when a batch is dropped.
        false
    }

    // --- Web origin (Preferences) ----------------------------------------------------------

    /// The origin the account surfaces talk to, as the Connection card shows it: the user's
    /// override, else the build's default. One string, and the same one [`State::with_store`]
    /// pointed the net client at.
    pub fn web_origin(&self) -> String {
        match self.store.connection.web_url_override.as_deref() {
            Some(url) => Endpoint::new(url).normalized().to_owned(),
            None => Endpoint::default().normalized().to_owned(),
        }
    }

    /// The discovery URL the control plane resolves from: the official override, the self-hosted
    /// one, or the build's default (which is what an empty official target means).
    pub fn server_origin(&self) -> String {
        let connection = &self.store.connection;
        match connection.mode {
            ConnectionMode::Official => connection
                .server_url_override
                .clone()
                .unwrap_or_else(meshly_engine::default_server_url),
            ConnectionMode::SelfHosted => connection
                .self_hosted
                .url
                .clone()
                .unwrap_or_else(|| t!("preferences.connection.node_only").to_owned()),
        }
    }

    // --- Logs (Preferences) -------------------------------------------------------------------

    /// Appends records to the ring, dropping the oldest past [`LOG_CAPACITY`].
    ///
    /// The version bumps only when the front is dropped: a pure append below the cap keeps the
    /// existing keys in order, so Rune takes the append-only virtual-row fast path.
    pub fn push_logs(&mut self, records: impl IntoIterator<Item = LogRecord>) {
        for record in records {
            if self.logs.len() == LOG_CAPACITY {
                self.logs.pop_front();
                self.logs_version = self.logs_version.wrapping_add(1);
            }
            self.logs.push_back(record);
        }
    }

    /// Opens the log dialog lazily: clear stale rows, mark loading, and ask the writer actor for a
    /// disk backfill plus live stream. `--scene logs` sets its fixture directly instead.
    pub fn open_logs(&mut self) {
        self.logs_open = true;
        self.logs.clear();
        self.logs_version = self.logs_version.wrapping_add(1);
        self.logs_file_error = None;
        self.logs_skipped_files.clear();
        self.logs_capture_error = meshly_engine::logs::capture_error();
        self.logs_loading = true;
        self.logs_viewer = None;
        self.logs_viewer_generation = self.logs_generation;
        let waker = self.waker.clone().unwrap_or_else(|| {
            std::sync::Arc::new(|| {}) as Waker
        });
        self.logs_viewer = Some(meshly_engine::logs::open_viewer(waker, LOG_CAPACITY));
    }

    /// Closes the log dialog and drops its viewer immediately, so log activity causes no UI work.
    pub fn close_logs(&mut self) {
        self.logs_open = false;
        self.logs.clear();
        self.logs_version = self.logs_version.wrapping_add(1);
        self.logs_generation = self.logs_generation.wrapping_add(1);
        self.logs_loading = false;
        self.logs_file_error = None;
        self.logs_skipped_files.clear();
        self.logs_capture_error = None;
        self.logs_viewer = None;
        meshly_engine::logs::close_viewer();
    }

    pub fn clear_logs(&mut self) {
        let reopen = self.logs_viewer.is_some();
        self.logs.clear();
        self.logs_version = self.logs_version.wrapping_add(1);
        self.logs_generation = self.logs_generation.wrapping_add(1);
        meshly_engine::logs::clear_viewer();
        if reopen {
            // Reopen on the cleared baseline: the old `Viewer` (and its live channel, which already
            // holds records the writer queued before the clear) dies, and the new snapshot reads
            // from the advanced watermark with the loading state the dialog already knows.
            meshly_engine::logs::close_viewer();
            self.open_logs();
        }
    }

    /// Drains the active viewer only while the dialog is open. Returns `true` only when something
    /// actually arrived, so a closed dialog never repaints for log activity.
    fn sync_logs(&mut self) -> bool {
        if !self.logs_open {
            return false;
        }
        let (snapshot, records) = match self.logs_viewer.as_ref() {
            Some(viewer) => (viewer.try_snapshot(), viewer.try_records()),
            None => (None, Vec::new()),
        };
        let mut changed = false;
        if let Some(snapshot) = snapshot {
            if self.logs_viewer_generation == self.logs_generation {
                self.logs.clear();
                self.logs_version = self.logs_version.wrapping_add(1);
                self.logs_loading = false;
                self.logs_file_error = snapshot.file_error;
                self.logs_skipped_files = snapshot.skipped_files;
                self.push_logs(snapshot.records);
                changed = true;
            } else if self.logs_loading {
                self.logs_loading = false;
                changed = true;
            }
        }
        if !records.is_empty() {
            self.push_logs(records);
            changed = true;
        }
        changed
    }

    /// Everything the dialog holds, as the copy button puts it on the clipboard, in the same
    /// single-line format the rolling file uses.
    pub fn logs_text(&self) -> String {
        let mut out = String::new();
        for entry in &self.logs {
            out.push_str(&meshly_engine::logs::format_file_line(entry));
        }
        out
    }

    // --- Shell --------------------------------------------------------------------------------

    /// The sidebar's collapse toggle, which is also ⌘B. Nothing else changes: the page the keyboard
    /// is in keeps its state, so collapsing the sidebar never loses a half-typed form.
    pub fn toggle_sidebar(&mut self) {
        self.sidebar.toggle();
    }

    // --- Control plane (Preferences) ---------------------------------------------------------

    /// The control plane the engine should join, in the engine's own types.
    ///
    /// Official needs nothing: meshly-core resolves it from the build's default discovery URL, so
    /// a fresh install starts and registers with no NodeID anywhere. Self-hosted is whatever the
    /// document holds — URL, NodeID, dial hints — and the engine validates it.
    pub fn server_target(&self) -> ServerTarget {
        match self.store.connection.mode {
            ConnectionMode::Official => ServerTarget::Official {
                url_override: self
                    .store
                    .connection
                    .server_url_override
                    .clone()
                    .filter(|url| !url.trim().is_empty()),
                // A region selects among the official document's servers; nothing in the UI sets
                // one yet, and an empty string would be a validation error.
                region: None,
            },
            ConnectionMode::SelfHosted => {
                let self_hosted = &self.store.connection.self_hosted;
                ServerTarget::SelfHosted {
                    url: self_hosted
                        .url
                        .clone()
                        .filter(|url| !url.trim().is_empty()),
                    node_id: self_hosted
                        .node_id
                        .clone()
                        .filter(|node| !node.trim().is_empty()),
                    addrs: self_hosted.addrs.clone(),
                    relay_url: self_hosted
                        .relay_url
                        .clone()
                        .filter(|url| !url.trim().is_empty()),
                }
            }
        }
    }

    /// The legacy single group token, when the server still hands one out. `[[join]]` groups
    /// supersede it, and meshly-core refuses to mix the two.
    pub fn legacy_group_token(&self) -> Option<String> {
        self.secret(&secret_reference(SecretScope::ControlPlane, "", ""))
            .filter(|token| !token.is_empty())
            .map(str::to_owned)
    }

    /// The connection as the engine reports it: the mode from the config, plus whatever
    /// meshly-core resolved (source, trust, effective identity).
    pub fn connection(&self) -> ConnectionStatus {
        self.engine.status().connection.clone()
    }

    /// The mode the document says.
    pub fn connection_mode(&self) -> ConnectionMode {
        self.store.connection.mode
    }

    /// The local manual groups to report to the web: name plus redacted prefix only.
    ///
    /// The prefix comes from the engine's own `JoinedGroup` derivation, so this crate never names
    /// meshly-core. A legacy token group has no derived prefix and is omitted.
    fn reported_groups(&self) -> Vec<ReportedGroup> {
        self.joined_groups()
            .into_iter()
            .filter_map(|group| {
                group
                    .reported_scope_key_prefix()
                    .map(|prefix| ReportedGroup {
                        name: group.name,
                        scope_key_prefix: prefix,
                    })
            })
            .collect()
    }

    /// Queues the local manual group report when a real signed-in account exists.
    ///
    /// Best-effort: an offline network, an unauthenticated session or a failed report never blocks
    /// the frame thread and never touches the local document or keychain.
    fn report_local_groups(&mut self) {
        if !self.group_reports_allowed
            || !self.store.connection.uses_cloud()
            || !self.net.session().signed_in()
        {
            return;
        }
        self.net.report_groups(self.reported_groups());
    }

    /// The joined groups, credentials resolved from the keychain.
    pub fn joined_groups(&self) -> Vec<JoinedGroup> {
        self.store
            .groups
            .iter()
            .filter_map(|group| {
                let secret = self.secret(&secret_reference(SecretScope::Group, "", &group.name))?;
                if secret.is_empty() {
                    return None;
                }
                let credential = match group.kind {
                    GroupSecretKind::Password => GroupCredential::Password(secret.to_owned()),
                    GroupSecretKind::Token => GroupCredential::Token(secret.to_owned()),
                };
                Some(JoinedGroup {
                    name: group.name.clone(),
                    credential,
                })
            })
            .collect()
    }

    /// The entitlement token the engine should present, if one is stored.
    pub fn entitlement_token(&self) -> Option<String> {
        self.secret(&entitlement_reference()).map(str::to_owned)
    }

    /// Adds a joined group: name in the document, secret only in the keychain.
    pub fn add_group(&mut self) -> bool {
        self.notice = None;
        let name = trimmed(&self.forms.group_name);
        let secret = trimmed(&self.forms.group_secret);
        if !is_valid_group_name(&name) {
            self.set_notice(t!("preferences.groups.error.name").to_owned());
            return false;
        }
        if self.store.groups.iter().any(|group| group.name == name) {
            self.set_notice(t!("preferences.groups.error.duplicate").to_owned());
            return false;
        }
        if secret.is_empty() {
            self.set_notice(t!("preferences.groups.error.secret").to_owned());
            return false;
        }
        let kind = if self.forms.group_kind == 1 {
            GroupSecretKind::Token
        } else {
            GroupSecretKind::Password
        };
        let reference = secret_reference(SecretScope::Group, "", &name);
        self.io.write_secret(&reference, &secret);
        self.secrets.insert(reference, secret);
        self.store.groups.push(StoredGroup { name, kind });
        self.forms.group_name.text.clear();
        self.forms.group_secret.text.clear();
        self.touch();
        self.report_local_groups();
        true
    }

    /// Removes one joined group and erases its keychain secret.
    pub fn remove_group(&mut self, index: usize) {
        if index >= self.store.groups.len() {
            return;
        }
        let group = self.store.groups.remove(index);
        let reference = secret_reference(SecretScope::Group, "", &group.name);
        self.secrets.remove(&reference);
        self.io.delete_secret(&reference);
        self.touch();
        self.report_local_groups();
    }

    fn clear_entitlement(&mut self) {
        let reference = entitlement_reference();
        self.secrets.remove(&reference);
        self.io.delete_secret(&reference);
    }

    // --- Connection (Preferences) -------------------------------------------------------------

    /// Switches between the official control plane and a self-hosted one.
    ///
    /// The two modes are mutually exclusive by construction: official resolves the identity by
    /// discovery and may use the account service; self-hosted names its own server and must not
    /// touch the official deployment at all (see [`Client::set_enabled`]). Switching to
    /// self-hosted therefore turns the net client off in the same frame, which is what cancels a
    /// pending handoff, forgets the cookie jar and stops every later call before it is sent.
    pub fn set_connection_mode(&mut self, mode: ConnectionMode) -> bool {
        if self.store.connection.mode == mode {
            return false;
        }
        tracing::info!("connection mode switched to {mode:?}");
        self.store.connection.mode = mode;
        self.notice = None;
        // A session belongs to the official deployment: leaving it drops the entitlement token,
        // the cloud rows and the stored cookie. They stay in the keychain only while signed in.
        match mode {
            ConnectionMode::SelfHosted => {
                self.device_notice = None;
                self.close_device_editing();
                self.reset_entitlement_sync();
                self.session_restored = true;
                self.cloud.clear();
                self.clear_entitlement();
            }
            ConnectionMode::Official => {
                self.session_restored = false;
            }
        }
        // The whole connection gate moves in one place: net, telemetry and the updater follow
        // `uses_cloud()`, so a self-hosted install never posts to the official deployment.
        self.sync_cloud_gates();
        if mode == ConnectionMode::Official {
            // The launch path, again: hand the stored cookie back if there is one, else probe.
            match self.session_secret().map(str::to_owned) {
                Some(cookie) => {
                    self.session_restored = true;
                    self.net.restore_cookie(cookie);
                }
                None => self.net.refresh(),
            }
        }
        self.worker = WorkerUrlState::Quiet;
        self.touch();
        true
    }

    /// Stores what the Connection card's fields say: the advanced overrides in official mode, the
    /// self-hosted server in self-hosted mode. Returns whether it was accepted.
    pub fn save_connection(&mut self) -> bool {
        self.notice = None;
        let mut connection = self.store.connection.clone();
        match connection.mode {
            ConnectionMode::Official => {
                let web = trimmed(&self.forms.connection_web);
                let server = trimmed(&self.forms.connection_server_url);
                let web = match self.checked_origin(t!("preferences.connection.error.web"), &web) {
                    Ok(origin) => origin,
                    Err(message) => {
                        self.set_notice(message);
                        self.worker = WorkerUrlState::Quiet;
                        return false;
                    }
                };
                let server = match self.checked_origin(t!("preferences.connection.error.server"), &server)
                {
                    Ok(origin) => origin,
                    Err(message) => {
                        self.set_notice(message);
                        self.worker = WorkerUrlState::Quiet;
                        return false;
                    }
                };
                connection.web_url_override = web;
                connection.server_url_override = server;
            }
            ConnectionMode::SelfHosted => {
                let url = trimmed(&self.forms.connection_url);
                let node = trimmed(&self.forms.connection_node);
                let url = match self.checked_origin(t!("preferences.connection.error.server"), &url) {
                    Ok(origin) => origin,
                    Err(message) => {
                        self.set_notice(message);
                        self.worker = WorkerUrlState::Quiet;
                        return false;
                    }
                };
                let node = if node.is_empty() {
                    None
                } else {
                    match normalize_node_id(&node) {
                        Some(node) => Some(node),
                        None => {
                            self.set_notice(t!("services.error.node").to_owned());
                            self.worker = WorkerUrlState::Quiet;
                            return false;
                        }
                    }
                };
                if url.is_none() && node.is_none() {
                    self.set_notice(t!("preferences.connection.error.empty").to_owned());
                    self.worker = WorkerUrlState::Quiet;
                    return false;
                }
                let mut addrs = Vec::new();
                for raw in trimmed(&self.forms.connection_addrs)
                    .split([',', ' '])
                    .filter(|raw| !raw.trim().is_empty())
                {
                    if !is_valid_addr(raw) {
                        self.set_notice(tf!(
                            "preferences.connection.error.addr",
                            "addr" => raw.trim().to_owned()
                        ));
                        self.worker = WorkerUrlState::Quiet;
                        return false;
                    }
                    addrs.push(raw.trim().to_owned());
                }
                let relay = trimmed(&self.forms.connection_relay);
                let relay = match self.checked_origin(t!("preferences.connection.error.relay"), &relay)
                {
                    Ok(origin) => origin,
                    Err(message) => {
                        self.set_notice(message);
                        self.worker = WorkerUrlState::Quiet;
                        return false;
                    }
                };
                connection.self_hosted = SelfHostedSettings {
                    url,
                    node_id: node,
                    addrs,
                    relay_url: relay,
                    label: connection.self_hosted.label.clone(),
                };
            }
        }
        self.store.connection = connection;
        tracing::info!(
            "control plane saved ({:?})",
            self.store.connection.mode
        );
        // The web origin follows the document in the same frame it changes: a different origin is
        // a different session, so the client drops its jar and the stored cookie goes with it.
        let endpoint = match self.store.connection.web_url_override.as_deref() {
            Some(url) => Endpoint::new(url),
            None => Endpoint::default(),
        };
        self.telemetry.set_base_url(endpoint.normalized().to_owned());
        self.net.set_endpoint(endpoint);
        self.reset_entitlement_sync();
        self.clear_entitlement();
        self.worker = WorkerUrlState::Saved;
        self.touch();
        self.apply();
        true
    }

    /// Returns to the official default: no overrides, no self-hosted server.
    pub fn clear_connection(&mut self) {
        tracing::info!("control plane reset to defaults");
        // A preference about this install, not about any server: switching back to official must
        // not silently re-arm a launch the user switched off.
        let auto_start = self.store.connection.auto_start;
        self.store.connection = ConnectionSettings {
            auto_start,
            ..ConnectionSettings::default()
        };
        self.forms.connection_web.text.clear();
        self.forms.connection_server_url.text.clear();
        self.forms.connection_url.text.clear();
        self.forms.connection_node.text.clear();
        self.forms.connection_addrs.text.clear();
        self.forms.connection_relay.text.clear();
        self.telemetry
            .set_base_url(Endpoint::default().normalized().to_owned());
        // Back to official: net, telemetry and the updater follow the Preferences row again.
        self.sync_cloud_gates();
        self.net.set_endpoint(Endpoint::default());
        self.reset_entitlement_sync();
        self.worker = WorkerUrlState::Reset;
        self.session_restored = false;
        self.touch();
    }

    /// A URL field, with the reason it was refused shown through the card's own sentence.
    fn checked_origin(&self, reason: &str, raw: &str) -> Result<Option<String>, String> {
        if raw.is_empty() {
            return Ok(None);
        }
        match Endpoint::try_new(raw) {
            Ok(endpoint) => Ok(Some(endpoint.normalized().to_owned())),
            // The card's own sentence, then the parser's reason: one line a user can act on.
            Err(error) => Err(format!("{reason} {error}")),
        }
    }

    // --- Apply & Start ------------------------------------------------------------------------

    /// The engine tables this document describes, with the enabled consumer rows split into
    /// `[[consume]]` and `[[ssh_forward]]` — the table is the encoding of a row's kind.
    pub fn services(&self) -> Services {
        let mut services = Services::default();
        for row in &self.store.expose {
            if !row.enabled {
                continue;
            }
            services.expose.push(ExposeRow {
                name: row.name.clone(),
                local_addr: row.local_addr.clone(),
                shared_secret: self
                    .secret(&secret_reference(SecretScope::Expose, "", &row.name))
                    .unwrap_or_default()
                    .to_owned(),
                groups: Vec::new(),
                uuid: row.uuid.clone(),
            });
        }
        for row in &self.store.statics {
            services.statics.push(StaticRow {
                name: row.name.clone(),
                root_dir: PathBuf::from(&row.root_dir),
                allow_directory_listing: row.allow_directory_listing,
                shared_secret: self
                    .secret(&secret_reference(SecretScope::Static, "", &row.name))
                    .unwrap_or_default()
                    .to_owned(),
                groups: Vec::new(),
                uuid: row.uuid.clone(),
            });
        }
        for row in &self.store.ssh {
            if !row.enabled {
                continue;
            }
            services.ssh.push(SshRow {
                name: row.name.clone(),
                local_addr: row.local_addr.clone(),
                shared_secret: self
                    .secret(&secret_reference(SecretScope::Ssh, "", &row.name))
                    .unwrap_or_default()
                    .to_owned(),
                user: row.user.clone(),
                keepalive_secs: row.keepalive_secs,
                groups: Vec::new(),
            });
        }
        for row in self.candidates() {
            if !self.is_enabled(&row.key) {
                continue;
            }
            let secret = self
                .secret(&secret_reference(
                    SecretScope::Consume,
                    &row.id,
                    &row.service,
                ))
                .unwrap_or_default()
                .to_owned();
            if row.kind == ServiceKind::Ssh {
                services.ssh_forward.push(SshForwardRow {
                    name: row.service.clone(),
                    local_bind: row.local_bind.clone(),
                    shared_secret: secret,
                    user: row.user.clone(),
                    keepalive_secs: row.keepalive_secs,
                    group: None,
                });
            } else {
                services.consume.push(ConsumeRow {
                    name: row.service.clone(),
                    local_bind: row.local_bind.clone(),
                    shared_secret: secret,
                    group: None,
                });
            }
        }
        services
    }

    /// Apply & Start: builds the engine config from the document and (re)starts the engine.
    ///
    /// The tables and the control plane go out as one typed job; the engine thread tears down any
    /// running tunnels before it binds anything new, and a config it will not accept comes back
    /// as a message instead of a half-started engine.
    pub fn apply(&mut self) {
        tracing::info!("applying configuration");
        self.notice = None;
        // Apply & Start is a person deciding what runs: a launch auto-start must not follow it and
        // replace this config with the document's.
        self.auto_start_done = true;
        self.engine.configure(self.engine_config());
        self.engine.apply_services(self.services());
        self.dirty = false;
        self.persist();
    }

    /// The engine config this document describes: the control plane, the credentials the keychain
    /// has, and the service tables.
    ///
    /// One builder for both callers — Apply & Start and the launch-time auto-start — because a
    /// second copy is how a launch ends up running a default config that knows nothing about the
    /// rows on screen.
    fn engine_config(&self) -> EngineConfig {
        let groups = self.joined_groups();
        EngineConfig {
            identity_path: self.engine.config().identity_path.clone(),
            server: self.server_target(),
            // `[[join]]` supersedes the legacy single token, and meshly-core refuses to mix them:
            // only an install with no joined group passes the token on.
            group_token: if groups.is_empty() {
                self.legacy_group_token()
            } else {
                None
            },
            groups,
            auth_token: self.entitlement_token(),
            services: self.services(),
            // A tooling run draws and asserts; it never opens a control-plane connection. A unit
            // test reaches this from a plain `State` rather than the headless runtime, so the
            // build's own test flag is the second half of the same signal.
            offline: rune::is_headless() || cfg!(test),
        }
    }

    // --- Launch auto-start --------------------------------------------------------------------

    /// Whether the document asks for the engine to start at launch.
    pub fn auto_start_enabled(&self) -> bool {
        self.store.connection.auto_start
    }

    /// The Preferences switch. A display-level preference: it is the document's, not the engine's,
    /// so it is written but never marks the running config stale.
    pub fn set_auto_start(&mut self, on: bool) {
        if self.store.connection.auto_start == on {
            return;
        }
        self.store.connection.auto_start = on;
        self.persist();
    }

    /// The first-run checklist as it stands right now.
    pub fn onboarding_status(&self) -> OnboardingStatus {
        OnboardingStatus {
            engine_running: self.engine.is_running(),
            // Official mode's "connected" is the account: the control plane is discovered, and the
            // session is what makes it useful. Self-hosted has no account, so the engine's own
            // group registration is the proof instead.
            control_connected: if self.store.connection.uses_cloud() {
                self.net.session().signed_in()
            } else {
                self.engine.status().control.phase == ControlPhase::Registered
            },
            has_service: !self.store.expose.is_empty()
                || !self.store.statics.is_empty()
                || !self.store.ssh.is_empty()
                || !self.store.direct.is_empty()
                || !self.cloud.is_empty(),
        }
    }

    /// Whether Overview should draw the checklist: not dismissed, and not already finished.
    pub fn show_onboarding(&self) -> bool {
        !self.store.onboarding_dismissed && !self.onboarding_status().is_complete()
    }

    /// "Don't show again": the document remembers it, so the card is gone from the next launch too.
    pub fn dismiss_onboarding(&mut self) {
        if self.store.onboarding_dismissed {
            return;
        }
        self.store.onboarding_dismissed = true;
        self.persist();
    }

    /// Starts the engine at launch, once, when the keychain has handed over everything it needs.
    ///
    /// A launch starts whatever the document says, official or self-hosted: the identity loads
    /// either way, and a config that cannot dial reports `Phase::Failed` with meshly-core's own
    /// message instead of staying silently idle.
    ///
    /// Returns whether it started one. Never writes the document and never marks the config dirty:
    /// launching is not an edit. A person's start, stop or Apply before [`StoreEvent::SecretsReady`]
    /// lands sets [`State::auto_start_done`] first, so this cannot override them.
    pub fn maybe_auto_start(&mut self) -> bool {
        if self.auto_start_done || !self.auto_start_enabled() || self.engine.is_running() {
            self.auto_start_done = true;
            return false;
        }
        self.engine.configure(self.engine_config());
        self.start_engine();
        true
    }
}


/// Milliseconds between an `Instant` this state took and now.
fn elapsed_ms(from: Instant) -> u64 {
    u64::try_from(Instant::now().saturating_duration_since(from).as_millis()).unwrap_or(u64::MAX)
}

/// The closed-set code for an engine/control failure, from its message. Conservative: an
/// unrecognised message is `unknown`, never a guess that would skew a real code's count.
fn control_code(message: &str) -> ErrorCode {
    let text = message.to_ascii_lowercase();
    if text.contains("register") {
        ErrorCode::RegisterFailed
    } else if text.contains("heartbeat") {
        ErrorCode::HeartbeatTimeout
    } else if text.contains("reconnect") {
        ErrorCode::Reconnecting
    } else {
        ErrorCode::Unknown
    }
}

/// The closed-set code for a consumer failure, from the engine's own message.
fn consumer_code(message: &str) -> ErrorCode {
    let text = message.to_ascii_lowercase();
    if text.contains("timed out") || text.contains("timeout") {
        ErrorCode::DialTimeout
    } else if text.contains("auth") || text.contains("secret") || text.contains("forbidden") {
        ErrorCode::AuthRejected
    } else if text.contains("bind") || text.contains("address in use") {
        ErrorCode::BindFailed
    } else if text.contains("unreachable")
        || text.contains("no route")
        || text.contains("not found")
        || text.contains("refused")
    {
        ErrorCode::ProviderUnreachable
    } else {
        ErrorCode::Unknown
    }
}

/// The closed-set code for a store failure, from the message the worker produced.
fn store_error_code(message: &str) -> ErrorCode {
    let text = message.to_ascii_lowercase();
    if text.contains("keychain") {
        ErrorCode::Keychain
    } else if text.contains("not valid json") || text.contains("corrupt") {
        ErrorCode::CorruptDocument
    } else {
        ErrorCode::Io
    }
}

/// The closed-set code for an updater failure, from the message the phase carries.
fn updater_code(message: &str) -> ErrorCode {
    let text = message.to_ascii_lowercase();
    if text.contains("verification") || text.contains("sha-256") || text.contains("signature") {
        ErrorCode::Security
    } else if text.contains("metadata") || text.contains("manifest") || text.contains("json") {
        ErrorCode::Manifest
    } else if text.contains("http") || text.contains("answered") {
        ErrorCode::Status
    } else if text.contains("install") || text.contains("replace") || text.contains("write") {
        ErrorCode::Install
    } else {
        ErrorCode::Transport
    }
}

fn engine_config_edit_error(error: StoreConfigEditError) -> ConfigEditError {
    let kind = match error.kind {
        StoreConfigEditKind::NotAuthorized => ConfigEditErrorKind::NotAuthorized,
        StoreConfigEditKind::TargetOffline => ConfigEditErrorKind::TargetOffline,
        StoreConfigEditKind::CapabilityUnsupported => {
            ConfigEditErrorKind::CapabilityUnsupported
        }
        StoreConfigEditKind::Disabled => ConfigEditErrorKind::Disabled,
        StoreConfigEditKind::StaleRevision => ConfigEditErrorKind::StaleRevision,
        StoreConfigEditKind::InvalidPayload => ConfigEditErrorKind::InvalidPayload,
        StoreConfigEditKind::InvalidConfig => ConfigEditErrorKind::InvalidConfig,
        StoreConfigEditKind::TooLarge => ConfigEditErrorKind::TooLarge,
        StoreConfigEditKind::PersistFailed => ConfigEditErrorKind::PersistFailed,
        StoreConfigEditKind::RateLimited => ConfigEditErrorKind::RateLimited,
        StoreConfigEditKind::InternalError => ConfigEditErrorKind::InternalError,
    };
    ConfigEditError {
        kind,
        message: (!error.message.is_empty()).then_some(error.message),
        current_revision: error.current_revision,
    }
}

fn config_edit_error_message(error: &ConfigEditError) -> String {
    let detail = error.message.clone().unwrap_or_default();
    match error.kind {
        ConfigEditErrorKind::TargetOffline => t!("config_edit.error.offline").to_owned(),
        ConfigEditErrorKind::Disabled => t!("config_edit.error.disabled").to_owned(),
        ConfigEditErrorKind::StaleRevision => tf!(
            "config_edit.error.stale",
            "revision" => error.current_revision.unwrap_or(0).to_string()
        ),
        ConfigEditErrorKind::NotAuthorized => t!("config_edit.error.not_authorized").to_owned(),
        ConfigEditErrorKind::CapabilityUnsupported => {
            t!("config_edit.error.capability_unsupported").to_owned()
        }
        ConfigEditErrorKind::InvalidPayload => t!("config_edit.error.invalid_payload").to_owned(),
        ConfigEditErrorKind::InvalidConfig => t!("config_edit.error.invalid_config").to_owned(),
        ConfigEditErrorKind::TooLarge => t!("config_edit.error.too_large").to_owned(),
        ConfigEditErrorKind::PersistFailed => t!("config_edit.error.persist_failed").to_owned(),
        ConfigEditErrorKind::RateLimited => t!("config_edit.error.rate_limited").to_owned(),
        ConfigEditErrorKind::InternalError => {
            if detail.is_empty() {
                t!("config_edit.error.internal").to_owned()
            } else {
                detail
            }
        }
    }
}

/// The log dialog's level column. Not localized: a log line is verbatim, and so is the level a
/// reader greps for.
pub fn level_label(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Error => "ERROR",
        LogLevel::Warn => "WARN",
        LogLevel::Info => "INFO",
        LogLevel::Debug => "DEBUG",
    }
}

/// Whether this process is rendering a `--snap` / `--tree` / `--script` run.
fn tooling_run() -> bool {
    rune::tooling::headless_run().is_some()
}

/// Whether this process may do something the user did not click: start the engine at launch, or
/// mint a token in the background.
///
/// False for a capture (`--snap`, `--tree`), a script run and `cargo test`: they draw and assert,
/// and an engine that dials — or a token request to the official deployment — would make the
/// picture and the test depend on the network.
fn unattended_network_allowed() -> bool {
    !rune::is_headless() && !cfg!(test)
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

/// The keychain reference of the meshly.example session cookie.
pub fn session_reference() -> String {
    secret_reference(SecretScope::Session, "", "")
}

/// The keychain reference of the P6 entitlement token.
pub fn entitlement_reference() -> String {
    secret_reference(SecretScope::Entitlement, "", "")
}

/// A Device row's registration time, `YYYY-MM-DD` in UTC, for the Devices list.
pub fn format_day(unix_ms: i64) -> String {
    let days = unix_ms.div_euclid(86_400_000);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    format!("{year:04}-{month:02}-{day:02}")
}

/// The first eight characters of a NodeID, for a line that has no room for sixty-four.
fn short_node(node: &str) -> String {
    node.chars().take(8).collect()
}

/// Whether two discovery URLs name the same deployment: same scheme and host, trailing slashes
/// aside.
fn same_origin(a: &str, b: &str) -> bool {
    fn norm(url: &str) -> String {
        url.trim().trim_end_matches('/').to_ascii_lowercase()
    }
    norm(a) == norm(b)
}

fn trimmed(edit: &TextEdit) -> String {
    edit.text.trim().to_owned()
}

/// Whether a link is one this app hands to the system browser.
///
/// `https` and `http` only: the address comes from the control plane or from a row, and a `file:`
/// or `javascript:` URL either could invent is not a link a desktop shell should follow. A scheme
/// prefix is not a URL on its own, so the check goes further: no whitespace or control characters
/// (a browser strips some of them, which is how `https://exa\tmple.com` becomes something else),
/// and a non-empty authority before any path, query or fragment.
#[must_use]
pub fn is_web_url(url: &str) -> bool {
    let rest = match url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    {
        Some(rest) => rest,
        None => return false,
    };
    // A URL never contains a space; a control character is either stripped or rejected by every
    // client, so neither may reach one.
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    // The authority ends at the first `/`, `?` or `#`.
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    // Userinfo (`user@host`) is refused: nothing this app opens needs one, and
    // `https://evil.com@good.example` is exactly the shape a reader mis-parses.
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    // The port, if one is given, has to be a port; `https://example.com:notaport` is not a URL.
    let host = if let Some(inner) = authority.strip_prefix('[') {
        // `[::1]:8080` - the host is inside the brackets and must parse as an IPv6 literal, and a
        // port after it (if there is one) has to be a real one.
        match inner.split_once(']') {
            Some((host, tail)) => {
                let port_ok = tail.is_empty()
                    || tail
                        .strip_prefix(':')
                        .is_some_and(|port| port.parse::<u16>().is_ok_and(|port| port > 0));
                if !port_ok || host.parse::<std::net::Ipv6Addr>().is_err() {
                    return false;
                }
                return true;
            }
            None => return false,
        }
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => {
                // A `u16` parse, not a digits check: `:99999` is not a port either.
                if !port.parse::<u16>().is_ok_and(|port| port > 0) {
                    return false;
                }
                host
            }
            None => authority,
        }
    };
    // A host this app can name: an IP literal or a DNS name. Nothing exotic is needed by a control
    // plane or a row.
    if host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    is_hostname(host)
}

/// Whether `host` is a DNS name this app would dial: dotted, no empty labels, `a-z0-9-` only.
///
/// A leading or trailing `-` in a label is illegal in a hostname, and a trailing dot is only the
/// fully-qualified spelling — neither is worth accepting from a value that came off the wire.
fn is_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('.')
        && !host.starts_with('-')
        && !host.ends_with('.')
        && !host.ends_with('-')
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        && !host.contains("..")
}

/// The address a live consumer row is reachable at in a browser, or `None` when there is nothing
/// to open.
///
/// `local_bind` is what the row asked for and `live_port` is what the engine actually bound: a bind
/// of `:0` is the common case (the OS picks), so only a live, non-zero port is worth an Open
/// button. An SSH forward is not a browser target at all — it gets [`consumer_ssh_command`] instead.
pub fn consumer_open_url(
    kind: ServiceKind,
    local_bind: &str,
    live_port: Option<u16>,
) -> Option<String> {
    if kind == ServiceKind::Ssh {
        return None;
    }
    let port = live_port.filter(|port| *port != 0)?;
    let host = browser_host(local_bind)?;
    // A browser needs an IPv6 literal in brackets; a plain `http://::1:8080` is not a URL.
    Some(if host.contains(':') {
        format!("http://[{host}]:{port}")
    } else {
        format!("http://{host}:{port}")
    })
}

/// The `ssh` line that reaches a live SSH forward, or `None` when the row is not one.
///
/// A login hint is only a hint: a value with whitespace or control characters would turn one shell
/// word into several, so an unsafe one is dropped rather than quoted (`ssh` prompts for the user
/// anyway, and a wrong `user@` is worse than none).
pub fn consumer_ssh_command(
    kind: ServiceKind,
    local_bind: &str,
    live_port: Option<u16>,
    user: Option<&str>,
) -> Option<String> {
    if kind != ServiceKind::Ssh {
        return None;
    }
    let port = live_port.filter(|port| *port > 0)?;
    let host = browser_host(local_bind)?;
    match user.map(str::trim).filter(|user| is_safe_ssh_user(user)) {
        Some(user) => Some(format!("ssh {user}@{host} -p {port}")),
        None => Some(format!("ssh {host} -p {port}")),
    }
}

/// Whether a login hint can sit unquoted in a shell word.
///
/// A login name is typed into a command line this app puts on the clipboard, so the rule is the
/// narrow POSIX one, not "no spaces": a leading `-` would be read by `ssh` as an option (`-o
/// ProxyCommand=…` is a whole command), and a shell metacharacter would end the word and start
/// another.
fn is_safe_ssh_user(user: &str) -> bool {
    let mut bytes = user.bytes();
    match bytes.next() {
        Some(first) if first.is_ascii_alphanumeric() || first == b'_' => {}
        _ => return false,
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The host part of a bind address, made reachable from this machine.
///
/// A wildcard bind means "every interface", which is not somewhere a browser or a client on this
/// machine can go; `127.0.0.1` is the address such a row is reached at from here. Everything else —
/// a hostname, a loopback v4, a bracketed or bare v6 — comes back as written.
///
/// `None` for anything that is neither an IP literal nor a hostname: the bind string comes from a
/// document or a pairing payload, and a value that is not an address must not be pasted into a
/// `http://…` URL or an `ssh` line.
fn browser_host(local_bind: &str) -> Option<String> {
    let trimmed = local_bind.trim();
    let host = if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        ip.to_string()
    } else if let Ok(addr) = trimmed.parse::<std::net::SocketAddr>() {
        addr.ip().to_string()
    } else if let Some(rest) = trimmed.strip_prefix('[') {
        // `[::1]:8080` and a bare `[::]` keep their brackets and the port follows the closing one.
        let (host, tail) = rest.split_once(']')?;
        // A port here may be `0` ("the OS picks"), but an empty `:` or a word is not a port.
        let port_ok = tail.is_empty()
            || tail
                .strip_prefix(':')
                .is_some_and(|port| port.parse::<u16>().is_ok());
        if !port_ok || host.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        host.to_owned()
    } else {
        match trimmed.rsplit_once(':') {
            // `localhost:8080`, or anything else with a port: the host is what precedes it.
            Some((host, port)) if !port.is_empty() => {
                if !port.chars().all(|c| c.is_ascii_digit()) {
                    return None;
                }
                host.to_owned()
            }
            _ => trimmed.to_owned(),
        }
    };
    let host = host.trim();
    if host.is_empty() || host == "0.0.0.0" || host == "::" {
        return Some("127.0.0.1".to_owned());
    }
    // An IP literal is an address; anything else has to at least look like a hostname.
    if host.parse::<std::net::IpAddr>().is_ok() || is_hostname(host) {
        Some(host.to_owned())
    } else {
        None
    }
}

/// Whether an `ip:port` or `host:port` address stays on this machine.
///
/// Only useful for a hint: an invite may suggest a consumer's `local_bind`, and meshly-core refuses
/// one that is not loopback — a code that told a stranger to listen on `0.0.0.0` would be handing
/// out their own machine.
///
/// The check is a real parse, not a prefix test: `127.evil.com:8080` starts with `127.` and is a
/// perfectly ordinary hostname somebody else owns. `localhost` is the one name with no literal.
pub(crate) fn is_loopback_addr(addr: &str) -> bool {
    let addr = addr.trim();
    if addr
        .parse::<std::net::SocketAddr>()
        .is_ok_and(|parsed| parsed.ip().is_loopback())
    {
        return true;
    }
    let Some((host, port)) = addr.rsplit_once(':') else {
        return false;
    };
    host.eq_ignore_ascii_case("localhost")
        && !port.is_empty()
        && port.parse::<u16>().is_ok_and(|port| port > 0)
}

/// The Tauri client's `defaultLocalPort`: an SSH forward asks the OS for a port (the engine
/// reports the one it actually bound), a named service gets a friendly fixed one.
pub fn default_local_bind(service: &str, kind: ServiceKind) -> String {
    match kind {
        ServiceKind::Ssh => "127.0.0.1:0".to_owned(),
        ServiceKind::Static => match service {
            "files" => "127.0.0.1:19090".to_owned(),
            "photos" => "127.0.0.1:19091".to_owned(),
            "share" => "127.0.0.1:19092".to_owned(),
            _ => "127.0.0.1:19090".to_owned(),
        },
        ServiceKind::Tcp => match service {
            "ssh" => "127.0.0.1:2222".to_owned(),
            "web" => "127.0.0.1:19090".to_owned(),
            "lan-db" => "127.0.0.1:3307".to_owned(),
            "postgres" => "127.0.0.1:5432".to_owned(),
            _ => "127.0.0.1:0".to_owned(),
        },
    }
}

impl Default for State {
    fn default() -> Self {
        // `AppSpec::init` is a plain `fn`, so this is what the headless runtime and `--scene` use
        // too. Kept as `Default` so tests can write `State::default()`.
        State::new()
    }
}

/// `AppSpec::init` — the runtime's only way in.
pub fn init() -> State {
    State::new()
}

/// `AppSpec::setup` — hands the engine and the store worker the waker that asks for a frame when
/// either has news.
///
/// Runs once before the first frame, and again after a live edit under `rune dev`; attaching
/// twice only replaces the waker, so the same threads keep running.
pub fn setup(state: &mut State, waker: Waker) {
    // The log output side is process-wide and installed here too, so tests and launches that do
    // not run `main` still capture; `main` already installed it early and the call is idempotent.
    // Tooling, headless and test runs never write log files into the developer's config directory.
    let _ = if cfg!(test) || tooling_run() || rune::is_headless() {
        meshly_engine::logs::install_without_file()
    } else {
        meshly_engine::logs::install()
    };
    state.waker = Some(waker.clone());
    state.engine.attach(waker.clone());
    state.io.attach(waker.clone());
    state.net.attach(waker.clone());
    state.updater.attach(waker.clone());
    state.telemetry.attach(waker.clone());
    // One `session` event per process start (the server counts devices, not sessions: it
    // deduplicates by `install`). Sent after the install id, so the two stay in queue order.
    if state.telemetry.is_enabled() {
        state.telemetry.session();
    }
    // The tray is put up here, on the frame thread, because that is where macOS wants a status
    // item; the login item is read on a task thread and answers through `poll`.
    state.system.attach(waker);
    // The keychain is read here, on the worker thread — never in `init`, where a prompt would
    // delay the first frame.
    state.io.read_secrets(state.secret_references());
    // Headless runs (--snap, --tree, --script, cargo test) never hit GitHub on startup, and a
    // self-hosted install never checks the official release feed at all.
    if !rune::is_headless()
        && !cfg!(test)
        && state.store.connection.uses_cloud()
        && state.auto_check_updates()
    {
        state.updater.check_silent();
    }
}

/// `AppSpec::poll` — moves the engine's and the store's events into `State` once per frame and
/// says whether anything changed.
///
/// Never blocks: both threads have already built every value this reads, and the drain is a
/// `Vec` swap plus a handful of assignments.
pub fn poll(state: &mut State, _seconds: f64, tx: &mut Tx) -> bool {
    // The consumers' phases before the engine's events land: a *transition* into `Failed` is what
    // a notification is for, not the state itself (which would notify every frame).
    let before: Vec<(String, ConsumerPhase)> = state
        .engine
        .status()
        .consumers
        .iter()
        .map(|(name, row)| (name.clone(), row.phase))
        .collect();
    let failed_before = match state.engine.phase() {
        Phase::Failed(message) => Some(message.clone()),
        _ => None,
    };
    let phase_before = state.engine.phase().clone();
    let control_before = state.engine.status().control.phase;
    let signin_before = state.net.sign_in_phase().clone();
    let mut changed = state.engine.poll();
    let phase_after = state.engine.phase().clone();
    if phase_after != phase_before {
        match &phase_after {
            Phase::Starting => tracing::info!("engine starting"),
            Phase::Running { node_id } => {
                tracing::info!("engine running: {node_id}")
            }
            Phase::Stopping => tracing::info!("engine stopping"),
            Phase::Stopped => tracing::info!("engine stopped"),
            Phase::Failed(message) => {
                tracing::error!("engine failed: {message}")
            }
        }
    }
    let control_after = state.engine.status().control.phase;
    if control_after != control_before {
        tracing::info!("control plane: {control_after:?}");
    }
    notify_transitions(state, &before, failed_before.as_deref());
    if let Some(outcome) = state.engine.take_imported() {
        changed |= state.apply_import_report(outcome);
    }
    changed |= state.sync_config_edit_events();
    changed |= state.sync_tofu();
    changed |= state.sync_net();
    changed |= state.sync_telemetry(&phase_before, control_before, &signin_before);
    for event in state.telemetry.poll() {
        match event {
            // Diagnostics never open a dialog: a dropped batch is one warning line in the log.
            TelemetryEvent::FlushFailed(reason) => {
                tracing::warn!(target: "meshly_telemetry", "dropped a batch: {reason}");
                changed = true;
            }
            TelemetryEvent::Flushed { .. } => {}
        }
    }
    for event in state.io.poll() {
        match event {
            StoreEvent::Secret { reference, secret } => {
                if let Some(secret) = secret {
                    if !state.session_restored
                        && state.store.connection.uses_cloud()
                        && reference == session_reference()
                    {
                        // The cookie this app persisted last launch goes into a fresh jar, and the
                        // probe it asks for is what turns "we have a cookie" into "signed in".
                        tracing::info!("restoring stored session");
                        state.session_restored = true;
                        state.net.restore_cookie(secret.clone());
                    }
                    changed |= state.secrets.insert(reference, secret).is_none();
                }
            }
            StoreEvent::SecretsReady => {
                // A capture, a script and a test draw and assert; they never start an engine that
                // would dial. Everything else launches the way the document asks.
                if unattended_network_allowed() {
                    changed |= state.maybe_auto_start();
                }
            }
            StoreEvent::Saved => {}
            StoreEvent::ConfigEditPrepared { token, result } => {
                changed |= state.handle_store_config_edit_prepared(token, result);
            }
            StoreEvent::ConfigEditCommitted { token, result } => {
                changed |= state.handle_store_config_edit_committed(token, result);
            }
            StoreEvent::ConfigEditRolledBack { token, result } => {
                changed |= state.handle_store_config_edit_rolled_back(token, result);
            }
            StoreEvent::Failed(message) => {
                let code = store_error_code(&message);
                state.telemetry.error(ErrorSrc::Store, code, message.clone());
                state.set_notice(message);
                changed = true;
            }
        }
    }
    changed |= state.sync_config_edit_events();
    changed |= state.system.poll();
    if let Some((tag, result)) = state.system.take_saved() {
        changed |= state.apply_share_saved(tag, result);
    }
    for (stamp, result) in state.system.take_share_results() {
        changed |= state.apply_share_result(stamp, result);
    }
    // An open share panel follows its inputs: the engine resolving the control plane, a group
    // import landing, a secret regenerated. Cheap when nothing moved (a hash), and the encode
    // itself runs off the frame thread.
    changed |= state.refresh_share();
    changed |= state.updater.poll();
    if let Some(version) = state.updater.take_newly_available() {
        state.system.notify(
            "update",
            t!("notify.update.title"),
            &tf!("notify.update.body", "version" => version),
        );
    }
    if let Some(target) = state.updater.take_relaunch() {
        // Wait (bounded) for the in-process engine to close its endpoint and local ports before
        // exiting, then hand off to the detached relaunch helper that waits for our PID
        // (releasing `single_instance`).
        let _ = state.stop_engine_blocking(EXIT_STOP_TIMEOUT);
        match meshly_updater::spawn_relaunch(&target, std::process::id()) {
            Ok(()) => {
                state.telemetry.shutdown();
                meshly_engine::logs::shutdown();
                tx.quit()
            }
            Err(error) => {
                state
                    .updater
                    .inject(meshly_updater::Event::InstallFailed(error));
                changed = true;
            }
        }
    }
    for action in state.system.take_actions() {
        match action {
            // Called from `poll`, which runs on the frame thread — where AppKit wants it.
            TrayAction::Open => rune_notify::bring_to_front(),
            TrayAction::Start => state.start_engine(),
            TrayAction::Stop => state.stop_engine(),
            TrayAction::Quit => {
                // Exit is the one place a bounded wait is right: release the engine's endpoint
                // and local ports before the process (and `single_instance`) goes away.
                let _ = state.stop_engine_blocking(EXIT_STOP_TIMEOUT);
                // Quitting is the last chance to send the usage accumulator (no 5-minute timer
                // has necessarily fired): a best-effort flush, never a wait on the frame thread.
                state.telemetry.shutdown();
                meshly_engine::logs::shutdown();
                tx.quit()
            }
        }
        changed = true;
    }
    let status = crate::view::engine_status(state);
    let running = state.engine.is_running();
    let live = state
        .engine
        .status()
        .consumers
        .values()
        .filter(|row| row.phase == ConsumerPhase::Live)
        .count();
    state.system.sync_menu(&status, running, live);
    // Logs are a lazy viewer: only an open dialog drains its channel, so log activity while it is
    // closed causes zero UI work and zero repaints.
    changed |= state.sync_logs();
    changed
}

/// Posts one notification per consumer that *became* failed, and takes the toast back when it
/// recovers; a new engine failure is one notification too.
///
/// The decision is made here, on the frame thread — a notification posted while the window is in
/// front is noise, and [`System::notify`] checks that before it spawns the post.
fn notify_transitions(
    state: &mut State,
    before: &[(String, ConsumerPhase)],
    failed_before: Option<&str>,
) {
    let failures: Vec<(String, String)> = state
        .engine
        .status()
        .consumers
        .iter()
        .filter(|(_, row)| row.phase == ConsumerPhase::Failed)
        .filter(|(name, _)| {
            // Only the transition counts: a row that was already failed is not news.
            !before
                .iter()
                .any(|(was, phase)| was == *name && *phase == ConsumerPhase::Failed)
        })
        .map(|(name, row)| (name.clone(), row.last_error.clone().unwrap_or_default()))
        .collect();
    for (service, error) in failures {
        state.system.notify(
            &format!("tunnel-{service}"),
            t!("notify.tunnel.title"),
            &tf!("notify.tunnel.body", "service" => service, "error" => error),
        );
    }
    for (name, row) in &state.engine.status().consumers {
        if row.phase == ConsumerPhase::Live
            && before
                .iter()
                .any(|(was, phase)| was == name && *phase == ConsumerPhase::Failed)
        {
            state.system.clear_notification(format!("tunnel-{name}"));
        }
    }
    if let Phase::Failed(message) = state.engine.phase()
        && failed_before != Some(message.as_str())
    {
        state.system.notify(
            "engine",
            t!("notify.engine.title"),
            &tf!("notify.engine.body", "error" => message.clone()),
        );
    }
}

// --- Scenes -----------------------------------------------------------------------------------
//
// One per tab (the M0 acceptance criterion: `--snap` can reach every screen), plus the
// appearance and language states a reviewer needs to see. Named fns rather than closures so a
// scene's body can be edited without touching the table.

fn overview(s: &mut State) {
    s.tab = Tab::Overview;
    // The engine loads this host's identity in process; M2 has no control plane unless the
    // Preferences section supplied one, so nothing dials and the card's content is the NodeID.
    // The wait is what makes a snapshot of this scene deterministic: `--snap`/`--tree` capture
    // frame 0, before an async read could land.
    s.start_engine();
    s.engine.wait_settled(ENGINE_SETTLE);
}

fn services(s: &mut State) {
    s.tab = Tab::Services;
}

/// A **preview** scene for `--snap` / `--tree`: the Services rows as a user with rows would see
/// them, including one live consumer status.
///
/// Everything is seeded in memory only — nothing is written to the document, no secret leaves the
/// process and no engine thread is started — so a reviewer can look at the row layout without
/// the app touching their own settings.
fn services_preview(s: &mut State) {
    s.tab = Tab::Services;
    let node = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    for (service, kind, bind, user) in [
        ("web", ServiceKind::Tcp, "127.0.0.1:19090", None),
        ("shell", ServiceKind::Ssh, "127.0.0.1:0", Some("ubuntu")),
    ] {
        let id = DirectConnection::make_id(node, service);
        let key = service_key(&id, service);
        s.secrets.insert(
            secret_reference(SecretScope::Consume, &id, service),
            "0123456789abcdef".to_owned(),
        );
        s.store.enabled.insert(key, true);
        s.store.direct.push(DirectConnection {
            id,
            service: service.to_owned(),
            kind,
            target_node_id: node.to_owned(),
            local_bind: bind.to_owned(),
            user: user.map(str::to_owned),
            keepalive_secs: None,
            created_at: 0,
        });
    }
    // One joined group with its password: the share panel's code carries a credential, and a
    // preview with no group would only ever draw the "join a group first" sentence.
    s.secrets.insert(
        secret_reference(SecretScope::Group, "", "homelab"),
        "correct horse battery staple".to_owned(),
    );
    s.store.groups.push(StoredGroup {
        name: "homelab".to_owned(),
        kind: GroupSecretKind::Password,
    });
    s.secrets.insert(
        secret_reference(SecretScope::Expose, "", "console"),
        "0123456789abcdef".to_owned(),
    );
    s.store.expose.push(ExposeService {
        name: "console".to_owned(),
        local_addr: "127.0.0.1:8080".to_owned(),
        enabled: true,
        uuid: None,
    });
    // A second row switched off, with its secret still filed under it: the preview shows the state
    // a disabled row draws (a row, a secret, no public block) next to one that publishes.
    s.secrets.insert(
        secret_reference(SecretScope::Expose, "", "spare"),
        "fedcba9876543210".to_owned(),
    );
    s.store.expose.push(ExposeService {
        name: "spare".to_owned(),
        local_addr: "127.0.0.1:8081".to_owned(),
        enabled: false,
        uuid: None,
    });
    s.secrets.insert(
        secret_reference(SecretScope::Static, "", "files"),
        "0123456789abcdef".to_owned(),
    );
    s.store.statics.push(StaticFolder {
        name: "files".to_owned(),
        root_dir: "/srv/files".to_owned(),
        allow_directory_listing: true,
        uuid: Some("3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70".to_owned()),
    });
    // A second folder with no uuid: the preview shows both halves of the block (a published
    // endpoint and a group-only row) without a server to talk to.
    s.store.statics.push(StaticFolder {
        name: "dropbox".to_owned(),
        root_dir: "/srv/dropbox".to_owned(),
        allow_directory_listing: false,
        uuid: None,
    });
    s.secrets.insert(
        secret_reference(SecretScope::Ssh, "", "box"),
        "0123456789abcdef".to_owned(),
    );
    s.store.ssh.push(SshServer {
        name: "box".to_owned(),
        local_addr: "127.0.0.1:22".to_owned(),
        user: Some("root".to_owned()),
        keepalive_secs: Some(15),
        enabled: true,
    });
    // One status snapshot, applied straight to the cached engine state: the same event the engine
    // thread would deliver, so the row draws exactly what a live tunnel draws.
    let mut consumers = std::collections::BTreeMap::new();
    consumers.insert(
        "shell".to_owned(),
        meshly_engine::ConsumerStatus {
            phase: meshly_engine::ConsumerPhase::Live,
            transport: Some(meshly_engine::Transport::Direct),
            local_addr: Some("127.0.0.1:42871".to_owned()),
            local_port: Some(42871),
            kind: Some("ssh".to_owned()),
            forwarded_streams: 2,
            ..meshly_engine::ConsumerStatus::default()
        },
    );
    // A live HTTP/tcp row next to the live SSH one: the two Open affordances a live row can carry
    // are "open it in the browser" (tcp/static) and "copy the ssh command" (ssh), and a preview
    // that only shows one of them hides half the row.
    consumers.insert(
        "web".to_owned(),
        meshly_engine::ConsumerStatus {
            phase: meshly_engine::ConsumerPhase::Live,
            transport: Some(meshly_engine::Transport::Direct),
            local_addr: Some("127.0.0.1:19090".to_owned()),
            local_port: Some(19090),
            kind: Some("tcp".to_owned()),
            forwarded_streams: 1,
            ..meshly_engine::ConsumerStatus::default()
        },
    );
    s.engine.apply(meshly_engine::EngineEvent::status(meshly_engine::EngineStatus {
            consumers,
            // A control plane resolved by discovery: the share panel needs a NodeID to name, and
            // the preview must not invent one.
            connection: meshly_engine::ConnectionStatus {
                mode: "official".to_owned(),
                source: "live".to_owned(),
                trust: "tofu_first_use".to_owned(),
                url: Some("https://meshly.example".to_owned()),
                node_id: Some(node.to_owned()),
            },
            publishers: std::collections::BTreeMap::from([(
                "files".to_owned(),
                meshly_engine::PublisherRow {
                    phase: meshly_engine::PublisherPhase::Published,
                    public_url: Some("https://3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70.meshly.example".to_owned()),
                    last_error: None,
                },
            )]),
        ..meshly_engine::EngineStatus::default()
    }));
    // One row the account sees in the cloud: it arrives as a net event and `sync_net` maps it, so
    // the scene exercises the same path a real fetch takes. The merge puts it first, and its "via
    // cloud" badge and secret control only exist for cloud rows.
    s.net.inject(meshly_net::Event::Services(vec![ServiceRow {
        device_id: "dev-home".to_owned(),
        device_name: "home-server".to_owned(),
        service: "photos".to_owned(),
        kind: "static".to_owned(),
        target_node_id: node.to_owned(),
        expires_at: None,
    }]));
    s.sync_net();
    s.store
        .enabled
        .insert(service_key("dev-home", "photos"), true);
    s.secrets.insert(
        secret_reference(SecretScope::Consume, "dev-home", "photos"),
        "89abcdef01234567".to_owned(),
    );
    // An import that had just landed: the card's success line, plus the sentence a code that
    // carried the control plane adds to it.
    s.pair = PairState::Added(ImportEdit {
        kind: ImportKind::Service,
        name: "web".to_owned(),
        refreshed: false,
        adopted: true,
        conflict: false,
        dsh: false,
    });
    s.dirty = true;
    // The share panel, open on the local TCP row: `--snap` and `--tree` show the code, the QR and
    // every way to take it to another device.
    s.open_share(PublishKind::Expose, "console");
    let _ = s.wait_for_share(Duration::from_secs(5));
}

/// A **preview** scene for `--snap` / `--tree`: one published endpoint with its share panel open and
/// ready — the code, the QR on its own white plate, and every way to take the invite to another
/// device.
///
/// The panel has three inputs (a resolved control-plane NodeID, a group credential, the row's
/// secret) and the scene seeds exactly those, in memory: no engine thread, no network, nothing
/// written to the document. `services-preview` is the busy page; this is the focused one, so a
/// reviewer reading a snapshot sees the QR at the size it really draws.
fn share_preview(s: &mut State) {
    s.tab = Tab::Services;
    let node = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    // The published row itself: `enabled` (only an enabled row reaches the engine), the secret the
    // invite carries, and the uuid its URL is built from.
    s.secrets.insert(
        secret_reference(SecretScope::Expose, "", "console"),
        "0123456789abcdef".to_owned(),
    );
    s.store.expose.push(ExposeService {
        name: "console".to_owned(),
        local_addr: "127.0.0.1:8080".to_owned(),
        enabled: true,
        uuid: Some("3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70".to_owned()),
    });
    // The credential the code will carry: one joined group, with its password in the keychain seam.
    s.secrets.insert(
        secret_reference(SecretScope::Group, "", "homelab"),
        "correct horse battery staple".to_owned(),
    );
    s.store.groups.push(StoredGroup {
        name: "homelab".to_owned(),
        kind: GroupSecretKind::Password,
    });
    // What the engine resolved for this install: the server's own NodeID and the published URL,
    // both read off the status and never assembled here.
    s.engine.apply(meshly_engine::EngineEvent::status(
        meshly_engine::EngineStatus {
            connection: meshly_engine::ConnectionStatus {
                mode: "official".to_owned(),
                source: "live".to_owned(),
                trust: "tofu_first_use".to_owned(),
                url: Some("https://meshly.example".to_owned()),
                node_id: Some(node.to_owned()),
            },
            publishers: std::collections::BTreeMap::from([(
                "console".to_owned(),
                meshly_engine::PublisherRow {
                    phase: meshly_engine::PublisherPhase::Published,
                    public_url: Some(
                        "https://3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70.meshly.example".to_owned(),
                    ),
                    last_error: None,
                },
            )]),
            ..meshly_engine::EngineStatus::default()
        },
    ));
    s.open_share(PublishKind::Expose, "console");
    let _ = s.wait_for_share(Duration::from_secs(5));
}

fn devices(s: &mut State) {
    s.tab = Tab::Devices;
}

/// The Devices page as a signed-in account with two devices sees it, and the consume list with one
/// cloud row in it.
///
/// Both are injected as events, exactly as the net thread would deliver them: the scene proves the
/// page's layout without a network, and `net.inject` is the seam the app's tests use too.
fn account_preview(s: &mut State) {
    s.tab = Tab::Devices;
    s.net.inject(meshly_net::Event::Session(Session::SignedIn(
        meshly_net::Account {
            name: "Ada Lovelace".to_owned(),
            email: "ada@meshly.example".to_owned(),
        },
    )));
    s.net.inject(meshly_net::Event::Services(vec![ServiceRow {
        device_id: "dev-home".to_owned(),
        device_name: "home-server".to_owned(),
        service: "photos".to_owned(),
        kind: "static".to_owned(),
        target_node_id: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            .to_owned(),
        expires_at: None,
    }]));
    s.net.inject(meshly_net::Event::Devices(vec![
        Device {
            id: "dev-home".to_owned(),
            name: "home-server".to_owned(),
            node_id: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
            created_at: 1_764_547_200_000,
            last_seen_at: Some(1_765_000_000_000),
        },
        Device {
            id: "dev-laptop".to_owned(),
            name: "macbook".to_owned(),
            node_id: "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210".to_owned(),
            created_at: 1_765_000_000_000,
            last_seen_at: None,
        },
    ]));
    s.sync_net();
    s.start_engine();
    s.engine.wait_settled(ENGINE_SETTLE);
}

/// A **preview** scene for `--snap` / `--tree`: the Devices page as a signed-in account with two
/// devices sees it, and the removal confirmation open on the machine this app is running on.
///
/// One row is this host — same NodeID as the running engine's identity — so the confirmation carries
/// the extra sentence that only this machine earns; the other is a remote host with the ordinary
/// wording. The row buttons (Rename, Remove) are on both. Nothing is written and no request is made:
/// the account arrives as the events the net thread would deliver.
fn devices_preview(s: &mut State) {
    s.tab = Tab::Devices;
    let node = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    // The engine's own identity, applied as the one event a running engine reports: it is what
    // makes `is_current_host_device` true for the first row and false for the second.
    s.engine
        .apply(meshly_engine::EngineEvent::Phase(Phase::Running {
            node_id: meshly_engine::NodeId::new(node),
        }));
    s.net.inject(meshly_net::Event::Session(Session::SignedIn(
        meshly_net::Account {
            name: "Ada Lovelace".to_owned(),
            email: "ada@meshly.example".to_owned(),
        },
    )));
    s.net.inject(meshly_net::Event::Devices(vec![
        Device {
            id: "dev-this-mac".to_owned(),
            name: "this-mac".to_owned(),
            node_id: node.to_owned(),
            created_at: 1_764_547_200_000,
            last_seen_at: Some(1_765_000_000_000),
        },
        Device {
            id: "dev-home".to_owned(),
            name: "home-server".to_owned(),
            node_id: "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210".to_owned(),
            created_at: 1_765_000_000_000,
            last_seen_at: None,
        },
    ]));
    s.sync_net();
    // Opened after the sync: a confirmation whose row left the list would be closed by the next
    // reconcile, and the preview would show nothing.
    s.request_delete_device("dev-this-mac");
}

/// The handoff mid-flight: the login URL, the buttons that move it along, and nothing else that
/// needs a browser to look at.
fn account_waiting(s: &mut State) {
    s.tab = Tab::Preferences;
    let origin = meshly_net::defaults::default_web_url();
    s.net
        .inject(meshly_net::Event::SignIn(SignInPhase::Waiting {
            url: format!("{origin}/login?client=meshly-client&callback_port=52143"),
        }));
    s.sync_net();
}

fn preferences(s: &mut State) {
    s.tab = Tab::Preferences;
    // The launch-at-login row reads the OS; a capture has no OS to ask, so it shows the state a
    // bundled build would have after the user turned it on.
    s.system.login.status = Some(rune::login_item::LoginItemStatus::Enabled);
}

/// Preferences with the log dialog open on a running engine's tail and a web override already
/// stored: the state a user running staging against a real tunnel would see.
fn preferences_log(s: &mut State) {
    s.tab = Tab::Preferences;
    s.system.login.status = Some(rune::login_item::LoginItemStatus::Enabled);
    s.store.connection.web_url_override = Some("https://staging.meshly.example".to_owned());
    s.forms.connection_web.text = "https://staging.meshly.example".to_owned();
    let at = UNIX_EPOCH + Duration::from_secs(1_765_000_000);
    let record = |seq, level, source, target: &str, message: &str| LogRecord {
        seq,
        at,
        source,
        level,
        target: target.to_owned(),
        message: message.to_owned(),
    };
    s.push_logs([
        record(
            1,
            LogLevel::Info,
            LogSource::Engine,
            "meshly_engine",
            "identity loaded: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ),
        record(
            2,
            LogLevel::Info,
            LogSource::Engine,
            "meshly_engine",
            "control plane: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ),
        record(
            3,
            LogLevel::Info,
            LogSource::Core,
            "meshly_core_client::run",
            "registering with the control plane",
        ),
        record(
            4,
            LogLevel::Info,
            LogSource::Core,
            "meshly_core_client::consume",
            "web -> connected",
        ),
        record(
            5,
            LogLevel::Info,
            LogSource::Core,
            "meshly_core_client::consume",
            "files listening on 127.0.0.1:19090",
        ),
        record(
            6,
            LogLevel::Warn,
            LogSource::Core,
            "meshly_core_client::consume",
            "shell dial failed: direct and relay both timed out",
        ),
        record(
            7,
            LogLevel::Info,
            LogSource::Core,
            "meshly_core_client::consume",
            "a deliberately long diagnostic line to prove the log viewer wraps rather than truncating: the interesting part of a core error is usually at the very end, including the failing peer, the attempted route and the final timeout reason after thirty seconds",
        ),
    ]);
    // A fixture scene sets its rows directly: no file backfill may wipe them. The viewer fields
    // stay empty so `poll` leaves the seeded list alone.
    s.logs_open = true;
    s.logs_loading = false;
    s.logs_file_error = None;
    s.logs_skipped_files.clear();
    s.logs_viewer = None;
    s.logs_offset = [0.0, 0.0];
    s.logs_size = LOGS_DIALOG_SIZE;
}

fn preferences_update(s: &mut State) {
    s.tab = Tab::Preferences;
    s.system.login.status = Some(rune::login_item::LoginItemStatus::Enabled);
    s.updater.inject(meshly_updater::Event::Available {
        info: meshly_updater::UpdateInfo {
            version: "0.2.0".to_owned(),
            tag: "v0.2.0".to_owned(),
            notes: "Faster peer discovery and automatic desktop updates.".to_owned(),
            release_url: "https://github.com/wms-why/meshly-desktop/releases/tag/v0.2.0".to_owned(),
            platform: Some("macos-aarch64".to_owned()),
            key_id: Some("v1".to_owned()),
            asset: Some(meshly_updater::PlatformAsset {
                url: "https://github.com/wms-why/meshly-desktop/releases/download/v0.2.0/meshly-macos-aarch64.app.tar.gz"
                    .to_owned(),
                sha256: "0".repeat(64),
                size: Some(18_400_000),
                format: meshly_updater::AssetFormat::MacAppTarGz,
                signature: None,
            }),
            target: meshly_updater::InstallTarget::MacApp(PathBuf::from("/Applications/meshly.app")),
        },
        silent: false,
    });
}

fn light(s: &mut State) {
    s.store.theme = Theme::Light;
}

fn dark(s: &mut State) {
    s.store.theme = Theme::Dark;
}

fn en(s: &mut State) {
    s.set_locale(0);
}

fn zh(s: &mut State) {
    if let Some(index) = i18n::index_of("zh") {
        s.set_locale(index);
    }
}

/// Every scene the binary offers (`--list-scenes`).
///
/// The type is Rune's own `AppSpec::scenes` shape; naming it would only hide that.
#[allow(clippy::type_complexity)]
pub static SCENES: &[(&str, fn(&mut State))] = &[
    ("overview", overview),
    ("services", services),
    ("services-preview", services_preview),
    ("share-preview", share_preview),
    ("devices", devices),
    ("devices-account", account_preview),
    ("devices-preview", devices_preview),
    ("preferences", preferences),
    ("preferences-waiting", account_waiting),
    ("logs", preferences_log),
    ("preferences-update", preferences_update),
    ("light", light),
    ("dark", dark),
    ("en", en),
    ("zh", zh),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_tab_has_a_scene_a_page_key_and_a_nav_key() {
        let _guard = crate::i18n::lock_locale();
        for tab in Tab::ALL {
            assert!(
                SCENES.iter().any(|(name, apply)| {
                    let mut state = State::in_memory();
                    apply(&mut state);
                    state.tab == tab && *name == tab.scene()
                }),
                "{tab:?} needs a scene named {:?}",
                tab.scene()
            );
            assert!(tab.page_key().starts_with("page-"));
            assert!(tab.nav_key().starts_with("nav-"));
        }
    }

    #[test]
    fn a_device_date_is_a_utc_day() {
        let _guard = crate::i18n::lock_locale();
        assert_eq!(format_day(0), "1970-01-01");
        assert_eq!(format_day(1_764_547_200_000), "2025-12-01");
        assert_eq!(format_day(1_765_000_000_000), "2025-12-06");
        // 2024 was a leap year: the day after 28 February is the 29th.
        assert_eq!(format_day(1_709_164_800_000), "2024-02-29");
        // And a time of day does not move the day: 23:59:59Z is still that day.
        assert_eq!(format_day(1_764_547_200_000 + 86_399_000), "2025-12-01");
    }

    #[test]
    fn the_theme_preference_maps_onto_rune_color_schemes() {
        let _guard = crate::i18n::lock_locale();
        let mut state = State::in_memory();
        state.store.theme = Theme::Light;
        assert_eq!(state.scheme(), ColorScheme::Light);
        assert!(
            !state.is_dark(true),
            "an explicit light theme wins over a dark system"
        );
        state.store.theme = Theme::Dark;
        assert!(
            state.is_dark(false),
            "an explicit dark theme wins over a light system"
        );
        state.set_theme(Theme::System);
        assert!(state.is_dark(true), "system follows the OS");
        assert!(!state.is_dark(false));
    }

    #[test]
    fn switching_language_is_remembered_and_idempotent() {
        let _guard = crate::i18n::lock_locale();
        let mut state = State::in_memory();
        let zh = i18n::index_of("zh").expect("zh locale");
        // The OS language may already be zh on a developer machine; start from the source locale.
        state.set_locale(0);
        assert!(state.set_locale(zh));
        assert_eq!(state.locale, zh);
        assert_eq!(state.store.locale.as_deref(), Some("zh"));
        assert!(
            !state.set_locale(zh),
            "picking the same language again changes nothing"
        );
        state.set_locale(0);
    }

    #[test]
    fn a_stale_log_snapshot_never_repopulates_a_cleared_ring() {
        let _guard = crate::i18n::lock_locale();
        let _log_guard = crate::tests::lock_logs();
        let mut state = State::in_memory();
        state.logs_open = true;
        let stale_generation = state.logs_generation;
        // No viewer is attached, so this clear is only the generation/watermark advance; a fixture
        // or an unbounded viewer is not reopened.
        state.clear_logs();
        assert!(state.logs_viewer.is_none(), "clear opens no viewer without one");
        state.logs_loading = true;
        state.logs_viewer_generation = stale_generation;
        let (snapshot_tx, snapshot_rx) = std::sync::mpsc::channel();
        let (_live_tx, live_rx) = std::sync::mpsc::sync_channel(1);
        snapshot_tx
            .send(meshly_engine::logs::ViewerSnapshot {
                records: vec![LogRecord {
                    seq: 1,
                    at: std::time::SystemTime::now(),
                    source: LogSource::Engine,
                    level: LogLevel::Info,
                    target: "meshly_engine".to_owned(),
                    message: "pre-clear".to_owned(),
                }],
                file_error: None,
                skipped_files: Vec::new(),
            })
            .expect("snapshot queued");
        state.logs_viewer = Some(meshly_engine::logs::Viewer {
            snapshot: snapshot_rx,
            live: live_rx,
        });

        assert!(state.sync_logs(), "stale snapshot ends loading");
        assert!(
            state.logs.is_empty(),
            "a snapshot from before clear must not reappear"
        );
        assert!(!state.logs_loading);
    }

    #[test]
    fn a_fresh_state_is_unconnected_and_starts_on_overview() {
        let _guard = crate::i18n::lock_locale();
        let state = State::in_memory();
        assert_eq!(state.tab, Tab::Overview);
        assert!(state.engine.node_id().is_none());
        assert!(!state.net.session().signed_in());
    }

    #[test]
    fn a_cloud_row_and_a_matching_direct_row_merge_into_one() {
        let direct = DirectConnection {
            id: "dev-1".to_owned(),
            service: "web".to_owned(),
            kind: ServiceKind::Tcp,
            target_node_id: "a".repeat(64),
            local_bind: "127.0.0.1:8080".to_owned(),
            user: None,
            keepalive_secs: None,
            created_at: 0,
        };
        let cloud = CloudRow {
            device_id: "dev-1".to_owned(),
            service: "web".to_owned(),
            kind: ServiceKind::Tcp,
            target_node_id: "a".repeat(64),
            local_bind: "127.0.0.1:8080".to_owned(),
        };
        let merged = merge_rows(std::slice::from_ref(&cloud), std::slice::from_ref(&direct));
        assert_eq!(merged.len(), 1, "one row per serviceKey(id, service)");
        assert_eq!(
            merged[0].source,
            RowSource::Cloud,
            "the cloud row wins, as in the Tauri client"
        );
        assert_eq!(merged[0].key, "dev-1:web");

        // A direct row for a *different* service on the same device survives.
        let mut other = direct.clone();
        other.service = "ssh".to_owned();
        let merged = merge_rows(std::slice::from_ref(&cloud), &[direct, other]);
        assert_eq!(merged.len(), 2);
    }

    #[test]
    fn an_ssh_direct_row_becomes_an_ssh_forward_and_a_tcp_row_a_consume() {
        let _guard = crate::i18n::lock_locale();
        let mut state = State::in_memory();
        state.store.direct = vec![
            DirectConnection {
                id: "direct-aaaaaaaa-web".to_owned(),
                service: "web".to_owned(),
                kind: ServiceKind::Tcp,
                target_node_id: "a".repeat(64),
                local_bind: "127.0.0.1:8080".to_owned(),
                user: None,
                keepalive_secs: None,
                created_at: 0,
            },
            DirectConnection {
                id: "direct-aaaaaaaa-shell".to_owned(),
                service: "shell".to_owned(),
                kind: ServiceKind::Ssh,
                target_node_id: "a".repeat(64),
                local_bind: "127.0.0.1:0".to_owned(),
                user: Some("ubuntu".to_owned()),
                keepalive_secs: None,
                created_at: 0,
            },
        ];
        for row in &state.store.direct {
            let reference = secret_reference(SecretScope::Consume, &row.id, &row.service);
            state.secrets.insert(reference, "s3cret".to_owned());
        }
        // Only the ssh row is switched on.
        state
            .store
            .enabled
            .insert("direct-aaaaaaaa-shell:shell".to_owned(), true);

        let services = state.services();
        assert!(
            services.consume.is_empty(),
            "a disabled row is not published"
        );
        assert_eq!(services.ssh_forward.len(), 1);
        assert_eq!(services.ssh_forward[0].name, "shell");
        assert_eq!(services.ssh_forward[0].user.as_deref(), Some("ubuntu"));

        state
            .store
            .enabled
            .insert("direct-aaaaaaaa-web:web".to_owned(), true);
        let services = state.services();
        assert_eq!(services.consume.len(), 1);
        assert_eq!(services.consume[0].name, "web");
        assert!(
            services.ssh_forward.iter().all(|row| row.name != "web"),
            "kind = ssh never lands in [[consume]]"
        );
    }
}
