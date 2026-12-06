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
//! * [`State::net`] — the meshly-web client. M0: constructed, never called.
//! * [`State::store`] — the persisted document (theme, locale, worker URL, the service tables and
//!   the self-hosted control plane's server NodeID). The UI reads the theme and locale from here
//!   so there is exactly one source of truth.
//! * [`State::secrets`] — the in-memory copy of what the keychain holds, keyed by
//!   [`meshly_store::secret_reference`]. Secrets are **never** written into the document.
//! * [`State::io`] — the handle to the store's worker thread: every file write and every keychain
//!   call goes out as a job, and the answers come back through `poll`.
//! * [`State::forms`] — the text fields' [`TextEdit`]s and the two toggles the Services and
//!   Preferences forms own.
//!
//! Threading: everything in here is touched on the UI thread only. `Engine` and `StoreIo` hold
//! `Send` handles whose worker threads live in `rune::task::serve`; the values they hand back
//! arrive through [`poll`], on this thread, between frames.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rune::{ColorScheme, TextEdit, Tx, Waker};
use rune_kit::shell::PaneState;

use meshly_engine::{ConsumeRow, ControlPlane, Engine, EngineConfig, Services, SshForwardRow, SshRow, StaticRow};
use meshly_net::{Client, Endpoint};
use meshly_store::{
    ControlPlaneSettings, DirectConnection, MemorySecrets, SecretScope, SecretStore, ServiceKind, SshServer,
    StaticFolder, Store, StoreEvent, StoreIo, Theme, generate_secret, is_valid_addr, is_valid_node_id,
    is_valid_service_name, secret_reference, service_key,
};

use crate::i18n::{self, t};

/// How long the `overview` scene waits for the engine to load the identity. `--snap` and `--tree`
/// capture frame 0, where the read would still be in flight; a scene is startup code, not a frame.
const ENGINE_SETTLE: Duration = Duration::from_secs(5);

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
    pub ssh_name: TextEdit,
    pub ssh_addr: TextEdit,
    pub ssh_user: TextEdit,
    pub ssh_keepalive: TextEdit,
    pub control_node: TextEdit,
    pub control_token: TextEdit,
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

/// Everything the app knows. Cheap to construct (`State::new`), never sent anywhere.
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
    /// The config the engine is running no longer matches the store: Apply & Start says so.
    pub dirty: bool,
    /// The last thing a form refused to do, in the engine's or this crate's own words.
    pub notice: Option<String>,
    pub forms: Forms,
    /// Cloud rows, empty until M4 fills them. Kept as a field so the merge has a real source.
    pub cloud: Vec<CloudRow>,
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
        let (mut store, legacy) = Store::load_from(&path).unwrap_or_default();
        if tooling_run() {
            // `--snap` / `--tree` / `--script` pass `--theme`, which only sets the *system*
            // appearance. A stored preference would silently override the capture, so a tooling
            // run follows the system, and writes nothing.
            store.theme = Theme::System;
        }
        let mut state = State::with_store(store, path, Arc::new(meshly_store::KeychainSecrets::system()));
        for secret in legacy {
            // A Tauri-era document's plaintext secret is moved into the keychain and dropped
            // from the document by the next save.
            state.secrets.insert(secret.reference.clone(), secret.secret.clone());
            state.io.write_secret(&secret.reference, &secret.secret);
        }
        state
    }

    /// The same state with an explicit document, path and secret store — the seam every test and
    /// the headless tooling use so a run never touches the developer's own settings or keychain.
    pub fn with_store(store: Store, path: PathBuf, secrets: Arc<dyn SecretStore>) -> State {
        let locale = i18n::initial_locale(store.locale.as_deref());
        i18n::set_locale(locale);
        i18n::install_labels();
        let mut forms = Forms::default();
        if let Some(node) = store.control.server_node_id.as_deref() {
            forms.control_node.text = node.to_owned();
        }
        State {
            tab: Tab::Overview,
            locale,
            // Wide enough for "Preferences" plus its icon, and never narrower than the word.
            sidebar: PaneState::new(232.0).range(196.0, 360.0),
            engine: Engine::new(),
            net: Client::new(Endpoint::default()),
            io: StoreIo::new(path, secrets),
            store,
            secrets: BTreeMap::new(),
            dirty: false,
            notice: None,
            forms,
            cloud: Vec::new(),
        }
    }

    /// A state whose document and secrets live in memory: no keychain, no prompt, and the file it
    /// would write goes to the temp directory rather than next to the binary.
    pub fn in_memory() -> State {
        State::with_store(
            Store::default(),
            std::env::temp_dir().join(format!("meshly-desktop-in-memory-{}.json", std::process::id())),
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
        self.persist();
        true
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

    /// Marks the engine's running config stale and writes the document.
    fn touch(&mut self) {
        self.dirty = true;
        self.persist();
    }

    /// Every keychain reference the current document needs.
    pub fn secret_references(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .candidates()
            .iter()
            .map(|row| secret_reference(SecretScope::Consume, &row.id, &row.service))
            .collect();
        out.extend(self.store.statics.iter().map(|row| secret_reference(SecretScope::Static, "", &row.name)));
        out.extend(self.store.ssh.iter().map(|row| secret_reference(SecretScope::Ssh, "", &row.name)));
        out.push(secret_reference(SecretScope::ControlPlane, "", ""));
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
        self.store.enabled.insert(key.to_owned(), on);
        self.touch();
    }

    /// Adds a direct connection from the form. Returns whether it was accepted; a refusal says
    /// why in `notice` rather than adding a row the engine would reject later.
    pub fn add_direct(&mut self) -> bool {
        let service = trimmed(&self.forms.direct_service);
        let node = trimmed(&self.forms.direct_node);
        let kind = ServiceKind::from_index(self.forms.direct_kind);
        if !is_valid_service_name(&service) {
            self.notice = Some(t!("services.error.service").to_owned());
            return false;
        }
        if !is_valid_node_id(&node) {
            self.notice = Some(t!("services.error.node").to_owned());
            return false;
        }
        let bind = {
            let typed = trimmed(&self.forms.direct_bind);
            if typed.is_empty() { default_local_bind(&service, kind) } else { typed }
        };
        if !is_valid_addr(&bind) {
            self.notice = Some(t!("services.error.addr").to_owned());
            return false;
        }
        let user = {
            let typed = trimmed(&self.forms.direct_user);
            (!typed.is_empty()).then_some(typed)
        };
        let id = DirectConnection::make_id(&node, &service);
        if self.store.direct.iter().any(|row| row.id == id) {
            self.notice = Some(t!("services.error.duplicate").to_owned());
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
        self.notice = None;
        true
    }

    /// Removes a direct connection and its secret.
    pub fn remove_direct(&mut self, index: usize) {
        if index >= self.store.direct.len() {
            return;
        }
        let row = self.store.direct.remove(index);
        self.store.enabled.remove(&row.key());
        let reference = secret_reference(SecretScope::Consume, &row.id, &row.service);
        self.secrets.remove(&reference);
        self.io.delete_secret(&reference);
        self.touch();
    }

    /// Adds a static folder from the form.
    pub fn add_static(&mut self) -> bool {
        let name = trimmed(&self.forms.static_name);
        let dir = trimmed(&self.forms.static_dir);
        if !is_valid_service_name(&name) {
            self.notice = Some(t!("services.error.service").to_owned());
            return false;
        }
        if dir.is_empty() {
            self.notice = Some(t!("services.error.dir").to_owned());
            return false;
        }
        if self.store.statics.iter().any(|row| row.name == name) {
            self.notice = Some(t!("services.error.duplicate").to_owned());
            return false;
        }
        let listing = self.forms.static_listing;
        self.store.statics.push(StaticFolder { name: name.clone(), root_dir: dir, allow_directory_listing: listing });
        self.generate_secret(&secret_reference(SecretScope::Static, "", &name));
        self.forms.static_name.text.clear();
        self.forms.static_dir.text.clear();
        self.forms.static_listing = false;
        self.notice = None;
        true
    }

    /// Removes a static folder and its secret.
    pub fn remove_static(&mut self, index: usize) {
        if index >= self.store.statics.len() {
            return;
        }
        let row = self.store.statics.remove(index);
        let reference = secret_reference(SecretScope::Static, "", &row.name);
        self.secrets.remove(&reference);
        self.io.delete_secret(&reference);
        self.touch();
    }

    /// Adds a published SSH server from the form.
    pub fn add_ssh(&mut self) -> bool {
        let name = trimmed(&self.forms.ssh_name);
        let addr = trimmed(&self.forms.ssh_addr);
        if !is_valid_service_name(&name) {
            self.notice = Some(t!("services.error.service").to_owned());
            return false;
        }
        if !is_valid_addr(&addr) {
            self.notice = Some(t!("services.error.addr").to_owned());
            return false;
        }
        if self.store.ssh.iter().any(|row| row.name == name) {
            self.notice = Some(t!("services.error.duplicate").to_owned());
            return false;
        }
        let user = {
            let typed = trimmed(&self.forms.ssh_user);
            (!typed.is_empty()).then_some(typed)
        };
        let keepalive = trimmed(&self.forms.ssh_keepalive).parse::<u64>().ok();
        self.store.ssh.push(SshServer { name: name.clone(), local_addr: addr, user, keepalive_secs: keepalive, enabled: true });
        self.generate_secret(&secret_reference(SecretScope::Ssh, "", &name));
        self.forms.ssh_name.text.clear();
        self.forms.ssh_user.text.clear();
        self.forms.ssh_keepalive.text.clear();
        self.notice = None;
        true
    }

    /// Removes a published SSH server and its secret.
    pub fn remove_ssh(&mut self, index: usize) {
        if index >= self.store.ssh.len() {
            return;
        }
        let row = self.store.ssh.remove(index);
        let reference = secret_reference(SecretScope::Ssh, "", &row.name);
        self.secrets.remove(&reference);
        self.io.delete_secret(&reference);
        self.touch();
    }

    // --- Control plane (Preferences) ---------------------------------------------------------

    /// The control plane the engine should join, when both halves are present: the server NodeID
    /// from the document, the group token from the keychain.
    pub fn control_plane(&self) -> Option<ControlPlane> {
        let server_node_id = self.store.control.server_node_id.clone()?;
        let group_token = self.secret(&secret_reference(SecretScope::ControlPlane, "", ""))?.to_owned();
        if server_node_id.is_empty() || group_token.is_empty() {
            return None;
        }
        Some(ControlPlane { server_node_id, group_token })
    }

    /// Saves the self-hosted control plane: server NodeID into the document, group token into the
    /// keychain. Returns whether it was accepted.
    pub fn save_control_plane(&mut self) -> bool {
        let node = trimmed(&self.forms.control_node);
        let token = trimmed(&self.forms.control_token);
        if !is_valid_node_id(&node) {
            self.notice = Some(t!("services.error.node").to_owned());
            return false;
        }
        if token.is_empty() {
            self.notice = Some(t!("preferences.control.error.token").to_owned());
            return false;
        }
        self.store.control = ControlPlaneSettings { server_node_id: Some(node) };
        let reference = secret_reference(SecretScope::ControlPlane, "", "");
        self.io.write_secret(&reference, &token);
        self.secrets.insert(reference, token);
        self.forms.control_token.text.clear();
        self.notice = None;
        self.touch();
        true
    }

    /// Forgets the self-hosted control plane, in the document and in the keychain.
    pub fn clear_control_plane(&mut self) {
        self.store.control = ControlPlaneSettings::default();
        let reference = secret_reference(SecretScope::ControlPlane, "", "");
        self.secrets.remove(&reference);
        self.io.delete_secret(&reference);
        self.forms.control_node.text.clear();
        self.forms.control_token.text.clear();
        self.touch();
    }

    // --- Apply & Start ------------------------------------------------------------------------

    /// The engine tables this document describes, with the enabled consumer rows split into
    /// `[[consume]]` and `[[ssh_forward]]` — the table is the encoding of a row's kind.
    pub fn services(&self) -> Services {
        let mut services = Services::default();
        for row in &self.store.statics {
            services.statics.push(StaticRow {
                name: row.name.clone(),
                root_dir: PathBuf::from(&row.root_dir),
                allow_directory_listing: row.allow_directory_listing,
                shared_secret: self.secret(&secret_reference(SecretScope::Static, "", &row.name)).unwrap_or_default().to_owned(),
            });
        }
        for row in &self.store.ssh {
            if !row.enabled {
                continue;
            }
            services.ssh.push(SshRow {
                name: row.name.clone(),
                local_addr: row.local_addr.clone(),
                shared_secret: self.secret(&secret_reference(SecretScope::Ssh, "", &row.name)).unwrap_or_default().to_owned(),
                user: row.user.clone(),
                keepalive_secs: row.keepalive_secs,
            });
        }
        for row in self.candidates() {
            if !self.is_enabled(&row.key) {
                continue;
            }
            let secret = self.secret(&secret_reference(SecretScope::Consume, &row.id, &row.service)).unwrap_or_default().to_owned();
            if row.kind == ServiceKind::Ssh {
                services.ssh_forward.push(SshForwardRow {
                    name: row.service.clone(),
                    local_bind: row.local_bind.clone(),
                    shared_secret: secret,
                    user: row.user.clone(),
                    keepalive_secs: row.keepalive_secs,
                });
            } else {
                services.consume.push(ConsumeRow {
                    name: row.service.clone(),
                    local_bind: row.local_bind.clone(),
                    shared_secret: secret,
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
        self.notice = None;
        self.engine.configure(EngineConfig {
            identity_path: self.engine.config().identity_path.clone(),
            control: self.control_plane(),
            services: self.services(),
        });
        self.engine.apply_services(self.services());
        self.dirty = false;
        self.persist();
    }
}

/// Whether this process is rendering a `--snap` / `--tree` / `--script` run.
fn tooling_run() -> bool {
    rune::tooling::headless_run().is_some()
}

fn trimmed(edit: &TextEdit) -> String {
    edit.text.trim().to_owned()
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
    state.engine.attach(waker.clone());
    state.io.attach(waker);
    // The keychain is read here, on the worker thread — never in `init`, where a prompt would
    // delay the first frame.
    state.io.read_secrets(state.secret_references());
}

/// `AppSpec::poll` — moves the engine's and the store's events into `State` once per frame and
/// says whether anything changed.
///
/// Never blocks: both threads have already built every value this reads, and the drain is a
/// `Vec` swap plus a handful of assignments.
pub fn poll(state: &mut State, _seconds: f64, _tx: &mut Tx) -> bool {
    let mut changed = state.engine.poll();
    for event in state.io.poll() {
        match event {
            StoreEvent::Secret { reference, secret } => {
                if let Some(secret) = secret {
                    changed |= state.secrets.insert(reference, secret).is_none();
                }
            }
            StoreEvent::Saved => {}
            StoreEvent::Failed(message) => {
                state.notice = Some(message);
                changed = true;
            }
        }
    }
    changed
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
    s.engine.start();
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
        s.secrets
            .insert(secret_reference(SecretScope::Consume, &id, service), "0123456789abcdef".to_owned());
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
    s.secrets.insert(secret_reference(SecretScope::Static, "", "files"), "0123456789abcdef".to_owned());
    s.store.statics.push(StaticFolder {
        name: "files".to_owned(),
        root_dir: "/srv/files".to_owned(),
        allow_directory_listing: true,
    });
    s.secrets.insert(secret_reference(SecretScope::Ssh, "", "box"), "0123456789abcdef".to_owned());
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
    s.engine.apply(meshly_engine::EngineEvent::Status(meshly_engine::EngineStatus {
        consumers,
        ..meshly_engine::EngineStatus::default()
    }));
    s.dirty = true;
}

fn devices(s: &mut State) {
    s.tab = Tab::Devices;
}

fn preferences(s: &mut State) {
    s.tab = Tab::Preferences;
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
    ("devices", devices),
    ("preferences", preferences),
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
    fn the_theme_preference_maps_onto_rune_color_schemes() {
        let _guard = crate::i18n::lock_locale();
        let mut state = State::in_memory();
        state.store.theme = Theme::Light;
        assert_eq!(state.scheme(), ColorScheme::Light);
        assert!(!state.is_dark(true), "an explicit light theme wins over a dark system");
        state.store.theme = Theme::Dark;
        assert!(state.is_dark(false), "an explicit dark theme wins over a light system");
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
        assert!(!state.set_locale(zh), "picking the same language again changes nothing");
        state.set_locale(0);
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
        assert_eq!(merged[0].source, RowSource::Cloud, "the cloud row wins, as in the Tauri client");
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
        state.store.enabled.insert("direct-aaaaaaaa-shell:shell".to_owned(), true);

        let services = state.services();
        assert!(services.consume.is_empty(), "a disabled row is not published");
        assert_eq!(services.ssh_forward.len(), 1);
        assert_eq!(services.ssh_forward[0].name, "shell");
        assert_eq!(services.ssh_forward[0].user.as_deref(), Some("ubuntu"));

        state.store.enabled.insert("direct-aaaaaaaa-web:web".to_owned(), true);
        let services = state.services();
        assert_eq!(services.consume.len(), 1);
        assert_eq!(services.consume[0].name, "web");
        assert!(services.ssh_forward.iter().all(|row| row.name != "web"), "kind = ssh never lands in [[consume]]");
    }
}
