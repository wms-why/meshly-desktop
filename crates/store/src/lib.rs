//! Local persistence for the desktop app: one JSON document in the app's config directory,
//! plus the system keychain for secrets.
//!
//! This crate is the **only** one that touches the filesystem or the keychain (`AGENTS.md`).
//! Nothing here ever runs on the frame thread: the app holds a [`StoreIo`] handle, handlers push
//! jobs onto its channel, and the answers come back as [`StoreEvent`]s through the Rune waker.
//!
//! # The document
//!
//! `<config_dir>/meshly-desktop/settings.json`, one object, keys exactly as the Tauri client
//! spelled them (so a user can keep both installed while the Rune client is validated):
//!
//! | key | holds |
//! |---|---|
//! | [`keys::ENABLED_SERVICES`] | which consumer rows are on, keyed by [`service_key`] |
//! | [`keys::DIRECT_CONNECTIONS`] | direct-connect rows: NodeID, service, kind, user, local bind |
//! | [`keys::EXPOSE_SERVICES`] | local-TCP publish rows: address, enabled, public uuid |
//! | [`keys::SSH_SERVERS`] | SSH publish rows: address, user, keepalive |
//! | [`keys::STATIC_FOLDERS`] | static-folder publish rows: path, list-directory flag |
//! | [`keys::LOCALE`] | `en` / `zh`, or absent to follow the OS |
//! | [`keys::THEME`] | `light` / `dark` / `system` |
//! | [`keys::CONTROL_PLANE`] | the self-hosted control plane's server NodeID (M2) |
//! | [`keys::INSTALL_ID`] | the random per-install id diagnostics telemetry dedupes by (never derived) |
//! | [`keys::DIAGNOSTICS`] | `true` / `false`: whether diagnostics may be sent (`None` = yes) |
//! | [`keys::ONBOARDING_DISMISSED`] | `true` when the first-run checklist was dismissed |
//!
//! Row shapes mirror the Tauri client's own (`id` / `service` / `kind` / `targetNodeId` /
//! `localBind` / `user` / `keepaliveSecs` / `createdAt` for a direct row, `name` / `root_dir` /
//! `allow_directory_listing` for a static folder, `name` / `local_addr` / `enabled` for a local TCP
//! service, `name` / `local_addr` / `user` / `keepalive_secs` / `enabled` for an SSH server) — minus
//! the secrets.
//!
//! # Secrets are **not** in the document
//!
//! A service's `shared_secret` goes to the system keychain through `rune::credentials` (macOS
//! Keychain, Windows Credential Manager, libsecret on Linux) behind the [`SecretStore`] seam.
//! Rune's store keeps **one credential per service name**, so the keychain service name is
//! `meshly-desktop/<reference>` (see [`keychain_service`]) and the account is [`SECRET_ACCOUNT`].
//! A Tauri document that still carries a plaintext `shared_secret` / `sharedSecret` field is
//! migrated into the keychain on load and the field is dropped on the next write
//! ([`Store::load_from`] returns what it found as [`LegacySecret`]s).
//!
//! # Threading
//!
//! `Store::load_from` / `Store::save_to` are blocking and are called from [`StoreIo`]'s worker
//! thread (and from tests). The frame thread only ever calls the `StoreIo` methods, which push a
//! `Send` job and return.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};

use rune::Waker;

#[cfg(test)]
static PARENT_DIR_SYNCS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// The document's keys, spelled as the Tauri client spelled them.
pub mod keys {
    pub const ENABLED_SERVICES: &str = "enabled-services";
    pub const DIRECT_CONNECTIONS: &str = "direct-connections";
    pub const EXPOSE_SERVICES: &str = "expose-services";
    pub const SSH_SERVERS: &str = "ssh-servers";
    pub const STATIC_FOLDERS: &str = "static-folders";
    pub const LOCALE: &str = "locale";
    pub const THEME: &str = "theme";
    /// Added by this client: a runtime-overridable meshly-web origin.
    ///
    /// Superseded by [`CONNECTION`]'s `web_url_override`; a document that still has it is migrated
    /// on load and the key is not written again.
    pub const WORKER_URL: &str = "worker-url";
    /// The unified connection model: official (the default) or self-hosted, plus the overrides.
    pub const CONNECTION: &str = "connection";
    /// Added by this client (M2): the self-hosted control plane's server NodeID. The group token
    /// that goes with it lives in the keychain, never here.
    ///
    /// Superseded by [`CONNECTION`]'s `self_hosted`; a document that still has a NodeID here is
    /// migrated to `mode = "self_hosted"` on load.
    pub const CONTROL_PLANE: &str = "control-plane";
    /// Added by P7: joined group names and credential kinds. Secrets live in the keychain.
    pub const GROUPS: &str = "groups";
    /// Added by the updater: whether launch checks for updates (`None` = true).
    pub const CHECK_UPDATES: &str = "check-updates";
    /// Added by diagnostics telemetry: a random UUID v4, created once. This is the **only**
    /// persistent identifier in the whole system; see the note on [`Store::install_id`].
    pub const INSTALL_ID: &str = "install-id";
    /// Added by diagnostics telemetry: whether crash and error reports may be sent (`None` = yes).
    pub const DIAGNOSTICS: &str = "diagnostics";
    /// Whether the person closed the first-run checklist on Overview. Only ever written when it is
    /// `true`, so an install that never dismissed it carries no trace of the feature.
    pub const ONBOARDING_DISMISSED: &str = "onboarding-dismissed";
    /// Same-account remote exposure-config editing (`config-edit`, G4): the local opt-in
    /// switch and the monotonic revision the three exposure tables are committed under.
    pub const CONFIG_EDIT: &str = "config-edit";
    /// Bounded audit ring of applied remote exposure edits (`config-edit-audit`, max 256).
    pub const CONFIG_EDIT_AUDIT: &str = "config-edit-audit";
}

/// Every key this client knows, for the migration test and for a future "reset" action.
pub const ALL_KEYS: &[&str] = &[
    keys::ENABLED_SERVICES,
    keys::DIRECT_CONNECTIONS,
    keys::EXPOSE_SERVICES,
    keys::SSH_SERVERS,
    keys::STATIC_FOLDERS,
    keys::LOCALE,
    keys::THEME,
    keys::CONNECTION,
    keys::WORKER_URL,
    keys::CONTROL_PLANE,
    keys::GROUPS,
    keys::CHECK_UPDATES,
    keys::INSTALL_ID,
    keys::DIAGNOSTICS,
    keys::ONBOARDING_DISMISSED,
    keys::CONFIG_EDIT,
    keys::CONFIG_EDIT_AUDIT,
];

/// The keychain service-name prefix every secret is filed under.
pub const KEYCHAIN_SERVICE: &str = "meshly-desktop";

/// The account name inside a keychain item (Rune's store keeps one credential per service name,
/// so the *service* name carries the row identity and the account is a constant).
pub const SECRET_ACCOUNT: &str = "shared_secret";

/// Where the document lives, relative to the platform config directory
/// (`~/Library/Application Support` on macOS, `%APPDATA%` on Windows, `$XDG_CONFIG_HOME` on
/// Linux).
pub const PATH: &str = "meshly-desktop/settings.json";

/// The keychain account for one service's `shared_secret` (the Tauri client's own spelling; the
/// scoped [`secret_reference`] is what this client actually files secrets under).
pub fn secret_account(id: &str, service: &str) -> String {
    format!("{id}/{service}")
}

/// The dedupe key for a consumer row: the same `${id}:${service}` pair the Tauri client's
/// `serviceKey(deviceId, service)` produced, so a cloud row and a direct row for one tunnel
/// collapse into a single toggle.
pub fn service_key(id: &str, service: &str) -> String {
    format!("{id}:{service}")
}

/// Which table a secret belongs to, so two rows that happen to share a name cannot collide.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SecretScope {
    /// A consumed row (`[[consume]]` / `[[ssh_forward]]`).
    Consume,
    /// A published local TCP service (`[[expose]]`).
    Expose,
    /// A published static folder (`[[static]]`).
    Static,
    /// A published SSH server (`[[ssh]]`).
    Ssh,
    /// The self-hosted control plane's group token.
    ControlPlane,
    /// The meshly.example session cookie. Not a shared secret: an HTTP session the app persists so a
    /// launch can restore the session without sending the user back to the browser.
    Session,
    /// One joined group's password or legacy token, keyed by group name.
    Group,
    /// The P6 entitlement token minted for this device's NodeID.
    Entitlement,
}

/// The stable reference of one row's secret, as filed in the keychain and as the key of the
/// app's in-memory secret map.
pub fn secret_reference(scope: SecretScope, id: &str, service: &str) -> String {
    match scope {
        SecretScope::Consume => format!("consume/{id}/{service}"),
        SecretScope::Expose => format!("expose/{service}"),
        SecretScope::Static => format!("static/{service}"),
        SecretScope::Ssh => format!("ssh/{service}"),
        SecretScope::ControlPlane => "control-plane/group-token".to_owned(),
        SecretScope::Session => "session/meshly-link".to_owned(),
        SecretScope::Group => format!("group/{service}"),
        SecretScope::Entitlement => "session/entitlement-token".to_owned(),
    }
}

/// The keychain *service name* for a reference. Rune's credential store keeps one item per
/// service name, so the reference has to be part of it rather than the account.
pub fn keychain_service(reference: &str) -> String {
    format!("{KEYCHAIN_SERVICE}/{reference}")
}

/// How the theme preference is stored: the three states app.css shows, not a boolean.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    Light,
    Dark,
    #[default]
    System,
}

impl Theme {
    /// The stored spelling, or `None` for an unrecognised value (the caller keeps the default).
    pub fn parse(raw: &str) -> Option<Theme> {
        match raw {
            "light" => Some(Theme::Light),
            "dark" => Some(Theme::Dark),
            "system" => Some(Theme::System),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Theme::Light => "light",
            Theme::Dark => "dark",
            Theme::System => "system",
        }
    }
}

/// Which engine table a consumer row lands in: `ssh` becomes `[[ssh_forward]]`, everything else
/// `[[consume]]`. The engine has no `kind` field — the table is the encoding.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServiceKind {
    #[default]
    Tcp,
    Static,
    Ssh,
}

impl ServiceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ServiceKind::Tcp => "tcp",
            ServiceKind::Static => "static",
            ServiceKind::Ssh => "ssh",
        }
    }

    /// The i18n key suffix the UI uses for this kind.
    pub fn key(self) -> &'static str {
        self.as_str()
    }

    /// The index of this kind in the UI's kind control.
    pub fn index(self) -> usize {
        match self {
            ServiceKind::Tcp => 0,
            ServiceKind::Static => 1,
            ServiceKind::Ssh => 2,
        }
    }

    pub fn from_index(index: usize) -> ServiceKind {
        match index {
            1 => ServiceKind::Static,
            2 => ServiceKind::Ssh,
            _ => ServiceKind::Tcp,
        }
    }
}

/// Whether a joined group's keychain secret is a password or a legacy token.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GroupSecretKind {
    #[default]
    Password,
    Token,
}

/// One joined group in `settings.json`: name + credential kind, never the secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredGroup {
    pub name: String,
    #[serde(default)]
    pub kind: GroupSecretKind,
}

/// One direct connection: a peer reached by NodeID and service name, with no account.
///
/// The `id` is `direct-<first 8 of the NodeID>-<service>`, exactly as the Tauri client's
/// `makeDirectId` produced it, so a cloud row and a direct row share one [`service_key`] space.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectConnection {
    pub id: String,
    pub service: String,
    pub kind: ServiceKind,
    pub target_node_id: String,
    pub local_bind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive_secs: Option<u64>,
    #[serde(default)]
    pub created_at: i64,
}

impl DirectConnection {
    /// The Tauri client's `makeDirectId`.
    pub fn make_id(target_node_id: &str, service: &str) -> String {
        let head: String = target_node_id.chars().take(8).collect();
        format!("direct-{head}-{service}")
    }

    pub fn key(&self) -> String {
        service_key(&self.id, &self.service)
    }
}

/// One static folder this device publishes (`[[static]]`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticFolder {
    pub name: String,
    pub root_dir: String,
    #[serde(default)]
    pub allow_directory_listing: bool,
    /// Public publishing identifier; `None` = group-only.
    ///
    /// In the **document**, not the keychain: it has to appear in the `ClientConfig` the engine
    /// builds, and it is no more a secret than the URL it becomes. It is still never logged (see
    /// the manual `Debug`), because it is the address a stranger can reach.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
}

/// The uuid is the one part of a row that is not for a log line, so `Debug` prints its presence
/// and not its value. `PartialEq` keeps it: two rows differing only by uuid are two publishes.
impl fmt::Debug for StaticFolder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticFolder")
            .field("name", &self.name)
            .field("root_dir", &self.root_dir)
            .field("allow_directory_listing", &self.allow_directory_listing)
            .field("uuid", &self.uuid.as_ref().map(|_| "\u{2026}"))
            .finish()
    }
}

/// One local TCP service this device publishes (`[[expose]]`): a port on this machine, reachable by
/// name through the group's HMAC handshake.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExposeService {
    pub name: String,
    pub local_addr: String,
    /// Whether the row is handed to the engine at all. `false` keeps the row (and its secret) in
    /// the document while nothing is published, which is why an older document without the field
    /// is `true`: every row written before the switch existed was published.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Public publishing identifier; `None` = group-only (see [`StaticFolder::uuid`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
}

/// The uuid is redacted here for the same reason it is on [`StaticFolder`]: it is the address a
/// stranger can reach, and `Debug` is what a log line or a panic message prints.
impl fmt::Debug for ExposeService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExposeService")
            .field("name", &self.name)
            .field("local_addr", &self.local_addr)
            .field("enabled", &self.enabled)
            .field("uuid", &self.uuid.as_ref().map(|_| "\u{2026}"))
            .finish()
    }
}

/// One SSH server this device publishes (`[[ssh]]`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshServer {
    pub name: String,
    pub local_addr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// `None` keeps iroh's default keep-alive; `0` means "unset" upstream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive_secs: Option<u64>,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn yes() -> bool {
    true
}

/// Which control plane this install talks to.
///
/// The two modes are one setting, not two features: the official plane needs no configuration at
/// all (the engine discovers it), so "nothing configured" is [`ConnectionMode::Official`] rather
/// than a missing value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionMode {
    /// meshly's own control plane, resolved from the build's default discovery URL.
    #[default]
    Official,
    /// A server this user runs. Nothing about the official deployment is contacted.
    SelfHosted,
}

impl ConnectionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ConnectionMode::Official => "official",
            ConnectionMode::SelfHosted => "self_hosted",
        }
    }
}

/// A self-hosted control plane: where its discovery document lives, and/or its NodeID.
///
/// `url` alone means "discover the identity over HTTPS"; `node_id` alone means "dial this identity,
/// no HTTP at all" (a server with no domain); both means discovery *and* a hard pin, which is the
/// strictest combination meshly-core supports.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelfHostedSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    /// A human-readable name from the invite code, for the Preferences card.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl SelfHostedSettings {
    /// Whether anything was configured at all.
    pub fn is_empty(&self) -> bool {
        self.url.is_none()
            && self.node_id.is_none()
            && self.addrs.is_empty()
            && self.relay_url.is_none()
    }
}

/// The unified connection model (`settings.json`'s `connection`).
///
/// It replaces the old `worker-url` key and `control-plane` table, which were two halves of the
/// same decision and could contradict each other. The overrides are for a build that has to point
/// somewhere else (staging, a mirror) while staying in official mode; they are not a third mode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionSettings {
    #[serde(default)]
    pub mode: ConnectionMode,
    /// Official mode: talk to this meshly-web origin instead of the build's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_url_override: Option<String>,
    /// Official mode: resolve the control plane from this URL instead of the default one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_url_override: Option<String>,
    #[serde(default)]
    pub self_hosted: SelfHostedSettings,
    /// Whether launching the app starts the engine by itself.
    ///
    /// Written `autoStart`, and `true` when the key is absent: a document from before this switch
    /// existed describes an install whose engine was started by hand every launch, and the whole
    /// point of the default is that it stops being a step the user has to remember.
    #[serde(default = "yes")]
    pub auto_start: bool,
}

// Hand-written rather than derived: `bool::default()` is `false`, and every install that has a
// control plane wants the engine up at launch.
impl Default for ConnectionSettings {
    fn default() -> Self {
        ConnectionSettings {
            mode: ConnectionMode::default(),
            web_url_override: None,
            server_url_override: None,
            self_hosted: SelfHostedSettings::default(),
            auto_start: true,
        }
    }
}

impl ConnectionSettings {
    /// Whether the official deployment may be contacted at all. Self-hosted means zero official
    /// traffic: no sign-in, no cookie, no device or group call.
    pub fn uses_cloud(&self) -> bool {
        self.mode == ConnectionMode::Official
    }
}

/// The pre-`connection` self-hosted control plane: a server NodeID in the document, a group token
/// in the keychain. Kept so an existing document still parses; [`Store::migrate_connection`] folds
/// it into [`ConnectionSettings`] and stops writing it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlPlaneSettings {
    /// Written `server_node_id` by this client and `serverNodeId` by the Tauri one; both are read.
    #[serde(
        default,
        alias = "serverNodeId",
        skip_serializing_if = "Option::is_none"
    )]
    pub server_node_id: Option<String>,
}

impl ControlPlaneSettings {
    pub fn is_empty(&self) -> bool {
        self.server_node_id.is_none()
    }
}

/// The document, in memory. Written as one atomic temp-file + rename.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Store {
    #[serde(default, rename = "theme")]
    pub theme: Theme,
    /// i18n locale id (`en`, `zh`); `None` follows the OS on first launch.
    #[serde(default, rename = "locale")]
    pub locale: Option<String>,
    /// The legacy meshly-web override; `connection.web_url_override` supersedes it.
    #[serde(default, rename = "worker-url", skip_serializing_if = "Option::is_none")]
    pub worker_url: Option<String>,
    /// Which consumer rows are on, keyed by [`service_key`].
    #[serde(default, rename = "enabled-services")]
    pub enabled: BTreeMap<String, bool>,
    #[serde(default, rename = "direct-connections")]
    pub direct: Vec<DirectConnection>,
    /// Local TCP services this device publishes (`[[expose]]`), in the order the user added them.
    #[serde(default, rename = "expose-services")]
    pub expose: Vec<ExposeService>,
    #[serde(default, rename = "ssh-servers")]
    pub ssh: Vec<SshServer>,
    #[serde(default, rename = "static-folders")]
    pub statics: Vec<StaticFolder>,
    /// The legacy self-hosted NodeID; `connection.self_hosted` supersedes it.
    #[serde(
        default,
        rename = "control-plane",
        skip_serializing_if = "ControlPlaneSettings::is_empty"
    )]
    pub control: ControlPlaneSettings,
    /// Which control plane this install talks to, and where its two origins point.
    #[serde(default, rename = "connection")]
    pub connection: ConnectionSettings,
    /// Joined node groups (P7); secrets live under `SecretScope::Group`.
    #[serde(default, rename = "groups")]
    pub groups: Vec<StoredGroup>,
    /// Whether the app silently checks GitHub Releases on launch (`None` = enabled).
    #[serde(
        default,
        rename = "check-updates",
        skip_serializing_if = "Option::is_none"
    )]
    pub check_updates: Option<bool>,
    /// The random per-install id diagnostics telemetry deduplicates version distribution by.
    ///
    /// It is a UUID v4, generated once by [`Store::ensure_install_id`] when a document that lacks
    /// it is loaded, and never derived from the Iroh NodeID, the identity key, the machine or the
    /// account. It is the **only** persistent identifier in the system, and it exists so the
    /// server can count *devices* rather than sessions. A document that opts out of diagnostics
    /// still carries it; nothing is sent when the user opts out, so it never leaves the disk.
    #[serde(default, rename = "install-id", skip_serializing_if = "Option::is_none")]
    pub install_id: Option<String>,
    /// Whether diagnostics may be sent (`None` = enabled). Written by the Preferences toggle; the
    /// `MESHLY_DIAGNOSTICS=0` environment variable is checked separately at startup.
    #[serde(default, rename = "diagnostics", skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<bool>,
    /// Whether the first-run checklist on Overview was dismissed. Written only when it is `true`:
    /// a document that never dismissed it does not mention the key at all.
    #[serde(
        default,
        rename = "onboarding-dismissed",
        skip_serializing_if = "is_false"
    )]
    pub onboarding_dismissed: bool,
    /// Same-account remote exposure-config editing: opt-in switch (default off) and the
    /// monotonic revision committed with the three exposure tables.
    #[serde(default, rename = "config-edit")]
    pub config_edit: ConfigEditSettings,
    /// Bounded audit ring of applied remote exposure edits (`config-edit-audit`).
    #[serde(
        default,
        rename = "config-edit-audit",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub config_edit_audit: Vec<ConfigEditAuditEntry>,
}

impl fmt::Debug for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Store")
            .field("theme", &self.theme)
            .field("locale", &self.locale)
            .field("worker_url", &self.worker_url)
            .field("enabled", &self.enabled)
            .field("direct", &self.direct)
            .field("expose", &self.expose)
            .field("ssh", &self.ssh)
            .field("statics", &self.statics)
            .field("control", &self.control)
            .field("connection", &self.connection)
            .field("groups", &self.groups)
            .field("check_updates", &self.check_updates)
            .field(
                "install_id",
                &self.install_id.as_ref().map(|_| "\u{2026}"),
            )
            .field("diagnostics", &self.diagnostics)
            .field("onboarding_dismissed", &self.onboarding_dismissed)
            .field("config_edit", &self.config_edit)
            .field("config_edit_audit", &self.config_edit_audit)
            .finish()
    }
}


/// Same-account remote exposure-config editing settings (`config-edit`).
///
/// The opt-in switch defaults off and the revision is a monotonic `u64` shared by the three
/// exposure tables (`expose-services`, `static-folders`, `ssh-servers`). A local edit to any
/// of those tables and an applied remote edit both advance it by exactly one.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigEditSettings {
    /// Whether same-account devices may edit this device's exposure tables. Default off.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_same_account_edits: bool,
    /// Monotonic revision of the three exposure tables (initial 0).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub revision: u64,
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

/// One applied remote-edit audit entry (`config-edit-audit`). Never carries secrets, uuids,
/// tokens or directory contents.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigEditAuditEntry {
    pub at_ms: i64,
    pub actor_node_id: String,
    pub request_id: String,
    pub added: u32,
    pub updated: u32,
    pub deleted: u32,
    pub tables: Vec<String>,
    pub new_revision: u64,
}

/// Maximum entries kept in the local audit ring.
pub const CONFIG_EDIT_AUDIT_CAP: usize = 256;
/// Maximum compact payload bytes (contract `maxPayloadBytes`).
pub const CONFIG_EDIT_MAX_PAYLOAD_BYTES: usize = 16 * 1024;
/// Maximum ops in one payload (contract `maxOpsPerRequest`).
pub const CONFIG_EDIT_MAX_OPS: usize = 64;
/// Maximum rows in one resulting exposure table (contract `maxRowsPerTable`).
pub const CONFIG_EDIT_MAX_ROWS: usize = 256;

/// One of the three editable exposure tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExposureTable {
    Expose,
    Static,
    Ssh,
}

impl ExposureTable {
    pub fn as_str(self) -> &'static str {
        match self {
            ExposureTable::Expose => "expose",
            ExposureTable::Static => "static",
            ExposureTable::Ssh => "ssh",
        }
    }
}

impl std::str::FromStr for ExposureTable {
    type Err = ();
    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw {
            "expose" => Ok(ExposureTable::Expose),
            "static" => Ok(ExposureTable::Static),
            "ssh" => Ok(ExposureTable::Ssh),
            _ => Err(()),
        }
    }
}

/// Contract error kinds for a refused remote edit, in this crate's own vocabulary.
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
}

/// A refused remote edit. `message` is always sanitized and bounded; it never carries secrets,
/// uuids, payloads or directory contents.
#[derive(Clone, PartialEq, Eq)]
pub struct ConfigEditError {
    pub kind: ConfigEditErrorKind,
    pub message: String,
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
        let message = message.into();
        let message: String = message.chars().take(256).collect();
        Self {
            kind,
            message,
            current_revision: None,
        }
    }

    pub fn stale(current_revision: u64) -> Self {
        Self {
            kind: ConfigEditErrorKind::StaleRevision,
            message: "exposure configuration revision is stale".to_owned(),
            current_revision: Some(current_revision),
        }
    }
}

impl fmt::Display for ConfigEditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ConfigEditError {}

/// A validated candidate for a remote edit: the complete next document (with the incremented
/// revision and audit entry) plus the secrets to file before the atomic write.
#[derive(Clone, PartialEq, Eq)]
pub struct PreparedConfigEdit {
    pub base_revision: u64,
    pub new_revision: u64,
    pub new_store: Store,
    /// `(keychain reference, fresh secret)` for newly added rows. Debug redacts values.
    pub new_secrets: Vec<(String, String)>,
    /// References of rows removed by this edit (best-effort cleanup after commit).
    pub deleted_secrets: Vec<String>,
    pub added: u32,
    pub updated: u32,
    pub deleted: u32,
    pub tables: Vec<String>,
    pub audit_entry: ConfigEditAuditEntry,
}

impl fmt::Debug for PreparedConfigEdit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedConfigEdit")
            .field("base_revision", &self.base_revision)
            .field("new_revision", &self.new_revision)
            .field("new_store", &self.new_store)
            .field(
                "new_secrets",
                &self
                    .new_secrets
                    .iter()
                    .map(|(reference, _)| (reference.as_str(), "\u{2026}"))
                    .collect::<Vec<_>>(),
            )
            .field("deleted_secrets", &self.deleted_secrets)
            .field("added", &self.added)
            .field("updated", &self.updated)
            .field("deleted", &self.deleted)
            .field("tables", &self.tables)
            .field("audit_entry", &self.audit_entry)
            .finish()
    }
}

#[derive(Clone, Debug)]
enum ParsedRow {
    Expose {
        name: String,
        local_addr: String,
        enabled: bool,
    },
    Static {
        name: String,
        root_dir: String,
        allow_directory_listing: bool,
    },
    Ssh {
        name: String,
        local_addr: String,
        user: Option<String>,
        keepalive_secs: Option<u64>,
        enabled: bool,
    },
}

#[derive(Clone, Debug)]
enum ParsedOp {
    Upsert { table: ExposureTable, row: ParsedRow },
    Delete { table: ExposureTable, name: String },
}

fn invalid_payload(message: &str) -> ConfigEditError {
    ConfigEditError::new(ConfigEditErrorKind::InvalidPayload, message)
}

fn invalid_config(message: &str) -> ConfigEditError {
    ConfigEditError::new(ConfigEditErrorKind::InvalidConfig, message)
}

fn too_large(message: &str) -> ConfigEditError {
    ConfigEditError::new(ConfigEditErrorKind::TooLarge, message)
}

fn is_canonical_node_id(raw: &str) -> bool {
    raw.len() == 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_valid_request_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn row_object(
    row: &serde_json::Value,
    table: ExposureTable,
) -> Result<&serde_json::Map<String, serde_json::Value>, ConfigEditError> {
    let object = row
        .as_object()
        .ok_or_else(|| invalid_payload("row must be an object"))?;
    let allowed: &[&str] = match table {
        ExposureTable::Expose => &["name", "local_addr", "enabled"],
        ExposureTable::Static => &["name", "root_dir", "allow_directory_listing"],
        ExposureTable::Ssh => &["name", "local_addr", "user", "keepalive_secs", "enabled"],
    };
    for key in object.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(invalid_payload("forbidden or unknown row field"));
        }
    }
    Ok(object)
}

fn require_string(
    object: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<String, ConfigEditError> {
    object
        .get(key)
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| invalid_payload("missing or invalid string field"))
}

fn require_bool(
    object: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<bool, ConfigEditError> {
    object
        .get(key)
        .and_then(serde_json::Value::as_bool)
        .ok_or_else(|| invalid_payload("missing or invalid boolean field"))
}

fn parse_row(table: ExposureTable, row: &serde_json::Value) -> Result<ParsedRow, ConfigEditError> {
    let object = row_object(row, table)?;
    let name = require_string(object, "name")?;
    match table {
        ExposureTable::Expose => {
            if object.len() != 3 || !object.contains_key("local_addr") || !object.contains_key("enabled")
            {
                return Err(invalid_payload("expose row requires name, local_addr, enabled"));
            }
            Ok(ParsedRow::Expose {
                name,
                local_addr: require_string(object, "local_addr")?,
                enabled: require_bool(object, "enabled")?,
            })
        }
        ExposureTable::Static => {
            if object.len() != 3
                || !object.contains_key("root_dir")
                || !object.contains_key("allow_directory_listing")
            {
                return Err(invalid_payload(
                    "static row requires name, root_dir, allow_directory_listing",
                ));
            }
            Ok(ParsedRow::Static {
                name,
                root_dir: require_string(object, "root_dir")?,
                allow_directory_listing: require_bool(object, "allow_directory_listing")?,
            })
        }
        ExposureTable::Ssh => {
            if !object.contains_key("local_addr") || !object.contains_key("enabled") {
                return Err(invalid_payload("ssh row requires name, local_addr, enabled"));
            }
            let user = match object.get("user") {
                Some(value) => Some(
                    value
                        .as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| invalid_payload("user must be a string"))?,
                ),
                None => None,
            };
            let keepalive_secs = match object.get("keepalive_secs") {
                Some(serde_json::Value::Number(number)) => match number.as_u64() {
                    Some(secs) => Some(secs),
                    None if number.as_i64().is_some() => {
                        return Err(invalid_config("ssh keepalive_secs is out of range"));
                    }
                    None => {
                        return Err(invalid_payload(
                            "keepalive_secs must be a non-negative integer",
                        ));
                    }
                },
                Some(_) => {
                    return Err(invalid_payload(
                        "keepalive_secs must be a non-negative integer",
                    ));
                }
                None => None,
            };
            Ok(ParsedRow::Ssh {
                name,
                local_addr: require_string(object, "local_addr")?,
                user,
                keepalive_secs,
                enabled: require_bool(object, "enabled")?,
            })
        }
    }
}

fn parse_payload(payload: &serde_json::Value) -> Result<Vec<ParsedOp>, ConfigEditError> {
    let size = serde_json::to_vec(payload)
        .map_err(|_| invalid_payload("payload is not serializable"))?
        .len();
    if size > CONFIG_EDIT_MAX_PAYLOAD_BYTES {
        return Err(too_large("payload exceeds the edit size limit"));
    }
    let object = payload
        .as_object()
        .ok_or_else(|| invalid_payload("payload must be a JSON object"))?;
    for key in object.keys() {
        if key != "schemaVersion" && key != "ops" {
            return Err(invalid_payload("unknown or forbidden payload field"));
        }
    }
    if object.get("schemaVersion").and_then(serde_json::Value::as_u64) != Some(1) {
        return Err(invalid_payload("payload schemaVersion must be 1"));
    }
    let ops = object
        .get("ops")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| invalid_payload("payload ops must be an array"))?;
    if ops.is_empty() {
        return Err(invalid_payload("payload ops must not be empty"));
    }
    if ops.len() > CONFIG_EDIT_MAX_OPS {
        return Err(too_large("too many ops in payload"));
    }
    let mut parsed = Vec::with_capacity(ops.len());
    for op in ops {
        let op_object = op
            .as_object()
            .ok_or_else(|| invalid_payload("op must be an object"))?;
        let kind = op_object
            .get("op")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| invalid_payload("op is missing a kind"))?;
        let table = op_object
            .get("table")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| invalid_payload("op is missing a table"))?
            .parse::<ExposureTable>()
            .map_err(|_| invalid_payload("unknown exposure table"))?;
        match kind {
            "upsert" => {
                if op_object.len() != 3
                    || op_object
                        .keys()
                        .any(|key| !matches!(key.as_str(), "op" | "table" | "row"))
                {
                    return Err(invalid_payload("upsert op carries an unknown field"));
                }
                let row = op_object
                    .get("row")
                    .ok_or_else(|| invalid_payload("upsert op has no row"))?;
                parsed.push(ParsedOp::Upsert {
                    table,
                    row: parse_row(table, row)?,
                });
            }
            "delete" => {
                if op_object.len() != 3
                    || op_object
                        .keys()
                        .any(|key| !matches!(key.as_str(), "op" | "table" | "name"))
                {
                    return Err(invalid_payload("delete op carries an unknown field"));
                }
                let name = op_object
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| invalid_payload("delete op has no string name"))?
                    .to_owned();
                parsed.push(ParsedOp::Delete { table, name });
            }
            _ => return Err(invalid_payload("unknown op kind")),
        }
    }
    Ok(parsed)
}

fn row_name(row: &ParsedRow) -> &str {
    match row {
        ParsedRow::Expose { name, .. }
        | ParsedRow::Static { name, .. }
        | ParsedRow::Ssh { name, .. } => name,
    }
}

fn validate_addr(raw: &str) -> Result<(), ConfigEditError> {
    if !(7..=64).contains(&raw.len()) {
        return Err(invalid_config("local_addr length is invalid"));
    }
    let addr = raw
        .parse::<SocketAddr>()
        .map_err(|_| invalid_config("local_addr is not an ip:port address"))?;
    if addr.port() == 0 {
        return Err(invalid_config("local_addr port must be 1..=65535"));
    }
    Ok(())
}

fn validate_ssh_user(user: &str) -> Result<(), ConfigEditError> {
    if user.is_empty()
        || user.chars().count() > 64
        || user.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(invalid_config("ssh user is invalid"));
    }
    Ok(())
}

fn validate_static_root(raw: &str, settings_path: &Path) -> Result<(), ConfigEditError> {
    if raw.is_empty() || raw.len() > 4096 || raw.chars().any(char::is_control) {
        return Err(invalid_config("static root_dir is invalid"));
    }
    let path = Path::new(raw);
    if !path.is_absolute() {
        return Err(invalid_config("static root_dir must be an absolute path"));
    }
    for component in path.components() {
        match component {
            // `Prefix` is the Windows drive/UNC component; a normalized absolute path there
            // starts with it, just as RootDir starts one on Unix.
            std::path::Component::Prefix(_)
            | std::path::Component::RootDir
            | std::path::Component::Normal(_) => {}
            _ => return Err(invalid_config("static root_dir must be lexically normalized")),
        }
    }
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty()
        || trimmed.contains("//")
        || trimmed.split('/').any(|part| part == "." || part == "..")
    {
        return Err(invalid_config("static root_dir must be lexically normalized"));
    }
    let canonical = std::fs::canonicalize(path)
        .map_err(|_| invalid_config("static root_dir must be an existing directory"))?;
    if !canonical.is_dir() {
        return Err(invalid_config("static root_dir must be an existing directory"));
    }

    let mut protected = Vec::new();
    if let Some(parent) = settings_path.parent() {
        protected.push(canonical_existing_or_lexical(parent));
    }
    if let Some(config) = config_dir() {
        protected.push(canonical_existing_or_lexical(
            &config.join("meshly-core"),
        ));
        protected.push(canonical_existing_or_lexical(
            &config.join("meshly-desktop"),
        ));
    }
    for dir in protected {
        if canonical == dir || canonical.starts_with(&dir) || dir.starts_with(&canonical) {
            return Err(invalid_config(
                "static root_dir must not overlap configuration or identity directories",
            ));
        }
    }
    Ok(())
}

fn canonical_existing_or_lexical(path: &Path) -> PathBuf {
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return canonical;
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    if let Some(parent) = absolute.parent()
        && let Ok(canonical_parent) = std::fs::canonicalize(parent)
        && let Some(name) = absolute.file_name()
    {
        return canonical_parent.join(name);
    }
    absolute
}

fn exposure_tables_equal(a: &Store, b: &Store) -> bool {
    a.expose == b.expose && a.statics == b.statics && a.ssh == b.ssh
}

fn now_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as i64)
        .unwrap_or(0)
}

impl Store {
    /// Whether same-account devices may edit this target's exposure tables (default off).
    pub fn allow_same_account_edits(&self) -> bool {
        self.config_edit.allow_same_account_edits
    }

    /// The persisted exposure configuration revision (initial 0).
    pub fn config_edit_revision(&self) -> u64 {
        self.config_edit.revision
    }

    /// Persist the target opt-in switch. Unrelated to the exposure revision.
    pub fn set_allow_same_account_edits(&mut self, on: bool) {
        self.config_edit.allow_same_account_edits = on;
    }

    /// Advances the exposure revision by one (checked). Used by every accepted local edit to
    /// `expose`, `static` or `ssh`; a failure on overflow leaves the revision untouched.
    pub fn advance_config_revision(&mut self) -> Result<u64, ConfigEditError> {
        let next = self
            .config_edit
            .revision
            .checked_add(1)
            .ok_or_else(|| invalid_config("exposure configuration revision overflow"))?;
        self.config_edit.revision = next;
        Ok(next)
    }

    /// Validates a remote edit payload against this document and returns the complete candidate
    /// (revision incremented, audit appended, secrets to create, references to clean up) without
    /// writing anything. `path` is the document's path, used to bound static `root_dir` paths
    /// away from the config/identity directories.
    pub fn prepare_config_edit(
        &self,
        path: &Path,
        base_revision: u64,
        actor_node_id: &str,
        request_id: &str,
        payload: &serde_json::Value,
    ) -> Result<PreparedConfigEdit, ConfigEditError> {
        if !self.config_edit.allow_same_account_edits {
            return Err(ConfigEditError::new(
                ConfigEditErrorKind::Disabled,
                "same-account config editing is disabled",
            ));
        }
        if !is_canonical_node_id(actor_node_id) || !is_valid_request_id(request_id) {
            return Err(invalid_payload("invalid actor node id or request id"));
        }
        if base_revision != self.config_edit.revision {
            return Err(ConfigEditError::stale(self.config_edit.revision));
        }
        let ops = parse_payload(payload)?;

        let mut expose = self.expose.clone();
        let mut statics = self.statics.clone();
        let mut ssh = self.ssh.clone();
        let original_refs: BTreeSet<String> = self
            .expose
            .iter()
            .map(|row| secret_reference(SecretScope::Expose, "", &row.name))
            .chain(
                self.statics
                    .iter()
                    .map(|row| secret_reference(SecretScope::Static, "", &row.name)),
            )
            .chain(
                self.ssh
                    .iter()
                    .map(|row| secret_reference(SecretScope::Ssh, "", &row.name)),
            )
            .collect();
        let mut fresh_keys: BTreeSet<(String, String)> = BTreeSet::new();
        let mut fresh_secrets: HashMap<String, String> = HashMap::new();
        let mut added = 0u32;
        let mut updated = 0u32;
        let mut deleted = 0u32;
        let mut tables: BTreeSet<String> = BTreeSet::new();

        for op in ops {
            match op {
                ParsedOp::Upsert { table, row } => {
                    let name = row_name(&row).to_owned();
                    if !is_valid_service_name(&name) {
                        return Err(invalid_config("invalid service name"));
                    }
                    let key = (table.as_str().to_owned(), name.clone());
                    tables.insert(table.as_str().to_owned());
                    match table {
                        ExposureTable::Expose => {
                            let ParsedRow::Expose {
                                local_addr, enabled, ..
                            } = row
                            else {
                                return Err(invalid_payload("row shape does not match table"));
                            };
                            validate_addr(&local_addr)?;
                            if let Some(existing) = expose.iter_mut().find(|r| r.name == name) {
                                existing.local_addr = local_addr;
                                existing.enabled = enabled;
                                updated = updated.saturating_add(1);
                            } else {
                                if statics.iter().any(|r| r.name == name)
                                    || ssh.iter().any(|r| r.name == name)
                                {
                                    return Err(invalid_config("service name is used in another table"));
                                }
                                let reference =
                                    secret_reference(SecretScope::Expose, "", &name);
                                fresh_secrets.insert(reference, generate_secret());
                                fresh_keys.insert(key);
                                expose.push(ExposeService {
                                    name,
                                    local_addr,
                                    enabled,
                                    uuid: None,
                                });
                                added = added.saturating_add(1);
                            }
                        }
                        ExposureTable::Static => {
                            let ParsedRow::Static {
                                root_dir,
                                allow_directory_listing,
                                ..
                            } = row
                            else {
                                return Err(invalid_payload("row shape does not match table"));
                            };
                            validate_static_root(&root_dir, path)?;
                            if let Some(existing) = statics.iter_mut().find(|r| r.name == name) {
                                existing.root_dir = root_dir;
                                existing.allow_directory_listing = allow_directory_listing;
                                updated = updated.saturating_add(1);
                            } else {
                                if expose.iter().any(|r| r.name == name)
                                    || ssh.iter().any(|r| r.name == name)
                                {
                                    return Err(invalid_config("service name is used in another table"));
                                }
                                let reference =
                                    secret_reference(SecretScope::Static, "", &name);
                                fresh_secrets.insert(reference, generate_secret());
                                fresh_keys.insert(key);
                                statics.push(StaticFolder {
                                    name,
                                    root_dir,
                                    allow_directory_listing,
                                    uuid: None,
                                });
                                added = added.saturating_add(1);
                            }
                        }
                        ExposureTable::Ssh => {
                            let ParsedRow::Ssh {
                                local_addr,
                                user,
                                keepalive_secs,
                                enabled,
                                ..
                            } = row
                            else {
                                return Err(invalid_payload("row shape does not match table"));
                            };
                            validate_addr(&local_addr)?;
                            if let Some(user) = user.as_deref() {
                                validate_ssh_user(user)?;
                            }
                            if keepalive_secs.is_some_and(|secs| secs > 3600) {
                                return Err(invalid_config("ssh keepalive_secs is out of range"));
                            }
                            if let Some(existing) = ssh.iter_mut().find(|r| r.name == name) {
                                existing.local_addr = local_addr;
                                existing.user = user;
                                existing.keepalive_secs = keepalive_secs;
                                existing.enabled = enabled;
                                updated = updated.saturating_add(1);
                            } else {
                                if expose.iter().any(|r| r.name == name)
                                    || statics.iter().any(|r| r.name == name)
                                {
                                    return Err(invalid_config("service name is used in another table"));
                                }
                                let reference = secret_reference(SecretScope::Ssh, "", &name);
                                fresh_secrets.insert(reference, generate_secret());
                                fresh_keys.insert(key);
                                ssh.push(SshServer {
                                    name,
                                    local_addr,
                                    user,
                                    keepalive_secs,
                                    enabled,
                                });
                                added = added.saturating_add(1);
                            }
                        }
                    }
                }
                ParsedOp::Delete { table, name } => {
                    if !is_valid_service_name(&name) {
                        return Err(invalid_config("invalid service name"));
                    }
                    tables.insert(table.as_str().to_owned());
                    let key = (table.as_str().to_owned(), name.clone());
                    let removed = match table {
                        ExposureTable::Expose => {
                            if let Some(index) = expose.iter().position(|r| r.name == name) {
                                expose.remove(index);
                                true
                            } else {
                                false
                            }
                        }
                        ExposureTable::Static => {
                            if let Some(index) = statics.iter().position(|r| r.name == name) {
                                statics.remove(index);
                                true
                            } else {
                                false
                            }
                        }
                        ExposureTable::Ssh => {
                            if let Some(index) = ssh.iter().position(|r| r.name == name) {
                                ssh.remove(index);
                                true
                            } else {
                                false
                            }
                        }
                    };
                    if !removed {
                        return Err(invalid_config("delete targets a missing row"));
                    }
                    fresh_keys.remove(&key);
                    let reference = secret_reference(table_scope(table), "", &name);
                    fresh_secrets.remove(&reference);
                    deleted = deleted.saturating_add(1);
                }
            }
        }

        if expose.len() > CONFIG_EDIT_MAX_ROWS
            || statics.len() > CONFIG_EDIT_MAX_ROWS
            || ssh.len() > CONFIG_EDIT_MAX_ROWS
        {
            return Err(too_large("resulting exposure table exceeds the row limit"));
        }
        // Whole resulting tables validate locally: unique names across all three tables, field
        // rules, and every static root resolves privately.
        let mut names: HashSet<&str> = HashSet::new();
        for row in &expose {
            if !is_valid_service_name(&row.name) || !names.insert(row.name.as_str()) {
                return Err(invalid_config("invalid or duplicate service name"));
            }
            validate_addr(&row.local_addr)?;
        }
        for row in &statics {
            if !is_valid_service_name(&row.name) || !names.insert(row.name.as_str()) {
                return Err(invalid_config("invalid or duplicate service name"));
            }
            validate_static_root(&row.root_dir, path)?;
        }
        for row in &ssh {
            if !is_valid_service_name(&row.name) || !names.insert(row.name.as_str()) {
                return Err(invalid_config("invalid or duplicate service name"));
            }
            validate_addr(&row.local_addr)?;
            if let Some(user) = row.user.as_deref() {
                validate_ssh_user(user)?;
            }
            if row.keepalive_secs.is_some_and(|secs| secs > 3600) {
                return Err(invalid_config("ssh keepalive_secs is out of range"));
            }
        }

        let final_refs: BTreeSet<String> = expose
            .iter()
            .map(|row| secret_reference(SecretScope::Expose, "", &row.name))
            .chain(
                statics
                    .iter()
                    .map(|row| secret_reference(SecretScope::Static, "", &row.name)),
            )
            .chain(
                ssh.iter()
                    .map(|row| secret_reference(SecretScope::Ssh, "", &row.name)),
            )
            .collect();
        let final_keys: BTreeSet<(String, String)> = expose
            .iter()
            .map(|row| ("expose".to_owned(), row.name.clone()))
            .chain(
                statics
                    .iter()
                    .map(|row| ("static".to_owned(), row.name.clone())),
            )
            .chain(ssh.iter().map(|row| ("ssh".to_owned(), row.name.clone())))
            .collect();
        let new_secrets: Vec<(String, String)> = fresh_keys
            .iter()
            .filter(|key| final_keys.contains(*key))
            .map(|(table, name)| {
                let scope = match table.as_str() {
                    "expose" => SecretScope::Expose,
                    "static" => SecretScope::Static,
                    _ => SecretScope::Ssh,
                };
                let reference = secret_reference(scope, "", name);
                let secret = fresh_secrets
                    .get(&reference)
                    .cloned()
                    .unwrap_or_else(generate_secret);
                (reference, secret)
            })
            .collect();
        let deleted_secrets: Vec<String> = original_refs
            .difference(&final_refs)
            .cloned()
            .collect();

        let new_revision = self
            .config_edit
            .revision
            .checked_add(1)
            .ok_or_else(|| invalid_config("exposure configuration revision overflow"))?;
        let tables: Vec<String> = tables.into_iter().collect();
        let audit_entry = ConfigEditAuditEntry {
            at_ms: now_unix_ms(),
            actor_node_id: actor_node_id.to_owned(),
            request_id: request_id.to_owned(),
            added,
            updated,
            deleted,
            tables: tables.clone(),
            new_revision,
        };
        let mut new_store = self.clone();
        new_store.expose = expose;
        new_store.statics = statics;
        new_store.ssh = ssh;
        new_store.config_edit.revision = new_revision;
        new_store.config_edit_audit.push(audit_entry.clone());
        if new_store.config_edit_audit.len() > CONFIG_EDIT_AUDIT_CAP {
            let overflow = new_store.config_edit_audit.len() - CONFIG_EDIT_AUDIT_CAP;
            new_store.config_edit_audit.drain(0..overflow);
        }
        Ok(PreparedConfigEdit {
            base_revision,
            new_revision,
            new_store,
            new_secrets,
            deleted_secrets,
            added,
            updated,
            deleted,
            tables,
            audit_entry,
        })
    }

    /// Applies a prepared remote edit: writes fresh keychain secrets first, atomically writes the
    /// document, then cleans up removed secrets best effort. Any failure leaves the previous
    /// document and keychain untouched (fresh secrets are rolled back).
    pub fn apply_prepared_config_edit(
        prepared: &PreparedConfigEdit,
        path: &Path,
        secrets: &dyn SecretStore,
    ) -> Result<(), ConfigEditError> {
        let mut written: Vec<&str> = Vec::new();
        for (reference, secret) in &prepared.new_secrets {
            if secrets.write(reference, secret).is_err() {
                for reference in written {
                    let _ = secrets.delete(reference);
                }
                return Err(ConfigEditError::new(
                    ConfigEditErrorKind::PersistFailed,
                    "keychain write failed",
                ));
            }
            written.push(reference);
        }
        if prepared.new_store.save_to(path).is_err() {
            for reference in written {
                let _ = secrets.delete(reference);
            }
            return Err(ConfigEditError::new(
                ConfigEditErrorKind::PersistFailed,
                "atomic settings save failed",
            ));
        }
        for reference in &prepared.deleted_secrets {
            let _ = secrets.delete(reference);
        }
        Ok(())
    }

    /// Convenience synchronous pipeline for tests and tooling: prepare, apply, then replace the
    /// in-memory document with the committed one. Returns the new revision.
    pub fn apply_config_edit(
        &mut self,
        path: &Path,
        base_revision: u64,
        actor_node_id: &str,
        request_id: &str,
        payload: &serde_json::Value,
        secrets: &dyn SecretStore,
    ) -> Result<u64, ConfigEditError> {
        let prepared = self.prepare_config_edit(
            path,
            base_revision,
            actor_node_id,
            request_id,
            payload,
        )?;
        Self::apply_prepared_config_edit(&prepared, path, secrets)?;
        let revision = prepared.new_revision;
        *self = prepared.new_store;
        Ok(revision)
    }
}

fn table_scope(table: ExposureTable) -> SecretScope {
    match table {
        ExposureTable::Expose => SecretScope::Expose,
        ExposureTable::Static => SecretScope::Static,
        ExposureTable::Ssh => SecretScope::Ssh,
    }
}

/// `skip_serializing_if` for the flags whose absence means "no": a document should carry them only
/// once something is true of it.
fn is_false(flag: &bool) -> bool {
    !*flag
}

impl Store {
    /// Whether launch-time background update checks are enabled (defaults to `true`).
    pub fn auto_check_updates(&self) -> bool {
        self.check_updates.unwrap_or(true)
    }

    /// Whether diagnostics telemetry may be sent (defaults to `true`).
    pub fn diagnostics_enabled(&self) -> bool {
        self.diagnostics.unwrap_or(true)
    }

    /// Folds the pre-`connection` keys into [`Store::connection`].
    ///
    /// `control-plane.server_node_id` and `worker-url` were two spellings of one decision. A
    /// non-empty NodeID means the document was self-hosted, and it becomes the pin; a non-empty
    /// worker URL was the way to point at a non-default web origin, and it becomes the official
    /// mode's `web_url_override`. Both legacy keys are cleared, so the next save writes the new
    /// schema only and a later load cannot resurrect them.
    ///
    /// Returns whether anything was migrated. Idempotent: a document with no legacy keys is left
    /// alone.
    pub fn migrate_connection(&mut self) -> bool {
        let node = self
            .control
            .server_node_id
            .take()
            .map(|node| node.trim().to_owned())
            .filter(|node| !node.is_empty());
        let worker = self
            .worker_url
            .take()
            .map(|url| url.trim().to_owned())
            .filter(|url| !url.is_empty());
        if node.is_none() && worker.is_none() {
            return false;
        }
        if let Some(node) = node {
            self.connection.mode = ConnectionMode::SelfHosted;
            self.connection.self_hosted.node_id = Some(node);
        }
        if let Some(url) = worker {
            self.connection.web_url_override = Some(url);
        }
        true
    }

    /// The install id, generated on first use. A document written before this key existed gets
    /// one here, and the next save writes it; nothing else is ever derived from it, and nothing
    /// else may replace it — a new id would count one device twice.
    pub fn ensure_install_id(&mut self) -> &str {
        self.install_id.get_or_insert_with(|| uuid::Uuid::new_v4().to_string())
    }
}

/// A plaintext secret found in a Tauri-era document: it is moved into the keychain and dropped
/// from the next write.
#[derive(Clone, PartialEq, Eq)]
pub struct LegacySecret {
    pub reference: String,
    pub secret: String,
}

impl fmt::Debug for LegacySecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LegacySecret")
            .field("reference", &self.reference)
            .field("secret", &"\u{2026}")
            .finish()
    }
}

/// Why a document could not be read or written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreError(String);

impl StoreError {
    pub fn message(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StoreError {}

impl Store {
    /// The platform config directory this client's document lives in.
    ///
    /// Resolved with `dirs::config_dir()`, the same call `meshly-core` makes, so the desktop app and
    /// the engine can never disagree on Windows (`%APPDATA%` versus the Known Folder API).
    pub fn config_dir() -> Option<PathBuf> {
        config_dir()
    }

    /// The document's absolute path (`None` when the platform has no config directory).
    pub fn default_path() -> Option<PathBuf> {
        Some(Self::config_dir()?.join(PATH))
    }

    /// Reads the document from its default location; a missing or unreadable file is the default
    /// document, never a panic. Blocking: call it off the frame thread.
    pub fn load() -> Store {
        Self::default_path()
            .and_then(|path| Self::load_from(&path).ok())
            .map(|(store, _)| store)
            .unwrap_or_default()
    }

    /// Reads `path`. A missing file is an empty document; a corrupt one is moved to the first
    /// free name among `settings.json.corrupt`, `settings.json.corrupt.1`, ... so earlier evidence
    /// is never overwritten and the next write starts clean instead of failing forever.
    ///
    /// Returns the document plus any plaintext secrets a Tauri-era file still carried, for the
    /// caller to move into the keychain. Blocking.
    pub fn load_from(path: &Path) -> Result<(Store, Vec<LegacySecret>), StoreError> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok((Store::default(), Vec::new()));
            }
            Err(error) => return Err(StoreError(format!("read {}: {error}", path.display()))),
        };
        let raw: serde_json::Value = match serde_json::from_str(&text) {
            Ok(raw) => raw,
            Err(error) => {
                let moved = match Self::quarantine_corrupt(path) {
                    Some(corrupt) => format!("moved to {}", corrupt.display()),
                    None => "could not be moved aside".to_owned(),
                };
                return Err(StoreError(format!(
                    "{} is not valid JSON ({error}); {moved}",
                    path.display()
                )));
            }
        };
        // Whether the document already speaks the unified model decides whether the two
        // pre-`connection` keys are still authoritative. Checked on the raw value: a `Store`
        // parsed from a fresh default has an empty `connection` too, and migrating it then would
        // be a no-op that hides the difference. An explicit `"connection": null` is not a
        // unified-model document: it is a missing block and must not discard a legacy pin.
        let mut raw = raw;
        let connection_is_null = raw
            .get(keys::CONNECTION)
            .is_some_and(serde_json::Value::is_null);
        let has_connection = raw
            .get(keys::CONNECTION)
            .is_some_and(|value| !value.is_null());
        if connection_is_null
            && let Some(object) = raw.as_object_mut()
        {
            object.remove(keys::CONNECTION);
        }
        let legacy = legacy_secrets(&raw);
        let mut store: Store = match serde_json::from_value(raw) {
            Ok(store) => store,
            Err(error) => {
                let moved = match Self::quarantine_corrupt(path) {
                    Some(corrupt) => format!("moved to {}", corrupt.display()),
                    None => "could not be moved aside".to_owned(),
                };
                return Err(StoreError(format!(
                    "{} has an invalid schema ({error}); {moved}",
                    path.display()
                )));
            }
        };
        if has_connection {
            // The unified model is authoritative. A leftover legacy key would otherwise be
            // re-written on every save and come back to life in a later migration.
            store.control = ControlPlaneSettings::default();
            store.worker_url = None;
        } else {
            store.migrate_connection();
        }
        // Backwards compatible: a document from before the key existed gets its install id here,
        // and carries it from the next save on.
        store.ensure_install_id();
        Ok((store, legacy))
    }

    /// Writes `path` atomically and durably (a named temp file in the same directory, owner-only
    /// permissions set before any bytes are written, `fsync`, then rename), creating the
    /// directory. Blocking.
    pub fn save_to(&self, path: &Path) -> Result<(), StoreError> {
        let text = serde_json::to_string_pretty(self)
            .map_err(|error| StoreError(format!("serialise settings: {error}")))?;
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent)
            .map_err(|error| StoreError(format!("create {}: {error}", parent.display())))?;
        let mut temp = tempfile::NamedTempFile::new_in(parent)
            .map_err(|error| StoreError(format!("create temp in {}: {error}", parent.display())))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            temp.as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|error| StoreError(format!("chmod temp: {error}")))?;
        }
        temp.write_all(text.as_bytes())
            .map_err(|error| StoreError(format!("write {}: {error}", temp.path().display())))?;
        temp.as_file()
            .sync_all()
            .map_err(|error| StoreError(format!("sync {}: {error}", temp.path().display())))?;
        let persisted = temp
            .persist(path)
            .map_err(|error| StoreError(format!("rename {}: {error}", path.display())))?;
        drop(persisted);
        Self::sync_parent_dir(parent)?;
        Ok(())
    }

    /// Moves a malformed document to the first free quarantine name. Uses a hard link (which
    /// fails instead of overwriting an existing file) and then removes the original; filesystems
    /// without hard links fall back to a rename into a free name.
    fn quarantine_corrupt(path: &Path) -> Option<PathBuf> {
        let base = path.with_extension("json.corrupt");
        let mut candidate = base.clone();
        let mut index = 0u64;
        loop {
            match std::fs::hard_link(path, &candidate) {
                Ok(()) => {
                    let _ = std::fs::remove_file(path);
                    return Some(candidate);
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(_) => {
                    if !candidate.exists() {
                        match std::fs::rename(path, &candidate) {
                            Ok(()) => return Some(candidate),
                            Err(error)
                                if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                            Err(_) => return None,
                        }
                    }
                }
            }
            index += 1;
            if index > 10_000 {
                return None;
            }
            let mut name = base.as_os_str().to_os_string();
            name.push(format!(".{index}"));
            candidate = PathBuf::from(name);
        }
    }

    /// Fsyncs the directory that holds the renamed file, so the rename itself survives power loss.
    /// Platforms that reject directory fsync (EINVAL/ENOTSUP) are ignored.
    fn sync_parent_dir(parent: &Path) -> Result<(), StoreError> {
        #[cfg(test)]
        PARENT_DIR_SYNCS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        #[cfg(unix)]
        {
            use std::io::ErrorKind;
            let dir = std::fs::File::open(parent).map_err(|error| {
                StoreError(format!("open {} for fsync: {error}", parent.display()))
            })?;
            match dir.sync_all() {
                Ok(()) => {}
                Err(error)
                    if matches!(error.kind(), ErrorKind::InvalidInput | ErrorKind::Unsupported)
                        || matches!(error.raw_os_error(), Some(22) | Some(45) | Some(95)) => {}
                Err(error) => {
                    return Err(StoreError(format!("sync {}: {error}", parent.display())));
                }
            }
        }
        #[cfg(not(unix))]
        let _ = parent;
        Ok(())
    }

    /// The default document for a path that does not exist yet (a test seam's shorthand).
    pub fn is_default(&self) -> bool {
        *self == Store::default()
    }
}

// --- Config directory and user config files ---------------------------------------------------

/// The platform config directory (`dirs::config_dir()`): the single resolver for every desktop
/// config path. `meshly-core` uses the same crate, so Windows agrees with the engine.
pub fn config_dir() -> Option<PathBuf> {
    dirs::config_dir()
}

/// `<config_dir>/meshly-desktop/logs`, the rolling log directory the engine's bus writes into.
pub fn default_log_dir() -> Option<PathBuf> {
    Some(config_dir()?.join("meshly-desktop").join("logs"))
}

/// `<config_dir>/meshly-desktop/crash.log`, or the test-only `MESHLY_CRASH_LOG_DIR` redirect so a
/// test binary never writes into the developer's real config directory.
pub fn crash_log_path() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("MESHLY_CRASH_LOG_DIR") {
        return Some(PathBuf::from(dir).join("crash.log"));
    }
    Some(config_dir()?.join("meshly-desktop").join("crash.log"))
}

/// Writes one scrubbed crash line to the local crash log, created owner-only (`0600`).
///
/// The panic hook runs while the process may be dying, so every error is swallowed: a crash log
/// that cannot be written must never replace the panic the user is actually seeing.
pub fn write_crash_record(message: &str, location: &str, thread: &str) {
    let _ = append_crash_record(message, location, thread);
}

/// Registers [`write_crash_record`] as the telemetry panic hook's crash-log sink. The panic hook
/// lives in `meshly-telemetry` (which `store` already depends on for timing reports), so the file
/// I/O stays here where every user-config write lives.
pub fn install_crash_log_sink() {
    meshly_telemetry::set_crash_record_sink(write_crash_record);
}

fn append_crash_record(
    scrubbed_message: &str,
    location: &str,
    thread: &str,
) -> io::Result<()> {
    let path = crash_log_path()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no config directory"))?;
    append_crash_record_at(&path, scrubbed_message, location, thread)
}

fn append_crash_record_at(
    path: &Path,
    scrubbed_message: &str,
    location: &str,
    thread: &str,
) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis())
        .unwrap_or(0);
    let line = format!("{now} thread={thread} location={location} message={scrubbed_message}\n");
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        options.mode(0o600);
        let mut file = options.open(path)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        file.write_all(line.as_bytes())?;
        file.sync_all()
    }
    #[cfg(not(unix))]
    {
        let mut file = options.open(path)?;
        file.write_all(line.as_bytes())?;
        file.sync_all()
    }
}

/// Writes `bytes` to `path` atomically and privately (a sibling temp file created `0600`, synced,
/// then renamed over the target). A QR PNG is a credential, so it is written the way a secret file
/// is: never readable by another local account and never half-written.
pub fn write_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path.file_name().map_or_else(
        || "share.png".to_owned(),
        |name| name.to_string_lossy().into_owned(),
    );
    // The pid keeps two processes apart; the nanosecond keeps two saves in one process apart.
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.subsec_nanos());
    let temp = dir.join(format!(".{name}.{}.{nonce}.tmp", std::process::id()));

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Nothing is readable until the rename lands, and what lands is 0600.
        options.mode(0o600);
    }
    let written = (|| {
        let mut file = options.open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    written
}

/// Owns the open file for the engine's rolling log sink. Every daily file is opened owner-only and
/// old `meshly-YYYY-MM-DD.log` files beyond the newest seven days are pruned here, so the engine
/// never calls a filesystem write API itself.
pub struct RollingLogFile {
    dir: PathBuf,
    current_day: Option<i64>,
    file: Option<File>,
    offset: u64,
}

impl RollingLogFile {
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            current_day: None,
            file: None,
            offset: 0,
        }
    }

    /// Bytes already written (or present in the opened file when first opened). Used by the
    /// engine to record its clear watermark.
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// Best-effort flush of the currently open daily file.
    pub fn flush(&mut self) {
        if let Some(file) = self.file.as_mut() {
            let _ = file.flush();
        }
    }

    /// Appends `line` to that day's log file, rotating and pruning on a day change. Blocking.
    pub fn write_line(&mut self, day: i64, date: &str, line: &str) -> io::Result<()> {
        if self.current_day != Some(day) || self.file.is_none() {
            let path = self.dir.join(format!("meshly-{date}.log"));
            let (opened, len) = open_log_file(&self.dir, &path)?;
            self.file = Some(opened);
            self.current_day = Some(day);
            self.offset = len;
            cleanup_old_log_files(&self.dir, day);
        }
        match self.file.as_mut() {
            Some(file) => {
                file.write_all(line.as_bytes())?;
                self.offset += line.len() as u64;
                Ok(())
            }
            None => Ok(()),
        }
    }
}

fn open_log_file(dir: &Path, path: &Path) -> io::Result<(File, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(dir)?;
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir)?;
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        options.mode(0o600);
        let file = options.open(path)?;
        // A log file left by an older build was created 0644; tighten it on every open so the
        // record of what this process did is owner-only even after an upgrade.
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        let len = file.metadata()?.len();
        Ok((file, len))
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
fn cleanup_old_log_files(dir: &Path, today: i64) {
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

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if month > 2 { month - 3 } else { month + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + day as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

/// The plaintext secrets a Tauri-era document still carries, in this client's own references.
fn legacy_secrets(raw: &serde_json::Value) -> Vec<LegacySecret> {
    let mut found = Vec::new();
    if let Some(rows) = raw.get(keys::DIRECT_CONNECTIONS).and_then(|v| v.as_array()) {
        for row in rows {
            let secret = row
                .get("sharedSecret")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let (Some(id), Some(service)) = (
                row.get("id").and_then(|v| v.as_str()),
                row.get("service").and_then(|v| v.as_str()),
            ) else {
                continue;
            };
            if !secret.is_empty() {
                found.push(LegacySecret {
                    reference: secret_reference(SecretScope::Consume, id, service),
                    secret: secret.to_owned(),
                });
            }
        }
    }
    for (key, scope) in [
        (keys::EXPOSE_SERVICES, SecretScope::Expose),
        (keys::STATIC_FOLDERS, SecretScope::Static),
        (keys::SSH_SERVERS, SecretScope::Ssh),
    ] {
        if let Some(rows) = raw.get(key).and_then(|v| v.as_array()) {
            for row in rows {
                let secret = row
                    .get("shared_secret")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                let Some(name) = row.get("name").and_then(|v| v.as_str()) else {
                    continue;
                };
                if !secret.is_empty() {
                    found.push(LegacySecret {
                        reference: secret_reference(scope, "", name),
                        secret: secret.to_owned(),
                    });
                }
            }
        }
    }
    found
}

// --- Secrets ----------------------------------------------------------------------------------

/// Why a secret could not be read, written or deleted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretError(String);

impl SecretError {
    pub fn message(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SecretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SecretError {}

/// Where a service's `shared_secret` lives. Every call blocks; the app only makes them on
/// [`StoreIo`]'s worker thread.
pub trait SecretStore: Send + Sync + fmt::Debug {
    fn read(&self, reference: &str) -> Result<Option<String>, SecretError>;
    fn write(&self, reference: &str, secret: &str) -> Result<(), SecretError>;
    fn delete(&self, reference: &str) -> Result<(), SecretError>;
}

/// The OS keychain, through Rune's credential store.
#[derive(Clone, Debug)]
pub struct KeychainSecrets {
    credentials: rune::credentials::Credentials,
}

impl KeychainSecrets {
    pub fn system() -> KeychainSecrets {
        KeychainSecrets {
            credentials: rune::credentials::Credentials::system(),
        }
    }
}

impl SecretStore for KeychainSecrets {
    fn read(&self, reference: &str) -> Result<Option<String>, SecretError> {
        let found = self
            .credentials
            .read(&keychain_service(reference))
            .map_err(|error| SecretError(format!("keychain read {reference}: {error}")))?;
        Ok(found.map(|credential| String::from_utf8_lossy(credential.secret()).into_owned()))
    }

    fn write(&self, reference: &str, secret: &str) -> Result<(), SecretError> {
        self.credentials
            .write(
                &keychain_service(reference),
                SECRET_ACCOUNT,
                secret.as_bytes(),
            )
            .map_err(|error| SecretError(format!("keychain write {reference}: {error}")))
    }

    fn delete(&self, reference: &str) -> Result<(), SecretError> {
        // Rune reports whether an entry existed; an idempotent delete is not an error here.
        self.credentials
            .delete(&keychain_service(reference))
            .map(|_existed| ())
            .map_err(|error| SecretError(format!("keychain delete {reference}: {error}")))
    }
}

/// An in-memory store, for tests and for a headless run that must not touch the person's keychain.
#[derive(Clone, Debug, Default)]
pub struct MemorySecrets {
    entries: Arc<Mutex<BTreeMap<String, String>>>,
}

impl MemorySecrets {
    pub fn new() -> MemorySecrets {
        MemorySecrets::default()
    }

    /// Every reference currently held, for a test's assertion.
    pub fn references(&self) -> Vec<String> {
        self.entries
            .lock()
            .map(|map| map.keys().cloned().collect())
            .unwrap_or_default()
    }
}

impl SecretStore for MemorySecrets {
    fn read(&self, reference: &str) -> Result<Option<String>, SecretError> {
        Ok(self
            .entries
            .lock()
            .ok()
            .and_then(|map| map.get(reference).cloned()))
    }

    fn write(&self, reference: &str, secret: &str) -> Result<(), SecretError> {
        if let Ok(mut map) = self.entries.lock() {
            map.insert(reference.to_owned(), secret.to_owned());
        }
        Ok(())
    }

    fn delete(&self, reference: &str) -> Result<(), SecretError> {
        if let Ok(mut map) = self.entries.lock() {
            map.remove(reference);
        }
        Ok(())
    }
}

// --- Off-thread I/O --------------------------------------------------------------------------

/// What the UI asks the worker thread to do. `Send`, no references.
enum Job {
    Save(Box<Store>),
    /// Each reference travels with the generation it was read at; the answer carries it back so a
    /// read that a later local write or delete overtook can be dropped as stale.
    ReadSecrets(Vec<(String, u64)>),
    WriteSecret { reference: String, secret: String },
    DeleteSecret(String),
    PrepareConfigEdit {
        token: u64,
        store: Box<Store>,
        base_revision: u64,
        actor_node_id: String,
        request_id: String,
        payload: serde_json::Value,
    },
    CommitConfigEdit(u64),
    RollbackConfigEdit(u64),
    ConfirmConfigEdit(u64),
    DiscardConfigEdit(u64),
}

/// What the worker thread answers with.
///
/// `Debug` is manual because [`StoreEvent::Secret`] carries a keychain value: a log line or a panic
/// message must not be the one place a `shared_secret` is printed.
#[derive(Clone, PartialEq, Eq)]
pub enum StoreEvent {
    /// The document reached the disk.
    Saved,
    /// One secret's current value (`None` when the keychain has none), read at `generation`.
    Secret {
        reference: String,
        secret: Option<String>,
        generation: u64,
    },
    /// Every secret one [`StoreIo::read_secrets`] asked for has been answered.
    ///
    /// A batch, not a count: it is the app's signal that the keychain has handed over everything a
    /// launch needs (the service secrets, the group credentials, the entitlement token, the session
    /// cookie), so an auto-start cannot race the reads it depends on.
    SecretsReady,
    /// A file or keychain call failed; the message is the platform's own.
    Failed(String),
    /// The store worker validated a remote exposure edit and built the candidate document; no
    /// secret has been filed and no document written yet.
    ConfigEditPrepared {
        token: u64,
        result: Result<Box<PreparedConfigEdit>, ConfigEditError>,
    },
    /// The candidate document, its fresh secrets and audit entry committed atomically.
    ConfigEditCommitted {
        token: u64,
        result: Result<Box<Store>, ConfigEditError>,
    },
    /// A committed edit rolled back to the prepared snapshot (activation failed).
    ConfigEditRolledBack {
        token: u64,
        result: Result<(), ConfigEditError>,
    },
}

impl fmt::Debug for StoreEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreEvent::Saved => f.write_str("Saved"),
            // The reference is a key, not a credential; the value never prints.
            StoreEvent::Secret { reference, secret, .. } => f
                .debug_struct("Secret")
                .field("reference", reference)
                .field("secret", &secret.as_ref().map(|_| "\u{2026}"))
                .finish(),
            StoreEvent::SecretsReady => f.write_str("SecretsReady"),
            StoreEvent::Failed(message) => f.debug_tuple("Failed").field(message).finish(),
            StoreEvent::ConfigEditPrepared { token, result } => f
                .debug_struct("ConfigEditPrepared")
                .field("token", token)
                .field("result", result)
                .finish(),
            StoreEvent::ConfigEditCommitted { token, result } => f
                .debug_struct("ConfigEditCommitted")
                .field("token", token)
                .field("result", result)
                .finish(),
            StoreEvent::ConfigEditRolledBack { token, result } => f
                .debug_struct("ConfigEditRolledBack")
                .field("token", token)
                .field("result", result)
                .finish(),
        }
    }
}

/// Hard bound on queued store jobs and on events waiting for the frame thread.
const STORE_JOB_CAPACITY: usize = 64;
const STORE_EVENT_CAPACITY: usize = 512;

/// The handle the app holds: jobs go out on a channel, events come back through the waker.
///
/// Constructing one starts no thread and reads no file; `attach` hands it the waker, and the
/// first job starts the serve thread.
pub struct StoreIo {
    path: PathBuf,
    secrets: Arc<dyn SecretStore>,
    /// Monotonic per-reference generation, bumped whenever this handle queues a write or a delete.
    /// `read_secrets` snapshots it and `poll` drops an answer whose snapshot is no longer current:
    /// a read requested before a local change must not overwrite the newer value in the app.
    secret_generations: BTreeMap<String, u64>,
    link: Option<Link>,
}

struct Link {
    jobs: mpsc::SyncSender<Job>,
    inbox: Arc<Mutex<Vec<StoreEvent>>>,
    waker: Arc<Mutex<Option<Waker>>>,
}

impl fmt::Debug for StoreIo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreIo")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl StoreIo {
    /// A handle for `path` whose secrets go to `secrets`.
    pub fn new(path: PathBuf, secrets: Arc<dyn SecretStore>) -> StoreIo {
        StoreIo {
            path,
            secrets,
            secret_generations: BTreeMap::new(),
            link: None,
        }
    }

    /// The document's path, for a test's assertions.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The secret store this handle talks to, for a test's assertions on what the worker filed.
    pub fn secrets(&self) -> &dyn SecretStore {
        self.secrets.as_ref()
    }

    /// Attaches the waker `AppSpec::setup` hands the app. Idempotent.
    pub fn attach(&mut self, waker: Waker) {
        self.ensure_link();
        if let Some(link) = self.link.as_ref()
            && let Ok(mut slot) = link.waker.lock()
        {
            *slot = Some(waker);
        }
    }

    /// Writes the document. Never blocks the frame thread.
    pub fn save(&mut self, store: &Store) {
        self.send(Job::Save(Box::new(store.clone())));
    }

    /// Asks for the current value of each reference.
    pub fn read_secrets(&mut self, references: Vec<String>) {
        // Snapshot each reference's generation now: a write or delete queued afterwards bumps it,
        // and `poll` then drops this answer as stale.
        let stamped = references
            .into_iter()
            .map(|reference| {
                let generation = self
                    .secret_generations
                    .get(&reference)
                    .copied()
                    .unwrap_or(0);
                (reference, generation)
            })
            .collect();
        self.send(Job::ReadSecrets(stamped));
    }

    /// Files one secret in the keychain.
    pub fn write_secret(&mut self, reference: &str, secret: &str) {
        self.bump_secret_generation(reference);
        self.send(Job::WriteSecret {
            reference: reference.to_owned(),
            secret: secret.to_owned(),
        });
    }

    /// Removes one secret from the keychain.
    pub fn delete_secret(&mut self, reference: &str) {
        self.bump_secret_generation(reference);
        self.send(Job::DeleteSecret(reference.to_owned()));
    }

    fn bump_secret_generation(&mut self, reference: &str) {
        let generation = self
            .secret_generations
            .entry(reference.to_owned())
            .or_insert(0);
        *generation = generation.saturating_add(1);
    }

    /// Asks the store worker to validate a remote edit against `store` and build the candidate
    /// document without writing anything. Answers with
    /// [`StoreEvent::ConfigEditPrepared`].
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_config_edit(
        &mut self,
        token: u64,
        store: &Store,
        base_revision: u64,
        actor_node_id: &str,
        request_id: &str,
        payload: serde_json::Value,
    ) {
        self.send(Job::PrepareConfigEdit {
            token,
            store: Box::new(store.clone()),
            base_revision,
            actor_node_id: actor_node_id.to_owned(),
            request_id: request_id.to_owned(),
            payload,
        });
    }

    /// Commits the prepared edit (re-checks the revision, writes fresh secrets and atomically
    /// writes the document). Answers with [`StoreEvent::ConfigEditCommitted`].
    pub fn commit_config_edit(&mut self, token: u64) {
        self.send(Job::CommitConfigEdit(token));
    }

    /// Reverts a committed edit to its prepared snapshot (used when engine activation fails).
    /// Answers with [`StoreEvent::ConfigEditRolledBack`].
    pub fn rollback_config_edit(&mut self, token: u64) {
        self.send(Job::RollbackConfigEdit(token));
    }

    /// Forgets a prepared edit after its activation succeeded.
    pub fn confirm_config_edit(&mut self, token: u64) {
        self.send(Job::ConfirmConfigEdit(token));
    }

    /// Drops a prepared edit that was refused before commit.
    pub fn discard_config_edit(&mut self, token: u64) {
        self.send(Job::DiscardConfigEdit(token));
    }

    /// Takes every event the worker produced since the last call.
    ///
    /// A `Secret` answer whose generation a later local write or delete overtook is dropped here:
    /// the app's in-memory value is newer, and the answer is a snapshot from before the change.
    pub fn poll(&mut self) -> Vec<StoreEvent> {
        let events = match self.link.as_ref() {
            Some(link) => link
                .inbox
                .lock()
                .map(|mut queued| std::mem::take(&mut *queued))
                .unwrap_or_default(),
            None => Vec::new(),
        };
        events
            .into_iter()
            .filter(|event| match event {
                StoreEvent::Secret {
                    reference,
                    generation,
                    ..
                } => {
                    self.secret_generations
                        .get(reference)
                        .copied()
                        .unwrap_or(0)
                        == *generation
                }
                _ => true,
            })
            .collect()
    }

    fn send(&mut self, job: Job) {
        self.ensure_link();
        if let Some(link) = self.link.as_ref() {
            let _ = link.jobs.try_send(job);
        }
    }

    fn ensure_link(&mut self) {
        if self.link.is_some() {
            return;
        }
        let (jobs, jobs_rx) = mpsc::sync_channel(STORE_JOB_CAPACITY);
        let inbox = Arc::new(Mutex::new(Vec::new()));
        let waker = Arc::new(Mutex::new(None));
        let mut worker = Worker {
            path: self.path.clone(),
            secrets: Arc::clone(&self.secrets),
            inbox: Arc::clone(&inbox),
            waker: Arc::clone(&waker),
            latest: None,
            prepared: BTreeMap::new(),
        };
        let served = rune::task::serve("meshly-store", jobs_rx, move |job: Job| {
            worker.handle(job);
            ControlFlow::Continue(())
        });
        if served.is_ok() {
            self.link = Some(Link { jobs, inbox, waker });
        }
    }
}

struct PreparedJob {
    prepared: PreparedConfigEdit,
    base_store: Store,
    /// Values of deleted secrets read before cleanup so a rollback can restore them.
    old_deleted_values: Vec<(String, Option<String>)>,
}

struct Worker {
    path: PathBuf,
    secrets: Arc<dyn SecretStore>,
    inbox: Arc<Mutex<Vec<StoreEvent>>>,
    waker: Arc<Mutex<Option<Waker>>>,
    /// Latest document the store worker has seen (saved or committed), for the commit revision
    /// re-check that stops a local edit racing a remote edit.
    latest: Option<Store>,
    prepared: BTreeMap<u64, PreparedJob>,
}

impl Worker {
    fn handle(&mut self, job: Job) {
        match job {
            Job::Save(store) => {
                // A snapshot built before a remote edit committed must not overwrite it. Equal
                // revisions with unchanged exposure tables are ordinary settings saves; a lower
                // revision, or a different table set at the same revision, is a stale local edit.
                if let Some(latest) = self.latest.as_ref()
                    && (store.config_edit.revision < latest.config_edit.revision
                        || (store.config_edit.revision == latest.config_edit.revision
                            && !exposure_tables_equal(&store, latest)))
                {
                    self.emit(StoreEvent::Failed(
                        "a stale exposure configuration was not saved".to_owned(),
                    ));
                    return;
                }
                let started = std::time::Instant::now();
                let outcome = store.save_to(&self.path);
                meshly_telemetry::record_timing(
                    meshly_telemetry::kinds::Timing::StoreSave,
                    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    outcome.is_ok(),
                    None,
                );
                self.latest = Some(*store);
                match outcome {
                    Ok(()) => self.emit(StoreEvent::Saved),
                    Err(error) => {
                        tracing::error!("failed to save settings: {error}");
                        self.emit(StoreEvent::Failed(error.to_string()));
                    }
                }
            }
            Job::ReadSecrets(references) => {
                for (reference, generation) in references {
                    let secret = match self.secrets.read(&reference) {
                        Ok(secret) => secret,
                        Err(error) => {
                            // Reference name only: the value is a credential and never logged.
                            tracing::warn!(
                                "could not read secret {reference}: {error}"
                            );
                            self.emit(StoreEvent::Failed(error.to_string()));
                            None
                        }
                    };
                    self.emit(StoreEvent::Secret {
                        reference,
                        secret,
                        generation,
                    });
                }
                // After every answer, even an empty batch: a caller that waits for the batch wants
                // "the reads are done", not "the reads happened to be non-empty".
                self.emit(StoreEvent::SecretsReady);
            }
            Job::WriteSecret { reference, secret } => {
                if let Err(error) = self.secrets.write(&reference, &secret) {
                    // Reference name only: never the secret itself.
                    tracing::warn!(
                        "could not write secret {reference}: {error}"
                    );
                    self.emit(StoreEvent::Failed(error.to_string()));
                }
            }
            Job::DeleteSecret(reference) => {
                if let Err(error) = self.secrets.delete(&reference) {
                    tracing::warn!(
                        "could not delete secret {reference}: {error}"
                    );
                    self.emit(StoreEvent::Failed(error.to_string()));
                }
            }
            Job::PrepareConfigEdit {
                token,
                store,
                base_revision,
                actor_node_id,
                request_id,
                payload,
            } => {
                let result = store
                    .prepare_config_edit(
                        &self.path,
                        base_revision,
                        &actor_node_id,
                        &request_id,
                        &payload,
                    )
                    .map(|prepared| {
                        self.prepared.insert(
                            token,
                            PreparedJob {
                                prepared: prepared.clone(),
                                base_store: (*store).clone(),
                                old_deleted_values: Vec::new(),
                            },
                        );
                        while self.prepared.len() > 16 {
                            let oldest = *self.prepared.keys().next().expect("prepared edit");
                            self.prepared.remove(&oldest);
                        }
                        Box::new(prepared)
                    });
                self.emit(StoreEvent::ConfigEditPrepared { token, result });
            }
            Job::CommitConfigEdit(token) => {
                let Some(mut job) = self.prepared.remove(&token) else {
                    self.emit(StoreEvent::ConfigEditCommitted {
                        token,
                        result: Err(ConfigEditError::new(
                            ConfigEditErrorKind::InternalError,
                            "no prepared edit for token",
                        )),
                    });
                    return;
                };
                let current_revision = self
                    .latest
                    .as_ref()
                    .unwrap_or(&job.base_store)
                    .config_edit
                    .revision;
                if current_revision != job.prepared.base_revision {
                    self.emit(StoreEvent::ConfigEditCommitted {
                        token,
                        result: Err(ConfigEditError::stale(current_revision)),
                    });
                    return;
                }
                job.old_deleted_values = job
                    .prepared
                    .deleted_secrets
                    .iter()
                    .map(|reference| (reference.clone(), self.secrets.read(reference).ok().flatten()))
                    .collect();
                let outcome = Store::apply_prepared_config_edit(
                    &job.prepared,
                    &self.path,
                    self.secrets.as_ref(),
                );
                match outcome {
                    Ok(()) => {
                        let committed = job.prepared.new_store.clone();
                        self.latest = Some(committed.clone());
                        self.prepared.insert(token, job);
                        self.emit(StoreEvent::ConfigEditCommitted {
                            token,
                            result: Ok(Box::new(committed)),
                        });
                    }
                    Err(error) => {
                        self.emit(StoreEvent::ConfigEditCommitted {
                            token,
                            result: Err(error),
                        });
                    }
                }
            }
            Job::RollbackConfigEdit(token) => {
                let Some(job) = self.prepared.remove(&token) else {
                    self.emit(StoreEvent::ConfigEditRolledBack {
                        token,
                        result: Err(ConfigEditError::new(
                            ConfigEditErrorKind::InternalError,
                            "no committed edit for token",
                        )),
                    });
                    return;
                };
                if job.base_store.save_to(&self.path).is_err() {
                    self.prepared.insert(token, job);
                    self.emit(StoreEvent::ConfigEditRolledBack {
                        token,
                        result: Err(ConfigEditError::new(
                            ConfigEditErrorKind::PersistFailed,
                            "could not restore the previous settings document",
                        )),
                    });
                    return;
                }
                for (reference, _) in &job.prepared.new_secrets {
                    let _ = self.secrets.delete(reference);
                }
                for (reference, value) in &job.old_deleted_values {
                    match value {
                        Some(secret) => {
                            let _ = self.secrets.write(reference, secret);
                        }
                        None => {
                            let _ = self.secrets.delete(reference);
                        }
                    }
                }
                self.latest = Some(job.base_store);
                self.emit(StoreEvent::ConfigEditRolledBack {
                    token,
                    result: Ok(()),
                });
            }
            Job::ConfirmConfigEdit(token) => {
                self.prepared.remove(&token);
            }
            Job::DiscardConfigEdit(token) => {
                self.prepared.remove(&token);
            }
        }
    }

    fn emit(&self, event: StoreEvent) {
        if let Ok(mut queued) = self.inbox.lock() {
            push_bounded(&mut queued, event);
        }
        let wake = self.waker.lock().ok().and_then(|slot| slot.clone());
        if let Some(wake) = wake {
            wake();
        }
    }
}

/// Queues one store event under the hard bound, merging repeated state snapshots in place.
fn push_bounded(queued: &mut Vec<StoreEvent>, event: StoreEvent) {
    match &event {
        StoreEvent::Secret { reference, .. } => {
            if let Some(slot) = queued.iter_mut().find(|existing| {
                matches!(existing, StoreEvent::Secret { reference: r, .. } if r == reference)
            }) {
                *slot = event;
                return;
            }
        }
        StoreEvent::Saved
        | StoreEvent::SecretsReady
        | StoreEvent::Failed(_)
        | StoreEvent::ConfigEditPrepared { .. }
        | StoreEvent::ConfigEditCommitted { .. }
        | StoreEvent::ConfigEditRolledBack { .. } => {
            let same = |existing: &StoreEvent| {
                matches!(
                    (&event, existing),
                    (StoreEvent::Saved, StoreEvent::Saved)
                        | (StoreEvent::SecretsReady, StoreEvent::SecretsReady)
                        | (StoreEvent::Failed(_), StoreEvent::Failed(_))
                )
            };
            if let Some(slot) = queued.iter_mut().find(|existing| same(existing)) {
                *slot = event;
                return;
            }
        }
    }
    if queued.len() >= STORE_EVENT_CAPACITY {
        queued.remove(0);
    }
    queued.push(event);
}

/// A random `shared_secret`: 32 lowercase hex characters (16 bytes) from the OS CSPRNG.
///
/// The `getrandom` crate reaches the platform's real CSPRNG on Unix and Windows alike (the old
/// `/dev/urandom`-only helper failed closed on non-Unix and silently fell back to the clock). A
/// CSPRNG failure is fatal here: handing out a predictable secret would be worse than a panic.
/// Existing shorter secrets keep working — nothing validates the length on read.
pub fn generate_secret() -> String {
    generate_secret_with(getrandom::fill)
        .expect("the OS CSPRNG is unavailable; refusing to generate a predictable shared_secret")
}

fn generate_secret_with(
    fill: impl FnOnce(&mut [u8]) -> Result<(), getrandom::Error>,
) -> Result<String, getrandom::Error> {
    let mut bytes = [0u8; 16];
    fill(&mut bytes)?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Normalizes `raw` to a canonical NodeID: 64 lowercase hex characters of a valid Ed25519
/// public key.
///
/// Follows `tests/contracts/node-ids.json` (the same contract `meshly-core` implements): accepts
/// 64 ASCII hex characters (upper or lower) or the 52-character unpadded RFC 4648 base32 form of
/// the same 32 bytes with zero trailing padding bits, and verifies the bytes decompress as an
/// Ed25519 point. Leading/trailing whitespace is ignored; legacy 56-character z-base32 and any
/// malformed or off-curve input are rejected.
pub fn normalize_node_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let bytes = if trimmed.len() == 64 {
        let mut bytes = [0u8; 32];
        let raw_bytes = trimmed.as_bytes();
        for (index, byte) in bytes.iter_mut().enumerate() {
            let hi = hex_nibble(raw_bytes[index * 2])?;
            let lo = hex_nibble(raw_bytes[index * 2 + 1])?;
            *byte = (hi << 4) | lo;
        }
        bytes
    } else if trimmed.len() == 52 {
        decode_base32_node_id(trimmed)?
    } else {
        return None;
    };
    if !has_canonical_y(&bytes) || VerifyingKey::from_bytes(&bytes).is_err() {
        return None;
    }
    let mut hex = String::with_capacity(64);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in bytes {
        hex.push(HEX[(byte >> 4) as usize] as char);
        hex.push(HEX[(byte & 0x0f) as usize] as char);
    }
    Some(hex)
}

/// Whether the lower 255 bits of a compressed Ed25519 point encode a field element strictly
/// below `p = 2^255 - 19` (little endian). `VerifyingKey::from_bytes` alone decompresses a
/// non-canonical y by reducing it; the shared contract fixture rejects that encoding.
fn has_canonical_y(bytes: &[u8; 32]) -> bool {
    let mut y = *bytes;
    y[31] &= 0x7f;
    if y[31] < 0x7f {
        return true;
    }
    for byte in y[1..31].iter().rev() {
        if *byte < 0xff {
            return true;
        }
    }
    y[0] < 0xed
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_base32_node_id(trimmed: &str) -> Option<[u8; 32]> {
    let mut decoded = [0u8; 32];
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    let mut index = 0usize;
    for byte in trimmed.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => return None,
        };
        buffer = (buffer << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            if index >= decoded.len() {
                return None;
            }
            decoded[index] = ((buffer >> bits) & 0xff) as u8;
            index += 1;
        }
    }
    // 52 base32 symbols carry 260 bits (32 bytes + 4 padding bits); the padding must be zero.
    if index != decoded.len() || (buffer & ((1u32 << bits) - 1)) != 0 {
        return None;
    }
    Some(decoded)
}

/// Match `meshly-core`'s group-name rule: 1..=64 UTF-8 bytes, no control characters.
pub fn is_valid_group_name(raw: &str) -> bool {
    !raw.trim().is_empty() && raw.len() <= 64 && !raw.chars().any(char::is_control)
}

/// Service names reserved for meshly-core's own ALPNs. The canonical list lives in
/// `tests/contracts/service-names.json` (mirroring `meshly-core/crates/common/src/alpn.rs`'s
/// `RESERVED` list and `meshly-web/src/features/devices/devices.server.ts`'s `RESERVED` set).
pub const RESERVED_SERVICE_NAMES: &[&str] = &[
    "control", "data", "status", "reload", "admin", "metrics", "ping",
];

/// Whether `raw` is a service name the engine accepts (`[a-z0-9-]{1,32}`, no leading, trailing or
/// double dash, and not one of [`RESERVED_SERVICE_NAMES`]).
pub fn is_valid_service_name(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 32 {
        return false;
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return false;
    }
    if raw.starts_with('-') || raw.ends_with('-') || raw.contains("--") {
        return false;
    }
    !RESERVED_SERVICE_NAMES.contains(&raw)
}

/// Whether `raw` parses as a `host:port` the engine can bind.
pub fn is_valid_addr(raw: &str) -> bool {
    raw.parse::<SocketAddr>().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A real 64-hex NodeID: `[1; 32]` as an iroh public key, so anything that parses it accepts it.
    const SERVER_NODE: &str = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("meshly-store-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    // --- connection model -------------------------------------------------------------------

    /// A secret's *value* is a keychain credential; the reference is a key. `Debug` is what a log
    /// line or a panic message prints, so only the reference may appear there.
    #[test]
    fn a_secret_event_never_prints_the_secret() {
        let event = StoreEvent::Secret {
            reference: "expose/web".to_owned(),
            secret: Some("feedfacecafebeef-do-not-print".to_owned()),
            generation: 0,
        };
        let printed = format!("{event:?}");
        assert!(!printed.contains("do-not-print"), "{printed}");
        assert!(
            printed.contains("expose/web"),
            "the key still names it: {printed}"
        );
        assert!(printed.contains('\u{2026}'), "{printed}");

        // `None` means "the keychain has no such secret", which is not a credential.
        let empty = format!(
            "{:?}",
            StoreEvent::Secret {
                reference: "expose/web".to_owned(),
                secret: None,
                generation: 0,
            }
        );
        assert!(empty.contains("None"), "{empty}");
    }

    #[test]
    fn a_fresh_document_is_official_with_every_override_unset() {
        let dir = temp_dir("connection-default");
        let store = Store::default();
        assert_eq!(store.connection.mode, ConnectionMode::Official);
        assert!(store.connection.uses_cloud());
        assert_eq!(store.connection.web_url_override, None);
        assert_eq!(store.connection.server_url_override, None);
        assert!(store.connection.self_hosted.is_empty());

        // Round trip through the file the way the app does it.
        store.save_to(&dir.join("settings.json")).expect("save");
        let (loaded, _) = Store::load_from(&dir.join("settings.json")).expect("load");
        assert_eq!(loaded.connection, ConnectionSettings::default());
        assert_eq!(loaded.connection.mode, ConnectionMode::Official);
    }

    #[test]
    fn the_connection_block_round_trips_through_json() {
        let dir = temp_dir("connection-round-trip");
        let path = dir.join("settings.json");
        let store = Store {
            connection: ConnectionSettings {
                auto_start: true,
                mode: ConnectionMode::SelfHosted,
                web_url_override: Some("https://staging.meshly.example".into()),
                server_url_override: Some("https://control.staging.meshly.example".into()),
                self_hosted: SelfHostedSettings {
                    url: Some("https://mesh.mycorp.com".into()),
                    node_id: Some(SERVER_NODE.into()),
                    addrs: vec!["203.0.113.7:11204".into()],
                    relay_url: Some("https://relay.mycorp.com".into()),
                    label: Some("Company Homelab".into()),
                },
            },
            ..Store::default()
        };
        store.save_to(&path).expect("save");

        let text = std::fs::read_to_string(&path).expect("read");
        // The document spells the mode the way the contract's JSON does.
        assert!(text.contains("\"mode\": \"self_hosted\""), "{text}");
        assert!(text.contains("\"webUrlOverride\""), "{text}");

        let (loaded, _) = Store::load_from(&path).expect("load");
        assert_eq!(loaded.connection, store.connection);
        assert!(!loaded.connection.uses_cloud());
        assert_eq!(
            loaded.connection.self_hosted.node_id.as_deref(),
            Some(SERVER_NODE)
        );
    }

    /// A launch that starts the engine is the default, and it stays the default for every document
    /// written before the switch existed: `bool::default()` is `false`, which is why the field is
    /// spelled out rather than derived.
    #[test]
    fn auto_start_defaults_to_on_and_survives_an_old_document() {
        assert!(ConnectionSettings::default().auto_start);
        assert!(Store::default().connection.auto_start);

        // A document from before `autoStart` existed — the whole `connection` block is absent.
        let path = temp_dir("auto-start-old").join("settings.json");
        std::fs::write(&path, r#"{"theme":"dark"}"#).expect("write");
        let (store, _) = Store::load_from(&path).expect("load");
        assert!(
            store.connection.auto_start,
            "an existing install keeps starting its engine"
        );

        // And one that carries a connection block without the key.
        std::fs::write(
            &path,
            r#"{"connection":{"mode":"self_hosted","selfHosted":{"url":"https://mesh.example.com"}}}"#,
        )
        .expect("write");
        let (store, _) = Store::load_from(&path).expect("load");
        assert_eq!(store.connection.mode, ConnectionMode::SelfHosted);
        assert!(store.connection.auto_start);
    }

    #[test]
    fn turning_auto_start_off_is_written_and_read_back() {
        let path = temp_dir("auto-start-off").join("settings.json");
        let store = Store {
            connection: ConnectionSettings {
                auto_start: false,
                ..ConnectionSettings::default()
            },
            ..Store::default()
        };
        store.save_to(&path).expect("save");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("\"autoStart\": false"), "{text}");

        let (back, _) = Store::load_from(&path).expect("load");
        assert!(!back.connection.auto_start);
    }

    /// The batch signal a launch waits for: every answer first, then one "that was all of them".
    #[test]
    fn reading_secrets_ends_with_one_ready_event() {
        let path = temp_dir("secrets-ready").join("settings.json");
        let secrets = Arc::new(MemorySecrets::new());
        secrets.write("expose/web", "abc").expect("write");
        let mut io = StoreIo::new(path, Arc::clone(&secrets) as Arc<dyn SecretStore>);

        io.read_secrets(vec![
            "expose/web".to_owned(),
            "session/meshly-link".to_owned(),
        ]);
        let events = drain_until(&mut io, |events| events.contains(&StoreEvent::SecretsReady));
        assert_eq!(
            events,
            vec![
                StoreEvent::Secret {
                    reference: "expose/web".to_owned(),
                    secret: Some("abc".to_owned()),
                    generation: 0,
                },
                StoreEvent::Secret {
                    reference: "session/meshly-link".to_owned(),
                    secret: None,
                    generation: 0,
                },
                StoreEvent::SecretsReady,
            ],
            "the answers, in the order asked, then the batch"
        );

        // An empty request still reports the batch: "nothing to read" is also "the reads are done",
        // which is what an install with no secrets at all needs to hear before it launches.
        io.read_secrets(Vec::new());
        let events = drain_until(&mut io, |events| events.contains(&StoreEvent::SecretsReady));
        assert_eq!(events, vec![StoreEvent::SecretsReady]);
    }

    /// A read answered after a local write or delete must not resurrect the older value: the app's
    /// in-memory secret is newer than the snapshot the worker read.
    #[test]
    fn a_read_overtaken_by_a_local_change_is_dropped() {
        let path = temp_dir("secrets-stale").join("settings.json");
        let secrets = Arc::new(MemorySecrets::new());
        secrets.write("expose/web", "old").expect("write");
        let mut io = StoreIo::new(path, Arc::clone(&secrets) as Arc<dyn SecretStore>);

        // Queue the read first, then delete the secret before the answer is polled: the worker
        // still reads "old", but the delete bumped the reference's generation.
        io.read_secrets(vec!["expose/web".to_owned()]);
        io.delete_secret("expose/web");
        let events = drain_until(&mut io, |events| events.contains(&StoreEvent::SecretsReady));
        assert_eq!(
            events,
            vec![StoreEvent::SecretsReady],
            "the stale answer was dropped, the batch signal survived"
        );
        assert_eq!(secrets.read("expose/web").expect("seam"), None);

        // A read requested after the change carries the current generation and is delivered.
        io.read_secrets(vec!["expose/web".to_owned()]);
        let events = drain_until(&mut io, |events| events.contains(&StoreEvent::SecretsReady));
        assert_eq!(
            events,
            vec![
                StoreEvent::Secret {
                    reference: "expose/web".to_owned(),
                    secret: None,
                    generation: 1,
                },
                StoreEvent::SecretsReady,
            ]
        );
    }

    /// Polls `io` the way the app does until `ready` holds over everything drained so far.
    fn drain_until(
        io: &mut StoreIo,
        mut ready: impl FnMut(&[StoreEvent]) -> bool,
    ) -> Vec<StoreEvent> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut all = Vec::new();
        loop {
            all.extend(io.poll());
            if ready(&all) {
                return all;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for the store worker"
            );
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }

    #[test]
    fn a_pre_connection_document_migrates_its_control_plane() {
        let dir = temp_dir("connection-migrate-control");
        let path = dir.join("settings.json");
        std::fs::write(
            &path,
            format!(r#"{{"theme":"dark","control-plane":{{"serverNodeId":"{SERVER_NODE}"}}}}"#),
        )
        .expect("write");

        let (store, _) = Store::load_from(&path).expect("load");
        assert_eq!(store.theme, Theme::Dark);
        assert_eq!(store.connection.mode, ConnectionMode::SelfHosted);
        assert_eq!(
            store.connection.self_hosted.node_id.as_deref(),
            Some(SERVER_NODE)
        );
        assert!(store.connection.web_url_override.is_none());
        // The legacy key is gone from the next write.
        assert!(store.control.is_empty());
        store.save_to(&path).expect("save");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(!text.contains("control-plane"), "{text}");
        assert!(!text.contains("serverNodeId"), "{text}");
    }

    #[test]
    fn a_pre_connection_document_migrates_its_worker_url() {
        let dir = temp_dir("connection-migrate-worker");
        let path = dir.join("settings.json");
        std::fs::write(
            &path,
            r#"{"worker-url":"https://staging.meshly.example/"}"#,
        )
        .expect("write");

        let (store, _) = Store::load_from(&path).expect("load");
        assert_eq!(store.connection.mode, ConnectionMode::Official);
        assert_eq!(
            store.connection.web_url_override.as_deref(),
            Some("https://staging.meshly.example/")
        );
        assert!(store.worker_url.is_none());

        store.save_to(&path).expect("save");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(!text.contains("worker-url"), "{text}");
        // The migrated value survives a second load, and is not migrated twice.
        let (again, _) = Store::load_from(&path).expect("reload");
        assert_eq!(again.connection, store.connection);
    }

    #[test]
    fn an_old_document_with_both_keys_migrates_both_and_keeps_its_other_settings() {
        let dir = temp_dir("connection-migrate-both");
        let path = dir.join("settings.json");
        std::fs::write(
            &path,
            format!(
                r#"{{"theme":"light","locale":"zh","worker-url":"https://staging.meshly.example",
                     "control-plane":{{"serverNodeId":"{SERVER_NODE}"}},
                     "groups":[{{"name":"homelab","kind":"password"}}]}}"#
            ),
        )
        .expect("write");

        let (store, _) = Store::load_from(&path).expect("load");
        assert_eq!(store.theme, Theme::Light);
        assert_eq!(store.locale.as_deref(), Some("zh"));
        assert_eq!(store.groups.len(), 1, "a joined group survives the migration");
        assert_eq!(store.connection.mode, ConnectionMode::SelfHosted);
        assert_eq!(
            store.connection.web_url_override.as_deref(),
            Some("https://staging.meshly.example")
        );
    }

    #[test]
    fn a_document_that_already_has_connection_is_not_migrated_again() {
        let dir = temp_dir("connection-no-double-migration");
        let path = dir.join("settings.json");
        // A hand-edited document: the new key says official, a stale legacy key disagrees. The new
        // key is authoritative; the legacy one is dropped without overriding it.
        std::fs::write(
            &path,
            format!(
                r#"{{"connection":{{"mode":"official"}},
                     "control-plane":{{"serverNodeId":"{SERVER_NODE}"}}}}"#
            ),
        )
        .expect("write");
        let (store, _) = Store::load_from(&path).expect("load");
        assert_eq!(store.connection.mode, ConnectionMode::Official);
        assert!(store.control.is_empty());
    }

    #[test]
    fn keys_match_the_tauri_client_schema() {
        assert!(ALL_KEYS.contains(&"enabled-services"));
        assert!(ALL_KEYS.contains(&"direct-connections"));
        assert!(ALL_KEYS.contains(&"expose-services"));
        assert!(ALL_KEYS.contains(&"ssh-servers"));
        assert!(ALL_KEYS.contains(&"static-folders"));
        assert!(ALL_KEYS.contains(&"locale"));
        assert!(ALL_KEYS.contains(&"theme"));
        assert!(ALL_KEYS.contains(&"connection"));
    }

    #[test]
    fn theme_round_trips_through_its_stored_spelling() {
        for theme in [Theme::Light, Theme::Dark, Theme::System] {
            assert_eq!(Theme::parse(theme.as_str()), Some(theme));
        }
        assert_eq!(Theme::parse("Light"), None, "stored values are lower case");
    }

    #[test]
    fn secret_accounts_are_per_service() {
        assert_eq!(secret_account("dev-1", "web"), "dev-1/web");
        assert_ne!(
            secret_account("dev-1", "web"),
            secret_account("dev-1", "ssh")
        );
        assert_eq!(
            secret_reference(SecretScope::Consume, "dev-1", "web"),
            "consume/dev-1/web"
        );
        assert_eq!(
            keychain_service("consume/dev-1/web"),
            "meshly-desktop/consume/dev-1/web"
        );
        assert_ne!(
            secret_reference(SecretScope::Static, "", "web"),
            secret_reference(SecretScope::Ssh, "", "web"),
            "two published rows that share a name are still two secrets"
        );
        assert_eq!(
            secret_reference(SecretScope::Expose, "", "web"),
            "expose/web",
            "the third published kind has its own scope, not the static one"
        );
        assert_ne!(
            secret_reference(SecretScope::Expose, "", "web"),
            secret_reference(SecretScope::Static, "", "web")
        );
    }

    #[test]
    fn service_keys_dedupe_by_id_and_service() {
        assert_eq!(service_key("dev-1", "web"), "dev-1:web");
        assert_ne!(service_key("dev-1", "web"), service_key("dev-1", "ssh"));
        assert_eq!(
            DirectConnection::make_id("0123456789abcdef", "web"),
            "direct-01234567-web",
            "the Tauri client's synthetic id, so cloud and direct rows share one key space"
        );
    }

    #[test]
    fn a_document_round_trips_through_the_file() {
        let dir = temp_dir("round-trip");
        let path = dir.join("settings.json");
        let mut store = Store {
            theme: Theme::Dark,
            locale: Some("zh".to_owned()),
            ..Store::default()
        };
        store.enabled.insert("direct-abc-web".to_owned(), true);
        store.direct.push(DirectConnection {
            id: "direct-abc-web".to_owned(),
            service: "web".to_owned(),
            kind: ServiceKind::Tcp,
            target_node_id: "a".repeat(64),
            local_bind: "127.0.0.1:8080".to_owned(),
            user: None,
            keepalive_secs: None,
            created_at: 7,
        });
        store.statics.push(StaticFolder {
            name: "files".to_owned(),
            root_dir: "/tmp".to_owned(),
            allow_directory_listing: true,
            uuid: Some("3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70".to_owned()),
        });
        store.ssh.push(SshServer {
            name: "ssh".to_owned(),
            local_addr: "127.0.0.1:22".to_owned(),
            user: Some("ubuntu".to_owned()),
            keepalive_secs: Some(15),
            enabled: true,
        });
        store.connection.mode = ConnectionMode::SelfHosted;
        store.connection.self_hosted.node_id = Some("b".repeat(64));
        // The app always has an install id by the time it writes (load or `with_store` makes one).
        store.ensure_install_id();
        store.save_to(&path).expect("save");

        let text = std::fs::read_to_string(&path).expect("read");
        for key in [
            "enabled-services",
            "direct-connections",
            "ssh-servers",
            "static-folders",
            "connection",
        ] {
            assert!(
                text.contains(key),
                "{key} is written under the Tauri client's own name"
            );
        }
        let (back, legacy) = Store::load_from(&path).expect("load");
        assert_eq!(back, store);
        assert!(
            legacy.is_empty(),
            "this client never writes a secret into the document"
        );
    }

    #[test]
    fn a_static_folders_public_uuid_round_trips_and_stays_out_of_the_debug_output() {
        let dir = temp_dir("uuid");
        let path = dir.join("settings.json");
        const UUID: &str = "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70";
        let mut store = Store::default();
        store.statics.push(StaticFolder {
            name: "files".to_owned(),
            root_dir: "/tmp".to_owned(),
            allow_directory_listing: false,
            uuid: Some(UUID.to_owned()),
        });
        store.save_to(&path).expect("save");

        let text = std::fs::read_to_string(&path).expect("read");
        assert!(
            text.contains(UUID),
            "the uuid is a document key: the engine cannot publish without it"
        );
        let (back, legacy) = Store::load_from(&path).expect("load");
        assert_eq!(back.statics[0].uuid.as_deref(), Some(UUID));
        assert!(legacy.is_empty(), "a uuid is not a keychain secret");

        // A row with no uuid writes no key at all, and the document's shape is unchanged.
        let plain = Store {
            statics: vec![StaticFolder {
                uuid: None,
                ..back.statics[0].clone()
            }],
            ..Store::default()
        };
        plain.save_to(&path).expect("save");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(!text.contains("uuid"), "no uuid means no key: {text}");

        // `Debug` is what a log line or a panic message would print.
        assert!(!format!("{back:?}").contains(UUID), "a uuid is never debug-printed");
    }

    #[test]
    fn the_install_id_is_generated_once_and_survives_a_round_trip() {
        let dir = temp_dir("install-id");
        let path = dir.join("settings.json");
        let mut store = Store::default();
        let first = store.ensure_install_id().to_owned();
        assert_eq!(first.len(), 36, "a UUID v4 in its canonical spelling");
        assert_eq!(store.ensure_install_id(), first, "asking twice returns the same id");
        store.save_to(&path).expect("save");

        let (back, _) = Store::load_from(&path).expect("load");
        assert_eq!(back.install_id.as_deref(), Some(first.as_str()));

        // A second load does not replace it.
        let (again, _) = Store::load_from(&path).expect("load");
        assert_eq!(again.install_id.as_deref(), Some(first.as_str()));
    }

    #[test]
    fn a_document_that_never_had_an_install_id_gets_one_on_load_and_writes_it_on_save() {
        let dir = temp_dir("install-id-legacy");
        let path = dir.join("settings.json");
        let raw = serde_json::json!({ "theme": "dark" });
        std::fs::write(&path, raw.to_string()).expect("write");
        let text_before = std::fs::read_to_string(&path).expect("read");
        assert!(!text_before.contains("install-id"), "the old document really has no id");

        let (mut store, _) = Store::load_from(&path).expect("load");
        let generated = store.install_id.clone().expect("an id is generated on load");
        // Still absent from the file until the next save.
        assert!(!std::fs::read_to_string(&path).expect("read").contains("install-id"));

        store.diagnostics = Some(false);
        store.save_to(&path).expect("save");
        let (back, _) = Store::load_from(&path).expect("load");
        assert_eq!(back.install_id.as_deref(), Some(generated.as_str()));
        assert!(!back.diagnostics_enabled(), "the opt-out flag round-trips");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("install-id"));
        assert!(text.contains("diagnostics"));
    }

    /// The first-run checklist's dismissal: absent from a document that never used it, and written
    /// once when it was.
    #[test]
    fn the_onboarding_dismissal_is_off_until_it_is_written() {
        assert!(ALL_KEYS.contains(&"onboarding-dismissed"));
        let path = temp_dir("onboarding").join("settings.json");
        assert!(!Store::default().onboarding_dismissed);

        Store::default().save_to(&path).expect("save");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(
            !text.contains("onboarding-dismissed"),
            "an untouched document mentions nothing: {text}"
        );
        let (back, _) = Store::load_from(&path).expect("load");
        assert!(!back.onboarding_dismissed);

        Store {
            onboarding_dismissed: true,
            ..Store::default()
        }
        .save_to(&path)
        .expect("save");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("\"onboarding-dismissed\": true"), "{text}");
        let (back, _) = Store::load_from(&path).expect("load");
        assert!(back.onboarding_dismissed);
    }

    #[test]
    fn diagnostics_default_to_enabled() {
        assert!(Store::default().diagnostics_enabled());
        assert!(!Store { diagnostics: Some(false), ..Store::default() }.diagnostics_enabled());
    }

    #[test]
    fn a_missing_file_is_an_empty_document() {
        let (store, legacy) =
            Store::load_from(&temp_dir("missing").join("nope.json")).expect("load");
        assert!(store.is_default());
        assert!(legacy.is_empty());
    }

    #[test]
    fn a_corrupt_file_is_moved_aside_instead_of_failing_forever() {
        let path = temp_dir("corrupt").join("settings.json");
        std::fs::write(&path, "{not json").expect("write");
        assert!(Store::load_from(&path).is_err());
        assert!(
            path.with_extension("json.corrupt").exists(),
            "the bad file is kept for a human"
        );
    }

    #[test]
    fn a_schema_invalid_file_is_quarantined_too() {
        let path = temp_dir("schema-corrupt").join("settings.json");
        std::fs::write(&path, r#"{"theme":42}"#).expect("write");
        assert!(
            Store::load_from(&path).is_err(),
            "valid JSON with the wrong schema is refused"
        );
        assert!(!path.exists(), "the broken file is moved out of the way");
        assert!(
            path.with_extension("json.corrupt").exists(),
            "the bad schema is kept for a human, not left to fail every startup"
        );
    }

    #[test]
    fn quarantining_twice_keeps_both_earlier_files() {
        let path = temp_dir("corrupt-twice").join("settings.json");
        std::fs::write(&path, r#"{"theme":42}"#).expect("write first");
        let first = Store::load_from(&path).expect_err("first quarantine");
        let first_quarantine = path.with_extension("json.corrupt");
        assert!(
            first.0.contains(&first_quarantine.display().to_string()),
            "the error names the file actually used: {}",
            first.0
        );

        std::fs::write(&path, r#"{"theme":"not-a-theme"}"#).expect("write second");
        let second = Store::load_from(&path).expect_err("second quarantine");
        let second_quarantine = path.with_extension("json.corrupt.1");
        assert!(!path.exists(), "the second broken file is moved out of the way");
        assert!(
            second.0.contains(&second_quarantine.display().to_string()),
            "the error names the second quarantine file: {}",
            second.0
        );
        assert_eq!(
            std::fs::read_to_string(&first_quarantine).expect("first evidence"),
            r#"{"theme":42}"#,
            "the first quarantine file is not overwritten"
        );
        assert_eq!(
            std::fs::read_to_string(&second_quarantine).expect("second evidence"),
            r#"{"theme":"not-a-theme"}"#,
            "the second quarantine file holds the newer evidence"
        );
    }

    #[cfg(unix)]
    #[test]
    fn saved_settings_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let path = temp_dir("permissions").join("settings.json");
        Store::default().save_to(&path).expect("save");
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "settings.json is readable only by its owner");
    }

    #[cfg(unix)]
    #[test]
    fn a_save_is_intact_owner_only_and_fsyncs_its_directory() {
        use std::os::unix::fs::PermissionsExt;
        let path = temp_dir("durable-save").join("settings.json");
        let store = Store {
            onboarding_dismissed: true,
            ..Store::default()
        };
        let before = PARENT_DIR_SYNCS.load(std::sync::atomic::Ordering::Relaxed);
        store.save_to(&path).expect("save");
        assert!(
            PARENT_DIR_SYNCS.load(std::sync::atomic::Ordering::Relaxed) > before,
            "the parent directory is fsynced after the rename"
        );
        let text = std::fs::read_to_string(&path).expect("read");
        let back: Store = serde_json::from_str(&text).expect("the document is intact JSON");
        assert!(back.onboarding_dismissed);
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "the written document stays owner-only");
    }

    #[test]
    fn explicit_null_connection_does_not_discard_legacy_keys() {
        let path = temp_dir("connection-null").join("settings.json");
        std::fs::write(
            &path,
            format!(
                r#"{{"connection":null,"worker-url":"https://staging.meshly.example",
                     "control-plane":{{"serverNodeId":"{SERVER_NODE}"}}}}"#
            ),
        )
        .expect("write");

        let (store, _) = Store::load_from(&path).expect("load");
        assert_eq!(
            store.connection.mode,
            ConnectionMode::SelfHosted,
            "a null connection block is missing, not an official-mode decision"
        );
        assert_eq!(
            store.connection.self_hosted.node_id.as_deref(),
            Some(SERVER_NODE)
        );
        assert_eq!(
            store.connection.web_url_override.as_deref(),
            Some("https://staging.meshly.example")
        );
    }

    #[test]
    fn a_tauri_document_is_read_and_its_plaintext_secrets_are_offered_to_the_keychain() {
        let path = temp_dir("legacy").join("settings.json");
        let raw = serde_json::json!({
            "direct-connections": [{
                "id": "direct-aaaa-ssh",
                "service": "ssh",
                "kind": "ssh",
                "targetNodeId": "a".repeat(64),
                "localBind": "127.0.0.1:0",
                "sharedSecret": "deadbeefdeadbeef",
                "user": "ubuntu",
                "createdAt": 1
            }],
            "static-folders": [{ "name": "files", "root_dir": "/tmp", "shared_secret": "cafecafecafecafe" }],
            "expose-services": [{ "name": "web", "local_addr": "127.0.0.1:8080", "shared_secret": "0badc0de0badc0de" }],
            "ssh-servers": [{ "name": "ssh", "local_addr": "127.0.0.1:22", "shared_secret": "f00df00df00df00d" }]
        });
        std::fs::write(&path, raw.to_string()).expect("write");

        let (store, legacy) = Store::load_from(&path).expect("load");
        assert_eq!(store.direct.len(), 1);
        assert_eq!(store.direct[0].kind, ServiceKind::Ssh);
        assert_eq!(store.statics.len(), 1);
        assert_eq!(
            store.statics[0].uuid, None,
            "a document written before public publishing has no uuid, and parses"
        );
        assert_eq!(store.ssh.len(), 1);
        assert_eq!(
            store.expose.len(),
            1,
            "a local TCP row predicts the switch: a document from before it reads as enabled"
        );
        assert!(store.expose[0].enabled);
        assert_eq!(store.expose[0].uuid, None);
        assert_eq!(
            legacy.len(),
            4,
            "every plaintext secret is offered to the keychain"
        );
        assert!(legacy.iter().any(
            |s| s.reference == "consume/direct-aaaa-ssh/ssh" && s.secret == "deadbeefdeadbeef"
        ));
        assert!(
            legacy
                .iter()
                .any(|s| s.reference == "expose/web" && s.secret == "0badc0de0badc0de"),
            "an expose secret is migrated out of the document like any other: {legacy:?}"
        );

        // The next write drops them: this client's rows have no secret field at all.
        store.save_to(&path).expect("save");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(!text.contains("deadbeefdeadbeef"));
        assert!(
            !text.contains("0badc0de0badc0de"),
            "a migrated expose secret never survives in JSON"
        );
        assert!(!text.contains("sharedSecret"));
        assert!(!text.contains("shared_secret"));
    }

    #[test]
    fn an_expose_row_round_trips_with_its_switch_and_hides_its_uuid_from_debug() {
        let dir = temp_dir("expose");
        let path = dir.join("settings.json");
        const UUID: &str = "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70";
        let store = Store {
            expose: vec![
                ExposeService {
                    name: "web".to_owned(),
                    local_addr: "127.0.0.1:8080".to_owned(),
                    enabled: true,
                    uuid: Some(UUID.to_owned()),
                },
                ExposeService {
                    name: "spare".to_owned(),
                    local_addr: "127.0.0.1:8081".to_owned(),
                    enabled: false,
                    uuid: None,
                },
            ],
            ..Store::default()
        };
        store.save_to(&path).expect("save");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("expose-services"), "{text}");
        assert!(
            text.contains(UUID),
            "the uuid is a document key: the engine cannot publish without it"
        );

        let (back, legacy) = Store::load_from(&path).expect("load");
        assert_eq!(back.expose, store.expose);
        assert!(
            legacy.is_empty(),
            "a uuid and a switch are not keychain secrets"
        );

        // The switch is written; a row with no uuid writes no `uuid` key at all.
        let text = serde_json::to_string_pretty(&back).expect("serialise");
        assert_eq!(text.matches("\"enabled\": false").count(), 1, "{text}");
        assert_eq!(text.matches("\"enabled\": true").count(), 1, "{text}");
        assert_eq!(text.matches("\"uuid\"").count(), 1, "{text}");

        // `Debug` is what a log line or a panic message would print.
        let printed = format!("{:?}", back.expose[0]);
        assert!(
            !printed.contains(UUID),
            "a uuid is never debug-printed: {printed}"
        );
        assert!(printed.contains("web") && printed.contains("enabled: true"));
    }

    #[test]
    fn the_memory_secret_store_is_a_seam() {
        let secrets = MemorySecrets::new();
        assert_eq!(secrets.read("static/files").expect("read"), None);
        secrets.write("static/files", "abc").expect("write");
        assert_eq!(
            secrets.read("static/files").expect("read"),
            Some("abc".to_owned())
        );
        secrets.delete("static/files").expect("delete");
        assert_eq!(secrets.read("static/files").expect("read"), None);
    }

    #[test]
    fn generated_secrets_are_32_lowercase_hex_and_differ() {
        let a = generate_secret();
        let b = generate_secret();
        assert_eq!(a.len(), 32, "16 random bytes encode to 32 hex characters");
        assert!(
            a.bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
            "generated secrets are lowercase hex"
        );
        assert_ne!(a, b, "two generated secrets are not the same value");
        assert!(
            (0..16).map(|_| generate_secret()).all(|secret| secret.len() == 32),
            "every call keeps the 32-hex shape"
        );
    }

    #[test]
    fn a_csprng_failure_fails_closed_never_falls_back_to_the_clock() {
        let result = generate_secret_with(|_| Err(getrandom::Error::UNEXPECTED));
        assert!(
            result.is_err(),
            "a CSPRNG error is returned (and `generate_secret` panics), not replaced by SystemTime"
        );
    }

    #[test]
    fn node_ids_follow_the_canonical_contract() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../../tests/contracts/node-ids.json"))
                .expect("the NodeID contract fixture is valid JSON");
        let canonical = fixture["canonical_hex"]
            .as_str()
            .expect("canonical_hex");
        assert_eq!(
            normalize_node_id(canonical).as_deref(),
            Some(canonical),
            "canonical hex normalises to itself"
        );
        for key in [
            "valid_rfc4648_base32",
            "valid_hex_uppercase",
            "valid_base32_lowercase",
            "valid_with_surrounding_whitespace",
        ] {
            let vector = &fixture[key];
            let value = vector["value"].as_str().unwrap_or_else(|| panic!("{key}.value"));
            let expected = vector["expected_hex"]
                .as_str()
                .unwrap_or_else(|| panic!("{key}.expected_hex"));
            assert_eq!(
                normalize_node_id(value).as_deref(),
                Some(expected),
                "{key}"
            );
        }
        assert_eq!(
            normalize_node_id(fixture["invalid_zbase32_56"].as_str().expect("zbase32")),
            None,
            "legacy 56-character z-base32 is rejected"
        );
        for group in [
            "malformed_hex",
            "malformed_base32",
            "invalid_base32_nonzero_padding_bits",
            "invalid_hex_off_curve",
        ] {
            let vectors = fixture[group]
                .as_array()
                .unwrap_or_else(|| panic!("{group} is an array"));
            assert!(!vectors.is_empty(), "{group} has vectors");
            for value in vectors {
                let raw = value.as_str().unwrap_or_else(|| panic!("{group} entry"));
                assert_eq!(
                    normalize_node_id(raw),
                    None,
                    "{group}: {raw} must be rejected"
                );
            }
        }
        assert_eq!(
            normalize_node_id(&"a".repeat(56)),
            None,
            "56-char z-base32 is rejected"
        );
    }

    #[test]
    fn service_names_follow_the_canonical_contract() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/contracts/service-names.json"
        ))
        .expect("the service-name contract fixture is valid JSON");
        let reserved: Vec<&str> = fixture["reserved"]
            .as_array()
            .expect("reserved")
            .iter()
            .map(|name| name.as_str().expect("reserved entry"))
            .collect();
        assert_eq!(
            RESERVED_SERVICE_NAMES, reserved.as_slice(),
            "the reserved list matches the canonical fixture exactly"
        );
        for name in &reserved {
            assert!(
                !is_valid_service_name(name),
                "{name} is reserved and must be rejected"
            );
        }
        let valid = fixture["valid"].as_array().expect("valid");
        assert!(!valid.is_empty(), "valid has vectors");
        for name in valid {
            let raw = name.as_str().expect("valid entry");
            assert!(is_valid_service_name(raw), "{raw} must be accepted");
        }
        let invalid = fixture["invalid"].as_array().expect("invalid");
        assert!(!invalid.is_empty(), "invalid has vectors");
        for entry in invalid {
            let raw = entry["value"].as_str().expect("invalid value");
            let reason = entry["reason"].as_str().expect("invalid reason");
            assert!(!is_valid_service_name(raw), "{raw} ({reason}) must be rejected");
        }
        assert!(is_valid_addr("127.0.0.1:0"));
        assert!(!is_valid_addr("localhost"));
    }

    #[test]
    fn joined_groups_round_trip_and_default_to_password() {
        let dir = temp_dir("groups");
        let path = dir.join("settings.json");
        let store = Store {
            groups: vec![
                StoredGroup {
                    name: "homelab".to_owned(),
                    kind: GroupSecretKind::Password,
                },
                StoredGroup {
                    name: "legacy".to_owned(),
                    kind: GroupSecretKind::Token,
                },
            ],
            ..Store::default()
        };
        store.save_to(&path).expect("save");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("\"groups\""));
        assert!(
            !text.contains("secret"),
            "only the kind is stored, never the secret"
        );
        let (back, legacy) = Store::load_from(&path).expect("load");
        assert_eq!(back.groups, store.groups);
        assert!(legacy.is_empty());
    }

    #[test]
    fn a_document_without_groups_still_loads() {
        let path = temp_dir("no-groups").join("settings.json");
        std::fs::write(&path, r#"{"theme":"dark"}"#).expect("write");
        let (store, legacy) = Store::load_from(&path).expect("load");
        assert_eq!(store.theme, Theme::Dark);
        assert!(store.groups.is_empty());
        assert!(legacy.is_empty());
    }

    #[test]
    fn group_and_entitlement_secrets_have_stable_keychain_references() {
        assert_eq!(
            secret_reference(SecretScope::Group, "", "homelab"),
            "group/homelab"
        );
        assert_eq!(
            secret_reference(SecretScope::Entitlement, "", ""),
            "session/entitlement-token"
        );
        assert_eq!(
            keychain_service("group/homelab"),
            "meshly-desktop/group/homelab"
        );
        assert!(ALL_KEYS.contains(&"groups"));
    }

    #[test]
    fn group_names_match_the_engine_rule() {
        assert!(is_valid_group_name("homelab"));
        assert!(is_valid_group_name("Home Lab"));
        assert!(!is_valid_group_name(""));
        assert!(!is_valid_group_name("   "));
        assert!(!is_valid_group_name(&"a".repeat(65)));
        assert!(!is_valid_group_name("bad\nname"));
    }
    #[test]
    fn legacy_secrets_and_install_ids_are_redacted_in_debug() {
        let uuid = "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70";
        let secret = LegacySecret {
            reference: "expose/console".to_owned(),
            secret: "s3cret-value".to_owned(),
        };
        let debug = format!("{secret:?}");
        assert!(!debug.contains("s3cret-value"), "{debug}");
        let store = Store {
            install_id: Some(uuid.to_owned()),
            ..Store::default()
        };
        let debug = format!("{store:?}");
        assert!(!debug.contains(uuid), "{debug}");
    }

    #[test]
    fn config_dir_uses_the_same_platform_resolver_as_meshly_core() {
        assert_eq!(Store::config_dir(), dirs::config_dir());
        let expected = dirs::config_dir().map(|dir| dir.join("meshly-desktop").join("logs"));
        assert_eq!(default_log_dir(), expected);
        let crash = dirs::config_dir().map(|dir| dir.join("meshly-desktop").join("crash.log"));
        if std::env::var_os("MESHLY_CRASH_LOG_DIR").is_none() {
            assert_eq!(crash_log_path(), crash);
        }
    }

    #[cfg(unix)]
    #[test]
    fn crash_log_record_is_owner_only_and_formatted() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("crash-log");
        let path = dir.join("crash.log");
        append_crash_record_at(&path, "scrubbed message", "lib.rs:7", "main").expect("write");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("thread=main location=lib.rs:7 message=scrubbed message"), "{text}");
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "crash.log is readable only by its owner");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn private_file_write_is_atomic_and_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("private-file");
        let path = dir.join("share.png");
        write_private_file(&path, b"png-bytes").expect("write");
        assert_eq!(std::fs::read(&path).expect("read"), b"png-bytes");
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "a saved QR PNG is owner-only");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rolling_log_file_rotates_owner_only_and_prunes_old_days() {
        let dir = temp_dir("rolling-log");
        let today = days_from_civil(2026, 1, 8);
        let old = dir.join("meshly-2026-01-01.log");
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(&old, "old").expect("write old");
        let mut log = RollingLogFile::new(dir.clone());
        log.write_line(today, "2026-01-08", "today\n").expect("write");
        assert!(!old.exists(), "a file older than seven days is pruned");
        let current = dir.join("meshly-2026-01-08.log");
        assert_eq!(std::fs::read_to_string(&current).expect("read"), "today\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&current)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "a log file is owner-only");
        }
        assert_eq!(parse_log_day("meshly-2024-02-29.log"), Some(days_from_civil(2024, 2, 29)));
        assert_eq!(parse_log_day("other.log"), None);
        assert_eq!(parse_log_day("meshly-2024-13-01.log"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_event_inbox_is_bounded_and_merges_secret_snapshots() {
        let mut queued = Vec::new();
        for index in 0..(STORE_EVENT_CAPACITY + 20) {
            push_bounded(
                &mut queued,
                StoreEvent::Secret {
                    reference: format!("ref-{index}"),
                    secret: Some(format!("value-{index}")),
                    generation: 0,
                },
            );
        }
        assert!(queued.len() <= STORE_EVENT_CAPACITY, "{}", queued.len());
        assert!(
            queued
                .iter()
                .any(|event| matches!(event, StoreEvent::Secret { reference, .. } if reference == &format!("ref-{}", STORE_EVENT_CAPACITY + 19))),
            "the newest secret answer survived"
        );
    }


    // --- Config edit (G4) --------------------------------------------------------------------

    fn edit_store() -> Store {
        let mut store = Store::default();
        store.set_allow_same_account_edits(true);
        store
    }

    fn setting(store: Store, dir: &Path) -> (Store, PathBuf) {
        std::fs::create_dir_all(dir).expect("settings dir");
        let path = dir.join("settings.json");
        let _ = store.save_to(&path);
        (store, path)
    }

    fn actor() -> String {
        "a".repeat(64)
    }

    fn upsert_expose(name: &str, addr: &str, enabled: bool) -> serde_json::Value {
        serde_json::json!({
            "schemaVersion": 1,
            "ops": [{
                "op": "upsert",
                "table": "expose",
                "row": {"name": name, "local_addr": addr, "enabled": enabled}
            }]
        })
    }

    #[test]
    fn config_edit_switch_defaults_off_and_persists() {
        let store = Store::default();
        assert!(!store.allow_same_account_edits());
        assert_eq!(store.config_edit_revision(), 0);
        let dir = tempfile::tempdir().expect("temp");
        let path = dir.path().join("settings.json");
        store.save_to(&path).expect("save default");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(
            !text.contains("allow_same_account_edits"),
            "default off writes no opt-in: {text}"
        );

        let mut store = store;
        store.set_allow_same_account_edits(true);
        store.save_to(&path).expect("save opt-in");
        let (loaded, _) = Store::load_from(&path).expect("load");
        assert!(loaded.allow_same_account_edits());
        assert_eq!(loaded.config_edit_revision(), 0);
        assert!(
            std::fs::read_to_string(&path)
                .expect("read")
                .contains("allow_same_account_edits")
        );
    }

    #[test]
    fn config_edit_revision_advances_locally_and_on_applied_edit() {
        let dir = tempfile::tempdir().expect("temp");
        let (mut store, path) = setting(edit_store(), dir.path());
        assert_eq!(store.advance_config_revision().expect("advance"), 1);
        assert_eq!(store.config_edit_revision(), 1);
        let secrets = MemorySecrets::new();
        let payload = upsert_expose("web", "127.0.0.1:8080", true);
        let prepared = store
            .prepare_config_edit(&path, 1, &actor(), "req-1", &payload)
            .expect("prepare");
        assert_eq!(prepared.new_revision, 2);
        let new_secret = prepared
            .new_secrets
            .iter()
            .find(|(reference, _)| reference == "expose/web")
            .map(|(_, secret)| secret.clone())
            .expect("fresh secret for add");
        assert_eq!(new_secret.len(), 32);
        assert!(new_secret.chars().all(|c| c.is_ascii_hexdigit() && !c.is_uppercase()));
        assert_eq!(prepared.new_store.expose[0].uuid, None);
        assert_eq!(prepared.new_store.config_edit_audit.len(), 1);
        assert_eq!(prepared.new_store.config_edit_audit[0].new_revision, 2);

        Store::apply_prepared_config_edit(&prepared, &path, &secrets).expect("apply");
        let saved_text = std::fs::read_to_string(&path).expect("read document");
        assert!(
            !saved_text.contains(&new_secret),
            "a generated secret never lands in the document"
        );
        assert!(secrets.read("expose/web").expect("read").as_deref() == Some(new_secret.as_str()));
        let (loaded, _) = Store::load_from(&path).expect("load");
        assert_eq!(loaded.config_edit_revision(), 2);
        assert_eq!(loaded.expose.len(), 1);
        assert_eq!(loaded.expose[0].name, "web");
        assert_eq!(loaded.config_edit_audit.len(), 1);
        assert!(
            !saved_text.contains("shared_secret") && !saved_text.contains("uuid"),
            "audit/document carry no secret or uuid here: {saved_text}"
        );
    }

    #[test]
    fn config_edit_update_preserves_secret_uuid_and_groups() {
        let dir = tempfile::tempdir().expect("temp");
        let mut store = edit_store();
        let uuid = "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70".to_owned();
        store.expose.push(ExposeService {
            name: "web".to_owned(),
            local_addr: "127.0.0.1:8080".to_owned(),
            enabled: true,
            uuid: Some(uuid.clone()),
        });
        let (store, path) = setting(store, dir.path());
        let secrets = MemorySecrets::new();
        secrets.write("expose/web", "old-secret").expect("seed secret");
        let payload = upsert_expose("web", "127.0.0.1:9090", false);
        let prepared = store
            .prepare_config_edit(&path, 0, &actor(), "req-up", &payload)
            .expect("prepare update");
        assert!(prepared.new_secrets.is_empty());
        Store::apply_prepared_config_edit(&prepared, &path, &secrets).expect("apply");
        assert_eq!(secrets.read("expose/web").expect("read").as_deref(), Some("old-secret"));
        let (loaded, _) = Store::load_from(&path).expect("load");
        assert_eq!(loaded.expose[0].local_addr, "127.0.0.1:9090");
        assert!(!loaded.expose[0].enabled);
        assert_eq!(loaded.expose[0].uuid.as_deref(), Some(uuid.as_str()));
        assert_eq!(loaded.config_edit_revision(), 1);
        let audit = format!("{:?}", loaded.config_edit_audit);
        assert!(!audit.contains("old-secret") && !audit.contains(&uuid), "{audit}");
    }

    struct FailingWriteStore {
        inner: MemorySecrets,
        fail_writes: bool,
    }

    impl SecretStore for FailingWriteStore {
        fn read(&self, reference: &str) -> Result<Option<String>, SecretError> {
            self.inner.read(reference)
        }
        fn write(&self, reference: &str, secret: &str) -> Result<(), SecretError> {
            if self.fail_writes {
                return Err(SecretError("write refused".into()));
            }
            self.inner.write(reference, secret)
        }
        fn delete(&self, reference: &str) -> Result<(), SecretError> {
            self.inner.delete(reference)
        }
    }

    impl std::fmt::Debug for FailingWriteStore {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("FailingWriteStore")
        }
    }

    #[test]
    fn config_edit_failure_on_secret_write_persists_nothing() {
        let dir = tempfile::tempdir().expect("temp");
        let (store, path) = setting(edit_store(), dir.path());
        let before = std::fs::read_to_string(&path).expect("before");
        let payload = upsert_expose("web", "127.0.0.1:8080", true);
        let prepared = store
            .prepare_config_edit(&path, 0, &actor(), "req-fail", &payload)
            .expect("prepare");
        let secrets = FailingWriteStore {
            inner: MemorySecrets::new(),
            fail_writes: true,
        };
        let error = Store::apply_prepared_config_edit(&prepared, &path, &secrets)
            .expect_err("write failure");
        assert_eq!(error.kind, ConfigEditErrorKind::PersistFailed);
        assert_eq!(std::fs::read_to_string(&path).expect("after"), before);
        assert!(secrets.inner.references().is_empty());

        // A save failure after secrets were written rolls the secrets back too.
        let mut prepared = prepared;
        prepared.new_store = store.clone();
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"not a directory").expect("blocker file");
        let failing_path = blocker.join("settings.json");
        let secrets = FailingWriteStore {
            inner: MemorySecrets::new(),
            fail_writes: false,
        };
        let error = Store::apply_prepared_config_edit(&prepared, &failing_path, &secrets)
            .expect_err("save failure");
        assert_eq!(error.kind, ConfigEditErrorKind::PersistFailed);
        assert!(
            secrets.inner.references().is_empty(),
            "fresh secrets are removed when the document save fails"
        );
    }

    #[test]
    fn config_edit_delete_removes_row_and_keychain_secret() {
        let dir = tempfile::tempdir().expect("temp");
        let mut store = edit_store();
        store.expose.push(ExposeService {
            name: "old".to_owned(),
            local_addr: "127.0.0.1:7000".to_owned(),
            enabled: true,
            uuid: None,
        });
        let (store, path) = setting(store, dir.path());
        let secrets = MemorySecrets::new();
        secrets.write("expose/old", "old-secret").expect("seed");
        let payload = serde_json::json!({
            "schemaVersion": 1,
            "ops": [{"op": "delete", "table": "expose", "name": "old"}]
        });
        let prepared = store
            .prepare_config_edit(&path, 0, &actor(), "req-del", &payload)
            .expect("prepare delete");
        assert_eq!(prepared.deleted_secrets, vec!["expose/old".to_owned()]);
        Store::apply_prepared_config_edit(&prepared, &path, &secrets).expect("apply");
        assert!(secrets.read("expose/old").expect("read").is_none());
        let (loaded, _) = Store::load_from(&path).expect("load");
        assert!(loaded.expose.is_empty());
        assert_eq!(loaded.config_edit_audit[0].deleted, 1);
        assert_eq!(loaded.config_edit_revision(), 1);
    }

    #[test]
    fn config_edit_rejects_forbidden_fields_unknown_tables_and_bad_values() {
        let dir = tempfile::tempdir().expect("temp");
        let (mut store, path) = setting(edit_store(), dir.path());
        store.expose.push(ExposeService {
            name: "existing".to_owned(),
            local_addr: "127.0.0.1:7000".to_owned(),
            enabled: true,
            uuid: None,
        });
        let forbidden = [
            serde_json::json!({"schemaVersion":1,"ops":[{"op":"upsert","table":"expose","row":{"name":"web","local_addr":"127.0.0.1:8080","enabled":true,"shared_secret":"x"}}]}),
            serde_json::json!({"schemaVersion":1,"ops":[{"op":"upsert","table":"expose","row":{"name":"web","local_addr":"127.0.0.1:8080","enabled":true,"uuid":"x"}}]}),
            serde_json::json!({"schemaVersion":1,"ops":[{"op":"upsert","table":"static","row":{"name":"web","root_dir":"/tmp","allow_directory_listing":false,"groups":[]}}]}),
            serde_json::json!({"schemaVersion":1,"ops":[{"op":"upsert","table":"consume","row":{"name":"web"}}]}),
            serde_json::json!({"schemaVersion":1,"ops":[{"op":"delete","table":"expose","name":"existing"}],"extra":true}),
            serde_json::json!({"schemaVersion":2,"ops":[{"op":"delete","table":"expose","name":"existing"}]}),
            serde_json::json!({"schemaVersion":1,"ops":[]}),
        ];
        for payload in &forbidden {
            let error = store
                .prepare_config_edit(&path, 0, &actor(), "req-bad", payload)
                .expect_err("forbidden payload");
            assert_eq!(error.kind, ConfigEditErrorKind::InvalidPayload, "{payload}");
        }
        let invalid = [
            serde_json::json!({"schemaVersion":1,"ops":[{"op":"upsert","table":"expose","row":{"name":"BadName","local_addr":"127.0.0.1:8080","enabled":true}}]}),
            serde_json::json!({"schemaVersion":1,"ops":[{"op":"upsert","table":"expose","row":{"name":"web","local_addr":"127.0.0.1:0","enabled":true}}]}),
            serde_json::json!({"schemaVersion":1,"ops":[{"op":"upsert","table":"expose","row":{"name":"web","local_addr":"not-an-addr","enabled":true}}]}),
            serde_json::json!({"schemaVersion":1,"ops":[{"op":"upsert","table":"ssh","row":{"name":"shell","local_addr":"127.0.0.1:22","enabled":true,"keepalive_secs":3601}}]}),
            serde_json::json!({"schemaVersion":1,"ops":[{"op":"upsert","table":"ssh","row":{"name":"shell","local_addr":"127.0.0.1:22","enabled":true,"user":"bad user"}}]}),
            serde_json::json!({"schemaVersion":1,"ops":[{"op":"delete","table":"expose","name":"missing"}]}),
            serde_json::json!({"schemaVersion":1,"ops":[{"op":"upsert","table":"expose","row":{"name":"existing","local_addr":"127.0.0.1:8080","enabled":true}}]}),
        ];
        for (index, payload) in invalid.iter().enumerate() {
            if index == 6 {
                // Name already exists in the same table: that is an update, not a collision.
                continue;
            }
            let error = store
                .prepare_config_edit(&path, 0, &actor(), "req-invalid", payload)
                .expect_err("invalid config");
            assert_eq!(error.kind, ConfigEditErrorKind::InvalidConfig, "{payload}");
        }
        // Cross-table collision from an upsert is invalid_config.
        let mut collision = store.clone();
        collision.ssh.push(SshServer {
            name: "taken".to_owned(),
            local_addr: "127.0.0.1:22".to_owned(),
            user: None,
            keepalive_secs: None,
            enabled: true,
        });
        let payload = upsert_expose("taken", "127.0.0.1:8080", true);
        let error = collision
            .prepare_config_edit(&path, 0, &actor(), "req-collision", &payload)
            .expect_err("cross-table collision");
        assert_eq!(error.kind, ConfigEditErrorKind::InvalidConfig);

        // Ops cap and resulting row cap are too_large.
        let ops: Vec<serde_json::Value> = (0..65)
            .map(|_| serde_json::json!({"op":"delete","table":"expose","name":"existing"}))
            .collect();
        let error = store
            .prepare_config_edit(
                &path,
                0,
                &actor(),
                "req-many",
                &serde_json::json!({"schemaVersion":1,"ops":ops}),
            )
            .expect_err("too many ops");
        assert_eq!(error.kind, ConfigEditErrorKind::TooLarge);

        let ops: Vec<serde_json::Value> = (0..65)
            .map(|index| {
                serde_json::json!({"op":"upsert","table":"expose","row":{"name":format!("n{index}"),"local_addr":"127.0.0.1:8080","enabled":true}})
            })
            .collect();
        let error = store
            .prepare_config_edit(
                &path,
                0,
                &actor(),
                "req-rows",
                &serde_json::json!({"schemaVersion":1,"ops":ops}),
            )
            .expect_err("too many rows");
        assert_eq!(error.kind, ConfigEditErrorKind::TooLarge);

        // Switch off and stale revision are rejected before payload application.
        let mut off = store.clone();
        off.set_allow_same_account_edits(false);
        assert_eq!(
            off.prepare_config_edit(&path, 0, &actor(), "r", &upsert_expose("new", "127.0.0.1:8080", true))
                .expect_err("disabled")
                .kind,
            ConfigEditErrorKind::Disabled
        );
        let error = store
            .prepare_config_edit(&path, 9, &actor(), "r", &upsert_expose("new", "127.0.0.1:8080", true))
            .expect_err("stale");
        assert_eq!(error.kind, ConfigEditErrorKind::StaleRevision);
        assert_eq!(error.current_revision, Some(0));
    }

    #[test]
    fn config_edit_static_root_must_exist_and_not_overlap_config_dirs() {
        let dir = tempfile::tempdir().expect("temp");
        let config_dir = dir.path().join("config");
        let root_dir = dir.path().join("files");
        std::fs::create_dir_all(&config_dir).expect("config dir");
        std::fs::create_dir_all(&root_dir).expect("root dir");
        let path = config_dir.join("settings.json");
        let store = edit_store();
        let payload_for = |root: &str| {
            serde_json::json!({
                "schemaVersion": 1,
                "ops": [{
                    "op": "upsert",
                    "table": "static",
                    "row": {
                        "name": "files",
                        "root_dir": root,
                        "allow_directory_listing": false
                    }
                }]
            })
        };
        let root_string = root_dir.to_string_lossy().to_string();
        let prepared = store
            .prepare_config_edit(&path, 0, &actor(), "req-static", &payload_for(&root_string))
            .expect("valid static root");
        assert_eq!(prepared.new_store.statics.len(), 1);
        assert!(prepared.new_store.config_edit_audit[0]
            .tables
            .contains(&"static".to_owned()));

        for bad in [
            dir.path().to_string_lossy().to_string(),
            config_dir.to_string_lossy().to_string(),
            config_dir.join("inside").to_string_lossy().to_string(),
            "/definitely/not/a/directory/here".to_owned(),
            "relative/path".to_owned(),
            format!("{}\0", root_string),
        ] {
            let error = store
                .prepare_config_edit(&path, 0, &actor(), "req-bad-root", &payload_for(&bad))
                .expect_err("bad static root");
            assert_eq!(error.kind, ConfigEditErrorKind::InvalidConfig, "{bad}");
            assert!(
                !error.message.contains(&root_string),
                "error must not echo directory paths: {}",
                error.message
            );
        }
    }

    #[test]
    fn config_edit_audit_ring_is_bounded_and_scrubbed() {
        let dir = tempfile::tempdir().expect("temp");
        let mut store = edit_store();
        store.config_edit_audit = (0..CONFIG_EDIT_AUDIT_CAP)
            .map(|index| ConfigEditAuditEntry {
                at_ms: index as i64,
                actor_node_id: actor(),
                request_id: format!("old-{index}"),
                added: 0,
                updated: 0,
                deleted: 0,
                tables: vec!["expose".to_owned()],
                new_revision: index as u64,
            })
            .collect();
        let (store, path) = setting(store, dir.path());
        let secrets = MemorySecrets::new();
        let prepared = store
            .prepare_config_edit(
                &path,
                0,
                &actor(),
                "req-new",
                &upsert_expose("web", "127.0.0.1:8080", true),
            )
            .expect("prepare");
        let new_secret = prepared.new_secrets[0].1.clone();
        assert_eq!(prepared.new_store.config_edit_audit.len(), CONFIG_EDIT_AUDIT_CAP);
        assert_eq!(prepared.new_store.config_edit_audit[0].at_ms, 1);
        let last = prepared
            .new_store
            .config_edit_audit
            .last()
            .expect("newest audit");
        assert_eq!(last.request_id, "req-new");
        assert_eq!(last.added, 1);
        assert_eq!(last.tables, vec!["expose".to_owned()]);
        assert_eq!(last.new_revision, 1);
        Store::apply_prepared_config_edit(&prepared, &path, &secrets).expect("apply");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(!text.contains(&new_secret), "audit/doc leaked secret");
        let audit_json = serde_json::to_string(&prepared.new_store.config_edit_audit).expect("json");
        assert!(!audit_json.contains(&new_secret));
        assert!(!audit_json.contains("shared_secret"));
        assert!(!audit_json.contains("3f2a1c9e"));
    }

    #[test]
    fn store_io_commit_rechecks_revision_and_rolls_back() {
        let dir = tempfile::tempdir().expect("temp");
        std::fs::create_dir_all(dir.path()).expect("dir");
        let path = dir.path().join("settings.json");
        let secrets = Arc::new(MemorySecrets::new());
        let mut store = edit_store();
        store.expose.push(ExposeService {
            name: "web".to_owned(),
            local_addr: "127.0.0.1:8080".to_owned(),
            enabled: true,
            uuid: None,
        });
        let mut io = StoreIo::new(path.clone(), secrets.clone());
        io.save(&store);
        wait_store_events(&mut io, |event| matches!(event, StoreEvent::Saved));
        let payload = upsert_expose("web", "127.0.0.1:9090", true);
        io.prepare_config_edit(7, &store, 0, &actor(), "req-stale", payload);
        wait_store_events(&mut io, |event| matches!(event, StoreEvent::ConfigEditPrepared { .. }));

        // A local edit advances the live store revision before commit.
        store.advance_config_revision().expect("local bump");
        io.save(&store);
        wait_store_events(&mut io, |event| matches!(event, StoreEvent::Saved));
        io.commit_config_edit(7);
        let events = wait_store_events(&mut io, |event| {
            matches!(event, StoreEvent::ConfigEditCommitted { .. })
        });
        let error = events
            .into_iter()
            .find_map(|event| match event {
                StoreEvent::ConfigEditCommitted { result: Err(error), .. } => Some(error),
                _ => None,
            })
            .expect("stale commit error");
        assert_eq!(error.kind, ConfigEditErrorKind::StaleRevision);
        assert_eq!(error.current_revision, Some(1));
        let (loaded, _) = Store::load_from(&path).expect("load");
        assert_eq!(loaded.expose[0].local_addr, "127.0.0.1:8080");
        assert_eq!(loaded.config_edit_revision(), 1);

        // A fresh prepare with the current revision commits, then rolls back cleanly.
        let payload = upsert_expose("web", "127.0.0.1:9090", true);
        io.prepare_config_edit(8, &store, 1, &actor(), "req-ok", payload);
        wait_store_events(&mut io, |event| {
            matches!(event, StoreEvent::ConfigEditPrepared { token: 8, result: Ok(_) })
        });
        io.commit_config_edit(8);
        wait_store_events(&mut io, |event| {
            matches!(event, StoreEvent::ConfigEditCommitted { token: 8, result: Ok(_) })
        });
        let (loaded, _) = Store::load_from(&path).expect("load");
        assert_eq!(loaded.expose[0].local_addr, "127.0.0.1:9090");
        assert_eq!(loaded.config_edit_revision(), 2);
        io.rollback_config_edit(8);
        wait_store_events(&mut io, |event| {
            matches!(event, StoreEvent::ConfigEditRolledBack { token: 8, result: Ok(()) })
        });
        let (loaded, _) = Store::load_from(&path).expect("load after rollback");
        assert_eq!(loaded.expose[0].local_addr, "127.0.0.1:8080");
        assert_eq!(loaded.config_edit_revision(), 1);
    }

    fn wait_store_events(
        io: &mut StoreIo,
        mut done: impl FnMut(&StoreEvent) -> bool,
    ) -> Vec<StoreEvent> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut seen = Vec::new();
        loop {
            for event in io.poll() {
                if done(&event) {
                    seen.push(event);
                    return seen;
                }
                seen.push(event);
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for store event: {seen:?}"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
}
