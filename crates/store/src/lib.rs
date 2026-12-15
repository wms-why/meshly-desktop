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

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};

use serde::{Deserialize, Serialize};

use rune::Waker;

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
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacySecret {
    pub reference: String,
    pub secret: String,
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
    pub fn config_dir() -> Option<PathBuf> {
        if cfg!(target_os = "macos") {
            let home = std::env::var_os("HOME")?;
            Some(PathBuf::from(home).join("Library/Application Support"))
        } else if cfg!(target_os = "windows") {
            Some(PathBuf::from(std::env::var_os("APPDATA")?))
        } else {
            let base = std::env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config"))
                })?;
            Some(base)
        }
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

    /// Reads `path`. A missing file is an empty document; a corrupt one is renamed to
    /// `settings.json.corrupt` so the next write starts clean instead of failing forever.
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
                let corrupt = path.with_extension("json.corrupt");
                let _ = std::fs::rename(path, &corrupt);
                return Err(StoreError(format!(
                    "{} is not valid JSON ({error}); moved to {}",
                    path.display(),
                    corrupt.display()
                )));
            }
        };
        // Whether the document already speaks the unified model decides whether the two
        // pre-`connection` keys are still authoritative. Checked on the raw value: a `Store`
        // parsed from a fresh default has an empty `connection` too, and migrating it then would
        // be a no-op that hides the difference.
        let has_connection = raw.get(keys::CONNECTION).is_some();
        let legacy = legacy_secrets(&raw);
        let mut store: Store = serde_json::from_value(raw)
            .map_err(|error| StoreError(format!("{}: {error}", path.display())))?;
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

    /// Writes `path` atomically (temp file + rename), creating the directory. Blocking.
    pub fn save_to(&self, path: &Path) -> Result<(), StoreError> {
        let text = serde_json::to_string_pretty(self)
            .map_err(|error| StoreError(format!("serialise settings: {error}")))?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| StoreError(format!("create {}: {error}", parent.display())))?;
        }
        let temp = path.with_extension("json.tmp");
        std::fs::write(&temp, text.as_bytes())
            .map_err(|error| StoreError(format!("write {}: {error}", temp.display())))?;
        std::fs::rename(&temp, path)
            .map_err(|error| StoreError(format!("rename {}: {error}", path.display())))?;
        Ok(())
    }

    /// The default document for a path that does not exist yet (a test seam's shorthand).
    pub fn is_default(&self) -> bool {
        *self == Store::default()
    }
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
        self.credentials
            .delete(&keychain_service(reference))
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
    ReadSecrets(Vec<String>),
    WriteSecret { reference: String, secret: String },
    DeleteSecret(String),
}

/// What the worker thread answers with.
///
/// `Debug` is manual because [`StoreEvent::Secret`] carries a keychain value: a log line or a panic
/// message must not be the one place a `shared_secret` is printed.
#[derive(Clone, PartialEq, Eq)]
pub enum StoreEvent {
    /// The document reached the disk.
    Saved,
    /// One secret's current value (`None` when the keychain has none).
    Secret {
        reference: String,
        secret: Option<String>,
    },
    /// Every secret one [`StoreIo::read_secrets`] asked for has been answered.
    ///
    /// A batch, not a count: it is the app's signal that the keychain has handed over everything a
    /// launch needs (the service secrets, the group credentials, the entitlement token, the session
    /// cookie), so an auto-start cannot race the reads it depends on.
    SecretsReady,
    /// A file or keychain call failed; the message is the platform's own.
    Failed(String),
}

impl fmt::Debug for StoreEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreEvent::Saved => f.write_str("Saved"),
            // The reference is a key, not a credential; the value never prints.
            StoreEvent::Secret { reference, secret } => f
                .debug_struct("Secret")
                .field("reference", reference)
                .field("secret", &secret.as_ref().map(|_| "\u{2026}"))
                .finish(),
            StoreEvent::SecretsReady => f.write_str("SecretsReady"),
            StoreEvent::Failed(message) => f.debug_tuple("Failed").field(message).finish(),
        }
    }
}

/// The handle the app holds: jobs go out on a channel, events come back through the waker.
///
/// Constructing one starts no thread and reads no file; `attach` hands it the waker, and the
/// first job starts the serve thread.
pub struct StoreIo {
    path: PathBuf,
    secrets: Arc<dyn SecretStore>,
    link: Option<Link>,
}

struct Link {
    jobs: mpsc::Sender<Job>,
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
            link: None,
        }
    }

    /// The document's path, for a test's assertions.
    pub fn path(&self) -> &Path {
        &self.path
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
        self.send(Job::ReadSecrets(references));
    }

    /// Files one secret in the keychain.
    pub fn write_secret(&mut self, reference: &str, secret: &str) {
        self.send(Job::WriteSecret {
            reference: reference.to_owned(),
            secret: secret.to_owned(),
        });
    }

    /// Removes one secret from the keychain.
    pub fn delete_secret(&mut self, reference: &str) {
        self.send(Job::DeleteSecret(reference.to_owned()));
    }

    /// Takes every event the worker produced since the last call.
    pub fn poll(&mut self) -> Vec<StoreEvent> {
        match self.link.as_ref() {
            Some(link) => link
                .inbox
                .lock()
                .map(|mut queued| std::mem::take(&mut *queued))
                .unwrap_or_default(),
            None => Vec::new(),
        }
    }

    fn send(&mut self, job: Job) {
        self.ensure_link();
        if let Some(link) = self.link.as_ref() {
            let _ = link.jobs.send(job);
        }
    }

    fn ensure_link(&mut self) {
        if self.link.is_some() {
            return;
        }
        let (jobs, jobs_rx) = mpsc::channel();
        let inbox = Arc::new(Mutex::new(Vec::new()));
        let waker = Arc::new(Mutex::new(None));
        let mut worker = Worker {
            path: self.path.clone(),
            secrets: Arc::clone(&self.secrets),
            inbox: Arc::clone(&inbox),
            waker: Arc::clone(&waker),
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

struct Worker {
    path: PathBuf,
    secrets: Arc<dyn SecretStore>,
    inbox: Arc<Mutex<Vec<StoreEvent>>>,
    waker: Arc<Mutex<Option<Waker>>>,
}

impl Worker {
    fn handle(&mut self, job: Job) {
        match job {
            Job::Save(store) => {
                let started = std::time::Instant::now();
                let outcome = store.save_to(&self.path);
                meshly_telemetry::record_timing(
                    meshly_telemetry::kinds::Timing::StoreSave,
                    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    outcome.is_ok(),
                    None,
                );
                match outcome {
                    Ok(()) => self.emit(StoreEvent::Saved),
                    Err(error) => {
                        tracing::error!("failed to save settings: {error}");
                        self.emit(StoreEvent::Failed(error.to_string()));
                    }
                }
            }
            Job::ReadSecrets(references) => {
                for reference in references {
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
                    self.emit(StoreEvent::Secret { reference, secret });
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
        }
    }

    fn emit(&self, event: StoreEvent) {
        if let Ok(mut queued) = self.inbox.lock() {
            queued.push(event);
        }
        let wake = self.waker.lock().ok().and_then(|slot| slot.clone());
        if let Some(wake) = wake {
            wake();
        }
    }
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

/// Whether `raw` is a NodeID this client accepts: 64 lowercase hex characters (what
/// `meshly-core-client id` prints) or the unpadded base32 form of the same key.
pub fn is_valid_node_id(raw: &str) -> bool {
    let hex = raw.len() == 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
    let base32 = raw.len() == 52
        && raw
            .bytes()
            .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'2'..=b'7'));
    hex || base32
}

/// Match `meshly-core`'s group-name rule: 1..=64 UTF-8 bytes, no control characters.
pub fn is_valid_group_name(raw: &str) -> bool {
    !raw.trim().is_empty() && raw.len() <= 64 && !raw.chars().any(char::is_control)
}

/// Whether `raw` is a service name the engine accepts (`[a-z0-9-]{1,32}`, no leading, trailing or
/// double dash).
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
    !(raw.starts_with('-') || raw.ends_with('-') || raw.contains("--"))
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
                },
                StoreEvent::Secret {
                    reference: "session/meshly-link".to_owned(),
                    secret: None,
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
    fn node_ids_and_service_names_are_validated() {
        assert!(is_valid_node_id(&"a".repeat(64)));
        assert!(
            is_valid_node_id(&"a".repeat(52)),
            "unpadded RFC 4648 base32, lower case"
        );
        assert!(
            is_valid_node_id(&"A".repeat(52)),
            "unpadded RFC 4648 base32, upper case"
        );
        assert!(
            !is_valid_node_id(&"a".repeat(56)),
            "legacy z-base32 is rejected"
        );
        assert!(!is_valid_node_id(&"A".repeat(64)), "hex is lower case");
        assert!(!is_valid_node_id("short"));
        assert!(is_valid_service_name("web-1"));
        assert!(!is_valid_service_name("Web"));
        assert!(!is_valid_service_name("-web"));
        assert!(!is_valid_service_name("web--1"));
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
}
