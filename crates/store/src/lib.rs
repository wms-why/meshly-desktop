//! Local persistence for the desktop app: one JSON document in the app's config directory,
//! plus the system keychain for secrets.
//!
//! **M0 is a contract only.** This crate has no dependencies and writes no file yet: it names the
//! keys the Tauri client already used (so M2/M4/M5 migrate a user's existing settings without a
//! schema break) and documents where reads and writes will happen.
//!
//! # The document (M2+)
//!
//! `<config_dir>/meshly-desktop/settings.json`, one object, keys exactly as below. Everything is
//! loaded once in `AppSpec::setup` (off the frame thread is fine; the file is small) and written
//! when the UI changes a value — never on every frame, never on quit only.
//!
//! | key | holds |
//! |---|---|
//! | [`keys::ENABLED_SERVICES`] | which consumer rows are on, keyed by `(id, service)` |
//! | [`keys::DIRECT_CONNECTIONS`] | direct-connect rows: NodeID, service, kind, user, local bind |
//! | [`keys::SSH_SERVERS`] | SSH publish rows: address, user, keepalive |
//! | [`keys::STATIC_FOLDERS`] | static-folder publish rows: path, list-directory flag |
//! | [`keys::LOCALE`] | `en` / `zh`, or absent to follow the OS |
//! | [`keys::THEME`] | `light` / `dark` / `system` |
//!
//! Extra keys this client adds (`worker-url`) are additive; the Tauri client's file is never
//! rewritten in place, so a user can keep both installed while the Rune client is validated.
//!
//! # Secrets are **not** in the document
//!
//! A service's `shared_secret` goes to the system keychain through `rune::credentials` (macOS
//! Keychain, Windows Credential Manager, libsecret on Linux), under the service name
//! `meshly-desktop` and the account `<id>/<service>`. That replaces the Tauri client's plaintext
//! `shared_secret` field: if a secret is found in the JSON, it is migrated into the keychain and
//! removed on the next write.
//!
//! # Threading
//!
//! Reads and writes happen on the UI thread (a small file) or, for the keychain, inside
//! `rune::task::spawn` because the platform APIs can block on a user prompt. The keychain is never
//! queried per frame.

#![forbid(unsafe_code)]

/// The document's keys, spelled as the Tauri client spelled them.
pub mod keys {
    pub const ENABLED_SERVICES: &str = "enabled-services";
    pub const DIRECT_CONNECTIONS: &str = "direct-connections";
    pub const SSH_SERVERS: &str = "ssh-servers";
    pub const STATIC_FOLDERS: &str = "static-folders";
    pub const LOCALE: &str = "locale";
    pub const THEME: &str = "theme";
    /// Added by this client: a runtime-overridable meshly-web origin.
    pub const WORKER_URL: &str = "worker-url";
}

/// Every key this client knows, for the migration test and for a future "reset" action.
pub const ALL_KEYS: &[&str] = &[
    keys::ENABLED_SERVICES,
    keys::DIRECT_CONNECTIONS,
    keys::SSH_SERVERS,
    keys::STATIC_FOLDERS,
    keys::LOCALE,
    keys::THEME,
    keys::WORKER_URL,
];

/// The keychain service name secrets are filed under.
pub const KEYCHAIN_SERVICE: &str = "meshly-desktop";

/// The keychain account for one service's `shared_secret`.
pub fn secret_account(id: &str, service: &str) -> String {
    format!("{id}/{service}")
}

/// Where the document lives, relative to the platform config directory
/// (`~/Library/Application Support` on macOS, `%APPDATA%` on Windows, `$XDG_CONFIG_HOME` on
/// Linux).
pub const PATH: &str = "meshly-desktop/settings.json";

/// How the theme preference is stored: the three states app.css shows, not a boolean.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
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

/// An in-memory view of the document.
///
/// M0 keeps it in memory only: `load` returns the defaults and `save` is a no-op, which is enough
/// for the shell to show the right theme and locale without pretending to persist.
///
/// TODO(store): `serde_json` (de)serialisation, atomic write via a temp file + rename, a
/// `rune::task::spawn` keychain migration, and an `.ok()` path so a corrupt file is renamed to
/// `settings.json.corrupt` rather than aborting startup.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Store {
    pub theme: Theme,
    /// i18n locale id (`en`, `zh`); `None` follows the OS on first launch.
    pub locale: Option<String>,
    pub worker_url: Option<String>,
}

impl Store {
    /// Reads the document. M0: defaults.
    pub fn load() -> Store {
        Store::default()
    }

    /// Writes the document. M0: nothing.
    pub fn save(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_match_the_tauri_client_schema() {
        assert!(ALL_KEYS.contains(&"enabled-services"));
        assert!(ALL_KEYS.contains(&"direct-connections"));
        assert!(ALL_KEYS.contains(&"ssh-servers"));
        assert!(ALL_KEYS.contains(&"static-folders"));
        assert!(ALL_KEYS.contains(&"locale"));
        assert!(ALL_KEYS.contains(&"theme"));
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
        assert_ne!(secret_account("dev-1", "web"), secret_account("dev-1", "ssh"));
    }
}
