//! The app's single state: one struct, one `view(state, cx)`, no per-widget state anywhere else
//! (Rune's rule — a component that keeps state holds it here, and handlers get `&mut State`).
//!
//! What lives where:
//!
//! * [`State::tab`] — which shell tab is showing. **Never** gated on sign-in; that is a product
//!   rule, not a convenience (see `docs/parity-checklist.md`, "Shell").
//! * [`State::sidebar`] — the leading pane's own state (`PaneState` owns width, collapse and the
//!   drag maths; the view hands it to `SplitView` by `&mut`).
//! * [`State::engine`] — the typed engine handle. M0: a stub that always reports "stopped", so the
//!   identity card honestly says "not connected yet". M1 makes its events real; the view does not
//!   change.
//! * [`State::net`] — the meshly-web client. M0: constructed, never called.
//! * [`State::store`] — the persisted document (theme, locale, worker URL, and later the service
//!   tables). The UI reads the theme and locale from here so there is exactly one source of truth.
//!
//! Threading: everything in here is touched on the UI thread only. `Engine` will hold a `Send`
//! handle whose worker thread lives in `rune::task::serve`; the values it hands back arrive through
//! `poll`, on this thread, between frames.

use rune::ColorScheme;
use rune_kit::shell::PaneState;

use meshly_engine::Engine;
use meshly_net::{Client, Endpoint};
use meshly_store::{Store, Theme};

use crate::i18n;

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
}

impl State {
    /// The starting state: persisted preferences, this machine's language, nothing connected.
    ///
    /// Runs before the first frame (`AppSpec::init`), so blocking here is fine — it is a small
    /// JSON read and the i18n catalog is already in the binary.
    pub fn new() -> State {
        let store = Store::load();
        let locale = i18n::initial_locale(store.locale.as_deref());
        i18n::set_locale(locale);
        i18n::install_labels();
        State {
            tab: Tab::Overview,
            locale,
            // Wide enough for "Preferences" plus its icon, and never narrower than the word.
            sidebar: PaneState::new(232.0).range(196.0, 360.0),
            engine: Engine::new(),
            net: Client::new(Endpoint::default()),
            store,
        }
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
        self.store.save();
    }

    /// Picks a language from the Preferences control. Returns whether anything changed, so the
    /// caller can tell Rune about it in the same turn.
    pub fn set_locale(&mut self, index: usize) -> bool {
        if !i18n::set_locale(index) {
            return false;
        }
        self.locale = index;
        self.store.locale = Some(i18n::I18N.info().id().to_owned());
        self.store.save();
        true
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

// --- Scenes -----------------------------------------------------------------------------------
//
// One per tab (the M0 acceptance criterion: `--snap` can reach every screen), plus the
// appearance and language states a reviewer needs to see. Named fns rather than closures so a
// scene's body can be edited without touching the table.

fn overview(s: &mut State) {
    s.tab = Tab::Overview;
}

fn services(s: &mut State) {
    s.tab = Tab::Services;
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
                    let mut state = State::default();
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
        let mut state = State::default();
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
        let mut state = State::default();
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
        let state = State::default();
        assert_eq!(state.tab, Tab::Overview);
        assert!(state.engine.node_id().is_none());
        assert!(!state.net.session().signed_in());
    }
}
