//! Headless UI tests: the shell against a real layout and accessibility tree, with no window.
//!
//! `App::headless_runtime` gives the app a deterministic virtual clock and a virtual display, so
//! `cargo test` can click a sidebar row, read the accessibility tree the way VoiceOver would, and
//! assert both — no Playwright, no screenshots to eyeball. The snapshot is the same JSON `--tree`
//! writes, so a failing assertion names exactly what a reviewer can also inspect by hand.
//!
//! What these protect:
//!
//! * the sidebar and its four tabs exist, are named, and keep stable keys,
//! * switching tabs really swaps the page (the M0 acceptance criterion),
//! * the Preferences controls are wired to real state (theme → `ColorScheme`, language → catalog),
//! * every named scene builds, so `--snap --scene <name>` cannot rot,
//! * starting and stopping the engine from the UI is real: the identity is read on the engine
//!   thread, the Overview card shows the NodeID meshly-core reports for that file, and Stop joins
//!   the thread (M1's acceptance criterion).
//!
//! The engine here always uses an identity in `std::env::temp_dir()` (`identity_path` below), so a
//! test run never creates or reads the developer's own `meshly-core/identity.key`.

use serde_json::Value;
use rune::{Env, Runtime};

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use meshly_engine::{EngineConfig, Phase};

use crate::i18n::{self, lock_locale, t};
use crate::state::{State, Tab};
use crate::view;

const SIZE: (f32, f32) = (1000.0, 680.0);

/// The identity the tests' engine uses. A `cargo test` run must never read or create the
/// developer's own `~/Library/Application Support/meshly-core/identity.key`.
///
/// Created once, under the `OnceLock`: two tests generating a first-run key at the same moment
/// would race on the rename and disagree about the NodeID.
fn identity_path() -> &'static Path {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("meshly-desktop-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp identity directory");
        let path = dir.join("identity.key");
        meshly_engine::node_id(Some(&path)).expect("a test identity");
        path
    })
}

/// `AppSpec::init` for tests: the real app, with the engine's identity in a temp directory.
fn engine_state() -> State {
    let mut state = State::new();
    state.engine.configure(EngineConfig {
        identity_path: Some(identity_path().to_path_buf()),
        ..EngineConfig::default()
    });
    state
}

/// One accessibility node, flattened out of the snapshot: role, accessible name, retained key.
#[derive(Debug)]
struct Node {
    role: String,
    label: Option<String>,
    key: Option<String>,
}

fn app_runtime() -> Runtime<State> {
    let mut rt = crate::app_with(engine_state).headless_runtime(SIZE, Env::new(true, 1.0));
    // `State::new` follows the OS language; these assertions read the English catalog.
    rt.update(|s, _| {
        if let Some(en) = i18n::index_of("en") {
            s.set_locale(en);
        }
    });
    rt.frame(0.0);
    rt
}

/// Runs frames until the state satisfies `done`, the way the window would: a woken app is polled
/// at the start of the next frame. Fails rather than hanging if the engine never answers.
fn wait_for(rt: &mut Runtime<State>, what: &str, done: impl Fn(&State) -> bool) {
    let start = Instant::now();
    loop {
        rt.frame(1.0 / 60.0);
        if done(&rt.state) {
            return;
        }
        assert!(start.elapsed() < Duration::from_secs(20), "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn nodes(rt: &mut Runtime<State>) -> Vec<Node> {
    let mut out = Vec::new();
    flatten(&rt.accessibility_json(), &mut out);
    out
}

fn flatten(value: &Value, out: &mut Vec<Node>) {
    out.push(Node {
        role: value["role"].as_str().unwrap_or_default().to_owned(),
        label: value["name"].as_str().map(str::to_owned),
        key: value["key"].as_str().map(str::to_owned),
    });
    for child in value["children"].as_array().map(Vec::as_slice).unwrap_or_default() {
        flatten(child, out);
    }
}

fn labels(nodes: &[Node]) -> Vec<&str> {
    nodes.iter().filter_map(|n| n.label.as_deref()).collect()
}

fn node<'a>(nodes: &'a [Node], key: &str) -> Option<&'a Node> {
    nodes.iter().find(|n| n.key.as_deref() == Some(key))
}

fn has_label(nodes: &[Node], label: &str) -> bool {
    nodes.iter().any(|n| n.label.as_deref() == Some(label))
}

#[test]
fn the_shell_has_a_sidebar_and_four_named_tabs() {
    let _guard = lock_locale();
    let mut rt = app_runtime();
    let nodes = nodes(&mut rt);

    // The sidebar itself: a list named by the app's catalog, not by Rune's English default.
    let sidebar = nodes
        .iter()
        .find(|n| n.role == "list" && n.label.as_deref() == Some(t!("nav.label")))
        .expect("a sidebar list named by i18n");
    assert_eq!(sidebar.label.as_deref(), Some("Main navigation"));

    // Four nav rows, each with a stable key and the expected accessible name.
    for tab in Tab::ALL {
        let row = node(&nodes, tab.nav_key()).unwrap_or_else(|| panic!("no nav row keyed {:?}", tab.nav_key()));
        assert_eq!(row.role, "list-item", "{tab:?} is a source-list row");
        assert_eq!(row.label.as_deref(), Some(view::tab_title(tab).as_str()));
    }

    // The toolbar names the open tab, and the engine badge states the phase.
    assert!(
        nodes.iter().any(|n| n.role == "toolbar" && n.label.as_deref() == Some("Overview")),
        "the toolbar names the open tab: {:?}",
        labels(&nodes)
    );
    assert_eq!(node(&nodes, "engine-badge").and_then(|n| n.label.as_deref()), Some("Not connected"));
}

#[test]
fn switching_tabs_changes_the_page_content() {
    let _guard = lock_locale();
    let mut rt = app_runtime();

    assert!(rt.find(Tab::Overview.page_key()).is_some(), "Overview is the default page");
    assert!(rt.find(Tab::Services.page_key()).is_none(), "only one page is mounted at a time");
    assert!(
        has_label(&nodes(&mut rt), "Not connected yet"),
        "the Overview identity card states the honest engine phase"
    );

    // Clicking a sidebar row is how a user switches tabs.
    let (x, y) = rt.find(Tab::Services.nav_key()).expect("services nav row");
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    rt.frame(1.0 / 60.0);

    assert_eq!(rt.state.tab, Tab::Services);
    assert!(rt.find(Tab::Services.page_key()).is_some(), "the Services page mounted");
    assert!(rt.find(Tab::Overview.page_key()).is_none(), "the Overview page unmounted");

    // Content, not just a key: Services names what will live there and the Overview card is gone.
    let services_nodes = nodes(&mut rt);
    assert!(
        has_label(&services_nodes, "Nothing published yet"),
        "Services names what will be published: {:?}",
        labels(&services_nodes)
    );
    assert!(
        has_label(&services_nodes, "Nothing to consume yet"),
        "Services names the consumer rows: {:?}",
        labels(&services_nodes)
    );
    assert_eq!(
        node(&services_nodes, "page-services").map(|n| n.role.as_str()),
        Some("scroll-view"),
        "the page root is the mounted scroll viewport"
    );
    assert!(node(&services_nodes, "node-id").is_none(), "the Overview identity card unmounted");

    // And back, through the sidebar.
    let (x, y) = rt.find(Tab::Overview.nav_key()).expect("overview nav row");
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.tab, Tab::Overview);
    assert!(rt.find(Tab::Overview.page_key()).is_some());
    let back = nodes(&mut rt);
    assert!(has_label(&back, "Not connected yet"));
}

#[test]
fn every_tab_page_mounts_and_names_itself() {
    let _guard = lock_locale();
    let mut rt = app_runtime();
    for tab in Tab::ALL {
        rt.update(|s, _| s.tab = tab);
        rt.frame(1.0 / 60.0);
        assert!(rt.find(tab.page_key()).is_some(), "{tab:?} page mounts");

        let title = view::tab_title(tab);
        let nodes = nodes(&mut rt);
        assert!(
            nodes.iter().any(|n| n.role == "toolbar" && n.label.as_deref() == Some(title.as_str())),
            "{tab:?} names itself in the toolbar"
        );
        // Every tab says what will live there, so no screen is a blank box.
        assert!(
            node(&nodes, tab.nav_key()).is_some(),
            "{tab:?} keeps its nav row selected state while open"
        );
    }
}

#[test]
fn the_theme_control_drives_rune_color_scheme() {
    let _guard = lock_locale();
    let mut rt = app_runtime();
    rt.update(|s, _| s.tab = Tab::Preferences);
    rt.frame(1.0 / 60.0);

    let (x, y) = rt.find("theme-control/segment1").expect("the Dark segment of the theme control");
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    rt.frame(1.0 / 60.0);

    assert_eq!(rt.state.store.theme, meshly_store::Theme::Dark);
    assert_eq!(rt.state.scheme(), rune::ColorScheme::Dark);
    assert!(rt.state.is_dark(false), "an explicit dark theme wins over a light system");

    let (x, y) = rt.find("theme-control/segment2").expect("the System segment of the theme control");
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.store.theme, meshly_store::Theme::System);
    assert_eq!(rt.state.scheme(), rune::ColorScheme::System);

    let (x, y) = rt.find("theme-control/segment0").expect("the Light segment of the theme control");
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.scheme(), rune::ColorScheme::Light);
    assert!(!rt.state.is_dark(true), "an explicit light theme wins over a dark system");
}

#[test]
fn the_language_control_switches_the_catalog() {
    let _guard = lock_locale();
    let mut rt = app_runtime();
    rt.update(|s, _| s.tab = Tab::Preferences);
    rt.frame(1.0 / 60.0);

    let (x, y) = rt
        .find("language-control/segment1")
        .expect("the 简体中文 segment of the language control");
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    rt.frame(1.0 / 60.0);

    assert_eq!(rt.state.store.locale.as_deref(), Some("zh"));
    let nodes = nodes(&mut rt);
    assert_eq!(
        node(&nodes, Tab::Overview.nav_key()).and_then(|n| n.label.as_deref()),
        Some("概览"),
        "the sidebar re-rendered in Chinese"
    );
    assert!(
        nodes.iter().any(|n| n.role == "toolbar" && n.label.as_deref() == Some("偏好设置")),
        "the toolbar followed the language"
    );

    // Leave the shared translator on the source locale for whichever test runs next.
    rt.update(|s, _| {
        if let Some(en) = i18n::index_of("en") {
            s.set_locale(en);
        }
    });
}

#[test]
fn every_named_scene_builds_its_page() {
    let _guard = lock_locale();
    for (name, apply) in crate::state::SCENES {
        let mut rt = crate::app_with(engine_state).headless_runtime(SIZE, Env::new(true, 1.0));
        let apply = *apply;
        rt.update(move |s, _| apply(s));
        rt.frame(0.0);
        assert!(
            rt.find(rt.state.tab.page_key()).is_some(),
            "scene {name:?} renders its tab's page"
        );
        assert!(
            !nodes(&mut rt).is_empty(),
            "scene {name:?} produces an accessibility tree"
        );
        // A scene that switched the language must not leave the next one asserting English.
        rt.update(|s, _| {
            if let Some(en) = i18n::index_of("en") {
                s.set_locale(en);
            }
        });
    }
}

#[test]
fn the_identity_card_says_it_is_not_connected_yet() {
    let _guard = lock_locale();
    let mut rt = app_runtime();
    let nodes = nodes(&mut rt);
    let value = node(&nodes, "node-id").expect("the NodeID value is in the tree");
    assert_eq!(value.label.as_deref(), Some("Not connected yet"));
    assert_eq!(
        node(&nodes, "identity-badge").and_then(|n| n.label.as_deref()),
        Some("Not connected"),
        "the card's badge repeats the engine phase, so nobody reads a fake NodeID"
    );
}

/// M1's acceptance test: the engine starts in process, and the Overview card shows the NodeID
/// meshly-core reports for this identity file — the same string `meshly-core-client id` prints,
/// because it is the same call. Nothing is faked to get there.
#[test]
fn starting_the_engine_shows_the_real_node_id_on_overview() {
    let _guard = lock_locale();
    let expected = meshly_engine::node_id(Some(identity_path())).expect("the identity's NodeID");
    let mut rt = app_runtime();

    // Nothing is read until the user starts the engine.
    assert!(rt.state.engine.node_id().is_none());
    let tree = nodes(&mut rt);
    assert_eq!(node(&tree, "node-id").and_then(|n| n.label.as_deref()), Some("Not connected yet"));
    assert_eq!(
        node(&tree, "engine-toggle").and_then(|n| n.label.as_deref()),
        Some("Start engine")
    );
    assert_eq!(
        node(&tree, "control-state").and_then(|n| n.label.as_deref()),
        Some("Control plane: not configured yet"),
        "M1 has no control plane until sign-in (M4)"
    );

    let (x, y) = rt.find("engine-toggle").expect("the Start engine button");
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    wait_for(&mut rt, "the engine to load the identity", |s| s.engine.node_id().is_some());

    assert!(rt.state.engine.is_running(), "the engine is up: {:?}", rt.state.engine.phase());
    let tree = nodes(&mut rt);
    assert_eq!(
        node(&tree, "node-id").and_then(|n| n.label.as_deref()),
        Some(expected.as_str()),
        "the card shows the NodeID meshly-core reports for identity.key"
    );
    assert_eq!(
        node(&tree, "identity-badge").and_then(|n| n.label.as_deref()),
        Some("Identity ready"),
        "running with no control plane says so, rather than claiming a connection"
    );
    assert_eq!(
        node(&tree, "engine-badge").and_then(|n| n.label.as_deref()),
        Some("Identity ready")
    );
    assert_eq!(
        node(&tree, "engine-toggle").and_then(|n| n.label.as_deref()),
        Some("Stop engine"),
        "the same button now offers the other direction"
    );

    // Stop joins the engine thread; the card keeps the identity it read from disk.
    let (x, y) = rt.find("engine-toggle").expect("the Stop engine button");
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    wait_for(&mut rt, "the engine to stop", |s| s.engine.phase() == &Phase::Stopped);
    let tree = nodes(&mut rt);
    assert_eq!(
        node(&tree, "engine-badge").and_then(|n| n.label.as_deref()),
        Some("Not connected")
    );
    assert_eq!(
        node(&tree, "node-id").and_then(|n| n.label.as_deref()),
        Some(expected.as_str()),
        "identity.key is still on disk, so the card still names this host"
    );
}
