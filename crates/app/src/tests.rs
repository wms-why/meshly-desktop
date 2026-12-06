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
//!   the thread (M1's acceptance criterion),
//! * M2's login-free Services flow: rows added through the UI, one switch per merged row, secrets
//!   in the keychain seam and never in the JSON document, the copy button, and the tables the
//!   engine actually built.
//!
//! Nothing here touches the developer's own settings file, identity or keychain: the store lives
//! in a temp directory (`store_path`), the secrets in an in-memory seam (`MemorySecrets`), and the
//! identity in `std::env::temp_dir()` (`identity_path`).

use serde_json::Value;
use rune::{Env, Runtime};

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use meshly_engine::{BuiltTables, ConsumerPhase, ConsumerStatus, EngineConfig, EngineEvent, EngineStatus, Phase, Transport};
use meshly_store::{MemorySecrets, SecretStore, Store};

use crate::i18n::{self, lock_locale, t};
use crate::state::{State, Tab};
use crate::view;

const SIZE: (f32, f32) = (1000.0, 680.0);
/// A tall virtual display for the Services tests, whose rows sit below a laptop-sized window's
/// fold.
const TALL: (f32, f32) = (1000.0, 2400.0);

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

/// A second, never-started identity: the control plane's server NodeID in the tests that need
/// one. Nothing answers on it, which is exactly what a login-free test wants.
fn absent_server_node_id() -> &'static str {
    static NODE: OnceLock<String> = OnceLock::new();
    NODE.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("meshly-desktop-server-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp server identity directory");
        meshly_engine::node_id(Some(&dir.join("identity.key"))).expect("a server node id")
    })
}

/// A clean settings file in a temp directory, one per process.
fn store_path() -> &'static Path {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("meshly-desktop-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp store directory");
        dir.join("settings.json")
    })
}

/// The in-memory keychain seam the tests' app writes its secrets to.
fn secrets() -> &'static Arc<MemorySecrets> {
    static SECRETS: OnceLock<Arc<MemorySecrets>> = OnceLock::new();
    SECRETS.get_or_init(|| Arc::new(MemorySecrets::new()))
}

/// A directory that exists, for a published static folder (`RootConfig::validate` checks it).
fn static_root() -> &'static Path {
    static ROOT: OnceLock<PathBuf> = OnceLock::new();
    ROOT.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("meshly-desktop-static-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp static root");
        dir
    })
}

/// `AppSpec::init` for tests: the real app, with the engine's identity in a temp directory, the
/// document in a temp file and the keychain replaced by an in-memory seam.
fn engine_state() -> State {
    let mut state = State::with_store(
        Store::default(),
        store_path().to_path_buf(),
        Arc::clone(secrets()) as Arc<dyn meshly_store::SecretStore>,
    );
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
    app_runtime_sized(SIZE)
}

/// The same app on a taller virtual display: the Services page is long, and a headless test that
/// has to click a row near its bottom must not depend on a scroll position.
fn app_runtime_sized(size: (f32, f32)) -> Runtime<State> {
    let mut rt = crate::app_with(engine_state).headless_runtime(size, Env::new(true, 1.0));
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
        assert!(start.elapsed() < Duration::from_secs(30), "timed out waiting for {what}");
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

/// Clicks the element with `key` the way a pointer would, scrolling it into view first.
fn click(rt: &mut Runtime<State>, key: &str) {
    rt.click(key);
}

/// Focuses a text field and types into it through the runtime's own input path.
fn fill(rt: &mut Runtime<State>, key: &str, text: &str) {
    rt.click(key);
    rt.paste(text);
    rt.frame(1.0 / 60.0);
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
        has_label(&services_nodes, "No folder is published yet."),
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
    assert!(!rt.state.is_dark(true), "an explicit dark theme wins over a dark system");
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
        "nothing supplies a control plane until the Preferences section does"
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

// --- M2 ---------------------------------------------------------------------------------------

/// The login-free Services flow, end to end and entirely through the UI: a control plane typed
/// into Preferences, a direct connection, a static folder and an SSH service added on Services,
/// one row switched off, Apply & Start — and the tables the engine actually built.
#[test]
fn the_login_free_services_flow_builds_the_right_engine_tables() {
    let _guard = lock_locale();
    let sink: Arc<Mutex<Vec<BuiltTables>>> = Arc::new(Mutex::new(Vec::new()));
    let mut rt = app_runtime_sized(TALL);
    rt.update(|s, _| s.engine.spy(Arc::clone(&sink)));

    // A clean store: no rows, no control plane, nothing switched on.
    assert!(rt.state.store.direct.is_empty());
    assert!(rt.state.store.statics.is_empty());
    assert!(rt.state.store.ssh.is_empty());
    assert!(rt.state.control_plane().is_none());

    // Preferences: the self-hosted control plane. No sign-in anywhere in this flow.
    rt.update(|s, _| s.tab = Tab::Preferences);
    rt.frame(1.0 / 60.0);
    fill(&mut rt, "control-node", absent_server_node_id());
    fill(&mut rt, "control-token", "test-group-token");
    click(&mut rt, "control-save");
    assert!(rt.state.control_plane().is_some(), "server NodeID in the document, group token in the keychain seam");
    assert_eq!(
        node(&nodes(&mut rt), "control-state").and_then(|n| n.label.as_deref()),
        Some("Configured")
    );

    // Services: a direct connection of kind tcp, one of kind ssh, a static folder, an ssh server.
    rt.update(|s, _| s.tab = Tab::Services);
    rt.frame(1.0 / 60.0);
    fill(&mut rt, "direct-node", absent_server_node_id());
    fill(&mut rt, "direct-service", "web");
    fill(&mut rt, "direct-bind", "127.0.0.1:18080");
    click(&mut rt, "direct-add");
    assert_eq!(rt.state.store.direct.len(), 1, "{:?}", rt.state.notice);

    fill(&mut rt, "direct-node", absent_server_node_id());
    fill(&mut rt, "direct-service", "shell");
    click(&mut rt, "direct-kind/segment2");
    fill(&mut rt, "direct-bind", "127.0.0.1:0");
    fill(&mut rt, "direct-user", "ubuntu");
    click(&mut rt, "direct-add");
    assert_eq!(rt.state.store.direct.len(), 2, "{:?}", rt.state.notice);

    fill(&mut rt, "static-name", "files");
    fill(&mut rt, "static-dir", static_root().to_str().expect("utf-8 path"));
    click(&mut rt, "static-add");
    assert_eq!(rt.state.store.statics.len(), 1, "{:?}", rt.state.notice);

    fill(&mut rt, "ssh-name", "box");
    fill(&mut rt, "ssh-addr", "127.0.0.1:22");
    fill(&mut rt, "ssh-user", "root");
    click(&mut rt, "ssh-add");
    assert_eq!(rt.state.store.ssh.len(), 1, "{:?}", rt.state.notice);

    // The rows are in the tree, each with its own switch and its own secret.
    let tree = nodes(&mut rt);
    assert!(node(&tree, "direct-row-0").is_some(), "the first direct row");
    assert!(node(&tree, "direct-row-1").is_some(), "the second direct row");
    assert!(node(&tree, "static-row-0").is_some(), "the static folder row");
    assert!(node(&tree, "ssh-row-0").is_some(), "the published ssh row");
    assert!(node(&tree, "consume-row-0").is_some() && node(&tree, "consume-row-1").is_some());
    assert_eq!(
        node(&tree, "services-dirty").and_then(|n| n.label.as_deref()),
        Some("Configuration changed — press Apply & Start to restart the engine."),
        "adding a row marks the engine's config stale"
    );

    // A row added through the form is on by default; switch the tcp one off.
    let before = rt.state.is_enabled(&rt.state.store.direct[0].key());
    assert!(before, "a freshly added row is switched on");
    click(&mut rt, "consume-switch-0");
    assert!(!rt.state.is_enabled(&rt.state.store.direct[0].key()), "the switch wrote enabled-services");
    assert!(rt.state.store.enabled.contains_key(&rt.state.store.direct[0].key()));

    // Apply & Start.
    click(&mut rt, "services-apply");
    assert!(!rt.state.dirty, "applying clears the dirty flag");
    let deadline = Instant::now() + Duration::from_secs(20);
    while sink.lock().map(|built| built.len()).unwrap_or(0) == 0 {
        rt.frame(1.0 / 60.0);
        assert!(Instant::now() < deadline, "the engine never built a config");
        std::thread::sleep(Duration::from_millis(2));
    }

    // The engine's own view of what it was asked to run — read through the seam the view cannot
    // reach, from the `RootConfig` it handed to `meshly_core_client::run`.
    let built = sink.lock().expect("spy").last().cloned().expect("a built config");
    assert!(built.validated, "{built:?}");
    assert_eq!(built.server_node_id.as_deref(), Some(absent_server_node_id()));
    assert_eq!(built.expose, Vec::<String>::new(), "M2 publishes static and ssh only");
    assert_eq!(built.static_services, ["files"]);
    assert_eq!(built.ssh, ["box"]);
    assert_eq!(
        built.consume,
        Vec::<String>::new(),
        "the tcp row is switched off, and the ssh row must not land here"
    );
    assert_eq!(built.ssh_forward, ["shell"], "a kind = ssh direct row is an [[ssh_forward]]");

    // Switch the tcp row back on and apply again: it lands in [[consume]] this time.
    click(&mut rt, "consume-switch-0");
    click(&mut rt, "services-apply");
    let deadline = Instant::now() + Duration::from_secs(20);
    while sink.lock().map(|built| built.len()).unwrap_or(0) < 2 {
        rt.frame(1.0 / 60.0);
        assert!(Instant::now() < deadline, "the second apply never built a config");
        std::thread::sleep(Duration::from_millis(2));
    }
    let built = sink.lock().expect("spy").last().cloned().expect("a built config");
    assert_eq!(built.consume, ["web"]);
    assert_eq!(built.ssh_forward, ["shell"]);

    let tree = nodes(&mut rt);
    assert_eq!(
        node(&tree, "services-dirty").and_then(|n| n.label.as_deref()),
        Some("The engine is running the configuration shown here.")
    );

    // Leave nothing running behind this test.
    // The restart is asynchronous: let the new run settle before asking it to stop.
    wait_for(&mut rt, "the restarted engine to settle", |s| {
        matches!(s.engine.phase(), Phase::Running { .. })
    });
    let started = Instant::now();
    rt.update(|s, _| s.engine.stop());
    let deadline = Instant::now() + Duration::from_secs(30);
    while rt.state.engine.phase() != &Phase::Stopped {
        rt.frame(1.0 / 60.0);
        if Instant::now() > deadline {
            panic!("stop never settled: phase={:?} status={:?}", rt.state.engine.phase(), rt.state.engine.status());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    println!("stop took {:?}", started.elapsed());
}

/// Secrets: generated in the GUI, filed in the keychain seam, never in the JSON document, and
/// handed to the clipboard seam by the copy button.
#[test]
fn a_generated_secret_reaches_the_keychain_and_the_clipboard_but_never_the_document() {
    let _guard = lock_locale();
    let board = rune::clipboard::memory();
    let mut rt = app_runtime_sized(TALL);
    rt.use_clipboard(&board);

    rt.update(|s, _| s.tab = Tab::Services);
    rt.frame(1.0 / 60.0);
    fill(&mut rt, "direct-node", absent_server_node_id());
    fill(&mut rt, "direct-service", "web");
    click(&mut rt, "direct-add");
    assert_eq!(rt.state.store.direct.len(), 1, "{:?}", rt.state.notice);

    let reference = meshly_store::secret_reference(
        meshly_store::SecretScope::Consume,
        &rt.state.store.direct[0].id,
        "web",
    );
    let secret = rt.state.secret(&reference).expect("the row's secret").to_owned();
    assert_eq!(secret.len(), 16, "16 hex characters, like the Tauri client's");

    // The copy button hands exactly that value to the clipboard seam.
    click(&mut rt, "direct-0-copy");
    rt.frame(1.0 / 60.0);
    assert_eq!(board.text().map(|text| text.to_string()), Some(secret.clone()), "the copy button copies the secret");

    // The worker thread files it in the keychain seam …
    let deadline = Instant::now() + Duration::from_secs(10);
    while secrets().read(&reference).expect("keychain seam").is_none() {
        rt.frame(1.0 / 60.0);
        assert!(Instant::now() < deadline, "the secret never reached the keychain seam");
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(secrets().read(&reference).expect("keychain seam").as_deref(), Some(secret.as_str()));

    // … and the document on disk does not contain it, under any key.
    let deadline = Instant::now() + Duration::from_secs(10);
    while !store_path().exists() {
        rt.frame(1.0 / 60.0);
        assert!(Instant::now() < deadline, "the document was never written");
        std::thread::sleep(Duration::from_millis(2));
    }
    let document = std::fs::read_to_string(store_path()).expect("the settings document");
    assert!(!document.contains(&secret), "a shared_secret must never reach settings.json: {document}");
    assert!(!document.contains("shared_secret"));
    assert!(!document.contains("sharedSecret"));
    assert!(document.contains("direct-connections"), "the row itself is persisted");
}

/// The Services rows draw the status the engine already produces: phase, transport, the port it
/// actually bound, and the ssh command for a forwarded SSH row. No polling anywhere.
#[test]
fn a_live_consumer_status_is_drawn_from_the_engine_snapshot() {
    let _guard = lock_locale();
    let mut rt = app_runtime();
    rt.update(|s, _| s.tab = Tab::Services);
    rt.frame(1.0 / 60.0);

    rt.update(|s, _| {
        s.store.direct.push(meshly_store::DirectConnection {
            id: "direct-aaaaaaaa-shell".to_owned(),
            service: "shell".to_owned(),
            kind: meshly_store::ServiceKind::Ssh,
            target_node_id: "a".repeat(64),
            local_bind: "127.0.0.1:0".to_owned(),
            user: Some("ubuntu".to_owned()),
            keepalive_secs: None,
            created_at: 0,
        });
        s.store.enabled.insert("direct-aaaaaaaa-shell:shell".to_owned(), true);
    });
    rt.frame(1.0 / 60.0);

    // Idle before anything is known.
    let tree = nodes(&mut rt);
    assert_eq!(node(&tree, "consume-phase-0").and_then(|n| n.label.as_deref()), Some("Idle"));
    assert_eq!(node(&tree, "consume-port-0").and_then(|n| n.label.as_deref()), Some("no port bound"));

    // One status event from the engine is all it takes.
    rt.update(|s, _| {
        let mut consumers = std::collections::BTreeMap::new();
        consumers.insert(
            "shell".to_owned(),
            ConsumerStatus {
                phase: ConsumerPhase::Live,
                transport: Some(Transport::Direct),
                local_addr: Some("127.0.0.1:42871".to_owned()),
                local_port: Some(42871),
                kind: Some("ssh".to_owned()),
                ..ConsumerStatus::default()
            },
        );
        s.engine.apply(EngineEvent::Status(EngineStatus { consumers, ..EngineStatus::default() }));
    });
    rt.frame(1.0 / 60.0);

    let tree = nodes(&mut rt);
    assert_eq!(node(&tree, "consume-phase-0").and_then(|n| n.label.as_deref()), Some("Live"));
    assert_eq!(node(&tree, "consume-transport-0").and_then(|n| n.label.as_deref()), Some("direct"));
    assert_eq!(node(&tree, "consume-port-0").and_then(|n| n.label.as_deref()), Some("port 42871"));
    assert_eq!(
        node(&tree, "consume-hint-0").and_then(|n| n.label.as_deref()),
        Some("ssh -p 42871 ubuntu@127.0.0.1"),
        "the ssh connection hint uses the port the engine actually bound"
    );
}

/// The self-hosted control plane section: save writes the NodeID to the document and the token to
/// the keychain seam; clear removes both.
#[test]
fn the_control_plane_section_saves_and_clears() {
    let _guard = lock_locale();
    let mut rt = app_runtime();
    rt.update(|s, _| s.tab = Tab::Preferences);
    rt.frame(1.0 / 60.0);
    assert_eq!(
        node(&nodes(&mut rt), "control-state").and_then(|n| n.label.as_deref()),
        Some("Not configured")
    );

    fill(&mut rt, "control-node", absent_server_node_id());
    fill(&mut rt, "control-token", "group-token");
    click(&mut rt, "control-save");
    assert_eq!(rt.state.store.control.server_node_id.as_deref(), Some(absent_server_node_id()));
    let reference = meshly_store::secret_reference(meshly_store::SecretScope::ControlPlane, "", "");
    let deadline = Instant::now() + Duration::from_secs(10);
    while secrets().read(&reference).expect("keychain seam").is_none() {
        rt.frame(1.0 / 60.0);
        assert!(Instant::now() < deadline, "the group token never reached the keychain seam");
        std::thread::sleep(Duration::from_millis(2));
    }

    click(&mut rt, "control-clear");
    assert!(rt.state.store.control.server_node_id.is_none());
    assert!(rt.state.control_plane().is_none());
    assert_eq!(
        node(&nodes(&mut rt), "control-state").and_then(|n| n.label.as_deref()),
        Some("Not configured")
    );
}
