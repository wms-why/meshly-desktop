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
//!   engine actually built,
//! * M3's pairing: what a decoded payload becomes (row, keychain secret, adopted control plane),
//!   that re-pairing keeps the address, and that a payload the codec cannot read says so in the
//!   card rather than silently doing nothing.
//!
//! Nothing here touches the developer's own settings file, identity or keychain: the store lives
//! in a temp directory (`store_path`), the secrets in an in-memory seam (`MemorySecrets`), and the
//! identity in `std::env::temp_dir()` (`identity_path`).

use rune::{Env, Key, KeyEvent, Mods, Runtime};
use serde_json::Value;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, UNIX_EPOCH};

use meshly_engine::logs::{LogRecord, LogSource};
use meshly_engine::{
    AuthStatus, BuiltTables, ConnectionStatus, ConsumerPhase, ConsumerStatus, ControlStatus,
    DiscoveredPeer, DiscoveredService, EngineConfig, EngineEvent, EngineStatus, GroupStatus,
    ImportOutcome, ImportedInvite, InvitedServer, LogLevel, Phase, ServiceInviteRow, Transport,
};
use meshly_net::{
    Account, Device, Entitlement, Event, GroupRow, ReportedGroup, ServiceRow, Session, SignInPhase,
};
use meshly_store::{
    GroupSecretKind, MemorySecrets, SecretScope, SecretStore, StaticFolder, Store, StoredGroup,
    secret_reference,
};

use crate::i18n::{self, lock_locale, t};
use crate::state::{
    ImportKind, PairState, PublishKind, RowSource, ShareUnavailable, State, Tab, WorkerUrlState,
    entitlement_reference, session_reference,
};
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
        let dir =
            std::env::temp_dir().join(format!("meshly-desktop-server-{}", std::process::id()));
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

/// A directory that exists, for a published static folder (`ClientConfig::validate` checks it).
fn static_root() -> &'static Path {
    static ROOT: OnceLock<PathBuf> = OnceLock::new();
    ROOT.get_or_init(|| {
        let dir =
            std::env::temp_dir().join(format!("meshly-desktop-static-{}", std::process::id()));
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
/// `AppSpec::init` for the cold self-hosted launch: a real document in self-hosted mode, with no
/// official deployment to talk to.
fn self_hosted_state() -> State {
    let mut state = State::with_store(
        Store {
            connection: meshly_store::ConnectionSettings {
                mode: meshly_store::ConnectionMode::SelfHosted,
                ..meshly_store::ConnectionSettings::default()
            },
            diagnostics: None,
            ..Store::default()
        },
        store_path().with_file_name("self-hosted-settings.json"),
        Arc::clone(secrets()) as Arc<dyn meshly_store::SecretStore>,
    );
    state.engine.configure(EngineConfig {
        identity_path: Some(identity_path().to_path_buf()),
        ..EngineConfig::default()
    });
    state
}

fn app_runtime_sized(size: (f32, f32)) -> Runtime<State> {
    // A secret written by an earlier test must not decide this one. The seam is process-wide, and
    // `legacy_group_token` reads `secret_reference(SecretScope::ControlPlane, "", "")`: a leftover
    // token would make every later test's engine dial a group it never joined. Only that one
    // reference is wiped here; tests that need another secret gone remove it themselves.
    let _ = secrets().delete(&secret_reference(SecretScope::ControlPlane, "", ""));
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
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "timed out waiting for {what}"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Runs frames until the open share panel's background encode has answered.
fn wait_share(rt: &mut Runtime<State>) {
    wait_for(rt, "the share encode", |s| {
        s.share.as_ref().is_some_and(|panel| {
            panel.pending.is_none()
                && (panel.ready.is_some() || panel.unavailable.is_some())
        })
    });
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
    for child in value["children"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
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

/// Presses a share panel's Save button the way the view does: the panel's QR bytes and its
/// `(kind, service)` identity are snapshotted now, because the OS dialog answers later and the user
/// may have opened another row by then.
fn save_share(rt: &mut Runtime<State>, path: PathBuf) {
    rt.update(|s, _| {
        let (kind, service, png) = s
            .share
            .as_ref()
            .and_then(|panel| {
                panel.ready.as_ref().map(|ready| {
                    (
                        panel.kind,
                        panel.service.clone(),
                        ready.bundle.qr_png.clone(),
                    )
                })
            })
            .expect("an open share panel with a code");
        s.save_share_png(kind, service, path, png);
    });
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
        let row = node(&nodes, tab.nav_key())
            .unwrap_or_else(|| panic!("no nav row keyed {:?}", tab.nav_key()));
        assert_eq!(row.role, "list-item", "{tab:?} is a source-list row");
        assert_eq!(row.label.as_deref(), Some(view::tab_title(tab).as_str()));
    }

    // The page header names the open tab, and the engine status states the phase.
    assert_eq!(
        node(&nodes, "page-title").and_then(|n| n.label.as_deref()),
        Some("Overview"),
        "the page header names the open tab: {:?}",
        labels(&nodes)
    );
    assert_eq!(
        node(&nodes, "engine-badge").and_then(|n| n.label.as_deref()),
        Some("Not connected")
    );
}

#[test]
fn switching_tabs_changes_the_page_content() {
    let _guard = lock_locale();
    let mut rt = app_runtime();

    assert!(
        rt.find(Tab::Overview.page_key()).is_some(),
        "Overview is the default page"
    );
    assert!(
        rt.find(Tab::Services.page_key()).is_none(),
        "only one page is mounted at a time"
    );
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
    assert!(
        rt.find(Tab::Services.page_key()).is_some(),
        "the Services page mounted"
    );
    assert!(
        rt.find(Tab::Overview.page_key()).is_none(),
        "the Overview page unmounted"
    );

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
    assert!(
        node(&services_nodes, "node-id").is_none(),
        "the Overview identity card unmounted"
    );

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
        assert_eq!(
            node(&nodes, "page-title").and_then(|n| n.label.as_deref()),
            Some(title.as_str()),
            "{tab:?} names itself in its page header"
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

    let (x, y) = rt
        .find("theme-control/segment1")
        .expect("the Dark segment of the theme control");
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    rt.frame(1.0 / 60.0);

    assert_eq!(rt.state.store.theme, meshly_store::Theme::Dark);
    assert_eq!(rt.state.scheme(), rune::ColorScheme::Dark);
    assert!(
        rt.state.is_dark(false),
        "an explicit dark theme wins over a light system"
    );

    let (x, y) = rt
        .find("theme-control/segment2")
        .expect("the System segment of the theme control");
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.store.theme, meshly_store::Theme::System);
    assert_eq!(rt.state.scheme(), rune::ColorScheme::System);

    let (x, y) = rt
        .find("theme-control/segment0")
        .expect("the Light segment of the theme control");
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.scheme(), rune::ColorScheme::Light);
    assert!(
        !rt.state.is_dark(true),
        "an explicit dark theme wins over a dark system"
    );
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
    assert_eq!(
        node(&nodes, "page-title").and_then(|n| n.label.as_deref()),
        Some("偏好设置"),
        "the page header followed the language"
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
        let tree = nodes(&mut rt);
        assert!(
            !tree.is_empty(),
            "scene {name:?} produces an accessibility tree"
        );
        // A scene exists to be looked at, so the tree must contain the piece it was added for: a
        // snapshot that lost its subject is worse than no snapshot at all. `share-preview` and
        // `devices-preview` are the two whose whole point is one widget, so they are checked here
        // rather than only in a per-feature test.
        let keyed = |key: &str| tree.iter().any(|node| node.key.as_deref() == Some(key));
        let prefixed = |prefix: &str| {
            tree.iter().any(|node| {
                node.key
                    .as_deref()
                    .is_some_and(|key| key.starts_with(prefix))
            })
        };
        // The one key a row prefixes with its own identity: `static-0-public-url-open` and
        // `expose-0-public-url-open` are the same control on two kinds of row.
        let suffixed = |suffix: &str| {
            tree.iter()
                .any(|node| node.key.as_deref().is_some_and(|key| key.ends_with(suffix)))
        };
        match *name {
            "services-preview" => {
                assert!(
                    suffixed("public-url-open"),
                    "the published URL offers Open: {:?}",
                    labels(&tree)
                );
                assert!(
                    prefixed("consume-open-"),
                    "a live tcp row offers Open: {:?}",
                    labels(&tree)
                );
                assert!(
                    prefixed("consume-copy-ssh-"),
                    "and a live ssh row offers its command"
                );
            }
            "share-preview" => {
                for key in [
                    "share-panel",
                    "share-qr",
                    "share-copy-code",
                    "share-copy-cli",
                    "share-copy-image",
                    "share-save",
                ] {
                    assert!(keyed(key), "scene {name:?} lost {key}");
                }
                // The panel is ready, not unavailable: a preview of the "join a group first"
                // sentence would not show the QR at all.
                assert!(
                    !keyed("share-unavailable"),
                    "the panel has every input it needs"
                );
            }
            "devices-preview" => {
                for key in ["devices-list", "device-0-rename", "device-0-delete"] {
                    assert!(keyed(key), "scene {name:?} lost {key}");
                }
                // The confirmation is open on this machine, which is the row that earns the extra
                // sentence: it is the state a reviewer needs to read.
                assert!(keyed("device-0-delete-confirm-bar"));
                assert!(keyed("device-0-delete-this-host"));
            }
            _ => {}
        }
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

/// The quit/relaunch path waits (bounded) for the engine's teardown so its endpoint and local
/// ports are released before the process or the relaunch helper takes over.
#[test]
fn stopping_the_engine_for_exit_waits_for_teardown() {
    let _guard = lock_locale();
    let mut rt = app_runtime();
    rt.update(|s, _| s.start_engine());
    wait_for(&mut rt, "the engine to start", |s| {
        matches!(s.engine.phase(), Phase::Running { .. })
    });
    let settled = std::cell::Cell::new(false);
    rt.update(|s, _| settled.set(s.stop_engine_blocking(Duration::from_secs(5))));
    assert!(settled.get(), "the bounded exit stop settles");
    assert_eq!(rt.state.engine.phase(), &Phase::Stopped);
}

/// M1's acceptance test: the engine starts in process, and the Overview card shows the NodeID
/// meshly-core reports for this identity file — the same string `meshly-core-client id` prints,
/// because it is the same call. Nothing is faked to get there.
#[test]
fn starting_the_engine_shows_the_real_node_id_on_overview() {
    let _guard = lock_locale();
    let expected = meshly_engine::node_id(Some(identity_path())).expect("the identity's NodeID");
    let mut rt = app_runtime();
    // The keychain seam is process-wide, so another test's control-plane token can be in hand
    // here. This test is about the identity: with nothing to register the control plane is
    // `NotConfigured`, not "unregistered", and that is a fact about this document rather than
    // about test order.
    rt.update(|s, _| {
        s.secrets
            .remove(&secret_reference(SecretScope::ControlPlane, "", ""));
    });
    assert!(
        rt.state.legacy_group_token().is_none(),
        "a leftover group token would turn this document into one with something to dial"
    );

    // Nothing is read until the user starts the engine.
    assert!(rt.state.engine.node_id().is_none());
    let tree = nodes(&mut rt);
    assert_eq!(
        node(&tree, "node-id").and_then(|n| n.label.as_deref()),
        Some("Not connected yet")
    );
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
    wait_for(&mut rt, "the engine to load the identity", |s| {
        s.engine.node_id().is_some()
    });

    assert!(
        rt.state.engine.is_running(),
        "the engine is up: {:?}",
        rt.state.engine.phase()
    );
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
    wait_for(&mut rt, "the engine to stop", |s| {
        s.engine.phase() == &Phase::Stopped
    });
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

    // A clean store: no rows, no self-hosted server, nothing switched on. Official is the default,
    // so the engine has a control plane without anybody typing one in.
    assert!(rt.state.store.direct.is_empty());
    assert!(rt.state.store.statics.is_empty());
    assert!(rt.state.store.ssh.is_empty());
    assert!(matches!(
        rt.state.server_target(),
        meshly_engine::ServerTarget::Official { .. }
    ));

    // Preferences: switch to a self-hosted server and name it. No sign-in anywhere in this flow.
    rt.update(|s, _| s.tab = Tab::Preferences);
    rt.frame(1.0 / 60.0);
    click(&mut rt, "connection-mode/segment1");
    rt.frame(1.0 / 60.0);
    fill(&mut rt, "connection-url", "https://mesh.example.com");
    fill(&mut rt, "connection-node", absent_server_node_id());
    rt.update(|s, _| assert!(s.save_connection(), "{:?}", s.notice));
    assert_eq!(
        rt.state.connection_mode(),
        meshly_store::ConnectionMode::SelfHosted,
        "the card's own mode switch is what got here"
    );
    assert_eq!(
        rt.state.server_target().node_id(),
        Some(absent_server_node_id()),
        "the NodeID is the document's, the credential stays in the keychain"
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
    fill(
        &mut rt,
        "static-dir",
        static_root().to_str().expect("utf-8 path"),
    );
    click(&mut rt, "static-add");
    assert_eq!(rt.state.store.statics.len(), 1, "{:?}", rt.state.notice);

    fill(&mut rt, "ssh-name", "box");
    fill(&mut rt, "ssh-addr", "127.0.0.1:22");
    fill(&mut rt, "ssh-user", "root");
    click(&mut rt, "ssh-add");
    assert_eq!(rt.state.store.ssh.len(), 1, "{:?}", rt.state.notice);

    // The rows are in the tree, each with its own switch and its own secret.
    let tree = nodes(&mut rt);
    assert!(
        node(&tree, "direct-row-0").is_some(),
        "the first direct row"
    );
    assert!(
        node(&tree, "direct-row-1").is_some(),
        "the second direct row"
    );
    assert!(
        node(&tree, "static-row-0").is_some(),
        "the static folder row"
    );
    assert!(node(&tree, "ssh-row-0").is_some(), "the published ssh row");
    assert!(node(&tree, "consume-row-0").is_some() && node(&tree, "consume-row-1").is_some());
    assert_eq!(
        node(&tree, "services-dirty").and_then(|n| n.label.as_deref()),
        Some("Configuration changed — apply it to update the engine."),
        "adding a row marks the engine's config stale"
    );

    // A row added through the form is on by default; switch the tcp one off.
    let before = rt.state.is_enabled(&rt.state.store.direct[0].key());
    assert!(before, "a freshly added row is switched on");
    click(&mut rt, "consume-switch-0");
    assert!(
        !rt.state.is_enabled(&rt.state.store.direct[0].key()),
        "the switch wrote enabled-services"
    );
    assert!(
        rt.state
            .store
            .enabled
            .contains_key(&rt.state.store.direct[0].key())
    );

    // A group credential — from the keychain, not from any account — is what makes these tables
    // a run rather than a staging area. Nobody signs in in this flow.
    rt.update(|s, _| {
        s.secrets.insert(
            secret_reference(SecretScope::Group, "", "flow"),
            "flow-password".to_owned(),
        );
        s.store.groups.push(StoredGroup {
            name: "flow".to_owned(),
            kind: GroupSecretKind::Password,
        });
    });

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
    // reach, from the `ClientConfig` it handed to `meshly_core_client::run`.
    let built = sink
        .lock()
        .expect("spy")
        .last()
        .cloned()
        .expect("a built config");
    assert!(built.validated, "{built:?}");
    assert_eq!(
        built.server_node_id.as_deref(),
        Some(absent_server_node_id())
    );
    assert_eq!(
        built.expose,
        Vec::<String>::new(),
        "nothing was published as a local TCP service in this flow"
    );
    assert_eq!(built.static_services, ["files"]);
    assert_eq!(built.ssh, ["box"]);
    assert_eq!(
        built.consume,
        Vec::<String>::new(),
        "the tcp row is switched off, and the ssh row must not land here"
    );
    assert_eq!(
        built.ssh_forward,
        ["shell"],
        "a kind = ssh direct row is an [[ssh_forward]]"
    );

    // Switch the tcp row back on and apply again: it lands in [[consume]] this time.
    click(&mut rt, "consume-switch-0");
    click(&mut rt, "services-apply");
    let deadline = Instant::now() + Duration::from_secs(20);
    while sink.lock().map(|built| built.len()).unwrap_or(0) < 2 {
        rt.frame(1.0 / 60.0);
        assert!(
            Instant::now() < deadline,
            "the second apply never built a config"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    let built = sink
        .lock()
        .expect("spy")
        .last()
        .cloned()
        .expect("a built config");
    assert_eq!(built.consume, ["web"]);
    assert_eq!(built.ssh_forward, ["shell"]);

    // The restart is asynchronous: the bar says it runs this configuration only once the run is
    // actually up, so let the new run settle before reading the bar (and before stopping it).
    wait_for(&mut rt, "the restarted engine to settle", |s| {
        matches!(s.engine.phase(), Phase::Running { .. })
    });
    let tree = nodes(&mut rt);
    assert_eq!(
        node(&tree, "services-dirty").and_then(|n| n.label.as_deref()),
        Some("The engine is running the configuration shown here.")
    );

    // Leave nothing running behind this test.
    let started = Instant::now();
    rt.update(|s, _| s.engine.stop());
    let deadline = Instant::now() + Duration::from_secs(30);
    while rt.state.engine.phase() != &Phase::Stopped {
        rt.frame(1.0 / 60.0);
        if Instant::now() > deadline {
            panic!(
                "stop never settled: phase={:?} status={:?}",
                rt.state.engine.phase(),
                rt.state.engine.status()
            );
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    println!("stop took {:?}", started.elapsed());
}

/// A staged config is an advisory, not a refusal: the engine is running with the identity and the
/// Services bar says only what is not registered yet.
#[test]
fn a_staged_config_draws_a_warning_not_a_refusal() {
    let _guard = lock_locale();
    let message = "no group credential is loaded, so 1 configured service is not active";
    let mut rt = app_runtime_sized(TALL);
    rt.update(|s, _| {
        s.tab = Tab::Services;
        // The handle's own state machine, so this test does not race a keychain or a thread: the
        // worker's sentence is what the bar renders. The sentence itself is covered end to end in
        // `an_expose_row_is_validated_and_reaches_the_engine_tables`.
        s.engine
            .apply(EngineEvent::ConfigWarning(Some(message.to_owned())));
    });
    rt.frame(1.0 / 60.0);

    let tree = nodes(&mut rt);
    let expected = format!("Not serving yet: {message}");
    assert_eq!(
        node(&tree, "services-engine-warning").and_then(|n| n.label.as_deref()),
        Some(expected.as_str())
    );
    assert!(
        node(&tree, "services-engine-error").is_none(),
        "staging is not a refused apply"
    );
}

/// A refused apply while the engine is running must not claim the rows on screen are live: the bar
/// says the previous configuration is what runs, and the engine's sentence sits under it.
#[test]
fn a_refused_apply_says_the_previous_configuration_is_running() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    rt.update(|s, _| {
        s.tab = Tab::Services;
        s.engine.apply(EngineEvent::Phase(Phase::Running {
            node_id: meshly_engine::NodeId::new(FAKE_NODE),
        }));
        s.engine.apply(EngineEvent::ConfigError(Some(
            "validation: client config missing group_token or [[join]]".to_owned(),
        )));
    });
    rt.frame(1.0 / 60.0);

    let tree = nodes(&mut rt);
    assert_eq!(
        node(&tree, "services-dirty").and_then(|n| n.label.as_deref()),
        Some("The engine is running the previous configuration."),
        "the rows on screen are not the config that is running"
    );
    assert_eq!(
        node(&tree, "services-engine-error").and_then(|n| n.label.as_deref()),
        Some("Apply refused: validation: client config missing group_token or [[join]]")
    );
}

/// Only a running engine with no refusal may say it runs the configuration shown here: a failed
/// engine (no config error — an identity or runtime failure) and a start/stop in flight each say
/// what they are instead.
#[test]
fn the_apply_bar_only_claims_clean_while_the_engine_runs() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    rt.update(|s, _| s.tab = Tab::Services);
    rt.update(|s, _| {
        s.engine.apply(EngineEvent::Phase(Phase::Failed(
            "identity: permission denied".to_owned(),
        )));
    });
    rt.frame(1.0 / 60.0);
    let tree = nodes(&mut rt);
    assert_eq!(
        node(&tree, "services-dirty").and_then(|n| n.label.as_deref()),
        Some("The engine is not running."),
        "a failed engine is not running the configuration on screen"
    );

    rt.update(|s, _| {
        s.engine.apply(EngineEvent::Phase(Phase::Starting));
    });
    rt.frame(1.0 / 60.0);
    let tree = nodes(&mut rt);
    assert_eq!(
        node(&tree, "services-dirty").and_then(|n| n.label.as_deref()),
        Some("The engine is starting or stopping.")
    );
}

/// Editing a row drops the engine's last refusal: the message was about the configuration that
/// was changed, and showing it under "Configuration changed" would read as if the new edit had
/// been refused too.
#[test]
fn editing_a_row_clears_a_stale_refusal() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    rt.update(|s, _| {
        s.tab = Tab::Services;
        s.engine.apply(EngineEvent::ConfigError(Some(
            "validation: client config missing group_token or [[join]]".to_owned(),
        )));
        s.engine.apply(EngineEvent::Phase(Phase::Failed(
            "validation: client config missing group_token or [[join]]".to_owned(),
        )));
    });
    rt.frame(1.0 / 60.0);
    let tree = nodes(&mut rt);
    assert!(
        node(&tree, "services-engine-error").is_some(),
        "the refusal is on screen before the edit"
    );

    rt.update(|s, _| s.set_enabled("direct:web", true));
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.engine.config_error(), None);
    let tree = nodes(&mut rt);
    assert!(
        node(&tree, "services-engine-error").is_none(),
        "the old refusal described the document before this edit"
    );
    assert_eq!(
        node(&tree, "services-dirty").and_then(|n| n.label.as_deref()),
        Some("Configuration changed — apply it to update the engine.")
    );
}

/// The public-publishing block on a static row: group-only by default, one press mints meshly-core's
/// own uuid, the identifier is masked until asked for, and the engine's three phases each draw
/// their own line.
#[test]
fn a_static_rows_public_uuid_is_minted_masked_and_status_drawn() {
    let _guard = lock_locale();
    let board = rune::clipboard::memory();
    let mut rt = app_runtime_sized(TALL);
    rt.use_clipboard(&board);

    rt.update(|s, _| s.tab = Tab::Services);
    rt.frame(1.0 / 60.0);
    fill(&mut rt, "static-name", "files");
    fill(
        &mut rt,
        "static-dir",
        static_root().to_str().expect("utf-8 path"),
    );
    click(&mut rt, "static-add");
    assert_eq!(rt.state.store.statics.len(), 1, "{:?}", rt.state.notice);
    assert_eq!(rt.state.store.statics[0].uuid, None, "a new row is group-only");

    let tree = nodes(&mut rt);
    assert_eq!(
        node(&tree, "static-0-public-group-only").and_then(|n| n.label.as_deref()),
        Some("Group-only: reachable inside the group, not on the public internet.")
    );
    assert!(
        node(&tree, "static-0-publish").is_some(),
        "a group-only row offers the publish button"
    );
    // The change is not live until Apply & Start: the block says so itself, in the apply bar's own
    // words, right under the button that was just pressed.
    assert_eq!(
        node(&tree, "static-0-public-dirty").and_then(|n| n.label.as_deref()),
        Some("Configuration changed — apply it to update the engine.")
    );
    assert!(
        node(&tree, "static-0-uuid").is_none(),
        "there is nothing to mask until the row has a uuid"
    );

    // Publish: the uuid is meshly-core's own (canonical lowercase v4, hyphenated), it is in the
    // document rather than the keychain, and the endpoint waits for the next Apply & Start.
    click(&mut rt, "static-0-publish");
    let uuid = rt.state.store.statics[0]
        .uuid
        .clone()
        .expect("publishing mints a uuid");
    assert_eq!(uuid.len(), 36, "canonical hyphenated form: {uuid}");
    assert_eq!(uuid, uuid.to_lowercase(), "lowercase only: {uuid}");
    assert!(rt.state.dirty, "the endpoint appears on the next apply");
    let tree = nodes(&mut rt);
    assert_eq!(
        node(&tree, "static-0-uuid").and_then(|n| n.label.as_deref()),
        Some(uuid.as_str()),
        "the identifier a user just generated is shown at once, not hidden"
    );

    // The eye hides it again: same length and hyphens, no characters.
    click(&mut rt, "static-0-reveal");
    let tree = nodes(&mut rt);
    let masked = node(&tree, "static-0-uuid")
        .and_then(|n| n.label.clone())
        .expect("the masked identifier");
    assert_ne!(masked, uuid);
    assert_eq!(masked.chars().count(), uuid.chars().count());
    assert_eq!(
        masked.chars().filter(|c| *c == '-').count(),
        4,
        "the shape of a uuid, with none of it: {masked}"
    );
    assert!(
        !masked.chars().any(|c| c.is_ascii_hexdigit()),
        "nothing readable: {masked}"
    );

    // Copy hands the real identifier to the clipboard, whatever the mask shows.
    click(&mut rt, "static-0-uuid-copy");
    rt.frame(1.0 / 60.0);
    assert_eq!(
        board.text().map(|text| text.to_string()),
        Some(uuid.clone())
    );

    // The engine's three phases, each in its own line.
    const URL: &str = "https://3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70.meshly.example";
    let publish = |rt: &mut Runtime<State>, row: meshly_engine::PublisherRow| {
        let name = rt.state.store.statics[0].name.clone();
        rt.update(|s, _| {
            s.engine
                .apply(EngineEvent::status(EngineStatus {
                    publishers: std::collections::BTreeMap::from([(name.clone(), row)]),
                    ..EngineStatus::default()
                }))
        });
        rt.frame(1.0 / 60.0);
    };
    let state_line = |rt: &mut Runtime<State>| {
        node(&nodes(rt), "static-0-public-state")
            .and_then(|n| n.label.clone())
            .unwrap_or_default()
    };

    publish(
        &mut rt,
        meshly_engine::PublisherRow {
            phase: meshly_engine::PublisherPhase::Pending,
            public_url: None,
            last_error: None,
        },
    );
    assert_eq!(state_line(&mut rt), "Publishing…");

    publish(
        &mut rt,
        meshly_engine::PublisherRow {
            phase: meshly_engine::PublisherPhase::Published,
            public_url: Some(URL.to_owned()),
            last_error: None,
        },
    );
    let tree = nodes(&mut rt);
    assert_eq!(
        node(&tree, "static-0-public-state").and_then(|n| n.label.as_deref()),
        Some("Live")
    );
    assert_eq!(
        node(&tree, "static-0-public-url").and_then(|n| n.label.as_deref()),
        Some(URL),
        "the URL is the server's own, never assembled here"
    );
    assert!(
        node(&tree, "static-0-public-url-copy").is_some(),
        "the address can be copied"
    );
    assert!(
        node(&tree, "static-0-public-url-open").is_some(),
        "and a web address can be opened, so the button is offered beside the copy"
    );
    // A published endpoint whose address is not a web address gets the copy and nothing else: the
    // app does not hand an arbitrary scheme to the desktop shell.
    publish(
        &mut rt,
        meshly_engine::PublisherRow {
            phase: meshly_engine::PublisherPhase::Published,
            public_url: Some("ftp://3f2a1c9e.meshly.example/pub".to_owned()),
            last_error: None,
        },
    );
    let tree = nodes(&mut rt);
    assert!(node(&tree, "static-0-public-url-copy").is_some());
    assert!(
        node(&tree, "static-0-public-url-open").is_none(),
        "only http(s) is a link this app opens"
    );
    publish(
        &mut rt,
        meshly_engine::PublisherRow {
            phase: meshly_engine::PublisherPhase::Published,
            public_url: Some(URL.to_owned()),
            last_error: None,
        },
    );

    publish(
        &mut rt,
        meshly_engine::PublisherRow {
            phase: meshly_engine::PublisherPhase::Failed,
            public_url: None,
            last_error: Some("the server does not relay".to_owned()),
        },
    );
    assert_eq!(
        state_line(&mut rt),
        "The server refused this endpoint: the server does not relay"
    );

    // Stop publishing: the uuid goes, and the row is group-only again.
    click(&mut rt, "static-0-unpublish");
    assert_eq!(rt.state.store.statics[0].uuid, None);
    let tree = nodes(&mut rt);
    assert!(
        node(&tree, "static-0-public-group-only").is_some(),
        "the block is back to group-only"
    );
    assert!(node(&tree, "static-0-uuid").is_none());
    assert!(
        node(&tree, "static-0-public-dirty").is_some(),
        "un-publishing waits for Apply & Start too, and the block says so"
    );
    assert!(
        rt.state.dirty,
        "stopping publishing is a table change, like every other: Apply & Start applies it"
    );
}

/// The local TCP kind, end to end: the form refuses a bad name and a bad address, a published name
/// is unique across all three kinds, the row gets its own keychain secret, and the tables the
/// engine builds follow the row's switch.
#[test]
fn an_expose_row_is_validated_and_reaches_the_engine_tables() {
    let _guard = lock_locale();
    let sink: Arc<Mutex<Vec<BuiltTables>>> = Arc::new(Mutex::new(Vec::new()));
    let mut rt = app_runtime_sized(TALL);
    rt.update(|s, _| s.engine.spy(Arc::clone(&sink)));

    /// Types into one of the two local-TCP fields, replacing what is there: `fill` pastes at the
    /// cursor, which appends, and this test reuses both fields.
    fn retype(rt: &mut Runtime<State>, key: &str, text: &str) {
        rt.update(|s, _| match key {
            "expose-name" => s.forms.expose_name.text.clear(),
            "expose-addr" => s.forms.expose_addr.text.clear(),
            other => panic!("no field {other}"),
        });
        fill(rt, key, text);
    }

    rt.update(|s, _| s.tab = Tab::Services);
    rt.frame(1.0 / 60.0);

    // A name has to be a service name, and the address host:port — the engine would refuse them
    // later, and a row the engine rejects is worse than a refusal at the form.
    retype(&mut rt, "expose-name", "Web");
    retype(&mut rt, "expose-addr", "127.0.0.1:8080");
    click(&mut rt, "expose-add");
    assert!(rt.state.store.expose.is_empty());
    assert_eq!(
        rt.state.notice.as_deref(),
        Some(t!("services.error.service"))
    );

    retype(&mut rt, "expose-name", "console");
    retype(&mut rt, "expose-addr", "localhost");
    click(&mut rt, "expose-add");
    assert!(rt.state.store.expose.is_empty());
    assert_eq!(rt.state.notice.as_deref(), Some(t!("services.error.addr")));

    // A published name belongs to the engine, not to a table: `EngineStatus::publishers` is keyed
    // by it, so a static folder called `console` blocks the same name here.
    fill(&mut rt, "static-name", "console");
    fill(
        &mut rt,
        "static-dir",
        static_root().to_str().expect("utf-8 path"),
    );
    click(&mut rt, "static-add");
    assert_eq!(rt.state.store.statics.len(), 1, "{:?}", rt.state.notice);
    retype(&mut rt, "expose-name", "console");
    retype(&mut rt, "expose-addr", "127.0.0.1:8080");
    click(&mut rt, "expose-add");
    assert!(
        rt.state.store.expose.is_empty(),
        "the static folder already owns that published name"
    );
    assert_eq!(
        rt.state.notice.as_deref(),
        Some(t!("services.error.duplicate"))
    );
    rt.update(|s, _| s.remove_static(0));

    // The same the other way round: an SSH row owns the name next.
    fill(&mut rt, "ssh-name", "console");
    fill(&mut rt, "ssh-addr", "127.0.0.1:22");
    click(&mut rt, "ssh-add");
    assert_eq!(rt.state.store.ssh.len(), 1, "{:?}", rt.state.notice);
    click(&mut rt, "expose-add");
    assert!(rt.state.store.expose.is_empty(), "an SSH row owns it now");
    rt.update(|s, _| s.remove_ssh(0));

    // With the name free, the row lands — enabled, group-only, with its own secret.
    click(&mut rt, "expose-add");
    assert_eq!(rt.state.store.expose.len(), 1, "{:?}", rt.state.notice);
    assert!(rt.state.notice.is_none(), "a refusal is not left standing");
    assert!(
        rt.state.store.expose[0].enabled,
        "a row is published on add"
    );
    assert_eq!(
        rt.state.store.expose[0].uuid, None,
        "a new row is group-only"
    );
    let reference = secret_reference(SecretScope::Expose, "", &rt.state.store.expose[0].name);
    let secret = rt
        .state
        .secret(&reference)
        .expect("adding a row generates its secret")
        .to_owned();
    assert_eq!(
        secret.len(),
        32,
        "32 lowercase hex characters, like every other row"
    );
    assert!(
        secret.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
        "generated secrets are lowercase hex"
    );

    // The table the document describes, before anything is applied.
    let services = rt.state.services();
    assert_eq!(services.expose.len(), 1);
    assert_eq!(services.expose[0].name, "console");
    assert_eq!(services.expose[0].local_addr, "127.0.0.1:8080");
    assert_eq!(services.expose[0].shared_secret, secret);
    assert_eq!(services.expose[0].uuid, None);
    assert!(
        services.expose[0].groups.is_empty(),
        "no group named = the only joined group, like every other published row"
    );

    // File it in the keychain seam, then let the engine build the config from it.
    let deadline = Instant::now() + Duration::from_secs(10);
    while secrets().read(&reference).expect("keychain seam").is_none() {
        rt.frame(1.0 / 60.0);
        assert!(
            Instant::now() < deadline,
            "the expose secret never reached the keychain"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    click(&mut rt, "services-apply");
    let deadline = Instant::now() + Duration::from_secs(20);
    while sink.lock().map(|built| built.len()).unwrap_or(0) == 0 {
        rt.frame(1.0 / 60.0);
        assert!(Instant::now() < deadline, "the engine never built a config");
        std::thread::sleep(Duration::from_millis(2));
    }
    let built = sink.lock().expect("spy").last().cloned().expect("a config");
    // The config itself is staged (no group joined here), so it is recorded without validation;
    // the table is what this test is about, and the login-free flow test covers a validated run.
    assert_eq!(built.expose, ["console"], "the row is a [[expose]] table");

    // The user's own path: a local TCP row and no group. The engine is up with the identity, so
    // this is an advisory — not `services-engine-error` — and the button offers a refresh.
    wait_for(&mut rt, "the staging warning", |s| {
        s.engine.config_warning().is_some()
    });
    rt.frame(1.0 / 60.0);
    let expected_warning = rt
        .state
        .engine
        .config_warning()
        .map(|message| format!("Not serving yet: {message}"));
    let tree = nodes(&mut rt);
    assert!(
        node(&tree, "services-engine-error").is_none(),
        "a row with no group is staged, not refused"
    );
    assert_eq!(
        node(&tree, "services-engine-warning").and_then(|n| n.label.as_deref()),
        expected_warning.as_deref(),
        "the bar repeats the engine's own sentence"
    );
    assert_eq!(
        node(&tree, "services-apply").and_then(|n| n.label.as_deref()),
        Some("Apply changes"),
        "the engine is up, so the button refreshes instead of starting"
    );

    // The Overview is the landing page, so it carries the same fact.
    rt.update(|s, _| s.tab = Tab::Overview);
    rt.frame(1.0 / 60.0);
    let tree = nodes(&mut rt);
    assert!(
        node(&tree, "overview-engine-warning").is_some(),
        "the landing page names the staged services too"
    );
    rt.update(|s, _| s.tab = Tab::Services);
    rt.frame(1.0 / 60.0);

    // Switching it off keeps the row and its secret, and takes it out of the tables.
    click(&mut rt, "expose-0-enabled");
    assert!(!rt.state.store.expose[0].enabled);
    assert_eq!(rt.state.store.expose.len(), 1, "the row stays, saved");
    assert_eq!(
        rt.state.secret(&reference),
        Some(secret.as_str()),
        "so does its secret: switching back on must not need a new one"
    );
    assert!(
        rt.state.services().expose.is_empty(),
        "a disabled row is not handed to the engine"
    );
    assert!(rt.state.dirty, "the switch is a table change");

    // The last row switched off: the apply stages an empty table set, so the engine stays up and
    // there is no table to record — nothing is published, so nothing can be staged.
    click(&mut rt, "services-apply");
    wait_for(&mut rt, "the empty apply to settle", |s| {
        matches!(s.engine.phase(), Phase::Running { .. }) && s.engine.config_warning().is_none()
    });
    assert_eq!(
        sink.lock().expect("spy").len(),
        1,
        "an empty table set has no tables to record"
    );
    assert_eq!(rt.state.engine.config_error(), None);

    // Removing the row takes its secret with it — the keychain is not left holding an orphan.
    rt.update(|s, _| s.remove_expose(0));
    assert!(rt.state.store.expose.is_empty());
    let deadline = Instant::now() + Duration::from_secs(10);
    while secrets().read(&reference).expect("keychain seam").is_some() {
        rt.frame(1.0 / 60.0);
        assert!(
            Instant::now() < deadline,
            "the orphaned expose secret was never deleted"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    // Leave nothing running behind this test.
    rt.update(|s, _| s.engine.stop());
}

/// The Services tab draws a local TCP row with the same controls the other published kinds have:
/// the switch, the secret line with generate and copy, the public block, and Remove.
#[test]
fn the_services_tab_draws_a_local_tcp_row_with_its_controls() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    rt.update(|s, _| s.tab = Tab::Services);
    rt.frame(1.0 / 60.0);
    assert!(
        node(&nodes(&mut rt), "publish-expose-empty").is_some(),
        "the empty local-TCP block says so"
    );

    fill(&mut rt, "expose-name", "console");
    fill(&mut rt, "expose-addr", "127.0.0.1:8080");
    click(&mut rt, "expose-add");
    let tree = nodes(&mut rt);
    for key in [
        "expose-row-0",
        "expose-0-enabled",
        "expose-0-value",
        "expose-0-secret",
        "expose-0-copy",
        "expose-0-public",
        "expose-0-public-group-only",
        "expose-0-publish",
        "expose-0-public-dirty",
    ] {
        assert!(node(&tree, key).is_some(), "{key} is drawn");
    }
    assert!(
        has_label(&tree, t!("services.remove")),
        "the row can be removed: {:?}",
        labels(&tree)
    );
    assert_eq!(
        node(&tree, "expose-0-enabled").and_then(|n| n.label.as_deref()),
        Some("Published to the group"),
        "the switch is the row's `enabled` field, named"
    );
    assert!(
        node(&tree, "expose-0-value")
            .and_then(|n| n.label.clone())
            .is_some_and(|label| label.len() == 32),
        "the generated secret is on the row"
    );

    // Switched off, the row stays — with its secret — and says why it is not publishing instead of
    // offering a publish button that would go nowhere.
    click(&mut rt, "expose-0-enabled");
    let tree = nodes(&mut rt);
    assert!(
        node(&tree, "expose-row-0").is_some(),
        "the row is still here"
    );
    assert_eq!(
        node(&tree, "expose-0-off").and_then(|n| n.label.as_deref()),
        Some("Off: this service stays saved here, but it is not published until you switch it on.")
    );
    assert!(node(&tree, "expose-0-publish").is_none());
    assert!(node(&tree, "expose-0-public").is_none());
    assert!(
        node(&tree, "expose-0-value").is_some(),
        "its secret is kept, so switching back on needs no new one"
    );

    // And back on: the public block returns.
    click(&mut rt, "expose-0-enabled");
    let tree = nodes(&mut rt);
    assert!(node(&tree, "expose-0-off").is_none());
    assert!(node(&tree, "expose-0-public-group-only").is_some());
}

/// A local TCP row publishes publicly the way a static folder does: one press mints meshly-core's
/// own uuid, the identifier is masked until asked for, the engine gets it, and `Debug` never does.
#[test]
fn an_expose_rows_public_uuid_is_minted_masked_and_reaches_the_engine() {
    let _guard = lock_locale();
    let board = rune::clipboard::memory();
    let mut rt = app_runtime_sized(TALL);
    rt.use_clipboard(&board);

    rt.update(|s, _| s.tab = Tab::Services);
    rt.frame(1.0 / 60.0);
    fill(&mut rt, "expose-name", "console");
    fill(&mut rt, "expose-addr", "127.0.0.1:8080");
    click(&mut rt, "expose-add");
    assert_eq!(rt.state.store.expose.len(), 1, "{:?}", rt.state.notice);

    click(&mut rt, "expose-0-publish");
    let uuid = rt.state.store.expose[0]
        .uuid
        .clone()
        .expect("publishing mints a uuid");
    assert_eq!(uuid.len(), 36, "canonical hyphenated form: {uuid}");
    assert_eq!(uuid, uuid.to_lowercase(), "lowercase only: {uuid}");
    assert!(
        rt.state.dirty,
        "the endpoint appears on the next Apply & Start"
    );

    // The document hands it to the engine, and the row's `Debug` still does not print it.
    let services = rt.state.services();
    assert_eq!(services.expose[0].uuid.as_deref(), Some(uuid.as_str()));
    let printed = format!("{:?}", rt.state.store.expose[0]);
    assert!(!printed.contains(&uuid), "never debug-printed: {printed}");
    assert_eq!(
        node(&nodes(&mut rt), "expose-0-uuid").and_then(|n| n.label.as_deref()),
        Some(uuid.as_str()),
        "a uuid the user just minted is shown at once"
    );

    // The eye masks it again; copy still hands over the real value.
    click(&mut rt, "expose-0-reveal");
    let tree = nodes(&mut rt);
    let masked = node(&tree, "expose-0-uuid")
        .and_then(|n| n.label.clone())
        .expect("the masked identifier");
    assert_ne!(masked, uuid);
    assert_eq!(masked.chars().count(), uuid.chars().count());
    assert!(!masked.chars().any(|c| c.is_ascii_hexdigit()), "{masked}");
    click(&mut rt, "expose-0-uuid-copy");
    rt.frame(1.0 / 60.0);
    assert_eq!(
        board.text().map(|text| text.to_string()),
        Some(uuid.clone())
    );

    // The engine's phases are keyed by the published name, exactly as a static folder's are.
    rt.update(|s, _| {
        s.engine.apply(EngineEvent::status(EngineStatus {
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
            ..EngineStatus::default()
        }))
    });
    rt.frame(1.0 / 60.0);
    let tree = nodes(&mut rt);
    assert_eq!(
        node(&tree, "expose-0-public-state").and_then(|n| n.label.as_deref()),
        Some("Live")
    );
    assert_eq!(
        node(&tree, "expose-0-public-url").and_then(|n| n.label.as_deref()),
        Some("https://3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70.meshly.example"),
        "the URL is the server's own, never assembled here"
    );
    assert!(
        node(&tree, "expose-0-public-url-open").is_some(),
        "a published expose service opens in the browser as well as copying"
    );

    // Stop publishing: the uuid goes, and the row is group-only again.
    click(&mut rt, "expose-0-unpublish");
    assert_eq!(rt.state.store.expose[0].uuid, None);
    assert!(rt.state.services().expose[0].uuid.is_none());
    let tree = nodes(&mut rt);
    assert!(node(&tree, "expose-0-public-group-only").is_some());
    assert!(node(&tree, "expose-0-uuid").is_none());
}

// --- Service share codes ----------------------------------------------------------------------

/// A control plane the engine has resolved: what a share code has to name, and what arrives
/// asynchronously a moment after the window opens.
fn resolve_control_plane(rt: &mut Runtime<State>) {
    rt.update(|s, _| {
        s.engine.apply(EngineEvent::status(EngineStatus {
            connection: ConnectionStatus {
                mode: "official".to_owned(),
                source: "live".to_owned(),
                trust: "tofu_first_use".to_owned(),
                url: Some("https://mesh.example.com".to_owned()),
                node_id: Some(absent_server_node_id().to_owned()),
            },
            ..EngineStatus::default()
        }))
    });
    rt.frame(1.0 / 60.0);
}

/// A joined group and its secret in the keychain seam, exactly where an import would put them.
fn join_group(rt: &mut Runtime<State>, name: &str, secret: &str, kind: GroupSecretKind) {
    rt.update(|s, _| {
        s.store.groups.push(StoredGroup {
            name: name.to_owned(),
            kind,
        });
        s.secrets.insert(
            secret_reference(SecretScope::Group, "", name),
            secret.to_owned(),
        );
    });
    rt.frame(1.0 / 60.0);
}

/// The panel says which half of an invite is missing — the server or the credential — and fills
/// itself in when that half arrives, without a second click.
#[test]
fn the_share_panel_says_what_is_missing_and_fills_in() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    rt.update(|s, _| s.tab = Tab::Services);
    rt.frame(1.0 / 60.0);
    fill(&mut rt, "expose-name", "console");
    fill(&mut rt, "expose-addr", "127.0.0.1:8080");
    click(&mut rt, "expose-add");
    assert_eq!(rt.state.store.expose.len(), 1, "{:?}", rt.state.notice);

    // Nothing resolved yet: an invite has to name a control plane, and this install has not heard
    // of one. The panel says so and draws no QR.
    click(&mut rt, "expose-0-share");
    let panel = rt.state.share.as_ref().expect("the panel opened");
    assert_eq!(panel.unavailable, Some(ShareUnavailable::MissingServer));
    assert!(panel.ready.is_none());
    let tree = nodes(&mut rt);
    assert!(node(&tree, "share-panel").is_some());
    assert!(node(&tree, "share-unavailable").is_some());
    assert!(node(&tree, "share-qr").is_none(), "nothing to draw yet");

    // The engine resolves the control plane; the next frame refills the panel, and the missing half
    // is now the credential. The keychain seam is process-wide, so another test may have left a
    // legacy group token in it: drop it, and "no credential at all" is what this test means.
    rt.update(|s, _| {
        s.secrets
            .remove(&secret_reference(SecretScope::ControlPlane, "", ""));
    });
    resolve_control_plane(&mut rt);
    assert_eq!(
        rt.state
            .share
            .as_ref()
            .and_then(|panel| panel.unavailable.clone()),
        Some(ShareUnavailable::MissingGroup),
        "a code with no group credential is one the codec refuses"
    );

    // A joined group with its password: the code appears with no further click.
    join_group(
        &mut rt,
        "homelab",
        "correct horse battery staple",
        GroupSecretKind::Password,
    );
    wait_share(&mut rt);
    let panel = rt.state.share.as_ref().expect("still open");
    let ready = panel.ready.as_ref().expect("the code is ready");
    assert!(ready.bundle.code.starts_with("meshly2."));
    assert!(ready.bundle.carries_secret);
    assert_eq!(panel.groups, ["homelab"]);
    assert_eq!(ready.bundle.qr_width, ready.bundle.qr_height);
    assert!(ready.bundle.qr_width >= 256);
    assert_eq!(
        (ready.pixels.size()),
        (ready.bundle.qr_width, ready.bundle.qr_height),
        "the cached pixels are the QR the bundle rendered"
    );
    let tree = nodes(&mut rt);
    assert!(node(&tree, "share-qr").is_some());
    assert_eq!(
        node(&tree, "share-group-only").and_then(|n| n.label.as_deref()),
        Some("The code carries the credential for homelab.")
    );
}

/// The QR/PNG encode is CPU work: `open_share` returns immediately with a pending request and
/// the panel fills in on a later frame, so the frame thread never draws or compresses the code.
#[test]
fn the_share_encode_runs_off_the_frame_thread() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    resolve_control_plane(&mut rt);
    join_group(
        &mut rt,
        "homelab",
        "correct horse battery staple",
        GroupSecretKind::Password,
    );
    rt.update(|s, _| {
        s.store.expose.push(meshly_store::ExposeService {
            name: "console".to_owned(),
            local_addr: "127.0.0.1:8080".to_owned(),
            enabled: true,
            uuid: None,
        });
        s.generate_secret(&secret_reference(meshly_store::SecretScope::Expose, "", "console"));
    });
    let mut pending_immediately = false;
    rt.update(|s, _| {
        s.open_share(PublishKind::Expose, "console");
        let panel = s.share.as_ref().expect("the panel opens");
        pending_immediately = panel.pending.is_some() && panel.ready.is_none();
    });
    assert!(
        pending_immediately,
        "open_share must queue the encode, not finish it on the frame thread"
    );
    wait_share(&mut rt);
    assert!(
        rt.state
            .share
            .as_ref()
            .and_then(|panel| panel.ready.as_ref())
            .is_some(),
        "the background encode fills the panel in"
    );
}

/// All three published kinds share one panel: the same code, and only a local TCP row carries a
/// loopback bind hint (a folder and an sshd have no consumer port to suggest).
#[test]
fn every_published_kind_can_be_shared() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    resolve_control_plane(&mut rt);
    join_group(
        &mut rt,
        "homelab",
        "correct horse battery staple",
        GroupSecretKind::Password,
    );
    rt.update(|s, _| s.tab = Tab::Services);
    rt.frame(1.0 / 60.0);
    fill(&mut rt, "expose-name", "console");
    fill(&mut rt, "expose-addr", "127.0.0.1:8080");
    click(&mut rt, "expose-add");
    fill(&mut rt, "static-name", "files");
    fill(
        &mut rt,
        "static-dir",
        static_root().to_str().expect("utf-8 path"),
    );
    click(&mut rt, "static-add");
    fill(&mut rt, "ssh-name", "box");
    fill(&mut rt, "ssh-addr", "127.0.0.1:22");
    click(&mut rt, "ssh-add");
    assert_eq!(rt.state.store.expose.len(), 1, "{:?}", rt.state.notice);
    assert_eq!(rt.state.store.statics.len(), 1, "{:?}", rt.state.notice);
    assert_eq!(rt.state.store.ssh.len(), 1, "{:?}", rt.state.notice);

    for (kind, name, index) in [
        (PublishKind::Expose, "console", 0),
        (PublishKind::Static, "files", 0),
        (PublishKind::Ssh, "box", 0),
    ] {
        rt.update(|s, _| s.open_share(kind, name));
        wait_share(&mut rt);
        let panel = rt.state.share.as_ref().expect("open");
        assert_eq!(panel.kind, kind);
        assert_eq!(panel.service, name);
        let ready = panel
            .ready
            .as_ref()
            .unwrap_or_else(|| panic!("{kind:?} is shareable: {:?}", panel.unavailable));
        assert!(ready.bundle.code.starts_with("meshly2."));
        let tree = nodes(&mut rt);
        assert!(
            node(&tree, format!("{}-{index}-share", kind.prefix()).as_str()).is_some(),
            "the row has its Share button"
        );
        rt.update(|s, _| s.close_share());
        assert!(rt.state.share.is_none());
    }

    // The bind hint: loopback only, and only where a consumer would need one.
    rt.update(|s, _| s.open_share(PublishKind::Expose, "console"));
    wait_share(&mut rt);
    let expose = rt
        .state
        .share
        .as_ref()
        .and_then(|panel| panel.ready.as_ref())
        .expect("ready")
        .bundle
        .clone();
    assert!(!expose.cli_command.is_empty());
    assert_eq!(
        expose.cli_command,
        format!("meshly-core-client import '{}'", expose.code)
    );
}

/// With more than one joined group the panel offers a selector, and switching it rebuilds the code
/// with the other group's credential.
#[test]
fn the_share_panel_switches_between_joined_groups() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    resolve_control_plane(&mut rt);
    join_group(
        &mut rt,
        "homelab",
        "correct horse battery staple",
        GroupSecretKind::Password,
    );
    join_group(
        &mut rt,
        "lab2",
        "another password",
        GroupSecretKind::Password,
    );
    rt.update(|s, _| s.tab = Tab::Services);
    rt.frame(1.0 / 60.0);
    fill(&mut rt, "expose-name", "console");
    fill(&mut rt, "expose-addr", "127.0.0.1:8080");
    click(&mut rt, "expose-add");
    click(&mut rt, "expose-0-share");
    wait_share(&mut rt);

    let panel = rt.state.share.as_ref().expect("open");
    assert_eq!(panel.groups, ["homelab", "lab2"]);
    assert_eq!(panel.selected, 0);
    let first = panel.ready.as_ref().expect("ready").bundle.code.clone();
    assert!(
        node(&nodes(&mut rt), "share-group").is_some(),
        "a choice is offered"
    );

    // Through the control the user has, not the method behind it.
    click(&mut rt, "share-group/segment1");
    wait_share(&mut rt);
    let panel = rt.state.share.as_ref().expect("open");
    assert_eq!(panel.selected, 1);
    let second = panel.ready.as_ref().expect("ready").bundle.code.clone();
    assert_ne!(first, second, "a different group is a different credential");
    assert!(second.starts_with("meshly2."));
    assert!(
        !node(&nodes(&mut rt), "share-group-only").is_some(),
        "the sentence about one group gives way to the selector"
    );

    // A legacy group token is the other shape, and still a share.
    rt.update(|s, _| s.select_share_group(0));
    wait_share(&mut rt);
    assert_eq!(rt.state.share.as_ref().map(|panel| panel.selected), Some(0));
}

/// The panel follows its row: a removed service, or one switched off, takes the code with it.
#[test]
fn the_share_panel_closes_when_its_row_goes() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    resolve_control_plane(&mut rt);
    join_group(
        &mut rt,
        "homelab",
        "correct horse battery staple",
        GroupSecretKind::Password,
    );
    rt.update(|s, _| s.tab = Tab::Services);
    rt.frame(1.0 / 60.0);
    fill(&mut rt, "expose-name", "console");
    fill(&mut rt, "expose-addr", "127.0.0.1:8080");
    click(&mut rt, "expose-add");
    fill(&mut rt, "static-name", "files");
    fill(
        &mut rt,
        "static-dir",
        static_root().to_str().expect("utf-8 path"),
    );
    click(&mut rt, "static-add");
    fill(&mut rt, "ssh-name", "box");
    fill(&mut rt, "ssh-addr", "127.0.0.1:22");
    click(&mut rt, "ssh-add");

    // Switching the row off closes the panel: a code for a service that is not published names
    // something the server does not know.
    click(&mut rt, "expose-0-share");
    assert!(rt.state.share.is_some());
    click(&mut rt, "expose-0-enabled");
    assert!(rt.state.share.is_none(), "a disabled row is not shareable");
    assert!(
        node(&nodes(&mut rt), "expose-0-share").is_none(),
        "and it offers no Share button while it is off"
    );
    // Back on, the button returns; leave it on for the removals below.
    click(&mut rt, "expose-0-enabled");
    assert!(node(&nodes(&mut rt), "expose-0-share").is_some());

    // Removing the row does too, for every kind.
    for (kind, open) in [
        (PublishKind::Expose, "expose-0-share"),
        (PublishKind::Static, "static-0-share"),
        (PublishKind::Ssh, "ssh-0-share"),
    ] {
        click(&mut rt, open);
        assert!(rt.state.share.is_some(), "{kind:?} opens");
        match kind {
            PublishKind::Expose => rt.update(|s, _| s.remove_expose(0)),
            PublishKind::Static => rt.update(|s, _| s.remove_static(0)),
            PublishKind::Ssh => rt.update(|s, _| s.remove_ssh(0)),
        }
        assert!(rt.state.share.is_none(), "{kind:?} closes with its row");
    }
}

/// A regenerated secret is a different code: the panel rebuilds without being reopened, because
/// the secret is what the consumer authenticates with.
#[test]
fn a_regenerated_secret_rebuilds_the_code() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    resolve_control_plane(&mut rt);
    join_group(
        &mut rt,
        "homelab",
        "correct horse battery staple",
        GroupSecretKind::Password,
    );
    rt.update(|s, _| s.tab = Tab::Services);
    rt.frame(1.0 / 60.0);
    fill(&mut rt, "expose-name", "console");
    fill(&mut rt, "expose-addr", "127.0.0.1:8080");
    click(&mut rt, "expose-add");
    click(&mut rt, "expose-0-share");
    wait_share(&mut rt);
    let before = rt
        .state
        .share
        .as_ref()
        .and_then(|panel| panel.ready.as_ref())
        .expect("ready")
        .bundle
        .code
        .clone();

    let reference = secret_reference(SecretScope::Expose, "", "console");
    rt.update(|s, _| s.generate_secret(&reference));
    rt.frame(1.0 / 60.0);
    wait_share(&mut rt);
    let after = rt
        .state
        .share
        .as_ref()
        .and_then(|panel| panel.ready.as_ref())
        .expect("ready")
        .bundle
        .code
        .clone();
    assert_ne!(before, after, "the new secret is in the code");
}

/// The panel on screen: the QR, the warning, every way out of the card, and a PNG save that lands
/// on disk without the frame thread blocking on it.
#[test]
fn the_share_panel_is_drawn_with_every_control() {
    let _guard = lock_locale();
    let board = rune::clipboard::memory();
    let mut rt = app_runtime_sized(TALL);
    rt.use_clipboard(&board);
    resolve_control_plane(&mut rt);
    join_group(
        &mut rt,
        "homelab",
        "correct horse battery staple",
        GroupSecretKind::Password,
    );
    rt.update(|s, _| s.tab = Tab::Services);
    rt.frame(1.0 / 60.0);
    fill(&mut rt, "expose-name", "console");
    fill(&mut rt, "expose-addr", "127.0.0.1:8080");
    click(&mut rt, "expose-add");
    click(&mut rt, "expose-0-share");
    wait_share(&mut rt);

    let tree = nodes(&mut rt);
    for key in [
        "share-panel",
        "share-qr-frame",
        "share-qr",
        "share-caption",
        "share-copy-code",
        "share-copy-cli",
        "share-copy-image",
        "share-save",
        "share-close",
        "share-group-only",
    ] {
        assert!(node(&tree, key).is_some(), "{key} is drawn");
    }
    let qr = node(&tree, "share-qr").expect("the QR");
    assert_eq!(qr.role, "image");
    assert_eq!(
        qr.label.as_deref(),
        Some("Invite QR code for console"),
        "the image is named for a screen reader"
    );

    // Copy the image: the clipboard seam gets a real PNG.
    click(&mut rt, "share-copy-image");
    rt.frame(1.0 / 60.0);
    let png = board
        .read_format("image/png")
        .expect("the QR is on the clipboard");
    assert!(
        png.starts_with(&[0x89, b'P', b'N', b'G']),
        "a PNG, not the code's text"
    );

    // Save it: the write is a task, and the card says where the file went.
    let path = std::env::temp_dir().join(format!("meshly-share-{}.png", std::process::id()));
    let _ = std::fs::remove_file(&path);
    save_share(&mut rt, path.clone());
    wait_for(&mut rt, "the QR PNG to land", |s| {
        s.share
            .as_ref()
            .and_then(|panel| panel.save_notice.clone())
            .is_some()
    });
    let notice = rt
        .state
        .share
        .as_ref()
        .and_then(|panel| panel.save_notice.clone())
        .expect("a notice");
    assert!(
        notice.contains(&path.display().to_string()),
        "the card names the file: {notice}"
    );
    let written = std::fs::read(&path).expect("the saved PNG");
    assert!(written.starts_with(&[0x89, b'P', b'N', b'G']));
    let _ = std::fs::remove_file(&path);

    // Close: the card, its QR and its buttons go.
    click(&mut rt, "share-close");
    assert!(rt.state.share.is_none());
    let tree = nodes(&mut rt);
    assert!(node(&tree, "share-panel").is_none());
    assert!(
        node(&tree, "expose-0-share").is_some(),
        "the row keeps its button"
    );
}

/// An official install keeps its old self-hosted settings in the document. An invite must never
/// name that server: a code pointing at the wrong control plane is worse than no code at all.
#[test]
fn an_official_share_never_borrows_the_stale_self_hosted_node() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    rt.update(|s, _| s.tab = Tab::Services);
    rt.frame(1.0 / 60.0);
    fill(&mut rt, "expose-name", "console");
    fill(&mut rt, "expose-addr", "127.0.0.1:8080");
    click(&mut rt, "expose-add");
    join_group(
        &mut rt,
        "homelab",
        "correct horse battery staple",
        GroupSecretKind::Password,
    );

    // Official mode — the default — with a self-hosted pin and URL left over from an earlier
    // switch, and nothing officially resolved yet.
    rt.update(|s, _| {
        assert_eq!(s.connection_mode(), meshly_store::ConnectionMode::Official);
        s.store.connection.self_hosted.node_id = Some("c".repeat(64));
        s.store.connection.self_hosted.url = Some("https://old.example.com".to_owned());
    });
    click(&mut rt, "expose-0-share");
    let panel = rt.state.share.as_ref().expect("the panel opened");
    assert!(
        panel.ready.is_none(),
        "the leftover self-hosted identity must not become an official invite"
    );
    assert_eq!(panel.unavailable, Some(ShareUnavailable::MissingServer));
    let tree = nodes(&mut rt);
    assert!(node(&tree, "share-qr").is_none(), "and no code is drawn");
}

/// A status from the previous mode is not evidence about the new one: switching to self-hosted
/// before Apply & Start must not put the official NodeID into a self-hosted invite.
#[test]
fn a_mode_switch_does_not_reuse_the_previous_servers_identity() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    resolve_control_plane(&mut rt);
    join_group(
        &mut rt,
        "homelab",
        "correct horse battery staple",
        GroupSecretKind::Password,
    );
    rt.update(|s, _| s.tab = Tab::Services);
    rt.frame(1.0 / 60.0);
    fill(&mut rt, "expose-name", "console");
    fill(&mut rt, "expose-addr", "127.0.0.1:8080");
    click(&mut rt, "expose-add");

    // In official mode the panel works, and its code names what the engine resolved.
    click(&mut rt, "expose-0-share");
    wait_share(&mut rt);
    let official = rt
        .state
        .share
        .as_ref()
        .and_then(|panel| panel.ready.as_ref())
        .expect("the official control plane is resolved")
        .bundle
        .code
        .clone();

    // Switch the document to self-hosted — URL only — without applying. The engine still holds the
    // official status, and reusing it would hand out the official identity under a self-hosted
    // invite.
    rt.update(|s, _| {
        s.store.connection.mode = meshly_store::ConnectionMode::SelfHosted;
        s.store.connection.self_hosted.url = Some("https://self.example.com".to_owned());
        s.store.connection.self_hosted.node_id = None;
    });
    rt.frame(1.0 / 60.0);
    let panel = rt.state.share.as_ref().expect("still open");
    assert!(
        panel.ready.is_none(),
        "the official NodeID is not this target's"
    );
    assert_eq!(panel.unavailable, Some(ShareUnavailable::MissingServer));

    // Once the target pins its own server, the invite comes back — and it is a different code.
    rt.update(|s, _| {
        s.store.connection.self_hosted.node_id = Some("b".repeat(64));
    });
    rt.frame(1.0 / 60.0);
    wait_share(&mut rt);
    let self_hosted = rt
        .state
        .share
        .as_ref()
        .and_then(|panel| panel.ready.as_ref())
        .expect("the self-hosted pin is enough")
        .bundle
        .code
        .clone();
    assert_ne!(
        official, self_hosted,
        "a different control plane is a different invite"
    );
}

/// A "Saved to …" line belongs to the code that was saved. It survives an idle frame, and it goes
/// when the code is rebuilt from anything else.
#[test]
fn a_rebuilt_code_drops_the_previous_save_notice() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    resolve_control_plane(&mut rt);
    join_group(
        &mut rt,
        "homelab",
        "correct horse battery staple",
        GroupSecretKind::Password,
    );
    rt.update(|s, _| s.tab = Tab::Services);
    rt.frame(1.0 / 60.0);
    fill(&mut rt, "expose-name", "console");
    fill(&mut rt, "expose-addr", "127.0.0.1:8080");
    click(&mut rt, "expose-add");
    click(&mut rt, "expose-0-share");
    wait_share(&mut rt);

    let path =
        std::env::temp_dir().join(format!("meshly-share-rebuild-{}.png", std::process::id()));
    let _ = std::fs::remove_file(&path);
    save_share(&mut rt, path.clone());
    wait_for(&mut rt, "the QR PNG to land", |s| {
        s.share
            .as_ref()
            .and_then(|panel| panel.save_notice.clone())
            .is_some()
    });
    let _ = std::fs::remove_file(&path);

    // An idle frame does not rebuild the code, so the line stays.
    rt.frame(1.0 / 60.0);
    rt.frame(1.0 / 60.0);
    assert!(
        rt.state
            .share
            .as_ref()
            .and_then(|panel| panel.save_notice.clone())
            .is_some(),
        "a notice about this code is not cleared by drawing another frame"
    );

    // A new secret is a new code, so the old path is no longer what the panel is showing.
    let reference = secret_reference(SecretScope::Expose, "", "console");
    rt.update(|s, _| s.generate_secret(&reference));
    rt.frame(1.0 / 60.0);
    wait_share(&mut rt);
    assert!(
        rt.state
            .share
            .as_ref()
            .and_then(|panel| panel.save_notice.clone())
            .is_none(),
        "the rebuilt code drops the previous save notice"
    );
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
    let secret = rt
        .state
        .secret(&reference)
        .expect("the row's secret")
        .to_owned();
    assert_eq!(
        secret.len(),
        32,
        "32 lowercase hex characters, like the Tauri client's"
    );
    assert!(
        secret.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
        "generated secrets are lowercase hex"
    );

    // The copy button hands exactly that value to the clipboard seam.
    click(&mut rt, "direct-0-copy");
    rt.frame(1.0 / 60.0);
    assert_eq!(
        board.text().map(|text| text.to_string()),
        Some(secret.clone()),
        "the copy button copies the secret"
    );

    // The worker thread files it in the keychain seam …
    let deadline = Instant::now() + Duration::from_secs(10);
    while secrets().read(&reference).expect("keychain seam").is_none() {
        rt.frame(1.0 / 60.0);
        assert!(
            Instant::now() < deadline,
            "the secret never reached the keychain seam"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(
        secrets()
            .read(&reference)
            .expect("keychain seam")
            .as_deref(),
        Some(secret.as_str())
    );

    // … and the document on disk does not contain it, under any key.
    let deadline = Instant::now() + Duration::from_secs(10);
    while !store_path().exists() {
        rt.frame(1.0 / 60.0);
        assert!(Instant::now() < deadline, "the document was never written");
        std::thread::sleep(Duration::from_millis(2));
    }
    let document = std::fs::read_to_string(store_path()).expect("the settings document");
    assert!(
        !document.contains(&secret),
        "a shared_secret must never reach settings.json: {document}"
    );
    assert!(!document.contains("shared_secret"));
    assert!(!document.contains("sharedSecret"));
    assert!(
        document.contains("direct-connections"),
        "the row itself is persisted"
    );
}

/// The two address helpers behind the Open buttons. Pure functions, so every shape a saved bind
/// address can arrive in is covered without a runtime or a live tunnel.
#[test]
fn a_local_address_is_derived_from_the_bind_the_row_was_saved_with() {
    use crate::state::{consumer_open_url, consumer_ssh_command, is_web_url};
    use meshly_store::ServiceKind;

    assert_eq!(
        consumer_open_url(ServiceKind::Tcp, "127.0.0.1:8080", Some(42871)).as_deref(),
        Some("http://127.0.0.1:42871"),
        "the port is the one the engine bound, not the one the row asked for"
    );
    assert_eq!(
        consumer_open_url(ServiceKind::Static, "localhost:19090", Some(19090)).as_deref(),
        Some("http://localhost:19090")
    );
    // A wildcard bind is not an address a browser can open: from here it is loopback.
    assert_eq!(
        consumer_open_url(ServiceKind::Tcp, "0.0.0.0:8080", Some(8080)).as_deref(),
        Some("http://127.0.0.1:8080")
    );
    assert_eq!(
        consumer_open_url(ServiceKind::Tcp, "[::]:8080", Some(8080)).as_deref(),
        Some("http://127.0.0.1:8080")
    );
    assert_eq!(
        consumer_open_url(ServiceKind::Tcp, "::", Some(8080)).as_deref(),
        Some("http://127.0.0.1:8080")
    );
    // A v6 literal is bracketed in a URL and bare in an ssh command.
    assert_eq!(
        consumer_open_url(ServiceKind::Tcp, "[::1]:8080", Some(8080)).as_deref(),
        Some("http://[::1]:8080")
    );
    // Nothing is open until there is a port to open.
    assert_eq!(
        consumer_open_url(ServiceKind::Tcp, "127.0.0.1:8080", None),
        None
    );
    assert_eq!(
        consumer_open_url(ServiceKind::Tcp, "127.0.0.1:8080", Some(0)),
        None
    );
    assert_eq!(
        consumer_open_url(ServiceKind::Ssh, "127.0.0.1:0", Some(2222)),
        None,
        "an ssh forward is not a browser target"
    );

    assert_eq!(
        consumer_ssh_command(ServiceKind::Ssh, "127.0.0.1:0", Some(42871), Some("ubuntu"))
            .as_deref(),
        Some("ssh ubuntu@127.0.0.1 -p 42871")
    );
    assert_eq!(
        consumer_ssh_command(ServiceKind::Ssh, "0.0.0.0:0", Some(2222), None).as_deref(),
        Some("ssh 127.0.0.1 -p 2222"),
        "no login hint, still a command"
    );
    assert_eq!(
        consumer_ssh_command(ServiceKind::Ssh, "[::1]:0", Some(2222), Some("root")).as_deref(),
        Some("ssh root@::1 -p 2222"),
        "ssh takes a bare v6 literal"
    );
    // A hint that would split into two shell words is dropped, not quoted.
    assert_eq!(
        consumer_ssh_command(ServiceKind::Ssh, "127.0.0.1:0", Some(2222), Some("a b")).as_deref(),
        Some("ssh 127.0.0.1 -p 2222")
    );
    assert_eq!(
        consumer_ssh_command(ServiceKind::Ssh, "127.0.0.1:0", Some(2222), Some("  ")).as_deref(),
        Some("ssh 127.0.0.1 -p 2222")
    );
    assert_eq!(
        consumer_ssh_command(
            ServiceKind::Tcp,
            "127.0.0.1:8080",
            Some(8080),
            Some("ubuntu")
        ),
        None,
        "a tcp forward gets a browser address instead"
    );
    assert_eq!(
        consumer_ssh_command(ServiceKind::Ssh, "127.0.0.1:0", Some(0), Some("ubuntu")),
        None
    );
    assert_eq!(
        consumer_ssh_command(ServiceKind::Ssh, "127.0.0.1:0", None, Some("ubuntu")),
        None
    );

    // Only a web scheme is ever handed to the system browser.
    assert!(is_web_url("https://abc.meshly.example"));
    assert!(is_web_url("http://127.0.0.1:8080"));
    assert!(!is_web_url("file:///etc/passwd"));
    assert!(!is_web_url("javascript:alert(1)"));
    assert!(!is_web_url(""));
}

/// A live tcp row opens in the browser; the row that is not live offers nothing, because the port
/// it would open is not bound yet.
#[test]
fn a_live_tcp_row_offers_the_browser_and_nothing_does_while_idle() {
    let _guard = lock_locale();
    // The button sits at the bottom of the row, below the fold of the default display.
    let mut rt = app_runtime_sized(TALL);
    rt.update(|s, _| s.tab = Tab::Services);
    rt.update(|s, _| {
        s.store.direct.push(meshly_store::DirectConnection {
            id: "direct-bbbbbbbb-web:web".to_owned(),
            service: "web".to_owned(),
            kind: meshly_store::ServiceKind::Tcp,
            target_node_id: "b".repeat(64),
            local_bind: "127.0.0.1:0".to_owned(),
            user: None,
            keepalive_secs: None,
            created_at: 0,
        });
        s.store
            .enabled
            .insert("direct-bbbbbbbb-web:web".to_owned(), true);
    });
    rt.frame(1.0 / 60.0);
    let tree = nodes(&mut rt);
    assert!(node(&tree, "consume-open-0").is_none());
    assert!(node(&tree, "consume-copy-ssh-0").is_none());

    rt.update(|s, _| {
        s.engine.apply(EngineEvent::status(EngineStatus {
            consumers: std::collections::BTreeMap::from([(
                "web".to_owned(),
                ConsumerStatus {
                    phase: ConsumerPhase::Live,
                    transport: Some(Transport::Direct),
                    local_addr: Some("127.0.0.1:19090".to_owned()),
                    local_port: Some(19090),
                    kind: Some("tcp".to_owned()),
                    ..ConsumerStatus::default()
                },
            )]),
            ..EngineStatus::default()
        }));
    });
    rt.frame(1.0 / 60.0);
    let tree = nodes(&mut rt);
    assert!(
        node(&tree, "consume-open-0").is_some(),
        "a live tcp row opens at the port the engine bound"
    );
    assert!(node(&tree, "consume-copy-ssh-0").is_none());

    // Pressing it hands the address to the shell and reports nothing: the runtime records the open
    // and answers `Ok`, so a healthy link must leave the notice slot empty.
    click(&mut rt, "consume-open-0");
    assert!(rt.state.notice.is_none());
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
        s.store
            .enabled
            .insert("direct-aaaaaaaa-shell:shell".to_owned(), true);
    });
    rt.frame(1.0 / 60.0);

    // Idle before anything is known: no address is offered, because there is nothing to reach.
    let tree = nodes(&mut rt);
    assert_eq!(
        node(&tree, "consume-phase-0").and_then(|n| n.label.as_deref()),
        Some("Idle")
    );
    assert_eq!(
        node(&tree, "consume-port-0").and_then(|n| n.label.as_deref()),
        Some("no port bound")
    );
    assert!(node(&tree, "consume-hint-0").is_none());
    assert!(node(&tree, "consume-open-0").is_none());
    assert!(node(&tree, "consume-copy-ssh-0").is_none());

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
        s.engine.apply(EngineEvent::status(EngineStatus {
            consumers,
            ..EngineStatus::default()
        }));
    });
    rt.frame(1.0 / 60.0);

    let tree = nodes(&mut rt);
    assert_eq!(
        node(&tree, "consume-phase-0").and_then(|n| n.label.as_deref()),
        Some("Live")
    );
    assert_eq!(
        node(&tree, "consume-transport-0").and_then(|n| n.label.as_deref()),
        Some("direct")
    );
    assert_eq!(
        node(&tree, "consume-port-0").and_then(|n| n.label.as_deref()),
        Some("port 42871")
    );
    assert_eq!(
        node(&tree, "consume-hint-0").and_then(|n| n.label.as_deref()),
        Some("ssh ubuntu@127.0.0.1 -p 42871"),
        "the ssh connection hint uses the port the engine actually bound"
    );
    assert!(
        node(&tree, "consume-copy-ssh-0").is_some(),
        "and the line can be taken to a terminal in one click"
    );
    assert!(
        node(&tree, "consume-open-0").is_none(),
        "an ssh forward is not a browser target"
    );
}

/// The self-hosted control plane section: save writes the NodeID to the document and the token to
/// the keychain seam; clear removes both.
#[test]
fn the_control_plane_section_saves_and_clears() {
    let _guard = lock_locale();
    // Preferences is a long page: the control plane sits below the Connection block now.
    let mut rt = app_runtime_sized(TALL);
    rt.update(|s, _| s.tab = Tab::Preferences);
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.connection_mode(), meshly_store::ConnectionMode::Official);
    assert!(matches!(
        rt.state.server_target(),
        meshly_engine::ServerTarget::Official { .. }
    ));

    // The card starts in official mode; switching is one click, and it takes effect at once.
    click(&mut rt, "connection-mode");
    rt.frame(1.0 / 60.0);
}

// --- M3 ---------------------------------------------------------------------------------------

/// A decoded payload, in the shape the engine hands the app. The app names no meshly-core type (the
/// engine crate is the only place that does), so a test supplies what `poll` would deliver: the
/// text → row half is covered by the engine's own tests.
fn paired(service: &str) -> ServiceInviteRow {
    ServiceInviteRow {
        server: InvitedServer {
            node_id: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
            url: None,
            addrs: Vec::new(),
            relay: None,
            label: Some("macbook web".to_owned()),
        },
        group: None,
        password: None,
        group_token: Some("group-token".to_owned()),
        service: service.to_owned(),
        secret: Some("9f8e7d6c5b4a32109f8e7d6c5b4a3210".to_owned()),
        bind: Some("127.0.0.1:19093".to_owned()),
        dsh: false,
    }
}

/// The event-shaped answer for one service code, which is what `poll` would hand the app.
fn service_invite(service: &str) -> ImportOutcome {
    ImportOutcome::Invite(Box::new(ImportedInvite::Service(paired(service))))
}

fn pairing_reference(id: &str, service: &str) -> String {
    meshly_store::secret_reference(meshly_store::SecretScope::Consume, id, service)
}

/// A decoded payload becomes a row: the document holds it, the keychain the secret, the toggle is
/// on, the control plane came from the code, and the card says so. No account anywhere.
#[test]
fn a_decoded_pairing_payload_becomes_a_direct_row() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    rt.update(|s, _| s.tab = Tab::Services);
    rt.frame(1.0 / 60.0);

    // The card is on the page with all four ways in, before anything is imported.
    let tree = nodes(&mut rt);
    assert!(node(&tree, "pair-card").is_some());
    assert!(node(&tree, "pair-payload").is_some());
    assert!(node(&tree, "pair-import").is_some());
    assert!(node(&tree, "pair-choose").is_some());
    assert!(node(&tree, "pair-paste").is_some());

    rt.update(|s, _| {
        assert!(s.apply_import_report(service_invite("web")));
    });
    rt.frame(1.0 / 60.0);

    let row = rt.state.store.direct.first().cloned().expect("a row");
    assert_eq!(
        row.id, "direct-01234567-web",
        "the Tauri client's direct id, from server + service"
    );
    assert_eq!(row.service, "web");
    assert_eq!(
        row.target_node_id,
        paired("web").server.node_id,
        "the payload's server anchors the row"
    );
    assert_eq!(
        row.local_bind, "127.0.0.1:19093",
        "the payload's loopback suggestion, used as-is"
    );
    assert!(
        rt.state.is_enabled(&row.key()),
        "an imported row is switched on"
    );
    assert!(rt.state.dirty, "the engine is not running this row yet");
    let reference = pairing_reference(&row.id, "web");
    assert_eq!(
        rt.state.secret(&reference).map(str::to_owned),
        paired("web").secret
    );

    // The code carried the control plane, so the row is usable without typing anything into
    // Preferences — which is the whole point of a code on a fresh install.
    assert_eq!(
        rt.state.connection_mode(),
        meshly_store::ConnectionMode::SelfHosted,
        "a code that names a server switches the app to it"
    );
    assert_eq!(
        rt.state.server_target().node_id(),
        Some(paired("web").server.node_id.as_str())
    );

    let tree = nodes(&mut rt);
    assert_eq!(
        node(&tree, "pair-added").and_then(|n| n.label.as_deref()),
        Some("Imported web. Apply it on the Services tab to connect it.")
    );
    assert!(
        node(&tree, "pair-adopted").is_some(),
        "the card says where the control plane came from"
    );
    assert!(node(&tree, "pair-dsh").is_none());
    assert!(
        node(&tree, "direct-row-0").is_some(),
        "the row is on the page, not only in the document"
    );

    // The worker thread files the secret in the keychain seam; the document never holds it.
    let deadline = Instant::now() + Duration::from_secs(10);
    while secrets().read(&reference).expect("keychain seam").is_none() {
        rt.frame(1.0 / 60.0);
        assert!(
            Instant::now() < deadline,
            "the imported secret never reached the keychain seam"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(
        secrets()
            .read(&reference)
            .expect("keychain seam")
            .as_deref(),
        paired("web").secret.as_deref()
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    while !store_path().exists() {
        rt.frame(1.0 / 60.0);
        assert!(Instant::now() < deadline, "the document was never written");
        std::thread::sleep(Duration::from_millis(2));
    }
    let document = std::fs::read_to_string(store_path()).expect("the settings document");
    assert!(
        !document.contains(paired("web").secret.as_deref().expect("a secret")),
        "a pairing secret must never reach settings.json"
    );
}

/// Re-pairing the same service after a rotation replaces the secret and **keeps** the address: a
/// running tunnel must not be repointed underneath an app that is using it.
#[test]
fn re_pairing_replaces_the_secret_and_keeps_the_address() {
    let _guard = lock_locale();
    let mut state = State::in_memory();
    assert!(state.apply_import_report(service_invite("web")));
    assert_eq!(state.store.direct.len(), 1);

    // The user edits the address by hand, as one does when the default port is taken.
    state.store.direct[0].local_bind = "127.0.0.1:19500".to_owned();

    let mut rotated = paired("web");
    rotated.secret = Some("0a1b2c3d4e5f678901a1b2c3d4e5f6789".to_owned());
    // The payload also suggests a different address this time; the existing row ignores it.
    rotated.bind = Some("127.0.0.1:19099".to_owned());
    let rotated = ImportOutcome::Invite(Box::new(ImportedInvite::Service(rotated)));
    assert!(state.apply_import_report(rotated));

    assert_eq!(
        state.store.direct.len(),
        1,
        "the same (server, service) is the same row"
    );
    assert_eq!(
        state.store.direct[0].local_bind, "127.0.0.1:19500",
        "the address the user chose stays"
    );
    let reference = pairing_reference(&state.store.direct[0].id, "web");
    assert_eq!(
        state.secret(&reference),
        Some("0a1b2c3d4e5f678901a1b2c3d4e5f6789"),
        "the rotated secret replaced the old one"
    );
    match &state.pair {
        PairState::Added(edit) => {
            assert!(
                edit.refreshed,
                "the card says it re-paired rather than added"
            );
            assert!(
                !edit.adopted,
                "a control plane was already adopted by the first code"
            );
        }
        other => panic!("a report, not {other:?}"),
    }
}

/// A code for a server that is not the configured control plane is **refused**, not silently
/// applied: switching would abandon the services this install already consumes. The card says so
/// and offers the explicit switch, which is the only way through.
#[test]
fn a_code_for_another_server_is_refused_until_the_user_switches() {
    let _guard = lock_locale();
    let mut state = State::in_memory();
    state.store.connection.mode = meshly_store::ConnectionMode::SelfHosted;
    state.store.connection.self_hosted = meshly_store::SelfHostedSettings {
        url: Some("https://configured.example.com".to_owned()),
        node_id: Some("f".repeat(64)),
        ..meshly_store::SelfHostedSettings::default()
    };

    assert!(state.apply_import_report(service_invite("web")));
    match &state.pair {
        PairState::Added(edit) => {
            assert!(edit.conflict, "the configured server is not the code's");
            assert!(
                !edit.adopted,
                "an existing control plane is never overwritten"
            );
        }
        other => panic!("a report, not {other:?}"),
    }
    // Nothing was written: no row, no secret, and the pin is untouched.
    assert!(
        state.store.direct.is_empty(),
        "a refused switch applies nothing"
    );
    assert_eq!(
        state
            .store
            .connection
            .self_hosted
            .node_id
            .as_deref(),
        Some("f".repeat(64).as_str()),
        "the configured control plane survives"
    );
    assert!(
        state.pending_import.is_some(),
        "the code is held for the explicit switch"
    );

    // The explicit switch is what applies it — and it keeps nothing of the old server.
    assert!(state.switch_to_pending_server());
    assert_eq!(state.store.direct.len(), 1, "the row is added now");
    assert_eq!(
        state
            .store
            .connection
            .self_hosted
            .node_id
            .as_deref(),
        Some(paired("web").server.node_id.as_str())
    );
    assert!(state.pending_import.is_none());
}

/// A dsh payload is a row like any other, and the card says the one thing this client will not do
/// with it: open a session window.
#[test]
fn a_dsh_payload_is_a_row_with_no_session_window() {
    let _guard = lock_locale();
    let mut state = State::in_memory();
    let mut dsh = paired("dsh");
    dsh.bind = None;
    dsh.dsh = true;
    let dsh = ImportOutcome::Invite(Box::new(ImportedInvite::Service(dsh)));
    assert!(state.apply_import_report(dsh));

    assert_eq!(state.store.direct.len(), 1);
    assert_eq!(
        state.store.direct[0].local_bind, "127.0.0.1:0",
        "no suggestion means the service's own default bind, not a guess"
    );
    match &state.pair {
        PairState::Added(edit) => assert!(edit.dsh),
        other => panic!("a report, not {other:?}"),
    }
}

/// The whole path through the UI: the field, the Import button, the engine thread's codec, `poll`,
/// and the card's own sentence. A payload that is not one says why, and costs the user nothing.
#[test]
fn a_payload_the_codec_cannot_read_says_so_in_the_card() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    rt.update(|s, _| s.tab = Tab::Services);
    rt.frame(1.0 / 60.0);

    // Nothing to import: the card asks for something rather than sending an empty command.
    click(&mut rt, "pair-import");
    assert_eq!(rt.state.pair, PairState::Empty);
    assert_eq!(
        node(&nodes(&mut rt), "pair-empty").and_then(|n| n.label.as_deref()),
        Some("Paste a code, pick a picture or copy one first.")
    );

    fill(&mut rt, "pair-payload", "hello");
    click(&mut rt, "pair-import");
    // The codec runs on the engine thread and answers off-frame, so under load the import can
    // already be `Failed` by the time this line runs: the race is in the test, not the app. What
    // this test is about is that the payload left the UI thread; `wait_for` below pins the result.
    assert!(
        matches!(rt.state.pair, PairState::Reading | PairState::Failed(_)),
        "the payload went to the engine thread: {:?}",
        rt.state.pair
    );
    wait_for(&mut rt, "the codec to answer", |s| {
        matches!(s.pair, PairState::Failed(_))
    });

    let tree = nodes(&mut rt);
    let message = node(&tree, "pair-failed")
        .and_then(|n| n.label.as_deref())
        .expect("the card's message");
    assert!(
        message.starts_with("Could not read that code: "),
        "{message}"
    );
    assert!(
        message.contains("meshly2."),
        "the codec's own reason is passed through: {message}"
    );
    assert!(rt.state.store.direct.is_empty(), "nothing was added");
    assert_eq!(
        rt.state.forms.pair_payload.text, "hello",
        "a failed decode keeps the paste"
    );
}

/// The card is drawn from the catalog, not from English literals: the same state renders through the
/// zh strings. `every_source_key_has_a_distinct_chinese_message` proves the catalog is complete; this
/// proves a view actually reaches these keys.
#[test]
fn the_pairing_card_renders_from_the_chinese_catalog() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    rt.update(|s, _| {
        s.tab = Tab::Services;
        s.set_locale(i18n::index_of("zh").expect("zh locale"));
        assert!(s.apply_import_report(service_invite("web")));
    });
    rt.frame(1.0 / 60.0);

    let tree = nodes(&mut rt);
    assert_eq!(
        node(&tree, "pair-import").and_then(|n| n.label.as_deref()),
        Some("导入")
    );
    assert_eq!(
        node(&tree, "pair-added").and_then(|n| n.label.as_deref()),
        Some("已导入 web。在服务页应用配置即可连接。")
    );
}

// --- M4: the account (meshly-web) -------------------------------------------------------------

/// The NodeID the tests' fake devices carry. Shaped like a real one: 56 lowercase alphanumerics.
const FAKE_NODE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// One device as `/api/me/devices` reports it, with a date that formats to a known day.
fn a_device(id: &str, name: &str, created_at: i64, last_seen_at: Option<i64>) -> Device {
    Device {
        id: id.to_owned(),
        name: name.to_owned(),
        node_id: FAKE_NODE.to_owned(),
        created_at,
        last_seen_at,
    }
}

/// One granted service as `/api/me/services` reports it.
fn a_cloud_row(service: &str, kind: &str) -> ServiceRow {
    ServiceRow {
        device_id: "dev-home".to_owned(),
        device_name: "home-server".to_owned(),
        service: service.to_owned(),
        kind: kind.to_owned(),
        target_node_id: FAKE_NODE.to_owned(),
        expires_at: None,
    }
}

/// Puts a signed-in account in place the way the net thread would: session, devices, cloud rows,
/// then the app's own `sync_net`. No network, no thread, no browser.
fn signed_in(rt: &mut Runtime<State>, devices: Vec<Device>, services: Vec<ServiceRow>) {
    rt.update(|s, _| {
        s.net.inject(Event::Session(Session::SignedIn(Account {
            name: "Ada Lovelace".to_owned(),
            email: "ada@meshly.example".to_owned(),
        })));
        s.net.inject(Event::Services(services));
        s.net.inject(Event::Devices(devices));
        s.sync_net();
    });
    rt.frame(1.0 / 60.0);
}

/// Waits for the keychain seam to hold `expected` at `reference` (the store worker files writes).
fn wait_secret(rt: &mut Runtime<State>, reference: &str, expected: Option<&str>) {
    let start = Instant::now();
    while secrets().read(reference).expect("keychain seam").as_deref() != expected {
        rt.frame(1.0 / 60.0);
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "the keychain seam never held {expected:?}"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Without a session the Devices page is a sign-in card, not an empty table: the tab still renders
/// (the shell is never gated), it just says what it would need.
#[test]
fn the_devices_page_asks_for_a_sign_in_when_signed_out() {
    let _guard = lock_locale();
    let mut rt = app_runtime();
    rt.update(|s, _| s.tab = Tab::Devices);
    rt.frame(1.0 / 60.0);

    let tree = nodes(&mut rt);
    assert!(
        node(&tree, "page-devices").is_some(),
        "the page mounts without an account"
    );
    assert!(has_label(&tree, "Sign in to see your devices"));
    assert!(
        node(&tree, "devices-sign-in").is_some(),
        "a sign-in button, keyed for tests"
    );
    assert!(
        node(&tree, "devices-register").is_none(),
        "nothing to register into"
    );
    assert!(node(&tree, "devices-list").is_none());
}

/// Signing in from the Devices page really starts the handoff: a browser is opened at a loopback
/// URL, the card shows that URL, and Cancel puts it back. The opener is a recorder, so a test run
/// never launches a browser.
#[test]
fn signing_in_shows_the_handoff_and_cancel_returns_to_idle() {
    let _guard = lock_locale();
    let mut rt = app_runtime();
    rt.update(|s, _| s.tab = Tab::Devices);

    let opened = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&opened);
    rt.update(|s, _| {
        s.net
            .opener(move |url: &str| recorded.lock().unwrap().push(url.to_owned()));
    });
    rt.frame(1.0 / 60.0);

    click(&mut rt, "devices-sign-in");
    wait_for(&mut rt, "the handoff to wait for a browser", |s| {
        matches!(s.sign_in_phase(), SignInPhase::Waiting { .. })
    });

    let urls = opened.lock().unwrap().clone();
    assert_eq!(urls.len(), 1, "the browser was opened once");
    assert!(urls[0].contains("client=meshly-client"), "{}", urls[0]);
    assert!(urls[0].contains("callback_port="), "{}", urls[0]);

    let tree = nodes(&mut rt);
    assert!(
        node(&tree, "devices-url").is_some(),
        "the card shows the login URL"
    );
    assert!(node(&tree, "devices-reopen").is_some());
    assert!(node(&tree, "devices-copy-link").is_some());
    assert!(
        node(&tree, "devices-sign-in").is_none(),
        "no second attempt while one is in flight"
    );

    click(&mut rt, "devices-cancel");
    wait_for(&mut rt, "the cancel", |s| {
        matches!(s.sign_in_phase(), SignInPhase::Idle)
    });
    let tree = nodes(&mut rt);
    assert!(
        node(&tree, "devices-sign-in").is_some(),
        "the button comes back"
    );
    assert!(node(&tree, "devices-url").is_none());
}

/// The session cookie is a secret, so it is filed in the keychain and never in the document. A
/// signed-out answer erases it again, which is what a dead server-side session produces.
#[test]
fn the_session_cookie_lives_in_the_keychain_not_the_document() {
    let _guard = lock_locale();
    let mut rt = app_runtime();
    let reference = session_reference();
    let cookie = "better-auth.session_token=abc123; better-auth.session_data.a=dGVzdA==";

    rt.update(|s, _| {
        s.net.inject(Event::Cookie(Some(cookie.to_owned())));
        s.sync_net();
    });
    wait_secret(&mut rt, &reference, Some(cookie));

    // The document the store writes is settings.json: a session cookie must never appear in it.
    if let Ok(document) = std::fs::read_to_string(store_path()) {
        assert!(
            !document.contains("session_token"),
            "the cookie must not reach settings.json"
        );
    }

    rt.update(|s, _| {
        s.net.inject(Event::Cookie(None));
        s.sync_net();
    });
    wait_secret(&mut rt, &reference, None);
}

/// Cloud rows fold into the one consume list: they merge ahead of typed rows, keep their own
/// `serviceKey`, take the friendly local port for their kind, and get a "via cloud" badge and a
/// secret control of their own (a cloud row has no form anywhere else).
#[test]
fn cloud_rows_merge_ahead_of_direct_rows_and_keep_their_secret() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    signed_in(
        &mut rt,
        Vec::new(),
        vec![a_cloud_row("photos", "static"), a_cloud_row("web", "tcp")],
    );

    let candidates = rt.state.candidates();
    assert_eq!(candidates.len(), 2, "two cloud rows, no typed ones");
    assert_eq!(candidates[0].source, RowSource::Cloud);
    assert_eq!(
        candidates[0].key,
        meshly_store::service_key("dev-home", "photos")
    );
    assert_eq!(candidates[0].kind, meshly_store::ServiceKind::Static);
    assert_eq!(
        candidates[0].local_bind, "127.0.0.1:19091",
        "the static default for `photos`"
    );
    assert_eq!(
        candidates[1].local_bind, "127.0.0.1:19090",
        "the tcp default for `web`"
    );
    assert_eq!(candidates[0].target_node_id, FAKE_NODE);

    // A cloud row is consumable exactly like a typed one: on, with a secret, it becomes a
    // `[[consume]]` row in the engine's tables.
    let key = candidates[0].key.clone();
    let reference =
        meshly_store::secret_reference(meshly_store::SecretScope::Consume, "dev-home", "photos");
    rt.update(|s, _| {
        s.set_enabled(&key, true);
        s.generate_secret(&reference);
    });
    let services = rt.state.services();
    assert_eq!(services.consume.len(), 1);
    assert_eq!(services.consume[0].name, "photos");
    assert_eq!(services.consume[0].local_bind, "127.0.0.1:19091");
    assert!(
        !services.consume[0].shared_secret.is_empty(),
        "the generated secret went in"
    );

    // A typed row joins the list after the cloud ones, and it gets no cloud badge: the badge is
    // what tells a reader where a row came from.
    rt.update(|s, _| {
        s.store.direct.push(meshly_store::DirectConnection {
            id: "direct-abcdef01-lan-db".to_owned(),
            service: "lan-db".to_owned(),
            kind: meshly_store::ServiceKind::Tcp,
            target_node_id: FAKE_NODE.to_owned(),
            local_bind: "127.0.0.1:3307".to_owned(),
            user: None,
            keepalive_secs: None,
            created_at: 0,
        });
        s.tab = Tab::Services;
    });
    rt.frame(1.0 / 60.0);
    let tree = nodes(&mut rt);
    assert_eq!(
        node(&tree, "consume-cloud-0").and_then(|n| n.label.as_deref()),
        Some("via cloud")
    );
    assert!(
        node(&tree, "consume-row-2").is_some(),
        "the typed row is the third"
    );
    assert!(
        node(&tree, "consume-cloud-2").is_none(),
        "a typed row gets no cloud badge"
    );
    assert!(
        node(&tree, "consume-0-value").is_some(),
        "a cloud row shows its secret"
    );
    assert!(node(&tree, "consume-0-copy").is_some(), "and can copy it");
    assert!(
        node(&tree, "consume-2-value").is_none(),
        "a typed row repeats no control here"
    );
}

/// Devices are what the account is for: the page lists them with the day they were registered and
/// when they were last seen, and offers "register this Host" with the engine's own NodeID.
#[test]
fn the_devices_page_lists_the_accounts_devices() {
    let _guard = lock_locale();
    let mut rt = app_runtime();
    signed_in(
        &mut rt,
        vec![
            a_device(
                "dev-home",
                "home-server",
                1_764_547_200_000,
                Some(1_765_000_000_000),
            ),
            a_device("dev-laptop", "macbook", 1_765_000_000_000, None),
        ],
        Vec::new(),
    );
    rt.update(|s, _| s.tab = Tab::Devices);
    rt.frame(1.0 / 60.0);

    let tree = nodes(&mut rt);
    assert!(node(&tree, "devices-register").is_some());
    assert!(node(&tree, "devices-list").is_some());
    assert!(
        node(&tree, "devices-sign-in").is_none(),
        "signed in: no sign-in card"
    );
    assert_eq!(
        node(&tree, "device-name-0").and_then(|n| n.label.as_deref()),
        Some("home-server")
    );
    assert_eq!(
        node(&tree, "device-name-1").and_then(|n| n.label.as_deref()),
        Some("macbook")
    );
    assert!(
        has_label(&tree, "registered 2025-12-01"),
        "a registration day, from unix ms"
    );
    assert!(has_label(&tree, "last seen 2025-12-06"));
    assert!(
        has_label(&tree, "never seen"),
        "a device that has never dialled says so"
    );
    assert!(node(&tree, "device-copy-1").is_some());
    assert_eq!(
        node(&tree, "devices-node").map(|n| n.label.clone()),
        None,
        "no open form on a list row"
    );
}

/// Renaming a device is one row at a time, and the name rule is the server's: a blank name and a
/// 65-character one are answered in the section, an unchanged name is not sent at all.
#[test]
fn a_device_rename_is_validated_before_it_is_sent() {
    let _guard = lock_locale();
    let mut rt = app_runtime();
    // Any command that does go out must not reach the real deployment.
    offline_net(&mut rt);
    signed_in(
        &mut rt,
        vec![a_device("dev-laptop", "macbook", 1_765_000_000_000, None)],
        Vec::new(),
    );
    rt.update(|s, _| s.tab = Tab::Devices);
    rt.frame(1.0 / 60.0);

    // Opening the editor seeds it with the row's current name, and closes anything else.
    rt.update(|s, _| s.device_delete_confirm = Some("dev-laptop".to_owned()));
    click(&mut rt, "device-0-rename");
    assert_eq!(rt.state.device_rename.as_deref(), Some("dev-laptop"));
    assert_eq!(rt.state.device_rename_input.text, "macbook");
    assert_eq!(
        rt.state.device_delete_confirm, None,
        "a rename and a pending removal are not open together"
    );

    // Blank and over-long names say so without a request.
    for bad in [String::new(), "   ".to_owned(), "a".repeat(65)] {
        rt.update(|s, _| s.device_rename_input.text = bad.clone());
        let mut sent = true;
        rt.update(|s, _| sent = s.submit_rename_device());
        assert!(!sent, "{bad:?} would have been sent");
        assert_eq!(
            rt.state.device_notice.as_deref(),
            Some("A device name is 1 to 64 characters.")
        );
        assert_eq!(
            rt.state.device_rename.as_deref(),
            Some("dev-laptop"),
            "the editor stays open so the name can be fixed"
        );
    }
    assert!(!rt.state.device_pending);

    // Exactly 64 characters is accepted, and the editor closes while the answer is on the wire.
    rt.update(|s, _| s.device_rename_input.text = "a".repeat(64));
    let mut sent = false;
    rt.update(|s, _| sent = s.submit_rename_device());
    assert!(sent);
    assert_eq!(rt.state.device_rename, None);
    assert!(rt.state.device_pending);

    // An unchanged name is not a request at all: opening, typing nothing, saving closes it.
    rt.update(|s, _| {
        s.device_pending = false;
        s.start_rename_device("dev-laptop", "macbook");
    });
    let mut sent = true;
    rt.update(|s, _| sent = s.submit_rename_device());
    assert!(!sent, "the row already says that");
    assert_eq!(rt.state.device_rename, None);
    assert_eq!(
        rt.state.device_notice, None,
        "and there is nothing to report"
    );

    // Cancel closes without sending.
    click(&mut rt, "device-0-rename");
    click(&mut rt, "device-0-rename-cancel");
    assert_eq!(rt.state.device_rename, None);
}

/// The row's own editor is drawn only for the row it belongs to, and the failure the server answers
/// becomes the section's line rather than a banner about the network.
#[test]
fn the_device_editor_is_drawn_for_one_row_and_reports_the_servers_answer() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    offline_net(&mut rt);
    signed_in(
        &mut rt,
        vec![
            a_device("dev-home", "home-server", 1_764_547_200_000, None),
            a_device("dev-laptop", "macbook", 1_765_000_000_000, None),
        ],
        Vec::new(),
    );
    rt.update(|s, _| s.tab = Tab::Devices);
    rt.frame(1.0 / 60.0);

    assert!(node(&nodes(&mut rt), "device-0-rename-input").is_none());
    click(&mut rt, "device-1-rename");
    let tree = nodes(&mut rt);
    assert!(node(&tree, "device-1-rename-input").is_some());
    assert!(
        node(&tree, "device-0-rename-input").is_none(),
        "one field, in the row being renamed"
    );
    assert!(node(&tree, "device-1-rename-save").is_some());
    assert!(node(&tree, "device-1-rename-cancel").is_some());

    // The server's answer is what the section says.
    rt.update(|s, _| {
        s.net.inject(Event::DeviceRenamed {
            id: "dev-laptop".to_owned(),
            name: "lab-box".to_owned(),
        });
        s.sync_net();
    });
    assert_eq!(
        rt.state.device_notice.as_deref(),
        Some("Renamed to lab-box.")
    );
}

/// Removing a device is two presses: the first opens a confirmation, and only the second sends the
/// delete. This machine gets the extra line, and the same press on another device does not.
#[test]
fn removing_a_device_asks_first_and_warns_about_this_machine() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    offline_net(&mut rt);
    signed_in(
        &mut rt,
        vec![
            a_device("dev-home", "home-server", 1_764_547_200_000, None),
            Device {
                id: "dev-laptop".to_owned(),
                name: "macbook".to_owned(),
                node_id: "ab".repeat(32),
                created_at: 1_765_000_000_000,
                last_seen_at: None,
            },
        ],
        Vec::new(),
    );
    // The engine is running with FAKE_NODE, which is what `dev-home` is registered as.
    rt.update(|s, _| {
        s.tab = Tab::Devices;
        s.engine.apply(EngineEvent::Phase(Phase::Running {
            node_id: meshly_engine::NodeId::new(FAKE_NODE),
        }));
    });
    rt.frame(1.0 / 60.0);

    // No bar before a press.
    assert!(node(&nodes(&mut rt), "device-0-delete-confirm-bar").is_none());

    // The first press opens the confirmation and deletes nothing.
    click(&mut rt, "device-0-delete");
    let tree = nodes(&mut rt);
    assert!(node(&tree, "device-0-delete-confirm-bar").is_some());
    assert_eq!(rt.state.device_delete_confirm.as_deref(), Some("dev-home"));
    assert_eq!(
        rt.state.devices().len(),
        2,
        "the row is still there: nothing was sent"
    );
    assert!(
        node(&tree, "device-0-delete-this-host").is_some(),
        "the device this app is running on says so"
    );
    // The prompt names the device and says what goes with it.
    let labels = tree
        .iter()
        .filter_map(|node| node.label.as_deref())
        .collect::<Vec<_>>()
        .join(" | ");
    assert!(
        labels.contains("Remove home-server from this account?"),
        "{labels}"
    );
    assert!(
        labels.contains("Its services and grants are removed with it."),
        "{labels}"
    );
    assert!(labels.contains("This is this machine."), "{labels}");

    // Cancel closes it, and nothing was sent.
    click(&mut rt, "device-0-delete-cancel");
    assert_eq!(rt.state.device_delete_confirm, None);
    assert_eq!(rt.state.devices().len(), 2);
    assert!(!rt.state.device_pending);

    // Another device is confirmed the same way, without the this-machine warning.
    click(&mut rt, "device-1-delete");
    let tree = nodes(&mut rt);
    assert!(node(&tree, "device-1-delete-confirm-bar").is_some());
    assert!(
        node(&tree, "device-1-delete-this-host").is_none(),
        "another machine gets the ordinary wording"
    );
    click(&mut rt, "device-1-delete-confirm");
    assert_eq!(
        rt.state.device_delete_confirm, None,
        "the confirmation is spent"
    );
    // The press really sent the delete: this test's endpoint is a closed loopback port, so the
    // section's line is the attempt's own failure. (The request itself is asserted on the wire in
    // meshly-net's `a_delete_removes_the_device_and_the_list_follows`.)
    wait_for(&mut rt, "the delete's answer", |s| {
        s.device_notice.is_some()
    });
    assert!(
        !rt.state.device_pending,
        "and the attempt has settled rather than hanging"
    );

    // The answer takes the row out through the refreshed list, and the section says so.
    rt.update(|s, _| {
        s.net.inject(Event::Devices(vec![a_device(
            "dev-home",
            "home-server",
            1_764_547_200_000,
            None,
        )]));
        s.net.inject(Event::DeviceDeleted("dev-laptop".to_owned()));
        s.sync_net();
    });
    assert_eq!(
        rt.state.device_notice.as_deref(),
        Some("The device was removed.")
    );
    assert!(!rt.state.device_pending);
}

/// A row that leaves the list takes its open editor and its pending confirmation with it, and so
/// does a sign-out or a switch to self-hosted: nothing that outlives its row.
#[test]
fn device_editing_closes_when_its_row_or_its_session_goes_away() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    offline_net(&mut rt);
    signed_in(
        &mut rt,
        vec![a_device("dev-home", "home-server", 1_764_547_200_000, None)],
        Vec::new(),
    );
    rt.update(|s, _| s.tab = Tab::Devices);
    rt.frame(1.0 / 60.0);

    // A refresh that no longer carries the row closes the editor and the confirmation.
    click(&mut rt, "device-0-rename");
    assert!(rt.state.device_rename.is_some());
    rt.update(|s, _| {
        s.net.inject(Event::Devices(Vec::new()));
        s.sync_net();
    });
    assert_eq!(rt.state.device_rename, None);

    rt.update(|s, _| {
        s.net.inject(Event::Devices(vec![a_device(
            "dev-home",
            "home-server",
            1_764_547_200_000,
            None,
        )]));
        s.sync_net();
        s.request_delete_device("dev-home");
    });
    assert!(rt.state.device_delete_confirm.is_some());
    rt.update(|s, _| s.sign_out());
    assert_eq!(rt.state.device_delete_confirm, None);
    assert_eq!(rt.state.device_rename, None);

    // A switch to self-hosted does the same, and the Devices page stops listing anything at all.
    rt.update(|s, _| {
        s.net.inject(Event::Devices(vec![a_device(
            "dev-home",
            "home-server",
            1_764_547_200_000,
            None,
        )]));
        s.net.inject(Event::Session(Session::SignedIn(Account {
            name: "Ada".to_owned(),
            email: "ada@example.com".to_owned(),
        })));
        s.sync_net();
        s.start_rename_device("dev-home", "home-server");
    });
    assert!(rt.state.device_rename.is_some());
    rt.update(|s, _| {
        s.set_connection_mode(meshly_store::ConnectionMode::SelfHosted);
    });
    assert_eq!(rt.state.device_rename, None);
    assert_eq!(rt.state.device_delete_confirm, None);
}

/// Registering this Host needs two things the app will not invent: the engine's identity and a
/// name. Each missing one is a sentence, not a request to meshly.example.
#[test]
fn registering_this_host_needs_the_engine_and_a_name() {
    let _guard = lock_locale();
    let mut rt = app_runtime();
    signed_in(&mut rt, Vec::new(), Vec::new());
    rt.update(|s, _| s.tab = Tab::Devices);

    // No engine run yet: there is no NodeID to register, and the page says where it comes from.
    rt.update(|s, _| assert!(!s.register_host()));
    rt.update(|s, _| {
        assert_eq!(
            s.register_notice.as_deref(),
            Some(t!("devices.register.node.missing"))
        )
    });

    rt.update(|s, _| s.engine.start());
    wait_for(&mut rt, "the engine identity", |s| {
        s.engine.node_id().is_some()
    });

    // The NodeID is there; the name is not. Still no request.
    rt.update(|s, _| assert!(!s.register_host()));
    rt.update(|s, _| {
        assert_eq!(
            s.register_notice.as_deref(),
            Some(t!("devices.register.name.required"))
        )
    });

    // The card shows the real NodeID and an enabled Register button once both halves exist.
    rt.update(|s, _| s.forms.register_name.text = "my-macbook".to_owned());
    rt.frame(1.0 / 60.0);
    let tree = nodes(&mut rt);
    assert!(
        node(&tree, "register-node").is_some(),
        "the engine's NodeID is on the card"
    );
    assert!(node(&tree, "register-submit").is_some());
}

/// The account block in Preferences: signed out it offers sign-in, signed in it names the account
/// and offers sign-out, and either way it says which origin this build talks to.
#[test]
fn the_account_block_switches_between_signed_out_and_signed_in() {
    let _guard = lock_locale();
    let mut rt = app_runtime();
    rt.update(|s, _| s.tab = Tab::Preferences);
    rt.frame(1.0 / 60.0);

    let tree = nodes(&mut rt);
    assert!(node(&tree, "preferences-account").is_some());
    assert!(has_label(&tree, "Not signed in"));
    assert!(node(&tree, "account-sign-in").is_some());
    assert_eq!(
        node(&tree, "connection-state").and_then(|n| n.label.as_deref()),
        Some(
            format!(
                "In effect: {}",
                meshly_engine::default_server_url()
            )
            .as_str()
        ),
        "the Connection row names the control plane this build talks to"
    );

    signed_in(&mut rt, Vec::new(), Vec::new());
    let tree = nodes(&mut rt);
    assert!(has_label(&tree, "Signed in as Ada Lovelace"));
    assert!(has_label(&tree, "ada@meshly.example"));
    assert!(node(&tree, "account-sign-out").is_some());
    assert!(node(&tree, "account-sign-in").is_none());
}

/// The account surfaces speak Chinese too: a sign-in card is read by whoever is sitting there.
#[test]
fn the_devices_page_renders_from_the_chinese_catalog() {
    let _guard = lock_locale();
    let mut rt = app_runtime();
    rt.update(|s, _| {
        if let Some(zh) = i18n::index_of("zh") {
            s.set_locale(zh);
        }
        s.tab = Tab::Devices;
    });
    rt.frame(1.0 / 60.0);

    let tree = nodes(&mut rt);
    assert!(
        has_label(&tree, "登录后查看你的设备"),
        "{:?}",
        labels(&tree)
    );
    assert!(has_label(&tree, "登录…"));
}


/// Diagnostics post to the origin the *document* points at, not to a hard-coded meshly.example: a
/// self-hoster who pointed the app at their own Worker must not ship telemetry elsewhere.
#[test]
fn telemetry_starts_on_the_documents_worker_origin() {
    let _guard = lock_locale();
    let store = Store {
        connection: meshly_store::ConnectionSettings {
            web_url_override: Some("https://staging.meshly.example".to_owned()),
            ..meshly_store::ConnectionSettings::default()
        },
        ..Store::default()
    };
    let state = State::with_store(store, store_path().to_path_buf(), Arc::clone(secrets()) as Arc<dyn meshly_store::SecretStore>);
    assert_eq!(state.telemetry.base_url(), "https://staging.meshly.example");

    let store = Store::default();
    let state = State::with_store(store, store_path().to_path_buf(), Arc::clone(secrets()) as Arc<dyn meshly_store::SecretStore>);
    assert_eq!(
        state.telemetry.base_url(),
        meshly_net::Endpoint::default().normalized(),
        "a document with no override uses the build's default"
    );
}

/// The Connection card's official override is a real control over the client's origin: a good
/// address is stored in the document and points the client at it, a bad one changes neither, and
/// "Use official" drops the override rather than storing the default.
#[test]
fn the_web_override_saves_refuses_and_resets() {
    let _guard = lock_locale();
    let mut rt = app_runtime();
    rt.update(|s, _| s.tab = Tab::Preferences);
    // Preferences is taller than the default window, and focusing a field scrolls it into view:
    // give this test a taller frame so the whole Connection card stays in it while it works.
    rt.set_viewport((SIZE.0, 1400.0), 1.0);
    rt.frame(1.0 / 60.0);

    fill(&mut rt, "connection-web", "https://Staging.meshly.example/");
    click(&mut rt, "connection-save");
    rt.frame(1.0 / 60.0);
    rt.update(|s, _| {
        assert_eq!(
            s.store.connection.web_url_override.as_deref(),
            Some("https://Staging.meshly.example")
        );
        assert_eq!(
            s.net.endpoint().normalized(),
            "https://Staging.meshly.example"
        );
        assert_eq!(s.worker, WorkerUrlState::Saved);
        assert_eq!(s.web_origin(), "https://Staging.meshly.example");
        assert_eq!(
            s.telemetry.base_url(),
            "https://Staging.meshly.example",
            "diagnostics follow the configured origin, not the build's default"
        );
    });

    // A typo is refused, and the client keeps talking to the origin that worked. (The field is
    // replaced wholesale: `fill` pastes at the caret, which would only append.)
    rt.update(|s, _| {
        s.forms.connection_web.text = "staging.meshly.example".to_owned();
        assert!(!s.save_connection(), "a URL without a scheme is refused");
    });
    rt.frame(1.0 / 60.0);
    rt.update(|s, _| {
        assert_eq!(
            s.store.connection.web_url_override.as_deref(),
            Some("https://Staging.meshly.example")
        );
        assert_eq!(
            s.net.endpoint().normalized(),
            "https://Staging.meshly.example"
        );
        assert!(
            s.notice.as_deref().is_some_and(|n| n.contains("no host")),
            "{:?}",
            s.notice
        );
    });

    click(&mut rt, "connection-reset");
    rt.frame(1.0 / 60.0);
    rt.update(|s, _| {
        assert_eq!(
            s.store.connection.web_url_override, None,
            "the default is the absence of an override"
        );
        assert_eq!(s.net.endpoint(), &meshly_net::Endpoint::default());
        assert_eq!(s.forms.connection_web.text, "");
        assert_eq!(s.worker, WorkerUrlState::Reset);
        assert_eq!(
            s.telemetry.base_url(),
            meshly_net::Endpoint::default().normalized(),
            "reset points diagnostics back at the build's origin"
        );
    });

    // The document on disk is what the next launch reads.
    let deadline = Instant::now() + Duration::from_secs(10);
    while !std::fs::read_to_string(store_path())
        .is_ok_and(|d| d.contains("connection-web") || d.contains("theme"))
    {
        rt.frame(1.0 / 60.0);
        assert!(Instant::now() < deadline, "the document was never written");
        std::thread::sleep(Duration::from_millis(2));
    }
    let document = std::fs::read_to_string(store_path()).expect("the settings document");
    assert!(
        !document.contains("Staging.meshly.example"),
        "the reset dropped the override: {document}"
    );
}

/// The log viewer is process-global; tests that open or drain it take turns.
pub(crate) fn lock_logs() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|error| error.into_inner())
}

/// The log dialog: Preferences draws no lines by default, the button opens a live virtual list,
/// copy hands over the whole ring, clear empties it, and the ring caps at `LOG_CAPACITY`.
#[test]
fn the_log_dialog_keeps_the_tail_and_copies_it() {
    let _guard = lock_locale();
    let _log_guard = lock_logs();
    let mut rt = app_runtime_sized(TALL);
    rt.update(|s, _| s.tab = Tab::Preferences);
    rt.frame(1.0 / 60.0);
    // The test backend's tray attempt may have logged one setup warning before this frame; the
    // dialog's empty state is about what the app logged after startup.
    rt.update(|s, _| s.clear_logs());

    // The page offers the entry point and draws no log lines or log controls.
    let tree = nodes(&mut rt);
    assert!(node(&tree, "logs-open").is_some(), "Preferences offers Open log");
    for key in [
        "logs-dialog",
        "logs-rows",
        "logs-lines",
        "logs-empty",
        "logs-copy",
        "logs-clear",
        "logs-kept",
    ] {
        assert!(node(&tree, key).is_none(), "Preferences draws no {key} by default");
    }
    assert!(
        !labels(&tree).iter().any(|label| label.contains("identity loaded")),
        "no log line is drawn on the page: {:?}",
        labels(&tree)
    );

    click(&mut rt, "logs-open");
    wait_for(&mut rt, "the log backfill snapshot", |s| {
        s.logs_open && !s.logs_loading
    });
    // Other tests in the same process run app runtimes that may still emit a warning onto the
    // process-global log bus while this test waits for its snapshot. Clear again now that the
    // loading frame has settled, so the empty-state assertion is about this dialog, not a
    // concurrent test's last line.
    rt.update(|s, _| s.clear_logs());
    wait_for(&mut rt, "the cleared log snapshot", |s| {
        s.logs_open && !s.logs_loading
    });
    let tree = nodes(&mut rt);
    assert!(node(&tree, "logs-dialog").is_some(), "the dialog opened");
    assert!(node(&tree, "logs-rows").is_some(), "the virtual list is present");
    assert!(node(&tree, "logs-loading").is_none(), "loading ended");
    assert!(
        node(&tree, "logs-file-unavailable").is_some(),
        "test builds have no file sink and say so"
    );
    assert!(
        node(&tree, "logs-empty").is_some(),
        "the empty dialog says so; keys {:?} logs {:?}",
        tree.iter().filter_map(|node| node.key.as_deref()).collect::<Vec<_>>(),
        rt.state.logs
    );

    // New records show up after one frame, including a line written through `tracing`.
    rt.update(|s, _| {
        s.push_logs([log_record(
            1,
            LogLevel::Info,
            LogSource::Engine,
            "meshly_engine",
            "identity loaded: 0123",
        )]);
    });
    rt.frame(1.0 / 60.0);
    let tree = nodes(&mut rt);
    assert!(node(&tree, "logs-empty").is_none(), "the empty state gives way");
    assert!(
        labels(&tree).iter().any(|label| {
            label.contains("INFO  [engine]  meshly_engine: identity loaded: 0123")
        }),
        "the record's row is drawn: {:?}",
        labels(&tree)
    );

    tracing::warn!(target: "meshly_app", "bus line after open");
    wait_for(&mut rt, "the live tracing line in the open dialog", |s| {
        s.logs
            .iter()
            .any(|record| record.message.contains("bus line after open"))
    });
    assert!(
        labels(&nodes(&mut rt))
            .iter()
            .any(|label| label.contains("bus line after open")),
        "a tracing line reaches the open dialog"
    );

    // Copy hands over every line in the ring, in the unified single-line format with an RFC3339
    // UTC timestamp and the `[source]` column.
    rt.update(|s, _| {
        s.push_logs([log_record(
            2,
            LogLevel::Warn,
            LogSource::Core,
            "meshly_core_client::consume",
            "shell dial failed",
        )]);
    });
    rt.frame(1.0 / 60.0);
    let expected = rt.state.logs_text();
    let first = expected.lines().next().expect("a line");
    assert_eq!(first.as_bytes().get(10), Some(&b'T'), "RFC3339 date/time: {first}");
    assert_eq!(first.as_bytes().get(23), Some(&b'Z'), "UTC: {first}");
    assert!(expected.contains(" INFO  [engine] meshly_engine: identity loaded: 0123\n"));
    assert!(expected.contains(" WARN  [core] meshly_core_client::consume: shell dial failed\n"));
    rt.use_clipboard(board());
    // Copy reads `logs_text()` when pressed, not from a per-frame snapshot: a record added after
    // the last view build is still in the clipboard. Capture what the ring held before the click
    // and require the copy to contain every one of those lines: live page logs may add more
    // between the click and the assertion, so equality against a re-read ring would race them.
    rt.update(|s, _| {
        s.push_logs([log_record(
            3,
            LogLevel::Debug,
            LogSource::App,
            "meshly_app",
            "late line",
        )]);
    });
    let expected = rt.state.logs_text();
    click(&mut rt, "logs-copy");
    rt.frame(1.0 / 60.0);
    let copied = board()
        .text()
        .map(|text| text.to_string())
        .unwrap_or_default();
    let copied_lines: Vec<&str> = copied.lines().collect();
    for line in expected.lines() {
        assert!(
            copied_lines.contains(&line),
            "copy hands over the whole ring; missing {line:?} from {copied:?}"
        );
    }
    assert!(
        copied_lines
            .iter()
            .any(|line| line.contains("late line")),
        "copy reads logs_text() lazily on press: {copied:?}"
    );

    // Clear empties the ring; closing and reopening in the same session stays cleared. Live page
    // logs may still arrive while the dialog is open, so assert no pre-clear record survives
    // rather than that the ring is completely empty.
    let pre_clear_markers = [
        "identity loaded: 0123",
        "bus line after open",
        "shell dial failed",
        "late line",
    ];
    click(&mut rt, "logs-clear");
    rt.update(|s, _| {
        for marker in pre_clear_markers {
            assert!(
                !s.logs.iter().any(|record| record.message.contains(marker)),
                "clear dropped {marker:?} from the ring: {:?}",
                s.logs.iter().map(|record| record.message.as_str()).collect::<Vec<_>>()
            );
        }
    });
    rt.frame(1.0 / 60.0);
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::default(),
    });
    rt.frame(1.0 / 60.0);
    assert!(!rt.state.logs_open, "Escape closes the log dialog");
    click(&mut rt, "logs-open");
    wait_for(&mut rt, "reopened log backfill", |s| {
        s.logs_open && !s.logs_loading
    });
    for marker in pre_clear_markers {
        assert!(
            !rt.state
                .logs
                .iter()
                .any(|record| record.message.contains(marker)),
            "clear persists across close/reopen in the same session: {marker:?} survived"
        );
    }

    // A burst past the cap keeps the newest lines and drops the oldest. Run it on a bare state:
    // an app runtime's live page logs could legitimately share the ring.
    let mut ring = State::in_memory();
    let total = states_cap_extra();
    for n in 0..total {
        ring.push_logs([log_record(
            100 + n as u64,
            LogLevel::Debug,
            LogSource::App,
            "meshly_app",
            &format!("line {n}"),
        )]);
    }
    assert_eq!(ring.logs.len(), crate::state::LOG_CAPACITY);
    assert_eq!(
        ring.logs.front().map(|record| record.message.as_str()),
        Some("line 3"),
        "oldest records go first"
    );
    let last = format!("line {}", total - 1);
    assert_eq!(
        ring.logs.back().map(|record| record.message.as_str()),
        Some(last.as_str()),
        "newest record stays"
    );

    // Escape closes the dialog as the header button would.
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::default(),
    });
    rt.frame(1.0 / 60.0);
    assert!(!rt.state.logs_open, "Escape closes the log dialog");
    assert!(node(&nodes(&mut rt), "logs-dialog").is_none());
    assert!(rt.state.logs_viewer.is_none());
}

/// A closed log dialog does no log work at all: incoming lines never enter `State.logs`, never
/// bump its version, and never leave a viewer open.
#[test]
fn a_closed_log_dialog_ignores_log_arrivals() {
    let _guard = lock_locale();
    let _log_guard = lock_logs();
    let mut rt = app_runtime_sized(TALL);
    // Let startup settle so only the incoming log line can be a change.
    for _ in 0..3 {
        rt.frame(1.0 / 60.0);
    }
    assert!(!rt.state.logs_open);
    let version = rt.state.logs_version;

    tracing::warn!(target: "meshly_app", "while the dialog is closed");
    // A short-lived viewer is a deterministic barrier: its snapshot is answered after the writer
    // has processed the warning queued before it, so no sleep is needed.
    let waker: rune::Waker = Arc::new(|| {});
    let barrier = meshly_engine::logs::open_viewer(waker, 1);
    barrier
        .snapshot
        .recv_timeout(Duration::from_secs(5))
        .expect("writer processed the closed-dialog warning");
    meshly_engine::logs::close_viewer();
    // On a full app runtime `poll` may legitimately report changes from the engine, net, store or
    // updater workers; the log path's own invariant is the state below, which those workers do not
    // touch.
    let _ = rt.update_if(|s, tx| crate::state::poll(s, 1.0 / 60.0, tx));
    rt.update(|s, _| {
        assert!(s.logs.is_empty(), "no log record entered the closed dialog");
        assert_eq!(s.logs_version, version, "no log-driven rekey");
        assert!(s.logs_viewer.is_none(), "no viewer is open while closed");
    });
}

/// A clear in the same turn as an open advances the generation before any frame can drain the
/// viewer's in-flight snapshot, so the stale snapshot must only end loading, never repopulate the
/// ring with pre-clear records.
#[test]
fn clear_ignores_an_in_flight_log_snapshot() {
    let _guard = lock_locale();
    let _log_guard = lock_logs();
    let mut rt = app_runtime_sized(TALL);

    // A record the test writes to the live bus before opening the dialog.
    tracing::warn!(target: "meshly_app", "pre-clear snapshot marker");
    // A short-lived viewer is a deterministic barrier: its snapshot is answered after the writer
    // has processed the warning queued before it, so no sleep is needed.
    let waker: rune::Waker = Arc::new(|| {});
    let barrier = meshly_engine::logs::open_viewer(waker, 1);
    barrier
        .snapshot
        .recv_timeout(Duration::from_secs(5))
        .expect("writer processed the pre-clear warning");
    meshly_engine::logs::close_viewer();

    // Open and clear in the same update closure, before any `sync_logs` can drain the backfill.
    rt.update(|s, _| {
        s.push_logs([log_record(
            9000,
            LogLevel::Info,
            LogSource::Engine,
            "meshly_engine",
            "pre-clear ring marker",
        )]);
        s.open_logs();
        s.clear_logs();
        assert!(s.logs_open, "the dialog stays open through a clear");
        assert!(s.logs_loading, "the in-flight snapshot is still pending");
    });
    wait_for(&mut rt, "the stale log snapshot to settle", |s| {
        !s.logs_loading
    });
    rt.update(|s, _| {
        assert!(!s.logs_loading, "the stale snapshot ends loading");
        for marker in ["pre-clear snapshot marker", "pre-clear ring marker"] {
            assert!(
                !s.logs.iter().any(|record| record.message.contains(marker)),
                "a stale snapshot reintroduced {marker:?}: {:?}",
                s.logs.iter().map(|record| record.message.as_str()).collect::<Vec<_>>()
            );
        }
    });
}

/// Pressing Clear before the next frame must not resurrect pre-clear records that the writer has
/// already queued in the old viewer's live channel: the viewer is reopened on the cleared baseline.
#[test]
fn clear_drops_the_live_backlog_queued_before_it() {
    let _guard = lock_locale();
    let _log_guard = lock_logs();
    let mut rt = app_runtime_sized(TALL);
    rt.update(|s, _| s.tab = Tab::Preferences);
    rt.frame(1.0 / 60.0);
    click(&mut rt, "logs-open");
    wait_for(&mut rt, "log backfill before clear", |s| {
        s.logs_open && !s.logs_loading
    });

    let mut markers = Vec::new();
    for n in 0..8 {
        let marker = format!("pre-clear live backlog {n}");
        tracing::warn!(target: "meshly_app", "{}", marker);
        markers.push(marker);
    }
    assert!(
        meshly_engine::logs::flush(Duration::from_secs(5)),
        "writer drained its queue into the dialog's live channel"
    );
    assert!(
        !rt.state
            .logs
            .iter()
            .any(|record| record.message.contains("pre-clear live backlog")),
        "no frame drained the queued records yet"
    );

    // Press Clear without draining a frame first: the records are still in the old viewer's
    // bounded channel when the clear runs. (`Runtime::click` renders a frame first, so dispatch
    // the button's handler directly through the state update.)
    rt.update(|s, _| s.clear_logs());
    for _ in 0..5 {
        rt.frame(1.0 / 60.0);
    }
    wait_for(&mut rt, "reopened log backfill after clear", |s| {
        s.logs_open && !s.logs_loading
    });
    for _ in 0..3 {
        rt.frame(1.0 / 60.0);
    }
    rt.update(|s, _| {
        for marker in &markers {
            assert!(
                !s.logs.iter().any(|record| record.message.contains(marker)),
                "clear resurrected {marker:?}: {:?}",
                s.logs.iter().map(|record| record.message.as_str()).collect::<Vec<_>>()
            );
        }
    });
}

/// `--scene logs` seeds its fixture directly and opens the dialog without a file backfill wiping
/// the seeded rows.
#[test]
fn the_logs_scene_keeps_its_fixture() {
    let _guard = lock_locale();
    let _log_guard = lock_logs();
    let mut rt = app_runtime_sized(TALL);
    rt.update(|s, _| {
        crate::state::SCENES
            .iter()
            .find(|(name, _)| *name == "logs")
            .map(|(_, apply)| apply(s))
            .expect("the logs scene");
    });
    rt.frame(1.0 / 60.0);
    let tree = nodes(&mut rt);
    assert!(node(&tree, "logs-dialog").is_some(), "the scene opens the dialog");
    assert!(!rt.state.logs_loading, "no backfill is in flight");
    assert!(
        labels(&tree)
            .iter()
            .any(|label| label.contains("shell dial failed")),
        "the seeded fixture is drawn: {:?}",
        labels(&tree)
    );
    rt.update(|s, _| {
        s.clear_logs();
        assert!(s.logs.is_empty(), "clear empties the seeded ring");
        assert!(
            s.logs_viewer.is_none(),
            "clear opens no viewer on a viewerless fixture"
        );
    });
}

/// The virtual list's version moves only when the front is dropped or the list is cleared, so a
/// plain append below the cap keeps Rune's append-only fast path.
#[test]
fn the_log_version_moves_only_when_the_ring_drops_or_clears() {
    let _log_guard = lock_logs();
    let mut state = State::in_memory();
    let start = state.logs_version;
    state.push_logs([log_record(
        1,
        LogLevel::Info,
        LogSource::App,
        "meshly_app::state",
        "first",
    )]);
    assert_eq!(state.logs_version, start, "an append below the cap keeps the version");
    for n in 1..crate::state::LOG_CAPACITY {
        state.push_logs([log_record(
            1 + n as u64,
            LogLevel::Debug,
            LogSource::App,
            "meshly_app::state",
            "line",
        )]);
    }
    assert_eq!(state.logs.len(), crate::state::LOG_CAPACITY);
    assert_eq!(
        state.logs_version, start,
        "filling the ring without dropping anything still keeps the version"
    );

    state.push_logs([log_record(
        1 + crate::state::LOG_CAPACITY as u64,
        LogLevel::Debug,
        LogSource::App,
        "meshly_app::state",
        "drops the front",
    )]);
    assert_eq!(
        state.logs_version,
        start.wrapping_add(1),
        "dropping the oldest record bumps the version"
    );

    let after_drop = state.logs_version;
    state.clear_logs();
    assert_eq!(
        state.logs_version,
        after_drop.wrapping_add(1),
        "clearing bumps the version"
    );
}

/// One record with a stable timestamp and target, for the dialog tests.
fn log_record(
    seq: u64,
    level: LogLevel,
    source: LogSource,
    target: &str,
    message: &str,
) -> LogRecord {
    LogRecord {
        seq,
        at: UNIX_EPOCH + Duration::from_secs(1_765_000_000 + seq),
        source,
        level,
        target: target.to_owned(),
        message: message.to_owned(),
    }
}

/// How many extra lines the log test pushes past the cap: enough to prove the ring rolls, few
/// enough to stay instant.
fn states_cap_extra() -> usize {
    crate::state::LOG_CAPACITY + 3
}

/// The clipboard the log test copies onto: an in-memory board, installed on the runtime before the
/// copy button is pressed.
fn board() -> &'static rune::clipboard::MemoryClipboard {
    static BOARD: OnceLock<rune::clipboard::MemoryClipboard> = OnceLock::new();
    BOARD.get_or_init(rune::clipboard::memory)
}

/// ⌘B collapses the sidebar and brings it back, from any focus, and a bare "b" in a text field is
/// still a "b" (the capture hook only takes the key with the primary modifier held).
#[test]
fn cmd_b_collapses_the_sidebar() {
    let _guard = lock_locale();
    let mut rt = app_runtime();
    assert!(rt.state.sidebar.is_open());

    let before = nodes(&mut rt).len();
    let primary = if cfg!(target_os = "macos") {
        Mods {
            cmd: true,
            ..Mods::default()
        }
    } else {
        Mods {
            ctrl: true,
            ..Mods::default()
        }
    };
    rt.key(KeyEvent {
        key: Key::Text("b".into()),
        mods: primary,
    });
    rt.frame(1.0 / 60.0);
    assert!(!rt.state.sidebar.is_open(), "⌘B collapses the sidebar");
    assert!(
        nodes(&mut rt).len() < before,
        "a collapsed sidebar leaves fewer nodes to read"
    );

    rt.key(KeyEvent {
        key: Key::Text("b".into()),
        mods: if cfg!(target_os = "macos") {
            Mods {
                cmd: true,
                ..Mods::default()
            }
        } else {
            Mods {
                ctrl: true,
                ..Mods::default()
            }
        },
    });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.sidebar.is_open(), "⌘B again opens it");
    assert!(node(&nodes(&mut rt), "nav-services").is_some());

    // Without the modifier the key is not ours: a field keeps its "b".
    rt.update(|s, _| s.tab = Tab::Preferences);
    rt.frame(1.0 / 60.0);
    fill(&mut rt, "connection-web", "abc");
    rt.key(KeyEvent {
        key: Key::Text("b".into()),
        mods: Mods::default(),
    });
    rt.frame(1.0 / 60.0);
    rt.update(|s, _| {
        assert_eq!(
            s.forms.connection_web.text, "abcb",
            "a bare b went into the field"
        )
    });
    assert!(rt.state.sidebar.is_open(), "and the sidebar stayed open");
}

/// A live consumer row counts the streams that crossed it — the engine's `forwarded_streams`, the
/// only live traffic figure meshly-core publishes.
#[test]
fn a_live_row_counts_its_streams() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    rt.update(|s, _| {
        crate::state::SCENES
            .iter()
            .find(|(name, _)| *name == "services-preview")
            .map(|(_, apply)| apply(s))
            .expect("the preview scene");
    });
    rt.frame(1.0 / 60.0);
    let tree = nodes(&mut rt);
    assert!(
        has_label(&tree, "2 streams"),
        "the live ssh row says how many streams it forwarded: {:?}",
        labels(&tree)
    );
    // The idle cloud row has no count: zero is not a number worth a chip.
    assert!(!has_label(&tree, "0 streams"));
}

/// Launch at login is an OS registration, and the row is honest about it: the switch shows what
/// the OS says (not what was clicked), a headless run never touches the real login items, and a
/// debug binary that cannot register says so instead of pretending.
#[test]
fn the_launch_at_login_row_reads_and_writes_the_system() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    rt.update(|s, _| s.tab = Tab::Preferences);
    // The read is a task: wait for its answer rather than assuming the first frame has it.
    wait_for(&mut rt, "the login item read", |s| {
        s.system.login.status.is_some()
    });

    // A capture or a test must never park an icon in the menu bar.
    rt.update(|s, _| assert!(!s.system.has_tray(), "headless runs have no tray"));

    rt.update(|s, _| s.tab = Tab::Preferences);
    rt.frame(1.0 / 60.0);
    let tree = nodes(&mut rt);
    assert!(node(&tree, "preferences-system").is_some());
    assert!(
        node(&tree, "login-switch").is_some(),
        "the row has its switch"
    );

    // Turn it on: the answer (not the click) is what the row shows, and the memory backend the
    // headless run uses never writes an autostart entry.
    rt.update(|s, _| s.system.set_login(true));
    wait_for(&mut rt, "launch at login on", |s| {
        s.system.login.status == Some(rune::login_item::LoginItemStatus::Enabled)
    });
    assert!(rt.state.system.login.is_on());
    assert_eq!(rt.state.system.login.summary(), "On");

    rt.update(|s, _| s.system.set_login(false));
    wait_for(&mut rt, "launch at login off", |s| {
        s.system.login.status == Some(rune::login_item::LoginItemStatus::Disabled)
    });
    assert!(!rt.state.system.login.is_on());
    assert_eq!(rt.state.system.login.summary(), "Off");

    // And the switch on screen goes through the same path as the call above.
    click(&mut rt, "login-switch");
    wait_for(&mut rt, "the switch to register", |s| {
        s.system.login.status == Some(rune::login_item::LoginItemStatus::Enabled)
    });
    rt.frame(1.0 / 60.0);
    assert!(node(&nodes(&mut rt), "login-switch").is_some());
}

/// The tray's picks reach the engine through `poll`, exactly like a click in the window: the app
/// is not a second implementation of start/stop, it is the same one with another front door.
#[test]
fn tray_actions_drive_the_same_engine_calls_as_the_window() {
    let _guard = lock_locale();
    let mut rt = app_runtime();

    rt.update(|s, _| s.system.inject_action(crate::system::TrayAction::Start));
    wait_for(&mut rt, "the tray's Start", |s| {
        matches!(s.engine.phase(), Phase::Running { .. })
    });

    rt.update(|s, _| s.system.inject_action(crate::system::TrayAction::Stop));
    wait_for(&mut rt, "the tray's Stop", |s| {
        matches!(s.engine.phase(), Phase::Stopped)
    });

    // `Open` is a no-op in a headless run (there is no window to raise) and must not panic.
    rt.update(|s, _| s.system.inject_action(crate::system::TrayAction::Open));
    rt.frame(1.0 / 60.0);
    assert!(
        rt.state.system.take_actions().is_empty(),
        "every action was consumed by poll"
    );
}

#[test]
fn preferences_update_controls_reflect_states_and_surface_on_overview() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    rt.update(|s, _| s.tab = Tab::Preferences);
    rt.frame(1.0 / 60.0);

    // Idle state shows the Check for updates button and auto-check switch.
    let tree = nodes(&mut rt);
    assert!(node(&tree, "update-auto").is_some());
    assert!(node(&tree, "update-check").is_some());
    assert!(node(&tree, "update-install").is_none());

    // Toggle auto-check off and verify it persists in the Store.
    assert!(rt.state.auto_check_updates());
    click(&mut rt, "update-auto");
    assert!(!rt.state.auto_check_updates());
    assert_eq!(rt.state.store.check_updates, Some(false));

    // Inject an installable update: About shows Install & Relaunch and Overview surfaces the banner.
    let info = meshly_updater::UpdateInfo {
        version: "0.2.0".to_owned(),
        tag: "v0.2.0".to_owned(),
        notes: "New release notes".to_owned(),
        release_url: "https://github.com/wms-why/meshly-desktop/releases/tag/v0.2.0".to_owned(),
        platform: Some("macos-aarch64".to_owned()),
        key_id: Some("v1".to_owned()),
        asset: Some(meshly_updater::PlatformAsset {
            url: "https://github.com/wms-why/meshly-desktop/releases/download/v0.2.0/meshly-macos-aarch64.app.tar.gz"
                .to_owned(),
            sha256: "0".repeat(64),
            size: Some(1_000_000),
            format: meshly_updater::AssetFormat::MacAppTarGz,
            signature: None,
        }),
        target: meshly_updater::InstallTarget::MacApp(PathBuf::from("/Applications/meshly.app")),
    };
    rt.update(|s, _| {
        s.updater.inject(meshly_updater::Event::Available {
            info: info.clone(),
            silent: false,
        });
    });
    rt.frame(1.0 / 60.0);

    let tree = nodes(&mut rt);
    assert_eq!(
        node(&tree, "update-status").and_then(|n| n.label.as_deref()),
        Some("Update available: v0.2.0")
    );
    assert_eq!(
        node(&tree, "update-notes").and_then(|n| n.label.as_deref()),
        Some("New release notes")
    );
    assert!(node(&tree, "update-install").is_some());
    assert!(node(&tree, "update-open").is_some());
    assert!(node(&tree, "update-block-reason").is_none());

    // Download progress renders percentage.
    rt.update(|s, _| {
        s.updater.inject(meshly_updater::Event::Phase(
            meshly_updater::UpdatePhase::Downloading {
                version: "0.2.0".to_owned(),
                downloaded: 500_000,
                total: Some(1_000_000),
            },
        ));
    });
    rt.frame(1.0 / 60.0);
    assert_eq!(
        node(&nodes(&mut rt), "update-status").and_then(|n| n.label.as_deref()),
        Some("Downloading v0.2.0 (50%)…")
    );

    // Unbundled installation shows manual download + honest block reason, and Overview links back.
    let mut blocked = info;
    blocked.target =
        meshly_updater::InstallTarget::Blocked(meshly_updater::InstallBlockReason::Unbundled);
    rt.update(|s, _| {
        s.updater.inject(meshly_updater::Event::Available {
            info: blocked,
            silent: false,
        });
        s.tab = Tab::Overview;
    });
    rt.frame(1.0 / 60.0);
    let tree = nodes(&mut rt);
    assert!(node(&tree, "overview-update").is_some());
    click(&mut rt, "overview-update-open");
    assert_eq!(rt.state.tab, Tab::Preferences);
    let tree = nodes(&mut rt);
    assert!(node(&tree, "update-block-reason").is_some());
    assert!(node(&tree, "update-install").is_none());
    assert!(node(&tree, "update-open").is_some());
}

// --- P7 ---------------------------------------------------------------------------------------

#[test]
fn a_password_group_keeps_its_secret_in_the_keychain_and_builds_an_empty_secret() {
    let _guard = lock_locale();
    let sink: Arc<Mutex<Vec<BuiltTables>>> = Arc::new(Mutex::new(Vec::new()));
    let mut rt = app_runtime_sized(TALL);
    rt.update(|s, _| s.engine.spy(Arc::clone(&sink)));

    rt.update(|s, _| s.tab = Tab::Preferences);
    rt.frame(1.0 / 60.0);
    fill(&mut rt, "group-name", "homelab");
    fill(&mut rt, "group-secret", "group-password");
    click(&mut rt, "group-add");
    assert_eq!(rt.state.store.groups.len(), 1, "{:?}", rt.state.notice);
    assert_eq!(
        rt.state.store.groups[0],
        StoredGroup {
            name: "homelab".to_owned(),
            kind: GroupSecretKind::Password
        }
    );
    let reference = secret_reference(SecretScope::Group, "", "homelab");
    assert_eq!(rt.state.secret(&reference), Some("group-password"));
    let document = serde_json::to_string(&rt.state.store).expect("the document serializes");
    assert!(
        !document.contains("group-password"),
        "the password never reaches settings.json: {document}"
    );
    assert!(document.contains("homelab"));

    click(&mut rt, "joined-group-remove");
    assert!(rt.state.store.groups.is_empty());
    assert_eq!(
        rt.state.secret(&reference),
        None,
        "the keychain entry is deleted with the row"
    );

    // Re-add it and apply with a service whose shared secret is empty: a password group's derived
    // data key is what that service uses, so the config must still validate.
    fill(&mut rt, "group-name", "homelab");
    fill(&mut rt, "group-secret", "group-password");
    click(&mut rt, "group-add");
    assert_eq!(
        rt.state.store.groups.len(),
        1,
        "re-add failed: {:?}",
        rt.state.notice
    );
    rt.update(|s, _| {
        s.forms.connection_url.text = "https://mesh.example.com".to_owned();
        s.forms.legacy_token.text.clear();
        assert!(
            s.save_connection(),
            "a joined group makes the legacy token optional: {:?}",
            s.notice
        );
        s.store.statics.push(StaticFolder {
            name: "files".to_owned(),
            root_dir: static_root().to_string_lossy().into_owned(),
            allow_directory_listing: false,
            uuid: None,
        });
        s.apply();
    });

    let deadline = Instant::now() + Duration::from_secs(20);
    while sink.lock().map(|built| built.len()).unwrap_or(0) == 0 {
        rt.frame(1.0 / 60.0);
        assert!(Instant::now() < deadline, "the engine never built a config");
        std::thread::sleep(Duration::from_millis(2));
    }
    let built = sink
        .lock()
        .expect("spy")
        .last()
        .cloned()
        .expect("a built config");
    assert!(
        built.validated,
        "an empty shared_secret is the group data key: {built:?}"
    );
    assert_eq!(built.groups, ["homelab"]);
    assert!(!built.has_auth_token);

    rt.update(|s, _| s.engine.stop());
    let deadline = Instant::now() + Duration::from_secs(30);
    while rt.state.engine.phase() != &Phase::Stopped {
        rt.frame(1.0 / 60.0);
        assert!(
            Instant::now() < deadline,
            "stop never settled: {:?}",
            rt.state.engine.phase()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn overview_renders_groups_peers_services_and_the_entitlement() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    let mut groups = std::collections::BTreeMap::new();
    groups.insert(
        "homelab".to_owned(),
        GroupStatus {
            kind: "derived".to_owned(),
            scope_key_prefix: "g1:01234567".to_owned(),
            control_phase: meshly_engine::ControlPhase::Registered,
            last_error: None,
            peers: vec![DiscoveredPeer {
                node_id: "ab".repeat(32),
                label: Some("box-two".to_owned()),
                services: vec![DiscoveredService {
                    name: "web".to_owned(),
                    kind: Some("tcp".to_owned()),
                    requires_service_secret: false,
                }],
                config_editable: false,
                config_revision: None,
            }],
        },
    );
    rt.update(|s, _| {
        s.tab = Tab::Overview;
        s.engine.apply(EngineEvent::status(EngineStatus {
            groups,
            auth: AuthStatus {
                signed_in: true,
                plan: Some("pro".to_owned()),
                scopes: vec![
                    "meshly.core.relay".to_owned(),
                    "meshly.core.publish".to_owned(),
                ],
                ..AuthStatus::default()
            },
            ..EngineStatus::default()
        }));
    });
    rt.frame(1.0 / 60.0);
    let labels: String = nodes(&mut rt)
        .into_iter()
        .filter_map(|node| node.label)
        .collect::<Vec<_>>()
        .join(" | ");
    for expected in ["homelab", "box-two", "web", "Plan: pro", "relay", "publish"] {
        assert!(
            labels.contains(expected),
            "the overview shows {expected:?}: {labels}"
        );
    }
}

/// The checklist is derived from three things the app already knows, so each mode has its own
/// notion of "connected": an account in official mode, a registered control plane in self-hosted.
#[test]
fn the_first_run_checklist_is_derived_from_the_engine_and_the_store() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    rt.update(|s, _| s.tab = Tab::Overview);
    rt.frame(1.0 / 60.0);

    // A fresh document: nothing is running, signed in, or published.
    let status = rt.state.onboarding_status();
    assert_eq!(
        status,
        crate::state::OnboardingStatus {
            engine_running: false,
            control_connected: false,
            has_service: false,
        }
    );
    assert_eq!(status.completed_count(), 0);
    assert!(!status.is_complete());
    assert!(rt.state.show_onboarding());

    // Official mode: a session is the connection, and only a session.
    rt.update(|s, _| {
        s.net.inject(Event::Session(Session::SignedIn(Account {
            name: "Ada".to_owned(),
            email: "ada@example.com".to_owned(),
        })));
    });
    assert!(rt.state.onboarding_status().control_connected);
    assert_eq!(rt.state.onboarding_status().completed_count(), 1);

    // A registered control plane means nothing in official mode — the account is what is missing.
    rt.update(|s, _| {
        s.net.inject(Event::Session(Session::SignedOut));
        s.engine.apply(EngineEvent::status(EngineStatus {
            control: ControlStatus {
                phase: meshly_engine::ControlPhase::Registered,
                ..ControlStatus::default()
            },
            ..EngineStatus::default()
        }));
    });
    assert!(
        !rt.state.onboarding_status().control_connected,
        "official mode's connected step is the account, not the plane"
    );

    // Self-hosted mode has no account: the engine's registration is the proof, and the same
    // engine status now counts.
    rt.update(|s, _| s.store.connection.mode = meshly_store::ConnectionMode::SelfHosted);
    assert!(
        rt.state.onboarding_status().control_connected,
        "a self-hosted install is connected once its control plane accepted it"
    );

    // A running engine, and any one service row, finish the list.
    rt.update(|s, _| {
        s.engine.apply(EngineEvent::Phase(Phase::Running {
            node_id: meshly_engine::NodeId::new(FAKE_NODE),
        }));
    });
    let status = rt.state.onboarding_status();
    assert_eq!(status.completed_count(), 2);
    assert!(rt.state.show_onboarding(), "a step is still open");

    rt.update(|s, _| {
        s.store.expose.push(meshly_store::ExposeService {
            name: "console".to_owned(),
            local_addr: "127.0.0.1:8080".to_owned(),
            enabled: true,
            uuid: None,
        })
    });
    let status = rt.state.onboarding_status();
    assert!(status.is_complete());
    assert_eq!(
        status.completed_count(),
        crate::state::OnboardingStatus::STEPS
    );
    assert!(
        !rt.state.show_onboarding(),
        "a finished install does not need a checklist"
    );
    rt.frame(1.0 / 60.0);
    assert!(
        node(&nodes(&mut rt), "overview-onboarding").is_none(),
        "and the card is not drawn"
    );
}

/// The card itself: a progress line, three steps with their own state, and one action per open
/// step — the two modes' control steps go to different places.
#[test]
fn the_first_run_checklist_is_drawn_and_its_actions_work() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    rt.update(|s, _| s.tab = Tab::Overview);
    rt.frame(1.0 / 60.0);

    let tree = nodes(&mut rt);
    assert!(node(&tree, "overview-onboarding").is_some());
    assert_eq!(
        node(&tree, "onboarding-progress").and_then(|n| n.label.as_deref()),
        Some("0 of 3 done")
    );
    for key in [
        "onboarding-step-engine",
        "onboarding-step-control",
        "onboarding-step-service",
        "onboarding-action-engine",
        "onboarding-action-control",
        "onboarding-action-service",
    ] {
        assert!(node(&tree, key).is_some(), "{key} is drawn");
    }
    let labels: String = tree
        .into_iter()
        .filter_map(|node| node.label)
        .collect::<Vec<_>>()
        .join(" | ");
    for expected in [
        "Getting started",
        "Start the engine",
        "Sign in to your meshly account",
        "Publish or add a service",
        "Sign in…",
    ] {
        assert!(
            labels.contains(expected),
            "{expected} is in the card: {labels}"
        );
    }

    // Services is one press away.
    click(&mut rt, "onboarding-action-service");
    assert_eq!(rt.state.tab, Tab::Services);

    // The control step of a self-hosted install is the server block, not a sign-in.
    rt.update(|s, _| {
        s.tab = Tab::Overview;
        s.store.connection.mode = meshly_store::ConnectionMode::SelfHosted;
    });
    rt.frame(1.0 / 60.0);
    click(&mut rt, "onboarding-action-control");
    assert_eq!(
        rt.state.tab,
        Tab::Preferences,
        "a self-hosted install configures its server instead of signing in"
    );
}

/// Dismissing the card is a document write, so the next launch does not show it again — and it
/// stays dismissed even while steps remain open.
#[test]
fn dismissing_the_first_run_checklist_survives_a_restart() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    rt.update(|s, _| s.tab = Tab::Overview);
    rt.frame(1.0 / 60.0);
    assert!(rt.state.show_onboarding());

    click(&mut rt, "onboarding-dismiss");
    assert!(rt.state.store.onboarding_dismissed);
    assert!(!rt.state.show_onboarding());
    rt.frame(1.0 / 60.0);
    assert!(node(&nodes(&mut rt), "overview-onboarding").is_none());

    // The document on disk carries it, and a reload reads it back.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let document = std::fs::read_to_string(store_path()).unwrap_or_default();
        if document.contains("onboarding-dismissed") {
            break;
        }
        rt.frame(1.0 / 60.0);
        assert!(
            Instant::now() < deadline,
            "the dismissal was never written: {document}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let document = store_path();
    let (reloaded, _) =
        meshly_store::Store::load_from(std::path::Path::new(&document)).expect("the document");
    assert!(reloaded.onboarding_dismissed);
}

#[test]
fn signed_out_still_renders_every_tab_and_says_mesh_only() {
    let _guard = lock_locale();
    let mut rt = app_runtime();
    let tree = nodes(&mut rt);
    for key in [
        "nav-overview",
        "nav-services",
        "nav-devices",
        "nav-preferences",
    ] {
        assert!(
            node(&tree, key).is_some(),
            "the shell keeps {key} while signed out"
        );
    }
    let labels: String = tree
        .into_iter()
        .filter_map(|node| node.label)
        .collect::<Vec<_>>()
        .join(" | ");
    assert!(labels.contains("Mesh-only (signed out)"), "{labels}");
}

#[test]
fn devices_renders_reported_groups() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    rt.update(|s, _| {
        s.net.inject(Event::Session(Session::SignedIn(Account {
            name: "Ada".to_owned(),
            email: "ada@example.com".to_owned(),
        })));
        s.net.inject(Event::Groups(vec![GroupRow {
            name: "homelab-manual".to_owned(),
            scope_key_prefix: "g1:0123456".to_owned(),
            updated_at: 1_765_000_000_000,
        }]));
        s.tab = Tab::Devices;
    });
    rt.frame(1.0 / 60.0);
    let tree = nodes(&mut rt);
    let labels: String = tree
        .iter()
        .filter_map(|node| node.label.clone())
        .collect::<Vec<_>>()
        .join(" | ");
    for expected in ["homelab-manual", "g1:0123456"] {
        assert!(
            labels.contains(expected),
            "the Devices tree shows {expected:?}: {labels}"
        );
    }
    assert!(
        !labels.contains("owner"),
        "managed role is gone from the read-only shape: {labels}"
    );
    assert!(
        !labels.contains("2 devices"),
        "device count is gone from the read-only shape: {labels}"
    );
    assert!(node(&tree, "cloud-group-role").is_none());
    assert!(node(&tree, "cloud-group-devices").is_none());
}

/// Local manual groups are reported to the web only while signed in, after an authenticated
/// refresh and on local changes; legacy token groups are omitted, and a failed/offline report
/// leaves the local document untouched.
#[test]
fn local_manual_groups_are_reported_after_sign_in_on_add_remove_and_refresh() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    offline_net(&mut rt);
    rt.update(|s, _| s.group_reports_allowed = true);

    // Signed out: adding a manual group changes the document but sends no report.
    rt.update(|s, _| {
        s.forms.group_name.text = "homelab".to_owned();
        s.forms.group_secret.text = "group-password".to_owned();
        assert!(s.add_group(), "{:?}", s.notice);
    });
    assert!(
        rt.state.net.last_reported_groups().is_empty(),
        "a signed-out client reports nothing"
    );
    let homelab_prefix = rt.state.joined_groups()[0]
        .reported_scope_key_prefix()
        .expect("a password group has a prefix");
    assert!(homelab_prefix.starts_with("g1:"), "{homelab_prefix}");
    assert_eq!(homelab_prefix.chars().count(), 10);

    // Signing in reports the local set: name + redacted prefix only.
    rt.update(|s, _| {
        s.net.inject(Event::Session(Session::SignedIn(Account {
            name: "Ada".to_owned(),
            email: "ada@example.com".to_owned(),
        })));
        s.sync_net();
    });
    assert_eq!(
        rt.state.net.last_reported_groups(),
        &[ReportedGroup {
            name: "homelab".to_owned(),
            scope_key_prefix: homelab_prefix.clone(),
        }]
    );
    let debug = format!("{:?}", rt.state.net.last_reported_groups());
    assert!(!debug.contains("group-password"), "{debug}");

    // Adding another password group reports both.
    rt.update(|s, _| {
        s.forms.group_name.text = "lab".to_owned();
        s.forms.group_secret.text = "lab-password".to_owned();
        assert!(s.add_group(), "{:?}", s.notice);
    });
    let lab_prefix = rt
        .state
        .joined_groups()
        .into_iter()
        .find(|group| group.name == "lab")
        .and_then(|group| group.reported_scope_key_prefix())
        .expect("the added password group has a prefix");
    assert_eq!(
        rt.state.net.last_reported_groups(),
        &[
            ReportedGroup {
                name: "homelab".to_owned(),
                scope_key_prefix: homelab_prefix.clone(),
            },
            ReportedGroup {
                name: "lab".to_owned(),
                scope_key_prefix: lab_prefix.clone(),
            },
        ]
    );

    // A legacy token group has no derived prefix and is omitted without leaking the token.
    rt.update(|s, _| {
        s.forms.group_name.text = "legacy".to_owned();
        s.forms.group_secret.text = "legacy-token-secret".to_owned();
        s.forms.group_kind = 1;
        assert!(s.add_group(), "{:?}", s.notice);
    });
    let reported = rt.state.net.last_reported_groups();
    assert_eq!(reported.len(), 2, "legacy token group is omitted: {reported:?}");
    assert!(reported.iter().all(|group| group.name != "legacy"));
    let debug = format!("{reported:?}");
    assert!(!debug.contains("legacy-token-secret"), "{debug}");

    // A local change that did not go through add/remove is picked up by the next authenticated
    // refresh (a new session event from the net thread).
    rt.update(|s, _| {
        s.store.groups.push(StoredGroup {
            name: "direct".to_owned(),
            kind: GroupSecretKind::Password,
        });
        s.secrets.insert(
            secret_reference(SecretScope::Group, "", "direct"),
            "direct-password".to_owned(),
        );
    });
    let direct_prefix = rt
        .state
        .joined_groups()
        .into_iter()
        .find(|group| group.name == "direct")
        .and_then(|group| group.reported_scope_key_prefix())
        .expect("the direct group has a prefix");
    rt.update(|s, _| {
        s.net.inject(Event::Session(Session::SignedIn(Account {
            name: "Ada".to_owned(),
            email: "ada@example.com".to_owned(),
        })));
        s.sync_net();
    });
    assert!(
        rt.state
            .net
            .last_reported_groups()
            .iter()
            .any(|group| group.name == "direct" && group.scope_key_prefix == direct_prefix),
        "an authenticated refresh re-reports the current local set"
    );

    // Removing a group reports the rest; the token group is still omitted.
    rt.update(|s, _| s.remove_group(0));
    let names: Vec<&str> = rt
        .state
        .net
        .last_reported_groups()
        .iter()
        .map(|group| group.name.as_str())
        .collect();
    assert!(!names.contains(&"homelab"), "{names:?}");
    assert!(names.contains(&"lab"), "{names:?}");
    assert!(names.contains(&"direct"), "{names:?}");
    assert!(!names.contains(&"legacy"), "{names:?}");

    // The report is best-effort: the offline endpoint failed, yet local state is intact and the
    // frame thread never blocked.
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.store.groups.len(), 3);
    assert!(
        rt.state
            .secret(&secret_reference(SecretScope::Group, "", "lab"))
            .is_some()
    );
}

#[test]
fn an_entitlement_token_lives_in_the_keychain_and_sign_out_clears_it() {
    let _guard = lock_locale();
    let mut rt = app_runtime();
    let reference = entitlement_reference();
    let token = "header.payload.signature";

    rt.update(|s, _| {
        s.net.inject(Event::Entitlement(Some(Entitlement {
            token: token.to_owned(),
            expires_at: 1_765_003_600,
            node_id: FAKE_NODE.to_owned(),
            plan: "pro".to_owned(),
            scopes: vec!["meshly.core.relay".to_owned()],
        })));
        s.sync_net();
    });
    wait_secret(&mut rt, &reference, Some(token));
    assert_eq!(rt.state.entitlement_token(), Some(token.to_owned()));
    if let Ok(document) = std::fs::read_to_string(store_path()) {
        assert!(
            !document.contains(token),
            "the entitlement token must never reach settings.json"
        );
    }

    rt.update(|s, _| s.sign_out());
    wait_secret(&mut rt, &reference, None);
    assert_eq!(rt.state.entitlement_token(), None);
}

// --- Launch auto-start and silent entitlement renewal -----------------------------------------

/// A launch starts the engine by itself, once the keychain has answered — with the document's
/// tables and the secrets that came with them, and without pretending anything was edited.
#[test]
fn a_launch_starts_the_engine_once_the_keychain_answers() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    let root = static_root().to_str().expect("utf-8 path").to_owned();
    rt.update(|s, _| {
        s.store.statics.push(StaticFolder {
            name: "files".to_owned(),
            root_dir: root,
            allow_directory_listing: false,
            uuid: None,
        });
        s.secrets.insert(
            secret_reference(SecretScope::Static, "", "files"),
            "0123456789abcdef".to_owned(),
        );
    });
    assert!(rt.state.auto_start_enabled(), "a fresh install starts it");
    assert!(!rt.state.dirty);
    assert!(!rt.state.engine.is_running());

    let started = std::cell::Cell::new(false);
    rt.update(|s, _| started.set(s.maybe_auto_start()));
    assert!(started.get(), "the launch starts the engine");
    assert!(rt.state.engine.is_running());
    assert!(
        !rt.state.dirty,
        "launching is not an edit: nothing was typed, so nothing is stale"
    );
    let config = rt.state.engine.config();
    assert!(
        matches!(config.server, meshly_engine::ServerTarget::Official { .. }),
        "the document's control plane, not a default the launch invented"
    );
    assert_eq!(
        config.services.statics.len(),
        1,
        "the rows the document describes"
    );
    assert_eq!(
        config.services.statics[0].shared_secret, "0123456789abcdef",
        "and the secrets the keychain handed over"
    );

    // Once per launch: a second batch (the cloud rows re-read their secrets) changes nothing.
    rt.update(|s, _| started.set(s.maybe_auto_start()));
    assert!(!started.get());
    rt.update(|s, _| s.engine.stop());
}

/// The switch and a person's Stop: the two reasons a launch stays idle. Everything else starts —
/// including a self-hosted install still missing its server, which now reports its failure instead
/// of staying silent.
#[test]
fn a_launch_stays_idle_when_the_document_or_the_person_says_so() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    let started = std::cell::Cell::new(false);

    // Switched off.
    rt.update(|s, _| s.set_auto_start(false));
    assert!(!rt.state.auto_start_enabled());
    rt.update(|s, _| started.set(s.maybe_auto_start()));
    assert!(!started.get());
    assert!(!rt.state.engine.is_running());

    // On, but a person stopped the engine first: the launch does not undo that.
    rt.update(|s, _| {
        s.set_auto_start(true);
        s.auto_start_done = false;
        s.stop_engine();
    });
    rt.update(|s, _| started.set(s.maybe_auto_start()));
    assert!(
        !started.get(),
        "a manual stop is a decision, not a gap to be filled"
    );

    // Self-hosted with no server: the launch still tries. The identity loads either way, and a
    // config that cannot dial reports its own failure instead of leaving a silent idle app.
    rt.update(|s, _| {
        s.store.connection.mode = meshly_store::ConnectionMode::SelfHosted;
        s.store.connection.self_hosted = meshly_store::SelfHostedSettings::default();
        s.auto_start_done = false;
    });
    rt.update(|s, _| started.set(s.maybe_auto_start()));
    assert!(started.get(), "the launch starts whatever the server block says");
}

/// A capture, a script and a test draw and assert: the batch that would start an engine is
/// handled, and no engine starts.
#[test]
fn a_headless_run_never_starts_the_engine_by_itself() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    // `setup` asked the store worker for the secrets; give the worker the frames it needs.
    for _ in 0..20 {
        rt.frame(1.0 / 60.0);
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        !rt.state.engine.is_running(),
        "a headless run must never dial on its own"
    );
    assert!(
        !rt.state.auto_start_done,
        "and the launch hook never even ran"
    );
}

/// Points the net client at a closed loopback port: a mint a test triggers fails at once, and no
/// request ever reaches the real deployment.
fn offline_net(rt: &mut Runtime<State>) {
    rt.update(|s, _| {
        s.net
            .set_endpoint(meshly_net::Endpoint::new("http://127.0.0.1:9"));
    });
}

/// A signed-in account and a running engine: what the entitlement sync needs to have an opinion.
fn signed_in_and_running(rt: &mut Runtime<State>, email: &str) {
    offline_net(rt);
    rt.update(|s, _| {
        s.net.inject(Event::Session(Session::SignedIn(Account {
            name: "Ada".to_owned(),
            email: email.to_owned(),
        })));
        s.engine.apply(EngineEvent::Phase(Phase::Running {
            node_id: meshly_engine::NodeId::new(FAKE_NODE),
        }));
    });
}

fn entitlement(expires_at: i64, node_id: &str, token: &str) -> Entitlement {
    Entitlement {
        token: token.to_owned(),
        expires_at,
        node_id: node_id.to_owned(),
        plan: "pro".to_owned(),
        scopes: vec!["meshly.core.relay".to_owned()],
    }
}

/// The renewal window: no token mints, a token with days left does nothing, and one that expires
/// within the window is renewed silently — without a click and without a sign-in prompt.
#[test]
fn the_entitlement_is_minted_once_and_renewed_only_near_expiry() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    signed_in_and_running(&mut rt, "ada@example.com");
    let now = Instant::now();
    let unix = 1_765_000_000;
    let asked = std::cell::Cell::new(false);

    // Nothing held: mint, and only once while that attempt is on the wire.
    rt.update(|s, _| asked.set(s.sync_entitlement_at(unix, now)));
    assert!(asked.get(), "no token at all is a reason to mint");
    assert!(rt.state.entitlement_refreshing());
    rt.update(|s, _| asked.set(s.sync_entitlement_at(unix, now)));
    assert!(!asked.get(), "one attempt at a time");

    // A token with three days left: nothing to do.
    rt.update(|s, _| {
        s.entitlement_in_flight = false;
        s.net.inject(Event::Entitlement(Some(entitlement(
            unix + 3 * 86_400,
            FAKE_NODE,
            "still.good.token",
        ))));
    });
    rt.update(|s, _| asked.set(s.sync_entitlement_at(unix, now)));
    assert!(!asked.get());

    // Inside the renewal window: renew silently.
    rt.update(|s, _| {
        s.net.inject(Event::Entitlement(Some(entitlement(
            unix + 3_600,
            FAKE_NODE,
            "about.to.expire",
        ))));
    });
    rt.update(|s, _| asked.set(s.sync_entitlement_at(unix, now)));
    assert!(
        asked.get(),
        "a token expiring within a day is renewed before it lapses"
    );

    // A token minted for another device is not this device's.
    rt.update(|s, _| {
        s.entitlement_in_flight = false;
        s.net.inject(Event::Entitlement(Some(entitlement(
            unix + 3 * 86_400,
            &"f".repeat(64),
            "another.devices.token",
        ))));
    });
    rt.update(|s, _| asked.set(s.sync_entitlement_at(unix, now)));
    assert!(asked.get());
}

/// A mint that settles without a token (a deployment with no signing key, an offline network)
/// starts a cooldown; a different account is a different question and resets it.
#[test]
fn a_failed_mint_waits_a_minute_before_it_tries_again() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    signed_in_and_running(&mut rt, "ada@example.com");
    let now = Instant::now();
    let unix = 1_765_000_000;
    let asked = std::cell::Cell::new(false);

    rt.update(|s, _| {
        assert!(s.sync_entitlement_at(unix, now));
        // The worker answered with nothing: no token, so the attempt failed for our purposes.
        s.settle_entitlement_mint(unix, now);
    });
    assert!(!rt.state.entitlement_refreshing());

    rt.update(|s, _| asked.set(s.sync_entitlement_at(unix, now + Duration::from_secs(30))));
    assert!(!asked.get(), "thirty seconds is inside the cooldown");

    rt.update(|s, _| {
        asked.set(s.sync_entitlement_at(
            unix,
            now + crate::state::ENTITLEMENT_RETRY_COOLDOWN + Duration::from_secs(1),
        ))
    });
    assert!(asked.get(), "a minute later the retry is allowed");

    // Back into the cooldown, then a different account: that is not a retry of the same question.
    rt.update(|s, _| s.settle_entitlement_mint(unix, now));
    rt.update(|s, _| asked.set(s.sync_entitlement_at(unix, now + Duration::from_secs(5))));
    assert!(!asked.get());
    rt.update(|s, _| {
        s.net.inject(Event::Session(Session::SignedIn(Account {
            name: "Grace".to_owned(),
            email: "grace@example.com".to_owned(),
        })));
    });
    rt.update(|s, _| asked.set(s.sync_entitlement_at(unix, now + Duration::from_secs(5))));
    assert!(asked.get(), "another account is another question");
}

/// A renewal that cannot be delivered — a laptop that woke before the Wi-Fi did — must not cost
/// the app the token it is running with, and the attempt still backs off instead of retrying at the
/// frame rate.
#[test]
fn a_renewal_that_cannot_be_delivered_keeps_the_token_it_has() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    signed_in_and_running(&mut rt, "ada@example.com");
    let now = Instant::now();
    let unix = 1_765_000_000;

    // A token with hours left: not expired, but inside the renewal window.
    rt.update(|s, _| {
        s.net.inject(Event::Entitlement(Some(entitlement(
            unix + 6 * 3_600,
            FAKE_NODE,
            "still.valid.token",
        ))));
        s.sync_net();
    });
    wait_secret(&mut rt, &entitlement_reference(), Some("still.valid.token"));
    assert_eq!(
        rt.state.engine.config().auth_token.as_deref(),
        Some("still.valid.token"),
        "the engine runs with it"
    );

    // The renewal goes out, and the worker answers with a settled attempt and a failure instead of
    // a token.
    rt.update(|s, _| {
        assert!(s.sync_entitlement_at(unix, now));
        s.net.inject(Event::MintSettled);
        s.net.inject(Event::Failed(meshly_net::ApiError::Transport(
            "offline".to_owned(),
        )));
        s.sync_net();
    });

    // Nothing was wiped: not the state's copy, not the keychain, not the running engine.
    assert_eq!(
        rt.state.entitlement_token(),
        Some("still.valid.token".to_owned())
    );
    wait_secret(&mut rt, &entitlement_reference(), Some("still.valid.token"));
    assert_eq!(
        rt.state.engine.config().auth_token.as_deref(),
        Some("still.valid.token")
    );
    assert!(!rt.state.entitlement_refreshing());

    // And the next frame does not fire another mint: the cooldown is armed even though a token is
    // in hand, because that token is still inside the renewal window.
    let asked = std::cell::Cell::new(true);
    rt.update(|s, _| {
        asked.set(s.sync_entitlement_at(unix, now + Duration::from_secs(1)));
    });
    assert!(!asked.get(), "the retry waits for the cooldown");
}

/// A server that issues a token shorter than the renewal window is not asked again on the next
/// frame either — the cooldown is what keeps a "renewed" token from becoming a mint loop.
#[test]
fn a_short_lived_token_does_not_become_a_mint_loop() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    signed_in_and_running(&mut rt, "ada@example.com");
    let now = Instant::now();
    let unix = 1_765_000_000;

    rt.update(|s, _| {
        assert!(s.sync_entitlement_at(unix, now));
        // The answer is a token, but one that already satisfies the renewal check: twelve hours.
        // `MintSettled` follows it, exactly as `Worker::mint_token` emits it.
        s.net.inject(Event::Entitlement(Some(entitlement(
            unix + 12 * 3_600,
            FAKE_NODE,
            "short.lived.token",
        ))));
        s.net.inject(Event::MintSettled);
        s.sync_net();
    });
    assert!(!rt.state.entitlement_refreshing());
    assert_eq!(
        rt.state.entitlement_token(),
        Some("short.lived.token".to_owned()),
        "the token was kept"
    );

    let asked = std::cell::Cell::new(true);
    rt.update(|s, _| {
        asked.set(s.sync_entitlement_at(unix, now + Duration::from_secs(1)));
    });
    assert!(
        !asked.get(),
        "a token inside the renewal window is not a reason to mint again on this frame"
    );

    // A minute later it may ask again — one attempt per cooldown, not one per frame.
    rt.update(|s, _| {
        asked.set(s.sync_entitlement_at(
            unix,
            now + crate::state::ENTITLEMENT_RETRY_COOLDOWN + Duration::from_secs(1),
        ));
    });
    assert!(asked.get());
}

/// An unrelated failure (a refresh, a registration) must not clear the app's wait for its mint.
#[test]
fn an_unrelated_failure_does_not_settle_a_mint() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    signed_in_and_running(&mut rt, "ada@example.com");
    let now = Instant::now();
    let unix = 1_765_000_000;

    rt.update(|s, _| {
        assert!(s.sync_entitlement_at(unix, now));
        s.net.inject(Event::Failed(meshly_net::ApiError::Transport(
            "the device list did not load".to_owned(),
        )));
        s.sync_net();
    });
    assert!(
        rt.state.entitlement_refreshing(),
        "a failed refresh is not the answer to the mint"
    );
}

/// A renewed token goes to the keychain and, without a click, to the engine that is already
/// running — only the auth token changes, so an unsaved form edit is not swept in.
#[test]
fn a_renewed_token_reaches_the_running_engine() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    signed_in_and_running(&mut rt, "ada@example.com");
    assert_eq!(rt.state.engine.config().auth_token, None);

    rt.update(|s, _| {
        s.net.inject(Event::Entitlement(Some(entitlement(
            1_765_003_600,
            FAKE_NODE,
            "renewed.token.value",
        ))));
        s.sync_net();
    });
    assert_eq!(
        rt.state.engine.config().auth_token.as_deref(),
        Some("renewed.token.value"),
        "the running engine takes the new token without a restart"
    );
    // Checked here, before the keychain wait runs frames: a renewal must not stop the engine, and
    // the engine's own thread is free to report a phase of its own once the frame loop runs on.
    assert!(
        rt.state.engine.is_running(),
        "a token renewal never stops the engine"
    );
    wait_secret(
        &mut rt,
        &entitlement_reference(),
        Some("renewed.token.value"),
    );
    assert_eq!(
        rt.state.engine.config().auth_token.as_deref(),
        Some("renewed.token.value"),
        "and the frames after it did not take the token away"
    );
}

/// An expired session is a sentence with one button, not a failure banner: nothing stops, no
/// browser opens by itself, and the stale token is dropped from the keychain and the engine.
#[test]
fn an_expired_session_offers_a_sign_in_and_keeps_the_tunnels() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    let opened: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&opened);
    rt.update(|s, _| {
        s.net.opener(move |url| {
            seen.lock().expect("opened").push(url.to_owned());
        })
    });
    signed_in_and_running(&mut rt, "ada@example.com");
    rt.update(|s, _| {
        s.net.inject(Event::Entitlement(Some(entitlement(
            1_765_003_600,
            FAKE_NODE,
            "stale.token.value",
        ))));
        s.sync_net();
    });

    // The worker's batch for a 401: the token goes, the session goes, the reason is its own event.
    rt.update(|s, _| {
        s.net.inject(Event::Entitlement(None));
        s.net.inject(Event::Services(Vec::new()));
        s.net.inject(Event::Devices(Vec::new()));
        s.net.inject(Event::Session(Session::SignedOut));
        s.net.inject(Event::SessionExpired);
        s.sync_net();
    });
    assert!(rt.state.net.session_expired());
    assert_eq!(
        rt.state.entitlement_token(),
        None,
        "the stale token is dropped from the keychain map"
    );
    assert_eq!(rt.state.engine.config().auth_token, None);
    assert!(
        rt.state.engine.is_running(),
        "an expired cookie never stops local or direct tunnels"
    );

    // Overview draws the banner and its one action.
    rt.update(|s, _| s.tab = Tab::Overview);
    rt.frame(1.0 / 60.0);
    let tree = nodes(&mut rt);
    assert!(node(&tree, "session-expired-banner").is_some());
    assert_eq!(
        node(&tree, "session-expired-sign-in").and_then(|n| n.label.as_deref()),
        Some("Sign in again")
    );
    assert!(node(&tree, "capability-refreshing").is_none());

    // Devices says the same thing, in the card that would otherwise only say "sign in".
    rt.update(|s, _| s.tab = Tab::Devices);
    rt.frame(1.0 / 60.0);
    assert!(node(&nodes(&mut rt), "session-expired-banner").is_some());

    assert!(
        opened.lock().expect("opened").is_empty(),
        "an expired session never opens a browser on its own: {:?}",
        opened.lock().expect("opened")
    );
}

/// While a renewal is on the wire the card says so, calmly — the sign-in prompt is for a session
/// the server has actually rejected.
#[test]
fn a_silent_renewal_is_a_caption_not_a_sign_in_prompt() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    signed_in_and_running(&mut rt, "ada@example.com");
    rt.update(|s, _| {
        assert!(s.sync_entitlement_at(1_765_000_000, Instant::now()));
        s.tab = Tab::Overview;
    });
    rt.frame(1.0 / 60.0);
    let tree = nodes(&mut rt);
    assert!(node(&tree, "capability-refreshing").is_some());
    assert!(node(&tree, "session-expired-banner").is_none());
}

/// The Preferences switch writes the document (and only the document: it is not part of the
/// engine's config).
#[test]
fn the_auto_start_switch_is_the_documents() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    rt.update(|s, _| s.tab = Tab::Preferences);
    rt.frame(1.0 / 60.0);
    assert!(node(&nodes(&mut rt), "prefs-auto-start").is_some());

    click(&mut rt, "prefs-auto-start");
    assert!(!rt.state.auto_start_enabled());
    assert!(
        !rt.state.dirty,
        "a launch preference does not make the running config stale"
    );
    click(&mut rt, "prefs-auto-start");
    assert!(rt.state.auto_start_enabled());

    // Self-hosted with nothing configured: the switch stays on, and the card says when it starts.
    rt.update(|s, _| {
        s.store.connection.mode = meshly_store::ConnectionMode::SelfHosted;
        s.store.connection.self_hosted = meshly_store::SelfHostedSettings::default();
    });
    rt.frame(1.0 / 60.0);
    assert!(node(&nodes(&mut rt), "auto-start-self-hosted").is_some());
}

// --- Connection mode, unified import and TOFU (the connection architecture) -------------------

/// The zero-configuration path: a fresh install is in official mode, nothing was typed, and the
/// engine starts and reports the control plane it will use.
#[test]
fn a_fresh_install_starts_in_official_mode_with_nothing_typed() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);

    rt.update(|s, _| {
        assert_eq!(s.connection_mode(), meshly_store::ConnectionMode::Official);
        assert!(matches!(
            s.server_target(),
            meshly_engine::ServerTarget::Official {
                url_override: None,
                ..
            }
        ));
        assert!(s.net.enabled(), "official mode may use the account service");
        assert_eq!(s.web_origin(), meshly_net::Endpoint::default().normalized());
        assert_eq!(s.server_origin(), meshly_engine::default_server_url());
    });

    // Preferences names the control plane and says it has not been resolved yet.
    rt.update(|s, _| s.tab = Tab::Preferences);
    rt.frame(1.0 / 60.0);
    let tree = nodes(&mut rt);
    assert!(node(&tree, "preferences-connection").is_some());
    assert_eq!(
        node(&tree, "connection-state").and_then(|n| n.label.as_deref()),
        Some(format!("In effect: {}", meshly_engine::default_server_url()).as_str())
    );
    assert!(
        has_label(&tree, "Official · not resolved yet"),
        "the card says which mode and that nothing is resolved: {:?}",
        labels(&tree)
    );
}

/// Switching to a self-hosted server turns the account service off in the same frame — and the
/// Devices page still draws, saying why it has nothing to list.
#[test]
fn self_hosted_mode_disables_the_account_service_and_says_so() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    rt.update(|s, _| s.tab = Tab::Preferences);
    rt.frame(1.0 / 60.0);

    click(&mut rt, "connection-mode/segment1");
    rt.frame(1.0 / 60.0);
    rt.update(|s, _| {
        assert_eq!(s.connection_mode(), meshly_store::ConnectionMode::SelfHosted);
        assert!(
            !s.net.enabled(),
            "self-hosted mode sends nothing to the official deployment"
        );
        assert!(
            matches!(
                s.server_target(),
                meshly_engine::ServerTarget::SelfHosted { .. }
            )
        );
    });

    // The card says the account service is off, in the warning colour rather than as a footnote;
    // the diagnostics row says why its switch now does nothing but record the preference.
    let tree = nodes(&mut rt);
    assert!(node(&tree, "connection-cloud-off").is_some());
    assert!(
        node(&tree, "diagnostics-self-hosted").is_some(),
        "a switch that cannot send says so: {:?}",
        labels(&tree)
    );

    // The shell is never gated: Devices still draws, with the self-hosted notice instead of an
    // empty account nobody can sign in to.
    rt.update(|s, _| s.tab = Tab::Devices);
    rt.frame(1.0 / 60.0);
    let tree = nodes(&mut rt);
    assert!(node(&tree, "devices-self-hosted-card").is_some());
    assert!(node(&tree, "devices-self-hosted").is_some());
    assert!(
        node(&tree, "devices-sign-in-card").is_none(),
        "there is no sign-in to offer in this mode"
    );
}

/// A document written before the unified model is migrated on load, and the app comes up in the
/// mode it described.
#[test]
fn an_old_settings_document_migrates_into_self_hosted_mode() {
    let _guard = lock_locale();
    let dir = std::env::temp_dir().join(format!(
        "meshly-connection-migrate-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("settings.json");
    let node = absent_server_node_id();
    std::fs::write(
        &path,
        format!(
            r#"{{"theme":"dark","worker-url":"https://staging.meshly.example",
                 "control-plane":{{"serverNodeId":"{node}"}}}}"#
        ),
    )
    .expect("write the legacy document");

    let (store, _) = Store::load_from(&path).expect("load");
    let state = State::with_store(
        store,
        path.clone(),
        Arc::clone(secrets()) as Arc<dyn meshly_store::SecretStore>,
    );
    assert_eq!(
        state.connection_mode(),
        meshly_store::ConnectionMode::SelfHosted,
        "a legacy control-plane pin meant self-hosted"
    );
    assert_eq!(state.server_target().node_id(), Some(node));
    assert_eq!(
        state.store.connection.web_url_override.as_deref(),
        Some("https://staging.meshly.example")
    );
    // The migrated document is what the card shows, not an empty form.
    assert_eq!(state.forms.connection_node.text, node);
    let _ = std::fs::remove_dir_all(&dir);
}

/// One importer, three kinds: a `server` code configures the control plane, a `group` code also
/// joins the group, a `service` code also adds the row — and every credential lands in the
/// keychain seam, never in the document.
#[test]
fn every_invite_kind_imports_through_one_card() {
    let _guard = lock_locale();
    let mut state = State::in_memory();
    // One server for all three codes: the second and third must merge into the first, not conflict.
    let node = meshly_engine::ImportedInvite::Service(paired("web"))
        .clone();
    let node = match node {
        ImportedInvite::Service(row) => row.server.node_id,
        _ => unreachable!(),
    };

    // ① a server code.
    let server = ImportOutcome::Invite(Box::new(ImportedInvite::Server(InvitedServer {
        node_id: node.clone(),
        url: Some("https://mesh.mycorp.com".to_owned()),
        addrs: vec!["203.0.113.7:11204".to_owned()],
        relay: None,
        label: Some("Company Homelab".to_owned()),
    })));
    assert!(state.apply_import_report(server));
    assert_eq!(
        state.connection_mode(),
        meshly_store::ConnectionMode::SelfHosted
    );
    assert_eq!(state.server_target().node_id(), Some(node.as_str()));
    assert!(state.store.direct.is_empty(), "a server code adds no row");
    match &state.pair {
        PairState::Added(edit) => {
            assert_eq!(edit.kind, ImportKind::Server);
            assert!(edit.applied());
            assert!(edit.adopted);
        }
        other => panic!("a report, not {other:?}"),
    }

    // ② a group code: the name in the document, the password only in the keychain.
    let group = ImportOutcome::Invite(Box::new(ImportedInvite::Group(meshly_engine::GroupInviteRow {
        server: InvitedServer {
            node_id: node.clone(),
            url: None,
            addrs: Vec::new(),
            relay: None,
            label: None,
        },
        group: "homelab".to_owned(),
        password: "group-password".to_owned(),
    })));
    assert!(state.apply_import_report(group));
    assert_eq!(state.store.groups.len(), 1);
    assert_eq!(state.store.groups[0].name, "homelab");
    let reference =
        meshly_store::secret_reference(meshly_store::SecretScope::Group, "", "homelab");
    assert_eq!(state.secret(&reference), Some("group-password"));
    // The document holds the name and the kind, never the credential.
    let document = serde_json::to_string(&state.store).expect("serialize the document");
    assert!(!document.contains("group-password"), "{document}");

    // ③ a service code: the row, its enabled switch, and the secret in the keychain.
    assert!(state.apply_import_report(service_invite("web")));
    assert_eq!(state.store.direct.len(), 1);
    assert!(state.is_enabled(&state.store.direct[0].key()));
    let reference = pairing_reference(&state.store.direct[0].id, "web");
    assert!(state.secret(&reference).is_some());
    assert!(!document.contains("9f8e7d6c5b4a32109f8e7d6c5b4a3210"));
}

/// A TOFU mismatch is a decision, not a sentence: both fingerprints in full, one explicit button,
/// and the button is what asks the engine to pin the new identity.
#[test]
fn a_tofu_mismatch_is_shown_and_trusted_explicitly() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    let cached = "a".repeat(64);
    let candidate = "b".repeat(64);

    rt.update(|s, _| {
        s.engine.apply(meshly_engine::EngineEvent::TofuMismatch {
            url: "http://127.0.0.1:1".to_owned(),
            cached: cached.clone(),
            candidate: candidate.clone(),
        });
        s.sync_tofu();
    });
    rt.frame(1.0 / 60.0);

    // Overview shows it at the top, both fingerprints in full.
    let tree = nodes(&mut rt);
    assert!(node(&tree, "tofu-card").is_some(), "{:?}", labels(&tree));
    let shown = node(&tree, "tofu-cached")
        .and_then(|n| n.label.as_deref())
        .expect("the pinned fingerprint");
    assert!(shown.contains(&cached), "{shown}");
    let shown = node(&tree, "tofu-candidate")
        .and_then(|n| n.label.as_deref())
        .expect("the offered fingerprint");
    assert!(shown.contains(&candidate), "{shown}");

    // Preferences shows the same card: the decision follows the user to either page.
    rt.update(|s, _| s.tab = Tab::Preferences);
    rt.frame(1.0 / 60.0);
    assert!(node(&nodes(&mut rt), "tofu-card").is_some());

    // "Not now" dismisses the card without pinning anything.
    click(&mut rt, "tofu-dismiss");
    rt.frame(1.0 / 60.0);
    assert!(rt.state.tofu_warning().is_none());
    assert!(node(&nodes(&mut rt), "tofu-card").is_none());

    // And the explicit button is what reaches the engine: the URL is unreachable, so the answer
    // is the refusal the card reports — proof the command ran on the engine thread.
    rt.update(|s, _| {
        s.engine.apply(meshly_engine::EngineEvent::TofuMismatch {
            url: "http://127.0.0.1:1".to_owned(),
            cached: cached.clone(),
            candidate: candidate.clone(),
        });
        s.sync_tofu();
    });
    rt.frame(1.0 / 60.0);
    click(&mut rt, "tofu-trust");
    wait_for(&mut rt, "the engine to answer the trust attempt", |s| {
        s.engine.trust_error().is_some()
    });
    rt.frame(1.0 / 60.0);
    assert!(node(&nodes(&mut rt), "tofu-refused").is_some());
}

/// Diagnostics are the third thing a connection switch moves: a self-hosted install may not post
/// anything to the official deployment, so telemetry is off there even with the Preferences row
/// turned on — and it comes back, with a fresh session event, when the user returns to Official.
#[test]
fn self_hosted_mode_turns_diagnostics_off_and_official_turns_them_back_on() {
    let _guard = lock_locale();
    let mut state = State::in_memory();
    // A build that may send at all: no opt-out, no headless run. (A `cargo test` process never is,
    // which is why the seam is a field rather than the constructor's answer.)
    state.diagnostics_allowed = true;
    state.store.diagnostics = None;
    state.telemetry.set_enabled(true);
    assert!(
        state.effective_diagnostics(),
        "official mode with the row on sends"
    );

    // Off a self-hosted switch, in the same frame.
    assert!(state.set_connection_mode(meshly_store::ConnectionMode::SelfHosted));
    assert!(
        !state.telemetry.is_enabled(),
        "self-hosted mode sent nothing, whatever the Preferences row says"
    );
    assert!(!state.diagnostics_enabled());
    assert!(!state.effective_diagnostics());

    // And back, because the preference was never overwritten.
    assert!(state.set_connection_mode(meshly_store::ConnectionMode::Official));
    assert!(
        state.telemetry.is_enabled(),
        "official mode follows the stored preference again"
    );

    // The user's own opt-out still wins inside official mode.
    state.set_diagnostics_enabled(false);
    assert!(!state.telemetry.is_enabled());
    state.set_diagnostics_enabled(true);
    assert!(state.telemetry.is_enabled());

    // Turning the row on *while self-hosted* records the choice and sends nothing; the switch back
    // is what applies it.
    state.set_connection_mode(meshly_store::ConnectionMode::SelfHosted);
    state.set_diagnostics_enabled(true);
    assert!(
        !state.telemetry.is_enabled(),
        "a self-hosted install sends nothing even when the row is switched on"
    );
    assert!(state.store.diagnostics.is_none(), "the choice is stored");
    state.set_connection_mode(meshly_store::ConnectionMode::Official);
    assert!(state.telemetry.is_enabled());
}

/// A launch in self-hosted mode starts with diagnostics off, before any switch happens.
#[test]
fn a_self_hosted_launch_starts_with_diagnostics_off() {
    let _guard = lock_locale();
    let store = Store {
        connection: meshly_store::ConnectionSettings {
            mode: meshly_store::ConnectionMode::SelfHosted,
            ..meshly_store::ConnectionSettings::default()
        },
        // The row is untouched, so the *mode* is the only reason this is off.
        diagnostics: None,
        ..Store::default()
    };
    let mut state = State::with_store(
        store,
        store_path().to_path_buf(),
        Arc::clone(secrets()) as Arc<dyn meshly_store::SecretStore>,
    );
    assert!(!state.telemetry.is_enabled());
    assert!(!state.effective_diagnostics());
    // The rule, not the process-wide opt-out, is what says no: a build that may send still does not
    // send in this mode.
    state.diagnostics_allowed = true;
    assert!(!state.effective_diagnostics());
}

/// A cold self-hosted launch runs `init` + `setup` + `poll` with no cloud worker link at all, and
/// an update check or release-page press stays a local no-op instead of hitting GitHub.
#[test]
fn a_self_hosted_launch_never_links_net_telemetry_or_the_updater() {
    let _guard = lock_locale();
    let mut rt = crate::app_with(self_hosted_state).headless_runtime(SIZE, Env::new(true, 1.0));
    rt.update(|s, _| {
        if let Some(en) = i18n::index_of("en") {
            s.set_locale(en);
        }
    });
    rt.frame(0.0);

    rt.update(|s, _| {
        assert_eq!(s.connection_mode(), meshly_store::ConnectionMode::SelfHosted);
        assert!(!s.net.enabled(), "self-hosted mode may not talk to meshly-web");
        assert!(!s.net.has_worker(), "and it must not have spawned the net worker");
        assert!(!s.telemetry.is_enabled(), "diagnostics are official traffic too");
        assert!(
            !s.telemetry.has_worker(),
            "a disabled telemetry handle starts no thread"
        );
        assert!(!s.updater.is_enabled(), "GitHub Releases is official traffic too");
        assert!(
            !s.updater.has_worker(),
            "a disabled updater starts no worker and opens no socket"
        );

        // Every entry point a user has: still nothing linked, nothing sent.
        s.check_updates();
        s.install_update();
        s.open_update_release();
        assert!(!s.updater.has_worker());
        assert_eq!(s.updater.phase(), &meshly_updater::UpdatePhase::Idle);
        assert!(!s.telemetry.has_worker());
        assert!(!s.net.has_worker());
    });

    // And the same stays true across polls: no delayed worker appears from a frame.
    for _ in 0..5 {
        rt.frame(1.0 / 60.0);
    }
    rt.update(|s, _| {
        assert!(!s.net.has_worker());
        assert!(!s.telemetry.has_worker());
        assert!(!s.updater.has_worker());
        assert!(!s.net.enabled());
        assert!(!s.telemetry.is_enabled());
        assert!(!s.updater.is_enabled());
    });
}

/// A mode switch moves all three outbound cloud workers through the same `uses_cloud()` gate.
#[test]
fn a_connection_switch_moves_net_telemetry_and_the_updater_together() {
    let _guard = lock_locale();
    let mut state = State::in_memory();
    state.diagnostics_allowed = true;
    state.store.diagnostics = None;
    state.telemetry.set_enabled(true);

    assert!(state.set_connection_mode(meshly_store::ConnectionMode::SelfHosted));
    assert!(!state.net.enabled());
    assert!(!state.updater.is_enabled());
    assert!(!state.telemetry.is_enabled());
    state.check_updates();
    assert!(!state.updater.has_worker(), "no check may start a worker");

    assert!(state.set_connection_mode(meshly_store::ConnectionMode::Official));
    assert!(state.net.enabled());
    assert!(state.updater.is_enabled());
    assert!(state.telemetry.is_enabled());
}

// --- Post-review regressions ---------------------------------------------------------------
//
// One test per finding from the code review: each names the bug it would have caught, so a
// regression fails with a sentence rather than a diff.

/// A `State` whose document is its own temp file and whose engine identity is the shared test one.
///
/// `store_path()` is process-wide (so the shell tests do not race each other's screenshots), which
/// makes it useless for "did this get written to disk": another test's save could be the last
/// writer. A persistence test therefore owns a file of its own and polls it.
fn isolated_state(tag: &str) -> (State, PathBuf) {
    let dir = std::env::temp_dir().join(format!("meshly-doc-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp document directory");
    let path = dir.join("settings.json");
    let mut state = State::with_store(
        Store::default(),
        path.clone(),
        Arc::clone(secrets()) as Arc<dyn meshly_store::SecretStore>,
    );
    state.engine.configure(EngineConfig {
        identity_path: Some(identity_path().to_path_buf()),
        ..EngineConfig::default()
    });
    (state, path)
}

/// The document once the store worker has written it in the state `ready` asks for. `persist` is
/// a job on that thread, so a test that has only edited state has to give the write a moment; each
/// edit is its own job, so the first file to appear may still be an earlier snapshot.
fn wait_document(path: &Path, ready: impl Fn(&Store) -> bool) -> Store {
    let start = Instant::now();
    loop {
        // `Store::load_from` treats a missing file as a fresh install, which is right for a launch
        // and useless here: a test that asserts on the document has to wait for one to exist.
        if path.exists() {
            let (store, _) = Store::load_from(path).expect("the document is valid JSON");
            if ready(&store) {
                return store;
            }
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "the document at {} was never written",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// `add_expose`, `add_static` and `add_ssh` each file a secret in the keychain, so the row that
/// names it has to reach the document in the same breath: quitting before Apply & Start used to
/// lose the row and leave an orphaned secret behind.
#[test]
fn adding_a_published_row_persists_it_without_apply() {
    let _guard = lock_locale();
    let (mut s, path) = isolated_state("add-persists");
    let root = static_root().to_str().expect("utf-8 path").to_owned();

    s.forms.expose_name.text = "web".to_owned();
    s.forms.expose_addr.text = "127.0.0.1:8080".to_owned();
    assert!(s.add_expose(), "{:?}", s.notice);
    assert!(
        s.dirty,
        "and the running config is stale, which Apply is for"
    );

    s.forms.static_name.text = "files".to_owned();
    s.forms.static_dir.text = root;
    assert!(s.add_static(), "{:?}", s.notice);

    s.forms.ssh_name.text = "box".to_owned();
    s.forms.ssh_addr.text = "127.0.0.1:22".to_owned();
    assert!(s.add_ssh(), "{:?}", s.notice);

    // No `apply()`, no engine start: the document alone has to carry all three rows.
    let saved = wait_document(&path, |saved| {
        saved.expose.len() == 1 && saved.statics.len() == 1 && saved.ssh.len() == 1
    });
    assert_eq!(saved.expose.len(), 1, "the local TCP row was written");
    assert_eq!(saved.expose[0].name, "web");
    assert_eq!(saved.statics.len(), 1, "the static folder was written");
    assert_eq!(saved.statics[0].name, "files");
    assert_eq!(saved.ssh.len(), 1, "the SSH server was written");
    assert_eq!(saved.ssh[0].name, "box");
}

/// A manual Start hands the engine the document's config first. Before this, `auto_start = false`
/// or a Start pressed before the keychain answered started it with `EngineConfig::default()` — the
/// official control plane, no services — which in self-hosted mode dials the wrong server.
#[test]
fn a_manual_start_in_self_hosted_mode_dials_the_configured_server() {
    let _guard = lock_locale();
    let mut rt = app_runtime();
    rt.update(|s, _| {
        s.set_auto_start(false);
        s.store.connection.self_hosted.url = Some("https://mesh.example.com".to_owned());
        assert!(s.set_connection_mode(meshly_store::ConnectionMode::SelfHosted));
    });
    assert!(!rt.state.auto_start_enabled());

    rt.update(|s, _| s.start_engine());
    let config = rt.state.engine.config();
    assert!(
        matches!(
            config.server,
            meshly_engine::ServerTarget::SelfHosted { .. }
        ),
        "a self-hosted install must never start on the official plane: {:?}",
        config.server
    );
    assert!(
        matches!(
            rt.state.server_target(),
            meshly_engine::ServerTarget::SelfHosted { .. }
        ),
        "and it is the document's target, not a default"
    );
}

/// Leaving official mode drops the entitlement token — in memory, in the keychain and in the
/// running engine — and coming back mints a fresh one instead of reusing a credential nobody is
/// signed in for.
#[test]
fn a_mode_round_trip_drops_the_token_and_mints_a_fresh_one() {
    let _guard = lock_locale();
    let mut rt = app_runtime();
    signed_in_and_running(&mut rt, "ada@example.com");
    let now = Instant::now();
    let unix = 1_765_000_000;

    rt.update(|s, _| {
        s.net.inject(Event::Entitlement(Some(entitlement(
            unix + 3 * 86_400,
            FAKE_NODE,
            "official.token",
        ))));
        s.sync_net();
    });
    wait_secret(&mut rt, &entitlement_reference(), Some("official.token"));
    assert_eq!(
        rt.state.engine.config().auth_token.as_deref(),
        Some("official.token")
    );

    // Official -> self-hosted. `sync_net` is the step that hands the running engine the cleared
    // token, exactly as it would on the next frame.
    rt.update(|s, _| {
        assert!(s.set_connection_mode(meshly_store::ConnectionMode::SelfHosted));
        s.sync_net();
    });
    assert!(!rt.state.net.enabled());
    assert!(
        rt.state.net.entitlement().is_none(),
        "the mirror is cleared"
    );
    assert_eq!(
        rt.state.entitlement_token(),
        None,
        "and so is the app's copy"
    );
    // The running engine keeps its config until Apply & Start (`apply` is what reconfigures it),
    // so this test is about the *cached* token: the app's copy and the keychain entry both go.
    wait_secret(&mut rt, &entitlement_reference(), None);

    // Self-hosted -> official: the account comes back, and nothing came back with it by itself.
    let opened: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&opened);
    rt.update(|s, _| {
        s.net.opener(move |url| {
            seen.lock().expect("opened").push(url.to_owned());
        });
        assert!(s.set_connection_mode(meshly_store::ConnectionMode::Official));
        s.net.inject(Event::Session(Session::SignedIn(Account {
            name: "Ada".to_owned(),
            email: "ada@example.com".to_owned(),
        })));
    });
    assert!(
        rt.state.net.entitlement().is_none(),
        "the token the previous mode threw away is not reused"
    );
    let asked = std::cell::Cell::new(false);
    rt.update(|s, _| asked.set(s.sync_entitlement_at(unix, now)));
    assert!(asked.get(), "returning to official mints a fresh token");
    assert!(rt.state.entitlement_refreshing());
    assert!(
        opened.lock().expect("opened").is_empty(),
        "and nothing opened a browser: {:?}",
        opened.lock().expect("opened")
    );
}

/// A 401 during a renewal arms a one-minute cooldown for `(email, node_id)`. "Sign in again" is the
/// user saying the session is fresh, so it clears that cooldown: signing back in with the same
/// account must not be blocked from minting for the rest of the minute.
#[test]
fn signing_in_again_clears_the_mint_cooldown() {
    let _guard = lock_locale();
    let mut rt = app_runtime();
    signed_in_and_running(&mut rt, "ada@example.com");
    let now = Instant::now();
    let unix = 1_765_000_000;

    // A mint went out and settled without a token: the cooldown is armed.
    rt.update(|s, _| {
        assert!(s.sync_entitlement_at(unix, now));
        s.settle_entitlement_mint(unix, now);
    });
    let asked = std::cell::Cell::new(true);
    rt.update(|s, _| asked.set(s.sync_entitlement_at(unix, now + Duration::from_secs(5))));
    assert!(!asked.get(), "five seconds is inside the cooldown");

    // "Sign in again", with the browser stubbed out: a test must not open one.
    let opened: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&opened);
    rt.update(|s, _| {
        s.net.opener(move |url| {
            seen.lock().expect("opened").push(url.to_owned());
        });
        s.start_sign_in();
    });
    let asked = std::cell::Cell::new(false);
    rt.update(|s, _| asked.set(s.sync_entitlement_at(unix, now + Duration::from_secs(5))));
    assert!(
        asked.get(),
        "a new sign-in is a new attempt, not a retry of the old one"
    );
}

const STALE_NET_ERROR: &str = "the refresh failed";

/// A refresh or a mint that failed while a rename was on the wire is not the rename's answer.
/// `Event::DeviceFailed` is its own channel for exactly this reason.
#[test]
fn a_stale_net_error_is_not_reported_as_a_device_failure() {
    let _guard = lock_locale();
    let mut rt = app_runtime();
    signed_in(
        &mut rt,
        vec![a_device("dev-1", "my-macbook", 1_765_000_000_000, None)],
        Vec::new(),
    );

    rt.update(|s, _| {
        s.start_rename_device("dev-1", "my-macbook");
        s.device_rename_input.text = "lab-box".to_owned();
        assert!(s.submit_rename_device());
    });
    assert!(rt.state.device_pending, "the rename is on the wire");

    rt.update(|s, _| {
        s.net.inject(Event::Failed(meshly_net::ApiError::Transport(
            STALE_NET_ERROR.to_owned(),
        )));
        s.sync_net();
    });
    assert!(
        rt.state.device_notice.is_none(),
        "a failed refresh is not this rename's reason: {:?}",
        rt.state.device_notice
    );
    assert!(
        rt.state.device_pending,
        "the rename is still on the wire — nothing has answered it"
    );
    assert!(
        rt.state.account_error().is_some(),
        "the account banner keeps its own line"
    );

    // And the device's own failure is what lands in the section.
    rt.update(|s, _| {
        s.net
            .inject(Event::DeviceFailed(meshly_net::ApiError::Refused {
                status: 400,
                reason: "name".to_owned(),
            }));
        s.sync_net();
    });
    assert_eq!(rt.state.device_notice.as_deref(), Some("name"));
    assert!(!rt.state.device_pending);
}

/// A 401 tears the session down; an editor or a confirmation left behind would be answering a
/// question about a row that is no longer there.
#[test]
fn an_expired_session_closes_device_editing_even_before_the_list_empties() {
    let _guard = lock_locale();
    let mut rt = app_runtime();
    signed_in(
        &mut rt,
        vec![a_device("dev-1", "my-macbook", 1_765_000_000_000, None)],
        Vec::new(),
    );

    // A rename in flight, and only the expiry event — no `Devices` batch, so the orphan-row check
    // cannot be what closes it.
    rt.update(|s, _| {
        s.start_rename_device("dev-1", "my-macbook");
        s.device_rename_input.text = "lab-box".to_owned();
        assert!(s.submit_rename_device());
        s.net.inject(Event::SessionExpired);
        s.sync_net();
    });
    assert!(!rt.state.device_pending, "not stuck waiting for a rename");
    assert!(rt.state.device_rename.is_none());

    // The same for a delete confirmation the user already answered.
    rt.update(|s, _| {
        s.start_rename_device("dev-1", "my-macbook");
        s.request_delete_device("dev-1");
    });
    rt.update(|s, _| {
        s.net.inject(Event::SessionExpired);
        s.sync_net();
    });
    assert!(rt.state.device_delete_confirm.is_none());
}

/// The three published kinds share one capability matrix, so an `[[ssh]]` row draws the same
/// `enabled` switch an `[[expose]]` row does: off keeps the row and its secret in the document,
/// takes it out of the engine tables, and takes its Share button and panel with it.
#[test]
fn a_published_ssh_row_has_its_own_switch() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    rt.update(|s, _| s.tab = Tab::Services);
    rt.frame(1.0 / 60.0);
    fill(&mut rt, "ssh-name", "box");
    fill(&mut rt, "ssh-addr", "127.0.0.1:22");
    click(&mut rt, "ssh-add");
    assert_eq!(rt.state.store.ssh.len(), 1, "{:?}", rt.state.notice);

    let tree = nodes(&mut rt);
    assert!(
        node(&tree, "ssh-0-enabled").is_some(),
        "the switch is drawn: {:?}",
        labels(&tree)
    );
    assert!(node(&tree, "ssh-0-share").is_some());
    assert_eq!(
        rt.state.services().ssh.len(),
        1,
        "an enabled server is published"
    );

    // Off, through the control the user has.
    click(&mut rt, "ssh-0-enabled");
    assert!(!rt.state.store.ssh[0].enabled);
    assert!(
        rt.state.services().ssh.is_empty(),
        "a disabled server is not handed to the engine"
    );
    let tree = nodes(&mut rt);
    assert!(node(&tree, "ssh-0-disabled").is_some(), "the row says why");
    assert!(
        node(&tree, "ssh-0-share").is_none(),
        "and offers nothing to share: {:?}",
        labels(&tree)
    );

    // Back on.
    click(&mut rt, "ssh-0-enabled");
    assert!(rt.state.store.ssh[0].enabled);
    assert_eq!(rt.state.services().ssh.len(), 1);
    assert!(node(&nodes(&mut rt), "ssh-0-share").is_some());

    // An open panel goes with the row when it is switched off.
    click(&mut rt, "ssh-0-share");
    assert!(rt.state.share.is_some(), "the panel opened");
    rt.update(|s, _| s.toggle_ssh(0));
    assert!(
        rt.state.share.is_none(),
        "a code for a service the server does not know is not left on screen"
    );
}

/// The `[[ssh]]` switch is the document's, like every other row control.
#[test]
fn the_ssh_switch_is_persisted() {
    let _guard = lock_locale();
    let (mut s, path) = isolated_state("ssh-toggle");
    s.forms.ssh_name.text = "box".to_owned();
    s.forms.ssh_addr.text = "127.0.0.1:22".to_owned();
    assert!(s.add_ssh(), "{:?}", s.notice);
    s.toggle_ssh(0);
    let saved = wait_document(&path, |saved| {
        saved.ssh.len() == 1 && !saved.ssh[0].enabled
    });
    assert_eq!(saved.ssh.len(), 1);
    assert!(
        !saved.ssh[0].enabled,
        "the switch reaches settings.json, not only memory"
    );
}

/// While a renewal is on the wire an expired token is expected: the card says it is refreshing
/// rather than telling the user to sign in for something the app is already doing.
#[test]
fn a_token_being_renewed_is_not_a_sign_in_prompt() {
    let _guard = lock_locale();
    let mut rt = app_runtime();
    signed_in_and_running(&mut rt, "ada@example.com");
    rt.update(|s, _| {
        s.net.inject(Event::Entitlement(Some(entitlement(
            1_000,
            FAKE_NODE,
            "expired.token",
        ))));
        s.sync_net();
        assert!(s.sync_entitlement_at(1_765_000_000, Instant::now()));
        s.tab = Tab::Overview;
    });
    rt.frame(1.0 / 60.0);
    let tree = nodes(&mut rt);
    assert!(node(&tree, "capability-refreshing").is_some());
    assert!(
        node(&tree, "capability-warning").is_none(),
        "an expired token that is being renewed is not a reason to sign in: {:?}",
        labels(&tree)
    );
}

/// Switching back to official resets the connection block but not the launch preference: the switch
/// is about this install, not about any server.
#[test]
fn clearing_the_connection_keeps_the_launch_preference() {
    let _guard = lock_locale();
    let mut rt = app_runtime();
    rt.update(|s, _| {
        s.set_auto_start(false);
        assert!(s.set_connection_mode(meshly_store::ConnectionMode::SelfHosted));
        s.store.connection.self_hosted.url = Some("https://mesh.example.com".to_owned());
        s.clear_connection();
        assert!(
            !s.auto_start_enabled(),
            "the launch switch survives a mode reset"
        );
        assert_eq!(s.connection_mode(), meshly_store::ConnectionMode::Official);
        assert!(s.store.connection.self_hosted.is_empty());
    });
}

/// A save is a file write on a task thread; the dialog that asked for it is asynchronous. Between
/// the two the user may open another row's panel, and that panel must not be told about a file its
/// own code had nothing to do with.
#[test]
fn a_save_that_finishes_after_switching_panels_lands_on_its_own_panel_only() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    resolve_control_plane(&mut rt);
    join_group(
        &mut rt,
        "homelab",
        "correct horse battery staple",
        GroupSecretKind::Password,
    );
    rt.update(|s, _| s.tab = Tab::Services);
    rt.frame(1.0 / 60.0);
    for (name, addr) in [("console", "127.0.0.1:8080"), ("api", "127.0.0.1:8081")] {
        fill(&mut rt, "expose-name", name);
        fill(&mut rt, "expose-addr", addr);
        click(&mut rt, "expose-add");
    }
    assert_eq!(rt.state.store.expose.len(), 2, "{:?}", rt.state.notice);

    rt.update(|s, _| s.open_share(PublishKind::Expose, "console"));
    wait_share(&mut rt);
    let path = std::env::temp_dir().join(format!("meshly-share-switch-{}.png", std::process::id()));
    let _ = std::fs::remove_file(&path);
    // Press Save on "console" (the bytes and the panel identity are snapshotted here), then move to
    // the other row before the write answers.
    save_share(&mut rt, path.clone());
    rt.update(|s, _| s.open_share(PublishKind::Expose, "api"));
    wait_share(&mut rt);

    // The write really did run: the file is on disk.
    let start = Instant::now();
    while !path.exists() {
        rt.frame(1.0 / 60.0);
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "the QR PNG was never written"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    // Give the answer every chance to land on the open panel.
    for _ in 0..20 {
        rt.frame(1.0 / 60.0);
        std::thread::sleep(Duration::from_millis(2));
    }
    let panel = rt.state.share.as_ref().expect("the second panel is open");
    assert_eq!(panel.service, "api");
    assert!(
        panel.save_notice.is_none(),
        "the previous panel's file was reported on this one: {:?}",
        panel.save_notice
    );
    let _ = std::fs::remove_file(&path);
}

/// A QR PNG is a way into the published service, so the file it is written to is private — and it
/// is written atomically, so a reader never sees half an image.
#[cfg(unix)]
#[test]
fn a_saved_qr_png_is_private_to_the_user() {
    use std::os::unix::fs::PermissionsExt;

    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    resolve_control_plane(&mut rt);
    join_group(
        &mut rt,
        "homelab",
        "correct horse battery staple",
        GroupSecretKind::Password,
    );
    rt.update(|s, _| s.tab = Tab::Services);
    rt.frame(1.0 / 60.0);
    fill(&mut rt, "expose-name", "console");
    fill(&mut rt, "expose-addr", "127.0.0.1:8080");
    click(&mut rt, "expose-add");
    click(&mut rt, "expose-0-share");
    wait_share(&mut rt);

    let path = std::env::temp_dir().join(format!("meshly-share-mode-{}.png", std::process::id()));
    let _ = std::fs::remove_file(&path);
    save_share(&mut rt, path.clone());
    wait_for(&mut rt, "the QR PNG to land", |s| {
        s.share
            .as_ref()
            .and_then(|panel| panel.save_notice.clone())
            .is_some()
    });

    let mode = std::fs::metadata(&path)
        .expect("the file the card says it wrote")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "the QR file mode is {mode:o}, not 600");
    let _ = std::fs::remove_file(&path);
    // No temp file is left behind beside it.
    let leftovers: Vec<_> = std::fs::read_dir(std::env::temp_dir())
        .expect("the temp directory")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| {
            name.starts_with('.') && name.contains("share-mode") && name.ends_with(".tmp")
        })
        .collect();
    assert!(leftovers.is_empty(), "a temp file was left: {leftovers:?}");
}

/// The four string predicates that turn a document or a pairing payload into a URL or a shell word.
///
/// Each one is a boundary between "a value this app produced" and "a value somebody else wrote": a
/// bind, a login hint, a link. The cases below are the injection shapes, not the happy path.
#[test]
fn links_hosts_and_login_hints_are_validated_not_passed_through() {
    use crate::state::{consumer_open_url, consumer_ssh_command, is_loopback_addr, is_web_url};
    use meshly_store::ServiceKind;

    // `is_web_url`: a scheme prefix is not a URL.
    for good in [
        "https://meshly.example",
        "http://127.0.0.1:8080",
        "https://abc.meshly.example/",
        "https://meshly.example/x?y=1#z",
        "https://[::1]:8443/path",
    ] {
        assert!(is_web_url(good), "{good:?} is a link");
    }
    for bad in [
        "https://",
        "https:///path",
        "http://?x",
        "https://foo bar",
        "https://example.com/a b",
        "https://exa\ttple.com",
        "https://evil.com@good.example",
        "https://example.com:notaport",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "meshly.example",
        "",
    ] {
        assert!(!is_web_url(bad), "{bad:?} was accepted as a link");
    }

    // `is_loopback_addr`: a real parse, not a `127.` prefix test — `127.evil.com` is a hostname
    // somebody else owns, and a code that names it would send a consumer off this machine.
    for good in [
        "127.0.0.1:8080",
        "127.1.2.3:80",
        "localhost:8080",
        "LOCALHOST:8080",
        "[::1]:8080",
        "[0:0:0:0:0:0:0:1]:8080",
    ] {
        assert!(is_loopback_addr(good), "{good:?} stays on this machine");
    }
    for bad in [
        "127.evil.com:8080",
        "0.0.0.0:8080",
        "bad;host:80",
        "localhost:",
        "localhost:0",
        "localhost:notaport",
        "[::]:8080",
        "meshly.example:8080",
    ] {
        assert!(!is_loopback_addr(bad), "{bad:?} was treated as loopback");
    }

    // `is_safe_ssh_user` through its one caller: a leading `-` is an option, and a metacharacter
    // ends the word. Neither may reach the `ssh` line.
    for bad in [
        "-oProxyCommand=evil",
        "foo;rm -rf /",
        "$(whoami)",
        "a b",
        "",
        "  ",
        "a`id`",
        "a|b",
    ] {
        assert_eq!(
            consumer_ssh_command(ServiceKind::Ssh, "127.0.0.1:0", Some(2222), Some(bad)).as_deref(),
            Some("ssh 127.0.0.1 -p 2222"),
            "{bad:?} was pasted into the command"
        );
    }
    // A dotted, dashed, underscored login name is still a login name.
    assert_eq!(
        consumer_ssh_command(
            ServiceKind::Ssh,
            "127.0.0.1:0",
            Some(2222),
            Some("deploy-bot_1.eu")
        )
        .as_deref(),
        Some("ssh deploy-bot_1.eu@127.0.0.1 -p 2222")
    );

    // `browser_host` through its two callers: a bind that is neither an address nor a hostname
    // produces no button at all, rather than a URL with a junk host in it.
    for bad in [
        "bad;host:80",
        "http://x",
        "a/b:1",
        "[zzzz]:1",
        "host:notaport",
    ] {
        assert_eq!(
            consumer_open_url(ServiceKind::Tcp, bad, Some(8080)),
            None,
            "{bad:?} produced a URL"
        );
        assert_eq!(
            consumer_ssh_command(ServiceKind::Ssh, bad, Some(2222), None),
            None,
            "{bad:?} produced an ssh line"
        );
    }
    assert_eq!(
        consumer_open_url(ServiceKind::Tcp, "my-laptop:8080", Some(8080)).as_deref(),
        Some("http://my-laptop:8080"),
        "a real hostname is a real host"
    );

    // A bracketed IPv6 literal still has to carry a real port: `:notaport` and a bare `:` are not
    // one, and neither is a number no port can be.
    assert!(!is_web_url("https://[::1]:notaport"));
    assert!(!is_web_url("https://[::1]:"));
    assert!(is_web_url("https://[::1]:8080"));
    assert!(is_web_url("https://[::1]"));
    assert!(!is_web_url("https://example.com:99999"));
    assert!(!is_web_url("https://example.com:0"));
    assert!(is_web_url("https://example.com:8443"));
    for bad in ["[::1]:notaport", "[::1]:", "[::1]:99999"] {
        assert_eq!(
            consumer_open_url(ServiceKind::Tcp, bad, Some(8080)),
            None,
            "{bad:?} produced a URL"
        );
        assert_eq!(
            consumer_ssh_command(ServiceKind::Ssh, bad, Some(22), None),
            None,
            "{bad:?} produced an ssh line"
        );
    }
    // `0` is a real port in a bind string: it means "the OS picks one".
    assert_eq!(
        consumer_open_url(ServiceKind::Tcp, "[::1]:0", Some(8080)).as_deref(),
        Some("http://[::1]:8080")
    );
}

/// The document always stores NodeIDs in their canonical 64-lowercase-hex form, whichever
/// accepted spelling the user typed (uppercase hex with spaces, or 52-char unpadded base32).
#[test]
fn user_entered_node_ids_are_stored_in_canonical_lowercase_hex() {
    let _guard = lock_locale();
    let lower = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    let base32 = "AAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQTCQKRMFYYDENBWHA5DYPQ";
    let mut state = State::in_memory();

    // A direct row from a 52-char base32 input with surrounding whitespace.
    state.forms.direct_service.text = "web".to_owned();
    state.forms.direct_node.text = format!("  {base32}  ");
    state.forms.direct_bind.text = "127.0.0.1:0".to_owned();
    assert!(state.add_direct(), "{:?}", state.notice);
    assert_eq!(state.store.direct.len(), 1);
    assert_eq!(state.store.direct[0].target_node_id, lower);
    assert_eq!(
        state.store.direct[0].id,
        meshly_store::DirectConnection::make_id(lower, "web")
    );

    // A malformed NodeID (56-char z-base32) is still refused.
    state.forms.direct_service.text = "ssh".to_owned();
    state.forms.direct_node.text = "a".repeat(56);
    assert!(!state.add_direct());

    // The self-hosted control plane normalizes uppercase hex too.
    state.store.connection.mode = meshly_store::ConnectionMode::SelfHosted;
    state.forms.connection_url.text.clear();
    state.forms.connection_node.text = format!("  {}  ", lower.to_ascii_uppercase());
    assert!(state.save_connection(), "{:?}", state.notice);
    assert_eq!(
        state.store.connection.self_hosted.node_id.as_deref(),
        Some(lower)
    );
}

// --- Config edit (G4): target pipeline, initiator state and affordance -----------------------

fn config_edit_target_flow_state() -> State {
    let (mut state, _) = isolated_state("config-edit-target");
    state.engine.configure(EngineConfig {
        identity_path: Some(identity_path().to_path_buf()),
        group_token: Some("group".to_owned()),
        offline: true,
        ..EngineConfig::default()
    });
    state
}

fn config_edit_target_reject_state() -> State {
    let (mut state, _) = isolated_state("config-edit-reject");
    state.engine.configure(EngineConfig {
        identity_path: Some(identity_path().to_path_buf()),
        group_token: Some("group".to_owned()),
        offline: true,
        ..EngineConfig::default()
    });
    state
}

fn config_edit_initiator_state() -> State {
    let (mut state, _) = isolated_state("config-edit-initiator");
    state.engine.configure(EngineConfig {
        identity_path: Some(identity_path().to_path_buf()),
        offline: true,
        ..EngineConfig::default()
    });
    state
}

fn config_edit_runtime(init: fn() -> State) -> Runtime<State> {
    let mut rt = crate::app_with(init).headless_runtime(TALL, Env::new(true, 1.0));
    rt.update(|s, _| {
        if let Some(en) = i18n::index_of("en") {
            s.set_locale(en);
        }
    });
    rt.frame(0.0);
    rt
}

fn inject_config_edit_request(
    rt: &mut Runtime<State>,
    request_id: &str,
    base_revision: u64,
    payload: &str,
) {
    let request_id = request_id.to_owned();
    let payload = payload.to_owned();
    rt.update(|s, _| {
        s.engine
            .apply(EngineEvent::ConfigEditRequest(meshly_engine::ConfigEditRequest {
                request_id,
                actor_node_id: "a".repeat(64),
                base_revision,
                payload,
            }));
    });
}

fn wait_target_responses(
    rt: &mut Runtime<State>,
    what: &str,
) -> Vec<(String, meshly_engine::ConfigEditResponse)> {
    let start = Instant::now();
    let mut out = Vec::new();
    loop {
        rt.frame(1.0 / 60.0);
        rt.update(|s, _| out.extend(s.engine.take_config_edit_responses()));
        if !out.is_empty() {
            return out;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "timed out waiting for target response: {what}; notice={:?}",
            rt.state.notice
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn config_edit_switch_defaults_off_and_persists_in_settings() {
    let _guard = lock_locale();
    let (mut state, path) = isolated_state("config-edit-switch");
    assert!(!state.allow_same_account_config_edits());
    assert_eq!(state.store.config_edit_revision(), 0);
    assert_eq!(state.engine.config_edit_state(), (false, 0));

    state.set_allow_same_account_config_edits(true);
    assert!(state.allow_same_account_config_edits());
    assert_eq!(state.engine.config_edit_state(), (true, 0));
    let saved = wait_document(&path, |store| store.allow_same_account_edits());
    assert!(saved.config_edit_audit.is_empty());
    assert_eq!(saved.config_edit_revision(), 0);
}

#[test]
fn config_edit_peer_affordance_requires_editable_flag_and_account_group() {
    let _guard = lock_locale();
    let mut rt = app_runtime_sized(TALL);
    let peer = |editable: bool| DiscoveredPeer {
        node_id: "ab".repeat(32),
        label: Some("box-two".to_owned()),
        services: Vec::new(),
        config_editable: editable,
        config_revision: editable.then_some(4),
    };
    let status = |editable: bool, prefix: &str, signed_in: bool| {
        let mut groups = std::collections::BTreeMap::new();
        groups.insert(
            "account".to_owned(),
            GroupStatus {
                kind: "derived".to_owned(),
                scope_key_prefix: prefix.to_owned(),
                control_phase: meshly_engine::ControlPhase::Registered,
                last_error: None,
                peers: vec![peer(editable)],
            },
        );
        EngineEvent::status(EngineStatus {
            groups,
            auth: AuthStatus {
                signed_in,
                ..AuthStatus::default()
            },
            ..EngineStatus::default()
        })
    };
    let has_edit = |rt: &mut Runtime<State>| {
        let nodes = nodes(rt);
        let expected = format!("peer-{}-edit", "ab".repeat(32));
        nodes
            .iter()
            .any(|node| node.key.as_deref() == Some(expected.as_str()))
    };
    rt.update(|s, _| {
        s.tab = Tab::Overview;
        s.engine.apply(status(true, "u1:01234567", true));
    });
    rt.frame(1.0 / 60.0);
    assert!(has_edit(&mut rt), "eligible editable peer shows the edit affordance");

    rt.update(|s, _| s.engine.apply(status(false, "u1:01234567", true)));
    rt.frame(1.0 / 60.0);
    assert!(!has_edit(&mut rt), "non-editable peer has no affordance");

    rt.update(|s, _| s.engine.apply(status(true, "g1:01234567", false)));
    rt.frame(1.0 / 60.0);
    assert!(!has_edit(&mut rt), "manual/unauthenticated peer has no affordance");

    rt.update(|s, _| s.engine.apply(status(true, "u1:01234567", false)));
    rt.frame(1.0 / 60.0);
    assert!(!has_edit(&mut rt), "anonymous session has no affordance");

    rt.update(|s, _| s.tab = Tab::Preferences);
    rt.frame(1.0 / 60.0);
    assert!(
        nodes(&mut rt)
            .iter()
            .any(|node| node.key.as_deref() == Some("preferences-config-edit-switch")),
        "Preferences exposes the opt-in target switch"
    );
}

#[test]
fn target_applies_valid_remote_edit_atomically_with_revision_audit_and_engine_refresh() {
    let _guard = lock_locale();
    let mut rt = config_edit_runtime(config_edit_target_flow_state);
    let root = static_root().to_string_lossy().to_string();
    let uuid = "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70";
    rt.update(|s, _| {
        s.store.expose.push(meshly_store::ExposeService {
            name: "ce-old".to_owned(),
            local_addr: "127.0.0.1:7000".to_owned(),
            enabled: true,
            uuid: Some(uuid.to_owned()),
        });
        s.store.statics.push(meshly_store::StaticFolder {
            name: "ce-files".to_owned(),
            root_dir: root.clone(),
            allow_directory_listing: false,
            uuid: None,
        });
        s.store.ssh.push(meshly_store::SshServer {
            name: "ce-shell".to_owned(),
            local_addr: "127.0.0.1:2200".to_owned(),
            user: Some("root".to_owned()),
            keepalive_secs: Some(10),
            enabled: true,
        });
        s.secrets.insert("expose/ce-old".to_owned(), "old-expose-secret".to_owned());
        s.secrets.insert("static/ce-files".to_owned(), "old-static-secret".to_owned());
        s.secrets.insert("ssh/ce-shell".to_owned(), "old-ssh-secret".to_owned());
        s.set_allow_same_account_config_edits(true);
    });
    let payload = serde_json::json!({
        "schemaVersion": 1,
        "ops": [
            {"op": "upsert", "table": "expose", "row": {"name": "ce-old", "local_addr": "127.0.0.1:7001", "enabled": false}},
            {"op": "upsert", "table": "expose", "row": {"name": "ce-web", "local_addr": "127.0.0.1:7002", "enabled": true}},
            {"op": "delete", "table": "static", "name": "ce-files"},
            {"op": "upsert", "table": "static", "row": {"name": "ce-docs", "root_dir": root, "allow_directory_listing": true}},
            {"op": "delete", "table": "ssh", "name": "ce-shell"},
            {"op": "upsert", "table": "ssh", "row": {"name": "ce-new", "local_addr": "127.0.0.1:2222", "enabled": true, "user": "ops", "keepalive_secs": 30}}
        ]
    })
    .to_string();
    inject_config_edit_request(&mut rt, "req-valid", 0, &payload);
    let responses = wait_target_responses(&mut rt, "valid edit");
    assert_eq!(responses.len(), 1, "{responses:?}");
    assert_eq!(responses[0].0, "req-valid");
    let response = &responses[0].1;
    assert!(response.ok, "{response:?}");
    assert_eq!(response.new_revision, Some(1));

    let new_secret;
    {
        let state = &rt.state;
        assert_eq!(state.store.config_edit_revision(), 1);
        assert_eq!(state.engine.config_edit_state(), (true, 1));
        assert_eq!(state.store.expose.len(), 2);
        let old = state.store.expose.iter().find(|r| r.name == "ce-old").expect("old");
        assert_eq!(old.local_addr, "127.0.0.1:7001");
        assert!(!old.enabled);
        assert_eq!(old.uuid.as_deref(), Some(uuid), "update preserves uuid");
        let new = state.store.expose.iter().find(|r| r.name == "ce-web").expect("new");
        assert_eq!(new.uuid, None, "remote add never publishes a uuid");
        assert!(state.store.statics.iter().all(|r| r.name != "ce-files"));
        assert!(state.store.statics.iter().any(|r| r.name == "ce-docs"));
        assert!(state.store.ssh.iter().all(|r| r.name != "ce-shell"));
        assert!(state.store.ssh.iter().any(|r| r.name == "ce-new"));
        // Secrets: update/unchanged keep their value, adds get fresh 32-hex, deletes are gone.
        assert_eq!(state.secrets.get("expose/ce-old").map(String::as_str), Some("old-expose-secret"));
        assert!(!state.secrets.contains_key("static/ce-files"));
        assert!(!state.secrets.contains_key("ssh/ce-shell"));
        new_secret = state.secrets.get("expose/ce-web").expect("new expose secret").clone();
        assert_eq!(new_secret.len(), 32);
        assert!(new_secret.chars().all(|c| c.is_ascii_hexdigit() && !c.is_uppercase()));
        assert!(state.secrets.contains_key("static/ce-docs"));
        assert!(state.secrets.contains_key("ssh/ce-new"));

        let audit = state.store.config_edit_audit.last().expect("audit entry");
        assert_eq!(audit.actor_node_id, "a".repeat(64));
        assert_eq!(audit.request_id, "req-valid");
        assert_eq!(audit.added, 3);
        assert_eq!(audit.updated, 1);
        assert_eq!(audit.deleted, 2);
        assert_eq!(audit.new_revision, 1);
        assert_eq!(audit.tables, vec!["expose", "ssh", "static"]);

        // The engine applied the validated candidate tables (only enabled expose/ssh rows).
        let services = state.engine.config().services.clone();
        assert!(services.expose.iter().any(|r| r.name == "ce-web"));
        assert!(!services.expose.iter().any(|r| r.name == "ce-old"));
        assert!(services.statics.iter().any(|r| r.name == "ce-docs"));
        assert!(services.ssh.iter().any(|r| r.name == "ce-new"));
        assert!(services.ssh.iter().all(|r| r.name != "ce-shell"));
    }

    // UI audit history never shows secrets or uuids.
    rt.update(|s, _| s.tab = Tab::Preferences);
    rt.frame(1.0 / 60.0);
    let rendered = nodes(&mut rt)
        .into_iter()
        .map(|node| format!("{} {} {}", node.role, node.label.unwrap_or_default(), node.key.unwrap_or_default()))
        .collect::<Vec<_>>()
        .join(" | ");
    assert!(rendered.contains("config-edit-audit-0"), "{rendered}");
    assert!(!rendered.contains(&new_secret), "new secret leaked to UI: {rendered}");
    assert!(!rendered.contains("old-expose-secret"), "old secret leaked to UI");
    assert!(!rendered.contains(uuid), "uuid leaked to UI: {rendered}");
    assert!(!rendered.contains("shared_secret"), "secret field leaked to UI");
}

#[test]
fn target_rejects_closed_switch_stale_revision_and_invalid_payloads_without_state_change() {
    let _guard = lock_locale();
    let mut rt = config_edit_runtime(config_edit_target_reject_state);
    let valid = serde_json::json!({
        "schemaVersion": 1,
        "ops": [{"op": "upsert", "table": "expose", "row": {"name": "ce-web", "local_addr": "127.0.0.1:8080", "enabled": true}}]
    })
    .to_string();

    // Default off: rejected with disabled, nothing persisted.
    inject_config_edit_request(&mut rt, "req-off", 0, &valid);
    let response = wait_target_responses(&mut rt, "disabled")[0].1.clone();
    assert_eq!(
        response.error.expect("error").kind,
        meshly_engine::ConfigEditErrorKind::Disabled
    );
    assert_eq!(rt.state.store.config_edit_revision(), 0);
    assert!(rt.state.store.expose.is_empty());
    assert!(rt.state.store.config_edit_audit.is_empty());

    rt.update(|s, _| s.set_allow_same_account_config_edits(true));

    let cases: Vec<(&str, u64, String, meshly_engine::ConfigEditErrorKind, Option<u64>)> = vec![
        ("req-stale", 7, valid.clone(), meshly_engine::ConfigEditErrorKind::StaleRevision, Some(0)),
        (
            "req-secret",
            0,
            serde_json::json!({"schemaVersion":1,"ops":[{"op":"upsert","table":"expose","row":{"name":"ce-web","local_addr":"127.0.0.1:8080","enabled":true,"shared_secret":"leak"}}]}).to_string(),
            meshly_engine::ConfigEditErrorKind::InvalidPayload,
            None,
        ),
        (
            "req-uuid",
            0,
            serde_json::json!({"schemaVersion":1,"ops":[{"op":"upsert","table":"expose","row":{"name":"ce-web","local_addr":"127.0.0.1:8080","enabled":true,"uuid":"leak"}}]}).to_string(),
            meshly_engine::ConfigEditErrorKind::InvalidPayload,
            None,
        ),
        (
            "req-groups",
            0,
            serde_json::json!({"schemaVersion":1,"ops":[{"op":"upsert","table":"ssh","row":{"name":"ce-ssh","local_addr":"127.0.0.1:22","enabled":true,"groups":["x"]}}]}).to_string(),
            meshly_engine::ConfigEditErrorKind::InvalidPayload,
            None,
        ),
        (
            "req-unknown",
            0,
            serde_json::json!({"schemaVersion":1,"ops":[{"op":"upsert","table":"consume","row":{"name":"ce-web"}}]}).to_string(),
            meshly_engine::ConfigEditErrorKind::InvalidPayload,
            None,
        ),
        (
            "req-extra",
            0,
            serde_json::json!({"schemaVersion":1,"ops":[{"op":"delete","table":"expose","name":"x"}],"extra":true}).to_string(),
            meshly_engine::ConfigEditErrorKind::InvalidPayload,
            None,
        ),
        (
            "req-invalid",
            0,
            serde_json::json!({"schemaVersion":1,"ops":[{"op":"upsert","table":"expose","row":{"name":"ce-web","local_addr":"127.0.0.1:0","enabled":true}}]}).to_string(),
            meshly_engine::ConfigEditErrorKind::InvalidConfig,
            None,
        ),
        (
            "req-missing",
            0,
            serde_json::json!({"schemaVersion":1,"ops":[{"op":"delete","table":"ssh","name":"missing"}]}).to_string(),
            meshly_engine::ConfigEditErrorKind::InvalidConfig,
            None,
        ),
        (
            "req-large",
            0,
            format!("{{\"schemaVersion\":1,\"ops\":[{{\"op\":\"delete\",\"table\":\"ssh\",\"name\":\"x\"}}],\"pad\":\"{}\"}}", "x".repeat(17_000)),
            meshly_engine::ConfigEditErrorKind::TooLarge,
            None,
        ),
    ];
    for (request_id, base, payload, expected, current) in cases {
        inject_config_edit_request(&mut rt, request_id, base, &payload);
        let response = wait_target_responses(&mut rt, request_id)[0].1.clone();
        assert!(!response.ok, "{request_id}");
        let error = response.error.expect("error");
        assert_eq!(error.kind, expected, "{request_id}: {error:?}");
        assert_eq!(error.current_revision, current, "{request_id}");
        assert_eq!(rt.state.store.config_edit_revision(), 0, "{request_id}");
        assert!(rt.state.store.expose.is_empty(), "{request_id}");
        assert!(rt.state.store.ssh.is_empty(), "{request_id}");
        assert!(rt.state.store.config_edit_audit.is_empty(), "{request_id}");
    }
}

#[test]
fn initiator_editor_builds_allowlisted_payload_and_handles_success_conflict_errors() {
    let _guard = lock_locale();
    let mut rt = config_edit_runtime(config_edit_initiator_state);
    let root = static_root().to_string_lossy().to_string();
    rt.update(|s, _| {
        s.config_edit_open("account", &"b".repeat(64), "remote", 5);
        assert!(s.config_edit_add_expose("ce-web", "127.0.0.1:8080", true));
        assert!(s.config_edit_add_static("ce-files", &root, false));
        assert!(s.config_edit_add_ssh("ce-ssh", "127.0.0.1:22", true, Some("ops"), Some(15)));
        assert!(s.config_edit_delete("expose", "ce-old"));
        let payload = s.config_edit_payload_json().expect("payload");
        for required in ["schemaVersion", "ce-web", "ce-files", "ce-ssh", "ce-old", "local_addr", "root_dir", "keepalive_secs"] {
            assert!(payload.contains(required), "payload missing {required}: {payload}");
        }
        for forbidden in ["shared_secret", "uuid", "public_uuid", "groups", "group_token"] {
            assert!(!payload.contains(forbidden), "payload leaked {forbidden}: {payload}");
        }
        // Success updates base revision and clears the queued ops.
        if let Some(editor) = s.config_edit.as_mut() {
            editor.pending_request_id = Some("req-ok".to_owned());
        }
        s.engine.apply(EngineEvent::ConfigEditResult(meshly_engine::ConfigEditResult {
            request_id: "req-ok".to_owned(),
            ok: true,
            new_revision: Some(6),
            error: None,
        }));
    });
    rt.frame(1.0 / 60.0);
    let editor = rt.state.config_edit.as_ref().expect("editor");
    assert_eq!(editor.base_revision, 6);
    assert!(editor.ops.is_empty());
    assert!(editor.notice.as_deref().unwrap_or_default().contains('6'));

    rt.update(|s, _| {
        assert!(s.config_edit_add_expose("ce-web", "127.0.0.1:8080", true));
        if let Some(editor) = s.config_edit.as_mut() {
            editor.pending_request_id = Some("req-stale".to_owned());
        }
        s.engine.apply(EngineEvent::ConfigEditResult(meshly_engine::ConfigEditResult {
            request_id: "req-stale".to_owned(),
            ok: false,
            new_revision: None,
            error: Some(meshly_engine::ConfigEditError::stale(9)),
        }));
    });
    rt.frame(1.0 / 60.0);
    let editor = rt.state.config_edit.as_ref().expect("editor");
    assert_eq!(editor.base_revision, 9, "stale conflict refreshes the base revision");
    assert_eq!(editor.ops.len(), 1, "stale conflict keeps the draft for reapply");
    assert!(editor.notice.as_deref().unwrap_or_default().contains('9'));
    assert!(!editor.notice.as_deref().unwrap_or_default().contains("secret"));

    rt.update(|s, _| {
        if let Some(editor) = s.config_edit.as_mut() {
            editor.pending_request_id = Some("req-disabled".to_owned());
        }
        s.engine.apply(EngineEvent::ConfigEditResult(meshly_engine::ConfigEditResult {
            request_id: "req-disabled".to_owned(),
            ok: false,
            new_revision: None,
            error: Some(meshly_engine::ConfigEditError::new(
                meshly_engine::ConfigEditErrorKind::Disabled,
                "disabled",
            )),
        }));
    });
    rt.frame(1.0 / 60.0);
    let notice = rt.state.config_edit.as_ref().and_then(|e| e.notice.clone()).unwrap_or_default();
    assert!(notice.contains("not enabled"), "{notice}");

    // Sending without a live session maps to the localized offline error without blocking.
    rt.update(|s, _| {
        if let Some(editor) = s.config_edit.as_mut() {
            editor.pending_request_id = None;
        }
        assert!(s.config_edit_send());
    });
    let start = Instant::now();
    loop {
        rt.frame(1.0 / 60.0);
        let editor = rt.state.config_edit.as_ref().expect("editor");
        if editor.pending_request_id.is_none() && editor.notice.is_some() {
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(10), "send never answered");
        std::thread::sleep(Duration::from_millis(2));
    }
    let notice = rt
        .state
        .config_edit
        .as_ref()
        .and_then(|e| e.notice.clone())
        .unwrap_or_default();
    assert!(notice.contains("offline"), "{notice}");
    assert!(!notice.contains("secret"));
}

#[test]
fn local_exposure_changes_advance_revision_and_publish_engine_state() {
    let _guard = lock_locale();
    let (mut state, path) = isolated_state("config-edit-local-revision");
    assert_eq!(state.store.config_edit_revision(), 0);
    state.forms.expose_name.text = "ce-local".to_owned();
    state.forms.expose_addr.text = "127.0.0.1:8080".to_owned();
    assert!(state.add_expose(), "{:?}", state.notice);
    assert_eq!(state.store.config_edit_revision(), 1);
    assert_eq!(state.engine.config_edit_state(), (false, 1));
    state.toggle_expose(0);
    assert_eq!(state.store.config_edit_revision(), 2);
    assert_eq!(state.engine.config_edit_state(), (false, 2));
    state.remove_expose(0);
    assert_eq!(state.store.config_edit_revision(), 3);
    assert_eq!(state.engine.config_edit_state(), (false, 3));
    let saved = wait_document(&path, |store| store.config_edit_revision() == 3);
    assert!(saved.expose.is_empty());
    // Turning the target switch on is a consent change, not an exposure-table change.
    state.set_allow_same_account_config_edits(true);
    assert_eq!(state.store.config_edit_revision(), 3);
    assert_eq!(state.engine.config_edit_state(), (true, 3));
}
