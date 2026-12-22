//! meshly's desktop client, built on [Rune](https://github.com/anomalyco/rune).
//!
//! The binary is deliberately thin: `main` builds the [`App`], [`state`] owns the one `State`,
//! [`view`] draws it, [`i18n`] supplies every string. There is no window plumbing, no IPC layer and
//! no sidecar channel in this file — the engine is driven in process and meshly-web is reached
//! through `meshly-net`, both by typed commands rather than by files and sockets.
//!
//! Debug builds (so: `cargo run`, and `cargo build` by default) include Rune's headless tooling:
//!
//! ```sh
//! cargo run -- --list-scenes
//! cargo run -- --snap /tmp/overview.png --scene overview --size 1000x680 --scale 2
//! cargo run -- --tree /tmp/tree.json --scene services
//! ```
//!
//! The same flags work on the built binary (`target/debug/meshly --snap …`). Release builds drop
//! them unless the `tooling` feature is enabled, which is Rune's own rule.

#![forbid(unsafe_code)]
// Windows: a shipped build is a GUI application, not a console one. Without this, double-clicking
// `meshly.exe` (or anything that launches it without a console — the installer, a shortcut, the
// updater's relaunch) puts a console window behind the app that shows nothing a user can act on,
// only wgpu's adapter line, and leaves with it. Debug builds keep the console so `cargo run`,
// `--snap` and `--tree` still print where a developer expects; the headless tooling is the only
// thing that writes to stdout (Rune drops it from release builds unless `tooling` is on).
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
// `ld` says the object file is large enough that exception-handling offsets no longer fit its
// compact unwind table. The engine now embeds meshly-core's discovery client (an HTTPS stack) so
// the control plane can be resolved from a URL, and that is where the size comes from. It is a
// quality-of-implementation note from the linker, not a defect in this crate.
#![allow(linker_messages)]

mod i18n;
mod state;
mod system;
mod view;

#[cfg(test)]
mod tests;

use rune::{App, AppSpec, Chrome, ColorScheme, Key, KeyEvent, Tx};

use crate::state::State;

/// The binary's version, from `Cargo.toml` (the Preferences About block shows it).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The Rune revision this build is pinned to — the same `rev` as every dependency and
/// `[patch.crates-io]` entry in the workspace `Cargo.toml`, shortened to 10 characters so it fits
/// an About row. `scripts/check_rune_pins.py` is what keeps it honest.
pub const RUNE_REV: &str = "a970c2bb44";

fn main() {
    // One process per app: a second launch (a Dock click, `open`, a login item firing while the
    // app runs) brings the running window forward and exits here. Headless runs are exempt — a
    // capture or a test must not be swallowed by whichever instance happens to be running.
    if !rune::is_headless() && !rune::single_instance(system::APP_ID) {
        return;
    }
    // The log output side is process-wide and belongs to the app, not to the log dialog: install it
    // before anything runs so early lines land in stderr and the rolling file. Idempotent: setup
    // (and tests) can call it again safely.
    let _ = meshly_engine::logs::install();
    // Chain the process's panic hook so a crash is recorded with the same scrubber every other
    // free-text field goes through; `meshly-store` owns the local `crash.log` write and registers
    // its sink before the hook captures anything (the previous hook still runs).
    meshly_store::install_crash_log_sink();
    meshly_telemetry::install_panic_hook();
    // Start the GPU/shader work before the event loop builds the first window (macOS: the
    // precompiled Metal shaders). A no-op elsewhere.
    rune::prewarm_gpu();
    // Windows: the icon every window shows in its title bar, on the taskbar and in Alt+Tab comes
    // from the executable's own resource (`assets/meshly.rc`, compiled in by `build.rs`), loaded by
    // `LoadImageW` at whatever size Windows asks for. Rune does not read the exe's icon by
    // itself, so without this the file carries ours and the taskbar shows Windows' generic one.
    #[cfg(target_os = "windows")]
    rune::set_app_icon_resource(system::ICON_RESOURCE);
    app().run();
}

/// The app, unfrozen: `main` runs it, and the headless tests attach a virtual display instead.
///
/// One place for the window's identity, chrome, lifecycle and hooks, so a test cannot assert
/// against a differently-configured app than the one users get.
pub fn app() -> App<State> {
    // Where the last launch left the window: AppKit saved it under `view::FRAME_NAME`, and opening
    // at that size means the layout doesn't animate to it. Headless runs keep the fixed size so a
    // capture never depends on what a previous real launch did.
    let size = if rune::is_headless() {
        view::WINDOW
    } else {
        rune_mac::saved_size(view::FRAME_NAME).unwrap_or(view::WINDOW)
    };
    app_sized(state::init, size)
}

/// The same app with a different state constructor.
///
/// `AppSpec::init` is a plain `fn`, so a caller that needs a differently configured `State` (a test
/// with its identity in a temp directory) passes its own while keeping the window, the chrome, the
/// scenes, the setup/poll hooks and the view exactly as a user runs them.
pub fn app_with(init: fn() -> State) -> App<State> {
    app_sized(init, view::WINDOW)
}

/// `app_with`, with the window's opening size chosen by the caller (the binary reads the saved
/// one; tests keep [`view::WINDOW`] so a snapshot cannot depend on the machine).
fn app_sized(init: fn() -> State, size: (f32, f32)) -> App<State> {
    let spec = AppSpec::<State> {
        scenes: state::SCENES,
        min_size: Some(view::MIN_WINDOW),
        // The engine thread is attached here, so an event can ask for a frame; `poll` moves
        // those events into `State` before the frame is built.
        setup: Some(state::setup),
        poll: Some(state::poll),
        ..AppSpec::new("meshly", size, init, view::view)
    };
    App::new(spec)
        // "Follow system" is the default preference, so the app starts by following it.
        .color_scheme(ColorScheme::System)
        .chrome(Chrome {
            // Rune draws the whole window under a transparent titlebar, as AppKit apps with a
            // unified toolbar do; the traffic lights sit centred in our 48 pt toolbar band.
            full_size_content: true,
            traffic_lights: Some((16.0, 17.0)),
            drag_regions: true,
        })
        // The one window-wide key binding. Capture phase, so it works from any focus: ⌘B is not a
        // text editing key, and a sidebar that only collapses when nothing has focus is a sidebar
        // nobody collapses.
        .on_key_capture(sidebar_shortcut)
}

/// ⌘B (Ctrl+B off macOS) collapses or reopens the sidebar, as the toggle button does.
fn sidebar_shortcut(s: &mut State, ev: &KeyEvent, _: &mut Tx) -> bool {
    let Key::Text(text) = &ev.key else { return false };
    // The primary modifier, read the way the platform spells it: a stray Ctrl on macOS is the
    // shell's "back one character" and must stay a text key.
    let primary = if cfg!(target_os = "macos") { ev.mods.cmd } else { ev.mods.ctrl };
    if !primary || ev.mods.alt || !text.eq_ignore_ascii_case("b") {
        return false;
    }
    s.toggle_sidebar();
    true
}
