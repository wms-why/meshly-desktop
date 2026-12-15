//! The desktop's own integration: launch at login, the menu-bar tray, and notifications.
//!
//! Everything in here is *outside* the window and therefore outside a frame: the login item is an OS
//! registration, the tray is a status item with a native menu, and a notification is posted by the
//! system's own service. None of them may block the frame thread, so each one is a short task on
//! `rune::task::spawn` whose answer lands in [`System`]'s inbox and wakes the app, exactly like the
//! engine's and the network's events.
//!
//! # Headless runs never touch the desktop
//!
//! `--snap`, `--tree`, `--script` and `cargo test` all run headless. `rune::is_headless()` is what
//! keeps a capture from parking an icon in the developer's menu bar, and `rune::login_item` has its
//! own in-memory backend for the same runs, so a test can toggle "launch at login" without writing
//! an autostart entry. Notifications are skipped outright: a test that fails a tunnel must not buzz
//! the person running `cargo test`.
//!
//! # The tray menu is rebuilt only when it changes
//!
//! A native menu is not a view: `Tray::set_menu` is a call into the OS. `State::poll` hands the
//! current phase, the live tunnel count and the locale to [`System::sync_menu`], which rebuilds the
//! items only when one of those changed — and, for the same reason, the labels follow the catalog
//! when the language is switched.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rune::login_item::{self, LoginItemStatus};
use rune::{Tray, TrayEvent, TrayIcon, TrayItem, TraySpec, Waker};

use crate::i18n::{t, tf, tn};
use crate::state::{PublishKind, ShareReady, ShareUnavailable};

/// The app's reverse-DNS id: the bundle identifier `scripts/mac-app` writes, the tray's name on
/// Linux, the login item's file name off macOS, and the notification identity on Windows.
///
/// It is the Tauri client's identifier on purpose. macOS keeps a login item and a notification
/// identity per bundle id, so a person upgrading from the Tauri build adopts the registration they
/// made instead of leaving it behind and being asked again.
pub const APP_ID: &str = "link.meshly.client";

/// The Win32 icon resource the executable carries: `1` in `assets/meshly.rc`, which `build.rs`
/// compiles in on a Windows target. `main` names it with `rune::set_app_icon_resource`, so the
/// title bar, the taskbar and Alt+Tab load the same icon Explorer draws for the file.
#[cfg(target_os = "windows")]
pub const ICON_RESOURCE: u16 = 1;

/// What the tray asks the app to do. The tray's own thread only queues these; `State::poll` applies
/// them on the frame thread, which is the only place that may call into `Tx` or the engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayAction {
    /// Bring the window forward.
    Open,
    Start,
    Stop,
    Quit,
}

/// Where the launch-at-login registration stands.
///
/// `muted` is the honest state before the first answer: the row shows a disabled switch and a
/// "checking" line rather than guessing "off" and flipping a moment later.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LoginItem {
    pub status: Option<LoginItemStatus>,
    pub error: Option<String>,
    /// A read or a write is in flight.
    pub busy: bool,
    /// What the user asked for while it is in flight, so the switch shows the intent.
    pub wanted: Option<bool>,
}

impl LoginItem {
    /// Whether the app is registered — including "registered but the person has to approve it in
    /// System Settings", which is still a registration.
    pub fn is_on(&self) -> bool {
        match self.wanted {
            Some(on) => on,
            None => matches!(self.status, Some(LoginItemStatus::Enabled | LoginItemStatus::RequiresApproval)),
        }
    }

    /// The sentence under the switch.
    pub fn summary(&self) -> String {
        if let Some(error) = self.error.as_deref() {
            return tf!("system.login.error", "message" => error);
        }
        match self.status {
            None => t!("system.login.checking").to_owned(),
            Some(LoginItemStatus::Enabled) => t!("system.login.enabled").to_owned(),
            Some(LoginItemStatus::Disabled) => t!("system.login.disabled").to_owned(),
            Some(LoginItemStatus::RequiresApproval) => t!("system.login.approval").to_owned(),
            Some(LoginItemStatus::NotFound) => t!("system.login.not_found").to_owned(),
            Some(LoginItemStatus::Unsupported) => t!("system.login.unsupported").to_owned(),
        }
    }

    /// Whether the OS has a settings pane the person can be sent to (approval, or a missing entry).
    pub fn can_open_settings(&self) -> bool {
        matches!(self.status, Some(LoginItemStatus::RequiresApproval))
    }
}

/// The share panel a queued PNG write belongs to.
///
/// Carried through the task thread so an answer that lands after the user switched panels is
/// applied to the panel that asked for it — or dropped, rather than printed on the new one as if
/// the new one's code had been saved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedShare {
    pub kind: PublishKind,
    pub service: String,
}

/// A task's answer for a file it was asked to write.
pub type SavedFile = (SavedShare, Result<PathBuf, String>);

/// A share encode answer tagged with the input stamp that asked for it.
pub type ShareAnswer = (u64, Result<ShareReady, ShareUnavailable>);

/// Hard bound on one-off answers and tray actions waiting for the frame thread.
const SYSTEM_INBOX_CAPACITY: usize = 64;
const SHARE_RESULT_CAPACITY: usize = 16;
const TRAY_ACTION_CAPACITY: usize = 32;

/// What a task thread reports back.
enum Message {
    Login(Result<LoginItemStatus, String>),
    /// A file a task wrote for the user (the share panel's QR PNG): which panel asked, the path it
    /// landed on, or why it did not.
    Saved(SavedFile),
    /// The tray PNG finished decoding off the frame thread.
    TrayIcon(Result<TrayIcon, String>),
    /// A share invite finished encoding off the frame thread.
    Share(u64, Result<ShareReady, ShareUnavailable>),
}

/// The app's handle to everything outside the window.
pub struct System {
    pub login: LoginItem,
    inbox: Arc<Mutex<Vec<Message>>>,
    /// The tray's picked items, waiting for `poll`.
    actions: Arc<Mutex<Vec<TrayAction>>>,
    waker: Arc<Mutex<Option<Waker>>>,
    /// The tray, while this run has one. Dropping it takes the icon away.
    tray: Option<Tray>,
    /// The menu as last handed to the OS, so an unchanged menu is not re-sent every frame.
    menu: Vec<TrayItem>,
    /// Whether notifications are worth posting: false in a headless run, and false when the
    /// platform has no backend (an unsigned, unbundled macOS build cannot post).
    notify: bool,
    /// Whether AppKit has taken over the window frame yet. `poll` asks until it has: the window
    /// doesn't exist during `setup`.
    framed: bool,
    /// Whether the tray is still waiting for the frame name to be given (see `poll`), and how
    /// many frames have been spent on it.
    tray_due: bool,
    frame_tries: u8,
    /// The last file a task wrote, waiting for `take_saved`, with the panel that asked for it.
    saved: Option<SavedFile>,
    /// The tray icon decode result, until the frame that installs it.
    tray_icon: Option<Result<TrayIcon, String>>,
    /// Whether the tray PNG decode was already requested (it runs once per process).
    tray_decode_started: bool,
    /// Finished share encodes, drained by `State::poll`.
    share_results: Vec<ShareAnswer>,
}

impl Default for System {
    fn default() -> Self {
        System::new()
    }
}

impl System {
    /// A system with nothing started: no tray, no thread, no OS call.
    pub fn new() -> System {
        System {
            login: LoginItem::default(),
            inbox: Arc::new(Mutex::new(Vec::new())),
            actions: Arc::new(Mutex::new(Vec::new())),
            waker: Arc::new(Mutex::new(None)),
            tray: None,
            menu: Vec::new(),
            notify: false,
            framed: false,
            tray_due: false,
            frame_tries: 0,
            saved: None,
            tray_icon: None,
            tray_decode_started: false,
            share_results: Vec::new(),
        }
    }

    /// `AppSpec::setup`: takes the waker, asks the OS where the login item stands, and marks the
    /// tray due for `poll` (which can only install it once AppKit has the window frame name).
    ///
    /// Runs on the frame thread before the first frame, and again after a `rune dev` live edit,
    /// which must not install a second icon.
    pub fn attach(&mut self, waker: Waker) {
        if let Ok(mut slot) = self.waker.lock() {
            *slot = Some(waker);
        }
        if rune::is_headless() {
            // A capture or a test: no icon in the menu bar, no autostart entry, no notification.
            return;
        }
        self.notify = true;
        // The tray waits for `poll`: macOS's frame autosave names *every* window and the tray's
        // status-bar window would be one of them (see `poll`).
        self.tray_due = true;
        if !self.tray_decode_started && self.tray.is_none() {
            self.tray_decode_started = true;
            let inbox = Arc::clone(&self.inbox);
            let waker = Arc::clone(&self.waker);
            let spawned = rune::task::spawn("meshly-tray-icon", move || {
                report(&inbox, &waker, Message::TrayIcon(decode_tray_icon()));
            });
            if let Err(error) = spawned {
                self.tray_icon = Some(Err(error.to_string()));
            }
        }
        if self.login.status.is_none() && !self.login.busy {
            self.read_login();
        }
    }

    /// Queues a read of the OS registration.
    pub fn read_login(&mut self) {
        self.login.busy = true;
        let inbox = Arc::clone(&self.inbox);
        let waker = Arc::clone(&self.waker);
        let spawned = rune::task::spawn("meshly-login-item", move || {
            report(&inbox, &waker, Message::Login(Ok(login_item::login_item_status())));
        });
        if let Err(error) = spawned {
            self.finish_login(Err(format!("{error}")));
        }
    }

    /// Registers or unregisters the app to launch at login. The OS is the source of truth: the
    /// answer it hands back is what the switch shows, not what was asked for.
    pub fn set_login(&mut self, on: bool) {
        self.login.error = None;
        self.login.wanted = Some(on);
        self.login.busy = true;
        let inbox = Arc::clone(&self.inbox);
        let waker = Arc::clone(&self.waker);
        let spawned = rune::task::spawn("meshly-login-item", move || {
            let result = login_item::set_login_item(on).map_err(|error| error.to_string());
            report(&inbox, &waker, Message::Login(result));
        });
        if let Err(error) = spawned {
            self.finish_login(Err(format!("{error}")));
        }
    }

    /// Opens the Login Items pane so the person can approve a registration the OS is holding.
    pub fn open_login_settings(&mut self) {
        let inbox = Arc::clone(&self.inbox);
        let waker = Arc::clone(&self.waker);
        let spawned = rune::task::spawn("meshly-login-item", move || {
            if let Err(error) = login_item::open_settings() {
                report(&inbox, &waker, Message::Login(Err(error.to_string())));
            }
        });
        if let Err(error) = spawned {
            tracing::warn!("could not open login settings: {error}");
            self.login.error = Some(error.to_string());
        }
    }

    fn finish_login(&mut self, result: Result<LoginItemStatus, String>) {
        self.login.busy = false;
        self.login.wanted = None;
        match result {
            Ok(status) => {
                self.login.status = Some(status);
                self.login.error = None;
            }
            Err(error) => {
                tracing::warn!("login item failed: {error}");
                self.login.error = Some(error)
            }
        }
    }

    /// Moves the task threads' answers and the tray's picks into this handle. Called from
    /// `State::poll`; never blocks.
    pub fn poll(&mut self) -> bool {
        if self.tray_due {
            // AppKit names *every* `NSWindow` and whichever comes last wins the saved frame; the
            // tray's status-bar window is one of them (38×33, measured). So the window's frame is
            // filed while it is still the only one, and the tray follows a frame later — which is
            // what reopens the window where it was (`main` reads `rune_mac::saved_size`). Not
            // headless and not in `cargo test`: neither has an AppKit main thread to ask. A first
            // frame with no window yet (a live edit) retries once, then the tray wins over the
            // nicety.
            if !self.framed && !rune::is_headless() && !cfg!(test) {
                self.framed = rune_mac::remember_frame(crate::view::FRAME_NAME);
            }
            self.frame_tries += 1;
            if self.framed || self.frame_tries > 1 || rune::is_headless() || cfg!(test) {
                if self.tray.is_none() {
                    if let Some(result) = self.tray_icon.take() {
                        match result {
                            Ok(icon) => {
                                self.tray = install_tray(icon, Arc::clone(&self.actions), Arc::clone(&self.waker));
                            }
                            Err(error) => {
                                tracing::warn!("tray icon unavailable: {error}");
                            }
                        }
                        self.tray_due = false;
                    }
                } else {
                    self.tray_due = false;
                }
            }
        }
        let answers = match self.inbox.lock() {
            Ok(mut queued) => std::mem::take(&mut *queued),
            Err(_) => Vec::new(),
        };
        let had_answers = !answers.is_empty();
        for message in answers {
            match message {
                Message::Login(result) => self.finish_login(result),
                Message::Saved(result) => self.saved = Some(result),
                Message::TrayIcon(result) => self.tray_icon = Some(result),
                Message::Share(stamp, result) => {
                    if self.share_results.len() >= SHARE_RESULT_CAPACITY {
                        let _ = self.share_results.remove(0);
                    }
                    self.share_results.push((stamp, result));
                }
            }
        }
        had_answers
    }

    /// Writes `bytes` to `path` on a task thread: a file write is I/O, and the frame thread runs
    /// one frame at a time and never blocks (`AGENTS.md`).
    ///
    /// The answer — the path, or the OS's own error — arrives through the inbox tagged with `tag`
    /// and is read by [`System::take_saved`] on a later frame, exactly like the login item's.
    ///
    /// The write itself is atomic and private: a sibling temp file at `0o600` is renamed over the
    /// target, so a QR PNG (a credential: it is a way into the service) is never readable by another
    /// local account and never exists half-written.
    pub fn write_file(&mut self, path: PathBuf, bytes: Vec<u8>, tag: SavedShare) {
        let inbox = Arc::clone(&self.inbox);
        let waker = Arc::clone(&self.waker);
        // A copy for the failure path: the closure takes the original.
        let failed_tag = tag.clone();
        let spawned = rune::task::spawn("meshly-save-file", move || {
            let result = write_private(&path, &bytes)
                .map(|()| path.clone())
                .map_err(|error| format!("{}: {error}", path.display()));
            report(&inbox, &waker, Message::Saved((tag, result)));
        });
        if let Err(error) = spawned {
            tracing::warn!("could not write the saved file: {error}");
            // The tag still matches, so the panel that asked gets the reason instead of silence.
            self.saved = Some((failed_tag, Err(error.to_string())));
        }
    }

    /// The last file write's answer, oldest first (there is at most one queued: the panel's save
    /// button replaces its own notice).
    pub fn take_saved(&mut self) -> Option<SavedFile> {
        self.saved.take()
    }

    /// Encodes one share invite off the frame thread: QR drawing, PNG compression and a Rune
    /// pixel handle are CPU work that must not cost a frame. The answer is tagged with `stamp` so
    /// a result for inputs the user already changed is ignored.
    pub fn encode_share(&mut self, stamp: u64, request: meshly_engine::ServiceShareRequest) {
        let inbox = Arc::clone(&self.inbox);
        let waker = Arc::clone(&self.waker);
        let spawned = rune::task::spawn("meshly-share", move || {
            let outcome = match meshly_engine::encode_service_share(&request) {
                Ok(bundle) => {
                    let pixels = rune::Pixels::from_rgba(
                        bundle.qr_width,
                        bundle.qr_height,
                        bundle.qr_rgba.clone(),
                    );
                    Ok(ShareReady { bundle, pixels })
                }
                Err(error) => Err(ShareUnavailable::Error(error.to_string())),
            };
            report(&inbox, &waker, Message::Share(stamp, outcome));
        });
        if let Err(error) = spawned {
            if self.share_results.len() >= SHARE_RESULT_CAPACITY {
                let _ = self.share_results.remove(0);
            }
            self.share_results.push((
                stamp,
                Err(ShareUnavailable::Error(error.to_string())),
            ));
        }
    }

    /// Finished share encodes since the previous frame.
    pub fn take_share_results(&mut self) -> Vec<ShareAnswer> {
        std::mem::take(&mut self.share_results)
    }

    /// Queues an action as if the tray had picked it. A seam for tests and previews: the tray's
    /// own handler feeds this same queue, and `State::poll` cannot tell the two apart.
    pub fn inject_action(&mut self, action: TrayAction) {
        if let Ok(mut queued) = self.actions.lock() {
            push_action(&mut queued, action);
        }
    }

    /// Whether this run put an icon in the menu bar (never in a headless run, and never when the
    /// platform has no tray).
    pub fn has_tray(&self) -> bool {
        self.tray.is_some()
    }

    /// The menu picks since the previous call, oldest first.
    pub fn take_actions(&mut self) -> Vec<TrayAction> {
        match self.actions.lock() {
            Ok(mut queued) => std::mem::take(&mut *queued),
            Err(_) => Vec::new(),
        }
    }

    /// Rebuilds the tray menu when its content would differ: the phase sentence, the live tunnel
    /// count, the language. A no-op without a tray, and a no-op when nothing changed.
    ///
    /// Takes the two values instead of `&State` so `State::poll` can hold its own borrow of the
    /// engine while it asks for a new menu.
    pub fn sync_menu(&mut self, status: &str, running: bool, live: usize) {
        let Some(tray) = self.tray.as_ref() else { return };
        let menu = menu_items(status, running, live);
        if menu == self.menu {
            return;
        }
        tray.set_menu(menu.clone());
        tray.set_tooltip(format!("meshly — {status}"));
        self.menu = menu;
    }

    /// Posts a notification, unless this run has no business doing so: headless, or the person is
    /// already looking at the app.
    ///
    /// Called on the frame thread — `app_focused` asks AppKit on the UI thread — and posted on a
    /// task thread, because on Linux the first call connects to the notification service and can
    /// wait a couple of seconds.
    pub fn notify(&self, id: &str, title: &str, body: &str) {
        if !self.notify || rune::is_headless() {
            return;
        }
        // A toast over the window the person is reading is noise, not a notification.
        if rune_notify::app_focused() {
            return;
        }
        let notification = rune_notify::Notification::new(id, title).body(body);
        if let Err(error) = rune::task::spawn("meshly-notify", move || {
            if !rune_notify::available() {
                return;
            }
            if let Err(error) = rune_notify::register(&rune_notify::Identity::new(APP_ID, "meshly")) {
                tracing::warn!("could not register notifications: {error}");
            }
            if !rune_notify::post(&notification) {
                tracing::warn!("the system did not post the notification");
            }
        }) {
            tracing::warn!("could not start the notification task: {error}");
        }
    }

    /// Takes back the notification for `id`: the tunnel it complained about is live again, so the
    /// toast in Notification Center would be stale.
    pub fn clear_notification(&self, id: String) {
        if !self.notify || rune::is_headless() {
            return;
        }
        if let Err(error) = rune::task::spawn("meshly-notify", move || rune_notify::remove(&[id.as_str()])) {
            tracing::warn!("could not start the notification cleanup task: {error}");
        }
    }
}

/// Writes `bytes` to `path` atomically and with restrictive permissions.
///
/// A QR PNG is a credential — it is a way into the published service — so it is written the way a
/// secret file is: a sibling temp file created `0o600` (a rename is only atomic on one filesystem,
/// and a temp name a concurrent save cannot collide with), then renamed over the target. A failed
/// write removes the temp file rather than leaving a partial image behind.
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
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

    let mut options = std::fs::OpenOptions::new();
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

/// Queues one answer and asks for a frame. The waker is cloned out before it is called: it belongs
/// to the app, and calling into foreign code with our own lock held is how a deadlock starts.
fn report(inbox: &Mutex<Vec<Message>>, waker: &Mutex<Option<Waker>>, message: Message) {
    if let Ok(mut queued) = inbox.lock() {
        push_message(&mut queued, message);
    }
    let wake = waker.lock().ok().and_then(|slot| slot.clone());
    if let Some(wake) = wake {
        wake();
    }
}

/// Queues one one-off answer under the hard bound, merging repeated login/tray/save snapshots.
fn push_message(queued: &mut Vec<Message>, message: Message) {
    let snapshot = |existing: &Message| {
        matches!(
            (&message, existing),
            (Message::Login(_), Message::Login(_))
                | (Message::Saved(_), Message::Saved(_))
                | (Message::TrayIcon(_), Message::TrayIcon(_))
        )
    };
    let coalesce = matches!(
        &message,
        Message::Login(_) | Message::Saved(_) | Message::TrayIcon(_)
    );
    if coalesce
        && let Some(slot) = queued.iter_mut().find(|existing| snapshot(existing))
    {
        *slot = message;
        return;
    }
    if queued.len() >= SYSTEM_INBOX_CAPACITY {
        queued.remove(0);
    }
    queued.push(message);
}

fn push_action(queued: &mut Vec<TrayAction>, action: TrayAction) {
    if queued.len() >= TRAY_ACTION_CAPACITY {
        queued.remove(0);
    }
    queued.push(action);
}

/// The tray's menu for the current state.
///
/// Three things and a status line: the engine's phase, the one switch a tray is for (start / stop),
/// the window, and quit. Everything else lives in the window — a tray that mirrors the app is a
/// second app to keep in sync.
fn menu_items(status: &str, running: bool, live: usize) -> Vec<TrayItem> {
    let mut items = vec![
        TrayItem::action("status", status).enabled(false),
        TrayItem::action("tunnels", tn!("services.count", live as u64)).enabled(false),
        TrayItem::Separator,
        TrayItem::action("open", t!("tray.open")),
        TrayItem::Separator,
    ];
    items.push(if running {
        TrayItem::action("stop", t!("tray.stop"))
    } else {
        TrayItem::action("start", t!("tray.start"))
    });
    items.push(TrayItem::Separator);
    items.push(TrayItem::action("quit", t!("tray.quit")));
    items
}

/// The app's own icon, the same PNG the bundle will use (`meshly-client`'s canonical
/// `128x128.png`, copied here because the tray needs bytes at compile time). Decoding happens on a
/// task thread; only the OS tray call runs on the frame thread.
fn decode_tray_icon() -> Result<TrayIcon, String> {
    TrayIcon::from_png_resized(include_bytes!("../assets/tray.png"), 22)
        .map_err(|error| error.to_string())
}

/// Puts the icon up. `None` when the platform has no tray. The caller hands in an already-decoded
/// icon so the frame thread never decompresses or resizes a PNG.
fn install_tray(
    icon: TrayIcon,
    actions: Arc<Mutex<Vec<TrayAction>>>,
    waker: Arc<Mutex<Option<Waker>>>,
) -> Option<Tray> {
    let handler = move |event: TrayEvent| {
        let action = match event {
            // A plain click on the icon opens the window; the menu is the secondary click, which
            // is what a status item's click does on every platform here.
            TrayEvent::Activate { .. } => Some(TrayAction::Open),
            TrayEvent::Menu(id) => match id.as_str() {
                "open" => Some(TrayAction::Open),
                "start" => Some(TrayAction::Start),
                "stop" => Some(TrayAction::Stop),
                "quit" => Some(TrayAction::Quit),
                _ => None,
            },
            // `MenuOpened` is the hook for rebuilding the menu before it shows; `poll` keeps it
            // current, and a host change is the platform telling us where the icon went, not a
            // command.
            TrayEvent::MenuOpened | TrayEvent::HostChanged(_) => None,
            _ => None,
        };
        if let Some(action) = action
            && let Ok(mut queued) = actions.lock()
        {
            push_action(&mut queued, action);
        }
        let wake = waker.lock().ok().and_then(|slot| slot.clone());
        if let Some(wake) = wake {
            wake();
        }
    };
    // The menu is replaced by `sync_menu` on the first poll; this pair is only so a click during
    // the first few milliseconds cannot open an empty menu.
    let spec = TraySpec::new(APP_ID, "meshly", icon)
        .tooltip("meshly")
        .menu(vec![
            TrayItem::action("open", t!("tray.open")),
            TrayItem::Separator,
            TrayItem::action("quit", t!("tray.quit")),
        ]);
    match Tray::new(spec, handler) {
        Ok(tray) => Some(tray),
        Err(error) => {
            tracing::warn!("tray unavailable: {error}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The tray's icon is compiled in, so it cannot go missing at run time — but it can be an
    /// image Rune cannot decode. This is what catches a re-exported asset that is not a PNG.
    #[test]
    fn the_tray_icon_decodes() {
        let icon = decode_tray_icon().expect("the tray icon is a PNG Rune can resize");
        let _ = icon;
    }

    /// macOS composites the bundle's icon itself, picking one representation per display size and
    /// drawing it on its own plate — so one bad rep in `AppIcon.icns` (an empty 128 px, a 256 px
    /// whose artwork is drawn shifted right) shows up as a clipped, off-centre Dock icon even
    /// though every rep is a valid PNG. `scripts/make-icon` regenerates the file and
    /// `scripts/check_icon_png.py` checks each render; this is the guard on what was committed.
    #[test]
    fn the_app_icon_reps_fill_their_canvas() {
        /// The pixel size each representation type is declared at, so a rep cannot disagree with
        /// the slot the system reads it for.
        fn slot_pixels(kind: &[u8; 4]) -> Option<u32> {
            match kind {
                b"ic11" => Some(32),
                b"ic12" => Some(64),
                b"ic07" => Some(128),
                b"ic13" | b"ic08" => Some(256),
                b"ic14" | b"ic09" => Some(512),
                b"ic10" => Some(1024),
                _ => None,
            }
        }

        let icns = include_bytes!("../assets/AppIcon.icns");
        assert_eq!(&icns[..4], b"icns", "the committed icon is an icns container");
        let mut pos = 8usize;
        let mut checked = 0usize;
        while pos + 8 <= icns.len() {
            let kind: &[u8; 4] = icns[pos..pos + 4].try_into().expect("a four-byte type");
            let len = u32::from_be_bytes(icns[pos + 4..pos + 8].try_into().expect("a length"))
                as usize;
            assert!(len >= 8 && pos + len <= icns.len(), "{kind:?} stays inside the file");
            let body = &icns[pos + 8..pos + len];
            pos += len;
            let Some(pixels) = slot_pixels(kind) else { continue };
            assert_eq!(
                &body[..8],
                b"\x89PNG\r\n\x1a\n",
                "{kind:?} is one of the PNG representations",
            );
            let image = rune::image::png_rgba8(body).expect("a rep Rune can decode");
            let (width, height) = image.dimensions();
            assert_eq!((width, height), (pixels, pixels), "{kind:?} is {pixels} px square");

            // Every pixel with any alpha, so a rep that renders nothing or is drawn off to one
            // side is caught rather than just the ones that look obviously empty.
            let raw = image.into_raw();
            let mut left = pixels;
            let mut right = 0u32;
            let mut top = pixels;
            let mut bottom = 0u32;
            let mut any = false;
            for y in 0..height {
                for x in 0..width {
                    if raw[((y * width + x) * 4 + 3) as usize] == 0 {
                        continue;
                    }
                    any = true;
                    left = left.min(x);
                    right = right.max(x);
                    top = top.min(y);
                    bottom = bottom.max(y);
                }
            }
            assert!(any, "{kind:?} draws something");
            let tolerance = (pixels / 128).max(1);
            let (right_margin, bottom_margin) = (width - 1 - right, height - 1 - bottom);
            assert!(
                left.abs_diff(right_margin) <= tolerance,
                "{kind:?} is centred horizontally: {left} px clear on the left, {right_margin} on the right",
            );
            assert!(
                top.abs_diff(bottom_margin) <= tolerance,
                "{kind:?} is centred vertically: {top} px clear above, {bottom_margin} below",
            );
            // The master is a full-bleed tile, so a rep that fills less than half the canvas was
            // drawn into the wrong box (the mistake that produced the clipped Dock icon).
            assert!(
                (right - left + 1) * 2 >= width && (bottom - top + 1) * 2 >= height,
                "{kind:?} fills its canvas: {}×{} of {width}×{height}",
                right - left + 1,
                bottom - top + 1,
            );
            checked += 1;
        }
        assert!(checked >= 8, "the icon carries its PNG representations, not just {checked}");
    }

    /// The menu is data, so a headless test can read it: the status sentence is not a pickable
    /// item, and start/stop follow the engine's phase.
    #[test]
    fn the_tray_menu_follows_the_engine() {
        let _guard = crate::i18n::lock_locale();
        let stopped = menu_items("Not connected", false, 0);
        assert!(matches!(&stopped[0], TrayItem::Action { enabled: false, .. }), "the status line is inert");
        assert!(stopped.iter().any(|item| matches!(item, TrayItem::Action { id, .. } if id == "start")));
        assert!(!stopped.iter().any(|item| matches!(item, TrayItem::Action { id, .. } if id == "stop")));

        let running = menu_items("Connected", true, 2);
        assert!(running.iter().any(|item| matches!(item, TrayItem::Action { id, .. } if id == "stop")));
        assert!(running.iter().any(|item| matches!(item, TrayItem::Action { label, .. } if label == "2 services")));
    }
    #[test]
    fn one_off_answers_and_tray_actions_have_hard_bounds() {
        let inbox = Mutex::new(Vec::new());
        for index in 0..(SYSTEM_INBOX_CAPACITY + 20) {
            push_message(
                &mut inbox.lock().expect("inbox"),
                Message::Share(index as u64, Err(ShareUnavailable::MissingServer)),
            );
        }
        let queued = inbox.lock().expect("inbox");
        assert!(queued.len() <= SYSTEM_INBOX_CAPACITY, "{}", queued.len());
        assert!(matches!(
            queued.last(),
            Some(Message::Share(stamp, _)) if *stamp as usize == SYSTEM_INBOX_CAPACITY + 19
        ));
        drop(queued);

        let mut actions = Vec::new();
        for _ in 0..(TRAY_ACTION_CAPACITY + 10) {
            push_action(&mut actions, TrayAction::Open);
        }
        assert_eq!(actions.len(), TRAY_ACTION_CAPACITY);
    }

}
