//! Self-update engine for `meshly-desktop`.
//!
//! Follows the same non-blocking worker shape as `meshly-net`: a [`Updater`] handle held by `State`
//! queues [`Command`]s onto a `rune::task::serve` thread (`meshly-updater`) with its own tokio
//! runtime and cookieless `reqwest::Client`, and [`Updater::poll`] drains [`Event`]s into the
//! cached [`UpdatePhase`] mirror between frames.

#![forbid(unsafe_code)]

mod install;
mod manifest;
mod worker;

use std::fmt;
use std::sync::{Arc, Mutex, mpsc};

use rune::Waker;

pub use install::{
    InstallBlockReason, InstallTarget, detect_install_target, install_archive, spawn_relaunch,
};
pub use manifest::{
    AssetFormat, DEFAULT_FEED_URL, DEFAULT_RELEASES_URL, EMBEDDED_PUBLIC_KEY_HEX, FeedConfig,
    PlatformAsset, ReleaseManifest, current_platform, is_newer_version, normalize_sha256,
    parse_version, signing_payload, verify_asset_signature,
};

/// Why an update check, download, or installation failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateError {
    Transport(String),
    Status(u16),
    Manifest(String),
    Security(String),
    Install(String),
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UpdateError::Transport(reason) => write!(f, "network error: {reason}"),
            UpdateError::Status(code) => write!(f, "release server answered HTTP {code}"),
            UpdateError::Manifest(reason) => write!(f, "invalid release metadata: {reason}"),
            UpdateError::Security(reason) => write!(f, "verification failed: {reason}"),
            UpdateError::Install(reason) => write!(f, "installation failed: {reason}"),
        }
    }
}

impl std::error::Error for UpdateError {}

/// Metadata and installation capability for a discovered update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateInfo {
    pub version: String,
    pub tag: String,
    pub notes: String,
    pub release_url: String,
    pub platform: Option<String>,
    pub asset: Option<PlatformAsset>,
    pub target: InstallTarget,
}

impl UpdateInfo {
    /// Whether this update can be downloaded, verified, and installed in-place.
    pub fn can_install(&self) -> bool {
        self.asset.is_some() && self.target.is_installable()
    }
}

/// Where the updater currently stands, mirrored for the UI to draw without polling.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum UpdatePhase {
    #[default]
    Idle,
    Checking,
    UpToDate {
        version: String,
    },
    Available(UpdateInfo),
    Downloading {
        version: String,
        downloaded: u64,
        total: Option<u64>,
    },
    Verifying {
        version: String,
    },
    Installing {
        version: String,
    },
    ReadyToRelaunch {
        version: String,
    },
    Failed {
        message: String,
        last_available: Option<UpdateInfo>,
    },
}

/// Commands queued from the UI thread to the updater worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Check { silent: bool },
    Install(Box<UpdateInfo>),
}

/// Events emitted by the updater worker and drained in [`Updater::poll`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Phase(UpdatePhase),
    UpToDate {
        version: String,
        silent: bool,
    },
    Available {
        info: UpdateInfo,
        silent: bool,
    },
    CheckFailed {
        error: UpdateError,
        silent: bool,
    },
    InstallFailed(UpdateError),
    ReadyToRelaunch {
        version: String,
        target: InstallTarget,
    },
}

struct Link {
    jobs: mpsc::Sender<Command>,
    inbox: Arc<Mutex<Vec<Event>>>,
    waker: Arc<Mutex<Option<Waker>>>,
}

impl Link {
    fn send(&self, command: Command) -> bool {
        self.jobs.send(command).is_ok()
    }
}

fn deliver(inbox: &Mutex<Vec<Event>>, waker: &Mutex<Option<Waker>>, event: Event) {
    if let Ok(mut queued) = inbox.lock() {
        queued.push(event);
    }
    let wake = waker.lock().ok().and_then(|slot| slot.clone());
    if let Some(wake) = wake {
        wake();
    }
}

/// Non-blocking updater handle owned by `State`.
pub struct Updater {
    current_version: String,
    feed: FeedConfig,
    platform_override: Option<String>,
    target_override: Option<InstallTarget>,
    verify_codesign: bool,
    phase: UpdatePhase,
    /// Set once when a background/silent check newly discovers an available version.
    newly_available: Option<String>,
    /// Set once when installation succeeded and the app should stop its engine and relaunch.
    relaunch: Option<InstallTarget>,
    link: Option<Link>,
}

impl fmt::Debug for Updater {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Updater")
            .field("current_version", &self.current_version)
            .field("phase", &self.phase)
            .finish_non_exhaustive()
    }
}

impl Updater {
    pub fn new(current_version: impl Into<String>) -> Self {
        Self::with_feed(current_version, FeedConfig::default())
    }

    pub fn with_feed(current_version: impl Into<String>, feed: FeedConfig) -> Self {
        Self {
            current_version: current_version.into(),
            feed,
            platform_override: None,
            target_override: None,
            verify_codesign: cfg!(target_os = "macos"),
            phase: UpdatePhase::Idle,
            newly_available: None,
            relaunch: None,
            link: None,
        }
    }

    /// Test seam: overrides platform detection and install target (and optional codesign check).
    #[doc(hidden)]
    pub fn with_test_target(
        mut self,
        platform: impl Into<String>,
        target: InstallTarget,
        verify_codesign: bool,
    ) -> Self {
        self.platform_override = Some(platform.into());
        self.target_override = Some(target);
        self.verify_codesign = verify_codesign;
        self
    }

    pub fn current_version(&self) -> &str {
        &self.current_version
    }

    pub fn phase(&self) -> &UpdatePhase {
        &self.phase
    }

    pub fn available(&self) -> Option<&UpdateInfo> {
        match &self.phase {
            UpdatePhase::Available(info) => Some(info),
            UpdatePhase::Failed { last_available, .. } => last_available.as_ref(),
            _ => None,
        }
    }

    pub fn is_busy(&self) -> bool {
        matches!(
            self.phase,
            UpdatePhase::Checking
                | UpdatePhase::Downloading { .. }
                | UpdatePhase::Verifying { .. }
                | UpdatePhase::Installing { .. }
                | UpdatePhase::ReadyToRelaunch { .. }
        )
    }

    /// Attaches Rune's frame waker. Safe to call again after `rune dev` hot-patch.
    pub fn attach(&mut self, waker: Waker) {
        self.ensure_link();
        if let Some(link) = self.link.as_ref()
            && let Ok(mut slot) = link.waker.lock()
        {
            *slot = Some(waker);
        }
    }

    /// Starts an interactive update check (shows Checking / UpToDate / error in the UI).
    pub fn check(&mut self) {
        if self.is_busy() {
            return;
        }
        self.phase = UpdatePhase::Checking;
        self.send(Command::Check { silent: false });
    }

    /// Starts a silent launch-time check (offline/errors stay quiet; only a new version surfaces).
    pub fn check_silent(&mut self) {
        if self.is_busy() {
            return;
        }
        self.send(Command::Check { silent: true });
    }

    /// Downloads, verifies, and installs the currently available update.
    pub fn install(&mut self) {
        if self.is_busy() {
            return;
        }
        let Some(info) = self.available().cloned() else {
            return;
        };
        self.phase = UpdatePhase::Downloading {
            version: info.version.clone(),
            downloaded: 0,
            total: info.asset.as_ref().and_then(|a| a.size),
        };
        self.send(Command::Install(Box::new(info)));
    }

    /// Returns the newly discovered version from a silent check once, for notifications.
    pub fn take_newly_available(&mut self) -> Option<String> {
        self.newly_available.take()
    }

    /// Returns the install target once installation succeeded and the app should relaunch.
    pub fn take_relaunch(&mut self) -> Option<InstallTarget> {
        self.relaunch.take()
    }

    /// Drains worker events into the cached mirror. Never blocks.
    pub fn poll(&mut self) -> bool {
        let Some(link) = self.link.as_ref() else {
            return false;
        };
        let events = {
            let Ok(mut queued) = link.inbox.lock() else {
                return false;
            };
            std::mem::take(&mut *queued)
        };
        let mut changed = false;
        for event in events {
            changed |= self.apply(event);
        }
        changed
    }

    /// Test and scene seam: injects an [`Event`] directly without spawning a worker or socket.
    #[doc(hidden)]
    pub fn inject(&mut self, event: Event) -> bool {
        self.apply(event)
    }

    fn apply(&mut self, event: Event) -> bool {
        match event {
            Event::Phase(phase) => {
                let changed = self.phase != phase;
                if std::mem::discriminant(&self.phase) != std::mem::discriminant(&phase) {
                    match &phase {
                        UpdatePhase::Checking => {
                            tracing::info!("checking for updates")
                        }
                        UpdatePhase::Downloading { version, .. } => {
                            tracing::info!("downloading update v{version}")
                        }
                        UpdatePhase::Verifying { version } => {
                            tracing::info!("verifying update v{version}")
                        }
                        UpdatePhase::Installing { version } => {
                            tracing::info!("installing update v{version}")
                        }
                        UpdatePhase::ReadyToRelaunch { version } => {
                            tracing::info!("update v{version} is ready to relaunch")
                        }
                        _ => {}
                    }
                }
                self.phase = phase;
                changed
            }
            Event::UpToDate { version, silent } => {
                tracing::info!("update check: up to date (v{version})");
                if silent {
                    false
                } else {
                    let next = UpdatePhase::UpToDate { version };
                    let changed = self.phase != next;
                    self.phase = next;
                    changed
                }
            }
            Event::Available { info, silent } => {
                tracing::info!("update available: v{}", info.version);
                if silent {
                    let already_known = matches!(
                        &self.phase,
                        UpdatePhase::Available(existing) if existing.version == info.version
                    );
                    if !already_known {
                        self.newly_available = Some(info.version.clone());
                    }
                }
                let next = UpdatePhase::Available(info);
                let changed = self.phase != next;
                self.phase = next;
                changed
            }
            Event::CheckFailed { error, silent } => {
                tracing::warn!("update check failed: {error}");
                if silent {
                    false
                } else {
                    let next = UpdatePhase::Failed {
                        message: error.to_string(),
                        last_available: None,
                    };
                    let changed = self.phase != next;
                    self.phase = next;
                    changed
                }
            }
            Event::InstallFailed(error) => {
                tracing::error!("update install failed: {error}");
                let last_available = self.available().cloned();
                self.phase = UpdatePhase::Failed {
                    message: error.to_string(),
                    last_available,
                };
                true
            }
            Event::ReadyToRelaunch { version, target } => {
                tracing::info!("update v{version} installed; relaunch requested");
                self.phase = UpdatePhase::ReadyToRelaunch { version };
                self.relaunch = Some(target);
                true
            }
        }
    }

    fn send(&mut self, command: Command) {
        self.ensure_link();
        let ok = self.link.as_ref().is_some_and(|link| link.send(command));
        if !ok {
            let msg = if self.link.is_none() {
                worker::FAILED_THREAD
            } else {
                worker::FAILED_CHANNEL
            };
            tracing::error!("update worker unavailable: {msg}");
            let last_available = self.available().cloned();
            self.phase = UpdatePhase::Failed {
                message: msg.to_owned(),
                last_available,
            };
        }
    }

    fn ensure_link(&mut self) {
        if self.link.is_some() {
            return;
        }
        let (jobs, jobs_rx) = mpsc::channel();
        let inbox = Arc::new(Mutex::new(Vec::new()));
        let waker = Arc::new(Mutex::new(None));
        let mut worker = worker::Worker::new(
            self.current_version.clone(),
            self.feed.clone(),
            self.platform_override.clone(),
            self.target_override.clone(),
            self.verify_codesign,
            Arc::clone(&inbox),
            Arc::clone(&waker),
        );
        let served = rune::task::serve(worker::UPDATER_THREAD, jobs_rx, move |command: Command| {
            worker.handle(command);
            std::ops::ControlFlow::Continue(())
        });
        if served.is_ok() {
            self.link = Some(Link { jobs, inbox, waker });
        }
    }
}
