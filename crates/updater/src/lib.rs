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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};

use rune::Waker;

pub use install::{
    EMBEDDED_MACOS_TEAM_ID, InstallBlockReason, InstallTarget, detect_install_target,
    install_archive, spawn_relaunch,
};
pub use manifest::{
    AssetFormat, DEFAULT_FEED_URL, DEFAULT_KEY_ID, DEFAULT_RELEASES_URL, EMBEDDED_PUBLIC_KEY_HEX,
    FeedConfig, PlatformAsset, ReleaseManifest, TrustedKeys, check_redirect, current_platform,
    is_newer_version, legacy_signing_payload, normalize_sha256, parse_public_key,
    parse_trusted_keys, parse_version, signing_payload, validate_key_id, validate_manifest_key_id,
    verify_asset_signature,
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
    pub key_id: Option<String>,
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

/// Hard bound on queued updater commands and events.
const UPDATER_JOB_CAPACITY: usize = 16;
const UPDATER_EVENT_CAPACITY: usize = 256;

struct Link {
    jobs: mpsc::SyncSender<Command>,
    inbox: Arc<Mutex<Vec<Event>>>,
    /// This generation's gate. A fresh one is created for every worker, so retiring link #1 can
    /// never be undone by enabling a later generation.
    enabled: Arc<AtomicBool>,
}

impl Link {
    fn send(&self, command: Command) -> bool {
        self.jobs.try_send(command).is_ok()
    }
}

fn deliver(inbox: &Mutex<Vec<Event>>, waker: &Mutex<Option<Waker>>, event: Event) {
    if let Ok(mut queued) = inbox.lock() {
        push_bounded(&mut queued, event);
    }
    let wake = waker.lock().ok().and_then(|slot| slot.clone());
    if let Some(wake) = wake {
        wake();
    }
}

/// Keeps the newest phase/status snapshot in place under a hard bound.
fn push_bounded(queued: &mut Vec<Event>, event: Event) {
    let snapshot = matches!(
        &event,
        Event::Phase(_)
            | Event::UpToDate { .. }
            | Event::Available { .. }
            | Event::CheckFailed { .. }
            | Event::InstallFailed(_)
            | Event::ReadyToRelaunch { .. }
    );
    if snapshot {
        let same = |existing: &Event| {
            matches!(
                (&event, existing),
                (Event::Phase(_), Event::Phase(_))
                    | (Event::UpToDate { .. }, Event::UpToDate { .. })
                    | (Event::Available { .. }, Event::Available { .. })
                    | (Event::CheckFailed { .. }, Event::CheckFailed { .. })
                    | (Event::InstallFailed(_), Event::InstallFailed(_))
                    | (Event::ReadyToRelaunch { .. }, Event::ReadyToRelaunch { .. })
            )
        };
        if let Some(index) = queued.iter().position(same) {
            // The newest snapshot goes to the back: replacing the old slot in place would
            // leave it ahead of events that followed it, and applying the queue would then
            // let a later `Phase(Checking)` overwrite a `CheckFailed` that came after it.
            queued.remove(index);
            queued.push(event);
            return;
        }
    }
    if queued.len() >= UPDATER_EVENT_CAPACITY {
        queued.remove(0);
    }
    queued.push(event);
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
    /// The handle-side gate: a self-hosted install has no official traffic, including checks to
    /// GitHub Releases.
    enabled: bool,
    /// The frame waker, kept on the handle so attaching while disabled neither spawns a worker
    /// nor loses the waker for when the gate is opened again.
    waker: Arc<Mutex<Option<Waker>>>,
}

impl fmt::Debug for Updater {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Updater")
            .field("current_version", &self.current_version)
            .field("phase", &self.phase)
            .field("enabled", &self.enabled)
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
            enabled: true,
            waker: Arc::new(Mutex::new(None)),
        }
    }

    /// Test seam: overrides platform detection and install target (and optional codesign check).
    ///
    /// Only compiled in debug/test builds — release binaries never expose a way to turn off the
    /// macOS codesign check.
    #[cfg(any(test, debug_assertions))]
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

    /// Whether official update traffic is allowed (self-hosted mode turns it off).
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Turns every official update check/download off, or back on.
    ///
    /// A disabled updater never starts a worker thread and never opens a socket: `attach`,
    /// `check`, `check_silent`, `install` and the internal send path all drop before `ensure_link`.
    /// Turning it off while a worker is live drops the link (the shared atomic also stops any
    /// already-queued job) and resets the visible phase to [`UpdatePhase::Idle`].
    pub fn set_enabled(&mut self, enabled: bool) {
        if self.enabled == enabled {
            return;
        }
        self.enabled = enabled;
        if !enabled {
            // Retire this worker generation before dropping the sender: the shared gate belongs
            // to the link, so a later `set_enabled(true)` creates a fresh worker and cannot
            // resurrect this one's queued or in-flight work.
            if let Some(link) = self.link.take() {
                link.enabled.store(false, Ordering::Relaxed);
            }
            self.phase = UpdatePhase::Idle;
            self.newly_available = None;
            self.relaunch = None;
        }
    }

    /// Test seam: whether a worker thread has been linked.
    #[doc(hidden)]
    pub fn has_worker(&self) -> bool {
        self.link.is_some()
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
        if let Ok(mut slot) = self.waker.lock() {
            *slot = Some(waker);
        }
        if self.enabled && self.link.is_none() {
            self.ensure_link();
        }
    }

    /// Starts an interactive update check (shows Checking / UpToDate / error in the UI).
    pub fn check(&mut self) {
        if !self.enabled || self.is_busy() {
            return;
        }
        self.phase = UpdatePhase::Checking;
        self.send(Command::Check { silent: false });
    }

    /// Starts a silent launch-time check (offline/errors stay quiet; only a new version surfaces).
    pub fn check_silent(&mut self) {
        if !self.enabled || self.is_busy() {
            return;
        }
        self.send(Command::Check { silent: true });
    }

    /// Downloads, verifies, and installs the currently available update.
    pub fn install(&mut self) {
        if !self.enabled || self.is_busy() {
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
        if !self.enabled {
            return;
        }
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
        if self.link.is_some() || !self.enabled {
            return;
        }
        let (jobs, jobs_rx) = mpsc::sync_channel(UPDATER_JOB_CAPACITY);
        let inbox = Arc::new(Mutex::new(Vec::new()));
        let waker = Arc::clone(&self.waker);
        let enabled = Arc::new(AtomicBool::new(true));
        let mut worker = worker::Worker::new(worker::WorkerConfig {
            current_version: self.current_version.clone(),
            feed: self.feed.clone(),
            platform_override: self.platform_override.clone(),
            target_override: self.target_override.clone(),
            verify_codesign: self.verify_codesign,
            enabled: Arc::clone(&enabled),
            inbox: Arc::clone(&inbox),
            waker: Arc::clone(&waker),
        });
        let served = rune::task::serve(worker::UPDATER_THREAD, jobs_rx, move |command: Command| {
            worker.handle(command);
            std::ops::ControlFlow::Continue(())
        });
        if served.is_ok() {
            self.link = Some(Link { jobs, inbox, enabled });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_newer_check_failure_takes_its_place_after_a_later_phase() {
        let mut queued = Vec::new();
        push_bounded(
            &mut queued,
            Event::CheckFailed {
                error: UpdateError::Status(503),
                silent: true,
            },
        );
        push_bounded(&mut queued, Event::Phase(UpdatePhase::Checking));
        push_bounded(
            &mut queued,
            Event::CheckFailed {
                error: UpdateError::Status(503),
                silent: false,
            },
        );
        assert_eq!(queued.len(), 2, "the two failures coalesce into one");
        assert!(
            matches!(queued[0], Event::Phase(UpdatePhase::Checking)),
            "the later Phase(Checking) stays first: {queued:?}"
        );
        assert!(
            matches!(queued[1], Event::CheckFailed { silent: false, .. }),
            "the newest failure is applied last so the phase ends Failed: {queued:?}"
        );
    }

    #[test]
    fn disabling_retires_the_worker_generation_and_clears_a_pending_relaunch() {
        let mut updater = Updater::new("0.1.0");
        updater.attach(Arc::new(|| {}));
        let old_gate = Arc::clone(
            &updater
                .link
                .as_ref()
                .expect("an enabled updater links a worker")
                .enabled,
        );
        assert!(old_gate.load(Ordering::Relaxed));

        let target = InstallTarget::Blocked(InstallBlockReason::Unbundled);
        updater.inject(Event::ReadyToRelaunch {
            version: "0.2.0".to_owned(),
            target: target.clone(),
        });
        assert_eq!(updater.relaunch, Some(target));

        updater.set_enabled(false);
        assert!(updater.link.is_none());
        assert!(
            !old_gate.load(Ordering::Relaxed),
            "the retired worker generation stays disabled"
        );
        assert!(
            updater.relaunch.is_none(),
            "a pending relaunch from Official mode must not fire after switching away"
        );
        assert_eq!(updater.phase(), &UpdatePhase::Idle);

        updater.set_enabled(true);
        assert!(
            !old_gate.load(Ordering::Relaxed),
            "re-enabling must not resurrect the old worker's gate"
        );
        updater.attach(Arc::new(|| {}));
        let new_gate = Arc::clone(
            &updater
                .link
                .as_ref()
                .expect("re-enabling links a new worker")
                .enabled,
        );
        assert!(new_gate.load(Ordering::Relaxed));
        assert!(
            !Arc::ptr_eq(&old_gate, &new_gate),
            "each worker generation owns a fresh gate"
        );
    }
    #[test]
    fn the_event_inbox_is_bounded_and_merges_phase_snapshots() {
        let inbox = Arc::new(Mutex::new(Vec::new()));
        let waker = Arc::new(Mutex::new(None));
        for index in 0..(UPDATER_EVENT_CAPACITY + 10) {
            deliver(
                &inbox,
                &waker,
                Event::Available {
                    info: UpdateInfo {
                        version: format!("0.1.{index}"),
                        tag: format!("v0.1.{index}"),
                        notes: String::new(),
                        release_url: String::new(),
                        platform: None,
                        key_id: None,
                        asset: None,
                        target: InstallTarget::Blocked(InstallBlockReason::Unbundled),
                    },
                    silent: false,
                },
            );
        }
        let queued = inbox.lock().expect("inbox");
        assert!(queued.len() <= UPDATER_EVENT_CAPACITY, "{}", queued.len());
        let versions: Vec<_> = queued
            .iter()
            .filter_map(|event| match event {
                Event::Available { info, .. } => Some(info.version.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(
            versions,
            vec![format!("0.1.{}", UPDATER_EVENT_CAPACITY + 9)],
            "the newest Available snapshot replaced the old one"
        );
    }

}
