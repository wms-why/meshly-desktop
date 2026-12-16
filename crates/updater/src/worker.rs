//! Background updater worker: runs HTTP manifest checks, downloads, verification, and
//! installation off the UI thread.

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rune::Waker;
use sha2::{Digest, Sha256};
use tokio::runtime::Runtime;

use crate::install::{
    InstallBlockReason, InstallTarget, detect_install_target, install_archive_with_options,
};
use crate::manifest::{
    DEFAULT_RELEASES_URL, FeedConfig, MAX_ARCHIVE_BYTES, MAX_MANIFEST_BYTES, ReleaseManifest,
    check_redirect, current_platform, is_newer_version, normalize_sha256, parse_trusted_keys,
    validate_manifest_key_id, validate_url, verify_asset_signature,
};
use crate::{Command, Event, UpdateError, UpdateInfo, UpdatePhase, deliver};

pub(crate) const UPDATER_THREAD: &str = "meshly-updater";
pub(crate) const FAILED_THREAD: &str = "the updater thread could not be started";
pub(crate) const FAILED_CHANNEL: &str = "the updater thread is gone";

const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);
const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);
const USER_AGENT: &str = concat!("meshly-desktop/", env!("CARGO_PKG_VERSION"));

pub(crate) struct Worker {
    current_version: String,
    feed: FeedConfig,
    platform_override: Option<String>,
    target_override: Option<InstallTarget>,
    verify_codesign: bool,
    enabled: Arc<AtomicBool>,
    inbox: Arc<Mutex<Vec<Event>>>,
    waker: Arc<Mutex<Option<Waker>>>,
    runtime: Option<Runtime>,
    /// Built on the worker thread on the first check/install, never on the frame thread.
    http: Option<reqwest::Client>,
}

pub(crate) struct WorkerConfig {
    pub current_version: String,
    pub feed: FeedConfig,
    pub platform_override: Option<String>,
    pub target_override: Option<InstallTarget>,
    pub verify_codesign: bool,
    pub enabled: Arc<AtomicBool>,
    pub inbox: Arc<Mutex<Vec<Event>>>,
    pub waker: Arc<Mutex<Option<Waker>>>,
}

impl Worker {
    pub(crate) fn new(config: WorkerConfig) -> Worker {
        let WorkerConfig {
            current_version,
            feed,
            platform_override,
            target_override,
            verify_codesign,
            enabled,
            inbox,
            waker,
        } = config;
        Worker {
            current_version,
            feed,
            platform_override,
            target_override,
            verify_codesign,
            enabled,
            inbox,
            waker,
            runtime: None,
            http: None,
        }
    }

    pub(crate) fn handle(&mut self, command: Command) {
        if !self.enabled.load(Ordering::Relaxed) {
            return;
        }
        match command {
            Command::Check { silent } => {
                let started = Instant::now();
                let ok = self.check(silent);
                report(meshly_telemetry::kinds::Timing::UpdateCheck, started, ok);
            }
            Command::Install(info) => {
                let started = Instant::now();
                let ok = self.install(*info);
                report(meshly_telemetry::kinds::Timing::UpdateInstall, started, ok);
            }
        }
    }

    fn emit(&self, event: Event) {
        deliver(&self.inbox, &self.waker, event);
    }

    fn runtime(&mut self) -> Result<&Runtime, UpdateError> {
        if self.runtime.is_none() {
            let runtime = Runtime::new().map_err(|error| {
                UpdateError::Transport(format!("could not start updater runtime: {error}"))
            })?;
            self.runtime = Some(runtime);
        }
        Ok(self.runtime.as_ref().expect("runtime ensured above"))
    }

    fn http(&mut self) -> Result<reqwest::Client, UpdateError> {
        if self.http.is_none() {
            let allow_insecure_local = self.feed.allow_insecure_local;
            self.http = Some(build_http_client(allow_insecure_local)?);
        }
        Ok(self.http.as_ref().expect("http ensured above").clone())
    }

    fn check(&mut self, silent: bool) -> bool {
        if !silent {
            self.emit(Event::Phase(UpdatePhase::Checking));
        }

        let feed_url = match validate_url(&self.feed.feed_url, self.feed.allow_insecure_local) {
            Ok(url) => url,
            Err(error) => {
                self.emit(Event::CheckFailed { error, silent });
                return false;
            }
        };
        let trusted_keys = match parse_trusted_keys(self.feed.public_key_hex.as_deref()) {
            Ok(keys) => keys,
            Err(error) => {
                self.emit(Event::CheckFailed { error, silent });
                return false;
            }
        };

        if !self.enabled.load(Ordering::Relaxed) {
            return false;
        }
        let http = match self.http() {
            Ok(http) => http,
            Err(error) => {
                self.emit(Event::CheckFailed { error, silent });
                return false;
            }
        };
        let fetched = match self.runtime() {
            Ok(rt) => rt.block_on(async move { fetch_manifest(&http, feed_url).await }),
            Err(error) => Err(error),
        };

        let manifest = match fetched {
            Ok(manifest) => manifest,
            Err(error) => {
                self.emit(Event::CheckFailed { error, silent });
                return false;
            }
        };

        if let Err(error) = validate_manifest_key_id(&trusted_keys, manifest.key_id.as_deref()) {
            self.emit(Event::CheckFailed { error, silent });
            return false;
        }

        let newer = match is_newer_version(&self.current_version, &manifest.version) {
            Ok(newer) => newer,
            Err(error) => {
                self.emit(Event::CheckFailed { error, silent });
                return false;
            }
        };

        if !newer {
            self.emit(Event::UpToDate {
                version: self.current_version.clone(),
                silent,
            });
            return false;
        }

        let platform = self
            .platform_override
            .clone()
            .or_else(|| current_platform().map(str::to_owned));

        let release_url = match manifest.release_url.as_deref() {
            Some(raw) => {
                if let Err(error) = validate_url(raw, self.feed.allow_insecure_local) {
                    self.emit(Event::CheckFailed { error, silent });
                    return false;
                }
                raw.trim().to_owned()
            }
            None => DEFAULT_RELEASES_URL.to_owned(),
        };

        let (asset, target) = match platform.as_deref() {
            Some(plat) => match manifest.platforms.get(plat).cloned() {
                Some(asset) => {
                    if let Err(error) = validate_url(&asset.url, self.feed.allow_insecure_local) {
                        self.emit(Event::CheckFailed { error, silent });
                        return false;
                    }
                    if let Err(error) = verify_asset_signature(
                        &trusted_keys,
                        manifest.key_id.as_deref(),
                        &manifest.version,
                        plat,
                        &release_url,
                        &asset,
                    ) {
                        self.emit(Event::CheckFailed { error, silent });
                        return false;
                    }
                    let target = self
                        .target_override
                        .clone()
                        .unwrap_or_else(detect_install_target);
                    (Some(asset), target)
                }
                None => (
                    None,
                    InstallTarget::Blocked(InstallBlockReason::MissingAsset),
                ),
            },
            None => (
                None,
                InstallTarget::Blocked(InstallBlockReason::UnsupportedPlatform),
            ),
        };

        let info = UpdateInfo {
            version: manifest
                .version
                .trim()
                .trim_start_matches(['v', 'V'])
                .to_owned(),
            tag: manifest.tag,
            notes: manifest.notes.unwrap_or_default().trim().to_owned(),
            release_url,
            platform,
            key_id: manifest.key_id,
            asset,
            target,
        };
        self.emit(Event::Available { info, silent });
        true
    }

    fn install(&mut self, info: UpdateInfo) -> bool {
        let Some(asset) = info.asset.clone() else {
            self.emit(Event::InstallFailed(UpdateError::Install(
                "no downloadable package for this platform".to_owned(),
            )));
            return false;
        };
        let Some(platform) = info.platform.clone() else {
            self.emit(Event::InstallFailed(UpdateError::Install(
                "unsupported platform".to_owned(),
            )));
            return false;
        };
        if !info.target.is_installable() {
            self.emit(Event::InstallFailed(UpdateError::Install(
                "this installation cannot be replaced automatically".to_owned(),
            )));
            return false;
        }

        let trusted_keys = match parse_trusted_keys(self.feed.public_key_hex.as_deref()) {
            Ok(keys) => keys,
            Err(error) => {
                self.emit(Event::InstallFailed(error));
                return false;
            }
        };
        if let Err(error) = validate_url(&asset.url, self.feed.allow_insecure_local) {
            self.emit(Event::InstallFailed(error));
            return false;
        }
        if let Err(error) = validate_url(&info.release_url, self.feed.allow_insecure_local) {
            self.emit(Event::InstallFailed(error));
            return false;
        }
        if let Err(error) = verify_asset_signature(
            &trusted_keys,
            info.key_id.as_deref(),
            &info.version,
            &platform,
            &info.release_url,
            &asset,
        ) {
            self.emit(Event::InstallFailed(error));
            return false;
        }
        let expected_sha256 = match normalize_sha256(&asset.sha256) {
            Ok(hash) => hash,
            Err(error) => {
                self.emit(Event::InstallFailed(error));
                return false;
            }
        };

        let temp_archive = match tempfile::NamedTempFile::new() {
            Ok(file) => file,
            Err(error) => {
                self.emit(Event::InstallFailed(UpdateError::Install(format!(
                    "cannot create temporary download file: {error}"
                ))));
                return false;
            }
        };

        self.emit(Event::Phase(UpdatePhase::Downloading {
            version: info.version.clone(),
            downloaded: 0,
            total: asset.size,
        }));

        if !self.enabled.load(Ordering::Relaxed) {
            return false;
        }
        let http = match self.http() {
            Ok(http) => http,
            Err(error) => {
                self.emit(Event::InstallFailed(error));
                return false;
            }
        };
        let url = asset.url.clone();
        let version = info.version.clone();
        let expected_size = asset.size;
        let inbox = Arc::clone(&self.inbox);
        let waker = Arc::clone(&self.waker);

        let download_result = match self.runtime() {
            Ok(rt) => rt.block_on(async move {
                download_and_hash(
                    &http,
                    &url,
                    expected_size,
                    temp_archive,
                    move |downloaded, total| {
                        deliver(
                            &inbox,
                            &waker,
                            Event::Phase(UpdatePhase::Downloading {
                                version: version.clone(),
                                downloaded,
                                total,
                            }),
                        );
                    },
                )
                .await
            }),
            Err(error) => Err(error),
        };

        let (temp_archive, actual_sha256, bytes_written) = match download_result {
            Ok(outcome) => outcome,
            Err(error) => {
                self.emit(Event::InstallFailed(error));
                return false;
            }
        };

        self.emit(Event::Phase(UpdatePhase::Verifying {
            version: info.version.clone(),
        }));

        if let Some(expected_len) = asset.size
            && bytes_written != expected_len
        {
            self.emit(Event::InstallFailed(UpdateError::Security(format!(
                "downloaded size mismatch: expected {expected_len} bytes, got {bytes_written}"
            ))));
            return false;
        }
        if actual_sha256 != expected_sha256 {
            self.emit(Event::InstallFailed(UpdateError::Security(format!(
                "SHA-256 mismatch: expected {expected_sha256}, got {actual_sha256}"
            ))));
            return false;
        }

        self.emit(Event::Phase(UpdatePhase::Installing {
            version: info.version.clone(),
        }));

        if let Err(error) = install_archive_with_options(
            temp_archive.path(),
            asset.format,
            &info.target,
            self.verify_codesign,
        ) {
            self.emit(Event::InstallFailed(error));
            return false;
        }

        self.emit(Event::ReadyToRelaunch {
            version: info.version,
            target: info.target,
        });
        true
    }
}

fn build_http_client(allow_insecure_local: bool) -> Result<reqwest::Client, UpdateError> {
    let redirect = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= 10 {
            return attempt.error("update request exceeded the redirect limit".to_owned());
        }
        match check_redirect(attempt.previous(), attempt.url(), allow_insecure_local) {
            Ok(()) => attempt.follow(),
            Err(error) => attempt.error(error.to_string()),
        }
    });
    reqwest::Client::builder()
        .timeout(DOWNLOAD_TIMEOUT)
        .connect_timeout(REQUEST_TIMEOUT)
        .user_agent(USER_AGENT)
        .redirect(redirect)
        .build()
        .map_err(|error| UpdateError::Transport(error.to_string()))
}

async fn fetch_manifest(
    http: &reqwest::Client,
    url: reqwest::Url,
) -> Result<ReleaseManifest, UpdateError> {
    let response = tokio::time::timeout(
        REQUEST_TIMEOUT,
        http.get(url)
            .header(reqwest::header::ACCEPT, "application/json")
            .send(),
    )
    .await
    .map_err(|_| UpdateError::Transport("update check timed out".to_owned()))?
    .map_err(|error| UpdateError::Transport(error.to_string()))?;

    let status = response.status();
    if !status.is_success() {
        return Err(UpdateError::Status(status.as_u16()));
    }

    let bytes = tokio::time::timeout(REQUEST_TIMEOUT, response.bytes())
        .await
        .map_err(|_| UpdateError::Transport("reading release manifest timed out".to_owned()))?
        .map_err(|error| UpdateError::Transport(error.to_string()))?;

    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(UpdateError::Manifest(
            "release manifest exceeded size limit".to_owned(),
        ));
    }

    serde_json::from_slice(&bytes)
        .map_err(|error| UpdateError::Manifest(format!("invalid release manifest JSON: {error}")))
}

async fn download_and_hash(
    http: &reqwest::Client,
    url: &str,
    expected_size: Option<u64>,
    mut temp_file: tempfile::NamedTempFile,
    on_progress: impl Fn(u64, Option<u64>),
) -> Result<(tempfile::NamedTempFile, String, u64), UpdateError> {
    let mut response = http
        .get(url)
        .send()
        .await
        .map_err(|error| UpdateError::Transport(error.to_string()))?;

    let status = response.status();
    if !status.is_success() {
        return Err(UpdateError::Status(status.as_u16()));
    }

    let total = response.content_length().or(expected_size);
    if let Some(len) = total
        && len > MAX_ARCHIVE_BYTES
    {
        return Err(UpdateError::Security(format!(
            "update archive ({len} bytes) exceeds maximum allowed size"
        )));
    }

    let mut hasher = Sha256::new();
    let mut downloaded: u64 = 0;
    let mut last_report = Instant::now();

    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| UpdateError::Transport(error.to_string()))?
    {
        downloaded = downloaded
            .checked_add(chunk.len() as u64)
            .ok_or_else(|| UpdateError::Security("archive size overflow".to_owned()))?;
        if downloaded > MAX_ARCHIVE_BYTES {
            return Err(UpdateError::Security(
                "downloaded update exceeded maximum allowed size".to_owned(),
            ));
        }

        hasher.update(&chunk);
        temp_file.write_all(&chunk).map_err(|error| {
            UpdateError::Install(format!("cannot write temporary update file: {error}"))
        })?;

        if last_report.elapsed() >= PROGRESS_INTERVAL {
            on_progress(downloaded, total);
            last_report = Instant::now();
        }
    }

    temp_file.flush().map_err(|error| {
        UpdateError::Install(format!("cannot flush temporary update file: {error}"))
    })?;
    on_progress(downloaded, total);

    let digest = hex::encode(hasher.finalize());
    Ok((temp_file, digest, downloaded))
}

/// Reports one duration through `meshly-telemetry`; a no-op when diagnostics are off or no
/// telemetry worker is running (tests, headless tooling).
fn report(name: meshly_telemetry::kinds::Timing, started: Instant, ok: bool) {
    let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    meshly_telemetry::record_timing(name, ms, ok, None);
}
