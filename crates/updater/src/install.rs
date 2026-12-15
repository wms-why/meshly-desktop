//! Target installation detection, archive extraction, atomic replacement, and relaunch.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, Stdio};

use crate::UpdateError;
use crate::manifest::AssetFormat;

/// The Team ID the downloaded macOS bundle must be signed with. It is embedded at compile time
/// (`MESHLY_MACOS_TEAM_ID`, the team half of the Developer ID identity). Missing means fail closed:
/// an update is never accepted on a bare `codesign --verify` that an arbitrary ad-hoc signature
/// also passes.
pub const EMBEDDED_MACOS_TEAM_ID: Option<&str> = option_env!("MESHLY_MACOS_TEAM_ID");

/// Why automatic in-place installation is unavailable for the running process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallBlockReason {
    /// Running from a debug or unbundled executable (`cargo run` / `target/debug/meshly`).
    Unbundled,
    /// macOS Gatekeeper App Translocation (for example, launched straight from Downloads/DMG).
    AppTranslocation,
    /// The parent directory of the running `.app` or binary is not writable by this user.
    NotWritable(PathBuf),
    /// No prebuilt archive exists in the manifest for this OS/architecture.
    MissingAsset,
    /// Running on an OS/architecture without a supported release target.
    UnsupportedPlatform,
}

/// Where an update can be installed for the current process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallTarget {
    /// Bundled macOS `.app` (`.../meshly.app`).
    MacApp(PathBuf),
    /// Standalone executable on Linux (`.../meshly`).
    StandaloneBinary(PathBuf),
    /// Windows executable (`.../meshly.exe`).
    WindowsExe(PathBuf),
    /// Self-replace is unavailable; the user can still download manually from the release URL.
    Blocked(InstallBlockReason),
}

impl InstallTarget {
    pub fn is_installable(&self) -> bool {
        matches!(
            self,
            InstallTarget::MacApp(_)
                | InstallTarget::StandaloneBinary(_)
                | InstallTarget::WindowsExe(_)
        )
    }

    pub fn block_reason(&self) -> Option<&InstallBlockReason> {
        match self {
            InstallTarget::Blocked(reason) => Some(reason),
            _ => None,
        }
    }

    /// Staging parent directory (same filesystem as the target for atomic rename).
    pub fn staging_parent(&self) -> Option<&Path> {
        match self {
            InstallTarget::MacApp(path)
            | InstallTarget::StandaloneBinary(path)
            | InstallTarget::WindowsExe(path) => path.parent(),
            InstallTarget::Blocked(_) => None,
        }
    }
}

/// Detects how the currently running binary is installed.
pub fn detect_install_target() -> InstallTarget {
    let Ok(exe) = std::env::current_exe() else {
        return InstallTarget::Blocked(InstallBlockReason::Unbundled);
    };
    let canonical = fs::canonicalize(&exe).unwrap_or(exe);
    detect_install_target_for_os(&canonical, cfg!(debug_assertions), current_os())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TargetOs {
    MacOs,
    Linux,
    Windows,
    Other,
}

fn current_os() -> TargetOs {
    if cfg!(target_os = "macos") {
        TargetOs::MacOs
    } else if cfg!(target_os = "linux") {
        TargetOs::Linux
    } else if cfg!(target_os = "windows") {
        TargetOs::Windows
    } else {
        TargetOs::Other
    }
}

fn detect_install_target_for_os(exe: &Path, is_debug: bool, os: TargetOs) -> InstallTarget {
    match os {
        TargetOs::MacOs => {
            if exe.to_string_lossy().contains("/AppTranslocation/") {
                return InstallTarget::Blocked(InstallBlockReason::AppTranslocation);
            }
            if let Some(app_dir) = mac_app_bundle_root(exe) {
                let Some(parent) = app_dir.parent() else {
                    return InstallTarget::Blocked(InstallBlockReason::Unbundled);
                };
                if is_dir_writable(parent) {
                    return InstallTarget::MacApp(app_dir);
                }
                return InstallTarget::Blocked(InstallBlockReason::NotWritable(
                    parent.to_path_buf(),
                ));
            }
            InstallTarget::Blocked(InstallBlockReason::Unbundled)
        }
        TargetOs::Linux => {
            if is_debug || looks_like_cargo_target(exe) {
                return InstallTarget::Blocked(InstallBlockReason::Unbundled);
            }
            let Some(parent) = exe.parent() else {
                return InstallTarget::Blocked(InstallBlockReason::Unbundled);
            };
            if is_dir_writable(parent) {
                InstallTarget::StandaloneBinary(exe.to_path_buf())
            } else {
                InstallTarget::Blocked(InstallBlockReason::NotWritable(parent.to_path_buf()))
            }
        }
        TargetOs::Windows => {
            if is_debug || looks_like_cargo_target(exe) {
                return InstallTarget::Blocked(InstallBlockReason::Unbundled);
            }
            let Some(parent) = exe.parent() else {
                return InstallTarget::Blocked(InstallBlockReason::Unbundled);
            };
            if is_dir_writable(parent) {
                InstallTarget::WindowsExe(exe.to_path_buf())
            } else {
                InstallTarget::Blocked(InstallBlockReason::NotWritable(parent.to_path_buf()))
            }
        }
        TargetOs::Other => InstallTarget::Blocked(InstallBlockReason::UnsupportedPlatform),
    }
}

fn mac_app_bundle_root(exe: &Path) -> Option<PathBuf> {
    let macos_dir = exe.parent()?;
    if macos_dir.file_name() != Some(OsStr::new("MacOS")) {
        return None;
    }
    let contents_dir = macos_dir.parent()?;
    if contents_dir.file_name() != Some(OsStr::new("Contents")) {
        return None;
    }
    let app_dir = contents_dir.parent()?;
    if app_dir.extension() != Some(OsStr::new("app")) {
        return None;
    }
    if !contents_dir.join("Info.plist").is_file() {
        return None;
    }
    Some(app_dir.to_path_buf())
}

fn looks_like_cargo_target(exe: &Path) -> bool {
    let text = exe.to_string_lossy();
    text.contains("/target/debug/")
        || text.contains("/target/release/")
        || text.contains("\\target\\debug\\")
        || text.contains("\\target\\release\\")
}

fn is_dir_writable(dir: &Path) -> bool {
    tempfile::Builder::new()
        .prefix(".meshly-update-probe-")
        .tempfile_in(dir)
        .is_ok()
}

/// Extracts `archive` and atomically replaces `target`.
///
/// On macOS this replaces the `.app` bundle directory (verifying `codesign --verify --strict`
/// first). On Linux it swaps the binary. On Windows it stages `<exe>.new` beside `<exe>` for the
/// detached relaunch script to swap after process exit.
pub fn install_archive(
    archive: &Path,
    format: AssetFormat,
    target: &InstallTarget,
) -> Result<PathBuf, UpdateError> {
    install_archive_with_options(archive, format, target, cfg!(target_os = "macos"))
}

pub(crate) fn install_archive_with_options(
    archive: &Path,
    format: AssetFormat,
    target: &InstallTarget,
    verify_codesign: bool,
) -> Result<PathBuf, UpdateError> {
    let Some(parent) = target.staging_parent() else {
        return Err(UpdateError::Install(
            "this installation cannot be updated automatically".to_owned(),
        ));
    };
    let stage = tempfile::Builder::new()
        .prefix(".meshly-update-stage-")
        .tempdir_in(parent)
        .map_err(|error| {
            UpdateError::Install(format!("cannot create staging directory: {error}"))
        })?;

    extract_archive(archive, format, stage.path())?;

    match target {
        InstallTarget::MacApp(app_path) => {
            let staged_app = find_mac_app(stage.path())?;
            validate_mac_app(&staged_app, verify_codesign)?;
            swap_path(&staged_app, app_path)?;
            Ok(app_path.clone())
        }
        InstallTarget::StandaloneBinary(bin_path) => {
            let staged_bin = find_binary(stage.path(), "meshly")?;
            ensure_executable(&staged_bin)?;
            swap_path(&staged_bin, bin_path)?;
            Ok(bin_path.clone())
        }
        InstallTarget::WindowsExe(exe_path) => {
            let staged_exe = find_binary(stage.path(), "meshly.exe")?;
            let pending = windows_pending_path(exe_path);
            if pending.exists() {
                let _ = fs::remove_file(&pending);
            }
            fs::rename(&staged_exe, &pending).map_err(|error| {
                UpdateError::Install(format!("cannot stage new executable: {error}"))
            })?;
            Ok(pending)
        }
        InstallTarget::Blocked(_) => Err(UpdateError::Install(
            "this installation cannot be updated automatically".to_owned(),
        )),
    }
}

const WINDOWS_REPLACE_ATTEMPTS: usize = 5;
const WINDOWS_REPLACE_BACKOFF_MS: u64 = 200;

fn windows_pending_path(exe_path: &Path) -> PathBuf {
    let mut os = exe_path.as_os_str().to_os_string();
    os.push(".new");
    PathBuf::from(os)
}

fn windows_backup_path(exe_path: &Path) -> PathBuf {
    let mut os = exe_path.as_os_str().to_os_string();
    os.push(".old");
    PathBuf::from(os)
}

fn extract_archive(archive: &Path, format: AssetFormat, dest: &Path) -> Result<(), UpdateError> {
    match format {
        AssetFormat::MacAppTarGz | AssetFormat::TarGz => {
            let status = ProcessCommand::new("tar")
                .arg("-xzf")
                .arg(archive)
                .arg("-C")
                .arg(dest)
                .status()
                .map_err(|error| UpdateError::Install(format!("failed to run tar: {error}")))?;
            if !status.success() {
                return Err(UpdateError::Install(format!(
                    "failed to extract update archive (tar exited with {status})"
                )));
            }
            Ok(())
        }
        AssetFormat::Zip => {
            if cfg!(target_os = "macos") {
                let status = ProcessCommand::new("ditto")
                    .arg("-xk")
                    .arg(archive)
                    .arg(dest)
                    .status()
                    .map_err(|error| {
                        UpdateError::Install(format!("failed to run ditto: {error}"))
                    })?;
                if !status.success() {
                    return Err(UpdateError::Install(format!(
                        "failed to extract zip archive (ditto exited with {status})"
                    )));
                }
                Ok(())
            } else {
                let status = ProcessCommand::new("tar")
                    .arg("-xf")
                    .arg(archive)
                    .arg("-C")
                    .arg(dest)
                    .status()
                    .map_err(|error| {
                        UpdateError::Install(format!("failed to extract zip: {error}"))
                    })?;
                if !status.success() {
                    return Err(UpdateError::Install(format!(
                        "failed to extract zip archive (tar exited with {status})"
                    )));
                }
                Ok(())
            }
        }
    }
}

fn find_mac_app(stage: &Path) -> Result<PathBuf, UpdateError> {
    let direct = stage.join("meshly.app");
    if direct.is_dir() {
        return Ok(direct);
    }
    let entries = fs::read_dir(stage)
        .map_err(|error| UpdateError::Install(format!("cannot read staged directory: {error}")))?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() && path.extension() == Some(OsStr::new("app")) {
            return Ok(path);
        }
    }
    Err(UpdateError::Install(
        "update archive did not contain a .app bundle".to_owned(),
    ))
}

fn validate_mac_app(app_path: &Path, verify_codesign: bool) -> Result<(), UpdateError> {
    let exe = app_path.join("Contents/MacOS/meshly");
    let plist = app_path.join("Contents/Info.plist");
    if !exe.is_file() || !plist.is_file() {
        return Err(UpdateError::Install(
            "extracted .app bundle is missing Contents/MacOS/meshly or Info.plist".to_owned(),
        ));
    }
    ensure_executable(&exe)?;
    if verify_codesign {
        let output = ProcessCommand::new("codesign")
            .args(["--verify", "--strict"])
            .arg(app_path)
            .output()
            .map_err(|error| UpdateError::Install(format!("failed to run codesign: {error}")))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(UpdateError::Security(format!(
                "downloaded app bundle failed codesign verification: {}",
                stderr.trim()
            )));
        }
        let details = ProcessCommand::new("codesign")
            .args(["-dv", "--verbose=4"])
            .arg(app_path)
            .output()
            .map_err(|error| UpdateError::Install(format!("failed to inspect codesign: {error}")))?;
        if !details.status.success() {
            let stderr = String::from_utf8_lossy(&details.stderr);
            return Err(UpdateError::Security(format!(
                "could not inspect downloaded app bundle signature: {}",
                stderr.trim()
            )));
        }
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&details.stdout),
            String::from_utf8_lossy(&details.stderr)
        );
        verify_codesign_details(&combined, EMBEDDED_MACOS_TEAM_ID)?;
    }
    Ok(())
}

/// Verifies the signer identity from `codesign -dv --verbose=4` output. Ad-hoc signatures (empty
/// `TeamIdentifier`, `Signature=adhoc`) and bundles signed by another team are rejected; no expected
/// team configured also fails closed.
fn verify_codesign_details(
    details: &str,
    expected_team: Option<&str>,
) -> Result<(), UpdateError> {
    let expected_team = expected_team
        .map(str::trim)
        .filter(|team| !team.is_empty())
        .ok_or_else(|| {
            UpdateError::Security(
                "no expected macOS signing team configured (MESHLY_MACOS_TEAM_ID); refusing an unverified update bundle"
                    .to_owned(),
            )
        })?;
    let mut team: Option<&str> = None;
    let mut has_developer_id = false;
    let mut is_adhoc = false;
    for line in details.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("TeamIdentifier=") {
            team = Some(value.trim());
        } else if let Some(value) = line.strip_prefix("Authority=") {
            if value.trim().starts_with("Developer ID Application") {
                has_developer_id = true;
            }
        } else if let Some(value) = line.strip_prefix("Signature=")
            && value.trim().eq_ignore_ascii_case("adhoc")
        {
            is_adhoc = true;
        }
    }
    if is_adhoc {
        return Err(UpdateError::Security(
            "downloaded app bundle is ad-hoc signed, not a Developer ID release".to_owned(),
        ));
    }
    match team {
        Some(actual) if actual == expected_team => {}
        Some(actual) => {
            return Err(UpdateError::Security(format!(
                "downloaded app bundle is signed by unexpected team {actual:?} (expected {expected_team:?})"
            )));
        }
        None => {
            return Err(UpdateError::Security(
                "downloaded app bundle has no signing team".to_owned(),
            ));
        }
    }
    if !has_developer_id {
        return Err(UpdateError::Security(
            "downloaded app bundle is not signed with a Developer ID Application certificate".to_owned(),
        ));
    }
    Ok(())
}

fn find_binary(stage: &Path, name: &str) -> Result<PathBuf, UpdateError> {
    let direct = stage.join(name);
    if direct.is_file() {
        return Ok(direct);
    }
    let entries = fs::read_dir(stage)
        .map_err(|error| UpdateError::Install(format!("cannot read staged directory: {error}")))?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() && path.file_name() == Some(OsStr::new(name)) {
            return Ok(path);
        }
        if path.is_dir() {
            let nested = path.join(name);
            if nested.is_file() {
                return Ok(nested);
            }
        }
    }
    Err(UpdateError::Install(format!(
        "update archive did not contain {name}"
    )))
}

fn ensure_executable(path: &Path) -> Result<(), UpdateError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(path).map_err(|error| {
            UpdateError::Install(format!("cannot inspect {}: {error}", path.display()))
        })?;
        let mut perms = meta.permissions();
        if perms.mode() & 0o111 == 0 {
            perms.set_mode(perms.mode() | 0o755);
            fs::set_permissions(path, perms).map_err(|error| {
                UpdateError::Install(format!("cannot mark executable: {error}"))
            })?;
        }
    }
    let _ = path;
    Ok(())
}

/// Atomically swaps `staged` onto `destination`, keeping a temporary backup until the rename
/// succeeds and rolling back on failure.
fn swap_path(staged: &Path, destination: &Path) -> Result<(), UpdateError> {
    let parent = destination
        .parent()
        .ok_or_else(|| UpdateError::Install("destination has no parent directory".to_owned()))?;
    let name = destination
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or("meshly");
    let backup = parent.join(format!(".{name}.backup-{}", std::process::id()));
    if backup.exists() {
        remove_any(&backup)?;
    }

    let had_existing = destination.exists();
    if had_existing {
        fs::rename(destination, &backup).map_err(|error| {
            UpdateError::Install(format!("cannot move existing installation aside: {error}"))
        })?;
    }

    if let Err(error) = fs::rename(staged, destination) {
        if had_existing {
            let _ = fs::rename(&backup, destination);
        }
        return Err(UpdateError::Install(format!(
            "cannot move new installation into place: {error}"
        )));
    }

    if had_existing {
        let _ = remove_any(&backup);
    }
    Ok(())
}

fn remove_any(path: &Path) -> Result<(), UpdateError> {
    let meta = fs::symlink_metadata(path).map_err(|error| {
        UpdateError::Install(format!("cannot inspect {}: {error}", path.display()))
    })?;
    if meta.is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
    .map_err(|error| UpdateError::Install(format!("cannot clean up {}: {error}", path.display())))
}

/// Spawns a detached helper that waits for the current PID to exit (releasing `single_instance`)
/// before launching the updated installation.
pub fn spawn_relaunch(target: &InstallTarget, pid: u32) -> Result<(), UpdateError> {
    match target {
        InstallTarget::MacApp(app_path) => {
            // Wait up to 15 s for the old process to exit and release `rune::single_instance`.
            let script = "i=0; while kill -0 \"$1\" 2>/dev/null && [ $i -lt 150 ]; do sleep 0.1; i=$((i+1)); done; open \"$2\"";
            ProcessCommand::new("sh")
                .args(["-c", script, "meshly-relaunch", &pid.to_string()])
                .arg(app_path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|error| {
                    UpdateError::Install(format!("cannot launch updated app: {error}"))
                })?;
            Ok(())
        }
        InstallTarget::StandaloneBinary(bin_path) => {
            let script = "i=0; while kill -0 \"$1\" 2>/dev/null && [ $i -lt 150 ]; do sleep 0.1; i=$((i+1)); done; exec \"$2\"";
            ProcessCommand::new("sh")
                .args(["-c", script, "meshly-relaunch", &pid.to_string()])
                .arg(bin_path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|error| {
                    UpdateError::Install(format!("cannot launch updated binary: {error}"))
                })?;
            Ok(())
        }
        InstallTarget::WindowsExe(exe_path) => {
            let pending = windows_pending_path(exe_path);
            let command = windows_replace_script(exe_path, &pending, pid);
            ProcessCommand::new("powershell")
                .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &command])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|error| {
                    UpdateError::Install(format!("cannot launch updated binary: {error}"))
                })?;
            Ok(())
        }
        InstallTarget::Blocked(_) => Err(UpdateError::Install(
            "cannot relaunch an unbundled installation".to_owned(),
        )),
    }
}

/// The detached PowerShell replacement: keep a `.old` backup, retry the swap with a short
/// backoff, roll the old executable back if the swap never lands, and only then start the new one.
fn windows_replace_script(exe_path: &Path, pending_path: &Path, pid: u32) -> String {
    let exe = escape_ps(exe_path);
    let new_exe = escape_ps(pending_path);
    let old_exe = escape_ps(&windows_backup_path(exe_path));
    let attempts = WINDOWS_REPLACE_ATTEMPTS;
    let backoff = WINDOWS_REPLACE_BACKOFF_MS;
    format!(
        "$ErrorActionPreference = 'Stop'; \
         Wait-Process -Id {pid} -Timeout 15 -ErrorAction SilentlyContinue; \
         $src = '{new_exe}'; $dst = '{exe}'; $old = '{old_exe}'; $ok = $false; \
         for ($attempt = 0; $attempt -lt {attempts}; $attempt++) {{ \
           try {{ \
             if (Test-Path -LiteralPath $dst) {{ \
               if (Test-Path -LiteralPath $old) {{ Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue }}; \
               Move-Item -LiteralPath $dst -Destination $old -Force \
             }}; \
             Move-Item -LiteralPath $src -Destination $dst -Force; \
             $ok = $true; break \
           }} catch {{ \
             if ((Test-Path -LiteralPath $old) -and (-not (Test-Path -LiteralPath $dst))) {{ \
               try {{ Move-Item -LiteralPath $old -Destination $dst -Force }} catch {{}} \
             }}; \
             Start-Sleep -Milliseconds {backoff} \
           }} \
         }}; \
         if ($ok) {{ Start-Process -FilePath $dst }} \
         else {{ \
           if ((Test-Path -LiteralPath $old) -and (-not (Test-Path -LiteralPath $dst))) {{ \
             try {{ Move-Item -LiteralPath $old -Destination $dst -Force }} catch {{}} \
           }}; \
           exit 1 \
         }}"
    )
}

fn escape_ps(path: &Path) -> String {
    path.to_string_lossy().replace('\'', "''")
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;

    #[test]
    fn mac_app_detection_recognizes_bundle_and_translocation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let app = dir.path().join("meshly.app");
        let exe = app.join("Contents/MacOS/meshly");
        fs::create_dir_all(exe.parent().unwrap()).unwrap();
        fs::write(app.join("Contents/Info.plist"), "<plist/>").unwrap();
        fs::write(&exe, b"bin").unwrap();

        assert_eq!(
            detect_install_target_for_os(&exe, false, TargetOs::MacOs),
            InstallTarget::MacApp(app.clone())
        );

        let translocated = PathBuf::from(
            "/private/var/folders/xx/AppTranslocation/1234/d/meshly.app/Contents/MacOS/meshly",
        );
        assert_eq!(
            detect_install_target_for_os(&translocated, false, TargetOs::MacOs),
            InstallTarget::Blocked(InstallBlockReason::AppTranslocation)
        );

        let debug_bin = PathBuf::from("/Users/dev/meshly/target/debug/meshly");
        assert_eq!(
            detect_install_target_for_os(&debug_bin, true, TargetOs::MacOs),
            InstallTarget::Blocked(InstallBlockReason::Unbundled)
        );
        assert_eq!(
            detect_install_target_for_os(&debug_bin, true, TargetOs::Linux),
            InstallTarget::Blocked(InstallBlockReason::Unbundled)
        );
    }

    #[test]
    fn mac_app_tarball_replaces_existing_bundle_atomically() {
        let dir = tempfile::tempdir().expect("tempdir");
        let existing_app = dir.path().join("meshly.app");
        fs::create_dir_all(existing_app.join("Contents/MacOS")).unwrap();
        fs::write(existing_app.join("Contents/Info.plist"), "old-plist").unwrap();
        fs::write(existing_app.join("Contents/MacOS/meshly"), "old-bin").unwrap();

        // Build a synthetic meshly.app tarball via tar from a staging source dir.
        let src = tempfile::tempdir().expect("src");
        let new_app = src.path().join("meshly.app");
        fs::create_dir_all(new_app.join("Contents/MacOS")).unwrap();
        fs::write(new_app.join("Contents/Info.plist"), "new-plist").unwrap();
        fs::write(new_app.join("Contents/MacOS/meshly"), "new-bin").unwrap();

        let archive = dir.path().join("update.app.tar.gz");
        let status = ProcessCommand::new("tar")
            .arg("-czf")
            .arg(&archive)
            .arg("-C")
            .arg(src.path())
            .arg("meshly.app")
            .status()
            .expect("tar");
        assert!(status.success());

        let target = InstallTarget::MacApp(existing_app.clone());
        let installed =
            install_archive_with_options(&archive, AssetFormat::MacAppTarGz, &target, false)
                .expect("install");
        assert_eq!(installed, existing_app);
        assert_eq!(
            fs::read_to_string(existing_app.join("Contents/Info.plist")).unwrap(),
            "new-plist"
        );
        assert_eq!(
            fs::read_to_string(existing_app.join("Contents/MacOS/meshly")).unwrap(),
            "new-bin"
        );
    }

    fn model_windows_replace(
        exe: &Path,
        pending: &Path,
        fail_first: usize,
    ) -> Result<(), String> {
        let old = windows_backup_path(exe);
        let mut remaining_failures = fail_first;
        for attempt in 0..WINDOWS_REPLACE_ATTEMPTS {
            let had_existing = exe.exists();
            if had_existing {
                if old.exists() {
                    let _ = fs::remove_file(&old);
                }
                fs::rename(exe, &old).map_err(|error| format!("backup: {error}"))?;
            }
            if remaining_failures > 0 {
                remaining_failures -= 1;
                if had_existing {
                    let _ = fs::rename(&old, exe);
                }
                if attempt + 1 == WINDOWS_REPLACE_ATTEMPTS {
                    return Err("swap failed".to_owned());
                }
                continue;
            }
            fs::rename(pending, exe).map_err(|error| format!("swap: {error}"))?;
            return Ok(());
        }
        Err("swap failed".to_owned())
    }

    #[test]
    fn windows_replace_script_retries_with_backup_and_rolls_back() {
        let exe = PathBuf::from(r"C:\Program Files\meshly\meshly.exe");
        let pending = windows_pending_path(&exe);
        let script = windows_replace_script(&exe, &pending, 1234);
        assert!(script.contains("for ($attempt = 0; $attempt -lt 5; $attempt++)"), "{script}");
        assert!(script.contains("Start-Sleep -Milliseconds 200"), "{script}");
        assert!(script.contains(r"meshly.exe.old"), "{script}");
        assert!(
            script.contains("Move-Item -LiteralPath $old -Destination $dst -Force"),
            "the script rolls the .old backup back: {script}"
        );
        assert!(script.contains("exit 1"), "{script}");
    }

    #[test]
    fn windows_replace_model_retries_then_succeeds_and_rolls_back_at_the_limit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let exe = dir.path().join("meshly.exe");
        let pending = windows_pending_path(&exe);
        fs::write(&exe, "old").unwrap();
        fs::write(&pending, "new").unwrap();

        model_windows_replace(&exe, &pending, 2).expect("retries succeed");
        assert_eq!(fs::read_to_string(&exe).unwrap(), "new");
        assert_eq!(
            fs::read_to_string(windows_backup_path(&exe)).unwrap(),
            "old",
            "the .old backup is kept after a successful swap"
        );

        let exe = dir.path().join("rollback.exe");
        let pending = windows_pending_path(&exe);
        fs::write(&exe, "old").unwrap();
        fs::write(&pending, "new").unwrap();
        assert!(model_windows_replace(&exe, &pending, WINDOWS_REPLACE_ATTEMPTS).is_err());
        assert_eq!(fs::read_to_string(&exe).unwrap(), "old", "failed swap rolls back");
        assert_eq!(fs::read_to_string(&pending).unwrap(), "new");
    }

    #[test]
    fn mac_codesign_rejects_ad_hoc_and_unexpected_teams() {
        let adhoc = "Identifier=link.meshly.client\nSignature=adhoc\nTeamIdentifier=not set\n";
        assert!(verify_codesign_details(adhoc, Some("TEAM123456")).is_err());

        let trusted = "Identifier=link.meshly.client\nAuthority=Developer ID Application: Meshly (TEAM123456)\nAuthority=Developer ID Certification Authority\nTeamIdentifier=TEAM123456\n";
        verify_codesign_details(trusted, Some("TEAM123456")).expect("expected team accepted");
        assert!(verify_codesign_details(trusted, Some("OTHERTEAM1")).is_err());
        assert!(
            verify_codesign_details(trusted, None).is_err(),
            "a missing expected team fails closed"
        );
        let self_signed = "Signature=adhoc\nTeamIdentifier=TEAM123456\nAuthority=Developer ID Application: Fake (TEAM123456)\n";
        assert!(verify_codesign_details(self_signed, Some("TEAM123456")).is_err());
    }

    #[test]
    fn corrupt_archive_rolls_back_and_leaves_existing_app_intact() {
        let dir = tempfile::tempdir().expect("tempdir");
        let existing_app = dir.path().join("meshly.app");
        fs::create_dir_all(existing_app.join("Contents/MacOS")).unwrap();
        fs::write(existing_app.join("Contents/Info.plist"), "keep-plist").unwrap();
        fs::write(existing_app.join("Contents/MacOS/meshly"), "keep-bin").unwrap();

        let bad_archive = dir.path().join("bad.tar.gz");
        let file = fs::File::create(&bad_archive).unwrap();
        let mut gz = GzEncoder::new(file, Compression::default());
        gz.write_all(b"not a tar archive").unwrap();
        gz.finish().unwrap();

        let target = InstallTarget::MacApp(existing_app.clone());
        assert!(
            install_archive_with_options(&bad_archive, AssetFormat::MacAppTarGz, &target, false)
                .is_err()
        );
        assert_eq!(
            fs::read_to_string(existing_app.join("Contents/Info.plist")).unwrap(),
            "keep-plist"
        );
    }
}
