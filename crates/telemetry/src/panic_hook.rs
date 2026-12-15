//! The panic hook: chain the previous one (so the message still reaches stderr / the crash log),
//! record a scrubbed `panic` event and flush it **synchronously** with a two-second ceiling.
//!
//! A panicking process may die before an asynchronous flush ever runs, so this path waits for the
//! worker to finish one request. If the worker is not running, or the endpoint is slow, the wait
//! gives up at two seconds and the previous hook still runs — diagnostics never change how a
//! crash behaves.
//!
//! The hook is installed once, from `crates/app`'s `main`. A panic on the telemetry thread itself
//! is not recorded (it would wait for its own worker).

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Once;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::record_panic;
use crate::scrub::scrub;
use crate::wire::{THREAD_MAIN, THREAD_WORKER};
use crate::worker::THREAD as TELEMETRY_THREAD;

static INSTALL: Once = Once::new();

/// Installs the process-wide panic hook. Idempotent: a second call does nothing.
pub fn install_panic_hook() {
    INSTALL.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            capture(info);
            previous(info);
        }));
    });
}

fn capture(info: &std::panic::PanicHookInfo<'_>) {
    let current = std::thread::current();
    let name = current.name().unwrap_or_default();
    let thread = if name == THREAD_MAIN {
        THREAD_MAIN
    } else {
        THREAD_WORKER
    };
    let message = payload_message(info.payload());
    let location = info
        .location()
        .map(|location| format!("{}:{}", basename(location.file()), location.line()))
        .unwrap_or_default();
    // The local crash record is unconditional: an offline or opted-out install has no telemetry
    // to carry the report, but a process that is exiting still leaves a redacted trace on disk.
    write_crash_record(&message, &location, thread);
    if name == TELEMETRY_THREAD {
        // A panic on the worker cannot wait for that worker; the previous hook still reports it.
        return;
    }
    record_panic(&scrub(&message), &location, thread);
}

/// Appends one redacted line to `<config_dir>/meshly-desktop/crash.log`, created `0600`.
///
/// The panic hook runs while the process may be dying, so every error is swallowed: a crash log
/// that cannot be written must never replace the panic the user is actually seeing.
fn write_crash_record(message: &str, location: &str, thread: &str) {
    let Some(path) = crash_log_path() else {
        return;
    };
    let _ = append_crash_record(&path, &scrub(message), location, thread);
}

fn crash_log_path() -> Option<PathBuf> {
    // Test seam: a test binary redirects the crash record to its own temporary directory so a
    // `cargo test` run never writes into the developer's real config directory.
    if let Some(dir) = std::env::var_os("MESHLY_CRASH_LOG_DIR") {
        return Some(PathBuf::from(dir).join("crash.log"));
    }
    let config_dir = if cfg!(target_os = "macos") {
        PathBuf::from(std::env::var_os("HOME")?).join("Library/Application Support")
    } else if cfg!(target_os = "windows") {
        PathBuf::from(std::env::var_os("APPDATA")?)
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))?
    };
    Some(config_dir.join("meshly-desktop").join("crash.log"))
}

fn append_crash_record(
    path: &Path,
    scrubbed_message: &str,
    location: &str,
    thread: &str,
) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis())
        .unwrap_or(0);
    let line = format!("{now} thread={thread} location={location} message={scrubbed_message}\n");
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        options.mode(0o600);
        let mut file = options.open(path)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        file.write_all(line.as_bytes())?;
        file.sync_all()
    }
    #[cfg(not(unix))]
    {
        let mut file = options.open(path)?;
        file.write_all(line.as_bytes())?;
        file.sync_all()
    }
}

/// The panic payload as text: `&str` and `String` cover essentially every real panic.
fn payload_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(message) = payload.downcast_ref::<&str>() {
        (*message).to_owned()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        "non-string panic payload".to_owned()
    }
}

/// `file.rs`, never the absolute path the compiler recorded.
fn basename(file: &str) -> &str {
    file.rsplit(['/', '\\']).next().unwrap_or(file)
}


#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_crash_record_is_redacted_and_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("meshly-crash-{}", std::process::id()));
        let path = dir.join("crash.log");
        let _ = std::fs::remove_dir_all(&dir);
        let secret = "super-secret-token";
        let uuid = "3f2a1c9e-7b4d-4a10-9c2e-6f8b1d3a5c70";
        let raw = format!("boom token={secret} https://{uuid}.meshly.example /Users/ada/key");
        append_crash_record(&path, &scrub(&raw), "lib.rs:7", "main").expect("write");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("thread=main location=lib.rs:7"), "{text}");
        assert!(!text.contains(secret), "{text}");
        assert!(!text.contains(uuid), "{text}");
        assert!(!text.contains("/Users/ada"), "{text}");
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "crash.log is readable only by its owner");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
