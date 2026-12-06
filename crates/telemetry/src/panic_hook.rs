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

use std::sync::Once;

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
    if name == TELEMETRY_THREAD {
        // A panic on the worker cannot wait for that worker; the previous hook still reports it.
        return;
    }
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
    record_panic(&scrub(&message), &location, thread);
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
