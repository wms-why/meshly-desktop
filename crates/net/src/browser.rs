//! Opening a URL in the user's browser.
//!
//! Sign-in happens where the password and the OAuth consent live: in the system browser, which has
//! its own cookie store and its own protected origin. The app only needs to hand it a URL.
//!
//! Nothing here is async and nothing waits for the browser to exit: `open` (macOS), `xdg-open`
//! (Linux/BSD) and `rundll32 url.dll,FileProtocolHandler` (Windows) all return as soon as the
//! request is delivered. The child is not drained, because a browser that stays open for hours must
//! not hold a zombie on our net thread.

use std::fmt;
use std::process::Command;
use std::sync::{Arc, Mutex};

/// Opens `url` in the default browser. Fails only when no opener could be started.
pub fn open(url: &str) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    let mut command = {
        let mut command = Command::new("open");
        command.arg(url);
        command
    };
    #[cfg(target_os = "windows")]
    let mut command = {
        let mut command = Command::new("rundll32");
        command.args(["url.dll,FileProtocolHandler", url]);
        command
    };
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let mut command = {
        let mut command = Command::new("xdg-open");
        command.arg(url);
        command
    };
    command.spawn().map(drop)
}

/// How a URL reaches the browser: the platform opener, or a recorder.
///
/// The choice lives behind one shared cell rather than in a plain field, so a test that swaps in a
/// recorder *after* the worker thread exists still changes what the worker uses — the app's headless
/// runtime calls `setup` (which starts the thread) before a test can touch the client.
#[derive(Clone)]
pub(crate) struct Opener(Arc<Mutex<OpenerKind>>);

#[derive(Clone)]
enum OpenerKind {
    /// The platform's own opener, which is the only one that can fail.
    System,
    /// A recorder: it takes the URL instead (tests drive the loopback callback themselves).
    Record(Arc<dyn Fn(&str) + Send + Sync>),
}

impl Opener {
    pub(crate) fn open(&self, url: &str) -> std::io::Result<()> {
        // Clone the choice out before calling it: the recorder belongs to a test, and calling into
        // foreign code with our own lock held is how a deadlock starts.
        let kind = self.0.lock().map(|kind| kind.clone()).unwrap_or(OpenerKind::System);
        match kind {
            OpenerKind::System => open(url),
            OpenerKind::Record(record) => {
                record(url);
                Ok(())
            }
        }
    }

    /// Replaces the opener in place, for every holder including a worker thread already running.
    pub(crate) fn record(&self, record: impl Fn(&str) + Send + Sync + 'static) {
        if let Ok(mut kind) = self.0.lock() {
            *kind = OpenerKind::Record(Arc::new(record));
        }
    }
}

impl Default for Opener {
    fn default() -> Self {
        Opener(Arc::new(Mutex::new(OpenerKind::System)))
    }
}

impl fmt::Debug for Opener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0.lock().map(|kind| matches!(*kind, OpenerKind::System)) {
            Ok(true) => f.write_str("Opener::System"),
            Ok(false) => f.write_str("Opener::Record(..)"),
            Err(_) => f.write_str("Opener(?)"),
        }
    }
}
