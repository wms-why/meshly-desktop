//! A panic while diagnostics are disabled: a worker link exists, but it is off. The hook must
//! return at once (the worker acks a dropped panic) and nothing may be sent.
//!
//! Its own test binary: see `panic_nohandle.rs` and `panic.rs`.

mod common;

use std::time::{Duration, Instant};

use common::FakeIngest;
use meshly_telemetry::{AppInfo, Options, Telemetry};

#[test]
fn a_panic_while_disabled_returns_promptly_and_sends_nothing() {
    let crash_dir = std::env::temp_dir().join(format!(
        "meshly-crash-test-{}-{}",
        std::process::id(),
        std::path::Path::new(file!())
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or("panic")
    ));
    let _ = std::fs::remove_dir_all(&crash_dir);
    // SAFETY: this test binary has a single test; no other thread reads the environment yet.
    unsafe {
        std::env::set_var("MESHLY_CRASH_LOG_DIR", &crash_dir);
    }
    let server = FakeIngest::start();
    let mut options = Options {
        base_url: server.base_url.clone(),
        enabled: false,
        ..Options::default()
    };
    options.flush_interval = Duration::from_millis(50);
    let mut telemetry = Telemetry::new(AppInfo::current("0.1.0"), options);
    telemetry.install(Some("11111111-2222-4333-8444-555555555555".to_owned()));
    telemetry.session();
    // Force the worker link into existence while it stays disabled.
    telemetry.flush();
    meshly_telemetry::install_panic_hook();

    let started = Instant::now();
    std::thread::Builder::new()
        .name("worker".to_owned())
        .spawn(|| panic!("opted out, but still a crash"))
        .expect("spawn")
        .join()
        .expect_err("the thread panicked");
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_millis(500),
        "the hook waited {elapsed:?} while opted out"
    );
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        server.requests().is_empty(),
        "an opted-out install sends nothing"
    );
    assert!(!telemetry.is_enabled());
    let crash = std::fs::read_to_string(crash_dir.join("crash.log")).expect("crash log");
    assert!(crash.contains("opted out, but still a crash"), "{crash}");
    let _ = std::fs::remove_dir_all(&crash_dir);

}
