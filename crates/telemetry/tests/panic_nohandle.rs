//! A panic with **no** telemetry handle alive: nothing to send, so nothing may be waited on.
//!
//! Its own test binary because the panic hook is process-wide and the other panic tests keep a
//! handle (and therefore a process-wide sink) alive.

mod common;

use std::time::{Duration, Instant};

use common::FakeIngest;

#[test]
fn a_panic_without_a_telemetry_handle_returns_promptly() {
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
    meshly_telemetry::install_panic_hook();

    let started = Instant::now();
    std::thread::Builder::new()
        .name("main".to_owned())
        .spawn(|| panic!("no handle, nothing to flush"))
        .expect("spawn")
        .join()
        .expect_err("the thread panicked");
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_millis(500),
        "the hook waited {elapsed:?} with no link"
    );
    std::thread::sleep(Duration::from_millis(200));
    assert!(server.requests().is_empty(), "no handle means no request");
    let crash = std::fs::read_to_string(crash_dir.join("crash.log")).expect("crash log");
    assert!(crash.contains("no handle, nothing to flush"), "{crash}");
    let _ = std::fs::remove_dir_all(&crash_dir);

}
