//! The panic-hook path in a test binary of its own: `install_panic_hook` registers the
//! process-wide sink, and the other wire tests each create their own `Telemetry` handle (which
//! would replace it). Cargo runs test binaries one after another, so this cannot race them.

mod common;

use meshly_telemetry::kinds::usage;
use serde_json::Value;

use common::{FakeIngest, telemetry};

#[test]
fn a_panic_is_scrubbed_and_flushed_synchronously() {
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
    let mut telemetry = telemetry(&server);
    // Keep the handle (and therefore the process-wide sink) alive across the panic.
    telemetry.usage(usage::ENGINE_START);
    meshly_telemetry::install_panic_hook();

    let node_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let message = format!("boom node_id={node_hex} at /Users/ada/Library/meshly/settings.json");
    std::thread::Builder::new()
        .name("worker-panic".to_owned())
        .spawn(move || panic!("{message}"))
        .expect("spawn")
        .join()
        .expect_err("the thread panicked");
    drop(telemetry);

    assert!(
        server.wait_for(1),
        "the panic batch was flushed before the thread died"
    );
    let bodies = server.bodies();
    let events: Vec<&Value> = bodies
        .iter()
        .flat_map(|body| body["events"].as_array().unwrap().iter())
        .collect();
    let panic = events
        .iter()
        .find(|event| event["t"] == "panic")
        .expect("a panic event");
    assert_eq!(panic["thread"], "worker");
    let location = panic["where"].as_str().expect("a file:line");
    assert!(
        location.ends_with(".rs:0") || location.contains(".rs:"),
        "{location}"
    );
    assert!(
        !location.contains('/'),
        "the file is a basename: {location}"
    );
    let serialized = serde_json::to_string(panic).unwrap();
    assert!(!serialized.contains(node_hex), "{serialized}");
    assert!(!serialized.contains("/Users/ada"), "{serialized}");
    // The panic path also flushes the usage accumulator.
    assert!(events.iter().any(|event| event["t"] == "usage"));
    let crash = std::fs::read_to_string(crash_dir.join("crash.log")).expect("crash log");
    assert!(crash.contains("thread=worker"), "{crash}");
    assert!(!crash.contains(node_hex), "{crash}");
    let _ = std::fs::remove_dir_all(&crash_dir);

}
