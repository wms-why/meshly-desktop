//! End-to-end tests for `meshly-telemetry` against a real loopback HTTP server: the envelope,
//! batching, dedupe, caps, usage flush/reset, drop-on-failure, opt-out, and the leak assertions.
//!
//! No external network: the server is a raw `127.0.0.1:0` TCP listener that records each request.
//! The panic-hook test lives in `panic.rs`: it uses the process-wide sink, so it gets a test
//! binary of its own instead of racing the other tests' handles.

mod common;

use std::time::{Duration, Instant};

use meshly_telemetry::kinds::{ErrorCode, ErrorSrc, Timing, Via, usage};
use meshly_telemetry::{Options, Telemetry};
use serde_json::Value;

use common::{FakeIngest, app, options, telemetry};

/// The crate's own default origin is the provisional domain, and the app points the worker
/// somewhere explicit anyway. A build that shipped the retired `meshly.example` literal would post to a
/// host that no longer serves ingest, and nothing else in this tree would notice.
#[test]
fn the_default_ingest_origin_is_the_provisional_domain() {
    assert_eq!(
        meshly_telemetry::DEFAULT_BASE_URL,
        "https://meshly.invalid"
    );
    let telemetry = Telemetry::from_env(app());
    assert_eq!(telemetry.base_url(), meshly_telemetry::DEFAULT_BASE_URL);
    assert_ne!(telemetry.base_url(), "https://meshly.example");

    // And an explicit origin still wins, which is what the app always hands over.
    let server = FakeIngest::start();
    let telemetry = Telemetry::new(app(), options(&server));
    assert_eq!(telemetry.base_url(), server.base_url);
}

#[test]
fn the_envelope_carries_the_five_fields_and_a_session_event() {
    let server = FakeIngest::start();
    let mut telemetry = telemetry(&server);
    // Session + one timing: flush unconditionally.
    telemetry.timing(Timing::EngineStart, 120, true, None);
    telemetry.flush();
    assert!(server.wait_for(1), "the ingest endpoint received the batch");

    let body = &server.bodies()[0];
    assert_eq!(body["schema"], 1);
    assert_eq!(body["install"], "11111111-2222-4333-8444-555555555555");
    assert!(body["session"].as_str().is_some_and(|id| id.len() == 36));
    assert_eq!(body["app"]["version"], "0.1.0");
    assert_eq!(body["app"]["os"], "macos");
    assert_eq!(body["app"]["arch"], "aarch64");
    let events = body["events"].as_array().expect("events array");
    assert_eq!(events[0]["t"], "session");
    assert_eq!(events[0]["at"], 0);
    let timing = events
        .iter()
        .find(|event| event["t"] == "timing")
        .expect("a timing event");
    assert_eq!(timing["name"], "engine.start");
    assert_eq!(timing["ms"], 120);
    assert_eq!(timing["ok"], true);
    assert!(
        timing.get("via").is_none(),
        "a non-dial timing carries no via"
    );

    // No cookie and no authorization header: diagnostics never carry the session.
    let head = &server.requests()[0].head.to_ascii_lowercase();
    assert!(!head.contains("cookie"), "{head}");
    assert!(!head.contains("authorization"), "{head}");
}

#[test]
fn twenty_queued_events_flush_without_the_timer() {
    let server = FakeIngest::start();
    let mut options = options(&server);
    options.flush_interval = Duration::from_secs(60);
    let mut telemetry = Telemetry::new(app(), options);
    telemetry.session();
    for _ in 0..19 {
        telemetry.timing(Timing::StoreLoad, 1, true, None);
    }
    // 20 events exactly: the session plus 19 timings.
    assert!(server.wait_for(1), "the 20th event triggered the flush");
    let events = server.bodies()[0]["events"].as_array().unwrap().len();
    assert_eq!(events, 20);
}

#[test]
fn the_interval_flushes_a_small_batch() {
    let server = FakeIngest::start();
    let mut telemetry = telemetry(&server);
    telemetry.timing(Timing::StoreSave, 3, true, None);
    assert!(server.wait_for(1), "the 150 ms interval flushed two events");
}

#[test]
fn repeated_errors_collapse_into_one_event_with_a_count() {
    let server = FakeIngest::start();
    let mut telemetry = telemetry(&server);
    for _ in 0..3 {
        telemetry.error(
            ErrorSrc::EngineConsumer,
            ErrorCode::DialTimeout,
            "timed out",
        );
    }
    telemetry.flush();
    assert!(server.wait_for(1));
    let body = &server.bodies()[0];
    let errors: Vec<&Value> = body["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["t"] == "error")
        .collect();
    assert_eq!(errors.len(), 1, "one (src, code) pair is one event");
    assert_eq!(errors[0]["n"], 3);
    assert_eq!(errors[0]["src"], "engine.consumer");
    assert_eq!(errors[0]["code"], "dial_timeout");
}

#[test]
fn the_session_cap_drops_the_oldest_events() {
    let server = FakeIngest::start();
    // Hold the batches back so the session cap, not the 20-event flush, is what trims the queue.
    let options = Options {
        flush_events: 1000,
        flush_interval: Duration::from_secs(60),
        ..options(&server)
    };
    let mut telemetry = Telemetry::new(app(), options);
    telemetry.session();
    for ms in 0..150u64 {
        telemetry.timing(Timing::StoreLoad, ms, true, None);
    }
    telemetry.flush();
    assert!(server.wait_for(1));
    let events = server.bodies()[0]["events"].as_array().unwrap().clone();
    assert_eq!(
        events.len(),
        meshly_telemetry::limits::limits().max_events_per_request,
        "the session cap holds one request's event limit"
    );
    // The session event is long gone; the newest timing survived.
    assert!(events.iter().all(|event| event["t"] == "timing"));
    assert_eq!(events.last().unwrap()["ms"], 149);
}

#[test]
fn usage_is_flushed_once_and_reset() {
    let server = FakeIngest::start();
    let mut telemetry = telemetry(&server);
    telemetry.usage(usage::ENGINE_START);
    telemetry.usage(usage::ENGINE_START);
    telemetry.usage(usage::CONSUMER_ENABLE_TCP);
    telemetry.flush();
    assert!(server.wait_for(1));
    let first = server.bodies()[0].clone();
    let usage_event = first["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["t"] == "usage")
        .expect("one usage event");
    assert_eq!(usage_event["n"][usage::ENGINE_START], 2);
    assert_eq!(usage_event["n"][usage::CONSUMER_ENABLE_TCP], 1);

    // Reset: a second flush carries no usage event at all.
    telemetry.timing(Timing::StoreSave, 1, true, None);
    telemetry.flush();
    assert!(server.wait_for(2));
    let second = server.bodies()[1].clone();
    assert!(
        second["events"]
            .as_array()
            .unwrap()
            .iter()
            .all(|event| event["t"] != "usage"),
        "the accumulator is empty after a flush"
    );
}

#[test]
fn a_failed_batch_is_dropped_and_counted_as_a_flush_failure() {
    let server = FakeIngest::start();
    server.set_status(500);
    let mut telemetry = telemetry(&server);
    telemetry.timing(Timing::UpdateCheck, 5, true, None);
    telemetry.flush();
    assert!(server.wait_for(1));

    // The failure is reported to the app (log) and counted as telemetry/flush_failed, which
    // goes out with the next batch.
    server.set_status(204);
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut saw_failure = false;
    while Instant::now() < deadline && !saw_failure {
        saw_failure = telemetry
            .poll()
            .iter()
            .any(|event| matches!(event, meshly_telemetry::Event::FlushFailed(_)));
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(saw_failure, "the app is told the batch was dropped");

    telemetry.flush();
    assert!(server.wait_for(2));
    let second = &server.bodies()[1];
    let counted = second["events"].as_array().unwrap().iter().any(|event| {
        event["t"] == "error" && event["src"] == "telemetry" && event["code"] == "flush_failed"
    });
    assert!(
        counted,
        "the failure is one telemetry/flush_failed error in the next batch"
    );
}

#[test]
fn opting_out_sends_nothing() {
    let server = FakeIngest::start();
    let mut options = options(&server);
    options.enabled = false;
    let mut offline = Telemetry::new(app(), options);
    offline.install(Some("11111111-2222-4333-8444-555555555555".to_owned()));
    offline.session();
    offline.usage(usage::ENGINE_START);
    offline.error(ErrorSrc::Store, ErrorCode::Io, "disk on fire");
    offline.timing(Timing::StoreLoad, 1, true, None);
    offline.flush();
    std::thread::sleep(Duration::from_millis(400));
    assert!(
        server.requests().is_empty(),
        "an opted-out install sends no request at all"
    );

    // Turning it off mid-run clears what was already collected, too.
    let mut online = telemetry(&server);
    online.timing(Timing::StoreLoad, 1, true, None);
    online.set_enabled(false);
    online.flush();
    std::thread::sleep(Duration::from_millis(400));
    assert!(
        server.requests().is_empty(),
        "nothing queued before the opt-out is sent"
    );
}

#[test]
fn the_leak_test_keeps_every_identifier_out_of_the_payload() {
    let server = FakeIngest::start();
    let mut telemetry = telemetry(&server);
    let node_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let node_base32 = "aebagbafaydqqcikbmga2dqpymm6c42bzao2dqpymm6c42bzao2dqpym";
    let install = "1f0c2a3b-4c5d-4e6f-8a9b-0c1d2e3f4a5b";
    // The engine prose a `meshly-core` error would carry: a quoted name, a URL, a UUID, an
    // address, a path, a secret. The free-text sources (`net` / `updater` / `store`) send this
    // scrubbed; the engine sources send no text at all.
    let message = format!(
        "panic dialling service=photos with shared_secret=deadbeefdeadbeef and group_token=cafebabe \
         node_id={node_hex} at {node_base32} from 192.168.1.44:8080 in /Users/ada/Library/meshly/settings.json \
         install {install} for \"photos\" via https://meshly.example/api/telemetry?token=abcdef"
    );
    telemetry.error(ErrorSrc::Net, ErrorCode::Transport, message.clone());
    telemetry.error(ErrorSrc::EngineConsumer, ErrorCode::Unknown, message);
    telemetry.flush();
    assert!(server.wait_for(1));
    let serialized = serde_json::to_string(&server.bodies()[0]).unwrap();
    for forbidden in [
        node_hex,
        node_base32,
        "photos",
        "deadbeefdeadbeef",
        "cafebabe",
        "192.168.1.44",
        "8080",
        "/Users/ada",
        "settings.json",
        "shared_secret=deadbeef",
        install,
        "https://meshly.example",
        "token=abcdef",
        "\"photos\"",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "{forbidden} leaked into {serialized}"
        );
    }
    // The engine source sends the code and nothing else.
    let events = server.bodies()[0]["events"].as_array().unwrap().clone();
    let engine = events
        .iter()
        .find(|event| event["src"] == "engine.consumer")
        .expect("the engine error");
    assert_eq!(engine["detail"], "");
}

#[test]
fn a_new_origin_takes_effect_without_a_restart() {
    let first = FakeIngest::start();
    let second = FakeIngest::start();
    let mut telemetry = telemetry(&first);
    telemetry.timing(Timing::StoreLoad, 1, true, None);
    telemetry.flush();
    assert!(first.wait_for(1));
    assert_eq!(telemetry.base_url(), first.base_url);

    telemetry.set_base_url(second.base_url.clone());
    assert_eq!(telemetry.base_url(), second.base_url);
    telemetry.timing(Timing::StoreSave, 2, true, None);
    telemetry.flush();
    assert!(second.wait_for(1), "the next batch goes to the new origin");
    assert_eq!(
        first.requests().len(),
        1,
        "nothing more goes to the old origin"
    );
}

#[test]
fn an_unknown_usage_key_is_dropped_client_side() {
    let server = FakeIngest::start();
    let mut telemetry = telemetry(&server);
    telemetry.usage("not.a.real.key");
    telemetry.usage("engine.start; DROP TABLE");
    telemetry.flush();
    assert!(server.wait_for(1));
    let body = &server.bodies()[0];
    assert!(
        body["events"]
            .as_array()
            .unwrap()
            .iter()
            .all(|event| event["t"] != "usage"),
        "nothing with an unknown key is sent"
    );
}

#[test]
fn every_key_in_the_closed_set_round_trips() {
    let server = FakeIngest::start();
    let mut telemetry = telemetry(&server);
    for key in usage::ALL {
        telemetry.usage(key);
    }
    telemetry.flush();
    assert!(server.wait_for(1));
    let body = &server.bodies()[0];
    let counts = &body["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["t"] == "usage")
        .expect("one usage event")["n"];
    for key in usage::ALL {
        assert_eq!(counts[key], 1, "{key} round-trips");
    }
}

#[test]
fn only_a_consumer_dial_carries_via_and_unknown_pairs_are_refused() {
    let server = FakeIngest::start();
    let mut telemetry = telemetry(&server);
    telemetry.timing(Timing::ConsumerDial, 812, true, Some(Via::Relay));
    telemetry.timing(Timing::StoreLoad, 3, true, Some(Via::Direct));
    telemetry.error(
        ErrorSrc::Store,
        ErrorCode::DialTimeout,
        "wrong source for this code",
    );
    telemetry.flush();
    assert!(server.wait_for(1));
    let events = server.bodies()[0]["events"].as_array().unwrap().clone();
    let dial = events
        .iter()
        .find(|event| event["name"] == "consumer.dial")
        .unwrap();
    assert_eq!(dial["via"], "relay");
    let load = events
        .iter()
        .find(|event| event["name"] == "store.load")
        .unwrap();
    assert!(load.get("via").is_none());
    assert!(
        events.iter().all(|event| event["t"] != "error"),
        "an invalid (src, code) pair is refused"
    );
}

#[test]
fn a_queue_that_fits_in_one_request_stays_one_request() {
    let server = FakeIngest::start();
    let mut options = options(&server);
    options.flush_events = 1000;
    options.flush_interval = Duration::from_secs(60);
    let mut telemetry = Telemetry::new(app(), options);
    telemetry.session();
    let limits = meshly_telemetry::limits::limits();
    for _ in 0..(limits.max_events_per_request - 1) {
        telemetry.timing(Timing::StoreLoad, 1, true, None);
    }
    telemetry.flush();
    assert!(server.wait_for(1));
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(
        server.requests().len(),
        1,
        "a single-request queue must not be split"
    );
    assert_eq!(
        server.bodies()[0]["events"].as_array().unwrap().len(),
        limits.max_events_per_request
    );
}

#[test]
fn the_request_caps_in_force_match_the_contract_fixture() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../tests/contracts/telemetry-limits.json"
    ))
    .expect("the telemetry limits fixture is valid JSON");
    let limits = meshly_telemetry::limits::limits();
    assert_eq!(
        limits.max_events_per_request as u64,
        fixture["max_events_per_request"].as_u64().unwrap()
    );
    assert_eq!(
        limits.max_usage_keys_per_event as u64,
        fixture["max_usage_keys_per_event"].as_u64().unwrap()
    );
    assert_eq!(
        limits.max_rows_per_request as u64,
        fixture["max_rows_per_request"].as_u64().unwrap()
    );
    let defaults = Options::default();
    assert_eq!(defaults.max_events, limits.max_events_per_request);
    assert_eq!(defaults.max_usage_keys, limits.max_usage_keys_per_event);
}
