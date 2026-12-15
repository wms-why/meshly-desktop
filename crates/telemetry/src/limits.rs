//! The shared `/api/telemetry` request limits.
//!
//! The single source of truth is the byte-identical contract fixture
//! `tests/contracts/telemetry-limits.json` (also carried by `meshly-web`). The values are parsed
//! from it at runtime — never duplicated as literals here — so the client's chunking and the
//! server's `413` ceiling cannot drift apart.
//!
//! Row mapping, identical on both sides: `session`, `panic`, `error` and `timing` are one row
//! each; `usage` is one row per key in its `n` map.

use std::sync::OnceLock;

use serde::Deserialize;

use crate::wire::Record;

const FIXTURE: &str = include_str!("../../../tests/contracts/telemetry-limits.json");

#[derive(Deserialize)]
struct Fixture {
    max_events_per_request: usize,
    max_usage_keys_per_event: usize,
    max_rows_per_request: usize,
}

/// The limits a single telemetry request must respect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_events_per_request: usize,
    pub max_usage_keys_per_event: usize,
    pub max_rows_per_request: usize,
}

fn load() -> Limits {
    let fixture: Fixture =
        serde_json::from_str(FIXTURE).expect("tests/contracts/telemetry-limits.json is valid JSON");
    assert!(
        fixture.max_events_per_request > 0
            && fixture.max_usage_keys_per_event > 0
            && fixture.max_rows_per_request > 0,
        "tests/contracts/telemetry-limits.json caps must be positive"
    );
    Limits {
        max_events_per_request: fixture.max_events_per_request,
        max_usage_keys_per_event: fixture.max_usage_keys_per_event,
        max_rows_per_request: fixture.max_rows_per_request,
    }
}

/// The request limits in force, loaded once from the contract fixture.
pub fn limits() -> &'static Limits {
    static LIMITS: OnceLock<Limits> = OnceLock::new();
    LIMITS.get_or_init(load)
}

/// How many Analytics Engine rows an event maps to on the ingest side. This is the one mapping
/// shared by chunking and the contract tests.
pub(crate) fn event_rows(record: &Record) -> usize {
    match record {
        Record::Usage { counts, .. } => counts.len(),
        Record::Session { .. }
        | Record::Panic { .. }
        | Record::Error { .. }
        | Record::Timing { .. } => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kinds::{ErrorCode, ErrorSrc, Timing};
    use std::collections::BTreeMap;

    #[test]
    fn the_caps_in_force_equal_the_contract_fixture() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/contracts/telemetry-limits.json"
        ))
        .expect("the telemetry limits fixture is valid JSON");
        let limits = limits();
        assert_eq!(
            limits.max_events_per_request as u64,
            fixture["max_events_per_request"]
                .as_u64()
                .expect("max_events_per_request")
        );
        assert_eq!(
            limits.max_usage_keys_per_event as u64,
            fixture["max_usage_keys_per_event"]
                .as_u64()
                .expect("max_usage_keys_per_event")
        );
        assert_eq!(
            limits.max_rows_per_request as u64,
            fixture["max_rows_per_request"]
                .as_u64()
                .expect("max_rows_per_request")
        );
    }

    #[test]
    fn row_mapping_matches_the_ingest_route() {
        assert_eq!(event_rows(&Record::Session { at: 0 }), 1);
        assert_eq!(
            event_rows(&Record::Panic {
                at: 0,
                location: "lib.rs:1".to_owned(),
                msg: "boom".to_owned(),
                thread: "main",
            }),
            1
        );
        assert_eq!(
            event_rows(&Record::Error {
                at: 0,
                src: ErrorSrc::Store,
                code: ErrorCode::Io,
                n: 1,
                detail: String::new(),
            }),
            1
        );
        assert_eq!(
            event_rows(&Record::Timing {
                at: 0,
                name: Timing::StoreLoad,
                ms: 1,
                ok: true,
                via: None,
            }),
            1
        );

        let mut counts = BTreeMap::new();
        counts.insert("a", 1);
        counts.insert("b", 2);
        counts.insert("c", 3);
        assert_eq!(event_rows(&Record::Usage { at: 0, counts }), 3);
    }
}
