//! The wire payload: the envelope and the five event kinds, exactly as `POST /api/telemetry`
//! takes them (`meshly-web/src/features/telemetry/schema.ts` is the other half of this contract).
//!
//! ```jsonc
//! {
//!   "schema": 1,
//!   "install": "1f0c…",   // omitted when this process could not learn it
//!   "session": "9f3c…",
//!   "app": { "version": "0.1.0", "os": "macos", "arch": "aarch64" },
//!   "events": [ … ]
//! }
//! ```

use std::collections::BTreeMap;

use serde::Serialize;

use crate::kinds::{ErrorCode, ErrorSrc, Timing, Via};

/// The only schema this client speaks.
pub(crate) const SCHEMA: u8 = 1;

/// The app block: what build this is, never who is running it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppInfo {
    pub version: String,
    pub os: String,
    pub arch: String,
}

impl AppInfo {
    /// This machine, for the given build version.
    pub fn current(version: impl Into<String>) -> AppInfo {
        AppInfo {
            version: version.into(),
            os: std::env::consts::OS.to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Record {
    Session {
        at: u64,
    },
    Usage {
        at: u64,
        counts: BTreeMap<&'static str, u64>,
    },
    Panic {
        at: u64,
        location: String,
        msg: String,
        thread: &'static str,
    },
    Error {
        at: u64,
        src: ErrorSrc,
        code: ErrorCode,
        n: u64,
        detail: String,
    },
    Timing {
        at: u64,
        name: Timing,
        ms: u64,
        ok: bool,
        via: Option<Via>,
    },
}

#[derive(Serialize)]
pub(crate) struct Envelope<'a> {
    pub schema: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install: Option<&'a str>,
    pub session: &'a str,
    pub app: AppBlock<'a>,
    pub events: Vec<Payload>,
}

#[derive(Serialize)]
pub(crate) struct AppBlock<'a> {
    pub version: &'a str,
    pub os: &'a str,
    pub arch: &'a str,
}

/// One event. `t` is the tag; `at` is milliseconds since the process started.
#[derive(Serialize)]
#[serde(tag = "t")]
pub(crate) enum Payload {
    #[serde(rename = "session")]
    Session { at: u64 },
    #[serde(rename = "usage")]
    Usage {
        at: u64,
        n: BTreeMap<&'static str, u64>,
    },
    #[serde(rename = "panic")]
    Panic {
        at: u64,
        #[serde(rename = "where")]
        location: String,
        msg: String,
        thread: &'static str,
    },
    #[serde(rename = "error")]
    Error {
        at: u64,
        src: &'static str,
        code: &'static str,
        n: u64,
        detail: String,
    },
    #[serde(rename = "timing")]
    Timing {
        at: u64,
        name: &'static str,
        ms: u64,
        ok: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        via: Option<&'static str>,
    },
}

impl From<&Record> for Payload {
    fn from(record: &Record) -> Payload {
        match record {
            Record::Session { at } => Payload::Session { at: *at },
            Record::Usage { at, counts } => Payload::Usage {
                at: *at,
                n: counts.clone(),
            },
            Record::Panic {
                at,
                location,
                msg,
                thread,
            } => Payload::Panic {
                at: *at,
                location: location.clone(),
                msg: msg.clone(),
                thread,
            },
            Record::Error {
                at,
                src,
                code,
                n,
                detail,
            } => Payload::Error {
                at: *at,
                src: src.as_str(),
                code: code.as_str(),
                n: *n,
                detail: detail.clone(),
            },
            Record::Timing {
                at,
                name,
                ms,
                ok,
                via,
            } => Payload::Timing {
                at: *at,
                name: name.as_str(),
                ms: *ms,
                ok: *ok,
                via: via.map(Via::as_str),
            },
        }
    }
}

/// The panic hook's thread kinds. Deliberately two values: which main thread something died on
/// is not something the server needs to know.
pub(crate) const THREAD_MAIN: &str = "main";
pub(crate) const THREAD_WORKER: &str = "worker";
