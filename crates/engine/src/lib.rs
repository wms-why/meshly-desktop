//! The typed command/event surface between the desktop UI and `meshly-core`.
//!
//! **M0 is a contract, not an implementation.** Nothing here touches the network, spawns a
//! thread, or depends on `meshly-core`; the crate exists so `app` can be written against the
//! shape the engine will have, and so M1 has a place to land that is not a rewrite of the UI.
//!
//! # Why this crate exists at all
//!
//! The Tauri client reached the engine through `src-tauri/src/client_toml.rs` — a hand-kept
//! mirror of the engine's config types — plus a `status.json` file polled every two seconds.
//! Both sides use `deny_unknown_fields`, so any drift between them was a runtime load failure.
//! The Rune client runs `meshly-core` **in process** instead: the UI builds the engine's own
//! config types, sends typed commands, and reads state from events.
//!
//! # The future implementation (M1+)
//!
//! Once `meshly-core`'s client crate grows a `[lib]` target exposing
//! `pub async fn run(config: RootConfig, cancel: CancellationToken, events: Sender<ClientEvent>)`,
//! this crate does the following — and only this crate:
//!
//! ```text
//! UI thread (Rune, single-threaded frames)
//!   │  Command                        ▲  EngineEvent
//!   ▼                                 │
//! meshly-engine  ── mpsc ──►  rune::task::serve thread with its own tokio runtime
//!                                 │      (iroh, quinn, rustls — never on the UI thread)
//!                                 ▼
//!                        meshly_core_client::run(..)
//! ```
//!
//! * Commands are `Send` values pushed onto a channel; the UI never blocks and never awaits.
//!   `rune::task::serve` owns one long-lived thread with a `tokio` runtime, exactly as the plan
//!   requires (iroh and reqwest must not run on the frame thread).
//! * Events come back through the waker `AppSpec::setup` hands us, so a batch of events costs
//!   one frame: `poll` drains the channel, applies it to `State`, and returns `true`.
//! * Identity is `load_or_generate_at(<config_dir>/meshly-core/identity.key)` from
//!   `meshly-core-common`, so the NodeID the UI shows is the one `meshly-core-client id` prints
//!   — no status file, no child process.
//! * Pairing reuses `meshly_core_client::pair::{decode, decode_image}` verbatim; the UI only
//!   owns the paste/drop/pick plumbing (no camera — a fixed product decision).
//!
//! # What the UI may and may not assume
//!
//! * [`ConsumerPhase`] is the *only* connection state the UI renders; there is no polling.
//! * Every service row is keyed by [`ServiceKey`] (`id` + `service`), the same dedupe key the
//!   Tauri client used, so a cloud row and a direct row for one tunnel merge into one toggle.
//! * Traces/logs arrive as events too (`EngineEvent::Log`), so the M5 log pane needs no new
//!   plumbing.

#![forbid(unsafe_code)]

use std::fmt;

/// A meshly node identity: the public half of `identity.key`, rendered as the base32 NodeID the
/// rest of meshly shows.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId(String);

impl NodeId {
    /// Wraps an already-formatted NodeID (the engine formats it; nothing else should).
    pub fn new(formatted: impl Into<String>) -> NodeId {
        NodeId(formatted.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Where a tunnel's bytes go once it is up: a direct QUIC path to the peer, or through the
/// relay server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Direct,
    Relay,
}

impl Transport {
    /// The i18n key suffix the UI uses for this transport.
    pub fn key(self) -> &'static str {
        match self {
            Transport::Direct => "direct",
            Transport::Relay => "relay",
        }
    }
}

/// The consumer half of one service: what the UI's row toggle turns on and off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsumerPhase {
    /// Configured but not started, or stopped by the user.
    Idle,
    /// Resolving the peer and opening the tunnel.
    Dialing,
    /// Up; `local_port` says where it bound.
    Live,
    /// Last attempt failed. The UI keeps the row editable and shows the reason.
    Failed,
}

/// The engine as a whole.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Phase {
    /// Nothing running. The default, and what M0 always reports.
    #[default]
    Stopped,
    /// Loading identity and joining the mesh.
    Starting,
    /// Running, with the identity the UI shows on the Overview tab.
    Running { node_id: NodeId },
    /// Could not start; the string is already user-presentable.
    Failed(String),
}

impl Phase {
    pub fn node_id(&self) -> Option<&NodeId> {
        match self {
            Phase::Running { node_id } => Some(node_id),
            _ => None,
        }
    }
}

/// The dedupe key for a service row: the same `(id, service)` pair the Tauri client used, so a
/// cloud row and a direct row for one tunnel collapse into a single consumer toggle.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ServiceKey {
    pub id: String,
    pub service: String,
}

impl ServiceKey {
    pub fn new(id: impl Into<String>, service: impl Into<String>) -> ServiceKey {
        ServiceKey { id: id.into(), service: service.into() }
    }
}

/// Commands the UI sends to the engine. Every variant is `Send`, cheap to clone, and answered
/// by one or more [`EngineEvent`]s rather than a return value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Load (or create) the identity and join the mesh.
    Start,
    /// Leave the mesh and drop every tunnel. The identity stays on disk.
    Stop,
    /// Replace the engine config wholesale and restart if it was running. M2 sends the table
    /// structures the engine's own `RootConfig` expects; nothing here mirrors field names.
    Apply,
    /// Turn one consumer row on or off.
    SetConsumer { key: ServiceKey, enabled: bool },
    /// Decode a pairing payload (pasted text or a decoded image) into direct-connection rows.
    PairText { payload: String },
    /// Decode a pairing image (file picker, drag-and-drop, or clipboard).
    PairImage { png: Vec<u8> },
}

/// Events the engine pushes to the UI. Batched per frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EngineEvent {
    Phase(Phase),
    Consumer { key: ServiceKey, phase: ConsumerPhase, transport: Option<Transport>, local_port: Option<u16> },
    /// Byte counters for a live tunnel. M2 draws these as the row's `Live<T>` traffic line.
    Traffic { key: ServiceKey, up: u64, down: u64 },
    /// A decoded pairing payload. `ignored` counts entries dropped because they described a dsh
    /// host, which this client deliberately does not offer (a fixed product decision).
    Paired { direct: usize, ignored: usize },
    /// A line for the log pane, already formatted by the engine.
    Log { level: LogLevel, line: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
}

/// The engine handle the UI holds in its `State`.
///
/// M0: it records nothing and starts nothing, so the Overview tab honestly shows
/// "not connected yet". The API is the one M1 fills in; nothing else in the app may grow a
/// dependency on `meshly-core`.
#[derive(Debug, Default)]
pub struct Engine {
    phase: Phase,
}

impl Engine {
    /// A stopped engine with no identity loaded, as M0 always is.
    pub fn new() -> Engine {
        Engine { phase: Phase::Stopped }
    }

    /// What the UI renders. Reads the cached phase only: never blocks.
    pub fn phase(&self) -> &Phase {
        &self.phase
    }

    /// The NodeID to show on the identity card, if the engine has one.
    pub fn node_id(&self) -> Option<&NodeId> {
        self.phase.node_id()
    }

    /// Sends a command. M0 drops it on the floor; M1 forwards it to the `rune::task::serve`
    /// thread's channel.
    ///
    /// TODO(engine): hand `command` to the engine thread's `mpsc::Sender` and wake the app.
    pub fn send(&mut self, command: Command) {
        let _ = command;
    }

    /// Applies one event. Called from the app's `poll`, on the UI thread, for every event the
    /// engine thread produced since the last frame.
    ///
    /// TODO(engine): route each variant into the typed sub-state the tabs read. M0 has no
    /// sub-state to route into yet, so this is the seam only.
    pub fn apply(&mut self, event: EngineEvent) {
        match event {
            EngineEvent::Phase(phase) => self.phase = phase,
            EngineEvent::Consumer { .. }
            | EngineEvent::Traffic { .. }
            | EngineEvent::Paired { .. }
            | EngineEvent::Log { .. } => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_engine_is_stopped_and_has_no_node_id() {
        let engine = Engine::new();
        assert_eq!(engine.phase(), &Phase::Stopped);
        assert!(engine.node_id().is_none(), "M0 shows 'not connected yet'");
    }

    #[test]
    fn a_running_phase_carries_the_node_id_the_overview_shows() {
        let mut engine = Engine::new();
        engine.apply(EngineEvent::Phase(Phase::Running { node_id: NodeId::new("meshly-node") }));
        assert_eq!(engine.node_id().map(NodeId::as_str), Some("meshly-node"));
    }

    #[test]
    fn service_keys_dedupe_by_id_and_service() {
        let a = ServiceKey::new("dev-1", "web");
        let b = ServiceKey::new("dev-1", "web");
        let c = ServiceKey::new("dev-1", "ssh");
        assert_eq!(a, b);
        assert_ne!(a, c);
    }
}
