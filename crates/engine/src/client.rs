//! Thin adapter between the desktop engine and meshly-core's embeddable client runtime.
//!
//! The core client owns the iroh endpoint, providers, consumers, control loops, discovery,
//! reconnects and config-edit state/command plumbing. This module only:
//!
//! * builds the target `ConfigEditEndpoint`/`ConfigEditHandler` around the engine's shared
//!   [`ConfigEditBridge`] (forwarding requests to the UI and returning its answer),
//! * keeps the core `ConfigEditStateHandle` in sync when the target switch or revision changes,
//! * launches `meshly_core_client::run` with `EngineOptions`, the engine's cancellation token and
//!   unbounded command channel.
//!
//! No endpoint, router, provider registration or control loop lives here.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc as std_mpsc};
use std::time::Duration;

use meshly_core_client::{
    AuthCredential, CancellationToken, ClientCommand, ClientEvent, ConfigEditEndpoint,
    ConfigEditError as CoreConfigEditError, ConfigEditErrorKind as CoreConfigEditErrorKind,
    ConfigEditHandler, ConfigEditRequest as CoreConfigEditRequest,
    ConfigEditResponse as CoreConfigEditResponse, ConfigEditState, ConfigEditStateHandle,
    EngineOptions,
};
use meshly_core_config::config::ClientConfig;
use tokio::sync::mpsc::UnboundedReceiver;

use crate::{ConfigEditRequest, ConfigEditResponse, EngineEvent};

/// Shared target state + pending responders between the UI handle and the core handler.
pub(crate) struct ConfigEditBridge {
    editable: AtomicBool,
    revision: AtomicU64,
    installed: AtomicBool,
    timeout_ms: AtomicU64,
    /// The live core endpoint's state handle, attached when a run creates its endpoint.
    state_handle: Mutex<Option<ConfigEditStateHandle>>,
    /// One-shot responders keyed by `request_id`; the core handler blocks on the receiver while
    /// the UI answers through [`ConfigEditResponse`].
    pending: Mutex<HashMap<String, std_mpsc::SyncSender<ConfigEditResponse>>>,
    inbox: Arc<Mutex<Vec<EngineEvent>>>,
    waker: Arc<Mutex<Option<rune::Waker>>>,
}

struct BridgeHandler {
    bridge: Arc<ConfigEditBridge>,
}

impl std::fmt::Debug for BridgeHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BridgeHandler")
            .field("editable", &self.bridge.state().editable)
            .field("revision", &self.bridge.state().revision)
            .finish()
    }
}

impl ConfigEditHandler for BridgeHandler {
    fn state(&self) -> ConfigEditState {
        self.bridge.state()
    }

    fn handle(&self, request: CoreConfigEditRequest) -> CoreConfigEditResponse {
        handle_request(&self.bridge, request)
    }
}

/// Build a core target endpoint whose handler forwards to `bridge`, and attach its
/// `ConfigEditStateHandle` so later switch/revision changes are pushed by meshly-core itself.
pub(crate) fn build_endpoint(bridge: Arc<ConfigEditBridge>) -> Arc<ConfigEditEndpoint> {
    let wait = bridge.timeout();
    let endpoint_timeout = wait.saturating_add(Duration::from_secs(1));
    let handler = BridgeHandler {
        bridge: Arc::clone(&bridge),
    };
    let (endpoint, state_handle) = ConfigEditEndpoint::with_timeout(handler, endpoint_timeout);
    if let Ok(mut slot) = bridge.state_handle.lock() {
        *slot = Some(state_handle);
    }
    endpoint
}

/// Launch meshly-core's client runtime with the target endpoint and command channel.
pub(crate) async fn run(
    config: ClientConfig,
    auth: AuthCredential,
    config_edit: Option<Arc<ConfigEditEndpoint>>,
    commands: UnboundedReceiver<ClientCommand>,
    cancel: CancellationToken,
    events: tokio::sync::mpsc::Sender<ClientEvent>,
) -> anyhow::Result<()> {
    let options = EngineOptions::default()
        .with_auth(auth)
        .with_config_edit(config_edit)
        .with_commands(commands);
    meshly_core_client::run(config, options, cancel, events).await
}

/// One forwarded target request: emit the owned UI event and block this core handler thread
/// until the app answers, the bounded timeout fires, or the responder is dropped.
pub(crate) fn handle_request(
    bridge: &Arc<ConfigEditBridge>,
    request: CoreConfigEditRequest,
) -> CoreConfigEditResponse {
    let request_id = request.request_id.clone();
    let internal = |message: &str| CoreConfigEditResponse {
        request_id: request_id.clone(),
        ok: false,
        new_revision: None,
        error: Some(CoreConfigEditError::new(
            CoreConfigEditErrorKind::InternalError,
            message,
        )),
    };
    if !bridge.installed() {
        return CoreConfigEditResponse {
            request_id,
            ok: false,
            new_revision: None,
            error: Some(CoreConfigEditError::new(
                CoreConfigEditErrorKind::CapabilityUnsupported,
                "no config-edit target handler installed",
            )),
        };
    }
    let base_revision = request.base_revision;
    let payload = match serde_json::to_string(&request.payload) {
        Ok(payload) => payload,
        Err(_) => {
            return CoreConfigEditResponse {
                request_id,
                ok: false,
                new_revision: None,
                error: Some(CoreConfigEditError::new(
                    CoreConfigEditErrorKind::InvalidPayload,
                    "payload is not serializable",
                )),
            };
        }
    };
    let (sender, receiver) = std_mpsc::sync_channel(1);
    {
        let Ok(mut pending) = bridge.pending.lock() else {
            return internal("config-edit responder is unavailable");
        };
        if pending.contains_key(&request_id) {
            return internal("another config-edit request with that id is pending");
        }
        pending.insert(request_id.clone(), sender);
    }
    crate::deliver(
        &bridge.inbox,
        &bridge.waker,
        EngineEvent::ConfigEditRequest(ConfigEditRequest {
            request_id: request_id.clone(),
            actor_node_id: request.from_node_id,
            base_revision,
            payload,
        }),
    );
    let outcome = receiver.recv_timeout(bridge.timeout());
    if let Ok(mut pending) = bridge.pending.lock() {
        pending.remove(&request_id);
    }
    match outcome {
        Ok(response) => response.into_core(request_id, base_revision),
        Err(std_mpsc::RecvTimeoutError::Timeout) => internal("config-edit handler timed out"),
        Err(std_mpsc::RecvTimeoutError::Disconnected) => {
            internal("config-edit app responder was dropped")
        }
    }
}

impl ConfigEditBridge {
    pub(crate) fn new(
        editable: bool,
        revision: u64,
        installed: bool,
        timeout: Duration,
        inbox: Arc<Mutex<Vec<EngineEvent>>>,
        waker: Arc<Mutex<Option<rune::Waker>>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            editable: AtomicBool::new(editable),
            revision: AtomicU64::new(revision),
            installed: AtomicBool::new(installed),
            timeout_ms: AtomicU64::new(
                u64::try_from(timeout.as_millis())
                    .unwrap_or(u64::MAX)
                    .max(1),
            ),
            state_handle: Mutex::new(None),
            pending: Mutex::new(HashMap::new()),
            inbox,
            waker,
        })
    }

    pub(crate) fn state(&self) -> ConfigEditState {
        ConfigEditState {
            editable: self.editable.load(Ordering::Acquire),
            revision: self.revision.load(Ordering::Acquire),
        }
    }

    pub(crate) fn set_state(&self, editable: bool, revision: u64) {
        self.editable.store(editable, Ordering::Release);
        self.revision.store(revision, Ordering::Release);
        if let Ok(slot) = self.state_handle.lock()
            && let Some(handle) = slot.as_ref()
        {
            handle.set_state(editable, revision);
        }
    }

    pub(crate) fn installed(&self) -> bool {
        self.installed.load(Ordering::Acquire)
    }

    pub(crate) fn set_installed(&self, installed: bool) {
        self.installed.store(installed, Ordering::Release);
    }

    pub(crate) fn timeout(&self) -> Duration {
        Duration::from_millis(self.timeout_ms.load(Ordering::Acquire).max(1))
    }

    pub(crate) fn set_timeout(&self, timeout: Duration) {
        self.timeout_ms.store(
            u64::try_from(timeout.as_millis())
                .unwrap_or(u64::MAX)
                .max(1),
            Ordering::Release,
        );
    }

    pub(crate) fn respond(&self, request_id: &str, response: ConfigEditResponse) -> bool {
        let sender = self
            .pending
            .lock()
            .ok()
            .and_then(|mut pending| pending.remove(request_id));
        match sender {
            Some(sender) => sender.send(response).is_ok(),
            None => false,
        }
    }

    /// Drops every blocked target responder (used when the run stops/cancels).
    pub(crate) fn cancel_pending(&self) {
        if let Ok(mut pending) = self.pending.lock() {
            pending.clear();
        }
    }
}
