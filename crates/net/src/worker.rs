//! The net thread: one tokio runtime, one cookie jar, one HTTP client, and the loopback handoff.
//!
//! Everything here runs off the frame thread, on the `rune::task::serve` thread this crate spawns
//! (`NET_THREAD`). Ordinary commands (`refresh`, `sign_out`, `register`, …) run with
//! `runtime.block_on`, because the thread is this crate's own and nothing else queues behind them.
//! The handoff is the exception: it waits up to [`HANDOFF_TIMEOUT`] for a browser, so it runs as a
//! task and the thread stays free to take `CancelSignIn` (or a second `SignIn`) in the meantime.
//!
//! The jar is the session. `Shared::emit_cookie` is the only writer of [`Event::Cookie`], and it
//! only speaks when the header actually changed, so the app is not asked to rewrite the keychain on
//! every probe.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::cookie::CookieStore;
use rune::Waker;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::api;
use crate::browser::Opener;
use crate::{ApiError, Command, Endpoint, Event, ReportedGroup, Session, SignInPhase, deliver};

/// The serve thread's name (visible in a sampling profiler and in `sample`/`spindump`).
pub(crate) const NET_THREAD: &str = "meshly-net";

/// The net thread could not be spawned. The app shows it as a transport failure.
pub(crate) const FAILED_THREAD: &str = "the network thread could not be started";
/// The net thread is gone (the process is quitting).
pub(crate) const FAILED_CHANNEL: &str = "the network thread is gone";

/// How long a handoff waits for the browser to call back. meshly-web's handoff token expires at 60
/// seconds, so waiting longer would only hand the exchange a dead token.
pub(crate) const HANDOFF_TIMEOUT: Duration = Duration::from_secs(60);

/// Bound on the HTTP request the loopback server reads. A `GET` with a callback query fits well
/// under 4 KiB; anything larger is malformed or hostile.
const REQUEST_BUF_BYTES: usize = 4096;

/// A local slow client cannot hold the one-shot sign-in listener for longer than this.
const CALLBACK_READ_TIMEOUT: Duration = Duration::from_secs(2);

/// What the worker and the handoff task both need: the inbox, the waker, and the two pieces of
/// state a spawned task has to report into.
#[derive(Clone)]
struct Shared {
    inbox: Arc<Mutex<Vec<Event>>>,
    waker: Arc<Mutex<Option<Waker>>>,
    /// The `Cookie` header last reported to the app, so a probe that changes nothing is silent.
    cookie: Arc<Mutex<Option<String>>>,
    /// The login URL of the handoff in flight, so `Reopen` can point the browser at it again.
    login_url: Arc<Mutex<Option<String>>>,
}

impl Shared {
    fn emit(&self, event: Event) {
        deliver(&self.inbox, &self.waker, event);
    }

    /// Reports the jar's header, if it is not the one the app already has.
    fn emit_cookie(&self, header: Option<String>) {
        let mut last = match self.cookie.lock() {
            Ok(last) => last,
            Err(_) => return,
        };
        if *last == header {
            return;
        }
        *last = header.clone();
        self.emit(Event::Cookie(header));
    }

    fn set_login_url(&self, url: Option<String>) {
        if let Ok(mut slot) = self.login_url.lock() {
            *slot = url;
        }
    }

    fn login_url(&self) -> Option<String> {
        self.login_url.lock().ok().and_then(|slot| slot.clone())
    }
}

/// Everything the net thread owns.
pub(crate) struct Worker {
    shared: Shared,
    runtime: Option<Runtime>,
    endpoint: Endpoint,
    /// Whether official traffic is allowed. `false` in self-hosted mode: every command below is
    /// dropped before it can build a URL, so a disabled thread sends nothing at all.
    enabled: bool,
    jar: Arc<reqwest::cookie::Jar>,
    http: reqwest::Client,
    opener: Opener,
    handoff: Option<JoinHandle<()>>,
}

impl Worker {
    pub(crate) fn new(
        endpoint: Endpoint,
        opener: Opener,
        inbox: Arc<Mutex<Vec<Event>>>,
        waker: Arc<Mutex<Option<Waker>>>,
    ) -> Worker {
        let jar = Arc::new(reqwest::cookie::Jar::default());
        let http =
            api::http(Arc::clone(&jar)).expect("a reqwest client with no TLS overrides builds");
        Worker {
            shared: Shared {
                inbox,
                waker,
                cookie: Arc::new(Mutex::new(None)),
                login_url: Arc::new(Mutex::new(None)),
            },
            runtime: None,
            endpoint,
            enabled: true,
            jar,
            http,
            opener,
            handoff: None,
        }
    }

    pub(crate) fn handle(&mut self, command: Command) {
        // The switch is always obeyed; everything else is a request to the official deployment and
        // is refused while it is off. This is the last line of defence behind `Client`'s own guard:
        // a command queued before the switch was flipped must not slip through after it.
        if let Command::SetEnabled(enabled) = command {
            return self.set_enabled(enabled);
        }
        if !self.enabled {
            return;
        }
        match command {
            Command::SetEndpoint(endpoint) => {
                tracing::info!("web origin set to {}", endpoint.normalized());
                self.endpoint = endpoint;
                // A cookie for one origin is not a cookie for another: the jar goes, and the app is
                // told to forget the one it persisted.
                self.forget_jar();
                self.refresh();
            }
            Command::RestoreCookie(cookie) => {
                tracing::info!("restoring stored session cookie");
                restore_cookie(&self.jar, &self.endpoint, &cookie);
                self.refresh();
            }
            Command::SignIn => self.sign_in(),
            Command::CancelSignIn => {
                tracing::info!("sign-in handoff cancelled");
                self.abort_handoff();
                self.shared.set_login_url(None);
                self.shared.emit(Event::SignIn(SignInPhase::Idle));
            }
            Command::Reopen => {
                tracing::info!("reopening the sign-in browser");
                if let Some(url) = self.shared.login_url() {
                    self.open(&url);
                }
            }
            Command::SignOut => self.sign_out(),
            Command::Refresh => self.refresh(),
            Command::Register { name, node_id } => self.register(&name, &node_id),
            Command::RenameDevice { id, name } => self.rename_device(&id, &name),
            Command::DeleteDevice { id } => self.delete_device(&id),
            Command::MintToken { node_id } => self.mint_token(&node_id),
            Command::ReportGroups { groups } => self.report_groups(&groups),
            // Handled above, before the enabled check: unreachable here, and refused explicitly
            // rather than silently so the compiler keeps this match exhaustive.
            Command::SetEnabled(_) => {}
        }
    }

    /// Turns official traffic off (self-hosted) or back on.
    ///
    /// Off cancels a handoff, forgets the login URL and the cookie jar, and reports the empty state
    /// in full: nothing that came from the account may stay on screen, and nothing may be sent for
    /// it later. On changes nothing by itself — the app follows with the restore-or-probe it would
    /// have done at launch, so there is exactly one code path that starts a session.
    fn set_enabled(&mut self, enabled: bool) {
        if self.enabled == enabled {
            return;
        }
        self.enabled = enabled;
        tracing::info!(
            "official traffic {}",
            if enabled { "enabled" } else { "disabled (self-hosted)" }
        );
        if enabled {
            return;
        }
        self.abort_handoff();
        self.shared.set_login_url(None);
        self.forget_jar();
        self.shared.emit(Event::SignIn(SignInPhase::Idle));
        self.shared.emit(Event::Session(Session::SignedOut));
        self.shared.emit_cookie(None);
        self.shared.emit(Event::Services(Vec::new()));
        self.shared.emit(Event::Devices(Vec::new()));
        self.shared.emit(Event::Groups(Vec::new()));
        // The token is the account's. Dropping it here is what keeps a later switch back to
        // official from reusing a credential nobody is signed in for.
        self.shared.emit(Event::Entitlement(None));
    }

    // --- Refresh ------------------------------------------------------------------------------

    /// Probes the session and, when there is one, fetches both lists. A signed-out answer drops a
    /// dead cookie from the jar, which is what keeps the account block from offering "sign out" to
    /// a session the server already forgot.
    fn refresh(&mut self) {
        let http = self.http.clone();
        let endpoint = self.endpoint.clone();
        let outcome = match self.block_on(async move {
            match api::probe(&http, &endpoint).await? {
                None => Ok(None),
                Some(account) => {
                    let services = api::services(&http, &endpoint).await?;
                    let devices = api::devices(&http, &endpoint).await?;
                    let groups = api::groups(&http, &endpoint).await?;
                    Ok(Some((account, services, devices, groups)))
                }
            }
        }) {
            Ok(outcome) => outcome,
            // The runtime could not be built: nothing was attempted.
            Err(error) => return self.shared.emit(Event::Failed(error)),
        };
        match outcome {
            Ok(Some((account, services, devices, groups))) => {
                tracing::info!("session probe: signed in");
                self.shared.emit(Event::Session(Session::SignedIn(account)));
                self.shared
                    .emit_cookie(export_cookie(&self.jar, &self.endpoint));
                self.shared.emit(Event::Services(services));
                self.shared.emit(Event::Devices(devices));
                self.shared.emit(Event::Groups(groups));
            }
            Ok(None) => {
                tracing::info!("session probe: signed out");
                self.forget_jar();
                self.shared.emit(Event::Session(Session::SignedOut));
                self.shared.emit_cookie(None);
                self.shared.emit(Event::Services(Vec::new()));
                self.shared.emit(Event::Devices(Vec::new()));
                self.shared.emit(Event::Groups(Vec::new()));
                self.shared.emit(Event::Entitlement(None));
            }
            Err(error) => {
                tracing::warn!("session probe failed: {error}");
                self.shared.emit(Event::Failed(error))
            }
        }
    }

    // --- Sign-in ------------------------------------------------------------------------------

    fn sign_in(&mut self) {
        tracing::info!("starting sign-in handoff");
        self.abort_handoff();
        let shared = self.shared.clone();
        let endpoint = self.endpoint.clone();
        let http = self.http.clone();
        let jar = Arc::clone(&self.jar);
        let opener = self.opener.clone();
        // A `Handle` outlives the borrow of `self.runtime` and spawns just the same, so the task
        // can be registered after every field it needs has been cloned out.
        let runtime = match self.runtime() {
            Ok(runtime) => runtime.handle().clone(),
            Err(error) => {
                tracing::warn!("could not start the sign-in handoff: {error}");
                self.shared
                    .emit(Event::SignIn(SignInPhase::Failed(error.to_string())));
                self.shared.emit(Event::Failed(error));
                return;
            }
        };
        self.handoff = Some(runtime.spawn(async move {
            handoff(shared, endpoint, http, jar, opener).await;
        }));
    }

    /// Opens the browser on the handoff URL. A failure is the handoff's to report: a browser that
    /// did not launch would otherwise sit in `Waiting` until the 60 seconds ran out.
    fn open(&self, url: &str) {
        if let Err(error) = self.opener.open(url) {
            let reason = format!("could not open the browser: {error}");
            tracing::warn!("{reason}");
            self.shared
                .emit(Event::SignIn(SignInPhase::Failed(reason.clone())));
            self.shared.emit(Event::Failed(ApiError::Transport(reason)));
        }
    }

    fn abort_handoff(&mut self) {
        if let Some(handle) = self.handoff.take() {
            handle.abort();
        }
    }

    // --- Sign-out -----------------------------------------------------------------------------

    fn sign_out(&mut self) {
        tracing::info!("signing out and clearing the session");
        self.abort_handoff();
        self.shared.set_login_url(None);
        let http = self.http.clone();
        let endpoint = self.endpoint.clone();
        // The local jar is what this app obeys, so it goes whether or not the server answered: a
        // network failure must not leave a "signed in" card that cannot sign out.
        let _ = self.block_on(async move { api::sign_out(&http, &endpoint).await });
        self.forget_jar();
        self.shared.emit(Event::Session(Session::SignedOut));
        self.shared.emit_cookie(None);
        self.shared.emit(Event::Services(Vec::new()));
        self.shared.emit(Event::Devices(Vec::new()));
        self.shared.emit(Event::Groups(Vec::new()));
        self.shared.emit(Event::Entitlement(None));
    }

    // --- Register -----------------------------------------------------------------------------

    fn register(&mut self, name: &str, node_id: &str) {
        let http = self.http.clone();
        let endpoint = self.endpoint.clone();
        let name = name.to_owned();
        let node_id = node_id.to_owned();
        let outcome = match self
            .block_on(async move { api::register(&http, &endpoint, &name, &node_id).await })
        {
            Ok(outcome) => outcome,
            Err(error) => return self.shared.emit(Event::Failed(error)),
        };
        match outcome {
            Ok(id) => self.shared.emit(Event::Registered(id)),
            Err(error) => {
                if error == ApiError::Unauthorized {
                    // The session died between the probe and this call: say so instead of leaving
                    // the Devices tab looking signed in.
                    self.shared.emit(Event::Session(Session::SignedOut));
                }
                self.shared.emit(Event::Failed(error));
            }
        }
    }

    // --- Rename and delete ----------------------------------------------------------------------

    /// Runs one device mutation and turns its three possible endings into the one event stream it
    /// belongs to.
    ///
    /// `Some` is the answer, and the caller emits its own success event. `None` means the attempt
    /// ended without one: a 401 is the shared expired-session teardown, and anything else (a
    /// refusal, a 404, a transport failure, a runtime that would not start) is
    /// [`Event::DeviceFailed`]. Never [`Event::Failed`]: that banner is shared with the refresh and
    /// the mint, and a stale one must not be read as this rename's reason.
    fn device_call<T, Fut>(
        &mut self,
        build: impl FnOnce(reqwest::Client, Endpoint) -> Fut,
    ) -> Option<T>
    where
        Fut: Future<Output = Result<T, ApiError>>,
    {
        let http = self.http.clone();
        let endpoint = self.endpoint.clone();
        let outcome = match self.block_on(build(http, endpoint)) {
            Ok(outcome) => outcome,
            Err(error) => {
                self.shared.emit(Event::DeviceFailed(error));
                return None;
            }
        };
        match outcome {
            Ok(value) => Some(value),
            Err(ApiError::Unauthorized) => {
                self.session_expired();
                None
            }
            Err(error) => {
                self.shared.emit(Event::DeviceFailed(error));
                None
            }
        }
    }

    /// Renames one device, then asks for the lists again.
    ///
    /// A rename lands in three places a view reads: the device's own row, the device name on every
    /// service it shares, and nothing else - but only the server knows the trimmed name and the
    /// order the rows come back in, so the refresh is what makes the page and the server agree.
    fn rename_device(&mut self, id: &str, name: &str) {
        let target = id.to_owned();
        let wanted = name.to_owned();
        let Some(stored) = self.device_call(move |http, endpoint| async move {
            api::rename_device(&http, &endpoint, &target, &wanted).await
        }) else {
            return;
        };
        self.shared.emit(Event::DeviceRenamed {
            id: id.to_owned(),
            name: stored,
        });
        self.refresh();
    }

    /// Removes one device and everything hanging off it, then asks for the lists again.
    ///
    /// The delete itself is the server's cascade; the refresh is what takes the row out of the
    /// device list.
    fn delete_device(&mut self, id: &str) {
        let target = id.to_owned();
        if self
            .device_call(move |http, endpoint| async move {
                api::delete_device(&http, &endpoint, &target).await
            })
            .is_none()
        {
            return;
        }
        self.shared.emit(Event::DeviceDeleted(id.to_owned()));
        self.refresh();
    }

    /// Sends the local manual group list to `PUT /api/groups/reported`.
    ///
    /// Best-effort on purpose: a transport failure or an old deployment (404 is folded to `Ok` by
    /// the API) is only logged, never an account banner. A 401 means the session is gone, which is
    /// the one answer the rest of the client already knows how to report. Local groups live in the
    /// app's document, so nothing here can lose them.
    fn report_groups(&mut self, groups: &[ReportedGroup]) {
        let http = self.http.clone();
        let endpoint = self.endpoint.clone();
        let groups = groups.to_vec();
        let outcome = match self
            .block_on(async move { api::report_groups(&http, &endpoint, &groups).await })
        {
            Ok(outcome) => outcome,
            Err(error) => {
                tracing::warn!("local group report failed: {error}");
                return;
            }
        };
        match outcome {
            Ok(()) => {}
            Err(ApiError::Unauthorized) => self.session_expired(),
            Err(error) => tracing::warn!("local group report failed: {error}"),
        }
    }

    // --- Entitlement --------------------------------------------------------------------------

    fn mint_token(&mut self, node_id: &str) {
        let http = self.http.clone();
        let endpoint = self.endpoint.clone();
        let node_id = node_id.to_owned();
        let outcome =
            match self.block_on(async move { api::mint_token(&http, &endpoint, &node_id).await }) {
                Ok(outcome) => outcome,
                // The runtime itself would not come up. Not a session problem unless it says so.
                Err(ApiError::Unauthorized) => {
                    self.session_expired();
                    self.shared.emit(Event::MintSettled);
                    return;
                }
                Err(error) => {
                    self.mint_failed(error);
                    return;
                }
            };
        match outcome {
            Ok(Some(entitlement)) => self.shared.emit(Event::Entitlement(Some(entitlement))),
            // 503: no signing key on this deployment. No token can be minted, so there is nothing to
            // keep — and the app treats the answer as a settled attempt (the retry cooldown starts).
            Ok(None) => self.shared.emit(Event::Entitlement(None)),
            // A 401 on a call that needs the session is not a transient error: the cookie is gone
            // and everything it stood for goes with it.
            Err(ApiError::Unauthorized) => self.session_expired(),
            Err(error) => {
                self.mint_failed(error);
                return;
            }
        }
        // Exactly one `MintSettled` per attempt, whichever way it ended: this is the only event
        // that moves the counter the app watches, so every early return above either emitted it
        // (`mint_failed`) or emits it here.
        self.shared.emit(Event::MintSettled);
    }

    /// A mint that failed for a reason that is not the session's fault: a 500, a transport error, a
    /// runtime that would not start.
    ///
    /// The token already held stays: it is the one the engine is running with, and a renewal that
    /// could not be delivered (a laptop that woke before the Wi-Fi did) must not turn a working
    /// token into no token. The attempt still settles, so the app's retry cooldown starts instead
    /// of it asking again on the next frame.
    fn mint_failed(&mut self, error: ApiError) {
        tracing::warn!("entitlement token mint failed: {error}");
        self.shared.emit(Event::MintSettled);
        self.shared.emit(Event::Failed(error));
    }

    /// The session behind the cookie is over (a 401 where it was needed).
    ///
    /// Everything the session stood for is dropped in one batch — the jar, the persisted cookie, the
    /// session, the entitlement, the cloud rows and the devices — and the last word is
    /// [`Event::SessionExpired`] rather than a generic failure: a banner saying "the server did not
    /// answer" would be wrong about what happened and about what to do next.
    fn session_expired(&mut self) {
        tracing::warn!("session expired");
        self.forget_jar();
        self.shared.emit_cookie(None);
        self.shared.emit(Event::Session(Session::SignedOut));
        self.shared.emit(Event::Entitlement(None));
        self.shared.emit(Event::Services(Vec::new()));
        self.shared.emit(Event::Devices(Vec::new()));
        self.shared.emit(Event::Groups(Vec::new()));
        self.shared.emit(Event::SessionExpired);
    }

    // --- Plumbing -----------------------------------------------------------------------------

    fn runtime(&mut self) -> Result<&Runtime, ApiError> {
        if self.runtime.is_none() {
            let runtime = Runtime::new().map_err(|error| {
                ApiError::Transport(format!("could not start the network runtime: {error}"))
            })?;
            self.runtime = Some(runtime);
        }
        // `Some` was just ensured; the unwrap names that rather than looping.
        Ok(self.runtime.as_ref().expect("runtime ensured above"))
    }

    fn block_on<T>(&mut self, future: impl Future<Output = T>) -> Result<T, ApiError> {
        let runtime = self.runtime()?;
        Ok(runtime.block_on(future))
    }

    /// Drops the jar and rebuilds the HTTP client around the new one.
    fn forget_jar(&mut self) {
        self.jar = Arc::new(reqwest::cookie::Jar::default());
        match api::http(Arc::clone(&self.jar)) {
            Ok(http) => self.http = http,
            // Unreachable in practice (the same builder succeeded in `new`), and a stale client is
            // still better than a panic on the net thread.
            Err(error) => self.shared.emit(Event::Failed(error)),
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        // The UI dropped the last `Client`: a handoff still waiting for the browser must not keep
        // the thread (or the process) alive.
        self.abort_handoff();
    }
}

// --- The handoff ------------------------------------------------------------------------------

/// Binds loopback, opens the browser, waits for the one-shot token, exchanges it, and fetches what
/// a signed-in client wants. Every exit that is not a completed sign-in leaves a [`SignIn`] phase
/// the UI can explain.
async fn handoff(
    shared: Shared,
    endpoint: Endpoint,
    http: reqwest::Client,
    jar: Arc<reqwest::cookie::Jar>,
    opener: Opener,
) {
    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(listener) => listener,
        Err(error) => {
            return fail(&shared, format!("could not listen on 127.0.0.1: {error}"));
        }
    };
    let port = match listener.local_addr() {
        Ok(addr) => addr.port(),
        Err(error) => {
            return fail(
                &shared,
                format!("could not read the loopback address: {error}"),
            );
        }
    };
    let state = match random_state() {
        Ok(state) => state,
        Err(reason) => return fail(&shared, reason),
    };
    let url = format!(
        "{}/login?client=meshly-client&callback_port={port}&state={state}",
        endpoint.normalized()
    );
    tracing::info!(
        "sign-in handoff listening on 127.0.0.1:{port}; opening {}",
        endpoint.normalized()
    );
    shared.set_login_url(Some(url.clone()));
    shared.emit(Event::SignIn(SignInPhase::Waiting { url: url.clone() }));

    if let Err(error) = opener.open(&url) {
        // The loopback stays bound but nothing will call it. Report, then let the port go.
        return fail(&shared, format!("could not open the browser: {error}"));
    }

    let token = match timeout(HANDOFF_TIMEOUT, wait_for_callback(&listener, &state, port)).await {
        Err(_) => {
            return fail(
                &shared,
                "the browser did not come back in 60 seconds".to_owned(),
            );
        }
        Ok(Err(reason)) => return fail(&shared, reason),
        Ok(Ok(token)) => token,
    };

    tracing::info!("browser returned; exchanging the handoff token");
    shared.emit(Event::SignIn(SignInPhase::Exchanging));
    if let Err(error) = api::exchange(&http, &endpoint, &token).await {
        tracing::warn!("handoff exchange failed: {error}");
        shared.emit(Event::SignIn(SignInPhase::Failed(error.to_string())));
        shared.emit(Event::Failed(error));
        return;
    }

    // The exchange set the cookie on this jar; ask who we are and fetch the lists, exactly as a
    // `Refresh` would, so a sign-in ends in the same state a launch does.
    match api::probe(&http, &endpoint).await {
        Ok(Some(account)) => {
            tracing::info!("sign-in completed");
            shared.set_login_url(None);
            shared.emit_cookie(export_cookie(&jar, &endpoint));
            shared.emit(Event::Session(Session::SignedIn(account)));
            shared.emit(Event::SignIn(SignInPhase::Idle));
            fetch_lists(&shared, &http, &endpoint).await;
        }
        Ok(None) => {
            shared.set_login_url(None);
            shared.emit_cookie(None);
            shared.emit(Event::Session(Session::SignedOut));
            fail(
                &shared,
                "the handoff exchange set no session cookie".to_owned(),
            );
        }
        Err(error) => {
            tracing::warn!("session probe after sign-in failed: {error}");
            shared.set_login_url(None);
            shared.emit(Event::SignIn(SignInPhase::Failed(error.to_string())));
            shared.emit(Event::Failed(error));
        }
    }
}

async fn fetch_lists(shared: &Shared, http: &reqwest::Client, endpoint: &Endpoint) {
    match api::services(http, endpoint).await {
        Ok(services) => shared.emit(Event::Services(services)),
        Err(error) => shared.emit(Event::Failed(error)),
    }
    match api::devices(http, endpoint).await {
        Ok(devices) => shared.emit(Event::Devices(devices)),
        Err(error) => shared.emit(Event::Failed(error)),
    }
    match api::groups(http, endpoint).await {
        Ok(groups) => shared.emit(Event::Groups(groups)),
        Err(error) => shared.emit(Event::Failed(error)),
    }
}

fn fail(shared: &Shared, message: String) {
    tracing::warn!("sign-in failed: {message}");
    shared.set_login_url(None);
    shared.emit(Event::SignIn(SignInPhase::Failed(message)));
}

/// A 128-bit hex CSRF nonce from the OS CSPRNG. The web route echoes it; a
/// stray local request cannot inject a token without it.
fn random_state() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|error| format!("could not generate a CSRF state: {error}"))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

const MAX_STRAY_CALLBACKS: usize = 32;

/// Waits for the one callback that carries both a token and our CSRF state.
/// Every other request gets a 400 and the wait continues, bounded so a local
/// flood cannot keep the handoff alive forever. Each connection has its own read timeout so one
/// stalled local socket cannot starve the real browser callback.
async fn wait_for_callback(
    listener: &TcpListener,
    expected_state: &str,
    port: u16,
) -> Result<String, String> {
    wait_for_callback_with_timeout(listener, expected_state, port, CALLBACK_READ_TIMEOUT).await
}

async fn wait_for_callback_with_timeout(
    listener: &TcpListener,
    expected_state: &str,
    port: u16,
    read_timeout: Duration,
) -> Result<String, String> {
    let expected_host = format!("127.0.0.1:{port}");
    let mut strays = 0usize;
    loop {
        if strays >= MAX_STRAY_CALLBACKS {
            return Err("too many invalid callback requests on the sign-in port".to_owned());
        }
        let (mut stream, _) = listener
            .accept()
            .await
            .map_err(|error| format!("the loopback connection failed: {error}"))?;
        let request = match timeout(read_timeout, read_callback(&mut stream)).await {
            Ok(request) => request,
            Err(_) => {
                strays += 1;
                let _ = timeout(read_timeout, write_page(&mut stream, 400)).await;
                continue;
            }
        };
        let accepted = callback_token(&request, expected_state, &expected_host);
        // The browser gets its answer either way: "done", or a 400 it can report.
        let status = if accepted.is_some() { 200 } else { 400 };
        let _ = timeout(read_timeout, write_page(&mut stream, status)).await;
        if let Some(token) = accepted {
            return Ok(token);
        }
        strays += 1;
    }
}

/// One parsed loopback request head.
#[derive(Default)]
struct CallbackRequest {
    method: String,
    route: String,
    token: Option<String>,
    state: Option<String>,
    host: Option<String>,
}

/// The token a request may redeem, or `None` when it is not the callback we are waiting for.
fn callback_token(
    request: &CallbackRequest,
    expected_state: &str,
    expected_host: &str,
) -> Option<String> {
    let token = request.token.as_deref()?;
    let accepted = request.method.eq_ignore_ascii_case("GET")
        && request.route == "/auth/callback"
        && request
            .host
            .as_deref()
            .is_some_and(|host| host.eq_ignore_ascii_case(expected_host))
        && request.state.as_deref() == Some(expected_state)
        && !token.is_empty();
    accepted.then(|| token.to_owned())
}

/// Reads the request head and parses method, route, `Host` and the decoded query parameters.
///
/// We speak no more HTTP than the head: no keep-alive, no body. The read itself is wrapped in a
/// short timeout by the caller.
async fn read_callback(stream: &mut TcpStream) -> CallbackRequest {
    let mut buffer = vec![0u8; REQUEST_BUF_BYTES];
    let mut filled = 0;
    while filled < buffer.len() {
        if find(&buffer[..filled], b"\r\n\r\n").is_some() {
            break;
        }
        let Ok(read) = stream.read(&mut buffer[filled..]).await else {
            return CallbackRequest::default();
        };
        if read == 0 {
            break;
        }
        filled += read;
    }
    let Ok(request) = std::str::from_utf8(&buffer[..filled]) else {
        return CallbackRequest::default();
    };
    parse_callback(request)
}

fn parse_callback(request: &str) -> CallbackRequest {
    let mut lines = request.lines();
    let Some(first_line) = lines.next() else {
        return CallbackRequest::default();
    };
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_owned();
    let Some(target) = parts.next() else {
        return CallbackRequest::default();
    };
    let host = lines.find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim()
            .eq_ignore_ascii_case("host")
            .then(|| value.trim().to_owned())
    });
    let (route, query) = target.split_once('?').unwrap_or((target, ""));
    let mut token = None;
    let mut state = None;
    for pair in query.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        match percent_decode(key).as_str() {
            "token" if !value.is_empty() => token = Some(percent_decode(value)),
            "state" if !value.is_empty() => state = Some(percent_decode(value)),
            _ => {}
        }
    }
    CallbackRequest {
        method,
        route: route.to_owned(),
        token,
        state,
        host,
    }
}

/// Decodes `%XX` escapes and `+` in a query component. Invalid escapes are kept verbatim so a
/// malformed request cannot panic or silently become a valid token.
fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                let hex = |byte: u8| -> Option<u8> {
                    match byte {
                        b'0'..=b'9' => Some(byte - b'0'),
                        b'a'..=b'f' => Some(byte - b'a' + 10),
                        b'A'..=b'F' => Some(byte - b'A' + 10),
                        _ => None,
                    }
                };
                match (hex(bytes[index + 1]), hex(bytes[index + 2])) {
                    (Some(hi), Some(lo)) => {
                        out.push((hi << 4) | lo);
                        index += 3;
                    }
                    _ => {
                        out.push(bytes[index]);
                        index += 1;
                    }
                }
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

async fn write_page(stream: &mut TcpStream, status: u16) -> std::io::Result<()> {
    let (reason, body) = match status {
        200 => (
            "OK",
            "<!doctype html><meta charset=\"utf-8\"><title>Signed in</title>\
             <body style=\"font:14px system-ui;text-align:center;padding-top:40vh;color:#222\">\
             <p>Signed in to meshly.</p>\
             <p style=\"opacity:.6\">You can close this tab.</p></body>",
        ),
        _ => (
            "Bad Request",
            "<!doctype html><meta charset=\"utf-8\"><title>Sign-in failed</title>\
             <body style=\"font:14px system-ui;text-align:center;padding-top:40vh;color:#222\">\
             <p>This sign-in link carried no token.</p>\
             <p style=\"opacity:.6\">Close this tab and try again from meshly.</p></body>",
        ),
    };
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {length}\r\n\
         Cache-Control: no-store\r\n\
         Pragma: no-cache\r\n\
         Connection: close\r\n\
         \r\n\
         {body}",
        length = body.len(),
    );
    stream.write_all(response.as_bytes()).await?;
    stream.shutdown().await
}

// --- Cookies ----------------------------------------------------------------------------------

/// The jar's `Cookie` header for this endpoint, or `None` when it holds nothing.
fn export_cookie(jar: &reqwest::cookie::Jar, endpoint: &Endpoint) -> Option<String> {
    let url = reqwest::Url::parse(&endpoint.url("/")).ok()?;
    let header = jar.cookies(&url)?;
    let header = header.to_str().ok()?.trim();
    (!header.is_empty()).then(|| header.to_owned())
}

/// Puts a persisted `Cookie` header back into a fresh jar.
///
/// The cookies are added with `Path=/`, which is where every API path lives. A cookie whose value
/// contains `=` (a baseline-encoded chunk) keeps it: only the first `=` separates name from value.
fn restore_cookie(jar: &reqwest::cookie::Jar, endpoint: &Endpoint, header: &str) {
    let Ok(url) = reqwest::Url::parse(&endpoint.url("/")) else {
        return;
    };
    for pair in header.split(';') {
        let pair = pair.trim();
        if pair.is_empty() || !pair.contains('=') {
            continue;
        }
        jar.add_cookie_str(&format!("{pair}; Path=/"), &url);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cookie_header_round_trips_through_a_fresh_jar() {
        let endpoint = Endpoint::new("https://meshly.example");
        let jar = reqwest::cookie::Jar::default();
        restore_cookie(
            &jar,
            &endpoint,
            "better-auth.session_token=abc123; better-auth.session_data.a=dGVzdA==",
        );
        let header = export_cookie(&jar, &endpoint).expect("the jar has the cookies back");
        assert!(
            header.contains("better-auth.session_token=abc123"),
            "{header}"
        );
        assert!(
            header.contains("better-auth.session_data.a=dGVzdA=="),
            "a padded value keeps its =: {header}"
        );
    }

    #[test]
    fn a_cookie_for_another_origin_is_not_exported() {
        let jar = reqwest::cookie::Jar::default();
        restore_cookie(&jar, &Endpoint::new("https://meshly.example"), "session=abc");
        assert_eq!(
            export_cookie(&jar, &Endpoint::new("https://staging.meshly.example")),
            None
        );
    }

    #[test]
    fn an_empty_jar_exports_nothing() {
        let jar = reqwest::cookie::Jar::default();
        assert_eq!(
            export_cookie(&jar, &Endpoint::new("https://meshly.example")),
            None
        );
    }

    #[test]
    fn a_callback_needs_get_the_loopback_host_and_decoded_parameters() {
        let request = parse_callback(
            "GET /auth/callback?token=abc%2D123&state=de%66 HTTP/1.1\r\nHost: 127.0.0.1:4321\r\n\r\n",
        );
        assert_eq!(request.method, "GET");
        assert_eq!(request.route, "/auth/callback");
        assert_eq!(request.token.as_deref(), Some("abc-123"));
        assert_eq!(request.state.as_deref(), Some("def"));
        assert_eq!(request.host.as_deref(), Some("127.0.0.1:4321"));
        assert_eq!(
            callback_token(&request, "def", "127.0.0.1:4321").as_deref(),
            Some("abc-123")
        );
        // POST, a foreign Host and a mismatched state are all refused.
        let post = parse_callback(
            "POST /auth/callback?token=abc&state=def HTTP/1.1\r\nHost: 127.0.0.1:4321\r\n\r\n",
        );
        assert_eq!(callback_token(&post, "def", "127.0.0.1:4321"), None);
        let foreign = parse_callback(
            "GET /auth/callback?token=abc&state=def HTTP/1.1\r\nHost: evil.example:4321\r\n\r\n",
        );
        assert_eq!(callback_token(&foreign, "def", "127.0.0.1:4321"), None);
        assert_eq!(callback_token(&request, "other", "127.0.0.1:4321"), None);
    }

    /// A slow local socket gets the short per-connection read timeout, so a second real callback
    /// still completes promptly.
    #[test]
    fn a_stalled_callback_connection_cannot_block_the_real_one() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let port = listener.local_addr().expect("addr").port();
            // Stalled client: connects and sends nothing.
            let slow = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .expect("slow connect");
            // Real callback arrives shortly after the read timeout would have expired.
            let responder = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(120)).await;
                let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port))
                    .await
                    .expect("callback connect");
                let request = format!(
                    "GET /auth/callback?token=good&state=abc HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
                );
                client
                    .write_all(request.as_bytes())
                    .await
                    .expect("write callback");
                let mut response = Vec::new();
                let _ = client.read_to_end(&mut response).await;
                String::from_utf8_lossy(&response).into_owned()
            });
            let token = timeout(
                Duration::from_millis(600),
                wait_for_callback_with_timeout(
                    &listener,
                    "abc",
                    port,
                    Duration::from_millis(40),
                ),
            )
            .await
            .expect("the stalled connection must not block")
            .expect("a valid callback");
            assert_eq!(token, "good");
            let response = responder.await.expect("responder");
            assert!(response.contains("200 OK"), "{response}");
            assert!(
                response.contains("Cache-Control: no-store"),
                "the callback page is never cached: {response}"
            );
            drop(slow);
        });
    }
}
