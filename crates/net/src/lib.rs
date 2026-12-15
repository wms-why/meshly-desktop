//! The desktop app's client for meshly-web (`meshly.example`).
//!
//! One `reqwest::Client` with a cookie jar, the loopback sign-in handoff, and the API calls the UI
//! needs. Manual groups stay local on the desktop: the app reports their display name and redacted
//! scope-key prefix to `PUT /api/groups/reported`, and `GET /api/groups` is the read-only set the
//! web shows for the signed-in account. Everything slow runs on a thread of this crate's own (`rune::task::serve`, with
//! its own tokio runtime): the frame thread sends [`Command`]s and drains [`Event`]s in `poll`,
//! and never awaits, resolves a name or touches a socket.
//!
//! # The session is the cookie jar
//!
//! There is no token in a settings file and no refresh logic: better-auth issues the session as
//! cookies, [`Jar`] holds them, and every request carries whichever it has. [`Client::session`] is
//! a projection of the jar (the last `GET /api/auth/get-session` answer), and signing out drops the
//! jar.
//!
//! A jar lives in memory, so the app persists the `Cookie` header through `meshly-store`'s
//! keychain seam and hands it back with [`Command::RestoreCookie`] on the next launch: the cookie
//! is a secret, and the keychain is where this tree puts secrets. `net` itself never writes a file.
//!
//! # Sign-in
//!
//! [`Command::SignIn`] binds `127.0.0.1:0`, opens the system browser at
//! `{base}/login?client=meshly-client&callback_port={port}`, and waits up to 60 seconds for the
//! browser to land on the loopback with a one-shot handoff token. That token is exchanged at
//! `POST /api/auth/handoff/exchange`, which sets the session cookie **on this client's jar**.
//! [`SignIn`] is the phase the UI draws; [`browser::open`] is the only thing that touches the
//! desktop, and tests replace it through [`Client::opener`].
//!
//! # What the app owns
//!
//! `net` caches what it fetched; `app` decides what to persist and what to merge. A cloud service
//! row becomes a consume row in `app` (which owns `ServiceKind` and the local-port defaults); a
//! device row is drawn and nothing else.
//!
//! # Rules
//!
//! * The shell is **never** gated on sign-in: this crate's answers decorate tabs, they do not
//!   unlock them.
//! * Every failure is a typed [`ApiError`]; a 401 is [`ApiError::Unauthorized`] and means "signed
//!   out", which is a normal state, not an error banner.

#![forbid(unsafe_code)]

mod api;
mod browser;
/// The meshly-web origin, in one place.
pub mod defaults;
mod worker;

use std::fmt;
use std::sync::{Arc, Mutex, mpsc};

use rune::Waker;

pub use browser::open as open_browser;

/// The meshly-web origin this client talks to, overridable at run time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    /// e.g. `https://meshly.invalid`.
    pub base: String,
}

impl Default for Endpoint {
    fn default() -> Self {
        Endpoint {
            base: defaults::default_web_url(),
        }
    }
}

/// Why a typed Worker URL was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndpointError {
    /// Nothing but whitespace.
    Empty,
    /// Not a URL, or a URL without a host (`meshly.invalid` is not one: it has no scheme).
    MissingHost,
    /// A scheme other than `http` or `https`.
    Scheme,
    /// A query or a fragment, which a base URL cannot carry.
    NotAnOrigin,
}

impl fmt::Display for EndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EndpointError::Empty => f.write_str("the address is empty"),
            EndpointError::MissingHost => f.write_str("the address has no host"),
            EndpointError::Scheme => f.write_str("the address must use https:// (http:// is only allowed on loopback)"),
            EndpointError::NotAnOrigin => {
                f.write_str("the address must not carry a query or a fragment")
            }
        }
    }
}

impl std::error::Error for EndpointError {}

impl Endpoint {
    /// An endpoint for `base`, with a trailing slash removed so joins are single-slashed.
    pub fn new(base: impl Into<String>) -> Endpoint {
        let mut base: String = base.into();
        while base.ends_with('/') {
            base.pop();
        }
        Endpoint { base }
    }

    /// The endpoint a typed Worker URL names, or why it is not one.
    ///
    /// The Preferences field takes what a person would paste (`https://staging.meshly.example`), so a
    /// missing scheme is reported rather than guessed: `http` on the wrong deployment would send a
    /// session cookie in the clear.
    pub fn try_new(base: &str) -> Result<Endpoint, EndpointError> {
        let trimmed = base.trim();
        if trimmed.is_empty() {
            return Err(EndpointError::Empty);
        }
        let url = reqwest::Url::parse(trimmed).map_err(|_| EndpointError::MissingHost)?;
        match url.scheme() {
            "http" => {
                if !url.host_str().is_some_and(is_loopback_host) {
                    return Err(EndpointError::Scheme);
                }
            }
            "https" => {}
            _ => return Err(EndpointError::Scheme),
        }
        if url.host_str().is_none_or(str::is_empty) {
            return Err(EndpointError::MissingHost);
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err(EndpointError::NotAnOrigin);
        }
        Ok(Endpoint::new(trimmed))
    }

    /// Whether this endpoint is the build's default, so a store can drop the override.
    pub fn is_default(&self) -> bool {
        self.normalized() == Endpoint::default().normalized()
    }

    /// `base` without a trailing slash, ready to join an API path.
    pub fn normalized(&self) -> &str {
        self.base.trim_end_matches('/')
    }

    /// The absolute URL for an API path such as `/api/me/services`.
    pub fn url(&self, path: &str) -> String {
        format!("{}{}", self.normalized(), path)
    }

    /// The origin a browser request from this endpoint carries, which better-auth's origin check
    /// compares against. `net` sets it on every request it sends.
    pub fn origin(&self) -> &str {
        self.normalized()
    }
}

/// Whether `host` names this machine. Plain `http://` would put the session cookie in the clear;
/// it is only accepted for loopback, where the packet never leaves the host.
fn is_loopback_host(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    bare.eq_ignore_ascii_case("localhost")
        || bare
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

/// Who is signed in, as `/api/auth/get-session` reports it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Account {
    /// The display name (a Google profile name, or empty).
    pub name: String,
    /// The address the account signed in with.
    pub email: String,
}

impl Account {
    /// What an account row says: the name when there is one, else the address.
    pub fn label(&self) -> &str {
        if self.name.is_empty() {
            &self.email
        } else {
            &self.name
        }
    }
}

/// The session the cookie jar currently holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Session {
    /// No valid `meshly.example` session: the client is anonymous. Every tab still renders.
    #[default]
    SignedOut,
    /// The probe answered with a session.
    SignedIn(Account),
}

impl Session {
    pub fn signed_in(&self) -> bool {
        matches!(self, Session::SignedIn(_))
    }

    pub fn account(&self) -> Option<&Account> {
        match self {
            Session::SignedIn(account) => Some(account),
            Session::SignedOut => None,
        }
    }
}

/// Where the browser handoff is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum SignInPhase {
    /// Nothing in flight.
    #[default]
    Idle,
    /// The loopback server is bound and the browser has been pointed at `url`. The UI keeps the URL
    /// so "open the browser again" and "copy the link" work after the tab is lost.
    Waiting { url: String },
    /// The browser came back with a token; it is being exchanged for the session cookie.
    Exchanging,
    /// It broke, in this crate's own words (the browser could not be opened, the loopback could not
    /// bind, the exchange was refused, or the 60 seconds ran out).
    Failed(String),
}

/// One cloud-published service row, as `/api/me/services` returns it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceRow {
    /// The device the row belongs to (half of the `ServiceKey`).
    pub device_id: String,
    /// That device's name, for prose ("web on my-macbook").
    pub device_name: String,
    /// The service name on that device (the other half of the `ServiceKey`).
    pub service: String,
    /// `tcp`, `static` or `ssh`; anything else is the provider's future kind and the app falls back
    /// to `tcp` (the engine's data plane is a byte bridge for every kind).
    pub kind: String,
    /// The provider's NodeID, ready for a consume row's `target_node_id`.
    pub target_node_id: String,
    /// When the grant stops being valid, as the API sent it. `None` is "no expiry".
    pub expires_at: Option<String>,
}

/// One reported local manual group (`GET /api/groups`), read-only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupRow {
    pub name: String,
    /// Redacted scope-key prefix, e.g. `g1:0123456` — never the full key.
    pub scope_key_prefix: String,
    /// When the desktop last reported it, unix milliseconds.
    pub updated_at: i64,
}

/// One local manual group sent to `PUT /api/groups/reported`.
///
/// Only the display name and the redacted scope-key prefix leave the client; passwords, tokens and
/// full scope keys are never part of this shape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportedGroup {
    pub name: String,
    pub scope_key_prefix: String,
}

/// A minted P6 entitlement token. `Debug` redacts the token.
#[derive(Clone, PartialEq, Eq)]
pub struct Entitlement {
    pub token: String,
    pub expires_at: i64,
    pub node_id: String,
    pub plan: String,
    pub scopes: Vec<String>,
}

impl std::fmt::Debug for Entitlement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Entitlement")
            .field("token", &"\u{2026}")
            .field("expires_at", &self.expires_at)
            .field("node_id", &self.node_id)
            .field("plan", &self.plan)
            .field("scopes", &self.scopes)
            .finish()
    }
}

/// One registered device, as `/api/me/devices` returns it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub id: String,
    pub name: String,
    /// `irohNodeId`: the NodeID this device's meshly-core prints.
    pub node_id: String,
    /// Registration time, unix milliseconds.
    pub created_at: i64,
    /// Last time meshly-web saw it, unix milliseconds, if ever.
    pub last_seen_at: Option<i64>,
}

/// Why a call failed, in the shape the UI can render without parsing text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApiError {
    /// No session cookie (or the jar's one is dead). The UI shows the sign-in affordance, not an
    /// error banner.
    Unauthorized,
    /// The endpoint answered, but not with what we asked for.
    Status(u16),
    /// The endpoint answered with a refusal that has its own reason (`{ok:false, reason}`), e.g. a
    /// device that is already registered.
    Refused { status: u16, reason: String },
    /// The transport failed before an answer (offline, DNS, TLS, timeout).
    Transport(String),
    /// The answer was not the JSON the contract promised.
    Decode(String),
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApiError::Unauthorized => f.write_str("signed out"),
            // No domain in the sentence: the account service may be a staging origin, and the
            // answer is about the code either way.
            ApiError::Status(code) => write!(f, "the account service answered {code}"),
            ApiError::Refused { reason, .. } => f.write_str(reason),
            ApiError::Transport(reason) => write!(f, "network unavailable: {reason}"),
            ApiError::Decode(reason) => write!(f, "unexpected answer: {reason}"),
        }
    }
}

impl std::error::Error for ApiError {}

/// What the app asks the net thread to do. `Send`, no references.
///
/// `Debug` is manual because [`Command::RestoreCookie`] carries the session cookie: a log line or a
/// panic message must not be the one place that header is printed.
#[derive(Clone, PartialEq, Eq)]
pub enum Command {
    /// Point the client at another origin. Drops the session: a cookie for one origin is not a
    /// cookie for another.
    SetEndpoint(Endpoint),
    /// Allow or refuse all official traffic. `false` is self-hosted mode: an in-flight handoff is
    /// cancelled, the cookie jar is dropped, the lists are emptied, and every later command is
    /// ignored until it is turned back on — nothing is sent, so nothing can leak.
    SetEnabled(bool),
    /// The `Cookie` header this app persisted last launch. Applied to a fresh jar, then probed.
    RestoreCookie(String),
    /// Bind loopback, open the browser, and exchange what comes back.
    SignIn,
    /// Abandon a handoff that is waiting for the browser.
    CancelSignIn,
    /// Open the login URL of a handoff that is still waiting (a closed tab, a wrong browser).
    Reopen,
    /// Drop the session, locally and on the server.
    SignOut,
    /// Probe the session and, when signed in, fetch services and devices.
    Refresh,
    /// `POST /api/devices/register` with this Host's NodeID.
    Register { name: String, node_id: String },
    /// `PATCH /api/devices/{id}`: rename one of this account's devices.
    RenameDevice { id: String, name: String },
    /// `DELETE /api/devices/{id}`: remove a device and its grants.
    DeleteDevice { id: String },
    /// `POST /api/mesh/token` for the local NodeID.
    MintToken { node_id: String },
    /// `PUT /api/groups/reported`: replace the read-only reported manual-group list.
    ReportGroups { groups: Vec<ReportedGroup> },
}

impl fmt::Debug for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Command::SetEndpoint(endpoint) => f.debug_tuple("SetEndpoint").field(endpoint).finish(),
            Command::SetEnabled(enabled) => f.debug_tuple("SetEnabled").field(enabled).finish(),
            // The `Cookie` header is the session: it is a keychain secret and never prose.
            Command::RestoreCookie(_) => f.write_str("RestoreCookie(\"\u{2026}\")"),
            Command::SignIn => f.write_str("SignIn"),
            Command::CancelSignIn => f.write_str("CancelSignIn"),
            Command::Reopen => f.write_str("Reopen"),
            Command::SignOut => f.write_str("SignOut"),
            Command::Refresh => f.write_str("Refresh"),
            Command::Register { name, node_id } => f
                .debug_struct("Register")
                .field("name", name)
                .field("node_id", node_id)
                .finish(),
            Command::RenameDevice { id, name } => f
                .debug_struct("RenameDevice")
                .field("id", id)
                .field("name", name)
                .finish(),
            Command::DeleteDevice { id } => f.debug_struct("DeleteDevice").field("id", id).finish(),
            Command::MintToken { node_id } => f
                .debug_struct("MintToken")
                .field("node_id", node_id)
                .finish(),
            Command::ReportGroups { groups } => f
                .debug_struct("ReportGroups")
                .field("groups", &groups.len())
                .finish(),
        }
    }
}

/// What the net thread reports. The app drains these in `poll`; each is also applied to the cached
/// mirror, so a view reads [`Client::session`] rather than a stored event.
///
/// `Debug` is manual because [`Event::Cookie`] carries the session cookie verbatim.
#[derive(Clone, PartialEq, Eq)]
pub enum Event {
    /// The session the last probe settled on.
    Session(Session),
    /// The jar's new `Cookie` header: `Some` to persist, `None` to forget. Sent whenever the jar
    /// changes (exchange, restore-to-dead-cookie, sign-out).
    Cookie(Option<String>),
    /// `/api/me/services`, in full.
    Services(Vec<ServiceRow>),
    /// `/api/me/devices`, in full.
    Devices(Vec<Device>),
    /// `GET /api/groups` (the read-only reported set), in full. Older web deployments answer 404
    /// and this is empty.
    Groups(Vec<GroupRow>),
    /// A minted entitlement token, or `None` when cleared/signing is unconfigured.
    Entitlement(Option<Entitlement>),
    /// A registration landed; the string is the new device's id.
    Registered(String),
    /// A rename landed: the device's id and the name the server stored (already trimmed).
    DeviceRenamed { id: String, name: String },
    /// A device — and its grants — was removed. The id it was.
    DeviceDeleted(String),
    /// The handoff changed phase.
    SignIn(SignInPhase),
    /// The session behind the cookie is gone: a call that needs it answered 401. Everything that
    /// came with the session has been cleared in the same batch, and this is the one line the shell
    /// needs to offer "sign in again" — never a generic failure banner.
    SessionExpired,
    /// A mint attempt ended without a token or an expired session: a 500, a transport failure, a
    /// runtime that would not come up.
    ///
    /// Its own event because [`Event::Failed`] is shared with every other call — a failed refresh
    /// or registration must not be mistaken for "the mint I was waiting for is done".
    MintSettled,
    /// A device call failed for a reason that is not the session's: a refused name, a 404, a
    /// transport failure. Its own event because [`Event::Failed`] is shared with every other call,
    /// and the Devices page must not adopt a failure that came from somewhere else.
    DeviceFailed(ApiError),
    /// A call failed. The next success clears it.
    Failed(ApiError),
}

impl fmt::Debug for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Event::Session(session) => f.debug_tuple("Session").field(session).finish(),
            // The `Cookie` header is the session: `Some(_)` is a credential, `None` is not.
            Event::Cookie(Some(_)) => f.write_str("Cookie(Some(\"\u{2026}\"))"),
            Event::Cookie(None) => f.write_str("Cookie(None)"),
            Event::Services(rows) => f.debug_tuple("Services").field(&rows.len()).finish(),
            Event::Devices(rows) => f.debug_tuple("Devices").field(&rows.len()).finish(),
            Event::Groups(rows) => f.debug_tuple("Groups").field(&rows.len()).finish(),
            // `Option<Entitlement>` already redacts the token in its own `Debug`.
            Event::Entitlement(row) => f.debug_tuple("Entitlement").field(row).finish(),
            Event::Registered(id) => f.debug_tuple("Registered").field(id).finish(),
            Event::DeviceRenamed { id, name } => f
                .debug_struct("DeviceRenamed")
                .field("id", id)
                .field("name", name)
                .finish(),
            Event::DeviceDeleted(id) => f.debug_tuple("DeviceDeleted").field(id).finish(),
            Event::SignIn(phase) => f.debug_tuple("SignIn").field(phase).finish(),
            Event::SessionExpired => f.write_str("SessionExpired"),
            Event::MintSettled => f.write_str("MintSettled"),
            Event::DeviceFailed(error) => f.debug_tuple("DeviceFailed").field(error).finish(),
            Event::Failed(error) => f.debug_tuple("Failed").field(error).finish(),
        }
    }
}

/// Hard bound on queued net jobs and on events waiting for the frame thread.
const NET_JOB_CAPACITY: usize = 64;
const NET_EVENT_CAPACITY: usize = 512;

/// The channel pair between the UI thread and the net thread, created on the first command.
struct Link {
    jobs: mpsc::SyncSender<Command>,
    inbox: Arc<Mutex<Vec<Event>>>,
}

impl Link {
    fn send(&self, command: Command) -> bool {
        self.jobs.try_send(command).is_ok()
    }
}

/// Queues one event and asks for a frame. The waker is cloned out before it is called: it belongs
/// to the app, and calling into foreign code with our own lock held is how a deadlock starts.
fn deliver(inbox: &Mutex<Vec<Event>>, waker: &Mutex<Option<Waker>>, event: Event) {
    if let Ok(mut queued) = inbox.lock() {
        push_bounded(&mut queued, event);
    }
    let wake = waker.lock().ok().and_then(|slot| slot.clone());
    if let Some(wake) = wake {
        wake();
    }
}

/// Queues one event under the hard bound, merging the newest state snapshot (session, cookie,
/// lists, sign-in phase, failure) instead of letting a minimised window accumulate old copies.
fn push_bounded(queued: &mut Vec<Event>, event: Event) {
    let snapshot = matches!(
        &event,
        Event::Session(_)
            | Event::Cookie(_)
            | Event::Services(_)
            | Event::Devices(_)
            | Event::Groups(_)
            | Event::Entitlement(_)
            | Event::SignIn(_)
            | Event::SessionExpired
            | Event::DeviceFailed(_)
            | Event::Failed(_)
    );
    if snapshot {
        let same = |existing: &Event| {
            matches!(
                (&event, existing),
                (Event::Session(_), Event::Session(_))
                    | (Event::Cookie(_), Event::Cookie(_))
                    | (Event::Services(_), Event::Services(_))
                    | (Event::Devices(_), Event::Devices(_))
                    | (Event::Groups(_), Event::Groups(_))
                    | (Event::Entitlement(_), Event::Entitlement(_))
                    | (Event::SignIn(_), Event::SignIn(_))
                    | (Event::SessionExpired, Event::SessionExpired)
                    | (Event::DeviceFailed(_), Event::DeviceFailed(_))
                    | (Event::Failed(_), Event::Failed(_))
            )
        };
        if let Some(slot) = queued.iter_mut().find(|existing| same(existing)) {
            *slot = event;
            return;
        }
    }
    if queued.len() >= NET_EVENT_CAPACITY {
        queued.remove(0);
    }
    queued.push(event);
}

/// The client handle the app holds in its `State`.
///
/// Cheap to construct: the thread, the jar and the HTTP client appear on the first command, so a
/// `State` that never signs in costs nothing and a headless test never opens a socket.
pub struct Client {
    endpoint: Endpoint,
    session: Session,
    sign_in: SignInPhase,
    services: Vec<ServiceRow>,
    devices: Vec<Device>,
    groups: Vec<GroupRow>,
    /// The last local-group report handed to this client. A test seam so app tests can assert what
    /// was queued without a network; never drawn.
    last_reported_groups: Vec<ReportedGroup>,
    /// Whether a signed-in session event arrived since the app last drained it (a probe, handoff
    /// or refresh). The app reports local manual groups after an authenticated refresh.
    signed_in_event: bool,
    entitlement: Option<Entitlement>,
    /// The last registration's device id, until the UI says it showed it.
    registered: Option<String>,
    /// The last rename's `(id, name)`, until the UI has said so.
    device_renamed: Option<(String, String)>,
    /// The last deleted device's id, until the UI has said so.
    device_deleted: Option<String>,
    /// The last device-mutation failure, until the Devices page has read it.
    ///
    /// Apart from [`Client::error`] on purpose: a refresh or a mint that failed while a rename was
    /// on the wire must not be reported as the rename's reason.
    device_error: Option<ApiError>,
    /// The last failure, cleared by the next success.
    error: Option<ApiError>,
    /// The jar export the app still has to persist. `Some(None)` means "forget it".
    cookie: Option<Option<String>>,
    /// The entitlement token that changed since the last call. `Some(None)` means "clear it".
    entitlement_update: Option<Option<String>>,
    /// Whether the last call needing the session answered 401. Cleared by any new attempt to have
    /// a session (a sign-in, a sign-out, official mode coming back on, a signed-in probe).
    session_expired: bool,
    /// How many mint attempts have settled. A `Command::MintToken` ends in exactly one
    /// [`Event::MintSettled`], whichever way it ended — a token, no token, a 401 or a transient
    /// failure — so a caller that recorded this number when it asked can tell when its attempt is
    /// done. This is the only event that moves the counter.
    mint_settled: u64,
    link: Option<Link>,
    /// The handle-side frame waker, kept so `attach` while disabled stores the waker without
    /// creating a thread; the first link created later shares it.
    waker: Arc<Mutex<Option<Waker>>>,
    /// Whether this client may talk to the official deployment at all. `false` is self-hosted
    /// mode, where the whole point is that no request is ever sent.
    enabled: bool,
    /// How the browser is opened. A test seam: nothing in `app` sets it.
    opener: browser::Opener,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("endpoint", &self.endpoint)
            .field("session", &self.session)
            .field("sign_in", &self.sign_in)
            .field("services", &self.services.len())
            .field("devices", &self.devices.len())
            .finish_non_exhaustive()
    }
}

impl Default for Client {
    fn default() -> Self {
        Client::new(Endpoint::default())
    }
}

impl Client {
    pub fn new(endpoint: Endpoint) -> Client {
        Client {
            endpoint,
            session: Session::SignedOut,
            sign_in: SignInPhase::Idle,
            services: Vec::new(),
            devices: Vec::new(),
            groups: Vec::new(),
            last_reported_groups: Vec::new(),
            signed_in_event: false,
            entitlement: None,
            registered: None,
            device_renamed: None,
            device_deleted: None,
            device_error: None,
            error: None,
            cookie: None,
            entitlement_update: None,
            session_expired: false,
            mint_settled: 0,
            link: None,
            waker: Arc::new(Mutex::new(None)),
            enabled: true,
            opener: browser::Opener::default(),
        }
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    pub fn session(&self) -> &Session {
        &self.session
    }

    pub fn sign_in_phase(&self) -> &SignInPhase {
        &self.sign_in
    }

    pub fn services(&self) -> &[ServiceRow] {
        &self.services
    }

    pub fn devices(&self) -> &[Device] {
        &self.devices
    }

    pub fn groups(&self) -> &[GroupRow] {
        &self.groups
    }

    /// The last local-group report the app handed to this client (a test seam).
    #[doc(hidden)]
    pub fn last_reported_groups(&self) -> &[ReportedGroup] {
        &self.last_reported_groups
    }

    /// Whether a signed-in session event arrived since the last call. A handoff, a restored cookie
    /// probe and every periodic/manual refresh emit one; the app uses it to send the local-group
    /// report after an authenticated refresh.
    pub fn take_signed_in_event(&mut self) -> bool {
        std::mem::take(&mut self.signed_in_event)
    }

    /// Whether the session the cookie stands for is gone (401 on a call that needs it).
    pub fn session_expired(&self) -> bool {
        self.session_expired
    }

    /// How many mint attempts have settled (see the field).
    pub fn mint_settled(&self) -> u64 {
        self.mint_settled
    }

    pub fn entitlement(&self) -> Option<&Entitlement> {
        self.entitlement.as_ref()
    }

    pub fn registered(&self) -> Option<&str> {
        self.registered.as_deref()
    }

    pub fn error(&self) -> Option<&ApiError> {
        self.error.as_ref()
    }

    /// Replaces how the browser is opened (a test seam: the default runs the platform's opener).
    pub fn opener(&mut self, open: impl Fn(&str) + Send + Sync + 'static) {
        self.opener.record(open);
    }

    /// Takes the jar export the app has to persist, if the jar changed since the last call.
    pub fn take_cookie(&mut self) -> Option<Option<String>> {
        self.cookie.take()
    }

    /// The entitlement token that changed (or was cleared) since the last call.
    pub fn take_entitlement_update(&mut self) -> Option<Option<String>> {
        self.entitlement_update.take()
    }

    /// Attaches the waker `AppSpec::setup` hands the app, so a delivered event asks for a frame.
    /// Idempotent: `rune dev` re-runs `setup` after a live edit.
    ///
    /// A disabled client stores the waker but starts no worker thread: self-hosted mode is zero
    /// official traffic *and* zero cloud worker links until the mode is switched back on.
    pub fn attach(&mut self, waker: Waker) {
        if let Ok(mut slot) = self.waker.lock() {
            *slot = Some(waker);
        }
        if self.enabled && self.link.is_none() {
            self.ensure_link();
        }
    }

    /// Whether official traffic is allowed (self-hosted mode turns it off).
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Test seam: whether a worker thread has been linked.
    #[doc(hidden)]
    pub fn has_worker(&self) -> bool {
        self.link.is_some()
    }

    /// Turns every official call off, or back on.
    ///
    /// Off is for a self-hosted install: the app calls this the moment the mode changes, and again
    /// at launch before anything else, so no probe, cookie restore, device registration or token
    /// request can happen (see `Command::SetEnabled`). The local mirror is cleared here too — a
    /// disabled client must not draw a session or a cloud row even before the thread answers.
    ///
    /// On does not restore anything by itself: the app follows with `restore_cookie` (or `refresh`)
    /// once the official mode is in effect, which is the same path a launch takes.
    pub fn set_enabled(&mut self, enabled: bool) {
        if self.enabled == enabled {
            return;
        }
        self.enabled = enabled;
        if !enabled {
            self.session = Session::SignedOut;
            self.sign_in = SignInPhase::Idle;
            self.services.clear();
            self.devices.clear();
            self.groups.clear();
            self.last_reported_groups.clear();
            self.signed_in_event = false;
            self.error = None;
            self.device_error = None;
            // The token is the account's: self-hosted mode has no account, so it goes with the
            // rest. Leaving it cached would let a switch back to official reuse a credential for
            // an account that is no longer signed in here. Only queue an erasure when there was
            // something to erase: a cold self-hosted launch never held a token, and a keychain
            // delete job for it would be work nobody asked for.
            if self.entitlement.take().is_some() {
                self.entitlement_update = Some(None);
            } else {
                self.entitlement_update = None;
            }
            // Nothing about an account survives into self-hosted mode, including its expiry.
            self.session_expired = false;
        }
        // A client that never linked has no thread, and therefore no request in flight: there is
        // nothing to tell. Nothing is created here either, so a disabled client stays socket-free.
        if self.link.is_some() {
            let _ = self.send_job(Command::SetEnabled(enabled));
        }
    }

    /// Sends a command. A thread that could not start is an answer too: the caller sees a failure
    /// instead of a phase that never advances.
    pub fn send(&mut self, command: Command) {
        // A disabled client is not pointed at the official deployment at all: dropping the command
        // here — before a thread is created for it — is what makes "zero official traffic" true
        // even for a stray call from a view. The two exceptions are the switch itself and the
        // origin, both of which are local bookkeeping.
        if !self.enabled && !matches!(command, Command::SetEnabled(_) | Command::SetEndpoint(_)) {
            return;
        }
        if !self.send_job(command) {
            self.error = Some(if self.link.is_none() {
                ApiError::Transport(worker::FAILED_THREAD.to_owned())
            } else {
                ApiError::Transport(worker::FAILED_CHANNEL.to_owned())
            });
        }
    }

    /// Points the client at `endpoint` and starts over: new jar, no session, a fresh probe.
    pub fn set_endpoint(&mut self, endpoint: Endpoint) {
        self.endpoint = endpoint.clone();
        self.session = Session::SignedOut;
        self.services.clear();
        self.devices.clear();
        self.groups.clear();
        self.last_reported_groups.clear();
        self.signed_in_event = false;
        self.entitlement = None;
        // A client that has never talked to the network holds no jar and no session, so there is
        // nothing to drop: the new endpoint is simply the one the first command will use. (The app
        // can only hold a persisted cookie if the thread ran — restoring it is the first thing a
        // launch with a cookie does — so "no thread" really does mean "nothing stored here".)
        if self.link.is_some() {
            self.send(Command::SetEndpoint(endpoint));
        }
    }

    /// Hands back the persisted cookie and asks for a probe, which is how a launch restores a
    /// session without a browser round-trip.
    pub fn restore_cookie(&mut self, cookie: impl Into<String>) {
        self.send(Command::RestoreCookie(cookie.into()));
    }

    /// Opens the browser and waits for the loopback callback (see [`Command::SignIn`]).
    pub fn sign_in(&mut self) {
        // A new attempt: the old session's expiry is no longer what the shell should talk about.
        self.session_expired = false;
        self.error = None;
        self.send(Command::SignIn);
    }

    pub fn cancel_sign_in(&mut self) {
        self.send(Command::CancelSignIn);
    }

    /// Opens the browser at the login URL of a handoff that is still waiting.
    pub fn reopen(&mut self) {
        self.send(Command::Reopen);
    }

    pub fn sign_out(&mut self) {
        self.session_expired = false;
        self.send(Command::SignOut);
    }

    pub fn refresh(&mut self) {
        self.send(Command::Refresh);
    }

    pub fn register(&mut self, name: impl Into<String>, node_id: impl Into<String>) {
        self.send(Command::Register {
            name: name.into(),
            node_id: node_id.into(),
        });
    }

    /// Renames one of this account's devices. The answer arrives as [`Event::DeviceRenamed`], and
    /// the lists are refreshed right behind it.
    pub fn rename_device(&mut self, id: impl Into<String>, name: impl Into<String>) {
        self.send(Command::RenameDevice {
            id: id.into(),
            name: name.into(),
        });
    }

    /// Removes one of this account's devices, with its grants.
    pub fn delete_device(&mut self, id: impl Into<String>) {
        self.send(Command::DeleteDevice { id: id.into() });
    }

    pub fn mint_token(&mut self, node_id: impl Into<String>) {
        self.send(Command::MintToken {
            node_id: node_id.into(),
        });
    }

    /// Hands the local manual group list to the net worker for `PUT /api/groups/reported`.
    ///
    /// Best-effort: the command carries only `(name, redacted prefix)`, and the worker never lets a
    /// failed report block the UI or touch local state.
    pub fn report_groups(&mut self, groups: Vec<ReportedGroup>) {
        self.last_reported_groups = groups.clone();
        self.send(Command::ReportGroups { groups });
    }

    /// Takes the registration id once the UI has shown it.
    pub fn take_registered(&mut self) -> Option<String> {
        self.registered.take()
    }

    /// Takes the last rename's `(device id, stored name)` once the UI has shown it.
    pub fn take_device_renamed(&mut self) -> Option<(String, String)> {
        self.device_renamed.take()
    }

    /// Takes the last deleted device's id once the UI has shown it.
    pub fn take_device_deleted(&mut self) -> Option<String> {
        self.device_deleted.take()
    }

    /// Takes the last device-mutation failure, if the net thread reported one.
    ///
    /// Its own channel rather than [`Client::error`]: a refresh or a mint that failed while a
    /// rename was in flight would otherwise be shown as the rename's reason.
    pub fn take_device_error(&mut self) -> Option<ApiError> {
        self.device_error.take()
    }

    /// The last device-mutation failure, without consuming it.
    pub fn device_error(&self) -> Option<&ApiError> {
        self.device_error.as_ref()
    }

    /// Applies everything the net thread produced since the last call. Returns whether anything a
    /// view draws changed.
    ///
    /// Never blocks: the thread has already built every value this reads, and the drain is a `Vec`
    /// swap plus a handful of assignments.
    pub fn poll(&mut self) -> bool {
        let Some(link) = self.link.as_ref() else {
            return false;
        };
        let events = {
            let Ok(mut queued) = link.inbox.lock() else {
                return false;
            };
            std::mem::take(&mut *queued)
        };
        let mut changed = false;
        for event in events {
            changed |= self.apply(event);
        }
        changed
    }

    /// Applies one event. A test seam as well as `poll`'s engine: `app`'s tests and the `--scene`
    /// previews put a session in place with it, without a network and without a net thread.
    #[doc(hidden)]
    pub fn inject(&mut self, event: Event) -> bool {
        self.apply(event)
    }

    fn apply(&mut self, event: Event) -> bool {
        match event {
            Event::Session(session) => {
                let changed = self.session != session;
                if session.signed_in() {
                    // A real session is the cure for an expired one.
                    self.session_expired = false;
                }
                self.signed_in_event = session.signed_in();
                self.session = session;
                // A probe that answers "signed out" is not a failure, and it is not something
                // the account block should keep showing as one.
                self.error = None;
                changed
            }
            Event::Cookie(cookie) => {
                self.cookie = Some(cookie);
                // The app has to write or erase the keychain entry, so this always counts as a
                // change even when the header repeats.
                true
            }
            Event::Services(services) => {
                let changed = self.services != services;
                self.services = services;
                self.error = None;
                changed
            }
            Event::Devices(devices) => {
                let changed = self.devices != devices;
                self.devices = devices;
                self.error = None;
                changed
            }
            Event::Groups(groups) => {
                let changed = self.groups != groups;
                self.groups = groups;
                self.error = None;
                changed
            }
            Event::Entitlement(entitlement) => {
                let changed = self.entitlement != entitlement;
                self.entitlement_update = Some(entitlement.as_ref().map(|row| row.token.clone()));
                self.entitlement = entitlement;
                self.error = None;
                changed
            }
            Event::Registered(id) => {
                self.registered = Some(id);
                self.error = None;
                true
            }
            Event::DeviceRenamed { id, name } => {
                self.device_renamed = Some((id, name));
                self.error = None;
                true
            }
            Event::DeviceDeleted(id) => {
                self.device_deleted = Some(id);
                self.error = None;
                true
            }
            Event::SignIn(phase) => {
                let changed = self.sign_in != phase;
                if matches!(
                    phase,
                    SignInPhase::Idle | SignInPhase::Waiting { .. } | SignInPhase::Exchanging
                ) {
                    // A new attempt is not a leftover failure.
                    self.error = None;
                }
                self.sign_in = phase;
                changed
            }
            Event::DeviceFailed(error) => {
                let changed = self.device_error.as_ref() != Some(&error);
                self.device_error = Some(error);
                changed
            }
            Event::Failed(error) => {
                // Deliberately *not* a settled mint: `Failed` is shared with the refresh, the
                // registration and the sign-in exchange, and any of those landing while a mint is
                // on the wire must not clear the app's in-flight flag.
                let changed = self.error.as_ref() != Some(&error);
                if matches!(self.sign_in, SignInPhase::Exchanging) {
                    // A failed exchange must not leave the card spinning forever.
                    self.sign_in = SignInPhase::Failed(error.to_string());
                }
                self.error = Some(error);
                changed
            }
            Event::SessionExpired => {
                // The worker has already cleared the session, the cookie, the lists and the token;
                // this only records that the reason was an expired session, so the shell can say
                // so instead of showing a banner about a network error.
                let changed = !self.session_expired;
                self.session_expired = true;
                self.error = None;
                changed
            }
            Event::MintSettled => {
                // The *only* place the counter moves. A token, an empty answer, a 401 and a
                // transient failure each end one attempt, and `Worker::mint_token` emits this
                // exactly once on every one of those paths.
                self.mint_settled += 1;
                false
            }
        }
    }

    fn send_job(&mut self, command: Command) -> bool {
        self.ensure_link();
        self.link.as_ref().is_some_and(|link| link.send(command))
    }

    fn ensure_link(&mut self) {
        if self.link.is_some() || !self.enabled {
            return;
        }
        let (jobs, jobs_rx) = mpsc::sync_channel(NET_JOB_CAPACITY);
        let inbox = Arc::new(Mutex::new(Vec::new()));
        let waker = Arc::clone(&self.waker);
        let mut worker = worker::Worker::new(
            self.endpoint.clone(),
            self.opener.clone(),
            Arc::clone(&inbox),
            Arc::clone(&waker),
        );
        let served = rune::task::serve(worker::NET_THREAD, jobs_rx, move |command: Command| {
            worker.handle(command);
            std::ops::ControlFlow::Continue(())
        });
        if served.is_ok() {
            self.link = Some(Link { jobs, inbox });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_client_is_anonymous() {
        let mut client = Client::new(Endpoint::default());
        assert!(!client.session().signed_in());
        assert!(
            !client.poll(),
            "a client without a thread has nothing to drain"
        );
    }

    #[test]
    fn a_typed_worker_url_is_a_checked_origin() {
        let default = Endpoint::default().normalized().to_owned();
        assert_eq!(Endpoint::try_new(&default), Ok(Endpoint::default()));
        assert!(Endpoint::default().normalized().starts_with("http"));
        assert_eq!(
            Endpoint::try_new("  https://staging.meshly.example/ ").map(|e| e.normalized().to_owned()),
            Ok("https://staging.meshly.example".to_owned())
        );
        assert!(Endpoint::default().is_default());
        assert!(!Endpoint::new("https://staging.meshly.example").is_default());
        assert_eq!(Endpoint::try_new("   "), Err(EndpointError::Empty));
        assert_eq!(
            Endpoint::try_new("meshly.example"),
            Err(EndpointError::MissingHost)
        );
        assert_eq!(
            Endpoint::try_new("ftp://meshly.example"),
            Err(EndpointError::Scheme)
        );
        assert_eq!(
            Endpoint::try_new("https://meshly.example/?x=1"),
            Err(EndpointError::NotAnOrigin)
        );
        // Plain http is only for loopback; a remote origin must be https so the cookie is never
        // sent in the clear.
        assert_eq!(
            Endpoint::try_new("http://meshly.example"),
            Err(EndpointError::Scheme)
        );
        assert_eq!(
            Endpoint::try_new("http://203.0.113.7:8080"),
            Err(EndpointError::Scheme)
        );
        assert!(Endpoint::try_new("http://127.0.0.1:8080").is_ok());
        assert!(Endpoint::try_new("http://[::1]:8080").is_ok());
        assert!(Endpoint::try_new("http://localhost:8080").is_ok());
    }

    #[test]
    fn api_paths_join_without_doubling_slashes() {
        let endpoint = Endpoint {
            base: "https://meshly.example/".into(),
        };
        assert_eq!(endpoint.normalized(), "https://meshly.example");
        assert_eq!(
            endpoint.url("/api/me/services"),
            "https://meshly.example/api/me/services"
        );
        assert_eq!(
            Endpoint::new("https://meshly.example//").url("/x"),
            "https://meshly.example/x"
        );
    }

    #[test]
    fn changing_the_endpoint_drops_the_session() {
        let mut client = Client::new(Endpoint::default());
        client.session = Session::SignedIn(Account {
            name: "Ada".into(),
            email: "ada@example.com".into(),
        });
        assert!(client.session().signed_in());
        client.set_endpoint(Endpoint::new("https://staging.meshly.example"));
        assert!(
            !client.session().signed_in(),
            "a cookie for one origin is not a cookie for another"
        );
    }

    #[test]
    fn a_disabled_client_never_creates_a_link() {
        let mut client = Client::new(Endpoint::new("https://staging.meshly.example"));
        client.set_enabled(false);
        assert!(!client.enabled());
        // Every entry point the app has: none of them may reach the network.
        client.sign_in();
        client.refresh();
        client.register("macbook", "0".repeat(64));
        client.mint_token("0".repeat(64));
        client.report_groups(vec![ReportedGroup {
            name: "homelab".to_owned(),
            scope_key_prefix: "g1:0123456".to_owned(),
        }]);
        client.restore_cookie("better-auth.session_token=stale");
        client.sign_out();
        client.attach(Arc::new(|| {}));
        assert!(
            client.link.is_none(),
            "a disabled client has no thread, so it has nowhere to send from"
        );
        assert!(client.error().is_none(), "and no failure to show either");

        client.set_enabled(true);
        assert!(client.enabled());
    }

    /// A cold self-hosted launch never held a token, so turning the official side off must not
    /// queue a keychain erasure for one — while a real switch away from a held token still does.
    #[test]
    fn only_a_held_token_is_erased_when_official_mode_is_turned_off() {
        let mut client = Client::new(Endpoint::default());
        client.set_enabled(false);
        assert!(
            client.take_entitlement_update().is_none(),
            "nothing was held, so there is nothing to delete"
        );

        client.set_enabled(true);
        client.inject(Event::Entitlement(Some(Entitlement {
            token: "held.token".to_owned(),
            expires_at: 1_765_003_600,
            node_id: "0".repeat(64),
            plan: "pro".to_owned(),
            scopes: Vec::new(),
        })));
        assert_eq!(
            client.take_entitlement_update(),
            Some(Some("held.token".to_owned()))
        );

        client.set_enabled(false);
        assert_eq!(
            client.take_entitlement_update(),
            Some(None),
            "a token was held, so the keychain entry has to go"
        );
        assert!(client.entitlement().is_none());
    }

    #[test]
    fn an_account_labels_itself_with_the_name_then_the_address() {
        let named = Account {
            name: "Ada".into(),
            email: "ada@example.com".into(),
        };
        assert_eq!(named.label(), "Ada");
        let unnamed = Account {
            name: String::new(),
            email: "ada@example.com".into(),
        };
        assert_eq!(unnamed.label(), "ada@example.com");
    }

    /// A minimised window cannot grow the event inbox without limit; snapshots merge in place.
    #[test]
    fn the_event_inbox_is_bounded_and_keeps_the_newest_snapshot() {
        let inbox = Arc::new(Mutex::new(Vec::new()));
        let waker = Arc::new(Mutex::new(None));
        for index in 0..(NET_EVENT_CAPACITY + 64) {
            deliver(
                &inbox,
                &waker,
                Event::Services(vec![ServiceRow {
                    device_id: format!("dev-{index}"),
                    device_name: "macbook".to_owned(),
                    service: "web".to_owned(),
                    kind: "tcp".to_owned(),
                    target_node_id: "0".repeat(64),
                    expires_at: None,
                }]),
            );
        }
        let queued = inbox.lock().expect("inbox");
        assert!(queued.len() <= NET_EVENT_CAPACITY, "{len}", len = queued.len());
        let services: Vec<_> = queued
            .iter()
            .filter_map(|event| match event {
                Event::Services(rows) => rows.first().map(|row| row.device_id.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(
            services,
            vec![format!("dev-{}", NET_EVENT_CAPACITY + 63)],
            "the newest Services snapshot merged in place"
        );
    }

    /// The session cookie is a keychain secret. `Debug` is what a log line or a panic message
    /// prints, so neither shape that carries one may print it.
    #[test]
    fn the_session_cookie_never_reaches_a_debug_line() {
        let header = "better-auth.session_token=sess-do-not-print";
        let command = format!("{:?}", Command::RestoreCookie(header.to_owned()));
        assert!(!command.contains("sess-do-not-print"), "{command}");
        assert!(command.contains('\u{2026}'), "and it says why: {command}");

        let event = format!("{:?}", Event::Cookie(Some(header.to_owned())));
        assert!(!event.contains("sess-do-not-print"), "{event}");
        assert!(event.contains('\u{2026}'), "{event}");

        // `None` carries no credential, so it reads as itself (a test asserts on it).
        assert_eq!(format!("{:?}", Event::Cookie(None)), "Cookie(None)");
        // And the rest of the enum still prints its own fields.
        assert_eq!(
            format!(
                "{:?}",
                Command::DeleteDevice {
                    id: "dev-1".to_owned()
                }
            ),
            "DeleteDevice { id: \"dev-1\" }"
        );
    }
}
