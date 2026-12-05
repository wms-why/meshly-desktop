//! The desktop app's client for meshly-web (`meshly.example`).
//!
//! **M0 is a contract only.** There is no `reqwest` dependency yet, no request is made, and
//! `app` never calls into this crate. It exists so the parts of the real client have a home.
//!
//! # What this crate will own (M4+)
//!
//! * **One `reqwest::Client` with a `cookie_store::CookieStore`**, built on the engine thread
//!   (`rune::task::serve`, its own tokio runtime) — never on the UI thread. The store is the
//!   session: there is no token in a JSON file, and nothing to hand-parse.
//! * **The browser sign-in handoff.** The Tauri client's loopback flow is plain `tokio::net`
//!   TCP: bind `127.0.0.1:0`, open the system browser at meshly-web's sign-in URL with the
//!   loopback port as the return address, wait for the redirect carrying the session cookie,
//!   drop the cookie into the jar. It ports over unchanged; the app's job is only to show the
//!   phase and offer "open again / copy the URL".
//! * **The API surface the UI needs**, one typed method each:
//!
//!   | call | used by |
//!   |---|---|
//!   | `GET /api/me/services` | Services tab: cloud rows merged with direct rows by `ServiceKey` |
//!   | `GET /api/me/devices` | Devices tab |
//!   | `POST /api/devices/register` | Devices tab: register this Host |
//!   | session probe / sign-out | Preferences: account block |
//! * **A runtime-configurable Worker URL** (`--worker-url`, Preferences, default from the
//!   build) replacing the Tauri client's compile-time injection.
//!
//! # Rules that outlive M0
//!
//! * Cookie jar, never a token in local storage.
//! * Every failure is a typed [`ApiError`] the UI can render; no stringly errors, no panics on
//!   a 401 (a 401 means "signed out", which is a normal state).
//! * The shell is **never** gated on sign-in: this crate's answers decorate tabs, they do not
//!   unlock them.

#![forbid(unsafe_code)]

use std::fmt;

/// The meshly-web origin this client talks to, overridable at run time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    /// e.g. `https://meshly.example`.
    pub base: String,
}

impl Default for Endpoint {
    fn default() -> Self {
        // M0 placeholder: the production origin. M1+ lets Preferences override it and remembers
        // the choice in `meshly-store` under the worker-URL key.
        Endpoint { base: "https://meshly.example".into() }
    }
}

impl Endpoint {
    /// `base` without a trailing slash, ready to join an API path.
    pub fn normalized(&self) -> &str {
        self.base.trim_end_matches('/')
    }

    /// The absolute URL for an API path such as `/api/me/services`.
    pub fn url(&self, path: &str) -> String {
        format!("{}{}", self.normalized(), path)
    }
}

/// The session the cookie jar currently holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Session {
    /// No `meshly.example` cookie: the client is anonymous. Every tab still renders.
    #[default]
    SignedOut,
    /// A cookie is present. `account` is whatever the session probe reported, for the
    /// Preferences account block.
    SignedIn { account: Option<String> },
}

impl Session {
    pub fn signed_in(&self) -> bool {
        matches!(self, Session::SignedIn { .. })
    }
}

/// One cloud-published service row, as `/api/me/services` returns it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceRow {
    /// The host/device id the row belongs to (half of the `ServiceKey`).
    pub id: String,
    /// The service name on that host (the other half).
    pub service: String,
    pub display_name: Option<String>,
}

/// One registered device, as `/api/me/devices` returns it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub id: String,
    pub name: String,
    pub last_seen: Option<String>,
}

/// Why a call failed, in the shape the UI can render without parsing text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApiError {
    /// No session cookie. The UI shows the sign-in affordance, not an error banner.
    Unauthorized,
    /// The endpoint answered, but not with what we asked for.
    Status(u16),
    /// The transport failed before an answer (offline, DNS, TLS, timeout).
    Transport(String),
    /// The answer was not the JSON the contract promised.
    Decode(String),
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApiError::Unauthorized => f.write_str("signed out"),
            ApiError::Status(code) => write!(f, "meshly.example answered {code}"),
            ApiError::Transport(reason) => write!(f, "network unavailable: {reason}"),
            ApiError::Decode(reason) => write!(f, "unexpected answer: {reason}"),
        }
    }
}

/// The client handle the app will hold in its `State`.
///
/// M0: constructed, never called. The methods below are the M4 surface, declared so the UI can
/// be wired against them without a rewrite; each TODO names what fills it in.
#[derive(Debug, Default)]
pub struct Client {
    endpoint: Endpoint,
    session: Session,
}

impl Client {
    pub fn new(endpoint: Endpoint) -> Client {
        Client { endpoint, session: Session::SignedOut }
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Changing the Worker URL at run time drops the session: a cookie for one origin is not a
    /// cookie for another.
    pub fn set_endpoint(&mut self, endpoint: Endpoint) {
        self.endpoint = endpoint;
        self.session = Session::SignedOut;
    }

    pub fn session(&self) -> &Session {
        &self.session
    }

    /// TODO(net): ask the jar what it holds and probe the session; today, always anonymous.
    pub fn refresh_session(&mut self) -> Result<(), ApiError> {
        self.session = Session::SignedOut;
        Ok(())
    }

    /// TODO(net): `GET /api/me/services`, mapped to [`ServiceRow`]s, merged with direct rows by
    /// `(id, service)` upstream in `app`.
    pub fn services(&self) -> Result<Vec<ServiceRow>, ApiError> {
        Err(ApiError::Unauthorized)
    }

    /// TODO(net): `GET /api/me/devices`.
    pub fn devices(&self) -> Result<Vec<Device>, ApiError> {
        Err(ApiError::Unauthorized)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_client_is_anonymous() {
        let client = Client::new(Endpoint::default());
        assert!(!client.session().signed_in());
    }

    #[test]
    fn api_paths_join_without_doubling_slashes() {
        let endpoint = Endpoint { base: "https://meshly.example/".into() };
        assert_eq!(endpoint.normalized(), "https://meshly.example");
        assert_eq!(endpoint.url("/api/me/services"), "https://meshly.example/api/me/services");
    }

    #[test]
    fn changing_the_endpoint_drops_the_session() {
        let mut client = Client::new(Endpoint::default());
        client.session = Session::SignedIn { account: Some("me@meshly.example".into()) };
        client.set_endpoint(Endpoint { base: "https://staging.meshly.example".into() });
        assert!(!client.session().signed_in(), "a cookie for one origin is not a cookie for another");
    }
}
