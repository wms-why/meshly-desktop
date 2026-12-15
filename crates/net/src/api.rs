//! The wire: better-auth's session endpoints and the `/api` calls the UI needs, including the
//! read-only reported-group list and the desktop's best-effort local-group report.
//!
//! Every function here is `async` and takes the `reqwest::Client` (whose cookie jar *is* the
//! session) plus the origin, so the worker and the handoff task can share them without either
//! owning the other's state.
//!
//! Two headers are not optional:
//!
//! * `Origin` — better-auth's origin check answers `403 MISSING_OR_NULL_ORIGIN` to a cookie-bearing
//!   `POST` without one, even when the request is same-origin from the server's point of view.
//!   `meshly-web`'s own handoff route hits this and forwards the header for exactly that reason.
//! * `Accept: application/json` — the API routes answer JSON; being explicit keeps an error page
//!   from being parsed as one.

use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::{Account, ApiError, Device, Endpoint, Entitlement, GroupRow, ReportedGroup, ServiceRow};

/// The web keeps at most this many reported manual groups per account.
const MAX_REPORTED_GROUPS: usize = 200;

/// How long one API call may take. A sign-in that is going to work answers in well under a second;
/// the rest is a bad network, and the UI would rather say so than spin.
pub const API_TIMEOUT: Duration = Duration::from_secs(20);

/// The `User-Agent` meshly-web sees.
pub const USER_AGENT: &str = concat!("meshly-desktop/", env!("CARGO_PKG_VERSION"));

/// A `reqwest::Client` with the jar, the timeout and the user agent every call wants.
pub fn http(jar: std::sync::Arc<reqwest::cookie::Jar>) -> Result<reqwest::Client, ApiError> {
    reqwest::Client::builder()
        .cookie_provider(jar)
        .timeout(API_TIMEOUT)
        .user_agent(USER_AGENT)
        // The sign-in flow is the only redirect chain we care about, and it happens in the browser;
        // API answers are final.
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
        .map_err(|error| ApiError::Transport(error.to_string()))
}

/// `/api/auth/get-session` → the account, or `None` for "no session".
pub async fn probe(
    http: &reqwest::Client,
    endpoint: &Endpoint,
) -> Result<Option<Account>, ApiError> {
    let answer: Option<WireSession> = get_json(http, endpoint, "/api/auth/get-session").await?;
    Ok(answer.map(|wire| Account {
        name: wire.user.name,
        email: wire.user.email,
    }))
}

/// `/api/me/services` → one row per `(device, service)` this account may consume.
pub async fn services(
    http: &reqwest::Client,
    endpoint: &Endpoint,
) -> Result<Vec<ServiceRow>, ApiError> {
    let rows: Vec<WireService> = get_json(http, endpoint, "/api/me/services").await?;
    Ok(rows
        .into_iter()
        .map(|row| ServiceRow {
            device_id: row.device_id,
            device_name: row.device_name,
            service: row.service,
            kind: row.kind,
            target_node_id: row.target_node_id,
            expires_at: row.expires_at,
        })
        .collect())
}

/// `/api/me/devices` → every device registered to this account.
pub async fn devices(http: &reqwest::Client, endpoint: &Endpoint) -> Result<Vec<Device>, ApiError> {
    let rows: Vec<WireDevice> = get_json(http, endpoint, "/api/me/devices").await?;
    Ok(rows
        .into_iter()
        .map(|row| Device {
            id: row.id,
            name: row.name,
            node_id: row.iroh_node_id,
            created_at: row.created_at,
            last_seen_at: row.last_seen_at,
        })
        .collect())
}

/// `GET /api/groups` → the local manual groups this account has reported, read-only.
///
/// The route answers `{ ok, groups: [{ name, scopeKeyPrefix, updatedAt }] }`. Older web deployments
/// do not have the route yet; a 404 is "no reported groups", not an error.
pub async fn groups(
    http: &reqwest::Client,
    endpoint: &Endpoint,
) -> Result<Vec<GroupRow>, ApiError> {
    let answer: WireGroupsAnswer = match get_json(http, endpoint, "/api/groups").await {
        Ok(answer) => answer,
        Err(ApiError::Status(404)) | Err(ApiError::Refused { status: 404, .. }) => {
            return Ok(Vec::new());
        }
        Err(error) => return Err(error),
    };
    if !answer.ok {
        return Err(ApiError::Decode("groups answered ok=false".into()));
    }
    Ok(answer
        .groups
        .into_iter()
        .map(|row| GroupRow {
            name: row.name,
            scope_key_prefix: row.scope_key_prefix,
            updated_at: row.updated_at,
        })
        .collect())
}

/// `PUT /api/groups/reported` → replace the read-only reported manual-group set for this account.
///
/// Only `(name, scopeKeyPrefix)` leaves the client: no password, no membership, no full scope key.
/// The web caps an account at 200 groups, so anything past the 200th is dropped here too. A 401 is
/// [`ApiError::Unauthorized`]; a 404 from an older deployment is "not supported" and ignored.
pub async fn report_groups(
    http: &reqwest::Client,
    endpoint: &Endpoint,
    groups: &[ReportedGroup],
) -> Result<(), ApiError> {
    let rows: Vec<WireReportedGroup<'_>> = groups
        .iter()
        .take(MAX_REPORTED_GROUPS)
        .map(|group| WireReportedGroup {
            name: &group.name,
            scope_key_prefix: &group.scope_key_prefix,
        })
        .collect();
    let body = WireReportGroups { groups: &rows };
    let (status, bytes) = send_method(
        http,
        endpoint,
        reqwest::Method::PUT,
        "/api/groups/reported",
        Some(&body),
    )
    .await?;
    match status {
        401 | 403 => Err(ApiError::Unauthorized),
        404 => Ok(()),
        code if (200..300).contains(&code) => Ok(()),
        code => Err(status_error(code, &bytes)),
    }
}

/// `POST /api/mesh/token` → the entitlement token bound to `node_id`.
///
/// `OK(None)` means the web deployment has no token signing configured (503): that is a valid
/// self-hosted state, not a failure. A 401 is the expired-session state the caller handles.
pub async fn mint_token(
    http: &reqwest::Client,
    endpoint: &Endpoint,
    node_id: &str,
) -> Result<Option<Entitlement>, ApiError> {
    let body = serde_json::json!({ "nodeId": node_id });
    let (status, bytes) = send_method(
        http,
        endpoint,
        reqwest::Method::POST,
        "/api/mesh/token",
        Some(&body),
    )
    .await?;
    match status {
        503 => return Ok(None),
        401 | 403 => return Err(ApiError::Unauthorized),
        code if (200..300).contains(&code) => {}
        code => return Err(status_error(code, &bytes)),
    }
    let row: WireEntitlement =
        serde_json::from_slice(&bytes).map_err(|error| ApiError::Decode(error.to_string()))?;
    Ok(Some(Entitlement {
        token: row.token,
        expires_at: row.expires_at,
        node_id: row.node_id,
        plan: row.plan,
        scopes: row.scopes,
    }))
}

/// `POST /api/devices/register` → the new device's id, or the server's own refusal.
pub async fn register(
    http: &reqwest::Client,
    endpoint: &Endpoint,
    name: &str,
    node_id: &str,
) -> Result<String, ApiError> {
    let body = WireRegisterRequest {
        name,
        iroh_node_id: node_id,
    };
    let (status, bytes) = send_method(
        http,
        endpoint,
        reqwest::Method::POST,
        "/api/devices/register",
        Some(&body),
    )
    .await?;
    // The route answers `{ok:true,id}` or `{ok:false,reason}` with 400/409, so a refusal's reason
    // is in the body and is worth more than the code.
    if let Ok(answer) = serde_json::from_slice::<WireRegisterAnswer>(&bytes) {
        if answer.ok {
            return answer
                .id
                .ok_or_else(|| ApiError::Decode("register answered ok without an id".into()));
        }
        return Err(ApiError::Refused {
            status,
            reason: answer
                .reason
                .unwrap_or_else(|| format!("register refused ({status})")),
        });
    }
    if (200..300).contains(&status) {
        Err(ApiError::Decode("register answered without a body".into()))
    } else {
        Err(status_error(status, &bytes))
    }
}

/// `PATCH /api/devices/{id}` → the name the server stored.
///
/// The server owns the name rule (trimmed, 1..=64) and answers `{ok:false,reason:"name"}` when it
/// refuses one, so the answer is quoted rather than second-guessed here.
pub async fn rename_device(
    http: &reqwest::Client,
    endpoint: &Endpoint,
    id: &str,
    name: &str,
) -> Result<String, ApiError> {
    let path = device_path(id)?;
    let body = serde_json::json!({ "name": name });
    let (status, bytes) =
        send_method(http, endpoint, reqwest::Method::PATCH, &path, Some(&body)).await?;
    if !(200..300).contains(&status) {
        return Err(status_error(status, &bytes));
    }
    let answer: WireRenameAnswer =
        serde_json::from_slice(&bytes).map_err(|error| ApiError::Decode(error.to_string()))?;
    answer
        .name
        .ok_or_else(|| ApiError::Decode("rename answered without a name".into()))
}

/// `DELETE /api/devices/{id}` → the device and everything hanging off it are gone.
pub async fn delete_device(
    http: &reqwest::Client,
    endpoint: &Endpoint,
    id: &str,
) -> Result<(), ApiError> {
    let path = device_path(id)?;
    let (status, bytes) =
        send_method::<serde_json::Value>(http, endpoint, reqwest::Method::DELETE, &path, None)
            .await?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(status_error(status, &bytes))
    }
}

/// `POST /api/auth/handoff/exchange` → the session cookie lands in `http`'s jar.
pub async fn exchange(
    http: &reqwest::Client,
    endpoint: &Endpoint,
    token: &str,
) -> Result<(), ApiError> {
    let body = WireExchange { token };
    let (status, bytes) = send_method(
        http,
        endpoint,
        reqwest::Method::POST,
        "/api/auth/handoff/exchange",
        Some(&body),
    )
    .await?;
    if (200..300).contains(&status) {
        return Ok(());
    }
    // 401 here means the token expired (60 s) or was already consumed. The body's `message` is
    // better-auth's (`INVALID_OR_EXPIRED_HANDOFF_TOKEN`); it is not prose, so it is only kept for
    // the log-shaped cases.
    Err(status_error(status, &bytes))
}

/// `POST /api/auth/sign-out` → the server drops the session. The caller drops the jar.
pub async fn sign_out(http: &reqwest::Client, endpoint: &Endpoint) -> Result<(), ApiError> {
    let (status, bytes) = send_method(
        http,
        endpoint,
        reqwest::Method::POST,
        "/api/auth/sign-out",
        Some(&serde_json::json!({})),
    )
    .await?;
    match status {
        // 401 is fine: the session was already gone, which is what we wanted.
        401 => Ok(()),
        code if (200..300).contains(&code) => Ok(()),
        code => Err(status_error(code, &bytes)),
    }
}

// --- Plumbing ---------------------------------------------------------------------------------

async fn get_json<T: DeserializeOwned>(
    http: &reqwest::Client,
    endpoint: &Endpoint,
    path: &str,
) -> Result<T, ApiError> {
    let response = http
        .get(endpoint.url(path))
        .header(reqwest::header::ORIGIN, endpoint.origin())
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(transport)?;
    let status = response.status().as_u16();
    let bytes = response.bytes().await.map_err(transport)?;
    if (200..300).contains(&status) {
        serde_json::from_slice(&bytes).map_err(|error| ApiError::Decode(error.to_string()))
    } else {
        Err(status_error(status, &bytes))
    }
}

/// One request with an arbitrary method and an optional JSON body: the single place a request is
/// built, so the `Origin` and `Accept` headers cannot be forgotten on a new call.
async fn send_method<B: Serialize>(
    http: &reqwest::Client,
    endpoint: &Endpoint,
    method: reqwest::Method,
    path: &str,
    body: Option<&B>,
) -> Result<(u16, Vec<u8>), ApiError> {
    let mut request = http
        .request(method, endpoint.url(path))
        .header(reqwest::header::ORIGIN, endpoint.origin())
        .header(reqwest::header::ACCEPT, "application/json");
    if let Some(body) = body {
        request = request.json(body);
    }
    let response = request.send().await.map_err(transport)?;
    let status = response.status().as_u16();
    let bytes = response.bytes().await.map_err(transport)?;
    Ok((status, bytes.to_vec()))
}

/// A device id as one path segment.
///
/// The ids meshly-web hands out are UUIDs. Anything else — empty, or carrying `/`, `?` or a
/// space — is refused here instead of being sent, so a value can never steer the request at a
/// different route. Nothing has been sent when this fails, which is what the reason says.
fn device_path(id: &str) -> Result<String, ApiError> {
    let id = id.trim();
    if id.is_empty()
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(ApiError::Refused {
            status: 400,
            reason: format!("not a device id: {id:?}"),
        });
    }
    Ok(format!("/api/devices/{id}"))
}

fn transport(error: reqwest::Error) -> ApiError {
    ApiError::Transport(error.to_string())
}

/// A non-2xx answer: 401 keeps its own variant (it is a state, not a failure), and a body with a
/// `reason` or `message` is quoted rather than reduced to a number.
fn status_error(status: u16, bytes: &[u8]) -> ApiError {
    if status == 401 || status == 403 {
        return ApiError::Unauthorized;
    }
    let reason = serde_json::from_slice::<WireReason>(bytes)
        .ok()
        .and_then(|reply| reply.reason());
    match reason {
        Some(reason) => ApiError::Refused { status, reason },
        None => ApiError::Status(status),
    }
}

#[derive(serde::Deserialize)]
struct WireSession {
    user: WireUser,
}

#[derive(serde::Deserialize)]
struct WireUser {
    #[serde(default)]
    name: String,
    #[serde(default)]
    email: String,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireService {
    device_id: String,
    device_name: String,
    service: String,
    kind: String,
    target_node_id: String,
    #[serde(default)]
    expires_at: Option<String>,
}

#[derive(serde::Deserialize)]
struct WireGroupsAnswer {
    ok: bool,
    #[serde(default)]
    groups: Vec<WireGroup>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireGroup {
    name: String,
    #[serde(default)]
    scope_key_prefix: String,
    #[serde(default)]
    updated_at: i64,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct WireReportedGroup<'a> {
    name: &'a str,
    scope_key_prefix: &'a str,
}

#[derive(serde::Serialize)]
struct WireReportGroups<'a> {
    groups: &'a [WireReportedGroup<'a>],
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireEntitlement {
    token: String,
    #[serde(default)]
    expires_at: i64,
    #[serde(default)]
    node_id: String,
    #[serde(default)]
    plan: String,
    #[serde(default)]
    scopes: Vec<String>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireDevice {
    id: String,
    name: String,
    iroh_node_id: String,
    #[serde(default)]
    created_at: i64,
    #[serde(default)]
    last_seen_at: Option<i64>,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct WireRegisterRequest<'a> {
    name: &'a str,
    iroh_node_id: &'a str,
}

#[derive(serde::Deserialize)]
struct WireRenameAnswer {
    #[serde(default)]
    name: Option<String>,
}

#[derive(serde::Deserialize)]
struct WireRegisterAnswer {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(serde::Serialize)]
struct WireExchange<'a> {
    token: &'a str,
}

/// The two shapes a refusal body comes in: meshly-web's own routes say `reason`, better-auth says
/// `message`.
#[derive(serde::Deserialize)]
struct WireReason {
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

impl WireReason {
    fn reason(self) -> Option<String> {
        self.reason.or(self.message).filter(|text| !text.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::device_path;

    /// A device id is one path segment: the ids meshly-web hands out are UUIDs, and anything that
    /// could steer the request at another route is refused before it is sent.
    #[test]
    fn a_device_id_is_one_path_segment() {
        assert_eq!(
            device_path(" dev-1 ").as_deref(),
            Ok("/api/devices/dev-1"),
            "a stray space is trimmed, not sent"
        );
        for bad in [
            "",
            "   ",
            "../admin",
            "a/b",
            "a?b",
            "a#b",
            "a b",
            "dev-1/../x",
        ] {
            assert!(device_path(bad).is_err(), "{bad:?} was accepted");
        }
    }
}
