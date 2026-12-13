//! The wire: better-auth's session endpoints and the four `/api` calls the UI needs.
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

use crate::{Account, ApiError, Device, Endpoint, Entitlement, GroupRow, ServiceRow};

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

/// `GET /api/groups` → the cloud groups this account belongs to.
///
/// Older web deployments do not have the route yet; a 404 is "no cloud groups", not an error.
pub async fn groups(
    http: &reqwest::Client,
    endpoint: &Endpoint,
) -> Result<Vec<GroupRow>, ApiError> {
    let rows: Vec<WireGroup> = match get_json(http, endpoint, "/api/groups").await {
        Ok(rows) => rows,
        Err(ApiError::Status(404)) | Err(ApiError::Refused { status: 404, .. }) => {
            return Ok(Vec::new());
        }
        Err(error) => return Err(error),
    };
    Ok(rows
        .into_iter()
        .map(|row| GroupRow {
            id: row.id,
            name: row.name,
            role: row.role,
            scope_key_prefix: row.scope_key_prefix,
            device_count: row.device_count,
            created_at: row.created_at,
        })
        .collect())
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
    let (status, bytes) = send_json(http, endpoint, "/api/mesh/token", &body).await?;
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
    let (status, bytes) = send_json(http, endpoint, "/api/devices/register", &body).await?;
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
    let (status, bytes) = send_method(http, endpoint, reqwest::Method::DELETE, &path, None).await?;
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
    let (status, bytes) = send_json(http, endpoint, "/api/auth/handoff/exchange", &body).await?;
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
    let (status, bytes) =
        send_json(http, endpoint, "/api/auth/sign-out", &serde_json::json!({})).await?;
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

async fn send_json<B: Serialize>(
    http: &reqwest::Client,
    endpoint: &Endpoint,
    path: &str,
    body: &B,
) -> Result<(u16, Vec<u8>), ApiError> {
    let response = http
        .post(endpoint.url(path))
        .header(reqwest::header::ORIGIN, endpoint.origin())
        .header(reqwest::header::ACCEPT, "application/json")
        .json(body)
        .send()
        .await
        .map_err(transport)?;
    let status = response.status().as_u16();
    let bytes = response.bytes().await.map_err(transport)?;
    Ok((status, bytes.to_vec()))
}

/// One request with an arbitrary method (the JSON helpers above only ever POST).
async fn send_method(
    http: &reqwest::Client,
    endpoint: &Endpoint,
    method: reqwest::Method,
    path: &str,
    body: Option<&serde_json::Value>,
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
#[serde(rename_all = "camelCase")]
struct WireGroup {
    id: String,
    name: String,
    #[serde(default)]
    role: String,
    #[serde(default)]
    scope_key_prefix: String,
    #[serde(default)]
    device_count: u64,
    #[serde(default)]
    created_at: i64,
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
