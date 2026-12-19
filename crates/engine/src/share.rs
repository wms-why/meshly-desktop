//! One published service's share code: the `meshly2.` invite, its QR image, and the CLI line that
//! imports it.
//!
//! The wire format is `meshly_core_proto::invite`'s alone (`AGENTS.md`): this module builds a
//! [`ServiceInvite`], lets the codec validate and encode it, and never touches the bytes itself. A
//! second encoder would drift, and a code that only this app can read is not a share code.
//!
//! What it adds is the part a *published* service needs that a pairing payload does not: which
//! group credential the invite carries (a `[[join]]` password, or the legacy group token), and the
//! two renderings the shell shows — RGBA pixels for `El::image` and the same image as PNG, so a
//! user can save or paste it.
//!
//! Everything a bundle holds is a credential: the code is a way into the service, and `Debug` is
//! what a log line or a panic message prints. Both rows below redact it the way
//! [`EngineConfig`](crate::EngineConfig) redacts its token.

use meshly_core_proto::invite::{self, INVITE_SCHEMA_VERSION, InvitePayload, ServiceInvite};

/// The quiet zone around the QR, in modules: four is what the standard asks for, and a camera
/// needs them white.
const QUIET_ZONE: u32 = 4;
/// Smallest side a QR is rendered at, in pixels.
///
/// The module scale is always **even** on top of this, and the shell draws the result at half its
/// pixel size: 1 texture pixel per point at 1× and 2 at 2×, so every module is a whole number of
/// device pixels on the displays the app runs on. Nearest-neighbour scaling cannot lose a module
/// that way — which is the whole difference between a code that scans and one that does not.
const MIN_SIDE: u32 = 256;
/// A module, and the paper under it. Absolute values, not theme tokens: a QR that follows a dark
/// theme is a QR a camera may refuse.
const DARK: [u8; 4] = [0x00, 0x00, 0x00, 0xff];
const LIGHT: [u8; 4] = [0xff, 0xff, 0xff, 0xff];
/// The binary that imports an invite. `meshly-core`'s own CLI, not a shell built here.
const CLI: &str = "meshly-core-client";

/// The group credential an invite carries. `meshly_core_proto::invite` accepts exactly these two
/// shapes and refuses both at once, so the choice is a type here rather than two optional fields.
#[derive(Clone, PartialEq, Eq)]
pub enum ShareGroupCredential {
    /// A `[[join]]` group: the name and the password that derives its keys.
    Password { group: String, password: String },
    /// A legacy group token, one for the whole group. Its `grp` needs the per-service secret: with
    /// no group `data_key` to derive from, `sec` is the only way in.
    LegacyToken(String),
}

// The password (or token) is a credential; the group name is not, and naming it is what makes a
// log line useful when something goes wrong.
impl std::fmt::Debug for ShareGroupCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ShareGroupCredential::Password { group, .. } => f
                .debug_struct("ShareGroupCredential::Password")
                .field("group", group)
                .field("password", &"\u{2026}")
                .finish(),
            ShareGroupCredential::LegacyToken(_) => {
                f.write_str("ShareGroupCredential::LegacyToken(\"\u{2026}\")")
            }
        }
    }
}

/// Everything one invite needs. The caller resolves each field from its own state: a NodeID is
/// never hardcoded here, and a group credential is never invented.
#[derive(Clone, PartialEq, Eq)]
pub struct ServiceShareRequest {
    /// The control plane's NodeID, canonical 64 lowercase hex. Discovered or configured, always
    /// the one the engine actually resolved.
    pub server_node_id: String,
    /// The discovery URL, when the server has a domain.
    pub server_url: Option<String>,
    /// The group credential the consumer will use.
    pub group: ShareGroupCredential,
    /// The published service's name.
    pub service: String,
    /// The per-service `shared_secret`, when it is known. Mandatory with a legacy token.
    pub shared_secret: Option<String>,
    /// A suggested consumer `local_bind`. Loopback only: the codec refuses anything else.
    pub bind: Option<String>,
    /// A human-readable hint carried in the code.
    pub label: Option<String>,
}

impl std::fmt::Debug for ServiceShareRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceShareRequest")
            .field("server_node_id", &self.server_node_id)
            .field("server_url", &self.server_url)
            .field("group", &self.group)
            .field("service", &self.service)
            .field(
                "shared_secret",
                &self.shared_secret.as_ref().map(|_| "\u{2026}"),
            )
            .field("bind", &self.bind)
            .field("label", &self.label)
            .finish()
    }
}

/// A ready-to-show share: the code, the one-line command that imports it, and the QR as pixels
/// (for the view) and as PNG (for the clipboard and the disk).
#[derive(Clone, PartialEq, Eq)]
pub struct ServiceShareBundle {
    /// The `meshly2.` invite. A credential: never logged, never `Debug`-printed.
    pub code: String,
    /// `meshly-core-client import '<code>'`, ready to paste into a shell.
    pub cli_command: String,
    /// The QR image's width in pixels; `qr_rgba` is `width * height * 4` bytes of RGBA8.
    pub qr_width: u32,
    pub qr_height: u32,
    /// RGBA8 pixels: dark modules on pure white, quiet zone included, integer-scaled so every
    /// module is the same square. Drawn with `ImageFilter::Nearest`.
    pub qr_rgba: Vec<u8>,
    /// The same image encoded as PNG, for the clipboard and for a file the user saves.
    pub qr_png: Vec<u8>,
    /// Whether the code carries credentials — always true for a valid service invite: the codec
    /// refuses one with no group credential, and the per-service secret rides along whenever the
    /// row has one. The shell shows its warning from this flag, not from a guess.
    pub carries_secret: bool,
}

impl std::fmt::Debug for ServiceShareBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceShareBundle")
            .field("code", &"\u{2026}")
            .field("cli_command", &"\u{2026}")
            .field("qr_width", &self.qr_width)
            .field("qr_height", &self.qr_height)
            .field("qr_rgba_len", &self.qr_rgba.len())
            .field("qr_png_len", &self.qr_png.len())
            .field("carries_secret", &self.carries_secret)
            .finish()
    }
}

/// Hides the codec's error type from callers, so a caller can hold one without depending on
/// `meshly_core_proto`: the sentence is all that leaves this module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareError(String);

impl ShareError {
    /// The codec's own sentence, ready to show: it names the field that has to change.
    pub fn message(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for ShareError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ShareError {}

impl From<String> for ShareError {
    fn from(message: String) -> ShareError {
        ShareError(message)
    }
}

/// Encodes one service share: a `meshly2.` code through meshly-core's codec, plus its QR image.
///
/// The error is the codec's own sentence — a NodeID that is not 64 hex characters, a service name
/// the server would refuse, a legacy token with no per-service secret — because that is what the
/// user has to fix, and re-wording it here would only make it harder to match against the CLI.
#[must_use = "a share that is not shown or handed on did nothing"]
pub fn encode_service_share(req: &ServiceShareRequest) -> Result<ServiceShareBundle, ShareError> {
    let (group, password, grp) = match &req.group {
        ShareGroupCredential::Password { group, password } => {
            (Some(group.clone()), Some(password.clone()), None)
        }
        ShareGroupCredential::LegacyToken(token) => (None, None, Some(token.clone())),
    };
    let payload = InvitePayload::Service(ServiceInvite {
        v: INVITE_SCHEMA_VERSION,
        srv: req.server_node_id.clone(),
        direct: false,
        url: req.server_url.clone(),
        group,
        password,
        grp,
        svc: req.service.clone(),
        sec: req.shared_secret.clone(),
        bind: req.bind.clone(),
        label: req.label.clone(),
        kind: None,
        addrs: Vec::new(),
        relay: None,
    });
    // `encode` validates first, so an invite this app can produce is one meshly-core accepts —
    // and the size limit it enforces is also what keeps the QR scannable.
    let code = invite::encode(&payload).map_err(|error| error.to_string())?;
    let (qr_width, qr_height, qr_rgba) = render(&code)?;
    let qr_png = encode_png(qr_width, qr_height, &qr_rgba)?;
    Ok(ServiceShareBundle {
        cli_command: format!("{CLI} import {}", shell_quote(&code)),
        carries_secret: true,
        code,
        qr_width,
        qr_height,
        qr_rgba,
        qr_png,
    })
}

/// The QR for `text`, at the same error-correction level meshly-core's own pairing renderer uses
/// (M: a photographed screen loses a corner and still decodes), with a four-module quiet zone and
/// integer module scaling so no module is ever a fraction of a pixel.
fn render(text: &str) -> Result<(u32, u32, Vec<u8>), String> {
    let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::M)
        .map_err(|error| format!("draw the QR code: {error}"))?;
    let modules = code.width() as u32 + QUIET_ZONE * 2;
    // Even, so the shell's half-size draw is an exact 2:1 downscale (see [`MIN_SIDE`]).
    let scale = MIN_SIDE.div_ceil(modules).max(2).next_multiple_of(2);
    let side = modules * scale;

    let mut rgba = vec![0u8; (side as usize) * (side as usize) * 4];
    for pixel in rgba.as_chunks_mut::<4>().0 {
        *pixel = LIGHT;
    }
    let colors = code.to_colors();
    for (index, color) in colors.iter().enumerate() {
        if *color != qrcode::Color::Dark {
            continue;
        }
        let module_x = (index % code.width()) as u32;
        let module_y = (index / code.width()) as u32;
        for dy in 0..scale {
            for dx in 0..scale {
                let x = (module_x + QUIET_ZONE) * scale + dx;
                let y = (module_y + QUIET_ZONE) * scale + dy;
                let at = ((y as usize) * (side as usize) + x as usize) * 4;
                rgba[at..at + 4].copy_from_slice(&DARK);
            }
        }
    }
    Ok((side, side, rgba))
}

/// The QR as PNG, through `image`'s encoder — the same crate and version meshly-core renders its
/// pairing images with, so the graph gains no second copy.
fn encode_png(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>, String> {
    use image::ImageEncoder;

    let mut png = Vec::new();
    image::codecs::png::PngEncoder::new(&mut png)
        .write_image(rgba, width, height, image::ExtendedColorType::Rgba8)
        .map_err(|error| format!("encode the QR image: {error}"))?;
    Ok(png)
}

/// One shell word, single-quoted. A `meshly2.` code is base64url (`A-Z a-z 0-9 . _ -`), so nothing
/// needs escaping today; quoting it anyway means a future alphabet cannot turn a code into two
/// arguments, and the `'\''` dance is what a quoted single quote costs.
fn shell_quote(word: &str) -> String {
    format!("'{}'", word.replace('\'', r"'\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    use meshly_core_proto::invite::{InviteKind, InvitePayload, decode_invite};

    const NODE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn request(group: ShareGroupCredential) -> ServiceShareRequest {
        ServiceShareRequest {
            server_node_id: NODE.to_owned(),
            server_url: Some("https://mesh.example.com".to_owned()),
            group,
            service: "files".to_owned(),
            shared_secret: Some("feedfacecafebeef".to_owned()),
            bind: Some("127.0.0.1:8080".to_owned()),
            label: Some("files".to_owned()),
        }
    }

    fn password() -> ShareGroupCredential {
        ShareGroupCredential::Password {
            group: "homelab".to_owned(),
            password: "correct horse battery staple".to_owned(),
        }
    }

    /// The code the bundle carries is meshly-core's, and it says exactly what the request said.
    #[test]
    fn a_password_invite_round_trips_through_the_codec() {
        let req = request(password());
        let bundle = encode_service_share(&req).expect("a share");
        assert!(bundle.code.starts_with("meshly2."), "{}", bundle.code);
        assert!(bundle.carries_secret);

        let InvitePayload::Service(invite) = decode_invite(&bundle.code).expect("decode") else {
            panic!("a service invite decodes to a service payload");
        };
        assert_eq!(invite.v, INVITE_SCHEMA_VERSION);
        assert_eq!(invite.srv, NODE);
        assert_eq!(invite.url.as_deref(), Some("https://mesh.example.com"));
        assert_eq!(invite.svc, "files");
        assert_eq!(invite.group.as_deref(), Some("homelab"));
        assert_eq!(
            invite.password.as_deref(),
            Some("correct horse battery staple")
        );
        assert_eq!(invite.grp, None, "the two credential shapes are exclusive");
        assert_eq!(invite.sec.as_deref(), Some("feedfacecafebeef"));
        assert_eq!(invite.bind.as_deref(), Some("127.0.0.1:8080"));
        assert_eq!(invite.label.as_deref(), Some("files"));
    }

    /// The QR is the same string: render it as a PNG, scan it back the way a phone would, and the
    /// code — hence the invite — is byte-identical.
    #[test]
    fn the_qr_png_scans_back_to_the_same_invite() {
        for group in [
            password(),
            ShareGroupCredential::LegacyToken("legacy-group-token".to_owned()),
        ] {
            let bundle = encode_service_share(&request(group)).expect("a share");
            assert_eq!(
                bundle.qr_rgba.len(),
                (bundle.qr_width as usize) * (bundle.qr_height as usize) * 4,
                "RGBA8, one pixel per four bytes"
            );
            assert!(bundle.qr_width >= 256 && bundle.qr_height >= 256);
            let scanned = meshly_core_client::pair::decode_image_text(&bundle.qr_png)
                .expect("the rendered PNG scans");
            assert_eq!(
                scanned.trim(),
                bundle.code,
                "the QR carries the code itself"
            );
            decode_invite(&scanned).expect("and it decodes");
        }
    }

    /// A legacy token has no group `data_key` to derive from, so meshly-core refuses the invite
    /// without the per-service secret — and this refuses it first, with the codec's own words.
    #[test]
    fn a_legacy_token_needs_the_service_secret() {
        let mut req = request(ShareGroupCredential::LegacyToken("legacy-token".to_owned()));
        let error = encode_service_share(&ServiceShareRequest {
            shared_secret: None,
            ..req.clone()
        })
        .expect_err("a legacy token with no secret cannot be consumed");
        assert!(
            error.message().contains("sec"),
            "the codec's own sentence names the missing field: {error}"
        );

        req.shared_secret = Some("feedfacecafebeef".to_owned());
        let bundle = encode_service_share(&req).expect("with a secret it encodes");
        let InvitePayload::Service(invite) = decode_invite(&bundle.code).expect("decode") else {
            panic!("a service invite");
        };
        assert_eq!(invite.grp.as_deref(), Some("legacy-token"));
        assert_eq!(invite.group, None);
        assert_eq!(invite.password, None);
        assert_eq!(invite.sec.as_deref(), Some("feedfacecafebeef"));
    }

    /// A group password this app can produce is a password meshly-core accepts: the codec's
    /// validation is what the encoder leans on, and a bad name is refused here rather than at the
    /// consumer's import.
    #[test]
    fn an_invalid_request_is_refused_with_the_codecs_own_reason() {
        let req = ServiceShareRequest {
            server_node_id: "not-a-node-id".to_owned(),
            ..request(password())
        };
        assert!(encode_service_share(&req).is_err(), "a NodeID is 64 hex");

        let req = ServiceShareRequest {
            bind: Some("0.0.0.0:8080".to_owned()),
            ..request(password())
        };
        let error = encode_service_share(&req).expect_err("a public bind is not a hint");
        assert!(error.message().contains("loopback"), "{error}");
    }

    /// The CLI line is one shell word after the command, quoted, and it holds the code verbatim.
    #[test]
    fn the_cli_command_is_a_single_quoted_shell_line() {
        let bundle = encode_service_share(&request(password())).expect("a share");
        assert_eq!(
            bundle.cli_command,
            format!("meshly-core-client import '{}'", bundle.code)
        );
        assert!(!bundle.cli_command.contains('\n'), "one line");
        // The code's own alphabet needs no escaping; the quoting is for the format's future.
        assert!(
            bundle
                .code
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
            "{}",
            bundle.code
        );
    }

    /// Neither the request nor the bundle prints what it carries: a log line, a panic message or
    /// an `assert_eq!` dump must not be a way to read somebody's group password.
    #[test]
    fn debug_never_prints_a_credential() {
        for group in [
            password(),
            ShareGroupCredential::LegacyToken("legacy-group-token".to_owned()),
        ] {
            let req = request(group);
            let printed = format!("{req:?}");
            assert!(
                !printed.contains("correct horse battery staple"),
                "{printed}"
            );
            assert!(!printed.contains("legacy-group-token"), "{printed}");
            assert!(
                !printed.contains("feedfacecafebeef"),
                "the secret: {printed}"
            );
            assert!(printed.contains("homelab") || printed.contains("LegacyToken"));

            let bundle = encode_service_share(&req).expect("a share");
            let printed = format!("{bundle:?}");
            assert!(!printed.contains("meshly2."), "{printed}");
            assert!(!printed.contains(&bundle.code), "{printed}");
            assert!(!printed.contains("meshly-core-client import"), "{printed}");
            assert!(printed.contains("carries_secret: true"), "{printed}");
        }
    }

    /// A single quote in a code would end the shell word; the quoting survives it (nothing in
    /// today's alphabet produces one, and this is the guard for the day something does).
    #[test]
    fn a_single_quote_cannot_end_the_shell_word() {
        assert_eq!(shell_quote("meshly2.abc"), "'meshly2.abc'");
        assert_eq!(shell_quote("a'b"), r"'a'\''b'");
    }

    /// The invite kind is the service one, never a group or server code: this panel shares one
    /// service, and a consumer importing it must get a `[[consume]]` row rather than a server.
    #[test]
    fn the_invite_is_a_service_kind() {
        let bundle = encode_service_share(&request(password())).expect("a share");
        assert_eq!(
            decode_invite(&bundle.code).expect("decode").kind(),
            InviteKind::Service
        );
    }
}
