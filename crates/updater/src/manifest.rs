//! Release manifest schema, version comparison, URL policy, and Ed25519 verification.

use std::collections::BTreeMap;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use semver::Version;
use serde::{Deserialize, Serialize};

use crate::UpdateError;

/// Default GitHub Releases `latest.json` feed URL.
pub const DEFAULT_FEED_URL: &str =
    "https://github.com/wms-why/meshly-desktop/releases/latest/download/latest.json";

/// Fallback GitHub Releases page URL when opening the browser.
pub const DEFAULT_RELEASES_URL: &str = "https://github.com/wms-why/meshly-desktop/releases";

/// Optional build-time Ed25519 verifying key (64 lowercase hex characters).
///
/// Every downloaded asset MUST carry a valid `signature` for [`signing_payload`]. A build with no
/// key fails closed when verification is attempted (there is no silent SHA-256-only fallback); a
/// release build without the key is a compile error, so a shipped binary cannot degrade silently.
pub const EMBEDDED_PUBLIC_KEY_HEX: Option<&str> = option_env!("MESHLY_UPDATE_PUBKEY");

#[cfg(not(debug_assertions))]
const _: () = match EMBEDDED_PUBLIC_KEY_HEX {
    Some(key) if !key.is_empty() => (),
    _ => panic!("MESHLY_UPDATE_PUBKEY must be set to a 64-hex Ed25519 public key for release builds"),
};

/// Maximum accepted archive size (256 MiB) to bound disk/memory use on malformed responses.
pub const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum accepted manifest JSON size (1 MiB).
pub const MAX_MANIFEST_BYTES: usize = 1024 * 1024;

/// How an archive is packaged for a given platform.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AssetFormat {
    /// `.tar.gz` containing `meshly.app/` at its root.
    MacAppTarGz,
    /// `.tar.gz` containing the standalone `meshly` binary.
    TarGz,
    /// `.zip` containing `meshly.exe` (or `meshly.app/` on macOS).
    Zip,
}

/// One platform's downloadable artifact inside [`ReleaseManifest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformAsset {
    pub url: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    pub format: AssetFormat,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

/// The `latest.json` document published alongside each GitHub Release.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub version: String,
    pub tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    pub platforms: BTreeMap<String, PlatformAsset>,
}

/// Feed configuration (`latest.json` URL, optional Ed25519 verifying key, test loopback flag).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeedConfig {
    pub feed_url: String,
    pub public_key_hex: Option<String>,
    /// Only enabled in tests talking to a local loopback HTTP server.
    pub allow_insecure_local: bool,
}

impl Default for FeedConfig {
    fn default() -> Self {
        Self {
            feed_url: DEFAULT_FEED_URL.to_owned(),
            public_key_hex: EMBEDDED_PUBLIC_KEY_HEX
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            allow_insecure_local: false,
        }
    }
}

/// Canonical platform identifier matching keys in `ReleaseManifest::platforms`.
pub fn current_platform() -> Option<&'static str> {
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Some("macos-aarch64")
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        Some("macos-x86_64")
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Some("linux-x86_64")
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        Some("linux-aarch64")
    } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        Some("windows-x86_64")
    } else {
        None
    }
}

/// Parses a version string (with or without a leading `v`).
pub fn parse_version(raw: &str) -> Result<Version, UpdateError> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    Version::parse(stripped)
        .map_err(|error| UpdateError::Manifest(format!("invalid version {raw:?}: {error}")))
}

/// Returns `true` when `candidate` is strictly newer than `current`.
pub fn is_newer_version(current: &str, candidate: &str) -> Result<bool, UpdateError> {
    Ok(parse_version(candidate)? > parse_version(current)?)
}

/// Validates that a feed or download URL uses HTTPS (or loopback HTTP in test mode).
pub fn validate_url(raw: &str, allow_insecure_local: bool) -> Result<reqwest::Url, UpdateError> {
    let url = reqwest::Url::parse(raw.trim())
        .map_err(|error| UpdateError::Manifest(format!("invalid URL {raw:?}: {error}")))?;
    match url.scheme() {
        "https" => Ok(url),
        "http" if allow_insecure_local && is_loopback_host(url.host_str()) => Ok(url),
        scheme => Err(UpdateError::Security(format!(
            "refused non-HTTPS update URL scheme {scheme:?}"
        ))),
    }
}

fn is_loopback_host(host: Option<&str>) -> bool {
    matches!(host, Some("127.0.0.1" | "localhost" | "[::1]" | "::1"))
}

/// Validates that a SHA-256 hex string is 64 hex characters and returns lowercase.
pub fn normalize_sha256(raw: &str) -> Result<String, UpdateError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(UpdateError::Manifest(format!(
            "invalid sha256 digest {raw:?}: expected 64 hex characters"
        )));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Parses the configured update public key, failing closed when it is missing, empty or malformed.
pub fn parse_public_key(public_key_hex: Option<&str>) -> Result<VerifyingKey, UpdateError> {
    let key_hex = public_key_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            UpdateError::Security(
                "no update public key configured (MESHLY_UPDATE_PUBKEY); refusing an unsigned update"
                    .to_owned(),
            )
        })?;
    let key_bytes = hex::decode(key_hex).map_err(|error| {
        UpdateError::Security(format!("invalid embedded public key hex: {error}"))
    })?;
    let key_array: [u8; 32] = key_bytes
        .try_into()
        .map_err(|_| UpdateError::Security("embedded public key must be 32 bytes".to_owned()))?;
    VerifyingKey::from_bytes(&key_array)
        .map_err(|error| UpdateError::Security(format!("invalid Ed25519 public key: {error}")))
}

/// Canonical message signed by the release pipeline and verified by the client.
///
/// Binding `(version, platform, sha256, release_url)` prevents downgrade, cross-platform
/// substitution and release-page tampering even if a mirror URL changes.
pub fn signing_payload(
    version: &str,
    platform: &str,
    sha256_hex: &str,
    release_url: &str,
) -> Vec<u8> {
    let normalized = version.trim().trim_start_matches(['v', 'V']);
    format!(
        "meshly-desktop-v2\n{normalized}\n{platform}\n{}\n{}\n",
        sha256_hex.to_ascii_lowercase(),
        release_url.trim(),
    )
    .into_bytes()
}

/// Verifies the Ed25519 signature for an asset against `public_key_hex`.
///
/// A missing public key, a missing signature or an invalid signature is a hard error: there is no
/// unsigned fallback. `release_url` is part of the signed payload, so a manifest whose release
/// link was tampered with fails verification.
pub fn verify_asset_signature(
    public_key_hex: Option<&str>,
    version: &str,
    platform: &str,
    release_url: &str,
    asset: &PlatformAsset,
) -> Result<(), UpdateError> {
    let sha256 = normalize_sha256(&asset.sha256)?;
    let verifying_key = parse_public_key(public_key_hex)?;

    let sig_hex = asset
        .signature
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            UpdateError::Security("release asset is missing required Ed25519 signature".to_owned())
        })?;
    let sig_bytes = hex::decode(sig_hex).map_err(|error| {
        UpdateError::Security(format!("invalid Ed25519 signature hex: {error}"))
    })?;
    let sig_array: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| UpdateError::Security("Ed25519 signature must be 64 bytes".to_owned()))?;
    let signature = Signature::from_bytes(&sig_array);

    let payload = signing_payload(version, platform, &sha256, release_url);
    verifying_key.verify(&payload, &signature).map_err(|error| {
        UpdateError::Security(format!("Ed25519 signature verification failed: {error}"))
    })
}

/// Rejects an insecure redirect, in particular an HTTPS -> HTTP downgrade on a manifest or download
/// request. Loopback HTTP is still allowed only when `allow_insecure_local` is set for a test server.
pub fn check_redirect(
    previous: &[reqwest::Url],
    next: &reqwest::Url,
    allow_insecure_local: bool,
) -> Result<(), UpdateError> {
    if previous.iter().any(|url| url.scheme() == "https") && next.scheme() != "https" {
        return Err(UpdateError::Security(format!(
            "refused redirect downgrade from HTTPS to {}",
            next.scheme()
        )));
    }
    validate_url(next.as_str(), allow_insecure_local).map(|_| ())
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};

    use super::*;

    #[test]
    fn semver_comparison_handles_v_prefix_and_prerelease() {
        assert!(is_newer_version("0.1.0", "0.2.0").unwrap());
        assert!(is_newer_version("0.1.0", "v0.1.1").unwrap());
        assert!(!is_newer_version("0.2.0", "0.2.0").unwrap());
        assert!(!is_newer_version("0.2.0", "0.1.9").unwrap());
        assert!(!is_newer_version("0.2.0", "0.2.0-rc.1").unwrap());
        assert!(is_newer_version("0.2.0-rc.1", "0.2.0").unwrap());
    }

    #[test]
    fn url_validation_enforces_https_in_production() {
        assert!(validate_url("https://github.com/wms-why/meshly-desktop/releases", false).is_ok());
        assert!(validate_url("http://github.com/wms-why/meshly-desktop/releases", false).is_err());
        assert!(validate_url("http://127.0.0.1:8080/latest.json", false).is_err());
        assert!(validate_url("http://127.0.0.1:8080/latest.json", true).is_ok());
        assert!(validate_url("http://example.com/latest.json", true).is_err());
    }

    #[test]
    fn ed25519_signature_round_trips_and_rejects_tampering() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let pub_hex = hex::encode(signing_key.verifying_key().to_bytes());
        let sha256 = "a".repeat(64);
        let release_url = "https://github.com/wms-why/meshly-desktop/releases/tag/v0.2.0";
        let payload = signing_payload("0.2.0", "macos-aarch64", &sha256, release_url);
        let signature = hex::encode(signing_key.sign(&payload).to_bytes());

        let asset = PlatformAsset {
            url: "https://github.com/wms-why/meshly-desktop/releases/download/v0.2.0/meshly-macos-aarch64.app.tar.gz"
                .to_owned(),
            sha256: sha256.clone(),
            size: Some(1024),
            format: AssetFormat::MacAppTarGz,
            signature: Some(signature),
        };

        verify_asset_signature(Some(&pub_hex), "0.2.0", "macos-aarch64", release_url, &asset)
            .expect("valid signature");

        // Downgrade/version mismatch fails.
        assert!(verify_asset_signature(
            Some(&pub_hex),
            "0.1.9",
            "macos-aarch64",
            release_url,
            &asset
        )
        .is_err());
        // Cross-platform substitution fails.
        assert!(verify_asset_signature(
            Some(&pub_hex),
            "0.2.0",
            "linux-x86_64",
            release_url,
            &asset
        )
        .is_err());
        // release_url is part of the signed payload: a tampered link fails.
        assert!(verify_asset_signature(
            Some(&pub_hex),
            "0.2.0",
            "macos-aarch64",
            "https://evil.example/releases/tag/v0.2.0",
            &asset
        )
        .is_err());
        // Missing signature fails when key is configured.
        let mut unsigned = asset.clone();
        unsigned.signature = None;
        assert!(verify_asset_signature(
            Some(&pub_hex),
            "0.2.0",
            "macos-aarch64",
            release_url,
            &unsigned
        )
        .is_err());
        // Missing public key fails closed: there is no silent unsigned fallback.
        assert!(verify_asset_signature(
            None,
            "0.2.0",
            "macos-aarch64",
            release_url,
            &unsigned
        )
        .is_err());
        assert!(verify_asset_signature(
            Some("   "),
            "0.2.0",
            "macos-aarch64",
            release_url,
            &asset
        )
        .is_err());
    }

    #[test]
    fn redirects_cannot_downgrade_https_to_http() {
        let https = |raw: &str| reqwest::Url::parse(raw).expect("url");
        let previous = [https("https://github.com/wms-why/meshly-desktop/latest.json")];
        let downgrade = https("http://github.com/wms-why/meshly-desktop/latest.json");
        assert!(check_redirect(&previous, &downgrade, false).is_err());
        assert!(
            check_redirect(&previous, &downgrade, true).is_err(),
            "HTTPS -> HTTP is rejected even when loopback HTTP is enabled"
        );
        let secure = https("https://objects.githubusercontent.com/latest.json");
        assert!(check_redirect(&previous, &secure, false).is_ok());

        let loopback_previous = [https("http://127.0.0.1:8080/latest.json")];
        let loopback_next = https("http://127.0.0.1:8080/next.json");
        assert!(check_redirect(&loopback_previous, &loopback_next, true).is_ok());
        let public_http = https("http://example.com/latest.json");
        assert!(check_redirect(&loopback_previous, &public_http, true).is_err());
    }
}
