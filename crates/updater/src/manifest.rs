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
/// When present at compile time, every downloaded asset MUST carry a valid `signature` for
/// [`signing_payload`]. When unset (local development builds or unsigned pipelines), SHA-256
/// verification still runs on every downloaded archive.
pub const EMBEDDED_PUBLIC_KEY_HEX: Option<&str> = option_env!("MESHLY_UPDATE_PUBKEY");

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

/// Canonical message signed by the release pipeline and verified by the client.
///
/// Binding `(version, platform, sha256)` prevents downgrade and cross-platform substitution attacks
/// even if a mirror URL changes.
pub fn signing_payload(version: &str, platform: &str, sha256_hex: &str) -> Vec<u8> {
    let normalized = version.trim().trim_start_matches(['v', 'V']);
    format!(
        "meshly-desktop-v1\n{normalized}\n{platform}\n{}\n",
        sha256_hex.to_ascii_lowercase()
    )
    .into_bytes()
}

/// Verifies the optional Ed25519 signature for an asset against `public_key_hex`.
///
/// When `public_key_hex` is `Some`, a missing or invalid signature is a hard error.
pub fn verify_asset_signature(
    public_key_hex: Option<&str>,
    version: &str,
    platform: &str,
    asset: &PlatformAsset,
) -> Result<(), UpdateError> {
    let sha256 = normalize_sha256(&asset.sha256)?;
    let Some(key_hex) = public_key_hex.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let key_bytes = hex::decode(key_hex).map_err(|error| {
        UpdateError::Security(format!("invalid embedded public key hex: {error}"))
    })?;
    let key_array: [u8; 32] = key_bytes
        .try_into()
        .map_err(|_| UpdateError::Security("embedded public key must be 32 bytes".to_owned()))?;
    let verifying_key = VerifyingKey::from_bytes(&key_array)
        .map_err(|error| UpdateError::Security(format!("invalid Ed25519 public key: {error}")))?;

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

    let payload = signing_payload(version, platform, &sha256);
    verifying_key.verify(&payload, &signature).map_err(|error| {
        UpdateError::Security(format!("Ed25519 signature verification failed: {error}"))
    })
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
        let payload = signing_payload("0.2.0", "macos-aarch64", &sha256);
        let signature = hex::encode(signing_key.sign(&payload).to_bytes());

        let asset = PlatformAsset {
            url: "https://github.com/wms-why/meshly-desktop/releases/download/v0.2.0/meshly-macos-aarch64.app.tar.gz"
                .to_owned(),
            sha256: sha256.clone(),
            size: Some(1024),
            format: AssetFormat::MacAppTarGz,
            signature: Some(signature),
        };

        verify_asset_signature(Some(&pub_hex), "0.2.0", "macos-aarch64", &asset)
            .expect("valid signature");

        // Downgrade/version mismatch fails.
        assert!(verify_asset_signature(Some(&pub_hex), "0.1.9", "macos-aarch64", &asset).is_err());
        // Cross-platform substitution fails.
        assert!(verify_asset_signature(Some(&pub_hex), "0.2.0", "linux-x86_64", &asset).is_err());
        // Missing signature fails when key is configured.
        let mut unsigned = asset.clone();
        unsigned.signature = None;
        assert!(
            verify_asset_signature(Some(&pub_hex), "0.2.0", "macos-aarch64", &unsigned).is_err()
        );
        // Without a configured public key, SHA-256 format is still checked and unsigned passes.
        assert!(verify_asset_signature(None, "0.2.0", "macos-aarch64", &unsigned).is_ok());
    }
}
