//! Release manifest schema, version comparison, URL policy, and Ed25519 verification.

use std::collections::BTreeMap;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use semver::Version;
use serde::{Deserialize, Deserializer, Serialize};

use crate::UpdateError;

/// Default key id used by legacy single-key configurations and manifests without `key_id`.
pub const DEFAULT_KEY_ID: &str = "v1";

/// Default GitHub Releases `latest.json` feed URL.
pub const DEFAULT_FEED_URL: &str =
    "https://github.com/wms-why/meshly-desktop/releases/latest/download/latest.json";

/// Fallback GitHub Releases page URL when opening the browser.
pub const DEFAULT_RELEASES_URL: &str = "https://github.com/wms-why/meshly-desktop/releases";

/// Optional build-time Ed25519 trust configuration.
///
/// Accepts either one 64-hex verifying key (legacy spelling, mapped to default key id `"v1"`) or a
/// comma-separated `kid:64hex` key set. Every downloaded asset MUST carry a valid `signature` for
/// [`signing_payload`] / [`legacy_signing_payload`]. A build with no key fails closed when
/// verification is attempted (there is no silent SHA-256-only fallback); a release build without
/// the key is a compile error, so a shipped binary cannot degrade silently.
pub const EMBEDDED_PUBLIC_KEY_HEX: Option<&str> = option_env!("MESHLY_UPDATE_PUBKEY");

#[cfg(not(debug_assertions))]
const _: () = match EMBEDDED_PUBLIC_KEY_HEX {
    Some(key) if !key.is_empty() => (),
    _ => panic!(
        "MESHLY_UPDATE_PUBKEY must be set to a 64-hex Ed25519 public key or a comma-separated kid:64hex key set for release builds"
    ),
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
    #[serde(
        default,
        deserialize_with = "deserialize_key_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub key_id: Option<String>,
    pub platforms: BTreeMap<String, PlatformAsset>,
}

/// Deserializes a present `key_id` strictly as a string; a missing field stays `None`.
fn deserialize_key_id<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    String::deserialize(deserializer).map(Some)
}

/// Feed configuration (`latest.json` URL, raw trust key set, test loopback flag).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeedConfig {
    pub feed_url: String,
    /// Raw `MESHLY_UPDATE_PUBKEY` value: bare legacy 64-hex key or `kid:64hex` list.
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

/// Validates a key id against the shared contract (`^[a-z0-9][a-z0-9._-]{0,31}$`).
pub fn validate_key_id(key_id: &str) -> Result<(), UpdateError> {
    let bytes = key_id.as_bytes();
    let valid_first = bytes
        .first()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let valid_rest = bytes.iter().skip(1).all(|b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
    });
    if bytes.is_empty() || bytes.len() > 32 || !valid_first || !valid_rest {
        return Err(UpdateError::Security(format!(
            "invalid update key id {key_id:?}: expected 1-32 characters matching ^[a-z0-9][a-z0-9._-]{{0,31}}$"
        )));
    }
    Ok(())
}

fn parse_verifying_key_hex(key_hex: &str) -> Result<VerifyingKey, UpdateError> {
    let key_hex = key_hex.trim();
    if key_hex.len() != 64 || !key_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(UpdateError::Security(
            "invalid update public key: expected 64 hex characters".to_owned(),
        ));
    }
    let key_bytes = hex::decode(key_hex)
        .map_err(|error| UpdateError::Security(format!("invalid update public key hex: {error}")))?;
    let key_array: [u8; 32] = key_bytes
        .try_into()
        .map_err(|_| UpdateError::Security("update public key must be 32 bytes".to_owned()))?;
    VerifyingKey::from_bytes(&key_array)
        .map_err(|error| UpdateError::Security(format!("invalid Ed25519 public key: {error}")))
}

/// A validated set of trusted update verifying keys indexed by key id.
#[derive(Clone, Debug)]
pub struct TrustedKeys {
    keys: BTreeMap<String, VerifyingKey>,
}

impl TrustedKeys {
    /// Looks up the trusted key for `key_id`; unknown ids are not matched by any fallback.
    pub fn key(&self, key_id: &str) -> Option<&VerifyingKey> {
        self.keys.get(key_id)
    }

    /// Whether the build/config carries the legacy default key id (`v1`).
    pub fn has_legacy_key(&self) -> bool {
        self.keys.contains_key(DEFAULT_KEY_ID)
    }

    /// Number of trusted keys in the set.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether the set is empty (never true after a successful parse).
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Key ids present in the trust set.
    pub fn key_ids(&self) -> impl Iterator<Item = &str> {
        self.keys.keys().map(String::as_str)
    }
}

/// Parses the configured update trust key set, failing closed when it is missing, empty or
/// malformed.
///
/// A single 64-hex key is the legacy spelling and maps to [`DEFAULT_KEY_ID`]. Otherwise the value
/// is a comma-separated list of `kid:64hex` entries; empty entries, duplicate key ids, invalid key
/// ids and invalid key hex are all rejected.
pub fn parse_trusted_keys(public_key_hex: Option<&str>) -> Result<TrustedKeys, UpdateError> {
    let raw = public_key_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            UpdateError::Security(
                "no update public key configured (MESHLY_UPDATE_PUBKEY); refusing an unsigned update"
                    .to_owned(),
            )
        })?;

    let mut keys = BTreeMap::new();
    if raw.contains(',') || raw.contains(':') {
        for entry in raw.split(',') {
            let entry = entry.trim();
            if entry.is_empty() {
                return Err(UpdateError::Security(
                    "MESHLY_UPDATE_PUBKEY key set contains an empty entry".to_owned(),
                ));
            }
            let Some((key_id, key_hex)) = entry.split_once(':') else {
                return Err(UpdateError::Security(
                    "invalid MESHLY_UPDATE_PUBKEY entry: expected kid:64hex".to_owned(),
                ));
            };
            let key_id = key_id.trim();
            validate_key_id(key_id)?;
            if keys.contains_key(key_id) {
                return Err(UpdateError::Security(format!(
                    "duplicate update key id {key_id:?} in MESHLY_UPDATE_PUBKEY"
                )));
            }
            let key = parse_verifying_key_hex(key_hex)?;
            keys.insert(key_id.to_owned(), key);
        }
    } else {
        let key = parse_verifying_key_hex(raw)?;
        keys.insert(DEFAULT_KEY_ID.to_owned(), key);
    }
    Ok(TrustedKeys { keys })
}

/// Parses a single trusted key configuration, failing when the set has more than one key.
///
/// Kept for callers that only deal with a single verifying key; the runtime manifest verifier
/// uses [`parse_trusted_keys`] to select by `key_id`.
pub fn parse_public_key(public_key_hex: Option<&str>) -> Result<VerifyingKey, UpdateError> {
    let keys = parse_trusted_keys(public_key_hex)?;
    if keys.len() == 1
        && let Some(key) = keys.keys.values().next()
    {
        return Ok(*key);
    }
    Err(UpdateError::Security(
        "expected a single update public key; use parse_trusted_keys for a key set".to_owned(),
    ))
}

/// Canonical message signed by the release pipeline for manifests carrying `key_id`.
///
/// Binding `(key_id, version, platform, sha256, release_url)` prevents downgrade, cross-platform
/// substitution, release-page tampering and key-id swapping even if a mirror URL changes.
pub fn signing_payload(
    key_id: &str,
    version: &str,
    platform: &str,
    sha256_hex: &str,
    release_url: &str,
) -> Vec<u8> {
    let normalized = version.trim().trim_start_matches(['v', 'V']);
    format!(
        "meshly-desktop-v3\n{key_id}\n{normalized}\n{platform}\n{}\n{}\n",
        sha256_hex.to_ascii_lowercase(),
        release_url.trim(),
    )
    .into_bytes()
}

/// Legacy signed payload for old manifests that predate the top-level `key_id`.
pub fn legacy_signing_payload(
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

/// Validates that the manifest's `key_id` (or legacy absence) can be resolved in the trust set.
///
/// This runs before signature verification (and is also called as soon as a manifest is fetched),
/// so unknown/malformed ids and legacy manifests without a configured default key fail closed.
pub fn validate_manifest_key_id(
    trusted_keys: &TrustedKeys,
    key_id: Option<&str>,
) -> Result<(), UpdateError> {
    match key_id {
        Some(raw) => {
            validate_key_id(raw)?;
            if trusted_keys.key(raw).is_none() {
                return Err(UpdateError::Security(format!(
                    "unknown update key id {raw:?}: not present in trusted key set"
                )));
            }
            Ok(())
        }
        None => {
            if trusted_keys.key(DEFAULT_KEY_ID).is_none() {
                return Err(UpdateError::Security(
                    "release manifest has no key_id and no legacy update key is configured"
                        .to_owned(),
                ));
            }
            Ok(())
        }
    }
}

/// Verifies the Ed25519 signature for an asset against the trusted key selected by the manifest's
/// `key_id`.
///
/// A known `key_id` selects exactly that trusted key (no fallback to other keys); an unknown or
/// malformed `key_id` is a hard error. A manifest without `key_id` is legacy wire format and is
/// accepted only when the trust set carries the default legacy key (`v1`, including a bare 64-hex
/// key config). Missing signature, missing key and invalid signature are always hard errors.
pub fn verify_asset_signature(
    trusted_keys: &TrustedKeys,
    key_id: Option<&str>,
    version: &str,
    platform: &str,
    release_url: &str,
    asset: &PlatformAsset,
) -> Result<(), UpdateError> {
    let sha256 = normalize_sha256(&asset.sha256)?;
    validate_manifest_key_id(trusted_keys, key_id)?;

    let (verifying_key, payload, key_label) = match key_id {
        Some(raw) => {
            let key = trusted_keys.key(raw).ok_or_else(|| {
                UpdateError::Security(format!(
                    "unknown update key id {raw:?}: not present in trusted key set"
                ))
            })?;
            let payload = signing_payload(raw, version, platform, &sha256, release_url);
            (key, payload, format!("key id {raw:?}"))
        }
        None => {
            let key = trusted_keys.key(DEFAULT_KEY_ID).ok_or_else(|| {
                UpdateError::Security(
                    "release manifest has no key_id and no legacy update key is configured"
                        .to_owned(),
                )
            })?;
            let payload = legacy_signing_payload(version, platform, &sha256, release_url);
            (key, payload, format!("legacy key id {DEFAULT_KEY_ID:?}"))
        }
    };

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

    verifying_key.verify(&payload, &signature).map_err(|error| {
        UpdateError::Security(format!(
            "Ed25519 signature verification failed for {key_label}: {error}"
        ))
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

    fn keypair(seed: u8) -> (SigningKey, String) {
        let signing_key = SigningKey::from_bytes(&[seed; 32]);
        let pub_hex = hex::encode(signing_key.verifying_key().to_bytes());
        (signing_key, pub_hex)
    }

    fn signed_asset(
        signing_key: &SigningKey,
        key_id: &str,
        version: &str,
        platform: &str,
        sha256: &str,
        release_url: &str,
    ) -> PlatformAsset {
        let payload = signing_payload(key_id, version, platform, sha256, release_url);
        PlatformAsset {
            url: "https://github.com/wms-why/meshly-desktop/releases/download/v0.2.0/meshly-macos-aarch64.app.tar.gz"
                .to_owned(),
            sha256: sha256.to_owned(),
            size: Some(1024),
            format: AssetFormat::MacAppTarGz,
            signature: Some(hex::encode(signing_key.sign(&payload).to_bytes())),
        }
    }

    fn legacy_signed_asset(
        signing_key: &SigningKey,
        version: &str,
        platform: &str,
        sha256: &str,
        release_url: &str,
    ) -> PlatformAsset {
        let payload = legacy_signing_payload(version, platform, sha256, release_url);
        PlatformAsset {
            url: "https://github.com/wms-why/meshly-desktop/releases/download/v0.2.0/meshly-macos-aarch64.app.tar.gz"
                .to_owned(),
            sha256: sha256.to_owned(),
            size: Some(1024),
            format: AssetFormat::MacAppTarGz,
            signature: Some(hex::encode(signing_key.sign(&payload).to_bytes())),
        }
    }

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
    fn key_id_validation_follows_the_contract_pattern() {
        for valid in ["v1", "v2", "next", "key.2026-01_a", &"a".repeat(32)] {
            validate_key_id(valid).unwrap_or_else(|error| panic!("{valid:?}: {error}"));
        }
        for invalid in [
            "",
            "V1",
            "-v1",
            ".v1",
            "_v1",
            "v 1",
            "v/1",
            "v:1",
            &format!("k{}", "a".repeat(32)),
            "中文",
        ] {
            assert!(validate_key_id(invalid).is_err(), "{invalid:?} must be rejected");
        }
    }

    #[test]
    fn trusted_key_set_parses_bare_legacy_and_kid_lists() {
        let (_, pub_a) = keypair(1);
        let (_, pub_b) = keypair(2);

        let bare = parse_trusted_keys(Some(&format!("  {pub_a}  "))).expect("bare legacy key");
        assert!(bare.has_legacy_key());
        assert_eq!(bare.len(), 1);
        assert_eq!(bare.key_ids().collect::<Vec<_>>(), vec!["v1"]);
        assert!(bare.key("v1").is_some());

        let listed = parse_trusted_keys(Some(&format!(" v1:{pub_b} ,  next:{pub_a} ")))
            .expect("key set list");
        assert!(listed.has_legacy_key());
        assert!(listed.key("v1").is_some());
        assert!(listed.key("next").is_some());
        assert_eq!(listed.len(), 2);

        let explicit_v1 =
            parse_trusted_keys(Some(&format!("v1:{pub_a}"))).expect("explicit v1 entry");
        assert!(explicit_v1.has_legacy_key());

        let non_legacy =
            parse_trusted_keys(Some(&format!("next:{pub_a}"))).expect("non-legacy key set");
        assert!(!non_legacy.has_legacy_key());
    }

    #[test]
    fn trusted_key_set_rejects_missing_empty_duplicate_and_malformed_entries() {
        let (_, pub_a) = keypair(1);
        let (_, pub_b) = keypair(2);
        for raw in [None, Some(""), Some("   ")] {
            assert!(parse_trusted_keys(raw).is_err(), "{raw:?}");
        }
        for raw in [
            format!("v1:{pub_a},"),
            format!(",v1:{pub_a}"),
            format!("v1:{pub_a},,next:{pub_b}"),
            format!("v1:{pub_a},v1:{pub_b}"),
            format!("v1:{pub_a},next:{pub_a},next:{pub_b}"),
            format!("BAD:{pub_a}"),
            format!("v1:{}", &pub_a[..62]),
            format!("v1:{}", "z".repeat(64)),
            format!("{}:{pub_a}", "a".repeat(33)),
            format!("v1={pub_a}"),
            format!("v1:{pub_a}:extra"),
            format!("{pub_b},next:{pub_a}"),
            "v1:".to_owned(),
        ] {
            assert!(
                parse_trusted_keys(Some(&raw)).is_err(),
                "{raw:?} must be rejected"
            );
        }
    }

    #[test]
    fn ed25519_signature_round_trips_and_rejects_tampering() {
        let (signing_key, pub_hex) = keypair(7);
        let trusted = parse_trusted_keys(Some(&pub_hex)).expect("legacy single key");
        let sha256 = "a".repeat(64);
        let release_url = "https://github.com/wms-why/meshly-desktop/releases/tag/v0.2.0";
        let asset = signed_asset(&signing_key, "v1", "0.2.0", "macos-aarch64", &sha256, release_url);

        verify_asset_signature(
            &trusted,
            Some("v1"),
            "0.2.0",
            "macos-aarch64",
            release_url,
            &asset,
        )
        .expect("valid signature");

        // Downgrade/version mismatch fails.
        assert!(verify_asset_signature(
            &trusted,
            Some("v1"),
            "0.1.9",
            "macos-aarch64",
            release_url,
            &asset
        )
        .is_err());
        // Cross-platform substitution fails.
        assert!(verify_asset_signature(
            &trusted,
            Some("v1"),
            "0.2.0",
            "linux-x86_64",
            release_url,
            &asset
        )
        .is_err());
        // release_url is part of the signed payload: a tampered link fails.
        assert!(verify_asset_signature(
            &trusted,
            Some("v1"),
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
            &trusted,
            Some("v1"),
            "0.2.0",
            "macos-aarch64",
            release_url,
            &unsigned
        )
        .is_err());
        // Missing public key fails closed: there is no silent unsigned fallback.
        assert!(parse_trusted_keys(None).is_err());
        assert!(parse_trusted_keys(Some("   ")).is_err());
        assert!(verify_asset_signature(
            &trusted,
            Some("v2"),
            "0.2.0",
            "macos-aarch64",
            release_url,
            &asset
        )
        .is_err());
    }

    #[test]
    fn signing_round_trips_active_and_retiring_kids_and_rejects_key_id_tampering() {
        let (active_key, active_pub) = keypair(11);
        let (retiring_key, retiring_pub) = keypair(12);
        let trusted = parse_trusted_keys(Some(&format!(
            "v1:{retiring_pub},v2:{active_pub}"
        )))
        .expect("dual-key trust set");
        let sha256 = "b".repeat(64);
        let release_url = "https://github.com/wms-why/meshly-desktop/releases/tag/v0.3.0";

        let v1_asset = signed_asset(&retiring_key, "v1", "0.3.0", "macos-aarch64", &sha256, release_url);
        let v2_asset = signed_asset(&active_key, "v2", "0.3.0", "macos-aarch64", &sha256, release_url);

        verify_asset_signature(
            &trusted,
            Some("v1"),
            "0.3.0",
            "macos-aarch64",
            release_url,
            &v1_asset,
        )
        .expect("retiring kid verifies");
        verify_asset_signature(
            &trusted,
            Some("v2"),
            "0.3.0",
            "macos-aarch64",
            release_url,
            &v2_asset,
        )
        .expect("active kid verifies");

        // Unknown and malformed key ids fail without trying another key.
        for bad_kid in ["v3", "V2", "", &"a".repeat(33)] {
            assert!(
                verify_asset_signature(
                    &trusted,
                    Some(bad_kid),
                    "0.3.0",
                    "macos-aarch64",
                    release_url,
                    &v2_asset
                )
                .is_err(),
                "{bad_kid:?}"
            );
        }

        // Swapping key_id to another trusted kid invalidates the signature: the signed payload
        // includes key_id, and the selected key is exact.
        assert!(verify_asset_signature(
            &trusted,
            Some("v1"),
            "0.3.0",
            "macos-aarch64",
            release_url,
            &v2_asset
        )
        .is_err());
        assert!(verify_asset_signature(
            &trusted,
            Some("v2"),
            "0.3.0",
            "macos-aarch64",
            release_url,
            &v1_asset
        )
        .is_err());

        // A manifest signed under v2 but with key_id stripped fails legacy verification.
        assert!(verify_asset_signature(
            &trusted,
            None,
            "0.3.0",
            "macos-aarch64",
            release_url,
            &v2_asset
        )
        .is_err());
    }

    #[test]
    fn legacy_manifest_without_key_id_is_accepted_only_with_the_default_v1_mapping() {
        let (key, pub_hex) = keypair(21);
        let (other_key, other_pub) = keypair(22);
        let sha256 = "c".repeat(64);
        let release_url = "https://github.com/wms-why/meshly-desktop/releases/tag/v0.4.0";
        let legacy_asset =
            legacy_signed_asset(&key, "0.4.0", "macos-aarch64", &sha256, release_url);

        let bare = parse_trusted_keys(Some(&pub_hex)).expect("bare legacy key");
        verify_asset_signature(
            &bare,
            None,
            "0.4.0",
            "macos-aarch64",
            release_url,
            &legacy_asset,
        )
        .expect("bare key accepts old manifest");

        let explicit_v1 = parse_trusted_keys(Some(&format!("v1:{pub_hex},next:{other_pub}")))
            .expect("explicit v1 key set");
        verify_asset_signature(
            &explicit_v1,
            None,
            "0.4.0",
            "macos-aarch64",
            release_url,
            &legacy_asset,
        )
        .expect("explicit v1 accepts old manifest");

        let only_next =
            parse_trusted_keys(Some(&format!("next:{other_pub}"))).expect("non-legacy key set");
        assert!(verify_asset_signature(
            &only_next,
            None,
            "0.4.0",
            "macos-aarch64",
            release_url,
            &legacy_asset
        )
        .is_err());

        // A new-format signature (payload includes kid) with key_id stripped must fail.
        let new_asset = signed_asset(&key, "v1", "0.4.0", "macos-aarch64", &sha256, release_url);
        assert!(verify_asset_signature(
            &bare,
            None,
            "0.4.0",
            "macos-aarch64",
            release_url,
            &new_asset
        )
        .is_err());

        // Signing with another key under key_id v1 fails even though next is trusted.
        let wrong_key_asset =
            signed_asset(&other_key, "v1", "0.4.0", "macos-aarch64", &sha256, release_url);
        assert!(verify_asset_signature(
            &explicit_v1,
            Some("v1"),
            "0.4.0",
            "macos-aarch64",
            release_url,
            &wrong_key_asset
        )
        .is_err());
    }

    #[test]
    fn manifest_key_id_deserializes_strictly() {
        let json = r#"{
            "version": "0.2.0",
            "tag": "v0.2.0",
            "platforms": {}
        }"#;
        let old: ReleaseManifest = serde_json::from_str(json).expect("old manifest");
        assert!(old.key_id.is_none());

        let json = r#"{
            "version": "0.2.0",
            "tag": "v0.2.0",
            "key_id": "v2",
            "platforms": {}
        }"#;
        let new: ReleaseManifest = serde_json::from_str(json).expect("new manifest");
        assert_eq!(new.key_id.as_deref(), Some("v2"));
        let serialized = serde_json::to_value(&new).unwrap();
        assert_eq!(serialized["key_id"], "v2");

        let null = r#"{
            "version": "0.2.0",
            "tag": "v0.2.0",
            "key_id": null,
            "platforms": {}
        }"#;
        assert!(serde_json::from_str::<ReleaseManifest>(null).is_err());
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
