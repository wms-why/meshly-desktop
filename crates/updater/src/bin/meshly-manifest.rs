//! Generates `latest.json` release manifests (and optionally signs assets with Ed25519), and
//! re-verifies a generated manifest against the key set the app embeds.
//!
//! Used by `.github/workflows/release.yml` so manifest serialization and signing payloads stay in
//! sync with `meshly-updater`.
//!
//! ```text
//! meshly-manifest --version 0.1.1 --tag v0.1.1 --base-url … --asset … --out latest.json
//! meshly-manifest --keygen                       # prints key id + MESHLY_UPDATE_PUBKEY / _SIGNING_KEY
//! meshly-manifest --verify latest.json macos-aarch64 …   # needs MESHLY_UPDATE_PUBKEY
//! meshly-manifest --help
//! ```
//!
//! `MESHLY_UPDATE_KEY_ID` (default `v1`) is validated and written into the manifest's top-level
//! `key_id` before signing. `MESHLY_UPDATE_PUBKEY` is either one legacy 64-hex key (key id `v1`) or
//! a comma-separated `kid:64hex` trust set.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::PathBuf;
use std::process::ExitCode;

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

use meshly_updater::{
    AssetFormat, DEFAULT_KEY_ID, DEFAULT_RELEASES_URL, PlatformAsset, ReleaseManifest,
    parse_trusted_keys, signing_payload, validate_key_id, validate_manifest_key_id,
    verify_asset_signature,
};

const USAGE: &str = "\
meshly-manifest — generate, sign and verify desktop update manifests

USAGE:
  meshly-manifest --version <version> --tag <tag> --base-url <url> \\
      --asset <platform:format:path>... --release-url <url> [--notes-file <path>] --out <latest.json>
  meshly-manifest --keygen
  meshly-manifest --verify <latest.json> [<platform>...]

ENVIRONMENT:
  MESHLY_UPDATE_SIGNING_KEY  64-hex Ed25519 seed used to sign assets (optional for unsigned manifests)
  MESHLY_UPDATE_KEY_ID       key id written into the manifest before signing (default \"v1\")
  MESHLY_UPDATE_PUBKEY       trusted key set for --verify: one 64-hex key (legacy key id \"v1\")
                             or comma-separated kid:64hex entries

Asset formats: mac-app-tar-gz, tar-gz, zip
";

fn main() -> ExitCode {
    if let Err(message) = run(std::env::args().skip(1).collect()) {
        eprintln!("meshly-manifest: {message}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn run(args: Vec<String>) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("-h" | "--help") => {
            print!("{USAGE}");
            return Ok(());
        }
        Some("--keygen") => return keygen(),
        Some("--verify") => {
            let mut rest = args.into_iter().skip(1);
            let path = PathBuf::from(
                rest.next()
                    .ok_or("--verify needs a manifest path: --verify <latest.json> [<platform>…]")?,
            );
            let expected: Vec<String> = rest.collect();
            return verify_manifest(&path, &expected);
        }
        _ => {}
    }

    let mut version: Option<String> = None;
    let mut tag: Option<String> = None;
    let mut release_url: Option<String> = None;
    let mut notes: Option<String> = None;
    let mut out: Option<PathBuf> = None;
    let mut base_url: Option<String> = None;
    let mut assets: Vec<(String, AssetFormat, PathBuf)> = Vec::new();

    let mut iter = args.into_iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--version" => version = Some(next_val(&mut iter, "--version")?),
            "--tag" => tag = Some(next_val(&mut iter, "--tag")?),
            "--release-url" => release_url = Some(next_val(&mut iter, "--release-url")?),
            "--notes-file" => {
                let path = PathBuf::from(next_val(&mut iter, "--notes-file")?);
                notes = Some(
                    std::fs::read_to_string(&path)
                        .map_err(|e| format!("cannot read notes file {}: {e}", path.display()))?,
                );
            }
            "--base-url" => base_url = Some(next_val(&mut iter, "--base-url")?),
            "--out" => out = Some(PathBuf::from(next_val(&mut iter, "--out")?)),
            "--asset" => {
                // Format: <platform>:<format>:<path>
                let spec = next_val(&mut iter, "--asset")?;
                let mut parts = spec.splitn(3, ':');
                let platform = parts
                    .next()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| format!("invalid --asset {spec:?}: missing platform"))?
                    .to_owned();
                let fmt_str = parts
                    .next()
                    .ok_or_else(|| format!("invalid --asset {spec:?}: missing format"))?;
                let format = match fmt_str {
                    "mac-app-tar-gz" => AssetFormat::MacAppTarGz,
                    "tar-gz" => AssetFormat::TarGz,
                    "zip" => AssetFormat::Zip,
                    other => return Err(format!("unknown asset format {other:?}")),
                };
                let path = PathBuf::from(
                    parts
                        .next()
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| format!("invalid --asset {spec:?}: missing path"))?,
                );
                assets.push((platform, format, path));
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }

    let version = version.ok_or("--version is required")?;
    let clean_version = version.trim().trim_start_matches(['v', 'V']).to_owned();
    let tag = tag.unwrap_or_else(|| format!("v{clean_version}"));
    let base_url = base_url
        .ok_or("--base-url is required")?
        .trim_end_matches('/')
        .to_owned();
    let out = out.ok_or("--out is required")?;

    let key_id = active_key_id()?;
    let signing_key = load_signing_key()?;
    let effective_release_url = release_url
        .clone()
        .unwrap_or_else(|| DEFAULT_RELEASES_URL.to_owned());
    let mut platforms = BTreeMap::new();

    for (platform, format, path) in assets {
        let filename = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| format!("invalid file name {}", path.display()))?;
        let (sha256, size) = hash_file(&path)?;
        let signature = signing_key.as_ref().map(|key| {
            let payload = signing_payload(
                &key_id,
                &clean_version,
                &platform,
                &sha256,
                &effective_release_url,
            );
            hex::encode(key.sign(&payload).to_bytes())
        });
        platforms.insert(
            platform,
            PlatformAsset {
                url: format!("{base_url}/{filename}"),
                sha256,
                size: Some(size),
                format,
                signature,
            },
        );
    }

    let manifest = ReleaseManifest {
        version: clean_version,
        tag,
        published_at: None,
        release_url,
        notes,
        key_id: Some(key_id),
        platforms,
    };

    let json = serde_json::to_string_pretty(&manifest)
        .map_err(|e| format!("failed to serialize manifest: {e}"))?;
    std::fs::write(&out, format!("{json}\n"))
        .map_err(|e| format!("failed to write {}: {e}", out.display()))?;
    Ok(())
}

fn next_val(iter: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    iter.next()
        .ok_or_else(|| format!("{flag} requires a value"))
}

fn hash_file(path: &PathBuf) -> Result<(String, u64), String> {
    let file = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let size = file
        .metadata()
        .map_err(|e| format!("cannot stat {}: {e}", path.display()))?
        .len();
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok((hex::encode(hasher.finalize()), size))
}

/// Re-checks a generated manifest against the public key set the app embeds.
///
/// The pipeline embeds `MESHLY_UPDATE_PUBKEY` into the binaries at build time and signs the
/// manifest with `MESHLY_UPDATE_SIGNING_KEY` under `MESHLY_UPDATE_KEY_ID`. If those disagree — or
/// the signing key was missing entirely — every installed client refuses the release, and nothing
/// before this check notices: the build is green and the release is public. So the release job
/// runs `--verify` after generating the manifest. Verification selects the trusted key by the
/// manifest's `key_id` (failed closed on unknown/malformed ids) and falls back to the legacy
/// `v1` key only for manifests without `key_id`.
///
/// `expected` names the platforms that must be present; an empty list only checks what is there.
fn verify_manifest(path: &PathBuf, expected: &[String]) -> Result<(), String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let manifest: ReleaseManifest = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid manifest {}: {e}", path.display()))?;

    let key = std::env::var("MESHLY_UPDATE_PUBKEY")
        .map_err(|_| "MESHLY_UPDATE_PUBKEY must be set to verify a manifest".to_owned())?;
    let trusted = parse_trusted_keys(Some(&key)).map_err(|e| e.to_string())?;
    validate_manifest_key_id(&trusted, manifest.key_id.as_deref())
        .map_err(|e| e.to_string())?;

    for platform in expected {
        if !manifest.platforms.contains_key(platform) {
            return Err(format!(
                "manifest has no entry for {platform} (it lists: {})",
                manifest
                    .platforms
                    .keys()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    if manifest.platforms.is_empty() {
        return Err("manifest lists no platforms".to_owned());
    }

    let release_url = manifest
        .release_url
        .as_deref()
        .unwrap_or(DEFAULT_RELEASES_URL);
    let key_id = manifest.key_id.as_deref();
    for (platform, asset) in &manifest.platforms {
        verify_asset_signature(
            &trusted,
            key_id,
            &manifest.version,
            platform,
            release_url,
            asset,
        )
        .map_err(|e| format!("{platform}: {e}"))?;
        println!(
            "signature: {platform} verified (version {}, key id {})",
            manifest.version,
            key_id.unwrap_or(DEFAULT_KEY_ID)
        );
    }
    Ok(())
}

fn active_key_id() -> Result<String, String> {
    let raw = match std::env::var("MESHLY_UPDATE_KEY_ID") {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => DEFAULT_KEY_ID.to_owned(),
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err("MESHLY_UPDATE_KEY_ID must be valid UTF-8".to_owned());
        }
    };
    let key_id = raw.trim();
    if key_id.is_empty() {
        return Err(
            "MESHLY_UPDATE_KEY_ID is set but empty; refusing to sign a manifest without a key id"
                .to_owned(),
        );
    }
    validate_key_id(key_id).map_err(|e| format!("MESHLY_UPDATE_KEY_ID: {e}"))?;
    Ok(key_id.to_owned())
}

fn load_signing_key() -> Result<Option<SigningKey>, String> {
    let Ok(raw) = std::env::var("MESHLY_UPDATE_SIGNING_KEY") else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let bytes = hex::decode(trimmed)
        .map_err(|e| format!("MESHLY_UPDATE_SIGNING_KEY must be 64 hex chars: {e}"))?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "MESHLY_UPDATE_SIGNING_KEY must decode to 32 bytes".to_owned())?;
    Ok(Some(SigningKey::from_bytes(&seed)))
}

#[cfg(unix)]
fn keygen() -> Result<(), String> {
    let mut seed = [0u8; 32];
    let mut f =
        File::open("/dev/urandom").map_err(|e| format!("cannot open /dev/urandom: {e}"))?;
    f.read_exact(&mut seed)
        .map_err(|e| format!("cannot read random bytes: {e}"))?;
    let key_id = active_key_id()?;
    let signing_key = SigningKey::from_bytes(&seed);
    let pub_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let sec_hex = hex::encode(seed);
    let trust_entry = format!("{key_id}:{pub_hex}");
    parse_trusted_keys(Some(&trust_entry)).map_err(|e| e.to_string())?;
    println!("MESHLY_UPDATE_KEY_ID={key_id}");
    println!("MESHLY_UPDATE_PUBKEY={trust_entry}");
    println!("MESHLY_UPDATE_SIGNING_KEY={sec_hex}");
    Ok(())
}

#[cfg(not(unix))]
fn keygen() -> Result<(), String> {
    Err("--keygen is only supported on Unix hosts".to_owned())
}
