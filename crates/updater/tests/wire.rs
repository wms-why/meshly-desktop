//! End-to-end wire tests for `meshly-updater` against a real loopback HTTP server.

use std::collections::BTreeMap;
use std::fs;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use meshly_updater::{
    AssetFormat, DEFAULT_RELEASES_URL, FeedConfig, InstallTarget, PlatformAsset, ReleaseManifest,
    UpdatePhase, Updater, legacy_signing_payload, signing_payload,
};
#[cfg(unix)]
use meshly_updater::parse_trusted_keys;

struct FakeReleaseServer {
    addr: String,
    manifest: Arc<Mutex<String>>,
    manifest_status: Arc<Mutex<u16>>,
    requests: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
}

impl FakeReleaseServer {
    fn start(manifest: ReleaseManifest, archive_bytes: Vec<u8>) -> Self {
        let json = serde_json::to_string(&manifest).expect("manifest json");
        let manifest_slot = Arc::new(Mutex::new(json));
        let archive_slot = Arc::new(Mutex::new(archive_bytes));
        let status_slot = Arc::new(Mutex::new(200u16));
        let requests = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let (addr_tx, addr_rx) = std::sync::mpsc::channel();

        let m = Arc::clone(&manifest_slot);
        let a = Arc::clone(&archive_slot);
        let s = Arc::clone(&status_slot);
        let r = Arc::clone(&requests);
        let stop_flag = Arc::clone(&stop);

        std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
            rt.block_on(async move {
                let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
                let addr = listener.local_addr().expect("addr").to_string();
                let _ = addr_tx.send(addr);
                while !stop_flag.load(Ordering::Relaxed) {
                    if let Ok(Ok((stream, _))) =
                        tokio::time::timeout(Duration::from_millis(25), listener.accept()).await
                    {
                        let m = Arc::clone(&m);
                        let a = Arc::clone(&a);
                        let s = Arc::clone(&s);
                        let r = Arc::clone(&r);
                        tokio::spawn(async move {
                            handle(stream, m, a, s, r).await;
                        });
                    }
                }
            });
        });

        let addr = addr_rx.recv().expect("server addr");
        Self {
            addr,
            manifest: manifest_slot,
            manifest_status: status_slot,
            requests,
            stop,
        }
    }

    fn base(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn request_count(&self) -> usize {
        self.requests.load(Ordering::Relaxed)
    }

    fn set_manifest(&self, manifest: &ReleaseManifest) {
        *self.manifest.lock().unwrap() = serde_json::to_string(manifest).unwrap();
    }
}

impl Drop for FakeReleaseServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

async fn handle(
    mut stream: TcpStream,
    manifest: Arc<Mutex<String>>,
    archive: Arc<Mutex<Vec<u8>>>,
    manifest_status: Arc<Mutex<u16>>,
    requests: Arc<AtomicUsize>,
) {
    let mut buf = [0u8; 4096];
    let n = stream.read(&mut buf).await.unwrap_or(0);
    if n == 0 {
        return;
    }
    requests.fetch_add(1, Ordering::Relaxed);
    let req = String::from_utf8_lossy(&buf[..n]);
    let path = req
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/");

    if path == "/latest.json" {
        let code = *manifest_status.lock().unwrap();
        if code != 200 {
            let body = format!("error {code}");
            let head = format!(
                "HTTP/1.1 {code} Error\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(body.as_bytes()).await;
            return;
        }
        let body = manifest.lock().unwrap().clone();
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(head.as_bytes()).await;
        let _ = stream.write_all(body.as_bytes()).await;
    } else if path == "/bundle.tar.gz" {
        let body = archive.lock().unwrap().clone();
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(head.as_bytes()).await;
        let _ = stream.write_all(&body).await;
    } else {
        let _ = stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
    }
}

fn wait_until(updater: &mut Updater, what: &str, done: impl Fn(&Updater) -> bool) {
    let start = Instant::now();
    loop {
        updater.poll();
        if done(updater) {
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "timed out waiting for {what}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn build_app_tarball(version_marker: &str) -> Vec<u8> {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = dir.path().join("meshly.app");
    fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
    fs::write(
        app.join("Contents/Info.plist"),
        format!("plist-{version_marker}"),
    )
    .unwrap();
    fs::write(
        app.join("Contents/MacOS/meshly"),
        format!("bin-{version_marker}"),
    )
    .unwrap();

    let archive = dir.path().join("bundle.tar.gz");
    let status = Command::new("tar")
        .arg("-czf")
        .arg(&archive)
        .arg("-C")
        .arg(dir.path())
        .arg("meshly.app")
        .status()
        .expect("tar");
    assert!(status.success());
    fs::read(&archive).unwrap()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn test_public_key_hex() -> String {
    let key = SigningKey::from_bytes(&[7u8; 32]);
    hex::encode(key.verifying_key().to_bytes())
}

#[test]
fn check_download_verify_and_install_succeeds_with_ed25519_signature() {
    let archive_bytes = build_app_tarball("0.2.0");
    let digest = sha256_hex(&archive_bytes);
    let signing_key = SigningKey::from_bytes(&[42u8; 32]);
    let pub_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let release_url = "https://github.com/wms-why/meshly-desktop/releases/tag/v0.2.0";
    let sig_hex = hex::encode(
        signing_key
            .sign(&signing_payload(
                "v1",
                "0.2.0",
                "macos-aarch64",
                &digest,
                release_url,
            ))
            .to_bytes(),
    );

    let install_root = tempfile::tempdir().expect("install root");
    let existing_app = install_root.path().join("meshly.app");
    fs::create_dir_all(existing_app.join("Contents/MacOS")).unwrap();
    fs::write(existing_app.join("Contents/Info.plist"), "plist-0.1.0").unwrap();
    fs::write(existing_app.join("Contents/MacOS/meshly"), "bin-0.1.0").unwrap();

    let server = FakeReleaseServer::start(
        ReleaseManifest {
            version: "0.1.0".to_owned(),
            tag: "v0.1.0".to_owned(),
            published_at: None,
            release_url: Some(
                "https://github.com/wms-why/meshly-desktop/releases/tag/v0.1.0".to_owned(),
            ),
            notes: None,
            key_id: None,
            platforms: BTreeMap::new(),
        },
        archive_bytes.clone(),
    );

    let feed = FeedConfig {
        feed_url: format!("{}/latest.json", server.base()),
        public_key_hex: Some(pub_hex),
        allow_insecure_local: true,
    };

    let mut updater = Updater::with_feed("0.1.0", feed).with_test_target(
        "macos-aarch64",
        InstallTarget::MacApp(existing_app.clone()),
        false,
    );

    // 1. When latest == current, reports UpToDate.
    updater.check();
    wait_until(
        &mut updater,
        "up to date",
        |u| matches!(u.phase(), UpdatePhase::UpToDate { version } if version == "0.1.0"),
    );

    // 2. Publish 0.2.0 and check again -> Available.
    let mut platforms = BTreeMap::new();
    platforms.insert(
        "macos-aarch64".to_owned(),
        PlatformAsset {
            url: format!("{}/bundle.tar.gz", server.base()),
            sha256: digest,
            size: Some(archive_bytes.len() as u64),
            format: AssetFormat::MacAppTarGz,
            signature: Some(sig_hex),
        },
    );
    server.set_manifest(&ReleaseManifest {
        version: "0.2.0".to_owned(),
        tag: "v0.2.0".to_owned(),
        published_at: None,
        release_url: Some(release_url.to_owned()),
        notes: Some("Faster tunnels".to_owned()),
        key_id: Some("v1".to_owned()),
        platforms,
    });

    updater.check_silent();
    wait_until(
        &mut updater,
        "available",
        |u| matches!(u.phase(), UpdatePhase::Available(info) if info.version == "0.2.0" && info.can_install()),
    );
    assert_eq!(updater.take_newly_available().as_deref(), Some("0.2.0"));

    // 3. Install -> ReadyToRelaunch and bundle replaced on disk.
    updater.install();
    wait_until(
        &mut updater,
        "ready to relaunch",
        |u| matches!(u.phase(), UpdatePhase::ReadyToRelaunch { version } if version == "0.2.0"),
    );
    assert_eq!(
        updater.take_relaunch(),
        Some(InstallTarget::MacApp(existing_app.clone()))
    );
    assert_eq!(
        fs::read_to_string(existing_app.join("Contents/MacOS/meshly")).unwrap(),
        "bin-0.2.0"
    );
}

#[test]
fn sha256_mismatch_fails_before_touching_existing_install() {
    let archive_bytes = build_app_tarball("0.2.0");
    let install_root = tempfile::tempdir().expect("install root");
    let existing_app = install_root.path().join("meshly.app");
    fs::create_dir_all(existing_app.join("Contents/MacOS")).unwrap();
    fs::write(existing_app.join("Contents/Info.plist"), "plist-0.1.0").unwrap();
    fs::write(existing_app.join("Contents/MacOS/meshly"), "bin-0.1.0").unwrap();

    let mut platforms = BTreeMap::new();
    let placeholder_server = FakeReleaseServer::start(
        ReleaseManifest {
            version: "0.2.0".to_owned(),
            tag: "v0.2.0".to_owned(),
            published_at: None,
            release_url: None,
            notes: None,
            key_id: None,
            platforms: BTreeMap::new(),
        },
        archive_bytes.clone(),
    );
    let signing_key = SigningKey::from_bytes(&[42u8; 32]);
    let pub_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let wrong_digest = "f".repeat(64);
    let signature = hex::encode(
        signing_key
            .sign(&signing_payload(
                "v1",
                "0.2.0",
                "macos-aarch64",
                &wrong_digest,
                DEFAULT_RELEASES_URL,
            ))
            .to_bytes(),
    );
    platforms.insert(
        "macos-aarch64".to_owned(),
        PlatformAsset {
            url: format!("{}/bundle.tar.gz", placeholder_server.base()),
            sha256: wrong_digest, // wrong digest, but correctly signed
            size: Some(archive_bytes.len() as u64),
            format: AssetFormat::MacAppTarGz,
            signature: Some(signature),
        },
    );
    placeholder_server.set_manifest(&ReleaseManifest {
        version: "0.2.0".to_owned(),
        tag: "v0.2.0".to_owned(),
        published_at: None,
        release_url: None,
        notes: None,
        key_id: Some("v1".to_owned()),
        platforms,
    });

    let feed = FeedConfig {
        feed_url: format!("{}/latest.json", placeholder_server.base()),
        public_key_hex: Some(pub_hex),
        allow_insecure_local: true,
    };
    let mut updater = Updater::with_feed("0.1.0", feed).with_test_target(
        "macos-aarch64",
        InstallTarget::MacApp(existing_app.clone()),
        false,
    );

    updater.check();
    wait_until(&mut updater, "available", |u| {
        matches!(u.phase(), UpdatePhase::Available(_))
    });

    updater.install();
    wait_until(&mut updater, "failed", |u| {
        matches!(u.phase(), UpdatePhase::Failed { .. })
    });
    assert_eq!(
        fs::read_to_string(existing_app.join("Contents/MacOS/meshly")).unwrap(),
        "bin-0.1.0",
        "existing bundle must remain untouched on hash mismatch"
    );
}

#[test]
fn a_disabled_updater_never_spawns_a_worker_or_hits_network() {
    let server = FakeReleaseServer::start(
        ReleaseManifest {
            version: "0.1.0".to_owned(),
            tag: "v0.1.0".to_owned(),
            published_at: None,
            release_url: None,
            notes: None,
            key_id: None,
            platforms: BTreeMap::new(),
        },
        Vec::new(),
    );
    let feed = FeedConfig {
        feed_url: format!("{}/latest.json", server.base()),
        public_key_hex: Some(test_public_key_hex()),
        allow_insecure_local: true,
    };
    let mut updater = Updater::with_feed("0.1.0", feed);
    updater.set_enabled(false);
    assert!(!updater.is_enabled());

    updater.attach(Arc::new(|| {}));
    updater.check();
    updater.check_silent();
    updater.install();
    assert!(!updater.poll());
    assert!(!updater.has_worker(), "disabled attach/check must not spawn a worker");
    assert_eq!(updater.phase(), &UpdatePhase::Idle);
    std::thread::sleep(Duration::from_millis(120));
    assert_eq!(server.request_count(), 0, "no socket was opened");

    // Enable, run a real check (the worker exists and answers), then disable: the link goes and
    // the phase resets, and further checks stay idle.
    updater.set_enabled(true);
    updater.check();
    wait_until(&mut updater, "up to date", |u| {
        matches!(u.phase(), UpdatePhase::UpToDate { .. })
    });
    assert!(updater.has_worker());
    let hits = server.request_count();
    assert_eq!(hits, 1, "the enabled check hit the server once");

    updater.set_enabled(false);
    assert!(!updater.has_worker(), "disabling drops the worker link");
    assert_eq!(updater.phase(), &UpdatePhase::Idle);
    updater.check();
    std::thread::sleep(Duration::from_millis(120));
    assert_eq!(server.request_count(), hits, "no request after disable");
    assert_eq!(updater.phase(), &UpdatePhase::Idle);
}

#[test]
fn silent_check_failure_stays_idle() {
    let server = FakeReleaseServer::start(
        ReleaseManifest {
            version: "0.1.0".to_owned(),
            tag: "v0.1.0".to_owned(),
            published_at: None,
            release_url: None,
            notes: None,
            key_id: None,
            platforms: BTreeMap::new(),
        },
        Vec::new(),
    );
    *server.manifest_status.lock().unwrap() = 503;

    let feed = FeedConfig {
        feed_url: format!("{}/latest.json", server.base()),
        public_key_hex: Some(test_public_key_hex()),
        allow_insecure_local: true,
    };
    let mut updater = Updater::with_feed("0.1.0", feed);
    updater.check_silent();
    std::thread::sleep(Duration::from_millis(80));
    updater.poll();
    assert_eq!(updater.phase(), &UpdatePhase::Idle);

    updater.check();
    wait_until(&mut updater, "manual failure", |u| {
        matches!(u.phase(), UpdatePhase::Failed { .. })
    });
}

#[test]
fn missing_update_public_key_fails_closed() {
    let server = FakeReleaseServer::start(
        ReleaseManifest {
            version: "0.2.0".to_owned(),
            tag: "v0.2.0".to_owned(),
            published_at: None,
            release_url: None,
            notes: None,
            key_id: None,
            platforms: BTreeMap::new(),
        },
        Vec::new(),
    );
    let feed = FeedConfig {
        feed_url: format!("{}/latest.json", server.base()),
        public_key_hex: None,
        allow_insecure_local: true,
    };
    let mut updater = Updater::with_feed("0.1.0", feed);
    updater.check();
    wait_until(&mut updater, "missing key failure", |u| {
        matches!(u.phase(), UpdatePhase::Failed { message, .. }
            if message.contains("public key") || message.contains("MESHLY_UPDATE_PUBKEY"))
    });
    assert_eq!(
        server.request_count(),
        0,
        "a missing update key fails before any network request"
    );
}

#[test]
fn tampered_release_url_is_rejected_by_the_signature() {
    let archive_bytes = build_app_tarball("0.2.0");
    let digest = sha256_hex(&archive_bytes);
    let signing_key = SigningKey::from_bytes(&[42u8; 32]);
    let pub_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let signed_release_url = "https://github.com/wms-why/meshly-desktop/releases/tag/v0.2.0";
    let tampered_release_url = "https://evil.example/meshly-desktop/releases/tag/v0.2.0";
    let sig_hex = hex::encode(
        signing_key
            .sign(&signing_payload(
                "v1",
                "0.2.0",
                "macos-aarch64",
                &digest,
                signed_release_url,
            ))
            .to_bytes(),
    );
    let mut platforms = BTreeMap::new();
    let server = FakeReleaseServer::start(
        ReleaseManifest {
            version: "0.1.0".to_owned(),
            tag: "v0.1.0".to_owned(),
            published_at: None,
            release_url: None,
            notes: None,
            key_id: None,
            platforms: BTreeMap::new(),
        },
        archive_bytes.clone(),
    );
    platforms.insert(
        "macos-aarch64".to_owned(),
        PlatformAsset {
            url: format!("{}/bundle.tar.gz", server.base()),
            sha256: digest,
            size: Some(archive_bytes.len() as u64),
            format: AssetFormat::MacAppTarGz,
            signature: Some(sig_hex),
        },
    );
    server.set_manifest(&ReleaseManifest {
        version: "0.2.0".to_owned(),
        tag: "v0.2.0".to_owned(),
        published_at: None,
        release_url: Some(tampered_release_url.to_owned()),
        notes: None,
        key_id: Some("v1".to_owned()),
        platforms,
    });
    let feed = FeedConfig {
        feed_url: format!("{}/latest.json", server.base()),
        public_key_hex: Some(pub_hex),
        allow_insecure_local: true,
    };
    let target = InstallTarget::Blocked(meshly_updater::InstallBlockReason::Unbundled);
    let mut updater = Updater::with_feed("0.1.0", feed).with_test_target(
        "macos-aarch64",
        target,
        false,
    );
    updater.check();
    wait_until(&mut updater, "release_url tamper failure", |u| {
        matches!(u.phase(), UpdatePhase::Failed { message, .. }
            if message.contains("signature") || message.contains("verification"))
    });
}

#[test]
fn rotating_second_kid_verifies_and_unknown_or_tampered_kid_is_rejected() {
    let archive_bytes = build_app_tarball("0.2.0");
    let digest = sha256_hex(&archive_bytes);
    let active_key = SigningKey::from_bytes(&[55u8; 32]);
    let active_pub = hex::encode(active_key.verifying_key().to_bytes());
    let retiring_key = SigningKey::from_bytes(&[56u8; 32]);
    let retiring_pub = hex::encode(retiring_key.verifying_key().to_bytes());
    let release_url = "https://github.com/wms-why/meshly-desktop/releases/tag/v0.2.0";
    let trust = format!("v1:{retiring_pub},next:{active_pub}");

    let sig_for = |kid: &str| {
        hex::encode(
            active_key
                .sign(&signing_payload(kid, "0.2.0", "macos-aarch64", &digest, release_url))
                .to_bytes(),
        )
    };

    let server = FakeReleaseServer::start(
        ReleaseManifest {
            version: "0.1.0".to_owned(),
            tag: "v0.1.0".to_owned(),
            published_at: None,
            release_url: None,
            notes: None,
            key_id: None,
            platforms: BTreeMap::new(),
        },
        archive_bytes.clone(),
    );
    let asset = PlatformAsset {
        url: format!("{}/bundle.tar.gz", server.base()),
        sha256: digest.clone(),
        size: Some(archive_bytes.len() as u64),
        format: AssetFormat::MacAppTarGz,
        signature: Some(sig_for("next")),
    };
    let mut platforms = BTreeMap::new();
    platforms.insert("macos-aarch64".to_owned(), asset);
    let manifest = |key_id: Option<&str>, signature: String| {
        let mut asset = platforms
            .get("macos-aarch64")
            .expect("asset")
            .clone();
        asset.signature = Some(signature);
        let mut entry = BTreeMap::new();
        entry.insert("macos-aarch64".to_owned(), asset);
        ReleaseManifest {
            version: "0.2.0".to_owned(),
            tag: "v0.2.0".to_owned(),
            published_at: None,
            release_url: Some(release_url.to_owned()),
            notes: None,
            key_id: key_id.map(str::to_owned),
            platforms: entry,
        }
    };

    let feed = FeedConfig {
        feed_url: format!("{}/latest.json", server.base()),
        public_key_hex: Some(trust),
        allow_insecure_local: true,
    };
    let target = InstallTarget::Blocked(meshly_updater::InstallBlockReason::Unbundled);
    let mut updater = Updater::with_feed("0.1.0", feed).with_test_target(
        "macos-aarch64",
        target,
        false,
    );

    // The active (second) configured kid verifies its own manifest.
    server.set_manifest(&manifest(Some("next"), sig_for("next")));
    updater.check();
    wait_until(&mut updater, "active kid available", |u| {
        matches!(u.phase(), UpdatePhase::Available(info) if info.key_id.as_deref() == Some("next"))
    });

    // Swapping key_id to the other trusted kid invalidates the signed payload.
    server.set_manifest(&manifest(Some("v1"), sig_for("next")));
    updater.check();
    wait_until(&mut updater, "key id swap failure", |u| {
        matches!(u.phase(), UpdatePhase::Failed { message, .. }
            if message.contains("signature") || message.contains("verification"))
    });

    // Unknown kid fails closed without trying any other trusted key.
    server.set_manifest(&manifest(Some("future"), sig_for("future")));
    updater.check();
    wait_until(&mut updater, "unknown kid failure", |u| {
        matches!(u.phase(), UpdatePhase::Failed { message, .. }
            if message.contains("unknown update key id"))
    });

    // Malformed kid is a hard error too.
    server.set_manifest(&manifest(Some("Next"), sig_for("Next")));
    updater.check();
    wait_until(&mut updater, "malformed kid failure", |u| {
        matches!(u.phase(), UpdatePhase::Failed { message, .. }
            if message.contains("invalid update key id"))
    });

    // The key id is validated as soon as the manifest is fetched, even when the version is not
    // newer and there is no platform asset to verify.
    server.set_manifest(&ReleaseManifest {
        version: "0.1.0".to_owned(),
        tag: "v0.1.0".to_owned(),
        published_at: None,
        release_url: None,
        notes: None,
        key_id: Some("future".to_owned()),
        platforms: BTreeMap::new(),
    });
    updater.check();
    wait_until(&mut updater, "unknown kid on up-to-date manifest", |u| {
        matches!(u.phase(), UpdatePhase::Failed { message, .. }
            if message.contains("unknown update key id"))
    });
}

#[test]
fn legacy_manifest_without_key_id_verifies_only_with_the_default_key_and_new_payload_needs_kid() {
    let archive_bytes = build_app_tarball("0.2.0");
    let digest = sha256_hex(&archive_bytes);
    let legacy_key = SigningKey::from_bytes(&[61u8; 32]);
    let legacy_pub = hex::encode(legacy_key.verifying_key().to_bytes());
    let other_key = SigningKey::from_bytes(&[62u8; 32]);
    let other_pub = hex::encode(other_key.verifying_key().to_bytes());
    let release_url = "https://github.com/wms-why/meshly-desktop/releases/tag/v0.2.0";

    let legacy_sig = hex::encode(
        legacy_key
            .sign(&legacy_signing_payload(
                "0.2.0",
                "macos-aarch64",
                &digest,
                release_url,
            ))
            .to_bytes(),
    );
    let new_payload_sig = hex::encode(
        legacy_key
            .sign(&signing_payload(
                "v1",
                "0.2.0",
                "macos-aarch64",
                &digest,
                release_url,
            ))
            .to_bytes(),
    );

    let server = FakeReleaseServer::start(
        ReleaseManifest {
            version: "0.1.0".to_owned(),
            tag: "v0.1.0".to_owned(),
            published_at: None,
            release_url: None,
            notes: None,
            key_id: None,
            platforms: BTreeMap::new(),
        },
        archive_bytes.clone(),
    );
    let manifest = |key_id: Option<&str>, signature: String| {
        let mut platforms = BTreeMap::new();
        platforms.insert(
            "macos-aarch64".to_owned(),
            PlatformAsset {
                url: format!("{}/bundle.tar.gz", server.base()),
                sha256: digest.clone(),
                size: Some(archive_bytes.len() as u64),
                format: AssetFormat::MacAppTarGz,
                signature: Some(signature),
            },
        );
        ReleaseManifest {
            version: "0.2.0".to_owned(),
            tag: "v0.2.0".to_owned(),
            published_at: None,
            release_url: Some(release_url.to_owned()),
            notes: None,
            key_id: key_id.map(str::to_owned),
            platforms,
        }
    };
    let target = InstallTarget::Blocked(meshly_updater::InstallBlockReason::Unbundled);

    // Old manifest without key_id is accepted with a bare legacy key (mapped to v1).
    server.set_manifest(&manifest(None, legacy_sig.clone()));
    let feed = FeedConfig {
        feed_url: format!("{}/latest.json", server.base()),
        public_key_hex: Some(legacy_pub.clone()),
        allow_insecure_local: true,
    };
    let mut updater = Updater::with_feed("0.1.0", feed).with_test_target(
        "macos-aarch64",
        target.clone(),
        false,
    );
    updater.check();
    wait_until(&mut updater, "legacy manifest available", |u| {
        matches!(u.phase(), UpdatePhase::Available(_))
    });

    // A new-format signature with key_id stripped fails under legacy verification.
    server.set_manifest(&manifest(None, new_payload_sig));
    updater.check();
    wait_until(&mut updater, "stripped kid failure", |u| {
        matches!(u.phase(), UpdatePhase::Failed { message, .. }
            if message.contains("signature") || message.contains("verification"))
    });

    // An old manifest is rejected when the trust set has no legacy/default v1 entry.
    server.set_manifest(&manifest(None, legacy_sig));
    let non_legacy_feed = FeedConfig {
        feed_url: format!("{}/latest.json", server.base()),
        public_key_hex: Some(format!("next:{other_pub}")),
        allow_insecure_local: true,
    };
    let mut non_legacy = Updater::with_feed("0.1.0", non_legacy_feed).with_test_target(
        "macos-aarch64",
        target,
        false,
    );
    non_legacy.check();
    wait_until(&mut non_legacy, "missing legacy key failure", |u| {
        matches!(u.phase(), UpdatePhase::Failed { message, .. }
            if message.contains("no key_id") && message.contains("legacy"))
    });
}

#[test]
fn malformed_update_key_set_fails_before_any_network_request() {
    let server = FakeReleaseServer::start(
        ReleaseManifest {
            version: "0.1.0".to_owned(),
            tag: "v0.1.0".to_owned(),
            published_at: None,
            release_url: None,
            notes: None,
            key_id: None,
            platforms: BTreeMap::new(),
        },
        Vec::new(),
    );
    let pub_hex = test_public_key_hex();
    for bad in [
        format!("v1:{pub_hex},v1:{pub_hex}"),
        format!("v1:{pub_hex},"),
        format!("BAD:{pub_hex}"),
        format!("v1:{}", &pub_hex[..62]),
        format!("bare-not-a-key,{pub_hex}"),
    ] {
        let feed = FeedConfig {
            feed_url: format!("{}/latest.json", server.base()),
            public_key_hex: Some(bad.clone()),
            allow_insecure_local: true,
        };
        let mut updater = Updater::with_feed("0.1.0", feed);
        updater.check();
        wait_until(&mut updater, "malformed key set failure", |u| {
            matches!(u.phase(), UpdatePhase::Failed { .. })
        });
    }
    assert_eq!(
        server.request_count(),
        0,
        "malformed key sets fail before any network request"
    );
}

fn manifest_cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_meshly-manifest"));
    command
        .env_remove("MESHLY_UPDATE_PUBKEY")
        .env_remove("MESHLY_UPDATE_KEY_ID")
        .env_remove("MESHLY_UPDATE_SIGNING_KEY");
    command
}

#[test]
fn manifest_cli_signs_with_active_key_id_defaults_to_v1_and_verify_uses_the_key_set() {
    let dir = tempfile::tempdir().expect("tempdir");
    let asset = dir.path().join("meshly-linux-x86_64.tar.gz");
    fs::write(&asset, b"payload").unwrap();
    let out = dir.path().join("latest.json");
    let signing_key = SigningKey::from_bytes(&[71u8; 32]);
    let pub_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let other_key = SigningKey::from_bytes(&[72u8; 32]);
    let other_pub = hex::encode(other_key.verifying_key().to_bytes());
    let asset_spec = format!("linux-x86_64:tar-gz:{}", asset.display());

    let generate = |out: &std::path::Path, key_id: Option<&str>| {
        let mut command = manifest_cli();
        command.args([
            "--version",
            "0.2.0",
            "--tag",
            "v0.2.0",
            "--base-url",
            "https://example.invalid/releases/download/v0.2.0",
            "--release-url",
            "https://github.com/wms-why/meshly-desktop/releases/tag/v0.2.0",
            "--asset",
            &asset_spec,
            "--out",
            out.to_str().expect("utf-8 path"),
        ]);
        command.env("MESHLY_UPDATE_SIGNING_KEY", hex::encode([71u8; 32]));
        if let Some(key_id) = key_id {
            command.env("MESHLY_UPDATE_KEY_ID", key_id);
        }
        command
    };

    let output = generate(&out, Some("next")).output().expect("run");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let manifest: ReleaseManifest =
        serde_json::from_str(&fs::read_to_string(&out).unwrap()).unwrap();
    assert_eq!(manifest.key_id.as_deref(), Some("next"));

    let trust = format!("v1:{other_pub},next:{pub_hex}");
    let verify = manifest_cli()
        .args(["--verify", out.to_str().unwrap(), "linux-x86_64"])
        .env("MESHLY_UPDATE_PUBKEY", &trust)
        .output()
        .expect("verify");
    assert!(
        verify.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
    assert!(
        String::from_utf8_lossy(&verify.stdout).contains("key id next"),
        "stdout: {}",
        String::from_utf8_lossy(&verify.stdout)
    );

    let wrong_trust = manifest_cli()
        .args(["--verify", out.to_str().unwrap(), "linux-x86_64"])
        .env("MESHLY_UPDATE_PUBKEY", format!("v1:{other_pub}"))
        .output()
        .expect("verify wrong trust");
    assert!(!wrong_trust.status.success());
    assert!(
        String::from_utf8_lossy(&wrong_trust.stderr).contains("unknown update key id"),
        "stderr: {}",
        String::from_utf8_lossy(&wrong_trust.stderr)
    );

    // Unset MESHLY_UPDATE_KEY_ID defaults to v1.
    let default_out = dir.path().join("default.json");
    let output = generate(&default_out, None).output().expect("run default");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let manifest: ReleaseManifest =
        serde_json::from_str(&fs::read_to_string(&default_out).unwrap()).unwrap();
    assert_eq!(manifest.key_id.as_deref(), Some("v1"));
}

#[test]
fn manifest_cli_rejects_empty_or_invalid_key_id_before_writing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let asset = dir.path().join("meshly-linux-x86_64.tar.gz");
    fs::write(&asset, b"payload").unwrap();
    let asset_spec = format!("linux-x86_64:tar-gz:{}", asset.display());
    for (index, bad_key_id) in ["", "BAD", "v1,v2", &"a".repeat(33)]
        .into_iter()
        .enumerate()
    {
        let out = dir.path().join(format!("bad-{index}.json"));
        let output = manifest_cli()
            .args([
                "--version",
                "0.2.0",
                "--tag",
                "v0.2.0",
                "--base-url",
                "https://example.invalid/releases/download/v0.2.0",
                "--asset",
                &asset_spec,
                "--out",
                out.to_str().unwrap(),
            ])
            .env("MESHLY_UPDATE_SIGNING_KEY", hex::encode([73u8; 32]))
            .env("MESHLY_UPDATE_KEY_ID", bad_key_id)
            .output()
            .expect("run");
        assert!(
            !output.status.success(),
            "key id {bad_key_id:?} must fail"
        );
        assert!(!out.exists(), "failed signing must not write a manifest");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("MESHLY_UPDATE_KEY_ID"),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[cfg(unix)]
#[test]
fn manifest_cli_keygen_mentions_key_id_and_emits_a_parseable_trust_entry() {
    let output = manifest_cli()
        .arg("--keygen")
        .env("MESHLY_UPDATE_KEY_ID", "next")
        .output()
        .expect("keygen");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut values = BTreeMap::new();
    for line in stdout.lines() {
        if let Some((key, value)) = line.split_once('=') {
            values.insert(key.to_owned(), value.to_owned());
        }
    }
    assert_eq!(values.get("MESHLY_UPDATE_KEY_ID").map(String::as_str), Some("next"));
    let trust = values.get("MESHLY_UPDATE_PUBKEY").expect("pubkey line");
    assert!(trust.starts_with("next:"), "{trust}");
    parse_trusted_keys(Some(trust)).expect("keygen trust entry parses with the runtime parser");
    let secret = values
        .get("MESHLY_UPDATE_SIGNING_KEY")
        .expect("signing key line");
    assert_eq!(secret.len(), 64);
    assert!(secret.bytes().all(|b| b.is_ascii_hexdigit()));
}
