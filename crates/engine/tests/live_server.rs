//! M2's live-status evidence: two engines against a **real** `meshly-core-server`.
//!
//! Ignored by default — it needs a server binary and a few seconds of real networking:
//!
//! ```sh
//! cargo build --manifest-path ../meshly-core/Cargo.toml -p meshly-core-server
//! cargo test -p meshly-engine --test live_server -- --ignored --nocapture
//! ```
//!
//! The server binary defaults to `<workspace>/../meshly-core/target/debug/meshly-core-server`;
//! set `MESHLY_CORE_SERVER` to point somewhere else.
//!
//! What it proves, without a single fake:
//!
//! * a provider engine publishes a local TCP listener (`[[expose]]`),
//! * a consumer engine consumes it by service name (`[[consume]]`),
//! * the consumer's status reaches `Live` with transport `direct`,
//! * the port `ConsumerStatus::local_port` reports really accepts a connection, and the bytes
//!   that arrive are the ones the provider's listener wrote.
//!
//! Both engines run through this crate's own `Engine` handle — the same path the app drives — so
//! the status the Services rows draw is the status this test asserts on.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use meshly_engine::{
    ConsumeRow, ConsumerPhase, ControlPhase, Engine, EngineConfig, ExposeRow, ServerTarget,
    Services, Transport,
};

const SERVICE: &str = "live-test";
const SECRET: &str = "live-test-secret";
const GROUP_TOKEN: &str = "live-test-group-token";

fn work_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("meshly-live-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("work dir");
    dir
}

fn server_binary() -> PathBuf {
    // A test binary runs with its own crate's manifest directory as cwd, so a path relative to the
    // workspace root does not resolve here; anchor the default on this crate instead.
    PathBuf::from(std::env::var("MESHLY_CORE_SERVER").unwrap_or_else(|_| {
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../meshly-core/target/debug/meshly-core-server"
        )
        .to_owned()
    }))
}

/// A local TCP service the provider publishes: it answers one line with a fixed reply.
fn spawn_backend() -> (u16, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("backend listener");
    let port = listener.local_addr().expect("backend addr").port();
    let handle = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buffer = [0u8; 32];
            if stream.read(&mut buffer).is_ok() {
                let _ = stream.write_all(b"pong");
                let _ = stream.flush();
            }
        }
    });
    (port, handle)
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

// The child is killed and waited for in `Server`'s `Drop`; clippy cannot see through the wrapper.
#[allow(clippy::zombie_processes)]
fn start_server(dir: &Path) -> (Server, String) {
    let identity = dir.join("server.key");
    let config = dir.join("server.toml");
    std::fs::write(
        &config,
        format!(
            "[common]\nidentity_path = {:?}\n\n[common.logging]\nlevel = \"info\"\n\n[[group]]\nname = \"live\"\ngroup_token = {GROUP_TOKEN:?}\n\n[heartbeat]\ninterval_secs = 30\ntimeout_secs = 90\n",
            identity.display().to_string()
        ),
    )
    .expect("write server.toml");

    let mut child = Command::new(server_binary())
        .arg("--config")
        .arg(&config)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn meshly-core-server");

    // The server announces its own NodeID ("… node id: <64 hex>") once its identity is ready.
    // Reading it from the process rather than from the key file avoids racing the first write.
    // The tracing log goes to stdout and the announcement to stderr, so both are scanned.
    let announced = Arc::new(Mutex::new(None::<String>));
    let log = server_log();
    for stream in [
        child
            .stdout
            .take()
            .map(Stream::Out)
            .expect("the server's stdout"),
        child
            .stderr
            .take()
            .map(Stream::Err)
            .expect("the server's stderr"),
    ] {
        let sink = Arc::clone(&announced);
        let lines = Arc::clone(&log);
        std::thread::spawn(move || {
            use std::io::{BufRead, BufReader};
            let reader: Box<dyn std::io::Read + Send> = match stream {
                Stream::Out(out) => Box::new(out),
                Stream::Err(err) => Box::new(err),
            };
            for line in BufReader::new(reader).lines().map_while(Result::ok) {
                if let Ok(mut text) = lines.lock() {
                    text.push_str(&line);
                    text.push('\n');
                }
                if let Some((_, node)) = line.rsplit_once("node id: ")
                    && node.trim().len() == 64
                    && let Ok(mut slot) = sink.lock()
                {
                    *slot = Some(node.trim().to_owned());
                }
            }
        });
    }

    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(node) = announced.lock().ok().and_then(|slot| slot.clone()) {
            return (Server(child), node);
        }
        assert!(
            Instant::now() < deadline,
            "the server never announced its NodeID:\n{}",
            log.lock().map(|text| text.clone()).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Every line the spawned server wrote, for a failure message.
static SERVER_LOG: std::sync::OnceLock<Arc<Mutex<String>>> = std::sync::OnceLock::new();

fn server_log() -> Arc<Mutex<String>> {
    Arc::clone(SERVER_LOG.get_or_init(|| Arc::new(Mutex::new(String::new()))))
}

enum Stream {
    Out(std::process::ChildStdout),
    Err(std::process::ChildStderr),
}

/// The control plane a live server names: identity-only self-hosted, plus the legacy group token
/// every client in this test's group shares.
fn server(server_node_id: &str) -> ServerTarget {
    ServerTarget::SelfHosted {
        url: None,
        node_id: Some(server_node_id.to_owned()),
        addrs: Vec::new(),
        relay_url: None,
    }
}

fn wait_registered(engine: &mut Engine, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        engine.poll();
        if engine.status().control.phase == ControlPhase::Registered {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{what} never registered: {:?}\n--- server log ---\n{}",
            engine.status(),
            server_log()
                .lock()
                .map(|text| text.clone())
                .unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
#[ignore = "needs a meshly-core-server binary; see the module docs for the command"]
fn a_consumer_reaches_live_over_a_direct_path_and_its_port_accepts_a_connection() {
    let dir = work_dir();
    let (_server, server_node_id) = start_server(&dir);
    println!("server node id: {server_node_id}");
    let (backend_port, backend) = spawn_backend();

    // The provider publishes the backend listener.
    let mut provider = Engine::new();
    provider.configure(EngineConfig {
        identity_path: Some(dir.join("provider.key")),
        server: server(&server_node_id),
        group_token: Some(GROUP_TOKEN.to_owned()),
        offline: false,
        groups: Vec::new(),
        auth_token: None,
        services: Services {
            expose: vec![ExposeRow {
                name: SERVICE.to_owned(),
                local_addr: format!("127.0.0.1:{backend_port}"),
                shared_secret: SECRET.to_owned(),
                groups: Vec::new(),
                uuid: None,
            }],
            ..Services::default()
        },
    });
    provider.start();
    wait_registered(&mut provider, "the provider");

    // The consumer consumes it by name, asking the OS for a port.
    let mut consumer = Engine::new();
    consumer.configure(EngineConfig {
        identity_path: Some(dir.join("consumer.key")),
        server: server(&server_node_id),
        group_token: Some(GROUP_TOKEN.to_owned()),
        offline: false,
        groups: Vec::new(),
        auth_token: None,
        services: Services {
            consume: vec![ConsumeRow {
                name: SERVICE.to_owned(),
                local_bind: "127.0.0.1:0".to_owned(),
                shared_secret: SECRET.to_owned(),
                group: None,
            }],
            ..Services::default()
        },
    });
    consumer.start();
    wait_registered(&mut consumer, "the consumer");

    // The consumer is lazy: it binds its local listener first and only dials the provider when a
    // connection arrives. So the bound port comes from the status, and the dial is what the
    // connection below triggers.
    let deadline = Instant::now() + Duration::from_secs(60);
    let port = loop {
        consumer.poll();
        if let Some(port) = consumer
            .status()
            .consumers
            .get(SERVICE)
            .and_then(|row| row.local_port)
        {
            break port;
        }
        assert!(
            Instant::now() < deadline,
            "the consumer never bound a port: {:?}",
            consumer.status()
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_ne!(
        port, 0,
        "the engine reports the port it actually bound, not the one asked for"
    );

    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect to the bound port");
    stream.write_all(b"ping").expect("write");

    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        consumer.poll();
        let row = consumer
            .status()
            .consumers
            .get(SERVICE)
            .cloned()
            .unwrap_or_default();
        if row.phase == ConsumerPhase::Live {
            assert_eq!(
                row.transport,
                Some(Transport::Direct),
                "a loopback tunnel takes the direct path: {row:?}"
            );
            let mut answer = [0u8; 4];
            stream.read_exact(&mut answer).expect("read");
            assert_eq!(&answer, b"pong", "the tunnel carries the provider's bytes");
            println!(
                "live: service={SERVICE} phase={:?} transport={:?} bound=127.0.0.1:{port} echo=pong",
                row.phase, row.transport
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the consumer never went live: {:?}\n--- server log ---\n{}",
            consumer.status(),
            server_log()
                .lock()
                .map(|text| text.clone())
                .unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    consumer.stop();
    assert!(consumer.wait_settled(Duration::from_secs(30)));
    provider.stop();
    assert!(provider.wait_settled(Duration::from_secs(30)));
    backend.join().expect("the backend thread");
}
