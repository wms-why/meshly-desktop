//! In-process control-plane tests for the desktop engine's config-edit adapter.
//!
//! A fake server bound on a loopback UDP socket speaks the real control frames, so the engine
//! drives its normal embedded client loop against it: capability gating on `Hello`, the initial
//! `ConfigEditState`, a server-opened `ConfigEditRequest`, and an initiator `ConfigEdit`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use iroh::endpoint::{Connection, presets};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{Endpoint, SecretKey};
use meshly_core_common::alpn::alpn_control;
use meshly_core_common::protocol::{
    ConfigEditRequest, ConfigEditResult, DiscoverOk, Frame, HelloOk, PeerInfo,
};
use tokio::io::AsyncWriteExt;

use meshly_engine::{
    ConfigEditErrorKind, ConfigEditResponse as EngineResponse, Engine, EngineConfig, Phase,
    ServerTarget, Services, node_id,
};

#[derive(Debug)]
struct MockServer {
    hellos: Arc<Mutex<Vec<Vec<String>>>>,
    states: Arc<Mutex<Vec<(bool, u64)>>>,
    edits: Arc<Mutex<Vec<(String, u64)>>>,
    discovers: Arc<AtomicUsize>,
    conn: Arc<Mutex<Option<Connection>>>,
}

impl ProtocolHandler for MockServer {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        *self.conn.lock().expect("conn") = Some(conn.clone());
        loop {
            let (mut send, mut recv) = match conn.accept_bi().await {
                Ok(pair) => pair,
                Err(_) => return Ok(()),
            };
            let frame = match Frame::read_from(&mut recv).await {
                Ok(frame) => frame,
                Err(_) => {
                    let _ = send.shutdown().await;
                    continue;
                }
            };
            let reply = match frame {
                Frame::Hello(hello) => {
                    self.hellos
                        .lock()
                        .expect("hellos")
                        .push(hello.capabilities.clone());
                    Some(Frame::HelloOk(HelloOk {
                        session_id: 1,
                        capabilities: vec!["discover".to_owned(), "config-edit".to_owned()],
                        authenticated: Some(true),
                    }))
                }
                Frame::Heartbeat => Some(Frame::Heartbeat),
                Frame::ConfigEditState(state) => {
                    self.states
                        .lock()
                        .expect("states")
                        .push((state.editable, state.revision));
                    None
                }
                Frame::Discover(_) => {
                    self.discovers.fetch_add(1, Ordering::AcqRel);
                    Some(Frame::DiscoverOk(DiscoverOk {
                        peers: vec![PeerInfo {
                            node_id: "c".repeat(64),
                            label: "editable-peer".to_owned(),
                            services: Vec::new(),
                            config_editable: true,
                            config_revision: Some(9),
                        }],
                    }))
                }
                Frame::ConfigEdit(edit) => {
                    self.edits
                        .lock()
                        .expect("edits")
                        .push((edit.request_id.clone(), edit.base_revision));
                    Some(Frame::ConfigEditResult(ConfigEditResult {
                        request_id: edit.request_id,
                        ok: true,
                        new_revision: edit.base_revision.checked_add(1),
                        error: None,
                    }))
                }
                Frame::ConfigEditResponse(_) => None,
                _ => None,
            };
            if let Some(reply) = reply {
                let _ = reply.write_to(&mut send).await;
            }
            let _ = send.shutdown().await;
        }
    }

    async fn shutdown(&self) {}
}

struct RunningServer {
    _server_node_id: String,
    socket: String,
    stop: Option<mpsc::Sender<()>>,
    join: Option<std::thread::JoinHandle<()>>,
    hellos: Arc<Mutex<Vec<Vec<String>>>>,
    states: Arc<Mutex<Vec<(bool, u64)>>>,
    edits: Arc<Mutex<Vec<(String, u64)>>>,
    discovers: Arc<AtomicUsize>,
    conn: Arc<Mutex<Option<Connection>>>,
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn start_server() -> RunningServer {
    let (ready_tx, ready_rx) = mpsc::channel();
    let (stop_tx, stop_rx) = mpsc::channel::<()>();
    let hellos = Arc::new(Mutex::new(Vec::new()));
    let states = Arc::new(Mutex::new(Vec::new()));
    let edits = Arc::new(Mutex::new(Vec::new()));
    let discovers = Arc::new(AtomicUsize::new(0));
    let conn = Arc::new(Mutex::new(None));
    let handler = MockServer {
        hellos: Arc::clone(&hellos),
        states: Arc::clone(&states),
        edits: Arc::clone(&edits),
        discovers: Arc::clone(&discovers),
        conn: Arc::clone(&conn),
    };
    let join = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("server runtime");
        runtime.block_on(async move {
            let endpoint = Endpoint::builder(presets::Minimal)
                .secret_key(SecretKey::generate())
                .bind()
                .await
                .expect("bind mock server");
            let server_node_id = endpoint.id().to_string();
            let bound = endpoint
                .bound_sockets()
                .into_iter()
                .next()
                .expect("bound socket");
            let socket = format!("127.0.0.1:{}", bound.port());
            let router = Router::builder(endpoint.clone())
                .accept(alpn_control(), handler)
                .spawn();
            let _ = ready_tx.send((server_node_id, socket));
            let _ = tokio::task::spawn_blocking(move || {
                let _ = stop_rx.recv();
            })
            .await;
            router.shutdown().await.ok();
            endpoint.close().await;
        });
    });
    let (server_node_id, socket) = ready_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("server ready");
    RunningServer {
        _server_node_id: server_node_id,
        socket,
        stop: Some(stop_tx),
        join: Some(join),
        hellos,
        states,
        edits,
        discovers,
        conn,
    }
}

fn temp_identity(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "meshly-engine-cfg-edit-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("identity dir");
    let path = dir.join("identity.key");
    node_id(Some(&path)).expect("identity");
    path
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if done() {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn server_target(server: &RunningServer) -> ServerTarget {
    ServerTarget::SelfHosted {
        url: None,
        node_id: Some(server._server_node_id.clone()),
        addrs: vec![server.socket.clone()],
        relay_url: None,
    }
}

#[test]
fn target_advertises_only_when_installed_and_answers_forwarded_requests() {
    let server = start_server();
    let mut engine = Engine::new();
    engine.configure(EngineConfig {
        identity_path: Some(temp_identity("no-handler")),
        server: server_target(&server),
        group_token: Some("group-token".to_owned()),
        offline: false,
        services: Services::default(),
        ..EngineConfig::default()
    });
    engine.start();
    wait_until("first hello", || {
        !server.hellos.lock().expect("hellos").is_empty()
    });
    {
        let hellos = server.hellos.lock().expect("hellos");
        assert!(
            !hellos[0].iter().any(|cap| cap == "config-edit"),
            "without a handler the client must not advertise config-edit: {:?}",
            hellos[0]
        );
    }
    engine.stop();
    assert!(engine.wait_settled(Duration::from_secs(10)));
    drop(server);

    let server = start_server();
    let mut engine = Engine::new();
    engine.install_config_edit_handler();
    engine.set_config_edit_state(true, 7);
    engine.configure(EngineConfig {
        identity_path: Some(temp_identity("with-handler")),
        server: server_target(&server),
        group_token: Some("group-token".to_owned()),
        offline: false,
        services: Services::default(),
        ..EngineConfig::default()
    });
    engine.start();
    wait_until("handler hello", || {
        !server.hellos.lock().expect("hellos").is_empty()
    });
    wait_until("config-edit state", || {
        server.states.lock().expect("states").contains(&(true, 7))
    });
    {
        let hellos = server.hellos.lock().expect("hellos");
        assert!(
            hellos[0].iter().any(|cap| cap == "config-edit"),
            "installed handler advertises config-edit: {:?}",
            hellos[0]
        );
    }

    // Server-opened request: engine forwards it as an owned event and sends the app answer back.
    let conn = server
        .conn
        .lock()
        .expect("conn")
        .clone()
        .expect("connection");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("client test runtime");
    runtime.block_on(async {
        let (mut send, mut recv) = conn.open_bi().await.expect("open request stream");
        Frame::ConfigEditRequest(ConfigEditRequest {
            from_node_id: "a".repeat(64),
            request_id: "srv-1".to_owned(),
            base_revision: 7,
            payload: serde_json::json!({
                "schemaVersion": 1,
                "ops": [{"op": "delete", "table": "ssh", "name": "old"}]
            }),
        })
        .write_to(&mut send)
        .await
        .expect("write request");
        let _ = send.shutdown().await;
        // The engine handles the dispatch in its own runtime; wait for the app event.
        let deadline = Instant::now() + Duration::from_secs(10);
        let request = loop {
            engine.poll();
            if let Some(request) = engine.take_config_edit_requests().into_iter().next() {
                break request;
            }
            assert!(Instant::now() < deadline, "request never reached the app");
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        assert_eq!(request.request_id, "srv-1");
        assert_eq!(request.base_revision, 7);
        assert_eq!(request.actor_node_id, "a".repeat(64));
        assert!(engine.respond_config_edit("srv-1", EngineResponse::ok(8),));
        let response = tokio::time::timeout(Duration::from_secs(10), Frame::read_from(&mut recv))
            .await
            .expect("response timeout")
            .expect("response frame");
        match response {
            Frame::ConfigEditResponse(response) => {
                assert!(response.ok);
                assert_eq!(response.new_revision, Some(8));
            }
            other => panic!("expected ConfigEditResponse, got {other:?}"),
        }
    });

    // State update on switch/revision change is pushed over the live session.
    engine.set_config_edit_state(false, 8);
    wait_until("state update", || {
        server.states.lock().expect("states").contains(&(false, 8))
    });
    engine.stop();
    assert!(engine.wait_settled(Duration::from_secs(10)));
    assert!(matches!(engine.phase(), Phase::Stopped));
}

#[test]
fn initiator_sends_config_edit_over_the_live_control_session() {
    let server = start_server();
    let mut engine = Engine::new();
    engine.configure(EngineConfig {
        identity_path: Some(temp_identity("initiator")),
        server: server_target(&server),
        group_token: Some("group-token".to_owned()),
        offline: false,
        services: Services::default(),
        ..EngineConfig::default()
    });
    engine.start();
    wait_until("registered", || {
        engine.poll();
        engine.status().control.phase == meshly_engine::ControlPhase::Registered
    });
    // Refreshed peer status (including the config-edit advertisement) reaches the engine.
    wait_until("discovered editable peer", || {
        engine.poll();
        engine.status().groups.get("default").is_some_and(|group| {
            group.peers.iter().any(|peer| {
                peer.node_id == "c".repeat(64)
                    && peer.config_editable
                    && peer.config_revision == Some(9)
            })
        })
    });
    let before_refresh = server.discovers.load(Ordering::Acquire);
    assert!(engine.refresh_peers(None));
    wait_until("peer refresh command", || {
        engine.poll();
        server.discovers.load(Ordering::Acquire) > before_refresh
    });

    let payload = serde_json::json!({
        "schemaVersion": 1,
        "ops": [{"op": "delete", "table": "ssh", "name": "old"}]
    })
    .to_string();
    assert!(engine.config_edit("default", "b".repeat(64), "ui-1", 3, payload));
    let deadline = Instant::now() + Duration::from_secs(10);
    let result = loop {
        engine.poll();
        if let Some(result) = engine.take_config_edit_results().into_iter().next() {
            break result;
        }
        assert!(Instant::now() < deadline, "outbound edit never answered");
        std::thread::sleep(Duration::from_millis(5));
    };
    assert!(result.ok, "{result:?}");
    assert_eq!(result.request_id, "ui-1");
    assert_eq!(result.new_revision, Some(4));
    assert!(
        server
            .edits
            .lock()
            .expect("edits")
            .contains(&("ui-1".to_owned(), 3))
    );
    assert!(!matches!(
        result.error,
        Some(error) if error.kind == ConfigEditErrorKind::TargetOffline
    ));
    engine.stop();
    assert!(engine.wait_settled(Duration::from_secs(10)));
}
