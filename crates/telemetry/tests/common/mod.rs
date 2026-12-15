#![allow(dead_code)] // each test binary uses a different subset of these helpers

//! End-to-end tests for `meshly-telemetry` against a real loopback HTTP server: the envelope,
//! batching, dedupe, caps, usage flush/reset, drop-on-failure, opt-out, and the leak assertions.
//!
//! No external network: the server is a raw `127.0.0.1:0` TCP listener that records each request.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use meshly_telemetry::{AppInfo, Options, Telemetry};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// One recorded request: its head and its body.
#[derive(Clone, Debug)]
pub struct Recorded {
    pub head: String,
    pub body: String,
}

pub struct FakeIngest {
    pub base_url: String,
    requests: Arc<Mutex<Vec<Recorded>>>,
    status: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
}

impl FakeIngest {
    pub fn start() -> FakeIngest {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let status = Arc::new(AtomicUsize::new(204));
        let stop = Arc::new(AtomicBool::new(false));
        let (addr_tx, addr_rx) = std::sync::mpsc::channel();

        let recorded = Arc::clone(&requests);
        let code = Arc::clone(&status);
        let flag = Arc::clone(&stop);
        std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().expect("server runtime");
            rt.block_on(async move {
                let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
                let addr = listener.local_addr().expect("addr").to_string();
                let _ = addr_tx.send(addr);
                while !flag.load(Ordering::Relaxed) {
                    if let Ok(Ok((mut stream, _))) =
                        tokio::time::timeout(Duration::from_millis(20), listener.accept()).await
                    {
                        let recorded = Arc::clone(&recorded);
                        let code = Arc::clone(&code);
                        tokio::spawn(async move {
                            let mut buffer = vec![0u8; 64 * 1024];
                            let mut filled = 0;
                            let (head_len, body_len) = loop {
                                let read = match stream.read(&mut buffer[filled..]).await {
                                    Ok(0) => break (0, 0),
                                    Ok(read) => read,
                                    Err(_) => break (0, 0),
                                };
                                filled += read;
                                let text = String::from_utf8_lossy(&buffer[..filled]).into_owned();
                                if let Some(split) = text.find("\r\n\r\n") {
                                    let head = &text[..split];
                                    let length = head
                                        .lines()
                                        .find_map(|line| {
                                            let (name, value) = line.split_once(':')?;
                                            name.eq_ignore_ascii_case("content-length")
                                                .then(|| value.trim().parse::<usize>().ok())
                                                .flatten()
                                        })
                                        .unwrap_or(0);
                                    if filled >= split + 4 + length {
                                        break (split, length);
                                    }
                                }
                                if filled == buffer.len() {
                                    break (0, 0);
                                }
                            };
                            let text = String::from_utf8_lossy(&buffer[..filled]).into_owned();
                            if head_len == 0 {
                                return;
                            }
                            let head = text[..head_len].to_owned();
                            let body = text[head_len + 4..head_len + 4 + body_len].to_owned();
                            recorded.lock().unwrap().push(Recorded { head, body });
                            let status = code.load(Ordering::Relaxed);
                            let reason = if status == 204 { "No Content" } else { "Server Error" };
                            let response = format!(
                                "HTTP/1.1 {status} {reason}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                            );
                            let _ = stream.write_all(response.as_bytes()).await;
                            let _ = stream.shutdown().await;
                        });
                    }
                }
            });
        });

        let addr = addr_rx.recv().expect("server addr");
        FakeIngest {
            base_url: format!("http://{addr}"),
            requests,
            status,
            stop,
        }
    }

    pub fn set_status(&self, status: usize) {
        self.status.store(status, Ordering::Relaxed);
    }

    pub fn bodies(&self) -> Vec<Value> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .map(|request| serde_json::from_str(&request.body).expect("a JSON payload"))
            .collect()
    }

    pub fn requests(&self) -> Vec<Recorded> {
        self.requests.lock().unwrap().clone()
    }

    /// Waits until at least `count` requests have landed (the worker's tick is asynchronous).
    pub fn wait_for(&self, count: usize) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if self.requests.lock().unwrap().len() >= count {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }
}

impl Drop for FakeIngest {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

pub fn app() -> AppInfo {
    AppInfo {
        version: "0.1.0".to_owned(),
        os: "macos".to_owned(),
        arch: "aarch64".to_owned(),
    }
}

/// Small intervals so a test never sleeps for the production 30 s / 5 min.
pub fn options(server: &FakeIngest) -> Options {
    Options {
        base_url: server.base_url.clone(),
        flush_events: 20,
        flush_interval: Duration::from_millis(150),
        usage_interval: Duration::from_millis(250),
        request_timeout: Duration::from_secs(2),
        ..Options::default()
    }
}

pub fn telemetry(server: &FakeIngest) -> Telemetry {
    let mut telemetry = Telemetry::new(app(), options(server));
    telemetry.install(Some("11111111-2222-4333-8444-555555555555".to_owned()));
    telemetry.session();
    telemetry
}

/// Registers a test-local crash-log sink. Production registers `meshly-store`'s writer instead;
/// this keeps telemetry's own panic tests off the developer's config directory.
pub fn install_test_crash_sink(crash_dir: &std::path::Path) {
    use std::io::Write as _;
    use std::sync::OnceLock;

    static DIR: OnceLock<std::path::PathBuf> = OnceLock::new();
    let _ = DIR.set(crash_dir.to_path_buf());
    fn sink(message: &str, location: &str, thread: &str) {
        let Some(dir) = DIR.get() else {
            return;
        };
        let _ = std::fs::create_dir_all(dir);
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("crash.log"))
        {
            let _ = writeln!(file, "thread={thread} location={location} message={message}");
        }
    }
    meshly_telemetry::set_crash_record_sink(sink);
}
