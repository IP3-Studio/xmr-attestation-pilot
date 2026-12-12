//! Fake child programs for the supervision tests (`tests/supervision.rs`):
//! one binary that plays a long-running child of `xmr-pilot`, chosen by
//! `FAKE_CHILD_ROLE`, else by the name it was started as (`argv[0]`, so a
//! symlink named `xmr-observer` or `sequencer_service` plays that program).
//!
//! - `xmr-observer serve --data DIR`: takes `DIR/observer.lock` as the real
//!   observer does, starts a stand-in wallet RPC in its own process group
//!   (pid in `DIR/grandchild.pid`), prints the ready line, and, when
//!   `DIR/fake-child.json` gives an `api_port`, serves `POST /v1/shutdown`
//!   over TLS 1.3 with the certificate in `DIR/fake-api.cert.der` (key
//!   `fake-api.key.der`). With `"exit_on_shutdown": true` it stops its wallet
//!   RPC and exits after answering; otherwise it answers and ignores the
//!   request. `"ignore_term": true` ignores SIGTERM too. `"no_ready": true`
//!   never prints the ready line (a slow start).
//! - `monerod`, `sequencer_service`, `sleeper`: wait until killed.
//!   `FAKE_CHILD_IGNORE_TERM=1` ignores SIGTERM.
//! - `orphan PROGRAM ARGS…`: starts this binary as `PROGRAM ARGS…` (role
//!   `cli`) in a new process group, prints its pid and exits at once, so the
//!   new process is reparented to launchd (ppid 1), as a crash leaves a CLI.
//! - `cli` (any other name, for example `xmr-lez-admin`): starts a `wallet`
//!   stand-in in its own process group (as LEZ's tools run `wallet`) and
//!   waits until killed.
//!
//! Every role exits by itself after `FAKE_CHILD_MAX_S` seconds (default
//! 60), so a failed test never leaves one running for long. Nothing here
//! listens anywhere but 127.0.0.1.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let name = Path::new(&args[0]).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let role = std::env::var("FAKE_CHILD_ROLE").unwrap_or(name);
    if std::env::var("FAKE_CHILD_IGNORE_TERM").as_deref() == Ok("1") {
        ignore_term();
    }
    match role.as_str() {
        "xmr-observer" => observer(&args[1..]),
        "monerod" | "sequencer_service" | "sleeper" | "wallet" | "fake-wallet-rpc" => wait_forever(),
        "orphan" => orphan(&args[1..]),
        _ => cli(),
    }
}

fn max_life() -> Duration {
    Duration::from_secs(std::env::var("FAKE_CHILD_MAX_S").ok().and_then(|s| s.parse().ok()).unwrap_or(60))
}

fn wait_forever() -> ! {
    let end = Instant::now() + max_life();
    while Instant::now() < end {
        thread::sleep(Duration::from_millis(200));
    }
    std::process::exit(0)
}

fn ignore_term() {
    // SAFETY: setting a signal's disposition to SIG_IGN has no handler code.
    unsafe {
        libc::signal(libc::SIGTERM, libc::SIG_IGN);
    }
}

fn me() -> PathBuf {
    std::env::current_exe().expect("own path")
}

/// Start this binary as `arg0` with `role`, in this process's group.
fn spawn_role(arg0: &str, role: &str) -> std::process::Child {
    Command::new(me())
        .arg0(arg0)
        .env("FAKE_CHILD_ROLE", role)
        .env_remove("FAKE_CHILD_IGNORE_TERM")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn")
}

fn orphan(rest: &[String]) {
    let (program, args) = rest.split_first().expect("orphan PROGRAM ARGS…");
    let child = Command::new(me())
        .arg0(program)
        .args(args)
        .env("FAKE_CHILD_ROLE", "cli")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .expect("spawn");
    println!("{}", child.id());
    // Exit without waiting: the child is reparented to launchd.
    std::process::exit(0)
}

fn cli() {
    let _wallet = spawn_role("wallet", "wallet");
    wait_forever()
}

fn observer(rest: &[String]) {
    let dir = match rest {
        [serve, data, dir, ..] if serve == "serve" && data == "--data" => PathBuf::from(dir),
        _ => {
            eprintln!("usage: xmr-observer serve --data DIR");
            std::process::exit(2)
        }
    };
    let cfg: serde_json::Value =
        fs::read(dir.join("fake-child.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(serde_json::Value::Null);
    if cfg["ignore_term"].as_bool() == Some(true) {
        ignore_term();
    }
    let lock = fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("observer.lock")).expect("observer.lock");
    lock.try_lock().expect("observer.lock is held");
    let mut wallet = spawn_role("fake-wallet-rpc", "sleeper");
    fs::write(dir.join("grandchild.pid"), format!("{}\n", wallet.id())).expect("grandchild.pid");
    let id = dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    if cfg["no_ready"].as_bool() == Some(true) {
        // A slow start (fix-pilot, review-pilot H3): never ready.
        wait_forever()
    }
    if let Some(port) = cfg["api_port"].as_u64().and_then(|p| u16::try_from(p).ok()) {
        let listener = TcpListener::bind(("127.0.0.1", port)).expect("api port");
        let tls = server_config(&dir);
        let exit_on_shutdown = cfg["exit_on_shutdown"].as_bool() == Some(true);
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        thread::spawn(move || {
            for sock in listener.incoming().flatten() {
                let (tls, tx) = (tls.clone(), tx.clone());
                thread::spawn(move || {
                    if serve_one(sock, tls) && exit_on_shutdown {
                        let _ = tx.send(());
                    }
                });
            }
        });
        println!("{}", serde_json::json!({"event": "ready", "observer_id": id}));
        let _ = std::io::stdout().flush();
        let end = Instant::now() + max_life();
        while Instant::now() < end {
            if rx.recv_timeout(Duration::from_millis(200)).is_ok() {
                // As the real observer: stop its wallet RPC, then exit.
                let _ = wallet.kill();
                let _ = wallet.wait();
                std::process::exit(0);
            }
        }
        std::process::exit(0);
    }
    println!("{}", serde_json::json!({"event": "ready", "observer_id": id}));
    let _ = std::io::stdout().flush();
    wait_forever()
}

fn server_config(dir: &Path) -> Arc<rustls::ServerConfig> {
    let cert = fs::read(dir.join("fake-api.cert.der")).expect("fake-api.cert.der");
    let key = fs::read(dir.join("fake-api.key.der")).expect("fake-api.key.der");
    // The pilot's client offers ring's TLS 1.3 suites (`xmr_monero::tls`).
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(vec![cert.into()], rustls::pki_types::PrivateKeyDer::Pkcs8(key.into()))
            .expect("certificate"),
    )
}

/// Answer one request with 200 `{}`; true if it was `POST /v1/shutdown`.
fn serve_one(sock: std::net::TcpStream, tls: Arc<rustls::ServerConfig>) -> bool {
    let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
    let Ok(conn) = rustls::ServerConnection::new(tls) else { return false };
    let mut s = rustls::StreamOwned::new(conn, sock);
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => return false,
            Ok(n) => head.extend_from_slice(&buf[..n]),
        }
    }
    let shutdown = head.starts_with(b"POST /v1/shutdown ");
    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
    s.conn.send_close_notify();
    let _ = s.flush();
    shutdown
}
