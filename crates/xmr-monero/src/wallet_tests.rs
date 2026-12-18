//! The wallet RPC's pinned TLS, against the official `monero-wallet-rpc`
//! v0.18.5.5 and against impostor listeners on its port (review finding
//! C-PLENS-1); the start's deadline (WALLET-V1), the stop signal
//! (WALLET-V2) and the arguments a restarted observer recognises
//! (WALLET-V3).
//!
//! The tests without an `e2e_` prefix bind no port and run by default. The
//! others bind 127.0.0.1 ports 47901 to 47908 and 19200 and start the binary
//! (`XMR_WALLET_RPC_BINARY`, or the one in this tree's `tools/`), so they
//! are ignored; run them outside the sandbox with
//! `cargo test -p xmr-monero wallet::tests -- --ignored --nocapture --test-threads 1`.

use std::io::{BufRead, BufReader, Read};
use std::net::{IpAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConnection, ServerConfig, ServerConnection, StreamOwned};

use super::*;

const ADDRESS: &str = "AGREEMENT-ADDRESS";
const VIEW_KEY: &str = "VIEW-KEY-SECRET";
const WALLET_PASSWORD: &str = "WALLET-PASSWORD-SECRET";

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("xmr-monero-wallet-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch directory");
    dir
}

#[allow(deprecated)]
fn server_config(cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> Arc<ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("server config"),
    )
}

/// A TLS identity that is not the wallet's.
fn other_identity() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key = rcgen::KeyPair::generate().expect("key");
    let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).expect("params").self_signed(&key).expect("cert");
    (cert.der().clone(), PrivatePkcs8KeyDer::from(key.serialize_der()).into())
}

/// A bare client handshake pinned to `pin`: the negotiated version and suite.
fn pinned_handshake<S: Read + Write>(mut sock: S, pin: [u8; 32]) -> Result<(rustls::ProtocolVersion, rustls::CipherSuite), String> {
    let name = ServerName::from(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let mut conn = ClientConnection::new(crate::tls::pinned_config(pin)?, name).map_err(|e| e.to_string())?;
    conn.complete_io(&mut sock).map_err(|e| e.to_string())?;
    if conn.is_handshaking() {
        return Err("handshake did not complete".into());
    }
    let version = conn.protocol_version().ok_or("no protocol version")?;
    let suite = conn.negotiated_cipher_suite().ok_or("no cipher suite")?.suite();
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);
    Ok((version, suite))
}

#[test]
fn start_files_are_private_match_the_pin_and_are_removed() {
    let dir = scratch("files");
    let (key, cert, pin) = tls_identity().expect("identity");
    let (key_path, cert_path) = (dir.join("wallet-rpc-1.key.pem"), dir.join("wallet-rpc-1.cert.pem"));
    {
        let mut files = RunFiles(Vec::new());
        files.write(key_path.clone(), key.as_bytes()).expect("key file");
        files.write(cert_path.clone(), cert.as_bytes()).expect("certificate file");
        for p in [&key_path, &cert_path] {
            assert_eq!(fs::metadata(p).expect("written").permissions().mode() & 0o777, 0o600, "{}", p.display());
        }
        // The files wallet-rpc loads hold the pinned certificate and its key:
        // a server built from them completes a handshake with the pinned client.
        let cert_der = CertificateDer::from_pem_file(&cert_path).expect("certificate PEM");
        assert_eq!(crate::tls::fingerprint(&cert_der), pin);
        let key_der = PrivateKeyDer::from_pem_file(&key_path).expect("key PEM");
        let cfg = server_config(cert_der, key_der);
        let (c, mut s) = UnixStream::pair().expect("socketpair");
        for sock in [&c, &s] {
            sock.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
        }
        let server = thread::spawn(move || {
            let mut conn = ServerConnection::new(cfg).map_err(|e| e.to_string())?;
            // After the handshake the server also writes session tickets,
            // which may meet a client that has already gone.
            let io = conn.complete_io(&mut s);
            if conn.is_handshaking() { Err(format!("{io:?}")) } else { Ok(()) }
        });
        let (version, _) = pinned_handshake(c, pin).expect("pinned handshake");
        assert_eq!(version, rustls::ProtocolVersion::TLSv1_3);
        server.join().expect("server thread").expect("server handshake");
    }
    assert!(!key_path.exists() && !cert_path.exists(), "dropping the start's files deletes them");
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn the_command_line_shows_the_args_marker_and_no_other_dir_or_port_matches() {
    let cfg = |wallet_dir: &str, port| WalletRpcConfig {
        binary: "/opt/monero/monero-wallet-rpc".into(),
        network: WalletNetwork::Stagenet,
        daemon_address: "node.example:38081".into(),
        daemon_tls_pin: Some([7; 32]),
        trusted_daemon: false,
        wallet_dir: wallet_dir.into(),
        port,
        log_file: "/x/secrets/wallet-rpc.log".into(),
    };
    let ours = cfg("/Users/o/Développement/obs 1/wallets", 47901);
    let cmd = ours.command(Path::new("/c.conf"), Path::new("/k.pem"), Path::new("/c.pem"));
    // As `ps -o args=` prints it: the arguments joined by single spaces.
    let line = std::iter::once(cmd.get_program()).chain(cmd.get_args()).map(|a| a.to_string_lossy()).collect::<Vec<_>>().join(" ");
    assert!(line.contains(&ours.args_marker()), "{line:?} lacks {:?}", ours.args_marker());
    for other in [
        cfg("/Users/o/Développement/obs 1/wallets", 4790),
        cfg("/Users/o/Développement/obs 1/wallet", 47901),
        cfg("Développement/obs 1/wallets", 47901),
        cfg("obs 1/wallets", 47901),
    ] {
        assert!(!line.contains(&other.args_marker()), "{:?} matches {line:?}", other.args_marker());
    }
}

/// 0.2.1 (design D8, outcome B): wallet-rpc always gets a pin for a daemon
/// off loopback, never a CA file and never `--daemon-ssl disabled`; a start
/// without one, or one that trusts such a daemon, is refused before
/// anything is written. Binds no port.
#[test]
fn a_daemon_off_loopback_always_gets_a_pin_and_is_never_trusted() {
    let dir = scratch("daemon-check");
    let cfg = |address: &str, pin: Option<[u8; 32]>, trusted| WalletRpcConfig {
        binary: "/opt/monero/monero-wallet-rpc".into(),
        network: WalletNetwork::Stagenet,
        daemon_address: address.into(),
        daemon_tls_pin: pin,
        trusted_daemon: trusted,
        wallet_dir: dir.join("wallets"),
        port: 47901,
        log_file: dir.join("wallet-rpc.log"),
    };
    let start = |c: &WalletRpcConfig| prepare_start(c, Some(&dir.join("run")), &dir.join("ringdb"), |_| Ok(())).map(|(_, _, cmd)| cmd);

    // A CA node's verified fingerprint is an ordinary pin on the command line.
    let cmd = start(&cfg("stagenet.xmr.kernal.eu:38089", Some([9; 32]), false)).expect("pinned start");
    let args: Vec<String> = cmd.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
    let joined = args.join(" ");
    assert!(joined.contains(&format!("--daemon-ssl enabled --daemon-ssl-allowed-fingerprints {}", "09".repeat(32))), "{joined}");
    assert!(joined.contains("--untrusted-daemon"), "{joined}");
    for absent in ["--daemon-ssl-ca-certificates", "--daemon-ssl-allow-chained", "--daemon-ssl-allow-any-cert", "disabled"] {
        assert!(!args.iter().any(|a| a == absent), "{absent} in {joined}");
    }
    drop(cmd);
    let _ = fs::remove_dir_all(dir.join("run"));

    for (address, pin, trusted) in [
        ("stagenet.xmr.kernal.eu:38089", None, false),
        ("node.example:38081", None, true),
        ("node.example:38081", Some([9; 32]), true),
        ("localhost:18081", None, true),
        ("127.0.0.1:18081@node.example:1", None, true),
        ("127.0.0.10:18081", None, false),
    ] {
        let e = start(&cfg(address, pin, trusted)).err().unwrap_or_else(|| panic!("{address} {pin:?} {trusted} must be refused"));
        assert!(matches!(&e, WalletError::Spawn(m) if m.contains("loopback")), "{e:?}");
        assert!(!dir.join("run").exists(), "nothing is written for a refused start");
    }
    // A loopback daemon the observer runs itself: trusted, no TLS.
    let cmd = start(&cfg("127.0.0.1:18081", None, true)).expect("loopback start");
    let joined = cmd.get_args().map(|a| a.to_string_lossy().into_owned()).collect::<Vec<_>>().join(" ");
    assert!(joined.contains("--trusted-daemon --daemon-ssl disabled"), "{joined}");
    let _ = fs::remove_dir_all(&dir);
}

/// The names of the files in `dir`, sorted.
fn names_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> =
        fs::read_dir(dir).expect("read dir").map(|e| e.expect("entry").file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    names
}

/// The argument that follows `flag` on `cmd`'s command line.
fn arg_after(cmd: &Command, flag: &str) -> PathBuf {
    let args: Vec<_> = cmd.get_args().collect();
    let i = args.iter().position(|a| *a == flag).unwrap_or_else(|| panic!("no {flag}"));
    PathBuf::from(args[i + 1])
}

/// Review finding F7: with a runtime folder, a start's login file, TLS key
/// and certificate are written there (0600, in a 0700 folder it creates)
/// and nothing in the wallet directory; without one, they go to the old
/// paths in the wallet directory. Binds no port: it runs the start's own
/// steps up to the spawn.
#[test]
fn start_files_go_in_the_runtime_folder_when_one_is_given() {
    let dir = scratch("runtime");
    let cfg = WalletRpcConfig {
        binary: "/opt/monero/monero-wallet-rpc".into(),
        network: WalletNetwork::Stagenet,
        daemon_address: "node.example:38081".into(),
        daemon_tls_pin: Some([7; 32]),
        trusted_daemon: false,
        wallet_dir: dir.join("wallets"),
        port: 19200,
        log_file: dir.join("data/stagenet/secrets/funder-rpc/wallet-rpc.log"),
    };
    let runtime = dir.join("data/stagenet/secrets/funder-rpc");
    let names = ["wallet-rpc-19200.conf", "wallet-rpc-19200.key.pem", "wallet-rpc-19200.cert.pem"];

    // Set: the folder is made 0700, the three files are written there.
    make_dirs(&cfg, Some(&runtime)).expect("dirs");
    assert_eq!(fs::metadata(&runtime).expect("runtime folder").permissions().mode() & 0o777, 0o700);
    let expected = names.map(|n| runtime.join(n));
    assert_eq!(cfg.run_files(Some(&runtime)), expected);
    {
        let (_files, _http, cmd) = write_run_files(&cfg, Some(&runtime)).expect("start files");
        assert_eq!(names_in(&runtime), { let mut n = names.map(String::from).to_vec(); n.sort(); n });
        for f in &expected {
            assert_eq!(fs::metadata(f).expect("written").permissions().mode() & 0o777, 0o600, "{}", f.display());
        }
        assert!(fs::read_to_string(&expected[0]).expect("login").starts_with("rpc-login=observer:"));
        assert!(names_in(&cfg.wallet_dir).is_empty(), "files in the wallet directory: {:?}", names_in(&cfg.wallet_dir));
        assert!(no_start_files_left(&cfg));
        // wallet-rpc is told to read them there, and still serves the wallet directory.
        assert_eq!(arg_after(&cmd, "--config-file"), expected[0]);
        assert_eq!(arg_after(&cmd, "--rpc-ssl-private-key"), expected[1]);
        assert_eq!(arg_after(&cmd, "--rpc-ssl-certificate"), expected[2]);
        assert_eq!(arg_after(&cmd, "--wallet-dir"), cfg.wallet_dir);
        assert_eq!(arg_after(&cmd, "--log-file"), cfg.log_file);
    }
    assert!(names_in(&runtime).is_empty(), "dropping the start's files deletes them: {:?}", names_in(&runtime));

    // Unset: the old paths, in the wallet directory.
    assert_eq!(cfg.run_files(None), start_files(&cfg));
    assert_eq!(cfg.run_files(None), names.map(|n| cfg.wallet_dir.join(n)));
    {
        let (_files, _http, cmd) = write_run_files(&cfg, None).expect("start files");
        assert!(start_files(&cfg).iter().all(|f| f.exists()));
        assert!(names_in(&runtime).is_empty());
        assert_eq!(arg_after(&cmd, "--config-file"), cfg.wallet_dir.join(names[0]));
        assert_eq!(arg_after(&cmd, "--rpc-ssl-private-key"), cfg.wallet_dir.join(names[1]));
        assert_eq!(arg_after(&cmd, "--rpc-ssl-certificate"), cfg.wallet_dir.join(names[2]));
    }
    assert!(no_start_files_left(&cfg));
    let _ = fs::remove_dir_all(dir);
}

/// A `WalletRpc` whose child is `/bin/sleep` and whose client has a port
/// nothing listens on: every call fails, as with a child that does not
/// answer.
fn sleeping_child() -> WalletRpc {
    let child = Command::new("/bin/sleep")
        .arg("60")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start /bin/sleep");
    let http = DigestClient::new(47900, "observer".into(), "pw".into(), [0; 32]).expect("client");
    WalletRpc { child, http, files: RunFiles(Vec::new()) }
}

#[test]
fn stop_sends_no_signal_once_the_child_was_reaped() {
    let mut w = sleeping_child();
    let pid = w.pid();
    w.child.kill().expect("the child dies");
    // Calls reap a dead child before they send anything (try_wait).
    let deadline = Instant::now() + Duration::from_secs(10);
    while w.exited().is_none() {
        assert!(Instant::now() < deadline, "the killed child did not exit");
        thread::sleep(Duration::from_millis(10));
    }
    let e = w.call("stop_wallet", json!({})).expect_err("the child is dead");
    assert!(matches!(&e, WalletError::Spawn(m) if m.contains("exited")), "{e:?}");
    let mut sent = Vec::new();
    w.stop_with(|pid, sig| sent.push((pid, sig)));
    assert!(sent.is_empty(), "stop signalled {sent:?} after pid {pid} was reaped and free for another process");
}

#[test]
fn stop_still_terminates_a_running_child_that_does_not_answer() {
    let w = sleeping_child();
    let pid = libc::pid_t::try_from(w.pid()).expect("pid");
    let mut sent = Vec::new();
    let started = Instant::now();
    w.stop_with(|p, sig| {
        sent.push((p, sig));
        // SAFETY: as in `stop`; `p` is the running child's pid.
        unsafe { libc::kill(p, sig) };
    });
    assert_eq!(sent, [(pid, libc::SIGTERM)]);
    assert!(started.elapsed() < Duration::from_secs(10), "the child outlived SIGTERM: {:?}", started.elapsed());
}

// ----- end to end (ignored by default) -------------------------------------------

fn monero_wallet_rpc() -> PathBuf {
    std::env::var_os("XMR_WALLET_RPC_BINARY").map(PathBuf::from).unwrap_or_else(|| {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/monero-aarch64-apple-darwin11-v0.18.5.5/monero-wallet-rpc")
    })
}

/// A config whose binary is the official wallet-rpc with `--offline` added
/// by an `exec` wrapper, so the child process is wallet-rpc itself; the
/// daemon address is never contacted.
fn offline_config(port: u16) -> (PathBuf, WalletRpcConfig) {
    let dir = scratch(&port.to_string());
    let binary = monero_wallet_rpc();
    assert!(binary.exists(), "no monero-wallet-rpc at {}", binary.display());
    let wrapper = dir.join("monero-wallet-rpc-offline");
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .open(&wrapper)
        .and_then(|mut f| writeln!(f, "#!/bin/sh\nexec '{}' --offline \"$@\"", binary.display()))
        .expect("wrapper script");
    let cfg = WalletRpcConfig {
        binary: wrapper,
        network: WalletNetwork::Regtest,
        daemon_address: "127.0.0.1:47999".into(),
        daemon_tls_pin: None,
        trusted_daemon: false,
        wallet_dir: dir.join("wallets"),
        port,
        log_file: dir.join("wallet-rpc.log"),
    };
    (dir, cfg)
}

fn start_files(cfg: &WalletRpcConfig) -> [PathBuf; 3] {
    ["conf", "key.pem", "cert.pem"].map(|ext| cfg.wallet_dir.join(format!("wallet-rpc-{}.{ext}", cfg.port)))
}

fn no_start_files_left(cfg: &WalletRpcConfig) -> bool {
    start_files(cfg).iter().all(|f| !f.exists())
}

fn log_lines(cfg: &WalletRpcConfig, needle: &str) -> String {
    let log = fs::read_to_string(&cfg.log_file).unwrap_or_default();
    log.lines().filter(|l| l.contains(needle)).collect::<Vec<_>>().join("\n")
}

#[derive(Default)]
struct Seen {
    connections: usize,
    /// Every byte that arrived, as sent.
    raw: Vec<u8>,
    /// Complete HTTP requests the impostor could read (inside its TLS, if any).
    requests: Vec<Vec<u8>>,
}

/// A listener on the wallet port that is not the observer's child. It
/// answers every request it can read with a forged 200 that echoes the
/// request's `address` (all `generate_view_only` checks) and never asks
/// for authentication: the attack of finding C-PLENS-1. With a TLS config
/// it first completes TLS with its own certificate.
struct Impostor {
    seen: Arc<Mutex<Seen>>,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Impostor {
    fn start(listener: TcpListener, tls: Option<Arc<ServerConfig>>) -> Self {
        listener.set_nonblocking(true).expect("non-blocking listener");
        let (seen, stop) = (Arc::new(Mutex::new(Seen::default())), Arc::new(AtomicBool::new(false)));
        let (seen2, stop2) = (seen.clone(), stop.clone());
        let thread = thread::spawn(move || {
            while !stop2.load(Ordering::SeqCst) {
                let Ok((sock, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                seen2.lock().expect("lock").connections += 1;
                let _ = sock.set_nonblocking(false);
                let _ = sock.set_read_timeout(Some(Duration::from_millis(1500)));
                let tap = Tap { sock, seen: &seen2 };
                match &tls {
                    None => serve_forged(tap, &seen2),
                    Some(cfg) => {
                        if let Ok(conn) = ServerConnection::new(cfg.clone()) {
                            serve_forged(StreamOwned::new(conn, tap), &seen2);
                        }
                    }
                }
            }
        });
        Impostor { seen, stop, thread: Some(thread) }
    }

    /// The listener of review finding WALLET-V1: it takes each connection
    /// in turn and keeps its TLS handshake waiting, announcing a 16 KiB
    /// handshake record and sending one byte of it every 2 s, until the
    /// client goes or `for_at_most` has passed.
    fn dripping(listener: TcpListener, for_at_most: Duration) -> Self {
        listener.set_nonblocking(true).expect("non-blocking listener");
        let (seen, stop) = (Arc::new(Mutex::new(Seen::default())), Arc::new(AtomicBool::new(false)));
        let (seen2, stop2) = (seen.clone(), stop.clone());
        let thread = thread::spawn(move || {
            let started = Instant::now();
            while !stop2.load(Ordering::SeqCst) && started.elapsed() < for_at_most {
                let Ok((mut sock, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                seen2.lock().expect("lock").connections += 1;
                let _ = sock.set_nonblocking(false);
                let _ = sock.set_read_timeout(Some(Duration::from_millis(50)));
                let (mut out, mut next): (&[u8], _) = (&[0x16, 0x03, 0x03, 0x40, 0x00], Instant::now());
                let mut buf = [0u8; 4096];
                while !stop2.load(Ordering::SeqCst) && started.elapsed() < for_at_most {
                    if Instant::now() >= next {
                        if sock.write_all(out).is_err() {
                            break;
                        }
                        (out, next) = (&[0], next + Duration::from_secs(2));
                    }
                    match sock.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => seen2.lock().expect("lock").raw.extend_from_slice(&buf[..n]),
                        Err(_) => {}
                    }
                }
            }
        });
        Impostor { seen, stop, thread: Some(thread) }
    }

    fn seen(&self) -> MutexGuard<'_, Seen> {
        self.seen.lock().expect("lock")
    }
}

impl Drop for Impostor {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// A socket that keeps every byte read from it.
struct Tap<'a> {
    sock: TcpStream,
    seen: &'a Mutex<Seen>,
}

impl Read for Tap<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.sock.read(buf)?;
        self.seen.lock().expect("lock").raw.extend_from_slice(&buf[..n]);
        Ok(n)
    }
}

impl Write for Tap<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.sock.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.sock.flush()
    }
}

fn serve_forged<S: Read + Write>(stream: S, seen: &Mutex<Seen>) {
    let mut r = BufReader::new(stream);
    loop {
        let (mut request, mut length) = (Vec::new(), 0usize);
        loop {
            let mut line = Vec::new();
            if !matches!(r.read_until(b'\n', &mut line), Ok(n) if n > 0) {
                return;
            }
            let lower = String::from_utf8_lossy(&line).to_ascii_lowercase();
            if let Some(v) = lower.strip_prefix("content-length:") {
                length = v.trim().parse().unwrap_or(0);
            }
            request.extend_from_slice(&line);
            if line == b"\r\n" {
                break;
            }
        }
        let mut body = vec![0u8; length.min(1 << 20)];
        if r.read_exact(&mut body).is_err() {
            return;
        }
        request.extend_from_slice(&body);
        seen.lock().expect("lock").requests.push(request);
        let address = serde_json::from_slice::<Value>(&body)
            .ok()
            .and_then(|v| v["params"]["address"].as_str().map(str::to_string))
            .unwrap_or_default();
        let forged = json!({"jsonrpc": "2.0", "id": "0", "result": {"version": 65562, "address": address}}).to_string();
        let reply = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{forged}", forged.len());
        if r.get_mut().write_all(reply.as_bytes()).and_then(|_| r.get_mut().flush()).is_err() {
            return;
        }
    }
}

/// No byte of any request reached the impostor, the view key and wallet
/// password included.
fn assert_no_request_bytes(seen: &Seen) {
    assert!(seen.requests.is_empty(), "the impostor read {} request(s)", seen.requests.len());
    for needle in ["POST", "json_rpc", "get_version", "generate_from_keys", "Authorization", ADDRESS, VIEW_KEY, WALLET_PASSWORD] {
        assert!(!seen.raw.windows(needle.len()).any(|w| w == needle.as_bytes()), "{needle} reached the impostor");
    }
}

fn describe(seen: &Seen) -> String {
    format!(
        "{} connection(s), {} byte(s) received (first byte {:?}), {} readable request(s)",
        seen.connections,
        seen.raw.len(),
        seen.raw.first().map(|b| format!("{b:#04x}")),
        seen.requests.len()
    )
}

#[test]
#[ignore = "binds 127.0.0.1:47901 and runs monero-wallet-rpc"]
fn e2e_wallet_rpc_answers_only_over_pinned_tls_with_digest() {
    let (dir, cfg) = offline_config(47901);
    let mut w = WalletRpc::spawn(&cfg).expect("spawn (get_version over pinned TLS with digest auth)");
    let files = start_files(&cfg);
    for f in &files {
        let mode = fs::metadata(f).expect("start file").permissions().mode() & 0o777;
        println!("{}: mode {mode:o}", f.display());
        assert_eq!(mode, 0o600);
    }
    println!("get_version: {}", w.call("get_version", json!({})).expect("get_version"));
    w.call("create_wallet", json!({"filename": "e2e", "password": "pw", "language": "English"})).expect("create_wallet");
    let address = w.address().expect("get_address");
    println!("create_wallet, then get_address: {address}");
    assert!(address.starts_with('4'), "a mainnet-rules address");
    w.close().expect("close_wallet");
    // stop_wallet needs an open wallet (it answers -13 "No wallet file").
    w.open("e2e", "pw").expect("open_wallet");

    let pin = crate::tls::fingerprint(&CertificateDer::from_pem_file(&files[2]).expect("certificate PEM"));
    let sock = TcpStream::connect((Ipv4Addr::LOCALHOST, 47901)).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    let (version, suite) = pinned_handshake(sock, pin).expect("pinned handshake");
    println!("handshake with the certificate from the PEM file: {version:?}, {suite:?}");
    assert_eq!(version, rustls::ProtocolVersion::TLSv1_3);

    let mut plain = TcpStream::connect((Ipv4Addr::LOCALHOST, 47901)).expect("connect");
    plain.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    let _ = plain.write_all(b"POST /json_rpc HTTP/1.1\r\nHost: 127.0.0.1:47901\r\nContent-Length: 2\r\n\r\n{}");
    let mut answer = Vec::new();
    let _ = plain.read_to_end(&mut answer);
    println!("plain HTTP request: {} byte(s) back {:02x?}", answer.len(), &answer[..answer.len().min(8)]);
    assert!(!answer.starts_with(b"HTTP/"), "wallet-rpc must not serve plain HTTP");

    let get_version = br#"{"jsonrpc":"2.0","id":"0","method":"get_version"}"#;
    let other_pin = crate::tls::fingerprint(&other_identity().0);
    let mut wrong_pin = DigestClient::new(47901, "observer".into(), "x".into(), other_pin).expect("client");
    let e = wrong_pin.post("/json_rpc", get_version, Duration::from_secs(10), &mut || None).expect_err("another pin");
    println!("client pinned to another certificate: {e:?}");
    assert!(format!("{e:?}").contains("pinned fingerprint"));
    let mut wrong_password = DigestClient::new(47901, "observer".into(), "wrong".into(), pin).expect("client");
    let e = wrong_password.post("/json_rpc", get_version, Duration::from_secs(10), &mut || None).expect_err("wrong password");
    println!("right pin, wrong digest password: {e:?}");
    assert!(matches!(e, HttpError::Status(401)));

    let stopping = Instant::now();
    w.stop();
    println!("stop_wallet over pinned TLS: wallet-rpc exited after {:?}", stopping.elapsed());
    assert!(stopping.elapsed() < Duration::from_secs(20), "wallet-rpc did not stop on stop_wallet");
    assert!(no_start_files_left(&cfg), "login, key or certificate file left behind");
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, 47901)).is_ok(), "wallet-rpc released its port");
    let _ = fs::remove_dir_all(dir);
}

#[test]
#[ignore = "binds 127.0.0.1:19200 and runs monero-wallet-rpc"]
fn e2e_wallet_rpc_reads_its_start_files_from_the_runtime_folder() {
    let (dir, cfg) = offline_config(19200);
    let runtime = dir.join("secrets/funder-rpc");
    let mut w = WalletRpc::spawn_in(&cfg, Some(&runtime)).expect("spawn_in");
    let files = cfg.run_files(Some(&runtime));
    for f in &files {
        assert_eq!(f.parent(), Some(runtime.as_path()));
        assert_eq!(fs::metadata(f).expect("start file").permissions().mode() & 0o777, 0o600, "{}", f.display());
    }
    println!("runtime folder holds {:?}", names_in(&runtime));
    println!("wallet directory holds {:?}", names_in(&cfg.wallet_dir));
    assert!(names_in(&cfg.wallet_dir).is_empty(), "files in the wallet directory");
    // The answer comes over TLS pinned to the certificate in the runtime
    // folder, with the login from the runtime folder.
    println!("get_version: {}", w.call("get_version", json!({})).expect("get_version"));
    w.call("create_wallet", json!({"filename": "e2e", "password": "pw", "language": "English"})).expect("create_wallet");
    let stopping = Instant::now();
    w.stop();
    assert!(stopping.elapsed() < Duration::from_secs(20), "wallet-rpc did not stop on stop_wallet");
    println!("after stop: runtime folder {:?}, wallet directory {:?}", names_in(&runtime), names_in(&cfg.wallet_dir));
    assert!(names_in(&runtime).is_empty(), "login, key or certificate file left behind");
    assert!(names_in(&cfg.wallet_dir).iter().all(|n| !n.starts_with("wallet-rpc-")));
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, 19200)).is_ok(), "wallet-rpc released its port");
    let _ = fs::remove_dir_all(dir);
}

#[test]
#[ignore = "binds 127.0.0.1:47902-47903"]
fn e2e_spawn_refuses_a_port_another_listener_holds() {
    for (port, tls) in [(47902, false), (47903, true)] {
        let (dir, cfg) = offline_config(port);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).expect("impostor binds first");
        let impostor = Impostor::start(listener, tls.then(|| {
            let (cert, key) = other_identity();
            server_config(cert, key)
        }));
        let err = WalletRpc::spawn(&cfg).err().expect("spawn must refuse");
        thread::sleep(Duration::from_millis(300));
        let seen = impostor.seen();
        println!("{} impostor on {port} before spawn: spawn -> {err:?}; impostor: {}", if tls { "TLS" } else { "plain" }, describe(&seen));
        assert!(matches!(&err, WalletError::Spawn(m) if m.contains("already in use")), "{err:?}");
        assert_eq!(seen.connections, 0);
        assert_no_request_bytes(&seen);
        assert!(no_start_files_left(&cfg));
        drop(seen);
        drop(impostor);
        let _ = fs::remove_dir_all(dir);
    }
}

#[test]
#[ignore = "binds 127.0.0.1:47904-47905 and runs monero-wallet-rpc"]
fn e2e_impostor_that_takes_the_port_during_start_gets_no_request() {
    for (port, tls) in [(47904, false), (47905, true)] {
        let (dir, cfg) = offline_config(port);
        let cert_file = start_files(&cfg)[2].clone();
        // Bind the moment spawn has written its certificate: after its port
        // check, before wallet-rpc binds.
        let grab = thread::spawn(move || -> Option<Impostor> {
            let deadline = Instant::now() + Duration::from_secs(20);
            while !cert_file.exists() {
                if Instant::now() > deadline {
                    return None;
                }
                thread::sleep(Duration::from_micros(100));
            }
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).ok()?;
            Some(Impostor::start(listener, tls.then(|| {
                let (cert, key) = other_identity();
                server_config(cert, key)
            })))
        });
        let started = Instant::now();
        let result = WalletRpc::spawn(&cfg);
        let took = started.elapsed();
        let impostor = grab.join().expect("grab thread").expect("the impostor took the port before wallet-rpc");
        let err = result.err().expect("spawn must fail");
        thread::sleep(Duration::from_millis(300));
        let seen = impostor.seen();
        println!(
            "{} impostor takes {port} during start: spawn -> {err:?} after {took:?}; impostor: {}",
            if tls { "TLS" } else { "plain" },
            describe(&seen)
        );
        println!("wallet-rpc log: {}", log_lines(&cfg, "bind"));
        assert!(matches!(&err, WalletError::Spawn(m) if m.contains("exited")), "{err:?}");
        assert_no_request_bytes(&seen);
        assert!(no_start_files_left(&cfg));
        drop(seen);
        drop(impostor);
        let _ = fs::remove_dir_all(dir);
    }
}

#[test]
#[ignore = "binds 127.0.0.1:47906 and runs monero-wallet-rpc"]
fn e2e_after_the_child_dies_no_call_reaches_a_new_listener() {
    let (dir, cfg) = offline_config(47906);
    let mut w = WalletRpc::spawn(&cfg).expect("spawn");
    w.child.kill().expect("kill wallet-rpc");
    let deadline = Instant::now() + Duration::from_secs(10);
    let listener = loop {
        if let Ok(l) = TcpListener::bind((Ipv4Addr::LOCALHOST, 47906)) {
            break l;
        }
        assert!(Instant::now() < deadline, "the dead child's port was not released");
        thread::sleep(Duration::from_millis(20));
    };
    let impostor = Impostor::start(listener, None);
    let e1 = w.call("get_version", json!({})).expect_err("the child is dead");
    let e2 = w.generate_view_only("agreement", ADDRESS, VIEW_KEY, 0, WALLET_PASSWORD).expect_err("the child is dead");
    thread::sleep(Duration::from_millis(300));
    let seen = impostor.seen();
    println!("child killed, impostor on 47906: get_version -> {e1:?}; generate_from_keys -> {e2:?}; impostor: {}", describe(&seen));
    assert!(matches!(&e2, WalletError::Spawn(m) if m.contains("exited")), "{e2:?}");
    assert_eq!(seen.connections, 0);
    assert_no_request_bytes(&seen);
    drop(seen);
    drop(w);
    assert!(no_start_files_left(&cfg));
    drop(impostor);
    let _ = fs::remove_dir_all(dir);
}

/// Bind `port` the moment the start has written its certificate (after its
/// port check, before the child binds) and serve it with a dripping
/// impostor.
fn drip_on_port_during_start(cfg: &WalletRpcConfig, for_at_most: Duration) -> thread::JoinHandle<Option<Impostor>> {
    let (cert_file, port) = (start_files(cfg)[2].clone(), cfg.port);
    thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !cert_file.exists() {
            if Instant::now() > deadline {
                return None;
            }
            thread::sleep(Duration::from_micros(100));
        }
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).ok()?;
        Some(Impostor::dripping(listener, for_at_most))
    })
}

#[test]
#[ignore = "binds 127.0.0.1:47907 and runs monero-wallet-rpc"]
fn e2e_a_dripping_impostor_cannot_hold_the_start() {
    let (dir, cfg) = offline_config(47907);
    let grab = drip_on_port_during_start(&cfg, Duration::from_secs(90));
    let started = Instant::now();
    let result = WalletRpc::spawn(&cfg);
    let took = started.elapsed();
    let impostor = grab.join().expect("grab thread").expect("the impostor took the port before wallet-rpc");
    let err = result.err().expect("spawn must fail: wallet-rpc cannot bind");
    let seen = impostor.seen();
    println!("dripping impostor takes 47907 during start: spawn -> {err:?} after {took:?}; impostor: {}", describe(&seen));
    println!("wallet-rpc log: {}", log_lines(&cfg, "bind"));
    assert!(matches!(&err, WalletError::Spawn(m) if m.contains("exited")), "{err:?}");
    assert!(seen.connections >= 1, "no probe reached the impostor, so this run shows nothing");
    // The child exits at once (it cannot bind); the probe must stop then,
    // not at its own 10 s deadline, nor when the impostor gives up at 90 s.
    assert!(took < Duration::from_secs(5), "spawn returned after {took:?}");
    assert_no_request_bytes(&seen);
    assert!(no_start_files_left(&cfg));
    drop(seen);
    drop(impostor);
    let _ = fs::remove_dir_all(dir);
}

#[test]
#[ignore = "binds 127.0.0.1:47908"]
fn e2e_a_dripping_listener_cannot_stretch_the_start_past_its_deadline() {
    let (dir, mut cfg) = offline_config(47908);
    // A child that runs but never listens, so every probe reaches the
    // listener while the child lives.
    cfg.binary = dir.join("never-listens");
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .open(&cfg.binary)
        .and_then(|mut f| writeln!(f, "#!/bin/sh\nexec /bin/sleep 120"))
        .expect("child script");
    let grab = drip_on_port_during_start(&cfg, Duration::from_secs(90));
    let mut w = WalletRpc::start(&cfg).expect("start");
    let impostor = grab.join().expect("grab thread").expect("the impostor took the port");
    let started = Instant::now();
    let err = w.wait_ready_within(Duration::from_secs(12)).expect_err("the child never answers");
    let took = started.elapsed();
    let seen = impostor.seen();
    println!("dripping listener, child alive: wait_ready_within(12 s) -> {err:?} after {took:?}; listener: {}", describe(&seen));
    assert!(matches!(&err, WalletError::Spawn(m) if m.contains("did not answer within")), "{err:?}");
    // One probe of 10 s, then one of the time left: 12 s, not 20 s or more.
    assert!(took >= Duration::from_millis(11_500) && took < Duration::from_secs(15), "{took:?}");
    assert!(seen.connections >= 2, "{}", describe(&seen));
    assert_no_request_bytes(&seen);
    assert!(w.exited().is_none(), "the child was meant to live");
    drop(seen);
    drop(w);
    assert!(no_start_files_left(&cfg));
    drop(impostor);
    let _ = fs::remove_dir_all(dir);
}
