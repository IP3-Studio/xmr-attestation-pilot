//! The two things an observer reads: its daemons ([`Chain`]) and its
//! view-only wallets ([`Wallets`]). Traits, so the checks can be tested
//! against scripted chains; the real implementations wrap `xmr-monero`.

use std::fs;
use std::io::Write;
use std::path::PathBuf;

use serde_json::{json, Value};
use xmr_attest_protocol::hex;
use xmr_monero::daemon::{BlockHeader, DaemonClient, DaemonError, DaemonInfo, TxInfo};
use xmr_monero::wallet::{OwnedOutput, WalletError, WalletRpc, WalletTransfer};

pub trait Chain {
    fn info(&mut self) -> Result<DaemonInfo, DaemonError>;
    fn hard_fork_version(&mut self) -> Result<u64, DaemonError>;
    fn last_block_timestamp(&mut self) -> Result<u64, DaemonError>;
    fn block_header_at(&mut self, height: u64) -> Result<BlockHeader, DaemonError>;
    fn block_tx_hashes(&mut self, block_hash: &[u8; 32]) -> Result<Vec<[u8; 32]>, DaemonError>;
    fn transaction(&mut self, txid: &[u8; 32]) -> Result<Option<TxInfo>, DaemonError>;
}

impl Chain for DaemonClient {
    fn info(&mut self) -> Result<DaemonInfo, DaemonError> {
        DaemonClient::info(self)
    }
    fn hard_fork_version(&mut self) -> Result<u64, DaemonError> {
        DaemonClient::hard_fork_version(self)
    }
    fn last_block_timestamp(&mut self) -> Result<u64, DaemonError> {
        DaemonClient::last_block_timestamp(self)
    }
    fn block_header_at(&mut self, height: u64) -> Result<BlockHeader, DaemonError> {
        DaemonClient::block_header_at(self, height)
    }
    fn block_tx_hashes(&mut self, block_hash: &[u8; 32]) -> Result<Vec<[u8; 32]>, DaemonError> {
        DaemonClient::block_tx_hashes(self, block_hash)
    }
    fn transaction(&mut self, txid: &[u8; 32]) -> Result<Option<TxInfo>, DaemonError> {
        DaemonClient::transaction(self, txid)
    }
}

pub trait Wallets {
    /// Create an agreement's view-only wallet file (it is left open).
    fn create(&mut self, file: &str, address: &str, view_key_hex: &str, restore_height: u64, password: &str)
        -> Result<(), WalletError>;
    /// Open `file` (closing any other), scan to the daemon's tip, and return
    /// the number of blocks the wallet has scanned.
    fn sync(&mut self, file: &str, password: &str) -> Result<u64, WalletError>;
    /// The open wallet's primary address.
    fn address(&mut self) -> Result<String, WalletError>;
    fn transfers_by_txid(&mut self, txid: &[u8; 32]) -> Result<Option<Vec<WalletTransfer>>, WalletError>;
    fn incoming(&mut self) -> Result<Vec<OwnedOutput>, WalletError>;
    /// Close `file` if it is open and delete it.
    fn remove(&mut self, file: &str) -> Result<(), WalletError>;
    /// Points the wallet RPC at the same daemon, now pinned to
    /// `fingerprint` (design 2.5, outcome B): the fingerprint of a
    /// certificate that has just passed the CA check, and nothing else.
    /// Called between requests by the observer's re-verify
    /// ([`crate::service::Reverify`]).
    fn repin_daemon(&mut self, fingerprint: [u8; 32]) -> Result<(), WalletError>;
}

/// The observer's `monero-wallet-rpc` process, if one runs. None only
/// while a CA node's certificate has not been verified yet (design 2.5),
/// or after a restart with a new pin failed: every wallet call then fails,
/// which the observer answers as retryable `WalletUnavailable`, and
/// [`Wallets::repin_daemon`] starts it with a verified fingerprint.
pub struct WalletProcess(Option<WalletRpc>);

impl WalletProcess {
    /// Stops the child cleanly ([`WalletRpc::stop`]), if one runs.
    pub fn stop(self) {
        if let Some(rpc) = self.0 {
            rpc.stop();
        }
    }

    pub fn is_running(&self) -> bool {
        self.0.is_some()
    }

    fn get(&mut self) -> Result<&mut WalletRpc, WalletError> {
        self.0.as_mut().ok_or_else(|| {
            WalletError::Spawn("no wallet RPC runs: its daemon's certificate is not verified yet, or its restart failed".into())
        })
    }
}

/// How [`ManagedWallets::repin_daemon`] reaches the daemon again (design
/// 2.5, outcome B; the observer's `main.rs` gives it for a CA node).
pub struct Repin {
    /// The daemon's `host:port`, as the wallet RPC's `--daemon-address`;
    /// `set_daemon` repeats it.
    pub daemon_address: String,
    /// Starts a wallet RPC whose daemon is pinned to the fingerprint, and
    /// waits until it answers. Called only after the previous one stopped,
    /// so it may take the same port (and pid file).
    pub start: Box<dyn FnMut(&[u8; 32]) -> Result<WalletRpc, WalletError>>,
}

/// `set_daemon`'s parameters for a re-pin: the same daemon, untrusted, over
/// TLS pinned to `fingerprint` only (S-CA case SD3-3). Never a CA file:
/// wallet-rpc checks no host name with one (design 2.5, D8).
fn set_daemon_params(daemon_address: &str, fingerprint: &[u8; 32]) -> Value {
    json!({"address": daemon_address, "trusted": false, "ssl_support": "enabled",
           "ssl_allowed_fingerprints": [hex::encode(fingerprint)]})
}

/// One `monero-wallet-rpc` process serving every agreement's wallet, one
/// open at a time. The observer handles one request at a time, so wallet
/// calls for different agreements never interleave.
pub struct ManagedWallets {
    pub rpc: WalletProcess,
    dir: PathBuf,
    open: Option<String>,
    repin: Option<Repin>,
    /// A pin given by `repin_daemon` that the process's command line does
    /// not carry. `set_daemon` re-pins only the wallet open at the time:
    /// `open_wallet` and `generate_from_keys` build each new wallet from
    /// the command line again (MSRC `wallet_rpc_server.cpp:3721-3727,
    /// 3952-3957`), so every wallet opened later gets it too.
    repinned: Option<[u8; 32]>,
}

impl ManagedWallets {
    pub fn new(rpc: WalletRpc, dir: PathBuf) -> Self {
        ManagedWallets { rpc: WalletProcess(Some(rpc)), dir, open: None, repin: None, repinned: None }
    }

    /// No wallet RPC yet (a CA node that could not be verified at start,
    /// design 2.5): [`Wallets::repin_daemon`] starts one.
    pub fn waiting(dir: PathBuf, repin: Repin) -> Self {
        ManagedWallets { rpc: WalletProcess(None), dir, open: None, repin: Some(repin), repinned: None }
    }

    /// The same, with a wallet RPC whose daemon `repin_daemon` may re-pin.
    pub fn with_repin(mut self, repin: Repin) -> Self {
        self.repin = Some(repin);
        self
    }

    /// Stops the running wallet RPC, if any, and starts one pinned to
    /// `fingerprint`; its command line then carries the pin.
    fn restart(&mut self, fingerprint: &[u8; 32]) -> Result<(), WalletError> {
        let repin = self.repin.as_mut().ok_or_else(|| WalletError::Spawn("no way to restart this wallet RPC".into()))?;
        self.open = None;
        if let Some(old) = self.rpc.0.take() {
            old.stop();
        }
        self.rpc.0 = Some((repin.start)(fingerprint)?);
        self.repinned = None;
        Ok(())
    }

    /// After a wallet is opened or created: the re-pin, if one is pending.
    /// `Ok(false)`: `set_daemon` failed, so the wallet RPC was restarted
    /// with the pin on its command line, and no wallet is open.
    fn reapply_pin(&mut self) -> Result<bool, WalletError> {
        let (Some(pin), Some(repin)) = (self.repinned, self.repin.as_ref()) else {
            return Ok(true);
        };
        let params = set_daemon_params(&repin.daemon_address, &pin);
        if let Err(e) = self.rpc.get()?.call("set_daemon", params) {
            log(format_args!("wallet RPC: set_daemon after opening a wallet failed ({e:?}); restarting it with the new pin"));
            self.restart(&pin)?;
            return Ok(false);
        }
        Ok(true)
    }

    /// Opens `file` (wallet-rpc closes any other), pinned as the last
    /// `repin_daemon` said, with background refresh off.
    fn open_wallet(&mut self, file: &str, password: &str) -> Result<(), WalletError> {
        self.open = None;
        self.rpc.get()?.open(file, password)?;
        self.open = Some(file.to_string());
        if !self.reapply_pin()? {
            // A new wallet RPC, whose command line carries the pin.
            self.rpc.get()?.open(file, password)?;
            self.open = Some(file.to_string());
        }
        self.rpc.get()?.disable_auto_refresh()
    }
}

/// One line to stderr, never a panic (http.rs, review finding HTTP-1).
fn log(line: std::fmt::Arguments<'_>) {
    let _ = writeln!(std::io::stderr().lock(), "{line}");
}

impl Wallets for ManagedWallets {
    fn create(&mut self, file: &str, address: &str, view_key_hex: &str, restore_height: u64, password: &str)
        -> Result<(), WalletError> {
        self.open = None;
        self.rpc.get()?.generate_view_only(file, address, view_key_hex, restore_height, password)?;
        self.open = Some(file.to_string());
        if !self.reapply_pin()? {
            // Restarted with the pin: the file exists, and the next sync
            // opens it in the new wallet RPC.
            return Ok(());
        }
        self.rpc.get()?.disable_auto_refresh()
    }

    fn sync(&mut self, file: &str, password: &str) -> Result<u64, WalletError> {
        if self.open.as_deref() != Some(file) {
            self.open_wallet(file, password)?;
        }
        let rpc = self.rpc.get()?;
        rpc.refresh()?;
        rpc.height()
    }

    fn address(&mut self) -> Result<String, WalletError> {
        self.rpc.get()?.address()
    }

    fn transfers_by_txid(&mut self, txid: &[u8; 32]) -> Result<Option<Vec<WalletTransfer>>, WalletError> {
        self.rpc.get()?.transfers_by_txid(txid)
    }

    fn incoming(&mut self) -> Result<Vec<OwnedOutput>, WalletError> {
        self.rpc.get()?.incoming_transfers()
    }

    fn remove(&mut self, file: &str) -> Result<(), WalletError> {
        if self.open.as_deref() == Some(file) {
            self.rpc.get()?.close()?;
            self.open = None;
        }
        for name in [file.to_string(), format!("{file}.keys"), format!("{file}.address.txt")] {
            let path = self.dir.join(name);
            if path.exists() {
                fs::remove_file(&path).map_err(|e| WalletError::Spawn(format!("{}: {e}", path.display())))?;
            }
        }
        Ok(())
    }

    /// `set_daemon` on the open wallet (S-CA case SD3-3), kept for every
    /// wallet opened later; a wallet RPC restarted with the pin when
    /// `set_daemon` fails; started with it when none runs yet.
    fn repin_daemon(&mut self, fingerprint: [u8; 32]) -> Result<(), WalletError> {
        let Some(repin) = self.repin.as_ref() else {
            return Err(WalletError::Spawn("this wallet RPC's daemon is not re-pinned (no CA node)".into()));
        };
        if !self.rpc.is_running() {
            return self.restart(&fingerprint);
        }
        if self.open.is_some() {
            let params = set_daemon_params(&repin.daemon_address, &fingerprint);
            if let Err(e) = self.rpc.get()?.call("set_daemon", params) {
                log(format_args!("wallet RPC: set_daemon failed ({e:?}); restarting it with the new pin"));
                return self.restart(&fingerprint);
            }
        }
        self.repinned = Some(fingerprint);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::cell::RefCell;
    use std::net::{Ipv4Addr, TcpListener};
    use std::os::unix::fs::PermissionsExt;
    use std::rc::Rc;

    use xmr_monero::wallet::{WalletNetwork, WalletRpcConfig};

    #[test]
    fn set_daemon_pins_one_fingerprint_and_names_no_ca_file() {
        let v = set_daemon_params("stagenet.xmr.kernal.eu:38081", &[0xab; 32]);
        assert_eq!(
            v,
            json!({"address": "stagenet.xmr.kernal.eu:38081", "trusted": false, "ssl_support": "enabled",
                   "ssl_allowed_fingerprints": ["ab".repeat(32)]})
        );
        assert!(v.get("ssl_ca_file").is_none() && v.get("ssl_allow_any_cert").is_none());
    }

    /// A free port of 127.0.0.1:19600-19699, or of `XMR_TEST_PORTS`, taken
    /// from the top: the socket tests in `http.rs` take theirs from the
    /// bottom of the same range, and the wallet RPC's start checks that its
    /// port is still free.
    fn free_port() -> u16 {
        let range = std::env::var("XMR_TEST_PORTS").unwrap_or_else(|_| "19600-19699".into());
        let (a, b) = range.split_once('-').expect("FIRST-LAST");
        (a.parse().unwrap()..=b.parse().unwrap())
            .rev()
            .find(|&p| TcpListener::bind((Ipv4Addr::LOCALHOST, p)).is_ok())
            .expect("a free test port")
    }

    /// A stand-in wallet RPC that never answers: a script that sleeps.
    fn sleeping(dir: &std::path::Path, port: u16) -> WalletRpcConfig {
        let script = dir.join("wallet-rpc-stand-in.sh");
        fs::write(&script, "#!/bin/sh\nexec /bin/sleep 60\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
        WalletRpcConfig {
            binary: script,
            network: WalletNetwork::Regtest,
            daemon_address: "127.0.0.1:1".into(),
            daemon_tls_pin: None,
            trusted_daemon: false,
            wallet_dir: dir.join("wallets"),
            port,
            log_file: dir.join("wallet-rpc.log"),
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xmr-observer-backend-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// A `Repin` whose starts are recorded and give sleeping stand-ins.
    fn recording_repin(dir: &std::path::Path, port: u16) -> (Repin, Rc<RefCell<Vec<[u8; 32]>>>) {
        let starts = Rc::new(RefCell::new(Vec::new()));
        let (seen, dir) = (Rc::clone(&starts), dir.to_path_buf());
        let start = Box::new(move |fp: &[u8; 32]| {
            seen.borrow_mut().push(*fp);
            WalletRpc::start(&sleeping(&dir, port))
        });
        (Repin { daemon_address: "node.example:38081".into(), start }, starts)
    }

    #[test]
    #[ignore = "starts stand-in processes and binds a port of 127.0.0.1:19600-19699 (or XMR_TEST_PORTS); run with --ignored"]
    fn without_a_wallet_rpc_calls_fail_and_a_repin_starts_one() {
        let dir = scratch("waiting");
        let port = free_port();
        let (repin, starts) = recording_repin(&dir, port);
        let mut w = ManagedWallets::waiting(dir.join("wallets"), repin);
        assert!(matches!(w.address(), Err(WalletError::Spawn(m)) if m.contains("not verified yet")));
        assert!(w.sync("f", "p").is_err());
        w.repin_daemon([7; 32]).expect("started");
        assert_eq!(*starts.borrow(), [[7; 32]]);
        assert!(w.rpc.is_running());
        w.rpc.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[ignore = "starts stand-in processes and binds a port of 127.0.0.1:19600-19699 (or XMR_TEST_PORTS); run with --ignored"]
    fn a_failed_set_daemon_restarts_the_wallet_rpc_with_the_new_pin() {
        let dir = scratch("restart");
        let port = free_port();
        let (repin, starts) = recording_repin(&dir, port);
        let first = WalletRpc::start(&sleeping(&dir, port)).expect("stand-in");
        let first_pid = first.pid();
        let mut w = ManagedWallets::new(first, dir.join("wallets")).with_repin(repin);
        // No wallet open: the pin is kept for the next open, nothing restarts.
        w.repin_daemon([1; 32]).expect("kept");
        assert!(starts.borrow().is_empty());
        assert_eq!(w.repinned, Some([1; 32]));
        // A wallet open: set_daemon goes to the stand-in, which never
        // answers, so the wallet RPC is restarted with the pin.
        w.open = Some("agreement-wallet".into());
        w.repin_daemon([2; 32]).expect("restarted");
        assert_eq!(*starts.borrow(), [[2; 32]]);
        assert_eq!((w.open.as_deref(), w.repinned), (None, None), "the new process carries the pin; nothing is open");
        let second_pid = w.rpc.0.as_ref().map(WalletRpc::pid).expect("running");
        assert_ne!(second_pid, first_pid);
        // The first stand-in was stopped (and reaped) before the second
        // started: signal 0 finds no such process.
        let probe = std::process::Command::new("/bin/kill").args(["-0", &first_pid.to_string()]).output().expect("kill -0");
        assert!(!probe.status.success(), "the first wallet RPC still runs");
        w.rpc.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    /// A stand-in `monero-wallet-rpc` that answers every JSON-RPC call over
    /// the TLS pair it is given, without digest auth (the client takes a
    /// plain 200), and appends each call to `calls.jsonl` beside its wallet
    /// directory; `set_daemon` fails while `fail-set-daemon` exists there.
    const STAND_IN: &str = r#"
import json, os, ssl, sys, threading, time
from http.server import BaseHTTPRequestHandler, HTTPServer
args = sys.argv[1:]
arg = lambda flag: args[args.index(flag) + 1] if flag in args else None
base = os.path.dirname(os.path.abspath(arg("--wallet-dir")))
def note(entry):
    with open(os.path.join(base, "calls.jsonl"), "a") as f:
        f.write(json.dumps(dict(entry, pid=os.getpid())) + "\n")
note({"start": arg("--daemon-ssl-allowed-fingerprints")})
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a):
        pass
    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        method, params = req["method"], req.get("params", {})
        if method != "get_version":
            note({"method": method, "params": params if method == "set_daemon" else None})
        result = {"get_height": {"height": 201}, "generate_from_keys": {"address": params.get("address")}}.get(method, {})
        reply = {"jsonrpc": "2.0", "id": "0", "result": result}
        if method == "set_daemon" and os.path.exists(os.path.join(base, "fail-set-daemon")):
            reply = {"jsonrpc": "2.0", "id": "0", "error": {"code": -38, "message": "stand-in refuses"}}
        body = json.dumps(reply).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()
        if method == "stop_wallet":
            threading.Thread(target=lambda: (time.sleep(0.2), os._exit(0))).start()
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(arg("--rpc-ssl-certificate"), arg("--rpc-ssl-private-key"))
server = HTTPServer(("127.0.0.1", int(arg("--rpc-bind-port"))), H)
server.socket = ctx.wrap_socket(server.socket, server_side=True)
server.serve_forever()
"#;

    /// The stand-in as a wallet RPC binary, pinned to `pin` (as `main.rs`
    /// starts the real one for a CA node).
    fn answering(dir: &std::path::Path, port: u16, pin: Option<[u8; 32]>) -> WalletRpcConfig {
        let (script, py) = (dir.join("wallet-rpc-answering.sh"), dir.join("stand_in.py"));
        if !script.exists() {
            fs::write(&py, STAND_IN).unwrap();
            fs::write(&script, format!("#!/bin/sh\nexec /usr/bin/env python3 -I '{}' \"$@\"\n", py.display())).unwrap();
            fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
        }
        WalletRpcConfig { binary: script, daemon_tls_pin: pin, daemon_address: "node.example:38081".into(), ..sleeping(dir, port) }
    }

    /// The stand-ins' records: each start's pin, then each call.
    fn calls(dir: &std::path::Path) -> Vec<Value> {
        let text = fs::read_to_string(dir.join("calls.jsonl")).unwrap_or_default();
        text.lines().map(|l| serde_json::from_str(l).unwrap()).collect()
    }

    /// The calls as "method" or "set_daemon <first 4 hex of the pin>",
    /// and each start as "start <first 4 hex of its pin>".
    fn call_names(dir: &std::path::Path) -> Vec<String> {
        calls(dir)
            .iter()
            .map(|c| match (c["method"].as_str(), c["start"].as_str()) {
                (Some("set_daemon"), _) => format!("set_daemon {}", &c["params"]["ssl_allowed_fingerprints"][0].as_str().unwrap()[..4]),
                (Some(m), _) => m.to_string(),
                (None, Some(pin)) => format!("start {}", &pin[..4]),
                (None, None) => "start".into(),
            })
            .collect()
    }

    #[test]
    #[ignore = "runs a python3 stand-in wallet RPC on a port of 127.0.0.1:19600-19699 (or XMR_TEST_PORTS); run with --ignored"]
    fn a_repin_reaches_every_wallet_opened_after_it_and_a_refusal_restarts() {
        let dir = scratch("repin");
        let port = free_port();
        let starts = Rc::new(RefCell::new(Vec::new()));
        let (seen, d) = (Rc::clone(&starts), dir.clone());
        let start = Box::new(move |fp: &[u8; 32]| {
            seen.borrow_mut().push(*fp);
            WalletRpc::spawn(&answering(&d, port, Some(*fp)))
        });
        let first = WalletRpc::spawn(&answering(&dir, port, Some([0xaa; 32]))).expect("stand-in");
        let repin = Repin { daemon_address: "node.example:38081".into(), start };
        let mut w = ManagedWallets::new(first, dir.join("wallets")).with_repin(repin);
        assert_eq!(w.sync("w1", "p"), Ok(201));
        // A renewal: the open wallet is re-pinned in place (SD3-3) ...
        w.repin_daemon([0xbb; 32]).expect("re-pinned");
        // ... and so is each wallet opened or created after it.
        assert_eq!(w.sync("w2", "p"), Ok(201));
        w.create("w3", "addr", "00", 1, "p").expect("created");
        let set_daemon = calls(&dir).into_iter().find(|c| c["method"] == "set_daemon").expect("a set_daemon");
        assert_eq!(
            set_daemon["params"],
            json!({"address": "node.example:38081", "trusted": false, "ssl_support": "enabled", "ssl_allowed_fingerprints": ["bb".repeat(32)]})
        );
        // set_daemon refused: a new wallet RPC with the pin on its command
        // line, the wallet opened there, and no set_daemon needed after.
        fs::write(dir.join("fail-set-daemon"), "").unwrap();
        assert_eq!(w.sync("w4", "p"), Ok(201));
        assert_eq!(*starts.borrow(), [[0xbb; 32]]);
        assert_eq!(w.sync("w5", "p"), Ok(201));
        assert_eq!(
            call_names(&dir),
            [
                "start aaaa", "open_wallet", "auto_refresh", "refresh", "get_height",
                "set_daemon bbbb",
                "open_wallet", "set_daemon bbbb", "auto_refresh", "refresh", "get_height",
                "generate_from_keys", "set_daemon bbbb", "auto_refresh",
                "open_wallet", "set_daemon bbbb", "stop_wallet",
                "start bbbb", "open_wallet", "auto_refresh", "refresh", "get_height",
                "open_wallet", "auto_refresh", "refresh", "get_height",
            ]
        );
        let pids: Vec<u64> = calls(&dir).iter().filter(|c| c.get("start").is_some()).map(|c| c["pid"].as_u64().unwrap()).collect();
        assert_eq!(pids.len(), 2);
        w.rpc.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_repin_without_a_ca_node() {
        let mut w = ManagedWallets { rpc: WalletProcess(None), dir: PathBuf::new(), open: None, repin: None, repinned: None };
        assert!(matches!(w.repin_daemon([1; 32]), Err(WalletError::Spawn(m)) if m.contains("no CA node")));
    }
}
