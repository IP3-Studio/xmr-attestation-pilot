//! A supervised `monero-wallet-rpc` child process on loopback.
//!
//! The RPC login is random per start and lives in a 0600 config file, not on
//! the command line, where other local processes could read it. The process
//! is killed when this value is dropped.
//!
//! The wallet port is a loopback port that any local process, another
//! user's included, can hold before the child binds it or take once the
//! child has died; it would then receive every view key and wallet password
//! and could answer in the wallet's name (review finding C-PLENS-1). Each
//! start therefore makes a fresh key and self-signed certificate, writes
//! them as 0600 PEM files beside the login file (deleted with it), and runs
//! wallet-rpc with `--rpc-ssl enabled` and that pair; every call goes over
//! TLS 1.3 pinned to that certificate ([`crate::digest_http`]). The key
//! guards this start only, and like every alpha secret it is readable by
//! other processes of the same macOS user. Two cheap checks fail early: the
//! port must be free before the child starts, and the child must be running
//! before each call; the pin covers the moments between check and use. A
//! listener on the port cannot hold a start or a call up either: each
//! exchange has one deadline in all and ends once the child has exited
//! (review finding WALLET-V1).
//!
//! wallet-rpc v0.18.5.5 reads the pair given with `--rpc-ssl-private-key`
//! and `--rpc-ssl-certificate` as PEM (`contrib/epee/src/net_ssl.cpp`,
//! `ssl_authentication_t::use_ssl_certificate`), leaves TLS 1.2 and 1.3
//! enabled (`create_context`), and with `--rpc-ssl enabled` starts the
//! handshake before reading anything (`abstract_tcp_server2.inl`,
//! `start_handshake`).
//!
//! The login file and the TLS pair (this start's runtime files) go in the
//! wallet directory unless the caller names a runtime folder
//! ([`WalletRpc::start_in`], [`WalletRpcConfig::run_files`]): the app's
//! funder wallet lives outside the app's data, and its login and key must
//! not be left there by a crash (review finding F7). The log goes wherever
//! `log_file` says; a caller with a runtime folder puts it there too.
//!
//! Every start names the wallet's shared ring database folder with
//! `--shared-ringdb-dir` (review finding RS L1): wallet-rpc's default is
//! `~/.shared-ringdb`, outside the app's data, and the store any real
//! Monero wallet of the user shares. The caller names the folder
//! ([`WalletRpc::start_with`]; the app's is `<data>/<mode>/secrets/ringdb`);
//! a start that names none uses [`WalletRpcConfig::fallback_ringdb_dir`],
//! beside its own files. The folder is created mode 0700. On stagenet
//! wallet-rpc v0.18.5.5 keeps the database in a `stagenet` subfolder of it
//! (`wallet2::make_basic`); regtest wallets run with mainnet rules and use
//! the folder itself.
//!
//! `incoming_transfers` and `get_transfer_by_txid` report account 0 only
//! (`wallet_rpc_server.cpp`, v0.18.5.5: both filter on `account_index`,
//! default 0). The observers only accept payments to the primary address,
//! which is account 0, subaddress 0.

use std::fs;
use std::io::Write;
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::digest_http::{DigestClient, HttpError};
use crate::hex32;

/// How long one wallet call may take in all (a refresh can scan many blocks).
const CALL_TIMEOUT: Duration = Duration::from_secs(600);
/// How long a start may wait for the child to answer.
const START_TIMEOUT: Duration = Duration::from_secs(60);
/// How long one readiness probe may take in all (and never past the start's
/// deadline), so that a listener that took the port cannot hold the start
/// up, however it answers.
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalletNetwork {
    Stagenet,
    /// A wallet against a private regtest (fakechain) daemon: mainnet address
    /// rules, `--allow-mismatched-daemon-version`.
    Regtest,
}

pub struct WalletRpcConfig {
    pub binary: PathBuf,
    pub network: WalletNetwork,
    /// `host:port` of the observer's own daemon.
    pub daemon_address: String,
    /// SHA-256 of the daemon's TLS certificate; set for every non-loopback
    /// daemon, which wallet-rpc then reaches only over TLS with that
    /// certificate (`--daemon-ssl-allowed-fingerprints`). A node checked by
    /// its CA (`crate::tls::DaemonTls::Ca`) gets the fingerprint that just
    /// passed [`crate::tls::verified_fingerprint`]: wallet-rpc never gets a
    /// CA file, since it would check no host name with one (0.2.1, design
    /// D8). A start without a pin for a daemon off loopback is refused.
    pub daemon_tls_pin: Option<[u8; 32]>,
    /// Only for a daemon on loopback that the observer runs itself; refused
    /// for any other daemon.
    pub trusted_daemon: bool,
    pub wallet_dir: PathBuf,
    pub port: u16,
    pub log_file: PathBuf,
}

impl WalletRpcConfig {
    /// The child's arguments that name its wallet directory and port, as
    /// `ps -o args=` shows them inside its command line (one space between
    /// arguments, and one at each end so that no other directory or port
    /// matches as a prefix): how a restarted observer recognises a child
    /// that a crashed run left behind. [`WalletRpc::start`] passes exactly
    /// this sequence.
    pub fn args_marker(&self) -> String {
        format!(" --wallet-dir {} --rpc-bind-ip 127.0.0.1 --rpc-bind-port {} ", self.wallet_dir.display(), self.port)
    }

    /// This start's runtime files, in this order: the login config file
    /// `wallet-rpc-<port>.conf`, the TLS key `wallet-rpc-<port>.key.pem`
    /// and the certificate `wallet-rpc-<port>.cert.pem`. They go in
    /// `runtime_dir` if given, else in the wallet directory.
    pub fn run_files(&self, runtime_dir: Option<&Path>) -> [PathBuf; 3] {
        let dir = runtime_dir.unwrap_or(&self.wallet_dir);
        ["conf", "key.pem", "cert.pem"].map(|ext| dir.join(format!("wallet-rpc-{}.{ext}", self.port)))
    }

    /// The shared ring database folder of a start whose caller names none
    /// ([`WalletRpc::start`], [`WalletRpc::start_in`]): `ringdb` in
    /// `runtime_dir` if given, else in the wallet directory. Never
    /// wallet-rpc's own default, `~/.shared-ringdb`.
    pub fn fallback_ringdb_dir(&self, runtime_dir: Option<&Path>) -> PathBuf {
        runtime_dir.unwrap_or(&self.wallet_dir).join("ringdb")
    }

    /// The child's command line, with this start's login file and TLS pair;
    /// [`prepare_start`] adds the ring database folder.
    fn command(&self, config_file: &Path, key_file: &Path, cert_file: &Path) -> Command {
        let mut cmd = Command::new(&self.binary);
        match self.network {
            WalletNetwork::Stagenet => cmd.arg("--stagenet"),
            WalletNetwork::Regtest => cmd.arg("--allow-mismatched-daemon-version"),
        };
        cmd.arg("--config-file")
            .arg(config_file)
            .args(["--daemon-address", &self.daemon_address])
            .arg(if self.trusted_daemon { "--trusted-daemon" } else { "--untrusted-daemon" })
            .args(match self.daemon_tls_pin {
                Some(pin) => vec![
                    "--daemon-ssl".to_string(),
                    "enabled".to_string(),
                    "--daemon-ssl-allowed-fingerprints".to_string(),
                    xmr_attest_protocol::hex::encode(&pin),
                ],
                None => vec!["--daemon-ssl".to_string(), "disabled".to_string()],
            })
            // The sequence `args_marker` shows.
            .arg("--wallet-dir")
            .arg(&self.wallet_dir)
            .args(["--rpc-bind-ip", "127.0.0.1", "--rpc-bind-port", &self.port.to_string()])
            .args(["--rpc-ssl", "enabled", "--rpc-ssl-private-key"])
            .arg(key_file)
            .arg("--rpc-ssl-certificate")
            .arg(cert_file)
            .args(["--non-interactive", "--log-level", "0", "--log-file"])
            .arg(&self.log_file)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalletError {
    Spawn(String),
    Http(String),
    Rpc { code: i64, message: String },
    Malformed(String),
}

/// One account-0 entry of `get_transfer_by_txid`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletTransfer {
    /// "in", "block" (coinbase), "pool", "out", ...
    pub kind: String,
    pub amount: u64,
    pub amounts: Vec<u64>,
    pub height: u64,
    pub subaddr_major: u32,
    pub subaddr_minor: u32,
    pub double_spend_seen: bool,
    pub unlock_time: u64,
}

/// One owned output of account 0, from `incoming_transfers`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedOutput {
    pub tx_hash: [u8; 32],
    pub pubkey: [u8; 32],
    pub amount: u64,
    pub global_index: u64,
    pub block_height: u64,
    pub subaddr_major: u32,
    pub subaddr_minor: u32,
    /// Spendable now: unlock_time passed and Monero's 10-block spendable age.
    pub unlocked: bool,
}

pub struct WalletRpc {
    child: Child,
    http: DigestClient,
    /// The login config file and the TLS key and certificate.
    files: RunFiles,
}

/// Files that exist for one start of the child only: removed on drop, also
/// when the start fails part-way.
struct RunFiles(Vec<PathBuf>);

impl RunFiles {
    /// Write `data` to a new file only this user can read. A stale file is
    /// replaced; `create_new` does not follow a link planted in its place.
    fn write(&mut self, path: PathBuf, data: &[u8]) -> Result<(), WalletError> {
        let _ = fs::remove_file(&path);
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|e| WalletError::Spawn(format!("{}: {e}", path.display())))?;
        self.0.push(path);
        f.write_all(data).map_err(|e| WalletError::Spawn(e.to_string()))
    }

    fn remove(&mut self) {
        for path in self.0.drain(..) {
            let _ = fs::remove_file(path);
        }
    }
}

impl Drop for RunFiles {
    fn drop(&mut self) {
        self.remove();
    }
}

/// Refuse a port something already listens on: wallet-rpc could not bind
/// it, and until the child had exited every request would reach that
/// listener. This only fails early; the pinned TLS is what keeps requests
/// from any listener that is not the child.
fn ensure_port_free(port: u16) -> Result<(), WalletError> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, port)).map(drop).map_err(|e| {
        WalletError::Spawn(format!("127.0.0.1:{port} is already in use ({e}); not starting monero-wallet-rpc there"))
    })
}

/// A fresh ECDSA P-256 key and self-signed certificate for one start: both
/// as PEM, and the SHA-256 of the certificate's DER encoding to pin.
fn tls_identity() -> Result<(Zeroizing<String>, String, [u8; 32]), WalletError> {
    let err = |e: rcgen::Error| WalletError::Spawn(format!("TLS certificate: {e}"));
    let key = rcgen::KeyPair::generate().map_err(err)?;
    let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).map_err(err)?.self_signed(&key).map_err(err)?;
    Ok((Zeroizing::new(key.serialize_pem()), cert.pem(), crate::tls::fingerprint(cert.der())))
}

/// `dir`, mode 0700 with any missing parents; an existing folder is left
/// as it is.
fn private_dir(dir: &Path) -> Result<(), WalletError> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| WalletError::Spawn(format!("{}: {e}", dir.display())))
}

/// The wallet directory (wallet-rpc needs it) and, if given, the runtime
/// folder, mode 0700 with any missing parents.
fn make_dirs(cfg: &WalletRpcConfig, runtime_dir: Option<&Path>) -> Result<(), WalletError> {
    fs::create_dir_all(&cfg.wallet_dir).map_err(|e| WalletError::Spawn(e.to_string()))?;
    if let Some(dir) = runtime_dir {
        private_dir(dir)?;
    }
    Ok(())
}

/// One start's runtime files ([`WalletRpcConfig::run_files`]) with a fresh
/// login and TLS pair, the client that uses them, and the child's command
/// line that names them.
fn write_run_files(cfg: &WalletRpcConfig, runtime_dir: Option<&Path>) -> Result<(RunFiles, DigestClient, Command), WalletError> {
    let user = "observer".to_string();
    let password = random_hex(24)?;
    let (tls_key, tls_cert, tls_pin) = tls_identity()?;
    let mut files = RunFiles(Vec::new());
    let [config_file, key_file, cert_file] = cfg.run_files(runtime_dir);
    files.write(config_file.clone(), format!("rpc-login={user}:{password}\n").as_bytes())?;
    files.write(key_file.clone(), tls_key.as_bytes())?;
    files.write(cert_file.clone(), tls_cert.as_bytes())?;
    let http = DigestClient::new(cfg.port, user, password, tls_pin).map_err(WalletError::Spawn)?;
    Ok((files, http, cfg.command(&config_file, &key_file, &cert_file)))
}

/// `127.0.0.1:PORT`: a daemon on loopback.
fn loopback_daemon(address: &str) -> bool {
    address.strip_prefix("127.0.0.1:").is_some_and(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()))
}

/// A daemon off loopback is reached only over TLS with a pin, and is never
/// trusted. This guards the callers' `is_loopback` decisions: an endpoint in
/// CA mode has no pin of its own (0.2.1), and a caller that forgot to pass
/// the verified one would otherwise turn wallet TLS off.
fn check_daemon(cfg: &WalletRpcConfig) -> Result<(), WalletError> {
    if loopback_daemon(&cfg.daemon_address) {
        return Ok(());
    }
    if cfg.daemon_tls_pin.is_none() {
        return Err(WalletError::Spawn(format!("the daemon {} is not on loopback and has no TLS pin", cfg.daemon_address)));
    }
    if cfg.trusted_daemon {
        return Err(WalletError::Spawn(format!("the daemon {} is not on loopback and cannot be trusted", cfg.daemon_address)));
    }
    Ok(())
}

/// Everything a start does before it spawns the child: the daemon check,
/// its folders, the ring database folder (0700), `port_free` (the port
/// check), then its runtime files, and the command line that names them and
/// `--shared-ringdb-dir <ringdb_dir>`. The only way a child is started.
fn prepare_start(
    cfg: &WalletRpcConfig,
    runtime_dir: Option<&Path>,
    ringdb_dir: &Path,
    port_free: impl FnOnce(u16) -> Result<(), WalletError>,
) -> Result<(RunFiles, DigestClient, Command), WalletError> {
    check_daemon(cfg)?;
    make_dirs(cfg, runtime_dir)?;
    private_dir(ringdb_dir)?;
    port_free(cfg.port)?;
    let (files, http, mut cmd) = write_run_files(cfg, runtime_dir)?;
    cmd.arg("--shared-ringdb-dir").arg(ringdb_dir);
    Ok((files, http, cmd))
}

fn random_hex(n: usize) -> Result<String, WalletError> {
    let mut b = vec![0u8; n];
    getrandom::getrandom(&mut b).map_err(|_| WalletError::Spawn("rng".into()))?;
    Ok(xmr_attest_protocol::hex::encode(&b))
}

fn malformed(what: &str) -> WalletError {
    WalletError::Malformed(what.to_string())
}

fn u64_at(v: &Value, k: &str) -> Result<u64, WalletError> {
    v[k].as_u64().ok_or_else(|| malformed(k))
}

fn subaddr(v: &Value) -> Result<(u32, u32), WalletError> {
    let s = &v["subaddr_index"];
    let part = |k: &str| s[k].as_u64().and_then(|x| u32::try_from(x).ok()).ok_or_else(|| malformed("subaddr_index"));
    Ok((part("major")?, part("minor")?))
}

/// How `child` ended, or `None` while it runs. Reaps it once it has exited.
fn how_exited(child: &mut Child) -> Option<String> {
    match child.try_wait() {
        Ok(None) => None,
        Ok(Some(status)) => Some(format!("exited ({status})")),
        Err(e) => Some(format!("is in an unknown state ({e})")),
    }
}

impl WalletRpc {
    /// Start the child and wait until it answers: [`WalletRpc::start`],
    /// then [`WalletRpc::wait_ready`].
    pub fn spawn(cfg: &WalletRpcConfig) -> Result<Self, WalletError> {
        let mut w = Self::start(cfg)?;
        w.wait_ready()?;
        Ok(w)
    }

    /// Start the child without waiting for it to answer, so that a caller
    /// can record its pid before anything else can fail or crash (review
    /// finding WALLET-V3: an observer killed during the wait left an orphan
    /// that nothing recorded). Dropping the value kills the child.
    pub fn start(cfg: &WalletRpcConfig) -> Result<Self, WalletError> {
        Self::start_in(cfg, None)
    }

    /// [`WalletRpc::spawn`], with this start's runtime files (the RPC login
    /// and the TLS pair, [`WalletRpcConfig::run_files`]) in `runtime_dir`
    /// instead of the wallet directory when it is given.
    pub fn spawn_in(cfg: &WalletRpcConfig, runtime_dir: Option<&Path>) -> Result<Self, WalletError> {
        let mut w = Self::start_in(cfg, runtime_dir)?;
        w.wait_ready()?;
        Ok(w)
    }

    /// [`WalletRpc::start`], with this start's runtime files in
    /// `runtime_dir` instead of the wallet directory when it is given. A
    /// missing runtime folder is created, mode 0700 (with any missing
    /// parents); nothing is then written in the wallet directory, which is
    /// still created if missing, as wallet-rpc needs it. The ring database
    /// goes in [`WalletRpcConfig::fallback_ringdb_dir`].
    pub fn start_in(cfg: &WalletRpcConfig, runtime_dir: Option<&Path>) -> Result<Self, WalletError> {
        Self::start_with(cfg, runtime_dir, &cfg.fallback_ringdb_dir(runtime_dir))
    }

    /// [`WalletRpc::spawn_in`], with the wallet's shared ring database in
    /// `ringdb_dir` (`--shared-ringdb-dir`; the app's is
    /// `<data>/<mode>/secrets/ringdb`).
    pub fn spawn_with(cfg: &WalletRpcConfig, runtime_dir: Option<&Path>, ringdb_dir: &Path) -> Result<Self, WalletError> {
        let mut w = Self::start_with(cfg, runtime_dir, ringdb_dir)?;
        w.wait_ready()?;
        Ok(w)
    }

    /// [`WalletRpc::start_in`], with the wallet's shared ring database in
    /// `ringdb_dir` (`--shared-ringdb-dir`), created mode 0700 with any
    /// missing parents if it is missing. Several wallet RPCs may share one
    /// folder (it is an LMDB store, opened by each).
    pub fn start_with(cfg: &WalletRpcConfig, runtime_dir: Option<&Path>, ringdb_dir: &Path) -> Result<Self, WalletError> {
        let (files, http, mut cmd) = prepare_start(cfg, runtime_dir, ringdb_dir, ensure_port_free)?;
        let child = cmd.spawn().map_err(|e| WalletError::Spawn(e.to_string()))?;
        Ok(WalletRpc { child, http, files })
    }

    /// Wait until the child answers `get_version` over the pinned TLS: at
    /// most 60 s in all, each probe at most 10 s and never past that, and
    /// no longer once the child has exited. A listener that took the port
    /// before the child could bind it once held the start for as long as it
    /// kept sending a byte now and then (review finding WALLET-V1).
    pub fn wait_ready(&mut self) -> Result<(), WalletError> {
        self.wait_ready_within(START_TIMEOUT)
    }

    fn wait_ready_within(&mut self, limit: Duration) -> Result<(), WalletError> {
        let deadline = Instant::now() + limit;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let e = match self.call_within("get_version", json!({}), PROBE_TIMEOUT.min(left)) {
                Ok(_) => return Ok(()),
                Err(e) => e,
            };
            if let Some(how) = self.exited() {
                return Err(WalletError::Spawn(format!("monero-wallet-rpc {how} before answering; last attempt: {e:?}")));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(WalletError::Spawn(format!("monero-wallet-rpc did not answer within {limit:?}: {e:?}")));
            }
            std::thread::sleep(left.min(Duration::from_millis(500)));
        }
    }

    /// How the child ended, or `None` while it runs.
    fn exited(&mut self) -> Option<String> {
        how_exited(&mut self.child)
    }

    /// The child's process id (for a pid file that lets a restarted
    /// observer stop a child its crashed predecessor left behind).
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
        self.call_within(method, params, CALL_TIMEOUT)
    }

    fn call_within(&mut self, method: &str, params: Value, timeout: Duration) -> Result<Value, WalletError> {
        // Once the child has exited its port is anyone's to take.
        if let Some(how) = self.exited() {
            return Err(WalletError::Spawn(format!("monero-wallet-rpc {how}; nothing sent")));
        }
        let body = serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": "0", "method": method, "params": params}))
            .map_err(|e| WalletError::Malformed(e.to_string()))?;
        // The exchange also ends as soon as the child exits: whatever then
        // keeps it going on the port is not the child.
        let child = &mut self.child;
        let mut child_exited = || how_exited(child).map(|how| format!("monero-wallet-rpc {how} during the call"));
        let reply = self.http.post("/json_rpc", &body, timeout, &mut child_exited).map_err(|e| {
            WalletError::Http(match e {
                HttpError::Io(e) => e.to_string(),
                HttpError::Protocol(s) => s,
                HttpError::Status(s) => format!("HTTP {s}"),
            })
        })?;
        let v: Value = serde_json::from_slice(&reply).map_err(|_| malformed("json"))?;
        if let Some(e) = v.get("error") {
            return Err(WalletError::Rpc {
                code: e["code"].as_i64().unwrap_or(0),
                message: e["message"].as_str().unwrap_or("").to_string(),
            });
        }
        v.get("result").cloned().ok_or_else(|| malformed("result"))
    }

    /// Create a view-only wallet file from an address and private view key.
    pub fn generate_view_only(
        &mut self,
        filename: &str,
        address: &str,
        view_key_hex: &str,
        restore_height: u64,
        password: &str,
    ) -> Result<(), WalletError> {
        let r = self.call(
            "generate_from_keys",
            json!({"filename": filename, "address": address, "viewkey": view_key_hex,
                   "restore_height": restore_height, "password": password, "autosave_current": true}),
        )?;
        if r["address"].as_str() != Some(address) {
            return Err(malformed("generate_from_keys returned a different address"));
        }
        Ok(())
    }

    pub fn open(&mut self, filename: &str, password: &str) -> Result<(), WalletError> {
        self.call("open_wallet", json!({"filename": filename, "password": password})).map(|_| ())
    }

    pub fn close(&mut self) -> Result<(), WalletError> {
        self.call("close_wallet", json!({"autosave_current": true})).map(|_| ())
    }

    /// The open wallet's primary address.
    pub fn address(&mut self) -> Result<String, WalletError> {
        let r = self.call("get_address", json!({"account_index": 0}))?;
        r["address"].as_str().map(str::to_string).ok_or_else(|| malformed("address"))
    }

    /// Turn off the wallet's background refresh, so scans happen only when
    /// the observer calls [`WalletRpc::refresh`].
    pub fn disable_auto_refresh(&mut self) -> Result<(), WalletError> {
        self.call("auto_refresh", json!({"enable": false})).map(|_| ())
    }

    pub fn refresh(&mut self) -> Result<(), WalletError> {
        self.call("refresh", json!({})).map(|_| ())
    }

    /// Number of blocks the wallet has scanned (the next height it will scan).
    pub fn height(&mut self) -> Result<u64, WalletError> {
        u64_at(&self.call("get_height", json!({}))?, "height")
    }

    /// Every account-0 entry the wallet holds for `txid` (one per subaddress
    /// it paid; the pool included), or `None` if it knows none.
    pub fn transfers_by_txid(&mut self, txid: &[u8; 32]) -> Result<Option<Vec<WalletTransfer>>, WalletError> {
        let params = json!({"txid": xmr_attest_protocol::hex::encode(txid), "account_index": 0});
        let r = match self.call("get_transfer_by_txid", params) {
            Ok(r) => r,
            Err(WalletError::Rpc { code: -8, .. }) => return Ok(None),
            Err(e) => return Err(e),
        };
        let list = r["transfers"].as_array().ok_or_else(|| malformed("transfers"))?;
        let entries = list
            .iter()
            .map(|t| {
                let (major, minor) = subaddr(t)?;
                let amounts = match t.get("amounts") {
                    Some(Value::Array(a)) => {
                        a.iter().map(|x| x.as_u64().ok_or_else(|| malformed("amounts[]"))).collect::<Result<_, _>>()?
                    }
                    _ => Vec::new(),
                };
                Ok(WalletTransfer {
                    kind: t["type"].as_str().ok_or_else(|| malformed("type"))?.to_string(),
                    amount: u64_at(t, "amount")?,
                    amounts,
                    height: u64_at(t, "height")?,
                    subaddr_major: major,
                    subaddr_minor: minor,
                    double_spend_seen: t["double_spend_seen"].as_bool().unwrap_or(false),
                    unlock_time: u64_at(t, "unlock_time")?,
                })
            })
            .collect::<Result<Vec<_>, WalletError>>()?;
        Ok(if entries.is_empty() { None } else { Some(entries) })
    }

    /// Every output the wallet owns in account 0, in any transaction.
    pub fn incoming_transfers(&mut self) -> Result<Vec<OwnedOutput>, WalletError> {
        let r = self.call("incoming_transfers", json!({"transfer_type": "all", "account_index": 0}))?;
        let Some(list) = r.get("transfers").and_then(Value::as_array) else {
            return Ok(Vec::new());
        };
        list.iter()
            .map(|t| {
                let (major, minor) = subaddr(t)?;
                Ok(OwnedOutput {
                    tx_hash: t["tx_hash"].as_str().and_then(hex32).ok_or_else(|| malformed("tx_hash"))?,
                    pubkey: t["pubkey"].as_str().and_then(hex32).ok_or_else(|| malformed("pubkey"))?,
                    amount: u64_at(t, "amount")?,
                    global_index: u64_at(t, "global_index")?,
                    block_height: u64_at(t, "block_height")?,
                    subaddr_major: major,
                    subaddr_minor: minor,
                    unlocked: t["unlocked"].as_bool().ok_or_else(|| malformed("unlocked"))?,
                })
            })
            .collect()
    }

    /// Stop the child cleanly (it saves the open wallet), or kill it after
    /// 30 s. `stop_wallet` is refused (-13 "No wallet file") when no wallet
    /// is open; SIGTERM then makes wallet-rpc's signal handler stop it.
    pub fn stop(self) {
        // kill(2) itself: running `kill` would look it up through PATH.
        self.stop_with(|pid, sig| {
            // SAFETY: kill(2) only reads its two integers; the pid is
            // positive, so it names one process, never a group.
            unsafe { libc::kill(pid, sig) };
        });
    }

    /// [`WalletRpc::stop`], sending signals with `kill` (the tests record them).
    fn stop_with(mut self, kill: impl FnOnce(libc::pid_t, libc::c_int)) {
        if self.call("stop_wallet", json!({})).is_err() {
            // Only a child that has not been reaped: once try_wait has
            // collected its exit status (every call does, before it sends
            // anything), its pid is free for the system to give to any other
            // process (review finding WALLET-V2). An exited child keeps its
            // pid until it is reaped, so this check has no race.
            if let Ok(None) = self.child.try_wait() {
                if let Some(pid) = libc::pid_t::try_from(self.child.id()).ok().filter(|p| *p > 0) {
                    kill(pid, libc::SIGTERM);
                }
            }
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if self.child.try_wait().ok().flatten().is_some() {
                return;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

impl Drop for WalletRpc {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        self.files.remove();
    }
}

#[cfg(test)]
#[path = "wallet_tests.rs"]
mod tests;

/// Review finding RS L1: every start names its shared ring database folder.
/// Binds no port and runs no wallet-rpc: they run a start's own steps up
/// to the spawn.
#[cfg(test)]
mod ringdb_tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("xmr-monero-ringdb-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch directory");
        dir
    }

    fn config(dir: &Path, network: WalletNetwork) -> WalletRpcConfig {
        WalletRpcConfig {
            binary: "/opt/monero/monero-wallet-rpc".into(),
            network,
            daemon_address: "127.0.0.1:47999".into(),
            daemon_tls_pin: None,
            trusted_daemon: true,
            wallet_dir: dir.join("data/dev/payer"),
            port: 47950,
            log_file: dir.join("data/dev/secrets/payer-wallet-rpc.log"),
        }
    }

    fn args(cmd: &Command) -> Vec<String> {
        cmd.get_args().map(|a| a.to_string_lossy().into_owned()).collect()
    }

    /// Every value given with `flag`.
    fn values_of(cmd: &Command, flag: &str) -> Vec<String> {
        let a = args(cmd);
        a.iter().enumerate().filter(|(_, x)| *x == flag).map(|(i, _)| a.get(i + 1).cloned().unwrap_or_default()).collect()
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).expect("exists").permissions().mode() & 0o777
    }

    #[test]
    fn a_start_names_the_callers_ringdb_folder_once_and_makes_it_0700() {
        for network in [WalletNetwork::Regtest, WalletNetwork::Stagenet] {
            let dir = scratch("caller");
            let cfg = config(&dir, network);
            let ringdb = dir.join("data/dev/secrets/ringdb");
            let runtime = dir.join("data/dev/secrets/payer-rpc");
            for runtime_dir in [None, Some(runtime.as_path())] {
                let mut checked = None;
                let (_files, _http, cmd) = prepare_start(&cfg, runtime_dir, &ringdb, |port| {
                    checked = Some(port);
                    Ok(())
                })
                .expect("prepared");
                assert_eq!(checked, Some(cfg.port), "the port is still checked");
                assert_eq!(values_of(&cmd, "--shared-ringdb-dir"), vec![ringdb.display().to_string()]);
                assert!(ringdb.is_dir());
                assert_eq!(mode(&ringdb), 0o700);
                // Nothing else moved: the args marker and the runtime files.
                let line = std::iter::once(cmd.get_program()).chain(cmd.get_args()).map(|a| a.to_string_lossy()).collect::<Vec<_>>().join(" ");
                assert!(line.contains(&cfg.args_marker()), "{line:?}");
                assert_eq!(values_of(&cmd, "--config-file"), vec![cfg.run_files(runtime_dir)[0].display().to_string()]);
                assert_eq!(values_of(&cmd, "--log-file"), vec![cfg.log_file.display().to_string()]);
            }
            let _ = fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn missing_parents_of_the_ringdb_folder_are_made_0700_and_an_existing_folder_is_kept() {
        let dir = scratch("parents");
        let cfg = config(&dir, WalletNetwork::Stagenet);
        let secrets = dir.join("data/stagenet/secrets");
        let ringdb = secrets.join("ringdb");
        prepare_start(&cfg, None, &ringdb, |_| Ok(())).expect("prepared");
        assert_eq!((mode(&secrets), mode(&ringdb)), (0o700, 0o700));
        // A second start (another wallet RPC of the same mode) reuses it.
        fs::write(ringdb.join("data.mdb"), b"kept").expect("write");
        prepare_start(&cfg, None, &ringdb, |_| Ok(())).expect("prepared again");
        assert_eq!(fs::read(ringdb.join("data.mdb")).expect("kept"), b"kept");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_refused_port_leaves_no_runtime_files() {
        let dir = scratch("refused");
        let cfg = config(&dir, WalletNetwork::Regtest);
        let ringdb = dir.join("data/dev/secrets/ringdb");
        let err = prepare_start(&cfg, None, &ringdb, |p| Err(WalletError::Spawn(format!("{p} taken")))).err().expect("refused");
        assert_eq!(err, WalletError::Spawn("47950 taken".into()));
        assert!(cfg.run_files(None).iter().all(|f| !f.exists()));
        let _ = fs::remove_dir_all(dir);
    }

    /// A start whose caller names no folder (`start`, `spawn`, `start_in`,
    /// `spawn_in`) still passes one, beside its own files and never under
    /// the home folder.
    #[test]
    fn the_fallback_ringdb_folder_is_beside_the_starts_own_files() {
        let dir = scratch("fallback");
        let cfg = config(&dir, WalletNetwork::Stagenet);
        let runtime = dir.join("data/stagenet/secrets/funder-rpc");
        assert_eq!(cfg.fallback_ringdb_dir(None), cfg.wallet_dir.join("ringdb"));
        assert_eq!(cfg.fallback_ringdb_dir(Some(&runtime)), runtime.join("ringdb"));
        for runtime_dir in [None, Some(runtime.as_path())] {
            let fallback = cfg.fallback_ringdb_dir(runtime_dir);
            let (_files, _http, cmd) = prepare_start(&cfg, runtime_dir, &fallback, |_| Ok(())).expect("prepared");
            assert_eq!(values_of(&cmd, "--shared-ringdb-dir"), vec![fallback.display().to_string()]);
            assert!(fallback.starts_with(&dir));
            if let Some(home) = std::env::var_os("HOME") {
                assert!(!fallback.starts_with(Path::new(&home).join(".shared-ringdb")));
            }
        }
        let _ = fs::remove_dir_all(dir);
    }
}
