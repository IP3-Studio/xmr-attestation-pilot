//! `xmr-observer`: one observer of the XMR attestation pilot alpha
//! (`spec/OBSERVER-v1-alpha.md`).
//!
//! ```text
//! xmr-observer init --data DIR             create DIR, a signing key, an API token and the API's TLS identity
//! xmr-observer public-key --data DIR       print the BIP-340 public key
//! xmr-observer api-fingerprint --data DIR  print the SHA-256 of the API's TLS certificate, which clients pin
//! xmr-observer serve --data DIR            run with DIR/observer.json
//! xmr-observer tls-fingerprint HOST:PORT   print a daemon's TLS certificate SHA-256
//! ```
//!
//! Alpha: every observer runs on the operator's own Mac; secrets are 0600
//! files, not encrypted at rest.

mod api_tls;
mod backend;
mod config;
mod http;
mod service;
mod store;

#[cfg(test)]
mod service_tests;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use xmr_attest_protocol::{bip340, hex};
use xmr_monero::daemon::DaemonClient;
use xmr_monero::wallet::{WalletNetwork, WalletRpc, WalletRpcConfig};
use zeroize::Zeroizing;

use crate::backend::ManagedWallets;
use crate::config::Config;
use crate::service::Observer;
use crate::store::{private_dir, read_secret, write_private, Store};

const USAGE: &str = "usage: xmr-observer (init | public-key | api-fingerprint | serve) --data DIR | xmr-observer tls-fingerprint HOST:PORT";

fn data_dir(args: &[String]) -> Result<PathBuf, String> {
    match args {
        [flag, dir] if flag == "--data" => Ok(PathBuf::from(dir)),
        _ => Err(USAGE.to_string()),
    }
}

fn random_bytes<const N: usize>() -> Result<Zeroizing<[u8; N]>, String> {
    let mut b = Zeroizing::new([0u8; N]);
    getrandom::getrandom(&mut b[..]).map_err(|e| format!("random source: {e}"))?;
    Ok(b)
}

fn load_key(dir: &Path) -> Result<Zeroizing<[u8; 32]>, String> {
    let text = read_secret(&dir.join("secrets").join("observer.key"))?;
    let key = hex::decode32(&text).map_err(|_| "secrets/observer.key: expected 64 lowercase hex characters".to_string())?;
    Ok(Zeroizing::new(key))
}

fn cmd_init(dir: &Path) -> Result<(), String> {
    let key_path = dir.join("secrets").join("observer.key");
    if key_path.exists() {
        return Err(format!("{} already exists; refusing to replace an observer key", key_path.display()));
    }
    private_dir(dir).map_err(|e| e.to_string())?;
    private_dir(&dir.join("secrets")).map_err(|e| e.to_string())?;
    // A secret key must be non-zero and below the group order; retry the
    // (astronomically unlikely) other case.
    let (secret, public) = loop {
        let s = random_bytes::<32>()?;
        if let Ok(p) = bip340::public_key(&s) {
            break (s, p);
        }
    };
    write_private(&key_path, hex::encode(&secret[..]).as_bytes()).map_err(|e| e.to_string())?;
    let token = random_bytes::<32>()?;
    write_private(&dir.join("secrets").join("api.token"), hex::encode(&token[..]).as_bytes()).map_err(|e| e.to_string())?;
    // The API's TLS key and certificate; clients pin the certificate.
    api_tls::open_or_create(dir)?;
    println!("{}", hex::encode(&public));
    Ok(())
}

fn cmd_public_key(dir: &Path) -> Result<(), String> {
    let key = load_key(dir)?;
    let public = bip340::public_key(&key).map_err(|e| format!("{e:?}"))?;
    println!("{}", hex::encode(&public));
    Ok(())
}

/// `ps -o FIELD=` for one process, or `None` if there is none. ps runs in a
/// UTF-8 locale: in the C locale (launchd, cron, a clean environment) macOS
/// ps vis-encodes the non-ASCII bytes of a path in the arguments ('é' as
/// 'M-CM-)'), which then never match (review finding WALLET-V3). ps, kill
/// and lsof are run by absolute path, not looked up through PATH.
fn ps_field(pid: u32, field: &str) -> Option<String> {
    let out = Command::new("/bin/ps")
        .env("LC_ALL", "en_US.UTF-8")
        .args(["-p", &pid.to_string(), "-o", &format!("{field}=")])
        .output()
        .ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Whether `pid` is a process this user may signal.
fn alive(pid: u32) -> bool {
    kill(pid, "-0")
}

fn kill(pid: u32, signal: &str) -> bool {
    Command::new("/bin/kill")
        .args([signal, &pid.to_string()])
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// The pid listening on 127.0.0.1:`port`, if lsof shows one (it shows this
/// user's processes).
fn port_holder(port: u16) -> Option<u32> {
    let out = Command::new("/usr/sbin/lsof")
        .args(["-nP", "-a", &format!("-iTCP@127.0.0.1:{port}"), "-sTCP:LISTEN", "-Fp"])
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout).lines().find_map(|l| l.strip_prefix('p')?.parse().ok())
}

/// A process as ps showed it: enough to decide whether it is a child that a
/// crashed run of this observer left behind, and to recognise it again.
struct Proc {
    pid: u32,
    /// The start time, which a process that later gets the same pid does
    /// not share.
    started: String,
    ppid: String,
    comm: String,
    args: String,
}

impl Proc {
    fn of(pid: u32) -> Option<Proc> {
        Some(Proc {
            pid,
            started: ps_field(pid, "lstart")?,
            ppid: ps_field(pid, "ppid")?,
            comm: ps_field(pid, "comm")?,
            args: ps_field(pid, "args")?,
        })
    }

    /// Still running, and still the process that was looked at.
    fn same(&self) -> bool {
        ps_field(self.pid, "lstart").is_some_and(|s| s == self.started)
    }

    /// A `monero-wallet-rpc` whose parent is gone: re-parented to launchd
    /// (pid 1), as a crashed observer's child is.
    fn orphaned_wallet_rpc(&self) -> bool {
        self.ppid == "1" && Path::new(&self.comm).file_name().is_some_and(|n| n == "monero-wallet-rpc")
    }
}

/// SIGTERM, then after 15 s SIGKILL, each only while `p` is still the
/// process that was identified: once it has gone, its pid may belong to any
/// other process (review finding WALLET-V2).
fn stop_orphan(p: &Proc) -> Result<(), String> {
    eprintln!("stopping monero-wallet-rpc (pid {}) left by a crashed run of this observer", p.pid);
    for (signal, wait) in [("-TERM", 15), ("-KILL", 5)] {
        if !p.same() {
            return Ok(());
        }
        kill(p.pid, signal);
        let deadline = Instant::now() + Duration::from_secs(wait);
        while Instant::now() < deadline && p.same() {
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    if p.same() {
        return Err(format!("monero-wallet-rpc (pid {}) left by a crashed run of this observer did not stop", p.pid));
    }
    Ok(())
}

/// Stop `pid` if it is provably a child that a crashed run of this observer
/// left behind: a `monero-wallet-rpc` whose parent is launchd and whose
/// arguments name this observer's wallet directory and port, as `start`
/// passes them. Any other process is left alone. An orphaned
/// `monero-wallet-rpc` that serves this port (`holds_port`), or whose
/// arguments say it does, but that cannot be proven to be that child is an
/// error naming its pid, for an operator to check.
fn stop_if_ours(pid: u32, cfg: &WalletRpcConfig, holds_port: bool) -> Result<(), String> {
    if !alive(pid) {
        return Ok(());
    }
    let Some(p) = Proc::of(pid) else {
        if alive(pid) {
            return Err(format!("pid {pid} may be a monero-wallet-rpc left by a crashed run, but ps cannot show it"));
        }
        return Ok(());
    };
    if !p.orphaned_wallet_rpc() {
        return Ok(());
    }
    if p.args.contains(&cfg.args_marker()) {
        return stop_orphan(&p);
    }
    if !holds_port && !p.args.contains(&format!(" --rpc-bind-port {} ", cfg.port)) {
        return Ok(());
    }
    Err(format!(
        "monero-wallet-rpc pid {pid} (parent launchd, as after a crash) serves 127.0.0.1:{} but cannot be proven to be a \
         child of this observer: its arguments do not show the wallet directory {}. If it is one (started with another \
         spelling of --data, say), stop it with `kill {pid}` and start again.",
        cfg.port,
        cfg.wallet_dir.display()
    ))
}

/// Stop a `monero-wallet-rpc` that a crashed run of this observer left
/// behind: it would hold the wallet RPC port and any open agreement wallet,
/// and this observer could not start. Two places name it: the pid file,
/// written as soon as the child exists, and the port, which an orphan holds
/// even if a crash came before its pid file. Only a process that is provably
/// that child is signalled ([`stop_if_ours`]). The pid file is removed once
/// its process is gone or proven not to be that child, never before, so that
/// a later start can still find it (review finding WALLET-V3).
fn stop_stale_wallet_rpc(pid_file: &Path, cfg: &WalletRpcConfig) -> Result<(), String> {
    if let Some(pid) = fs::read_to_string(pid_file).ok().and_then(|t| t.trim().parse::<u32>().ok()) {
        stop_if_ours(pid, cfg, false)?;
    }
    let _ = fs::remove_file(pid_file);
    if std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, cfg.port)).is_err() {
        if let Some(pid) = port_holder(cfg.port) {
            stop_if_ours(pid, cfg, true)?;
        }
    }
    Ok(())
}

/// The wallet RPC's pid file, removed when this is dropped: on every way
/// out of `serve`, after the child is gone (see [`start_wallet_rpc`]).
struct PidFile(PathBuf);

impl PidFile {
    fn write(&self, pid: u32) -> Result<(), String> {
        write_private(&self.0, pid.to_string().as_bytes()).map_err(|e| format!("{}: {e}", self.0.display()))
    }
}

impl Drop for PidFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Start this observer's `monero-wallet-rpc`, after stopping one that a
/// crashed run left behind. Every path the child is given, and that the
/// stale check compares, starts from the canonical data directory: an
/// orphan of `serve --data observer-1` is still found by `serve --data
/// /X/observer-1` (review finding WALLET-V3). The pid file is written as
/// soon as the child exists, before the wait for it to answer. Its guard
/// comes first in the result, so that it is dropped after the child.
fn start_wallet_rpc(dir: &Path, cfg: &Config) -> Result<(PidFile, WalletRpc, PathBuf), String> {
    let data = fs::canonicalize(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let wallets_dir = data.join("wallets");
    private_dir(&wallets_dir).map_err(|e| e.to_string())?;
    // monero-wallet-rpc logs agreement addresses, amounts and txids even at
    // level 0, so its log lives with the secrets and is never exported.
    let wallet_cfg = WalletRpcConfig {
        binary: cfg.wallet_rpc_binary.clone(),
        network: match cfg.network {
            xmr_attest_protocol::Network::Stagenet => WalletNetwork::Stagenet,
            _ => WalletNetwork::Regtest,
        },
        daemon_address: cfg.daemon.host_port().to_string(),
        daemon_tls_pin: cfg.daemon.tls_pin,
        trusted_daemon: cfg.daemon.is_loopback(),
        wallet_dir: wallets_dir.clone(),
        port: cfg.wallet_rpc_port,
        log_file: data.join("secrets").join("wallet-rpc.log"),
    };
    let pid_path = data.join("wallet-rpc.pid");
    stop_stale_wallet_rpc(&pid_path, &wallet_cfg)?;
    let pid_file = PidFile(pid_path);
    let mut rpc = WalletRpc::start(&wallet_cfg).map_err(|e| format!("wallet RPC: {e:?}"))?;
    pid_file.write(rpc.pid())?;
    rpc.wait_ready().map_err(|e| format!("wallet RPC: {e:?}"))?;
    Ok((pid_file, rpc, wallets_dir))
}

#[cfg(test)]
mod wallet_rpc_start_tests {
    //! `start_wallet_rpc` and the stale check against real orphans (review
    //! findings WALLET-V2 and WALLET-V3). A helper process, this test binary
    //! run again, starts the official `monero-wallet-rpc` v0.18.5.5 (with
    //! `--offline` added by an exec wrapper) as `serve` does and exits
    //! without stopping it, as a crashed observer would; launchd becomes the
    //! child's parent. The tests bind 127.0.0.1:47911-47915 and run ps, lsof
    //! and wallet-rpc, so they are ignored; run them outside the sandbox with
    //! `cargo test -p xmr-observer wallet_rpc_start_tests -- --ignored --test-threads 1`.

    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::thread;

    use xmr_attest_protocol::{Network, Observer as RegObserver, Registry};

    use super::*;
    use crate::config::DaemonEndpoint;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("xmr-observer-start-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch directory");
        fs::canonicalize(&dir).expect("canonical scratch directory")
    }

    fn script(path: &Path, text: &str) -> PathBuf {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o700).open(path).expect("script");
        f.write_all(text.as_bytes()).expect("script");
        path.to_path_buf()
    }

    /// The official wallet-rpc with `--offline` added by an exec wrapper, so
    /// that the child is wallet-rpc itself; its daemon is never contacted.
    fn offline_wallet_rpc(dir: &Path) -> PathBuf {
        let tools = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/monero-aarch64-apple-darwin11-v0.18.5.5");
        let binary = fs::canonicalize(tools.join("monero-wallet-rpc")).expect("monero-wallet-rpc in tools/");
        script(&dir.join("monero-wallet-rpc-offline"), &format!("#!/bin/sh\nexec '{}' --offline \"$@\"\n", binary.display()))
    }

    fn config(binary: &Path, port: u16) -> Config {
        let me = RegObserver { observer_id: "observer-1".into(), public_key: bip340::public_key(&[1; 32]).expect("key") };
        Config {
            observer_id: "observer-1".into(),
            network: Network::Regtest,
            daemon: DaemonEndpoint { url: "http://127.0.0.1:47929".into(), tls_pin: None },
            cross_check_daemon: None,
            wallet_rpc_binary: binary.to_path_buf(),
            wallet_rpc_port: port,
            api_port: 47928,
            app_id: "xmr-pilot-test".into(),
            min_confirmations: 10,
            max_amount_atomic: 1,
            max_not_after_lez_height: 1,
            max_tip_age_seconds: 0,
            restore_span_blocks: 1,
            recheck_seconds: 60,
            registry: Registry::new(1, vec![me], 1).expect("registry"),
        }
    }

    /// Not a test: the crashed observer. With `XMR_CRASHED_OBSERVER` set to
    /// `HOW DATA PORT BINARY` (one per line) it starts the wallet RPC in the
    /// current directory, prints the child's pid and exits without stopping
    /// it. HOW is `now` (`start_wallet_rpc`) or `before-v3` (the code before
    /// WALLET-V3: `--data` as given, the pid file written once it answers).
    #[test]
    #[ignore = "helper process of the other tests in this module"]
    fn crashed_observer() {
        let Ok(spec) = std::env::var("XMR_CRASHED_OBSERVER") else { return };
        let v: Vec<&str> = spec.lines().collect();
        let [how, data, port, binary] = v[..] else { panic!("XMR_CRASHED_OBSERVER: {spec:?}") };
        let (data, cfg) = (Path::new(data), config(Path::new(binary), port.parse().expect("port")));
        // No destructor may run: the child and its pid file stay, as after a
        // crash.
        let pid = match how {
            "now" => {
                let started = start_wallet_rpc(data, &cfg).expect("start");
                let pid = started.1.pid();
                std::mem::forget(started);
                pid
            }
            _ => {
                let rpc = WalletRpc::spawn(&WalletRpcConfig {
                    binary: cfg.wallet_rpc_binary.clone(),
                    network: WalletNetwork::Regtest,
                    daemon_address: cfg.daemon.host_port().to_string(),
                    daemon_tls_pin: None,
                    trusted_daemon: true,
                    wallet_dir: data.join("wallets"),
                    port: cfg.wallet_rpc_port,
                    log_file: data.join("secrets").join("wallet-rpc.log"),
                })
                .expect("start");
                write_private(&data.join("wallet-rpc.pid"), rpc.pid().to_string().as_bytes()).expect("pid file");
                let pid = rpc.pid();
                std::mem::forget(rpc);
                pid
            }
        };
        println!("child {pid}");
        std::process::exit(0);
    }

    /// A wallet RPC that `crashed_observer` left behind; killed at the end of
    /// the test if it is still there.
    struct Orphan(u32);

    impl Drop for Orphan {
        fn drop(&mut self) {
            if Proc::of(self.0).is_some_and(|p| p.orphaned_wallet_rpc()) {
                kill(self.0, "-KILL");
            }
        }
    }

    fn crash_after_start(how: &str, cwd: &Path, data: &str, binary: &Path, port: u16) -> Orphan {
        let out = Command::new(std::env::current_exe().expect("test binary"))
            .args(["--exact", "wallet_rpc_start_tests::crashed_observer", "--ignored", "--nocapture", "--test-threads", "1"])
            .current_dir(cwd)
            .env("XMR_CRASHED_OBSERVER", format!("{how}\n{data}\n{port}\n{}", binary.display()))
            .output()
            .expect("helper process");
        // The harness prints the test's name on the same line.
        let stdout = String::from_utf8_lossy(&out.stdout);
        let pid = stdout.lines().find_map(|l| l.rsplit_once("child ")?.1.trim().parse().ok());
        let orphan = Orphan(pid.unwrap_or_else(|| panic!("helper: {stdout} {}", String::from_utf8_lossy(&out.stderr))));
        let p = Proc::of(orphan.0).expect("the orphan runs");
        assert!(p.orphaned_wallet_rpc(), "pid {}: ppid {}, comm {}", orphan.0, p.ppid, p.comm);
        orphan
    }

    /// A restart stopped the orphan and started a new child; stop that.
    fn check_restarted(orphan: &Orphan, started: (PidFile, WalletRpc, PathBuf), pid_path: &Path) {
        let (pid_file, rpc, _) = started;
        assert!(!alive(orphan.0), "the orphan {} still runs", orphan.0);
        assert_ne!(rpc.pid(), orphan.0);
        assert_eq!(fs::read_to_string(pid_path).expect("pid file"), rpc.pid().to_string());
        rpc.stop();
        drop(pid_file);
        assert!(!pid_path.exists(), "the pid file outlived its child");
    }

    #[test]
    #[ignore = "binds 127.0.0.1:47911 and runs ps, lsof and monero-wallet-rpc"]
    fn an_orphan_is_found_whatever_the_spelling_of_the_data_dir() {
        let dir = scratch("spelling");
        let binary = offline_wallet_rpc(&dir);
        fs::create_dir(dir.join("observer-1")).expect("data dir");
        // `serve --data observer-1` from `dir`, then a crash; then a restart
        // with `--data /DIR/observer-1/.` from elsewhere.
        let orphan = crash_after_start("now", &dir, "observer-1", &binary, 47911);
        let started = start_wallet_rpc(&dir.join("observer-1").join("."), &config(&binary, 47911));
        check_restarted(&orphan, started.expect("the restart stops the orphan"), &dir.join("observer-1").join("wallet-rpc.pid"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    #[ignore = "binds 127.0.0.1:47912 and runs ps, lsof and monero-wallet-rpc"]
    fn an_orphan_with_a_non_ascii_path_is_found_in_the_c_locale() {
        // As under launchd, cron or a clean environment (the helper
        // inherits this too).
        for var in ["LANG", "LC_ALL", "LC_CTYPE"] {
            std::env::remove_var(var);
        }
        let dir = scratch("locale").join("Développement");
        fs::create_dir_all(dir.join("observer-1")).expect("data dir");
        let binary = offline_wallet_rpc(&dir);
        let data = dir.join("observer-1");
        let orphan = crash_after_start("now", &dir, &data.to_string_lossy(), &binary, 47912);
        let started = start_wallet_rpc(&data, &config(&binary, 47912));
        check_restarted(&orphan, started.expect("the restart stops the orphan"), &data.join("wallet-rpc.pid"));
        let _ = fs::remove_dir_all(dir.parent().expect("scratch"));
    }

    #[test]
    #[ignore = "binds 127.0.0.1:47913 and runs ps, lsof and monero-wallet-rpc"]
    fn an_orphan_without_a_pid_file_is_found_on_its_port() {
        let dir = scratch("port");
        let binary = offline_wallet_rpc(&dir);
        let data = dir.join("observer-1");
        fs::create_dir(&data).expect("data dir");
        let orphan = crash_after_start("now", &dir, &data.to_string_lossy(), &binary, 47913);
        // As after a crash between the child's start and its pid file.
        fs::remove_file(data.join("wallet-rpc.pid")).expect("pid file");
        let started = start_wallet_rpc(&data, &config(&binary, 47913));
        check_restarted(&orphan, started.expect("the restart stops the orphan"), &data.join("wallet-rpc.pid"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    #[ignore = "binds 127.0.0.1:47914 and runs ps, lsof and monero-wallet-rpc"]
    fn an_orphan_that_cannot_be_proven_ours_is_named_and_its_pid_file_kept() {
        let dir = scratch("unproven");
        let binary = offline_wallet_rpc(&dir);
        let data = dir.join("observer-1");
        fs::create_dir(&data).expect("data dir");
        // Left by the code before WALLET-V3, started as `--data observer-1`:
        // its arguments show no path this check can match.
        let orphan = crash_after_start("before-v3", &dir, "observer-1", &binary, 47914);
        let err = start_wallet_rpc(&data, &config(&binary, 47914)).err().expect("the start must refuse");
        println!("{err}");
        assert!(err.contains(&format!("pid {}", orphan.0)), "{err}");
        assert!(alive(orphan.0), "a process that is not provably ours was stopped");
        let recorded = fs::read_to_string(data.join("wallet-rpc.pid")).expect("the pid file is kept");
        assert_eq!(recorded.trim(), orphan.0.to_string());
        drop(orphan);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    #[ignore = "binds 127.0.0.1:47915 and runs ps"]
    fn the_pid_file_names_the_child_before_it_answers() {
        let dir = scratch("early");
        // A child that never answers, so the start waits for it.
        let binary = script(&dir.join("never-answers"), "#!/bin/sh\nexec /bin/sleep 30\n");
        let data = dir.join("observer-1");
        fs::create_dir(&data).expect("data dir");
        let pid_path = data.join("wallet-rpc.pid");
        let (data2, cfg) = (data.clone(), config(&binary, 47915));
        let starting = thread::spawn(move || start_wallet_rpc(&data2, &cfg).map(|_| ()));
        let deadline = Instant::now() + Duration::from_secs(5);
        let pid = loop {
            if let Some(pid) = fs::read_to_string(&pid_path).ok().and_then(|t| t.trim().parse::<u32>().ok()) {
                break pid;
            }
            assert!(Instant::now() < deadline, "no pid file while the start waits for the child");
            thread::sleep(Duration::from_millis(20));
        };
        assert!(!starting.is_finished(), "the start was meant to be still waiting");
        assert_eq!(Proc::of(pid).expect("the child runs").ppid, std::process::id().to_string(), "not the start's child");
        // A crash now would leave the pid file for the next start. Here the
        // child dies instead: the start fails and removes it.
        kill(pid, "-KILL");
        let result = starting.join().expect("start thread");
        assert!(result.as_ref().is_err_and(|e| e.contains("exited")), "{result:?}");
        assert!(!pid_path.exists(), "the pid file outlived its child");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    #[ignore = "runs ps"]
    fn signals_go_only_to_the_process_that_was_identified() {
        // An orphan that ignores SIGTERM (launchd reaps it once it dies).
        let out = Command::new("/bin/sh")
            .args(["-c", "trap '' TERM; /bin/sleep 60 >/dev/null 2>&1 & echo $!"])
            .output()
            .expect("sh");
        let pid: u32 = String::from_utf8_lossy(&out.stdout).trim().parse().expect("pid");
        let mut p = Proc::of(pid).expect("ps");
        // As if the process had gone and its pid now named another one.
        p.started = "Thu Jan  1 00:00:00 1970".into();
        stop_orphan(&p).expect("nothing to stop");
        assert!(alive(pid), "a process that is not the one identified got a signal");
        // The process that was identified gets SIGKILL once SIGTERM fails.
        let p = Proc::of(pid).expect("ps");
        let started = Instant::now();
        stop_orphan(&p).expect("stopped");
        assert!(!alive(pid) && started.elapsed() >= Duration::from_secs(15), "{:?}", started.elapsed());
    }
}

/// An exclusive lock on `<data>/observer.lock`, held for the process
/// lifetime: a second `serve` on the same data directory refuses to start
/// before it touches the wallet RPC or the state.
fn lock_data_dir(dir: &Path) -> Result<fs::File, String> {
    use std::os::unix::fs::OpenOptionsExt;
    let path = dir.join("observer.lock");
    let f = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.try_lock().map_err(|_| format!("another xmr-observer is serving {}", dir.display()))?;
    Ok(f)
}

fn daemon_client(d: &config::DaemonEndpoint) -> Result<DaemonClient, String> {
    DaemonClient::new(&d.url, Duration::from_secs(30), d.tls_pin)
}

fn cmd_serve(dir: &Path) -> Result<(), String> {
    let _lock = lock_data_dir(dir)?;
    let cfg_path = dir.join("observer.json");
    let cfg = Config::parse(&fs::read(&cfg_path).map_err(|e| format!("{}: {e}", cfg_path.display()))?)
        .map_err(|e| format!("{}: {e}", cfg_path.display()))?;
    let key = load_key(dir)?;
    let token = read_secret(&dir.join("secrets").join("api.token"))?;
    let store = Store::open(dir, &cfg.observer_id)?;
    // Before the wallet RPC starts: a broken API identity fails here.
    let api = api_tls::open_or_create(dir)?;

    let (_pid_file, rpc, wallets_dir) = start_wallet_rpc(dir, &cfg)?;

    let chain = daemon_client(&cfg.daemon)?;
    let cross: Option<Box<dyn backend::Chain>> = match &cfg.cross_check_daemon {
        Some(d) => Some(Box::new(daemon_client(d)?)),
        None => None,
    };
    let api_port = cfg.api_port;
    let mut obs = Observer::new(cfg, chain, cross, ManagedWallets::new(rpc, wallets_dir), store, key)?;
    let result = http::serve(&mut obs, api_port, &token, api.server);
    let Observer { wallets, .. } = obs;
    wallets.rpc.stop();
    result
}

fn cmd_tls_fingerprint(target: &str) -> Result<(), String> {
    let (host, port) = target.rsplit_once(':').ok_or("expected HOST:PORT")?;
    let port: u16 = port.parse().map_err(|_| "bad port")?;
    let fp = xmr_monero::tls::fetch_fingerprint(host, port, Duration::from_secs(20))?;
    println!("{}", hex::encode(&fp));
    Ok(())
}

/// The fingerprint clients pin for this observer's API (`api_tls`),
/// creating the identity if it is absent.
fn cmd_api_fingerprint(dir: &Path) -> Result<(), String> {
    let api = api_tls::open_or_create(dir)?;
    println!("{}", hex::encode(&api.fingerprint));
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let result = match args.get(1).map(String::as_str) {
        Some("init") => data_dir(&args[2..]).and_then(|d| cmd_init(&d)),
        Some("public-key") => data_dir(&args[2..]).and_then(|d| cmd_public_key(&d)),
        Some("api-fingerprint") => data_dir(&args[2..]).and_then(|d| cmd_api_fingerprint(&d)),
        Some("serve") => data_dir(&args[2..]).and_then(|d| cmd_serve(&d)),
        Some("tls-fingerprint") => match args.get(2..) {
            Some([t]) => cmd_tls_fingerprint(t),
            _ => Err(USAGE.to_string()),
        },
        _ => Err(USAGE.to_string()),
    };
    if let Err(e) = result {
        eprintln!("xmr-observer: {e}");
        std::process::exit(1);
    }
}
