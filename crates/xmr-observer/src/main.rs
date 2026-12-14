//! `xmr-observer`: one observer of the XMR attestation pilot alpha
//! (`spec/OBSERVER-v1-alpha.md`).
//!
//! ```text
//! xmr-observer init --data DIR             create DIR, a signing key, an API token and the API's TLS identity
//! xmr-observer public-key --data DIR       print the BIP-340 public key
//! xmr-observer api-fingerprint --data DIR  print the SHA-256 of the API's TLS certificate, which clients pin
//! xmr-observer serve --data DIR [--ringdb-dir DIR]
//!                                          run with DIR/observer.json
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

const USAGE: &str = "usage: xmr-observer (init | public-key | api-fingerprint) --data DIR | xmr-observer serve --data DIR [--ringdb-dir DIR] | xmr-observer tls-fingerprint HOST:PORT";

fn data_dir(args: &[String]) -> Result<PathBuf, String> {
    match args {
        [flag, dir] if flag == "--data" => Ok(PathBuf::from(dir)),
        _ => Err(USAGE.to_string()),
    }
}

/// `serve`'s arguments: `--data DIR`, then optionally `--ringdb-dir DIR`,
/// the wallet RPC's shared ring database (`--shared-ringdb-dir`, review
/// RS L1). The pilot passes its mode's `<data>/<mode>/secrets/ringdb`;
/// without it the folder is `DIR/wallets/ringdb`, inside the observer's
/// own data, never `~/.shared-ringdb`.
fn serve_args(args: &[String]) -> Result<(PathBuf, Option<PathBuf>), String> {
    match args {
        [flag, dir] if flag == "--data" => Ok((PathBuf::from(dir), None)),
        [flag, dir, rflag, ringdb] if flag == "--data" && rflag == "--ringdb-dir" && !ringdb.is_empty() => {
            Ok((PathBuf::from(dir), Some(PathBuf::from(ringdb))))
        }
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

// Process inspection. macOS asks `/bin/ps`, `/bin/kill` and `/usr/sbin/lsof`
// (unchanged from 0.1.0). Linux reads `/proc` and calls kill(2) itself:
// `/bin/ps` and `/bin/kill` are missing on NixOS and lsof on minimal
// installs (design 3.5, D15).

/// What looks at processes, for messages.
#[cfg(not(target_os = "linux"))]
const INSPECTOR: &str = "ps";
#[cfg(target_os = "linux")]
const INSPECTOR: &str = "/proc";

/// `ps -o FIELD=` for one process, or `None` if there is none. ps runs in a
/// UTF-8 locale: in the C locale (launchd, cron, a clean environment) macOS
/// ps vis-encodes the non-ASCII bytes of a path in the arguments ('é' as
/// 'M-CM-)'), which then never match (review finding WALLET-V3). ps, kill
/// and lsof are run by absolute path, not looked up through PATH.
#[cfg(not(target_os = "linux"))]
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

#[cfg(not(target_os = "linux"))]
fn kill(pid: u32, signal: &str) -> bool {
    Command::new("/bin/kill")
        .args([signal, &pid.to_string()])
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// kill(2) with the signal named as `/bin/kill` takes it (`-0`, `-TERM`,
/// `-KILL`). Only a positive pid: 0 and negative pids name process groups.
#[cfg(target_os = "linux")]
fn kill(pid: u32, signal: &str) -> bool {
    let sig = match signal {
        "-0" => 0,
        "-TERM" => linux::SIGTERM,
        "-KILL" => linux::SIGKILL,
        _ => return false,
    };
    let Some(pid) = i32::try_from(pid).ok().filter(|p| *p > 0) else { return false };
    // SAFETY: kill(2) only reads its two integers; the pid is positive, so
    // it names one process.
    unsafe { linux::kill(pid, sig) == 0 }
}

/// The pid listening on 127.0.0.1:`port`, if lsof shows one (it shows this
/// user's processes).
#[cfg(not(target_os = "linux"))]
fn port_holder(port: u16) -> Option<u32> {
    let out = Command::new("/usr/sbin/lsof")
        .args(["-nP", "-a", &format!("-iTCP@127.0.0.1:{port}"), "-sTCP:LISTEN", "-Fp"])
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout).lines().find_map(|l| l.strip_prefix('p')?.parse().ok())
}

/// The pid listening on 127.0.0.1:`port`, from `/proc`: the socket's inode
/// in `/proc/net/tcp`, then the process with an fd on it. As with lsof, only
/// this user's processes are seen (the fds of others cannot be read).
#[cfg(target_os = "linux")]
fn port_holder(port: u16) -> Option<u32> {
    let inode = procfs::listening_inode(&fs::read_to_string("/proc/net/tcp").ok()?, port)?;
    let want = format!("socket:[{inode}]");
    for entry in fs::read_dir("/proc").ok()?.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
        let Ok(fds) = fs::read_dir(entry.path().join("fd")) else { continue };
        if fds.flatten().any(|fd| fs::read_link(fd.path()).is_ok_and(|l| l.as_os_str() == want.as_str())) {
            return Some(pid);
        }
    }
    None
}

/// The start time that tells this process from a later one with the same
/// pid: `ps -o lstart=` on macOS, the start in clock ticks since boot
/// (`/proc/PID/stat` field 22) on Linux. `None` once the process is gone
/// (on Linux also while it is a zombie, which only its reaper can remove).
fn started(pid: u32) -> Option<String> {
    #[cfg(not(target_os = "linux"))]
    return ps_field(pid, "lstart");
    #[cfg(target_os = "linux")]
    return procfs::stat(pid).filter(|s| s.state != 'Z').map(|s| s.start_ticks.to_string());
}

/// The `/proc` readers and parsers Linux uses. The parsers are pure and are
/// tested on every platform.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod procfs {
    use std::fs;
    use std::path::{Path, PathBuf};

    /// The fields of `/proc/PID/stat` this observer uses.
    pub struct Stat {
        pub state: char,
        pub ppid: u32,
        pub start_ticks: u64,
    }

    /// Parse `/proc/PID/stat`. The command name (field 2) is in parentheses
    /// and may itself hold spaces and ')', so the fields are counted from
    /// the last ')'.
    pub fn parse_stat(text: &str) -> Option<Stat> {
        let rest = &text[text.rfind(')')? + 1..];
        let f: Vec<&str> = rest.split_whitespace().collect();
        // f[0] is field 3 (state), f[1] field 4 (ppid), f[19] field 22 (starttime).
        Some(Stat { state: f.first()?.chars().next()?, ppid: f.get(1)?.parse().ok()?, start_ticks: f.get(19)?.parse().ok()? })
    }

    /// `/proc/PID/cmdline` as ps shows the arguments: joined by one space.
    /// `None` for an empty one (a zombie or a kernel thread).
    pub fn parse_cmdline(bytes: &[u8]) -> Option<String> {
        let bytes = bytes.strip_suffix(&[0]).unwrap_or(bytes);
        if bytes.is_empty() {
            return None;
        }
        Some(bytes.split(|b| *b == 0).map(String::from_utf8_lossy).collect::<Vec<_>>().join(" "))
    }

    /// The executable `/proc/PID/exe` names, without the " (deleted)" the
    /// kernel adds once the file has been replaced (an app update).
    pub fn exe_path(link: &Path) -> PathBuf {
        match link.to_str().and_then(|s| s.strip_suffix(" (deleted)")) {
            Some(s) => PathBuf::from(s),
            None => link.to_path_buf(),
        }
    }

    /// The inode of the socket listening on 127.0.0.1:`port` in the text of
    /// `/proc/net/tcp` (state 0A is LISTEN). The address is the kernel's
    /// network-order word printed as a host integer, so its native-endian
    /// bytes are the address's bytes.
    pub fn listening_inode(tcp: &str, port: u16) -> Option<u64> {
        tcp.lines().skip(1).find_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let (addr, p) = f.get(1)?.split_once(':')?;
            let addr = u32::from_str_radix(addr, 16).ok()?.to_ne_bytes();
            let p = u16::from_str_radix(p, 16).ok()?;
            (addr == [127, 0, 0, 1] && p == port && *f.get(3)? == "0A").then(|| f.get(9)?.parse().ok()).flatten()
        })
    }

    pub fn stat(pid: u32) -> Option<Stat> {
        parse_stat(&fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
    }

    pub fn cmdline(pid: u32) -> Option<String> {
        parse_cmdline(&fs::read(format!("/proc/{pid}/cmdline")).ok()?)
    }

    /// The process's executable. Unreadable for another user's process,
    /// which is then never taken for one of this observer's children.
    pub fn exe(pid: u32) -> Option<String> {
        Some(exe_path(&fs::read_link(format!("/proc/{pid}/exe")).ok()?).to_string_lossy().into_owned())
    }
}

/// The few libc calls Linux needs, declared here: std links libc, and the
/// observer has no `libc` dependency of its own (design rule: no new crates).
#[cfg(target_os = "linux")]
mod linux {
    use std::os::raw::{c_int, c_ulong};

    pub const SIGKILL: c_int = 9;
    pub const SIGTERM: c_int = 15;
    pub const PR_SET_PDEATHSIG: c_int = 1;

    extern "C" {
        pub fn kill(pid: c_int, sig: c_int) -> c_int;
        pub fn getppid() -> c_int;
        pub fn prctl(option: c_int, ...) -> c_int;
    }

    /// `prctl(PR_SET_PDEATHSIG, SIGTERM)`.
    pub fn term_on_parent_death() -> bool {
        // SAFETY: PR_SET_PDEATHSIG reads only the signal number.
        unsafe { prctl(PR_SET_PDEATHSIG, SIGTERM as c_ulong) == 0 }
    }
}

/// A process as ps (or `/proc`) showed it: enough to decide whether it is a
/// child that a crashed run of this observer left behind, and to recognise
/// it again.
struct Proc {
    pid: u32,
    /// The start time ([`started`]), which a process that later gets the
    /// same pid does not share.
    started: String,
    ppid: String,
    /// The executable's path (ps `comm` on macOS, `/proc/PID/exe` on Linux,
    /// whose `comm` keeps only 15 characters).
    comm: String,
    args: String,
}

impl Proc {
    #[cfg(not(target_os = "linux"))]
    fn of(pid: u32) -> Option<Proc> {
        Some(Proc {
            pid,
            started: ps_field(pid, "lstart")?,
            ppid: ps_field(pid, "ppid")?,
            comm: ps_field(pid, "comm")?,
            args: ps_field(pid, "args")?,
        })
    }

    #[cfg(target_os = "linux")]
    fn of(pid: u32) -> Option<Proc> {
        let stat = procfs::stat(pid).filter(|s| s.state != 'Z')?;
        Some(Proc {
            pid,
            started: stat.start_ticks.to_string(),
            ppid: stat.ppid.to_string(),
            comm: procfs::exe(pid)?,
            args: procfs::cmdline(pid)?,
        })
    }

    /// Still running, and still the process that was looked at.
    fn same(&self) -> bool {
        started(self.pid).is_some_and(|s| s == self.started)
    }

    fn is_named(&self, name: &str) -> bool {
        Path::new(&self.comm).file_name().is_some_and(|n| n == name)
    }

    /// A `monero-wallet-rpc` whose observer is gone. On macOS that means
    /// re-parented to launchd (pid 1), as a crashed observer's child is. On
    /// Linux a session's orphans go to `systemd --user`, a child subreaper,
    /// not to pid 1 (review-security M4): there the parent must just not be
    /// a running `xmr-observer`. A child with a run record is judged by that
    /// record instead ([`stop_if_ours`]).
    fn orphaned_wallet_rpc(&self) -> bool {
        self.is_named("monero-wallet-rpc") && self.parent_gone()
    }

    #[cfg(not(target_os = "linux"))]
    fn parent_gone(&self) -> bool {
        self.ppid == "1"
    }

    #[cfg(target_os = "linux")]
    fn parent_gone(&self) -> bool {
        self.ppid == "1" || !self.ppid.parse().ok().and_then(Proc::of).is_some_and(|p| p.is_named("xmr-observer"))
    }
}

/// The wallet RPC's run record, `<data>/wallet-rpc.pid`: the child, and the
/// observer that started it, each with its start time. A restart stops the
/// recorded child only while it is still that same process and its observer
/// is gone, whoever its parent now is (review-security M4: on Linux an
/// orphan's parent is not pid 1). Written as `key=value` lines; a file
/// holding only a pid (0.1.0) is still read.
#[derive(Debug, PartialEq)]
struct RunRecord {
    pid: u32,
    started: Option<String>,
    observer: Option<(u32, String)>,
}

impl RunRecord {
    fn parse(text: &str) -> Option<RunRecord> {
        if let Ok(pid) = text.trim().parse() {
            return Some(RunRecord { pid, started: None, observer: None });
        }
        let get = |k: &str| text.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix('=')).map(str::to_string);
        let observer = get("observer").and_then(|p| p.parse().ok()).zip(get("observer_started"));
        Some(RunRecord { pid: get("pid")?.parse().ok()?, started: get("started"), observer })
    }

    fn render(&self) -> String {
        let mut s = format!("pid={}\n", self.pid);
        if let Some(t) = &self.started {
            s += &format!("started={t}\n");
        }
        if let Some((pid, t)) = &self.observer {
            s += &format!("observer={pid}\nobserver_started={t}\n");
        }
        s
    }

    /// The record of a child just started by this process.
    fn of_child(pid: u32) -> RunRecord {
        let me = std::process::id();
        RunRecord { pid, started: started(pid), observer: started(me).map(|t| (me, t)) }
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
/// left behind. Proof is either the run record (`record`): the very process
/// it names, with the same start time, whose recorded observer is gone; or,
/// without one, a `monero-wallet-rpc` whose observer is gone
/// ([`Proc::orphaned_wallet_rpc`]) and whose arguments name this observer's
/// wallet directory and port, as `start` passes them. Any other process is
/// left alone. An orphaned `monero-wallet-rpc` that serves this port
/// (`holds_port`), or whose arguments say it does, but that cannot be proven
/// to be that child is an error naming its pid, for an operator to check.
fn stop_if_ours(pid: u32, cfg: &WalletRpcConfig, holds_port: bool, record: Option<&RunRecord>) -> Result<(), String> {
    if !alive(pid) {
        return Ok(());
    }
    let Some(p) = Proc::of(pid) else {
        if alive(pid) {
            return Err(format!("pid {pid} may be a monero-wallet-rpc left by a crashed run, but {INSPECTOR} cannot show it"));
        }
        return Ok(());
    };
    if !p.is_named("monero-wallet-rpc") {
        return Ok(());
    }
    if let Some(RunRecord { started: Some(t), observer: Some((opid, ot)), .. }) = record.filter(|r| r.pid == pid) {
        if *t == p.started {
            if started(*opid).is_some_and(|s| s == *ot) {
                return Err(format!(
                    "monero-wallet-rpc pid {pid} is still the child of the running xmr-observer pid {opid}; stop that observer first"
                ));
            }
            return stop_orphan(&p);
        }
    }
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
        "monero-wallet-rpc pid {pid} (its observer gone, as after a crash) serves 127.0.0.1:{} but cannot be proven to be a \
         child of this observer: its arguments do not show the wallet directory {}. If it is one (started with another \
         spelling of --data, say), stop it with `kill {pid}` and start again.",
        cfg.port,
        cfg.wallet_dir.display()
    ))
}

/// Stop a `monero-wallet-rpc` that a crashed run of this observer left
/// behind: it would hold the wallet RPC port and any open agreement wallet,
/// and this observer could not start. Two places name it: the run record
/// (the pid file, [`RunRecord`]), written as soon as the child exists, and
/// the port, which an orphan holds even if a crash came before its record.
/// Only a process that is provably that child is signalled
/// ([`stop_if_ours`]). The pid file is removed once its process is gone or
/// proven not to be that child, never before, so that a later start can
/// still find it (review finding WALLET-V3).
fn stop_stale_wallet_rpc(pid_file: &Path, cfg: &WalletRpcConfig) -> Result<(), String> {
    let record = fs::read_to_string(pid_file).ok().and_then(|t| RunRecord::parse(&t));
    if let Some(r) = &record {
        stop_if_ours(r.pid, cfg, false, Some(r))?;
    }
    let _ = fs::remove_file(pid_file);
    if std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, cfg.port)).is_err() {
        if let Some(pid) = port_holder(cfg.port) {
            stop_if_ours(pid, cfg, true, record.as_ref())?;
        }
    }
    Ok(())
}

/// The wallet RPC's pid file (its [`RunRecord`]), removed when this is
/// dropped: on every way out of `serve`, after the child is gone (see
/// [`start_wallet_rpc`]).
struct PidFile(PathBuf);

impl PidFile {
    fn write(&self, record: &RunRecord) -> Result<(), String> {
        write_private(&self.0, record.render().as_bytes()).map_err(|e| format!("{}: {e}", self.0.display()))
    }
}

/// Linux: the wallet RPC is started through this binary again (as
/// `/proc/self/exe`, which is this observer's executable even after an
/// update replaced the file), with these two variables naming the real
/// binary and the observer. [`exec_wallet_rpc`] sets `PR_SET_PDEATHSIG`, so
/// the child gets SIGTERM (and saves its wallets) when the observer dies by
/// any means, then execs the real binary under the same pid and arguments.
/// `xmr_monero` builds the child's command line, so this is how the observer
/// gets the call between fork and exec without a change there.
#[cfg(target_os = "linux")]
const WALLET_RPC_EXEC: &str = "XMR_OBSERVER_WALLET_RPC_EXEC";
#[cfg(target_os = "linux")]
const WALLET_RPC_PARENT: &str = "XMR_OBSERVER_WALLET_RPC_PARENT";
#[cfg(target_os = "linux")]
const SELF_EXE: &str = "/proc/self/exe";

/// Route the wallet RPC's start through [`exec_wallet_rpc`]. Called from
/// `serve` on its main thread before any other thread exists (setting the
/// environment is then safe), and the child is started from that thread:
/// Linux sends the parent-death signal when the thread that forked the
/// child ends, and the main thread ends with the process.
#[cfg(target_os = "linux")]
fn via_parent_death_exec(wallet_cfg: &mut WalletRpcConfig) {
    std::env::set_var(WALLET_RPC_EXEC, &wallet_cfg.binary);
    std::env::set_var(WALLET_RPC_PARENT, std::process::id().to_string());
    wallet_cfg.binary = PathBuf::from(SELF_EXE);
}

/// The first step of a wallet RPC started by [`via_parent_death_exec`]:
/// never returns. It exits instead of running the wallet RPC if the observer
/// is already gone (it may have died before the signal was set) or the
/// signal cannot be set.
#[cfg(target_os = "linux")]
fn exec_wallet_rpc(binary: std::ffi::OsString) -> ! {
    use std::os::unix::process::CommandExt;
    let parent: Option<i32> = std::env::var(WALLET_RPC_PARENT).ok().and_then(|p| p.parse().ok());
    if !linux::term_on_parent_death() {
        eprintln!("xmr-observer: prctl(PR_SET_PDEATHSIG) failed: {}", std::io::Error::last_os_error());
        std::process::exit(1);
    }
    // SAFETY: getppid(2) takes no arguments and cannot fail.
    if parent.is_none_or(|p| unsafe { linux::getppid() } != p) {
        eprintln!("xmr-observer: the observer that started this wallet RPC is gone");
        std::process::exit(1);
    }
    let err = Command::new(&binary)
        .args(std::env::args_os().skip(1))
        .env_remove(WALLET_RPC_EXEC)
        .env_remove(WALLET_RPC_PARENT)
        .exec();
    eprintln!("xmr-observer: {}: {err}", Path::new(&binary).display());
    std::process::exit(127);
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
/// `parent_death` (Linux; `serve` sets it, the tests do not): start the
/// child through [`exec_wallet_rpc`], so that it stops when the observer
/// dies. `ringdb` is the child's `--shared-ringdb-dir` (review RS L1; see
/// [`serve_args`]); `None` gives `<data>/wallets/ringdb`.
fn start_wallet_rpc(dir: &Path, cfg: &Config, ringdb: Option<&Path>, parent_death: bool) -> Result<(PidFile, WalletRpc, PathBuf), String> {
    let data = fs::canonicalize(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let wallets_dir = data.join("wallets");
    private_dir(&wallets_dir).map_err(|e| e.to_string())?;
    // monero-wallet-rpc logs agreement addresses, amounts and txids even at
    // level 0, so its log lives with the secrets and is never exported.
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut wallet_cfg = WalletRpcConfig {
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
    #[cfg(target_os = "linux")]
    if parent_death {
        via_parent_death_exec(&mut wallet_cfg);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = parent_death;
    let pid_file = PidFile(pid_path);
    let ringdb = ringdb.map(Path::to_path_buf).unwrap_or_else(|| wallet_cfg.fallback_ringdb_dir(None));
    let mut rpc = WalletRpc::start_with(&wallet_cfg, None, &ringdb).map_err(|e| format!("wallet RPC: {e:?}"))?;
    pid_file.write(&RunRecord::of_child(rpc.pid()))?;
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
                let started = start_wallet_rpc(data, &cfg, None, false).expect("start");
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
    fn check_restarted(orphan: &Orphan, restarted: (PidFile, WalletRpc, PathBuf), pid_path: &Path) {
        let (pid_file, rpc, _) = restarted;
        assert!(!alive(orphan.0), "the orphan {} still runs", orphan.0);
        assert_ne!(rpc.pid(), orphan.0);
        let record = RunRecord::parse(&fs::read_to_string(pid_path).expect("pid file")).expect("run record");
        assert_eq!(record.pid, rpc.pid());
        assert_eq!(record.started, started(rpc.pid()));
        assert_eq!(record.observer, Some((std::process::id(), started(std::process::id()).expect("this process"))));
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
        let started = start_wallet_rpc(&dir.join("observer-1").join("."), &config(&binary, 47911), None, false);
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
        let started = start_wallet_rpc(&data, &config(&binary, 47912), None, false);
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
        let started = start_wallet_rpc(&data, &config(&binary, 47913), None, false);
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
        let err = start_wallet_rpc(&data, &config(&binary, 47914), None, false).err().expect("the start must refuse");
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
        let starting = thread::spawn(move || start_wallet_rpc(&data2, &cfg, None, false).map(|_| ()));
        let deadline = Instant::now() + Duration::from_secs(5);
        let pid = loop {
            if let Some(pid) = fs::read_to_string(&pid_path).ok().and_then(|t| RunRecord::parse(&t)).map(|r| r.pid) {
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

    /// A `monero-wallet-rpc` (a copy of sleep) that this test process
    /// starts and reaps: its parent is alive and not pid 1, as an orphan's
    /// is on Linux under `systemd --user` (review-security M4).
    fn child_named_wallet_rpc(dir: &Path) -> (u32, thread::JoinHandle<()>) {
        let binary = dir.join("monero-wallet-rpc");
        fs::copy("/bin/sleep", &binary).expect("copy sleep");
        let mut child = Command::new(&binary).arg("60").spawn().expect("spawn");
        let pid = child.id();
        // Reap it as soon as it dies, so that it does not linger as a zombie.
        (pid, thread::spawn(move || drop(child.wait())))
    }

    #[test]
    #[ignore = "runs ps"]
    fn the_run_record_proves_an_orphan_whose_parent_is_not_pid_1() {
        let dir = scratch("record");
        let cfg = config(Path::new("/nonexistent"), 47916);
        let wallet_cfg = WalletRpcConfig {
            binary: cfg.wallet_rpc_binary.clone(),
            network: WalletNetwork::Regtest,
            daemon_address: "127.0.0.1:47929".into(),
            daemon_tls_pin: None,
            trusted_daemon: true,
            wallet_dir: dir.join("wallets"),
            port: 47916,
            log_file: dir.join("wallet-rpc.log"),
        };
        let (pid, reaper) = child_named_wallet_rpc(&dir);
        let p = Proc::of(pid).expect("the child runs");
        assert_eq!(p.ppid, std::process::id().to_string());
        assert!(!p.orphaned_wallet_rpc(), "the ppid rule alone does not see it");
        // Without a record, or with one that does not prove it, it is left alone.
        stop_if_ours(pid, &wallet_cfg, false, None).expect("left alone");
        let other_start = RunRecord { pid, started: Some("not its start".into()), observer: Some((1, "x".into())) };
        stop_if_ours(pid, &wallet_cfg, false, Some(&other_start)).expect("left alone");
        assert!(alive(pid));
        // Its recorded observer still runs (this process): refused, not stopped.
        let live = RunRecord::of_child(pid);
        let err = stop_if_ours(pid, &wallet_cfg, false, Some(&live)).expect_err("refused");
        assert!(err.contains(&format!("pid {pid}")) && err.contains("still the child"), "{err}");
        assert!(alive(pid));
        // Its recorded observer is gone (the same pid, another start): stopped.
        let gone = RunRecord { observer: Some((std::process::id(), "an earlier start".into())), ..RunRecord::of_child(pid) };
        stop_if_ours(pid, &wallet_cfg, false, Some(&gone)).expect("stopped");
        reaper.join().expect("reaper");
        assert!(!alive(pid), "the recorded orphan still runs");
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

#[cfg(test)]
mod run_record_tests {
    //! The run record and the `/proc` parsers: pure, so they run on every
    //! platform.

    use super::*;

    #[test]
    fn a_run_record_round_trips() {
        let r = RunRecord { pid: 42, started: Some("Sat Dec 12 20:10:17 2026".into()), observer: Some((7, "123456".into())) };
        assert_eq!(r.render(), "pid=42\nstarted=Sat Dec 12 20:10:17 2026\nobserver=7\nobserver_started=123456\n");
        assert_eq!(RunRecord::parse(&r.render()), Some(r));
    }

    #[test]
    fn a_0_1_0_pid_file_is_a_record_without_proof() {
        assert_eq!(RunRecord::parse("4242\n"), Some(RunRecord { pid: 4242, started: None, observer: None }));
        assert_eq!(RunRecord::parse("pid=5\n"), Some(RunRecord { pid: 5, started: None, observer: None }));
        // An observer without its start time proves nothing.
        assert_eq!(RunRecord::parse("pid=5\nobserver=6\n").expect("record").observer, None);
        assert_eq!(RunRecord::parse(""), None);
        assert_eq!(RunRecord::parse("started=1\n"), None);
        assert_eq!(RunRecord::parse("pid=x\n"), None);
    }

    #[test]
    fn proc_stat_is_read_from_the_last_parenthesis() {
        // Fields 5-24 of a real line: pgrp .. itrealvalue, then starttime (22).
        let tail = "4 5 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 1000 10";
        let s = procfs::parse_stat(&format!("1234 (monero-wallet-r) S 77 {tail}")).expect("stat");
        assert_eq!((s.state, s.ppid, s.start_ticks), ('S', 77, 987654));
        // A command name with spaces and ')' in it.
        let s = procfs::parse_stat(&format!("1234 (a) b) Z 1 {tail}")).expect("stat");
        assert_eq!((s.state, s.ppid, s.start_ticks), ('Z', 1, 987654));
        assert!(procfs::parse_stat("1234 (x) S 1 2").is_none());
        assert!(procfs::parse_stat("garbage").is_none());
    }

    #[test]
    fn proc_cmdline_reads_as_ps_args() {
        let marker = " --wallet-dir /d/Développement/observer-1/wallets --rpc-bind-ip 127.0.0.1 --rpc-bind-port 47911 ";
        let raw = "/nix/store/x/bin/monero-wallet-rpc\0--wallet-dir\0/d/Développement/observer-1/wallets\0--rpc-bind-ip\0127.0.0.1\0--rpc-bind-port\047911\0--rpc-ssl\0enabled\0";
        let args = procfs::parse_cmdline(raw.as_bytes()).expect("args");
        assert!(args.starts_with("/nix/store/x/bin/monero-wallet-rpc --wallet-dir"));
        assert!(args.contains(marker), "{args}");
        assert_eq!(procfs::parse_cmdline(b""), None);
        assert_eq!(procfs::parse_cmdline(b"\0"), None);
    }

    #[test]
    fn proc_exe_drops_the_deleted_mark() {
        let p = procfs::exe_path(Path::new("/nix/store/a/bin/monero-wallet-rpc (deleted)"));
        assert_eq!(p, Path::new("/nix/store/a/bin/monero-wallet-rpc"));
        assert_eq!(procfs::exe_path(Path::new("/usr/bin/x")), Path::new("/usr/bin/x"));
    }

    #[test]
    fn proc_net_tcp_finds_only_a_loopback_listener_on_the_port() {
        // 127.0.0.1 as the kernel prints it on this host's byte order.
        let lo = format!("{:08X}", u32::from_ne_bytes([127, 0, 0, 1]));
        let any = "00000000";
        let tcp = format!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
             \x20  0: {any}:B7A7 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 111 1 0 100 0 0 10 0\n\
             \x20  1: {lo}:B7A7 {lo}:9C40 01 00000000:00000000 00:00000000 00000000  1000        0 222 1 0 20 4 30 10 -1\n\
             \x20  2: {lo}:B7A7 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 333 1 0 100 0 0 10 0\n"
        );
        assert_eq!(procfs::listening_inode(&tcp, 0xB7A7), Some(333));
        assert_eq!(procfs::listening_inode(&tcp, 47912), None);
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

fn cmd_serve(dir: &Path, ringdb: Option<&Path>) -> Result<(), String> {
    let _lock = lock_data_dir(dir)?;
    let cfg_path = dir.join("observer.json");
    let cfg = Config::parse(&fs::read(&cfg_path).map_err(|e| format!("{}: {e}", cfg_path.display()))?)
        .map_err(|e| format!("{}: {e}", cfg_path.display()))?;
    let key = load_key(dir)?;
    let token = read_secret(&dir.join("secrets").join("api.token"))?;
    let store = Store::open(dir, &cfg.observer_id)?;
    // Before the wallet RPC starts: a broken API identity fails here.
    let api = api_tls::open_or_create(dir)?;

    let (_pid_file, rpc, wallets_dir) = start_wallet_rpc(dir, &cfg, ringdb, true)?;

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
    // A wallet RPC on its way to exec (Linux, `via_parent_death_exec`):
    // started as /proc/self/exe with the real binary named.
    #[cfg(target_os = "linux")]
    if let Some(binary) = std::env::var_os(WALLET_RPC_EXEC) {
        if std::env::args_os().next().is_some_and(|a| a == SELF_EXE) {
            exec_wallet_rpc(binary);
        }
    }
    let args: Vec<String> = std::env::args().collect();
    let result = match args.get(1).map(String::as_str) {
        Some("init") => data_dir(&args[2..]).and_then(|d| cmd_init(&d)),
        Some("public-key") => data_dir(&args[2..]).and_then(|d| cmd_public_key(&d)),
        Some("api-fingerprint") => data_dir(&args[2..]).and_then(|d| cmd_api_fingerprint(&d)),
        Some("serve") => serve_args(&args[2..]).and_then(|(d, r)| cmd_serve(&d, r.as_deref())),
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

#[cfg(test)]
mod ringdb_tests {
    //! Review RS L1 (F01): `serve --ringdb-dir DIR` gives the wallet RPC
    //! `--shared-ringdb-dir DIR`; without it the folder is inside the
    //! observer's data. A stand-in for `monero-wallet-rpc` records its
    //! arguments and exits, so nothing answers; binds 127.0.0.1:19703 for
    //! the port check only (F01's block).

    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    use xmr_attest_protocol::{Network, Observer as RegObserver, Registry};

    use super::*;
    use crate::config::DaemonEndpoint;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("xmr-observer-f01-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch directory");
        fs::canonicalize(&dir).expect("canonical scratch directory")
    }

    fn config(binary: &Path, port: u16) -> Config {
        let me = RegObserver { observer_id: "observer-1".into(), public_key: bip340::public_key(&[1; 32]).expect("key") };
        Config {
            observer_id: "observer-1".into(),
            network: Network::Stagenet,
            daemon: DaemonEndpoint { url: "http://127.0.0.1:19704".into(), tls_pin: None },
            cross_check_daemon: None,
            wallet_rpc_binary: binary.to_path_buf(),
            wallet_rpc_port: port,
            api_port: 19705,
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

    /// The stand-in's arguments, one per line.
    fn args_of(dir: &Path, ringdb: Option<&Path>) -> Vec<String> {
        let out = dir.join("args");
        let bin = dir.join("monero-wallet-rpc");
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o700).open(&bin).expect("stand-in");
        f.write_all(format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > '{0}.tmp' && mv '{0}.tmp' '{0}'\n", out.display()).as_bytes()).expect("stand-in");
        drop(f);
        let data = dir.join("observer-1");
        fs::create_dir_all(&data).expect("data");
        let e = start_wallet_rpc(&data, &config(&bin, 19703), ringdb, false).err().expect("the stand-in never answers");
        assert!(e.contains("wallet RPC"), "{e}");
        fs::read_to_string(&out).expect("the stand-in ran").lines().map(str::to_string).collect()
    }

    fn values_of(args: &[String], flag: &str) -> Vec<String> {
        args.iter().enumerate().filter(|(_, a)| *a == flag).map(|(i, _)| args.get(i + 1).cloned().unwrap_or_default()).collect()
    }

    #[test]
    fn serve_takes_an_optional_ringdb_dir() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(serve_args(&a(&["--data", "/d"])), Ok((PathBuf::from("/d"), None)));
        assert_eq!(serve_args(&a(&["--data", "/d", "--ringdb-dir", "/x/stagenet/secrets/ringdb"])), Ok((PathBuf::from("/d"), Some(PathBuf::from("/x/stagenet/secrets/ringdb")))));
        for bad in [&["--ringdb-dir", "/r", "--data", "/d"][..], &["--data", "/d", "--ringdb-dir"], &["--data", "/d", "--ringdb-dir", ""], &["--data", "/d", "--other", "/r"], &[]] {
            assert!(serve_args(&a(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_wallet_rpc_gets_the_given_ringdb_or_one_inside_the_observers_data() {
        let dir = scratch("given");
        let ringdb = dir.join("data/stagenet/secrets/ringdb");
        let args = args_of(&dir, Some(&ringdb));
        assert_eq!(values_of(&args, "--shared-ringdb-dir"), vec![ringdb.display().to_string()], "{args:?}");
        assert_eq!(fs::metadata(&ringdb).expect("made").permissions().mode() & 0o777, 0o700);
        let _ = fs::remove_dir_all(&dir);

        let dir = scratch("fallback");
        let args = args_of(&dir, None);
        let fallback = dir.join("observer-1/wallets/ringdb");
        assert_eq!(values_of(&args, "--shared-ringdb-dir"), vec![fallback.display().to_string()], "{args:?}");
        let _ = fs::remove_dir_all(&dir);
    }
}
