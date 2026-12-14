//! `start`, `stop`, `health` and `status` of a standalone sequencer home (L02):
//! a port of `lez/standalone/lez_standalone.py:288-417` (`cmd_start`,
//! `probe`, `cmd_health`, `cmd_status`, `cmd_stop`) with the identity check
//! of `spec/LEZ-PROGRAMS-v1-alpha.md` 8.1 items 2 and 3 built in.
//!
//! Same as the Python:
//! - `start` refuses when this home's sequencer already runs, and before it
//!   spawns anything when something accepts a connection on 127.0.0.1:P or
//!   P+1 (`refuse_taken_ports`); it spawns `<bin> start <home>
//!   --rpc-listen-address 127.0.0.1:P --metrics-listen-address
//!   127.0.0.1:P+1` in a new session, stdin from /dev/null, stdout and stderr
//!   appended to `sequencer.log` after a `=== <time> <cmd>` line, umask 077,
//!   the environment of [`crate::child_env`]; writes `sequencer.pid`; and
//!   polls `checkHealth` and the ops `/health` every 0.25 s until both pass,
//!   the child exits, or the timeout.
//! - `stop`: SIGTERM, a 0.2 s poll up to the timeout, then SIGKILL; the pid
//!   file is removed.
//! - `health` and `status` print the same fields, with the same exit codes
//!   (health 0/1, status 0 running / 3 not running).
//!
//! Stricter than the Python (design 8.1 item 3, "status with vouching"):
//! - [`identify`] gives `ok`, `down` or `unknown`. `ok` needs the pid in
//!   `sequencer.pid` to be a `sequencer_service` started on this home
//!   ([`vouches_for`], the rule of `lez_standalone.py` `our_process` and
//!   `xmr-lez-client`'s `identity::vouches_for`), owned by this user, and
//!   holding the listeners on 127.0.0.1:P and P+1 (`lsof` on macOS, `/proc`
//!   on Linux, failing closed). Anything that accepts a connection on P or
//!   P+1 without that is `unknown` (a squatter, DEP-4).
//! - `status` adds `sequencer` and `reason`; `running` is true only for
//!   `ok`, and `unknown` exits 1 (spec 7.1: an unknown sequencer is an error).
//! - `health` adds `sequencer`; healthy needs `ok` as well as the two
//!   answers, so a squatter that answers `checkHealth` is not healthy.
//! - `start` returns only once the identity check also passes.
//! - `stop` signals only a vouched process owned by this user, and reaps it
//!   when it is this process's own child.
//! - R3-D2 (W02 F2): `start` records what it spawned, the pid, its start
//!   time, process group and owner, in `<home>/sequencer.spawned.json`
//!   ([`SpawnRecord`]), read with system calls, never `ps`. When the
//!   identity check cannot vouch for the home's sequencer (`ps` denied, as
//!   under `sandbox-exec`), `stop` still stops exactly that process, once
//!   its pid has the recorded start time, group and owner (pid reuse). A
//!   process the home did not record is never signalled, so an unvouched
//!   stranger is still never touched.
//!
//! The zone check (item 3's `getZoneId` against `deployment.json`) belongs to
//! the deployment, not the home: `xmr-lez-client`'s `check_sequencer` does it.
//!
//! Errors are [`Error`] with the Python's message (no `error: ` prefix);
//! reports print with `to_json()` as the Python's `json.dumps` does, except
//! that error texts from the network are this module's, not urllib's.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::home::{load_state, resolve_port};
pub use crate::SPAWN_FILE;
use crate::pyjson::{self, Value};
use crate::{bin_dir, child_env, io_err, local_timestamp, path_str, refused, resolve_path, sequencer_bin, Error};
use crate::{FILE_MODE, LOG_FILE, PID_FILE, UMASK};

// ---------------------------------------------------------------------------
// The identity check (design 8.1 item 3, without the zone).

/// What the identity check needs from the operating system (faked in tests).
/// The same methods as `xmr-lez-client`'s `identity::ProcessProbe`, so a
/// caller can pass that crate's probe through a two-line adapter.
pub trait Probe {
    /// The process's command line as `ps -o command=` prints it (on Linux the
    /// `cmdline` arguments joined with single spaces); `None` if it is gone.
    fn command_of(&self, pid: u32) -> Option<String>;
    /// The process's user id; `None` when it cannot be read.
    fn uid_of(&self, pid: u32) -> Option<u32>;
    /// This process's user id.
    fn my_uid(&self) -> u32;
    /// Whether `pid` holds the listener on 127.0.0.1:`port`; `Err` when that
    /// cannot be determined (which gives `unknown`).
    fn listens(&self, pid: u32, port: u16) -> Result<bool, String>;
    /// Whether anything accepts a TCP connection on 127.0.0.1:`port`.
    fn port_accepts(&self, port: u16) -> bool;
}

/// `ok`, `down` or `unknown`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Identity {
    /// Our sequencer: vouched, this user's, holding both listeners.
    Ok { pid: u32 },
    /// No sequencer of this home, and nothing accepts a connection on P or P+1.
    Down { reason: String },
    /// Anything else: a squatter, a listener our process does not hold, an
    /// owner or listener that cannot be read.
    Unknown { reason: String },
}

impl Identity {
    pub fn label(&self) -> &'static str {
        match self {
            Identity::Ok { .. } => "ok",
            Identity::Down { .. } => "down",
            Identity::Unknown { .. } => "unknown",
        }
    }

    pub fn is_ok(&self) -> bool {
        matches!(self, Identity::Ok { .. })
    }

    pub fn pid(&self) -> Option<u32> {
        match self {
            Identity::Ok { pid } => Some(*pid),
            _ => None,
        }
    }

    pub fn reason(&self) -> Option<&str> {
        match self {
            Identity::Ok { .. } => None,
            Identity::Down { reason } | Identity::Unknown { reason } => Some(reason),
        }
    }
}

/// `lez_standalone.py` `vouches_for`: a `sequencer_service` command line that
/// names this home as one exact argument, in the form `start` builds
/// (`<bin> start <home> --rpc-listen-address …`). The same rule as
/// `xmr-lez-client`'s `identity::vouches_for`.
pub fn vouches_for(command: &str, home: &Path) -> bool {
    let home = home.to_string_lossy();
    if home.is_empty() {
        return false;
    }
    let needle = format!(" start {home} --rpc-listen-address ");
    command.match_indices(&needle).any(|(at, _)| {
        let bin = &command[..at];
        bin == "sequencer_service" || bin.ends_with("/sequencer_service")
    })
}

/// `lez_standalone.py` `read_pid`: the pid in `<home>/sequencer.pid`, `None`
/// when the file is missing or not a number.
pub fn read_pid(home: &Path) -> Option<u32> {
    let path = home.join(PID_FILE);
    if !path.is_file() {
        return None;
    }
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// `lez_standalone.py` `our_process`: `pid` is alive and is a
/// `sequencer_service` started on this home (the command line only).
pub fn our_process<P: Probe>(probe: &P, home: &Path, pid: Option<u32>) -> bool {
    match pid {
        Some(pid) => probe.command_of(pid).is_some_and(|c| vouches_for(&c, home)),
        None => false,
    }
}

/// The identity check of design 8.1 item 3 for the home's sequencer on
/// 127.0.0.1:`port` and `port`+1. `home` is the resolved home.
pub fn identify<P: Probe>(probe: &P, home: &Path, port: u16) -> Identity {
    let ops = port.saturating_add(1);
    let stranger_or_down = |why: String| {
        if probe.port_accepts(port) || probe.port_accepts(ops) {
            Identity::Unknown { reason: format!("{why}, but something accepts connections on {port} or {ops}") }
        } else {
            Identity::Down { reason: why }
        }
    };
    let Some(pid) = read_pid(home) else {
        return stranger_or_down(format!("no pid in {}", home.join(PID_FILE).display()));
    };
    let Some(command) = probe.command_of(pid) else {
        return stranger_or_down(format!("pid {pid} is not running"));
    };
    if !vouches_for(&command, home) {
        return stranger_or_down(format!("pid {pid} is not a sequencer_service on this home"));
    }
    match probe.uid_of(pid) {
        Some(uid) if uid == probe.my_uid() => {}
        Some(uid) => return Identity::Unknown { reason: format!("pid {pid} belongs to uid {uid}, not this user") },
        None => return Identity::Unknown { reason: format!("the owner of pid {pid} cannot be read") },
    }
    for p in [port, ops] {
        match probe.listens(pid, p) {
            Ok(true) => {}
            Ok(false) => return Identity::Unknown { reason: format!("pid {pid} does not hold the listener on 127.0.0.1:{p}") },
            Err(e) => return Identity::Unknown { reason: format!("listener on {p} not checked: {e}") },
        }
    }
    Identity::Ok { pid }
}

// ---------------------------------------------------------------------------
// The spawn record (R3-D2).

/// A process's start time, process group and owner, read with system calls
/// (no `ps`, which a sandbox can deny): `proc_pidinfo` on macOS,
/// `/proc/<pid>/stat` on Linux.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcFacts {
    /// macOS: `<seconds>.<microseconds>` since the epoch; Linux:
    /// `<boot id>+<start ticks>`.
    pub start: String,
    pub pgid: u32,
    pub uid: u32,
}

/// The facts of a live process; `None` when it is gone, a zombie, or cannot
/// be read.
#[cfg(target_os = "macos")]
pub fn proc_facts(pid: u32) -> Option<ProcFacts> {
    let c_pid = libc::c_int::try_from(pid).ok().filter(|p| *p > 0)?;
    // SAFETY: proc_bsdinfo is plain old data; proc_pidinfo writes at most
    // `size` bytes into it.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = libc::c_int::try_from(std::mem::size_of::<libc::proc_bsdinfo>()).ok()?;
    let n = unsafe { libc::proc_pidinfo(c_pid, libc::PROC_PIDTBSDINFO, 0, (&mut info as *mut libc::proc_bsdinfo).cast(), size) };
    if n != size || info.pbi_pid != pid || info.pbi_status == libc::SZOMB {
        return None;
    }
    Some(ProcFacts { start: format!("{}.{:06}", info.pbi_start_tvsec, info.pbi_start_tvusec), pgid: info.pbi_pgid, uid: info.pbi_uid })
}

#[cfg(target_os = "linux")]
pub fn proc_facts(pid: u32) -> Option<ProcFacts> {
    proc_facts_at(Path::new("/proc"), pid)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn proc_facts(_pid: u32) -> Option<ProcFacts> {
    None
}

/// Linux's facts from a `/proc` tree (a made-up one in tests): `stat`'s
/// state (field 3; `Z` and `X` are gone), process group (field 5) and start
/// ticks (field 22), the boot id, and the owner of `/proc/<pid>`.
#[cfg(any(target_os = "linux", test))]
fn proc_facts_at(root: &Path, pid: u32) -> Option<ProcFacts> {
    use std::os::unix::fs::MetadataExt;
    let dir = root.join(pid.to_string());
    let stat = fs::read_to_string(dir.join("stat")).ok()?;
    let fields: Vec<&str> = stat[stat.rfind(')')? + 1..].split_whitespace().collect();
    if matches!(fields.first(), None | Some(&"Z") | Some(&"X")) {
        return None;
    }
    let pgid: u32 = fields.get(2)?.parse().ok()?;
    let ticks: u64 = fields.get(19)?.parse().ok()?;
    let boot = fs::read_to_string(root.join("sys/kernel/random/boot_id")).ok()?.trim().to_owned();
    let uid = fs::metadata(&dir).ok()?.uid();
    Some(ProcFacts { start: format!("{boot}+{ticks}"), pgid, uid })
}

/// What `start` spawned on a home: `<home>/sequencer.spawned.json`, 0600.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpawnRecord {
    pub pid: u32,
    pub facts: ProcFacts,
}

impl SpawnRecord {
    fn to_text(&self) -> String {
        let v = Value::Object(vec![
            ("pid".into(), Value::Int(self.pid.into())),
            ("start".into(), Value::str(&self.facts.start)),
            ("pgid".into(), Value::Int(self.facts.pgid.into())),
            ("uid".into(), Value::Int(self.facts.uid.into())),
        ]);
        format!("{}\n", one_line(&v))
    }

    fn from_text(text: &str) -> Option<SpawnRecord> {
        let v = pyjson::loads(text).ok()?;
        let num = |k: &str| v.get(k).and_then(Value::as_int).and_then(|n| u32::try_from(n).ok());
        let pid = num("pid").filter(|p| *p > 1)?;
        let start = v.get("start").and_then(Value::as_str).filter(|s| !s.is_empty())?.to_owned();
        Some(SpawnRecord { pid, facts: ProcFacts { start, pgid: num("pgid")?, uid: num("uid")? } })
    }

    /// The process is still the one recorded: alive, with the recorded
    /// start time, group and owner, and the owner is this user.
    fn still_ours(&self, facts: impl Fn(u32) -> Option<ProcFacts>) -> bool {
        // SAFETY: getuid has no preconditions.
        let me = unsafe { libc::getuid() };
        self.facts.uid == me && facts(self.pid).is_some_and(|f| f == self.facts)
    }
}

/// The home's spawn record, if there is a readable one.
pub fn read_spawn_record(home: &Path) -> Option<SpawnRecord> {
    SpawnRecord::from_text(&fs::read_to_string(home.join(SPAWN_FILE)).ok()?)
}

/// The pid `start` spawned on this home, while that very process still runs
/// (same start time, group and owner): `None` otherwise. Needs no `ps`.
pub fn spawned_alive(home: &Path) -> Option<u32> {
    let home = resolve_path(home).ok()?;
    read_spawn_record(&home).filter(|r| {
        reap(r.pid);
        r.still_ours(proc_facts)
    }).map(|r| r.pid)
}

fn remove_spawn_record(home: &Path) -> Result<(), Error> {
    let path = home.join(SPAWN_FILE);
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_err(&path, e)),
    }
}

fn connect_accepts(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_ok()
}

/// The real probe: `/bin/ps` and `/usr/sbin/lsof` on macOS (and any target
/// but Linux), [`ProcProbe`] on `/proc` on Linux, as `xmr-lez-client`'s
/// `identity::SystemProbe`.
pub struct SystemProbe;

#[cfg(not(target_os = "linux"))]
impl Probe for SystemProbe {
    fn command_of(&self, pid: u32) -> Option<String> {
        // -ww: never cut at a terminal width (a long home must reach the needle).
        let out = Command::new("/bin/ps").args(["-ww", "-p", &pid.to_string(), "-o", "command="]).output().ok()?;
        let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        (out.status.success() && !text.is_empty()).then_some(text)
    }

    fn uid_of(&self, pid: u32) -> Option<u32> {
        let out = Command::new("/bin/ps").args(["-p", &pid.to_string(), "-o", "uid="]).output().ok()?;
        String::from_utf8_lossy(&out.stdout).trim().parse().ok()
    }

    fn my_uid(&self) -> u32 {
        // SAFETY: getuid has no preconditions.
        unsafe { libc::getuid() }
    }

    fn listens(&self, pid: u32, port: u16) -> Result<bool, String> {
        // The loopback address the clients call, not any address: a wildcard
        // listener does not vouch (review-tools L5).
        let out = Command::new("/usr/sbin/lsof")
            .args(["-nP", "-a", "-p", &pid.to_string(), &format!("-iTCP@127.0.0.1:{port}"), "-sTCP:LISTEN", "-Fp"])
            .output()
            .map_err(|e| format!("lsof: {e}"))?;
        let text = String::from_utf8_lossy(&out.stdout);
        Ok(text.lines().any(|l| l.strip_prefix('p').and_then(|p| p.parse::<u32>().ok()) == Some(pid)))
    }

    fn port_accepts(&self, port: u16) -> bool {
        connect_accepts(port)
    }
}

#[cfg(target_os = "linux")]
impl Probe for SystemProbe {
    fn command_of(&self, pid: u32) -> Option<String> {
        ProcProbe::system().command_of(pid)
    }

    fn uid_of(&self, pid: u32) -> Option<u32> {
        ProcProbe::system().uid_of(pid)
    }

    fn my_uid(&self) -> u32 {
        ProcProbe::system().my_uid()
    }

    fn listens(&self, pid: u32, port: u16) -> Result<bool, String> {
        ProcProbe::system().listens(pid, port)
    }

    fn port_accepts(&self, port: u16) -> bool {
        connect_accepts(port)
    }
}

/// The Linux probe on a `/proc` tree, failing closed: a copy of
/// `xmr-lez-client`'s `identity::ProcProbe` (C02), whose fixture tests cover
/// the rules. It is copied, not shared, because this crate depends on no
/// workspace crate (L01). See that type for the rules; in short, the pid
/// listens on P only when one LISTEN row on 127.0.0.1:P is its socket and
/// every LISTEN row that could take a connection to 127.0.0.1:P is its
/// socket too; an fd, uid or table it cannot read is `None` or `Err`.
pub struct ProcProbe {
    root: PathBuf,
    uid: u32,
}

#[derive(Debug, PartialEq, Eq)]
struct ListenRow {
    addr: IpAddr,
    port: u16,
    inode: u64,
}

impl ProcProbe {
    /// `/proc` and this process's uid.
    pub fn system() -> ProcProbe {
        // SAFETY: getuid has no preconditions.
        ProcProbe { root: PathBuf::from("/proc"), uid: unsafe { libc::getuid() } }
    }

    /// A `/proc`-shaped tree at `root`, read as user `uid`.
    pub fn at(root: impl Into<PathBuf>, uid: u32) -> ProcProbe {
        ProcProbe { root: root.into(), uid }
    }

    fn pid_dir(&self, pid: u32) -> PathBuf {
        self.root.join(pid.to_string())
    }

    fn socket_inodes(&self, pid: u32) -> Result<Vec<u64>, String> {
        let dir = self.pid_dir(pid).join("fd");
        let entries = fs::read_dir(&dir).map_err(|e| format!("{} unreadable: {e}", dir.display()))?;
        let mut inodes = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| format!("{} unreadable: {e}", dir.display()))?;
            let link = match fs::read_link(entry.path()) {
                Ok(link) => link,
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(format!("{} unreadable: {e}", entry.path().display())),
            };
            let link = link.to_string_lossy();
            if let Some(rest) = link.strip_prefix("socket:[") {
                let inode = rest
                    .strip_suffix(']')
                    .and_then(|n| n.parse::<u64>().ok())
                    .ok_or_else(|| format!("{}: cannot read the socket inode in {link:?}", entry.path().display()))?;
                inodes.push(inode);
            }
        }
        Ok(inodes)
    }

    fn listen_rows(&self) -> Result<Vec<ListenRow>, String> {
        let tcp = self.root.join("net/tcp");
        let text = fs::read_to_string(&tcp).map_err(|e| format!("{} unreadable: {e}", tcp.display()))?;
        let mut rows = parse_listen_rows(&text, false).map_err(|e| format!("{}: {e}", tcp.display()))?;
        let tcp6 = self.root.join("net/tcp6");
        match fs::read_to_string(&tcp6) {
            Ok(text) => rows.extend(parse_listen_rows(&text, true).map_err(|e| format!("{}: {e}", tcp6.display()))?),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{} unreadable: {e}", tcp6.display())),
        }
        Ok(rows)
    }
}

impl Probe for ProcProbe {
    fn command_of(&self, pid: u32) -> Option<String> {
        let raw = fs::read(self.pid_dir(pid).join("cmdline")).ok()?;
        let raw = raw.strip_suffix(b"\0").unwrap_or(&raw[..]);
        if raw.is_empty() {
            return None;
        }
        let args: Vec<String> = raw.split(|b| *b == 0).map(|a| String::from_utf8_lossy(a).into_owned()).collect();
        Some(args.join(" "))
    }

    fn uid_of(&self, pid: u32) -> Option<u32> {
        let status = fs::read_to_string(self.pid_dir(pid).join("status")).ok()?;
        let line = status.lines().find_map(|l| l.strip_prefix("Uid:"))?;
        let ids: Vec<u32> = line.split_whitespace().map(|f| f.parse().ok()).collect::<Option<_>>()?;
        match ids.as_slice() {
            [real, effective, saved, fs] if [effective, saved, fs].iter().all(|id| *id == real) => Some(*real),
            _ => None,
        }
    }

    fn my_uid(&self) -> u32 {
        self.uid
    }

    fn listens(&self, pid: u32, port: u16) -> Result<bool, String> {
        let ours = self.socket_inodes(pid)?;
        let rows = self.listen_rows()?;
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let reaches_loopback = |a: &IpAddr| match a {
            IpAddr::V4(v4) => *v4 == Ipv4Addr::LOCALHOST || v4.is_unspecified(),
            IpAddr::V6(v6) => {
                v6.is_unspecified() || v6.to_ipv4_mapped().is_some_and(|v4| v4 == Ipv4Addr::LOCALHOST || v4.is_unspecified())
            }
        };
        let on_port: Vec<&ListenRow> = rows.iter().filter(|r| r.port == port && reaches_loopback(&r.addr)).collect();
        let holds = on_port.iter().any(|r| r.addr == loopback && ours.contains(&r.inode));
        let shared = on_port.iter().any(|r| !ours.contains(&r.inode));
        Ok(holds && !shared)
    }

    fn port_accepts(&self, port: u16) -> bool {
        connect_accepts(port)
    }
}

fn parse_listen_rows(text: &str, v6: bool) -> Result<Vec<ListenRow>, String> {
    const TCP_LISTEN: u8 = 0x0A;
    let mut lines = text.lines();
    match lines.next() {
        Some(h) if h.contains("local_address") && h.contains("inode") => {}
        _ => return Err("no header row".into()),
    }
    let mut rows = Vec::new();
    for (n, line) in lines.enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let bad = |what: &str| format!("row {}: cannot read the {what} in {line:?}", n + 1);
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 {
            return Err(bad("fields"));
        }
        let state = u8::from_str_radix(f[3], 16).map_err(|_| bad("state"))?;
        if state != TCP_LISTEN {
            continue;
        }
        let (addr, port) = f[1].split_once(':').ok_or_else(|| bad("local address"))?;
        let addr = parse_proc_addr(addr, v6).ok_or_else(|| bad("local address"))?;
        let port = u16::from_str_radix(port, 16).map_err(|_| bad("port"))?;
        let inode = f[9].parse::<u64>().map_err(|_| bad("inode"))?;
        rows.push(ListenRow { addr, port, inode });
    }
    Ok(rows)
}

fn parse_proc_addr(hex: &str, v6: bool) -> Option<IpAddr> {
    let words = if v6 { 4 } else { 1 };
    if hex.len() != 8 * words || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = Vec::with_capacity(4 * words);
    for w in 0..words {
        bytes.extend(u32::from_str_radix(&hex[8 * w..8 * w + 8], 16).ok()?.to_ne_bytes());
    }
    Some(if v6 {
        IpAddr::V6(std::net::Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?))
    } else {
        IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?))
    })
}

// ---------------------------------------------------------------------------
// Loopback HTTP and JSON-RPC (the Python's urllib with no proxy).

/// An HTTP answer: status and body.
struct Reply {
    status: u16,
    body: Vec<u8>,
}

/// One HTTP/1.1 request to 127.0.0.1:`port`, never through a proxy.
fn http(port: u16, method: &str, path: &str, body: Option<&[u8]>, timeout: Duration) -> Result<Reply, String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut s = TcpStream::connect_timeout(&addr, timeout).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    s.set_write_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nAccept: */*\r\n");
    if let Some(b) = body {
        req.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");
    let mut out = req.into_bytes();
    if let Some(b) = body {
        out.extend_from_slice(b);
    }
    s.write_all(&out).map_err(|e| e.to_string())?;
    let deadline = Instant::now() + timeout;
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if let Some(done) = complete_reply(&raw)? {
                    return Ok(done);
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(if e.kind() == ErrorKind::WouldBlock { "timed out".into() } else { e.to_string() }),
        }
        if Instant::now() > deadline {
            return Err("timed out".into());
        }
    }
    complete_reply(&raw)?.map_or_else(|| parse_reply(&raw, true), Ok)
}

/// The reply once it is complete (by Content-Length or chunked), else `None`.
fn complete_reply(raw: &[u8]) -> Result<Option<Reply>, String> {
    match parse_reply(raw, false) {
        Ok(r) => Ok(Some(r)),
        Err(e) if e == INCOMPLETE => Ok(None),
        Err(e) => Err(e),
    }
}

const INCOMPLETE: &str = "incomplete reply";

/// Parses an HTTP/1.x reply. `eof`: the connection closed, so a body without
/// a length ends here.
fn parse_reply(raw: &[u8], eof: bool) -> Result<Reply, String> {
    let Some(head_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(if eof { "the reply has no header".into() } else { INCOMPLETE.into() });
    };
    let head = String::from_utf8_lossy(&raw[..head_end]);
    let rest = &raw[head_end + 4..];
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.splitn(3, ' ');
    let (proto, code) = (parts.next().unwrap_or_default(), parts.next().unwrap_or_default());
    if !proto.starts_with("HTTP/1.") {
        return Err(format!("not an HTTP reply: {status_line:?}"));
    }
    let status: u16 = code.parse().map_err(|_| format!("bad status line {status_line:?}"))?;
    let mut length = None;
    let mut chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
            if k == "content-length" {
                length = Some(v.parse::<usize>().map_err(|_| format!("bad Content-Length {v:?}"))?);
            } else if k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        }
    }
    if chunked {
        return dechunk(rest, eof).map(|body| Reply { status, body });
    }
    match length {
        Some(n) if rest.len() >= n => Ok(Reply { status, body: rest[..n].to_vec() }),
        Some(_) if eof => Err("the reply ended early".into()),
        Some(_) => Err(INCOMPLETE.into()),
        None if eof => Ok(Reply { status, body: rest.to_vec() }),
        None => Err(INCOMPLETE.into()),
    }
}

fn dechunk(mut rest: &[u8], eof: bool) -> Result<Vec<u8>, String> {
    let short = || if eof { Err::<Vec<u8>, String>("the chunked reply ended early".into()) } else { Err(INCOMPLETE.into()) };
    let mut body = Vec::new();
    loop {
        let Some(line_end) = rest.windows(2).position(|w| w == b"\r\n") else { return short() };
        let size_text = String::from_utf8_lossy(&rest[..line_end]);
        let size_hex = size_text.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_hex, 16).map_err(|_| format!("bad chunk size {size_hex:?}"))?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            return Ok(body);
        }
        if rest.len() < size + 2 {
            return short();
        }
        body.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

/// A JSON body as the Python's `json.loads` would give it; a body that
/// `pyjson` cannot read (a float, say) is kept as its text.
fn json_body(body: &[u8]) -> Result<Value, String> {
    let text = std::str::from_utf8(body).map_err(|_| "the reply is not UTF-8".to_string())?;
    match pyjson::loads(text) {
        Ok(v) => Ok(v),
        Err(e) if text.trim().is_empty() => Err(format!("empty reply ({e})")),
        Err(_) => Ok(Value::Str(text.to_owned())),
    }
}

/// `lez_standalone.py` `rpc`: one JSON-RPC 2.0 call; `(result, error)`. A
/// transport failure or an HTTP error status is `Err` (urllib raises).
pub fn rpc(port: u16, method: &str, params: Value, timeout: Duration) -> Result<(Value, Value), String> {
    let body = pyjson::dumps(
        &Value::Object(vec![
            ("jsonrpc".into(), Value::str("2.0")),
            ("id".into(), Value::Int(1)),
            ("method".into(), Value::str(method)),
            ("params".into(), params),
        ]),
        0,
    );
    let reply = http(port, "POST", "/", Some(body.as_bytes()), timeout)?;
    if !(200..300).contains(&reply.status) {
        return Err(format!("HTTP Error {}", reply.status));
    }
    let v = json_body(&reply.body)?;
    if !matches!(v, Value::Object(_)) {
        return Err("the reply is not a JSON object".into());
    }
    Ok((v.get("result").cloned().unwrap_or(Value::Null), v.get("error").cloned().unwrap_or(Value::Null)))
}

/// `lez_standalone.py` `ops_health`: `GET /health` on the ops port P+1,
/// `(status, body)`; an HTTP error status is returned, not raised.
pub fn ops_health(port: u16, timeout: Duration) -> Result<(u16, Value), String> {
    let reply = http(port.saturating_add(1), "GET", "/health", None, timeout)?;
    let body = if reply.body.is_empty() && !(200..300).contains(&reply.status) {
        Value::Object(vec![])
    } else {
        json_body(&reply.body)?
    };
    Ok((reply.status, body))
}

// ---------------------------------------------------------------------------
// The commands.

const DEFAULT: Duration = Duration::from_secs(5);

/// Python's `repr(round(x, 2))` for a float.
fn py_float(x: f64) -> String {
    let r = (x * 100.0).round() / 100.0;
    let s = format!("{r}");
    if s.contains('.') || s.contains('e') || s.contains("inf") || s.contains("NaN") {
        s
    } else {
        format!("{s}.0")
    }
}

/// `json.dumps(v, indent)` with raw number tokens spliced in for the float
/// fields `pyjson` does not model.
fn dumps_with_floats(v: &Value, floats: &[(&str, f64)], indent: usize) -> String {
    let mut text = pyjson::dumps(v, indent);
    for (name, x) in floats {
        text = text.replacen(&format!("\"\\u0000float:{name}\""), &py_float(*x), 1);
    }
    text
}

fn float_slot(name: &str) -> Value {
    Value::Str(format!("\u{0}float:{name}"))
}

fn port_u16(port: i64) -> Result<u16, Error> {
    // resolve_port allows at most 65534 (P+1 <= 65535); checked again here.
    u16::try_from(port).ok().filter(|p| *p < u16::MAX).map_or_else(|| refused(format!("port {port}: out of range")), Ok)
}

fn home_and_port(home: &Path, port: Option<i64>) -> Result<(PathBuf, Value, u16), Error> {
    let home = resolve_path(home)?;
    let state = load_state(&home)?;
    let port = port_u16(resolve_port(port, &state)?)?;
    Ok((home, state, port))
}

/// `lez_standalone.py` `port_taken`: `None` when a connection to
/// 127.0.0.1:`port` is refused; otherwise why the port is not known free.
pub fn port_taken(port: u16) -> Option<String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    match TcpStream::connect_timeout(&addr, Duration::from_secs(1)) {
        Ok(_) => Some("accepts TCP connections".into()),
        Err(e) if e.kind() == ErrorKind::ConnectionRefused => None,
        Err(e) => Some(format!("could not be probed ({e})")),
    }
}

/// `lez_standalone.py` `refuse_taken_ports` (spec 8.1 item 2).
pub fn refuse_taken_ports(port: u16) -> Result<(), Error> {
    let taken: Vec<String> =
        [port, port + 1].iter().filter_map(|p| port_taken(*p).map(|why| format!("127.0.0.1:{p} {why}"))).collect();
    if taken.is_empty() {
        return Ok(());
    }
    refused(format!(
        "refusing to start: {}. Something else holds the RPC port P or the ops port P+1 (another sequencer, or a \
         process squatting the port); stop it or set up a home on other ports. Nothing was started.",
        taken.join("; ")
    ))
}

/// `start`'s options: `--home`, `--port`, `--bin-dir`, `--timeout`.
#[derive(Clone, Debug)]
pub struct StartOptions {
    pub home: PathBuf,
    /// Defaults to the port given at setup.
    pub port: Option<i64>,
    /// `--bin-dir`; else `$LEZ_BIN_DIR`; else the `bin_dir` recorded at setup.
    pub bin_dir: Option<PathBuf>,
    /// The Python's default is 120 s.
    pub timeout: Duration,
}

impl StartOptions {
    pub fn new(home: impl Into<PathBuf>) -> StartOptions {
        StartOptions { home: home.into(), port: None, bin_dir: None, timeout: Duration::from_secs(120) }
    }
}

/// What `start` prints.
#[derive(Clone, Debug)]
pub struct Started {
    pub pid: u32,
    pub port: u16,
    pub ops_health: (u16, Value),
    pub last_block_id: Value,
    pub ready_after_s: f64,
    pub log: PathBuf,
    /// The command line, as written to the log.
    pub command: String,
}

impl Started {
    pub fn to_json(&self) -> String {
        let v = Value::Object(vec![
            ("pid".into(), Value::Int(self.pid.into())),
            ("rpc".into(), Value::str(format!("http://127.0.0.1:{}", self.port))),
            ("ops".into(), Value::str(format!("http://127.0.0.1:{}", self.port + 1))),
            // The Python prints the body alone here (status and health print both).
            ("ops_health".into(), self.ops_health.1.clone()),
            ("last_block_id".into(), self.last_block_id.clone()),
            ("ready_after_s".into(), float_slot("ready_after_s")),
            ("log".into(), Value::str(self.log.to_string_lossy())),
        ]);
        dumps_with_floats(&v, &[("ready_after_s", self.ready_after_s)], 2)
    }
}

/// `lez_standalone.py start`, then the identity check: returns once the
/// sequencer answers `checkHealth` and `/health` 200 and the spawned pid
/// holds both listeners.
pub fn start(opts: &StartOptions) -> Result<Started, Error> {
    start_with(&SystemProbe, opts)
}

pub fn start_with<P: Probe>(probe: &P, opts: &StartOptions) -> Result<Started, Error> {
    let (home, state, port) = home_and_port(&opts.home, opts.port)?;
    let env_bin = std::env::var_os("LEZ_BIN_DIR").filter(|v| !v.is_empty());
    let flag: Option<PathBuf> = match (&opts.bin_dir, env_bin) {
        (Some(b), _) => Some(b.clone()),
        (None, Some(_)) => None,
        (None, None) => state.get("bin_dir").and_then(Value::as_str).map(PathBuf::from),
    };
    let pid = read_pid(&home);
    if our_process(probe, &home, pid) {
        return refused(format!("already running as pid {}", pid.unwrap_or_default()));
    }
    refuse_taken_ports(port)?;
    let bin = sequencer_bin(&bin_dir(flag.as_deref())?)?;
    let home_s = path_str(&home)?.to_owned();
    let args = [
        "start".to_string(),
        home_s,
        "--rpc-listen-address".into(),
        format!("127.0.0.1:{port}"),
        "--metrics-listen-address".into(),
        format!("127.0.0.1:{}", port + 1),
    ];
    let command = std::iter::once(path_str(&bin)?.to_owned()).chain(args.iter().cloned()).collect::<Vec<_>>().join(" ");
    let log_path = home.join(LOG_FILE);
    let mut log = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(FILE_MODE)
        .open(&log_path)
        .map_err(|e| io_err(&log_path, e))?;
    log.write_all(format!("\n=== {} {command}\n", local_timestamp()).as_bytes()).map_err(|e| io_err(&log_path, e))?;
    log.flush().map_err(|e| io_err(&log_path, e))?;
    let log_err = log.try_clone().map_err(|e| io_err(&log_path, e))?;
    let started = Instant::now();
    let mut cmd = Command::new(&bin);
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err))
        .env_clear()
        .envs(child_env());
    // SAFETY: setsid and umask are async-signal-safe and touch only the child.
    unsafe {
        cmd.pre_exec(|| {
            libc::umask(UMASK);
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().map_err(|e| Error::Io(format!("{}: {e}", bin.display())))?;
    let pid = child.id();
    // R3-D2: what was spawned, before anything else can fail.
    let recorded = match proc_facts(pid) {
        Some(facts) => write_private(&home.join(SPAWN_FILE), &SpawnRecord { pid, facts }.to_text()),
        None => remove_spawn_record(&home), // already gone: nothing to stop
    };
    if let Err(e) = recorded {
        let _ = child.kill();
        let _ = child.wait();
        return Err(e);
    }
    let pid_path = home.join(PID_FILE);
    write_private(&pid_path, &format!("{pid}\n"))?;
    let deadline = started + opts.timeout;
    let mut last = String::from("None");
    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            let code = status.code().map_or_else(|| -status.signal().unwrap_or(0), |c| c);
            return refused(format!("sequencer exited with {code} during startup; see {}", log_path.display()));
        }
        match ready(probe, &home, port) {
            Ok(Some((ops_health, last_block_id))) => {
                return Ok(Started {
                    pid,
                    port,
                    ops_health,
                    last_block_id,
                    ready_after_s: started.elapsed().as_secs_f64(),
                    log: log_path,
                    command,
                })
            }
            Ok(None) => {}
            Err(why) => last = why,
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    refused(format!(
        "not healthy after {}s (last: {last}); still running as pid {pid}, see {}",
        py_float_plain(opts.timeout.as_secs_f64()),
        log_path.display()
    ))
}

/// Python's `repr(float)` without rounding (the timeout in a message).
fn py_float_plain(x: f64) -> String {
    let s = format!("{x}");
    if s.contains('.') {
        s
    } else {
        format!("{s}.0")
    }
}

/// One poll of `start`: `Ok(Some)` when healthy and ours, `Err(last)` when
/// not yet.
#[allow(clippy::type_complexity)]
fn ready<P: Probe>(probe: &P, home: &Path, port: u16) -> Result<Option<((u16, Value), Value)>, String> {
    let two = Duration::from_secs(2);
    let (_, err) = rpc(port, "checkHealth", Value::Array(vec![]), two)?;
    let (code, body) = ops_health(port, two)?;
    if err != Value::Null || code != 200 {
        return Err(if err != Value::Null { err.py_repr() } else { body.py_repr() });
    }
    match identify(probe, home, port) {
        Identity::Ok { .. } => {}
        other => return Err(format!("sequencer {}: {}", other.label(), other.reason().unwrap_or_default())),
    }
    let (block, _) = rpc(port, "getLastBlockId", Value::Array(vec![]), DEFAULT)?;
    Ok(Some(((code, body), block)))
}

fn write_private(path: &Path, text: &str) -> Result<(), Error> {
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(FILE_MODE)
        .open(path)
        .map_err(|e| io_err(path, e))?;
    f.write_all(text.as_bytes()).map_err(|e| io_err(path, e))
}

/// `lez_standalone.py` `probe`: the RPC and ops answers, in its order.
pub fn probe(port: u16) -> Value {
    let mut report = Value::Object(vec![("rpc".into(), Value::str(format!("http://127.0.0.1:{port}")))]);
    let none = || Value::Array(vec![]);
    let rpc_part = (|| -> Result<(), String> {
        let (_, err) = rpc(port, "checkHealth", none(), DEFAULT)?;
        report.set("checkHealth", if err == Value::Null { Value::str("ok") } else { err });
        let (block, _) = rpc(port, "getLastBlockId", none(), DEFAULT)?;
        report.set("getLastBlockId", block);
        let (status, _) = rpc(port, "getSequencerStatus", none(), DEFAULT)?;
        report.set("getSequencerStatus", status);
        Ok(())
    })();
    if let Err(e) = rpc_part {
        report.set("checkHealth", Value::str(format!("unreachable: {e}")));
    }
    match ops_health(port, DEFAULT) {
        Ok((code, body)) => report.set("ops_health", Value::Array(vec![Value::Int(code.into()), body])),
        Err(e) => report.set("ops_health", Value::str(format!("unreachable: {e}"))),
    }
    report
}

/// `lez_standalone.py` `healthy`: `checkHealth` ok and `/health` 200.
pub fn answers_healthy(report: &Value) -> bool {
    let ops_ok = matches!(report.get("ops_health"), Some(Value::Array(a)) if a.first() == Some(&Value::Int(200)));
    report.get("checkHealth") == Some(&Value::str("ok")) && ops_ok
}

/// What `health` prints, and its exit code.
#[derive(Clone, Debug)]
pub struct Health {
    pub identity: Identity,
    /// The Python's report, plus `sequencer` (and `reason` unless ok).
    pub report: Value,
}

impl Health {
    /// Healthy: both answers, from our sequencer.
    pub fn healthy(&self) -> bool {
        self.identity.is_ok() && answers_healthy(&self.report)
    }

    /// 0 healthy, 1 not (as the Python).
    pub fn exit_code(&self) -> i32 {
        if self.healthy() {
            0
        } else {
            1
        }
    }

    pub fn to_json(&self) -> String {
        pyjson::dumps(&self.report, 2)
    }
}

fn add_identity(report: &mut Value, id: &Identity) {
    report.set("sequencer", Value::str(id.label()));
    if let Some(r) = id.reason() {
        report.set("reason", Value::str(r));
    }
}

/// `lez_standalone.py health --home H [--port P]`, with the identity check.
pub fn health(home: &Path, port: Option<i64>) -> Result<Health, Error> {
    health_with(&SystemProbe, home, port)
}

pub fn health_with<P: Probe>(probe: &P, home: &Path, port: Option<i64>) -> Result<Health, Error> {
    let (home, _, port) = home_and_port(home, port)?;
    let identity = identify(probe, &home, port);
    let mut report = self::probe(port);
    add_identity(&mut report, &identity);
    Ok(Health { identity, report })
}

/// What `status` prints, and its exit code.
#[derive(Clone, Debug)]
pub struct Status {
    pub identity: Identity,
    pub report: Value,
}

impl Status {
    /// True only for `ok`.
    pub fn running(&self) -> bool {
        self.identity.is_ok()
    }

    /// 0 running (`ok`), 3 not running (`down`), 1 `unknown`.
    pub fn exit_code(&self) -> i32 {
        match self.identity {
            Identity::Ok { .. } => 0,
            Identity::Down { .. } => 3,
            Identity::Unknown { .. } => 1,
        }
    }

    pub fn to_json(&self) -> String {
        pyjson::dumps(&self.report, 2)
    }
}

/// `lez_standalone.py status --home H [--port P]`, with the identity check.
pub fn status(home: &Path, port: Option<i64>) -> Result<Status, Error> {
    status_with(&SystemProbe, home, port)
}

pub fn status_with<P: Probe>(probe: &P, home: &Path, port: Option<i64>) -> Result<Status, Error> {
    let (home, state, port) = home_and_port(home, port)?;
    let identity = identify(probe, &home, port);
    let running = identity.is_ok();
    let mut report = Value::Object(vec![
        ("home".into(), Value::str(path_str(&home)?)),
        ("pid".into(), identity.pid().map_or(Value::Null, |p| Value::Int(p.into()))),
        ("running".into(), Value::Bool(running)),
        ("port".into(), Value::Int(port.into())),
        ("ops_port".into(), Value::Int((port + 1).into())),
        ("block_create_timeout".into(), state.get("block_create_timeout").cloned().unwrap_or(Value::Null)),
        ("log".into(), Value::str(home.join(LOG_FILE).to_string_lossy())),
    ]);
    add_identity(&mut report, &identity);
    if running {
        if let Value::Object(extra) = self::probe(port) {
            for (k, v) in extra {
                report.set(&k, v);
            }
        }
    }
    Ok(Status { identity, report })
}

/// What `stop` prints.
#[derive(Clone, Debug)]
pub struct Stopped {
    pub home: PathBuf,
    /// `None`: it was not running.
    pub pid: Option<u32>,
    pub stopped: bool,
    pub forced: bool,
    pub took_s: f64,
}

impl Stopped {
    /// The Python's one-line JSON.
    pub fn to_json(&self) -> String {
        let home = Value::str(self.home.to_string_lossy());
        let Some(pid) = self.pid else {
            let v = Value::Object(vec![
                ("home".into(), home),
                ("stopped".into(), Value::Bool(true)),
                ("note".into(), Value::str("was not running")),
            ]);
            return one_line(&v);
        };
        let v = Value::Object(vec![
            ("home".into(), home),
            ("pid".into(), Value::Int(pid.into())),
            ("stopped".into(), Value::Bool(self.stopped)),
            ("forced".into(), Value::Bool(self.forced)),
            ("took_s".into(), float_slot("took_s")),
        ]);
        let mut text = one_line(&v);
        text = text.replacen("\"\\u0000float:took_s\"", &py_float(self.took_s), 1);
        text
    }
}

/// `json.dumps(v)` with Python's default separators (", " and ": ").
fn one_line(v: &Value) -> String {
    match v {
        Value::Object(m) => format!(
            "{{{}}}",
            m.iter().map(|(k, v)| format!("{}: {}", pyjson::dumps(&Value::str(k), 0), one_line(v))).collect::<Vec<_>>().join(", ")
        ),
        Value::Array(a) => format!("[{}]", a.iter().map(one_line).collect::<Vec<_>>().join(", ")),
        other => pyjson::dumps(other, 0),
    }
}

/// `lez_standalone.py stop --home H [--timeout 30]`.
pub fn stop(home: &Path, timeout: Duration) -> Result<Stopped, Error> {
    stop_with(&SystemProbe, home, timeout)
}

pub fn stop_with<P: Probe>(probe: &P, home: &Path, timeout: Duration) -> Result<Stopped, Error> {
    let home = resolve_path(home)?;
    load_state(&home)?;
    let pid_path = home.join(PID_FILE);
    let remove_pid = || match fs::remove_file(&pid_path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_err(&pid_path, e)),
    };
    let pid = read_pid(&home);
    let alive = |pid: u32| {
        reap(pid);
        our_process(probe, &home, Some(pid))
    };
    let Some(pid) = pid.filter(|p| alive(*p)) else {
        // R3-D2: the identity check vouches for nothing; the process this
        // home's `start` spawned is still stopped, by its record.
        if let Some(rec) = read_spawn_record(&home) {
            if rec.still_ours(proc_facts) {
                return stop_recorded(&home, &rec, timeout, &remove_pid);
            }
        }
        remove_pid()?;
        remove_spawn_record(&home)?;
        return Ok(Stopped { home, pid: None, stopped: true, forced: false, took_s: 0.0 });
    };
    // Signal only this user's process (the Python leaves this to kill's EPERM).
    match probe.uid_of(pid) {
        Some(uid) if uid == probe.my_uid() => {}
        Some(uid) => return refused(format!("pid {pid} belongs to uid {uid}, not this user; not stopping it")),
        None => return refused(format!("the owner of pid {pid} cannot be read; not stopping it")),
    }
    let pid_t = libc::pid_t::try_from(pid).map_err(|_| Error::Refused(format!("pid {pid} out of range")))?;
    let started = Instant::now();
    signal(pid_t, libc::SIGTERM)?; // main.rs:241-266 shuts down cleanly on SIGTERM
    while started.elapsed() < timeout && alive(pid) {
        std::thread::sleep(Duration::from_millis(200));
    }
    let mut forced = false;
    if alive(pid) {
        signal(pid_t, libc::SIGKILL)?;
        forced = true;
        std::thread::sleep(Duration::from_millis(500));
    }
    remove_pid()?;
    let stopped = !alive(pid);
    if stopped && read_spawn_record(&home).is_none_or(|r| r.pid == pid || !r.still_ours(proc_facts)) {
        remove_spawn_record(&home)?;
    }
    Ok(Stopped { home, pid: Some(pid), stopped, forced, took_s: started.elapsed().as_secs_f64() })
}

/// Stops exactly the recorded process: SIGTERM, a 0.2 s poll up to the
/// timeout, then SIGKILL. Between polls it is "alive" only while its pid
/// still has the recorded start time, group and owner, so a reused pid is
/// never signalled again.
fn stop_recorded(home: &Path, rec: &SpawnRecord, timeout: Duration, remove_pid: &dyn Fn() -> Result<(), Error>) -> Result<Stopped, Error> {
    let pid_t = libc::pid_t::try_from(rec.pid).map_err(|_| Error::Refused(format!("pid {} out of range", rec.pid)))?;
    let alive = || {
        reap(rec.pid);
        rec.still_ours(proc_facts)
    };
    let started = Instant::now();
    signal(pid_t, libc::SIGTERM)?;
    while started.elapsed() < timeout && alive() {
        std::thread::sleep(Duration::from_millis(200));
    }
    let mut forced = false;
    if alive() {
        signal(pid_t, libc::SIGKILL)?;
        forced = true;
        std::thread::sleep(Duration::from_millis(500));
    }
    let stopped = !alive();
    remove_pid()?;
    if stopped {
        remove_spawn_record(home)?;
    }
    Ok(Stopped { home: home.to_path_buf(), pid: Some(rec.pid), stopped, forced, took_s: started.elapsed().as_secs_f64() })
}

fn signal(pid: libc::pid_t, sig: libc::c_int) -> Result<(), Error> {
    // SAFETY: kill has no memory preconditions.
    if unsafe { libc::kill(pid, sig) } == 0 {
        return Ok(());
    }
    let e = std::io::Error::last_os_error();
    if e.raw_os_error() == Some(libc::ESRCH) {
        return Ok(()); // gone already
    }
    Err(Error::Io(format!("kill {pid}: {e}")))
}

/// Reaps `pid` if it is this process's own exited child (a `start` in the
/// same process), so it does not linger as a zombie; otherwise nothing.
fn reap(pid: u32) {
    if let Ok(pid) = libc::pid_t::try_from(pid) {
        let mut st = 0;
        // SAFETY: WNOHANG never blocks; ECHILD for a process not ours.
        unsafe { libc::waitpid(pid, &mut st, libc::WNOHANG) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    struct Fake {
        commands: HashMap<u32, String>,
        uids: HashMap<u32, u32>,
        listens: RefCell<HashMap<(u32, u16), Result<bool, String>>>,
        accepts: Vec<u16>,
    }

    impl Probe for Fake {
        fn command_of(&self, pid: u32) -> Option<String> {
            self.commands.get(&pid).cloned()
        }
        fn uid_of(&self, pid: u32) -> Option<u32> {
            self.uids.get(&pid).copied()
        }
        fn my_uid(&self) -> u32 {
            501
        }
        fn listens(&self, pid: u32, port: u16) -> Result<bool, String> {
            self.listens.borrow().get(&(pid, port)).cloned().unwrap_or(Ok(false))
        }
        fn port_accepts(&self, port: u16) -> bool {
            self.accepts.contains(&port)
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!("xmr-lez-standalone-run-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        resolve_path(&base).unwrap()
    }

    /// An app-dev home as `setup --app-dev --port P` records it.
    fn app_home(name: &str, port: u16) -> PathBuf {
        let home = scratch(name);
        let state = format!(
            "{{\n  \"port\": {port},\n  \"ops_port\": {},\n  \"bin_dir\": \"/nonexistent\",\n  \"lez_src\": \"embedded\",\n  \"block_create_timeout\": \"15s\",\n  \"set_up_at\": \"x\",\n  \"app_dev\": true,\n  \"ports\": [\n    {port},\n    {}\n  ]\n}}\n",
            port + 1,
            port + 1
        );
        fs::write(home.join(crate::STATE_FILE), state).unwrap();
        home
    }

    fn ours(home: &Path, pid: u32, port: u16) -> Fake {
        let cmd = format!("/x/bin/sequencer_service start {} --rpc-listen-address 127.0.0.1:{port} --metrics-listen-address 127.0.0.1:{}", home.display(), port + 1);
        let mut listens = HashMap::new();
        listens.insert((pid, port), Ok(true));
        listens.insert((pid, port + 1), Ok(true));
        Fake {
            commands: HashMap::from([(pid, cmd)]),
            uids: HashMap::from([(pid, 501)]),
            listens: RefCell::new(listens),
            accepts: vec![port, port + 1],
        }
    }

    #[test]
    fn identity_ok_down_unknown() {
        let home = app_home("identity", 19110);
        // No pid file, nothing on the ports: down.
        let mut f = ours(&home, 4242, 19110);
        f.accepts.clear();
        assert_eq!(identify(&f, &home, 19110).label(), "down");
        // No pid file, a squatter on P: unknown.
        f.accepts = vec![19110];
        let id = identify(&f, &home, 19110);
        assert_eq!(id.label(), "unknown", "{id:?}");
        // Our pid, everything in place: ok.
        fs::write(home.join(PID_FILE), "4242\n").unwrap();
        let f = ours(&home, 4242, 19110);
        assert_eq!(identify(&f, &home, 19110), Identity::Ok { pid: 4242 });
        // A stranger holds P while our process runs: unknown.
        f.listens.borrow_mut().insert((4242, 19110), Ok(false));
        assert_eq!(identify(&f, &home, 19110).label(), "unknown");
        // Listener unreadable: unknown.
        f.listens.borrow_mut().insert((4242, 19110), Err("lsof failed".into()));
        assert_eq!(identify(&f, &home, 19110).label(), "unknown");
        // The ops port is not ours: unknown.
        let f = ours(&home, 4242, 19110);
        f.listens.borrow_mut().insert((4242, 19111), Ok(false));
        assert_eq!(identify(&f, &home, 19110).label(), "unknown");
        // Another user's process, or an unreadable owner: unknown.
        let mut f = ours(&home, 4242, 19110);
        f.uids.insert(4242, 502);
        assert_eq!(identify(&f, &home, 19110).label(), "unknown");
        f.uids.clear();
        assert_eq!(identify(&f, &home, 19110).label(), "unknown");
        // A process on another home (/x/home2 for /x/home) does not vouch.
        let mut f = ours(&home, 4242, 19110);
        let other = format!("{}2", home.display());
        f.commands.insert(4242, format!("/x/sequencer_service start {other} --rpc-listen-address 127.0.0.1:19110"));
        assert_eq!(identify(&f, &home, 19110).label(), "unknown");
        f.accepts.clear();
        assert_eq!(identify(&f, &home, 19110).label(), "down");
        // A dead pid with nothing listening: down.
        f.commands.clear();
        assert_eq!(identify(&f, &home, 19110).label(), "down");
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn vouching_matches_the_python_rule() {
        let h = Path::new("/a/Application Support/home");
        assert!(vouches_for("/b/sequencer_service start /a/Application Support/home --rpc-listen-address 127.0.0.1:1", h));
        assert!(vouches_for("sequencer_service start /a/Application Support/home --rpc-listen-address x", h));
        assert!(!vouches_for("/b/sequencer_servicex start /a/Application Support/home --rpc-listen-address x", h));
        assert!(!vouches_for("/b/sequencer_service start /a/Application Support/home2 --rpc-listen-address x", h));
        assert!(!vouches_for("/b/sequencer_service start /a/Application Support/home/sub --rpc-listen-address x", h));
        assert!(!vouches_for("/b/sequencer_service setup /a/Application Support/home --rpc-listen-address x", h));
        assert!(!vouches_for("anything", Path::new("")));
    }

    #[test]
    fn http_replies_parse() {
        let r = parse_reply(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n{\"a\"}", false).unwrap();
        assert_eq!((r.status, &r.body[..]), (200, &b"{\"a\"}"[..]));
        assert_eq!(parse_reply(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n{\"a\"}", false).err().unwrap(), INCOMPLETE);
        assert!(parse_reply(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n{\"a\"}", true).is_err());
        let r = parse_reply(b"HTTP/1.1 503 Service Unavailable\r\ntransfer-encoding: chunked\r\n\r\n3\r\n{\"a\r\n2;x\r\n\"}\r\n0\r\n\r\n", false).unwrap();
        assert_eq!((r.status, &r.body[..]), (503, &b"{\"a\"}"[..]));
        let r = parse_reply(b"HTTP/1.0 200 OK\r\n\r\nrest", true).unwrap();
        assert_eq!(r.body, b"rest");
        assert!(parse_reply(b"SSH-2.0-x\r\n\r\n", true).is_err());
    }

    #[test]
    fn floats_and_one_line_json_print_as_python() {
        assert_eq!(py_float(3.0), "3.0");
        assert_eq!(py_float(3.14159), "3.14");
        assert_eq!(py_float(0.1), "0.1");
        assert_eq!(py_float_plain(120.0), "120.0");
        let s = Stopped { home: "/h".into(), pid: None, stopped: true, forced: false, took_s: 0.0 };
        assert_eq!(s.to_json(), r#"{"home": "/h", "stopped": true, "note": "was not running"}"#);
        let s = Stopped { home: "/h".into(), pid: Some(7), stopped: true, forced: false, took_s: 0.204 };
        assert_eq!(s.to_json(), r#"{"home": "/h", "pid": 7, "stopped": true, "forced": false, "took_s": 0.2}"#);
    }

    /// A squatter on 127.0.0.1:P that answers like a sequencer: `checkHealth`
    /// ok on P and `/health` 200 on P+1 (DEP-4's plain listener).
    struct Squatter {
        stop: Arc<AtomicBool>,
        threads: Vec<std::thread::JoinHandle<()>>,
    }

    impl Squatter {
        fn start(port: u16, also_ops: bool) -> Squatter {
            let stop = Arc::new(AtomicBool::new(false));
            let mut threads = Vec::new();
            let ports: Vec<u16> = if also_ops { vec![port, port + 1] } else { vec![port] };
            for p in ports {
                let l = TcpListener::bind(("127.0.0.1", p)).expect("bind (run with the sandbox off)");
                l.set_nonblocking(true).unwrap();
                let stop = stop.clone();
                threads.push(std::thread::spawn(move || {
                    while !stop.load(Ordering::SeqCst) {
                        match l.accept() {
                            Ok((mut s, _)) => {
                                s.set_nonblocking(false).unwrap();
                                s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                                let mut buf = [0u8; 4096];
                                let n = s.read(&mut buf).unwrap_or(0);
                                let req = String::from_utf8_lossy(&buf[..n]);
                                let body = if req.starts_with("GET /health") {
                                    "{\"status\":\"ok\"}".to_string()
                                } else {
                                    "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":7}".to_string()
                                };
                                let _ = s.write_all(
                                    format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len())
                                        .as_bytes(),
                                );
                            }
                            Err(_) => std::thread::sleep(Duration::from_millis(20)),
                        }
                    }
                }));
            }
            Squatter { stop, threads }
        }

        fn end(self) {
            self.stop.store(true, Ordering::SeqCst);
            for t in self.threads {
                t.join().unwrap();
            }
        }
    }

    /// DEP-4 on macOS with the real probe (`ps`, `lsof`, a connect): a
    /// squatter that answers `checkHealth` and `/health` gives `unknown` in
    /// status and health, and `start` refuses. Also with a process whose
    /// command line vouches (a fake `sequencer_service` script) but which
    /// does not hold the listener. Binds 19120-19123: sandbox off.
    #[test]
    #[ignore = "binds 127.0.0.1:19120-19123 and runs ps/lsof: run with the sandbox off"]
    fn a_squatter_gives_unknown() {
        let port = 19120;
        let home = app_home("squatter", port);
        let sq = Squatter::start(port, true);
        // The Python's health would call this healthy: both answers come.
        let h = health(&home, None).unwrap();
        assert!(answers_healthy(&h.report), "{}", h.to_json());
        assert_eq!(h.identity.label(), "unknown", "{}", h.to_json());
        assert!(!h.healthy());
        assert_eq!(h.exit_code(), 1);
        let s = status(&home, None).unwrap();
        assert_eq!((s.identity.label(), s.running(), s.exit_code()), ("unknown", false, 1), "{}", s.to_json());
        eprintln!("squatter health: {}\nsquatter status: {}", h.to_json(), s.to_json());
        // start refuses before spawning anything.
        let err = start(&StartOptions::new(&home)).unwrap_err().to_string();
        assert!(err.starts_with("refusing to start: 127.0.0.1:19120 accepts TCP connections; 127.0.0.1:19121 accepts"), "{err}");
        assert!(!home.join(PID_FILE).exists() && !home.join(LOG_FILE).exists());
        sq.end();

        // A process that vouches by its command line, not holding P.
        let port = 19122;
        let home = app_home("squatter-vouched", port);
        let bin = home.join("bin");
        fs::create_dir_all(&bin).unwrap();
        let script = bin.join("sequencer_service");
        fs::write(&script, "#!/bin/sh\ntrap 'exit 0' TERM\nn=0\nwhile [ $n -lt 300 ]; do sleep 0.1; n=$((n+1)); done\n").unwrap();
        fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let mut child = Command::new("/bin/sh")
            .arg(&script)
            .args(["start", path_str(&home).unwrap(), "--rpc-listen-address", "127.0.0.1:19122"])
            .spawn()
            .unwrap();
        fs::write(home.join(PID_FILE), format!("{}\n", child.id())).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        assert!(our_process(&SystemProbe, &home, Some(child.id())));
        let s = status(&home, None).unwrap();
        assert_eq!(s.identity.label(), "unknown", "{}", s.to_json());
        assert_eq!(s.identity.reason(), Some(format!("pid {} does not hold the listener on 127.0.0.1:19122", child.id()).as_str()));
        let sq = Squatter::start(port, false);
        let s = status(&home, None).unwrap();
        assert_eq!(s.identity.label(), "unknown", "{}", s.to_json());
        let h = health(&home, None).unwrap();
        assert_eq!((h.identity.label(), h.exit_code()), ("unknown", 1), "{}", h.to_json());
        sq.end();
        // Nothing on the ports, our vouched process not listening: unknown
        // (not ours), and stop still stops it.
        let st = stop(&home, Duration::from_secs(5)).unwrap();
        assert!(st.stopped && !st.forced && st.pid == Some(child.id()), "{}", st.to_json());
        let _ = child.wait();
        let s = status(&home, None).unwrap();
        assert_eq!((s.identity.label(), s.exit_code()), ("down", 3), "{}", s.to_json());
        for h in [app_home("squatter", 19120), home] {
            fs::remove_dir_all(h).unwrap();
        }
    }

    /// `start`'s two failure paths with a fake `sequencer_service`: a child
    /// that exits during startup, and one that never answers (the timeout,
    /// leaving it running, as the Python does). Binds nothing; connects to
    /// 127.0.0.1:19130-19131: sandbox off.
    #[test]
    #[ignore = "connects to 127.0.0.1:19130-19131 and runs ps/lsof: run with the sandbox off"]
    fn start_reports_an_early_exit_and_a_timeout() {
        let port = 19130;
        let home = app_home("fake-start", port);
        let bin = home.join("bin");
        fs::create_dir_all(&bin).unwrap();
        let script = bin.join("sequencer_service");
        let mode = |m| std::os::unix::fs::PermissionsExt::from_mode(m);
        fs::write(&script, "#!/bin/sh\nexit 7\n").unwrap();
        fs::set_permissions(&script, mode(0o700)).unwrap();
        let opts = StartOptions { bin_dir: Some(bin.clone()), timeout: Duration::from_secs(5), ..StartOptions::new(&home) };
        let err = start(&opts).unwrap_err().to_string();
        println!("EXIT {err}");
        assert_eq!(err, format!("sequencer exited with 7 during startup; see {}", home.join(LOG_FILE).display()));
        fs::write(&script, "#!/bin/sh\ntrap 'exit 0' TERM\nn=0\nwhile [ $n -lt 300 ]; do sleep 0.1; n=$((n+1)); done\n").unwrap();
        let opts = StartOptions { timeout: Duration::from_secs(1), ..opts };
        let err = start(&opts).unwrap_err().to_string();
        println!("TIMEOUT {err}");
        let pid = read_pid(&home).unwrap();
        assert!(err.starts_with("not healthy after 1.0s (last: ") && err.contains(&format!("still running as pid {pid}, see ")), "{err}");
        let st = stop(&home, Duration::from_secs(5)).unwrap();
        println!("STOP {}", st.to_json());
        assert!(st.stopped && st.pid == Some(pid));
        fs::remove_dir_all(&home).unwrap();
    }

    /// R3-D2: Linux's facts from a made-up `/proc` (a command name with
    /// spaces and parentheses, a zombie, a missing pid).
    #[test]
    fn linux_facts_come_from_proc_stat_and_the_boot_id() {
        let root = scratch("procfs");
        fs::create_dir_all(root.join("sys/kernel/random")).unwrap();
        fs::write(root.join("sys/kernel/random/boot_id"), "b00t-1d\n").unwrap();
        let stat = |pid: u32, state: &str, pgrp: u32, start: u64| {
            fs::create_dir_all(root.join(pid.to_string())).unwrap();
            let s = format!("{pid} (sequencer (x) y) {state} 1 {pgrp} {pgrp} 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 {start} 1000 10\n");
            fs::write(root.join(pid.to_string()).join("stat"), s).unwrap();
        };
        stat(4242, "S", 4242, 987654);
        stat(4243, "Z", 4243, 987655);
        let f = proc_facts_at(&root, 4242).unwrap();
        // SAFETY: getuid has no preconditions.
        let me = unsafe { libc::getuid() };
        assert_eq!(f, ProcFacts { start: "b00t-1d+987654".into(), pgid: 4242, uid: me });
        assert_eq!(proc_facts_at(&root, 4243), None, "a zombie is gone");
        assert_eq!(proc_facts_at(&root, 4244), None, "no such pid");
        fs::remove_dir_all(&root).unwrap();
    }

    /// R3-D2: the record reads back, and a process is the recorded one only
    /// with the same start time, group and owner (pid reuse).
    #[test]
    fn a_spawn_record_names_one_process_by_start_time_group_and_owner() {
        // SAFETY: getuid has no preconditions.
        let me = unsafe { libc::getuid() };
        let rec = SpawnRecord { pid: 4242, facts: ProcFacts { start: "1765000000.123456".into(), pgid: 4242, uid: me } };
        assert_eq!(SpawnRecord::from_text(&rec.to_text()), Some(rec.clone()));
        assert!(rec.to_text().starts_with("{\"pid\": 4242, \"start\": \"1765000000.123456\""), "{}", rec.to_text());
        for bad in ["", "{}", "{\"pid\": 1, \"start\": \"x\", \"pgid\": 1, \"uid\": 1}", "{\"pid\": 9, \"start\": \"\", \"pgid\": 9, \"uid\": 1}"] {
            assert_eq!(SpawnRecord::from_text(bad), None, "{bad}");
        }
        let same = |_: u32| Some(rec.facts.clone());
        assert!(rec.still_ours(same));
        assert!(!rec.still_ours(|_| None), "gone");
        assert!(!rec.still_ours(|_| Some(ProcFacts { start: "1765000999.000001".into(), ..rec.facts.clone() })), "a reused pid");
        assert!(!rec.still_ours(|_| Some(ProcFacts { pgid: 1, ..rec.facts.clone() })), "another group");
        let theirs = SpawnRecord { facts: ProcFacts { uid: me + 1, ..rec.facts.clone() }, ..rec.clone() };
        assert!(!theirs.still_ours(|_| Some(theirs.facts.clone())), "another user's");
    }

    /// A stand-in sequencer: a shell loop in its own session (as `start`
    /// spawns it), whose command line vouches for nothing.
    fn loop_in_own_session() -> std::process::Child {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "trap 'exit 0' TERM; while :; do sleep 0.1; done"]).stdin(Stdio::null());
        // SAFETY: setsid is async-signal-safe.
        unsafe {
            cmd.pre_exec(|| if libc::setsid() == -1 { Err(std::io::Error::last_os_error()) } else { Ok(()) });
        }
        cmd.spawn().unwrap()
    }

    /// R3-D2 (W02 F2): when the identity check vouches for nothing (here a
    /// probe that sees no process at all, as `ps` under `sandbox-exec`),
    /// `stop` still stops exactly the process the home's record names, and
    /// never one whose pid no longer has the recorded start time. Binds no
    /// port; reads processes with `proc_pidinfo` (macOS) or `/proc`.
    #[test]
    fn stop_stops_the_recorded_process_when_nothing_vouches_and_never_another() {
        struct Kill(Option<std::process::Child>);
        impl Drop for Kill {
            fn drop(&mut self) {
                if let Some(mut c) = self.0.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
            }
        }
        let blind = Fake { commands: HashMap::new(), uids: HashMap::new(), listens: RefCell::new(HashMap::new()), accepts: vec![] };
        let home = app_home("recorded-stop", 20460);
        // 1. The recorded process: stopped by its record, pid file and record removed.
        let mut ours = Kill(Some(loop_in_own_session()));
        let pid = ours.0.as_ref().unwrap().id();
        let facts = proc_facts(pid).expect("the stand-in's facts");
        assert_eq!(facts.pgid, pid, "its own session and group");
        fs::write(home.join(SPAWN_FILE), SpawnRecord { pid, facts }.to_text()).unwrap();
        fs::write(home.join(PID_FILE), format!("{pid}\n")).unwrap();
        assert_eq!(identify(&blind, &home, 20460).label(), "down", "nothing vouches for it");
        assert_eq!(spawned_alive(&home), Some(pid));
        let st = stop_with(&blind, &home, Duration::from_secs(5)).unwrap();
        assert!(st.stopped && !st.forced && st.pid == Some(pid), "{}", st.to_json());
        // `stop` reaped it (it is this process's child): gone, not a zombie.
        assert_eq!(proc_facts(pid), None, "it ended on SIGTERM");
        let _ = ours.0.take().map(|mut c| c.wait());
        assert!(!home.join(SPAWN_FILE).exists() && !home.join(PID_FILE).exists());
        assert_eq!(spawned_alive(&home), None);
        // 2. A record whose pid now has another start time (a reused pid):
        //    never signalled; the stale record goes.
        let other = Kill(Some(loop_in_own_session()));
        let opid = other.0.as_ref().unwrap().id();
        let mut f = proc_facts(opid).unwrap();
        f.start = "1.000000".into();
        fs::write(home.join(SPAWN_FILE), SpawnRecord { pid: opid, facts: f }.to_text()).unwrap();
        assert_eq!(spawned_alive(&home), None);
        let st = stop_with(&blind, &home, Duration::from_secs(2)).unwrap();
        assert_eq!((st.pid, st.stopped), (None, true), "{}", st.to_json());
        assert!(proc_facts(opid).is_some(), "the other process still runs");
        assert!(!home.join(SPAWN_FILE).exists());
        // 3. The same with another process group: never signalled.
        let mut f = proc_facts(opid).unwrap();
        f.pgid += 1;
        fs::write(home.join(SPAWN_FILE), SpawnRecord { pid: opid, facts: f }.to_text()).unwrap();
        let st = stop_with(&blind, &home, Duration::from_secs(2)).unwrap();
        assert_eq!(st.pid, None);
        assert!(proc_facts(opid).is_some(), "the other process still runs");
        drop(other);
        fs::remove_dir_all(&home).unwrap();
    }

    /// R3-D2: `start` records what it spawned, at once; when the start fails
    /// (never healthy) and nothing vouches for the process, `stop` stops it
    /// by that record. Connects to 127.0.0.1:20450-20451 (F02's block;
    /// nothing listens there): sandbox off.
    #[test]
    #[ignore = "connects to 127.0.0.1:20450-20451: run with the sandbox off"]
    fn start_records_what_it_spawned_and_a_failed_start_is_stopped_by_it() {
        let port = 20450;
        let home = app_home("spawn-record", port);
        let bin = home.join("bin");
        fs::create_dir_all(&bin).unwrap();
        let script = bin.join("sequencer_service");
        fs::write(&script, "#!/bin/sh\ntrap 'exit 0' TERM\nn=0\nwhile [ $n -lt 300 ]; do sleep 0.1; n=$((n+1)); done\n").unwrap();
        fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let blind = Fake { commands: HashMap::new(), uids: HashMap::new(), listens: RefCell::new(HashMap::new()), accepts: vec![] };
        let opts = StartOptions { bin_dir: Some(bin.clone()), timeout: Duration::from_secs(1), ..StartOptions::new(&home) };
        let err = start_with(&blind, &opts).unwrap_err().to_string();
        let rec = read_spawn_record(&home).expect("start wrote the record");
        assert_eq!(read_pid(&home), Some(rec.pid));
        assert!(err.contains(&format!("still running as pid {}", rec.pid)), "{err}");
        assert_eq!(proc_facts(rec.pid).as_ref(), Some(&rec.facts));
        assert_eq!(rec.facts.pgid, rec.pid, "start puts it in its own session");
        let st = stop_with(&blind, &home, Duration::from_secs(5)).unwrap();
        assert!(st.stopped && st.pid == Some(rec.pid), "{}", st.to_json());
        reap(rec.pid);
        assert_eq!(proc_facts(rec.pid), None, "gone");
        assert!(!home.join(SPAWN_FILE).exists() && !home.join(PID_FILE).exists());
        fs::remove_dir_all(&home).unwrap();
    }

    /// start / status / health / stop on a throwaway chain with the real
    /// `sequencer_service` in `$XMR_LEZ_REAL_BIN_DIR`, on 19140-19141.
    /// Prints every report (the L02 comparison with the Python reads them).
    #[test]
    #[ignore = "needs XMR_LEZ_REAL_BIN_DIR and the sandbox off; starts a chain on 19140"]
    fn a_real_chain_starts_and_stops() {
        let bin = PathBuf::from(std::env::var_os("XMR_LEZ_REAL_BIN_DIR").expect("XMR_LEZ_REAL_BIN_DIR"));
        let port = 19140;
        let home = scratch("real").join("Application Support/seq home");
        crate::home::setup(&crate::home::SetupOptions {
            home: home.clone(),
            port,
            app_dev: true,
            block_interval: Some("2s".into()),
            genesis_key: None,
            genesis_balance: None,
            bin_dir: Some(bin.clone()),
        })
        .unwrap();
        let s = status(&home, None).unwrap();
        println!("STATUS-BEFORE {} {}", s.exit_code(), s.to_json());
        assert_eq!(s.exit_code(), 3);
        let st = stop(&home, Duration::from_secs(30)).unwrap();
        println!("STOP-BEFORE {}", st.to_json());
        let started = start(&StartOptions { timeout: Duration::from_secs(120), ..StartOptions::new(&home) }).unwrap();
        println!("START {}", started.to_json());
        let again = start(&StartOptions::new(&home)).unwrap_err().to_string();
        println!("START-AGAIN {again}");
        assert_eq!(again, format!("already running as pid {}", started.pid));
        std::thread::sleep(Duration::from_secs(5));
        let s = status(&home, None).unwrap();
        println!("STATUS {} {}", s.exit_code(), s.to_json());
        assert_eq!((s.exit_code(), s.identity.pid()), (0, Some(started.pid)));
        let h = health(&home, None).unwrap();
        println!("HEALTH {} {}", h.exit_code(), h.to_json());
        assert_eq!(h.exit_code(), 0);
        let wrong = status(&home, Some(19150)).unwrap_err().to_string();
        println!("STATUS-WRONG-PORT {wrong}");
        let st = stop(&home, Duration::from_secs(30)).unwrap();
        println!("STOP {}", st.to_json());
        assert!(st.stopped && !st.forced);
        assert!(!home.join(PID_FILE).exists());
        let s = status(&home, None).unwrap();
        println!("STATUS-AFTER {} {}", s.exit_code(), s.to_json());
        assert_eq!(s.exit_code(), 3);
        let h = health(&home, None).unwrap();
        println!("HEALTH-AFTER {} {}", h.exit_code(), h.to_json());
        assert_eq!(h.exit_code(), 1);
        let log = fs::read_to_string(home.join(LOG_FILE)).unwrap();
        assert!(log.starts_with("\n=== "), "{}", &log[..80.min(log.len())]);
        let mode = |p: &Path| std::os::unix::fs::PermissionsExt::mode(&fs::metadata(p).unwrap().permissions()) & 0o777;
        assert_eq!(mode(&home.join(LOG_FILE)), 0o600);
        println!("LOG-HEAD {:?}", log.lines().take(2).collect::<Vec<_>>());
        if std::env::var_os("L02_KEEP").is_none() {
            fs::remove_dir_all(scratch("real")).unwrap();
        }
    }
}
