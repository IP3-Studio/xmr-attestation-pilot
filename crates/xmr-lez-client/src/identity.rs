//! The sequencer identity check of design 8.1 item 3, run at the start of
//! every tool run and every app poll:
//!
//! 1. the pid in `<home>/sequencer.pid`;
//! 2. vouched for by `lez_standalone.py`'s rule (`our_process`, a
//!    `sequencer_service` whose command line names this home;
//!    `alpha/lez/standalone/lez_standalone.py:193-198` today, cited as
//!    `:137-142` in the design). The home is matched as one exact argument,
//!    in the form `cmd_start` builds (`<bin> start <home>
//!    --rpc-listen-address …`), never by splitting the command line on
//!    whitespace: a home with a space vouches (M2), and `/x/home` does not
//!    vouch for a process started on `/x/home2`;
//! 3. owned by this user;
//! 4. that pid listens on 127.0.0.1:P and on P+1 (`lsof` on macOS, `/proc`
//!    on Linux);
//! 5. `getZoneId` equals `deployment.json`.
//!
//! `down`: no vouched-for process and nothing accepts a connection on P.
//! `unknown`: anything else that is not `ok` (a stranger on the port, a
//! listener our process does not own, a zone mismatch, an RPC failure).
//! Under `unknown` the tools send nothing and no stage shows as success (7.5).
//!
//! On Linux (phase G design 3.5, review-security M3) items 2-4 read `/proc`
//! through [`ProcProbe`], which fails closed: an fd, a uid or a socket inode
//! it cannot read gives `unknown`, never `ok`.

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
#[cfg(not(target_os = "linux"))]
use std::process::Command;
use std::time::Duration;

use crate::rpc::{Rpc, Transport};
use crate::wire::ids;

/// `ok`, `down` or `unknown`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SequencerState {
    Ok { pid: u32, zone_id: [u8; 32] },
    Down { reason: String },
    /// `kind` says which part of the check failed (0.2.1 design D18); the
    /// label stays `unknown` whatever the kind.
    Unknown { kind: UnknownKind, reason: String },
}

/// Why a sequencer is `unknown` (0.2.1 design D18): the pilot's
/// `lez.sequencer_reason` and the view's line use [`UnknownKind::name`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UnknownKind {
    /// Something accepts connections on P or P+1, but no process of this
    /// home vouches for it (another program holds the port).
    PortHeld,
    /// The vouched-for process belongs to another user, or does not hold
    /// the listener on 127.0.0.1:P or P+1 (not this app's sequencer).
    NotOurs,
    /// The sequencer answers with another zone than `deployment.json`'s (it
    /// serves a different chain).
    OtherChain,
    /// A part of the check could not be read: the process's owner, its
    /// listener, `getZoneId`, or the deployment's own zone.
    Unreadable,
}

impl UnknownKind {
    pub const ALL: [UnknownKind; 4] = [UnknownKind::PortHeld, UnknownKind::NotOurs, UnknownKind::OtherChain, UnknownKind::Unreadable];

    /// The name in the pilot's state (`lez.sequencer_reason`).
    pub fn name(self) -> &'static str {
        match self {
            UnknownKind::PortHeld => "port_held",
            UnknownKind::NotOurs => "not_ours",
            UnknownKind::OtherChain => "other_chain",
            UnknownKind::Unreadable => "unreadable",
        }
    }
}

impl SequencerState {
    pub fn label(&self) -> &'static str {
        match self {
            SequencerState::Ok { .. } => "ok",
            SequencerState::Down { .. } => "down",
            SequencerState::Unknown { .. } => "unknown",
        }
    }

    pub fn is_ok(&self) -> bool {
        matches!(self, SequencerState::Ok { .. })
    }

    pub fn reason(&self) -> Option<&str> {
        match self {
            SequencerState::Ok { .. } => None,
            SequencerState::Down { reason } | SequencerState::Unknown { reason, .. } => Some(reason),
        }
    }

    /// The kind of an `unknown` state; `None` for `ok` and `down`.
    pub fn unknown_kind(&self) -> Option<UnknownKind> {
        match self {
            SequencerState::Unknown { kind, .. } => Some(*kind),
            _ => None,
        }
    }
}

/// What the check needs from the operating system (faked in tests).
pub trait ProcessProbe {
    /// The process's command line (`ps -o command=`), `None` if it is gone.
    fn command_of(&self, pid: u32) -> Option<String>;
    /// The process's real user id.
    fn uid_of(&self, pid: u32) -> Option<u32>;
    /// This process's user id.
    fn my_uid(&self) -> u32;
    /// Whether `pid` has a TCP socket listening on `port` (`lsof -a -p PID
    /// -iTCP:PORT -sTCP:LISTEN`); `Err` when that cannot be determined.
    fn listens(&self, pid: u32, port: u16) -> Result<bool, String>;
    /// Whether anything accepts a TCP connection on `127.0.0.1:port`.
    fn port_accepts(&self, port: u16) -> bool;
}

/// The real probe. On macOS (and any target but Linux): `/bin/ps`,
/// `/usr/sbin/lsof`, `getuid` and a connect. On Linux: [`ProcProbe`] on
/// `/proc`, `getuid` and the same connect.
pub struct SystemProbe;

#[cfg(target_os = "linux")]
impl ProcessProbe for SystemProbe {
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
        ProcProbe::system().port_accepts(port)
    }
}

#[cfg(not(target_os = "linux"))]
impl ProcessProbe for SystemProbe {
    fn command_of(&self, pid: u32) -> Option<String> {
        // -ww: never cut at a terminal width (an exported COLUMNS).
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
        let out = Command::new("/usr/sbin/lsof")
            // fix-pilot (review-tools L5): the loopback address the clients
            // call, not any address: a wildcard listener does not vouch.
            .args(["-nP", "-a", "-p", &pid.to_string(), &format!("-iTCP@127.0.0.1:{port}"), "-sTCP:LISTEN", "-Fp"])
            .output()
            .map_err(|e| format!("lsof: {e}"))?;
        // -F p prints `p<pid>` for each matching process; no match exits 1
        // with no output.
        let text = String::from_utf8_lossy(&out.stdout);
        Ok(text.lines().any(|l| l.strip_prefix('p').and_then(|p| p.parse::<u32>().ok()) == Some(pid)))
    }

    fn port_accepts(&self, port: u16) -> bool {
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_ok()
    }
}

/// The Linux probe on a `/proc` tree (phase G design 3.5, review-security
/// M3). `root` is `/proc` in use and a fixture tree in tests; `uid` is this
/// process's user id.
///
/// It fails closed: whatever it cannot read or parse gives `None` (command,
/// owner) or `Err` (listener), and `check_sequencer` turns each into `down`
/// or `unknown`, never `ok`.
///
/// - Command line: `<root>/<pid>/cmdline`, the NUL-separated argument vector
///   joined with single spaces, the form `ps -o command=` prints, so
///   [`vouches_for`] reads it the same way on both systems. Missing or empty
///   (a zombie) is `None`.
/// - Owner: the `Uid:` line of `<root>/<pid>/status`. The real, effective,
///   saved and filesystem ids must all be present and equal; otherwise the
///   owner counts as unread (`None`).
/// - Listener: the socket inodes of `<root>/<pid>/fd/*` (links reading
///   `socket:[N]`) against the LISTEN rows of `<root>/net/tcp` and
///   `<root>/net/tcp6`. `/proc/net` is this process's network namespace,
///   the one the clients connect in, so a sequencer in another namespace
///   never matches. `pid` listens on P only when:
///   - one LISTEN row on 127.0.0.1:P is one of its sockets (a wildcard
///     listener does not vouch, as with `lsof -iTCP@127.0.0.1`); and
///   - every LISTEN row that could take a connection to 127.0.0.1:P
///     (127.0.0.1, 0.0.0.0, `::`, `::ffff:127.0.0.1` or `::ffff:0.0.0.0`, on
///     port P) is one of its sockets too, so no `SO_REUSEPORT` sharer.
///
///   An fd folder or fd link it cannot read, a `socket:[…]` link it cannot
///   parse, a missing or unreadable `net/tcp`, an unreadable `net/tcp6`, or
///   a row it cannot parse is `Err`. A missing `net/tcp6` (IPv6 off) is no
///   rows; an fd that vanishes between listing and reading is skipped, which
///   can only remove one of its sockets, never add one.
pub struct ProcProbe {
    root: PathBuf,
    uid: u32,
}

/// One LISTEN row of `/proc/net/tcp` or `tcp6`.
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

    /// A `/proc`-shaped tree at `root`, read as user `uid` (fixture tests).
    pub fn at(root: impl Into<PathBuf>, uid: u32) -> ProcProbe {
        ProcProbe { root: root.into(), uid }
    }

    fn pid_dir(&self, pid: u32) -> PathBuf {
        self.root.join(pid.to_string())
    }

    /// The socket inodes among `pid`'s open fds.
    fn socket_inodes(&self, pid: u32) -> Result<Vec<u64>, String> {
        let dir = self.pid_dir(pid).join("fd");
        let entries = std::fs::read_dir(&dir).map_err(|e| format!("{} unreadable: {e}", dir.display()))?;
        let mut inodes = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| format!("{} unreadable: {e}", dir.display()))?;
            let link = match std::fs::read_link(entry.path()) {
                Ok(link) => link,
                // The fd closed since the listing: it holds nothing now.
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

    /// The LISTEN rows of `net/tcp` (required) and `net/tcp6` (absent when
    /// IPv6 is off).
    fn listen_rows(&self) -> Result<Vec<ListenRow>, String> {
        let tcp = self.root.join("net/tcp");
        let text = std::fs::read_to_string(&tcp).map_err(|e| format!("{} unreadable: {e}", tcp.display()))?;
        let mut rows = parse_listen_rows(&text, false).map_err(|e| format!("{}: {e}", tcp.display()))?;
        let tcp6 = self.root.join("net/tcp6");
        match std::fs::read_to_string(&tcp6) {
            Ok(text) => rows.extend(parse_listen_rows(&text, true).map_err(|e| format!("{}: {e}", tcp6.display()))?),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{} unreadable: {e}", tcp6.display())),
        }
        Ok(rows)
    }
}

impl ProcessProbe for ProcProbe {
    fn command_of(&self, pid: u32) -> Option<String> {
        let raw = std::fs::read(self.pid_dir(pid).join("cmdline")).ok()?;
        let raw = raw.strip_suffix(b"\0").unwrap_or(&raw[..]);
        if raw.is_empty() {
            return None;
        }
        let args: Vec<String> = raw.split(|b| *b == 0).map(|a| String::from_utf8_lossy(a).into_owned()).collect();
        Some(args.join(" "))
    }

    fn uid_of(&self, pid: u32) -> Option<u32> {
        let status = std::fs::read_to_string(self.pid_dir(pid).join("status")).ok()?;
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
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_ok()
    }
}

/// The LISTEN (state `0A`) rows of a `/proc/net/tcp` or `tcp6` table. Any
/// row it cannot parse, or a missing header, is an error (fail closed).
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

/// A `/proc/net/tcp*` address: the kernel prints each 32-bit word of the
/// network-order address as a host-order integer (`%08X`), so the bytes come
/// back with `to_ne_bytes` (`0100007F` is 127.0.0.1 on little-endian hosts).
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
        IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?))
    } else {
        IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?))
    })
}

/// `lez_standalone.py`'s rule: a `sequencer_service` whose command line names
/// this home as one exact argument.
///
/// `ps -o command=` joins the argument vector with single spaces, and
/// `lez_standalone.py` `cmd_start` builds `[<bin>, "start", <home>,
/// "--rpc-listen-address", …]`. So the command line must contain
/// `" start " + home + " --rpc-listen-address "`, and the text before that
/// must be the binary: `sequencer_service` or a path ending in
/// `/sequencer_service` (which may itself contain spaces, so an interpreter
/// followed by a `…/sequencer_service` argument also passes this text test;
/// the uid, listener and zone checks of `check_sequencer` follow). Nothing is split
/// on whitespace, so a home under "Application Support" vouches (review M2),
/// and the trailing ` --rpc-listen-address ` keeps `/x/home` from vouching
/// for a process started on `/x/home2` or `/x/home extra`.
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

/// Reads `<home>/sequencer.pid`.
pub fn read_pid(home: &Path) -> Option<u32> {
    std::fs::read_to_string(home.join("sequencer.pid")).ok()?.trim().parse().ok()
}

/// The check of design 8.1 item 3. `home` is the `lez_standalone.py` home,
/// `port` the RPC port P, `expected_zone` the deployment's zone.
pub fn check_sequencer<P: ProcessProbe, T: Transport>(
    probe: &P,
    rpc: &Rpc<T>,
    home: &Path,
    port: u16,
    expected_zone: &[u8; 32],
) -> SequencerState {
    // lez_standalone.py resolves the home before it starts the process.
    let home = std::fs::canonicalize(home).unwrap_or_else(|_| home.to_owned());
    let ops = port.saturating_add(1);
    let stranger_or_down = |why: String| {
        if probe.port_accepts(port) || probe.port_accepts(ops) {
            SequencerState::Unknown {
                kind: UnknownKind::PortHeld,
                reason: format!("{why}, but something accepts connections on {port} or {ops}"),
            }
        } else {
            SequencerState::Down { reason: why }
        }
    };
    let Some(pid) = read_pid(&home) else {
        return stranger_or_down(format!("no pid in {}/sequencer.pid", home.display()));
    };
    let Some(command) = probe.command_of(pid) else {
        return stranger_or_down(format!("pid {pid} is not running"));
    };
    if !vouches_for(&command, &home) {
        return stranger_or_down(format!("pid {pid} is not a sequencer_service on this home"));
    }
    match probe.uid_of(pid) {
        Some(uid) if uid == probe.my_uid() => {}
        Some(uid) => {
            return SequencerState::Unknown { kind: UnknownKind::NotOurs, reason: format!("pid {pid} belongs to uid {uid}, not this user") }
        }
        None => {
            return SequencerState::Unknown { kind: UnknownKind::Unreadable, reason: format!("the owner of pid {pid} cannot be read") }
        }
    }
    for p in [port, ops] {
        match probe.listens(pid, p) {
            Ok(true) => {}
            Ok(false) => {
                return SequencerState::Unknown {
                    kind: UnknownKind::NotOurs,
                    reason: format!("pid {pid} does not hold the listener on 127.0.0.1:{p}"),
                }
            }
            Err(e) => {
                return SequencerState::Unknown { kind: UnknownKind::Unreadable, reason: format!("listener on {p} not checked: {e}") }
            }
        }
    }
    match rpc.get_zone_id() {
        Ok(zone) if &zone == expected_zone => SequencerState::Ok { pid, zone_id: zone },
        Ok(zone) => SequencerState::Unknown {
            kind: UnknownKind::OtherChain,
            reason: format!("getZoneId is {}, not the deployment's {}", ids::to_hex(&zone), ids::to_hex(expected_zone)),
        },
        Err(e) => SequencerState::Unknown { kind: UnknownKind::Unreadable, reason: format!("getZoneId failed: {e}") },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modes::tests_support::scratch;
    use crate::rpc::ScriptedTransport;

    struct Fake {
        command: Option<String>,
        uid: Option<u32>,
        listens: Vec<u16>,
        accepts: Vec<u16>,
    }

    impl ProcessProbe for Fake {
        fn command_of(&self, _: u32) -> Option<String> {
            self.command.clone()
        }
        fn uid_of(&self, _: u32) -> Option<u32> {
            self.uid
        }
        fn my_uid(&self) -> u32 {
            501
        }
        fn listens(&self, _: u32, port: u16) -> Result<bool, String> {
            Ok(self.listens.contains(&port))
        }
        fn port_accepts(&self, port: u16) -> bool {
            self.accepts.contains(&port)
        }
    }

    const ZONE: [u8; 32] = [0x5a; 32];

    fn setup(pid: Option<u32>) -> std::path::PathBuf {
        let home = std::fs::canonicalize(scratch("seqhome")).unwrap();
        if let Some(pid) = pid {
            std::fs::write(home.join("sequencer.pid"), format!("{pid}\n")).unwrap();
        }
        home
    }

    fn ours(home: &Path) -> Fake {
        Fake {
            command: Some(format!(
                "/tmp/b/sequencer_service start {} --rpc-listen-address 127.0.0.1:18852 --metrics-listen-address 127.0.0.1:18853",
                home.display()
            )),
            uid: Some(501),
            listens: vec![18852, 18853],
            accepts: vec![18852, 18853],
        }
    }

    fn rpc_with_zone(zone: &[u8; 32]) -> Rpc<ScriptedTransport> {
        let t = ScriptedTransport::new();
        t.push("getZoneId", &format!("\"{}\"", ids::to_hex(zone)));
        Rpc::new(t)
    }

    #[test]
    fn ok_only_when_everything_holds() {
        let home = setup(Some(4242));
        let state = check_sequencer(&ours(&home), &rpc_with_zone(&ZONE), &home, 18852, &ZONE);
        assert_eq!(state, SequencerState::Ok { pid: 4242, zone_id: ZONE });
        assert_eq!(state.label(), "ok");

        // Zone mismatch (a wrong home on the port).
        let s = check_sequencer(&ours(&home), &rpc_with_zone(&[1; 32]), &home, 18852, &ZONE);
        assert_eq!(s.label(), "unknown");
        // Our pid does not hold P+1 (a squatter holds it).
        let mut f = ours(&home);
        f.listens = vec![18852];
        assert_eq!(check_sequencer(&f, &rpc_with_zone(&ZONE), &home, 18852, &ZONE).label(), "unknown");
        // Another user's process.
        let mut f = ours(&home);
        f.uid = Some(502);
        assert_eq!(check_sequencer(&f, &rpc_with_zone(&ZONE), &home, 18852, &ZONE).label(), "unknown");
        // A sequencer of another home, with a stranger answering the port.
        let mut f = ours(&home);
        f.command = Some(format!("/tmp/b/sequencer_service start {}2 --rpc-listen-address 127.0.0.1:18852", home.display()));
        assert_eq!(check_sequencer(&f, &rpc_with_zone(&ZONE), &home, 18852, &ZONE).label(), "unknown");
        // getZoneId failing.
        let t = ScriptedTransport::new();
        t.push_reply("getZoneId", crate::rpc::Scripted::Error(-31902, "not online".into()));
        assert_eq!(check_sequencer(&ours(&home), &Rpc::new(t), &home, 18852, &ZONE).label(), "unknown");
        std::fs::remove_dir_all(&home).unwrap();
    }

    /// 0.2.1 design D18: each way to `unknown` carries its kind, and the
    /// label stays `unknown`.
    #[test]
    fn each_unknown_has_its_kind() {
        struct ListenFails(Fake);
        impl ProcessProbe for ListenFails {
            fn command_of(&self, pid: u32) -> Option<String> {
                self.0.command_of(pid)
            }
            fn uid_of(&self, pid: u32) -> Option<u32> {
                self.0.uid_of(pid)
            }
            fn my_uid(&self) -> u32 {
                self.0.my_uid()
            }
            fn listens(&self, _: u32, _: u16) -> Result<bool, String> {
                Err("lsof: not found".into())
            }
            fn port_accepts(&self, port: u16) -> bool {
                self.0.port_accepts(port)
            }
        }
        let home = setup(Some(4242));
        let kind = |s: SequencerState| {
            assert_eq!(s.label(), "unknown", "{s:?}");
            assert!(s.reason().is_some_and(|r| !r.is_empty()), "{s:?}");
            s.unknown_kind()
        };
        let zone = rpc_with_zone(&ZONE);

        // port_held: a stranger answers on P with no pid file, or on P+1
        // with a pid that is not a sequencer of this home.
        let empty = setup(None);
        let squatter = Fake { command: None, uid: None, listens: vec![], accepts: vec![18852] };
        assert_eq!(kind(check_sequencer(&squatter, &zone, &empty, 18852, &ZONE)), Some(UnknownKind::PortHeld));
        let mut f = ours(&home);
        f.command = Some("/b/python3 -m http.server 18853".into());
        f.accepts = vec![18853];
        assert_eq!(kind(check_sequencer(&f, &zone, &home, 18852, &ZONE)), Some(UnknownKind::PortHeld));

        // not_ours: another user's process, or ours without the listener.
        let mut f = ours(&home);
        f.uid = Some(502);
        assert_eq!(kind(check_sequencer(&f, &zone, &home, 18852, &ZONE)), Some(UnknownKind::NotOurs));
        let mut f = ours(&home);
        f.listens = vec![18852];
        assert_eq!(kind(check_sequencer(&f, &zone, &home, 18852, &ZONE)), Some(UnknownKind::NotOurs));

        // other_chain: getZoneId names another zone.
        let s = check_sequencer(&ours(&home), &rpc_with_zone(&[1; 32]), &home, 18852, &ZONE);
        assert_eq!(kind(s), Some(UnknownKind::OtherChain));

        // unreadable: the owner, the listener or getZoneId cannot be read.
        let mut f = ours(&home);
        f.uid = None;
        assert_eq!(kind(check_sequencer(&f, &zone, &home, 18852, &ZONE)), Some(UnknownKind::Unreadable));
        assert_eq!(kind(check_sequencer(&ListenFails(ours(&home)), &zone, &home, 18852, &ZONE)), Some(UnknownKind::Unreadable));
        let t = ScriptedTransport::new();
        t.push_reply("getZoneId", crate::rpc::Scripted::Error(-31902, "not online".into()));
        assert_eq!(kind(check_sequencer(&ours(&home), &Rpc::new(t), &home, 18852, &ZONE)), Some(UnknownKind::Unreadable));

        // ok and down have no kind.
        assert_eq!(check_sequencer(&ours(&home), &rpc_with_zone(&ZONE), &home, 18852, &ZONE).unknown_kind(), None);
        let quiet = Fake { command: None, uid: None, listens: vec![], accepts: vec![] };
        let down = check_sequencer(&quiet, &zone, &empty, 18852, &ZONE);
        assert_eq!((down.label(), down.unknown_kind()), ("down", None));
        std::fs::remove_dir_all(&home).unwrap();
        std::fs::remove_dir_all(&empty).unwrap();
    }

    /// `connect_with` on a deployment with no zone yet: unknown, unreadable,
    /// and the sequencer is never asked.
    #[test]
    fn a_deployment_without_a_zone_is_unreadable() {
        let home = setup(Some(4242));
        let d: crate::files::Deployment = serde_json::from_value(serde_json::json!({
            "format": crate::files::DEPLOYMENT_FORMAT, "name": "dev", "kind": "dev", "port": 18852,
            "policy": "development", "app_id": "x", "lez_commit": "c", "block_interval": "2s",
            "sequencer_home": home.display().to_string(), "bin_dir": "/b",
            "admin": {"account_id": "a", "initial_key": "k"}, "relayer": {"account_id": "r", "initial_key": "k"},
        }))
        .unwrap();
        let rpc = rpc_with_zone(&ZONE);
        let c = crate::connect::connect_with(&home, d, rpc, &ours(&home));
        assert_eq!((c.sequencer.label(), c.sequencer.unknown_kind()), ("unknown", Some(UnknownKind::Unreadable)));
        assert_eq!(c.rpc.transport().count("getZoneId"), 0);
        std::fs::remove_dir_all(&home).unwrap();
    }

    /// The state names of the kinds (the pilot's `lez.sequencer_reason`).
    #[test]
    fn unknown_kind_names() {
        let names: Vec<&str> = UnknownKind::ALL.iter().map(|k| k.name()).collect();
        assert_eq!(names, ["port_held", "not_ours", "other_chain", "unreadable"]);
    }

    #[test]
    fn down_versus_unknown() {
        // No pid file, nothing listening: down.
        let home = setup(None);
        let quiet = Fake { command: None, uid: None, listens: vec![], accepts: vec![] };
        let rpc = rpc_with_zone(&ZONE);
        assert_eq!(check_sequencer(&quiet, &rpc, &home, 18852, &ZONE).label(), "down");
        // No pid file, but a squatter answers with the right zone: unknown,
        // and the zone was never even asked.
        let squatter = Fake { command: None, uid: None, listens: vec![], accepts: vec![18852] };
        assert_eq!(check_sequencer(&squatter, &rpc, &home, 18852, &ZONE).label(), "unknown");
        assert_eq!(rpc.transport().count("getZoneId"), 0);
        // A stale pid (process gone), nothing listening: down.
        let home2 = setup(Some(7));
        assert_eq!(check_sequencer(&quiet, &rpc, &home2, 18852, &ZONE).label(), "down");
        std::fs::remove_dir_all(&home).unwrap();
        std::fs::remove_dir_all(&home2).unwrap();
    }

    #[test]
    fn vouching_rule() {
        let home = Path::new("/x/secrets/stagenet/sequencer");
        assert!(vouches_for("/b/sequencer_service start /x/secrets/stagenet/sequencer --rpc-listen-address a", home));
        assert!(!vouches_for("/b/sequencer_service start /x/secrets/stagenet/sequencer2", home));
        assert!(!vouches_for("/b/python3 fake sequencer_service /x/secrets/stagenet/sequencer", home));
        assert!(!vouches_for("", home));
    }

    /// review-feasibility M2: the home is one exact argument, not a
    /// whitespace token.
    #[test]
    fn a_home_with_a_space_vouches() {
        let home = Path::new("/Users/u/Library/Application Support/Logos/LogosBasecamp/module_data/dev/lez/secrets/dev/sequencer");
        let cmd = format!(
            "/b/sequencer_service start {} --rpc-listen-address 127.0.0.1:18740 --metrics-listen-address 127.0.0.1:18741",
            home.display()
        );
        assert!(vouches_for(&cmd, home));
        // A binary folder with a space too.
        let cmd = format!("/Applications/My Tools/bin/sequencer_service start {} --rpc-listen-address a", home.display());
        assert!(vouches_for(&cmd, home));
        // Bare binary name.
        assert!(vouches_for(&format!("sequencer_service start {} --rpc-listen-address a", home.display()), home));
        // Only the part before the space is not this home, nor is the part after it.
        assert!(!vouches_for(&cmd, Path::new("/Users/u/Library/Application")));
        assert!(!vouches_for(&cmd, Path::new("Support/Logos/LogosBasecamp/module_data/dev/lez/secrets/dev/sequencer")));
    }

    #[test]
    fn a_home_that_is_a_prefix_of_the_real_one_does_not_vouch() {
        let real = "/x/Application Support/lez/secrets/dev/sequencer-old";
        let cmd = format!("/b/sequencer_service start {real} --rpc-listen-address 127.0.0.1:18740");
        assert!(vouches_for(&cmd, Path::new(real)));
        for prefix in [
            "/x/Application Support/lez/secrets/dev/sequencer",
            "/x/Application Support/lez",
            "/x/Application",
            "/x",
        ] {
            assert!(!vouches_for(&cmd, Path::new(prefix)), "{prefix} must not vouch for {real}");
        }
        // A home followed by more text before the flag (`/x/home extra`).
        let cmd = "/b/sequencer_service start /x/home extra --rpc-listen-address a";
        assert!(!vouches_for(cmd, Path::new("/x/home")));
        assert!(vouches_for(cmd, Path::new("/x/home extra")));
        // Nor a suffix of the real home.
        assert!(!vouches_for("/b/sequencer_service start /a/x/home --rpc-listen-address a", Path::new("x/home")));
    }

    #[test]
    fn without_the_exact_start_form_nothing_vouches() {
        let home = Path::new("/x/my home/sequencer");
        let h = home.display();
        for cmd in [
            // No `--rpc-listen-address` after the home.
            format!("/b/sequencer_service start {h}"),
            format!("/b/sequencer_service start {h} --metrics-listen-address a"),
            // Not the `start` subcommand.
            format!("/b/sequencer_service run {h} --rpc-listen-address a"),
            format!("/b/sequencer_service --start {h} --rpc-listen-address a"),
            // `start` not right after the binary.
            format!("/b/sequencer_service --flag start {h} --rpc-listen-address a"),
            // Another program naming the form in its arguments.
            format!("/b/python3 fake sequencer_service start {h} --rpc-listen-address a"),
            format!("/b/not_sequencer_service start {h} --rpc-listen-address a"),
            // Whitespace other than one space between the arguments.
            format!("/b/sequencer_service  start {h} --rpc-listen-address a"),
            format!("/b/sequencer_service\tstart {h} --rpc-listen-address a"),
            // The home with its space collapsed differently.
            "/b/sequencer_service start /x/my  home/sequencer --rpc-listen-address a".to_owned(),
            "/b/sequencer_service start /x/my\thome/sequencer --rpc-listen-address a".to_owned(),
            String::new(),
        ] {
            assert!(!vouches_for(&cmd, home), "{cmd:?} must not vouch");
        }
        assert!(!vouches_for("/b/sequencer_service start  --rpc-listen-address a", Path::new("")));
        // Known limit of a text rule that allows spaces in the binary's path:
        // `/b/python3 /b/sequencer_service start <home> --rpc-listen-address …`
        // reads the same as a binary at `/b/python3 /b/sequencer_service`, so
        // it vouches; the uid, listener and getZoneId checks still decide.
        assert!(vouches_for(&format!("/b/python3 /b/sequencer_service start {h} --rpc-listen-address a"), home));
    }

    /// The whole check, end to end, on a home whose path has a space.
    #[test]
    fn ok_for_a_home_with_a_space() {
        let home = std::fs::canonicalize(scratch("seq home")).unwrap().join("Application Support");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(home.join("sequencer.pid"), "4242\n").unwrap();
        let state = check_sequencer(&ours(&home), &rpc_with_zone(&ZONE), &home, 18852, &ZONE);
        assert_eq!(state, SequencerState::Ok { pid: 4242, zone_id: ZONE });
        std::fs::remove_dir_all(home.parent().unwrap()).unwrap();
    }

    /// fix-pilot, review-tools L5: only a listener on 127.0.0.1:P counts;
    /// one on the wildcard address (where a squatter could bind 127.0.0.1:P
    /// beside it) does not. Needs loopback binding and lsof (sandbox off);
    /// skipped when the bind is refused.
    #[test]
    fn only_a_loopback_listener_counts() {
        let Ok(wild) = std::net::TcpListener::bind(("0.0.0.0", 0)) else {
            eprintln!("skipped: binding is refused here (sandbox)");
            return;
        };
        let Ok(lo) = std::net::TcpListener::bind(("127.0.0.1", 0)) else { return };
        let me = std::process::id();
        let (pw, pl) = (wild.local_addr().unwrap().port(), lo.local_addr().unwrap().port());
        assert_eq!(SystemProbe.listens(me, pl), Ok(true), "the loopback listener counts");
        assert_eq!(SystemProbe.listens(me, pw), Ok(false), "a wildcard listener does not");
    }

    // ---- The Linux `/proc` probe on fixture trees (review-security M3) ----
    // These run on every host: `ProcProbe` only reads files.

    const PID: u32 = 4242;
    const P: u16 = 18852;

    /// A `/proc/net/tcp*` row; the address in the kernel's `%08X` words.
    fn tcp_row(sl: usize, addr: IpAddr, port: u16, state: u8, inode: u64) -> String {
        let words: Vec<String> = match addr {
            IpAddr::V4(a) => vec![format!("{:08X}", u32::from_ne_bytes(a.octets()))],
            IpAddr::V6(a) => a
                .octets()
                .chunks(4)
                .map(|c| format!("{:08X}", u32::from_ne_bytes(c.try_into().unwrap())))
                .collect(),
        };
        let zero = "0".repeat(words.len() * 8);
        format!(
            "{sl:4}: {}:{port:04X} {zero}:0000 {state:02X} 00000000:00000000 00:00000000 00000000   501        0 {inode} 1 0000000000000000 100 0 0 10 0",
            words.concat()
        )
    }

    const TCP_HEADER: &str =
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";

    fn lo() -> IpAddr {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    }

    /// A `/proc` tree with our sequencer as pid 4242 on `home`, owned by uid
    /// 501, holding sockets 1001 (127.0.0.1:P) and 1002 (127.0.0.1:P+1).
    struct ProcFixture {
        root: PathBuf,
        home: PathBuf,
    }

    impl ProcFixture {
        fn new() -> ProcFixture {
            let home = setup(Some(PID));
            let root = std::fs::canonicalize(scratch("proc")).unwrap();
            let pid = root.join(PID.to_string());
            std::fs::create_dir_all(pid.join("fd")).unwrap();
            let args = [
                "/tmp/b/sequencer_service".to_owned(),
                "start".to_owned(),
                home.display().to_string(),
                "--rpc-listen-address".to_owned(),
                format!("127.0.0.1:{P}"),
                "--metrics-listen-address".to_owned(),
                format!("127.0.0.1:{}", P + 1),
            ];
            let mut cmdline = args.join("\0");
            cmdline.push('\0');
            std::fs::write(pid.join("cmdline"), cmdline).unwrap();
            std::fs::write(
                pid.join("status"),
                "Name:\tsequencer_servi\nState:\tS (sleeping)\nPid:\t4242\nUid:\t501\t501\t501\t501\nGid:\t20\t20\t20\t20\n",
            )
            .unwrap();
            let fd = pid.join("fd");
            for (n, target) in [("0", "/dev/null"), ("1", "pipe:[77]"), ("3", "socket:[1001]"), ("4", "socket:[1002]"), ("5", "anon_inode:[eventpoll]")] {
                std::os::unix::fs::symlink(target, fd.join(n)).unwrap();
            }
            std::fs::create_dir_all(root.join("net")).unwrap();
            let f = ProcFixture { root, home };
            f.write_tcp(&[
                tcp_row(0, lo(), P, 0x0A, 1001),
                tcp_row(1, lo(), P + 1, 0x0A, 1002),
                // An established connection to P: not a listener.
                tcp_row(2, lo(), 40000, 0x01, 5555),
            ]);
            f.write_tcp6(&[]);
            f
        }

        fn write_tcp(&self, rows: &[String]) {
            std::fs::write(self.root.join("net/tcp"), format!("{TCP_HEADER}\n{}\n", rows.join("\n"))).unwrap();
        }

        fn write_tcp6(&self, rows: &[String]) {
            std::fs::write(self.root.join("net/tcp6"), format!("{TCP_HEADER}\n{}\n", rows.join("\n"))).unwrap();
        }

        fn pid(&self) -> PathBuf {
            self.root.join(PID.to_string())
        }

        fn probe(&self) -> ProcProbe {
            ProcProbe::at(&self.root, 501)
        }

        /// The probe as `check_sequencer` sees it, with both ports answering
        /// as they do while a sequencer (ours or a stranger) is up.
        fn check(&self) -> SequencerState {
            struct Up(ProcProbe);
            impl ProcessProbe for Up {
                fn command_of(&self, pid: u32) -> Option<String> {
                    self.0.command_of(pid)
                }
                fn uid_of(&self, pid: u32) -> Option<u32> {
                    self.0.uid_of(pid)
                }
                fn my_uid(&self) -> u32 {
                    self.0.my_uid()
                }
                fn listens(&self, pid: u32, port: u16) -> Result<bool, String> {
                    self.0.listens(pid, port)
                }
                fn port_accepts(&self, port: u16) -> bool {
                    port == P || port == P + 1
                }
            }
            check_sequencer(&Up(self.probe()), &rpc_with_zone(&ZONE), &self.home, P, &ZONE)
        }
    }

    impl Drop for ProcFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
            let _ = std::fs::remove_dir_all(&self.home);
        }
    }

    #[test]
    fn proc_fixture_of_our_sequencer_is_ok() {
        let f = ProcFixture::new();
        let p = f.probe();
        let cmd = p.command_of(PID).unwrap();
        assert!(cmd.starts_with("/tmp/b/sequencer_service start "), "{cmd}");
        assert!(vouches_for(&cmd, &f.home));
        assert_eq!(p.uid_of(PID), Some(501));
        assert_eq!(p.listens(PID, P), Ok(true));
        assert_eq!(p.listens(PID, P + 1), Ok(true));
        assert_eq!(p.listens(PID, P + 2), Ok(false));
        assert_eq!(f.check(), SequencerState::Ok { pid: PID, zone_id: ZONE });
        // A missing tcp6 (IPv6 off) is no rows, not an error.
        std::fs::remove_file(f.root.join("net/tcp6")).unwrap();
        assert_eq!(f.check().label(), "ok");
    }

    /// The vouched pid's command line comes from /proc: gone, empty
    /// (zombie) or another program never vouches.
    #[test]
    fn proc_command_line_must_vouch() {
        let f = ProcFixture::new();
        std::fs::write(f.pid().join("cmdline"), "").unwrap();
        assert_eq!(f.probe().command_of(PID), None);
        assert_eq!(f.check().label(), "unknown", "a stranger answers while our pid is a zombie");
        std::fs::remove_file(f.pid().join("cmdline")).unwrap();
        assert_eq!(f.probe().command_of(PID), None);
        assert_eq!(f.check().label(), "unknown");
        std::fs::write(f.pid().join("cmdline"), "/b/python3\0fake\0sequencer_service\0").unwrap();
        assert_eq!(f.check().label(), "unknown");
    }

    /// The owner: an unreadable, malformed, mixed or foreign uid is never ours.
    #[test]
    fn proc_owner_unread_or_foreign_is_unknown() {
        let f = ProcFixture::new();
        let status = f.pid().join("status");
        for (text, want) in [
            ("Name:\tx\nUid:\t502\t502\t502\t502\n", Some(502)),
            ("Name:\tx\nGid:\t20\t20\t20\t20\n", None),
            ("Name:\tx\nUid:\t501\t501\t501\n", None),
            ("Name:\tx\nUid:\t501\t501\t501\t501\t501\n", None),
            ("Name:\tx\nUid:\t501\tx\t501\t501\n", None),
            ("Name:\tx\nUid:\t-1\t-1\t-1\t-1\n", None),
            // Real ours, effective someone else's (or the reverse).
            ("Name:\tx\nUid:\t501\t0\t501\t501\n", None),
            ("Name:\tx\nUid:\t502\t501\t501\t501\n", None),
            ("Name:\tx\nUid:\t501\t501\t501\t0\n", None),
            ("", None),
        ] {
            std::fs::write(&status, text).unwrap();
            assert_eq!(f.probe().uid_of(PID), want, "{text:?}");
            assert_eq!(f.check().label(), "unknown", "{text:?}");
        }
        std::fs::remove_file(&status).unwrap();
        assert_eq!(f.probe().uid_of(PID), None);
        assert_eq!(f.check().label(), "unknown");
        // A status folder instead of a file: unreadable.
        std::fs::create_dir(&status).unwrap();
        assert_eq!(f.check().label(), "unknown");
    }

    /// Unreadable fds fail closed: no fd folder, an fd that is not a link, a
    /// socket link without a number, an fd folder that cannot be listed.
    #[test]
    fn proc_unreadable_fd_is_unknown() {
        let f = ProcFixture::new();
        let fd = f.pid().join("fd");

        // An fd that is a plain file (readlink fails with EINVAL).
        std::fs::write(fd.join("9"), "").unwrap();
        assert!(f.probe().listens(PID, P).is_err());
        assert_eq!(f.check().label(), "unknown");
        std::fs::remove_file(fd.join("9")).unwrap();
        assert_eq!(f.check().label(), "ok");

        // A socket link whose inode does not parse.
        for bad in ["socket:[]", "socket:[x1]", "socket:[1001", "socket:[-1]"] {
            std::os::unix::fs::symlink(bad, fd.join("9")).unwrap();
            assert!(f.probe().listens(PID, P).is_err(), "{bad}");
            assert_eq!(f.check().label(), "unknown", "{bad}");
            std::fs::remove_file(fd.join("9")).unwrap();
        }

        // An fd folder that cannot be listed (skipped as root, who reads it).
        let mode = |m| std::fs::set_permissions(&fd, std::os::unix::fs::PermissionsExt::from_mode(m)).unwrap();
        mode(0o000);
        if std::fs::read_dir(&fd).is_err() {
            assert!(f.probe().listens(PID, P).is_err());
            assert_eq!(f.check().label(), "unknown");
        } else {
            eprintln!("skipped the mode-000 case: running as root");
        }
        mode(0o755);
        assert_eq!(f.check().label(), "ok");

        // No fd folder at all (another user's process under hidepid, or gone).
        std::fs::remove_dir_all(&fd).unwrap();
        assert!(f.probe().listens(PID, P).is_err());
        assert_eq!(f.check().label(), "unknown");
    }

    /// A listener inode the pid does not hold, or tables that cannot be read
    /// or parsed: never ours.
    #[test]
    fn proc_inode_not_found_or_tables_unreadable_is_unknown() {
        let f = ProcFixture::new();
        // P's listener is a socket the pid does not hold (a squatter's).
        f.write_tcp(&[tcp_row(0, lo(), P, 0x0A, 9999), tcp_row(1, lo(), P + 1, 0x0A, 1002)]);
        assert_eq!(f.probe().listens(PID, P), Ok(false));
        assert_eq!(f.check().label(), "unknown");
        // P+1 has no listener row at all.
        f.write_tcp(&[tcp_row(0, lo(), P, 0x0A, 1001)]);
        assert_eq!(f.check().label(), "unknown");
        // Our sockets are there but not listening (state 01 and 06).
        f.write_tcp(&[tcp_row(0, lo(), P, 0x01, 1001), tcp_row(1, lo(), P + 1, 0x06, 1002)]);
        assert_eq!(f.check().label(), "unknown");

        // net/tcp missing, empty, header only with our rows in tcp6 only.
        std::fs::remove_file(f.root.join("net/tcp")).unwrap();
        assert!(f.probe().listens(PID, P).is_err());
        assert_eq!(f.check().label(), "unknown");
        std::fs::write(f.root.join("net/tcp"), "").unwrap();
        assert!(f.probe().listens(PID, P).is_err());
        assert_eq!(f.check().label(), "unknown");

        // Rows that do not parse.
        let good = tcp_row(0, lo(), P, 0x0A, 1001);
        for bad in [
            good.replace(" 1001 ", " x1001 "),
            good.replacen(" 0A ", " ZZ ", 1),
            good.replacen(&format!(":{P:04X} "), ": ", 1),
            "   9: 0100007F:4A64 00000000:0000 0A".to_owned(),
            "   9: 7F0001:4A64 00000000:0000 0A 0 0 0 0 0 1001".to_owned(),
            "   9: 0100007F4A64 00000000:0000 0A 0 0 0 0 0 1001".to_owned(),
        ] {
            f.write_tcp(&[bad.clone(), tcp_row(1, lo(), P + 1, 0x0A, 1002)]);
            assert!(f.probe().listens(PID, P + 1).is_err(), "{bad:?}");
            assert_eq!(f.check().label(), "unknown", "{bad:?}");
        }

        // tcp6 present but unreadable (a folder), or garbled.
        f.write_tcp(&[good.clone(), tcp_row(1, lo(), P + 1, 0x0A, 1002)]);
        assert_eq!(f.check().label(), "ok");
        std::fs::remove_file(f.root.join("net/tcp6")).unwrap();
        std::fs::create_dir(f.root.join("net/tcp6")).unwrap();
        assert!(f.probe().listens(PID, P).is_err());
        assert_eq!(f.check().label(), "unknown");
        std::fs::remove_dir(f.root.join("net/tcp6")).unwrap();
        std::fs::write(f.root.join("net/tcp6"), "garbage\n").unwrap();
        assert_eq!(f.check().label(), "unknown");
    }

    /// Only 127.0.0.1:P held by the pid vouches, and nobody else may share
    /// a listener that takes connections to 127.0.0.1:P.
    #[test]
    fn proc_wildcard_and_shared_listeners_do_not_vouch() {
        let f = ProcFixture::new();
        let any4 = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let any6 = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
        let mapped_lo = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
        let p1 = tcp_row(1, lo(), P + 1, 0x0A, 1002);

        // Ours on the wildcard address only.
        f.write_tcp(&[tcp_row(0, any4, P, 0x0A, 1001), p1.clone()]);
        assert_eq!(f.probe().listens(PID, P), Ok(false));
        assert_eq!(f.check().label(), "unknown");
        // Ours on [::]:P or [::ffff:127.0.0.1]:P only.
        for a in [any6, mapped_lo] {
            f.write_tcp(&[p1.clone()]);
            f.write_tcp6(&[tcp_row(0, a, P, 0x0A, 1001)]);
            assert_eq!(f.probe().listens(PID, P), Ok(false), "{a}");
        }
        f.write_tcp6(&[]);

        // Ours on 127.0.0.1:P plus a stranger's listener that also takes
        // 127.0.0.1:P connections (SO_REUSEPORT, wildcard, IPv6 dual stack).
        let ours = tcp_row(0, lo(), P, 0x0A, 1001);
        for (v6, stranger) in [
            (false, tcp_row(2, lo(), P, 0x0A, 7777)),
            (false, tcp_row(2, any4, P, 0x0A, 7777)),
            (true, tcp_row(0, any6, P, 0x0A, 7777)),
            (true, tcp_row(0, mapped_lo, P, 0x0A, 7777)),
            (true, tcp_row(0, IpAddr::V6(Ipv4Addr::UNSPECIFIED.to_ipv6_mapped()), P, 0x0A, 7777)),
        ] {
            if v6 {
                f.write_tcp(&[ours.clone(), p1.clone()]);
                f.write_tcp6(&[stranger.clone()]);
            } else {
                f.write_tcp(&[ours.clone(), p1.clone(), stranger.clone()]);
                f.write_tcp6(&[]);
            }
            assert_eq!(f.probe().listens(PID, P), Ok(false), "{stranger}");
            assert_eq!(f.check().label(), "unknown", "{stranger}");
        }

        // Strangers elsewhere do not matter: another loopback address,
        // another port, a non-listening socket on P.
        f.write_tcp(&[
            ours.clone(),
            p1.clone(),
            tcp_row(2, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), P, 0x0A, 7777),
            tcp_row(3, lo(), P + 5, 0x0A, 7778),
            tcp_row(4, lo(), P, 0x01, 7779),
        ]);
        f.write_tcp6(&[tcp_row(0, IpAddr::V6(Ipv6Addr::LOCALHOST), P, 0x0A, 7780)]);
        assert_eq!(f.check().label(), "ok");
    }

    /// Every damage to the fixture gives `unknown` while the ports answer:
    /// the check never reads a gap as ours.
    #[test]
    fn proc_every_unreadable_part_fails_closed() {
        let parts: [(&str, fn(&ProcFixture)); 7] = [
            ("cmdline", |f| std::fs::remove_file(f.pid().join("cmdline")).unwrap()),
            ("status", |f| std::fs::remove_file(f.pid().join("status")).unwrap()),
            ("fd folder", |f| std::fs::remove_dir_all(f.pid().join("fd")).unwrap()),
            ("fd 3", |f| std::fs::remove_file(f.pid().join("fd/3")).unwrap()),
            ("net/tcp", |f| std::fs::remove_file(f.root.join("net/tcp")).unwrap()),
            ("pid folder", |f| std::fs::remove_dir_all(f.pid()).unwrap()),
            ("whole tree", |f| std::fs::remove_dir_all(&f.root).unwrap()),
        ];
        for (what, damage) in parts {
            let f = ProcFixture::new();
            assert_eq!(f.check().label(), "ok");
            damage(&f);
            assert_eq!(f.check().label(), "unknown", "{what} gone");
        }
    }

    #[test]
    fn proc_addresses_parse_in_kernel_word_order() {
        assert_eq!(parse_proc_addr("00000000", false), Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
        assert_eq!(parse_proc_addr(&"0".repeat(32), true), Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
        if cfg!(target_endian = "little") {
            // Literal rows as a little-endian Linux kernel prints them.
            assert_eq!(parse_proc_addr("0100007F", false), Some(lo()));
            assert_eq!(
                parse_proc_addr("0000000000000000FFFF00000100007F", true),
                Some(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()))
            );
            assert_eq!(parse_proc_addr("00000000000000000000000001000000", true), Some(IpAddr::V6(Ipv6Addr::LOCALHOST)));
            let rows = parse_listen_rows(
                &format!(
                    "{TCP_HEADER}\n   0: 0100007F:49A4 00000000:0000 0A 00000000:00000000 00:00000000 00000000   501        0 31337 1 0000000000000000 100 0 0 10 0\n"
                ),
                false,
            )
            .unwrap();
            assert_eq!(rows, vec![ListenRow { addr: lo(), port: 0x49A4, inode: 31337 }]);
        }
        for bad in ["", "0100007", "0100007G", "+100007F", "0100007F00"] {
            assert_eq!(parse_proc_addr(bad, false), None, "{bad}");
        }
        assert_eq!(parse_proc_addr("0100007F", true), None);
    }

    /// The real `/proc` on Linux: this test process reads as itself, and
    /// pid 1's fds (root's) are unreadable to a normal user, which fails
    /// closed.
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_system_probe_reads_proc() {
        let me = std::process::id();
        let p = ProcProbe::system();
        assert!(p.command_of(me).is_some_and(|c| !c.is_empty()));
        assert_eq!(p.uid_of(me), Some(p.my_uid()));
        assert_eq!(SystemProbe.uid_of(me), Some(SystemProbe.my_uid()));
        assert_eq!(p.listens(me, 1), Ok(false));
        if p.my_uid() != 0 && std::fs::read_dir("/proc/1/fd").is_err() {
            assert!(p.listens(1, 1).is_err(), "an unreadable fd folder is an error");
        }
    }
}
