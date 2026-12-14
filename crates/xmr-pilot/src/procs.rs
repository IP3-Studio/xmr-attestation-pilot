//! Child processes and the processes a crashed run left behind.
//!
//! Long-running children (monerod, the observers) and every coordinator
//! command start in their own process group (`APP` section 2), so that a
//! signal meant for the backend's group does not reach them, and so that one
//! signal to a child's group also reaches what that child started: an
//! observer's or a coordinator command's `monero-wallet-rpc` inherits its
//! parent's group. The payer's or funder's wallet RPC is started by
//! `xmr_monero::wallet::WalletRpc`, which spawns it in this process's own
//! group.
//!
//! A stack that a crash left behind is found by its data folder: every
//! child this program starts names a folder under the data folder in its
//! arguments, and that folder belongs to one Basecamp instance. ps, kill and
//! lsof are not run through PATH, and ps runs in a UTF-8 locale so that a
//! non-ASCII path in the arguments is shown as it is (the observer's
//! finding WALLET-V3).
//!
//! On Linux (design 3.5, review-security M4) nothing is run: the process
//! list, start times and listeners are read from `/proc` (`ps` may lack
//! `lstart` and lsof is often missing or in `/usr/bin`), and every child is
//! started with `PR_SET_PDEATHSIG`, so that a pilot killed outright (the OOM
//! killer, `kill -9`) takes its children with it even where a subreaper
//! (`systemd --user`) and not pid 1 adopts orphans.

use std::io;
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command};
use std::thread;
use std::time::{Duration, Instant};

/// Start `cmd` as the leader of a new process group. On Linux the child
/// also gets `PR_SET_PDEATHSIG` (SIGTERM) and is forked by one long-lived
/// thread ([`linux_spawn`]).
pub fn spawn_in_own_group(cmd: &mut Command) -> io::Result<Child> {
    cmd.process_group(0);
    #[cfg(target_os = "linux")]
    {
        linux_spawn::spawn_with_deathsig(cmd)
    }
    #[cfg(not(target_os = "linux"))]
    {
        cmd.spawn()
    }
}

/// The signal a Linux child gets when the pilot dies: SIGTERM, so that
/// monerod and the observers still shut down cleanly.
#[cfg(target_os = "linux")]
pub const DEATH_SIGNAL: i32 = libc::SIGTERM;

#[cfg(target_os = "linux")]
mod linux_spawn {
    //! `PR_SET_PDEATHSIG` fires when the *thread* that forked the child
    //! ends, not the process. The pilot starts children from short-lived
    //! threads (the observers' start, the lanes), so every fork is done by
    //! one thread that lives as long as the process.
    use std::io;
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Command};
    use std::sync::mpsc;
    use std::sync::OnceLock;
    use std::thread;

    type Job = (Command, mpsc::Sender<(Command, io::Result<Child>)>);

    fn spawner() -> io::Result<&'static mpsc::Sender<Job>> {
        static SPAWNER: OnceLock<mpsc::Sender<Job>> = OnceLock::new();
        if let Some(tx) = SPAWNER.get() {
            return Ok(tx);
        }
        let (tx, rx) = mpsc::channel::<Job>();
        thread::Builder::new().name("xmr-pilot-spawner".into()).spawn(move || {
            for (mut cmd, back) in rx {
                let r = cmd.spawn();
                let _ = back.send((cmd, r));
            }
        })?;
        // A racing first call may have set it: its thread serves too.
        Ok(SPAWNER.get_or_init(|| tx))
    }

    pub fn spawn_with_deathsig(cmd: &mut Command) -> io::Result<Child> {
        // SAFETY: getpid(2) only returns this process's id.
        let parent = unsafe { libc::getpid() };
        // SAFETY: between fork and exec the closure calls only prctl(2) and
        // getppid(2), which are async-signal-safe, and allocates nothing.
        unsafe {
            cmd.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, super::DEATH_SIGNAL as libc::c_ulong, 0, 0, 0) == -1 {
                    return Err(io::Error::last_os_error());
                }
                // The pilot died between the fork and the prctl: the signal
                // will never come, so do not start.
                if libc::getppid() != parent {
                    return Err(io::Error::from_raw_os_error(libc::ESRCH));
                }
                Ok(())
            });
        }
        let tx = spawner()?;
        let owned = std::mem::replace(cmd, Command::new("/"));
        let (back_tx, back_rx) = mpsc::channel();
        if let Err(mpsc::SendError((c, _))) = tx.send((owned, back_tx)) {
            *cmd = c;
            return Err(io::Error::other("the spawner thread has ended"));
        }
        let (c, r) = back_rx.recv().map_err(|_| io::Error::other("the spawner thread has ended"))?;
        *cmd = c;
        r
    }
}

/// A process this program started, named for messages.
pub struct Proc {
    pub name: String,
    pub child: Child,
}

impl Proc {
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// How it ended, or `None` while it runs. Reaps it once it has exited.
    pub fn exited(&mut self) -> Option<String> {
        match self.child.try_wait() {
            Ok(None) => None,
            Ok(Some(status)) => Some(format!("exited ({status})")),
            Err(e) => Some(format!("is in an unknown state ({e})")),
        }
    }

    /// Wait until it has exited, at most `limit`.
    pub fn wait_exit(&mut self, limit: Duration) -> bool {
        let deadline = Instant::now() + limit;
        loop {
            if self.exited().is_some() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    /// Signal its whole process group (it leads one), unless it has been
    /// reaped already: its pid, and so its group id, may then belong to
    /// another process.
    pub fn signal_group(&mut self, sig: i32) {
        if self.exited().is_none() {
            if let Some(pgid) = pid_t(self.pid()) {
                killpg(pgid, sig);
            }
        }
    }

    /// SIGTERM to its group, then SIGKILL once `grace` has passed.
    pub fn terminate_group(&mut self, grace: Duration) {
        self.signal_group(libc::SIGTERM);
        if !self.wait_exit(grace) {
            self.signal_group(libc::SIGKILL);
            self.wait_exit(Duration::from_secs(5));
        }
    }
}

fn pid_t(pid: u32) -> Option<libc::pid_t> {
    libc::pid_t::try_from(pid).ok().filter(|p| *p > 1)
}

/// kill(2): true if the signal was delivered.
pub fn kill(pid: u32, sig: i32) -> bool {
    match pid_t(pid) {
        // SAFETY: kill(2) only reads its two integers; the pid is above 1,
        // so it names one process, never a group or every process.
        Some(p) => unsafe { libc::kill(p, sig) == 0 },
        None => false,
    }
}

/// killpg(2) on a group id above 1.
pub fn killpg(pgid: libc::pid_t, sig: i32) -> bool {
    if pgid <= 1 {
        return false;
    }
    // SAFETY: killpg(2) only reads its two integers; the group id is above
    // 1, so it never names every process.
    unsafe { libc::killpg(pgid, sig) == 0 }
}

/// Whether `pid` is a process this user may signal.
pub fn alive(pid: u32) -> bool {
    kill(pid, 0)
}

/// Whether nothing listens on 127.0.0.1:`port` (a bind succeeds).
pub fn port_free(port: u16) -> bool {
    TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok()
}

/// One line of `ps`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsEntry {
    pub pid: u32,
    pub ppid: u32,
    pub pgid: u32,
    pub args: String,
}

#[cfg_attr(target_os = "linux", allow(dead_code))]
fn ps(args: &[&str]) -> Option<String> {
    let out = Command::new("/bin/ps").env("LC_ALL", "en_US.UTF-8").args(args).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Every process of every user, with its full arguments (Linux: every
/// process `/proc` lists; the arguments of another user's process may be
/// readable or not, as with ps).
pub fn ps_all() -> Vec<PsEntry> {
    #[cfg(target_os = "linux")]
    {
        proc_fs::ps_all(std::path::Path::new(proc_fs::PROC))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let Some(text) = ps(&["-A", "-ww", "-o", "pid=,ppid=,pgid=,args="]) else { return Vec::new() };
        text.lines().filter_map(parse_ps_line).collect()
    }
}

#[cfg_attr(target_os = "linux", allow(dead_code))]
fn parse_ps_line(line: &str) -> Option<PsEntry> {
    let mut rest = line.trim_start();
    let mut num = || -> Option<u32> {
        let end = rest.find(' ')?;
        let n = rest[..end].parse().ok()?;
        rest = rest[end..].trim_start();
        Some(n)
    };
    let (pid, ppid, pgid) = (num()?, num()?, num()?);
    Some(PsEntry { pid, ppid, pgid, args: rest.to_string() })
}

/// The start time of `pid` as ps shows it, which a later process with the
/// same pid does not share. On Linux: `<boot id>+<ticks since boot>` from
/// `/proc` (one second is too coarse, and a boot resets the ticks).
pub fn start_time(pid: u32) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        proc_fs::stat(std::path::Path::new(proc_fs::PROC), pid).map(|s| s.start_time)
    }
    #[cfg(not(target_os = "linux"))]
    {
        ps(&["-p", &pid.to_string(), "-o", "lstart="]).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
    }
}

/// [`start_time`] of a process that still runs: `None` also for a zombie
/// (it has exited and only waits to be reaped by its parent), which a
/// signal can no longer stop.
pub fn live_start_time(pid: u32) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        proc_fs::stat(std::path::Path::new(proc_fs::PROC), pid).filter(|s| !s.gone()).map(|s| s.start_time)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let line = ps(&["-p", &pid.to_string(), "-o", "stat=,lstart="])?;
        let line = line.trim();
        let (stat, lstart) = line.split_once(' ')?;
        if stat.starts_with('Z') {
            return None;
        }
        Some(lstart.trim().to_string()).filter(|s| !s.is_empty())
    }
}

/// Whether `pid` runs (alive and not a zombie).
pub fn running(pid: u32) -> bool {
    alive(pid) && live_start_time(pid).is_some()
}

/// The process group of `pid`.
pub fn pgid_of(pid: u32) -> Option<u32> {
    let p = pid_t(pid)?;
    // SAFETY: getpgid(2) only reads its integer.
    let g = unsafe { libc::getpgid(p) };
    u32::try_from(g).ok().filter(|g| *g > 1)
}

/// Whether any process of group `pgid` (above 1) is alive.
pub fn group_alive(pgid: u32) -> bool {
    pid_t(pgid).is_some_and(|g| killpg(g, 0))
}

/// Whether any process of group `pgid` runs (is alive and not a zombie).
pub fn group_running(pgid: u32) -> bool {
    group_alive(pgid) && ps_all().iter().any(|e| e.pgid == pgid && live_start_time(e.pid).is_some())
}

/// Whether `args` holds `flag` followed by `dir` or by a path below it, as
/// whole arguments (`--root /d/dev/lez` is under `/d/dev`; `/d/dev2` is not).
pub fn has_arg_under(args: &str, flag: &str, dir: &Path) -> bool {
    let needle = format!(" {flag} {}", dir.display());
    let mut from = 0;
    while let Some(i) = args[from..].find(&needle) {
        let end = from + i + needle.len();
        if end == args.len() || args[end..].starts_with(' ') || args[end..].starts_with('/') {
            return true;
        }
        from = from + i + 1;
    }
    false
}

/// The TCP listeners on ports `from..=to` that this user's lsof shows, on
/// any address, as (port, pid), plus every port of the range where a bind
/// of 127.0.0.1 fails (pid unknown when lsof does not show it). On Linux
/// `/proc/net/tcp{,6}` and this user's `/proc/<pid>/fd` stand in for lsof.
pub fn listeners_in(from: u16, to: u16) -> Vec<(u16, Option<u32>)> {
    let mut found: Vec<(u16, Option<u32>)> = Vec::new();
    #[cfg(target_os = "linux")]
    for (port, pid) in proc_fs::listeners(std::path::Path::new(proc_fs::PROC), |_, port| (from..=to).contains(&port)) {
        if !found.iter().any(|(q, _)| *q == port) {
            found.push((port, pid));
        }
    }
    #[cfg(not(target_os = "linux"))]
    if let Ok(out) = Command::new("/usr/sbin/lsof").args(["-nP", &format!("-iTCP:{from}-{to}"), "-sTCP:LISTEN", "-Fpn"]).output() {
        let mut pid = None;
        for l in String::from_utf8_lossy(&out.stdout).lines() {
            if let Some(p) = l.strip_prefix('p') {
                pid = p.parse().ok();
            } else if let Some(n) = l.strip_prefix('n') {
                let port = n.rsplit(':').next().and_then(|p| p.parse::<u16>().ok());
                if let Some(port) = port.filter(|p| (from..=to).contains(p)) {
                    if !found.iter().any(|(q, _)| *q == port) {
                        found.push((port, pid));
                    }
                }
            }
        }
    }
    for port in from..=to {
        if !found.iter().any(|(q, _)| *q == port) && !port_free(port) {
            found.push((port, port_holder(port)));
        }
    }
    found.sort();
    found
}

/// Whether `args` holds `flag value` as two whole arguments: followed by a
/// space or the end, so `observer-1` does not match `observer-10`.
pub fn has_arg_pair(args: &str, flag: &str, value: &Path) -> bool {
    let needle = format!(" {flag} {}", value.display());
    let mut from = 0;
    while let Some(i) = args[from..].find(&needle) {
        let end = from + i + needle.len();
        if end == args.len() || args[end..].starts_with(' ') {
            return true;
        }
        from = from + i + 1;
    }
    false
}

/// The pid listening on 127.0.0.1:`port`, if lsof shows one (it shows this
/// user's processes). On Linux, from `/proc`: a listener on 127.0.0.1 or on
/// every address (which holds 127.0.0.1 too) of one of this user's
/// processes.
pub fn port_holder(port: u16) -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        let root = std::path::Path::new(proc_fs::PROC);
        proc_fs::listeners(root, |addr, p| p == port && proc_fs::holds_loopback_v4(addr)).into_iter().find_map(|(_, pid)| pid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let out = Command::new("/usr/sbin/lsof")
            .args(["-nP", "-a", &format!("-iTCP@127.0.0.1:{port}"), "-sTCP:LISTEN", "-Fp"])
            .output()
            .ok()?;
        String::from_utf8_lossy(&out.stdout).lines().find_map(|l| l.strip_prefix('p')?.parse().ok())
    }
}

/// SIGTERM to `pid`, then SIGKILL after `grace`, each only while it is still
/// the process that was looked at (same start time): once it has gone, its
/// pid may name any other process. True once it is gone; a zombie counts as
/// gone (it has exited, and only its parent can reap it).
pub fn stop_pid(pid: u32, grace: Duration) -> bool {
    let Some(started) = live_start_time(pid) else { return true };
    let same = || live_start_time(pid).is_some_and(|s| s == started);
    for (sig, wait) in [(libc::SIGTERM, grace), (libc::SIGKILL, Duration::from_secs(5))] {
        if !same() {
            return true;
        }
        kill(pid, sig);
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline && same() {
            thread::sleep(Duration::from_millis(100));
        }
    }
    !same()
}

/// Like [`stop_pid`] for a process group whose leader is `pid`.
pub fn stop_group(pid: u32, grace: Duration) -> bool {
    let Some(started) = live_start_time(pid) else { return true };
    let same = || live_start_time(pid).is_some_and(|s| s == started);
    let Some(pgid) = pid_t(pid) else { return false };
    for (sig, wait) in [(libc::SIGTERM, grace), (libc::SIGKILL, Duration::from_secs(5))] {
        if !same() {
            return true;
        }
        killpg(pgid, sig);
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline && same() {
            thread::sleep(Duration::from_millis(100));
        }
    }
    !same()
}

/// Linux's `/proc`, read directly (design 3.5, review-security M4). Each
/// function takes the root so that the tests run it on a made-up tree on
/// any system.
#[cfg(any(target_os = "linux", test))]
pub(crate) mod proc_fs {
    use super::PsEntry;
    use std::collections::BTreeMap;
    use std::fs;
    use std::net::IpAddr;
    use std::path::Path;

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub const PROC: &str = "/proc";

    /// The fields of `/proc/<pid>/stat` the pilot uses.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Stat {
        pub state: char,
        pub ppid: u32,
        pub pgid: u32,
        /// `<boot id>+<start time in ticks since boot>`.
        pub start_time: String,
    }

    impl Stat {
        /// A zombie (Z) or a dead task (X): it no longer runs.
        pub fn gone(&self) -> bool {
            matches!(self.state, 'Z' | 'X' | 'x')
        }
    }

    /// Parse `/proc/<pid>/stat`: `pid (comm) state ppid pgrp …`, with the
    /// start time as field 22. The command name may hold spaces and
    /// parentheses, so the fields are counted from its last `)`.
    pub fn parse_stat(text: &str, boot_id: &str) -> Option<Stat> {
        let after = &text[text.rfind(')')? + 1..];
        let f: Vec<&str> = after.split_whitespace().collect();
        let state = f.first()?.chars().next()?;
        let ppid = f.get(1)?.parse().ok()?;
        let pgid = f.get(2)?.parse().ok()?;
        let ticks: u64 = f.get(19)?.parse().ok()?;
        Some(Stat { state, ppid, pgid, start_time: format!("{boot_id}+{ticks}") })
    }

    fn boot_id(root: &Path) -> String {
        fs::read_to_string(root.join("sys/kernel/random/boot_id")).map(|s| s.trim().to_string()).unwrap_or_default()
    }

    pub fn stat(root: &Path, pid: u32) -> Option<Stat> {
        if pid == 0 {
            return None;
        }
        parse_stat(&fs::read_to_string(root.join(pid.to_string()).join("stat")).ok()?, &boot_id(root))
    }

    /// `/proc/<pid>/cmdline` as ps's `args=` shows it: the arguments joined
    /// by single spaces. Empty (a kernel thread, or another user's process
    /// that hides it): the name in brackets, as ps does.
    pub fn args_of(cmdline: &[u8], stat_text: &str) -> String {
        let parts: Vec<String> =
            cmdline.split(|b| *b == 0).filter(|a| !a.is_empty()).map(|a| String::from_utf8_lossy(a).into_owned()).collect();
        if parts.is_empty() {
            let comm = stat_text.find('(').zip(stat_text.rfind(')')).map(|(a, b)| &stat_text[a + 1..b]).unwrap_or("");
            return format!("[{comm}]");
        }
        parts.join(" ")
    }

    fn pids(root: &Path) -> Vec<u32> {
        let Ok(rd) = fs::read_dir(root) else { return Vec::new() };
        let mut v: Vec<u32> = rd.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect();
        v.sort_unstable();
        v
    }

    pub fn ps_all(root: &Path) -> Vec<PsEntry> {
        let boot = boot_id(root);
        pids(root)
            .into_iter()
            .filter_map(|pid| {
                let dir = root.join(pid.to_string());
                let text = fs::read_to_string(dir.join("stat")).ok()?;
                let st = parse_stat(&text, &boot)?;
                let cmdline = fs::read(dir.join("cmdline")).unwrap_or_default();
                Some(PsEntry { pid, ppid: st.ppid, pgid: st.pgid, args: args_of(&cmdline, &text) })
            })
            .collect()
    }

    /// The address of a `/proc/net/tcp{,6}` entry: hex words, each the
    /// kernel's network-order bytes printed as a host-order integer.
    pub fn parse_addr(hex: &str) -> Option<IpAddr> {
        let word = |i: usize| u32::from_str_radix(hex.get(i * 8..i * 8 + 8)?, 16).ok().map(u32::to_ne_bytes);
        match hex.len() {
            8 => Some(IpAddr::from(word(0)?)),
            32 => {
                let mut b = [0u8; 16];
                for i in 0..4 {
                    b[i * 4..i * 4 + 4].copy_from_slice(&word(i)?);
                }
                Some(IpAddr::from(b))
            }
            _ => None,
        }
    }

    /// The listening sockets of one `/proc/net/tcp{,6}` file: (address,
    /// port, inode).
    pub fn parse_net_tcp(text: &str) -> Vec<(IpAddr, u16, u64)> {
        text.lines()
            .skip(1)
            .filter_map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                // st 0A is TCP_LISTEN.
                if f.get(3) != Some(&"0A") {
                    return None;
                }
                let (addr, port) = f.get(1)?.split_once(':')?;
                Some((parse_addr(addr)?, u16::from_str_radix(port, 16).ok()?, f.get(9)?.parse().ok()?))
            })
            .collect()
    }

    /// Whether a listener on `addr` holds 127.0.0.1: bound to it, to every
    /// IPv4 address, or (dual-stack) to `::` or `::ffff:127.0.0.1`.
    pub fn holds_loopback_v4(addr: IpAddr) -> bool {
        match addr {
            IpAddr::V4(a) => a.is_loopback() || a.is_unspecified(),
            IpAddr::V6(a) => a.is_unspecified() || a.to_ipv4_mapped().is_some_and(|v| v.is_loopback()),
        }
    }

    /// The listeners `want(address, port)` selects, as (port, pid): the pid
    /// of the process holding the socket, found through the `/proc/<pid>/fd`
    /// links this user may read (`None` otherwise, as with lsof).
    pub fn listeners(root: &Path, want: impl Fn(IpAddr, u16) -> bool) -> Vec<(u16, Option<u32>)> {
        let mut socks: Vec<(u16, u64)> = Vec::new();
        for f in ["net/tcp", "net/tcp6"] {
            if let Ok(t) = fs::read_to_string(root.join(f)) {
                socks.extend(parse_net_tcp(&t).into_iter().filter(|(a, p, _)| want(*a, *p)).map(|(_, p, i)| (p, i)));
            }
        }
        if socks.is_empty() {
            return Vec::new();
        }
        let mut owner: BTreeMap<u64, u32> = BTreeMap::new();
        for pid in pids(root) {
            let Ok(rd) = fs::read_dir(root.join(pid.to_string()).join("fd")) else { continue };
            for e in rd.flatten() {
                let Ok(target) = fs::read_link(e.path()) else { continue };
                let inode = target.to_str().and_then(|t| t.strip_prefix("socket:[")?.strip_suffix(']')?.parse::<u64>().ok());
                if let Some(i) = inode.filter(|i| socks.iter().any(|(_, s)| s == i)) {
                    owner.entry(i).or_insert(pid);
                }
            }
        }
        // One entry per port; a known pid wins over an unknown one.
        let mut by_port: BTreeMap<u16, Option<u32>> = BTreeMap::new();
        for (p, i) in socks {
            let pid = owner.get(&i).copied();
            let slot = by_port.entry(p).or_insert(None);
            *slot = slot.or(pid);
        }
        by_port.into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ps_lines() {
        assert_eq!(
            parse_ps_line("  412     1   412 /a b/monerod --regtest --data-dir /x y/chain"),
            Some(PsEntry { pid: 412, ppid: 1, pgid: 412, args: "/a b/monerod --regtest --data-dir /x y/chain".into() })
        );
        assert_eq!(parse_ps_line("garbage"), None);
    }

    #[test]
    fn arg_pairs_are_whole_arguments() {
        let args = "/x/xmr-observer serve --data /d e/observers/observer-1";
        assert!(has_arg_pair(args, "--data", Path::new("/d e/observers/observer-1")));
        assert!(!has_arg_pair("/x/xmr-observer serve --data /d e/observers/observer-10", "--data", Path::new("/d e/observers/observer-1")));
        assert!(has_arg_pair("m --data-dir /c/chain --log-level 0", "--data-dir", Path::new("/c/chain")));
        assert!(!has_arg_pair("m --data-dir /c/chain2", "--data-dir", Path::new("/c/chain")));
    }

    #[test]
    fn args_under_a_folder() {
        let d = Path::new("/a b/data/dev");
        assert!(has_arg_under("/x/xmr-lez-admin show --root /a b/data/dev/lez --deployment dev", "--root", d));
        assert!(has_arg_under("/x/xmr-lez-relayer --deployment /a b/data/dev/lez/dev status", "--deployment", d));
        assert!(has_arg_under("/x/t --root /a b/data/dev", "--root", d));
        assert!(!has_arg_under("/x/t --root /a b/data/dev2/lez", "--root", d));
        assert!(!has_arg_under("/x/t --deployment stagenet --root /elsewhere/lez", "--root", d));
    }
    /// A made-up `/proc` (design 3.5): the Linux reader runs on it here.
    fn fake_proc(tag: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("xmr-procfs-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("sys/kernel/random")).unwrap();
        std::fs::create_dir_all(root.join("net")).unwrap();
        std::fs::write(root.join("sys/kernel/random/boot_id"), "b00t\n").unwrap();
        let proc = |pid: u32, stat: &str, cmdline: &[u8], fds: &[&str]| {
            let d = root.join(pid.to_string());
            std::fs::create_dir_all(d.join("fd")).unwrap();
            std::fs::write(d.join("stat"), stat).unwrap();
            std::fs::write(d.join("cmdline"), cmdline).unwrap();
            for (n, t) in fds.iter().enumerate() {
                std::os::unix::fs::symlink(t, d.join("fd").join(n.to_string())).unwrap();
            }
        };
        // Fields 3-22: state ppid pgrp session tty tpgid flags minflt
        // cminflt majflt cmajflt utime stime cutime cstime prio nice
        // threads itreal starttime.
        proc(1, "1 (systemd) S 0 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 2 0 0", b"/sbin/init\0", &[]);
        // An orphan under `systemd --user` (pid 900), a subreaper: ppid
        // is not 1. Its name holds a space and a parenthesis.
        proc(
            4242,
            "4242 (monero-wallet) r) S 900 4100 4100 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 777123 0 0",
            b"/r/monero-wallet-rpc\0--wallet-dir\0/d e/dev/coordinator/wallets\0--rpc-bind-port\x0019007\0",
            &["/dev/null", "socket:[5150]", "pipe:[12]"],
        );
        proc(4300, "4300 (zomb) Z 900 4300 4300 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 800000 0 0", b"", &[]);
        proc(77, "77 (kworker/0:1) I 2 0 0 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 5 0 0", b"", &[]);
        let head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
        std::fs::write(
            root.join("net/tcp"),
            format!(
                "{head}   0: 0100007F:4A47 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 5150 1 0 20 4 30 10 -1\n   1: 0100007F:4A48 0100007F:9C40 01 00000000:00000000 00:00000000 00000000  1000        0 5151 1 0 20 4 30 10 -1\n   2: 00000000:4A49 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 6000 1 0 20 4 30 10 -1\n"
            ),
        )
        .unwrap();
        std::fs::write(
            root.join("net/tcp6"),
            format!("{head}   0: 00000000000000000000000001000000:4A4A 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 7000 1 0 20 4 30 10 -1\n"),
        )
        .unwrap();
        root
    }

    #[test]
    fn linux_process_list_and_start_times_come_from_proc() {
        let root = fake_proc("ps");
        let all = proc_fs::ps_all(&root);
        assert_eq!(all.iter().map(|e| e.pid).collect::<Vec<_>>(), [1, 77, 4242, 4300]);
        let w = all.iter().find(|e| e.pid == 4242).unwrap();
        assert_eq!((w.ppid, w.pgid), (900, 4100), "the parent is the subreaper, not 1");
        assert_eq!(w.args, "/r/monero-wallet-rpc --wallet-dir /d e/dev/coordinator/wallets --rpc-bind-port 19007");
        assert!(has_arg_pair(&format!(" {}", w.args), "--wallet-dir", Path::new("/d e/dev/coordinator/wallets")));
        assert_eq!(all.iter().find(|e| e.pid == 77).unwrap().args, "[kworker/0:1]");
        let st = proc_fs::stat(&root, 4242).unwrap();
        assert_eq!(st.start_time, "b00t+777123");
        assert!(!st.gone());
        assert!(proc_fs::stat(&root, 4300).unwrap().gone(), "a zombie has no live start time");
        assert_eq!(proc_fs::stat(&root, 5), None);
        assert_eq!(proc_fs::stat(&root, 0), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn linux_listeners_come_from_proc_net_and_fd_links() {
        let root = fake_proc("net");
        // 0x4A47 = 19015 (127.0.0.1, pid 4242), 0x4A48 = 19016 (not
        // listening), 0x4A49 = 19017 (0.0.0.0, no readable owner),
        // 0x4A4A = 19018 (::1).
        let all = proc_fs::listeners(&root, |_, p| (19000..=19099).contains(&p));
        assert_eq!(all, [(19015, Some(4242)), (19017, None), (19018, None)]);
        let holder = |port: u16| proc_fs::listeners(&root, |a, p| p == port && proc_fs::holds_loopback_v4(a)).into_iter().find_map(|(_, pid)| pid);
        assert_eq!(holder(19015), Some(4242));
        assert_eq!(holder(19016), None);
        assert!(proc_fs::listeners(&root, |a, p| p == 19018 && proc_fs::holds_loopback_v4(a)).is_empty(), "::1 does not hold 127.0.0.1");
        if cfg!(target_endian = "little") {
            assert_eq!(proc_fs::parse_addr("0100007F"), Some("127.0.0.1".parse().unwrap()));
            assert_eq!(proc_fs::parse_addr("00000000000000000000000001000000"), Some("::1".parse().unwrap()));
        }
        assert_eq!(proc_fs::parse_addr("7F0001"), None);
        let _ = std::fs::remove_dir_all(&root);
    }
}
