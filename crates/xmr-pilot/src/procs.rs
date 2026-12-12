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

use std::io;
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command};
use std::thread;
use std::time::{Duration, Instant};

/// Start `cmd` as the leader of a new process group.
pub fn spawn_in_own_group(cmd: &mut Command) -> io::Result<Child> {
    cmd.process_group(0).spawn()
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

fn ps(args: &[&str]) -> Option<String> {
    let out = Command::new("/bin/ps").env("LC_ALL", "en_US.UTF-8").args(args).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Every process of every user, with its full arguments.
pub fn ps_all() -> Vec<PsEntry> {
    let Some(text) = ps(&["-A", "-ww", "-o", "pid=,ppid=,pgid=,args="]) else { return Vec::new() };
    text.lines().filter_map(parse_ps_line).collect()
}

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
/// same pid does not share.
pub fn start_time(pid: u32) -> Option<String> {
    ps(&["-p", &pid.to_string(), "-o", "lstart="]).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// [`start_time`] of a process that still runs: `None` also for a zombie
/// (it has exited and only waits to be reaped by its parent), which a
/// signal can no longer stop.
pub fn live_start_time(pid: u32) -> Option<String> {
    let line = ps(&["-p", &pid.to_string(), "-o", "stat=,lstart="])?;
    let line = line.trim();
    let (stat, lstart) = line.split_once(' ')?;
    if stat.starts_with('Z') {
        return None;
    }
    Some(lstart.trim().to_string()).filter(|s| !s.is_empty())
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
/// of 127.0.0.1 fails (pid unknown when lsof does not show it).
pub fn listeners_in(from: u16, to: u16) -> Vec<(u16, Option<u32>)> {
    let mut found: Vec<(u16, Option<u32>)> = Vec::new();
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
/// user's processes).
pub fn port_holder(port: u16) -> Option<u32> {
    let out = Command::new("/usr/sbin/lsof")
        .args(["-nP", "-a", &format!("-iTCP@127.0.0.1:{port}"), "-sTCP:LISTEN", "-Fp"])
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout).lines().find_map(|l| l.strip_prefix('p')?.parse().ok())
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
}
