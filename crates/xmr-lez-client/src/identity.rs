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
//! 4. `lsof` shows that pid listening on P and on P+1;
//! 5. `getZoneId` equals `deployment.json`.
//!
//! `down`: no vouched-for process and nothing accepts a connection on P.
//! `unknown`: anything else that is not `ok` (a stranger on the port, a
//! listener our process does not own, a zone mismatch, an RPC failure).
//! Under `unknown` the tools send nothing and no stage shows as success (7.5).

use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use crate::rpc::{Rpc, Transport};
use crate::wire::ids;

/// `ok`, `down` or `unknown`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SequencerState {
    Ok { pid: u32, zone_id: [u8; 32] },
    Down { reason: String },
    Unknown { reason: String },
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
            SequencerState::Down { reason } | SequencerState::Unknown { reason } => Some(reason),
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

/// The real probe: `/bin/ps`, `/usr/sbin/lsof`, `getuid` and a connect.
pub struct SystemProbe;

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
            SequencerState::Unknown { reason: format!("{why}, but something accepts connections on {port} or {ops}") }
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
        Some(uid) => return SequencerState::Unknown { reason: format!("pid {pid} belongs to uid {uid}, not this user") },
        None => return SequencerState::Unknown { reason: format!("the owner of pid {pid} cannot be read") },
    }
    for p in [port, ops] {
        match probe.listens(pid, p) {
            Ok(true) => {}
            Ok(false) => {
                return SequencerState::Unknown { reason: format!("pid {pid} does not hold the listener on 127.0.0.1:{p}") }
            }
            Err(e) => return SequencerState::Unknown { reason: format!("listener on {p} not checked: {e}") },
        }
    }
    match rpc.get_zone_id() {
        Ok(zone) if &zone == expected_zone => SequencerState::Ok { pid, zone_id: zone },
        Ok(zone) => SequencerState::Unknown {
            reason: format!("getZoneId is {}, not the deployment's {}", ids::to_hex(&zone), ids::to_hex(expected_zone)),
        },
        Err(e) => SequencerState::Unknown { reason: format!("getZoneId failed: {e}") },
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

}
