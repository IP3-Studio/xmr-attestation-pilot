//! Process supervision tests (`APP` sections 2, 4 and 8), with the fake
//! child programs of `examples/fake_child.rs` (built by `cargo test`, which
//! builds the examples):
//!
//! - the stop fits the 6 s budget, with an observer that answers its
//!   shutdown request and ignores it (and SIGTERM), a monerod that ignores
//!   SIGTERM, a running LEZ CLI and a wallet RPC with a transfer in flight;
//!   every child group is killed; the `children` list is reported;
//! - the dev sequencer stand-in is stopped on `stop`, `shutdown` and the end
//!   of stdin; a stagenet one the pilot did not start is left running;
//! - the stale sweep finds an orphaned LEZ CLI (`--root` under `<data>`,
//!   ppid 1) with its `wallet`, and the dev sequencer by `sequencer.pid`;
//! - `reset_dev` and the init retry's delete refuse while a vouched pid or a
//!   listener in the block is alive, deleting nothing.
//!
//! They need the Bash sandbox off (loopback listeners, `ps` and signals to
//! processes reparented to launchd). Ports: only the block 19400-19499
//! (task P06b); the tests that bind there hold [`BLOCK`]. Every folder is a
//! scratch folder in the temporary folder; no real alpha folder, `run/lez`
//! or `run/wallets` is named.
//!
//! `xmr-pilot` is a binary crate, so its modules are compiled into this test
//! crate from their sources (their own unit tests then run here as well).

#![allow(dead_code, unused_imports, unused_macros, clippy::all)]

#[path = "../src/agreement.rs"]
mod agreement;
#[path = "../src/chain.rs"]
mod chain;
#[path = "../src/coordinator.rs"]
mod coordinator;
#[path = "../src/engine.rs"]
mod engine;
#[path = "../src/lanes.rs"]
mod lanes;
#[path = "../src/layout.rs"]
mod layout;
#[path = "../src/lez.rs"]
mod lez;
#[path = "../src/lez_setup.rs"]
mod lez_setup;
#[path = "../src/observer_api.rs"]
mod observer_api;
#[path = "../src/outbox.rs"]
mod outbox;
#[path = "../src/package.rs"]
mod package;
#[path = "../src/payment.rs"]
mod payment;
#[path = "../src/pins.rs"]
mod pins;
#[path = "../src/procs.rs"]
mod procs;
#[path = "../src/protocol.rs"]
mod protocol;
#[path = "../src/qr.rs"]
mod qr;
#[path = "../src/stack.rs"]
mod stack;
#[path = "../src/state.rs"]
mod state;
#[path = "../src/util.rs"]
mod util;
#[path = "../src/wording.rs"]
mod wording;

use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::layout::{Layout, ModeDir, Ports, NODES, OBSERVERS};
use crate::protocol::Mode;
use crate::stack::{Run, SequencerRun, Setup, StopCause};
use crate::util::{private_dir, write_json_atomic};

/// The port base of these tests: the block 19400-19499, or the test base
/// in `XMR_PILOT_TEST_BASE` (19000 to 21900, in steps of 100), so that a
/// run can keep to its own port block.
static BASE_CELL: std::sync::OnceLock<u16> = std::sync::OnceLock::new();

fn base() -> u16 {
    *BASE_CELL.get_or_init(|| match std::env::var("XMR_PILOT_TEST_BASE") {
        Ok(v) => {
            let b: u16 = v.trim().parse().expect("XMR_PILOT_TEST_BASE is a number");
            // A task's own test block (round 3 adds blocks up to 21200).
            assert!((19000..=21900).contains(&b) && b % 100 == 0, "XMR_PILOT_TEST_BASE is 19000 to 21900, in steps of 100");
            b
        }
        Err(_) => 19400,
    })
}
/// Held by every test that binds a port of the block or needs it free.
static BLOCK: Mutex<()> = Mutex::new(());

/// The block, for this test only: [`BLOCK`] within this process, and an
/// exclusive lock on a file that every run of these tests shares, since
/// other `cargo test` runs of this crate may run at the same time (each
/// with its own target folder). The file is outside the temporary folder,
/// which differs with the sandbox on and off.
struct BlockGuard {
    _inner: std::sync::MutexGuard<'static, ()>,
    _file: fs::File,
}

fn block() -> BlockGuard {
    sandbox_off();
    let inner = BLOCK.lock().unwrap_or_else(|e| e.into_inner());
    let name = format!("xmr-pilot-supervision-{}.lock", base());
    let open = |dir: &Path| fs::OpenOptions::new().create(true).truncate(false).write(true).mode(0o600).open(dir.join(&name));
    let file = open(Path::new("/tmp")).or_else(|_| open(&std::env::temp_dir())).unwrap();
    file.lock().unwrap();
    // A run that ended a moment ago may still be closing its listeners.
    wait_block_free(Duration::from_secs(10));
    BlockGuard { _inner: inner, _file: file }
}

/// Wait until nothing listens on the block; on timeout, name who does.
fn wait_block_free(limit: Duration) {
    let deadline = Instant::now() + limit;
    loop {
        let l = procs::listeners_in(base(), base() + 99);
        if l.is_empty() {
            return;
        }
        if Instant::now() >= deadline {
            let who: Vec<String> = l
                .iter()
                .map(|(port, pid)| {
                    let args = pid.and_then(|p| procs::ps_all().into_iter().find(|e| e.pid == p)).map(|e| format!("ppid {} {}", e.ppid, e.args));
                    format!("{port}: pid {pid:?} {}", args.unwrap_or_default())
                })
                .collect();
            panic!("the block {}-{} is not free (this test pid {}): {who:?}", base(), base() + 99, std::process::id());
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// SIGKILL to the given process groups when dropped, also when the test
/// panics, so a failed test leaves nothing running on the block.
struct KillOnDrop(Mutex<Vec<u32>>);
impl KillOnDrop {
    fn add(&self, g: u32) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(g);
    }
}
impl Drop for KillOnDrop {
    fn drop(&mut self) {
        for g in self.0.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            if procs::group_alive(*g) {
                procs::killpg(*g as i32, libc::SIGKILL);
            }
        }
    }
}

/// Refuse to run inside the Bash sandbox, before anything is started: there
/// a loopback bind fails, and `ps` and signals cannot reach the processes
/// launchd adopts, so a test could neither check nor clean up.
fn sandbox_off() {
    assert!(
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).is_ok(),
        "the supervision tests need the sandbox off (a loopback bind failed)"
    );
}

/// `target/<profile>/examples/fake_child`, next to this test's `deps/`.
fn fake_child() -> PathBuf {
    sandbox_off();
    let exe = std::env::current_exe().unwrap();
    let p = exe.parent().unwrap().parent().unwrap().join("examples").join("fake_child");
    assert!(p.exists(), "{} is missing: run `cargo test -p xmr-pilot`, which builds the examples", p.display());
    p
}

/// A scratch folder under the temporary folder, resolved, removed at the end.
struct Scratch(PathBuf);
impl Scratch {
    fn new(tag: &str) -> Scratch {
        static N: AtomicUsize = AtomicUsize::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let p = std::env::temp_dir().join(format!("xmr-e-P06b-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Scratch(fs::canonicalize(&p).unwrap())
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A fake `lez_standalone.py` with the real one's arguments, exit codes
/// (status 0 or 3) and `sequencer.pid`. Its sequencer is the `bin_dir`'s
/// `sequencer_service` (the fake child), started in its own session on the
/// home, so its command line vouches as the real one's does. A file
/// `stop-fails` in the home makes `stop` fail without stopping anything.
const FAKE_LEZ_STANDALONE: &str = r#"
import json, os, signal, subprocess, sys, time
from pathlib import Path
a = sys.argv[1:]
assert a[0] == "--bin-dir"
bin_dir, verb, rest = a[1], a[2], a[3:]
home = Path(rest[rest.index("--home") + 1]).resolve()
home.mkdir(parents=True, exist_ok=True)
with open(home / "calls.jsonl", "a") as f:
    f.write(json.dumps({"argv": a}) + "\n")
pidf = home / "sequencer.pid"
def pid():
    try:
        return int(pidf.read_text())
    except Exception:
        return None
def alive(p):
    try:
        os.kill(p, 0)
    except OSError:
        return False
    st = subprocess.run(["/bin/ps", "-p", str(p), "-o", "stat="], capture_output=True, text=True).stdout.strip()
    return bool(st) and not st.startswith("Z")
if verb == "start":
    p = pid()
    if p and alive(p):
        print(f"already running as pid {p}", file=sys.stderr)
        sys.exit(1)
    proc = subprocess.Popen([bin_dir + "/sequencer_service", "start", str(home), "--rpc-listen-address", "127.0.0.1:1",
                             "--metrics-listen-address", "127.0.0.1:2"], stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    pidf.write_text(f"{proc.pid}\n")
    time.sleep(0.2)
    print(json.dumps({"pid": proc.pid, "ready_after_s": 0.2}))
elif verb == "status":
    p = pid()
    if p and alive(p):
        print(json.dumps({"pid": p, "running": True}))
        sys.exit(0)
    print(json.dumps({"pid": None, "running": False}))
    sys.exit(3)
elif verb == "stop":
    if (home / "stop-fails").exists():
        print("stop failed", file=sys.stderr)
        sys.exit(1)
    p = pid()
    if p and alive(p):
        os.kill(p, signal.SIGTERM)
        for _ in range(50):
            if not alive(p):
                break
            time.sleep(0.1)
    pidf.unlink(missing_ok=True)
    print(json.dumps({"stopped": True}))
else:
    sys.exit(2)
"#;

fn symlink(dir: &Path, name: &str) -> PathBuf {
    fs::create_dir_all(dir).unwrap();
    let p = dir.join(name);
    let _ = fs::remove_file(&p);
    std::os::unix::fs::symlink(fake_child(), &p).unwrap();
    p
}

/// A fake alpha folder and data folder, with the fake children as the
/// observer and monerod, and the fake `lez_standalone.py`.
fn fake_layout(s: &Scratch) -> Layout {
    let alpha = s.0.join("alpha");
    let data = s.0.join("data dir");
    fs::create_dir_all(&alpha).unwrap();
    fs::create_dir_all(&data).unwrap();
    let mut programs = layout::Programs::in_alpha(&alpha);
    let bin = s.0.join("bin");
    programs.observer = symlink(&bin, "xmr-observer");
    programs.monerod = symlink(&bin, "monerod");
    let script = s.0.join("fake_lez_standalone.py");
    fs::write(&script, FAKE_LEZ_STANDALONE).unwrap();
    programs.lez_standalone = script;
    Layout::with_programs(data, alpha, programs)
}

/// One fake LEZ deployment: `dir/deployment.json` with `home`, a bin folder
/// whose `sequencer_service` is the fake child, and the port.
struct FakeLez {
    dir: PathBuf,
    home: PathBuf,
    bin: PathBuf,
}
impl FakeLez {
    fn new(bin_root: &Path, dir: PathBuf, home: PathBuf, port: u16) -> FakeLez {
        let bin = bin_root.join("lez bin");
        symlink(&bin, "sequencer_service");
        fs::write(bin.join("wallet"), "fake wallet\n").unwrap();
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&dir).unwrap();
        let sha = |n: &str| xmr_lez_client::files::sha256_file(&bin.join(n)).unwrap();
        write_json_atomic(
            &dir.join("deployment.json"),
            &json!({"format": "x", "port": port, "sequencer_home": home, "bin_dir": bin,
                    "binaries_sha256": {"sequencer_service": sha("sequencer_service"), "wallet": sha("wallet")}}),
        )
        .unwrap();
        FakeLez { dir, home, bin }
    }
    fn pid(&self) -> Option<u32> {
        xmr_lez_client::identity::read_pid(&self.home)
    }
    fn verbs(&self) -> Vec<String> {
        fs::read_to_string(self.home.join("calls.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap()["argv"][2].as_str().unwrap().to_string())
            .collect()
    }
}
impl Drop for FakeLez {
    fn drop(&mut self) {
        if let Some(p) = self.pid() {
            if procs::running(p) {
                procs::kill(p, libc::SIGKILL);
            }
        }
    }
}

/// The dev deployment of `<data>/dev/lez`, its home where `init` puts it.
fn dev_lez(s: &Scratch, md: &ModeDir) -> FakeLez {
    let home = md.root.join("lez").join("secrets").join("dev").join("sequencer");
    FakeLez::new(&s.0, stack::dev_lez_deployment_dir(md), home, Ports::at(Mode::Dev, base()).lez_rpc)
}

fn setup(pins: [u8; 32]) -> Setup {
    let reg = crate::package::tests::registry();
    Setup {
        deployment: xmr_pilot_json::registry_json(&reg),
        registry: reg,
        api_pins: vec![pins; OBSERVERS],
        node_pins: NODES.iter().map(|n| (n.0.to_string(), [9; 32])).collect(),
        port_base: Some(base()),
    }
}

fn gone_within(pid: u32, limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    while Instant::now() < deadline {
        if !procs::running(pid) {
            return true;
        }
        thread::sleep(Duration::from_millis(50));
    }
    false
}

/// The processes of group `pgid` that still run.
fn group_members(pgid: u32) -> Vec<u32> {
    procs::ps_all().into_iter().filter(|e| e.pgid == pgid && procs::running(e.pid)).map(|e| e.pid).collect()
}

fn nothing(_: &str) {}

/// Spawn the fake child as `arg0` in its own process group.
fn spawn_as(arg0: &str, role: &str, args: &[&str], env: &[(&str, &str)]) -> Child {
    let mut c = Command::new(fake_child());
    c.arg0(arg0).args(args).env("FAKE_CHILD_ROLE", role).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    for (k, v) in env {
        c.env(k, v);
    }
    procs::spawn_in_own_group(&mut c).unwrap()
}

fn wait_for(what: &str, limit: Duration, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + limit;
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(50));
    }
}

/// A TLS identity for the fake observers' APIs: (cert DER, key DER, pin).
fn api_identity() -> (Vec<u8>, Vec<u8>, [u8; 32]) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap().self_signed(&key).unwrap();
    let der = cert.der().to_vec();
    let pin = xmr_monero::tls::fingerprint(&der);
    (der, key.serialize_der(), pin)
}

#[test]
fn the_stop_fits_the_budget_kills_every_child_group_and_reports_the_children() {
    let _b = block();
    let reaper = KillOnDrop(Mutex::new(Vec::new()));
    let s = Scratch::new("budget");
    let l = fake_layout(&s);
    let md = l.mode(Mode::Dev);
    private_dir(&md.root).unwrap();
    let lez = dev_lez(&s, &md);
    let ports = Ports::at(Mode::Dev, base());
    let (cert, key, pin) = api_identity();
    for i in 1..=OBSERVERS {
        let dir = md.observer_dir(i);
        fs::create_dir_all(dir.join("secrets")).unwrap();
        fs::OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(dir.join("secrets/api.token")).unwrap();
        fs::write(dir.join("secrets/api.token"), "token\n").unwrap();
        fs::write(dir.join("fake-api.cert.der"), &cert).unwrap();
        fs::write(dir.join("fake-api.key.der"), &key).unwrap();
        // observer-1 answers its shutdown request, ignores it, and ignores
        // SIGTERM too; the others exit when asked.
        let cfg = json!({"api_port": ports.observer_api[i - 1], "exit_on_shutdown": i != 1, "ignore_term": i == 1});
        fs::write(dir.join("fake-child.json"), cfg.to_string()).unwrap();
    }
    let run = Run::new(&l, md.clone(), &setup(pin)).unwrap();
    let reported: Arc<Mutex<Vec<Vec<u32>>>> = Arc::default();
    let r = reported.clone();
    run.set_children_hook(Arc::new(move |pgids: &[u32]| r.lock().unwrap().push(pgids.to_vec())));

    // The children: five observers (each with a wallet RPC in its group),
    // a monerod that ignores SIGTERM, the dev sequencer, a LEZ CLI with its
    // `wallet`, and the payer's wallet RPC with a transfer in flight.
    stack::start_observers(&run, &nothing).unwrap();
    let mut cmd = Command::new(&l.programs.monerod);
    cmd.args(stack::monerod_args(&md.chain_dir(), &ports)).env("FAKE_CHILD_IGNORE_TERM", "1").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    let monerod = procs::spawn_in_own_group(&mut cmd).unwrap();
    let monerod_pid = monerod.id();
    *run.monerod.lock().unwrap() = Some(procs::Proc { name: "monerod".into(), child: monerod });
    run.report_children();
    let seq = stack::start_dev_sequencer(&l, &md, base()).unwrap();
    run.set_sequencer(Some(seq.clone()));
    let mut cli = spawn_as("xmr-lez-relayer", "cli", &["--deployment", "x", "publish"], &[]);
    run.register_lez_cli(cli.id()).unwrap();
    wait_for("the CLI's wallet", Duration::from_secs(5), || group_members(cli.id()).len() == 2);
    let mut wallet = spawn_as("monero-wallet-rpc", "sleeper", &[], &[]);
    let wallet_pid = wallet.id();
    *run.wallet_pid.lock().unwrap() = Some(wallet_pid);
    let hook_calls: Arc<Mutex<Vec<(String, bool)>>> = Arc::default();
    let h = hook_calls.clone();
    run.set_in_flight_hook(Arc::new(move |agreement: &str| {
        // The wallet RPC must still run while the intent is marked.
        thread::sleep(Duration::from_millis(200));
        h.lock().unwrap().push((agreement.to_string(), procs::running(wallet_pid)));
        Ok(())
    }));
    let transfer = run.begin_transfer("agreement-1").unwrap();

    let observer_pids: Vec<u32> = run.observers.lock().unwrap().iter().map(|p| p.as_ref().unwrap().pid()).collect();
    for g in observer_pids.iter().chain([&monerod_pid, &seq.pid, &cli.id(), &wallet_pid]) {
        reaper.add(*g);
    }
    let grandchildren: Vec<u32> =
        (1..=OBSERVERS).map(|i| fs::read_to_string(md.observer_dir(i).join("grandchild.pid")).unwrap().trim().parse().unwrap()).collect();
    let mut groups: Vec<u32> = observer_pids.clone();
    groups.extend([monerod_pid, seq.pid]);
    // fix-pilot (review-pilot H2): a running LEZ CLI is a child group too.
    groups.push(cli.id());
    groups.sort();
    // The children event: monerod, the observers, the sequencer and the CLI.
    assert_eq!(run.children_pgids(), groups);
    assert_eq!(reported.lock().unwrap().last().unwrap(), &groups);
    assert_eq!(procs::pgid_of(seq.pid), Some(seq.pid), "the sequencer leads its own group");

    let t = Instant::now();
    let report = stack::stop_run_for(&run, StopCause::Shutdown, &nothing);
    let took = t.elapsed();
    drop(transfer);
    eprintln!("stop: {took:?}, problems {:?}, killed {:?}", report.problems, report.killed);
    assert!(took < Duration::from_millis(6500), "the stop took {took:?}");

    // Every child group is gone, the grandchildren with them.
    let all = groups.clone();
    for g in &all {
        assert!(group_members(*g).is_empty(), "group {g} still has {:?}", group_members(*g));
    }
    for p in grandchildren.iter().chain([&wallet_pid]) {
        assert!(gone_within(*p, Duration::from_secs(1)), "pid {p} still runs");
    }
    assert!(report.problems.iter().any(|p| p == "observer-1 did not stop when asked and was ended"), "{:?}", report.problems);
    assert!(report.problems.iter().any(|p| p == "monerod did not stop when asked and was ended"), "{:?}", report.problems);
    // The transfer's intent was marked before the wallet RPC was killed.
    assert_eq!(*hook_calls.lock().unwrap(), [("agreement-1".to_string(), true)]);
    // The dev sequencer went through lez_standalone.py stop.
    assert_eq!(lez.verbs().last().map(String::as_str), Some("stop"));
    assert_eq!(lez.pid(), None);
    // The children list ends empty; no transfer or CLI starts after the stop.
    assert_eq!(reported.lock().unwrap().last().unwrap(), &Vec::<u32>::new());
    assert!(run.begin_transfer("agreement-2").is_err());
    assert!(run.register_lez_cli(1234).is_err());
    let _ = cli.wait();
    let _ = wallet.wait();
    wait_block_free(Duration::from_secs(3));
}

/// fix-pilot, review-pilot H3: a stop during the observers' start ends the
/// wait for their ready lines at once, and no observer or wallet RPC of the
/// start is left; the groups were reported while they started.
#[test]
fn a_stop_during_the_observers_start_leaves_no_observer() {
    let _b = block();
    let s = Scratch::new("h3");
    let l = fake_layout(&s);
    let md = l.mode(Mode::Dev);
    private_dir(&md.root).unwrap();
    for i in 1..=OBSERVERS {
        let dir = md.observer_dir(i);
        fs::create_dir_all(&dir).unwrap();
        // observer-1 is ready at once; the other four never are.
        fs::write(dir.join("fake-child.json"), json!({"no_ready": i != 1}).to_string()).unwrap();
    }
    let run = Arc::new(Run::new(&l, md.clone(), &setup([1; 32])).unwrap());
    let reported: Arc<Mutex<Vec<Vec<u32>>>> = Arc::default();
    let r = reported.clone();
    run.set_children_hook(Arc::new(move |pgids: &[u32]| r.lock().unwrap().push(pgids.to_vec())));
    let started = Instant::now();
    let starting = {
        let run = run.clone();
        thread::spawn(move || stack::start_observers(&run, &nothing))
    };
    // All five groups are reported while the four still wait.
    // ... and each has started its wallet RPC (its grandchild.pid, read
    // whole).
    let grandchildren = || -> Vec<u32> {
        (1..=OBSERVERS)
            .filter_map(|i| fs::read_to_string(md.observer_dir(i).join("grandchild.pid")).ok())
            .filter_map(|t| t.trim().parse().ok())
            .collect()
    };
    wait_for("five observer groups in children, each with its wallet RPC", Duration::from_secs(20), || {
        reported.lock().unwrap().last().is_some_and(|l| l.len() == OBSERVERS) && grandchildren().len() == OBSERVERS
    });
    let groups = reported.lock().unwrap().last().unwrap().clone();
    let grandchildren = grandchildren();
    assert_eq!(grandchildren.len(), OBSERVERS);
    stack::stop_run_for(&run, StopCause::Stop, &nothing);
    let r = starting.join().unwrap();
    assert!(r.is_err(), "{r:?}");
    assert!(started.elapsed() < Duration::from_secs(30), "the start waited {:?}", started.elapsed());
    for pid in groups.iter().chain(&grandchildren) {
        assert!(gone_within(*pid, Duration::from_secs(5)), "pid {pid} of the start survived the stop");
    }
    assert!(run.observers.lock().unwrap().iter().all(Option::is_none), "no observer kept after the stop");
}

#[test]
fn a_wallet_rpc_with_a_transfer_in_flight_is_killed_only_after_the_hook_marks_it() {
    let s = Scratch::new("inflight");
    let l = fake_layout(&s);
    let md = l.mode(Mode::Dev);
    private_dir(&md.root).unwrap();
    let run = Run::new(&l, md, &setup([1; 32])).unwrap();
    let mut wallet = spawn_as("monero-wallet-rpc", "sleeper", &[], &[]);
    let pid = wallet.id();
    *run.wallet_pid.lock().unwrap() = Some(pid);
    let seen: Arc<Mutex<Vec<(String, bool, Instant)>>> = Arc::default();
    let h = seen.clone();
    run.set_in_flight_hook(Arc::new(move |a: &str| {
        thread::sleep(Duration::from_millis(500));
        h.lock().unwrap().push((a.to_string(), procs::running(pid), Instant::now()));
        Ok(())
    }));
    // A second transfer is refused while one is in flight.
    let t = run.begin_transfer("agr-a").unwrap();
    assert!(run.begin_transfer("agr-b").is_err());
    assert_eq!(run.transfer_in_flight().as_deref(), Some("agr-a"));
    // Watch for the wallet's death from another thread.
    let died = Arc::new(Mutex::new(None::<Instant>));
    let d = died.clone();
    let watcher = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(8);
        while Instant::now() < deadline {
            if !procs::running(pid) {
                *d.lock().unwrap() = Some(Instant::now());
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
    });
    let report = stack::stop_run_for(&run, StopCause::Stop, &nothing);
    drop(t);
    watcher.join().unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, "agr-a");
    assert!(seen[0].1, "the wallet RPC ran while the hook marked the intent");
    let died = died.lock().unwrap().expect("the wallet RPC was killed");
    assert!(died >= seen[0].2, "killed only after the hook returned");
    assert!(report.problems.is_empty(), "{:?}", report.problems);
    let _ = wallet.wait();

    // Without a transfer in flight the hook is not called.
    let s2 = Scratch::new("inflight2");
    let l2 = fake_layout(&s2);
    let md2 = l2.mode(Mode::Dev);
    private_dir(&md2.root).unwrap();
    let run2 = Run::new(&l2, md2, &setup([1; 32])).unwrap();
    let mut w2 = spawn_as("monero-wallet-rpc", "sleeper", &[], &[]);
    *run2.wallet_pid.lock().unwrap() = Some(w2.id());
    let called = Arc::new(AtomicUsize::new(0));
    let c = called.clone();
    run2.set_in_flight_hook(Arc::new(move |_: &str| {
        c.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }));
    stack::stop_run_for(&run2, StopCause::Shutdown, &nothing);
    assert_eq!(called.load(Ordering::SeqCst), 0);
    assert!(gone_within(w2.id(), Duration::from_secs(1)));
    let _ = w2.wait();
}

#[test]
fn the_dev_sequencer_stops_on_stop_shutdown_and_end_of_input() {
    let s = Scratch::new("devstop");
    let l = fake_layout(&s);
    let md = l.mode(Mode::Dev);
    private_dir(&md.root).unwrap();
    let lez = dev_lez(&s, &md);
    for cause in [StopCause::Stop, StopCause::Shutdown, StopCause::EndOfInput] {
        let run = Run::new(&l, md.clone(), &setup([1; 32])).unwrap();
        let seq = stack::start_dev_sequencer(&l, &md, base()).unwrap();
        run.set_sequencer(Some(seq.clone()));
        assert!(procs::running(seq.pid));
        let t = Instant::now();
        let report = if cause == StopCause::EndOfInput {
            // A reader at the end of its input stops the run, as the serve
            // loop does when the backend dies.
            let (r, w) = std::io::pipe().unwrap();
            let report = thread::scope(|sc| {
                let h = sc.spawn(|| {
                    let mut lines = BufReader::new(r).lines();
                    while let Some(Ok(_)) = lines.next() {}
                    stack::stop_run_for(&run, StopCause::EndOfInput, &nothing)
                });
                thread::sleep(Duration::from_millis(100));
                assert!(procs::running(seq.pid), "running until the input ends");
                drop(w);
                h.join().unwrap()
            });
            report
        } else {
            stack::stop_run_for(&run, cause, &nothing)
        };
        assert!(t.elapsed() < Duration::from_millis(6500));
        assert!(gone_within(seq.pid, Duration::from_secs(1)), "{cause:?}: the dev sequencer still runs");
        assert_eq!(lez.verbs().last().map(String::as_str), Some("stop"), "{cause:?}");
        assert!(report.problems.is_empty(), "{cause:?}: {:?}", report.problems);
    }
}

#[test]
fn the_installs_own_stagenet_sequencer_is_stopped_with_the_stack_and_a_foreign_one_is_never_touched() {
    // Design D3, RS L6 and L7 (X02): the stagenet chain is the install's own,
    // under <data>, started and stopped as dev's; a deployment whose home is
    // elsewhere (an operator's) is never started, adopted or stopped.
    let s = Scratch::new("stgstop");
    let l = fake_layout(&s);
    let md = l.mode(Mode::Stagenet);
    private_dir(&md.root).unwrap();
    // This version's stagenet setup: epoch 202, on the test base (the chain on B+90).
    let mut st = setup([1; 32]);
    st.registry = xmr_attest_protocol::Registry::new(3, st.registry.observers().to_vec(), stack::set_epoch(Mode::Stagenet)).unwrap();
    st.deployment = xmr_pilot_json::registry_json(&st.registry);
    write_json_atomic(
        &md.setup_file(),
        &json!({"format": stack::SETUP_FORMAT, "mode": "stagenet", "deployment": st.deployment,
                "api_pins": vec![hex32(&[1; 32]); OBSERVERS],
                "node_pins": NODES.iter().map(|n| (n.0.to_string(), json!(hex32(&[9; 32])))).collect::<serde_json::Map<_, _>>(),
                "port_base": base()}),
    )
    .unwrap();
    let dir = stack::stagenet_lez_deployment_dir(&l);
    assert!(dir.starts_with(&l.data) && !dir.starts_with(&l.alpha));
    let port = crate::layout::lez_ports(Mode::Stagenet, base()).0;

    // An operator's sequencer on a home outside <data>, running before the pilot starts.
    let lez = FakeLez::new(&s.0, dir.clone(), s.0.join("stg home").join("sequencer"), port);
    let out = Command::new("/usr/bin/python3")
        .arg("-I")
        .arg(&l.programs.lez_standalone)
        .args(["--bin-dir".as_ref(), lez.bin.as_os_str(), "start".as_ref(), "--home".as_ref(), lez.home.as_os_str()])
        .output()
        .unwrap();
    assert!(out.status.success());
    let operators = lez.pid().unwrap();
    let e = stack::start_stagenet_sequencer(&l, &md).unwrap_err();
    assert!(e.contains("not in this data folder"), "{e}");
    let run = Run::new(&l, md.clone(), &st).unwrap();
    assert!(run.children_pgids().is_empty(), "not ours: not a child");
    let report = stack::stop_run_for(&run, StopCause::Shutdown, &nothing);
    assert!(report.problems.is_empty(), "{:?}", report.problems);
    thread::sleep(Duration::from_millis(300));
    assert!(procs::running(operators), "the operator's sequencer is left running");
    assert_eq!(lez.verbs(), ["start"], "nothing was run on it");
    procs::kill(operators, libc::SIGTERM);
    assert!(gone_within(operators, Duration::from_secs(5)));
    drop(lez);
    fs::remove_dir_all(&dir).unwrap();

    // The install's own chain, its home under <data>: started (ours), and
    // stopped with the stack.
    let own = FakeLez::new(&s.0, dir.clone(), md.root.join("lez").join("secrets").join("stagenet").join("sequencer"), port);
    let run = Run::new(&l, md.clone(), &st).unwrap();
    let seq = stack::start_stagenet_sequencer(&l, &md).unwrap();
    assert!(seq.ours);
    run.set_sequencer(Some(seq.clone()));
    assert_eq!(run.children_pgids(), [seq.pid]);
    let report = stack::stop_run_for(&run, StopCause::Stop, &nothing);
    assert!(report.problems.is_empty(), "{:?}", report.problems);
    assert!(gone_within(seq.pid, Duration::from_secs(1)));
    assert_eq!(own.verbs().last().map(String::as_str), Some("stop"));
    assert_eq!(stack::read_sequencer_record(&md), None);
}

fn hex32(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Start `program args` as an orphan (ppid 1) through the fake child's
/// `orphan` role; returns its pid once launchd is its parent.
fn orphan(program: &Path, args: &[&str]) -> u32 {
    let out = Command::new(fake_child()).env("FAKE_CHILD_ROLE", "orphan").arg(program).args(args).output().unwrap();
    let pid: u32 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();
    wait_for("the orphan's reparenting", Duration::from_secs(5), || {
        procs::ps_all().iter().any(|e| e.pid == pid && e.ppid == 1)
    });
    wait_for("the orphan's wallet", Duration::from_secs(5), || group_members(pid).len() == 2);
    pid
}

#[test]
fn the_stale_sweep_finds_an_orphaned_lez_cli_and_the_dev_sequencer() {
    let s = Scratch::new("sweep");
    let l = fake_layout(&s);
    let md = l.mode(Mode::Dev);
    private_dir(&md.root).unwrap();
    let lez = dev_lez(&s, &md);
    let admin = s.0.join("bin").join("xmr-lez-admin");
    let relayer = s.0.join("bin").join("xmr-lez-relayer");
    let root = md.root.join("lez");
    let dep = stack::dev_lez_deployment_dir(&md);
    // A crash left: the dev sequencer, an admin tool with --root and a
    // relayer with --deployment under <data>, each with its `wallet`.
    let seq = stack::start_dev_sequencer(&l, &md, base()).unwrap();
    let admin_pid = orphan(&admin, &["consumer-pause", "--deployment", "dev", "--root", root.to_str().unwrap()]);
    let relayer_pid = orphan(&relayer, &["--deployment", dep.to_str().unwrap(), "publish"]);
    let admin_wallet = *group_members(admin_pid).iter().find(|p| **p != admin_pid).unwrap();
    // Not ours to stop: an orphan whose --root is elsewhere, and a CLI under
    // <data> whose parent still runs.
    let elsewhere = s.0.join("elsewhere").join("lez");
    let other = orphan(&admin, &["show", "--deployment", "dev", "--root", elsewhere.to_str().unwrap()]);
    let mut parented = spawn_as("xmr-lez-admin", "cli", &["show", "--deployment", "dev", "--root", root.to_str().unwrap()], &[]);

    assert!(stack::stop_stale(&l, Mode::Dev, &nothing).unwrap(), "the sweep found something");
    for p in [admin_pid, relayer_pid, admin_wallet, seq.pid] {
        assert!(gone_within(p, Duration::from_secs(2)), "pid {p} still runs");
    }
    assert!(group_members(relayer_pid).is_empty(), "the relayer's wallet is gone with its group");
    assert_eq!(lez.verbs().last().map(String::as_str), Some("stop"), "the sequencer went through lez_standalone.py stop");
    assert!(procs::running(other), "an orphan outside <data> is left alone");
    assert!(procs::running(parented.id()), "a CLI with a live parent is left alone");
    // Nothing left: the next sweep finds nothing.
    procs::killpg(other as i32, libc::SIGKILL);
    procs::killpg(parented.id() as i32, libc::SIGKILL);
    let _ = parented.wait();
    assert!(gone_within(other, Duration::from_secs(2)));
    assert!(!stack::stop_stale(&l, Mode::Dev, &nothing).unwrap());
}

/// fix-pilot, review-pilot H4: stagenet's CLIs name no folder under
/// `<data>`; the sweep finds a crash's orphans by the run's records, and
/// leaves a record whose pid now runs something else.
#[test]
fn the_stale_sweep_finds_recorded_stagenet_clis() {
    let s = Scratch::new("h4");
    let l = fake_layout(&s);
    let md = l.mode(Mode::Stagenet);
    private_dir(&md.root).unwrap();
    let admin = s.0.join("bin").join("xmr-lez-admin");
    let relayer = s.0.join("bin").join("xmr-lez-relayer");
    let dep = l.alpha.join("run/lez/stagenet");
    let relayer_pid = orphan(&relayer, &["--deployment", dep.to_str().unwrap(), "consume"]);
    let admin_pid = orphan(&admin, &["consumer-pause", "--deployment", "stagenet"]);
    let relayer_wallet = *group_members(relayer_pid).iter().find(|p| **p != relayer_pid).unwrap();
    stack::record_cli(&md, relayer_pid);
    stack::record_cli(&md, admin_pid);
    // Not recorded by this pilot, or recorded with another start time (a
    // reused pid): left alone.
    let stranger = orphan(&admin, &["show", "--deployment", "stagenet"]);
    let reused = orphan(&admin, &["show", "--deployment", "stagenet"]);
    fs::write(stack::cli_records_dir(&md).join(reused.to_string()), "Thu Jan  1 00:00:00 1970").unwrap();

    assert!(stack::stop_stale(&l, Mode::Stagenet, &nothing).unwrap(), "the sweep found the recorded CLIs");
    for p in [relayer_pid, admin_pid, relayer_wallet] {
        assert!(gone_within(p, Duration::from_secs(2)), "pid {p} still runs");
    }
    assert!(procs::running(stranger) && procs::running(reused), "unrecorded or unvouched CLIs are left alone");
    assert_eq!(fs::read_dir(stack::cli_records_dir(&md)).unwrap().count(), 0, "every record is removed");
    for p in [stranger, reused] {
        procs::killpg(p as i32, libc::SIGKILL);
        assert!(gone_within(p, Duration::from_secs(2)));
    }
    assert!(!stack::stop_stale(&l, Mode::Stagenet, &nothing).unwrap());
}

/// Fill `<data>/dev` with a few files, to see that nothing is deleted.
fn fill_dev(md: &ModeDir) -> Vec<PathBuf> {
    let files = vec![
        md.root.join("setup.json"),
        md.root.join("chain").join("lmdb.mdb"),
        md.observer_dir(1).join("observer.json"),
        md.root.join("lez").join("registered-sets.jsonl"),
        stack::dev_lez_deployment_dir(md).join("tx-log.jsonl"),
    ];
    for f in &files {
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(f, "x\n").unwrap();
    }
    files
}

#[test]
fn reset_dev_refuses_while_a_vouched_pid_or_a_listener_lives_and_deletes_nothing() {
    let _b = block();
    let s = Scratch::new("reset");
    let l = fake_layout(&s);
    let md = l.mode(Mode::Dev);
    private_dir(&md.root).unwrap();
    let lez = dev_lez(&s, &md);
    let files = fill_dev(&md);

    // A vouched sequencer pid that its stop cannot end.
    let seq = stack::start_dev_sequencer(&l, &md, base()).unwrap();
    fs::write(lez.home.join("stop-fails"), "").unwrap();
    let e = stack::reset_dev(&l, base(), &nothing).unwrap_err();
    assert!(e.contains("nothing was deleted") && e.contains(&format!("pid {}", seq.pid)), "{e}");
    assert!(files.iter().all(|f| f.exists()), "nothing deleted");
    fs::remove_file(lez.home.join("stop-fails")).unwrap();
    stack::stop_dev_sequencer(&l, &md, 3).unwrap();
    assert!(gone_within(seq.pid, Duration::from_secs(2)));

    // A listener anywhere in the block, here B+59 (no use of dev's).
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, base() + 59)).unwrap();
    let e = stack::reset_dev(&l, base(), &nothing).unwrap_err();
    assert!(e.contains("nothing was deleted") && e.contains(&format!("port {}", base() + 59)), "{e}");
    assert!(files.iter().all(|f| f.exists()), "nothing deleted");
    drop(listener);
    // A process spawned by a parallel test may hold a copy of the closed
    // listener for a moment (between its fork and its exec).
    wait_block_free(Duration::from_secs(3));

    // Nothing alive: dev is deleted as a whole.
    stack::reset_dev(&l, base(), &nothing).unwrap();
    assert!(!md.root.exists());
    assert!(l.data.exists());
}

#[test]
fn the_init_retry_delete_refuses_while_a_vouched_pid_or_a_listener_lives() {
    let _b = block();
    let s = Scratch::new("initretry");
    let l = fake_layout(&s);
    let md = l.mode(Mode::Dev);
    private_dir(&md.root).unwrap();
    let lez = dev_lez(&s, &md);
    let files = fill_dev(&md);
    let ports = Ports::at(Mode::Dev, base());

    let seq = stack::start_dev_sequencer(&l, &md, base()).unwrap();
    fs::write(lez.home.join("stop-fails"), "").unwrap();
    let e = stack::clear_failed_dev_init(&l, &md, base()).unwrap_err();
    assert!(e.contains("nothing was deleted") && e.contains(&format!("pid {}", seq.pid)), "{e}");
    assert!(files.iter().all(|f| f.exists()) && lez.home.exists(), "nothing deleted");
    fs::remove_file(lez.home.join("stop-fails")).unwrap();

    // The stop now works, but something listens on B+41.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, ports.lez_ops)).unwrap();
    let e = stack::clear_failed_dev_init(&l, &md, base()).unwrap_err();
    assert!(gone_within(seq.pid, Duration::from_secs(2)), "the retry's stop --home ran");
    assert!(e.contains("nothing was deleted") && e.contains(&format!("port {}", ports.lez_ops)), "{e}");
    assert!(files.iter().all(|f| f.exists()) && lez.home.exists(), "nothing deleted");
    drop(listener);
    wait_block_free(Duration::from_secs(3));

    // Clear: only dev/lez/dev and dev/lez/secrets/dev go.
    stack::clear_failed_dev_init(&l, &md, base()).unwrap();
    assert!(!stack::dev_lez_deployment_dir(&md).exists());
    assert!(!md.root.join("lez").join("secrets").join("dev").exists());
    assert!(md.root.join("lez").join("registered-sets.jsonl").exists(), "the ledger is kept");
    assert!(md.root.join("setup.json").exists() && md.root.join("chain").join("lmdb.mdb").exists());
}
