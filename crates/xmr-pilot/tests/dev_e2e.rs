//! Dev end-to-end of `xmr-pilot serve` with LEZ (`APP` section 8, "Dev
//! end-to-end with LEZ"; phase E task E1).
//!
//! It drives the real pilot over stdin and stdout, against the real
//! programs: monerod and monero-wallet-rpc from the alpha's Monero folder,
//! five `xmr-observer serve`, `xmr-coordinator`, `xmr-lez-admin` and
//! `xmr-lez-relayer` from `XMR_PILOT_PROGRAMS`, and LEZ's `sequencer_service`
//! and `wallet` from `XMR_LEZ_BIN_DIR`. Section 8's list, in order:
//!
//! 1. `start`: dev setup with LEZ, all six steps (eight admin commands) read
//!    back, and the stack running;
//! 2. `create`: `AGR` reads back before `bootstrap`, and `xmr-coordinator
//!    address` refuses while `lez-agreement.json` does not exist;
//! 3. `pay`, auto-mine, `attested`, the package verified ("pre-checked here");
//! 4. `lez_publish` (`published`), again (`already_published`, nothing sent);
//! 5. `lez_consume` (`consumed`, `act` filled in), again (`already_consumed`);
//! 6. `lez_status`; `stop` (the dev sequencer stops with the stack);
//!    then, beyond the list, `start` again (no setup step runs again, the dev
//!    sequencer starts again) so that `shutdown` meets a running stack, as
//!    the backend's tab close does; `shutdown` (reply `{}`, exit 0 within the
//!    backend's 8 s);
//! 7. then nothing listens on B to B+99, no process of the run is left (the
//!    pilot's own group and every group a `children` event named are empty),
//!    and nothing under the alpha folder's `run/` changed.
//!
//! Defects outside that list (the state's `port_base`, its LEZ part after a
//! stop) are printed as `FINDING` lines and do not fail the test.
//!
//! "Again": a final stage has `can_send` false, so the pilot refuses a second
//! `lez_publish` or `lez_consume` (`APP` 4) and sends nothing. The test then
//! runs the pilot's own relayer command line once by hand, which must end
//! `already_published` (`already_consumed`), exit 0, with no new transaction
//! in the deployment's `tx-log.jsonl`; `lez_status` then reads it back
//! through the pilot.
//!
//! **The current flow (0.2.0, F02).** With `XMR_E2E_RESOURCES` set to a
//! built package's variant folder (an extracted `.lgx`'s
//! `variants/<platform>`), the pilot runs as the installed app runs it:
//! `xmr-pilot serve --data D --resources R --port-base B`, every program
//! (Monero's, LEZ's, the alpha's four and the prebuilt guests) from R, no
//! `XMR_*` variable at all, hello's `resources` `bundled`, and dev setup's
//! step 2 `install-programs` (the prebuilt guests). The pilot is still this
//! build's own `xmr-pilot`. `XMR_PILOT_PROGRAMS` and `XMR_LEZ_BIN_DIR` are
//! then not used, and the alpha folder's checks (`run/`, `target/`) do not
//! apply. Without it, the 0.1.x alpha mode below.
//!
//! ```text
//! XMR_PILOT_PORT_BASE=20400 \
//! XMR_E2E_RESOURCES=$TMPDIR/x/variants/darwin-arm64 \
//! XMR_E2E_DATA="$TMPDIR/e2e/data dir" \
//! cargo test --offline -p xmr-pilot --test dev_e2e -- --ignored --nocapture
//! ```
//!
//! It is `#[ignore]`d: it needs the Bash sandbox off (loopback ports, `ps`,
//! `lsof`, signals) and a few minutes. Alpha mode, from `alpha/`:
//!
//! ```text
//! export CARGO_HOME=$PWD/.cargo-home CARGO_TARGET_DIR=$TMPDIR/xmr-e-E1
//! cargo build --offline -p xmr-pilot -p xmr-observer -p xmr-coordinator \
//!     -p xmr-lez-relayer -p xmr-lez-admin
//! XMR_PILOT_PORT_BASE=19600 \
//! XMR_LEZ_BIN_DIR=$TMPDIR/lez-standalone-d/target-prove/release \
//! XMR_PILOT_PROGRAMS=$TMPDIR/xmr-e-E1/debug \
//! XMR_E2E_DATA="$TMPDIR/xmr-e-E1/data dir" \
//! cargo test --offline -p xmr-pilot -- --ignored --nocapture dev_e2e
//! ```
//!
//! - `XMR_PILOT_PORT_BASE`: required, a test base (19000 to 21900, a
//!   multiple of 100); the run uses only B to B+99.
//! - `XMR_PILOT_PROGRAMS`: required; it must hold the four other programs.
//!   The pilot itself is this build's `xmr-pilot`.
//! - `XMR_LEZ_BIN_DIR`: required; `sequencer_service` and `wallet`.
//! - `XMR_E2E_DATA`: the data folder, absolute, which must not exist yet and
//!   whose path must contain a space (as the everyday profile's "Application
//!   Support" does). Default: `$TMPDIR/xmr-pilot-e2e-<base> data`. It is kept
//!   afterwards for inspection; it holds only this throwaway run's keys.
//!
//! The pilot runs in its own process group, as the backend starts it, and
//! gets this process's environment with every `XMR_*` variable removed except
//! the backend's allow list (`APP` 3). Its `$TMPDIR` is where dev setup's
//! build root goes. If the test fails midway, it closes the pilot's stdin
//! (the pilot then stops everything), waits 10 s, and kills what is left of
//! the pilot's group and the last reported groups. Nothing here prints a
//! Monero address, a secret or a tool's free text: the coordinator's
//! `address` output is only searched for its refusal and dropped.

#![allow(clippy::all)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

/// The variables the backend passes on (`APP` 3); every other `XMR_*` is
/// removed from the pilot's environment.
const PASSED_ON: [&str; 5] = ["XMR_ALPHA_DIR", "XMR_PILOT_PORT_BASE", "XMR_LEZ_BIN_DIR", "XMR_PILOT_PROGRAMS", "XMR_PILOT_BIN"];

/// The eight admin commands of dev setup's six steps (`APP` 4), as
/// `pilot-state.json` names them.
const SETUP_STEPS: [&str; 8] =
    ["init", "install-programs", "deploy", "register-set", "allow-set", "consumer-config", "consumer-unpause", "show"];

/// Agreement stages that come only after `bootstrap`.
const AFTER_BOOTSTRAP: [&str; 6] = ["bootstrapped", "waiting_payment", "in_pool", "confirming", "attesting", "attested"];

const AMOUNT: &str = "1234567890123";

// ----- the run's settings --------------------------------------------------------------------

struct Cfg {
    base: u16,
    /// Resources mode (the installed app's flow): the variant folder.
    resources: Option<PathBuf>,
    alpha: PathBuf,
    programs: PathBuf,
    lez_bin: PathBuf,
    /// As given (with its space), and canonical (`/private/tmp/…`).
    data: PathBuf,
    data_canon: PathBuf,
    marker: PathBuf,
}

fn need_env(name: &str) -> String {
    match std::env::var(name) {
        Ok(v) if !v.is_empty() => v,
        _ => panic!("{name} is required (see the module documentation of tests/dev_e2e.rs)"),
    }
}

fn cfg() -> Cfg {
    let base: u16 = need_env("XMR_PILOT_PORT_BASE").parse().expect("XMR_PILOT_PORT_BASE is a number");
    assert!((19000..=21900).contains(&base) && base % 100 == 0, "a test base is 19000 to 21900, in steps of 100 (APP 3)");
    let alpha = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().expect("the alpha folder");
    let resources = std::env::var_os("XMR_E2E_RESOURCES").filter(|v| !v.is_empty()).map(PathBuf::from);
    let programs = match &resources {
        Some(r) => r.clone(),
        None => PathBuf::from(need_env("XMR_PILOT_PROGRAMS")),
    };
    for p in ["xmr-observer", "xmr-coordinator", "xmr-lez-relayer", "xmr-lez-admin"] {
        assert!(programs.join(p).is_file(), "{} lacks {p}; build it first", programs.display());
    }
    let lez_bin = match &resources {
        Some(r) => r.clone(),
        None => PathBuf::from(need_env("XMR_LEZ_BIN_DIR")),
    };
    for p in ["sequencer_service", "wallet"] {
        assert!(lez_bin.join(p).is_file(), "XMR_LEZ_BIN_DIR lacks {p}");
    }
    let data = match std::env::var("XMR_E2E_DATA") {
        Ok(d) if !d.is_empty() => PathBuf::from(d),
        _ => std::env::temp_dir().join(format!("xmr-pilot-e2e-{base} data")),
    };
    assert!(data.is_absolute(), "XMR_E2E_DATA must be absolute");
    // `APP` 8: the everyday profile is under "Application Support".
    assert!(data.to_string_lossy().contains(' '), "the data folder's path must contain a space (APP 8)");
    assert!(!data.exists(), "the data folder {} exists; remove it, or name a new one in XMR_E2E_DATA", data.display());
    let parent = data.parent().expect("the data folder's parent");
    fs::create_dir_all(parent).expect("the data folder's parent");
    let data_canon = parent.canonicalize().expect("canonical parent").join(data.file_name().expect("a folder name"));
    let marker = PathBuf::from(format!("{}.start-marker", data.display()));
    fs::write(&marker, b"dev_e2e start\n").expect("the start marker");
    Cfg { base, resources, alpha, programs, lez_bin, data, data_canon, marker }
}

// ----- timings ----------------------------------------------------------------------------------

struct Clock {
    t0: Instant,
    rows: Vec<(String, f64, f64)>,
    last: Instant,
}

impl Clock {
    fn new() -> Clock {
        let now = Instant::now();
        Clock { t0: now, rows: Vec::new(), last: now }
    }
    fn at(&self) -> f64 {
        self.t0.elapsed().as_secs_f64()
    }
    /// One finished step: its own time and the time since the start.
    fn step(&mut self, name: &str) {
        let took = self.last.elapsed().as_secs_f64();
        self.last = Instant::now();
        let at = self.at();
        eprintln!("[e2e {at:7.1}s] STEP passed: {name} ({took:.1} s)");
        self.rows.push((name.to_string(), took, at));
    }
    fn table(&self) -> String {
        let mut s = String::from("| Step | Took (s) | At (s) |\n|---|---|---|\n");
        for (n, took, at) in &self.rows {
            s.push_str(&format!("| {n} | {took:.1} | {at:.1} |\n"));
        }
        s
    }
}

// ----- the pilot over stdin and stdout ------------------------------------------------------

enum Line {
    Text(String),
    Eof,
}

struct Pilot {
    child: Child,
    stdin: Option<ChildStdin>,
    rx: Receiver<Line>,
    replies: BTreeMap<String, Value>,
    state: Value,
    next_id: u64,
    eof: bool,
    /// The last `children` event.
    pgids: Vec<i32>,
    saw_children: bool,
    /// Every group any `children` event named (checked gone at the end).
    all_pgids: BTreeSet<i32>,
    notices: Vec<(String, String)>,
    /// Ordering rules broken in any state event (`APP` 4's create order).
    violations: Vec<String>,
    /// Every stdout line is checked for absolute paths (`APP` 4: none in
    /// state, notices or replies).
    leaks: Vec<String>,
    /// For the progress lines: the last summary printed.
    shown: BTreeMap<String, String>,
    clock_t0: Instant,
}

impl Pilot {
    fn spawn(c: &Cfg, clock: &Clock) -> Pilot {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_xmr-pilot"));
        cmd.arg("serve").arg("--data").arg(&c.data);
        match &c.resources {
            // The installed app: no XMR_* variable at all, the base as an option.
            Some(r) => {
                cmd.arg("--resources").arg(r).arg("--port-base").arg(c.base.to_string());
            }
            None => {
                cmd.arg("--alpha").arg(&c.alpha);
            }
        }
        for (k, _) in std::env::vars_os() {
            let k = k.to_string_lossy().into_owned();
            if k.starts_with("XMR_") && (c.resources.is_some() || !PASSED_ON.contains(&k.as_str())) {
                cmd.env_remove(&k);
            }
        }
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        // Its own process group, as the backend starts it (its own session
        // there): the terminal's signals to `cargo test` do not reach it, and
        // the group (with the payer's wallet RPC) can be checked and killed.
        cmd.process_group(0);
        let mut child = cmd.spawn().expect("xmr-pilot serve starts");
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut r = BufReader::new(stdout);
            let mut buf = Vec::new();
            loop {
                buf.clear();
                match r.read_until(b'\n', &mut buf) {
                    Ok(0) | Err(_) => {
                        let _ = tx.send(Line::Eof);
                        return;
                    }
                    Ok(_) => {
                        let s = String::from_utf8_lossy(&buf).trim_end().to_string();
                        if tx.send(Line::Text(s)).is_err() {
                            return;
                        }
                    }
                }
            }
        });
        // The pilot's stderr is its scrubbed diagnostics: shown with the
        // test's output (`--nocapture`).
        let t0 = clock.t0;
        thread::spawn(move || {
            for l in BufReader::new(stderr).lines().map_while(Result::ok) {
                eprintln!("[pilot {:7.1}s] {l}", t0.elapsed().as_secs_f64());
            }
        });
        let stdin = child.stdin.take();
        Pilot {
            child,
            stdin,
            rx,
            replies: BTreeMap::new(),
            state: Value::Null,
            next_id: 1,
            eof: false,
            pgids: Vec::new(),
            saw_children: false,
            all_pgids: BTreeSet::new(),
            notices: Vec::new(),
            violations: Vec::new(),
            leaks: Vec::new(),
            shown: BTreeMap::new(),
            clock_t0: clock.t0,
        }
    }

    fn at(&self) -> f64 {
        self.clock_t0.elapsed().as_secs_f64()
    }

    /// The next stdout line within `wait`, unparsed (the hello).
    fn raw_line(&mut self, wait: Duration) -> Option<String> {
        match self.rx.recv_timeout(wait) {
            Ok(Line::Text(s)) => Some(s),
            Ok(Line::Eof) | Err(RecvTimeoutError::Disconnected) => {
                self.eof = true;
                None
            }
            Err(RecvTimeoutError::Timeout) => None,
        }
    }

    /// Reads and applies at most one line, waiting at most `wait`.
    fn pump(&mut self, wait: Duration) {
        if self.eof {
            thread::sleep(wait.min(Duration::from_millis(50)));
            return;
        }
        let Some(line) = self.raw_line(wait) else { return };
        if line.is_empty() {
            return;
        }
        for bad in ["/Users/", "/private/", "/tmp/", "/var/folders/"] {
            if line.contains(bad) {
                self.leaks.push(format!("a stdout line holds {bad:?}"));
            }
        }
        let v: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(_) => {
                self.violations.push("a stdout line is not JSON".into());
                return;
            }
        };
        match v["event"].as_str() {
            Some("state") => self.apply_state(v["state"].clone()),
            Some("notice") => {
                let (lv, text) = (v["level"].as_str().unwrap_or("?").to_string(), v["text"].as_str().unwrap_or("").to_string());
                eprintln!("[e2e {:7.1}s] notice {lv}: {text}", self.at());
                self.notices.push((lv, text));
            }
            Some("children") => {
                self.pgids =
                    v["pgids"].as_array().map(|l| l.iter().filter_map(|p| p.as_i64()).map(|p| p as i32).collect()).unwrap_or_default();
                self.saw_children = true;
                self.all_pgids.extend(self.pgids.iter().copied());
                eprintln!("[e2e {:7.1}s] children: {} process groups", self.at(), self.pgids.len());
            }
            Some(other) => self.violations.push(format!("unexpected event {other:?}")),
            None => match v["id"].as_str() {
                Some(id) => {
                    self.replies.insert(id.to_string(), v);
                }
                None => self.violations.push("a reply without an id".into()),
            },
        }
    }

    fn apply_state(&mut self, s: Value) {
        // The create order: never bootstrapped, paid or attested before the
        // consumer agreement reads back from LEZ.
        for a in s["agreements"].as_array().into_iter().flatten() {
            let stage = a["stage"].as_str().unwrap_or("");
            let agr_ok = matches!(a["lez"]["agreement"]["stage"].as_str(), Some("applied" | "already_applied"));
            let id8: String = a["agreement_id"].as_str().unwrap_or("").chars().take(8).collect();
            if AFTER_BOOTSTRAP.contains(&stage) && !agr_ok {
                self.violations.push(format!("agreement {id8} is {stage} before its LEZ agreement read back"));
            }
            let pay = a["pay"]["state"].as_str().unwrap_or("none");
            if pay != "none" && !agr_ok {
                self.violations.push(format!("agreement {id8} has pay {pay} before its LEZ agreement read back"));
            }
            let summary = format!(
                "stage {} ({}) | LEZ agreement {} | pay {} | conf {} | package verified {} | publish {}{} | consume {}{}",
                stage,
                a["detail"].as_str().unwrap_or(""),
                a["lez"]["agreement"]["stage"].as_str().unwrap_or("-"),
                pay,
                a["confirmations"],
                a["package"]["verified"],
                a["lez"]["publish"]["stage"].as_str().unwrap_or("-"),
                if a["lez"]["publish"]["running"] == json!(true) { " (running)" } else { "" },
                a["lez"]["consume"]["stage"].as_str().unwrap_or("-"),
                if a["lez"]["consume"]["running"] == json!(true) { " (running)" } else { "" },
            );
            self.show(&format!("agreement {id8}"), summary);
        }
        let stack = format!(
            "stack {} ({}) | LEZ sequencer {} height {} | setup {} step {} ({}) | ready {}",
            s["stack"]["phase"].as_str().unwrap_or("?"),
            s["stack"]["detail"].as_str().unwrap_or(""),
            s["lez"]["sequencer"].as_str().unwrap_or("-"),
            s["lez"]["height"].as_str().unwrap_or("-"),
            s["lez"]["setup"]["phase"].as_str().unwrap_or("-"),
            s["lez"]["setup"]["step"].as_str().unwrap_or("-"),
            s["lez"]["setup"]["detail"].as_str().unwrap_or(""),
            s["lez"]["ready"],
        );
        self.show("stack", stack);
        self.state = s;
    }

    fn show(&mut self, key: &str, line: String) {
        if self.shown.get(key) != Some(&line) {
            eprintln!("[e2e {:7.1}s] {key}: {line}", self.at());
            self.shown.insert(key.to_string(), line);
        }
    }

    fn send_line(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().expect("the pilot's stdin is open");
        stdin.write_all(line.as_bytes()).and_then(|_| stdin.write_all(b"\n")).and_then(|_| stdin.flush()).expect("write a command");
    }

    /// Sends one command; its reply (`ok` true or false) within `wait`.
    fn cmd(&mut self, name: &str, fields: Value, wait: Duration) -> Value {
        let id = format!("e2e-{}", self.next_id);
        self.next_id += 1;
        let mut c = json!({"id": id, "cmd": name});
        if let Value::Object(f) = fields {
            for (k, v) in f {
                c[k] = v;
            }
        }
        self.send_line(&c.to_string());
        let end = Instant::now() + wait;
        loop {
            if let Some(r) = self.replies.remove(&id) {
                return r;
            }
            assert!(!self.eof, "the pilot ended before replying to {name}");
            assert!(Instant::now() < end, "no reply to {name} within {wait:?}");
            self.pump(Duration::from_millis(200));
        }
    }

    fn ok(&mut self, name: &str, fields: Value, wait: Duration) -> Value {
        let r = self.cmd(name, fields, wait);
        assert_eq!(r["ok"], json!(true), "{name} was refused: {}", r["error"]);
        r["result"].clone()
    }

    /// Pumps until `pred` holds for the state; asks for `status` every 5 s,
    /// and fails at once on a failed setup, a failed agreement or an error
    /// phase.
    fn wait_state(&mut self, what: &str, wait: Duration, mut pred: impl FnMut(&Value) -> bool) -> Value {
        let end = Instant::now() + wait;
        let mut asked = Instant::now();
        loop {
            if pred(&self.state) {
                return self.state.clone();
            }
            let s = &self.state;
            assert_ne!(s["stack"]["phase"], json!("error"), "the stack is in error while waiting for {what}: {}", s["stack"]["detail"]);
            assert_ne!(s["lez"]["setup"]["phase"], json!("failed"), "LEZ setup failed while waiting for {what}: {}", s["lez"]["setup"]);
            for a in s["agreements"].as_array().into_iter().flatten() {
                assert_ne!(a["stage"], json!("failed"), "the agreement failed while waiting for {what}: {} {}", a["detail"], a["alerts"]);
            }
            assert!(Instant::now() < end, "timed out after {wait:?} waiting for {what}; last state: {}", self.state);
            assert!(!self.eof, "the pilot ended while waiting for {what}");
            if asked.elapsed() > Duration::from_secs(5) {
                asked = Instant::now();
                let st = self.ok("status", json!({}), Duration::from_secs(30));
                self.apply_state(st);
                continue;
            }
            self.pump(Duration::from_millis(250));
        }
    }

    /// Waits up to `wait` for the pilot to exit; its exit code.
    fn wait_exit(&mut self, wait: Duration) -> Option<i32> {
        let end = Instant::now() + wait;
        loop {
            if let Ok(Some(st)) = self.child.try_wait() {
                return Some(st.code().unwrap_or(-1));
            }
            if Instant::now() > end {
                return None;
            }
            // Keep reading stdout, so the pilot never blocks on a full pipe.
            self.pump(Duration::from_millis(50));
        }
    }
}

impl Drop for Pilot {
    /// After a failure: the end of stdin makes the pilot stop everything
    /// (`APP` 2); then, as the backend does, every reported group is killed.
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            eprintln!("[e2e] cleanup: closing the pilot's stdin");
            self.stdin = None;
            if self.wait_exit(Duration::from_secs(10)).is_none() {
                eprintln!("[e2e] cleanup: the pilot did not exit in 10 s; killing it");
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }
        // The pilot's own group (the payer's wallet RPC runs in it), and the
        // last `children` list, which is empty after a clean stop; after a
        // crash their processes are orphans.
        let own = self.child.id() as i32;
        for g in std::iter::once(&own).chain(self.pgids.iter()) {
            if *g > 1 && unsafe { libc::killpg(*g, 0) } == 0 {
                eprintln!("[e2e] cleanup: killing process group {g}");
                unsafe {
                    libc::killpg(*g, libc::SIGKILL);
                }
            }
        }
    }
}

// ----- helpers ----------------------------------------------------------------------------------

fn is_hex64(v: &Value) -> bool {
    v.as_str().is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn read_json(p: &Path) -> Value {
    fs::read(p).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null)
}

/// `tx-log.jsonl`'s sends for one op and agreement: the distinct
/// transaction hashes, and the number of `submitted` lines.
fn sends(tx_log: &Path, op: &str, id: &str) -> (usize, usize) {
    let text = fs::read_to_string(tx_log).unwrap_or_default();
    let mut hashes = BTreeSet::new();
    let mut submitted = 0;
    for l in text.lines() {
        let Ok(e) = serde_json::from_str::<Value>(l) else { continue };
        if e["op"].as_str().map(|o| o.eq_ignore_ascii_case(op)) != Some(true) || e["agreement_id"] != json!(id) {
            continue;
        }
        if let Some(t) = e["tx"].as_str() {
            hashes.insert(t.to_string());
        }
        if e["stage"] == json!("submitted") {
            submitted += 1;
        }
    }
    (hashes.len(), submitted)
}

/// A child's environment: only `PATH`, `HOME` and `TMPDIR` (the relayer's
/// and coordinator's needs).
fn tool_command(program: &Path) -> Command {
    let mut c = Command::new(program);
    c.env_clear();
    for k in ["PATH", "HOME", "TMPDIR"] {
        if let Some(v) = std::env::var_os(k) {
            c.env(k, v);
        }
    }
    c.stdin(Stdio::null());
    c
}

/// The pilot's relayer command line, run once by hand. Returns the exit code
/// and the stage, tx and block it printed (nothing else of its output).
fn relayer_by_hand(c: &Cfg, op: &str, id: &str) -> (i32, Value) {
    let dep = c.data.join("dev/lez/dev");
    let pkg = c.data.join("dev/coordinator/agreements").join(id).join("attestation.json");
    let out = tool_command(&c.programs.join("xmr-lez-relayer"))
        .arg("--deployment")
        .arg(&dep)
        .arg(op)
        .arg("--package")
        .arg(&pkg)
        .stderr(Stdio::null())
        .output()
        .expect("xmr-lez-relayer runs");
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    let keep = json!({"stage": v["stage"], "tx": v["tx"], "block": v["block"], "code_name": v["code_name"]});
    (out.status.code().unwrap_or(-1), keep)
}

/// What the create watcher saw, in the test's clock.
#[derive(Default, Debug)]
struct CreateSeen {
    id: Option<String>,
    record_at: Option<f64>,
    lez_file_at: Option<f64>,
    bootstrap_at: Option<f64>,
    /// `xmr-coordinator address` while `lez-agreement.json` was absent:
    /// (exit code, the refusal names the missing LEZ agreement, the file
    /// existed right after the call).
    address: Option<(i32, bool, bool)>,
}

/// Watches the dev coordinator's agreements folder every 20 ms: when the
/// new agreement's record appears without `lez-agreement.json`, runs
/// `xmr-coordinator address` once; notes when the LEZ file appears and when
/// `bootstrap` fills in the record.
fn watch_create(c: &Cfg, clock_t0: Instant, stop: Arc<AtomicBool>) -> (Arc<Mutex<CreateSeen>>, thread::JoinHandle<()>) {
    let seen = Arc::new(Mutex::new(CreateSeen::default()));
    let coord = c.data.join("dev/coordinator");
    let coordinator = c.programs.join("xmr-coordinator");
    let s2 = seen.clone();
    let h = thread::spawn(move || {
        let dir = coord.join("agreements");
        let before: Vec<String> = fs::read_dir(&dir)
            .map(|r| r.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect())
            .unwrap_or_default();
        let at = || clock_t0.elapsed().as_secs_f64();
        while !stop.load(Ordering::SeqCst) {
            let id = s2.lock().unwrap().id.clone();
            let id = match id {
                Some(id) => id,
                None => {
                    let new = fs::read_dir(&dir).ok().and_then(|r| {
                        r.filter_map(|e| e.ok())
                            .map(|e| e.file_name().to_string_lossy().into_owned())
                            .find(|n| n.len() == 64 && !before.contains(n) && dir.join(n).join("agreement.json").is_file())
                    });
                    match new {
                        Some(id) => {
                            s2.lock().unwrap().id = Some(id.clone());
                            s2.lock().unwrap().record_at = Some(at());
                            id
                        }
                        None => {
                            thread::sleep(Duration::from_millis(20));
                            continue;
                        }
                    }
                }
            };
            let lez_file = dir.join(&id).join("lez-agreement.json");
            let need_address = s2.lock().unwrap().address.is_none();
            if need_address && !lez_file.exists() {
                // stdout (the address, on success) is read and dropped.
                let out = tool_command(&coordinator)
                    .args(["address", "--data"])
                    .arg(&coord)
                    .args(["--agreement", &id])
                    .output()
                    .expect("xmr-coordinator runs");
                let text = String::from_utf8_lossy(&out.stderr).into_owned() + &String::from_utf8_lossy(&out.stdout);
                let names_lez = text.contains("does not exist on LEZ yet");
                drop(text);
                let after = lez_file.exists();
                s2.lock().unwrap().address = Some((out.status.code().unwrap_or(-1), names_lez, after));
            }
            if s2.lock().unwrap().lez_file_at.is_none() && lez_file.exists() {
                s2.lock().unwrap().lez_file_at = Some(at());
            }
            if s2.lock().unwrap().bootstrap_at.is_none() {
                let rec = read_json(&dir.join(&id).join("agreement.json"));
                if rec["bootstrap"].as_object().is_some_and(|m| !m.is_empty()) {
                    s2.lock().unwrap().bootstrap_at = Some(at());
                }
            }
            {
                let s = s2.lock().unwrap();
                if s.lez_file_at.is_some() && s.bootstrap_at.is_some() {
                    return;
                }
            }
            thread::sleep(Duration::from_millis(20));
        }
    });
    (seen, h)
}

fn listeners(base: u16) -> (String, Vec<u16>) {
    let out = Command::new("/usr/sbin/lsof")
        .args(["-nP", &format!("-iTCP:{}-{}", base, base + 99), "-sTCP:LISTEN"])
        .stderr(Stdio::null())
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_else(|e| format!("lsof failed: {e}"));
    let mut open = Vec::new();
    for p in base..=base + 99 {
        let a = SocketAddr::from((Ipv4Addr::LOCALHOST, p));
        if TcpStream::connect_timeout(&a, Duration::from_millis(200)).is_ok() {
            open.push(p);
        }
    }
    (out.trim().to_string(), open)
}

/// Processes whose command line names the data folder: (pid, program name).
/// This test's own ancestors (the shell that started `cargo test` may name
/// the data folder in its command line) are left out.
fn run_processes(c: &Cfg) -> Vec<(String, String)> {
    let out = Command::new("/bin/ps").args(["-axww", "-o", "pid=,ppid=,command="]).output().expect("ps runs");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let mut parent: BTreeMap<u32, u32> = BTreeMap::new();
    let mut rows: Vec<(u32, String)> = Vec::new();
    for l in text.lines() {
        let mut it = l.split_whitespace();
        let (Some(pid), Some(ppid)) = (it.next().and_then(|p| p.parse().ok()), it.next().and_then(|p| p.parse().ok())) else { continue };
        parent.insert(pid, ppid);
        // pid and ppid are padded: skip two words, then the command.
        let rest = l.trim_start();
        let rest = rest.split_once(char::is_whitespace).map(|(_, r)| r.trim_start()).unwrap_or("");
        let cmd = rest.split_once(char::is_whitespace).map(|(_, r)| r.trim_start()).unwrap_or("").to_string();
        rows.push((pid, cmd));
    }
    let mut ancestors = vec![std::process::id()];
    while let Some(&pp) = parent.get(ancestors.last().unwrap()) {
        if pp <= 1 || ancestors.contains(&pp) {
            break;
        }
        ancestors.push(pp);
    }
    let forms = [c.data.display().to_string(), c.data_canon.display().to_string()];
    rows.into_iter()
        .filter(|(pid, cmd)| !ancestors.contains(pid) && forms.iter().any(|f| cmd.contains(f.as_str())))
        .map(|(pid, cmd)| (pid.to_string(), cmd.split(' ').next().unwrap_or("").rsplit('/').next().unwrap_or("").to_string()))
        .collect()
}

/// Files under `<alpha>/run` newer than the marker (`find run -newer`).
fn run_changes(c: &Cfg) -> Vec<String> {
    let out = Command::new("/usr/bin/find")
        .arg(c.alpha.join("run"))
        .arg("-newer")
        .arg(&c.marker)
        .stderr(Stdio::null())
        .output()
        .expect("find runs");
    String::from_utf8_lossy(&out.stdout).lines().map(|l| l.to_string()).collect()
}

// ----- the test ---------------------------------------------------------------------------------

#[test]
#[ignore = "real programs, loopback ports and minutes: run with --ignored and the sandbox off (see the module docs)"]
fn dev_e2e_with_lez() {
    let c = cfg();
    let mut clock = Clock::new();
    // Defects seen outside section 8's list: printed at the end, not failed.
    let mut findings: Vec<String> = Vec::new();
    eprintln!("[e2e] base {}, data {:?}, programs {:?}, LEZ bin {:?}", c.base, c.data, c.programs, c.lez_bin);
    let (before, open) = listeners(c.base);
    assert!(before.is_empty() && open.is_empty(), "the block {}-{} is in use before the run: {open:?}", c.base, c.base + 99);

    let mut p = Pilot::spawn(&c, &clock);

    // ----- hello, status, set_mode --------------------------------------------------------------
    let hello = p.raw_line(Duration::from_secs(10)).expect("the hello line");
    let h: Value = serde_json::from_str(&hello).expect("hello is JSON");
    assert_eq!((&h["event"], &h["protocol"], &h["version"], &h["fake"]), (&json!("hello"), &json!(2), &json!("0.2.1"), &json!(false)), "{hello}");
    if c.resources.is_some() {
        // X01: the installed app's hello adds its package, platform and resources.
        assert_eq!(h["resources"], json!("bundled"), "{hello}");
        assert!(h["package_version"].is_string() && h["platform"].is_string(), "{hello}");
    }
    let st = p.ok("status", json!({}), Duration::from_secs(30));
    p.apply_state(st);
    assert_eq!(p.state["alpha_dir_ok"], json!(true), "alpha_dir_ok: missing {}", p.state["missing"]);
    assert_eq!(p.state["missing"], json!([]));
    p.ok("set_mode", json!({"mode": "dev"}), Duration::from_secs(30));
    clock.step("hello, status, set_mode dev");

    // ----- 1. start: dev setup with LEZ, all six steps read back ------------------------------
    p.ok("start", json!({}), Duration::from_secs(30));
    let mut steps_at: Vec<(String, f64)> = Vec::new();
    let t0 = clock.t0;
    let s = p.wait_state("the stack running with LEZ ready", Duration::from_secs(25 * 60), |s| {
        let step = s["lez"]["setup"]["step"].as_str().unwrap_or("").to_string();
        if !step.is_empty() && steps_at.last().map(|(l, _)| l != &step).unwrap_or(true) {
            steps_at.push((step, t0.elapsed().as_secs_f64()));
        }
        s["stack"]["phase"] == json!("running") && s["lez"]["ready"] == json!(true)
    });
    eprintln!("[e2e] setup steps as the state showed them: {steps_at:?}");
    let lez = &s["lez"];
    assert_eq!(s["mode"], json!("dev"));
    // The run's base is the one setup.json recorded (and the LEZ ports).
    let setup = read_json(&c.data.join("dev/setup.json"));
    assert_eq!(setup["port_base"], json!(c.base), "setup.json's port base");
    let dep = read_json(&c.data.join("dev/lez/dev/deployment.json"));
    assert_eq!(dep["port"], json!(c.base + 40), "the dev LEZ sequencer's port is B+40");
    // Not an acceptance check: the state's own port_base (`APP` 4).
    if s["port_base"] != json!(c.base) {
        findings.push(format!("state.port_base is {} while the run uses base {}", s["port_base"], c.base));
    }
    assert_eq!(lez["deployment"], json!("dev"));
    assert_eq!(lez["sequencer"], json!("ok"));
    assert_eq!(lez["started_here"], json!(true));
    assert_eq!(lez["block_interval"], json!("2s"));
    assert!(is_hex64(&lez["zone_id"]), "zone_id {}", lez["zone_id"]);
    assert!(lez["programs"]["attest"].as_str().is_some_and(|s| !s.is_empty()), "programs {}", lez["programs"]);
    assert!(lez["programs"]["consumer"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(lez["accounts"]["admin"].as_str().is_some_and(|s| !s.is_empty()), "accounts {}", lez["accounts"]);
    assert!(lez["accounts"]["relayer"].as_str().is_some_and(|s| !s.is_empty()));
    assert_eq!(lez["setup"]["phase"], json!("done"), "setup {}", lez["setup"]);
    assert!(is_hex64(&lez["set"]["observer_set_id"]), "set {}", lez["set"]);
    assert_eq!((&lez["set"]["registered"], &lez["set"]["allowed"], &lez["set"]["in_consumer"]), (&json!(true), &json!(true), &json!(true)));
    assert_eq!(lez["app_paused"], json!(false));
    assert_eq!(lez["consumer"]["configured"], json!(true), "consumer {}", lez["consumer"]);
    assert_eq!(lez["consumer"]["paused"], json!(false));
    assert_eq!(lez["consumer"]["min_threshold"], json!(3));
    assert_eq!(lez["consumer"]["max_amount_atomic"], json!("10000000000000"));
    assert_eq!(lez["ready"], json!(true));
    // Every step read back: pilot-state.json's setup progress, and show's
    // evidence in the dev deployment's own folder.
    let ps = read_json(&c.data.join("dev/pilot-state.json"));
    let done: Vec<&str> = ps["lez_setup"]["done"].as_array().map(|l| l.iter().filter_map(|s| s.as_str()).collect()).unwrap_or_default();
    for step in SETUP_STEPS {
        assert!(done.contains(&step), "setup step {step} is not recorded as read back: {done:?}");
    }
    assert_eq!(ps["lez_setup"]["failed"], Value::Null, "a setup step is recorded as failed");
    let mut shows: Vec<String> = fs::read_dir(c.data.join("dev/lez/dev/evidence"))
        .map(|r| r.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect())
        .unwrap_or_default();
    shows.retain(|n| n.starts_with("show-") && n.ends_with(".json"));
    shows.sort();
    assert_eq!(shows.len(), 1, "setup's show runs once: {shows:?}");
    // Each step's readback, as the admin tool's `show` read it from LEZ.
    let show = read_json(&c.data.join("dev/lez/dev/evidence").join(&shows[0]));
    let set_id = lez["set"]["observer_set_id"].as_str().unwrap().to_string();
    let has = |v: &Value, x: &str| v.as_array().is_some_and(|l| l.iter().any(|e| e == x));
    assert_eq!((show["stage"].as_str(), show["sequencer"]["sequencer"].as_str()), (Some("ok"), Some("ok")), "show");
    // init
    assert_eq!((show["kind"].as_str(), show["policy"].as_str()), (Some("app-dev"), Some("development")), "init: kind, policy");
    assert_eq!(show["init_complete"], json!(true), "init: init_complete");
    assert_eq!(show["port"], json!((c.base + 40).to_string()), "init: port B+40");
    assert_eq!(show["block_interval"], json!("2s"), "init: block interval");
    assert_eq!(show["published_test_accounts_sweep"]["complete"], json!(true), "init: the test accounts' sweep");
    assert_eq!(show["relayer_funding"]["amount"], json!("1000000000000"), "init: the relayer's funding");
    // install-programs and deploy: both headers read back immutable, with
    // the prebuilt guests' image ids.
    for prog in ["attest", "consumer"] {
        let built = &show["programs"][prog]["image_id"];
        assert!(is_hex64(built), "install-programs: {prog} image id");
        let h = &show["records"]["headers"][prog];
        assert_eq!((&h["image_id"], &h["immutable"]), (built, &json!(true)), "deploy: {prog}'s header");
    }
    // register-set, allow-set, consumer-config, consumer-unpause.
    assert_eq!(show["records"]["sets"][&set_id]["threshold"], json!(3), "register-set: SET of the dev set");
    assert!(has(&show["records"]["app"]["sets"], &set_id), "allow-set: APP lists the set");
    assert_eq!(show["records"]["app"]["paused"], json!(false), "APP is not paused");
    let cfg_rec = &show["records"]["cfg"];
    assert!(has(&cfg_rec["allowed_sets"], &set_id), "consumer-config: CFG allows the set");
    assert_eq!((&cfg_rec["min_threshold"], &cfg_rec["max_amount_atomic"]), (&json!(3), &json!("10000000000000")), "consumer-config");
    assert_eq!(cfg_rec["paused"], json!(false), "consumer-unpause: CFG is not paused");
    assert_eq!(lez["zone_id"], show["zone_id"], "the state's zone is the deployment's");
    assert_eq!(dep["app_dev"], json!(true), "the dev deployment is not kind app-dev");
    assert!(p.saw_children && !p.pgids.is_empty(), "no children event with the stack running");
    let height0: u64 = s["stack"]["chain"]["height"].as_str().and_then(|h| h.parse().ok()).unwrap_or(0);
    assert!(s["stack"]["observers"].as_array().is_some_and(|o| o.len() == 5), "five observers: {}", s["stack"]["observers"]);
    assert_eq!(s["stack"]["auto_mine"], json!(true), "auto-mine is on by default in dev");
    clock.step("start: stack running, LEZ setup done (8 admin commands read back), lez.ready");

    // ----- 2. create: AGR before bootstrap; address refused before the LEZ file ------------------
    let stop_watch = Arc::new(AtomicBool::new(false));
    let (seen, watcher) = watch_create(&c, clock.t0, stop_watch.clone());
    p.ok("create", json!({"amount_atomic": AMOUNT}), Duration::from_secs(30));
    let s =
        p.wait_state("the agreement in state", Duration::from_secs(5 * 60), |s| s["agreements"].as_array().is_some_and(|l| !l.is_empty()));
    let id = s["agreements"][0]["agreement_id"].as_str().expect("an agreement id").to_string();
    assert!(is_hex64(&json!(id)));
    eprintln!("[e2e] agreement {}…", &id[..8]);
    clock.step("create: xmr-coordinator create, agreement in state");
    let s = p.wait_state("the LEZ agreement and bootstrap", Duration::from_secs(10 * 60), |s| {
        s["agreements"].as_array().into_iter().flatten().any(|a| {
            a["agreement_id"] == json!(id)
                && matches!(a["lez"]["agreement"]["stage"].as_str(), Some("applied" | "already_applied"))
                && AFTER_BOOTSTRAP.contains(&a["stage"].as_str().unwrap_or(""))
        })
    });
    let a = s["agreements"].as_array().unwrap().iter().find(|a| a["agreement_id"] == json!(id)).unwrap().clone();
    let agr = &a["lez"]["agreement"];
    assert!(agr["block"].as_str().is_some_and(|b| b.parse::<u64>().is_ok()), "LEZ agreement block {agr}");
    assert_eq!(agr["created_at_lez_height"], agr["block"], "created_at_lez_height {agr}");
    // The watcher's view of the order on disk.
    let t_end = Instant::now() + Duration::from_secs(30);
    while !watcher.is_finished() && Instant::now() < t_end {
        p.pump(Duration::from_millis(100));
    }
    stop_watch.store(true, Ordering::SeqCst);
    watcher.join().expect("the create watcher");
    let seen = std::mem::take(&mut *seen.lock().unwrap());
    eprintln!(
        "[e2e] create on disk: record at {:?} s, lez-agreement.json at {:?} s, bootstrap at {:?} s, address check {:?}",
        seen.record_at, seen.lez_file_at, seen.bootstrap_at, seen.address
    );
    assert_eq!(seen.id.as_deref(), Some(id.as_str()), "the watcher saw another agreement");
    let (lez_at, boot_at) =
        (seen.lez_file_at.expect("lez-agreement.json appeared"), seen.bootstrap_at.expect("bootstrap filled in the record"));
    assert!(lez_at <= boot_at, "bootstrap ({boot_at:.2} s) before lez-agreement.json ({lez_at:.2} s)");
    let lez_file = c.data.join("dev/coordinator/agreements").join(&id).join("lez-agreement.json");
    let record = c.data.join("dev/coordinator/agreements").join(&id).join("agreement.json");
    let mtime = |p: &Path| fs::metadata(p).and_then(|m| m.modified()).expect("mtime");
    assert!(mtime(&lez_file) <= mtime(&record), "agreement.json was last written before lez-agreement.json");
    match seen.address {
        Some((code, names_lez, file_after)) => {
            assert!(!file_after || code != 0, "address ran while the file appeared; the check is inconclusive (rerun)");
            assert_ne!(code, 0, "xmr-coordinator address succeeded before lez-agreement.json existed");
            assert!(names_lez, "the address refusal does not name the missing LEZ agreement");
        }
        None => panic!("lez-agreement.json existed before the watcher saw the record; the address check did not run (rerun)"),
    }
    let ps = read_json(&c.data.join("dev/pilot-state.json"));
    let entry = ps["agreements"].as_array().into_iter().flatten().find(|e| e.to_string().contains(&id)).cloned().unwrap_or(Value::Null);
    assert_eq!(entry["lez_agreement_checked"], json!(true), "pilot-state.json lacks lez_agreement_checked");
    clock.step("create: AGR read back (create-agreement), file check, bootstrap");

    // ----- 3. pay, auto-mine, attested, package verified ------------------------------------------
    p.ok("pay", json!({"agreement_id": id}), Duration::from_secs(30));
    let again = p.cmd("pay", json!({"agreement_id": id}), Duration::from_secs(30));
    assert_eq!(again["ok"], json!(false), "a second pay was accepted");
    let s = p.wait_state("the payment sent", Duration::from_secs(5 * 60), |s| {
        s["agreements"].as_array().into_iter().flatten().any(|a| a["agreement_id"] == json!(id) && a["pay"]["state"] == json!("sent"))
    });
    let a = s["agreements"].as_array().unwrap().iter().find(|a| a["agreement_id"] == json!(id)).unwrap().clone();
    assert!(is_hex64(&a["pay"]["txid"]), "pay txid {}", a["pay"]);
    clock.step("pay: intent, transfer, relay (pay.state sent)");
    let s = p.wait_state("attested with a verified package", Duration::from_secs(15 * 60), |s| {
        s["agreements"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|a| a["agreement_id"] == json!(id) && a["stage"] == json!("attested") && a["package"]["verified"] == json!(true))
    });
    let a = s["agreements"].as_array().unwrap().iter().find(|a| a["agreement_id"] == json!(id)).unwrap().clone();
    let pkg = &a["package"];
    assert!(pkg["approvals"].as_u64().is_some_and(|n| n >= 3), "approvals {pkg}");
    assert!(is_hex64(&pkg["statement_hash"]), "statement hash {pkg}");
    let statement_hash = pkg["statement_hash"].as_str().unwrap().to_string();
    let height1: u64 = s["stack"]["chain"]["height"].as_str().and_then(|h| h.parse().ok()).unwrap_or(0);
    let k = a["k"].as_u64().unwrap_or(10);
    // The test never sends `mine`: the k confirmations the observers
    // counted came from auto-mine. (The state's height is polled on its own
    // and may lag the observers by a block or two, so it is only checked to
    // have grown.)
    assert!(a["confirmations"].as_u64().is_some_and(|n| n >= k), "confirmations {} of k = {k}", a["confirmations"]);
    assert!(height1 > height0, "auto-mine: the chain did not grow ({height0} to {height1})");
    eprintln!("[e2e] auto-mine: chain height {height0} -> {height1}, {} confirmations (k = {k})", a["confirmations"]);
    assert!(c.data.join("dev/coordinator/agreements").join(&id).join("attestation.json").is_file(), "no attestation.json");
    clock.step("auto-mine to k confirmations, attested, package verified");

    // ----- 4. publish, then again -----------------------------------------------------------------
    let tx_log = c.data.join("dev/lez/dev/tx-log.jsonl");
    assert_eq!(sends(&tx_log, "Publish", &id), (0, 0), "a publish was sent before lez_publish");
    p.ok("lez_publish", json!({"agreement_id": id}), Duration::from_secs(30));
    let s = p.wait_state("published", Duration::from_secs(10 * 60), |s| {
        s["agreements"].as_array().into_iter().flatten().any(|a| {
            a["agreement_id"] == json!(id)
                && a["lez"]["publish"]["stage"] == json!("published")
                && a["lez"]["publish"]["running"] == json!(false)
        })
    });
    let a = s["agreements"].as_array().unwrap().iter().find(|a| a["agreement_id"] == json!(id)).unwrap().clone();
    let pb = a["lez"]["publish"].clone();
    eprintln!("[e2e] publish: {pb}");
    assert!(is_hex64(&pb["tx"]), "publish tx {pb}");
    assert!(pb["block"].as_str().is_some_and(|b| b.parse::<u64>().is_ok()), "publish block {pb}");
    assert!(pb["fee"].as_str().is_some_and(|f| f.parse::<u64>().is_ok_and(|f| f > 0)), "publish fee {pb}");
    assert_eq!(pb["can_send"], json!(false));
    assert!(pb["shown_as"].as_str().is_some_and(|t| t.starts_with("accepted by LEZ")), "shown_as {}", pb["shown_as"]);
    let published = sends(&tx_log, "Publish", &id);
    assert_eq!(published.0, 1, "publish sent one transaction (distinct hashes, submitted lines: {published:?})");
    clock.step("lez_publish: published (one transaction)");
    let r = p.cmd("lez_publish", json!({"agreement_id": id}), Duration::from_secs(30));
    assert_eq!(r["ok"], json!(false), "the pilot accepted a second lez_publish of a published package");
    assert!(r["error"].as_str().is_some_and(|e| e.contains("cannot be sent again")), "second lez_publish: {}", r["error"]);
    let (code, out) = relayer_by_hand(&c, "publish", &id);
    eprintln!("[e2e] publish again by hand: exit {code}, {out}");
    assert_eq!((code, out["stage"].as_str()), (0, Some("already_published")), "publish again");
    assert_eq!(sends(&tx_log, "Publish", &id), published, "publish again sent a transaction");
    let l = p.ok("lez_status", json!({"agreement_id": id}), Duration::from_secs(60));
    eprintln!("[e2e] lez_status after publish again: publish {}", l["publish"]);
    assert!(matches!(l["publish"]["stage"].as_str(), Some("published" | "already_published")), "publish after status: {}", l["publish"]);
    assert_eq!(l["publish"]["tx"], pb["tx"], "the send's tx was not kept");
    clock.step("publish again: pilot refuses, relayer already_published, nothing sent");

    // ----- 5. consume, then again -----------------------------------------------------------------
    assert_eq!(sends(&tx_log, "Consume", &id), (0, 0), "a consume was sent before lez_consume");
    p.ok("lez_consume", json!({"agreement_id": id}), Duration::from_secs(30));
    let s = p.wait_state("consumed", Duration::from_secs(10 * 60), |s| {
        s["agreements"].as_array().into_iter().flatten().any(|a| {
            a["agreement_id"] == json!(id)
                && a["lez"]["consume"]["stage"] == json!("consumed")
                && a["lez"]["consume"]["running"] == json!(false)
        })
    });
    let a = s["agreements"].as_array().unwrap().iter().find(|a| a["agreement_id"] == json!(id)).unwrap().clone();
    let cs = a["lez"]["consume"].clone();
    eprintln!("[e2e] consume: {cs}");
    assert!(is_hex64(&cs["tx"]), "consume tx {cs}");
    assert_eq!(cs["can_send"], json!(false));
    let act = &cs["act"];
    assert!(is_hex64(&act["action_reference"]), "act {act}");
    assert_eq!(act["statement_hash"], json!(statement_hash), "act's statement hash");
    assert_eq!(act["beneficiary"], s["lez"]["accounts"]["admin"], "the beneficiary is the admin account");
    assert!(act["completed_at_lez_height"].as_str().is_some_and(|h| h.parse::<u64>().is_ok()), "act {act}");
    let consumed = sends(&tx_log, "Consume", &id);
    assert_eq!(consumed.0, 1, "consume sent one transaction (distinct hashes, submitted lines: {consumed:?})");
    clock.step("lez_consume: consumed, act filled in (one transaction)");
    let r = p.cmd("lez_consume", json!({"agreement_id": id}), Duration::from_secs(30));
    assert_eq!(r["ok"], json!(false), "the pilot accepted a second lez_consume");
    assert!(r["error"].as_str().is_some_and(|e| e.contains("cannot be sent again")), "second lez_consume: {}", r["error"]);
    let (code, out) = relayer_by_hand(&c, "consume", &id);
    eprintln!("[e2e] consume again by hand: exit {code}, {out}");
    assert_eq!((code, out["stage"].as_str()), (0, Some("already_consumed")), "consume again");
    assert_eq!(sends(&tx_log, "Consume", &id), consumed, "consume again sent a transaction");
    clock.step("consume again: pilot refuses, relayer already_consumed, nothing sent");

    // ----- 6. lez_status, stop, shutdown ----------------------------------------------------------
    let l = p.ok("lez_status", json!({"agreement_id": id}), Duration::from_secs(60));
    eprintln!("[e2e] lez_status (agreement): consume {}", l["consume"]);
    assert!(matches!(l["consume"]["stage"].as_str(), Some("consumed" | "already_consumed")), "consume after status: {}", l["consume"]);
    assert_eq!(l["consume"]["act"]["statement_hash"], json!(statement_hash), "act after status");
    assert_eq!(l["consume"]["tx"], cs["tx"], "the consume's tx was not kept");
    assert!(matches!(l["publish"]["stage"].as_str(), Some("published" | "already_published")));
    let d = p.ok("lez_status", json!({}), Duration::from_secs(60));
    eprintln!(
        "[e2e] lez_status (deployment): sequencer {}, height {}, consumer {}, relayer balance {}",
        d["sequencer"], d["height"], d["consumer"], d["accounts"]["relayer_balance"]
    );
    assert_eq!(d["sequencer"], json!("ok"));
    assert_eq!(d["ready"], json!(true));
    assert!(
        d["accounts"]["relayer_balance"].as_str().is_some_and(|b| b.parse::<u128>().is_ok_and(|b| b < 1_000_000_000_000)),
        "the relayer paid fees"
    );
    clock.step("lez_status: agreement and deployment");

    p.ok("stop", json!({}), Duration::from_secs(30));
    let s = p.wait_state("stopped", Duration::from_secs(60), |s| s["stack"]["phase"] == json!("stopped"));
    // Not an acceptance check: the state's LEZ part after a stop (the
    // sequencer is gone; `APP` 4 says `down`, and `ready` needs `ok`).
    if s["lez"]["sequencer"] == json!("ok") || s["lez"]["ready"] == json!(true) {
        findings.push(format!(
            "after stop the state still shows lez.sequencer {} and lez.ready {} (started_here {})",
            s["lez"]["sequencer"], s["lez"]["ready"], s["lez"]["started_here"]
        ));
    }
    let (lsof, open) = listeners(c.base);
    assert!(open.is_empty(), "after stop, ports still accept connections: {open:?}\n{lsof}");
    assert!(p.pgids.is_empty(), "after stop the children list is not empty: {:?}", p.pgids);
    let stopped_height: u64 = s["lez"]["height"].as_str().and_then(|h| h.parse().ok()).unwrap_or(0);
    clock.step("stop: stack stopped, the block free (the dev sequencer stopped)");

    // Start again: dev is set up, so no setup step runs again; the dev
    // sequencer starts again, and the shutdown below meets a running stack
    // (the backend's tab close).
    p.ok("start", json!({}), Duration::from_secs(30));
    let s = p.wait_state("running again, with a new LEZ block read", Duration::from_secs(5 * 60), |s| {
        s["stack"]["phase"] == json!("running")
            && s["lez"]["ready"] == json!(true)
            && s["lez"]["sequencer"] == json!("ok")
            && s["lez"]["height"].as_str().and_then(|h| h.parse::<u64>().ok()).is_some_and(|h| h > stopped_height)
    });
    assert_eq!(s["lez"]["started_here"], json!(true), "the dev sequencer was started by the pilot");
    assert_eq!(s["lez"]["setup"]["phase"], json!("done"));
    let mut shows_now: Vec<String> = fs::read_dir(c.data.join("dev/lez/dev/evidence"))
        .map(|r| r.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect())
        .unwrap_or_default();
    shows_now.retain(|n| n.starts_with("show-"));
    assert_eq!(shows_now.len(), 1, "setup ran again on the second start: {shows_now:?}");
    let a = s["agreements"].as_array().into_iter().flatten().find(|a| a["agreement_id"] == json!(id)).cloned().unwrap_or(Value::Null);
    assert_eq!(
        (a["lez"]["publish"]["stage"].as_str(), a["lez"]["consume"]["stage"].as_str()),
        (Some("published"), Some("consumed")),
        "the agreement's LEZ steps after the restart"
    );
    assert_eq!(a["lez"]["consume"]["act"]["statement_hash"], json!(statement_hash), "act after the restart");
    assert!(!p.pgids.is_empty(), "no children event after the second start");
    eprintln!("[e2e] running again: {} process groups, LEZ height {}", p.pgids.len(), s["lez"]["height"]);
    clock.step("start again: no setup step rerun, the dev sequencer restarted, LEZ ready");

    let t = Instant::now();
    let r = p.ok("shutdown", json!({}), Duration::from_secs(30));
    assert_eq!(r, json!({}));
    let code = p.wait_exit(Duration::from_secs(15));
    let took = t.elapsed().as_secs_f64();
    assert_eq!(code, Some(0), "the pilot's exit after shutdown");
    // `APP` 2: one 6 s budget, SIGKILL at 6.5 s; the backend waits 8 s.
    assert!(took < 8.0, "shutdown with a running stack took {took:.2} s; the backend waits 8 s");
    eprintln!("[e2e] shutdown with the stack running: exit 0 after {took:.2} s");
    clock.step("shutdown with the stack running: reply {} and exit 0");

    // ----- 7. nothing left --------------------------------------------------------------------------
    thread::sleep(Duration::from_millis(500));
    let (lsof, open) = listeners(c.base);
    assert!(lsof.is_empty() && open.is_empty(), "something listens on {}-{} after shutdown: {open:?}\n{lsof}", c.base, c.base + 99);
    let left = run_processes(&c);
    assert!(left.is_empty(), "processes of the run are left: {left:?}");
    // Every process group the pilot ever reported is empty (signal 0 only
    // checks; nothing is sent).
    let own = p.child.id() as i32;
    let alive: Vec<i32> =
        std::iter::once(own).chain(p.all_pgids.iter().copied()).filter(|g| *g > 1 && unsafe { libc::killpg(*g, 0) } == 0).collect();
    assert!(alive.is_empty(), "reported process groups still have processes: {alive:?}");
    eprintln!("[e2e] the pilot's own group and {} reported groups are empty; no process names the data folder", p.all_pgids.len());
    if c.resources.is_none() {
        // Alpha mode only: the installed app has no alpha folder.
        let changed = run_changes(&c);
        assert!(changed.is_empty(), "files under run/ changed during the run: {changed:?}");
        assert!(!c.alpha.join("target").exists() || mtime(&c.alpha.join("target")) < mtime(&c.marker), "alpha/target was written");
    }
    clock.step(if c.resources.is_none() { "afterwards: block free, no process of the run, run/ unchanged" } else { "afterwards: block free, no process of the run" });

    assert!(p.violations.is_empty(), "protocol or order violations: {:?}", p.violations);
    assert!(p.leaks.is_empty(), "absolute paths on stdout: {:?}", p.leaks);
    let errors: Vec<&(String, String)> = p.notices.iter().filter(|(l, _)| l == "error").collect();
    assert!(errors.is_empty(), "error notices: {errors:?}");
    for f in &findings {
        eprintln!("[e2e] FINDING (not an acceptance check): {f}");
    }
    eprintln!("\n[e2e] passed; timings:\n{}", clock.table());
}
