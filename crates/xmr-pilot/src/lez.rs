//! Running `xmr-lez-relayer` and `xmr-lez-admin`: stdio, environment,
//! timeouts and lock-busy; mapping their exit codes and JSON to stages,
//! `can_send` and `shown_as` (`APP` sections 2 and 4, `LEZ` 7.3 to 7.6 and
//! 8.4).
//!
//! Task P03 (phase E, 12 December). Three parts:
//!
//! - **Running a tool** ([`spawn`], [`run`], [`run_with_lock_retry`]): stdin
//!   is `/dev/null`; stdout is piped, kept in memory for parsing and never
//!   logged; stderr goes to a 0600 file or is dropped; the environment is
//!   cleared and holds only the tool's allowed variables ([`ToolEnv`]); the
//!   tool leads its own process group, which a timeout kills. An exit caused
//!   only by a busy wallet-home lock is run again and is not counted as a
//!   try.
//! - **Mapping a run** ([`parse_reply`], [`apply_run`], [`apply_create`]):
//!   a `publish`, `consume` or `create-agreement` reply becomes the step's
//!   stage, `can_send`, `shown_as` and the next thing to do ([`Next`]).
//!   `shown_as` always comes from the pilot's own copy of the 7.5 table
//!   (`wording::lez_shown_as`); a tool's `shown_as`, `detail`, `evidence` or
//!   paths are never copied.
//! - **Trusting `status`** ([`parse_status`], [`apply_status`]): `published`
//!   counts only with the verified package's statement hash in `VP`, and
//!   `consumed` only with it in `USED` and `ACT`.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::protocol::Mode;
use crate::state::{ActView, AgreementLez, Alert, LezAgreementStep, LezStage, LezStep};
use crate::wording::{self, LezSide};

/// The app id every LEZ command of the pilot names (`APP` section 4).
pub const APP_ID: &str = "xmr-attestation-pilot-alpha";

// ----- timeouts ----------------------------------------------------------------

/// `--wait-blocks` (`APP` section 2): 20 on stagenet; dev passes nothing and
/// gets the tools' default.
pub fn wait_blocks(mode: Mode) -> Option<u32> {
    match mode {
        Mode::Dev => None,
        Mode::Stagenet => Some(20),
    }
}

/// The tools' own default `--wait-blocks`.
pub const DEFAULT_WAIT_BLOCKS: u32 = 60;

/// The LEZ block interval: dev 2 s, stagenet 15 s.
pub fn block_interval(mode: Mode) -> Duration {
    match mode {
        Mode::Dev => Duration::from_secs(2),
        Mode::Stagenet => Duration::from_secs(15),
    }
}

/// A relayer or admin command's limit with the mode's own block interval:
/// `(wait_blocks + 10) × block interval + 60 s`.
pub fn tool_timeout(mode: Mode) -> Duration {
    tool_timeout_at(wait_blocks(mode), block_interval(mode))
}

/// A command's limit on a chain whose blocks come every `interval`:
/// `(wait_blocks + 10) × interval + 60 s`, the tools' default wait (60
/// blocks) when `wait_blocks` is `None`. Review-feasibility L3 (X02): LEZ
/// setup takes the interval from the deployment itself
/// ([`block_interval_of`]), so a 15 s chain never runs on dev's 2 s limits.
pub fn tool_timeout_at(wait_blocks: Option<u32>, interval: Duration) -> Duration {
    let blocks = wait_blocks.unwrap_or(DEFAULT_WAIT_BLOCKS).saturating_add(10);
    interval.saturating_mul(blocks).saturating_add(Duration::from_secs(60))
}

/// The longest block interval the pilot accepts from a deployment file.
pub const MAX_BLOCK_INTERVAL: Duration = Duration::from_secs(3600);

/// `--block-interval`'s form as `deployment.json` records it: digits and a
/// unit, `ms`, `s` or `m` (`"2s"`, `"15s"`, `"500ms"`); between 1 ms and
/// [`MAX_BLOCK_INTERVAL`]. Anything else is `None`.
pub fn parse_interval(text: &str) -> Option<Duration> {
    let split = text.find(|c: char| !c.is_ascii_digit())?;
    let (digits, unit) = text.split_at(split);
    if digits.is_empty() || digits.len() > 9 {
        return None;
    }
    let n: u64 = digits.parse().ok()?;
    let d = match unit {
        "ms" => Duration::from_millis(n),
        "s" => Duration::from_secs(n),
        "m" => Duration::from_secs(n.checked_mul(60)?),
        _ => return None,
    };
    (d >= Duration::from_millis(1) && d <= MAX_BLOCK_INTERVAL).then_some(d)
}

/// The block interval a LEZ deployment recorded at `init`
/// (`<dep_dir>/deployment.json`, `"block_interval"`); `None` when the file,
/// the field or its form cannot be read.
pub fn block_interval_of(dep_dir: &Path) -> Option<Duration> {
    let text = fs::read_to_string(dep_dir.join("deployment.json")).ok()?;
    let v: Value = serde_json::from_str(&text).ok()?;
    parse_interval(v["block_interval"].as_str()?)
}

/// How often an exit-1 `error` run is tried in all before the step gives up
/// (`APP` section 4: "at most 3 times").
pub const MAX_ERROR_TRIES: u32 = 3;

/// How often a `dropped` transaction is sent again before the step waits for
/// the operator.
pub const MAX_RESENDS: u32 = 3;

// ----- command lines -------------------------------------------------------------

fn os(s: &str) -> OsString {
    OsString::from(s)
}

fn relayer_common(dep_dir: &Path, mode: Mode) -> Vec<OsString> {
    let mut v = vec![os("--deployment"), dep_dir.as_os_str().to_owned()];
    if let Some(n) = wait_blocks(mode) {
        v.push(os("--wait-blocks"));
        v.push(os(&n.to_string()));
    }
    v
}

/// `xmr-lez-relayer --deployment <dir> [--wait-blocks 20] publish --package <attestation.json>`.
pub fn relayer_publish_args(dep_dir: &Path, package: &Path, mode: Mode) -> Vec<OsString> {
    let mut v = relayer_common(dep_dir, mode);
    v.extend([os("publish"), os("--package"), package.as_os_str().to_owned()]);
    v
}

/// `consume`, without `--action-reference` (the relayer takes
/// `AGR.action_reference`, K4).
pub fn relayer_consume_args(dep_dir: &Path, package: &Path, mode: Mode) -> Vec<OsString> {
    let mut v = relayer_common(dep_dir, mode);
    v.extend([os("consume"), os("--package"), package.as_os_str().to_owned()]);
    v
}

/// `status --app-id xmr-attestation-pilot-alpha --agreement-id <hex>`; it
/// takes no lock and sends nothing, so it takes no `--wait-blocks`.
pub fn relayer_status_args(dep_dir: &Path, agreement_id: &str) -> Vec<OsString> {
    vec![
        os("--deployment"),
        dep_dir.as_os_str().to_owned(),
        os("status"),
        os("--app-id"),
        os(APP_ID),
        os("--agreement-id"),
        os(agreement_id),
    ]
}

/// `xmr-lez-admin <command> --deployment <name> [--root <root>] <rest>`.
pub fn admin_args(command: &str, deployment: &str, root: Option<&Path>, rest: &[OsString]) -> Vec<OsString> {
    let mut v = vec![os(command), os("--deployment"), os(deployment)];
    if let Some(r) = root {
        v.push(os("--root"));
        v.push(r.as_os_str().to_owned());
    }
    v.extend(rest.iter().cloned());
    v
}

/// The create order's step 3: no `--beneficiary`, so the beneficiary is the
/// admin account.
pub fn admin_create_agreement_args(deployment: &str, root: Option<&Path>, coordinator: &Path, agreement_id: &str) -> Vec<OsString> {
    admin_args(
        "create-agreement",
        deployment,
        root,
        &[os("--coordinator-data"), coordinator.as_os_str().to_owned(), os("--agreement"), os(agreement_id)],
    )
}

/// Why the pilot pauses consumption (`APP` section 4, reorg and
/// equivocation rule).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PauseWhy {
    SuspectReorg,
    Equivocation,
}

/// `consumer-pause --app-id … --reason "<SUSPECT_REORG|EQUIVOCATION> <first
/// 16 hex digits of the agreement id>"`.
pub fn admin_consumer_pause_args(deployment: &str, root: Option<&Path>, why: PauseWhy, agreement_id: &str) -> Vec<OsString> {
    let word = match why {
        PauseWhy::SuspectReorg => "SUSPECT_REORG",
        PauseWhy::Equivocation => "EQUIVOCATION",
    };
    let short: String = agreement_id.chars().take(16).collect();
    admin_args("consumer-pause", deployment, root, &[os("--app-id"), os(APP_ID), os("--reason"), os(&format!("{word} {short}"))])
}

// ----- running a tool --------------------------------------------------------------

/// Which CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tool {
    Relayer,
    Admin,
}

/// The relayer's environment: `PATH`, `HOME` (its wallet driver reads it)
/// and `TMPDIR`.
pub const RELAYER_ENV: [&str; 3] = ["PATH", "HOME", "TMPDIR"];
/// The admin tool's: the same three (X02, design 2.3, 3.6 and 5.1 section
/// 2). With `install-programs` there is no guest build, so no
/// `CARGO_HOME`; the pilot's chains are app kinds with `--root`, so no
/// `XMR_ALPHA_DIR`; and each chain runs from the binaries `init
/// --copy-binaries` recorded, so no `LEZ_BIN_DIR` that could point a
/// command elsewhere (D12).
pub const ADMIN_ENV: [&str; 3] = ["PATH", "HOME", "TMPDIR"];

impl Tool {
    pub fn program_name(self) -> &'static str {
        match self {
            Tool::Relayer => "xmr-lez-relayer",
            Tool::Admin => "xmr-lez-admin",
        }
    }

    pub fn allowed_env(self) -> &'static [&'static str] {
        match self {
            Tool::Relayer => &RELAYER_ENV,
            Tool::Admin => &ADMIN_ENV,
        }
    }
}

/// A child's whole environment: only the tool's allowed variables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolEnv {
    tool: Tool,
    vars: BTreeMap<String, String>,
}

impl ToolEnv {
    /// From `pairs`, keeping only the tool's allowed names; the rest are
    /// dropped.
    pub fn new<I, K, V>(tool: Tool, pairs: I) -> ToolEnv
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let allowed = tool.allowed_env();
        let vars = pairs.into_iter().map(|(k, v)| (k.into(), v.into())).filter(|(k, _)| allowed.contains(&k.as_str())).collect();
        ToolEnv { tool, vars }
    }

    /// The allowed variables of this process's own environment.
    pub fn from_process(tool: Tool) -> ToolEnv {
        ToolEnv::new(tool, std::env::vars())
    }

    /// Sets an allowed variable; a name the tool may not get is refused.
    pub fn set(&mut self, name: &str, value: impl Into<String>) -> Result<(), String> {
        if !self.tool.allowed_env().contains(&name) {
            return Err(format!("{name} is not passed to {}", self.tool.program_name()));
        }
        self.vars.insert(name.to_owned(), value.into());
        Ok(())
    }

    /// Puts `dir` first on `PATH` (the admin tool runs build.sh with the
    /// resolved `cargo`'s folder first, `APP` section 3).
    pub fn path_first(&mut self, dir: &Path) {
        let dir = dir.to_string_lossy().into_owned();
        let path = match self.vars.get("PATH") {
            Some(p) if !p.is_empty() => format!("{dir}:{p}"),
            _ => dir,
        };
        self.vars.insert("PATH".into(), path);
    }

    pub fn vars(&self) -> &BTreeMap<String, String> {
        &self.vars
    }
}

/// One run of a tool.
#[derive(Debug, Clone)]
pub struct ToolCommand {
    pub tool: Tool,
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub env: ToolEnv,
    pub timeout: Duration,
    /// The 0600 log for its stderr (under `<data>/<mode>/secrets/logs/`);
    /// `None` drops it.
    pub stderr_log: Option<PathBuf>,
}

impl ToolCommand {
    /// The tool in `programs` (the alpha folder's `target/release`, or
    /// `XMR_PILOT_PROGRAMS`).
    pub fn new(tool: Tool, programs: &Path, args: Vec<OsString>, env: ToolEnv, timeout: Duration) -> ToolCommand {
        ToolCommand { tool, program: programs.join(tool.program_name()), args, env, timeout, stderr_log: None }
    }

    pub fn stderr_to(mut self, log: PathBuf) -> ToolCommand {
        self.stderr_log = Some(log);
        self
    }
}

/// The most stdout kept; the tools print one object of a few KiB.
const STDOUT_CAP: usize = 4 << 20;

/// What a run left. `stdout` is parsed and never logged, so `Debug` shows
/// only its length.
pub struct RunOutput {
    /// `None` when a signal ended it (a timeout's kill included).
    pub exit: Option<i32>,
    pub timed_out: bool,
    pub pgid: i32,
    pub elapsed: Duration,
    stdout: String,
}

impl RunOutput {
    /// For parsing only: never log it, never put it in state, a notice or an
    /// error reply (for `xmr-coordinator address` it is the address).
    pub fn stdout(&self) -> &str {
        &self.stdout
    }
}

impl fmt::Debug for RunOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunOutput")
            .field("exit", &self.exit)
            .field("timed_out", &self.timed_out)
            .field("pgid", &self.pgid)
            .field("elapsed", &self.elapsed)
            .field("stdout_bytes", &self.stdout.len())
            .finish()
    }
}

/// Opens (or creates) the stderr log 0600, its folder 0700.
fn stderr_file(path: &Path) -> io::Result<File> {
    if let Some(dir) = path.parent() {
        if !dir.exists() {
            fs::create_dir_all(dir)?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
    }
    let f = OpenOptions::new().create(true).append(true).mode(0o600).open(path)?;
    f.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(f)
}

/// A tool that is running. Its process group id is its pid.
pub struct Running {
    child: Child,
    pgid: i32,
    started: Instant,
    timeout: Duration,
    stdout: mpsc::Receiver<Vec<u8>>,
}

/// Starts the tool: stdin `/dev/null`, stdout piped, stderr to its 0600
/// log or dropped, a cleared environment with only [`ToolEnv`]'s variables,
/// in its own process group.
pub fn spawn(cmd: &ToolCommand) -> io::Result<Running> {
    let stderr = match &cmd.stderr_log {
        Some(p) => Stdio::from(stderr_file(p)?),
        None => Stdio::null(),
    };
    let mut c = Command::new(&cmd.program);
    c.args(&cmd.args).env_clear().envs(cmd.env.vars()).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(stderr);
    let mut child = crate::procs::spawn_in_own_group(&mut c)?;
    let pgid = i32::try_from(child.id()).map_err(|_| io::Error::other("pid out of range"))?;
    let mut out = child.stdout.take().ok_or_else(|| io::Error::other("no stdout pipe"))?;
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut kept = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match out.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let room = STDOUT_CAP.saturating_sub(kept.len());
                    kept.extend_from_slice(&buf[..n.min(room)]);
                }
            }
        }
        let _ = tx.send(kept);
    });
    Ok(Running { child, pgid, started: Instant::now(), timeout: cmd.timeout, stdout: rx })
}

impl Running {
    /// The process group to report in a `children` event or to kill at
    /// shutdown.
    pub fn pgid(&self) -> i32 {
        self.pgid
    }

    /// SIGKILL to the whole group (shutdown, or a timeout): the tool and
    /// what it started (its `wallet`). Called only before the leader is
    /// reaped, so the group id cannot have been reused.
    pub fn kill_group(&mut self) {
        crate::procs::killpg(self.pgid, libc::SIGKILL);
    }

    /// Waits for the exit, killing the group at the timeout.
    pub fn wait(mut self) -> RunOutput {
        let mut timed_out = false;
        let status = loop {
            match self.child.try_wait() {
                Ok(Some(s)) => break Some(s),
                Ok(None) => {}
                Err(_) => break None,
            }
            if self.started.elapsed() >= self.timeout {
                timed_out = true;
                self.kill_group();
                break self.child.wait().ok();
            }
            thread::sleep(Duration::from_millis(20));
        };
        // A grandchild outside the group could hold the pipe open: wait for
        // the reader a short while only.
        let bytes = self.stdout.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
        RunOutput {
            exit: status.and_then(|s| s.code()),
            timed_out,
            pgid: self.pgid,
            elapsed: self.started.elapsed(),
            stdout: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }
}

/// Runs the tool to its end or its timeout.
pub fn run(cmd: &ToolCommand) -> io::Result<RunOutput> {
    Ok(spawn(cmd)?.wait())
}

/// The text of `xmr-lez-client`'s `LockError::Busy` ("another process holds
/// <lock>; one wallet run per wallet home"), which both tools print as an
/// exit-1 `error` `detail` when the wallet home's lock (or the ledger's)
/// stayed busy for the whole wait. It is matched, never copied.
pub const LOCK_BUSY_MARK: &str = "one wallet run per wallet home";

/// Whether a reply is only a busy lock: exit 1, stage `error`, and the
/// lock's text in `detail` (relayer) or `outcome.detail` (admin tool).
pub fn is_lock_busy(exit: Option<i32>, json: &Value) -> bool {
    if exit != Some(1) || json["stage"] != "error" {
        return false;
    }
    let busy = |d: &Value| d.as_str().is_some_and(|t| t.contains("another process holds") && t.contains(LOCK_BUSY_MARK));
    busy(&json["detail"]) || busy(&json["outcome"]["detail"])
}

/// How lock-busy exits are retried.
#[derive(Debug, Clone, Copy)]
pub struct BusyRetry {
    /// Lock-busy runs tolerated in a row before giving the busy reply back.
    pub max_busy: u32,
    pub pause: Duration,
}

impl Default for BusyRetry {
    fn default() -> Self {
        BusyRetry { max_busy: 10, pause: Duration::from_secs(2) }
    }
}

/// One counted try: the last run, its reply, and how many lock-busy runs
/// came before it (not counted as tries).
#[derive(Debug)]
pub struct Attempt {
    pub output: RunOutput,
    pub reply: ToolReply,
    pub busy_retries: u32,
}

/// Runs `cmd`; a run that ends only on a busy lock is run again after
/// `retry.pause`, up to `retry.max_busy` times, and is not counted. If the
/// lock is still busy then, the reply says so (`lock_busy`) and
/// [`apply_run`] keeps the step as it was without counting a try.
pub fn run_with_lock_retry(cmd: &ToolCommand, kind: ReplyKind, retry: BusyRetry) -> io::Result<Attempt> {
    let mut busy_retries = 0;
    loop {
        let output = run(cmd)?;
        let reply = parse_reply(kind, output.exit, output.timed_out, output.stdout());
        if reply.lock_busy && busy_retries < retry.max_busy {
            busy_retries += 1;
            thread::sleep(retry.pause);
            continue;
        }
        return Ok(Attempt { output, reply, busy_retries });
    }
}

// ----- parsing a reply ---------------------------------------------------------------

/// Which command printed a reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyKind {
    /// `xmr-lez-relayer publish`.
    Publish,
    /// `xmr-lez-relayer consume`.
    Consume,
    /// `xmr-lez-admin create-agreement`.
    CreateAgreement,
    /// Any other admin instruction (`consumer-pause`, setup steps): its
    /// stages are an admin instruction's.
    Admin,
}

impl ReplyKind {
    pub fn side(self) -> LezSide {
        match self {
            ReplyKind::Publish => LezSide::Publish,
            ReplyKind::Consume => LezSide::Consume,
            ReplyKind::CreateAgreement | ReplyKind::Admin => LezSide::Agreement,
        }
    }

    /// Whether this command can print `stage`.
    pub fn prints(self, stage: LezStage) -> bool {
        use LezStage::*;
        match stage {
            NotSubmitted => false,
            RefusedLocally | RefusedInSimulation | Submitted | Included | Reverted | Dropped | Transitional | LezError | Unknown
            | Error => true,
            Blocked => self == ReplyKind::Consume,
            Published | AlreadyPublished => self == ReplyKind::Publish,
            Consumed | AlreadyConsumed => self == ReplyKind::Consume,
            Applied | AlreadyApplied => matches!(self, ReplyKind::CreateAgreement | ReplyKind::Admin),
        }
    }
}

/// The exit status that goes with a stage (`LEZ` 7.1): 0 success, 2
/// refused, 3 open, 1 anything else. `not_submitted` is no run's stage.
pub fn exit_class(stage: LezStage) -> Option<i32> {
    use LezStage::*;
    match stage {
        NotSubmitted => None,
        Published | Consumed | AlreadyPublished | AlreadyConsumed | Applied | AlreadyApplied => Some(0),
        RefusedLocally | RefusedInSimulation | Reverted | Blocked => Some(2),
        Submitted | Included | Dropped | Transitional => Some(3),
        LezError | Unknown | Error => Some(1),
    }
}

/// A tool's reply, read field by field. Only ids, hashes, numbers, the
/// stage and code names are taken; free text is never kept, except inside
/// `json`, which is only read for records.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolReply {
    pub kind: ReplyKind,
    pub exit: Option<i32>,
    pub timed_out: bool,
    /// The stage, or `error` when the reply did not parse, named a stage
    /// this command cannot print, or disagreed with its exit status.
    pub stage: LezStage,
    /// Why the reply was taken as `error` although the tool did not say so.
    pub malformed: Option<&'static str>,
    pub code: Option<u8>,
    pub code_name: Option<String>,
    pub field: Option<String>,
    pub tx: Option<String>,
    pub block: Option<u64>,
    /// `fee.fee_base` (relayer) or `outcome.fee.fee_base` (admin tool).
    pub fee_base: Option<u64>,
    /// The tool said `sequencer: unknown` or `down`.
    pub sequencer_bad: bool,
    pub lock_busy: bool,
    pub json: Value,
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn hex64(v: &Value) -> Option<String> {
    v.as_str().filter(|s| is_hex64(s)).map(str::to_owned)
}

fn dec(v: &Value) -> Option<u64> {
    v.as_str().and_then(xmr_pilot_json::strict_json::dec_u64)
}

/// The first of `vals` that is present (not null).
fn first<'a>(vals: [&'a Value; 2]) -> &'a Value {
    vals.into_iter().find(|v| !v.is_null()).unwrap_or(&Value::Null)
}

/// Reads one reply. `exit` is `None` when a signal ended the tool.
pub fn parse_reply(kind: ReplyKind, exit: Option<i32>, timed_out: bool, stdout: &str) -> ToolReply {
    let json: Value = serde_json::from_str(stdout.trim()).unwrap_or(Value::Null);
    let mut r = ToolReply {
        kind,
        exit,
        timed_out,
        stage: LezStage::Error,
        malformed: None,
        code: None,
        code_name: None,
        field: None,
        tx: None,
        block: None,
        fee_base: None,
        sequencer_bad: false,
        lock_busy: is_lock_busy(exit, &json),
        json: Value::Null,
    };
    if timed_out {
        r.malformed = Some("timed out");
        return r;
    }
    let Some(code) = exit else {
        r.malformed = Some("ended by a signal");
        return r;
    };
    if !json.is_object() {
        r.malformed = Some("no JSON object on stdout");
        return r;
    }
    let outcome = &json["outcome"];
    let stage = json["stage"].as_str().and_then(LezStage::parse);
    match stage {
        None => r.malformed = Some("no known stage"),
        Some(s) if !kind.prints(s) => r.malformed = Some("a stage this command does not print"),
        Some(s) if exit_class(s) != Some(code) => r.malformed = Some("a stage that disagrees with the exit status"),
        Some(s) => r.stage = s,
    }
    r.sequencer_bad = matches!(json["sequencer"].as_str(), Some("unknown" | "down"));
    r.code = first([&json["code"], &outcome["code"]]).as_u64().and_then(|c| u8::try_from(c).ok());
    r.code_name = first([&json["code_name"], &outcome["code_name"]]).as_str().filter(|c| wording::is_code_name(c)).map(str::to_owned);
    r.field = json["field"].as_str().filter(|f| wording::is_field_name(f)).map(str::to_owned);
    r.tx = hex64(first([&json["tx"], &outcome["tx"]]));
    r.block = dec(first([&json["block"], &outcome["block"]]));
    r.fee_base = dec(first([&json["fee"]["fee_base"], &outcome["fee"]["fee_base"]]));
    r.json = json;
    r
}

// ----- mapping a run -----------------------------------------------------------------

/// What the pilot does after a reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    /// The request is over (exit 0, or exit 2 for publish and consume).
    Done,
    /// Exit 3: the same command again at the next LEZ block (publish,
    /// consume) or poll (create-agreement); it follows the logged hash.
    Rerun,
    /// `dropped`, with resends left: the same command again at the next
    /// block, which sends again; `resends` was counted.
    Resend,
    /// Nothing more until the operator asks again (`dropped` after 3
    /// resends; `error` after 3 tries).
    WaitForOperator,
    /// Exit 1 `unknown`: again once a poll finds the sequencer `ok`.
    RetryWhenSequencerOk,
    /// Exit 1 `error` with tries left.
    RetryError,
    /// The wallet home's lock stayed busy: again later, not a try.
    RetryLockBusy,
    /// The step (or, for create-agreement, the agreement) failed.
    Failed,
}

impl Next {
    pub fn name(self) -> &'static str {
        match self {
            Next::Done => "done",
            Next::Rerun => "rerun",
            Next::Resend => "resend",
            Next::WaitForOperator => "wait_for_operator",
            Next::RetryWhenSequencerOk => "retry_when_sequencer_ok",
            Next::RetryError => "retry_error",
            Next::RetryLockBusy => "retry_lock_busy",
            Next::Failed => "failed",
        }
    }
}

/// The outcome of applying a reply.
#[derive(Debug, Clone, PartialEq)]
pub struct Decision {
    pub next: Next,
    /// Whether this run counts as one of the step's tries (a lock-busy exit
    /// and an unknown sequencer do not).
    pub counts_as_try: bool,
    /// The step's `can_send` and `shown_as` after the reply (for
    /// create-agreement, which has neither in state, they say whether the
    /// order may still run it and how to show it).
    pub can_send: bool,
    pub shown_as: String,
    pub alert: Option<Alert>,
    /// The tool found the sequencer failing the identity check: the pilot
    /// runs its own and sets `lez.sequencer` from it.
    pub sequencer_check: bool,
    /// A publish that ended `AlreadyPublished`: a trigger of the reorg and
    /// equivocation rule.
    pub pause_trigger: bool,
    /// create-agreement only: the agreement's words (the pilot's own).
    pub words: Option<String>,
}

impl Decision {
    fn new(next: Next, can_send: bool, shown_as: String) -> Decision {
        Decision { next, counts_as_try: true, can_send, shown_as, alert: None, sequencer_check: false, pause_trigger: false, words: None }
    }
}

/// `can_send` for a refusal or reverted stage (`APP` section 4, exit 2).
pub fn refusal_can_send(stage: LezStage, code_name: Option<&str>) -> bool {
    match stage {
        LezStage::Blocked => false,
        LezStage::Reverted => true,
        _ => code_name.map_or(true, wording::lez_refusal_can_send),
    }
}

fn step_shown_as(side: LezSide, step: &LezStep, field: Option<&str>) -> String {
    wording::lez_shown_as(side, step.stage, step.block, step.code_name.as_deref(), field)
}

/// Keeps what a reply has and the step already knew: `tx`, `block` and
/// `fee` are never cleared by a reply without them (`APP` section 4).
fn take_numbers(step: &mut LezStep, r: &ToolReply) {
    if r.tx.is_some() {
        step.tx = r.tx.clone();
    }
    if r.block.is_some() {
        step.block = r.block;
    }
    if r.fee_base.is_some() {
        step.fee = r.fee_base;
    }
}

/// The record hashes of a success reply: `record.statement_hash` (publish)
/// or `records.used` and `records.act` (consume).
fn success_hashes_match(r: &ToolReply, package_hash: &str) -> bool {
    let j = &r.json;
    match r.kind {
        // fix-pilot (review-pilot L1): only the record read back from LEZ
        // counts, never the package's own echoed hash.
        ReplyKind::Publish => j["record"]["statement_hash"].as_str() == Some(package_hash),
        ReplyKind::Consume => {
            j["records"]["used"]["statement_hash"].as_str() == Some(package_hash)
                && j["records"]["act"]["statement_hash"].as_str() == Some(package_hash)
        }
        _ => true,
    }
}

/// `ACT` from a consume reply or a status read.
pub fn act_from(records: &Value) -> Option<ActView> {
    let a = &records["act"];
    Some(ActView {
        action_reference: hex64(&a["action_reference"])?,
        beneficiary: a["beneficiary"]
            .as_str()
            .filter(|b| (32..=44).contains(&b.len()) && b.chars().all(|c| c.is_ascii_alphanumeric()))?
            .to_owned(),
        statement_hash: hex64(&a["statement_hash"])?,
        completed_at_lez_height: dec(&a["completed_at_lez_height"])?,
    })
}

/// Applies a `publish` or `consume` reply to its step. `tries` counts this
/// run among the step's exit-1 `error` tries so far (1 for the first);
/// `package_hash` is the verified package's statement hash, which a success
/// must carry.
pub fn apply_run(step: &mut LezStep, r: &ToolReply, tries: u32, package_hash: &str) -> Decision {
    let side = r.kind.side();
    step.running = false;
    if r.lock_busy {
        let mut d = Decision::new(Next::RetryLockBusy, step.can_send, step.shown_as.clone());
        d.counts_as_try = false;
        return d;
    }
    let field = r.field.as_deref();
    match r.stage {
        s if exit_class(s) == Some(0) => {
            if !success_hashes_match(r, package_hash) {
                return lez_error(step, side, "the relayer reported success for another statement than this package's");
            }
            step.stage = s;
            step.code = None;
            step.code_name = None;
            take_numbers(step, r);
            if r.kind == ReplyKind::Consume {
                if let Some(act) = act_from(&r.json["records"]) {
                    step.act = Some(act);
                }
            }
            step.can_send = false;
            step.shown_as = step_shown_as(side, step, None);
            Decision::new(Next::Done, false, step.shown_as.clone())
        }
        s if exit_class(s) == Some(3) => {
            step.stage = s;
            take_numbers(step, r);
            let next = if s == LezStage::Dropped {
                if step.resends < MAX_RESENDS {
                    step.resends += 1;
                    Next::Resend
                } else {
                    Next::WaitForOperator
                }
            } else {
                Next::Rerun
            };
            step.can_send = next == Next::WaitForOperator;
            step.shown_as = step_shown_as(side, step, None);
            Decision::new(next, step.can_send, step.shown_as.clone())
        }
        s if exit_class(s) == Some(2) => {
            step.stage = s;
            step.code = r.code;
            step.code_name = r.code_name.clone();
            if s == LezStage::Blocked && step.code_name.is_none() {
                step.code_name = Some("AgreementBlocked".into());
            }
            take_numbers(step, r);
            step.can_send = refusal_can_send(s, step.code_name.as_deref());
            step.shown_as = step_shown_as(side, step, field);
            let mut d = Decision::new(Next::Done, step.can_send, step.shown_as.clone());
            if r.kind == ReplyKind::Publish && step.code_name.as_deref() == Some("AlreadyPublished") {
                d.pause_trigger = true;
                d.alert =
                    Some(Alert::error("LEZ holds another statement for this agreement (AlreadyPublished); the relayer kept the evidence"));
            }
            d
        }
        LezStage::LezError => lez_error(step, side, "LEZ answered something impossible"),
        LezStage::Unknown => {
            let mut d = Decision::new(Next::RetryWhenSequencerOk, step.can_send, step.shown_as.clone());
            d.counts_as_try = false;
            d.sequencer_check = true;
            d
        }
        // `error`, and every reply that did not parse.
        _ => {
            let unknown_seq = r.sequencer_bad && r.malformed.is_none();
            if unknown_seq {
                let mut d = Decision::new(Next::RetryWhenSequencerOk, step.can_send, step.shown_as.clone());
                d.counts_as_try = false;
                d.sequencer_check = true;
                return d;
            }
            if tries < MAX_ERROR_TRIES {
                Decision::new(Next::RetryError, step.can_send, step.shown_as.clone())
            } else {
                // The step stays as it was, with can_send true.
                step.can_send = true;
                Decision::new(Next::WaitForOperator, true, step.shown_as.clone())
            }
        }
    }
}

fn lez_error(step: &mut LezStep, side: LezSide, why: &str) -> Decision {
    step.stage = LezStage::LezError;
    step.can_send = false;
    step.shown_as = step_shown_as(side, step, None);
    let what = match side {
        LezSide::Publish => "publish",
        LezSide::Consume => "consume",
        LezSide::Agreement => "create-agreement",
    };
    let mut d = Decision::new(Next::Failed, false, step.shown_as.clone());
    d.alert = Some(Alert::error(format!("LEZ {what}: {why}")));
    d
}

/// Applies a `create-agreement` reply (the create order's step 3). `tries`
/// as in [`apply_run`].
pub fn apply_create(step: &mut LezAgreementStep, r: &ToolReply, tries: u32) -> Decision {
    let shown = |s: &LezAgreementStep, field: Option<&str>| {
        wording::lez_shown_as(LezSide::Agreement, s.stage, s.block, s.code_name.as_deref(), field)
    };
    if r.lock_busy {
        let mut d = Decision::new(Next::RetryLockBusy, true, shown(step, None));
        d.counts_as_try = false;
        return d;
    }
    match r.stage {
        s if exit_class(s) == Some(0) => {
            step.stage = s;
            step.code = None;
            step.code_name = None;
            if r.block.is_some() {
                step.block = r.block;
            }
            if let Some(h) = dec(&r.json["agr"]["created_at_lez_height"]) {
                step.created_at_lez_height = Some(h);
                // `already_applied` prints no block of its own: the AGR
                // block is its creation height (the admin tool's rule).
                if step.block.is_none() {
                    step.block = dec(&r.json["lez_agreement"]["content"]["agr_block"]).or(Some(h));
                }
            }
            Decision::new(Next::Done, false, shown(step, None))
        }
        s if exit_class(s) == Some(3) => {
            step.stage = s;
            if r.block.is_some() {
                step.block = r.block;
            }
            Decision::new(Next::Rerun, false, shown(step, None))
        }
        s if exit_class(s) == Some(2) => {
            step.stage = s;
            step.code = r.code;
            step.code_name = r.code_name.clone();
            if r.block.is_some() {
                step.block = r.block;
            }
            let words = wording::create_refusal(step.code_name.as_deref().unwrap_or("an unnamed refusal"));
            let mut d = Decision::new(Next::Failed, false, shown(step, r.field.as_deref()));
            d.alert = words.alert;
            d.words = Some(words.friendly);
            d
        }
        LezStage::LezError => {
            step.stage = LezStage::LezError;
            let mut d = Decision::new(Next::Failed, false, shown(step, None));
            d.alert = Some(Alert::error("LEZ create-agreement: LEZ answered something impossible"));
            d
        }
        LezStage::Unknown => {
            let mut d = Decision::new(Next::RetryWhenSequencerOk, true, shown(step, None));
            d.counts_as_try = false;
            d.sequencer_check = true;
            d
        }
        _ => {
            if r.sequencer_bad && r.malformed.is_none() {
                let mut d = Decision::new(Next::RetryWhenSequencerOk, true, shown(step, None));
                d.counts_as_try = false;
                d.sequencer_check = true;
                return d;
            }
            if tries < MAX_ERROR_TRIES {
                Decision::new(Next::RetryError, true, shown(step, None))
            } else {
                let mut d = Decision::new(Next::Failed, false, shown(step, None));
                d.words = Some("LEZ create-agreement failed 3 times".into());
                d
            }
        }
    }
}

// ----- status --------------------------------------------------------------------------

/// One op of a `status` read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpRead {
    pub stage: LezStage,
    pub code: Option<u8>,
    pub code_name: Option<String>,
    pub tx: Option<String>,
    pub block: Option<u64>,
    pub depth: Option<u64>,
}

/// A `status` reply.
#[derive(Debug, Clone, PartialEq)]
pub enum StatusReply {
    /// Exit 0: a consistent read.
    Read { height: u64, publish: OpRead, consume: OpRead, records: Value },
    /// Exit 3: keep the last values.
    Transitional,
    /// Exit 1 with the sequencer failing the identity check.
    Unknown,
    /// Exit 1 `lez_error`.
    LezError,
    /// Anything else (exit 1 `error`, a timeout, a reply that did not parse).
    Error,
}

fn op_read(v: &Value, allowed: &[LezStage]) -> Option<OpRead> {
    let stage = v["stage"].as_str().and_then(LezStage::parse).filter(|s| allowed.contains(s))?;
    Some(OpRead {
        stage,
        code: v["code"].as_u64().and_then(|c| u8::try_from(c).ok()),
        code_name: v["code_name"].as_str().filter(|c| wording::is_code_name(c)).map(str::to_owned),
        tx: hex64(&v["tx"]),
        block: dec(&v["block"]),
        depth: dec(&v["depth"]),
    })
}

/// Reads a `status` reply.
pub fn parse_status(exit: Option<i32>, timed_out: bool, stdout: &str) -> StatusReply {
    let json: Value = serde_json::from_str(stdout.trim()).unwrap_or(Value::Null);
    if timed_out || !json.is_object() {
        return StatusReply::Error;
    }
    use LezStage::*;
    // What `status` prints per op: a record (published, consumed, blocked),
    // the latest logged stage, or not_submitted. A logged success without
    // its record is lez_error (exit 1), so `already_*` never comes with exit
    // 0; one that did would skip the trust check, so it is not accepted.
    let common = [NotSubmitted, RefusedLocally, RefusedInSimulation, Submitted, Included, Reverted, Dropped, Transitional, Error];
    let mut pub_ok: Vec<LezStage> = common.to_vec();
    pub_ok.push(Published);
    let mut con_ok: Vec<LezStage> = common.to_vec();
    con_ok.extend([Consumed, Blocked]);
    match exit {
        Some(0) => {
            let (Some(height), Some(publish), Some(consume)) =
                (dec(&json["height"]), op_read(&json["publish"], &pub_ok), op_read(&json["consume"], &con_ok))
            else {
                return StatusReply::Error;
            };
            StatusReply::Read { height, publish, consume, records: json["records"].clone() }
        }
        Some(3) if json["stage"] == "transitional" => StatusReply::Transitional,
        Some(1) if json["sequencer"] == "unknown" || json["publish"]["stage"] == "unknown" || json["stage"] == "unknown" => {
            StatusReply::Unknown
        }
        Some(1) if json["stage"] == "lez_error" || json["publish"]["stage"] == "lez_error" || json["consume"]["stage"] == "lez_error" => {
            StatusReply::LezError
        }
        _ => StatusReply::Error,
    }
}

/// What a `status` read changed.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct StatusDecision {
    /// Nothing changed: the last values stand (transitional, unknown,
    /// errors).
    pub kept: bool,
    /// Run the pilot's own identity check and set `lez.sequencer` from it.
    pub sequencer_check: bool,
    pub alert: Option<Alert>,
    /// LEZ holds another statement's hash for this agreement although this
    /// package is verified (`AlreadyPublished` or `AlreadyConsumed`).
    pub foreign_record: bool,
}

/// The words for a record that `status` cannot trust as this package's.
pub const OTHER_PUBLISHED: &str = "another statement was published for this agreement";
pub const OTHER_CONSUMED: &str = "another statement was consumed for this agreement";

fn foreign(step: &mut LezStep, code_name: &str, words: String) {
    step.stage = LezStage::RefusedLocally;
    step.code = xmr_lez_client::wire::ExitCode::from_name(code_name).map(|c| c.code());
    step.code_name = Some(code_name.to_owned());
    step.can_send = false;
    step.shown_as = words;
}

/// Sets a step from one op of a read that needs no trust check (a logged
/// stage, `blocked`).
fn from_log(side: LezSide, step: &mut LezStep, op: &OpRead) {
    // A refusal that was never logged (BadPackage) is not undone by a
    // status that finds nothing.
    if op.stage == LezStage::NotSubmitted && step.stage != LezStage::NotSubmitted {
        return;
    }
    step.stage = op.stage;
    step.code = op.code;
    step.code_name = op.code_name.clone();
    if op.tx.is_some() {
        step.tx = op.tx.clone();
    }
    if op.block.is_some() {
        step.block = op.block;
    }
    step.depth = op.depth;
    step.can_send = match op.stage {
        LezStage::NotSubmitted | LezStage::Error => true,
        s if exit_class(s) == Some(2) => refusal_can_send(s, op.code_name.as_deref()),
        _ => false,
    };
    step.shown_as = step_shown_as(side, step, None);
}

/// Applies a `status` read to an agreement's `lez` object. `verified_hash`
/// is `package.statement_hash` when `package.verified`, else `None`.
pub fn apply_status(lez: &mut AgreementLez, reply: &StatusReply, verified_hash: Option<&str>) -> StatusDecision {
    let mut d = StatusDecision::default();
    let (height, publish, consume, records) = match reply {
        StatusReply::Read { height, publish, consume, records } => (*height, publish, consume, records),
        StatusReply::Transitional | StatusReply::Error => {
            d.kept = true;
            return d;
        }
        StatusReply::Unknown => {
            d.kept = true;
            d.sequencer_check = true;
            return d;
        }
        StatusReply::LezError => {
            d.kept = true;
            d.alert = Some(Alert::error("LEZ status: LEZ answered something impossible for this agreement"));
            return d;
        }
    };
    lez.read_at_height = Some(height);

    // Publish: `published` only with this package's hash in VP.
    if publish.stage == LezStage::Published {
        let vp_hash = records["vp"]["statement_hash"].as_str();
        match verified_hash {
            Some(h) if vp_hash == Some(h) => {
                let step = &mut lez.publish;
                step.stage = LezStage::Published;
                step.code = None;
                step.code_name = None;
                if publish.tx.is_some() {
                    step.tx = publish.tx.clone();
                }
                if publish.block.is_some() {
                    step.block = publish.block;
                }
                step.depth = publish.depth;
                step.can_send = false;
                step.shown_as = step_shown_as(LezSide::Publish, step, None);
            }
            Some(_) => {
                foreign(&mut lez.publish, "AlreadyPublished", wording::lez_refusal_words(Some("AlreadyPublished"), None));
                d.foreign_record = true;
                d.alert = Some(Alert::error("LEZ holds another statement for this agreement (AlreadyPublished)"));
            }
            None => foreign(&mut lez.publish, "AlreadyPublished", OTHER_PUBLISHED.into()),
        }
    } else {
        from_log(LezSide::Publish, &mut lez.publish, publish);
    }

    // Consume: `consumed` only with this package's hash in USED and ACT.
    if consume.stage == LezStage::Consumed {
        let used = records["used"]["statement_hash"].as_str();
        let act = records["act"]["statement_hash"].as_str();
        match verified_hash {
            Some(h) if used == Some(h) && act == Some(h) => {
                let step = &mut lez.consume;
                step.stage = LezStage::Consumed;
                step.code = None;
                step.code_name = None;
                if consume.tx.is_some() {
                    step.tx = consume.tx.clone();
                }
                if consume.block.is_some() {
                    step.block = consume.block;
                }
                step.depth = consume.depth;
                step.can_send = false;
                if let Some(a) = act_from(records) {
                    step.act = Some(a);
                }
                step.shown_as = step_shown_as(LezSide::Consume, step, None);
            }
            Some(_) => {
                foreign(&mut lez.consume, "AlreadyConsumed", wording::lez_refusal_words(Some("AlreadyConsumed"), None));
                d.foreign_record = true;
                d.alert = Some(Alert::error("LEZ holds another statement's consumption for this agreement (AlreadyConsumed)"));
            }
            None => foreign(&mut lez.consume, "AlreadyConsumed", OTHER_CONSUMED.into()),
        }
    } else {
        from_log(LezSide::Consume, &mut lez.consume, consume);
        if consume.stage == LezStage::Blocked && lez.consume.code_name.is_none() {
            lez.consume.code_name = Some("AgreementBlocked".into());
        }
    }
    d
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    fn fixtures() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/lez")
    }

    fn load(rel: &str) -> Value {
        serde_json::from_str(&fs::read_to_string(fixtures().join(rel)).unwrap()).unwrap()
    }

    fn kind_of(side: &str) -> ReplyKind {
        match side {
            "publish" => ReplyKind::Publish,
            "consume" => ReplyKind::Consume,
            "agreement" | "create-agreement" => ReplyKind::CreateAgreement,
            _ => ReplyKind::Admin,
        }
    }

    fn fresh(kind: ReplyKind) -> LezStep {
        match kind {
            ReplyKind::Consume => LezStep::not_submitted(wording::NOT_CONSUMED),
            _ => LezStep::not_submitted(wording::NOT_PUBLISHED),
        }
    }

    /// A reply of `kind` in the shape of the live outputs, with `stage`.
    fn template(kind: ReplyKind) -> Value {
        match kind {
            ReplyKind::Publish => load("live/stagenet-publish-published.json")["stdout"].clone(),
            ReplyKind::Consume => load("live/smoke-consume-consumed.json")["stdout"].clone(),
            _ => load("live/smoke-create-agreement-applied.json")["stdout"].clone(),
        }
    }

    fn package_hash(j: &Value) -> String {
        j["statement_hash"].as_str().unwrap_or("").to_owned()
    }

    /// Every stage of LEZ 7.5 for publish, consume and create-agreement
    /// (`stages.json`, written from `APP` section 4).
    #[test]
    fn every_stage_maps_to_the_lane_stage_can_send_and_shown_as() {
        let table = load("stages.json");
        let cases = table["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 54);
        for c in cases {
            let side = c["side"].as_str().unwrap();
            let kind = kind_of(side);
            let stage = c["stage"].as_str().unwrap();
            let mut j = template(kind);
            let hash = package_hash(&j);
            let admin = kind == ReplyKind::CreateAgreement;
            for k in ["code", "code_name", "detail", "resumed", "code_learned_after_the_fact"] {
                j.as_object_mut().unwrap().remove(k);
                j["outcome"].as_object_mut().map(|o| o.remove(k));
            }
            j["stage"] = Value::from(stage);
            if admin {
                j["outcome"]["stage"] = Value::from(stage);
                j["outcome"]["block"] = Value::from("50");
            } else {
                j["block"] = Value::from("50");
            }
            if let Some(n) = c["code_name"].as_str() {
                j["code_name"] = Value::from(n);
            }
            let exit = c["exit"].as_i64().unwrap() as i32;
            let r = parse_reply(kind, Some(exit), false, &j.to_string());
            let e = &c["expect"];
            let what = format!("{side} {stage}");
            let d = if admin {
                let mut step = LezAgreementStep::default();
                let d = apply_create(&mut step, &r, 1);
                assert_eq!(step.stage.name(), e["stage"], "{what}");
                d
            } else {
                let mut step = fresh(kind);
                let d = apply_run(&mut step, &r, 1, &hash);
                assert_eq!(step.stage.name(), e["stage"], "{what}");
                assert_eq!(step.can_send, e["can_send"], "{what}");
                assert_eq!(step.shown_as, e["shown_as"], "{what}");
                d
            };
            assert_eq!(d.next.name(), e["next"], "{what}");
            assert_eq!(d.can_send, e["can_send"], "{what}");
            assert_eq!(d.shown_as, e["shown_as"], "{what}");
            assert_eq!(d.counts_as_try, e["counts_as_try"], "{what}");
            assert_eq!(d.alert.is_some(), e["alert"], "{what}");
            // Tool text never reaches the pilot's words.
            assert!(!d.shown_as.contains('/') && !d.shown_as.contains("$TMPDIR"), "{what}: {}", d.shown_as);
        }
    }

    /// The live outputs of phase D (`spec/evidence/phase-d-*`), each with
    /// its recorded exit status.
    #[test]
    fn live_outputs_map_as_section_4_says() {
        let expect: &[(&str, &str, bool, &str)] = &[
            // file, step stage, can_send, next
            ("stagenet-publish-published.json", "published", false, "done"),
            ("stagenet-publish-already_published.json", "already_published", false, "done"),
            ("smoke-consume-consumed.json", "consumed", false, "done"),
            ("smoke-consume-already_consumed.json", "already_consumed", false, "done"),
            ("smoke-consume-refused_locally-NotPublished.json", "refused_locally", true, "done"),
            ("standalone-publish-refused_locally-Expired.json", "refused_locally", false, "done"),
            ("standalone-publish-refused_locally-AlreadyPublished.json", "refused_locally", false, "done"),
            ("standalone-publish-refused_locally-OutputAlreadyAttested.json", "refused_locally", false, "done"),
            ("standalone-consume-refused_locally-ActionMismatch.json", "refused_locally", false, "done"),
            ("standalone-consume-refused_locally-AgreementTooLate.json", "refused_locally", true, "done"),
            ("standalone-consume-refused_locally-Expired.json", "refused_locally", false, "done"),
            ("standalone-consume-blocked-AgreementBlocked.json", "blocked", false, "done"),
            ("standalone-publish-already_published-resumed.json", "already_published", false, "done"),
            ("standalone-publish-published-resumed.json", "published", false, "done"),
            ("standalone-consume-consumed-resumed.json", "consumed", false, "done"),
            ("standalone-consume-refused_locally-BelowConsumerMinimum.json", "refused_locally", true, "done"),
            ("standalone-consume-refused_locally-Paused.json", "refused_locally", true, "done"),
            ("standalone-consume-reverted-Paused-resumed.json", "reverted", true, "done"),
            ("standalone-publish-unknown.json", "not_submitted", true, "retry_when_sequencer_ok"),
            ("standalone-consume-unknown.json", "not_submitted", true, "retry_when_sequencer_ok"),
        ];
        for (file, stage, can_send, next) in expect {
            let f = load(&format!("live/{file}"));
            let j = &f["stdout"];
            let kind = kind_of(j["command"].as_str().unwrap());
            let r = parse_reply(kind, f["exit"].as_i64().map(|e| e as i32), false, &serde_json::to_string_pretty(j).unwrap());
            assert!(r.malformed.is_none(), "{file}: {:?}", r.malformed);
            let mut step = fresh(kind);
            let d = apply_run(&mut step, &r, 1, &package_hash(j));
            assert_eq!((step.stage.name(), step.can_send, d.next.name()), (*stage, *can_send, *next), "{file}");
            assert!(!step.shown_as.contains('/'), "{file}: {}", step.shown_as);
            if *stage == "published" || *stage == "consumed" {
                assert!(step.shown_as.starts_with(wording::ACCEPTED), "{file}");
                assert!(step.block.is_some() && step.tx.is_some(), "{file}");
            }
            if *file == "smoke-consume-consumed.json" {
                // fee is fee_base, never the refund or the dry run's fee.
                assert_eq!(step.fee, Some(1_542_072));
                let act = step.act.as_ref().unwrap();
                assert_eq!(act.completed_at_lez_height, 139);
                assert_eq!(act.statement_hash, package_hash(j));
            }
            if *file == "stagenet-publish-published.json" {
                assert_eq!(step.fee, dec(&j["fee"]["fee_base"]));
                assert_eq!(step.shown_as, "accepted by LEZ (one sequencer on this computer), block 43");
            }
            if file.contains("AlreadyPublished") {
                assert!(d.pause_trigger && d.alert.is_some(), "{file}");
                assert!(step.shown_as.contains("another statement was published"), "{file}");
            } else {
                assert!(!d.pause_trigger, "{file}");
            }
            if file.contains("reverted") {
                assert_eq!(step.shown_as, "LEZ refused it in block 186; fee paid; probably paused on LEZ (Paused)");
                assert_eq!(step.fee, Some(497_704));
            }
        }
        // create-agreement, live.
        for (file, stage, next, red) in [
            ("smoke-create-agreement-applied.json", "applied", "done", false),
            ("standalone-create-agreement-already_applied.json", "already_applied", "done", false),
            ("standalone-create-agreement-refused_locally-AgreementBootstrapped.json", "refused_locally", "failed", true),
            ("standalone-create-agreement-refused_locally-CandidateExists.json", "refused_locally", "failed", true),
            ("standalone-create-agreement-refused_locally-AgreementExists.json", "refused_locally", "failed", true),
        ] {
            let f = load(&format!("live/{file}"));
            let r = parse_reply(ReplyKind::CreateAgreement, f["exit"].as_i64().map(|e| e as i32), false, &f["stdout"].to_string());
            let mut step = LezAgreementStep::default();
            let d = apply_create(&mut step, &r, 1);
            assert_eq!((step.stage.name(), d.next.name(), d.alert.is_some()), (stage, next, red), "{file}");
            if stage.contains("applied") {
                assert!(step.created_at_lez_height.is_some() && step.block.is_some(), "{file}");
            }
        }
        let f = load("live/smoke-create-agreement-applied.json");
        let r = parse_reply(ReplyKind::CreateAgreement, Some(0), false, &f["stdout"].to_string());
        let mut step = LezAgreementStep::default();
        apply_create(&mut step, &r, 1);
        assert_eq!((step.block, step.created_at_lez_height), (Some(109), Some(109)));
        assert_eq!(r.fee_base, dec(&f["stdout"]["outcome"]["fee"]["fee_base"]));
        // The admin tool's pause, live: applied, and unknown.
        let f = load("live/standalone-consumer-pause-applied.json");
        assert_eq!(parse_reply(ReplyKind::Admin, Some(0), false, &f["stdout"].to_string()).stage, LezStage::Applied);
        let f = load("live/standalone-consumer-pause-unknown.json");
        let r = parse_reply(ReplyKind::Admin, Some(1), false, &f["stdout"].to_string());
        assert_eq!((r.stage, r.sequencer_bad), (LezStage::Unknown, true));
    }

    #[test]
    fn exit_1_unknown_error_and_lez_error() {
        let kind = ReplyKind::Publish;
        let mut step = fresh(kind);
        step.stage = LezStage::Submitted;
        step.tx = Some("ab".repeat(32));
        step.can_send = false;
        step.shown_as = "sent, not confirmed".into();
        // unknown: keeps the last values, not a try, identity check.
        let r = parse_reply(
            kind,
            Some(1),
            false,
            r#"{"command":"publish","stage":"unknown","sequencer":"unknown","reason":"/Users/x/secret"}"#,
        );
        let before = step.clone();
        let d = apply_run(&mut step, &r, 1, "00");
        assert_eq!((d.next, d.counts_as_try, d.sequencer_check), (Next::RetryWhenSequencerOk, false, true));
        assert_eq!(step, before);
        // error: tries 1 and 2 retry, the third gives up with can_send true.
        let r = parse_reply(kind, Some(1), false, r#"{"command":"publish","stage":"error","detail":"RPC unreachable at /Users/x"}"#);
        assert_eq!(apply_run(&mut step, &r, 1, "00").next, Next::RetryError);
        assert_eq!(apply_run(&mut step, &r, 2, "00").next, Next::RetryError);
        assert!(!step.can_send);
        let d = apply_run(&mut step, &r, 3, "00");
        assert_eq!((d.next, step.can_send, step.stage), (Next::WaitForOperator, true, LezStage::Submitted));
        assert_eq!(step.tx, before.tx);
        // lez_error: fails red, can_send false.
        let r = parse_reply(kind, Some(1), false, r#"{"command":"publish","stage":"lez_error","detail":"x"}"#);
        let d = apply_run(&mut step, &r, 1, "00");
        assert_eq!((d.next, step.stage, step.can_send, d.alert.is_some()), (Next::Failed, LezStage::LezError, false, true));
        assert_eq!(step.shown_as, "LEZ answered something impossible");
        // A timeout and a signal are errors; nothing of stdout is used.
        let r = parse_reply(kind, None, true, r#"{"stage":"published"}"#);
        assert_eq!((r.stage, r.malformed), (LezStage::Error, Some("timed out")));
        let r = parse_reply(kind, None, false, "");
        assert_eq!(r.stage, LezStage::Error);
        // A stage that disagrees with its exit status is not trusted.
        let r = parse_reply(kind, Some(1), false, r#"{"stage":"published","block":"9"}"#);
        assert_eq!(r.stage, LezStage::Error);
        // create-agreement: unknown waits for the sequencer; error fails
        // the agreement on the third try; lez_error is red.
        let mut a = LezAgreementStep::default();
        let r = parse_reply(ReplyKind::CreateAgreement, Some(1), false, r#"{"stage":"unknown","sequencer":"unknown"}"#);
        assert_eq!(apply_create(&mut a, &r, 1).next, Next::RetryWhenSequencerOk);
        let r = parse_reply(ReplyKind::CreateAgreement, Some(1), false, r#"{"stage":"error","detail":"x"}"#);
        assert_eq!(apply_create(&mut a, &r, 2).next, Next::RetryError);
        assert_eq!(apply_create(&mut a, &r, 3).next, Next::Failed);
        let r = parse_reply(ReplyKind::CreateAgreement, Some(2), false, r#"{"stage":"refused_locally","code_name":"AddressNotWithheld"}"#);
        let d = apply_create(&mut a, &r, 1);
        assert_eq!((d.next, d.alert.is_some()), (Next::Failed, true));
        assert!(d.words.unwrap().contains("handed out the address before LEZ"));
    }

    #[test]
    fn dropped_is_resent_at_most_3_times_and_numbers_are_kept() {
        let kind = ReplyKind::Consume;
        let mut step = fresh(kind);
        step.tx = Some("cd".repeat(32));
        step.fee = Some(77);
        let r = parse_reply(kind, Some(3), false, r#"{"command":"consume","stage":"dropped","resumed":true}"#);
        for n in 1..=3 {
            let d = apply_run(&mut step, &r, 1, "00");
            assert_eq!((d.next, step.resends, step.can_send), (Next::Resend, n, false));
        }
        let d = apply_run(&mut step, &r, 1, "00");
        assert_eq!((d.next, step.resends, step.can_send), (Next::WaitForOperator, 3, true));
        assert_eq!((step.tx.clone(), step.fee), (Some("cd".repeat(32)), Some(77)));
        // already_consumed without tx or fee keeps them.
        let h = "ef".repeat(32);
        let j = serde_json::json!({"command":"consume","stage":"already_consumed","records":{
            "used":{"statement_hash":h},"act":{"statement_hash":h,"action_reference":"aa".repeat(32),
            "beneficiary":"6dxgR7yyGSz2JYiPgT5KDExPwPDjCVoXfU3vHcpfEtMf","completed_at_lez_height":"139"}}});
        let r = parse_reply(kind, Some(0), false, &j.to_string());
        apply_run(&mut step, &r, 1, &h);
        assert_eq!((step.stage, step.tx.clone(), step.fee), (LezStage::AlreadyConsumed, Some("cd".repeat(32)), Some(77)));
        assert_eq!(step.act.as_ref().unwrap().completed_at_lez_height, 139);
        // A success for another statement is lez_error, never green.
        let r = parse_reply(kind, Some(0), false, &j.to_string());
        let mut s2 = fresh(kind);
        let d = apply_run(&mut s2, &r, 1, &"01".repeat(32));
        assert_eq!((s2.stage, d.alert.is_some()), (LezStage::LezError, true));
    }

    fn status_fixture(file: &str) -> (StatusReply, Value) {
        let f = load(&format!("live/{file}"));
        let exit = f["exit"].as_i64().map(|e| e as i32);
        (parse_status(exit, false, &f["stdout"].to_string()), f["stdout"].clone())
    }

    #[test]
    fn status_is_trusted_only_with_the_packages_hash() {
        // Live: published at block 43 on stagenet, nothing consumed.
        let (reply, j) = status_fixture("stagenet-status-published-not_submitted.json");
        let vp_hash = j["records"]["vp"]["statement_hash"].as_str().unwrap().to_owned();
        let mut lez = AgreementLez::default();
        let d = apply_status(&mut lez, &reply, Some(&vp_hash));
        assert!(!d.kept && !d.foreign_record && d.alert.is_none());
        assert_eq!((lez.publish.stage, lez.publish.block, lez.publish.can_send), (LezStage::Published, Some(43), false));
        assert_eq!(lez.publish.shown_as, "accepted by LEZ (one sequencer on this computer), block 43");
        assert_eq!(lez.consume.stage, LezStage::NotSubmitted);
        assert_eq!(lez.read_at_height, dec(&j["height"]));

        // A foreign VP (the verified package has another hash): AlreadyPublished, red.
        let mut lez = AgreementLez::default();
        let d = apply_status(&mut lez, &reply, Some(&"00".repeat(32)));
        assert!(d.foreign_record && d.alert.is_some());
        assert_eq!(lez.publish.code_name.as_deref(), Some("AlreadyPublished"));
        assert_eq!(lez.publish.code, Some(50));
        assert!(!lez.publish.can_send && !lez.publish.stage.is_success());

        // No verified package plus a VP: never green.
        let mut lez = AgreementLez::default();
        let d = apply_status(&mut lez, &reply, None);
        assert!(!lez.publish.stage.is_success() && !lez.publish.can_send);
        assert_eq!(lez.publish.shown_as, OTHER_PUBLISHED);
        assert!(d.alert.is_none());

        // Live: published and consumed (smoke).
        let (reply, j) = status_fixture("smoke-status-published-consumed.json");
        let h = j["records"]["vp"]["statement_hash"].as_str().unwrap().to_owned();
        let mut lez = AgreementLez::default();
        apply_status(&mut lez, &reply, Some(&h));
        assert_eq!((lez.publish.stage, lez.consume.stage), (LezStage::Published, LezStage::Consumed));
        assert!(lez.consume.act.is_some() && lez.consume.depth.is_some());
        // A foreign USED/ACT: AlreadyConsumed, red, can_send false.
        let mut forged = j.clone();
        forged["records"]["used"]["statement_hash"] = Value::from("11".repeat(32));
        forged["records"]["act"]["statement_hash"] = Value::from("11".repeat(32));
        let reply2 = parse_status(Some(0), false, &forged.to_string());
        let mut lez = AgreementLez::default();
        let d = apply_status(&mut lez, &reply2, Some(&h));
        assert_eq!(lez.publish.stage, LezStage::Published);
        assert_eq!((lez.consume.code_name.as_deref(), lez.consume.can_send), (Some("AlreadyConsumed"), false));
        assert!(lez.consume.act.is_none() && !lez.consume.stage.is_success());
        assert!(d.foreign_record && d.alert.is_some());
        // Only ACT foreign is still foreign.
        let mut half = j.clone();
        half["records"]["act"]["statement_hash"] = Value::from("11".repeat(32));
        let mut lez = AgreementLez::default();
        apply_status(&mut lez, &parse_status(Some(0), false, &half.to_string()), Some(&h));
        assert_eq!(lez.consume.code_name.as_deref(), Some("AlreadyConsumed"));
        // No package: the consumption is never green either.
        let mut lez = AgreementLez::default();
        apply_status(&mut lez, &reply, None);
        assert!(!lez.publish.stage.is_success() && !lez.consume.stage.is_success());

        // Live: blocked.
        let (reply, _) = status_fixture("standalone-status-published-blocked.json");
        let mut lez = AgreementLez::default();
        apply_status(&mut lez, &reply, None);
        assert_eq!((lez.consume.stage, lez.consume.can_send), (LezStage::Blocked, false));
        assert_eq!(lez.consume.shown_as, wording::BLOCKED);

        // Live: unknown keeps the last values and asks for the identity check.
        let (reply, _) = status_fixture("standalone-status-unknown-unknown.json");
        assert_eq!(reply, StatusReply::Unknown);
        let mut lez = AgreementLez::default();
        lez.publish.stage = LezStage::Submitted;
        let before = lez.clone();
        let d = apply_status(&mut lez, &reply, Some(&h));
        assert!(d.kept && d.sequencer_check);
        assert_eq!(lez, before);
        // A logged `already_published` with exit 0 would skip the trust
        // check: not accepted.
        let mut odd = j.clone();
        odd["publish"]["stage"] = Value::from("already_published");
        assert_eq!(parse_status(Some(0), false, &odd.to_string()), StatusReply::Error);
        // Transitional keeps; lez_error raises a red alert.
        assert_eq!(parse_status(Some(3), false, r#"{"command":"status","stage":"transitional"}"#), StatusReply::Transitional);
        let d = apply_status(&mut lez, &StatusReply::LezError, Some(&h));
        assert!(d.kept && d.alert.is_some());
        assert_eq!(lez, before);
        // A status that finds nothing does not undo a refusal the log never had.
        let (reply, _) = status_fixture("standalone-status-not_submitted-not_submitted.json");
        let mut lez = AgreementLez::default();
        lez.publish.stage = LezStage::RefusedLocally;
        lez.publish.code_name = Some("BadPackage".into());
        apply_status(&mut lez, &reply, Some(&h));
        assert_eq!(lez.publish.code_name.as_deref(), Some("BadPackage"));
    }

    #[test]
    fn timeouts_and_command_lines() {
        assert_eq!(tool_timeout(Mode::Dev), Duration::from_secs(70 * 2 + 60));
        assert_eq!(tool_timeout(Mode::Stagenet), Duration::from_secs(30 * 15 + 60));
        // X02, review-feasibility L3: from the deployment's own interval.
        assert_eq!(tool_timeout_at(None, Duration::from_secs(15)), Duration::from_secs(70 * 15 + 60));
        assert_eq!(tool_timeout_at(None, Duration::from_secs(2)), Duration::from_secs(70 * 2 + 60));
        assert_eq!(tool_timeout_at(Some(20), Duration::from_millis(500)), Duration::from_secs(15 + 60));
        // Saturates instead of overflowing.
        assert!(tool_timeout_at(Some(u32::MAX), MAX_BLOCK_INTERVAL) > Duration::from_secs(u64::from(u32::MAX)));
        for (text, want) in [("2s", Some(2_000)), ("15s", Some(15_000)), ("500ms", Some(500)), ("1m", Some(60_000)), ("3600s", Some(3_600_000))] {
            assert_eq!(parse_interval(text).map(|d| d.as_millis()), want, "{text}");
        }
        for bad in ["", "s", "15", "15 s", "-2s", "2h", "0s", "0ms", "3601s", "61m", "1.5s", "1234567890s", "2S"] {
            assert_eq!(parse_interval(bad), None, "{bad}");
        }
        let d = scratch("interval");
        assert_eq!(block_interval_of(&d), None, "no file");
        fs::write(d.join("deployment.json"), r#"{"block_interval": "15s"}"#).unwrap();
        assert_eq!(block_interval_of(&d), Some(Duration::from_secs(15)));
        fs::write(d.join("deployment.json"), r#"{"block_interval": 15}"#).unwrap();
        assert_eq!(block_interval_of(&d), None, "not the recorded form");
        let _ = fs::remove_dir_all(&d);
        let a = relayer_publish_args(Path::new("/d e/run/lez/stagenet"), Path::new("/c/a.json"), Mode::Stagenet);
        let s: Vec<String> = a.iter().map(|x| x.to_string_lossy().into_owned()).collect();
        assert_eq!(s, ["--deployment", "/d e/run/lez/stagenet", "--wait-blocks", "20", "publish", "--package", "/c/a.json"]);
        let s: Vec<String> =
            relayer_consume_args(Path::new("/d"), Path::new("/p"), Mode::Dev).iter().map(|x| x.to_string_lossy().into_owned()).collect();
        assert_eq!(s, ["--deployment", "/d", "consume", "--package", "/p"]);
        let id = "ab".repeat(32);
        let s: Vec<String> = relayer_status_args(Path::new("/d"), &id).iter().map(|x| x.to_string_lossy().into_owned()).collect();
        assert_eq!(s, ["--deployment", "/d", "status", "--app-id", APP_ID, "--agreement-id", id.as_str()]);
        let s: Vec<String> = admin_create_agreement_args("dev", Some(Path::new("/r")), Path::new("/c"), &id)
            .iter()
            .map(|x| x.to_string_lossy().into_owned())
            .collect();
        assert_eq!(s, ["create-agreement", "--deployment", "dev", "--root", "/r", "--coordinator-data", "/c", "--agreement", id.as_str()]);
        assert!(!s.iter().any(|x| x == "--beneficiary"));
        let s: Vec<String> = admin_consumer_pause_args("stagenet", None, PauseWhy::Equivocation, &id)
            .iter()
            .map(|x| x.to_string_lossy().into_owned())
            .collect();
        assert_eq!(s, ["consumer-pause", "--deployment", "stagenet", "--app-id", APP_ID, "--reason", "EQUIVOCATION abababababababab"]);
    }

    // ----- the fake tool -----

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xmr-pilot-p03-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn fake_tool(dir: &Path, body: &str) -> PathBuf {
        let p = dir.join("xmr-lez-relayer");
        fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    fn cmd(dir: &Path, env: ToolEnv, timeout: Duration) -> ToolCommand {
        ToolCommand::new(Tool::Relayer, dir, vec![os("publish")], env, timeout)
    }

    #[test]
    fn fake_tool_stdio_env_and_stderr_log() {
        let dir = scratch("stdio");
        let out = dir.join("seen");
        fake_tool(
            &dir,
            &format!(
                "if [ /dev/fd/0 -ef /dev/null ]; then echo devnull > '{o}/stdin'; else echo other > '{o}/stdin'; fi\n\
                 /usr/bin/env > '{o}/env'\n\
                 echo 'diagnostic line on stderr' >&2\n\
                 echo '{{\"command\":\"publish\",\"stage\":\"published\",\"block\":\"7\",\"marker\":\"STDOUT-ONLY-7f3a\"}}'\n\
                 exit 0",
                o = out.display()
            ),
        );
        fs::create_dir_all(&out).unwrap();
        let env = ToolEnv::new(
            Tool::Relayer,
            [
                ("PATH", "/usr/bin:/bin"),
                ("HOME", "/h"),
                ("TMPDIR", "/t"),
                ("XMR_FAKE_SECRET", "s"),
                ("CARGO_HOME", "/c"),
                ("RUST_LOG", "trace"),
            ],
        );
        assert_eq!(env.vars().keys().map(String::as_str).collect::<Vec<_>>(), ["HOME", "PATH", "TMPDIR"]);
        let log = dir.join("secrets/logs/relayer.log");
        let c = cmd(&dir, env, Duration::from_secs(20)).stderr_to(log.clone());
        let o = run(&c).unwrap();
        assert_eq!((o.exit, o.timed_out), (Some(0), false));
        // stdin is /dev/null.
        assert_eq!(fs::read_to_string(out.join("stdin")).unwrap().trim(), "devnull");
        // The environment holds only the allowed variables (sh adds its own
        // PWD, SHLVL and _); nothing of the test process (CARGO_*) passes.
        let seen: Vec<String> =
            fs::read_to_string(out.join("env")).unwrap().lines().filter_map(|l| l.split('=').next().map(str::to_owned)).collect();
        let extra: Vec<&String> =
            seen.iter().filter(|k| !["PATH", "HOME", "TMPDIR", "PWD", "SHLVL", "_", "OLDPWD"].contains(&k.as_str())).collect();
        assert!(extra.is_empty(), "unexpected variables {extra:?}");
        assert!(seen.iter().any(|k| k == "HOME") && seen.iter().any(|k| k == "TMPDIR"));
        // stdout is parsed, never logged; stderr went to a 0600 file in a 0700 folder.
        let r = parse_reply(ReplyKind::Publish, o.exit, o.timed_out, o.stdout());
        assert_eq!((r.stage, r.block), (LezStage::Published, Some(7)));
        let logged = fs::read_to_string(&log).unwrap();
        assert!(logged.contains("diagnostic line on stderr"));
        assert!(!logged.contains("STDOUT-ONLY-7f3a"));
        assert_eq!(fs::metadata(&log).unwrap().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(log.parent().unwrap()).unwrap().mode() & 0o777, 0o700);
        assert!(!format!("{o:?}").contains("STDOUT-ONLY-7f3a"));
        // A second run appends; a widened log is narrowed again.
        fs::set_permissions(&log, fs::Permissions::from_mode(0o644)).unwrap();
        run(&c).unwrap();
        assert_eq!(fs::metadata(&log).unwrap().mode() & 0o777, 0o600);
        assert_eq!(fs::read_to_string(&log).unwrap().matches("diagnostic").count(), 2);
        // Without a log, stderr is dropped.
        let mut c2 = c.clone();
        c2.stderr_log = None;
        assert_eq!(run(&c2).unwrap().exit, Some(0));
        // Setting a variable the tool may not get is refused.
        let mut env = ToolEnv::new(Tool::Admin, [("PATH", "/usr/bin"), ("CARGO_HOME", "/c"), ("XMR_ALPHA_DIR", "/a"), ("LEZ_BIN_DIR", "/l")]);
        assert_eq!(env.vars().keys().map(String::as_str).collect::<Vec<_>>(), ["PATH"], "X02: the admin tool gets no cargo, alpha or bin folder");
        assert!(env.set("HOME", "/h").is_ok());
        for k in ["CARGO_HOME", "XMR_ALPHA_DIR", "LEZ_BIN_DIR", "XMR_FAKE_PILOT"] {
            assert!(env.set(k, "1").is_err(), "{k}");
        }
        env.path_first(Path::new("/cargo/bin"));
        assert_eq!(env.vars()["PATH"], "/cargo/bin:/usr/bin");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fake_tool_timeout_kills_its_process_group() {
        let dir = scratch("timeout");
        let pidfile = dir.join("grandchild.pid");
        // The pid file is written whole (a rename), only after the
        // grandchild exists in the tool's group.
        fake_tool(
            &dir,
            &format!("/bin/sleep 300 &\necho $! > '{p}.tmp'\n/bin/mv '{p}.tmp' '{p}'\n/bin/sleep 300\n", p = pidfile.display()),
        );
        let env = ToolEnv::new(Tool::Relayer, [("PATH", "/usr/bin:/bin")]);
        // fix-pilot (P03's flake): under a loaded full run the shell may not
        // have written the pid file when a short timeout fires. Then the
        // group kill took the shell before it had a grandchild, which proves
        // nothing; run again with a longer timeout until the pid file exists.
        let mut o = None;
        for limit in [700u64, 2_000, 5_000, 10_000] {
            let _ = fs::remove_file(&pidfile);
            let started = Instant::now();
            let r = run(&cmd(&dir, env.clone(), Duration::from_millis(limit))).unwrap();
            assert!(r.timed_out && r.exit.is_none(), "{r:?}");
            assert!(started.elapsed() < Duration::from_millis(limit) + Duration::from_secs(10));
            if pidfile.exists() {
                o = Some(r);
                break;
            }
        }
        let o = o.expect("the fake tool wrote its grandchild's pid within 10 s");
        let gc: u32 = fs::read_to_string(&pidfile).unwrap().trim().parse().unwrap();
        // The grandchild was in the tool's group: it is gone too (reparented
        // and reaped by launchd, so it stops existing shortly after).
        let deadline = Instant::now() + Duration::from_secs(5);
        while crate::procs::alive(gc) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(50));
        }
        assert!(!crate::procs::alive(gc), "grandchild {gc} survived the timeout");
        assert!(!crate::procs::alive(o.pgid as u32));
        let r = parse_reply(ReplyKind::Publish, o.exit, o.timed_out, o.stdout());
        assert_eq!(r.stage, LezStage::Error);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fake_tool_lock_busy_is_retried_and_not_counted() {
        let dir = scratch("busy");
        let n = dir.join("n");
        // Two runs end on a busy wallet-home lock, then the third publishes.
        fake_tool(
            &dir,
            &format!(
                "c=$(cat '{n}' 2>/dev/null || echo 0); c=$((c+1)); echo $c > '{n}'\n\
                 if [ $c -le 2 ]; then echo '{{\"command\":\"publish\",\"stage\":\"error\",\"sequencer\":\"ok\",\"detail\":\"another process holds /x/relayer-wallet/.xmr-lez.lock; one wallet run per wallet home\"}}'; exit 1; fi\n\
                 echo '{{\"command\":\"publish\",\"stage\":\"published\",\"block\":\"12\",\"statement_hash\":\"{h}\",\"tx\":\"{h}\",\"record\":{{\"statement_hash\":\"{h}\"}}}}'",
                n = n.display(),
                h = "ab".repeat(32)
            ),
        );
        let env = ToolEnv::new(Tool::Relayer, [("PATH", "/usr/bin:/bin")]);
        let c = cmd(&dir, env.clone(), Duration::from_secs(20));
        let a = run_with_lock_retry(&c, ReplyKind::Publish, BusyRetry { max_busy: 5, pause: Duration::from_millis(10) }).unwrap();
        assert_eq!((a.busy_retries, a.reply.stage), (2, LezStage::Published));
        assert_eq!(fs::read_to_string(&n).unwrap().trim(), "3");
        let mut step = fresh(ReplyKind::Publish);
        let d = apply_run(&mut step, &a.reply, 1, &"ab".repeat(32));
        assert_eq!((d.next, d.counts_as_try, step.stage), (Next::Done, true, LezStage::Published));
        // fix-pilot, review-pilot L1: the package's own echoed hash is not a
        // readback; a success without `record` is not accepted.
        let mut echoed = a.reply.clone();
        echoed.json.as_object_mut().unwrap().remove("record");
        let mut step = fresh(ReplyKind::Publish);
        apply_run(&mut step, &echoed, 1, &"ab".repeat(32));
        assert!(!step.stage.is_success(), "{:?}", step.stage);
        // Still busy after the allowance: kept, not a try.
        fs::write(&n, "-100").unwrap();
        let a = run_with_lock_retry(&c, ReplyKind::Publish, BusyRetry { max_busy: 1, pause: Duration::from_millis(10) }).unwrap();
        assert!(a.reply.lock_busy && a.busy_retries == 1);
        let mut step = fresh(ReplyKind::Publish);
        let d = apply_run(&mut step, &a.reply, 3, "00");
        assert_eq!((d.next, d.counts_as_try, step.stage, step.can_send), (Next::RetryLockBusy, false, LezStage::NotSubmitted, true));
        // The admin tool prints it under outcome.detail.
        let j = serde_json::json!({"stage":"error","outcome":{"stage":"error","detail":"another process holds /h/.xmr-lez.lock; one wallet run per wallet home"}});
        assert!(is_lock_busy(Some(1), &j));
        assert!(!is_lock_busy(Some(2), &j));
        assert!(!is_lock_busy(Some(1), &serde_json::json!({"stage":"error","detail":"RPC unreachable"})));
        let _ = fs::remove_dir_all(&dir);
    }
}
