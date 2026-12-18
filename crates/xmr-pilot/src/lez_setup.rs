//! LEZ setup (`APP` section 4, design 1.2): the setup of the install's own
//! dev and stagenet LEZ chains (resume, skip held steps, `init` retry), and
//! the reorg and equivocation pause.
//!
//! Task P05 (phase E, 12 December); X02 (phase G, 13 December): v2 setup
//! and the install's own stagenet chain. Three parts:
//!
//! - **Chain setup** ([`run_chain_setup`], [`run_dev_setup`],
//!   [`run_stagenet_setup`]): eight `xmr-lez-admin` commands, in order,
//!   each read back (exit 0) before the next: `init --kind app-dev|app-stagenet
//!   --bin-dir <LEZ bin> --copy-binaries`, `install-programs --from
//!   <guests>/<policy>` (prebuilt guests, no compiler), `deploy --immutable`,
//!   `register-set`, `allow-set`, `consumer-config`, `consumer-unpause`,
//!   `show`. Dev is kind `app-dev` in `<data>/dev/lez` (policy
//!   `development`, 2 s blocks, B+40/B+41); stagenet is kind `app-stagenet`
//!   in `<data>/stagenet/lez` (policy `stage-a`, 15 s blocks, B+90/B+91;
//!   design D3). A step whose readback already holds is skipped; the
//!   progress persists through [`SetupStore`], so `lez_setup` resumes from
//!   the step that failed. Each step's limit comes from the deployment's own
//!   block interval (review-feasibility L3). A failed `init` stops the
//!   home's sequencer, requires P and P+1 free, and only then deletes the
//!   deployment and its secrets and runs `init` once more (M5, F6). On
//!   stagenet, `consumer-config` keeps any sets `CFG` already allows and
//!   adds S once (L1), with `--expect-allowed-set` (F12); `AllowedSetChanged`
//!   re-reads `CFG` and retries once, with an alert. The commands of
//!   [`NEVER_ON_STAGENET`] never run there ([`stagenet_may_run`]).
//! - **The sequencer probe** ([`StandaloneProbe`]): the Rust standalone
//!   module in resources mode (no Python, design D11); `lez_standalone.py`
//!   only where the layout names it (alpha mode).
//! - **The pause rule** ([`request_pause`], [`pause_job`],
//!   [`apply_pause_reply`], [`run_pause`]): "pause requested" is recorded
//!   before anything is sent; a recorded request is never sent again, after
//!   a restart included; retries only on exit 3, exit 1 `unknown` and exit 1
//!   `error`; exit 2, `reverted` included, stops with a red alert (F8, M7).
//!
//! Pause records and setup progress persist through [`SetupStore`]; tests
//! use [`MemoryStore`], and the engine (P08) implements it on
//! `pilot-state.json`.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::lanes::{Job, JobKind};
use crate::layout;
use crate::lez::{self, BusyRetry, PauseWhy, ReplyKind, Tool, ToolCommand, ToolEnv, ToolReply, APP_ID};
use crate::protocol::Mode;
use crate::state::{Alert, LezSetupView, LezStage, PauseMark, SetupPhase, SetupStep};

/// Dev's consumer configuration (`APP` section 4, dev step 5).
pub const DEV_MIN_THRESHOLD: u8 = 3;
pub const DEV_MAX_AMOUNT: u64 = 10_000_000_000_000;

/// Exit-3 reruns of one setup step within one run of the setup; after that
/// the setup stops as failed and `lez_setup` resumes it.
pub const MAX_OPEN_RERUNS: u32 = 60;

/// `init` gets at least this long (it starts the sequencer, sweeps and
/// funds); on slow blocks, the chain's own limit when that is longer
/// ([`Chain::step_timeout`]).
pub const INIT_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// The commands the pilot never runs on stagenet (`APP` section 4). The
/// stagenet chain is now the install's own (design D3), so its setup runs
/// `init`, `install-programs`, `deploy` and `consumer-unpause` as dev's does;
/// the rest stay the operator's, and `--emergency` is never passed.
/// `build-programs` here is the v1 tool's command (the v2 tool refuses it),
/// not step 2's old name.
pub const NEVER_ON_STAGENET: [&str; 6] = ["build-programs", "fund", "disallow-set", "pause-app", "unpause-app", "block-agreement"];

// ----- the store -----------------------------------------------------------------------

/// How far a mode's LEZ setup got. Persisted, so `lez_setup` resumes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SetupProgress {
    /// Steps that read back (exit 0) or whose readback was found holding.
    pub done: Vec<SetupStep>,
    /// The one `init` retry was used (a further failure needs `reset_dev`).
    pub init_retried: bool,
    /// The step that stopped the last run, and its code name.
    pub failed: Option<(SetupStep, Option<String>)>,
    /// `register-set`'s ledger action (`before_send`, `already_listed`).
    pub ledger: Option<String>,
    /// R5-D2: the first and the last cause of the failures of one step,
    /// kept while that step keeps failing (across runs too) and dropped once
    /// it reads back.
    pub causes: Option<Causes>,
}

/// The causes of one step's failed attempts (R5-D2), each already scrubbed
/// ([`admin_cause`]): the first, the last, and how many attempts failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Causes {
    pub step: SetupStep,
    pub first: String,
    pub last: String,
    pub attempts: u32,
}

impl Causes {
    /// The clause a failure's detail ends with: one cause, or the first and
    /// the last when they differ.
    pub fn text(&self) -> String {
        if self.attempts <= 1 {
            format!("cause: {}", self.last)
        } else if self.first == self.last {
            format!("cause, the same in each of {} attempts: {}", self.attempts, self.last)
        } else {
            format!("first cause: {}; last cause, attempt {}: {}", self.first, self.attempts, self.last)
        }
    }
}

impl SetupProgress {
    pub fn has(&self, step: SetupStep) -> bool {
        self.done.contains(&step)
    }

    fn mark(&mut self, step: SetupStep) {
        if !self.has(step) {
            self.done.push(step);
        }
        if self.causes.as_ref().is_some_and(|c| c.step == step) {
            self.causes = None;
        }
    }

    /// Records one failed attempt of `step` (R5-D2): diagged at once, the
    /// first cause kept while the same step keeps failing, the last replaced.
    fn note_failure(&mut self, mode: Mode, step: SetupStep, cause: &str) {
        let line = attempt_line(mode, step, cause);
        let _ = std::io::Write::write_all(&mut std::io::stderr().lock(), line.as_bytes());
        match &mut self.causes {
            Some(c) if c.step == step => {
                c.last = cause.to_owned();
                c.attempts = c.attempts.saturating_add(1);
            }
            _ => self.causes = Some(Causes { step, first: cause.to_owned(), last: cause.to_owned(), attempts: 1 }),
        }
    }

    /// `detail`, followed by the causes of `step`'s failures, if any.
    fn with_causes(&self, step: SetupStep, detail: impl Into<String>) -> String {
        let detail = detail.into();
        match &self.causes {
            Some(c) if c.step == step => format!("{detail} ({})", c.text()),
            _ => detail,
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "done": self.done.iter().map(|s| s.name()).collect::<Vec<_>>(),
            "init_retried": self.init_retried,
            "failed": self.failed.as_ref().map(|(s, c)| json!({"step": s.name(), "code_name": c})),
            "ledger": self.ledger,
            "causes": self.causes.as_ref().map(|c| json!({"step": c.step.name(), "first": c.first, "last": c.last, "attempts": c.attempts})),
        })
    }

    pub fn from_json(v: &Value) -> Option<SetupProgress> {
        let done = v["done"].as_array()?.iter().map(|s| s.as_str().and_then(SetupStep::parse)).collect::<Option<Vec<_>>>()?;
        let failed = match &v["failed"] {
            Value::Null => None,
            f => Some((SetupStep::parse(f["step"].as_str()?)?, f["code_name"].as_str().map(str::to_owned))),
        };
        // Older files have no causes; unreadable ones are dropped, never fatal.
        let c = &v["causes"];
        let causes = (|| {
            Some(Causes {
                step: SetupStep::parse(c["step"].as_str()?)?,
                first: c["first"].as_str()?.to_owned(),
                last: c["last"].as_str()?.to_owned(),
                attempts: c["attempts"].as_u64().and_then(|n| u32::try_from(n).ok()).unwrap_or(1),
            })
        })();
        Some(SetupProgress {
            done,
            init_retried: v["init_retried"].as_bool().unwrap_or(false),
            failed,
            ledger: v["ledger"].as_str().map(str::to_owned),
            causes,
        })
    }
}

/// The per-attempt diag line, `LEZ setup: the <mode> <command> attempt
/// failed: <cause>`: scrubbed, one line, capped at
/// [`crate::util::LONG_DIAG_CHARS`] rather than 240, so the whole cause
/// reaches the log (0.2.1 design 6.3; phase G D06 open problem 3).
pub fn attempt_line(mode: Mode, step: SetupStep, cause: &str) -> String {
    crate::util::diag_line_capped(
        &format!("LEZ setup: the {} {} attempt failed: {cause}", mode.name(), command_of(step)),
        crate::util::LONG_DIAG_CHARS,
    )
}

// ----- the cause of a failure (R5-D2) ------------------------------------------------------

/// The most of a cause's parts kept: the tool's own text, and its stderr tail.
const DETAIL_CHARS: usize = 170;
const TAIL_CHARS: usize = 150;

/// `s` cut to `n` characters, with "…" when cut.
fn cut(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_owned()
    } else {
        s.chars().take(n.saturating_sub(1)).collect::<String>() + "…"
    }
}

/// Words that never leave the pilot in a stderr line: a line that holds one
/// (once its paths are scrubbed, so `/private/tmp` is no secret) is
/// withheld whole.
const SECRET_WORDS: [&str; 11] = [
    "mnemonic",
    "seed",
    "secret",
    "password",
    "passphrase",
    "private key",
    "private_key",
    "privkey",
    "spend key",
    "view key",
    "recovery",
];

/// `s` without terminal escape sequences (`ESC [ … final byte`, and any
/// other `ESC x` pair).
fn strip_escapes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c != '\u{1b}' {
            out.push(c);
            continue;
        }
        if it.next_if_eq(&'[').is_some() {
            while let Some(x) = it.next() {
                if ('@'..='~').contains(&x) {
                    break;
                }
            }
        } else {
            it.next();
        }
    }
    out
}

/// Every run of 64 or more hexadecimal digits becomes `<hex>`: a stderr
/// line or a tool's text could hold a key.
fn mask_long_hex(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        out.push_str(if run.len() >= 64 { "<hex>" } else { run.as_str() });
        run.clear();
    };
    for c in s.chars() {
        if c.is_ascii_hexdigit() {
            run.push(c);
        } else {
            flush(&mut run, &mut out);
            out.push(c);
        }
    }
    flush(&mut run, &mut out);
    out
}

/// The last lines a tool wrote to stderr, safe to show (R5-D2: "a short
/// stderr tail with no secret"): escape sequences removed; each line's long
/// hex masked and the line scrubbed (no path, user name or address); a line
/// that then holds a secret word withheld; the last three, cut. `None` when
/// nothing is left.
pub fn safe_stderr_tail(text: &str) -> Option<String> {
    let lines: Vec<String> = strip_escapes(text)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| {
            let line = crate::util::scrub(&mask_long_hex(l));
            let lower = line.to_ascii_lowercase();
            if SECRET_WORDS.iter().any(|w| lower.contains(w)) {
                "(a line withheld)".to_owned()
            } else {
                line
            }
        })
        .filter(|l| !l.trim().is_empty())
        .collect();
    let tail = lines[lines.len().saturating_sub(3)..].join(" | ");
    (!tail.is_empty()).then(|| cut(&tail, TAIL_CHARS))
}

/// What one failed admin command says about itself (R5-D2), for the notice,
/// state and diag: its exit status (or timeout or signal), its stage and
/// code name when they say more than the exit, its own error text
/// (`detail`, or `outcome.detail`), why its reply could not be read, and
/// the tail of its stderr. Scrubbed, at most 240 characters.
pub fn admin_cause(command: &str, reply: &ToolReply, stderr_tail: Option<&str>) -> String {
    let mut s = format!("xmr-lez-admin {command} ");
    match (reply.timed_out, reply.exit) {
        (true, _) => s.push_str("timed out"),
        (false, None) => s.push_str("was ended by a signal"),
        (false, Some(c)) => s.push_str(&format!("exited {c}")),
    }
    let stage = reply.json["stage"].as_str().or(reply.json["outcome"]["stage"].as_str());
    match (stage, &reply.code_name) {
        (Some(st), Some(code)) => s.push_str(&format!(", {st} {code}")),
        (Some(st), None) if st != "error" => s.push_str(&format!(", {st}")),
        _ => {}
    }
    if reply.sequencer_bad {
        if let Some(q) = reply.json["sequencer"].as_str() {
            s.push_str(&format!(" (sequencer {q})"));
        }
    }
    let detail = reply.json["detail"].as_str().or(reply.json["outcome"]["detail"].as_str()).map(str::trim).filter(|d| !d.is_empty());
    match (detail, reply.malformed) {
        (Some(d), _) => s.push_str(&format!(": {}", cut(&crate::util::scrub(&mask_long_hex(d)), DETAIL_CHARS))),
        // A timeout or a signal is said above already.
        (None, Some(why)) if !reply.timed_out && reply.exit.is_some() => s.push_str(&format!(" ({why})")),
        _ => {}
    }
    if let Some(t) = stderr_tail.filter(|t| !t.is_empty()) {
        s.push_str(&format!("; stderr: {t}"));
    }
    crate::util::scrub(&s)
}

/// The once-only pause of one agreement (`APP` section 4, reorg and
/// equivocation rule).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PauseRecord {
    pub agreement_id: String,
    pub why: PauseWhy,
    /// The observer that marked it (`None` for an `AlreadyPublished`
    /// publish) and its node.
    pub observer: Option<String>,
    pub node: Option<String>,
    /// `Requested` before the send, then `Applied` or `Failed`.
    pub state: PauseMark,
    /// fix-pilot (review-pilot M5): set, on disk, just before the first
    /// `consumer-pause` is spawned. A `Requested` record that was never sent
    /// is sent after a restart; one that may have left never is again, so an
    /// operator's unpause stands. A record from before this field counts as
    /// sent.
    pub sent: bool,
}

fn why_name(why: PauseWhy) -> &'static str {
    match why {
        PauseWhy::SuspectReorg => "SUSPECT_REORG",
        PauseWhy::Equivocation => "EQUIVOCATION",
    }
}

impl PauseRecord {
    pub fn to_json(&self) -> Value {
        json!({
            "agreement_id": self.agreement_id,
            "why": why_name(self.why),
            "observer": self.observer,
            "node": self.node,
            "state": self.state.name(),
            "sent": self.sent,
        })
    }

    pub fn from_json(v: &Value) -> Option<PauseRecord> {
        let why = match v["why"].as_str()? {
            "SUSPECT_REORG" => PauseWhy::SuspectReorg,
            "EQUIVOCATION" => PauseWhy::Equivocation,
            _ => return None,
        };
        let state = match v["state"].as_str()? {
            "requested" => PauseMark::Requested,
            "applied" => PauseMark::Applied,
            "failed" => PauseMark::Failed,
            _ => return None,
        };
        Some(PauseRecord {
            agreement_id: v["agreement_id"].as_str().filter(|s| is_hex64(s))?.to_owned(),
            why,
            observer: v["observer"].as_str().map(str::to_owned),
            node: v["node"].as_str().map(str::to_owned),
            state,
            sent: v["sent"].as_bool().unwrap_or(true),
        })
    }
}

/// Where setup progress and pause records persist. Every save must be
/// durable before it returns `Ok` (P08: `pilot-state.json`, written
/// atomically).
pub trait SetupStore: Send + Sync {
    fn setup_progress(&self, mode: Mode) -> Result<SetupProgress, String>;
    fn save_setup_progress(&self, mode: Mode, progress: &SetupProgress) -> Result<(), String>;
    fn pause_record(&self, agreement_id: &str) -> Result<Option<PauseRecord>, String>;
    fn save_pause_record(&self, record: &PauseRecord) -> Result<(), String>;
    fn pause_records(&self) -> Result<Vec<PauseRecord>, String>;
}

/// An in-memory store (tests). `fail_saves` makes every save fail.
#[derive(Debug, Default)]
pub struct MemoryStore {
    pub progress: Mutex<BTreeMap<&'static str, SetupProgress>>,
    pub pauses: Mutex<BTreeMap<String, PauseRecord>>,
    pub fail_saves: Mutex<bool>,
}

impl MemoryStore {
    fn failing(&self) -> Result<(), String> {
        if *self.fail_saves.lock().unwrap() {
            Err("the pilot's state could not be saved".into())
        } else {
            Ok(())
        }
    }
}

impl SetupStore for MemoryStore {
    fn setup_progress(&self, mode: Mode) -> Result<SetupProgress, String> {
        Ok(self.progress.lock().unwrap().get(mode.name()).cloned().unwrap_or_default())
    }
    fn save_setup_progress(&self, mode: Mode, progress: &SetupProgress) -> Result<(), String> {
        self.failing()?;
        self.progress.lock().unwrap().insert(mode.name(), progress.clone());
        Ok(())
    }
    fn pause_record(&self, agreement_id: &str) -> Result<Option<PauseRecord>, String> {
        Ok(self.pauses.lock().unwrap().get(agreement_id).cloned())
    }
    fn save_pause_record(&self, record: &PauseRecord) -> Result<(), String> {
        self.failing()?;
        self.pauses.lock().unwrap().insert(record.agreement_id.clone(), record.clone());
        Ok(())
    }
    fn pause_records(&self) -> Result<Vec<PauseRecord>, String> {
        Ok(self.pauses.lock().unwrap().values().cloned().collect())
    }
}

// ----- readback ---------------------------------------------------------------------------

/// The deployment's `init` as its files show it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InitState {
    /// Neither `deployment.json` nor `secrets/<name>` exists.
    #[default]
    Absent,
    /// Something exists, but `init.complete` is not `true` (`InitIncomplete`).
    Incomplete,
    Complete,
}

/// `CFG` as read from LEZ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CfgRead {
    /// 64-hex set ids, in `CFG`'s order.
    pub allowed_sets: Vec<String>,
    pub min_threshold: u8,
    pub max_amount: u64,
    pub paused: bool,
}

/// What the pilot reads before each step to decide whether its readback
/// already holds. LEZ parts are `None` when they could not be read (then
/// the step runs; every step is idempotent in the tool).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Readback {
    pub init: InitState,
    /// Both programs built (image id and sha256 recorded).
    pub built: bool,
    /// Both headers read back at the loader.
    pub deployed: bool,
    /// `SET` exists for this mode's set.
    pub set_registered: Option<bool>,
    /// `APP`'s allowed sets.
    pub app_sets: Option<Vec<String>>,
    /// `CFG`: `Some(None)` when there is no `CFG` record.
    pub cfg: Option<Option<CfgRead>>,
}

/// The file parts of a readback, from `<dep_dir>/deployment.json` and
/// `<secrets>` (the deployment's `secrets/<name>` folder).
pub fn file_readback(dep_dir: &Path, secrets: &Path) -> (InitState, bool, bool) {
    let file = dep_dir.join("deployment.json");
    let Ok(text) = fs::read_to_string(&file) else {
        let init = if dep_dir.exists() || secrets.exists() { InitState::Incomplete } else { InitState::Absent };
        return (init, false, false);
    };
    let Ok(v) = serde_json::from_str::<Value>(&text) else {
        return (InitState::Incomplete, false, false);
    };
    let init = if v["init"]["complete"].as_bool() == Some(true) { InitState::Complete } else { InitState::Incomplete };
    let progs = [&v["attest"], &v["consumer"]];
    let built = progs.iter().all(|p| p["image_id"].as_str().is_some_and(|s| s.len() == 64) && p["bin_sha256"].is_string());
    let deployed = progs.iter().all(|p| p["header_readback"].is_object());
    (init, built, deployed)
}

// ----- a chain this version cannot use (0.2.1 design D17) --------------------------------

/// `deployment.json`'s key, and the value 0.2.0's `init` writes
/// (`xmr-lez-admin/src/main.rs:39-40`, `setup.rs:304-305`). The pre-release
/// alpha wrote none.
pub const PROGRAMS_ABI_KEY: &str = "programs_abi";
pub const PROGRAMS_ABI: &str = "v2";

/// Whether this version can use a mode's LEZ chain (0.2.1 design D17).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compat {
    /// Nothing says the chain is older (also: no chain yet). The existing
    /// checks still apply: `check_binaries` at each sequencer start.
    Usable,
    /// A chain made by an earlier version: start nothing on the LEZ side
    /// and run no setup.
    Older(OlderWhy),
}

/// Which rule of D17 found the chain older.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OlderWhy {
    /// Rule 1: `deployment.json` has no `programs_abi: "v2"`.
    NoProgramsAbi,
    /// Rule 2: its `bin_dir` is not the deployment's own `<root>/bin`.
    BinDirElsewhere,
    /// Rule 4: the store's raw progress names `build-programs`.
    OldStepNames,
}

impl OlderWhy {
    /// A diag clause (no path, no value from the file).
    pub fn text(self) -> &'static str {
        match self {
            OlderWhy::NoProgramsAbi => "its deployment.json has no programs_abi v2",
            OlderWhy::BinDirElsewhere => "its bin_dir is not the deployment's own bin folder",
            OlderWhy::OldStepNames => "its setup record names build-programs",
        }
    }
}

/// D17: whether the chain at `dep_dir` (`<data>/<mode>/lez/<mode>`) is one
/// this version cannot use, checked before either branch of the sequencer
/// start. Older when any of these holds:
///
/// 1. `deployment.json` exists without `programs_abi: "v2"`;
/// 2. its `bin_dir` is not the deployment's own `<data>/<mode>/lez/bin`
///    (`init --copy-binaries`, D12 of 0.2.0), compared as the same folder by
///    device and inode, by canonical paths when one of them does not exist
///    (R1-L8: a link to the right folder is the right folder);
/// 4. `deployment.json` exists and `raw_progress`, the store's `lez_setup`
///    record for the mode as stored (before [`SetupProgress::from_json`]
///    reads `build-programs` as `install-programs`), names `build-programs`
///    in `done`, `failed` or `causes`. A 0.2.0 save rewrote the name, so
///    rules 1 and 2 catch such chains. With no `deployment.json` there is no
///    chain to call older (VR V4): a stale record is dropped at the start
///    instead ([`forget_progress_without_chain`]).
///
/// Rule 3 (a builds list) is not built (D16). A `deployment.json` that
/// cannot be read or parsed is left to the existing paths (an incomplete
/// `init`), and so are binaries that differ from their record
/// (`check_binaries`, reason `binaries_changed`). `secrets` is the
/// deployment's `secrets/<mode>` folder; no rule reads it (kept for the
/// shared interface, `LEZ_BUILDS`).
pub fn chain_compat(dep_dir: &Path, secrets: &Path, raw_progress: &Value) -> Compat {
    let _ = secrets;
    if let Some(v) = fs::read_to_string(dep_dir.join("deployment.json")).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()) {
        if v[PROGRAMS_ABI_KEY].as_str() != Some(PROGRAMS_ABI) {
            return Compat::Older(OlderWhy::NoProgramsAbi);
        }
        let own = dep_dir.parent().map(|root| root.join("bin"));
        let named = v["bin_dir"].as_str().filter(|b| !b.is_empty()).map(PathBuf::from).filter(|b| b.is_absolute());
        match (named, own) {
            (Some(named), Some(own)) if same_folder(&named, &own) => {}
            _ => return Compat::Older(OlderWhy::BinDirElsewhere),
        }
    }
    if dep_dir.join("deployment.json").exists() && raw_names_old_steps(raw_progress) {
        return Compat::Older(OlderWhy::OldStepNames);
    }
    Compat::Usable
}

/// VR V4 (0.2.1): with no chain at all ([`InitState::Absent`]), a stored
/// setup record with steps done belongs to a chain that is gone. Its steps
/// must not count (`holds` trusts the record for `consumer-unpause` and
/// `show`), so the setup starts from a clean record. A record with nothing
/// done (an `init` that failed before it made anything) is kept, with its
/// one `init` retry. Returns whether a record was dropped.
pub fn forget_progress_without_chain(store: &dyn SetupStore, mode: Mode, init: InitState) -> Result<bool, String> {
    if init != InitState::Absent {
        return Ok(false);
    }
    if store.setup_progress(mode)?.done.is_empty() {
        return Ok(false);
    }
    store.save_setup_progress(mode, &SetupProgress::default())?;
    Ok(true)
}

/// Rule 4: the raw `lez_setup` record names step 2's pre-0.2.0 name.
fn raw_names_old_steps(raw: &Value) -> bool {
    let old = crate::state::OLD_INSTALL_PROGRAMS;
    raw["done"].as_array().is_some_and(|d| d.iter().any(|s| s.as_str() == Some(old)))
        || raw["failed"]["step"].as_str() == Some(old)
        || raw["causes"]["step"].as_str() == Some(old)
}

/// Whether `a` and `b` are the same folder: by device and inode when both
/// exist, else by their canonical forms (the longest existing ancestor
/// resolved, the rest appended).
fn same_folder(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (fs::metadata(a), fs::metadata(b)) {
        (Ok(x), Ok(y)) => x.dev() == y.dev() && x.ino() == y.ino(),
        (Ok(_), Err(_)) | (Err(_), Ok(_)) => false,
        (Err(_), Err(_)) => canonical_lenient(a) == canonical_lenient(b),
    }
}

/// `p` with its longest existing ancestor canonicalized and the rest kept;
/// `.` and `..` in the rest are resolved by name.
fn canonical_lenient(p: &Path) -> PathBuf {
    let mut rest = Vec::new();
    let mut base = p.to_path_buf();
    let resolved = loop {
        if let Ok(c) = fs::canonicalize(&base) {
            break c;
        }
        match (base.file_name().map(|n| n.to_owned()), base.parent().map(Path::to_path_buf)) {
            (Some(name), Some(parent)) => {
                rest.push(name);
                base = parent;
            }
            _ => break base,
        }
    };
    let mut out = resolved;
    for part in rest.iter().rev() {
        out.push(part);
    }
    let mut clean = PathBuf::new();
    for c in out.components() {
        match c {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                clean.pop();
            }
            c => clean.push(c),
        }
    }
    clean
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Whether a step's readback already holds (`APP` section 4). Dev's
/// `consumer-unpause` and `show` hold only by the store's record: the app
/// never unpauses consumption again once setup unpaused it.
pub fn holds(step: SetupStep, rb: &Readback, set_id: &str, progress: &SetupProgress, mode: Mode) -> bool {
    match step {
        SetupStep::Init => rb.init == InitState::Complete,
        SetupStep::InstallPrograms => rb.built,
        SetupStep::Deploy => rb.deployed,
        SetupStep::RegisterSet => rb.set_registered == Some(true),
        SetupStep::AllowSet => rb.app_sets.as_ref().is_some_and(|s| s.iter().any(|x| x == set_id)),
        SetupStep::ConsumerConfig => match &rb.cfg {
            Some(Some(c)) if c.allowed_sets.iter().any(|x| x == set_id) => {
                mode == Mode::Stagenet || (c.min_threshold == DEV_MIN_THRESHOLD && c.max_amount == DEV_MAX_AMOUNT)
            }
            _ => false,
        },
        SetupStep::ConsumerUnpause | SetupStep::Show => progress.has(step),
    }
}

// ----- the host ------------------------------------------------------------------------------

/// What setup needs from the pilot besides running `xmr-lez-admin`.
pub trait SetupHost {
    /// The readback before a step (files and in-process LEZ reads).
    fn readback(&self, mode: Mode, set_id: &str) -> Readback;
    /// Stops the sequencer of `home` ([`StandaloneProbe::stop`]).
    fn stop_sequencer(&self, home: &Path) -> Result<(), String>;
    /// The pid the home's `sequencer.pid` names, if it runs and its command
    /// line vouches for the home.
    fn vouched(&self, home: &Path) -> Option<u32>;
    /// `Some(pid if known)` when something listens on `port`.
    fn listener(&self, port: u16) -> Option<Option<u32>>;
    /// Waits for the next LEZ block before an exit-3 rerun.
    fn wait_block(&self) {}
    /// Setup moved to `step` (for state; optional).
    fn running(&self, _step: SetupStep) {}
    /// fix-pilot (review-pilot H2): record an admin command's process group
    /// while it runs, so that the stop kills it and the `children` event
    /// names it. False once the stop has begun: the caller kills the group.
    fn register_cli(&self, _pgid: u32) -> bool {
        true
    }
    fn unregister_cli(&self, _pgid: u32) {}
    /// The stack is stopping: no further command starts.
    fn stopping(&self) -> bool {
        false
    }
}

/// The real sequencer probe a host delegates to: the standalone module's
/// `stop`, `stack::vouched_sequencer`, and `procs::listeners_in`.
///
/// X02 (design 3.6, D11): resources mode has no Python, so the stop is the
/// Rust module's (`xmr_lez_standalone::run::stop`). `lez_standalone.py` is
/// run only when the layout names it and a `python3` (alpha mode, the
/// developer override, and the tests' stand-in), as `stack.rs` does.
#[derive(Debug, Clone)]
pub struct StandaloneProbe {
    /// Alpha mode only; empty in resources mode (`layout::Programs`).
    pub python3: PathBuf,
    /// Alpha mode only; empty in resources mode.
    pub lez_standalone: PathBuf,
    pub bin_dir: PathBuf,
    /// The stop's report goes here, 0600 (`<data>/<mode>/secrets/logs/lez_standalone.log`).
    pub log: Option<PathBuf>,
}

/// Appends `line` to a 0600 log, if there is one; a log that cannot be
/// written is skipped (the stop's result is what counts).
fn append_log(log: Option<&Path>, line: &str) {
    let Some(p) = log else { return };
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).mode(0o600).open(p) {
        let _ = io::Write::write_all(&mut f, format!("{}\n", line.trim_end()).as_bytes());
    }
}

impl StandaloneProbe {
    /// The layout names `lez_standalone.py` and a `python3` (alpha mode).
    pub fn uses_python(&self) -> bool {
        !self.python3.as_os_str().is_empty() && !self.lez_standalone.as_os_str().is_empty()
    }

    /// Stops the home's sequencer: SIGTERM to the process the home vouches
    /// for, SIGKILL after 3 s. In resources mode the Rust module does it in
    /// process; in alpha mode `python3 -I lez_standalone.py --bin-dir <bin>
    /// stop --home H --timeout 3`, cleared environment, stdin `/dev/null`,
    /// its own group, killed after 6 s.
    pub fn stop(&self, home: &Path) -> Result<(), String> {
        if !self.uses_python() {
            let r = xmr_lez_standalone::run::stop(home, Duration::from_secs(3));
            append_log(self.log.as_deref(), &format!("# stop {}", r.as_ref().map(|s| s.to_json()).unwrap_or_else(|e| format!("error: {e}"))));
            return r.map(|_| ()).map_err(|e| format!("the LEZ sequencer's stop failed: {e}"));
        }
        let mut cmd = Command::new(&self.python3);
        cmd.arg("-I").arg(&self.lez_standalone).arg("--bin-dir").arg(&self.bin_dir);
        cmd.args(["stop".as_ref(), "--home".as_ref(), home.as_os_str(), "--timeout".as_ref(), "3".as_ref()]);
        cmd.env_clear().env("PATH", layout::CHILD_PATH);
        for k in ["HOME", "TMPDIR"] {
            if let Some(v) = std::env::var_os(k) {
                cmd.env(k, v);
            }
        }
        let err = match &self.log {
            Some(p) => fs::OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(p)
                .map(Stdio::from)
                .unwrap_or_else(|_| Stdio::null()),
            None => Stdio::null(),
        };
        cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(err);
        let mut child = crate::procs::spawn_in_own_group(&mut cmd).map_err(|e| format!("lez_standalone.py did not start: {e}"))?;
        let deadline = Instant::now() + Duration::from_secs(6);
        loop {
            match child.try_wait() {
                Ok(Some(s)) if s.success() => return Ok(()),
                Ok(Some(s)) => return Err(format!("lez_standalone.py stop exited {}", s.code().unwrap_or(-1))),
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
                _ => {
                    if let Ok(pg) = libc::pid_t::try_from(child.id()) {
                        crate::procs::killpg(pg, libc::SIGKILL);
                    }
                    let _ = child.wait();
                    return Err("lez_standalone.py stop did not finish within 6 s".into());
                }
            }
        }
    }

    pub fn vouched(home: &Path) -> Option<u32> {
        crate::stack::vouched_sequencer(home)
    }

    pub fn listener(port: u16) -> Option<Option<u32>> {
        crate::procs::listeners_in(port, port).into_iter().next().map(|(_, pid)| pid)
    }
}

// ----- running the admin tool -----------------------------------------------------------

/// Runs one command in place of the process (tests): exit status and stdout.
pub type AdminExec = std::sync::Arc<dyn Fn(&ToolCommand) -> (Option<i32>, String) + Send + Sync>;

/// How the admin tool is run: its folder, the base environment (`PATH`,
/// `HOME`, `TMPDIR`), and its stderr log.
#[derive(Clone)]
pub struct AdminRun {
    /// The folder of `xmr-lez-admin` (the resources folder, `target/release`
    /// or `XMR_PILOT_PROGRAMS`).
    pub programs: PathBuf,
    /// The layout's `alpha`: the resources folder in resources mode, else the
    /// alpha folder. Setup finds the prebuilt guests and the LEZ binaries
    /// through it ([`AdminRun::programs_layout`]); the tool never gets it.
    pub alpha: PathBuf,
    /// The process environment's `PATH`, `HOME`, `TMPDIR`.
    pub env: Vec<(String, String)>,
    /// Unused since X02: there is no guest build, so no `cargo` (design 2.3).
    /// Kept because the engine still fills it.
    #[allow(dead_code)]
    pub cargo: Option<PathBuf>,
    /// Dev's LEZ bin folder (`init --bin-dir`); `None` for stagenet, whose
    /// comes from [`AdminRun::programs_layout`].
    pub lez_bin: Option<PathBuf>,
    pub stderr_log: Option<PathBuf>,
    pub busy: BusyRetry,
    /// `None`: the real process. Tests may run commands in process.
    pub exec: Option<AdminExec>,
}

impl std::fmt::Debug for AdminRun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminRun").field("programs", &self.programs).field("in_process", &self.exec.is_some()).finish()
    }
}

impl AdminRun {
    /// The tool's environment: only `ADMIN_ENV`'s names (`PATH`, `HOME`,
    /// `TMPDIR`) as given. No `CARGO_HOME`, no `XMR_ALPHA_DIR`, no
    /// `LEZ_BIN_DIR` (design 2.3, 3.6, D12; X02).
    pub fn tool_env(&self) -> ToolEnv {
        ToolEnv::new(Tool::Admin, self.env.clone())
    }

    /// The programs as the pilot's own layout resolves them from
    /// [`AdminRun::alpha`]: resources mode when that folder holds the
    /// package's `programs/` (design D10), else alpha mode; each with the
    /// `XMR_PILOT_PROGRAMS` and `XMR_LEZ_BIN_DIR` overrides, as at `serve`.
    pub fn programs_layout(&self) -> layout::Programs {
        if self.alpha.join(layout::GUESTS_DIR).is_dir() {
            layout::Programs::from_env_resources(&self.alpha)
        } else {
            layout::Programs::from_env(&self.alpha)
        }
    }

    pub fn command(&self, args: Vec<OsString>, timeout: Duration) -> ToolCommand {
        let c = ToolCommand::new(Tool::Admin, &self.programs, args, self.tool_env(), timeout);
        match &self.stderr_log {
            Some(l) => c.stderr_to(l.clone()),
            None => c,
        }
    }

    /// One counted try (lock-busy runs are rerun and not counted). Each
    /// process's group is registered with `host` while it runs (review-pilot
    /// H2); none starts once the stack is stopping.
    pub fn run(&self, args: Vec<OsString>, timeout: Duration, host: &dyn SetupHost) -> io::Result<(ToolReply, Option<i32>, String)> {
        self.run_with_stderr(args, timeout, host).map(|(reply, exit, stdout, _)| (reply, exit, stdout))
    }

    /// [`AdminRun::run`], plus what the counted try wrote to its stderr log,
    /// made safe to show ([`safe_stderr_tail`]; R5-D2). `None` without a log,
    /// in process, or when it wrote nothing.
    pub fn run_with_stderr(
        &self,
        args: Vec<OsString>,
        timeout: Duration,
        host: &dyn SetupHost,
    ) -> io::Result<(ToolReply, Option<i32>, String, Option<String>)> {
        let stopping = || io::Error::new(io::ErrorKind::Interrupted, "the stack is stopping");
        if host.stopping() {
            return Err(stopping());
        }
        if let Some(exec) = &self.exec {
            let (exit, stdout) = exec(&self.command(args, timeout));
            return Ok((lez::parse_reply(ReplyKind::Admin, exit, false, &stdout), exit, stdout, None));
        }
        let cmd = self.command(args, timeout);
        let mut busy = 0;
        loop {
            // Where this try's stderr starts in the shared log.
            let from = self.stderr_log.as_deref().and_then(|l| fs::metadata(l).ok()).map_or(0, |m| m.len());
            let mut running = lez::spawn(&cmd)?;
            let pgid = u32::try_from(running.pgid()).unwrap_or(0);
            if !host.register_cli(pgid) {
                running.kill_group();
                let _ = running.wait();
                return Err(stopping());
            }
            let output = running.wait();
            host.unregister_cli(pgid);
            let reply = lez::parse_reply(ReplyKind::Admin, output.exit, output.timed_out, output.stdout());
            if reply.lock_busy && busy < self.busy.max_busy && !host.stopping() {
                busy += 1;
                std::thread::sleep(self.busy.pause);
                continue;
            }
            if host.stopping() {
                // Killed by the stop, or ended during it: not a failure of
                // the step, and not a used retry.
                return Err(stopping());
            }
            let tail = self.stderr_log.as_deref().and_then(|l| stderr_since(l, from)).and_then(|t| safe_stderr_tail(&t));
            return Ok((reply, output.exit, output.stdout().to_owned(), tail));
        }
    }
}

/// What `log` gained from byte `from` on (at most its last 4 KiB), as text.
fn stderr_since(log: &Path, from: u64) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = fs::File::open(log).ok()?;
    let len = f.metadata().ok()?.len();
    if len <= from {
        return None;
    }
    f.seek(SeekFrom::Start(from.max(len.saturating_sub(4096)))).ok()?;
    let mut bytes = Vec::new();
    f.read_to_end(&mut bytes).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn os(s: &str) -> OsString {
    OsString::from(s)
}

/// The words of a setup outcome, the pilot's own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupOutcome {
    pub view: LezSetupView,
    pub alerts: Vec<Alert>,
    /// `register-set`'s ledger action.
    pub ledger: Option<String>,
    /// The mode's set id S.
    pub set_id: Option<String>,
    /// The commands run, in order (the admin command names).
    pub ran: Vec<String>,
}

impl SetupOutcome {
    fn new() -> SetupOutcome {
        SetupOutcome { view: LezSetupView::default(), alerts: Vec::new(), ledger: None, set_id: None, ran: Vec::new() }
    }

    fn fail(mut self, step: Option<SetupStep>, code: Option<String>, detail: impl Into<String>) -> SetupOutcome {
        self.view = LezSetupView { phase: SetupPhase::Failed, step, code_name: code, detail: detail.into() };
        self
    }
}

/// How one step's command ended.
enum StepEnd {
    Ok(ToolReply, String),
    /// The reply, and its cause ([`admin_cause`]; R5-D2).
    Failed(ToolReply, String),
    /// Still open after the reruns, or the tool did not start: the cause.
    Stuck(String),
    /// The stack is stopping (review-pilot H2): nothing is recorded as
    /// failed, and the next start resumes the step.
    Stopped,
}

/// The outcome of a setup cut short by the stop.
fn stopped_by_stop(mut out: SetupOutcome, step: SetupStep) -> SetupOutcome {
    out.view = LezSetupView {
        phase: SetupPhase::NotStarted,
        step: Some(step),
        code_name: None,
        detail: "LEZ setup stopped with the stack; it resumes at the next start".into(),
    };
    out
}

fn show_ok(exit: Option<i32>, stdout: &str) -> bool {
    exit == Some(0) && serde_json::from_str::<Value>(stdout.trim()).ok().is_some_and(|v| v["stage"] == "ok")
}

/// Runs a step's command: exit 3 reruns it (after a block) up to
/// [`MAX_OPEN_RERUNS`] times; exit 0 is done; anything else fails it.
fn run_step(run: &AdminRun, host: &dyn SetupHost, step: SetupStep, args: &[OsString], timeout: Duration, ran: &mut Vec<String>) -> StepEnd {
    for i in 0..=MAX_OPEN_RERUNS {
        if i > 0 {
            host.wait_block();
        }
        if host.stopping() {
            return StepEnd::Stopped;
        }
        ran.push(command_of(step).to_owned());
        let (reply, exit, stdout, tail) = match run.run_with_stderr(args.to_vec(), timeout, host) {
            Ok(r) => r,
            Err(_) if host.stopping() => return StepEnd::Stopped,
            Err(e) => {
                return StepEnd::Stuck(crate::util::scrub(&format!("xmr-lez-admin did not start ({}: {e})", e.kind())));
            }
        };
        let failed = |reply: ToolReply| {
            let cause = admin_cause(command_of(step), &reply, tail.as_deref());
            StepEnd::Failed(reply, cause)
        };
        if step == SetupStep::Show {
            if show_ok(exit, &stdout) {
                return StepEnd::Ok(reply, stdout);
            }
            if exit == Some(3) {
                continue;
            }
            return failed(reply);
        }
        match lez::exit_class(reply.stage) {
            Some(0) if matches!(reply.stage, LezStage::Applied | LezStage::AlreadyApplied) => return StepEnd::Ok(reply, stdout),
            Some(3) => continue,
            _ => return failed(reply),
        }
    }
    StepEnd::Stuck(format!("{} is still open on LEZ; lez_setup resumes it", command_of(step)))
}

/// The ledger action of a `register-set` reply.
fn ledger_of(stdout: &str) -> Option<String> {
    let v: Value = serde_json::from_str(stdout.trim()).ok()?;
    if v["ledger"]["before_send"] == true {
        Some("before_send".into())
    } else if v["ledger"]["already_listed"] == true {
        Some("already_listed".into())
    } else {
        None
    }
}

/// A failed step's outcome: the pilot's own sentence, then the causes the
/// progress holds for that step (R5-D2).
fn step_failed(out: SetupOutcome, step: SetupStep, r: &ToolReply, p: &SetupProgress) -> SetupOutcome {
    let name = command_of(step);
    let detail = match (r.stage, r.code_name.as_deref()) {
        (_, Some(_)) => format!("{name} was refused: {}", crate::wording::lez_refusal_words(r.code_name.as_deref(), None)),
        (LezStage::Unknown, _) => format!("{name} stopped: the LEZ sequencer failed the identity check"),
        (LezStage::Reverted, _) => format!("{name} was reverted on LEZ"),
        _ => format!("{name} failed ({})", r.stage.name()),
    };
    out.fail(Some(step), r.code_name.clone(), p.with_causes(step, detail))
}

// ----- the install's own chains (dev and stagenet) ---------------------------------------

/// The admin command of a setup step, which is also its name in state and
/// `lez_setup.done` (R3-D7). Step 2 is `install-programs`: the prebuilt
/// guests, no compiler (design 1.2, 2.3; `build-programs` is gone from the
/// v2 tool, and its old step name is only read, `SetupStep::parse`).
pub fn command_of(step: SetupStep) -> &'static str {
    match step {
        SetupStep::InstallPrograms => "install-programs",
        s => s.name(),
    }
}

/// One of the install's own LEZ chains, as its eight setup commands name it
/// (design 1.2, 1.3, D3, D12): dev is kind `app-dev` in `<data>/dev/lez`,
/// policy `development`, 2 s blocks, B+40/B+41; stagenet is kind
/// `app-stagenet` in `<data>/stagenet/lez`, policy `stage-a`, 15 s blocks,
/// B+90/B+91. `init` copies the LEZ binaries into `<root>/bin`, and the
/// chain runs from that copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    pub mode: Mode,
    /// `<data>/<mode>/lez`, the tool's `--root`.
    pub root: PathBuf,
    /// `<data>/<mode>/setup.json`, which `register-set` reads.
    pub observers_file: PathBuf,
    /// The RPC port P (`layout::lez_ports`); the ops port is P+1.
    pub port: u16,
    /// The LEZ binaries `init --bin-dir … --copy-binaries` copies.
    pub lez_bin: PathBuf,
    /// The prebuilt guests of the chain's policy (`install-programs --from`).
    pub guests: PathBuf,
}

impl Chain {
    /// The deployment's name, `dev` or `stagenet`.
    pub fn deployment(&self) -> &'static str {
        self.mode.name()
    }
    pub fn kind(&self) -> &'static str {
        match self.mode {
            Mode::Dev => "app-dev",
            Mode::Stagenet => "app-stagenet",
        }
    }
    pub fn policy(&self) -> &'static str {
        layout::policy(self.mode)
    }
    /// The interval `init` sets (design 1.3).
    pub fn init_interval(&self) -> &'static str {
        match self.mode {
            Mode::Dev => "2s",
            Mode::Stagenet => "15s",
        }
    }
    pub fn dep_dir(&self) -> PathBuf {
        self.root.join(self.deployment())
    }
    pub fn secrets(&self) -> PathBuf {
        self.root.join("secrets").join(self.deployment())
    }
    pub fn home(&self) -> PathBuf {
        self.secrets().join("sequencer")
    }
    pub fn ledger(&self) -> PathBuf {
        self.root.join("registered-sets.jsonl")
    }

    fn rpc_ports(&self) -> [(u16, String); 2] {
        let m = self.mode.name();
        [(self.port, format!("the {m} LEZ sequencer's RPC")), (self.port.saturating_add(1), format!("the {m} LEZ sequencer's ops port"))]
    }

    /// The chain's block interval: the deployment's own once `init`
    /// recorded it, before that the one `init` sets.
    pub fn interval(&self) -> Duration {
        lez::block_interval_of(&self.dep_dir())
            .or_else(|| lez::parse_interval(self.init_interval()))
            .unwrap_or_else(|| lez::block_interval(self.mode))
    }

    /// A step's limit, from the chain's block interval (review-feasibility
    /// L3): `(60 + 10) × interval + 60 s`, as the setup commands pass no
    /// `--wait-blocks` (2 s: 200 s; 15 s: 1110 s). `init` gets at least
    /// [`INIT_TIMEOUT`].
    pub fn step_timeout(&self, step: SetupStep) -> Duration {
        let t = lez::tool_timeout_at(None, self.interval());
        match step {
            SetupStep::Init => t.max(INIT_TIMEOUT),
            _ => t,
        }
    }

    /// The command line of `step`; `consumer` is consumer-config's rest
    /// ([`consumer_config_rest`]).
    pub fn args(&self, step: SetupStep, set_id: &str, consumer: &[OsString]) -> Vec<OsString> {
        let rest: Vec<OsString> = match step {
            SetupStep::Init => vec![
                os("--kind"),
                os(self.kind()),
                os("--port"),
                os(&self.port.to_string()),
                os("--block-interval"),
                os(self.init_interval()),
                os("--policy"),
                os(self.policy()),
                os("--bin-dir"),
                self.lez_bin.as_os_str().to_owned(),
                os("--copy-binaries"),
            ],
            SetupStep::InstallPrograms => vec![os("--from"), self.guests.as_os_str().to_owned()],
            SetupStep::Deploy => vec![os("--immutable")],
            SetupStep::RegisterSet => vec![os("--observers"), self.observers_file.clone().into_os_string()],
            SetupStep::AllowSet => vec![os("--app-id"), os(APP_ID), os("--set-id"), os(set_id)],
            SetupStep::ConsumerConfig => consumer.to_vec(),
            SetupStep::ConsumerUnpause => vec![os("--app-id"), os(APP_ID), os("--reason"), os(&format!("{} setup", self.mode.name()))],
            SetupStep::Show => vec![os("--app-id"), os(APP_ID)],
        };
        lez::admin_args(command_of(step), self.deployment(), Some(&self.root), &rest)
    }
}

/// The first `consumer-config` of a chain (dev's always): S alone, the
/// threshold 3 and at most 10 XMR (`APP` section 4, dev step 5).
fn first_consumer_config(set_id: &str) -> Vec<OsString> {
    vec![
        os("--app-id"),
        os(APP_ID),
        os("--allowed-set"),
        os(set_id),
        os("--min-threshold"),
        os(&DEV_MIN_THRESHOLD.to_string()),
        os("--max-amount"),
        os(&DEV_MAX_AMOUNT.to_string()),
    ]
}

/// `consumer-config`'s rest for `chain`. Dev: always the first config.
/// Stagenet: the first config on a chain without `CFG`; once `CFG` exists,
/// its sets kept and S added once, its threshold and maximum, with
/// `--expect-allowed-set` ([`stagenet_consumer_config_rest`]).
/// `Err((code, why))` when `CFG` could not be read.
fn consumer_config_rest(chain: &Chain, cfg: Option<&Option<CfgRead>>, set_id: &str) -> Result<Vec<OsString>, (Option<String>, String)> {
    match (chain.mode, cfg) {
        (Mode::Dev, _) | (Mode::Stagenet, Some(None)) => Ok(first_consumer_config(set_id)),
        (Mode::Stagenet, Some(Some(c))) => stagenet_consumer_config_rest(Some(c), set_id).map_err(|e| (Some("NotConfigured".into()), e)),
        (Mode::Stagenet, None) => Err((None, "the consumer's configuration could not be read from LEZ".into())),
    }
}

/// The set id S of a mode's setup file (`deployment.observer_set_id`).
pub fn set_id_of(setup_file: &Path) -> Result<String, String> {
    let v: Value = fs::read_to_string(setup_file)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .ok_or("the observers' setup file cannot be read")?;
    v["deployment"]["observer_set_id"].as_str().filter(|s| is_hex64(s)).map(str::to_owned).ok_or_else(|| "the observers' setup file has no set id".into())
}

/// The port base B a setup file recorded (`port_base`; one from before
/// bases keeps 18700, as `stack::Setup::base`).
pub fn recorded_base(setup_file: &Path) -> Result<u16, String> {
    let v: Value = fs::read_to_string(setup_file)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .ok_or("the observers' setup file cannot be read")?;
    let base = match &v["port_base"] {
        Value::Null => layout::DEFAULT_BASE,
        b => b.as_u64().and_then(|b| u16::try_from(b).ok()).ok_or("the observers' setup file has a bad port_base")?,
    };
    layout::check_base(base)?;
    Ok(base)
}

/// Before `init` runs again after a failed one: stop the home's sequencer,
/// require no vouched pid and P, P+1 free, refuse if `register-set` wrote
/// its ledger line, and only then delete `<root>/<name>` and
/// `<root>/secrets/<name>`. On any refusal nothing is deleted.
pub fn clear_failed_init(chain: &Chain, host: &dyn SetupHost) -> Result<(), String> {
    let m = chain.mode.name();
    let refuse = |why: String| Err(format!("the failed {m} LEZ init was not cleared and nothing was deleted: {why}"));
    let ledger_used = fs::read_to_string(chain.ledger()).map(|t| t.lines().any(|l| !l.trim().is_empty())).unwrap_or(false);
    if ledger_used {
        return refuse(format!("register-set already wrote its ledger line; {}", again_words(chain.mode)));
    }
    let home = chain.home();
    if let Err(e) = host.stop_sequencer(&home) {
        stop_diag(&home, &format!("before the {m} LEZ init retry"), &e);
    }
    if let Some(pid) = host.vouched(&home) {
        return refuse(format!("its sequencer (pid {pid}) is still running"));
    }
    for (port, what) in chain.rpc_ports() {
        if let Some(pid) = host.listener(port) {
            let who = pid.map(|p| format!(" by pid {p}")).unwrap_or_default();
            return refuse(format!("port {port}, {what}, is in use{who}, and nothing vouches for it"));
        }
    }
    for dir in [chain.dep_dir(), chain.secrets()] {
        if dir.exists() {
            fs::remove_dir_all(&dir).map_err(|e| format!("the failed {m} LEZ init could not be cleared ({})", e.kind()))?;
        }
    }
    Ok(())
}

/// The diag of a sequencer stop that failed around a failed `init`. CI2
/// (F2): a home that was never set up has no sequencer, and "the stop
/// failed … no lez_standalone.json" there sent readers after the wrong
/// error, so it says so instead.
fn stop_diag(home: &Path, when: &str, e: &str) {
    if home.join(xmr_lez_standalone::STATE_FILE).is_file() {
        crate::diag!("{when}: {e}");
    } else {
        crate::diag!("{when}: no sequencer to stop (its home was never set up)");
    }
}

/// How a chain is set up again from scratch: dev has `reset_dev`; stagenet
/// has no reset in 0.2.0 (design Q5), because its wallets can hold coins.
fn again_words(mode: Mode) -> &'static str {
    match mode {
        Mode::Dev => "reset dev to set it up again",
        Mode::Stagenet => "stagenet has no reset in this version, so its LEZ chain is set up again only by hand",
    }
}

fn save(store: &dyn SetupStore, mode: Mode, p: &SetupProgress) -> Result<(), String> {
    store.save_setup_progress(mode, p)
}

/// Records a failed or stuck attempt's cause (diagged, and kept as the
/// first or last; R5-D2). Other ends record nothing.
fn note_end(p: &mut SetupProgress, mode: Mode, step: SetupStep, end: &StepEnd) {
    if let StepEnd::Failed(_, cause) | StepEnd::Stuck(cause) = end {
        p.note_failure(mode, step, cause);
    }
}

/// Runs or resumes a chain's setup (`APP` section 4, design 1.2): every
/// step in order, skipping those whose readback holds; exit 3 reruns; a
/// failed `init` is cleared and run once more; `AllowedSetChanged` re-reads
/// `CFG` and retries once, with an alert.
pub fn run_chain_setup(chain: &Chain, set_id: &str, run: &AdminRun, host: &dyn SetupHost, store: &dyn SetupStore) -> SetupOutcome {
    let mode = chain.mode;
    let mut out = SetupOutcome::new();
    out.set_id = Some(set_id.to_owned());
    let mut p = match store.setup_progress(mode) {
        Ok(p) => p,
        Err(e) => return out.fail(None, None, e),
    };
    out.ledger = p.ledger.clone();
    p.failed = None;
    let twice = || format!("the {} LEZ init failed twice; {}", mode.name(), again_words(mode));
    // R3-D2 (W02 F2): a failed init leaves no sequencer of the install's own
    // running, also when nothing vouches for it: the home's stop stops the
    // process its start recorded as spawned.
    let stop_after_failed_init = || {
        if let Err(e) = host.stop_sequencer(&chain.home()) {
            stop_diag(&chain.home(), &format!("after the failed {} LEZ init", mode.name()), &e);
        }
    };
    for step in SetupStep::ALL {
        if host.stopping() {
            return stopped_by_stop(out, step);
        }
        let mut rb = host.readback(mode, set_id);
        if holds(step, &rb, set_id, &p, mode) {
            p.mark(step);
            if let Err(e) = save(store, mode, &p) {
                return out.fail(Some(step), None, e);
            }
            continue;
        }
        host.running(step);
        out.view = LezSetupView { phase: SetupPhase::Running, step: Some(step), code_name: None, detail: String::new() };
        if step == SetupStep::Init && rb.init == InitState::Incomplete {
            // A crash or failure left an incomplete init: clear it first.
            if p.init_retried {
                stop_after_failed_init();
                return out.fail(Some(step), Some("InitIncomplete".into()), p.with_causes(step, twice()));
            }
            if let Err(e) = clear_failed_init(chain, host) {
                return out.fail(Some(step), Some("InitIncomplete".into()), p.with_causes(step, e));
            }
            p.init_retried = true;
            if let Err(e) = save(store, mode, &p) {
                return out.fail(Some(step), None, e);
            }
        }
        let mut retried_cas = false;
        let end = loop {
            let consumer = if step == SetupStep::ConsumerConfig {
                match consumer_config_rest(chain, rb.cfg.as_ref(), set_id) {
                    Ok(c) => c,
                    Err((code, why)) => return out.fail(Some(step), code, why),
                }
            } else {
                Vec::new()
            };
            let args = chain.args(step, set_id, &consumer);
            if mode == Mode::Stagenet && !stagenet_may_run(command_of(step), &args) {
                return out.fail(Some(step), None, "the pilot does not run this on stagenet");
            }
            // Each try reads the chain's interval afresh: `init` records it.
            let timeout = chain.step_timeout(step);
            let mut end = run_step(run, host, step, &args, timeout, &mut out.ran);
            note_end(&mut p, mode, step, &end);
            if step == SetupStep::Init && matches!(end, StepEnd::Failed(..)) {
                if p.init_retried {
                    let code = if let StepEnd::Failed(r, _) = &end { r.code_name.clone() } else { None };
                    p.failed = Some((step, code.clone()));
                    let _ = save(store, mode, &p);
                    stop_after_failed_init();
                    return out.fail(Some(step), code, p.with_causes(step, twice()));
                }
                if let Err(e) = clear_failed_init(chain, host) {
                    p.failed = Some((step, Some("InitIncomplete".into())));
                    let _ = save(store, mode, &p);
                    return out.fail(Some(step), Some("InitIncomplete".into()), p.with_causes(step, e));
                }
                p.init_retried = true;
                if let Err(e) = save(store, mode, &p) {
                    return out.fail(Some(step), None, e);
                }
                end = run_step(run, host, step, &args, chain.step_timeout(step), &mut out.ran);
                note_end(&mut p, mode, step, &end);
            }
            match &end {
                StepEnd::Failed(r, _) if step == SetupStep::ConsumerConfig && r.code_name.as_deref() == Some("AllowedSetChanged") && !retried_cas => {
                    retried_cas = true;
                    out.alerts.push(Alert::warning(
                        "the consumer's allowed sets changed on LEZ while the app added this set; the app read them again and retried once",
                    ));
                    rb = host.readback(mode, set_id);
                    if holds(step, &rb, set_id, &p, mode) {
                        break None;
                    }
                }
                _ => break Some(end),
            }
        };
        match end {
            None => {
                p.mark(step);
                if let Err(e) = save(store, mode, &p) {
                    return out.fail(Some(step), None, e);
                }
            }
            Some(StepEnd::Stopped) => return stopped_by_stop(out, step),
            Some(StepEnd::Ok(_, stdout)) => {
                if step == SetupStep::RegisterSet {
                    p.ledger = ledger_of(&stdout);
                    out.ledger = p.ledger.clone();
                }
                p.mark(step);
                if let Err(e) = save(store, mode, &p) {
                    return out.fail(Some(step), None, e);
                }
            }
            Some(StepEnd::Failed(r, _)) => {
                p.failed = Some((step, r.code_name.clone()));
                let _ = save(store, mode, &p);
                if step == SetupStep::Init {
                    stop_after_failed_init();
                    return out.fail(Some(step), r.code_name.clone(), p.with_causes(step, twice()));
                }
                if r.code_name.as_deref() == Some("AllowedSetChanged") {
                    out.alerts.push(Alert::error("the consumer's allowed sets changed on LEZ again; the app stopped and changed nothing"));
                }
                if r.code_name.as_deref() == Some("SetRegisteredElsewhere") {
                    return out.fail(
                        Some(step),
                        r.code_name.clone(),
                        p.with_causes(step, "this observer set is registered on another LEZ zone; only new observers (a new set epoch) get past it"),
                    );
                }
                return step_failed(out, step, &r, &p);
            }
            Some(StepEnd::Stuck(why)) => {
                p.failed = Some((step, None));
                let _ = save(store, mode, &p);
                // One attempt: its cause is the detail; more: the first and
                // the last (R5-D2).
                let detail = match &p.causes {
                    Some(c) if c.step == step && c.attempts > 1 => p.with_causes(step, format!("{} did not finish", command_of(step))),
                    _ => why,
                };
                return out.fail(Some(step), None, detail);
            }
        }
    }
    let detail = match mode {
        Mode::Dev => "the dev LEZ deployment is set up",
        Mode::Stagenet => "this install's stagenet LEZ chain is set up and this observer set is registered on it",
    };
    out.view = LezSetupView { phase: SetupPhase::Done, step: None, code_name: None, detail: detail.into() };
    out
}

// ----- dev setup ----------------------------------------------------------------------------

/// The dev deployment's paths and parameters, as the engine gives them.
#[derive(Debug, Clone)]
pub struct DevSetup {
    /// `<data>/dev`.
    pub dev: PathBuf,
    /// The port base B; the sequencer takes B+40 and B+41.
    pub base: u16,
    /// The dev LEZ bin: `init --bin-dir … --copy-binaries` copies it into
    /// `<data>/dev/lez/bin` (design D10, D12).
    pub lez_bin: PathBuf,
    /// Unused since X02: `install-programs` needs no build root. Kept
    /// because the engine still fills it.
    #[allow(dead_code)]
    pub tmp: PathBuf,
}

impl DevSetup {
    pub fn root(&self) -> PathBuf {
        self.dev.join("lez")
    }
    pub fn dep_dir(&self) -> PathBuf {
        self.root().join("dev")
    }
    pub fn secrets(&self) -> PathBuf {
        self.root().join("secrets").join("dev")
    }
    pub fn home(&self) -> PathBuf {
        self.secrets().join("sequencer")
    }
    pub fn ledger(&self) -> PathBuf {
        self.root().join("registered-sets.jsonl")
    }
    pub fn observers_file(&self) -> PathBuf {
        self.dev.join("setup.json")
    }

    /// The dev chain: `--from <guests>/development` from the layout `run`
    /// names (in resources mode `<resources>/programs/development`).
    pub fn chain(&self, run: &AdminRun) -> Chain {
        Chain {
            mode: Mode::Dev,
            root: self.root(),
            observers_file: self.observers_file(),
            port: layout::lez_ports(Mode::Dev, self.base).0,
            lez_bin: self.lez_bin.clone(),
            guests: run.programs_layout().guests_dir(Mode::Dev),
        }
    }
}

/// Runs or resumes the dev LEZ setup (`APP` section 4, design 1.2).
pub fn run_dev_setup(cfg: &DevSetup, run: &AdminRun, host: &dyn SetupHost, store: &dyn SetupStore) -> SetupOutcome {
    let set_id = match set_id_of(&cfg.observers_file()) {
        Ok(s) => s,
        Err(e) => return SetupOutcome::new().fail(None, None, e),
    };
    run_chain_setup(&cfg.chain(run), &set_id, run, host, store)
}

// ----- stagenet setup ----------------------------------------------------------------------

/// Whether the pilot may run `command` (with `args`) on stagenet: never the
/// commands of [`NEVER_ON_STAGENET`], never `--emergency`.
pub fn stagenet_may_run(command: &str, args: &[OsString]) -> bool {
    !NEVER_ON_STAGENET.contains(&command) && !args.iter().any(|a| a == "--emergency")
}

/// The checks before stagenet's setup: the observers file is
/// `<data>/stagenet/setup.json`, its mode and network are stagenet, and its
/// set epoch is this version's (202, `stack::set_epoch`; review-security
/// L6). Returns S.
pub fn check_stagenet_file(data: &Path, file: &Path) -> Result<String, String> {
    let want = data.join("stagenet").join("setup.json");
    let same = file == want || matches!((fs::canonicalize(file), fs::canonicalize(&want)), (Ok(a), Ok(b)) if a == b);
    if !same {
        return Err("the observers file is not this data folder's stagenet setup file".into());
    }
    let v: Value = fs::read_to_string(file)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .ok_or("the stagenet setup file cannot be read")?;
    if v["mode"].as_str() != Some("stagenet") {
        return Err("the setup file is not a stagenet setup".into());
    }
    for n in [&v["network"], &v["deployment"]["network"]] {
        if !n.is_null() && n.as_str() != Some("stagenet") {
            return Err("the setup file's network is not stagenet".into());
        }
    }
    let epoch = &v["deployment"]["set_epoch"];
    let epoch = epoch.as_u64().or_else(|| epoch.as_str().and_then(|s| s.parse().ok()));
    let want = crate::stack::set_epoch(Mode::Stagenet);
    if epoch != Some(want) {
        return Err(format!("the setup file's set epoch is not {want}"));
    }
    v["deployment"]["observer_set_id"].as_str().filter(|s| is_hex64(s)).map(str::to_owned).ok_or_else(|| "the setup file has no set id".into())
}

/// `consumer-config`'s arguments on stagenet once `CFG` exists: every set
/// `CFG` allows now, in its order, then S unless it is there (never twice);
/// `CFG`'s own threshold and maximum; `--expect-allowed-set` with the list
/// read (`none` when it is empty). Without `CFG` there is no threshold to
/// keep: refused here (the chain's first config is
/// [`first_consumer_config`]).
pub fn stagenet_consumer_config_rest(cfg: Option<&CfgRead>, set_id: &str) -> Result<Vec<OsString>, String> {
    let c = cfg.ok_or("the stagenet consumer has no configuration to keep")?;
    let mut v = vec![os("--app-id"), os(APP_ID)];
    let mut sets: Vec<&str> = Vec::new();
    for s in &c.allowed_sets {
        if !sets.contains(&s.as_str()) {
            sets.push(s);
        }
    }
    if !sets.contains(&set_id) {
        sets.push(set_id);
    }
    for s in &sets {
        v.push(os("--allowed-set"));
        v.push(os(s));
    }
    v.extend([os("--min-threshold"), os(&c.min_threshold.to_string()), os("--max-amount"), os(&c.max_amount.to_string())]);
    v.push(os("--expect-allowed-set"));
    if c.allowed_sets.is_empty() {
        v.push(os("none"));
    }
    for s in &c.allowed_sets {
        v.push(os(s));
    }
    Ok(v)
}

/// The stagenet setup as the engine gives it. The chain is the install's
/// own (design D3, Q2): `--deployment stagenet --root <data>/stagenet/lez`.
#[derive(Debug, Clone)]
pub struct StagenetSetup {
    /// The pilot's data folder (`<data>`).
    pub data: PathBuf,
    /// The observers file to register (must be `<data>/stagenet/setup.json`).
    pub observers_file: PathBuf,
}

impl StagenetSetup {
    /// The install's own stagenet chain: kind `app-stagenet` in
    /// `<data>/stagenet/lez`, policy `stage-a`, 15 s blocks, on B+90 and
    /// B+91 of the base B its setup file recorded; the LEZ binaries are the
    /// same build as dev's (`--bin-dir`), and the guests the `stage-a` pair.
    pub fn chain(&self, run: &AdminRun) -> Result<Chain, String> {
        let base = recorded_base(&self.observers_file)?;
        let programs = run.programs_layout();
        Ok(Chain {
            mode: Mode::Stagenet,
            root: self.data.join("stagenet").join("lez"),
            observers_file: self.observers_file.clone(),
            port: layout::lez_ports(Mode::Stagenet, base).0,
            lez_bin: run.lez_bin.clone().unwrap_or_else(|| programs.lez_bin(Mode::Dev).to_path_buf()),
            guests: programs.guests_dir(Mode::Stagenet),
        })
    }
}

/// `lez_setup` on stagenet (design 1.2 D3, Q2): the setup-file checks, then
/// the install's own chain set up as dev's is (`init`, `install-programs`,
/// `deploy --immutable`, `register-set`, `allow-set`, `consumer-config`,
/// `consumer-unpause`, `show`), each skipped when its readback holds.
pub fn run_stagenet_setup(cfg: &StagenetSetup, run: &AdminRun, host: &dyn SetupHost, store: &dyn SetupStore) -> SetupOutcome {
    let set_id = match check_stagenet_file(&cfg.data, &cfg.observers_file) {
        Ok(s) => s,
        Err(e) => return SetupOutcome::new().fail(Some(SetupStep::Init), None, e),
    };
    let chain = match cfg.chain(run) {
        Ok(c) => c,
        Err(e) => return SetupOutcome::new().fail(Some(SetupStep::Init), None, e),
    };
    run_chain_setup(&chain, &set_id, run, host, store)
}

// ----- the reorg and equivocation pause ---------------------------------------------------

/// Records "pause requested" for the agreement, before anything is sent.
/// `Ok(true)`: newly recorded, send the pause. `Ok(false)`: a request was
/// recorded before (applied or not, before a restart or not): never send
/// it again. `Err`: the record could not be saved: send nothing.
pub fn request_pause(store: &dyn SetupStore, agreement_id: &str, why: PauseWhy, observer: Option<&str>, node: Option<&str>) -> Result<bool, String> {
    if !is_hex64(agreement_id) {
        return Err("not an agreement id".into());
    }
    if store.pause_record(agreement_id)?.is_some() {
        return Ok(false);
    }
    store.save_pause_record(&PauseRecord {
        agreement_id: agreement_id.to_owned(),
        why,
        observer: observer.map(str::to_owned),
        node: node.map(str::to_owned),
        state: PauseMark::Requested,
        sent: false,
    })?;
    Ok(true)
}

/// Records that the pause of `agreement_id` is about to be sent (M5).
pub fn mark_pause_sent(store: &dyn SetupStore, agreement_id: &str) -> Result<(), String> {
    match store.pause_record(agreement_id)? {
        Some(mut r) if !r.sent => {
            r.sent = true;
            store.save_pause_record(&r)
        }
        _ => Ok(()),
    }
}

/// The `consumer-pause` job for the lanes (`LaneHost::pause_job`): the
/// request is recorded first; `None` when it was recorded before or could
/// not be recorded.
pub fn pause_job(
    store: &dyn SetupStore,
    run: &AdminRun,
    mode: Mode,
    root: Option<&Path>,
    agreement_id: &str,
    why: PauseWhy,
    observer: Option<&str>,
    node: Option<&str>,
) -> Option<Job> {
    match request_pause(store, agreement_id, why, observer, node) {
        Ok(true) => {}
        Ok(false) => return None,
        Err(e) => {
            crate::diag!("the pause request could not be recorded; nothing is sent: {e}");
            return None;
        }
    }
    Some(pause_command(run, mode, root, agreement_id, why))
}

/// The `consumer-pause` job itself, for a request already recorded.
pub fn pause_command(run: &AdminRun, mode: Mode, root: Option<&Path>, agreement_id: &str, why: PauseWhy) -> Job {
    let args = lez::admin_consumer_pause_args(mode.name(), root, why, agreement_id);
    let command = run.command(args, lez::tool_timeout(mode));
    Job { kind: JobKind::ConsumerPause { agreement_id: agreement_id.to_owned(), why }, command }
}

/// What to do after a `consumer-pause` reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PauseNext {
    /// Read back: "pause applied" recorded.
    Applied,
    /// Exit 3: the same command again at the next block.
    Rerun,
    /// Exit 1 `unknown`: again once the sequencer is `ok`.
    RetryWhenSequencerOk,
    /// Exit 1 `error` (tries left), or a busy lock: again.
    RetryError,
    /// Exit 2 (`reverted` included), `lez_error`, or `error` after its
    /// tries: stopped, "pause failed", red alert.
    Stopped,
}

/// The pauses recorded as requested and never sent (M5): the pilot stopped
/// between the record and the spawn. They are sent after the restart; no
/// operator's unpause can have followed them.
pub fn pauses_never_sent(store: &dyn SetupStore) -> Vec<PauseRecord> {
    store.pause_records().unwrap_or_default().into_iter().filter(|r| r.state == PauseMark::Requested && !r.sent).collect()
}

/// The red alert of a pause: names the observer and its node.
pub fn pause_alert(r: &PauseRecord, outcome: &str) -> Alert {
    let short: String = r.agreement_id.chars().take(16).collect();
    let who = match (&r.observer, &r.node) {
        (Some(o), Some(n)) => format!("{o} (node {n}) reported"),
        (Some(o), None) => format!("{o} reported"),
        _ => "a publish found another statement:".to_string(),
    };
    Alert::error(format!("{who} {} for agreement {short}; {outcome}", why_name(r.why)))
}

/// Applies a `consumer-pause` reply to the record. `error_tries` counts
/// this try. Retries only on exit 3, exit 1 `unknown` and exit 1 `error`
/// (at most `lez::MAX_ERROR_TRIES`); anything else stops it with a red alert.
pub fn apply_pause_reply(store: &dyn SetupStore, agreement_id: &str, reply: &ToolReply, error_tries: u32) -> (PauseNext, Option<Alert>) {
    let Ok(Some(mut rec)) = store.pause_record(agreement_id) else {
        return (PauseNext::Stopped, Some(Alert::error("a consumption pause ran without its recorded request")));
    };
    let next = if reply.lock_busy {
        PauseNext::RetryError
    } else {
        match reply.stage {
            LezStage::Applied | LezStage::AlreadyApplied => PauseNext::Applied,
            LezStage::Submitted | LezStage::Included | LezStage::Dropped | LezStage::Transitional => PauseNext::Rerun,
            LezStage::Unknown => PauseNext::RetryWhenSequencerOk,
            LezStage::Error if error_tries < lez::MAX_ERROR_TRIES => PauseNext::RetryError,
            _ => PauseNext::Stopped,
        }
    };
    let alert = match next {
        PauseNext::Applied => {
            rec.state = PauseMark::Applied;
            Some(pause_alert(&rec, "consumption is paused on LEZ; review it, then unpause or block the agreement in a terminal"))
        }
        PauseNext::Stopped => {
            rec.state = PauseMark::Failed;
            let what = match (reply.stage, reply.code_name.as_deref()) {
                (_, Some(c)) => format!("the pause was refused ({c}); pause consumption by hand"),
                (LezStage::Reverted, _) => "the pause was reverted on LEZ; pause consumption by hand".to_string(),
                _ => "the pause could not be applied; pause consumption by hand".to_string(),
            };
            Some(pause_alert(&rec, &what))
        }
        _ => None,
    };
    if matches!(next, PauseNext::Applied | PauseNext::Stopped) {
        if let Err(e) = store.save_pause_record(&rec) {
            crate::diag!("the pause outcome could not be recorded: {e}");
        }
    }
    (next, alert)
}

/// Runs a recorded pause to its end outside the lanes (tests, and a caller
/// without lanes): `run` sends one try, `wait` waits before a retry.
pub fn run_pause(
    store: &dyn SetupStore,
    agreement_id: &str,
    mut run: impl FnMut() -> io::Result<ToolReply>,
    mut wait: impl FnMut(PauseNext),
    max_runs: u32,
) -> (PauseNext, Vec<Alert>) {
    let mut alerts = Vec::new();
    let mut error_tries = 0;
    for _ in 0..max_runs {
        let reply = match run() {
            Ok(r) => r,
            Err(_) => lez::parse_reply(ReplyKind::Admin, None, false, ""),
        };
        if reply.stage == LezStage::Error && !reply.lock_busy {
            error_tries += 1;
        }
        let (next, alert) = apply_pause_reply(store, agreement_id, &reply, error_tries);
        alerts.extend(alert);
        if matches!(next, PauseNext::Applied | PauseNext::Stopped) {
            return (next, alerts);
        }
        wait(next);
    }
    (PauseNext::Rerun, alerts)
}

/// After a restart: the requests recorded but never read back. They are
/// never sent again; each gets a warning so the operator checks `CFG`.
pub fn pauses_after_restart(store: &dyn SetupStore) -> Vec<(PauseRecord, Alert)> {
    store
        .pause_records()
        .unwrap_or_default()
        .into_iter()
        .filter(|r| r.state == PauseMark::Requested && r.sent)
        .map(|r| {
            let a = pause_alert(&r, "the pause was requested before the app restarted and is not sent again; check that consumption is paused on LEZ");
            (r, a)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU32, Ordering};

    static N: AtomicU32 = AtomicU32::new(0);
    /// One fake-program test at a time: their many short processes would
    /// otherwise load the machine under other modules' timing tests.
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    thread_local!(static HELD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) });

    struct Held(#[allow(dead_code)] std::sync::MutexGuard<'static, ()>);

    impl Drop for Held {
        fn drop(&mut self) {
            HELD.with(|h| h.set(false));
        }
    }

    const S: &str = "5555555555555555555555555555555555555555555555555555555555555555";
    const T1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const T2: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const AID: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    /// A scratch folder with a fake `xmr-lez-admin` that logs its argv and
    /// PATH and replies from `replies/<cmd>.<n>` (first line the exit
    /// status, the rest stdout), else exit 0 `applied` (`ok` for `show`).
    struct Fake {
        dir: PathBuf,
        _one: Option<Held>,
    }

    impl Fake {
        fn new() -> Fake {
            // The first fake of a test takes the lock; later ones in the
            // same test (same thread) share it. The first is dropped last.
            let one = (!HELD.with(|h| h.get())).then(|| {
                let g = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
                HELD.with(|h| h.set(true));
                Held(g)
            });
            let base = std::env::temp_dir().canonicalize().unwrap();
            let dir = base.join(format!("xmr-p05-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(dir.join("bin")).unwrap();
            fs::create_dir_all(dir.join("replies")).unwrap();
            // A resources folder (design D10): its `programs/` makes the run resources mode.
            fs::create_dir_all(dir.join("res").join("programs")).unwrap();
            let script = format!(
                r#"#!/bin/sh
D="{d}"
cmd="$1"
printf '%s\n' "$*" >> "$D/argv.log"
printf '%s %s\n' "$cmd" "$PATH" >> "$D/path.log"
n=0
if [ -f "$D/n.$cmd" ]; then read n < "$D/n.$cmd"; fi
n=$((n+1))
echo $n > "$D/n.$cmd"
f="$D/replies/$cmd.$n"
if [ -f "$f" ]; then
  {{ read code; while IFS= read -r line; do printf '%s\n' "$line"; done; }} < "$f"
  exit $code
fi
if [ "$cmd" = show ]; then echo '{{"stage":"ok"}}'; exit 0; fi
if [ "$cmd" = register-set ]; then echo '{{"stage":"applied","ledger":{{"appended":"/x","before_send":true}}}}'; exit 0; fi
echo '{{"stage":"applied"}}'
exit 0
"#,
                d = dir.display()
            );
            let p = dir.join("bin").join("xmr-lez-admin");
            fs::write(&p, script).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
            let dev = dir.join("data").join("dev");
            fs::create_dir_all(&dev).unwrap();
            fs::write(dev.join("setup.json"), json!({"mode": "dev", "deployment": {"observer_set_id": S, "set_epoch": 200}}).to_string()).unwrap();
            Fake { dir, _one: one }
        }

        fn reply(&self, cmd: &str, n: u32, exit: i32, body: Value) {
            fs::write(self.dir.join("replies").join(format!("{cmd}.{n}")), format!("{exit}\n{body}\n")).unwrap();
        }

        fn argv(&self) -> Vec<String> {
            fs::read_to_string(self.dir.join("argv.log")).unwrap_or_default().lines().map(str::to_owned).collect()
        }

        fn cmds(&self) -> Vec<String> {
            self.argv().iter().map(|l| l.split(' ').next().unwrap().to_owned()).collect()
        }

        /// The fake run in process (same log and replies as the script):
        /// most tests use it, so they start no processes.
        fn run(&self) -> AdminRun {
            let dir = self.dir.clone();
            let exec: AdminExec = std::sync::Arc::new(move |c: &ToolCommand| {
                let args: Vec<String> = c.args.iter().map(|a| a.to_string_lossy().into_owned()).collect();
                let cmd = args[0].clone();
                let append = |file: &str, line: String| {
                    let mut t = fs::read_to_string(dir.join(file)).unwrap_or_default();
                    t.push_str(&line);
                    t.push('\n');
                    fs::write(dir.join(file), t).unwrap();
                };
                append("argv.log", args.join(" "));
                append("path.log", format!("{cmd} {}", c.env.vars().get("PATH").cloned().unwrap_or_default()));
                let counter = dir.join(format!("n.{cmd}"));
                let n: u32 = fs::read_to_string(&counter).ok().and_then(|t| t.trim().parse().ok()).unwrap_or(0) + 1;
                fs::write(&counter, n.to_string()).unwrap();
                if let Ok(t) = fs::read_to_string(dir.join("replies").join(format!("{cmd}.{n}"))) {
                    let (code, body) = t.split_once('\n').unwrap();
                    return (Some(code.trim().parse().unwrap()), body.to_owned());
                }
                let body = match cmd.as_str() {
                    "show" => json!({"stage": "ok"}),
                    "register-set" => json!({"stage": "applied", "ledger": {"appended": "/x", "before_send": true}}),
                    _ => json!({"stage": "applied"}),
                };
                (Some(0), body.to_string())
            });
            AdminRun { exec: Some(exec), ..self.process_run() }
        }

        /// The fake as a real process (`/bin/sh` script).
        fn process_run(&self) -> AdminRun {
            AdminRun {
                exec: None,
                programs: self.dir.join("bin"),
                alpha: self.res(),
                env: vec![("PATH".into(), "/usr/bin:/bin".into()), ("HOME".into(), self.dir.display().to_string()), ("SECRET".into(), "x".into())],
                cargo: Some(PathBuf::from("/opt/cargo-home/bin/cargo")),
                lez_bin: Some(self.dir.join("lezbin")),
                stderr_log: None,
                busy: BusyRetry { max_busy: 2, pause: Duration::from_millis(1) },
            }
        }

        /// The resources folder the fake's runs name.
        fn res(&self) -> PathBuf {
            self.dir.join("res")
        }

        /// The run as the engine builds it for stagenet: no dev LEZ bin.
        fn stagenet_run(&self) -> AdminRun {
            AdminRun { lez_bin: None, ..self.run() }
        }

        fn dev(&self) -> DevSetup {
            DevSetup { dev: self.dir.join("data").join("dev"), base: 19000, lez_bin: self.dir.join("lezbin"), tmp: self.dir.join("tmp") }
        }
    }

    impl Drop for Fake {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    /// A host whose readback is set by the test, plus steps that ran and
    /// exited 0 in the fake (so a rerun's readback holds).
    #[derive(Default)]
    struct Host {
        rb: Mutex<Readback>,
        events: Mutex<Vec<String>>,
        vouched: Mutex<Option<u32>>,
        taken: Mutex<Vec<u16>>,
        cfg_reads: Mutex<Vec<Option<CfgRead>>>,
    }

    impl SetupHost for Host {
        fn readback(&self, _mode: Mode, _set: &str) -> Readback {
            let mut rb = self.rb.lock().unwrap().clone();
            let mut reads = self.cfg_reads.lock().unwrap();
            if !reads.is_empty() {
                rb.cfg = Some(reads.remove(0));
            }
            rb
        }
        fn stop_sequencer(&self, home: &Path) -> Result<(), String> {
            self.events.lock().unwrap().push(format!("stop {}", home.display()));
            Ok(())
        }
        fn vouched(&self, _home: &Path) -> Option<u32> {
            self.events.lock().unwrap().push("vouched".into());
            *self.vouched.lock().unwrap()
        }
        fn listener(&self, port: u16) -> Option<Option<u32>> {
            self.events.lock().unwrap().push(format!("listener {port}"));
            self.taken.lock().unwrap().contains(&port).then_some(Some(4242))
        }
        fn wait_block(&self) {
            self.events.lock().unwrap().push("wait".into());
        }
    }

    /// fix-pilot, review-pilot H2: a host that records the admin commands'
    /// process groups and begins the stop while the `stop_at`-th command runs.
    struct StopHost {
        inner: Host,
        stop_at: usize,
        events: Mutex<Vec<String>>,
        stopping: std::sync::atomic::AtomicBool,
    }

    impl SetupHost for StopHost {
        fn readback(&self, mode: Mode, set: &str) -> Readback {
            self.inner.readback(mode, set)
        }
        fn stop_sequencer(&self, home: &Path) -> Result<(), String> {
            self.inner.stop_sequencer(home)
        }
        fn vouched(&self, home: &Path) -> Option<u32> {
            self.inner.vouched(home)
        }
        fn listener(&self, port: u16) -> Option<Option<u32>> {
            self.inner.listener(port)
        }
        fn register_cli(&self, pgid: u32) -> bool {
            let mut ev = self.events.lock().unwrap();
            if self.stopping() {
                ev.push(format!("refused {pgid}"));
                return false;
            }
            assert!(crate::procs::alive(pgid), "registered while it runs");
            ev.push(format!("register {pgid}"));
            if ev.iter().filter(|e| e.starts_with("register")).count() == self.stop_at {
                self.stopping.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            true
        }
        fn unregister_cli(&self, pgid: u32) {
            self.events.lock().unwrap().push(format!("unregister {pgid}"));
        }
        fn stopping(&self) -> bool {
            self.stopping.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[test]
    fn setup_commands_are_registered_and_a_stop_ends_setup_without_a_failure() {
        let f = Fake::new();
        let host = StopHost { inner: Host::default(), stop_at: 2, events: Mutex::new(Vec::new()), stopping: Default::default() };
        let store = MemoryStore::default();
        let out = run_dev_setup(&f.dev(), &f.process_run(), &host, &store);
        // The stop began during install-programs: nothing after it ran.
        assert_eq!(f.cmds(), ["init", "install-programs"]);
        assert_eq!((out.view.phase, out.view.step), (SetupPhase::NotStarted, Some(SetupStep::InstallPrograms)), "{out:?}");
        assert!(out.view.detail.contains("resumes at the next start"));
        // Each command's group was registered while it ran, then released.
        let ev = host.events.lock().unwrap().clone();
        assert_eq!(ev.len(), 4, "{ev:?}");
        let (a, b) = (ev[0].strip_prefix("register ").unwrap(), ev[2].strip_prefix("register ").unwrap());
        assert_eq!(ev, [format!("register {a}"), format!("unregister {a}"), format!("register {b}"), format!("unregister {b}")]);
        // Not a failure: no retry used, the next start resumes install-programs.
        let p = store.setup_progress(Mode::Dev).unwrap();
        assert_eq!((p.done.clone(), p.failed, p.init_retried), (vec![SetupStep::Init], None, false));
        // While stopping, no command starts at all.
        let again = run_dev_setup(&f.dev(), &f.process_run(), &host, &store);
        assert_eq!(again.view.phase, SetupPhase::NotStarted);
        assert_eq!(f.cmds(), ["init", "install-programs"]);
        // A registration refused by the stop kills the command's group.
        let host = StopHost { inner: Host::default(), stop_at: usize::MAX, events: Mutex::new(Vec::new()), stopping: Default::default() };
        let run = f.process_run();
        host.stopping.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(run.run(vec![os("show")], Duration::from_secs(5), &host).unwrap_err().kind(), io::ErrorKind::Interrupted);
        assert_eq!(f.cmds(), ["init", "install-programs"], "nothing started");
    }

    const DEV_CMDS: [&str; 8] =
        ["init", "install-programs", "deploy", "register-set", "allow-set", "consumer-config", "consumer-unpause", "show"];

    fn holding_up_to(k: usize) -> Readback {
        let steps = &SetupStep::ALL[..k];
        Readback {
            init: if steps.contains(&SetupStep::Init) { InitState::Complete } else { InitState::Absent },
            built: steps.contains(&SetupStep::InstallPrograms),
            deployed: steps.contains(&SetupStep::Deploy),
            set_registered: Some(steps.contains(&SetupStep::RegisterSet)),
            app_sets: Some(if steps.contains(&SetupStep::AllowSet) { vec![S.into()] } else { vec![] }),
            cfg: Some(steps.contains(&SetupStep::ConsumerConfig).then(|| CfgRead {
                allowed_sets: vec![S.into()],
                min_threshold: 3,
                max_amount: DEV_MAX_AMOUNT,
                paused: true,
            })),
        }
    }

    #[test]
    fn dev_runs_the_eight_commands_with_install_programs_and_copied_binaries() {
        let f = Fake::new();
        let (host, store) = (Host::default(), MemoryStore::default());
        let out = run_dev_setup(&f.dev(), &f.process_run(), &host, &store);
        assert_eq!(out.view.phase, SetupPhase::Done, "{out:?}");
        assert_eq!(f.cmds(), DEV_CMDS);
        assert_eq!(out.ran, DEV_CMDS);
        let argv = f.argv();
        let root = f.dir.join("data/dev/lez").display().to_string();
        for l in &argv {
            assert!(l.contains(&format!("--deployment dev --root {root}")), "{l}");
        }
        // Design 1.2, 2.3: init copies the LEZ binaries; step 2 installs the
        // prebuilt development pair from the resources folder; no compiler.
        assert!(argv[0].ends_with(&format!(
            "--kind app-dev --port 19040 --block-interval 2s --policy development --bin-dir {} --copy-binaries",
            f.dir.join("lezbin").display()
        )));
        assert_eq!(argv[1], format!("install-programs --deployment dev --root {root} --from {}", f.res().join("programs/development").display()));
        assert!(argv[2].ends_with("--immutable"));
        assert!(argv[3].ends_with(&format!("--observers {}", f.dir.join("data/dev/setup.json").display())));
        assert!(argv[4].ends_with(&format!("--app-id {APP_ID} --set-id {S}")));
        assert!(argv[5].ends_with(&format!("--app-id {APP_ID} --allowed-set {S} --min-threshold 3 --max-amount 10000000000000")));
        assert!(argv[6].ends_with("--reason dev setup"));
        assert!(!argv.iter().any(|l| l.contains("build-programs") || l.contains("--build-root")));
        // PATH as given: no cargo folder first.
        let paths = fs::read_to_string(f.dir.join("path.log")).unwrap();
        assert!(paths.lines().all(|l| l.split(' ').nth(1) == Some("/usr/bin:/bin")), "{paths}");
        // No build root is made.
        assert!(!f.dir.join("tmp").exists());
        assert_eq!(out.ledger.as_deref(), Some("before_send"));
        let p = store.setup_progress(Mode::Dev).unwrap();
        assert_eq!(p.done, SetupStep::ALL.to_vec());
        // The environment holds only PATH, HOME and TMPDIR: no CARGO_HOME,
        // XMR_ALPHA_DIR or LEZ_BIN_DIR (the resources folder is never the
        // admin tool's alpha folder).
        let env = f.run().tool_env();
        assert_eq!(env.vars().keys().map(String::as_str).collect::<Vec<_>>(), ["HOME", "PATH"]);
        // Alpha mode (no resources `programs/` folder): the alpha's committed guests.
        let alpha = AdminRun { alpha: f.dir.join("alpha"), ..f.run() };
        assert_eq!(f.dev().chain(&alpha).guests, f.dir.join("alpha/lez/programs/prebuilt/v2/development"));
    }

    #[test]
    fn step_timeouts_follow_the_deployments_block_interval() {
        let f = Fake::new();
        let dev = f.dev().chain(&f.run());
        // Before init: the interval init sets (2 s); init keeps its floor.
        assert_eq!(dev.interval(), Duration::from_secs(2));
        assert_eq!(dev.step_timeout(SetupStep::Deploy), Duration::from_secs(70 * 2 + 60));
        assert_eq!(dev.step_timeout(SetupStep::Init), INIT_TIMEOUT);
        // After init: the deployment's own interval, whatever the mode.
        fs::create_dir_all(dev.dep_dir()).unwrap();
        fs::write(dev.dep_dir().join("deployment.json"), json!({"block_interval": "15s"}).to_string()).unwrap();
        assert_eq!(dev.interval(), Duration::from_secs(15));
        assert_eq!(dev.step_timeout(SetupStep::Deploy), Duration::from_secs(70 * 15 + 60));
        assert_eq!(dev.step_timeout(SetupStep::Init), Duration::from_secs(70 * 15 + 60), "longer than the floor");
        // Stagenet: 15 s before init, so a deploy of about 150 s fits.
        let st = stagenet_file(&f, good_stagenet());
        let chain = st.chain(&f.stagenet_run()).unwrap();
        assert_eq!(chain.interval(), Duration::from_secs(15));
        assert!(chain.step_timeout(SetupStep::Deploy) > Duration::from_secs(149 * 2));
        assert!(lez::tool_timeout(Mode::Dev) < Duration::from_secs(60 * 15), "dev's limit is shorter than the tool's own 60-block wait on 15 s blocks");
        // The admin tool got each step's limit.
        let seen = std::sync::Arc::new(Mutex::new(Vec::new()));
        let s2 = seen.clone();
        let exec: AdminExec = std::sync::Arc::new(move |c: &ToolCommand| {
            s2.lock().unwrap().push((c.args[0].to_string_lossy().into_owned(), c.timeout));
            let body = if c.args[0] == "show" { json!({"stage": "ok"}) } else { json!({"stage": "applied"}) };
            (Some(0), body.to_string())
        });
        let host = Host::default();
        *host.rb.lock().unwrap() = Readback { cfg: Some(None), ..Default::default() };
        let out = run_stagenet_setup(&st, &AdminRun { exec: Some(exec), ..f.stagenet_run() }, &host, &MemoryStore::default());
        assert_eq!(out.view.phase, SetupPhase::Done, "{out:?}");
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 8);
        assert!(seen.iter().all(|(c, t)| *t == if c == "init" { INIT_TIMEOUT.max(Duration::from_secs(1110)) } else { Duration::from_secs(1110) }), "{seen:?}");
    }

    #[test]
    fn dev_resumes_from_each_step() {
        for k in 0..SetupStep::ALL.len() {
            let f = Fake::new();
            let host = Host::default();
            *host.rb.lock().unwrap() = holding_up_to(k);
            let store = MemoryStore::default();
            // The store recorded the steps before k (unpause and show hold by record).
            let p = SetupProgress { done: SetupStep::ALL[..k].to_vec(), ..Default::default() };
            store.save_setup_progress(Mode::Dev, &p).unwrap();
            let out = run_dev_setup(&f.dev(), &f.run(), &host, &store);
            assert_eq!(out.view.phase, SetupPhase::Done);
            assert_eq!(f.cmds(), DEV_CMDS[k..].to_vec(), "resume from step {k}");
        }
    }

    #[test]
    fn a_step_whose_readback_holds_is_skipped_and_failures_resume_there() {
        let f = Fake::new();
        let host = Host::default();
        // Init and deploy hold but the guests are not installed: only what does not hold runs.
        *host.rb.lock().unwrap() = Readback { init: InitState::Complete, deployed: true, ..holding_up_to(0) };
        f.reply("allow-set", 1, 2, json!({"stage": "refused_locally", "code_name": "AllowListFull"}));
        let store = MemoryStore::default();
        let out = run_dev_setup(&f.dev(), &f.run(), &host, &store);
        assert_eq!(out.view.phase, SetupPhase::Failed);
        assert_eq!(out.view.step, Some(SetupStep::AllowSet));
        assert_eq!(out.view.code_name.as_deref(), Some("AllowListFull"));
        assert_eq!(f.cmds(), ["install-programs", "register-set", "allow-set"]);
        let p = store.setup_progress(Mode::Dev).unwrap();
        assert_eq!(p.failed, Some((SetupStep::AllowSet, Some("AllowListFull".into()))));
        // lez_setup resumes at allow-set (register-set now holds).
        let prev = host.rb.lock().unwrap().clone();
        *host.rb.lock().unwrap() = Readback { built: true, set_registered: Some(true), ..prev };
        let out = run_dev_setup(&f.dev(), &f.run(), &host, &store);
        assert_eq!(out.view.phase, SetupPhase::Done);
        assert_eq!(f.cmds()[3..], ["allow-set", "consumer-config", "consumer-unpause", "show"]);
        // A consumer-config whose readback holds is never sent again (S never twice), and
        // consumer-unpause never runs again once recorded, even with CFG paused.
        *host.rb.lock().unwrap() = holding_up_to(8);
        let before = f.cmds().len();
        assert_eq!(run_dev_setup(&f.dev(), &f.run(), &host, &store).view.phase, SetupPhase::Done);
        assert_eq!(f.cmds().len(), before);
        // Exit 3 reruns the step after a block.
        let f = Fake::new();
        f.reply("deploy", 1, 3, json!({"stage": "submitted", "tx": AID}));
        let host = Host::default();
        assert_eq!(run_dev_setup(&f.dev(), &f.run(), &host, &MemoryStore::default()).view.phase, SetupPhase::Done);
        assert_eq!(f.cmds(), ["init", "install-programs", "deploy", "deploy", "register-set", "allow-set", "consumer-config", "consumer-unpause", "show"]);
        assert_eq!(host.events.lock().unwrap().as_slice(), ["wait"]);
    }

    fn make_partial_init(f: &Fake) -> DevSetup {
        let d = f.dev();
        fs::create_dir_all(d.dep_dir()).unwrap();
        fs::create_dir_all(d.home()).unwrap();
        fs::write(d.dep_dir().join("deployment.json"), json!({"init": {"complete": false}}).to_string()).unwrap();
        d
    }

    #[test]
    fn a_failed_init_stops_checks_the_ports_deletes_and_retries_once() {
        let f = Fake::new();
        let d = make_partial_init(&f);
        f.reply("init", 1, 1, json!({"stage": "error"}));
        let (host, store) = (Host::default(), MemoryStore::default());
        let out = run_dev_setup(&d, &f.run(), &host, &store);
        assert_eq!(out.view.phase, SetupPhase::Done, "{out:?}");
        assert_eq!(f.cmds()[..2], ["init", "init"]);
        let ev = host.events.lock().unwrap().clone();
        assert_eq!(ev, [format!("stop {}", d.home().display()), "vouched".into(), "listener 19040".into(), "listener 19041".into()]);
        assert!(!d.dep_dir().exists() && !d.secrets().exists());
        assert!(store.setup_progress(Mode::Dev).unwrap().init_retried);

        // A second failure needs reset_dev.
        let f = Fake::new();
        let d = f.dev();
        f.reply("init", 1, 1, json!({"stage": "error"}));
        f.reply("init", 2, 2, json!({"stage": "refused_locally", "code_name": "AlreadyInitialized"}));
        let out = run_dev_setup(&d, &f.run(), &Host::default(), &MemoryStore::default());
        assert_eq!(out.view.phase, SetupPhase::Failed);
        assert!(out.view.detail.contains("reset dev"), "{}", out.view.detail);
        assert_eq!(f.cmds(), ["init", "init"]);

        // An incomplete init found on a resume is cleared the same way first.
        let f = Fake::new();
        let d = make_partial_init(&f);
        let host = Host::default();
        *host.rb.lock().unwrap() = Readback { init: InitState::Incomplete, ..Default::default() };
        let store = MemoryStore::default();
        let out = run_dev_setup(&d, &f.run(), &host, &store);
        assert_eq!(out.view.phase, SetupPhase::Done);
        assert_eq!(f.cmds()[0], "init");
        assert!(host.events.lock().unwrap()[0].starts_with("stop "));
        assert!(!d.secrets().exists());
    }

    // ----- R5-D2: a failure shows its cause -----

    /// CI2's F2 reply, as the admin prints it on Linux, gives a cause with
    /// the exit status and the tool's own text, scrubbed; a reply that could
    /// not be read says why, and a signal or timeout says so.
    #[test]
    fn admin_cause_carries_the_exit_and_the_tools_own_text() {
        let ci2 = json!({"command": "init", "deployment": "dev", "stage": "error",
            "detail": "--root /tmp/xmr-e2e-data.Ab12/dev/lez: resolves to /tmp/xmr-e2e-data.Ab12/dev/lez, not under $TMPDIR"});
        let r = lez::parse_reply(ReplyKind::Admin, Some(1), false, &ci2.to_string());
        let c = admin_cause("init", &r, None);
        assert!(c.starts_with("xmr-lez-admin init exited 1: --root "), "{c}");
        assert!(c.ends_with("not under $TMPDIR"), "{c}");
        assert!(!c.contains("/tmp/"), "paths are scrubbed: {c}");
        // A refusal names its stage and code; an unknown sequencer says so.
        let r = lez::parse_reply(ReplyKind::Admin, Some(2), false, &json!({"stage": "refused_locally", "code_name": "AlreadyInitialized", "detail": "d exists"}).to_string());
        assert_eq!(admin_cause("init", &r, None), "xmr-lez-admin init exited 2, refused_locally AlreadyInitialized: d exists");
        let r = lez::parse_reply(ReplyKind::Admin, Some(1), false, &json!({"stage": "unknown", "sequencer": "down", "detail": "no pid"}).to_string());
        assert_eq!(admin_cause("deploy", &r, None), "xmr-lez-admin deploy exited 1, unknown (sequencer down): no pid");
        // A panic: no JSON, the exit status and the stderr tail.
        let r = lez::parse_reply(ReplyKind::Admin, Some(101), false, "");
        let c = admin_cause("init", &r, Some("thread 'main' panicked at src/setup.rs:9:5"));
        assert_eq!(c, "xmr-lez-admin init exited 101 (no JSON object on stdout); stderr: thread 'main' panicked at src/setup.rs:9:5");
        assert_eq!(admin_cause("init", &lez::parse_reply(ReplyKind::Admin, None, false, ""), None), "xmr-lez-admin init was ended by a signal");
        assert_eq!(admin_cause("init", &lez::parse_reply(ReplyKind::Admin, None, true, ""), None), "xmr-lez-admin init timed out");
        // An outcome's detail (the admin's sending commands) is read too; a
        // long text is cut, and the whole stays within scrub's 240.
        let long = "l".repeat(400);
        let r = lez::parse_reply(ReplyKind::Admin, Some(1), false, &json!({"stage": "error", "outcome": {"detail": long}}).to_string());
        let c = admin_cause("register-set", &r, Some(&"O".repeat(400)));
        assert!(c.starts_with("xmr-lez-admin register-set exited 1: lll") && c.contains("…; stderr: OOO") && c.chars().count() <= 240, "{c}");
        // A key-length hex run in the tool's text is masked.
        let r = lez::parse_reply(ReplyKind::Admin, Some(1), false, &json!({"stage": "error", "detail": format!("bad key {}", "ab".repeat(32))}).to_string());
        assert_eq!(admin_cause("init", &r, None), "xmr-lez-admin init exited 1: bad key <hex>");
    }

    /// "A short stderr tail with no secret": escapes go, a line with a secret
    /// word is withheld, long hex is masked, paths are scrubbed, three lines.
    #[test]
    fn the_stderr_tail_is_short_and_holds_no_secret() {
        let text = "first line\n\n second line \n\u{1b}[31mthread 'main' panicked at /srv/l1-build/x.rs:1\u{1b}[0m\nyour mnemonic: abandon abandon\nkey 00".to_owned()
            + &"ab".repeat(33)
            + " done\n";
        let t = safe_stderr_tail(&text).unwrap();
        assert_eq!(t, "thread 'main' panicked at <path> | (a line withheld) | key <hex> done");
        assert!(!t.contains("abandon") && !t.contains('\u{1b}') && !t.contains("/srv/"));
        assert_eq!(safe_stderr_tail(" \n\n"), None);
        assert!(safe_stderr_tail(&"z".repeat(1000)).unwrap().chars().count() <= TAIL_CHARS);
        for w in ["Seed", "PASSWORD", "private key", "spend key"] {
            assert_eq!(safe_stderr_tail(&format!("the {w} is x")).unwrap(), "(a line withheld)", "{w}");
        }
        // A path is no secret: macOS's /private/tmp is scrubbed, not withheld.
        assert_eq!(safe_stderr_tail("cannot open /private/tmp/x/y: denied").unwrap(), "cannot open <path>: denied");
    }

    /// A fake admin as a real process that writes stderr and fails `init`
    /// with a different text each time (`attempt N`).
    fn failing_admin(f: &Fake) -> AdminRun {
        let d = f.dir.display();
        let script = format!(
            r#"#!/bin/sh
n=0
if [ -f "{d}/n.fail" ]; then read n < "{d}/n.fail"; fi
n=$((n+1)); echo $n > "{d}/n.fail"
printf '%s\n' "$1" >> "{d}/argv.log"
echo "an early line" >&2
echo "the wallet seed is abandon abandon" >&2
printf '\033[31mthread main panicked at {d}/src/x.rs:1: attempt %s\033[0m\n' "$n" >&2
printf '{{"command":"%s","stage":"error","detail":"--root {d}/data/dev/lez: resolves to {d}/data/dev/lez, not under $TMPDIR (attempt %s)"}}\n' "$1" "$n"
exit 1
"#
        );
        let p = f.dir.join("bin").join("xmr-lez-admin");
        fs::write(&p, script).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        AdminRun { stderr_log: Some(f.dir.join("logs").join("xmr-lez-admin.log")), ..f.process_run() }
    }

    /// R5-D2 (CI2 F2): a failed init's notice and state detail carry the
    /// admin's own text and a stderr tail, for the first and the last
    /// attempt; the causes persist, so a later run that fails again keeps
    /// the first and shows the newest; a done setup drops them.
    #[test]
    fn a_failed_init_shows_its_first_and_last_cause() {
        let f = Fake::new();
        let d = f.dev();
        let run = failing_admin(&f);
        let store = MemoryStore::default();
        let out = run_dev_setup(&d, &run, &Host::default(), &store);
        assert_eq!((out.view.phase, out.view.step), (SetupPhase::Failed, Some(SetupStep::Init)), "{out:?}");
        let detail = &out.view.detail;
        assert!(detail.starts_with("the dev LEZ init failed twice; reset dev to set it up again (first cause: xmr-lez-admin init exited 1: --root "), "{detail}");
        assert!(detail.contains("not under $TMPDIR (attempt 1); stderr: an early line | (a line withheld) | thread main panicked at"), "{detail}");
        assert!(detail.contains("; last cause, attempt 2: xmr-lez-admin init exited 1: ") && detail.contains("(attempt 2); stderr: "), "{detail}");
        assert!(!detail.contains("abandon") && !detail.contains(&f.dir.display().to_string()) && !detail.contains('\u{1b}'), "{detail}");
        // Each try's tail is its own: the second does not repeat the first's lines.
        let last = detail.split("; last cause").nth(1).unwrap();
        assert!(last.contains("attempt 2") && !last.contains("attempt 1"), "{last}");
        let p = store.setup_progress(Mode::Dev).unwrap();
        let c = p.causes.clone().unwrap();
        assert_eq!((c.step, c.attempts), (SetupStep::Init, 2));
        assert!(c.first.contains("(attempt 1)") && c.last.contains("(attempt 2)"));
        // The engine's notice is "LEZ setup stopped: <detail>.", scrubbed: the
        // first cause fits in it.
        let notice = crate::protocol::notice(crate::protocol::Level::Error, &format!("LEZ setup stopped: {detail}."));
        assert!(notice["text"].as_str().unwrap().contains("first cause: xmr-lez-admin init exited 1"), "{notice}");

        // The next start: init is tried once more (nothing was left), fails
        // again; the first cause stays, the last is the newest.
        let out = run_dev_setup(&d, &run, &Host::default(), &store);
        assert_eq!(out.view.phase, SetupPhase::Failed);
        assert!(out.view.detail.contains("(attempt 1)") && out.view.detail.contains("last cause, attempt 3:") && out.view.detail.contains("(attempt 3)"), "{}", out.view.detail);

        // A setup that then gets through drops the causes.
        let f2 = Fake::new();
        let mut p = store.setup_progress(Mode::Dev).unwrap();
        p.init_retried = false;
        let store2 = MemoryStore::default();
        store2.save_setup_progress(Mode::Dev, &p).unwrap();
        let out = run_dev_setup(&f2.dev(), &f2.run(), &Host::default(), &store2);
        assert_eq!(out.view.phase, SetupPhase::Done, "{out:?}");
        assert_eq!(store2.setup_progress(Mode::Dev).unwrap().causes, None);
    }

    /// A later step's failure carries its cause too, and a tool that does not
    /// start says why.
    #[test]
    fn a_failed_step_and_a_missing_tool_show_their_cause() {
        let f = Fake::new();
        f.reply("deploy", 1, 2, json!({"stage": "refused_locally", "code_name": "NotBuilt", "detail": "install-programs first"}));
        let out = run_dev_setup(&f.dev(), &f.run(), &Host::default(), &MemoryStore::default());
        assert_eq!((out.view.phase, out.view.step), (SetupPhase::Failed, Some(SetupStep::Deploy)));
        assert!(out.view.detail.ends_with("(cause: xmr-lez-admin deploy exited 2, refused_locally NotBuilt: install-programs first)"), "{}", out.view.detail);

        let f = Fake::new();
        let run = AdminRun { programs: f.dir.join("no-such-bin"), ..f.process_run() };
        let out = run_dev_setup(&f.dev(), &run, &Host::default(), &MemoryStore::default());
        assert_eq!((out.view.phase, out.view.step), (SetupPhase::Failed, Some(SetupStep::Init)));
        assert!(out.view.detail.starts_with("xmr-lez-admin did not start (") && out.view.detail.contains("No such file"), "{}", out.view.detail);
    }

    #[test]
    fn ports_taken_and_not_vouched_delete_nothing() {
        for (taken, vouched) in [(vec![19040], None), (vec![19041], None), (vec![], Some(777)), (vec![19040, 19041], Some(777))] {
            let f = Fake::new();
            let d = make_partial_init(&f);
            f.reply("init", 1, 1, json!({"stage": "unknown", "sequencer": "down"}));
            let host = Host::default();
            *host.taken.lock().unwrap() = taken.clone();
            *host.vouched.lock().unwrap() = vouched;
            let out = run_dev_setup(&d, &f.run(), &host, &MemoryStore::default());
            assert_eq!(out.view.phase, SetupPhase::Failed);
            assert!(out.view.detail.contains("nothing was deleted"), "{}", out.view.detail);
            if vouched.is_some() {
                assert!(out.view.detail.contains("pid 777"));
            } else {
                assert!(out.view.detail.contains(&format!("port {}", taken[0])) && out.view.detail.contains("nothing vouches"));
            }
            assert!(d.dep_dir().join("deployment.json").exists() && d.home().exists(), "nothing deleted");
            assert_eq!(f.cmds(), ["init"], "no second init");
            assert!(host.events.lock().unwrap()[0].starts_with("stop "), "stop comes first");
        }
        // After register-set wrote its ledger line, a new init needs reset_dev.
        let f = Fake::new();
        let d = make_partial_init(&f);
        fs::write(d.ledger(), "{\"set\":1}\n").unwrap();
        f.reply("init", 1, 1, json!({"stage": "error"}));
        let host = Host::default();
        let out = run_dev_setup(&d, &f.run(), &host, &MemoryStore::default());
        assert!(out.view.detail.contains("ledger") && out.view.detail.contains("nothing was deleted"));
        assert!(d.home().exists());
        assert!(host.events.lock().unwrap().is_empty(), "not even stopped");
    }

    // ----- stagenet -----

    fn stagenet_file(f: &Fake, body: Value) -> StagenetSetup {
        let dir = f.dir.join("data").join("stagenet");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("setup.json"), body.to_string()).unwrap();
        StagenetSetup { data: f.dir.join("data"), observers_file: dir.join("setup.json") }
    }

    fn good_stagenet() -> Value {
        json!({"mode": "stagenet", "port_base": 19000, "deployment": {"observer_set_id": S, "set_epoch": 202, "threshold": 3}})
    }

    fn cfg(sets: &[&str]) -> CfgRead {
        CfgRead { allowed_sets: sets.iter().map(|s| s.to_string()).collect(), min_threshold: 4, max_amount: 5_000_000, paused: true }
    }

    /// A readback where init, install-programs and deploy hold.
    fn chain_ready(cfg: Option<Option<CfgRead>>) -> Readback {
        Readback { init: InitState::Complete, built: true, deployed: true, set_registered: Some(false), app_sets: Some(vec![]), cfg }
    }

    #[test]
    fn stagenet_sets_up_the_installs_own_chain_as_dev_does() {
        let f = Fake::new();
        let st = stagenet_file(&f, good_stagenet());
        let chain = st.chain(&f.stagenet_run()).unwrap();
        let root = f.dir.join("data/stagenet/lez");
        assert_eq!((chain.root.clone(), chain.port, chain.kind(), chain.policy()), (root.clone(), 19090, "app-stagenet", "stage-a"));
        assert_eq!(chain.dep_dir(), root.join("stagenet"));
        assert_eq!(chain.home(), root.join("secrets/stagenet/sequencer"));
        assert_eq!(chain.rpc_ports().map(|(p, _)| p), [19090, 19091]);
        let host = Host::default();
        *host.rb.lock().unwrap() = Readback { cfg: Some(None), set_registered: Some(false), app_sets: Some(vec![]), ..Default::default() };
        let store = MemoryStore::default();
        let out = run_stagenet_setup(&st, &f.stagenet_run(), &host, &store);
        assert_eq!(out.view.phase, SetupPhase::Done, "{out:?}");
        assert!(out.view.detail.contains("install's stagenet LEZ chain is set up"), "{}", out.view.detail);
        assert_eq!(f.cmds(), DEV_CMDS);
        let argv = f.argv();
        let r = root.display().to_string();
        for l in &argv {
            assert!(l.contains(&format!("--deployment stagenet --root {r}")), "{l}");
            assert!(!l.contains("--emergency"));
        }
        // The same LEZ build as dev's (the resources folder), the stage-a pair.
        assert!(argv[0].ends_with(&format!(
            "--kind app-stagenet --port 19090 --block-interval 15s --policy stage-a --bin-dir {} --copy-binaries",
            f.res().display()
        )));
        assert_eq!(argv[1], format!("install-programs --deployment stagenet --root {r} --from {}", f.res().join("programs/stage-a").display()));
        assert!(argv[2].ends_with("--immutable"));
        assert!(argv[3].ends_with(&format!("--observers {}", st.observers_file.display())));
        // The chain's first config, as dev's.
        assert!(argv[5].ends_with(&format!("--app-id {APP_ID} --allowed-set {S} --min-threshold 3 --max-amount 10000000000000")));
        assert!(argv[6].ends_with("--reason stagenet setup"));
        assert_eq!(store.setup_progress(Mode::Stagenet).unwrap().done, SetupStep::ALL.to_vec());
        // A failed init is cleared on B+90 and B+91 and run once more, as dev's.
        let f = Fake::new();
        let st = stagenet_file(&f, good_stagenet());
        let chain = st.chain(&f.stagenet_run()).unwrap();
        fs::create_dir_all(chain.dep_dir()).unwrap();
        fs::write(chain.dep_dir().join("deployment.json"), json!({"init": {"complete": false}}).to_string()).unwrap();
        f.reply("init", 1, 1, json!({"stage": "error"}));
        let host = Host::default();
        *host.rb.lock().unwrap() = Readback { cfg: Some(None), ..Default::default() };
        let out = run_stagenet_setup(&st, &f.stagenet_run(), &host, &MemoryStore::default());
        assert_eq!(out.view.phase, SetupPhase::Done, "{out:?}");
        assert_eq!(f.cmds()[..2], ["init", "init"]);
        let ev = host.events.lock().unwrap().clone();
        assert_eq!(ev, [format!("stop {}", chain.home().display()), "vouched".into(), "listener 19090".into(), "listener 19091".into()]);
        // Twice: no reset on stagenet in 0.2.0 (Q5), said so.
        let f = Fake::new();
        let st = stagenet_file(&f, good_stagenet());
        f.reply("init", 1, 1, json!({"stage": "error"}));
        f.reply("init", 2, 1, json!({"stage": "error"}));
        let out = run_stagenet_setup(&st, &f.stagenet_run(), &Host::default(), &MemoryStore::default());
        assert_eq!(out.view.phase, SetupPhase::Failed);
        assert!(out.view.detail.contains("stagenet LEZ init failed twice") && out.view.detail.contains("no reset"), "{}", out.view.detail);
        // A base the setup file does not allow is refused before anything runs.
        let f = Fake::new();
        let st = stagenet_file(&f, json!({"mode": "stagenet", "port_base": 80, "deployment": {"observer_set_id": S, "set_epoch": 202}}));
        assert_eq!(run_stagenet_setup(&st, &f.stagenet_run(), &Host::default(), &MemoryStore::default()).view.phase, SetupPhase::Failed);
        assert!(f.cmds().is_empty());
        // A setup file from before bases keeps 18700: B+90 is 18790.
        let f = Fake::new();
        let st = stagenet_file(&f, json!({"mode": "stagenet", "deployment": {"observer_set_id": S, "set_epoch": 202}}));
        assert_eq!(st.chain(&f.stagenet_run()).unwrap().port, 18790);
    }

    #[test]
    fn stagenet_checks_its_setup_file_first() {
        let f = Fake::new();
        let st = stagenet_file(&f, good_stagenet());
        assert_eq!(check_stagenet_file(&st.data, &st.observers_file).unwrap(), S);
        let bad = |body: Value| {
            let st = stagenet_file(&f, body);
            check_stagenet_file(&st.data, &st.observers_file).unwrap_err()
        };
        assert!(bad(json!({"mode": "dev", "deployment": {"observer_set_id": S, "set_epoch": 202}})).contains("stagenet"));
        assert!(bad(json!({"mode": "stagenet", "network": "regtest", "deployment": {"observer_set_id": S, "set_epoch": 202}})).contains("network"));
        // 0.1.0's epoch 201 is not this version's set (review-security L6).
        assert!(bad(json!({"mode": "stagenet", "deployment": {"observer_set_id": S, "set_epoch": 201}})).contains("202"));
        assert!(bad(json!({"mode": "stagenet", "deployment": {"set_epoch": 202}})).contains("set id"));
        // Another file (the dev one, a copy elsewhere) is refused before anything runs.
        let st = stagenet_file(&f, good_stagenet());
        let copy = f.dir.join("setup.json");
        fs::copy(&st.observers_file, &copy).unwrap();
        for file in [copy, f.dir.join("data/dev/setup.json")] {
            let s = StagenetSetup { data: st.data.clone(), observers_file: file };
            let out = run_stagenet_setup(&s, &f.stagenet_run(), &Host::default(), &MemoryStore::default());
            assert_eq!(out.view.phase, SetupPhase::Failed);
            assert!(f.cmds().is_empty());
        }
    }

    #[test]
    fn stagenet_consumer_config_keeps_cfg_and_adds_s_once_with_expect() {
        let f = Fake::new();
        let st = stagenet_file(&f, good_stagenet());
        let host = Host::default();
        *host.rb.lock().unwrap() = Readback { app_sets: Some(vec![T1.into()]), ..chain_ready(Some(Some(cfg(&[T2, T1])))) };
        let store = MemoryStore::default();
        let out = run_stagenet_setup(&st, &f.stagenet_run(), &host, &store);
        assert_eq!(out.view.phase, SetupPhase::Done, "{out:?}");
        assert_eq!(f.cmds(), ["register-set", "allow-set", "consumer-config", "consumer-unpause", "show"]);
        let argv = f.argv();
        let root = f.dir.join("data/stagenet/lez").display().to_string();
        for l in &argv {
            assert!(l.contains(&format!("--deployment stagenet --root {root}")), "{l}");
        }
        assert_eq!(
            argv[2],
            format!(
                "consumer-config --deployment stagenet --root {root} --app-id {APP_ID} --allowed-set {T2} --allowed-set {T1} --allowed-set {S} \
                 --min-threshold 4 --max-amount 5000000 --expect-allowed-set {T2} {T1}"
            )
        );
        // S already in CFG: never added twice (the builder), and the step is skipped.
        let rest = stagenet_consumer_config_rest(Some(&cfg(&[S, T1])), S).unwrap();
        assert_eq!(rest.iter().filter(|a| *a == S).count(), 2, "once in --allowed-set, once in --expect-allowed-set");
        // Holds: nothing sent.
        let f2 = Fake::new();
        let st2 = stagenet_file(&f2, good_stagenet());
        let host2 = Host::default();
        *host2.rb.lock().unwrap() = Readback { set_registered: Some(true), app_sets: Some(vec![S.into()]), ..chain_ready(Some(Some(cfg(&[T1, S])))) };
        let store2 = MemoryStore::default();
        store2.save_setup_progress(Mode::Stagenet, &SetupProgress { done: SetupStep::ALL.to_vec(), ..Default::default() }).unwrap();
        assert_eq!(run_stagenet_setup(&st2, &f2.stagenet_run(), &host2, &store2).view.phase, SetupPhase::Done);
        assert!(f2.cmds().is_empty());
        // Never on stagenet: the operator's commands and --emergency.
        for c in NEVER_ON_STAGENET {
            assert!(!stagenet_may_run(c, &[]));
        }
        for c in DEV_CMDS {
            assert!(stagenet_may_run(c, &[]), "{c}: the install's own chain is set up as dev's");
        }
        assert!(!stagenet_may_run("consumer-config", &[os("--emergency")]));
        assert!(stagenet_may_run("consumer-config", &rest));
        // No CFG to keep: the builder refuses; setup gives the first config instead.
        assert!(stagenet_consumer_config_rest(None, S).is_err());
        // CFG could not be read at all: failed, nothing sent.
        let f3 = Fake::new();
        let st3 = stagenet_file(&f3, good_stagenet());
        let host3 = Host::default();
        *host3.rb.lock().unwrap() = Readback { set_registered: Some(true), app_sets: Some(vec![S.into()]), ..chain_ready(None) };
        let out = run_stagenet_setup(&st3, &f3.stagenet_run(), &host3, &MemoryStore::default());
        assert_eq!((out.view.phase, out.view.step), (SetupPhase::Failed, Some(SetupStep::ConsumerConfig)));
        assert!(f3.cmds().is_empty());
    }

    #[test]
    fn allowed_set_changed_rereads_and_retries_once_with_an_alert() {
        let f = Fake::new();
        let st = stagenet_file(&f, good_stagenet());
        f.reply("consumer-config", 1, 2, json!({"stage": "refused_locally", "code_name": "AllowedSetChanged"}));
        let host = Host::default();
        *host.rb.lock().unwrap() = Readback { set_registered: Some(true), app_sets: Some(vec![S.into()]), ..chain_ready(None) };
        // First read [T1]; the operator then dropped T1 for T2.
        // (one read per step: the five steps before consumer-config read first.)
        *host.cfg_reads.lock().unwrap() =
            vec![Some(cfg(&[T1])), Some(cfg(&[T1])), Some(cfg(&[T1])), Some(cfg(&[T1])), Some(cfg(&[T1])), Some(cfg(&[T1])), Some(cfg(&[T2]))];
        let store = MemoryStore::default();
        let out = run_stagenet_setup(&st, &f.stagenet_run(), &host, &store);
        assert_eq!(out.view.phase, SetupPhase::Done, "{out:?}");
        assert_eq!(f.cmds(), ["consumer-config", "consumer-config", "consumer-unpause", "show"]);
        let argv = f.argv();
        assert!(argv[0].ends_with(&format!("--allowed-set {T1} --allowed-set {S} --min-threshold 4 --max-amount 5000000 --expect-allowed-set {T1}")));
        assert!(argv[1].ends_with(&format!("--allowed-set {T2} --allowed-set {S} --min-threshold 4 --max-amount 5000000 --expect-allowed-set {T2}")));
        assert_eq!(out.alerts.len(), 1);
        // Twice: stops, with a red alert, no third send.
        let f = Fake::new();
        let st = stagenet_file(&f, good_stagenet());
        for n in 1..=3 {
            f.reply("consumer-config", n, 2, json!({"stage": "refused_locally", "code_name": "AllowedSetChanged"}));
        }
        let host = Host::default();
        *host.rb.lock().unwrap() = Readback { set_registered: Some(true), app_sets: Some(vec![S.into()]), ..chain_ready(Some(Some(cfg(&[T1])))) };
        let out = run_stagenet_setup(&st, &f.stagenet_run(), &host, &MemoryStore::default());
        assert_eq!(out.view.phase, SetupPhase::Failed);
        assert_eq!(out.view.code_name.as_deref(), Some("AllowedSetChanged"));
        assert_eq!(f.cmds().len(), 2);
        assert_eq!(out.alerts.iter().filter(|a| a.level == crate::protocol::Level::Error).count(), 1);
        // SetRegisteredElsewhere stops setup with its sentence.
        let f = Fake::new();
        let st = stagenet_file(&f, good_stagenet());
        f.reply("register-set", 1, 2, json!({"stage": "refused_locally", "code_name": "SetRegisteredElsewhere"}));
        let host = Host::default();
        *host.rb.lock().unwrap() = chain_ready(Some(None));
        let out = run_stagenet_setup(&st, &f.stagenet_run(), &host, &MemoryStore::default());
        assert_eq!(out.view.code_name.as_deref(), Some("SetRegisteredElsewhere"));
        assert!(out.view.detail.contains("set epoch"));
        assert_eq!(f.cmds(), ["register-set"]);
    }

    // ----- the pause rule -----

    fn reply(exit: i32, body: Value) -> ToolReply {
        lez::parse_reply(ReplyKind::Admin, Some(exit), false, &body.to_string())
    }

    #[test]
    fn the_request_is_recorded_before_the_send_and_never_sent_twice() {
        let f = Fake::new();
        let store = MemoryStore::default();
        // The record could not be saved: nothing to send.
        *store.fail_saves.lock().unwrap() = true;
        assert!(pause_job(&store, &f.run(), Mode::Dev, Some(Path::new("/r")), AID, PauseWhy::SuspectReorg, Some("observer-3"), None).is_none());
        *store.fail_saves.lock().unwrap() = false;
        let job = pause_job(&store, &f.run(), Mode::Dev, Some(Path::new("/r")), AID, PauseWhy::SuspectReorg, Some("observer-3"), Some("kernal")).unwrap();
        assert_eq!(store.pause_record(AID).unwrap().unwrap().state, PauseMark::Requested, "recorded before the job exists");
        let args: Vec<String> = job.command.args.iter().map(|a| a.to_string_lossy().into_owned()).collect();
        assert_eq!(args, ["consumer-pause", "--deployment", "dev", "--root", "/r", "--app-id", APP_ID, "--reason", "SUSPECT_REORG abcdef0123456789"]);
        assert!(job.command.program.ends_with("xmr-lez-admin"));
        // A second trigger, equivocation included, asks for nothing more.
        assert!(pause_job(&store, &f.run(), Mode::Dev, None, AID, PauseWhy::Equivocation, Some("observer-1"), None).is_none());
        // fix-pilot, review-pilot M5: a restart before the job was spawned:
        // the request never left, so it is sent after the restart.
        assert!(pauses_after_restart(&store).is_empty());
        let never = pauses_never_sent(&store);
        assert_eq!((never.len(), never[0].agreement_id.as_str(), never[0].why), (1, AID, PauseWhy::SuspectReorg));
        // Recorded as sent just before the spawn: from then on it may have
        // left, and is never sent again (an operator's unpause stands).
        mark_pause_sent(&store, AID).unwrap();
        assert!(store.pause_record(AID).unwrap().unwrap().sent);
        assert!(pauses_never_sent(&store).is_empty());
        // A record written before `sent` existed counts as sent.
        let mut legacy = store.pause_record(AID).unwrap().unwrap().to_json();
        legacy.as_object_mut().unwrap().remove("sent");
        assert!(PauseRecord::from_json(&legacy).unwrap().sent);
        // After a restart (a new process sees the same store): never re-sent, but warned.
        let after = pauses_after_restart(&store);
        assert_eq!(after.len(), 1);
        assert!(after[0].1.text.contains("observer-3 (node kernal)") && after[0].1.text.contains("not sent again"));
        assert!(!request_pause(&store, AID, PauseWhy::SuspectReorg, None, None).unwrap());
        // Applied or failed records are never re-sent either.
        for st in [PauseMark::Applied, PauseMark::Failed] {
            let mut r = store.pause_record(AID).unwrap().unwrap();
            r.state = st;
            store.save_pause_record(&r).unwrap();
            assert!(!request_pause(&store, AID, PauseWhy::SuspectReorg, None, None).unwrap());
        }
        // Equivocation triggers the same pause with its reason.
        let other = "00".repeat(32);
        let job = pause_job(&store, &f.run(), Mode::Stagenet, None, &other, PauseWhy::Equivocation, Some("observer-2"), Some("node-x")).unwrap();
        let args: Vec<String> = job.command.args.iter().map(|a| a.to_string_lossy().into_owned()).collect();
        assert_eq!(args, ["consumer-pause", "--deployment", "stagenet", "--app-id", APP_ID, "--reason", "EQUIVOCATION 0000000000000000"]);
        // Round trip of the record for pilot-state.json.
        let r = store.pause_record(&other).unwrap().unwrap();
        assert_eq!(PauseRecord::from_json(&r.to_json()), Some(r));
        let mut p = SetupProgress {
            done: vec![SetupStep::Init],
            init_retried: true,
            failed: Some((SetupStep::Deploy, Some("NotBuilt".into()))),
            ledger: Some("before_send".into()),
            causes: None,
        };
        assert_eq!(SetupProgress::from_json(&p.to_json()), Some(p.clone()));
        // R5-D2: the causes persist too; a file from before them reads as none.
        p.causes = Some(Causes { step: SetupStep::Deploy, first: "a".into(), last: "b".into(), attempts: 3 });
        assert_eq!(SetupProgress::from_json(&p.to_json()), Some(p.clone()));
        let mut old = p.to_json();
        old.as_object_mut().unwrap().remove("causes");
        assert_eq!(SetupProgress::from_json(&old).unwrap().causes, None);
    }

    #[test]
    fn retries_only_on_exit_3_unknown_and_error() {
        let store = MemoryStore::default();
        let id = |n: u8| format!("{:02x}", n).repeat(32);
        // exit 3 (each open stage), unknown, error, then applied.
        request_pause(&store, &id(1), PauseWhy::SuspectReorg, Some("observer-4"), Some("kernal")).unwrap();
        let mut seq = vec![
            reply(3, json!({"stage": "submitted"})),
            reply(3, json!({"stage": "dropped"})),
            reply(1, json!({"stage": "unknown", "sequencer": "unknown"})),
            reply(1, json!({"stage": "error"})),
            reply(0, json!({"stage": "applied"})),
        ]
        .into_iter();
        let mut waits = Vec::new();
        let (next, alerts) = run_pause(&store, &id(1), || Ok(seq.next().unwrap()), |n| waits.push(n), 20);
        assert_eq!(next, PauseNext::Applied);
        assert_eq!(waits, [PauseNext::Rerun, PauseNext::Rerun, PauseNext::RetryWhenSequencerOk, PauseNext::RetryError]);
        assert_eq!(store.pause_record(&id(1)).unwrap().unwrap().state, PauseMark::Applied);
        assert!(alerts[0].text.contains("observer-4 (node kernal)"));
        // exit 2, reverted included, stops with a red alert and no retry.
        for (n, r) in [
            (2u8, reply(2, json!({"stage": "reverted"}))),
            (3, reply(2, json!({"stage": "refused_locally", "code_name": "NotConfigured"}))),
            (4, reply(2, json!({"stage": "refused_in_simulation", "code_name": "Paused"}))),
            (5, reply(1, json!({"stage": "lez_error"}))),
        ] {
            request_pause(&store, &id(n), PauseWhy::Equivocation, Some("observer-1"), None).unwrap();
            let mut calls = 0;
            let (next, alerts) = run_pause(
                &store,
                &id(n),
                || {
                    calls += 1;
                    Ok(r.clone())
                },
                |_| panic!("no retry"),
                20,
            );
            assert_eq!((next, calls), (PauseNext::Stopped, 1));
            assert_eq!(alerts.len(), 1);
            assert_eq!(alerts[0].level, crate::protocol::Level::Error);
            assert!(alerts[0].text.contains("EQUIVOCATION") && alerts[0].text.contains("by hand"));
            assert_eq!(store.pause_record(&id(n)).unwrap().unwrap().state, PauseMark::Failed);
        }
        // error is bounded: 3 tries, then stopped.
        request_pause(&store, &id(6), PauseWhy::SuspectReorg, None, None).unwrap();
        let mut calls = 0;
        let (next, _) = run_pause(
            &store,
            &id(6),
            || {
                calls += 1;
                Ok(reply(1, json!({"stage": "error"})))
            },
            |_| {},
            20,
        );
        assert_eq!((next, calls), (PauseNext::Stopped, lez::MAX_ERROR_TRIES));
    }

    #[test]
    fn a_pause_with_the_fake_admin_program() {
        let f = Fake::new();
        let store = MemoryStore::default();
        f.reply("consumer-pause", 1, 3, json!({"stage": "included"}));
        f.reply("consumer-pause", 2, 0, json!({"stage": "already_applied"}));
        let job = pause_job(&store, &f.process_run(), Mode::Dev, Some(&f.dev().root()), AID, PauseWhy::SuspectReorg, Some("observer-5"), None).unwrap();
        let (next, _) = run_pause(
            &store,
            AID,
            || lez::run_with_lock_retry(&job.command, ReplyKind::Admin, BusyRetry::default()).map(|a| a.reply),
            |_| {},
            5,
        );
        assert_eq!(next, PauseNext::Applied);
        assert_eq!(f.cmds(), ["consumer-pause", "consumer-pause"]);
        assert!(f.argv()[0].ends_with("--reason SUSPECT_REORG abcdef0123456789"));
    }
}

/// Test helpers for D17 (P6a), shared with the engine's tests (P6b).
#[cfg(test)]
pub mod test_support {
    use std::fs;
    use std::path::{Path, PathBuf};

    use serde_json::{json, Value};

    /// `crates/xmr-pilot/tests/fixtures/old-dev-chain`.
    pub fn old_dev_chain_fixture() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/old-dev-chain")
    }

    fn copy_tree(from: &Path, to: &Path, data: &Path) {
        fs::create_dir_all(to).unwrap();
        for e in fs::read_dir(from).unwrap() {
            let e = e.unwrap();
            let (src, dst) = (e.path(), to.join(e.file_name()));
            if e.file_type().unwrap().is_dir() {
                copy_tree(&src, &dst, data);
            } else {
                let text = fs::read_to_string(&src).unwrap().replace("@DATA@", &data.display().to_string());
                fs::write(&dst, text).unwrap();
            }
        }
    }

    /// Copies the fixture's `dev/` into `<data>/dev`, `@DATA@` replaced by
    /// `data`: `<data>/dev/lez/dev/deployment.json` and
    /// `<data>/dev/pilot-state.json`. Returns `<data>/dev`.
    pub fn install_old_dev_chain(data: &Path) -> PathBuf {
        copy_tree(&old_dev_chain_fixture().join("dev"), &data.join("dev"), data);
        data.join("dev")
    }

    /// A chain as 0.2.0's `init --copy-binaries` leaves it, in
    /// `<mode_dir>/lez`: `programs_abi` v2, `bin_dir` its own `lez/bin`
    /// (canonical, with both binaries), `init.complete`. Returns the
    /// deployment's folder `<mode_dir>/lez/<mode>`.
    pub fn make_020_chain(mode_dir: &Path, mode: &str) -> PathBuf {
        let root = mode_dir.join("lez");
        let (dep, bin) = (root.join(mode), root.join("bin"));
        fs::create_dir_all(&dep).unwrap();
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(root.join("secrets").join(mode).join("sequencer")).unwrap();
        for b in ["sequencer_service", "wallet"] {
            fs::write(bin.join(b), b).unwrap();
        }
        let bin = fs::canonicalize(&bin).unwrap();
        let d = json!({
            "format": "xmr-lez-deployment/v1-alpha", "name": mode, "kind": mode, "port": 18740,
            "policy": "development", "app_id": "xmr-attestation-pilot-alpha", "lez_commit": "fixture", "block_interval": "2s",
            "sequencer_home": root.join("secrets").join(mode).join("sequencer").display().to_string(),
            "bin_dir": bin.display().to_string(),
            "binaries_sha256": {"sequencer_service": "11".repeat(32), "wallet": "22".repeat(32)},
            "admin": {"account_id": "a", "initial_key": "none"}, "relayer": {"account_id": "r", "initial_key": "none"},
            "programs_abi": "v2", "lez_version": "fixture", "init": {"complete": true},
        });
        write_deployment(&dep, &d);
        dep
    }

    pub fn read_deployment(dep: &Path) -> Value {
        serde_json::from_str(&fs::read_to_string(dep.join("deployment.json")).unwrap()).unwrap()
    }

    pub fn write_deployment(dep: &Path, d: &Value) {
        fs::write(dep.join("deployment.json"), serde_json::to_string_pretty(d).unwrap()).unwrap();
    }
}

/// D17 (`chain_compat`) and the per-attempt diag cap (design 6.3), P6a.
#[cfg(test)]
mod compat_tests {
    use super::test_support::*;
    use super::*;
    use serde_json::json;
    use std::sync::atomic::{AtomicU32, Ordering};

    static N: AtomicU32 = AtomicU32::new(0);

    fn scratch(label: &str) -> PathBuf {
        let base = std::env::temp_dir().canonicalize().unwrap();
        let dir = base.join(format!("xmr-p6a-{label}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn secrets_of(dep: &Path) -> PathBuf {
        dep.parent().unwrap().join("secrets").join(dep.file_name().unwrap())
    }

    fn compat(dep: &Path, raw: &Value) -> Compat {
        chain_compat(dep, &secrets_of(dep), raw)
    }

    /// 0.2.0's own progress record (the names it writes).
    fn progress_020() -> Value {
        let mut p = SetupProgress::default();
        p.done = SetupStep::ALL.to_vec();
        p.to_json()
    }

    #[test]
    fn the_16_dec_fixture_is_older() {
        let data = scratch("fixture");
        let dev = install_old_dev_chain(&data);
        let dep = dev.join("lez").join("dev");
        let raw = read_json_file(&dev.join("pilot-state.json"))["lez_setup"].clone();
        assert_eq!(compat(&dep, &raw), Compat::Older(OlderWhy::NoProgramsAbi));
        // The fixture holds no key, and its placeholders were replaced.
        let text = fs::read_to_string(dep.join("deployment.json")).unwrap();
        assert!(!text.contains("@DATA@") && text.contains(&data.display().to_string()));
        assert!(!dev.join("lez").join("secrets").exists() && !dev.join("wallets").exists());
        // 0.2.0's loader reads the old name as install-programs: only the
        // raw record shows it.
        let p = SetupProgress::from_json(&raw).unwrap();
        assert!(SetupStep::ALL.iter().all(|s| p.has(*s)));
        assert!(!p.to_json().to_string().contains(crate::state::OLD_INSTALL_PROGRAMS));
        // Each of its rules on its own: with programs_abi, rule 2; with its
        // own bin_dir too, rule 4; with 0.2.0's record, usable.
        let mut d = read_deployment(&dep);
        d["programs_abi"] = json!("v2");
        write_deployment(&dep, &d);
        assert_eq!(compat(&dep, &raw), Compat::Older(OlderWhy::BinDirElsewhere));
        let own = dev.join("lez").join("bin");
        fs::create_dir_all(&own).unwrap();
        d["bin_dir"] = json!(own.display().to_string());
        write_deployment(&dep, &d);
        assert_eq!(compat(&dep, &raw), Compat::Older(OlderWhy::OldStepNames));
        assert_eq!(compat(&dep, &progress_020()), Compat::Usable);
        fs::remove_dir_all(&data).unwrap();
    }

    fn read_json_file(p: &Path) -> Value {
        serde_json::from_str(&fs::read_to_string(p).unwrap()).unwrap()
    }

    #[test]
    fn a_020_chain_is_usable() {
        for mode in ["dev", "stagenet"] {
            let data = scratch("v020");
            let dep = make_020_chain(&data.join(mode), mode);
            assert_eq!(compat(&dep, &progress_020()), Compat::Usable, "{mode}");
            assert_eq!(compat(&dep, &Value::Null), Compat::Usable, "{mode}");
            // A setup that stopped at a step (0.2.0's names): still usable.
            let mut p = SetupProgress::default();
            p.done = vec![SetupStep::Init];
            p.failed = Some((SetupStep::InstallPrograms, None));
            p.causes = Some(Causes { step: SetupStep::InstallPrograms, first: "x".into(), last: "y".into(), attempts: 2 });
            assert_eq!(compat(&dep, &p.to_json()), Compat::Usable, "{mode}");
            fs::remove_dir_all(&data).unwrap();
        }
    }

    #[test]
    fn no_chain_or_an_unreadable_file_is_left_to_the_setup() {
        let data = scratch("none");
        let dep = data.join("dev").join("lez").join("dev");
        assert_eq!(compat(&dep, &Value::Null), Compat::Usable);
        assert_eq!(compat(&dep, &json!({})), Compat::Usable);
        fs::create_dir_all(&dep).unwrap();
        fs::write(dep.join("deployment.json"), "{ half").unwrap();
        assert_eq!(compat(&dep, &progress_020()), Compat::Usable);
        fs::remove_dir_all(&data).unwrap();
    }

    /// Rule 1: no `programs_abi: "v2"`.
    #[test]
    fn rule_1_programs_abi() {
        let data = scratch("rule1");
        let dep = make_020_chain(&data.join("dev"), "dev");
        let good = read_deployment(&dep);
        for abi in [Value::Null, json!("v1"), json!(""), json!(2), json!("V2")] {
            let mut d = good.clone();
            if abi.is_null() {
                d.as_object_mut().unwrap().remove("programs_abi");
            } else {
                d["programs_abi"] = abi.clone();
            }
            write_deployment(&dep, &d);
            assert_eq!(compat(&dep, &progress_020()), Compat::Older(OlderWhy::NoProgramsAbi), "{abi}");
        }
        fs::remove_dir_all(&data).unwrap();
    }

    /// Rule 2: `bin_dir` is the deployment's own `lez/bin`, by device and
    /// inode (a link to it passes, R1-L8), by canonical paths when missing.
    #[test]
    fn rule_2_bin_dir() {
        let data = scratch("rule2");
        let dep = make_020_chain(&data.join("dev"), "dev");
        let own = dep.parent().unwrap().join("bin");
        let good = read_deployment(&dep);
        let with_bin = |b: Value| {
            let mut d = good.clone();
            d["bin_dir"] = b;
            write_deployment(&dep, &d);
            compat(&dep, &progress_020())
        };
        // Outside folders, the alpha's included, and missing or relative values.
        let alpha_bin = data.join("alpha").join("run").join("lez").join("bin");
        fs::create_dir_all(&alpha_bin).unwrap();
        let older = Compat::Older(OlderWhy::BinDirElsewhere);
        assert_eq!(with_bin(json!(alpha_bin.display().to_string())), older);
        assert_eq!(with_bin(json!("/Users/user_1/alpha/run/lez/bin")), older);
        assert_eq!(with_bin(json!(data.join("stagenet/lez/bin").display().to_string())), older);
        assert_eq!(with_bin(json!(dep.display().to_string())), older);
        assert_eq!(with_bin(Value::Null), older);
        assert_eq!(with_bin(json!("")), older);
        assert_eq!(with_bin(json!("lez/bin")), older);
        // The same folder by another name: a link to the data folder, a
        // trailing slash, a `..` step.
        let link = data.join("data-link");
        std::os::unix::fs::symlink(&data, &link).unwrap();
        assert_eq!(with_bin(json!(link.join("dev/lez/bin").display().to_string())), Compat::Usable);
        assert_eq!(with_bin(json!(format!("{}/", own.display()))), Compat::Usable);
        assert_eq!(with_bin(json!(dep.join("..").join("bin").display().to_string())), Compat::Usable);
        // A folder linked to the own bin is the same folder.
        let bin_link = data.join("bin-link");
        std::os::unix::fs::symlink(&own, &bin_link).unwrap();
        assert_eq!(with_bin(json!(bin_link.display().to_string())), Compat::Usable);
        // A folder with the same files is not.
        let copy = data.join("copy-bin");
        fs::create_dir_all(&copy).unwrap();
        for b in ["sequencer_service", "wallet"] {
            fs::copy(own.join(b), copy.join(b)).unwrap();
        }
        assert_eq!(with_bin(json!(copy.display().to_string())), older);
        // Own bin removed: compared by canonical paths.
        fs::remove_dir_all(&own).unwrap();
        assert_eq!(with_bin(json!(own.display().to_string())), Compat::Usable);
        assert_eq!(with_bin(json!(link.join("dev/lez/bin").display().to_string())), Compat::Usable);
        assert_eq!(with_bin(json!(data.join("dev/lez/other/../bin").display().to_string())), Compat::Usable);
        assert_eq!(with_bin(json!(alpha_bin.display().to_string())), older);
        assert_eq!(with_bin(json!("/nonexistent-p6a/lez/bin")), older);
        fs::remove_dir_all(&data).unwrap();
    }

    /// Rule 4: the raw record names `build-programs`, in `done`, `failed`
    /// or `causes`.
    #[test]
    fn rule_4_old_step_names() {
        let data = scratch("rule4");
        let dep = make_020_chain(&data.join("dev"), "dev");
        let older = Compat::Older(OlderWhy::OldStepNames);
        assert_eq!(compat(&dep, &json!({"done": ["init", "build-programs"]})), older);
        assert_eq!(compat(&dep, &json!({"done": ["init"], "failed": {"step": "build-programs", "code_name": null}})), older);
        assert_eq!(
            compat(&dep, &json!({"done": ["init"], "causes": {"step": "build-programs", "first": "a", "last": "b", "attempts": 2}})),
            older
        );
        assert_eq!(compat(&dep, &json!({"done": ["init", "install-programs"]})), Compat::Usable);
        assert_eq!(compat(&dep, &json!({"done": "build-programs"})), Compat::Usable, "not a list of steps");
        // VR V4: with no deployment at all there is no chain to call
        // older; the start drops the stale record instead (below).
        let none = data.join("other").join("lez").join("dev");
        assert_eq!(compat(&none, &json!({"done": ["init", "build-programs"]})), Compat::Usable);
        // An unreadable deployment.json is still a chain: rule 4 applies.
        let broken = data.join("broken").join("lez").join("dev");
        fs::create_dir_all(&broken).unwrap();
        fs::write(broken.join("deployment.json"), "{").unwrap();
        assert_eq!(compat(&broken, &json!({"done": ["init", "build-programs"]})), older);
        fs::remove_dir_all(&data).unwrap();
    }

    /// VR V4: with no chain, a record with steps done is dropped, so the
    /// setup runs every step again; with a chain (complete or not), or with
    /// nothing done, the record stays.
    #[test]
    fn a_record_without_its_chain_is_dropped() {
        let store = MemoryStore::default();
        let stale = SetupProgress { done: SetupStep::ALL.to_vec(), ..SetupProgress::default() };
        store.save_setup_progress(Mode::Dev, &stale).unwrap();
        for init in [InitState::Complete, InitState::Incomplete] {
            assert_eq!(forget_progress_without_chain(&store, Mode::Dev, init), Ok(false), "{init:?}");
            assert_eq!(store.setup_progress(Mode::Dev).unwrap(), stale);
        }
        assert_eq!(forget_progress_without_chain(&store, Mode::Dev, InitState::Absent), Ok(true));
        assert_eq!(store.setup_progress(Mode::Dev).unwrap(), SetupProgress::default());
        assert_eq!(forget_progress_without_chain(&store, Mode::Dev, InitState::Absent), Ok(false), "nothing left to drop");
        // A failed first init (nothing done) keeps its one retry.
        let failed = SetupProgress { init_retried: true, failed: Some((SetupStep::Init, None)), ..SetupProgress::default() };
        store.save_setup_progress(Mode::Stagenet, &failed).unwrap();
        assert_eq!(forget_progress_without_chain(&store, Mode::Stagenet, InitState::Absent), Ok(false));
        assert_eq!(store.setup_progress(Mode::Stagenet).unwrap(), failed);
    }

    /// Design 6.3: a 1,000-character cause reaches the log whole; the line
    /// is still scrubbed and one line, and capped at 2,000.
    #[test]
    fn the_per_attempt_line_keeps_a_long_cause() {
        // Words, not one run of Base58 letters (that would be an address).
        let cause = format!("xmr-lez-admin init exited 1: {}", "error ".repeat(162));
        assert_eq!(cause.chars().count(), 1_001);
        let line = attempt_line(Mode::Dev, SetupStep::Init, &cause);
        assert_eq!(line, format!("xmr-pilot: LEZ setup: the dev init attempt failed: {cause}\n"));
        let line = attempt_line(Mode::Stagenet, SetupStep::InstallPrograms, &format!("{cause} at /private/tmp/x\nnext"));
        assert!(line.contains(&cause) && line.contains("<path>") && !line.contains("/private/"), "{line}");
        assert_eq!(line.matches('\n').count(), 1);
        let huge = attempt_line(Mode::Dev, SetupStep::Init, &"error ".repeat(1_000));
        assert_eq!(huge.chars().count(), "xmr-pilot: ".len() + crate::util::LONG_DIAG_CHARS + 1);
        // Other diag lines keep 240.
        assert_eq!(crate::util::diag_line(&cause).chars().count(), "xmr-pilot: ".len() + 240 + 1);
    }
}
