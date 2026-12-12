//! Driving LEZ's `wallet` binary (design 7.1, 7.2).
//!
//! - `wallet_config.json` is written before any wallet run: `sequencer_addr
//!   = http://127.0.0.1:<port>`, 1 s polling, 120 polls and, once the chain
//!   exists, `zone_id`. A run is refused when the config names another
//!   address or lacks the zone, except account creation before the chain
//!   exists ([`Purpose::CreateAccount`] with no zone expected).
//! - Every run: `LEE_WALLET_HOME_DIR`, `LEE_WALLET_PASSWORD` set and empty,
//!   `SUPPRESS_VERBOSE_PRINTS` set, nothing else inherited but `PATH` and
//!   `HOME` (the wallet also reads `KEYCARD_PIN` and `KEYCARD_MNEMONIC`,
//!   `lez/wallet/src/utils.rs:77-90`); stdin closed; the exclusive lock on
//!   `<home>/.xmr-lez.lock`; the mode checks before and after.
//! - A run that creates the wallet's storage (no `storage.json` before it)
//!   is a first run: its whole output, which holds the recovery phrase, goes
//!   only to the first-run file, and nothing of it is returned but what the
//!   parsers take from it.
//! - The wallet's exit status is never trusted for a public call: after
//!   inclusion it does not read the receipt (`lez/wallet/src/lib.rs:1406-1440`)
//!   and it gives up after a fixed number of polls. The caller takes the hash
//!   from the output and reads the outcome itself ([`crate::submit`]).
//!
//! Output strings parsed (Assumption A10, pinned at v0.4.1):
//!
//! | Command | Line |
//! |---|---|
//! | dry run (`fees.rs:126-147`) | `Dry run: nothing sent`, `declared gas:`, `metered cycles:`, `wire bytes:`, `base fees: exec E / stor S (height H)`, `fee at head: F (tip T)`, `reserve at head: R (max fee M)`, then `action: applies` or `action REVERTS: <reason> (fee is still charged)` |
//! | send (`lib.rs:1395-1396`) | `Transaction hash is <hex>`, `Transaction is included in block <n>` |
//! | simulated revert (`lib.rs:205-210`) | `The transaction reverts when simulated and would still pay its fee, so it was not sent: <reason>` |
//! | deploy (`program_loader.rs:224`) | `Program deployed. Header account id: <base58>` |
//! | account new (`account.rs:188-189`) | `Generated new account with account_id Public/<base58> at path <p>`, `With initial key <66 hex>` |

use std::fmt;
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::lock::{lock_home, LockError};
use crate::modes::{self, ModeWarning};
use crate::wire::{exit, ids};

pub const CONFIG_FILE: &str = "wallet_config.json";
pub const STORAGE_FILE: &str = "storage.json";
/// `seq_poll_timeout` and `seq_tx_poll_max_blocks` (standalone README,
/// "Wallet polling gotcha"; `lez_standalone.py wallet-config`).
pub const POLL: &str = "1s";
pub const POLL_COUNT: u64 = 120;

/// The `wallet_config.json` this client writes.
pub fn config_json(port: u16, zone_id: Option<&[u8; 32]>) -> Value {
    let mut config = json!({
        "sequencer": {"sequencer_addr": format!("http://127.0.0.1:{port}")},
        "seq_poll_timeout": POLL,
        "seq_tx_poll_max_blocks": POLL_COUNT,
        "seq_poll_max_retries": 10,
        "seq_block_poll_max_amount": 100,
    });
    if let Some(zone) = zone_id {
        config["zone_id"] = Value::String(ids::to_hex(zone));
    }
    config
}

/// Writes `<home>/wallet_config.json` (home 0700, file 0600).
pub fn write_config(home: &Path, port: u16, zone_id: Option<&[u8; 32]>) -> std::io::Result<()> {
    modes::create_private_dir(home)?;
    let text = serde_json::to_string_pretty(&config_json(port, zone_id))? + "\n";
    modes::write_private_file(&home.join(CONFIG_FILE), text.as_bytes())
}

/// Why a wallet run was refused or failed. No variant carries wallet output.
#[derive(Debug)]
pub enum WalletError {
    /// No `wallet_config.json`: the wallet would create one for the public
    /// testnet (`lez/wallet/src/config.rs:71-79`).
    NoConfig(PathBuf),
    /// The config names another sequencer address, or no zone, or another zone.
    BadConfig(String),
    /// The wallet's storage does not exist and this run would create it.
    NoStorage(PathBuf),
    /// A first run needs a first-run file for its output.
    NoFirstRunFile,
    Lock(LockError),
    Io(String),
    /// Not returned by [`Wallet`] (a run killed at its timeout returns its
    /// output with status `None`); kept for other [`WalletExec`]s.
    Timeout(Duration),
}

impl fmt::Display for WalletError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WalletError::NoConfig(p) => write!(f, "{} is missing; write it before any wallet run", p.display()),
            WalletError::BadConfig(why) => write!(f, "wallet_config.json refused: {why}"),
            WalletError::NoStorage(p) => {
                write!(f, "{} does not exist; only account creation may create the wallet's storage", p.display())
            }
            WalletError::NoFirstRunFile => write!(f, "a first wallet run needs a first-run file for its output"),
            WalletError::Lock(e) => write!(f, "{e}"),
            WalletError::Io(e) => write!(f, "wallet: {e}"),
            WalletError::Timeout(d) => write!(f, "wallet run killed after {}s", d.as_secs()),
        }
    }
}

impl std::error::Error for WalletError {}

/// What a run is for; decides which config and storage states are allowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// `account new public`: may run before the chain exists and may be the
    /// first run (creating the storage).
    CreateAccount,
    /// Any other command: the storage must exist and the zone must be pinned.
    Transact,
}

/// Checks `<home>/wallet_config.json`: the address must be
/// `http://127.0.0.1:<port>` (with or without a trailing `/`); with
/// `expected_zone`, `zone_id` must equal it; without, only
/// [`Purpose::CreateAccount`] may run.
pub fn check_config(home: &Path, port: u16, expected_zone: Option<&[u8; 32]>, purpose: Purpose) -> Result<(), WalletError> {
    let path = home.join(CONFIG_FILE);
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(WalletError::NoConfig(path)),
        Err(e) => return Err(WalletError::Io(e.to_string())),
    };
    let config: Value =
        serde_json::from_str(&text).map_err(|e| WalletError::BadConfig(format!("not JSON: {e}")))?;
    let addr = config.pointer("/sequencer/sequencer_addr").and_then(Value::as_str).unwrap_or("");
    let want = format!("http://127.0.0.1:{port}");
    if addr.trim_end_matches('/') != want {
        return Err(WalletError::BadConfig(format!("sequencer_addr is {addr:?}, not {want}")));
    }
    if config.get("sequencer").and_then(|s| s.get("basic_auth")).is_some() {
        return Err(WalletError::BadConfig("basic_auth is set".into()));
    }
    let zone = config.get("zone_id").and_then(Value::as_str);
    match (expected_zone, zone) {
        (Some(expected), Some(z)) if z == ids::to_hex(expected) => Ok(()),
        (Some(expected), Some(z)) => {
            Err(WalletError::BadConfig(format!("zone_id is {z}, not the deployment's {}", ids::to_hex(expected))))
        }
        (Some(_), None) => Err(WalletError::BadConfig("zone_id is not set".into())),
        (None, _) if purpose == Purpose::CreateAccount => Ok(()),
        (None, _) => Err(WalletError::BadConfig(
            "the deployment has no zone yet; only account creation runs before the chain exists".into(),
        )),
    }
}

/// One wallet run's result. `Debug` shows sizes only, never the text, so an
/// output can never reach a log through `{:?}`.
#[derive(Clone)]
pub struct WalletOutput {
    /// The wallet's exit status (never trusted for a public call); `None`
    /// when it was killed (by a signal, or by [`Wallet::timeout`]).
    pub status: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    /// This run created the storage; its output went to the first-run file
    /// and `stdout`/`stderr` hold only the lines the parsers need.
    pub first_run: bool,
    pub mode_warnings: Vec<ModeWarning>,
}

impl fmt::Debug for WalletOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WalletOutput")
            .field("status", &self.status)
            .field("stdout_bytes", &self.stdout.len())
            .field("stderr_bytes", &self.stderr.len())
            .field("first_run", &self.first_run)
            .field("mode_warnings", &self.mode_warnings)
            .finish()
    }
}

/// Runs the wallet; implemented by [`Wallet`] and by test fakes.
pub trait WalletExec {
    fn run(&self, args: &[String], purpose: Purpose) -> Result<WalletOutput, WalletError>;

    /// A send: [`WalletExec::run`], calling `on_hash` once with the first
    /// `Transaction hash is` hash as soon as the wallet prints it. LEZ's
    /// wallet prints the hash right after broadcast and only then waits for
    /// inclusion before it exits (`lez/wallet/src/lib.rs:1391-1402`,
    /// `cli/programs/program.rs:75-78`), so the caller can log `submitted`
    /// before the wait (R11, R9 and K6; review-tools M2). This default, for
    /// fakes, calls it after the run.
    fn run_send(
        &self,
        args: &[String],
        purpose: Purpose,
        on_hash: &mut dyn FnMut([u8; 32]),
    ) -> Result<WalletOutput, WalletError> {
        let out = self.run(args, purpose)?;
        if let Some(hash) = parse_tx_hash(&out.stdout) {
            on_hash(hash);
        }
        Ok(out)
    }
}

/// One wallet home and the binary that drives it.
#[derive(Clone, Debug)]
pub struct Wallet {
    pub bin: PathBuf,
    pub home: PathBuf,
    pub port: u16,
    /// The deployment's zone; `None` only before the chain exists.
    pub zone_id: Option<[u8; 32]>,
    /// Where a first run's output goes (`<name>.first-run.txt`, 0600).
    pub first_run_file: Option<PathBuf>,
    pub lock_wait: Duration,
    pub timeout: Duration,
}

impl Wallet {
    pub fn new(bin: impl Into<PathBuf>, home: impl Into<PathBuf>, port: u16, zone_id: Option<[u8; 32]>) -> Wallet {
        Wallet {
            bin: bin.into(),
            home: home.into(),
            port,
            zone_id,
            first_run_file: None,
            lock_wait: Duration::from_secs(30),
            timeout: Duration::from_secs(900),
        }
    }

    pub fn with_first_run_file(mut self, path: impl Into<PathBuf>) -> Wallet {
        self.first_run_file = Some(path.into());
        self
    }

    /// Writes this wallet's `wallet_config.json` (with the zone if known).
    pub fn write_config(&self) -> std::io::Result<()> {
        write_config(&self.home, self.port, self.zone_id.as_ref())
    }
}

/// Keeps only the lines a parser of this module takes from a first run.
fn first_run_extract(text: &str) -> String {
    text.lines()
        .filter(|l| {
            let l = l.trim_start();
            l.starts_with("Generated new account with account_id ") || l.starts_with("With initial key ")
        })
        .map(|l| format!("{l}\n"))
        .collect()
}

fn read_all(mut r: impl Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = r.read_to_end(&mut buf);
        buf
    })
}

/// Like [`read_all`], also passing each line on as it arrives.
fn read_lines(r: impl Read + Send + 'static, lines: mpsc::Sender<Vec<u8>>) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut reader = BufReader::new(r);
        let mut buf = Vec::new();
        loop {
            let mut line = Vec::new();
            match reader.read_until(b'\n', &mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    let _ = lines.send(line.clone());
                    buf.extend(line);
                }
            }
        }
        buf
    })
}

/// Calls `on_hash` for the first `Transaction hash is` line received.
fn watch_hash(rx: &mpsc::Receiver<Vec<u8>>, seen: &mut bool, on_hash: &mut dyn FnMut([u8; 32])) {
    while let Ok(line) = rx.try_recv() {
        if *seen {
            continue;
        }
        if let Some(hash) = parse_tx_hash(&String::from_utf8_lossy(&line)) {
            *seen = true;
            on_hash(hash);
        }
    }
}

/// The reader's bytes once the pipe closes; empty if it stays open longer
/// than `wait` (a process the wallet started still holds it).
fn join_within(h: std::thread::JoinHandle<Vec<u8>>, wait: Duration) -> Vec<u8> {
    let start = Instant::now();
    while !h.is_finished() && start.elapsed() < wait {
        std::thread::sleep(Duration::from_millis(20));
    }
    if h.is_finished() {
        h.join().unwrap_or_default()
    } else {
        Vec::new()
    }
}

impl WalletExec for Wallet {
    fn run(&self, args: &[String], purpose: Purpose) -> Result<WalletOutput, WalletError> {
        self.run_watching(args, purpose, None)
    }

    fn run_send(
        &self,
        args: &[String],
        purpose: Purpose,
        on_hash: &mut dyn FnMut([u8; 32]),
    ) -> Result<WalletOutput, WalletError> {
        self.run_watching(args, purpose, Some(on_hash))
    }
}

impl Wallet {
    /// One run; with `on_hash`, stdout is watched line by line for the
    /// transaction hash while the wallet still runs (never on a first run,
    /// whose output goes only to the first-run file).
    fn run_watching(
        &self,
        args: &[String],
        purpose: Purpose,
        mut on_hash: Option<&mut dyn FnMut([u8; 32])>,
    ) -> Result<WalletOutput, WalletError> {
        check_config(&self.home, self.port, self.zone_id.as_ref(), purpose)?;
        let _lock = lock_home(&self.home, self.lock_wait).map_err(WalletError::Lock)?;
        let mut mode_warnings = modes::check_and_fix_tree(&self.home).map_err(|e| WalletError::Io(e.to_string()))?;
        let storage = self.home.join(STORAGE_FILE);
        let first_run = !storage.exists();
        if first_run && purpose != Purpose::CreateAccount {
            return Err(WalletError::NoStorage(storage));
        }
        if first_run && self.first_run_file.is_none() {
            return Err(WalletError::NoFirstRunFile);
        }
        let mut cmd = Command::new(&self.bin);
        cmd.args(args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("LEE_WALLET_HOME_DIR", &self.home)
            .env("LEE_WALLET_PASSWORD", "")
            .env("SUPPRESS_VERBOSE_PRINTS", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(home) = std::env::var_os("HOME") {
            cmd.env("HOME", home);
        }
        let mut child = cmd.spawn().map_err(|e| WalletError::Io(format!("cannot run {}: {e}", self.bin.display())))?;
        let stdout_pipe = child.stdout.take().ok_or_else(|| WalletError::Io("no stdout".into()))?;
        let (line_tx, line_rx) = mpsc::channel();
        let out = if on_hash.is_some() && !first_run { read_lines(stdout_pipe, line_tx) } else { read_all(stdout_pipe) };
        let err = read_all(child.stderr.take().ok_or_else(|| WalletError::Io("no stderr".into()))?);
        let mut hash_seen = false;
        let start = Instant::now();
        let status = loop {
            if let Some(f) = on_hash.as_deref_mut() {
                watch_hash(&line_rx, &mut hash_seen, f);
            }
            match child.try_wait().map_err(|e| WalletError::Io(e.to_string()))? {
                Some(s) => break s.code(),
                None if start.elapsed() > self.timeout => {
                    // Killed, but its output is still read: a transaction
                    // hash printed before it hung is not lost (status None).
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                None => std::thread::sleep(Duration::from_millis(50)),
            }
        };
        let stdout = String::from_utf8_lossy(&join_within(out, Duration::from_secs(10))).into_owned();
        let stderr = String::from_utf8_lossy(&join_within(err, Duration::from_secs(10))).into_owned();
        if let Some(f) = on_hash.as_deref_mut() {
            // A hash printed just before the wallet exited.
            watch_hash(&line_rx, &mut hash_seen, f);
        }
        let (stdout, stderr) = if first_run {
            let file = self.first_run_file.as_ref().ok_or(WalletError::NoFirstRunFile)?;
            let mut record = format!("# wallet {}\n", args.join(" "));
            record.push_str(&stdout);
            record.push_str(&stderr);
            modes::append_private_file(file, record.as_bytes()).map_err(|e| WalletError::Io(e.to_string()))?;
            (first_run_extract(&stdout), String::new())
        } else {
            (stdout, stderr)
        };
        mode_warnings.extend(modes::check_and_fix_tree(&self.home).map_err(|e| WalletError::Io(e.to_string()))?);
        Ok(WalletOutput { status, stdout, stderr, first_run, mode_warnings })
    }
}

// ---------------------------------------------------------------------------
// Argument builders.

/// An actor of a `program call` (`lez/wallet/src/cli/programs/program.rs:17-27`):
/// `<account>[@program][:sign]`, `pda:[<owner>/]<seed>[@program]` or
/// `ik:<hex>[@program]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActorArg {
    /// A PDA admitted by its seed; `owner` defaults to `--program`.
    Pda { owner: Option<[u8; 32]>, seed: [u8; 32], program: Option<[u8; 32]> },
    /// A plain account, optionally at another program, optionally signing.
    Account { id: [u8; 32], program: Option<[u8; 32]>, sign: bool },
    /// A public account by its initial key (66 hex digits).
    InitialKey { key: String, program: Option<[u8; 32]> },
}

impl ActorArg {
    pub fn pda(seed: [u8; 32]) -> ActorArg {
        ActorArg::Pda { owner: None, seed, program: None }
    }

    /// Another program's PDA, at that program (`pda:<P>/<seed>@<P>`).
    pub fn foreign_pda(owner: [u8; 32], seed: [u8; 32]) -> ActorArg {
        ActorArg::Pda { owner: Some(owner), seed, program: Some(owner) }
    }

    /// `<account>@<program>:sign`.
    pub fn signer(id: [u8; 32], program: [u8; 32]) -> ActorArg {
        ActorArg::Account { id, program: Some(program), sign: true }
    }

    /// The clock actor, `<CLOCK_ACCOUNT>@<CLOCK_PROGRAM>`.
    pub fn clock() -> ActorArg {
        ActorArg::Account { id: ids::CLOCK_ACCOUNT_ID, program: Some(ids::CLOCK_PROGRAM_ID), sign: false }
    }

    pub fn render(&self) -> String {
        let at = |p: &Option<[u8; 32]>| p.map(|p| format!("@{}", ids::to_base58(&p))).unwrap_or_default();
        match self {
            ActorArg::Pda { owner, seed, program } => {
                let owner = owner.map(|o| format!("{}/", ids::to_base58(&o))).unwrap_or_default();
                format!("pda:{owner}{}{}", ids::seed_arg(seed), at(program))
            }
            ActorArg::Account { id, program, sign } => {
                format!("{}{}{}", ids::to_base58(id), at(program), if *sign { ":sign" } else { "" })
            }
            ActorArg::InitialKey { key, program } => format!("ik:{key}{}", at(program)),
        }
    }
}

/// `Public/<base58>`, the wallet's account mention.
pub fn public(id: &[u8; 32]) -> String {
    format!("Public/{}", ids::to_base58(id))
}

/// A `wallet program call`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgramCall {
    pub program: [u8; 32],
    /// The Borsh message (`AttestMsg` or `ConsumerMsg` bytes).
    pub message: Vec<u8>,
    pub to: ActorArg,
    pub actors: Vec<ActorArg>,
    pub payer: Option<[u8; 32]>,
}

impl ProgramCall {
    /// The argument list; `dry_run` puts the global `--dry-run` first.
    pub fn args(&self, dry_run: bool) -> Vec<String> {
        let mut a = Vec::new();
        if dry_run {
            a.push("--dry-run".to_owned());
        }
        a.extend(self.args_without_payer());
        if let Some(payer) = &self.payer {
            a.push("--payer".into());
            a.push(public(payer));
        }
        a
    }

    /// `program call …` without `--payer` (the relayer's `plan`, LEZ-307).
    pub fn args_without_payer(&self) -> Vec<String> {
        let mut a = vec![
            "program".to_owned(),
            "call".into(),
            "--program".into(),
            ids::to_base58(&self.program),
            "--message-hex".into(),
            ids::to_hex(&self.message),
            "--to".into(),
            self.to.render(),
        ];
        for actor in &self.actors {
            a.push("--actor".into());
            a.push(actor.render());
        }
        a
    }
}

/// `account new public --label L`.
pub fn account_new_args(label: &str) -> Vec<String> {
    ["account", "new", "public", "--label", label].iter().map(|s| s.to_string()).collect()
}

/// `auth-transfer send --from Public/<from> --to-initial-key K --amount N`.
pub fn transfer_args(from: &[u8; 32], to_initial_key: &str, amount: u128, dry_run: bool) -> Vec<String> {
    let mut a = Vec::new();
    if dry_run {
        a.push("--dry-run".to_owned());
    }
    a.extend(
        ["auth-transfer", "send", "--from", &public(from), "--to-initial-key", to_initial_key, "--amount", &amount.to_string()]
            .iter()
            .map(|s| s.to_string()),
    );
    a
}

/// `program-loader deploy --elf X.bin --header H --segments S… [--immutable] --payer P`.
pub fn deploy_args(elf: &Path, header: &[u8; 32], segments: &[[u8; 32]], immutable: bool, payer: &[u8; 32]) -> Vec<String> {
    let mut a = vec![
        "program-loader".to_owned(),
        "deploy".into(),
        "--elf".into(),
        elf.display().to_string(),
        "--header".into(),
        public(header),
        "--segments".into(),
    ];
    a.extend(segments.iter().map(public));
    if immutable {
        a.push("--immutable".into());
    }
    a.push("--payer".into());
    a.push(public(payer));
    a
}

// ---------------------------------------------------------------------------
// Output parsers.

/// The dry-run report of a public call (`lez/wallet/src/fees.rs:126-147`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct DryRun {
    pub declared_gas: u64,
    pub metered_cycles: u64,
    pub wire_bytes: u64,
    pub base_fee_exec: u64,
    pub base_fee_stor: u64,
    pub height: u64,
    pub fee_at_head: u128,
    pub tip: u128,
    pub reserve_at_head: u128,
    pub max_fee: u128,
    /// `None`: "action: applies"; `Some(reason)`: "action REVERTS: …".
    pub revert_reason: Option<String>,
}

fn field<'a>(text: &'a str, label: &str) -> Option<&'a str> {
    text.lines().find_map(|l| l.trim_start().strip_prefix(label).map(str::trim))
}

fn num<T: std::str::FromStr>(s: &str) -> Option<T> {
    s.split_whitespace().next()?.parse().ok()
}

/// Between `open` and `close` in `s`, e.g. `(tip 0)`.
fn inner<'a>(s: &'a str, open: &str, close: char) -> Option<&'a str> {
    let start = s.find(open)? + open.len();
    let rest = &s[start..];
    Some(rest[..rest.find(close)?].trim())
}

/// Parses the dry-run report; `None` when `stdout` holds none.
pub fn parse_dry_run(stdout: &str) -> Option<DryRun> {
    if !stdout.lines().any(|l| l.trim() == "Dry run: nothing sent") {
        return None;
    }
    let fees = field(stdout, "base fees:")?;
    let exec = inner(fees, "exec ", '/')?;
    let stor = inner(fees, "stor ", '(')?;
    let height = inner(fees, "(height ", ')')?;
    let fee_line = field(stdout, "fee at head:")?;
    let reserve_line = field(stdout, "reserve at head:")?;
    let revert_reason = match (field(stdout, "action:"), field(stdout, "action REVERTS:")) {
        (Some("applies"), None) => None,
        (None, Some(r)) => Some(r.strip_suffix("(fee is still charged)").unwrap_or(r).trim().to_owned()),
        _ => return None,
    };
    Some(DryRun {
        declared_gas: num(field(stdout, "declared gas:")?)?,
        metered_cycles: num(field(stdout, "metered cycles:")?)?,
        wire_bytes: num(field(stdout, "wire bytes:")?)?,
        base_fee_exec: num(exec)?,
        base_fee_stor: num(stor)?,
        height: num(height)?,
        fee_at_head: num(fee_line)?,
        tip: num(inner(fee_line, "(tip ", ')')?)?,
        reserve_at_head: num(reserve_line)?,
        max_fee: num(inner(reserve_line, "(max fee ", ')')?)?,
        revert_reason,
    })
}

/// The hash from the first `Transaction hash is <hex>` line.
pub fn parse_tx_hash(stdout: &str) -> Option<[u8; 32]> {
    stdout.lines().find_map(|l| l.trim().strip_prefix("Transaction hash is ").and_then(|h| ids::bytes32_from_hex(h.trim())))
}

/// Every `Transaction hash is <hex>` line, in order (a deploy sends several).
pub fn parse_tx_hashes(stdout: &str) -> Vec<[u8; 32]> {
    stdout
        .lines()
        .filter_map(|l| l.trim().strip_prefix("Transaction hash is ").and_then(|h| ids::bytes32_from_hex(h.trim())))
        .collect()
}

/// `Transaction is included in block <n>` (informational only).
pub fn parse_included_block(stdout: &str) -> Option<u64> {
    stdout.lines().find_map(|l| l.trim().strip_prefix("Transaction is included in block ").and_then(|n| n.trim().parse().ok()))
}

const SIMULATED_REVERT: &str = "reverts when simulated and would still pay its fee, so it was not sent: ";

/// The reason of the wallet's refusal to send a reverting simulation
/// (`lez/wallet/src/lib.rs:205-210`), from stdout or stderr.
pub fn parse_simulated_revert(text: &str) -> Option<String> {
    text.lines().find_map(|l| l.find(SIMULATED_REVERT).map(|i| l[i + SIMULATED_REVERT.len()..].trim().to_owned()))
}

/// `Program deployed. Header account id: <base58>`.
pub fn parse_deployed_header(stdout: &str) -> Option<[u8; 32]> {
    stdout.lines().find_map(|l| {
        let id = l.trim().strip_prefix("Program deployed. Header account id: ")?.trim();
        ids::account_id_from_base58(id.strip_prefix("Public/").unwrap_or(id))
    })
}

/// A new public account: its id and its initial key (66 lowercase hex
/// digits: key type `00` and the 32-byte commitment,
/// `lee/state_machine/core/src/signing_key.rs:41-48`). The key is public.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NewAccount {
    pub account_id: [u8; 32],
    pub initial_key: String,
}

/// Takes both lines wherever they appear (the first run prints more around them).
pub fn parse_account_new(stdout: &str) -> Option<NewAccount> {
    let id = stdout.lines().find_map(|l| {
        let rest = l.trim().strip_prefix("Generated new account with account_id Public/")?;
        ids::account_id_from_base58(rest.split_whitespace().next()?)
    })?;
    let key = stdout.lines().find_map(|l| {
        let k = l.trim().strip_prefix("With initial key ")?.trim();
        let ok = k.len() == 66 && k.starts_with("00") && k.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'));
        ok.then(|| k.to_owned())
    })?;
    Some(NewAccount { account_id: id, initial_key: key })
}

/// What a revert reason means (design 7.2).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub enum Revert {
    /// `non-zero code (\d+)`: an exit code of P or C, with its table name
    /// (`None` for a code outside the table).
    Exit { code: u8, name: Option<&'static str> },
    /// Any other reason (`UndeclaredActor`, `UnadmittedPublicActor`,
    /// `OutOfGas`, a panic): a tool or program bug, reported as `lez_error`.
    LezError(String),
}

/// The pattern `non-zero code (\d+)` (`lee/state_machine/src/error.rs:51`:
/// "Program exited with non-zero code {code} after {cycles} cycles").
pub fn classify_revert(reason: &str) -> Revert {
    const PAT: &str = "non-zero code ";
    if let Some(i) = reason.find(PAT) {
        let digits: String = reason[i + PAT.len()..].chars().take_while(char::is_ascii_digit).collect();
        if let Ok(code) = digits.parse::<u8>() {
            return Revert::Exit { code, name: exit::name_of(code) };
        }
    }
    Revert::LezError(reason.to_owned())
}

/// The wallet's pre-check refused because the payer cannot pay (`Can not pay
/// for operation`, `lez/wallet/src/lib.rs:180`); nothing was simulated or sent.
pub fn is_cannot_pay(out: &WalletOutput) -> bool {
    const TEXT: &str = "Can not pay for operation";
    out.stderr.contains(TEXT) || out.stdout.contains(TEXT)
}

/// What a send produced, without trusting the exit status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SendResult {
    /// A hash was printed: something was handed to the sequencer.
    Sent { hash: [u8; 32] },
    /// The wallet's own simulation reverted and it sent nothing.
    SimulatedRevert(Revert),
    /// Neither: the run failed before sending (the text is not kept).
    NotSent { status: Option<i32> },
}

pub fn parse_send(out: &WalletOutput) -> SendResult {
    if let Some(hash) = parse_tx_hash(&out.stdout) {
        return SendResult::Sent { hash };
    }
    if let Some(reason) = parse_simulated_revert(&out.stderr).or_else(|| parse_simulated_revert(&out.stdout)) {
        return SendResult::SimulatedRevert(classify_revert(&reason));
    }
    SendResult::NotSent { status: out.status }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn fixture(name: &str) -> String {
        let path = format!("{}/tests/fixtures/wallet/{name}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
    }

    #[test]
    fn dry_run_readme_fixture() {
        let d = parse_dry_run(&fixture("dry-run-applies-readme.txt")).unwrap();
        assert_eq!(
            d,
            DryRun {
                declared_gas: 10383,
                metered_cycles: 8306,
                wire_bytes: 701,
                base_fee_exec: 8,
                base_fee_stor: 8,
                height: 72,
                fee_at_head: 72056,
                tip: 0,
                reserve_at_head: 88672,
                max_fee: 144092,
                revert_reason: None,
            }
        );
        // The rule of the README: declared = ceil(1.25 × cycles); reserve =
        // (declared + wire bytes) × 8.
        assert_eq!(d.declared_gas, (d.metered_cycles * 125).div_ceil(100));
        assert_eq!(d.reserve_at_head, u128::from(d.declared_gas + d.wire_bytes) * 8);
    }

    #[test]
    fn dry_run_revert_with_exit_code() {
        // The source's format (fees.rs:126-147) with the payer and signer
        // lines, reverting with an exit code (error.rs:51).
        let d = parse_dry_run(&fixture("dry-run-reverts-exit-code.txt")).unwrap();
        let reason = d.revert_reason.clone().unwrap();
        assert_eq!(reason, "Program exited with non-zero code 50 after 41230 cycles");
        assert_eq!(classify_revert(&reason), Revert::Exit { code: 50, name: Some("AlreadyPublished") });
        assert_eq!(d.declared_gas, 51538);
    }

    #[test]
    fn dry_run_live_fixture() {
        // Recorded on the throwaway sequencer (tests/fixtures/README.md): a
        // root call to the clock with the message 0xff. The clock panics on a
        // malformed message, so the run uses the whole budget: declared gas =
        // metered cycles = 10,000,000 (gate rule 2), and the reason is not an
        // exit code, so it is lez_error.
        let d = parse_dry_run(&fixture("dry-run-live.txt")).unwrap();
        assert_eq!((d.declared_gas, d.metered_cycles, d.wire_bytes), (10_000_000, 10_000_000, 474));
        assert_eq!((d.base_fee_exec, d.base_fee_stor, d.height), (8, 8, 3));
        assert_eq!(d.reserve_at_head, u128::from(d.declared_gas + d.wire_bytes) * 8);
        assert_eq!(d.fee_at_head, 80_003_792);
        let reason = d.revert_reason.unwrap();
        assert!(reason.starts_with("Failed to execute program: Guest panicked: message must decode from borsh"));
        assert!(matches!(classify_revert(&reason), Revert::LezError(_)));
        // A transfer dry run from an unfunded account prints no report at all
        // ("Error: Can not pay for operation" on stderr, exit status 1).
        assert_eq!(parse_dry_run(&fixture("dry-run-live-transfer.txt")), None);
        assert!(fixture("dry-run-live-transfer.stderr.txt").contains("Can not pay for operation"));
    }

    #[test]
    fn dry_run_refuses_partial_reports() {
        assert_eq!(parse_dry_run("Transaction hash is 00"), None);
        let text = fixture("dry-run-applies-readme.txt").replace("  action:           applies\n", "");
        assert_eq!(parse_dry_run(&text), None);
    }

    #[test]
    fn classify() {
        assert_eq!(
            classify_revert("Program exited with non-zero code 82 after 9 cycles"),
            Revert::Exit { code: 82, name: Some("AgreementBlocked") }
        );
        assert_eq!(classify_revert("Program exited with non-zero code 99 after 9 cycles"), Revert::Exit { code: 99, name: None });
        assert!(matches!(classify_revert("UndeclaredActor(…)"), Revert::LezError(_)));
        assert!(matches!(classify_revert("non-zero code 256"), Revert::LezError(_)));
        assert!(matches!(classify_revert("non-zero code x"), Revert::LezError(_)));
    }

    #[test]
    fn send_deploy_and_account_outputs() {
        let send = fixture("send-readme.txt");
        let hash = parse_tx_hash(&send).unwrap();
        assert_eq!(ids::to_hex(&hash), format!("739b612f{}2fce6dc9", "00".repeat(24)));
        assert_eq!(parse_included_block(&send), Some(27));
        let out = WalletOutput { status: Some(1), stdout: send, stderr: String::new(), first_run: false, mode_warnings: vec![] };
        // The exit status is ignored: a hash means sent.
        assert_eq!(parse_send(&out), SendResult::Sent { hash });

        let reverted = WalletOutput {
            status: Some(1),
            stdout: String::new(),
            stderr: fixture("simulated-revert.txt"),
            first_run: false,
            mode_warnings: vec![],
        };
        assert_eq!(parse_send(&reverted), SendResult::SimulatedRevert(Revert::Exit { code: 54, name: Some("Paused") }));
        let nothing = WalletOutput { status: Some(0), stdout: "ok\n".into(), stderr: String::new(), first_run: false, mode_warnings: vec![] };
        assert_eq!(parse_send(&nothing), SendResult::NotSent { status: Some(0) });

        let deploy = fixture("deploy-readme.txt");
        assert_eq!(ids::to_base58(&parse_deployed_header(&deploy).unwrap()), "61VQiKqxvxcR27ti88t3AWNbgP3bEDbtNVzgCgvXgEci");
        assert_eq!(parse_tx_hashes(&deploy).len(), 4);

        let acct = parse_account_new(&fixture("account-new-readme.txt")).unwrap();
        assert_eq!(ids::to_base58(&acct.account_id), "FT615jciBs3YNutuuVT4fGgWVJxZkydZcd5e6m4oHPN4");
        assert_eq!(acct.initial_key, "00e07694e5b1dfba6941723448e204c631b4aaa81bb1dfd4d894dbdbabe3542910");
        let live = parse_account_new(&fixture("account-new-live.txt")).unwrap();
        assert_eq!(live.initial_key.len(), 66);
        assert_eq!(parse_account_new("With initial key 01e0"), None);
    }

    #[test]
    fn builders() {
        let p = [0xA1; 32];
        let admin = [0xAD; 32];
        let call = ProgramCall {
            program: p,
            message: vec![5, 1, 2],
            to: ActorArg::pda([0x11; 32]),
            actors: vec![ActorArg::signer(admin, p), ActorArg::clock(), ActorArg::foreign_pda(p, [0x22; 32])],
            payer: Some([0xBB; 32]),
        };
        let args = call.args(true);
        assert_eq!(args[0], "--dry-run");
        assert_eq!(&args[1..4], &["program", "call", "--program"]);
        assert_eq!(args[5..7], ["--message-hex".to_owned(), "050102".to_owned()]);
        assert_eq!(args[8], format!("pda:0x{}", "11".repeat(32)));
        assert_eq!(args[10], format!("{}@{}:sign", ids::to_base58(&admin), ids::to_base58(&p)));
        assert_eq!(args[12], format!("{}@{}", ids::CLOCK_ACCOUNT_ID_B58, ids::CLOCK_PROGRAM_ID_B58));
        assert_eq!(args[14], format!("pda:{}/0x{}@{}", ids::to_base58(&p), "22".repeat(32), ids::to_base58(&p)));
        assert_eq!(args[15..], ["--payer".to_owned(), public(&[0xBB; 32])]);
        assert!(!call.args(false).contains(&"--dry-run".to_owned()));
        assert!(!call.args_without_payer().contains(&"--payer".to_owned()));

        let d = deploy_args(Path::new("/x/p.bin"), &[1; 32], &[[2; 32], [3; 32]], true, &[4; 32]);
        assert_eq!(d[6], "--segments");
        assert_eq!(d[7], public(&[2; 32]));
        assert_eq!(d[9], "--immutable");
        let t = transfer_args(&[1; 32], "00ab", 1_000_000_000_000, false);
        assert_eq!(t[4..], ["--to-initial-key".to_owned(), "00ab".into(), "--amount".into(), "1000000000000".into()]);
    }

    #[test]
    fn config_rules() {
        let root = crate::modes::tests_support::scratch("config");
        let home = root.join("w");
        let zone = [0x5a; 32];
        // No config: refused.
        assert!(matches!(check_config(&home, 18852, Some(&zone), Purpose::Transact), Err(WalletError::NoConfig(_))));
        write_config(&home, 18852, None).unwrap();
        // Before the chain exists: account creation only.
        check_config(&home, 18852, None, Purpose::CreateAccount).unwrap();
        assert!(matches!(check_config(&home, 18852, None, Purpose::Transact), Err(WalletError::BadConfig(_))));
        // Zone expected but not pinned: refused.
        assert!(matches!(check_config(&home, 18852, Some(&zone), Purpose::Transact), Err(WalletError::BadConfig(_))));
        // Another port: refused.
        write_config(&home, 18853, Some(&zone)).unwrap();
        assert!(matches!(check_config(&home, 18852, Some(&zone), Purpose::Transact), Err(WalletError::BadConfig(_))));
        write_config(&home, 18852, Some(&zone)).unwrap();
        check_config(&home, 18852, Some(&zone), Purpose::Transact).unwrap();
        // Another zone: refused.
        assert!(matches!(check_config(&home, 18852, Some(&[1; 32]), Purpose::Transact), Err(WalletError::BadConfig(_))));
        let written: Value = serde_json::from_str(&fs::read_to_string(home.join(CONFIG_FILE)).unwrap()).unwrap();
        assert_eq!(written["seq_poll_timeout"], "1s");
        assert_eq!(written["seq_tx_poll_max_blocks"], 120);
        assert_eq!(written["zone_id"], ids::to_hex(&zone));
        let mode = std::os::unix::fs::PermissionsExt::mode(&fs::metadata(home.join(CONFIG_FILE)).unwrap().permissions());
        assert_eq!(mode & 0o777, 0o600);
        fs::remove_dir_all(&root).unwrap();
    }

    /// A stand-in `wallet`: a shell script that prints what a first run and
    /// a later run print, and leaves a 0644 file (Assumption A9).
    fn fake_wallet(root: &Path) -> PathBuf {
        let bin = root.join("wallet");
        let script = r#"#!/bin/sh
# env check: only the variables the driver sets
[ -n "$KEYCARD_PIN" ] && echo "KEYCARD_PIN leaked" && exit 9
[ "${LEE_WALLET_PASSWORD-unset}" = "unset" ] && echo "password unset" && exit 9
[ -z "$SUPPRESS_VERBOSE_PRINTS" ] && echo "verbose" && exit 9
if [ ! -f "$LEE_WALLET_HOME_DIR/storage.json" ]; then
  echo "Persistent storage not found, need to execute setup"
  echo "Recovery phrase:"
  echo "  abandon ability able about above absent absorb abstract absurd abuse access accident"
  echo "{}" > "$LEE_WALLET_HOME_DIR/storage.json"
  chmod 644 "$LEE_WALLET_HOME_DIR/storage.json"
fi
echo "Generated new account with account_id Public/FT615jciBs3YNutuuVT4fGgWVJxZkydZcd5e6m4oHPN4 at path /0"
echo "With initial key 00e07694e5b1dfba6941723448e204c631b4aaa81bb1dfd4d894dbdbabe3542910"
exit 0
"#;
        fs::write(&bin, script).unwrap();
        fs::set_permissions(&bin, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        bin
    }

    #[test]
    fn first_run_output_goes_only_to_the_first_run_file() {
        let root = crate::modes::tests_support::scratch("firstrun");
        let home = root.join("admin-wallet");
        let first_run = root.join("admin-wallet.first-run.txt");
        write_config(&home, 18852, None).unwrap();
        // SAFETY of the env check: the driver clears the environment.
        let w = Wallet::new(fake_wallet(&root), &home, 18852, None);
        // Without a first-run file a first run is refused.
        assert!(matches!(w.run(&account_new_args("admin"), Purpose::CreateAccount), Err(WalletError::NoFirstRunFile)));
        let w = w.with_first_run_file(&first_run);
        // A transaction before the storage exists is refused.
        assert!(matches!(w.run(&account_new_args("x"), Purpose::Transact), Err(WalletError::BadConfig(_))));
        let out = w.run(&account_new_args("admin"), Purpose::CreateAccount).unwrap();
        assert!(out.first_run);
        assert_eq!(out.status, Some(0));
        assert!(!out.stdout.contains("abandon") && !out.stdout.contains("Recovery"));
        assert!(!format!("{out:?}").contains("abandon"));
        let acct = parse_account_new(&out.stdout).unwrap();
        assert_eq!(acct.initial_key.len(), 66);
        let recorded = fs::read_to_string(&first_run).unwrap();
        assert!(recorded.contains("Recovery phrase:") && recorded.contains("abandon"));
        // The 0644 storage the run left was fixed and warned about.
        assert!(out.mode_warnings.iter().any(|m| m.path.ends_with(STORAGE_FILE) && m.found == 0o644));
        let mode = std::os::unix::fs::PermissionsExt::mode(&fs::metadata(home.join(STORAGE_FILE)).unwrap().permissions());
        assert_eq!(mode & 0o777, 0o600);
        // A second run is not a first run: its output is returned as is.
        let again = w.run(&account_new_args("relayer"), Purpose::CreateAccount).unwrap();
        assert!(!again.first_run);
        assert!(again.stdout.contains("With initial key"));
        let first_run_mode = std::os::unix::fs::PermissionsExt::mode(&fs::metadata(&first_run).unwrap().permissions());
        assert_eq!(first_run_mode & 0o777, 0o600);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_lock_serialises_runs() {
        let root = crate::modes::tests_support::scratch("walletlock");
        let home = root.join("w");
        write_config(&home, 18852, None).unwrap();
        let mut w = Wallet::new(fake_wallet(&root), &home, 18852, None).with_first_run_file(root.join("f.txt"));
        w.lock_wait = Duration::from_millis(100);
        let held = crate::lock::lock_home(&home, Duration::ZERO).unwrap();
        assert!(matches!(w.run(&account_new_args("a"), Purpose::CreateAccount), Err(WalletError::Lock(_))));
        drop(held);
        w.run(&account_new_args("a"), Purpose::CreateAccount).unwrap();
        fs::remove_dir_all(&root).unwrap();
    }

    /// review-tools M2: LEZ's wallet prints the hash and then waits for
    /// inclusion. The driver passes the hash on while the wallet still runs:
    /// this stand-in exits only once `on_hash` has created its marker file,
    /// and gives up (exit 3, "late") after about 5 s otherwise.
    #[test]
    fn a_send_reports_its_hash_before_the_wallet_exits() {
        let root = crate::modes::tests_support::scratch("sendstream");
        let home = root.join("w");
        let zone = [7u8; 32];
        write_config(&home, 18852, Some(&zone)).unwrap();
        fs::write(home.join(STORAGE_FILE), "{}").unwrap();
        let marker = root.join("included");
        let bin = root.join("wallet");
        let script = format!(
            "#!/bin/sh\necho \"Transaction hash is {}\"\ni=0\nwhile [ ! -f '{}' ]; do\n  i=$((i+1))\n  [ $i -gt 100 ] && echo late && exit 3\n  sleep 0.05\ndone\necho \"Transaction is included in block 9\"\nexit 0\n",
            "ab".repeat(32),
            marker.display()
        );
        fs::write(&bin, script).unwrap();
        fs::set_permissions(&bin, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let w = Wallet::new(&bin, &home, 18852, Some(zone));
        let mut seen = Vec::new();
        let out = w
            .run_send(&["program".to_owned(), "call".into()], Purpose::Transact, &mut |h| {
                seen.push(h);
                fs::write(&marker, b"").unwrap();
            })
            .unwrap();
        assert_eq!(seen, vec![[0xab; 32]], "the hash, once");
        assert_eq!(out.status, Some(0));
        assert!(out.stdout.contains("included in block 9") && !out.stdout.contains("late"), "on_hash ran before the wallet exited");
        assert_eq!(parse_tx_hash(&out.stdout), Some([0xab; 32]));
        // A plain run does not watch, and is unchanged.
        let _ = fs::remove_file(&marker);
        fs::write(&marker, b"").unwrap();
        let out = w.run(&["program".to_owned()], Purpose::Transact).unwrap();
        assert_eq!(parse_tx_hash(&out.stdout), Some([0xab; 32]));
        fs::remove_dir_all(&root).unwrap();
    }
}
