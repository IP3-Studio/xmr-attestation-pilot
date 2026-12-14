//! The submit sequence R10 to R13 (design 7.3), shared by the relayer and
//! every admin command (7.6), the resume rule of R9 and K6, and the stages
//! of 7.5, each written to `tx-log.jsonl`.
//!
//! 1. Dry run. A revert with an exit code: `refused_in_simulation` with its
//!    code and name, nothing sent. Any other revert: `lez_error`.
//! 2. The gas ceiling of 6.3: 3,000,000 for `Publish`, 1,000,000 for
//!    `Consume` and every admin instruction; above it, `refused_locally`.
//! 3. The payer's balance must be at least twice the reserve at head, else
//!    `refused_locally` (`PayerUnderfunded`).
//! 4. The identity check of 8.1 again ([`SubmitEnv::identity`]); then send.
//!    The hash from the wallet's first `Transaction hash is` line:
//!    `submitted`, logged as soon as the wallet prints it, before the wallet
//!    waits for inclusion ([`WalletExec::run_send`]; review-tools M2).
//! 5. Poll `getTransaction` until it names a block, at most `wait_blocks`
//!    blocks: `included`; never: `dropped`.
//! 6. `getTransactionReceipt`, then the caller's readback check:
//!    success and the state holds: `published` / `consumed` / `applied`;
//!    `success: false` and the state holds: `already_*` (another submission
//!    won); `success: false` otherwise: `reverted`, with the probable code
//!    from one more dry run, labelled as learned after the fact.
//!
//! Only `published`, `consumed` (and an admin command's `applied`), which
//! come from reading the record back, are success (7.5), and only when the
//! identity check passes again after the readback with the run's pid
//! (review-tools H2); otherwise `unknown`, nothing final is logged. A readback that is
//! `transitional` or `lez_error` after inclusion is not logged as final, so
//! the next run resumes from the logged hash and never sends blindly.

use std::time::Duration;

use serde_json::{json, Value};

use crate::files::{LoggedFee, TxLog, TxLogEntry};
use crate::rpc::{FeeReceipt, Rpc, Transport};
use crate::wallet::{self, DryRun, ProgramCall, Purpose, Revert, SendResult, WalletExec};
use crate::wire::ids;

/// The instruction a transaction carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Op {
    Publish,
    Consume,
    RegisterSet,
    AllowSet,
    DisallowSet,
    SetAppPaused,
    SetConfig,
    SetPaused,
    CreateAgreement,
    BlockAgreement,
    /// `auth-transfer send` from the admin (7.2 "fund").
    Fund,
}

impl Op {
    pub const fn as_str(self) -> &'static str {
        match self {
            Op::Publish => "Publish",
            Op::Consume => "Consume",
            Op::RegisterSet => "RegisterSet",
            Op::AllowSet => "AllowSet",
            Op::DisallowSet => "DisallowSet",
            Op::SetAppPaused => "SetAppPaused",
            Op::SetConfig => "SetConfig",
            Op::SetPaused => "SetPaused",
            Op::CreateAgreement => "CreateAgreement",
            Op::BlockAgreement => "BlockAgreement",
            Op::Fund => "Fund",
        }
    }

    /// The most gas the dry run may declare (design 6.3).
    pub const fn gas_ceiling(self) -> u64 {
        match self {
            Op::Publish => PUBLISH_GAS_CEILING,
            _ => OTHER_GAS_CEILING,
        }
    }

    /// The stage when the readback holds after a successful receipt.
    pub const fn done(self) -> Stage {
        match self {
            Op::Publish => Stage::Published,
            Op::Consume => Stage::Consumed,
            _ => Stage::Applied,
        }
    }

    /// The stage when the readback holds although the receipt failed.
    pub const fn already(self) -> Stage {
        match self {
            Op::Publish => Stage::AlreadyPublished,
            Op::Consume => Stage::AlreadyConsumed,
            _ => Stage::AlreadyApplied,
        }
    }
}

pub const PUBLISH_GAS_CEILING: u64 = 3_000_000;
pub const OTHER_GAS_CEILING: u64 = 1_000_000;

/// The stages of design 7.5, plus the command results of 7.3 and 7.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    NotSubmitted,
    RefusedLocally,
    Blocked,
    RefusedInSimulation,
    Submitted,
    Included,
    Reverted,
    Dropped,
    Published,
    AlreadyPublished,
    Consumed,
    AlreadyConsumed,
    /// An admin instruction's record read back.
    Applied,
    AlreadyApplied,
    Transitional,
    LezError,
    /// The sequencer failed the identity check of 8.1.
    Unknown,
    /// Any other error (I/O, the wallet could not run, RPC unreachable).
    Error,
}

impl Stage {
    pub fn as_str(self) -> &'static str {
        match self {
            Stage::NotSubmitted => "not_submitted",
            Stage::RefusedLocally => "refused_locally",
            Stage::Blocked => "blocked",
            Stage::RefusedInSimulation => "refused_in_simulation",
            Stage::Submitted => "submitted",
            Stage::Included => "included",
            Stage::Reverted => "reverted",
            Stage::Dropped => "dropped",
            Stage::Published => "published",
            Stage::AlreadyPublished => "already_published",
            Stage::Consumed => "consumed",
            Stage::AlreadyConsumed => "already_consumed",
            Stage::Applied => "applied",
            Stage::AlreadyApplied => "already_applied",
            Stage::Transitional => "transitional",
            Stage::LezError => "lez_error",
            Stage::Unknown => "unknown",
            Stage::Error => "error",
        }
    }

    pub fn parse(s: &str) -> Option<Stage> {
        serde_json::from_value(Value::String(s.to_owned())).ok()
    }

    /// The command's exit status (design 7.1): 0 when the requested state
    /// holds, 2 when LEZ or a pre-check refused, 3 when the outcome is still
    /// open, 1 on any other error.
    pub fn exit_status(self) -> i32 {
        match self {
            Stage::Published
            | Stage::AlreadyPublished
            | Stage::Consumed
            | Stage::AlreadyConsumed
            | Stage::Applied
            | Stage::AlreadyApplied => 0,
            Stage::RefusedLocally | Stage::RefusedInSimulation | Stage::Reverted | Stage::Blocked => 2,
            Stage::NotSubmitted | Stage::Submitted | Stage::Included | Stage::Dropped | Stage::Transitional => 3,
            Stage::LezError | Stage::Unknown | Stage::Error => 1,
        }
    }

    /// Success is only a record read back (7.5).
    pub fn is_success(self) -> bool {
        self.exit_status() == 0
    }

    /// How the app shows it (7.5), without the parameters.
    pub fn shown_as(self) -> &'static str {
        match self {
            Stage::NotSubmitted => "not published yet",
            Stage::RefusedLocally => "refused before sending",
            Stage::Blocked => "blocked by the operator after review; will not be consumed",
            Stage::RefusedInSimulation => "LEZ would refuse",
            Stage::Submitted => "sent, not confirmed",
            Stage::Included => "in a block, checking",
            Stage::Reverted => "LEZ refused it; fee paid",
            Stage::Dropped => "not picked up; will retry",
            Stage::Published | Stage::Consumed | Stage::Applied => "accepted by LEZ (one sequencer on this computer)",
            Stage::AlreadyPublished | Stage::AlreadyConsumed | Stage::AlreadyApplied => {
                "already accepted by LEZ (one sequencer on this computer)"
            }
            Stage::Transitional => "blocks are landing; reading again",
            Stage::LezError => "LEZ answered something impossible",
            Stage::Unknown => "sequencer: unknown",
            Stage::Error => "error",
        }
    }
}

/// What the caller's readback check found (it should use a consistent read).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Readback {
    /// The requested state holds (e.g. `VP` present with the statement's hash).
    Holds,
    /// It does not.
    NotHeld,
    Transitional(String),
    LezError(String),
}

/// How long to wait for inclusion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PollPolicy {
    /// `--wait-blocks` (default 60).
    pub wait_blocks: u64,
    pub interval: Duration,
    /// A bound on polls in case blocks stop.
    pub max_polls: u32,
    /// Receipt reads after inclusion before giving up.
    pub receipt_tries: u32,
}

impl Default for PollPolicy {
    fn default() -> PollPolicy {
        PollPolicy { wait_blocks: 60, interval: Duration::from_secs(1), max_polls: 3600, receipt_tries: 5 }
    }
}

/// One transaction to submit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub op: Op,
    pub app_id: Option<String>,
    pub agreement_id: Option<[u8; 32]>,
    pub dry_run_args: Vec<String>,
    pub send_args: Vec<String>,
    pub payer: [u8; 32],
    pub gas_ceiling: u64,
}

impl Plan {
    /// A program call; the payer must be set on `call`.
    pub fn call(op: Op, call: &ProgramCall, app_id: Option<&str>, agreement_id: Option<[u8; 32]>) -> Option<Plan> {
        Some(Plan {
            op,
            app_id: app_id.map(str::to_owned),
            agreement_id,
            dry_run_args: call.args(true),
            send_args: call.args(false),
            payer: call.payer?,
            gas_ceiling: op.gas_ceiling(),
        })
    }

    /// `fund`: a transfer from `from` to the account with `to_initial_key`.
    pub fn fund(from: [u8; 32], to_initial_key: &str, amount: u128) -> Plan {
        Plan {
            op: Op::Fund,
            app_id: None,
            agreement_id: None,
            dry_run_args: wallet::transfer_args(&from, to_initial_key, amount, true),
            send_args: wallet::transfer_args(&from, to_initial_key, amount, false),
            payer: from,
            gas_ceiling: Op::Fund.gas_ceiling(),
        }
    }

    fn agreement_hex(&self) -> Option<String> {
        self.agreement_id.map(|a| ids::to_hex(&a))
    }
}

/// The result of one submission or resume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub stage: Stage,
    pub op: Op,
    pub code: Option<u8>,
    /// The exit code's name, or a local refusal's (`PayerUnderfunded`,
    /// `GasAboveCeiling`).
    pub code_name: Option<String>,
    /// The code came from simulating again after a revert (7.3 R13).
    pub code_learned_after_the_fact: bool,
    pub tx: Option<[u8; 32]>,
    pub block: Option<u64>,
    pub fee: Option<FeeReceipt>,
    pub dry_run: Option<DryRun>,
    /// This outcome continues a transaction found in `tx-log.jsonl` (R9, K6).
    pub resumed: bool,
    /// A short reason; never wallet output.
    pub detail: Option<String>,
}

impl Outcome {
    fn new(op: Op, stage: Stage) -> Outcome {
        Outcome {
            stage,
            op,
            code: None,
            code_name: None,
            code_learned_after_the_fact: false,
            tx: None,
            block: None,
            fee: None,
            dry_run: None,
            resumed: false,
            detail: None,
        }
    }

    fn with_detail(mut self, detail: impl Into<String>) -> Outcome {
        self.detail = Some(detail.into());
        self
    }

    pub fn exit_status(&self) -> i32 {
        self.stage.exit_status()
    }

    /// The JSON the CLIs print (u64 and u128 as decimal strings).
    pub fn to_json(&self) -> Value {
        let mut v = json!({"op": self.op.as_str(), "stage": self.stage.as_str()});
        if let Some(c) = self.code {
            v["code"] = json!(c);
        }
        if let Some(n) = &self.code_name {
            v["code_name"] = json!(n);
        }
        if self.code_learned_after_the_fact {
            v["code_learned_after_the_fact"] = json!(true);
        }
        if let Some(t) = &self.tx {
            v["tx"] = json!(ids::to_hex(t));
        }
        if let Some(b) = self.block {
            v["block"] = json!(b.to_string());
        }
        if let Some(f) = &self.fee {
            v["fee"] = serde_json::to_value(LoggedFee::from(f)).unwrap_or(Value::Null);
        }
        if let Some(d) = &self.dry_run {
            v["dry_run"] = json!({
                "declared_gas": d.declared_gas.to_string(),
                "metered_cycles": d.metered_cycles.to_string(),
                "wire_bytes": d.wire_bytes.to_string(),
                "fee_at_head": d.fee_at_head.to_string(),
                "reserve_at_head": d.reserve_at_head.to_string(),
                "height": d.height.to_string(),
            });
        }
        if self.resumed {
            v["resumed"] = json!(true);
        }
        if let Some(d) = &self.detail {
            v["detail"] = json!(d);
        }
        v
    }
}

/// What the sequence needs.
pub struct SubmitEnv<'a, T, W> {
    pub rpc: &'a Rpc<T>,
    pub wallet: &'a W,
    pub log: &'a TxLog,
    pub poll: PollPolicy,
    /// `std::thread::sleep` in the tools; a no-op in tests.
    pub sleep: &'a dyn Fn(Duration),
    /// The identity check of 8.1 run again ([`crate::Connection::recheck`]):
    /// before the send, and after the readback before any final stage is
    /// logged (review-tools H2). `Err` gives `unknown`: nothing is sent, or
    /// the outcome is not counted and the next run resumes from the log.
    pub identity: &'a dyn Fn() -> Result<(), String>,
}

/// An [`SubmitEnv::identity`] that always passes (tests, and callers that
/// check nothing more).
pub fn no_recheck() -> Result<(), String> {
    Ok(())
}

impl<'a, T: Transport, W: WalletExec> SubmitEnv<'a, T, W> {
    fn log_entry(&self, plan_op: Op, app_id: Option<&str>, agreement: Option<&str>, o: &Outcome) {
        let mut e = TxLogEntry::new(plan_op.as_str(), o.stage.as_str());
        e.app_id = app_id.map(str::to_owned);
        e.agreement_id = agreement.map(str::to_owned);
        e.tx = o.tx.map(|t| ids::to_hex(&t));
        e.code = o.code;
        e.code_name = o.code_name.clone();
        e.block = o.block;
        e.fee = o.fee.as_ref().map(LoggedFee::from);
        e.declared_gas = o.dry_run.as_ref().map(|d| d.declared_gas);
        e.note = o.detail.clone();
        // A log failure must not hide the outcome, and is never silent
        // (review-tools L1): it goes to stderr; the JSON on stdout is the
        // outcome. A send is refused when the log cannot be appended to.
        if let Err(err) = self.log.append(&e) {
            eprintln!("xmr-lez: the tx-log.jsonl line `{}` was not written: {err}", e.stage);
        }
    }

    fn dry_run(&self, args: &[String]) -> Result<DryRun, DryRunFailure> {
        let out = self.wallet.run(args, Purpose::Transact).map_err(|e| DryRunFailure::Other(e.to_string()))?;
        if let Some(report) = wallet::parse_dry_run(&out.stdout) {
            return Ok(report);
        }
        if wallet::is_cannot_pay(&out) {
            return Err(DryRunFailure::CannotPay);
        }
        Err(DryRunFailure::Other(format!(
            "the wallet printed no dry-run report (exit status {:?}; output not kept)",
            out.status
        )))
    }
}

/// Why a dry run gave no report.
#[derive(Clone, Debug, PartialEq, Eq)]
enum DryRunFailure {
    /// The wallet's own pre-check refused before simulating: `Can not pay
    /// for operation` (`lez/wallet/src/lib.rs:180`), raised when a transfer's
    /// sender holds less than the amount
    /// (`program_facades/native_token_transfer/mod.rs:84-93`) or a private
    /// payer less than the reserve (`lib.rs:2090`).
    CannotPay,
    Other(String),
}

impl std::fmt::Display for DryRunFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DryRunFailure::CannotPay => f.write_str("the wallet refused: the payer cannot pay"),
            DryRunFailure::Other(why) => f.write_str(why),
        }
    }
}

/// Fills `code` and `code_name` from a revert.
fn apply_revert(o: &mut Outcome, r: &Revert) {
    match r {
        Revert::Exit { code, name } => {
            o.code = Some(*code);
            o.code_name = name.map(str::to_owned).or_else(|| Some(format!("code {code}")));
        }
        Revert::LezError(text) => {
            o.detail = Some(text.clone());
        }
    }
}

/// R10 to R13 for `plan`. `check` reads the requested state back.
pub fn submit<T: Transport, W: WalletExec>(
    env: &SubmitEnv<'_, T, W>,
    plan: &Plan,
    check: &mut dyn FnMut(&Rpc<T>) -> Readback,
) -> Outcome {
    let op = plan.op;
    let agreement = plan.agreement_hex();
    let app_id = plan.app_id.as_deref();
    let log = |o: &Outcome| env.log_entry(op, app_id, agreement.as_deref(), o);

    // R10: dry run.
    let dry = match env.dry_run(&plan.dry_run_args) {
        Ok(d) => d,
        Err(DryRunFailure::CannotPay) => {
            let mut o = Outcome::new(op, Stage::RefusedLocally)
                .with_detail("the wallet refused before simulating: the payer cannot pay; nothing sent");
            o.code_name = Some("PayerUnderfunded".into());
            log(&o);
            return o;
        }
        Err(DryRunFailure::Other(why)) => return Outcome::new(op, Stage::Error).with_detail(why),
    };
    if let Some(reason) = &dry.revert_reason {
        let revert = wallet::classify_revert(reason);
        let stage = match revert {
            Revert::Exit { .. } => Stage::RefusedInSimulation,
            Revert::LezError(_) => Stage::LezError,
        };
        let mut o = Outcome::new(op, stage);
        apply_revert(&mut o, &revert);
        o.dry_run = Some(dry);
        log(&o);
        return o;
    }
    // 6.3: the gas ceiling.
    if dry.declared_gas > plan.gas_ceiling {
        let mut o = Outcome::new(op, Stage::RefusedLocally)
            .with_detail(format!("declared gas {} is above the ceiling {}", dry.declared_gas, plan.gas_ceiling));
        o.code_name = Some("GasAboveCeiling".into());
        o.dry_run = Some(dry);
        log(&o);
        return o;
    }
    // R10: the payer holds at least twice the reserve.
    let balance = match env.rpc.get_account_balance(&plan.payer) {
        Ok(b) => b,
        Err(e) => return Outcome::new(op, Stage::Error).with_detail(format!("getAccountBalance: {e}")),
    };
    if balance < dry.reserve_at_head.saturating_mul(2) {
        let mut o = Outcome::new(op, Stage::RefusedLocally)
            .with_detail(format!("payer balance {balance} is under twice the reserve {}", dry.reserve_at_head));
        o.code_name = Some("PayerUnderfunded".into());
        o.dry_run = Some(dry);
        log(&o);
        return o;
    }
    // A send whose `submitted` line could not be written could not be
    // resumed after a crash (R9, K6; review-tools L1).
    if let Err(e) = env.log.check_appendable() {
        let mut o = Outcome::new(op, Stage::Error)
            .with_detail(format!("tx-log.jsonl cannot be appended to, so a crash after the send could not be resumed; nothing was sent: {e}"));
        o.dry_run = Some(dry);
        return o;
    }
    // 8.1 again, just before the send (review-tools H2).
    if let Err(why) = (env.identity)() {
        let mut o = Outcome::new(op, Stage::Unknown).with_detail(format!(
            "the sequencer failed the identity check again before the send (design 8.1); nothing was sent: {why}"
        ));
        o.dry_run = Some(dry);
        return o;
    }
    // R11: send. `submitted` is logged as soon as the wallet prints the
    // hash, before it waits for inclusion (review-tools M2).
    let mut logged: Option<[u8; 32]> = None;
    let ran = {
        let mut on_hash = |hash: [u8; 32]| {
            let mut o = Outcome::new(op, Stage::Submitted);
            o.tx = Some(hash);
            o.dry_run = Some(dry.clone());
            log(&o);
            logged = Some(hash);
        };
        env.wallet.run_send(&plan.send_args, Purpose::Transact, &mut on_hash)
    };
    let out = match (ran, logged) {
        (Ok(out), _) => out,
        (Err(e), Some(hash)) => {
            // It sent (the hash printed), then failed, for example at the
            // after-run mode check: follow the logged hash.
            let mut o = Outcome::new(op, Stage::Submitted);
            o.tx = Some(hash);
            o.dry_run = Some(dry);
            o.detail = Some(format!("the wallet failed after printing the hash: {e}"));
            return follow(env, plan.op, app_id, agreement.as_deref(), o, Some(&plan.dry_run_args), check);
        }
        (Err(e), None) => {
            // The wallet did not run (lock, config, spawn) or printed no
            // hash: nothing known sent.
            let mut o = Outcome::new(op, Stage::Error).with_detail(e.to_string());
            o.dry_run = Some(dry);
            return o;
        }
    };
    let hash = match wallet::parse_send(&out) {
        SendResult::Sent { hash } => hash,
        SendResult::SimulatedRevert(revert) => {
            // The state changed between our dry run and the wallet's own
            // simulation; it sent nothing.
            let stage = match revert {
                Revert::Exit { .. } => Stage::RefusedInSimulation,
                Revert::LezError(_) => Stage::LezError,
            };
            let mut o = Outcome::new(op, stage);
            apply_revert(&mut o, &revert);
            o.dry_run = Some(dry);
            log(&o);
            return o;
        }
        SendResult::NotSent { .. } if wallet::is_cannot_pay(&out) => {
            let mut o = Outcome::new(op, Stage::RefusedLocally)
                .with_detail("the wallet refused at send: the payer cannot pay; nothing sent");
            o.code_name = Some("PayerUnderfunded".into());
            o.dry_run = Some(dry);
            log(&o);
            return o;
        }
        SendResult::NotSent { status } => {
            let mut o = Outcome::new(op, Stage::Error)
                .with_detail(format!("the wallet printed no transaction hash (exit status {status:?}); nothing known sent"));
            o.dry_run = Some(dry);
            log(&o);
            return o;
        }
    };
    let mut o = Outcome::new(op, Stage::Submitted);
    o.tx = Some(hash);
    o.dry_run = Some(dry);
    if logged != Some(hash) {
        log(&o);
    }
    follow(env, plan.op, app_id, agreement.as_deref(), o, Some(&plan.dry_run_args), check)
}

/// The resume rule of R9 and K6: if the latest `tx-log.jsonl` entry for this
/// op and agreement is `submitted` or `included`, follow that hash (R12,
/// R13) and return the outcome; `None` when there is nothing to resume.
/// `resimulate` is the dry run to learn a probable code after a revert.
pub fn resume<T: Transport, W: WalletExec>(
    env: &SubmitEnv<'_, T, W>,
    op: Op,
    app_id: Option<&str>,
    agreement_id: Option<&[u8; 32]>,
    resimulate: Option<&[String]>,
    check: &mut dyn FnMut(&Rpc<T>) -> Readback,
) -> Result<Option<Outcome>, crate::files::FileError> {
    let agreement = agreement_id.map(|a| ids::to_hex(a));
    let Some(entry) = env.log.pending(op.as_str(), agreement.as_deref())? else {
        return Ok(None);
    };
    // From `included`, the block is known and `included` is not logged again.
    let mut o = Outcome::new(op, Stage::parse(&entry.stage).unwrap_or(Stage::Submitted));
    o.tx = entry.tx_hash();
    o.block = entry.block;
    o.resumed = true;
    Ok(Some(follow(env, op, app_id.or(entry.app_id.as_deref()), agreement.as_deref(), o, resimulate, check)))
}

/// R12 and R13 from a known hash (`o.tx`).
fn follow<T: Transport, W: WalletExec>(
    env: &SubmitEnv<'_, T, W>,
    op: Op,
    app_id: Option<&str>,
    agreement: Option<&str>,
    mut o: Outcome,
    resimulate: Option<&[String]>,
    check: &mut dyn FnMut(&Rpc<T>) -> Readback,
) -> Outcome {
    let log = |o: &Outcome| env.log_entry(op, app_id, agreement, o);
    let Some(hash) = o.tx else {
        return o.with_detail("no transaction hash to follow");
    };
    // R12: poll getTransaction, at most wait_blocks blocks.
    let block = match poll_inclusion(env, &hash) {
        Ok(Some(block)) => block,
        Ok(None) => {
            if let Err(why) = (env.identity)() {
                return unknown_after(o, &why);
            }
            o.stage = Stage::Dropped;
            o.detail = Some(format!("not in a block after {} blocks", env.poll.wait_blocks));
            log(&o);
            return o;
        }
        Err(e) => {
            // Still `submitted` in the log: the next run resumes it.
            return o.with_detail(format!("polling stopped: {e}"));
        }
    };
    o.block = Some(block);
    if o.stage != Stage::Included {
        o.stage = Stage::Included;
        log(&o);
    }
    // R13: the receipt.
    let mut receipt = None;
    for attempt in 0..env.poll.receipt_tries.max(1) {
        match env.rpc.get_transaction_receipt(&hash) {
            Ok(Some(r)) => {
                receipt = Some(r);
                break;
            }
            Ok(None) => {}
            Err(e) => return o.with_detail(format!("getTransactionReceipt: {e}")),
        }
        if attempt + 1 < env.poll.receipt_tries {
            (env.sleep)(env.poll.interval);
        }
    }
    let Some(receipt) = receipt else {
        o.stage = Stage::LezError;
        o.detail = Some(format!("included in block {block} but no receipt"));
        return o;
    };
    o.fee = Some(receipt.fee);
    let readback = check(env.rpc);
    // 8.1 again, after the readback and before any final stage is logged
    // (review-tools H2): what was read counts only from the sequencer that
    // passed the check at the start of the run.
    if let Err(why) = (env.identity)() {
        return unknown_after(o, &why);
    }
    match (receipt.success, readback) {
        (_, Readback::Transitional(why)) => {
            o.stage = Stage::Transitional;
            o.detail = Some(why);
            o
        }
        (_, Readback::LezError(why)) => {
            o.stage = Stage::LezError;
            o.detail = Some(why);
            o
        }
        (true, Readback::Holds) => {
            o.stage = op.done();
            log(&o);
            o
        }
        (false, Readback::Holds) => {
            o.stage = op.already();
            o.detail = Some("the receipt failed but the state holds: another submission won".into());
            log(&o);
            o
        }
        (true, Readback::NotHeld) => {
            o.stage = Stage::LezError;
            o.detail = Some("the receipt succeeded but the record does not read back".into());
            o
        }
        (false, Readback::NotHeld) => {
            o.stage = Stage::Reverted;
            if let Some(args) = resimulate {
                match env.dry_run(args) {
                    Ok(d) => match d.revert_reason.as_deref().map(wallet::classify_revert) {
                        Some(r @ Revert::Exit { .. }) => {
                            apply_revert(&mut o, &r);
                            o.code_learned_after_the_fact = true;
                        }
                        Some(Revert::LezError(text)) => {
                            o.detail = Some(format!("simulated again: {text}"));
                        }
                        None => o.detail = Some("simulated again, it now applies; no code learned".into()),
                    },
                    Err(why) => o.detail = Some(format!("not simulated again: {why}")),
                }
            }
            log(&o);
            o
        }
    }
}

/// The re-check failed after the send: `unknown`, nothing final logged, so
/// the next run resumes from the logged hash (R9, K6).
fn unknown_after(mut o: Outcome, why: &str) -> Outcome {
    o.stage = Stage::Unknown;
    o.detail = Some(format!(
        "the sequencer failed the identity check again after the send (design 8.1); this outcome is not counted and the next run resumes from the logged hash: {why}"
    ));
    o
}

/// `Some(block)` once `getTransaction` names a block; `None` after
/// `wait_blocks` blocks (or `max_polls` polls) without it.
fn poll_inclusion<T: Transport, W: WalletExec>(
    env: &SubmitEnv<'_, T, W>,
    hash: &[u8; 32],
) -> Result<Option<u64>, crate::rpc::RpcError> {
    let start = env.rpc.get_last_block_id()?;
    let deadline = start.saturating_add(env.poll.wait_blocks);
    for _ in 0..env.poll.max_polls.max(1) {
        if let Some((_, block)) = env.rpc.get_transaction(hash)? {
            return Ok(Some(block));
        }
        if env.rpc.get_last_block_id()? >= deadline {
            return Ok(None);
        }
        (env.sleep)(env.poll.interval);
    }
    Ok(None)
}

/// A [`WalletExec`] that answers from a script, for tests: each run pops the
/// next output and records its arguments.
#[derive(Default)]
pub struct ScriptedWallet {
    pub outputs: std::sync::Mutex<std::collections::VecDeque<wallet::WalletOutput>>,
    pub runs: std::sync::Mutex<Vec<Vec<String>>>,
}

impl ScriptedWallet {
    pub fn new() -> ScriptedWallet {
        ScriptedWallet::default()
    }

    /// Queues an output with this stdout and stderr.
    pub fn push(&self, stdout: &str, stderr: &str, status: i32) -> &Self {
        self.outputs.lock().unwrap_or_else(|p| p.into_inner()).push_back(wallet::WalletOutput {
            status: Some(status),
            stdout: stdout.to_owned(),
            stderr: stderr.to_owned(),
            first_run: false,
            mode_warnings: Vec::new(),
        });
        self
    }

    pub fn runs(&self) -> Vec<Vec<String>> {
        self.runs.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// How many runs were sends (not `--dry-run`).
    pub fn sends(&self) -> usize {
        self.runs().iter().filter(|a| a.first().map(String::as_str) != Some("--dry-run")).count()
    }
}

impl WalletExec for ScriptedWallet {
    fn run(&self, args: &[String], _purpose: Purpose) -> Result<wallet::WalletOutput, wallet::WalletError> {
        self.runs.lock().unwrap_or_else(|p| p.into_inner()).push(args.to_vec());
        self.outputs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pop_front()
            .ok_or_else(|| wallet::WalletError::Io("no scripted wallet output left".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modes::tests_support::scratch;
    use crate::rpc::ScriptedTransport;
    use crate::wallet::ActorArg;

    const HASH: [u8; 32] = [0x7a; 32];
    const PAYER: [u8; 32] = [0xBB; 32];
    const AGR: [u8; 32] = [0x42; 32];

    fn dry_run_text(revert: Option<&str>, declared: u64) -> String {
        let action = match revert {
            None => "  action:           applies".to_owned(),
            Some(r) => format!("  action REVERTS:   {r} (fee is still charged)"),
        };
        let wire = 1500u64;
        let reserve = (declared + wire) * 8;
        format!(
            "Dry run: nothing sent\n  fee payer:        {}\n  declared gas:     {declared}\n  metered cycles:   {}\n  wire bytes:       {wire}\n  base fees:        exec 8 / stor 8 (height 40)\n  fee at head:      {} (tip 0)\n  reserve at head:  {reserve} (max fee {})\n  signer authority: none\n{action}\n",
            ids::to_base58(&PAYER),
            declared * 4 / 5,
            (declared * 4 / 5 + wire) * 8,
            reserve * 2
        )
    }

    fn sent_text() -> String {
        format!("Transaction hash is {}\nTransaction is included in block 41\n", ids::to_hex(&HASH))
    }

    fn receipt(success: bool) -> String {
        format!(
            "{{\"success\":{success},\"fee\":{{\"gas_exec\":1200000,\"gas_stor\":1500,\"fee_base\":9612000,\"tip\":0,\"refund\":100}}}}"
        )
    }

    fn plan() -> Plan {
        let call = ProgramCall {
            program: [0xA1; 32],
            message: vec![1, 2, 3],
            to: ActorArg::pda([0x11; 32]),
            actors: vec![ActorArg::clock()],
            payer: Some(PAYER),
        };
        Plan::call(Op::Publish, &call, Some("xmr-attestation-pilot-alpha"), Some(AGR)).unwrap()
    }

    struct World {
        rpc: Rpc<ScriptedTransport>,
        wallet: ScriptedWallet,
        log: TxLog,
        dir: std::path::PathBuf,
    }

    impl World {
        fn new(label: &str) -> World {
            let dir = scratch(label);
            World { rpc: Rpc::new(ScriptedTransport::new()), wallet: ScriptedWallet::new(), log: TxLog::in_dir(&dir), dir }
        }

        fn env(&self) -> SubmitEnv<'_, ScriptedTransport, ScriptedWallet> {
            self.env_with(&no_recheck)
        }

        fn env_with<'a>(&'a self, identity: &'a dyn Fn() -> Result<(), String>) -> SubmitEnv<'a, ScriptedTransport, ScriptedWallet> {
            static NOSLEEP: fn(Duration) = |_| {};
            SubmitEnv {
                rpc: &self.rpc,
                wallet: &self.wallet,
                log: &self.log,
                poll: PollPolicy { wait_blocks: 3, interval: Duration::ZERO, max_polls: 50, receipt_tries: 2 },
                sleep: &NOSLEEP,
                identity,
            }
        }

        fn stages(&self) -> Vec<String> {
            self.log.entries().unwrap().into_iter().map(|e| e.stage).collect()
        }
    }

    impl Drop for World {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn published_after_readback() {
        let w = World::new("sub-ok");
        w.wallet.push(&dry_run_text(None, 1_500_000), "", 0).push(&sent_text(), "", 0);
        let t = w.rpc.transport();
        t.push("getAccountBalance", "1000000000000");
        t.set("getLastBlockId", "40");
        t.push("getTransaction", "null").push("getTransaction", "[\"AAEC\", 41]");
        t.push("getTransactionReceipt", &receipt(true));
        let o = submit(&w.env(), &plan(), &mut |_| Readback::Holds);
        assert_eq!(o.stage, Stage::Published);
        assert_eq!((o.tx, o.block), (Some(HASH), Some(41)));
        assert_eq!(o.exit_status(), 0);
        assert_eq!(w.stages(), ["submitted", "included", "published"]);
        assert_eq!(w.wallet.sends(), 1);
        let j = o.to_json();
        assert_eq!(j["block"], "41");
        assert_eq!(j["fee"]["fee_base"], "9612000");
    }

    #[test]
    fn a_revert_in_simulation_sends_nothing() {
        let w = World::new("sub-sim");
        w.wallet.push(&dry_run_text(Some("Program exited with non-zero code 50 after 41230 cycles"), 51_538), "", 0);
        let o = submit(&w.env(), &plan(), &mut |_| Readback::Holds);
        assert_eq!(o.stage, Stage::RefusedInSimulation);
        assert_eq!((o.code, o.code_name.as_deref()), (Some(50), Some("AlreadyPublished")));
        assert_eq!(o.exit_status(), 2);
        assert_eq!(w.wallet.sends(), 0);
        assert_eq!(w.stages(), ["refused_in_simulation"]);
        // Any other revert is lez_error.
        let w = World::new("sub-lez");
        w.wallet.push(&dry_run_text(Some("UndeclaredActor(Actor { … })"), 51_538), "", 0);
        let o = submit(&w.env(), &plan(), &mut |_| Readback::Holds);
        assert_eq!(o.stage, Stage::LezError);
        assert_eq!(o.exit_status(), 1);
        assert_eq!(w.wallet.sends(), 0);
    }

    #[test]
    fn gas_ceiling_and_payer_balance() {
        let w = World::new("sub-gas");
        w.wallet.push(&dry_run_text(None, 3_000_001), "", 0);
        let o = submit(&w.env(), &plan(), &mut |_| Readback::Holds);
        assert_eq!((o.stage, o.code_name.as_deref()), (Stage::RefusedLocally, Some("GasAboveCeiling")));
        assert_eq!(w.wallet.sends(), 0);
        // Exactly at the ceiling passes the ceiling; balance below 2x reserve refuses.
        let w = World::new("sub-bal");
        w.wallet.push(&dry_run_text(None, 3_000_000), "", 0);
        let reserve = (3_000_000u128 + 1500) * 8;
        w.rpc.transport().push("getAccountBalance", &(2 * reserve - 1).to_string());
        let o = submit(&w.env(), &plan(), &mut |_| Readback::Holds);
        assert_eq!((o.stage, o.code_name.as_deref()), (Stage::RefusedLocally, Some("PayerUnderfunded")));
        assert_eq!(w.wallet.sends(), 0);
        // A consume declares at most 1,000,000.
        assert_eq!(Op::Consume.gas_ceiling(), 1_000_000);
        assert_eq!(Op::BlockAgreement.gas_ceiling(), 1_000_000);
    }

    #[test]
    fn simulated_revert_at_send_and_no_hash() {
        let w = World::new("sub-send-revert");
        w.wallet.push(&dry_run_text(None, 500_000), "", 0).push(
            "",
            "Error: The transaction reverts when simulated and would still pay its fee, so it was not sent: Program exited with non-zero code 54 after 900 cycles\n",
            1,
        );
        w.rpc.transport().push("getAccountBalance", "1000000000000");
        let o = submit(&w.env(), &plan(), &mut |_| Readback::Holds);
        assert_eq!((o.stage, o.code), (Stage::RefusedInSimulation, Some(54)));
        let w = World::new("sub-nohash");
        w.wallet.push(&dry_run_text(None, 500_000), "", 0).push("", "Error: connection refused\n", 1);
        w.rpc.transport().push("getAccountBalance", "1000000000000");
        let o = submit(&w.env(), &plan(), &mut |_| Readback::Holds);
        assert_eq!(o.stage, Stage::Error);
        assert!(!o.detail.unwrap().contains("connection refused"), "wallet output is never kept");
    }

    /// Recorded live: a transfer dry run from an unfunded sender prints no
    /// report, only `Error: Can not pay for operation` (exit status 1).
    #[test]
    fn cannot_pay_is_payer_underfunded() {
        let w = World::new("sub-cannot-pay");
        let stderr = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/wallet/dry-run-live-transfer.stderr.txt"),
        )
        .unwrap();
        w.wallet.push("", &stderr, 1);
        let o = submit(&w.env(), &Plan::fund(PAYER, &format!("00{}", "11".repeat(32)), 5), &mut |_| Readback::NotHeld);
        assert_eq!((o.stage, o.code_name.as_deref()), (Stage::RefusedLocally, Some("PayerUnderfunded")));
        assert_eq!(o.op, Op::Fund);
        assert_eq!(w.wallet.sends(), 0);
        assert_eq!(w.stages(), ["refused_locally"]);
    }

    #[test]
    fn dropped_after_wait_blocks() {
        let w = World::new("sub-drop");
        w.wallet.push(&dry_run_text(None, 500_000), "", 0).push(&sent_text(), "", 1);
        let t = w.rpc.transport();
        t.push("getAccountBalance", "1000000000000");
        t.push("getLastBlockId", "40").push("getLastBlockId", "41").push("getLastBlockId", "42").push("getLastBlockId", "43");
        t.set("getTransaction", "null");
        let o = submit(&w.env(), &plan(), &mut |_| Readback::Holds);
        assert_eq!(o.stage, Stage::Dropped);
        assert_eq!(o.exit_status(), 3);
        assert_eq!(w.stages(), ["submitted", "dropped"]);
        // Dropped is final for this run: nothing to resume, the next run starts at R7.
        assert!(w.log.pending("Publish", Some(&ids::to_hex(&AGR))).unwrap().is_none());
    }

    #[test]
    fn receipt_false_already_or_reverted_with_probable_code() {
        // Another submission won.
        let w = World::new("sub-already");
        w.wallet.push(&dry_run_text(None, 500_000), "", 0).push(&sent_text(), "", 0);
        let t = w.rpc.transport();
        t.push("getAccountBalance", "1000000000000");
        t.set("getLastBlockId", "40");
        t.push("getTransaction", "[\"AAEC\", 41]");
        t.push("getTransactionReceipt", &receipt(false));
        let o = submit(&w.env(), &plan(), &mut |_| Readback::Holds);
        assert_eq!(o.stage, Stage::AlreadyPublished);
        assert_eq!(o.exit_status(), 0);
        // Reverted: simulate again for the probable code.
        let w = World::new("sub-reverted");
        w.wallet
            .push(&dry_run_text(None, 500_000), "", 0)
            .push(&sent_text(), "", 0)
            .push(&dry_run_text(Some("Program exited with non-zero code 54 after 900 cycles"), 1_200), "", 0);
        let t = w.rpc.transport();
        t.push("getAccountBalance", "1000000000000");
        t.set("getLastBlockId", "40");
        t.push("getTransaction", "[\"AAEC\", 41]");
        t.push("getTransactionReceipt", &receipt(false));
        let o = submit(&w.env(), &plan(), &mut |_| Readback::NotHeld);
        assert_eq!(o.stage, Stage::Reverted);
        assert_eq!((o.code, o.code_name.as_deref()), (Some(54), Some("Paused")));
        assert!(o.code_learned_after_the_fact);
        assert_eq!(o.exit_status(), 2);
        assert_eq!(w.stages(), ["submitted", "included", "reverted"]);
        let last = w.log.entries().unwrap().pop().unwrap();
        assert_eq!(last.fee.unwrap().fee_base, "9612000");
        assert_eq!(w.wallet.sends(), 1);
    }

    #[test]
    fn readback_contradictions_stay_resumable() {
        let w = World::new("sub-contra");
        w.wallet.push(&dry_run_text(None, 500_000), "", 0).push(&sent_text(), "", 0);
        let t = w.rpc.transport();
        t.push("getAccountBalance", "1000000000000");
        t.set("getLastBlockId", "40");
        t.push("getTransaction", "[\"AAEC\", 41]");
        t.push("getTransactionReceipt", &receipt(true));
        let o = submit(&w.env(), &plan(), &mut |_| Readback::NotHeld);
        assert_eq!(o.stage, Stage::LezError);
        // The latest entry is still `included`: the next run resumes the hash.
        assert_eq!(w.stages(), ["submitted", "included"]);
        assert!(w.log.pending("Publish", Some(&ids::to_hex(&AGR))).unwrap().is_some());
    }

    /// Resume from each tx-log stage (R9, K6).
    #[test]
    fn resume_from_each_stage() {
        let agreement = ids::to_hex(&AGR);
        for stage in ["submitted", "included", "published", "reverted", "dropped", "refused_in_simulation"] {
            let w = World::new("resume");
            let mut e = TxLogEntry::new("Publish", stage);
            e.agreement_id = Some(agreement.clone());
            e.tx = Some(ids::to_hex(&HASH));
            w.log.append(&e).unwrap();
            let t = w.rpc.transport();
            t.set("getLastBlockId", "50");
            t.push("getTransaction", "[\"AAEC\", 41]");
            t.push("getTransactionReceipt", &receipt(true));
            let r = resume(&w.env(), Op::Publish, None, Some(&AGR), None, &mut |_| Readback::Holds).unwrap();
            match stage {
                "submitted" | "included" => {
                    let o = r.unwrap_or_else(|| panic!("{stage}: nothing resumed"));
                    assert_eq!(o.stage, Stage::Published, "{stage}");
                    assert!(o.resumed);
                    assert_eq!(o.tx, Some(HASH));
                    assert_eq!(w.wallet.runs().len(), 0, "{stage}: the wallet never runs on a resume that holds");
                    let expected: &[&str] = if stage == "submitted" {
                        &["submitted", "included", "published"]
                    } else {
                        &["included", "published"]
                    };
                    assert_eq!(w.stages(), expected, "{stage}");
                }
                _ => {
                    assert!(r.is_none(), "{stage}: a final stage is not resumed");
                    assert_eq!(t.count("getTransaction"), 0);
                }
            }
        }
    }

    /// CON-012: a logged consume that reverted on chain is resumed, reported
    /// `reverted` with the code learned by simulating again, and never sent again.
    #[test]
    fn resume_a_reverted_consume() {
        let w = World::new("resume-con012");
        let mut e = TxLogEntry::new("Consume", "submitted");
        e.agreement_id = Some(ids::to_hex(&AGR));
        e.tx = Some(ids::to_hex(&HASH));
        w.log.append(&e).unwrap();
        w.wallet.push(&dry_run_text(Some("Program exited with non-zero code 54 after 77 cycles"), 1000), "", 0);
        let t = w.rpc.transport();
        t.set("getLastBlockId", "50");
        t.push("getTransaction", "null").push("getTransaction", "[\"AAEC\", 49]");
        t.push("getTransactionReceipt", "null").push("getTransactionReceipt", &receipt(false));
        let resim = vec!["--dry-run".to_owned(), "program".into(), "call".into()];
        let o = resume(&w.env(), Op::Consume, Some("xmr-attestation-pilot-alpha"), Some(&AGR), Some(&resim), &mut |_| {
            Readback::NotHeld
        })
        .unwrap()
        .unwrap();
        assert_eq!(o.stage, Stage::Reverted);
        assert_eq!(o.code_name.as_deref(), Some("Paused"));
        assert!(o.code_learned_after_the_fact && o.resumed);
        assert_eq!(w.wallet.sends(), 0);
        assert_eq!(w.stages(), ["submitted", "included", "reverted"]);
    }

    #[test]
    fn stage_names_and_statuses() {
        for s in [
            Stage::NotSubmitted,
            Stage::RefusedLocally,
            Stage::Blocked,
            Stage::RefusedInSimulation,
            Stage::Submitted,
            Stage::Included,
            Stage::Reverted,
            Stage::Dropped,
            Stage::Published,
            Stage::AlreadyPublished,
            Stage::Consumed,
            Stage::AlreadyConsumed,
            Stage::Applied,
            Stage::AlreadyApplied,
            Stage::Transitional,
            Stage::LezError,
            Stage::Unknown,
            Stage::Error,
        ] {
            assert_eq!(Stage::parse(s.as_str()), Some(s));
            assert_eq!(serde_json::to_value(s).unwrap(), Value::String(s.as_str().into()));
        }
        assert_eq!(Stage::Blocked.exit_status(), 2);
        assert_eq!(Stage::Transitional.exit_status(), 3);
        assert_eq!(Stage::Unknown.exit_status(), 1);
        assert!(!Stage::Included.is_success() && !Stage::Submitted.is_success());
    }

    /// Logs carry ids, hashes, codes and fees only: no wallet output, no
    /// recovery phrase, no key material.
    #[test]
    fn logs_carry_no_secrets() {
        let w = World::new("sub-secrets");
        let phrase = "abandon ability able about above absent absorb abstract absurd abuse access accident";
        let noisy_dry = format!("{phrase}\n{}", dry_run_text(None, 500_000));
        w.wallet.push(&noisy_dry, phrase, 0).push(&format!("{phrase}\n{}", sent_text()), phrase, 0);
        let t = w.rpc.transport();
        t.push("getAccountBalance", "1000000000000");
        t.set("getLastBlockId", "40");
        t.push("getTransaction", "[\"AAEC\", 41]");
        t.push("getTransactionReceipt", &receipt(false));
        // Reverted, re-simulation whose output is unparseable noise.
        w.wallet.push(phrase, phrase, 1);
        let resim_plan = plan();
        let o = submit(&w.env(), &resim_plan, &mut |_| Readback::NotHeld);
        let log_text = std::fs::read_to_string(&w.log.path).unwrap();
        let json = o.to_json().to_string();
        for text in [&log_text, &json, &format!("{o:?}")] {
            assert!(!text.contains("abandon"), "{text}");
        }
    }

    /// review-tools H2: the identity check runs again just before the send;
    /// when it fails nothing is sent and nothing is logged.
    #[test]
    fn identity_recheck_before_the_send_sends_nothing() {
        let w = World::new("sub-recheck-before");
        w.wallet.push(&dry_run_text(None, 500_000), "", 0).push(&sent_text(), "", 0);
        w.rpc.transport().push("getAccountBalance", "1000000000000");
        let failing = || Err("pid 7 is not running, but something accepts connections on 18852 or 18853".to_owned());
        let o = submit(&w.env_with(&failing), &plan(), &mut |_| Readback::Holds);
        assert_eq!(o.stage, Stage::Unknown);
        assert_eq!(o.exit_status(), 1);
        assert_eq!(w.wallet.sends(), 0, "nothing sent");
        assert!(w.stages().is_empty(), "nothing logged");
    }

    /// review-tools L1: a tx-log that cannot be appended to refuses the send.
    #[test]
    fn a_tx_log_that_cannot_be_appended_to_refuses_the_send() {
        let w = World::new("sub-log-unwritable");
        std::fs::create_dir_all(w.dir.join(crate::files::TX_LOG_FILE)).unwrap();
        w.wallet.push(&dry_run_text(None, 500_000), "", 0).push(&sent_text(), "", 0);
        w.rpc.transport().push("getAccountBalance", "1000000000000");
        let o = submit(&w.env(), &plan(), &mut |_| Readback::Holds);
        assert_eq!(o.stage, Stage::Error, "{:?}", o.detail);
        assert!(o.detail.as_deref().unwrap_or("").contains("nothing was sent"), "{:?}", o.detail);
        assert_eq!(w.wallet.sends(), 0, "nothing sent");
    }

    /// review-tools H2: a sequencer replaced while the send was waiting. The
    /// readback is not counted, no final stage is logged, and the next run
    /// resumes from the logged hash.
    #[test]
    fn identity_recheck_after_the_readback_counts_nothing() {
        let w = World::new("sub-recheck-after");
        w.wallet.push(&dry_run_text(None, 500_000), "", 0).push(&sent_text(), "", 0);
        let t = w.rpc.transport();
        t.push("getAccountBalance", "1000000000000");
        t.set("getLastBlockId", "40");
        t.push("getTransaction", "[\"AAEC\", 41]");
        t.push("getTransactionReceipt", &receipt(true));
        let calls = std::cell::Cell::new(0u32);
        let second_fails = || {
            calls.set(calls.get() + 1);
            if calls.get() == 1 {
                Ok(())
            } else {
                Err("the sequencer restarted during this run (pid 7, now 8)".to_owned())
            }
        };
        let o = submit(&w.env_with(&second_fails), &plan(), &mut |_| Readback::Holds);
        assert_eq!(o.stage, Stage::Unknown);
        assert!(!o.stage.is_success());
        assert_eq!(calls.get(), 2, "before the send and after the readback");
        assert_eq!(w.stages(), ["submitted", "included"]);
        assert!(w.log.pending("Publish", Some(&ids::to_hex(&AGR))).unwrap().is_some(), "resumable");
        // Also before `dropped`, which would end resumption.
        let w = World::new("sub-recheck-drop");
        w.wallet.push(&dry_run_text(None, 500_000), "", 0).push(&sent_text(), "", 0);
        let t = w.rpc.transport();
        t.push("getAccountBalance", "1000000000000");
        t.push("getLastBlockId", "40").push("getLastBlockId", "41").push("getLastBlockId", "42").push("getLastBlockId", "43");
        t.set("getTransaction", "null");
        calls.set(0);
        let o = submit(&w.env_with(&second_fails), &plan(), &mut |_| Readback::Holds);
        assert_eq!(o.stage, Stage::Unknown);
        assert_eq!(w.stages(), ["submitted"]);
    }

    /// A wallet that sends, prints the hash and is then killed or fails
    /// (review-tools M2, cases-con open problem 1).
    struct KilledAfterHash {
        inner: ScriptedWallet,
        log_at_hash: std::sync::Mutex<Vec<String>>,
        log: TxLog,
    }

    impl WalletExec for KilledAfterHash {
        fn run(&self, args: &[String], purpose: Purpose) -> Result<wallet::WalletOutput, wallet::WalletError> {
            self.inner.run(args, purpose)
        }

        fn run_send(
            &self,
            args: &[String],
            _purpose: Purpose,
            on_hash: &mut dyn FnMut([u8; 32]),
        ) -> Result<wallet::WalletOutput, wallet::WalletError> {
            self.inner.runs.lock().unwrap().push(args.to_vec());
            on_hash(HASH);
            // What the log holds while the wallet would still be waiting.
            *self.log_at_hash.lock().unwrap() = self.log.entries().unwrap().into_iter().map(|e| e.stage).collect();
            Err(wallet::WalletError::Io("killed while waiting for inclusion".into()))
        }
    }

    #[test]
    fn submitted_is_logged_when_the_hash_prints_and_a_failure_after_it_is_followed() {
        let dir = scratch("sub-killed");
        let log = TxLog::in_dir(&dir);
        let w = KilledAfterHash { inner: ScriptedWallet::new(), log_at_hash: Default::default(), log: TxLog::in_dir(&dir) };
        w.inner.push(&dry_run_text(None, 500_000), "", 0);
        let rpc = Rpc::new(ScriptedTransport::new());
        let t = rpc.transport();
        t.push("getAccountBalance", "1000000000000");
        t.set("getLastBlockId", "40");
        t.push("getTransaction", "[\"AAEC\", 41]");
        t.push("getTransactionReceipt", &receipt(true));
        static NOSLEEP: fn(Duration) = |_| {};
        let env = SubmitEnv {
            rpc: &rpc,
            wallet: &w,
            log: &log,
            poll: PollPolicy { wait_blocks: 3, interval: Duration::ZERO, max_polls: 50, receipt_tries: 2 },
            sleep: &NOSLEEP,
            identity: &no_recheck,
        };
        let o = submit(&env, &plan(), &mut |_| Readback::Holds);
        assert_eq!(*w.log_at_hash.lock().unwrap(), ["submitted"], "logged before the wallet returned");
        assert_eq!((o.stage, o.tx), (Stage::Published, Some(HASH)), "the failure after the hash is followed, not 'nothing sent'");
        let stages: Vec<String> = log.entries().unwrap().into_iter().map(|e| e.stage).collect();
        assert_eq!(stages, ["submitted", "included", "published"], "submitted logged once");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
