//! What every command shares: R1 (the sequencer identity check of 8.1 and
//! `checkHealth`), R6's expiry rule, the deployment's ids and policy, and
//! the output rules of 7.1: one JSON object, u64 values as decimal strings,
//! exit 0 when the requested state holds, 2 when LEZ or a pre-check refused
//! (`blocked` included), 3 when the outcome is still open, 1 on any other
//! error, including a sequencer that fails the identity check
//! (`sequencer: unknown`).

use std::time::Duration;

use serde_json::{json, Map, Value};
use xmr_attest_protocol::Policy;
use xmr_lez_client::files::TxLogEntry;
use xmr_lez_client::readback::Programs;
use xmr_lez_client::wire::{ids, ExitCode};
use xmr_lez_client::{Connection, Op, Outcome, PollPolicy, Stage, Transport, TxLog, WalletExec};

use crate::args::Common;

/// What a command prints and its exit status.
#[derive(Clone, Debug, PartialEq)]
pub struct Report {
    pub json: Value,
    pub exit: i32,
}

impl Report {
    /// A command-line error (exit 1).
    pub fn usage(why: &str) -> Report {
        Report { json: json!({"stage": "error", "detail": why}), exit: 1 }
    }

    /// Adds `key: value` to the printed object.
    pub fn with(mut self, key: &str, value: Value) -> Report {
        if let Value::Object(m) = &mut self.json {
            m.insert(key.to_owned(), value);
        }
        self
    }
}

/// Everything a command needs.
pub struct Env<'a, T, W> {
    pub conn: &'a Connection<T>,
    /// The relayer's wallet (its own payer account, 7.1).
    pub wallet: &'a W,
    pub common: Common,
    pub poll: PollPolicy,
    /// `std::thread::sleep` in the CLI; a no-op in tests.
    pub sleep: &'a dyn Fn(Duration),
    /// The identity check of 8.1 run again before the send and after the
    /// readback (`Connection::recheck` in the CLI; review-tools H2).
    pub identity: &'a dyn Fn() -> Result<(), String>,
}

/// The deployment's ids, once R1 passed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ids {
    pub programs: Programs,
    pub relayer: [u8; 32],
    pub policy: Policy,
}

impl<'a, T: Transport, W: WalletExec> Env<'a, T, W> {
    pub fn log(&self) -> TxLog {
        self.conn.tx_log()
    }

    /// The fields every command prints.
    pub fn base(&self, command: &str) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("command".into(), json!(command));
        m.insert("deployment".into(), json!(self.conn.deployment.name));
        m.insert("sequencer".into(), json!(self.conn.sequencer.label()));
        m
    }

    /// R1 / K1: the identity check of 8.1 passed and the sequencer answers
    /// `checkHealth`; both programs and the relayer account are known. A
    /// failed check stops the command with `sequencer: unknown`, exit 1.
    pub fn r1(&self, command: &str) -> Result<Ids, Report> {
        let mut m = self.base(command);
        if !self.conn.is_ok() {
            m.insert("stage".into(), json!(Stage::Unknown.as_str()));
            m.insert("shown_as".into(), json!(Stage::Unknown.shown_as()));
            if let Some(reason) = self.conn.sequencer.reason() {
                m.insert("reason".into(), json!(reason));
            }
            m.insert("sequencer".into(), json!("unknown"));
            return Err(Report { json: Value::Object(m), exit: 1 });
        }
        if let Err(e) = self.conn.rpc.check_health() {
            m.insert("stage".into(), json!(Stage::Unknown.as_str()));
            m.insert("shown_as".into(), json!(Stage::Unknown.shown_as()));
            m.insert("sequencer".into(), json!("unknown"));
            m.insert("reason".into(), json!(format!("checkHealth failed: {e}")));
            return Err(Report { json: Value::Object(m), exit: 1 });
        }
        let error = |why: &str| {
            let mut m = self.base(command);
            m.insert("stage".into(), json!("error"));
            m.insert("detail".into(), json!(why));
            Report { json: Value::Object(m), exit: 1 }
        };
        let programs = self.conn.deployment.programs().ok_or_else(|| error("deployment.json names no attest and consumer program ids yet"))?;
        let relayer = self.conn.deployment.relayer.id().ok_or_else(|| error("deployment.json has no valid relayer account id"))?;
        let policy = match self.conn.deployment.policy.as_str() {
            "stage-a" => Policy::StageA,
            "development" => Policy::Development,
            other => return Err(error(&format!("deployment.json policy {other:?} is neither stage-a nor development"))),
        };
        Ok(Ids { programs, relayer, policy })
    }

    /// A report for an error that is not a stage of 7.5 (exit 1).
    pub fn error(&self, command: &str, why: impl Into<String>) -> Report {
        let mut m = self.base(command);
        m.insert("stage".into(), json!("error"));
        m.insert("detail".into(), json!(why.into()));
        Report { json: Value::Object(m), exit: 1 }
    }

    /// An outcome as printed: the client's JSON, the shown text of 7.5 with
    /// its parameters, and `extra`.
    pub fn outcome(&self, command: &str, o: &Outcome, extra: Map<String, Value>) -> Report {
        let mut m = self.base(command);
        if let Value::Object(o_json) = o.to_json() {
            m.extend(o_json);
        }
        m.insert("shown_as".into(), json!(shown_as(o)));
        m.extend(extra);
        Report { json: Value::Object(m), exit: o.exit_status() }
    }

    /// Logs a local result (a pre-check refusal, `blocked`, `already_*`) to
    /// `tx-log.jsonl`, as the client logs its own local refusals; ids, codes
    /// and a short note only. A log failure is reported in the output.
    pub fn log_local(&self, o: &Outcome, app_id: &str, agreement_id: &[u8; 32]) -> Option<String> {
        let mut e = TxLogEntry::new(o.op.as_str(), o.stage.as_str());
        e.app_id = Some(app_id.to_owned());
        e.agreement_id = Some(ids::to_hex(agreement_id));
        e.code = o.code;
        e.code_name = o.code_name.clone();
        e.note = o.detail.clone();
        self.log().append(&e).err().map(|e| format!("tx-log.jsonl not written: {e}"))
    }
}

/// An outcome that was decided without sending anything.
pub fn local(op: Op, stage: Stage, code: Option<ExitCode>, detail: impl Into<String>) -> Outcome {
    Outcome {
        stage,
        op,
        code: code.map(ExitCode::code),
        code_name: code.map(|c| c.name().to_owned()),
        code_learned_after_the_fact: false,
        tx: None,
        block: None,
        fee: None,
        dry_run: None,
        resumed: false,
        detail: Some(detail.into()),
    }
}

/// `refused_locally` with a code of the 4.1 table.
pub fn refused(op: Op, code: ExitCode, detail: impl Into<String>) -> Outcome {
    local(op, Stage::RefusedLocally, Some(code), detail)
}

/// R2's refusal: `BadPackage` is not a program exit code, so it has a name
/// and no number.
pub fn bad_package(op: Op, why: &str) -> Outcome {
    let mut o = local(op, Stage::RefusedLocally, None, why);
    o.code_name = Some("BadPackage".into());
    o
}

/// How the app shows a stage (7.5), with its parameters.
pub fn shown_as(o: &Outcome) -> String {
    let name = o.code_name.clone().unwrap_or_else(|| "unknown code".into());
    let block = o.block.map(|b| b.to_string()).unwrap_or_else(|| "?".into());
    match o.stage {
        Stage::RefusedLocally => format!("refused before sending: {name}"),
        Stage::RefusedInSimulation => format!("LEZ would refuse: {name}"),
        Stage::Included => format!("in block {block}, checking"),
        Stage::Reverted => format!("LEZ refused it in block {block}; fee paid"),
        Stage::Published | Stage::Consumed => format!("accepted by LEZ (one sequencer on this computer), block {block}"),
        other => other.shown_as().to_owned(),
    }
}

/// R6 / K5 (gate rule 4): with the last block id N, the earliest block a
/// transaction can land in is N + 1; it may be sent only if
/// N + 1 + margin ≤ `not_after_lez_height`, computed in `u128` so that
/// 2^64−1 never wraps.
pub fn expiry_ok(last_block: u64, margin: u64, not_after: u64) -> bool {
    u128::from(last_block) + 1 + u128::from(margin) <= u128::from(not_after)
}

/// The expiry check's numbers, as printed.
pub fn expiry_json(last_block: u64, margin: u64, not_after: u64) -> Value {
    json!({
        "last_block": last_block.to_string(),
        "earliest_block": (u128::from(last_block) + 1).to_string(),
        "margin": margin.to_string(),
        "not_after_lez_height": not_after.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_edges() {
        // N + 1 + margin ≤ not_after, inclusive.
        assert!(expiry_ok(40, 3, 44));
        assert!(!expiry_ok(40, 3, 43));
        assert!(expiry_ok(40, 0, 41));
        assert!(!expiry_ok(41, 0, 41));
        // not_after = 2^64−1: N = 2^64−2 with margin 0 is the last block that may send.
        assert!(expiry_ok(u64::MAX - 1, 0, u64::MAX));
        assert!(!expiry_ok(u64::MAX - 1, 1, u64::MAX));
        assert!(!expiry_ok(u64::MAX, 0, u64::MAX));
        // Nothing wraps, whatever the margin.
        assert!(!expiry_ok(u64::MAX, u64::MAX, u64::MAX));
        assert!(!expiry_ok(0, u64::MAX, u64::MAX));
        assert!(expiry_ok(0, u64::MAX - 1, u64::MAX));
        assert_eq!(expiry_json(u64::MAX, 3, 5)["earliest_block"], "18446744073709551616");
    }

    #[test]
    fn shown_as_carries_the_parameters() {
        let o = refused(Op::Publish, ExitCode::Expired, "x");
        assert_eq!(shown_as(&o), "refused before sending: Expired");
        let mut o = local(Op::Consume, Stage::Consumed, None, "");
        o.block = Some(41);
        assert_eq!(shown_as(&o), "accepted by LEZ (one sequencer on this computer), block 41");
        assert_eq!(bad_package(Op::Publish, "x").code_name.as_deref(), Some("BadPackage"));
    }
}
