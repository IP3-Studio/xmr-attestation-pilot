//! One admin transaction through the client's submit sequence (design 7.6,
//! last item; 7.3 R9 to R13): resume an open transaction of the same op from
//! `tx-log.jsonl`, skip when the requested state already holds, record the
//! reason, then dry run, gas ceiling, payer balance, send, poll, receipt and
//! readback, the admin paying.

use std::time::Duration;

use serde_json::Value;
use xmr_lez_client::files::{TxLog, TxLogEntry};
use xmr_lez_client::readback::{consistent_read, Consistent, ReadError, Verdict};
use xmr_lez_client::rpc::{Rpc, Transport};
use xmr_lez_client::submit::{self, Op, Outcome, Plan, PollPolicy, Readback, Stage, SubmitEnv};
use xmr_lez_client::wallet::WalletExec;
use xmr_lez_client::wire::ids;

use crate::Fail;

pub fn sleep(d: Duration) {
    std::thread::sleep(d)
}

/// An outcome the tool decides itself (nothing sent).
pub fn outcome(op: Op, stage: Stage, detail: impl Into<String>) -> Outcome {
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
        detail: Some(detail.into()),
    }
}

/// A yes/no question about LEZ state as one consistent read (2.4 item 4).
pub fn ask<T: Transport>(rpc: &Rpc<T>, q: &dyn Fn() -> Result<bool, ReadError>) -> Readback {
    match consistent_read(rpc, || Ok(Verdict::Ok(q()?))) {
        Ok(Consistent::Ok { value: true, .. }) => Readback::Holds,
        Ok(Consistent::Ok { value: false, .. }) => Readback::NotHeld,
        Ok(Consistent::Transitional { attempts, .. }) => {
            Readback::Transitional(format!("blocks kept landing for {attempts} reads"))
        }
        Ok(Consistent::LezError(e)) => Readback::LezError(e),
        Err(e) => Readback::Transitional(format!("RPC: {e}")),
    }
}

pub fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.len() >= needle.len() && hay.windows(needle.len()).any(|w| w == needle)
}

/// Whether transaction `hash` carries `needle`; `None` when it is not in a
/// block (or cannot be read).
pub fn tx_carries<T: Transport>(rpc: &Rpc<T>, hash: &[u8; 32], needle: &[u8]) -> Option<bool> {
    match rpc.get_transaction(hash) {
        Ok(Some((bytes, _))) => Some(contains(&bytes, needle)),
        _ => None,
    }
}

pub struct Request<'a> {
    pub plan: Plan,
    /// Bytes only this request's transaction carries: the Borsh message of
    /// a program call (it appears whole inside the transaction, as R7
    /// relies on), the recipient's account id for a transfer (its key is
    /// there only while the account does not exist yet).
    pub needle: Vec<u8>,
    /// Recorded in `tx-log.jsonl` before sending (`--reason`).
    pub reason: Option<&'a str>,
    /// Skip sending when `holds` already holds (every instruction; not a
    /// transfer, which adds to a balance).
    pub precheck: bool,
}

pub struct Done {
    pub outcome: Outcome,
    /// The outcome of an earlier open transaction of this op for another
    /// target, followed to its end before this one was sent.
    pub settled: Option<Value>,
}

/// Runs one admin transaction. `holds` reads the requested state back after
/// the receipt; `resume_holds` does so for a transaction resumed from the log.
pub fn execute<T: Transport, W: WalletExec>(
    rpc: &Rpc<T>,
    log: &TxLog,
    wallet: &W,
    req: &Request,
    holds: &dyn Fn() -> Result<bool, ReadError>,
    resume_holds: &dyn Fn() -> Result<bool, ReadError>,
    poll: PollPolicy,
    identity: &dyn Fn() -> Result<(), String>,
) -> Result<Done, Fail> {
    execute_gated(rpc, log, wallet, req, holds, resume_holds, poll, identity, None)
}

/// [`execute`] with a last check before anything new is sent (F12's
/// compare-and-set): `gate` runs after an earlier open transaction of this
/// op is settled and after the precheck (a state that already holds sends
/// nothing anyway), right before the reason is logged and this request is
/// simulated and sent. A gate that fails stops the request: nothing is
/// simulated, logged or sent.
#[allow(clippy::too_many_arguments)]
pub fn execute_gated<T: Transport, W: WalletExec>(
    rpc: &Rpc<T>,
    log: &TxLog,
    wallet: &W,
    req: &Request,
    holds: &dyn Fn() -> Result<bool, ReadError>,
    resume_holds: &dyn Fn() -> Result<bool, ReadError>,
    poll: PollPolicy,
    identity: &dyn Fn() -> Result<(), String>,
    gate: Option<&dyn Fn() -> Result<(), Fail>>,
) -> Result<Done, Fail> {
    let op = req.plan.op;
    let env = SubmitEnv { rpc, wallet, log, poll, sleep: &sleep, identity };
    let agr_hex = req.plan.agreement_id.map(|a| ids::to_hex(&a));
    let mut settled = None;

    // An earlier transaction of this op that tx-log.jsonl leaves open is
    // followed first (R9, K6): never send blindly after a crash. If it turns
    // out to carry another target's message it is settled and this request
    // goes on.
    let pending = log.pending(op.as_str(), agr_hex.as_deref()).map_err(|e| Fail::Error(e.to_string()))?;
    if let Some(hash) = pending.and_then(|e| e.tx_hash()) {
        let needle = req.needle.clone();
        let mut check = |rpc: &Rpc<T>| match tx_carries(rpc, &hash, &needle) {
            // Another target's transaction: only its own receipt says
            // anything (follow() has read it before asking).
            Some(false) => match rpc.get_transaction_receipt(&hash) {
                Ok(Some(r)) if r.success => Readback::Holds,
                Ok(Some(_)) => Readback::NotHeld,
                Ok(None) => Readback::Transitional("no receipt".into()),
                Err(e) => Readback::Transitional(format!("RPC: {e}")),
            },
            _ => ask(rpc, resume_holds),
        };
        // Simulating this request again names a revert's code only when the
        // open transaction is known to be this request's own.
        let ours = tx_carries(rpc, &hash, &req.needle) == Some(true);
        let resumed = submit::resume(
            &env,
            op,
            req.plan.app_id.as_deref(),
            req.plan.agreement_id.as_ref(),
            ours.then_some(req.plan.dry_run_args.as_slice()),
            &mut check,
        )
        .map_err(|e| Fail::Error(e.to_string()))?;
        if let Some(o) = resumed {
            match (tx_carries(rpc, &hash, &req.needle), o.stage) {
                // The identity re-check failed: nothing more this run.
                (_, Stage::Unknown) => return Ok(Done { outcome: o, settled: None }),
                // Another target's transaction, or one never included whose
                // bytes cannot be read (review-tools L6): settled, and this
                // request goes on.
                (Some(false), _) | (None, Stage::Dropped) => settled = Some(o.to_json()),
                _ => return Ok(Done { outcome: o, settled: None }),
            }
        }
    }

    if req.precheck {
        match ask(rpc, holds) {
            Readback::Holds => {
                return Ok(Done {
                    outcome: outcome(op, Stage::AlreadyApplied, "the requested state already holds; nothing sent"),
                    settled,
                })
            }
            Readback::NotHeld => {}
            Readback::Transitional(why) => return Ok(Done { outcome: outcome(op, Stage::Transitional, why), settled }),
            Readback::LezError(why) => return Ok(Done { outcome: outcome(op, Stage::LezError, why), settled }),
        }
    }

    if let Some(gate) = gate {
        gate()?;
    }

    if let Some(reason) = req.reason {
        let mut e = TxLogEntry::new(op.as_str(), Stage::NotSubmitted.as_str());
        e.app_id = req.plan.app_id.clone();
        e.agreement_id = agr_hex.clone();
        e.note = Some(format!("reason: {reason}"));
        log.append(&e).map_err(|e| Fail::Error(e.to_string()))?;
    }

    let mut check = |rpc: &Rpc<T>| ask(rpc, holds);
    Ok(Done { outcome: submit::submit(&env, &req.plan, &mut check), settled })
}

/// The JSON of a finished request.
pub fn done_json(d: &Done) -> Value {
    let mut v = d.outcome.to_json();
    if let Some(s) = &d.settled {
        v["settled_earlier_transaction"] = s.clone();
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use xmr_lez_client::rpc::ScriptedTransport;
    use xmr_lez_client::submit::ScriptedWallet;
    use xmr_lez_client::wallet::{ActorArg, ProgramCall};

    /// The open transaction left in `tx-log.jsonl`, and this request's.
    const OLD: [u8; 32] = [0x5e; 32];
    const NEW: [u8; 32] = [0x7a; 32];
    const PAYER: [u8; 32] = [0xBB; 32];
    const MSG: [u8; 6] = [0xA5, 1, 2, 3, 4, 0xA5];
    const APP: &str = "xmr-attestation-pilot-alpha";

    #[test]
    fn needle_search() {
        assert!(contains(b"abcdef", b"cde"));
        assert!(!contains(b"abcdef", b"ced"));
        assert!(!contains(b"ab", b"abc"));
        assert!(!contains(b"abc", b""));
    }

    /// A `getTransaction` reply: a transaction carrying this request's
    /// message or another one.
    fn tx(carries: bool, block: u64) -> String {
        let mut bytes = vec![0u8; 40];
        if carries {
            bytes.extend(MSG);
        }
        bytes.extend([9u8; 8]);
        format!("[\"{}\", {block}]", xmr_lez_client::b64::encode(&bytes))
    }

    fn receipt(success: bool) -> String {
        format!("{{\"success\":{success},\"fee\":{{\"gas_exec\":40000,\"gas_stor\":800,\"fee_base\":326400,\"tip\":0,\"refund\":10}}}}")
    }

    /// The wallet's dry-run report (the client's own test format).
    fn dry_run_text(declared: u64) -> String {
        let wire = 1500u64;
        let reserve = (declared + wire) * 8;
        format!(
            "Dry run: nothing sent\n  fee payer:        {}\n  declared gas:     {declared}\n  metered cycles:   {}\n  wire bytes:       {wire}\n  base fees:        exec 8 / stor 8 (height 40)\n  fee at head:      {} (tip 0)\n  reserve at head:  {reserve} (max fee {})\n  signer authority: none\n  action:           applies\n",
            ids::to_base58(&PAYER),
            declared * 4 / 5,
            (declared * 4 / 5 + wire) * 8,
            reserve * 2
        )
    }

    fn request() -> Request<'static> {
        let call = ProgramCall {
            program: [0xA1; 32],
            message: MSG.to_vec(),
            to: ActorArg::pda([0x11; 32]),
            actors: vec![],
            payer: Some(PAYER),
        };
        let plan = Plan::call(Op::AllowSet, &call, Some(APP), None).expect("a payer");
        Request { plan, needle: MSG.to_vec(), reason: None, precheck: true }
    }

    struct World {
        rpc: Rpc<ScriptedTransport>,
        wallet: ScriptedWallet,
        log: TxLog,
        dir: PathBuf,
    }

    impl World {
        /// A log whose last `AllowSet` line is an open transaction (a crash
        /// after `submitted`).
        fn new(label: &str) -> World {
            let dir = std::env::temp_dir().join(format!("xmr-lez-admin-run-{label}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("scratch dir");
            let w = World { rpc: Rpc::new(ScriptedTransport::new()), wallet: ScriptedWallet::new(), log: TxLog::in_dir(&dir), dir };
            let mut e = TxLogEntry::new(Op::AllowSet.as_str(), Stage::Submitted.as_str());
            e.app_id = Some(APP.into());
            e.tx = Some(ids::to_hex(&OLD));
            w.log.append(&e).expect("log");
            w.rpc.transport().set("getLastBlockId", "40");
            w
        }

        fn go(&self, holds: &dyn Fn() -> Result<bool, ReadError>, resume_holds: &dyn Fn() -> Result<bool, ReadError>) -> Done {
            let poll = PollPolicy { wait_blocks: 3, interval: Duration::ZERO, max_polls: 50, receipt_tries: 2 };
            execute(&self.rpc, &self.log, &self.wallet, &request(), holds, resume_holds, poll, &submit::no_recheck)
                .ok()
                .expect("no local failure")
        }

        fn stages(&self) -> Vec<String> {
            self.log.entries().expect("log").into_iter().map(|e| e.stage).collect()
        }
    }

    impl Drop for World {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn this_requests_open_transaction_is_followed_and_nothing_is_resent() {
        let w = World::new("own");
        w.rpc.transport().set("getTransaction", &tx(true, 41)).set("getTransactionReceipt", &receipt(true));
        let d = w.go(&|| Ok(true), &|| Ok(true));
        assert_eq!((d.outcome.stage, d.outcome.tx, d.outcome.resumed), (Stage::Applied, Some(OLD), true));
        assert!(d.settled.is_none());
        assert!(w.wallet.runs().is_empty(), "nothing simulated or sent");
        assert_eq!(w.stages(), ["submitted", "included", "applied"]);
        // Its readback failing is reported, not resent.
        let w = World::new("own-notheld");
        w.rpc.transport().set("getTransaction", &tx(true, 41)).set("getTransactionReceipt", &receipt(true));
        let d = w.go(&|| Ok(false), &|| Ok(false));
        assert_eq!(d.outcome.stage, Stage::LezError);
        assert!(w.wallet.runs().is_empty());
    }

    #[test]
    fn another_targets_open_transaction_is_settled_by_its_receipt_then_this_one_runs() {
        // It applied; this request's state already holds: nothing sent.
        let w = World::new("foreign-ok");
        w.rpc.transport().set("getTransaction", &tx(false, 41)).set("getTransactionReceipt", &receipt(true));
        // resume_holds says no: the foreign transaction is judged by its receipt only.
        let d = w.go(&|| Ok(true), &|| Ok(false));
        assert_eq!(d.outcome.stage, Stage::AlreadyApplied);
        assert_eq!(d.settled.as_ref().map(|s| s["stage"].clone()), Some(serde_json::json!("applied")));
        assert!(w.wallet.runs().is_empty());
        assert_eq!(w.stages(), ["submitted", "included", "applied"]);

        // It failed: logged reverted without simulating this request again;
        // then this request is simulated, sent and read back.
        let w = World::new("foreign-failed");
        let t = w.rpc.transport();
        for _ in 0..4 {
            t.push("getTransaction", &tx(false, 41));
        }
        t.push("getTransaction", &tx(true, 42));
        t.push("getTransactionReceipt", &receipt(false)).push("getTransactionReceipt", &receipt(false));
        t.push("getTransactionReceipt", &receipt(true));
        t.push("getAccountBalance", "1000000000000");
        w.wallet.push(&dry_run_text(500_000), "", 0);
        w.wallet.push(&format!("Transaction hash is {}\nTransaction is included in block 42\n", ids::to_hex(&NEW)), "", 0);
        let sent = || Ok(w.wallet.sends() > 0);
        let d = w.go(&sent, &|| Ok(true));
        assert_eq!((d.outcome.stage, d.outcome.tx, d.outcome.resumed), (Stage::Applied, Some(NEW), false));
        let settled = d.settled.expect("settled");
        assert_eq!((settled["stage"].as_str(), settled["code_name"].as_str()), (Some("reverted"), None));
        let dry_runs = w.wallet.runs().iter().filter(|a| a.first().map(String::as_str) == Some("--dry-run")).count();
        assert_eq!((dry_runs, w.wallet.sends()), (1, 1), "one simulation and one send, both this request's");
        assert_eq!(w.stages(), ["submitted", "included", "reverted", "submitted", "included", "applied"]);
    }

    /// review-tools L6: an open transaction that never landed (its bytes
    /// cannot be read) is settled as `dropped`, and this request is then
    /// simulated, sent and read back, not answered with the old outcome.
    #[test]
    fn an_open_transaction_never_included_is_settled_then_this_one_runs() {
        let w = World::new("dropped");
        let t = w.rpc.transport();
        for _ in 0..5 {
            t.push("getTransaction", "null");
        }
        t.push("getTransaction", &tx(true, 42));
        for h in ["40", "41", "42", "43"] {
            t.push("getLastBlockId", h);
        }
        t.push("getAccountBalance", "1000000000000");
        t.push("getTransactionReceipt", &receipt(true));
        w.wallet.push(&dry_run_text(500_000), "", 0);
        w.wallet.push(&format!("Transaction hash is {}\nTransaction is included in block 42\n", ids::to_hex(&NEW)), "", 0);
        let sent = || Ok(w.wallet.sends() > 0);
        let d = w.go(&sent, &|| Ok(false));
        assert_eq!((d.outcome.stage, d.outcome.tx, d.outcome.resumed), (Stage::Applied, Some(NEW), false));
        assert_eq!(d.settled.as_ref().map(|s| s["stage"].clone()), Some(serde_json::json!("dropped")));
        assert_eq!(w.wallet.sends(), 1);
        assert_eq!(w.stages(), ["submitted", "dropped", "submitted", "included", "applied"]);
    }
}
