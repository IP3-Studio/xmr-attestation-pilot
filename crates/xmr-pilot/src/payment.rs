//! Paying an agreement (`APP` section 4, "Payments"): pay once with a
//! recorded intent, `do_not_relay` then `relay_tx`, and the payment-uncertain
//! state.
//!
//! [`PayRecord`] is the once-only state machine. Its states are state's
//! `pay.state`:
//!
//! ```text
//! none ──begin──▶ intent ──transfer (do_not_relay) refused──▶ failed ──begin──▶ intent …
//!   │               │  └─tx made, hash saved─▶ intent+txid ──relay_tx ok──▶ sent
//!   │               │                              └─no answer, a kill, a stop─▶ uncertain
//!   │               └─no answer, a kill, a stop, a restart──────────────────────▶ uncertain
//!   └─reveal──▶ external                     uncertain ──hash found by get_transfers──▶ sent
//!                                            uncertain, no hash ──a good refresh─────▶ failed
//!                                            uncertain, hash ──absent──▶ uncertain (checked again)
//! ```
//!
//! - `begin` is refused after any reveal, while an intent has no outcome
//!   (`intent`, `uncertain`), and once a payment has an outcome (`sent`).
//! - The caller persists the record (`pilot-state.json`, through
//!   `agreement::save_state`) after `begin` and before the transfer; the
//!   transfer helpers call `save` after each change and never relay a
//!   transaction whose hash could not be saved.
//! - `relay_tx` is only ever called after the hash is saved. So an
//!   uncertain record without a hash relayed nothing, and resolves to
//!   `failed` after one good refresh.
//! - An uncertain record with a hash may have been relayed: a wallet RPC
//!   killed before it stored its cache has no record of its own pool
//!   transaction, so the hash missing from `get_transfers` proves nothing
//!   (fix-pilot, review-pilot C1). It stays uncertain, never payable, and
//!   is checked again until the hash shows (mined, the wallet sees it).
//!
//! The address is passed in by the caller, which takes it only from
//! `xmr-coordinator address` (`coordinator::Coordinator::address`); this
//! module never stores or logs it.

use serde_json::{json, Value};

use crate::protocol::Mode;

/// The install's stagenet funder wallet (design D2). The path is explicit
/// because `tests/supervision.rs` includes this file with `#[path]`, which
/// would otherwise look for the child beside the test.
#[path = "payment/funder.rs"]
pub mod funder;
use crate::state::{LezAgreementStep, PayState, PayView, Stage};
use crate::util::scrub;

/// The durable `pay_intent`: agreement, amount, time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Intent {
    pub agreement_id: String,
    pub amount_atomic: u64,
    /// Unix seconds.
    pub at: u64,
}

/// One agreement's payment, as persisted in `pilot-state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PayRecord {
    pub state: PayState,
    /// The hash of the transaction `transfer` made (saved before
    /// `relay_tx`).
    pub txid: Option<String>,
    pub intent: Option<Intent>,
    /// `reveal_payment` gave the address out at least once.
    pub revealed: bool,
}

pub const REFUSED_REVEALED: &str = "the address was shown for another wallet; pay from that wallet";
pub const REFUSED_OPEN: &str =
    "a payment for this agreement has no outcome yet (payment uncertain); it is checked against the wallet first";
pub const REFUSED_PAID: &str = "this agreement is already paid";

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl PayRecord {
    pub fn view(&self) -> PayView {
        PayView { state: self.state, txid: self.txid.clone() }
    }

    /// The once-only rule (`Payments` item 1).
    pub fn check_pay(&self) -> Result<(), &'static str> {
        if self.revealed || self.state == PayState::External {
            return Err(REFUSED_REVEALED);
        }
        match self.state {
            PayState::Intent | PayState::Uncertain => Err(REFUSED_OPEN),
            PayState::Sent => Err(REFUSED_PAID),
            PayState::None | PayState::Failed | PayState::External => Ok(()),
        }
    }

    /// Record the intent. The caller persists the record before any wallet
    /// call.
    pub fn begin(&mut self, agreement_id: &str, amount_atomic: u64, now: u64) -> Result<(), &'static str> {
        self.check_pay()?;
        self.state = PayState::Intent;
        self.txid = None;
        self.intent = Some(Intent { agreement_id: agreement_id.to_string(), amount_atomic, at: now });
        Ok(())
    }

    /// `reveal_payment`: refused while the pilot's own payment is open or
    /// made, so the address never goes to a second payer.
    pub fn reveal(&mut self) -> Result<(), &'static str> {
        match self.state {
            PayState::Intent | PayState::Uncertain => Err(REFUSED_OPEN),
            PayState::Sent => Err(REFUSED_PAID),
            PayState::None | PayState::Failed | PayState::External => {
                self.revealed = true;
                self.state = PayState::External;
                Ok(())
            }
        }
    }

    /// An intent that lost its outcome (a kill, a stop, a timeout) becomes
    /// uncertain. Returns whether it changed.
    pub fn mark_uncertain(&mut self) -> bool {
        if self.state == PayState::Intent {
            self.state = PayState::Uncertain;
            return true;
        }
        false
    }

    /// After a restart: an intent without an outcome is uncertain.
    pub fn on_restart(&mut self) -> bool {
        self.mark_uncertain()
    }

    /// Take the pay worker's record into the agreement's. An `uncertain`
    /// that a stop wrote meanwhile is never overwritten by `failed` or
    /// `intent` (P06b's note): only a proven outcome (`sent`) replaces it.
    pub fn absorb(&mut self, worker: &PayRecord) {
        if self.state == PayState::Uncertain && matches!(worker.state, PayState::Failed | PayState::Intent | PayState::Uncertain) {
            if self.txid.is_none() {
                self.txid = worker.txid.clone();
            }
            return;
        }
        *self = worker.clone();
    }

    pub fn to_json(&self) -> Value {
        json!({
            "state": self.state.name(),
            "txid": self.txid,
            "pay_intent": self.intent.as_ref().map(|i| json!({
                "agreement_id": i.agreement_id,
                "amount_atomic": i.amount_atomic.to_string(),
                "at": i.at,
            })),
            "revealed": self.revealed,
        })
    }

    /// Reads what [`PayRecord::to_json`] wrote; a missing or unreadable
    /// record is `none`. An unknown state with an intent reads as
    /// `uncertain`, never as payable.
    pub fn from_json(v: &Value) -> PayRecord {
        let intent = v["pay_intent"].as_object().and_then(|i| {
            Some(Intent {
                agreement_id: i.get("agreement_id")?.as_str()?.to_string(),
                amount_atomic: xmr_pilot_json::strict_json::dec_u64(i.get("amount_atomic")?.as_str()?)?,
                at: i.get("at")?.as_u64()?,
            })
        });
        let state = v["state"].as_str().and_then(|s| PayState::ALL.into_iter().find(|p| p.name() == s));
        let state = match (state, &intent) {
            (Some(s), _) => s,
            (None, Some(_)) => PayState::Uncertain,
            (None, None) => PayState::None,
        };
        PayRecord {
            state,
            txid: v["txid"].as_str().filter(|t| is_hex64(t)).map(str::to_string),
            intent,
            revealed: v["revealed"].as_bool().unwrap_or(false) || state == PayState::External,
        }
    }
}

/// Which command asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Pay,
    Reveal,
}

/// The preconditions of `pay` and `reveal_payment` (`Payments`, F10): the
/// stage is `bootstrapped` (for `reveal_payment`, also `waiting_payment`),
/// never `failed` or `closed`; `lez.agreement` is `applied` or
/// `already_applied`; `lez_agreement_checked` is recorded. `reveal_payment`
/// is stagenet only. The once-only rule is [`PayRecord::check_pay`].
pub fn preconditions(op: Op, mode: Mode, stage: Stage, closing: bool, lez: &LezAgreementStep, checked: bool) -> Result<(), String> {
    if op == Op::Reveal && mode != Mode::Stagenet {
        return Err("dev mode never shows an address: regtest addresses use mainnet prefixes".into());
    }
    let stage_ok = match op {
        Op::Pay => stage == Stage::Bootstrapped,
        Op::Reveal => matches!(stage, Stage::Bootstrapped | Stage::WaitingPayment),
    };
    if !stage_ok || closing {
        return Err(match stage {
            Stage::Created => "the agreement is not created on LEZ and at all five observers yet".into(),
            Stage::Failed => "this agreement failed; it is never paid".into(),
            Stage::Closed => "this agreement is closed".into(),
            _ if closing => "this agreement is being closed".into(),
            _ => match op {
                Op::Pay => "this agreement cannot be paid now".into(),
                Op::Reveal => "this agreement is not waiting for a payment".into(),
            },
        });
    }
    if !matches!(lez.stage, crate::state::LezStage::Applied | crate::state::LezStage::AlreadyApplied) {
        return Err("the consumer agreement has not read back from LEZ".into());
    }
    if !checked {
        return Err("the agreement's LEZ record has not passed the pilot's check".into());
    }
    Ok(())
}

// ----- the wallet ---------------------------------------------------------------------

/// How a wallet call failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// The wallet answered with an error: the call did nothing.
    Refused(String),
    /// No answer (refused connection, a timeout, a kill): the outcome is
    /// not known.
    NoAnswer(String),
}

impl Fault {
    pub fn text(&self) -> &str {
        match self {
            Fault::Refused(s) | Fault::NoAnswer(s) => s,
        }
    }
}

/// The wallet RPC methods the payment calls, by name.
pub trait PayWallet {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, Fault>;
}

impl PayWallet for xmr_monero::wallet::WalletRpc {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, Fault> {
        use xmr_monero::wallet::WalletError;
        xmr_monero::wallet::WalletRpc::call(self, method, params).map_err(|e| match e {
            WalletError::Rpc { message, .. } => Fault::Refused(scrub(&message)),
            WalletError::Http(_) => Fault::NoAnswer("the wallet RPC did not answer".into()),
            WalletError::Spawn(_) => Fault::NoAnswer("the wallet RPC is not running".into()),
            WalletError::Malformed(_) => Fault::NoAnswer("the wallet RPC gave an unexpected answer".into()),
        })
    }
}

/// Why a payment did not end `sent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PayError {
    /// The record was not an open intent without a hash.
    NotAnIntent,
    /// Nothing was sent; the agreement is payable again (`failed`).
    Failed(String),
    /// The outcome is unknown (`uncertain`).
    Uncertain(String),
}

impl PayError {
    pub fn text(&self) -> String {
        match self {
            PayError::NotAnIntent => "no payment intent is open".into(),
            PayError::Failed(s) => format!("nothing was sent: {s}"),
            PayError::Uncertain(s) => format!("payment uncertain: {s}"),
        }
    }
}

/// `transfer` with `do_not_relay` and `get_tx_metadata`, save the hash,
/// then `relay_tx` (`Payments` item 2). `rec` must hold an intent that was
/// persisted already. `save` persists `rec` and is called after every
/// change; if saving the hash fails, nothing is relayed.
pub fn transfer_and_relay(
    w: &mut dyn PayWallet,
    rec: &mut PayRecord,
    address: &str,
    amount_atomic: u64,
    save: &mut dyn FnMut(&PayRecord) -> Result<(), String>,
) -> Result<String, PayError> {
    if rec.state != PayState::Intent || rec.txid.is_some() || rec.intent.is_none() {
        return Err(PayError::NotAnIntent);
    }
    let params = json!({
        "destinations": [{"amount": amount_atomic, "address": address}],
        "priority": 0,
        "do_not_relay": true,
        "get_tx_metadata": true,
    });
    let made = match w.call("transfer", params) {
        Ok(v) => v,
        Err(Fault::Refused(m)) => {
            // An error reply made no transaction, and do_not_relay sent none.
            rec.state = PayState::Failed;
            let _ = save(rec);
            return Err(PayError::Failed(m));
        }
        Err(Fault::NoAnswer(m)) => {
            rec.mark_uncertain();
            let _ = save(rec);
            return Err(PayError::Uncertain(m));
        }
    };
    let hash = made["tx_hash"].as_str().filter(|t| is_hex64(t)).map(str::to_string);
    let metadata = made["tx_metadata"].as_str().filter(|m| !m.is_empty() && m.bytes().all(|b| b.is_ascii_hexdigit())).map(str::to_string);
    let (Some(hash), Some(metadata)) = (hash, metadata) else {
        // Not relayed (do_not_relay), so nothing left the wallet.
        rec.state = PayState::Failed;
        let _ = save(rec);
        return Err(PayError::Failed("the wallet's transfer answer has no transaction hash or metadata".into()));
    };
    rec.txid = Some(hash.clone());
    if let Err(e) = save(rec) {
        // Never relay a transaction whose hash is not on disk.
        rec.state = PayState::Failed;
        rec.txid = None;
        let _ = save(rec);
        return Err(PayError::Failed(format!("the payment's hash could not be saved ({}); it was not relayed", scrub(&e))));
    }
    match w.call("relay_tx", json!({"hex": metadata})) {
        Ok(v) => {
            if v["tx_hash"].as_str().is_some_and(|t| t != hash) {
                rec.mark_uncertain();
                let _ = save(rec);
                return Err(PayError::Uncertain("relay_tx named another transaction".into()));
            }
            rec.state = PayState::Sent;
            let _ = save(rec);
            Ok(hash)
        }
        Err(f) => {
            // A refused relay may still have reached a node: uncertain,
            // resolved by get_transfers.
            rec.mark_uncertain();
            let _ = save(rec);
            Err(PayError::Uncertain(f.text().to_string()))
        }
    }
}

/// What resolving an uncertain payment found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolved {
    /// The saved hash is in `get_transfers` (`out`, `pending` or `pool`).
    Sent(String),
    /// No hash was saved, so nothing was relayed: payable again.
    Failed,
    /// A hash was saved but the wallet does not list it: it may still have
    /// reached the network. Still uncertain, never payable (C1).
    NotSeen,
    /// The wallet could not answer; still uncertain.
    Unknown(String),
}

/// `Payments` item 3: refresh, then look for the saved hash in
/// `get_transfers` (`out`, `pending`, `pool`). Changes `rec` only from
/// `uncertain`.
pub fn resolve(w: &mut dyn PayWallet, rec: &mut PayRecord) -> Resolved {
    if rec.state != PayState::Uncertain {
        return Resolved::Unknown("the payment is not uncertain".into());
    }
    if let Err(f) = w.call("refresh", json!({})) {
        return Resolved::Unknown(f.text().to_string());
    }
    let Some(txid) = rec.txid.clone() else {
        // relay_tx runs only after the hash is saved: nothing was relayed.
        rec.state = PayState::Failed;
        return Resolved::Failed;
    };
    let found = match w.call("get_transfers", json!({"out": true, "pending": true, "pool": true, "account_index": 0})) {
        Ok(v) => ["out", "pending", "pool"]
            .iter()
            .any(|k| v[*k].as_array().is_some_and(|l| l.iter().any(|t| t["txid"].as_str() == Some(txid.as_str())))),
        Err(f) => return Resolved::Unknown(f.text().to_string()),
    };
    if found {
        rec.state = PayState::Sent;
        Resolved::Sent(txid)
    } else {
        // The wallet's own view is no proof that a relayed transaction never
        // left (C1): the record stays uncertain.
        Resolved::NotSeen
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::state::LezStage;
    use std::collections::VecDeque;
    use std::sync::{mpsc, Arc, Mutex};

    pub const ID: &str = "abababababababababababababababababababababababababababababababab";
    const HASH: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

    /// A scripted wallet: answers in order, and records every call.
    #[derive(Default)]
    pub struct Scripted {
        pub answers: VecDeque<(&'static str, Result<Value, Fault>)>,
        pub calls: Vec<(String, Value)>,
        /// Blocks `transfer` until released (a kill arrives meanwhile).
        pub gate: Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>,
    }

    impl PayWallet for Scripted {
        fn call(&mut self, method: &str, params: Value) -> Result<Value, Fault> {
            self.calls.push((method.to_string(), params));
            if method == "transfer" {
                if let Some((started, release)) = &self.gate {
                    let _ = started.send(());
                    let _ = release.recv();
                }
            }
            let (m, a) = self.answers.pop_front().unwrap_or(("?", Err(Fault::NoAnswer("no script".into()))));
            assert_eq!(m, method, "unexpected call order");
            a
        }
    }

    pub fn applied() -> LezAgreementStep {
        LezAgreementStep { stage: LezStage::Applied, code: None, code_name: None, block: Some(57), created_at_lez_height: Some(57) }
    }

    fn intent() -> PayRecord {
        let mut r = PayRecord::default();
        r.begin(ID, 5, 1).unwrap();
        r
    }

    fn saver(log: &Arc<Mutex<Vec<PayRecord>>>) -> impl FnMut(&PayRecord) -> Result<(), String> {
        let log = log.clone();
        move |r: &PayRecord| {
            log.lock().unwrap().push(r.clone());
            Ok(())
        }
    }

    #[test]
    fn a_double_click_pays_once() {
        let mut r = PayRecord::default();
        assert!(r.begin(ID, 5, 1).is_ok());
        // The second click finds the open intent.
        assert_eq!(r.begin(ID, 5, 2), Err(REFUSED_OPEN));
        let mut w = Scripted::default();
        w.answers.push_back(("transfer", Ok(json!({"tx_hash": HASH, "tx_metadata": "00ff"}))));
        w.answers.push_back(("relay_tx", Ok(json!({"tx_hash": HASH}))));
        let log = Arc::new(Mutex::new(Vec::new()));
        assert_eq!(transfer_and_relay(&mut w, &mut r, "addr", 5, &mut saver(&log)), Ok(HASH.to_string()));
        assert_eq!(r.state, PayState::Sent);
        assert_eq!(r.begin(ID, 5, 3), Err(REFUSED_PAID));
        // A second run on the same record sends nothing.
        assert_eq!(transfer_and_relay(&mut w, &mut r, "addr", 5, &mut saver(&log)), Err(PayError::NotAnIntent));
        let transfers = w.calls.iter().filter(|(m, _)| m == "transfer").count();
        assert_eq!(transfers, 1);
        // do_not_relay and get_tx_metadata, then relay_tx with the metadata.
        assert_eq!(w.calls[0].1["do_not_relay"], json!(true));
        assert_eq!(w.calls[0].1["get_tx_metadata"], json!(true));
        assert_eq!(w.calls[1], ("relay_tx".to_string(), json!({"hex": "00ff"})));
        // The hash was saved before relay_tx: the first save holds it in intent.
        let saved = log.lock().unwrap().clone();
        assert_eq!((saved[0].state, saved[0].txid.as_deref()), (PayState::Intent, Some(HASH)));
        assert_eq!(saved.last().unwrap().state, PayState::Sent);
    }

    #[test]
    fn reveal_then_pay_is_refused_and_pay_then_reveal_too() {
        let mut r = PayRecord::default();
        r.reveal().unwrap();
        assert_eq!(r.state, PayState::External);
        assert_eq!(r.begin(ID, 5, 1), Err(REFUSED_REVEALED));
        // Survives a round trip.
        let back = PayRecord::from_json(&r.to_json());
        assert_eq!(back.clone().begin(ID, 5, 1), Err(REFUSED_REVEALED));
        let mut p = intent();
        assert_eq!(p.reveal(), Err(REFUSED_OPEN));
        p.state = PayState::Sent;
        assert_eq!(p.reveal(), Err(REFUSED_PAID));
    }

    #[test]
    fn a_refused_transfer_fails_and_pays_again_later() {
        let mut r = intent();
        let mut w = Scripted::default();
        w.answers.push_back(("transfer", Err(Fault::Refused("not enough money".into()))));
        let log = Arc::new(Mutex::new(Vec::new()));
        assert!(matches!(transfer_and_relay(&mut w, &mut r, "addr", 5, &mut saver(&log)), Err(PayError::Failed(_))));
        assert_eq!(r.state, PayState::Failed);
        assert!(r.begin(ID, 5, 2).is_ok());
    }

    #[test]
    fn a_kill_during_the_transfer_leaves_uncertain_then_failed_after_a_refresh() {
        // The transfer is in flight when the stop's hook marks the shared
        // record uncertain and kills the wallet RPC.
        let shared = Arc::new(Mutex::new(intent()));
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let mut w = Scripted { gate: Some((started_tx, release_rx)), ..Default::default() };
        w.answers.push_back(("transfer", Err(Fault::NoAnswer("the wallet RPC did not answer".into()))));
        let worker_rec = shared.lock().unwrap().clone();
        let s2 = shared.clone();
        let worker = std::thread::spawn(move || {
            let mut rec = worker_rec;
            let mut save = |r: &PayRecord| {
                s2.lock().unwrap().absorb(r);
                Ok(())
            };
            let out = transfer_and_relay(&mut w, &mut rec, "addr", 5, &mut save);
            (out, rec)
        });
        started_rx.recv().unwrap();
        assert!(shared.lock().unwrap().mark_uncertain(), "the hook marks it");
        release_tx.send(()).unwrap();
        let (out, _) = worker.join().unwrap();
        assert!(matches!(out, Err(PayError::Uncertain(_))));
        assert_eq!(shared.lock().unwrap().state, PayState::Uncertain);
        assert_eq!(shared.lock().unwrap().check_pay(), Err(REFUSED_OPEN));
        // No hash was saved, so nothing was relayed: one good refresh proves it.
        let mut rec = shared.lock().unwrap().clone();
        let mut w = Scripted::default();
        w.answers.push_back(("refresh", Err(Fault::NoAnswer("down".into()))));
        assert!(matches!(resolve(&mut w, &mut rec), Resolved::Unknown(_)));
        assert_eq!(rec.state, PayState::Uncertain);
        w.answers.push_back(("refresh", Ok(json!({}))));
        assert_eq!(resolve(&mut w, &mut rec), Resolved::Failed);
        assert!(rec.begin(ID, 5, 9).is_ok());
    }

    #[test]
    fn a_kill_during_relay_is_resolved_by_get_transfers() {
        for (where_, found) in [("pool", true), ("pending", true), ("out", true), ("in", false), ("failed", false)] {
            let mut r = intent();
            let mut w = Scripted::default();
            w.answers.push_back(("transfer", Ok(json!({"tx_hash": HASH, "tx_metadata": "ab"}))));
            w.answers.push_back(("relay_tx", Err(Fault::NoAnswer("killed".into()))));
            let log = Arc::new(Mutex::new(Vec::new()));
            assert!(matches!(transfer_and_relay(&mut w, &mut r, "addr", 5, &mut saver(&log)), Err(PayError::Uncertain(_))));
            assert_eq!((r.state, r.txid.as_deref()), (PayState::Uncertain, Some(HASH)));
            w.answers.push_back(("refresh", Ok(json!({}))));
            let mut answer = json!({"pool": [{"txid": "ee".repeat(32)}], "in": [{"txid": "ff".repeat(32)}]});
            answer[where_] = json!([{"txid": "ee".repeat(32)}, {"txid": HASH}]);
            w.answers.push_back(("get_transfers", Ok(answer)));
            let got = resolve(&mut w, &mut r);
            if found {
                assert_eq!(got, Resolved::Sent(HASH.into()), "{where_}");
                assert_eq!(r.state, PayState::Sent);
            } else {
                // fix-pilot, review-pilot C1: a relayed transaction the
                // reopened wallet does not list may still be in the pool.
                // It stays uncertain and is never payable again.
                assert_eq!(got, Resolved::NotSeen, "{where_}");
                assert_eq!(r.state, PayState::Uncertain);
                assert_eq!(r.check_pay(), Err(REFUSED_OPEN));
                assert!(r.begin(ID, 5, 9).is_err(), "{where_}: never paid a second time");
            }
        }
    }

    #[test]
    fn a_hash_that_cannot_be_saved_is_never_relayed() {
        let mut r = intent();
        let mut w = Scripted::default();
        w.answers.push_back(("transfer", Ok(json!({"tx_hash": HASH, "tx_metadata": "ab"}))));
        let mut n = 0;
        let mut save = |_: &PayRecord| {
            n += 1;
            if n == 1 {
                Err("disk full".to_string())
            } else {
                Ok(())
            }
        };
        assert!(matches!(transfer_and_relay(&mut w, &mut r, "addr", 5, &mut save), Err(PayError::Failed(_))));
        assert!(w.calls.iter().all(|(m, _)| m != "relay_tx"));
    }

    #[test]
    fn a_restart_with_an_open_intent_does_not_pay() {
        let r = intent();
        let mut back = PayRecord::from_json(&r.to_json());
        assert_eq!(back, r);
        assert!(back.on_restart());
        assert_eq!(back.state, PayState::Uncertain);
        assert_eq!(back.check_pay(), Err(REFUSED_OPEN));
        // An unreadable state with an intent is uncertain too.
        let mut v = r.to_json();
        v["state"] = json!("bogus");
        assert_eq!(PayRecord::from_json(&v).state, PayState::Uncertain);
        // absorb: a stop's uncertain is kept against failed and intent.
        let mut u = back.clone();
        let mut f = r.clone();
        f.state = PayState::Failed;
        u.absorb(&f);
        assert_eq!(u.state, PayState::Uncertain);
        f.state = PayState::Sent;
        f.txid = Some(HASH.into());
        u.absorb(&f);
        assert_eq!(u.state, PayState::Sent);
    }

    #[test]
    fn pay_and_reveal_are_refused_for_every_disallowed_stage() {
        let ok = applied();
        for stage in Stage::ALL {
            for mode in [Mode::Dev, Mode::Stagenet] {
                let pay = preconditions(Op::Pay, mode, stage, false, &ok, true);
                assert_eq!(pay.is_ok(), stage == Stage::Bootstrapped, "pay {stage:?} {mode:?}");
                let reveal = preconditions(Op::Reveal, mode, stage, false, &ok, true);
                assert_eq!(
                    reveal.is_ok(),
                    mode == Mode::Stagenet && matches!(stage, Stage::Bootstrapped | Stage::WaitingPayment),
                    "reveal {stage:?} {mode:?}"
                );
            }
        }
        for op in [Op::Pay, Op::Reveal] {
            // Without the LEZ readback, or without the check, or closing.
            for st in [LezStage::NotSubmitted, LezStage::Submitted, LezStage::RefusedInSimulation, LezStage::Unknown] {
                let lez = LezAgreementStep { stage: st, ..applied() };
                assert!(preconditions(op, Mode::Stagenet, Stage::Bootstrapped, false, &lez, true).is_err(), "{st:?}");
            }
            assert!(preconditions(op, Mode::Stagenet, Stage::Bootstrapped, false, &ok, false).is_err());
            assert!(preconditions(op, Mode::Stagenet, Stage::Bootstrapped, true, &ok, true).is_err());
            let already = LezAgreementStep { stage: LezStage::AlreadyApplied, ..applied() };
            assert!(preconditions(op, Mode::Stagenet, Stage::Bootstrapped, false, &already, true).is_ok());
        }
    }

    // ----- a real wallet RPC process killed during the transfer ------------------------
    //
    // A fake wallet RPC (python3, JSON-RPC over HTTP on 127.0.0.1, ports
    // 19510-19519 of P07's block) is killed with SIGKILL while `transfer` or
    // `relay_tx` runs; a new one on the same folder then answers the
    // resolution. Binds a port: run outside the sandbox.

    const FAKE_WALLET: &str = r#"
import http.server, json, os, sys, time
port, d = int(sys.argv[1]), sys.argv[2]
def load(name, default):
    try:
        with open(os.path.join(d, name)) as f: return json.load(f)
    except Exception: return default
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        m, p = req["method"], req.get("params", {})
        with open(os.path.join(d, "calls.log"), "a") as f: f.write(m + "\n")
        h = "cd" * 32
        if m == "transfer":
            if os.path.exists(os.path.join(d, "hang.transfer")):
                open(os.path.join(d, "hung"), "w").close(); time.sleep(60)
            r = {"tx_hash": h, "tx_metadata": "00ff"}
        elif m == "relay_tx":
            # The transaction reaches the pool, then the wallet hangs.
            with open(os.path.join(d, "transfers.json"), "w") as f: json.dump({"pool": [{"txid": h}]}, f)
            if os.path.exists(os.path.join(d, "hang.relay")):
                open(os.path.join(d, "hung"), "w").close(); time.sleep(60)
            r = {"tx_hash": h}
        elif m == "get_transfers":
            r = load("transfers.json", {})
        else:
            r = {}
        body = json.dumps({"jsonrpc": "2.0", "id": "0", "result": r}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
with open(os.path.join(d, "ready"), "w") as f: f.write("1")
http.server.HTTPServer(("127.0.0.1", port), H).serve_forever()
"#;

    struct HttpWallet(String);

    impl PayWallet for HttpWallet {
        fn call(&mut self, method: &str, params: Value) -> Result<Value, Fault> {
            let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(20)).build();
            let body = json!({"jsonrpc": "2.0", "id": "0", "method": method, "params": params});
            match agent.post(&self.0).send_json(body) {
                Ok(r) => {
                    let v: Value = r.into_json().map_err(|_| Fault::NoAnswer("malformed".into()))?;
                    match v.get("error") {
                        Some(e) => Err(Fault::Refused(e["message"].as_str().unwrap_or("refused").to_string())),
                        None => Ok(v["result"].clone()),
                    }
                }
                Err(_) => Err(Fault::NoAnswer("the wallet RPC did not answer".into())),
            }
        }
    }

    struct FakeWallet {
        dir: std::path::PathBuf,
        port: u16,
        child: Option<std::process::Child>,
    }

    impl FakeWallet {
        fn start(dir: &std::path::Path, port: u16) -> FakeWallet {
            let _ = std::fs::remove_file(dir.join("ready"));
            std::fs::write(dir.join("wallet.py"), FAKE_WALLET).unwrap();
            let child = std::process::Command::new("/usr/bin/python3")
                .arg("-I")
                .arg(dir.join("wallet.py"))
                .arg(port.to_string())
                .arg(dir)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("python3 starts");
            let t = std::time::Instant::now();
            while !dir.join("ready").exists() || std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
                assert!(t.elapsed() < std::time::Duration::from_secs(10), "the fake wallet RPC did not start");
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            FakeWallet { dir: dir.to_path_buf(), port, child: Some(child) }
        }
        fn url(&self) -> String {
            format!("http://127.0.0.1:{}/json_rpc", self.port)
        }
        fn kill(&mut self) {
            if let Some(mut c) = self.child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
        fn calls(&self) -> Vec<String> {
            std::fs::read_to_string(self.dir.join("calls.log")).unwrap_or_default().lines().map(str::to_string).collect()
        }
    }

    impl Drop for FakeWallet {
        fn drop(&mut self) {
            self.kill();
        }
    }

    /// Kill the wallet once its handler hangs (it wrote `hung` just before
    /// sleeping), so the kill lands during the call.
    fn kill_when_hung(w: &Arc<Mutex<FakeWallet>>) -> std::thread::JoinHandle<()> {
        let w = w.clone();
        std::thread::spawn(move || {
            let hung = w.lock().unwrap().dir.join("hung");
            let t = std::time::Instant::now();
            while !hung.exists() {
                assert!(t.elapsed() < std::time::Duration::from_secs(20), "the fake wallet never hung");
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            w.lock().unwrap().kill();
        })
    }

    #[test]
    fn a_real_wallet_rpc_killed_during_transfer_or_relay() {
        for (hang, want_txid, resolved) in [("hang.transfer", false, Resolved::Failed), ("hang.relay", true, Resolved::Sent(HASH.into()))] {
            // An ephemeral port, free a moment ago: no test block of any
            // agent is taken.
            let port = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap().port();
            let dir = std::env::temp_dir().join(format!("xmr-p07-wallet-{port}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(hang), "1").unwrap();
            let fake = Arc::new(Mutex::new(FakeWallet::start(&dir, port)));
            let url = fake.lock().unwrap().url();
            let killer = kill_when_hung(&fake);
            // The intent is on disk before the transfer; every save goes to a
            // file, as pilot-state.json does.
            let state = dir.join("pay.json");
            let mut rec = intent();
            std::fs::write(&state, rec.to_json().to_string()).unwrap();
            let mut save = |r: &PayRecord| std::fs::write(&state, r.to_json().to_string()).map_err(|e| e.to_string());
            let out = transfer_and_relay(&mut HttpWallet(url.clone()), &mut rec, "addr", 5, &mut save);
            killer.join().unwrap();
            assert!(matches!(out, Err(PayError::Uncertain(_))), "{hang}: {out:?}");
            // After a "restart": what is on disk is uncertain, never payable.
            let mut back = PayRecord::from_json(&serde_json::from_str(&std::fs::read_to_string(&state).unwrap()).unwrap());
            back.on_restart();
            assert_eq!(back.state, PayState::Uncertain, "{hang}");
            assert_eq!(back.txid.is_some(), want_txid, "{hang}");
            assert_eq!(back.check_pay(), Err(REFUSED_OPEN));
            // A new wallet RPC on the same folder settles it.
            let _ = std::fs::remove_file(dir.join(hang));
            let mut again = FakeWallet::start(&dir, port);
            assert_eq!(resolve(&mut HttpWallet(again.url()), &mut back), resolved, "{hang}");
            assert_eq!(again.calls().iter().filter(|c| *c == "transfer").count(), 1, "{hang}: paid once");
            again.kill();
            drop(fake);
            let _ = std::fs::remove_dir_all(&dir);
            assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_err(), "nothing listens on {port}");
        }
    }
}
