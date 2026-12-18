//! One agreement as the pilot tracks it: what it has learnt from the
//! coordinator's answers, the observers' replies, the pilot's own chain
//! reads and the package re-check, and how that becomes the agreement's
//! entry in state.
//!
//! The coordinator's data folder is the source of truth for which
//! agreements exist and what they fix (amount, K); `pilot-state.json` keeps
//! only what the pilot itself learnt and needs after a restart (who paid,
//! the payment's txid, alerts, the closing). Nothing here is secret, and no
//! address is ever stored: `pay` and `reveal_payment` take it from
//! `xmr-coordinator address` when needed and forget it (create step 5);
//! nothing here reads the coordinator's record for it.
//!
//! Protocol 2 adds, per agreement: the consumer agreement's LEZ step
//! (`lez.agreement`), `lez_agreement_checked` (create step 4 passed), and
//! the payment record with its durable `pay_intent` (`payment.rs`), which
//! is written here before any transfer.
//!
//! P08 adds the LEZ steps the relayer runs (`lez.publish`, `lez.consume`,
//! `lez.read_at_height`), the reorg and equivocation marks with the pause,
//! and [`StateFileStore`], which keeps setup progress and pause records in
//! the same `pilot-state.json`. [`save_state`] keeps every key it does not
//! write (the stagenet sequencer record, setup progress, pause records).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

use serde_json::{json, Value};
use xmr_attest_protocol::{Policy, Registry};
use xmr_pilot_json::Agreement;

use crate::lanes::Op;
use crate::layout::{Layout, ModeDir, OBSERVERS};
use crate::lez_setup::{PauseRecord, SetupProgress, SetupStore};
use crate::package;
use crate::payment::PayRecord;
use crate::protocol::{format_xmr, Mode};
use crate::state::{
    observer_ids, ActView, AgreementExtra, AgreementView, Alert, LezAgreementStep, LezStage, LezStep, Marks, ObserverReply, Package,
    PauseMark, Stage,
};
use crate::util::{read_json, scrub, write_json_atomic};
use crate::wording;

/// Who paid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaidBy {
    Payer,
    Funder,
    /// Revealed for another wallet; the pilot learns the txid from the
    /// coordinator's candidate.
    External,
}

impl PaidBy {
    fn name(self) -> &'static str {
        match self {
            PaidBy::Payer => "payer",
            PaidBy::Funder => "funder",
            PaidBy::External => "external",
        }
    }
    fn parse(s: &str) -> Option<PaidBy> {
        match s {
            "payer" => Some(PaidBy::Payer),
            "funder" => Some(PaidBy::Funder),
            "external" => Some(PaidBy::External),
            _ => None,
        }
    }
}

/// Which request an observer's "ok" answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Context {
    Bootstrap,
    Candidate,
    Attest,
    Close,
}

/// One observer's latest answer about this agreement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot {
    /// As the coordinator words it: "ok", "signed", "retryable Shallow",
    /// "rejected WrongAmount", "unreachable", "closed".
    pub reply: String,
    /// The observer's own detail, used only to read a `Shallow` count.
    pub detail: Option<String>,
    pub context: Context,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Agr {
    pub id: String,
    pub amount_atomic: u64,
    pub created_at: u64,
    pub k: u32,
    pub stage: Stage,
    pub detail: String,
    pub txid: Option<String>,
    pub output_index: Option<u32>,
    /// The candidate is posted: at least [`crate::layout::THRESHOLD`] observers of
    /// [`Agr::observers_in`] stored it (design D3, draft 2; 0.2.0: all five).
    pub candidate_posted: bool,
    /// The observers that accepted the bootstrap (design D3): later oks
    /// merge in until the candidate is posted. `None` is a 0.2.0 record,
    /// which reached `bootstrapped` only with all five, so it means all
    /// five; an empty set means nobody has accepted it yet.
    pub observers_in: Option<BTreeSet<String>>,
    /// The observers that refused the bootstrap in a later pass (design
    /// section 17, V1): left out of [`Agr::observers_in`] and never asked
    /// again for this agreement, which carries on without them.
    pub refused_later: BTreeSet<String>,
    /// When a later bootstrap pass last ran (not persisted).
    pub last_merge: Option<Instant>,
    pub paid_by: Option<PaidBy>,
    pub confirmations: u64,
    pub slots: BTreeMap<String, Slot>,
    pub package: Option<Package>,
    pub alerts: Vec<Alert>,
    pub closing: bool,
    pub closed_by: BTreeSet<String>,
    /// A pay is running (not persisted).
    pub busy: bool,
    /// Not before this (not persisted).
    pub next_try: Option<Instant>,
    /// When the attested agreement's observers were last asked (not
    /// persisted).
    pub last_watch: Option<Instant>,
    /// `lez.agreement`: create step 3's consumer agreement on LEZ.
    pub lez_agreement: LezAgreementStep,
    /// Create step 4 passed: `lez-agreement.json` names this mode's
    /// deployment and the `AGR` record's creation height.
    pub lez_agreement_checked: bool,
    /// Exit-1 `error` tries of create step 3 so far.
    pub create_tries: u32,
    /// Create step 3 waits for a poll to find the sequencer `ok` (not
    /// persisted: a restart checks the sequencer anyway).
    pub wait_sequencer: bool,
    /// The payment: once-only state, the hash, the durable intent.
    pub pay: PayRecord,
    /// The SUSPECT_REORG and equivocation marks (permanent) and the
    /// once-only pause (`APP` section 4).
    pub marks: Marks,
    /// `lez.publish` and `lez.consume`: the relayer steps as last applied.
    /// `tx`, `block` and `fee` are kept from the run that sent them.
    pub lez_publish: LezStep,
    pub lez_consume: LezStep,
    /// `lez.read_at_height`: the LEZ height of the last good `status` read.
    pub lez_read_at_height: Option<u64>,
}

impl Agr {
    pub fn new(id: &str, amount_atomic: u64, created_at: u64, k: u32) -> Agr {
        Agr {
            id: id.to_string(),
            amount_atomic,
            created_at,
            k,
            stage: Stage::Created,
            detail: "asking the five observers to accept the agreement".into(),
            txid: None,
            output_index: None,
            candidate_posted: false,
            observers_in: Some(BTreeSet::new()),
            refused_later: BTreeSet::new(),
            last_merge: None,
            paid_by: None,
            confirmations: 0,
            slots: BTreeMap::new(),
            package: None,
            alerts: Vec::new(),
            closing: false,
            closed_by: BTreeSet::new(),
            busy: false,
            next_try: None,
            last_watch: None,
            lez_agreement: LezAgreementStep::default(),
            lez_agreement_checked: false,
            create_tries: 0,
            wait_sequencer: false,
            pay: PayRecord::default(),
            marks: Marks::default(),
            lez_publish: LezStep::not_submitted(wording::NOT_PUBLISHED),
            lez_consume: LezStep::not_submitted(wording::NOT_CONSUMED),
            lez_read_at_height: None,
        }
    }

    /// The relayer step of `op`.
    pub fn lez_step(&self, op: Op) -> &LezStep {
        match op {
            Op::Publish => &self.lez_publish,
            Op::Consume => &self.lez_consume,
        }
    }

    pub fn lez_step_mut(&mut self, op: Op) -> &mut LezStep {
        match op {
            Op::Publish => &mut self.lez_publish,
            Op::Consume => &mut self.lez_consume,
        }
    }

    /// `package.statement_hash`, only when the package passed the pilot's
    /// own re-check.
    pub fn verified_hash(&self) -> Option<&str> {
        self.package.as_ref().filter(|p| p.verified).map(|p| p.statement_hash.as_str())
    }

    /// A LEZ relayer step is running or open: `status` reads it at each new
    /// block (`APP` 4, "Polling LEZ"). Failed and closed agreements are final.
    pub fn lez_open(&self) -> bool {
        if matches!(self.stage, Stage::Failed | Stage::Closed) {
            return false;
        }
        [&self.lez_publish, &self.lez_consume].iter().any(|s| s.running || s.stage.is_open())
    }

    /// The consumer agreement read back from LEZ (`applied` or
    /// `already_applied`).
    pub fn lez_agreement_ok(&self) -> bool {
        matches!(self.lez_agreement.stage, LezStage::Applied | LezStage::AlreadyApplied)
    }

    /// The parts of this agreement's state that protocol 2 adds and the
    /// create and pay code own: `pay` and `lez.agreement`. Marks, publish
    /// and consume keep their defaults here (P08 fills them).
    pub fn extra(&self) -> AgreementExtra {
        let mut x = AgreementExtra::default();
        x.pay = self.pay.view();
        x.marks = self.marks.clone();
        x.lez.agreement = self.lez_agreement.clone();
        x.lez.read_at_height = self.lez_read_at_height;
        x.lez.publish = self.lez_publish.clone();
        x.lez.consume = self.lez_consume.clone();
        x
    }

    pub fn short_id(&self) -> &str {
        &self.id[..8.min(self.id.len())]
    }

    /// Add `alert` unless the same text is there already.
    pub fn alert(&mut self, alert: Alert) -> bool {
        if self.alerts.iter().any(|a| a.text == alert.text) {
            return false;
        }
        self.alerts.push(alert);
        true
    }

    pub fn set(&mut self, stage: Stage, detail: impl Into<String>) {
        self.stage = stage;
        self.detail = scrub(&detail.into());
    }

    /// The observers that took the agreement (design D3): all five for a
    /// 0.2.0 record.
    pub fn taken_by(&self) -> BTreeSet<String> {
        match &self.observers_in {
            Some(s) => s.clone(),
            None => observer_ids().into_iter().collect(),
        }
    }

    /// The observers the LEZ gate asks before a publish or consume (design
    /// section 17, N1): those of [`Agr::observers_in`]; all five for a 0.2.0
    /// record, and while nobody has taken the agreement.
    pub fn gate_set(&self) -> BTreeSet<String> {
        match &self.observers_in {
            Some(s) if !s.is_empty() => s.clone(),
            _ => observer_ids().into_iter().collect(),
        }
    }

    /// Observer `id` did not take the agreement, which others did: it is
    /// never asked about the payment, and its replies raise no alert
    /// (design D3). Nobody is outside while nobody has taken it.
    pub fn outside(&self, id: &str) -> bool {
        matches!(&self.observers_in, Some(s) if !s.is_empty() && !s.contains(id))
    }

    /// A later bootstrap pass may still add observers (design D3): the
    /// bootstrap is done, the candidate not posted yet, and some observer
    /// neither took it nor refused a later pass (section 17).
    pub fn takes_more(&self) -> bool {
        !self.closing
            && self.observers_in.as_ref().is_some_and(|s| s.len() + self.refused_later.difference(s).count() < OBSERVERS)
            && match self.stage {
                Stage::Bootstrapped | Stage::WaitingPayment | Stage::InPool => true,
                Stage::Confirming => !self.candidate_posted,
                _ => false,
            }
    }

    /// Merge the oks of a bootstrap pass into [`Agr::observers_in`]
    /// (design D3): once in, an observer stays in. A 0.2.0 record (all
    /// five) is unchanged.
    pub fn merge_bootstrap(&mut self, results: &[(String, String)]) {
        if let Some(s) = &mut self.observers_in {
            let refused = &self.refused_later;
            s.extend(
                results.iter().filter(|(id, r)| r == "ok" && observer_ids().contains(id) && !refused.contains(id)).map(|(id, _)| id.clone()),
            );
        }
    }

    /// Record replies (`[(observer, reply)]`) that answered `context`;
    /// returns the red alerts that are new.
    pub fn apply_replies(&mut self, replies: &[(String, String)], context: Context) -> Vec<Alert> {
        // D3: about the payment and the close, only the observers that took
        // the agreement count; another's reply is not shown and raises no
        // alert.
        let replies: Vec<(String, String)> =
            replies.iter().filter(|(id, _)| context == Context::Bootstrap || !self.outside(id)).cloned().collect();
        let mut new = Vec::new();
        for (id, reply) in &replies {
            let reply = normalize(reply);
            self.slots.insert(id.clone(), Slot { reply, detail: None, context });
        }
        for (id, _) in &replies {
            if let Some(alert) = self.words(id).alert {
                if self.alert(alert.clone()) {
                    new.push(alert);
                }
            }
        }
        new
    }

    /// Record `show`'s per-observer views; returns the red alerts that are
    /// new.
    pub fn apply_show(&mut self, views: &[(String, crate::coordinator::ShowView)]) -> Vec<Alert> {
        let mut new = Vec::new();
        let views: Vec<&(String, crate::coordinator::ShowView)> = views.iter().filter(|(id, _)| !self.outside(id)).collect();
        for (id, v) in views {
            if v.suspect {
                let a = wording::suspect_alert(id);
                if self.alert(a.clone()) {
                    new.push(a);
                }
            }
            if let Some(reply) = &v.reply {
                // A view without an answer about the payment keeps what the
                // observer said to the bootstrap or the candidate.
                let context = if v.closed { Context::Close } else { Context::Attest };
                self.slots.insert(id.clone(), Slot { reply: normalize(reply), detail: v.detail.clone(), context });
                if let Some(alert) = self.words(id).alert {
                    if self.alert(alert.clone()) {
                        new.push(alert);
                    }
                }
            }
        }
        new
    }

    /// Words for observer `id`.
    pub fn words(&self, id: &str) -> wording::Words {
        let plain = |s: String| wording::Words { friendly: s, alert: None };
        if self.outside(id) && !matches!(self.slots.get(id), Some(s) if s.context == Context::Close || s.reply.starts_with("rejected ")) {
            return plain(if self.takes_more() { wording::NOT_TAKEN_YET } else { wording::NOT_IN_AGREEMENT }.into());
        }
        let Some(slot) = self.slots.get(id) else {
            return plain(
                match self.stage {
                    Stage::Created => "not asked yet",
                    Stage::Closed => "closed this agreement",
                    _ => "has not answered yet",
                }
                .into(),
            );
        };
        match slot.reply.as_str() {
            "ok" => plain(match (slot.context, self.stage) {
                (Context::Close, _) => "closed this agreement".into(),
                (_, Stage::Created) => "has the agreement".into(),
                (_, Stage::Bootstrapped | Stage::WaitingPayment) => "has the agreement; waiting for the payment".into(),
                (_, Stage::InPool) => wording::WAITING_MINED.into(),
                (_, Stage::Confirming) => format!("has the payment; checks it at {} confirmations", self.k),
                (_, Stage::Attesting) => "checking the payment".into(),
                (_, Stage::Attested) => "not needed: enough observers signed".into(),
                (_, Stage::Failed | Stage::Closed) => "has the agreement".into(),
            }),
            "closed" => plain("closed this agreement".into()),
            r => wording::reply_words(id, r, slot.detail.as_deref(), self.confirmations, self.k),
        }
    }

    pub fn view(&self) -> AgreementView {
        let observers = observer_ids()
            .into_iter()
            .map(|id| {
                let w = self.words(&id);
                let reply = self.slots.get(&id).map(|s| s.reply.clone());
                ObserverReply { id, reply, friendly: w.friendly }
            })
            .collect();
        AgreementView {
            agreement_id: self.id.clone(),
            amount_atomic: self.amount_atomic,
            created_at: self.created_at,
            stage: self.stage,
            detail: self.detail.clone(),
            txid: self.txid.clone(),
            confirmations: self.confirmations,
            k: self.k,
            observers,
            package: self.package.clone(),
            alerts: self.alerts.clone(),
        }
    }

    /// What `pilot-state.json` keeps.
    pub fn to_persist(&self) -> Value {
        json!({
            "agreement_id": self.id,
            "amount_atomic": self.amount_atomic.to_string(),
            "created_at": self.created_at,
            "k": self.k,
            "stage": self.stage.name(),
            "detail": self.detail,
            "txid": self.txid,
            "output_index": self.output_index,
            "candidate_posted": self.candidate_posted,
            "observers_in": self.observers_in,
            "refused_later": self.refused_later,
            "paid_by": self.paid_by.map(PaidBy::name),
            "confirmations": self.confirmations,
            "package": self.package.as_ref().map(Package::to_json),
            "alerts": self.alerts.iter().map(Alert::to_json).collect::<Vec<_>>(),
            "closing": self.closing,
            "closed_by": self.closed_by,
            "replies": self.slots.iter().map(|(id, s)| (id.clone(), json!(s.reply))).collect::<serde_json::Map<_, _>>(),
            "lez_agreement": {
                "stage": self.lez_agreement.stage.name(),
                "code": self.lez_agreement.code,
                "code_name": self.lez_agreement.code_name,
                "block": self.lez_agreement.block.map(|b| b.to_string()),
                "created_at_lez_height": self.lez_agreement.created_at_lez_height.map(|b| b.to_string()),
            },
            "lez_agreement_checked": self.lez_agreement_checked,
            "create_tries": self.create_tries,
            "pay": self.pay.to_json(),
            "marks": self.marks.to_json(),
            "lez": {
                "read_at_height": self.lez_read_at_height.map(|h| h.to_string()),
                "publish": self.lez_publish.to_json(true),
                "consume": self.lez_consume.to_json(true),
            },
        })
    }

    pub fn from_persist(v: &Value) -> Option<Agr> {
        let id = v["agreement_id"].as_str().filter(|s| xmr_attest_protocol::hex::decode32(s).is_ok())?;
        let amount = xmr_pilot_json::strict_json::dec_u64(v["amount_atomic"].as_str()?)?;
        let mut a = Agr::new(id, amount, v["created_at"].as_u64()?, u32::try_from(v["k"].as_u64()?).ok()?);
        a.stage = Stage::parse(v["stage"].as_str()?)?;
        a.detail = scrub(v["detail"].as_str().unwrap_or(""));
        a.txid = v["txid"].as_str().filter(|s| xmr_attest_protocol::hex::decode32(s).is_ok()).map(str::to_string);
        a.output_index = v["output_index"].as_u64().and_then(|i| u32::try_from(i).ok());
        a.candidate_posted = v["candidate_posted"].as_bool().unwrap_or(false);
        // D3: absent (a 0.2.0 record) means all five once bootstrapped;
        // a 0.2.0 record still being set up has nobody counted yet (the
        // coordinator's merged answers fill it at reconcile).
        a.observers_in = match v.get("observers_in") {
            None | Some(Value::Null) if a.stage == Stage::Created => Some(BTreeSet::new()),
            None | Some(Value::Null) => None,
            Some(l) => Some(
                l.as_array()?.iter().map(|o| o.as_str().filter(|o| observer_ids().iter().any(|x| x == o)).map(str::to_string)).collect::<Option<_>>()?,
            ),
        };
        // Section 17 (V1): absent in 0.2.0 and early 0.2.1 records.
        a.refused_later = v["refused_later"]
            .as_array()
            .map(|l| l.iter().filter_map(|o| o.as_str().filter(|o| observer_ids().iter().any(|x| x == o)).map(str::to_string)).collect())
            .unwrap_or_default();
        a.paid_by = v["paid_by"].as_str().and_then(PaidBy::parse);
        a.confirmations = v["confirmations"].as_u64().unwrap_or(0);
        a.package = Package::from_json(&v["package"]);
        a.alerts = v["alerts"].as_array().map(|l| l.iter().filter_map(Alert::from_json).collect()).unwrap_or_default();
        a.closing = v["closing"].as_bool().unwrap_or(false);
        a.closed_by =
            v["closed_by"].as_array().map(|l| l.iter().filter_map(|s| s.as_str().map(str::to_string)).collect()).unwrap_or_default();
        let la = &v["lez_agreement"];
        let dec = |x: &Value| x.as_str().and_then(xmr_pilot_json::strict_json::dec_u64);
        a.lez_agreement = LezAgreementStep {
            stage: la["stage"].as_str().and_then(LezStage::parse).unwrap_or(LezStage::NotSubmitted),
            code: la["code"].as_u64().and_then(|c| u8::try_from(c).ok()),
            code_name: la["code_name"].as_str().filter(|c| wording::is_code_name(c)).map(str::to_string),
            block: dec(&la["block"]),
            created_at_lez_height: dec(&la["created_at_lez_height"]),
        };
        // The check counts only with the readback it checked against.
        a.lez_agreement_checked = v["lez_agreement_checked"].as_bool().unwrap_or(false) && a.lez_agreement_ok();
        a.create_tries = v["create_tries"].as_u64().and_then(|t| u32::try_from(t).ok()).unwrap_or(0);
        a.pay = PayRecord::from_json(&v["pay"]);
        a.marks = marks_from_json(&v["marks"]);
        a.lez_read_at_height = dec(&v["lez"]["read_at_height"]);
        if let Some(st) = step_from_json(&v["lez"]["publish"], LezStep::not_submitted(wording::NOT_PUBLISHED), false) {
            a.lez_publish = st;
        }
        if let Some(st) = step_from_json(&v["lez"]["consume"], LezStep::not_submitted(wording::NOT_CONSUMED), true) {
            a.lez_consume = st;
        }
        if let Some(m) = v["replies"].as_object() {
            for (oid, r) in m {
                if let Some(r) = r.as_str() {
                    let context = if a.closed_by.contains(oid) { Context::Close } else { Context::Attest };
                    a.slots.insert(oid.clone(), Slot { reply: normalize(r), detail: None, context });
                }
            }
        }
        Some(a)
    }
}

fn pause_mark(s: &str) -> Option<PauseMark> {
    [PauseMark::None, PauseMark::Requested, PauseMark::Applied, PauseMark::Failed].into_iter().find(|m| m.name() == s)
}

fn marks_from_json(v: &Value) -> Marks {
    Marks {
        suspect_reorg: v["suspect_reorg"].as_bool().unwrap_or(false),
        equivocation: v["equivocation"].as_bool().unwrap_or(false),
        pause: v["pause"].as_str().and_then(pause_mark).unwrap_or_default(),
    }
}

fn hex64_of(v: &Value) -> Option<String> {
    v.as_str().filter(|s| xmr_attest_protocol::hex::decode32(s).is_ok() && s.bytes().all(|b| !b.is_ascii_uppercase())).map(str::to_string)
}

fn act_from_json(v: &Value) -> Option<ActView> {
    Some(ActView {
        action_reference: hex64_of(&v["action_reference"])?,
        beneficiary: v["beneficiary"]
            .as_str()
            .filter(|b| (32..=44).contains(&b.len()) && b.chars().all(|c| c.is_ascii_alphanumeric()))?
            .to_string(),
        statement_hash: hex64_of(&v["statement_hash"])?,
        completed_at_lez_height: v["completed_at_lez_height"].as_str().and_then(xmr_pilot_json::strict_json::dec_u64)?,
    })
}

/// A relayer step as `LezStep::to_json` wrote it. Nothing runs after a
/// restart, so `running` is false.
fn step_from_json(v: &Value, default: LezStep, with_act: bool) -> Option<LezStep> {
    let dec = |x: &Value| x.as_str().and_then(xmr_pilot_json::strict_json::dec_u64);
    let stage = v["stage"].as_str().and_then(LezStage::parse)?;
    Some(LezStep {
        stage,
        shown_as: v["shown_as"].as_str().map(scrub).unwrap_or(default.shown_as),
        code: v["code"].as_u64().and_then(|c| u8::try_from(c).ok()),
        code_name: v["code_name"].as_str().filter(|c| wording::is_code_name(c)).map(str::to_string),
        tx: hex64_of(&v["tx"]),
        block: dec(&v["block"]),
        depth: dec(&v["depth"]),
        fee: dec(&v["fee"]),
        resends: v["resends"].as_u64().and_then(|r| u32::try_from(r).ok()).unwrap_or(0),
        can_send: v["can_send"].as_bool().unwrap_or(default.can_send),
        running: false,
        act: if with_act { act_from_json(&v["act"]) } else { None },
    })
}

/// The coordinator's reply strings, without anything that could carry a
/// path or another detail ("unreachable <error>" becomes "unreachable").
pub fn normalize(reply: &str) -> String {
    if reply.starts_with("unreachable") {
        return "unreachable".into();
    }
    if reply.starts_with("signed,") {
        return "signed, but the signature does not verify".into();
    }
    let mut parts = reply.split(' ');
    match (parts.next(), parts.next()) {
        (Some(s @ ("retryable" | "rejected")), Some(r)) if r.bytes().all(|b| b.is_ascii_alphanumeric()) && r.len() <= 40 => {
            format!("{s} {r}")
        }
        (Some(s @ ("ok" | "signed" | "closed")), None) => s.to_string(),
        _ => "unexpected reply".into(),
    }
}

/// What the coordinator's record of an agreement says.
#[derive(Debug, Clone)]
pub struct CoordRecord {
    pub agreement: Agreement,
    pub created_at: u64,
    pub accepted: usize,
    /// The observers whose bootstrap answer on record is "ok" (the
    /// coordinator merges them across passes, design D3).
    pub bootstrap_ok: BTreeSet<String>,
    /// (txid, output_index)
    pub candidate: Option<(String, u32)>,
    pub attestation: bool,
}

impl CoordRecord {
    pub fn read(md: &ModeDir, id: &str) -> Result<CoordRecord, String> {
        let dir = md.coordinator_dir().join("agreements").join(id);
        let rec = read_json(&dir.join("agreement.json"))?;
        let agreement = Agreement::from_json(&rec["agreement"]).map_err(|e| e.0)?;
        let bootstrap_ok: BTreeSet<String> = rec["bootstrap"]
            .as_object()
            .map(|m| m.iter().filter(|(k, v)| v.as_str() == Some("ok") && observer_ids().contains(k)).map(|(k, _)| k.clone()).collect())
            .unwrap_or_default();
        let accepted = bootstrap_ok.len();
        let candidate = match (rec["candidate"]["txid"].as_str(), rec["candidate"]["output_index"].as_str()) {
            (Some(t), Some(i)) => xmr_pilot_json::strict_json::dec_u64(i).and_then(|i| u32::try_from(i).ok()).map(|i| (t.to_string(), i)),
            _ => None,
        };
        Ok(CoordRecord {
            agreement,
            created_at: rec["created_at"].as_u64().unwrap_or(0),
            accepted,
            bootstrap_ok,
            candidate,
            attestation: dir.join("attestation.json").exists(),
        })
    }
}

pub fn policy(mode: Mode) -> Policy {
    match mode {
        Mode::Dev => Policy::Development,
        Mode::Stagenet => Policy::StageA,
    }
}

/// Re-check the agreement's package, if the coordinator wrote one.
pub fn recheck_package(md: &ModeDir, id: &str, registry: &Registry, agreement: &Agreement) -> Option<Result<Package, String>> {
    let path = md.coordinator_dir().join("agreements").join(id).join("attestation.json");
    if !path.exists() {
        return None;
    }
    Some(
        read_json(&path)
            .map_err(|_| "the package cannot be read".to_string())
            .and_then(|pkg| package::recheck(&pkg, registry, agreement, policy(md.mode))),
    )
}

/// The statement hash a package names, for a package that failed the
/// re-check (shown with `verified: false`).
pub fn package_hash(md: &ModeDir, id: &str) -> Option<String> {
    let path = md.coordinator_dir().join("agreements").join(id).join("attestation.json");
    read_json(&path).ok()?["statement_hash"].as_str().filter(|h| xmr_attest_protocol::hex::decode32(h).is_ok()).map(str::to_string)
}

/// Everything persisted for one mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Persisted {
    pub auto_mine: bool,
    pub agreements: Vec<Agr>,
}

pub const STATE_FORMAT: &str = "xmr-pilot-state/v1";

/// One writer of `pilot-state.json` at a time in this process: the
/// agreements ([`save_state`]) and [`StateFileStore`] each rewrite only
/// their own keys.
static STATE_FILE: Mutex<()> = Mutex::new(());

/// The file's object as it is now, or an empty one when there is no file.
///
/// fix-pilot (review-pilot H1): fail closed. A file that exists but cannot
/// be read, is not a JSON object, has another `format`, or holds an
/// agreement entry this build cannot parse is an error: it is never read
/// as "no agreements" and never overwritten, since it may hold a payment
/// intent, a reveal, a pause record or the stagenet sequencer record.
fn current_state(path: &Path) -> Result<Value, String> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(json!({})),
        Err(e) => return Err(format!("pilot-state.json cannot be read ({e}); it is kept as it is")),
    };
    let v: Value = serde_json::from_slice(&bytes).map_err(|e| format!("pilot-state.json is not valid JSON ({e}); it is kept as it is"))?;
    if !v.is_object() {
        return Err("pilot-state.json is not a JSON object; it is kept as it is".into());
    }
    match v["format"].as_str() {
        // A file only the sequencer record or the setup store has written
        // so far may have no format yet.
        None if v.get("format").is_none() => {}
        Some(STATE_FORMAT) => {}
        _ => return Err(format!("pilot-state.json has a format other than {STATE_FORMAT}; it is kept as it is")),
    }
    if let Some(l) = v.get("agreements") {
        let Some(l) = l.as_array() else { return Err("pilot-state.json's agreements are not a list; it is kept as it is".into()) };
        if let Some(bad) = l.iter().position(|e| Agr::from_persist(e).is_none()) {
            return Err(format!("pilot-state.json holds an agreement entry ({}) this build cannot read; it is kept as it is", bad + 1));
        }
    }
    Ok(v)
}

/// Read, change and write `pilot-state.json` under the one-writer lock:
/// for the keys other modules own (the stagenet sequencer record). Refused,
/// writing nothing, when the file cannot be read (see [`current_state`]).
pub fn update_state_file(path: &Path, f: impl FnOnce(&mut serde_json::Map<String, Value>) -> bool) -> Result<(), String> {
    let _one = STATE_FILE.lock().unwrap_or_else(|e| e.into_inner());
    let mut v = current_state(path)?;
    let Some(obj) = v.as_object_mut() else { return Err("pilot-state.json is not an object".into()) };
    if !f(obj) {
        return Ok(());
    }
    write_json_atomic(path, &v)
}

/// Writes the mode's agreements and auto-mine setting. Every other key of
/// the file (`lez_sequencer`, `lez_setup`, `lez_pauses`) is kept.
pub fn save_state(md: &ModeDir, auto_mine: bool, agreements: &BTreeMap<String, Agr>) -> Result<(), String> {
    let _one = STATE_FILE.lock().unwrap_or_else(|e| e.into_inner());
    let mut v = current_state(&md.state_file())?;
    v["format"] = json!(STATE_FORMAT);
    v["mode"] = json!(md.mode.name());
    v["auto_mine"] = json!(auto_mine);
    v["agreements"] = json!(agreements.values().map(Agr::to_persist).collect::<Vec<_>>());
    write_json_atomic(&md.state_file(), &v)
}

/// [`SetupStore`] on the modes' `pilot-state.json` (P05's store trait):
/// `lez_setup` holds a mode's setup progress, `lez_pauses` the current
/// mode's pause records. Each save is written atomically before it returns.
#[derive(Debug, Clone)]
pub struct StateFileStore {
    pub dev: PathBuf,
    pub stagenet: PathBuf,
    /// The mode whose file holds the pause records.
    pub mode: Mode,
}

impl StateFileStore {
    pub fn new(layout: &Layout, mode: Mode) -> StateFileStore {
        StateFileStore { dev: layout.mode(Mode::Dev).state_file(), stagenet: layout.mode(Mode::Stagenet).state_file(), mode }
    }

    fn file(&self, mode: Mode) -> &Path {
        match mode {
            Mode::Dev => &self.dev,
            Mode::Stagenet => &self.stagenet,
        }
    }

    fn read(&self, mode: Mode) -> Result<Value, String> {
        let _one = STATE_FILE.lock().unwrap_or_else(|e| e.into_inner());
        current_state(self.file(mode))
    }

    fn update(&self, mode: Mode, f: impl FnOnce(&mut Value)) -> Result<(), String> {
        let _one = STATE_FILE.lock().unwrap_or_else(|e| e.into_inner());
        let path = self.file(mode);
        if !path.parent().is_some_and(Path::is_dir) {
            return Err("the mode's data folder does not exist".into());
        }
        let mut v = current_state(path)?;
        if v["format"].is_null() {
            v["format"] = json!(STATE_FORMAT);
            v["mode"] = json!(mode.name());
        }
        f(&mut v);
        write_json_atomic(path, &v)
    }
}

impl SetupStore for StateFileStore {
    fn setup_progress(&self, mode: Mode) -> Result<SetupProgress, String> {
        let v = self.read(mode)?;
        Ok(SetupProgress::from_json(&v["lez_setup"]).unwrap_or_default())
    }

    fn save_setup_progress(&self, mode: Mode, progress: &SetupProgress) -> Result<(), String> {
        self.update(mode, |v| v["lez_setup"] = progress.to_json())
    }

    fn pause_record(&self, agreement_id: &str) -> Result<Option<PauseRecord>, String> {
        Ok(self.pause_records()?.into_iter().find(|r| r.agreement_id == agreement_id))
    }

    fn save_pause_record(&self, record: &PauseRecord) -> Result<(), String> {
        self.update(self.mode, |v| {
            let mut list: Vec<Value> = v["lez_pauses"]
                .as_array()
                .map(|l| l.iter().filter(|r| r["agreement_id"].as_str() != Some(record.agreement_id.as_str())).cloned().collect())
                .unwrap_or_default();
            list.push(record.to_json());
            v["lez_pauses"] = Value::Array(list);
        })
    }

    fn pause_records(&self) -> Result<Vec<PauseRecord>, String> {
        let v = self.read(self.mode)?;
        Ok(v["lez_pauses"].as_array().map(|l| l.iter().filter_map(PauseRecord::from_json).collect()).unwrap_or_default())
    }
}

/// The mode's persisted agreements; none when there is no file. An error
/// (fail closed, review-pilot H1) when the file cannot be read in full.
pub fn read_state(path: &Path) -> Result<Persisted, String> {
    let v = {
        let _one = STATE_FILE.lock().unwrap_or_else(|e| e.into_inner());
        current_state(path)?
    };
    Ok(Persisted {
        auto_mine: v["auto_mine"].as_bool().unwrap_or(true),
        agreements: v["agreements"].as_array().map(|l| l.iter().filter_map(Agr::from_persist).collect()).unwrap_or_default(),
    })
}

/// The mode's agreements after a start or a mode switch: the coordinator's
/// records, with what `pilot-state.json` adds. An agreement the coordinator
/// has but the pilot does not know (a crash right after `create`) is
/// adopted; one the pilot knows but the coordinator does not is dropped.
/// A package is re-checked whenever it is loaded.
///
/// An error, with nothing adopted, when `pilot-state.json` cannot be read
/// in full (review-pilot H1): an agreement adopted from the coordinator's
/// record would lose its payment record and become payable again.
pub fn reconcile(md: &ModeDir, registry: Option<&Registry>) -> Result<(bool, BTreeMap<String, Agr>), String> {
    let persisted = read_state(&md.state_file())?;
    let mut known: BTreeMap<String, Agr> = persisted.agreements.into_iter().map(|a| (a.id.clone(), a)).collect();
    let mut out = BTreeMap::new();
    let dir = md.coordinator_dir().join("agreements");
    let ids: Vec<String> = std::fs::read_dir(&dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| xmr_attest_protocol::hex::decode32(n).is_ok())
                .collect()
        })
        .unwrap_or_default();
    for id in ids {
        let Ok(rec) = CoordRecord::read(md, &id) else { continue };
        // An adopted agreement (a crash right after `create`) starts the
        // create order again at step 3: a rerun of create-agreement finds
        // `AGR` and sends nothing, and step 4 is checked again before
        // anything else, even if the observers already accepted it.
        let mut a = known
            .remove(&id)
            .unwrap_or_else(|| Agr::new(&id, rec.agreement.amount_atomic, rec.created_at, rec.agreement.confirmations_required));
        let _ = rec.accepted;
        // D3: the coordinator's merged bootstrap answers (a crash between
        // its pass and the pilot's save loses none). A 0.2.0 record keeps
        // its "all five".
        if let Some(s) = &mut a.observers_in {
            s.extend(rec.bootstrap_ok.iter().cloned());
        }
        // An intent without an outcome is uncertain after a restart: it is
        // never paid again until get_transfers settles it (`Payments` 3).
        if a.pay.on_restart() {
            a.detail = "payment uncertain: the pilot stopped during the payment; checking the wallet".into();
        }
        a.amount_atomic = rec.agreement.amount_atomic;
        a.k = rec.agreement.confirmations_required;
        if let Some((t, i)) = &rec.candidate {
            a.txid = Some(t.clone());
            a.output_index = Some(*i);
            if a.stage < Stage::Confirming {
                a.set(Stage::Confirming, "the payment is mined; counting confirmations");
            }
        }
        if rec.attestation && a.stage != Stage::Closed {
            match registry.map(|r| recheck_package(md, &id, r, &rec.agreement)) {
                Some(Some(Ok(p))) => {
                    a.package = Some(p);
                    if a.stage != Stage::Failed {
                        a.set(Stage::Attested, attested_detail(a.package.as_ref()));
                    }
                }
                Some(Some(Err(e))) => {
                    a.package =
                        package_hash(md, &id).map(|h| Package { statement_hash: h, approvals: 0, verified: false, observers: vec![] });
                    a.alert(Alert::error(format!("The package failed the pilot's own re-check: {e}")));
                    a.set(Stage::Failed, "the package failed the pilot's own re-check");
                }
                _ => {}
            }
        }
        out.insert(id, a);
    }
    // The pause records are the source of the pause mark.
    let file = {
        let _one = STATE_FILE.lock().unwrap_or_else(|e| e.into_inner());
        current_state(&md.state_file())?
    };
    for r in file["lez_pauses"].as_array().map(|l| l.iter().filter_map(PauseRecord::from_json).collect::<Vec<_>>()).unwrap_or_default() {
        if let Some(a) = out.get_mut(&r.agreement_id) {
            a.marks.pause = r.state;
        }
    }
    Ok((persisted.auto_mine, out))
}

pub fn attested_detail(p: Option<&Package>) -> String {
    match p {
        Some(p) if p.verified => format!("attested: {} observers signed one statement; pre-checked here", p.approvals),
        _ => "attested by the coordinator; not pre-checked here".into(),
    }
}

/// "Amount X XMR" for messages.
pub fn amount_words(a: &Agr) -> String {
    format!("{} XMR", format_xmr(a.amount_atomic))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coordinator::ShowView;
    use crate::protocol::Level;

    fn agr() -> Agr {
        Agr::new(&"ab".repeat(32), 1_234_567_890_123, 1_796_823_000, 10)
    }

    #[test]
    fn replies_become_words_and_alerts() {
        let mut a = agr();
        let new = a.apply_replies(
            &[
                ("observer-1".into(), "ok".into()),
                ("observer-2".into(), "retryable DaemonBehind".into()),
                ("observer-3".into(), "unreachable /Users/someone/x: refused".into()),
            ],
            Context::Bootstrap,
        );
        assert!(new.is_empty());
        let v = a.view();
        assert_eq!(v.observers.len(), 5);
        assert_eq!(v.observers[0].friendly, "has the agreement");
        assert_eq!(v.observers[1].friendly, wording::CANT_CHECK);
        // The error text of an unreachable observer is not kept.
        assert_eq!(v.observers[2].reply.as_deref(), Some("unreachable"));
        assert_eq!(v.observers[3].reply, None);
        assert_eq!(v.observers[3].friendly, "not asked yet");
        // A conflict raises one red alert, once.
        a.set(Stage::Attesting, "asking");
        let new = a.apply_replies(&[("observer-4".into(), "rejected Equivocation".into())], Context::Attest);
        assert_eq!(new.len(), 1);
        assert_eq!(new[0].level, Level::Error);
        assert!(a.apply_replies(&[("observer-4".into(), "rejected Equivocation".into())], Context::Attest).is_empty());
        assert_eq!(a.alerts.len(), 1);
    }

    #[test]
    fn show_views_and_suspect_marks() {
        let mut a = agr();
        a.set(Stage::Attested, "attested");
        let views = vec![
            ("observer-1".to_string(), ShowView { reply: Some("signed".into()), detail: None, suspect: false, closed: false }),
            (
                "observer-2".to_string(),
                ShowView {
                    reply: Some("retryable Shallow".into()),
                    detail: Some("9 of 10 confirmations".into()),
                    suspect: false,
                    closed: false,
                },
            ),
            (
                "observer-3".to_string(),
                ShowView { reply: Some("rejected SuspectReorg".into()), detail: None, suspect: true, closed: false },
            ),
            ("observer-4".to_string(), ShowView { reply: None, detail: None, suspect: false, closed: false }),
        ];
        let new = a.apply_show(&views);
        assert_eq!(new.len(), 1, "{new:?}");
        assert!(new[0].text.contains("observer-3") && new[0].text.contains("SUSPECT_REORG"));
        let v = a.view();
        assert_eq!(v.observers[1].friendly, "9 of 10 confirmations");
        assert_eq!(v.observers[2].friendly, "suspects a reorg (needs an operator)");
    }

    #[test]
    fn persistence_round_trip() {
        let mut a = agr();
        a.set(Stage::Confirming, "3 of 10 confirmations");
        a.txid = Some("cd".repeat(32));
        a.output_index = Some(1);
        a.paid_by = Some(PaidBy::Payer);
        a.confirmations = 3;
        a.apply_replies(&[("observer-1".into(), "signed".into())], Context::Attest);
        a.alert(Alert::warning("w"));
        a.closed_by.insert("observer-2".into());
        let back = Agr::from_persist(&a.to_persist()).expect("parses");
        assert_eq!(back.view(), a.view());
        assert_eq!((back.paid_by, back.output_index, back.closed_by.len()), (Some(PaidBy::Payer), Some(1), 1));
        // Nothing in the persisted form looks like a path or an address.
        let text = a.to_persist().to_string();
        assert!(!text.contains("/Users") && !text.contains("recipient_address"));
    }

    /// 0.2.1 (design D3): the observers that took the agreement, kept in
    /// pilot-state.json; a record without them (0.2.0) means all five.
    #[test]
    fn observers_in_round_trip_and_outside_observers() {
        let mut a = agr();
        assert_eq!(a.observers_in, Some(BTreeSet::new()));
        assert!(!a.outside("observer-2"), "nobody is outside before anyone took it");
        a.merge_bootstrap(&[
            ("observer-1".into(), "ok".into()),
            ("observer-2".into(), "unreachable".into()),
            ("observer-3".into(), "ok".into()),
            ("observer-4".into(), "ok".into()),
            ("observer-9".into(), "ok".into()),
        ]);
        assert_eq!(a.taken_by().into_iter().collect::<Vec<_>>(), ["observer-1", "observer-3", "observer-4"]);
        assert!(a.outside("observer-2") && a.outside("observer-5") && !a.outside("observer-1"));
        // Once in, always in.
        a.merge_bootstrap(&[("observer-1".into(), "unreachable".into()), ("observer-5".into(), "ok".into())]);
        assert_eq!(a.taken_by().len(), 4);
        let saved = a.to_persist();
        assert_eq!(saved["observers_in"], json!(["observer-1", "observer-3", "observer-4", "observer-5"]));
        assert_eq!(Agr::from_persist(&saved).unwrap().observers_in, a.observers_in);
        // 0.2.0's record: all five.
        let mut old = saved.clone();
        old.as_object_mut().unwrap().remove("observers_in");
        old["stage"] = json!("bootstrapped");
        let o = Agr::from_persist(&old).unwrap();
        assert_eq!((o.observers_in.clone(), o.taken_by().len()), (None, 5));
        // One that 0.2.0 was still setting up counts the answers anew.
        old["stage"] = json!("created");
        assert_eq!(Agr::from_persist(&old).unwrap().observers_in, Some(BTreeSet::new()));
        // A bad entry is not read.
        let mut bad = saved.clone();
        bad["observers_in"] = json!(["observer-1", "/Users/x"]);
        assert!(Agr::from_persist(&bad).is_none());
        // No alert and no reply for an observer outside the set, about the
        // payment; the bootstrap's own answers are always shown.
        let new = a.apply_replies(&[("observer-2".into(), "rejected StatementMismatch".into())], Context::Attest);
        assert!(new.is_empty() && a.alerts.is_empty() && !a.slots.contains_key("observer-2"));
        let new = a.apply_replies(&[("observer-1".into(), "rejected StatementMismatch".into())], Context::Attest);
        assert_eq!(new.len(), 1);
        a.apply_replies(&[("observer-2".into(), "rejected NotAfterTooFar".into())], Context::Bootstrap);
        a.stage = Stage::Bootstrapped;
        assert_eq!(a.words("observer-2").friendly, "refused (NotAfterTooFar)");
        assert_eq!(a.words("observer-5").friendly, "has not answered yet", "in the set: its own words");
        let mut b = agr();
        b.merge_bootstrap(&[("observer-1".into(), "ok".into()), ("observer-3".into(), "ok".into()), ("observer-4".into(), "ok".into())]);
        b.stage = Stage::Bootstrapped;
        assert_eq!(b.words("observer-2").friendly, wording::NOT_TAKEN_YET);
        b.stage = Stage::Attesting;
        assert_eq!(b.words("observer-2").friendly, wording::NOT_IN_AGREEMENT);
        let shown = b.apply_show(&[("observer-2".into(), ShowView { reply: Some("rejected SuspectReorg".into()), detail: None, suspect: true, closed: false })]);
        assert!(shown.is_empty() && b.alerts.is_empty());
    }

    #[test]
    fn normalized_replies() {
        assert_eq!(normalize("unreachable observer-1: Io: refused"), "unreachable");
        assert_eq!(normalize("retryable Shallow"), "retryable Shallow");
        assert_eq!(normalize("rejected ../../etc"), "unexpected reply");
        assert_eq!(normalize("signed, but the signature does not verify"), "signed, but the signature does not verify");
        assert_eq!(normalize("ok"), "ok");
        assert_eq!(normalize("ok please"), "unexpected reply");
    }

    fn scratch_md(name: &str) -> ModeDir {
        let root = std::env::temp_dir().join(format!("xmr-p07-agr-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        ModeDir { root, mode: Mode::Dev }
    }

    /// The coordinator's record of `a`, as `create` writes it.
    fn coordinator_record(md: &ModeDir, a: &Agr) {
        let id = xmr_attest_protocol::hex::decode32(&a.id).unwrap();
        let agreement = Agreement {
            agreement_id: id,
            app_id: "xmr-attestation-pilot-alpha".into(),
            xmr_network: xmr_attest_protocol::Network::Stagenet,
            xmr_chain_id: xmr_attest_protocol::STAGENET_GENESIS,
            recipient_commitment: [7; 32],
            amount_atomic: a.amount_atomic,
            confirmations_required: a.k,
            unlock_time_required: 0,
            observer_set_id: [0x9b; 32],
            not_after_lez_height: 100_000_000,
        };
        let dir = md.coordinator_dir().join("agreements").join(&a.id);
        std::fs::create_dir_all(&dir).unwrap();
        let rec = json!({"agreement": agreement.to_json(), "created_at": a.created_at, "bootstrap": {}, "candidate": null, "address_withheld": true});
        write_json_atomic(&dir.join("agreement.json"), &rec).unwrap();
    }

    #[test]
    fn the_pay_intent_and_the_check_are_in_pilot_state_json() {
        let md = scratch_md("intent");
        let mut a = agr();
        a.set(Stage::Bootstrapped, "ready");
        a.lez_agreement = crate::payment::tests::applied();
        a.lez_agreement_checked = true;
        a.pay.begin(&a.id.clone(), a.amount_atomic, 1_796_823_100).unwrap();
        let mut all = BTreeMap::new();
        all.insert(a.id.clone(), a.clone());
        save_state(&md, true, &all).unwrap();
        // On disk before any wallet call: the intent with agreement, amount, time.
        let v = read_json(&md.state_file()).unwrap();
        let entry = &v["agreements"][0];
        assert_eq!(entry["pay"]["state"], json!("intent"));
        assert_eq!(entry["pay"]["pay_intent"], json!({"agreement_id": a.id, "amount_atomic": "1234567890123", "at": 1_796_823_100u64}));
        assert_eq!(entry["lez_agreement_checked"], json!(true));
        assert_eq!(entry["lez_agreement"]["stage"], json!("applied"));
        let back = read_state(&md.state_file()).unwrap();
        assert_eq!(back.agreements[0].pay, a.pay);
        // A restart with that open intent: uncertain, and pay is refused.
        coordinator_record(&md, &a);
        let (_, again) = reconcile(&md, None).unwrap();
        let r = &again[&a.id];
        assert_eq!(r.pay.state, crate::state::PayState::Uncertain);
        assert!(r.pay.check_pay().is_err());
        assert!(r.lez_agreement_checked && r.lez_agreement_ok());
        // Nothing in the file looks like an address.
        let text = std::fs::read_to_string(md.state_file()).unwrap();
        assert!(!text.contains(concat!("recipient", "_address")));
        let _ = std::fs::remove_dir_all(&md.root);
    }

    #[test]
    fn an_adopted_agreement_starts_the_create_order_again() {
        let md = scratch_md("adopt");
        let a = agr();
        coordinator_record(&md, &a);
        let (_, got) = reconcile(&md, None).unwrap();
        let r = &got[&a.id];
        assert_eq!(r.stage, Stage::Created);
        assert!(!r.lez_agreement_checked);
        // A check without its readback does not count.
        let mut p = a.to_persist();
        p["lez_agreement_checked"] = json!(true);
        assert!(!Agr::from_persist(&p).unwrap().lez_agreement_checked);
        let _ = std::fs::remove_dir_all(&md.root);
    }

    /// fix-pilot, review-pilot H1: a state file that cannot be read in full
    /// (another format, an entry this build cannot parse, not JSON) is an
    /// error. Nothing is adopted as a fresh `created` agreement, and no save
    /// overwrites the file or drops its other keys.
    #[test]
    fn an_unreadable_state_file_fails_closed_and_is_never_overwritten() {
        let md = scratch_md("h1");
        let mut a = agr();
        a.set(Stage::Bootstrapped, "ready");
        a.pay.begin(&a.id.clone(), a.amount_atomic, 1_796_823_100).unwrap();
        let mut all = BTreeMap::new();
        all.insert(a.id.clone(), a.clone());
        save_state(&md, true, &all).unwrap();
        coordinator_record(&md, &a);
        let store = StateFileStore { dev: md.state_file(), stagenet: md.state_file(), mode: Mode::Dev };
        let good: Value = read_json(&md.state_file()).unwrap();
        let mut bumped = good.clone();
        bumped["format"] = json!("xmr-pilot-state/v2");
        let mut bad_entry = good.clone();
        bad_entry["agreements"][0]["stage"] = json!("a_stage_from_a_later_build");
        bad_entry["lez_pauses"] = json!([]);
        for (what, text) in [
            ("format bump", bumped.to_string()),
            ("bad entry", bad_entry.to_string()),
            ("not JSON", "{\"format\": \"xmr-pilot-state/v1\", \"agreements\": [".to_string()),
        ] {
            std::fs::write(md.state_file(), &text).unwrap();
            assert!(read_state(&md.state_file()).is_err(), "{what}");
            assert!(reconcile(&md, None).is_err(), "{what}: nothing adopted");
            assert!(save_state(&md, true, &BTreeMap::new()).is_err(), "{what}");
            let rec = crate::lez_setup::PauseRecord {
                agreement_id: a.id.clone(),
                why: crate::lez::PauseWhy::SuspectReorg,
                observer: Some("observer-1".into()),
                node: None,
                state: crate::state::PauseMark::Requested,
                sent: false,
            };
            assert!(store.save_pause_record(&rec).is_err(), "{what}");
            assert!(store.pause_records().is_err(), "{what}");
            assert!(update_state_file(&md.state_file(), |o| o.insert("k".into(), json!(1)).is_none()).is_err(), "{what}");
            assert_eq!(std::fs::read_to_string(md.state_file()).unwrap(), text, "{what}: the file is kept as it is");
        }
        // No file at all is a fresh mode.
        std::fs::remove_file(md.state_file()).unwrap();
        let (_, fresh) = reconcile(&md, None).unwrap();
        assert_eq!(fresh[&a.id].stage, Stage::Created);
        let _ = std::fs::remove_dir_all(&md.root);
    }
}
