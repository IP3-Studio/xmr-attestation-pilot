//! P's handlers one delivery at a time (design 9.1, "per handler").
//!
//! For every handler there is a valid input and one step per check of 4.3,
//! 4.4 and 4.7, in the design's order. [`check_steps`] runs, for each step:
//!
//! 1. **exactly that step**: the valid input with only that step's defect
//!    must exit with that step's code. Every other check passes on it, so the
//!    code can only come from that step;
//! 2. **the ladder**: the valid input with that step's defect and the
//!    defect of every *later* step that touches other fields must still exit
//!    with that step's code, so no later check runs first (and, with 1, no
//!    earlier check fired);
//! 3. **the counting verifier**: a step before A7 must have run no signature
//!    verification (`common::verifier_calls`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeSet;

use lee_core::account::{AccountId, Actor, ActorState};
use lee_core::program::{ReceiveInput, Response};
use xmr_attest_protocol::{bip340, Observer, Policy, Registry, MAINNET_GENESIS};
use xmr_lez_wire::clock::{read_block_id, ClockReply, StateReply};
use xmr_lez_wire::pda::{app_seed, out_seed, set_seed, vp_seed};
use xmr_lez_wire::records::{
    AllowedSet, AppRecord, OutRecord, SetRecord, VpPending, VpRecord, VP_STAGE_AWAITING_CLOCK, VP_STAGE_AWAITING_VERIFIED,
};
use xmr_lez_wire::{AttestMsg, Record, WireApproval};

use super::handle;
use crate::common::{self, clock_actor, pda_actor, AttestParams, ExitCode, Outcome};
use crate::sim::fixture::{self, APP_ID};

/// P's address, which is also P's header account: P's admin (ABI v2, A1).
pub(super) const P: [u8; 32] = [0x50; 32];
/// The deployment's admin account, v1's compiled-in admin. In ABI v2 it only
/// pays; its grant `Actor(ADMIN, P)` is refused (`NotAdmin`).
pub(super) const ADMIN: [u8; 32] = [0xAD; 32];
const OTHER_PROGRAM: [u8; 32] = [0x43; 32];
const RELAYER: [u8; 32] = [0x7E; 32];
const AGREEMENT: [u8; 32] = [0x0A; 32];
const NOT_AFTER: u64 = 1_000;

pub(super) fn params() -> AttestParams {
    AttestParams { policy: Policy::StageA }
}

fn run(case: &Case) -> Outcome {
    handle(&case.input(), &params())
}

fn ok(case: &Case) -> Response {
    match run(case) {
        Ok(r) => r,
        Err(code) => panic!("expected success, got {code:?}"),
    }
}

/// The admin's grant at the root (ABI v2, A1): P's own header, `Actor(P, P)`.
fn admin_grant() -> Actor {
    Actor::new(AccountId::new(P), AccountId::new(P))
}

/// The shared material: a 3-of-5 set, a stage-a statement bound to it, its
/// hash and three valid approvals.
struct World {
    reg: Registry,
    set_id: [u8; 32],
    stmt: Vec<u8>,
    hash: [u8; 32],
    txid: [u8; 32],
    output_index: u32,
}

fn world() -> World {
    let reg = fixture::registry(3, 5, 0);
    let set_id = reg.observer_set_id();
    let s = fixture::statement(AGREEMENT, set_id, NOT_AFTER, false);
    let stmt = s.encode().unwrap();
    let hash = xmr_attest_protocol::statement_hash(&stmt);
    World { reg, set_id, stmt, hash, txid: s.txid, output_index: s.output_index }
}

impl World {
    fn vp(&self) -> Actor {
        pda_actor(&P, &vp_seed(APP_ID, &AGREEMENT))
    }
    fn out(&self) -> Actor {
        pda_actor(&P, &out_seed(1, &self.txid, self.output_index))
    }
    fn app(&self) -> Actor {
        pda_actor(&P, &app_seed(APP_ID))
    }
    fn set(&self) -> Actor {
        pda_actor(&P, &set_seed(&self.set_id))
    }
    fn approvals(&self, ids: &[u8]) -> Vec<WireApproval> {
        fixture::approvals(ids, &self.hash)
    }
    fn app_record(&self, paused: bool) -> AppRecord {
        AppRecord {
            app_id: APP_ID.to_string(),
            paused,
            sets: vec![AllowedSet { observer_set_id: self.set_id, registry: self.reg.encode() }],
        }
    }
    fn pending(&self, stage: u8, published_at: u64) -> VpPending {
        VpPending {
            stage,
            app_id: APP_ID.to_string(),
            agreement_id: AGREEMENT,
            statement_hash: self.hash,
            observer_set_id: self.set_id,
            not_after_lez_height: NOT_AFTER,
            published_at_lez_height: published_at,
        }
    }
}

// ------------------------------------------------------------- the harness

/// One delivery: receiver, sender, grants, state and message.
#[derive(Clone, Debug)]
struct Case {
    receiver: Actor,
    from: Option<Actor>,
    grants: BTreeSet<Actor>,
    pre_state: Vec<u8>,
    message: Msg,
}

/// The message, typed (so a step can change one field) or raw.
#[derive(Clone, Debug)]
enum Msg {
    A(AttestMsg),
    Raw(Vec<u8>),
}

impl Case {
    fn new(receiver: Actor, from: Option<Actor>, pre_state: Vec<u8>, message: AttestMsg) -> Case {
        Case { receiver, from, grants: BTreeSet::new(), pre_state, message: Msg::A(message) }
    }
    fn admin(mut self) -> Case {
        self.grants.insert(admin_grant());
        self
    }
    fn bytes(&self) -> Vec<u8> {
        match &self.message {
            Msg::A(m) => m.encode(),
            Msg::Raw(b) => b.clone(),
        }
    }
    fn input(&self) -> ReceiveInput {
        ReceiveInput {
            receiver: self.receiver,
            from: self.from,
            grants: self.grants.clone(),
            pre_state: ActorState::from(self.pre_state.clone()),
            message: self.bytes(),
        }
    }
    fn msg(&mut self) -> &mut AttestMsg {
        match &mut self.message {
            Msg::A(m) => m,
            Msg::Raw(_) => panic!("typed message expected"),
        }
    }
}

/// One check: the fields its defect changes, the defect and the code.
struct Step {
    name: &'static str,
    fields: &'static [&'static str],
    defect: Box<dyn Fn(&mut Case)>,
    code: ExitCode,
}

fn step(name: &'static str, fields: &'static [&'static str], code: ExitCode, defect: impl Fn(&mut Case) + 'static) -> Step {
    Step { name, fields, defect: Box::new(defect), code }
}

/// Two field names conflict when equal or one is a prefix path of the other
/// ("message" and "message.approvals").
fn conflicts(a: &str, b: &str) -> bool {
    a == b || a.strip_prefix(b).is_some_and(|r| r.starts_with('.')) || b.strip_prefix(a).is_some_and(|r| r.starts_with('.'))
}

/// The three checks of the module note. `verify_from` is the index of the
/// first step that may run a signature verification (A7), if any.
fn check_steps(handler: &str, base: &Case, steps: &[Step], verify_from: Option<usize>) {
    common::reset_verifier_calls();
    assert!(run(base).is_ok(), "{handler}: the valid input must pass");
    for (i, s) in steps.iter().enumerate() {
        // 1. Exactly this step.
        let mut c = base.clone();
        (s.defect)(&mut c);
        common::reset_verifier_calls();
        assert_eq!(run(&c).err(), Some(s.code), "{handler}: step {} alone", s.name);
        if verify_from.is_none_or(|v| i < v) {
            assert_eq!(common::verifier_calls(), 0, "{handler}: step {} verified a signature", s.name);
        }
        // 2. This step and every later one on other fields.
        let mut c = base.clone();
        let mut claimed: Vec<&str> = s.fields.to_vec();
        (s.defect)(&mut c);
        let mut applied = vec![s.name];
        for later in &steps[i + 1..] {
            if later.fields.iter().any(|f| claimed.iter().any(|g| conflicts(f, g))) {
                continue;
            }
            (later.defect)(&mut c);
            claimed.extend_from_slice(later.fields);
            applied.push(later.name);
        }
        common::reset_verifier_calls();
        assert_eq!(run(&c).err(), Some(s.code), "{handler}: ladder {applied:?}");
        if verify_from.is_none_or(|v| i < v) {
            assert_eq!(common::verifier_calls(), 0, "{handler}: ladder {applied:?} verified a signature");
        }
    }
}

// --------------------------------------------------- statement byte edits

/// Offsets in the statement (ADDENDUM 1.1) for an `app_id` of `l` bytes.
fn at(field: &str, l: usize) -> std::ops::Range<usize> {
    match field {
        "version" => 0..2,
        "app_len" => 34..36,
        "app_id" => 36..36 + l,
        "network" => 36 + l..37 + l,
        "chain_id" => 37 + l..69 + l,
        "amount" => 101 + l..109 + l,
        "deposit_height" => 145 + l..153 + l,
        "confirmations" => 185 + l..189 + l,
        "unlock_time" => 189 + l..197 + l,
        _ => panic!("{field}"),
    }
}

fn edited(stmt: &[u8], field: &str, value: &[u8]) -> Vec<u8> {
    let mut s = stmt.to_vec();
    let r = at(field, APP_ID.len());
    assert_eq!(r.len(), value.len(), "{field}");
    s[r].copy_from_slice(value);
    s
}

fn set_statement(c: &mut Case, bytes: Vec<u8>) {
    if let AttestMsg::Publish { statement, .. } = c.msg() {
        *statement = bytes;
    }
}

fn set_approvals(c: &mut Case, list: Vec<WireApproval>) {
    match c.msg() {
        AttestMsg::Publish { approvals, .. } | AttestMsg::Verify { approvals, .. } => *approvals = list,
        _ => panic!("no approvals"),
    }
}

fn set_app_id(c: &mut Case, value: &str) {
    match c.msg() {
        AttestMsg::AllowSet { app_id, .. }
        | AttestMsg::DisallowSet { app_id, .. }
        | AttestMsg::SetAppPaused { app_id, .. }
        | AttestMsg::AddSet { app_id, .. } => *app_id = value.to_string(),
        _ => panic!("no app_id"),
    }
}

/// The app id refusals of every admin instruction (statement rules).
fn app_id_steps() -> Vec<Step> {
    vec![
        step("app_id empty", &["message.app_id"], ExitCode::BadAppIdLength, |c| set_app_id(c, "")),
        step("app_id 129 bytes", &["message.app_id"], ExitCode::BadAppIdLength, |c| set_app_id(c, &"a".repeat(129))),
        step("app_id upper case", &["message.app_id"], ExitCode::BadAppIdChars, |c| set_app_id(c, "Xmr")),
        step("app_id space", &["message.app_id"], ExitCode::BadAppIdChars, |c| set_app_id(c, "xmr pilot")),
    ]
}

/// The admin check (ABI v2, A1): no grant, a grant of another account (the
/// relayer's, or the deployment's admin account that v1 compiled in), P's
/// header under another program, another program's own header, or not the
/// root.
fn not_admin_steps(other: Actor) -> Vec<Step> {
    vec![
        step("no grant", &["grants"], ExitCode::NotAdmin, |c| c.grants.clear()),
        step("relayer's grant", &["grants"], ExitCode::NotAdmin, |c| {
            c.grants = BTreeSet::from([Actor::new(AccountId::new(RELAYER), AccountId::new(P))]);
        }),
        step("v1 admin's grant", &["grants"], ExitCode::NotAdmin, |c| {
            c.grants = BTreeSet::from([Actor::new(AccountId::new(ADMIN), AccountId::new(P))]);
        }),
        step("P's header under another program", &["grants"], ExitCode::NotAdmin, |c| {
            c.grants = BTreeSet::from([Actor::new(AccountId::new(P), AccountId::new(OTHER_PROGRAM))]);
        }),
        step("another program's header", &["grants"], ExitCode::NotAdmin, |c| {
            c.grants = BTreeSet::from([Actor::new(AccountId::new(OTHER_PROGRAM), AccountId::new(OTHER_PROGRAM))]);
        }),
        step("not the root", &["from"], ExitCode::NotAdmin, move |c| c.from = Some(other)),
    ]
}

// ------------------------------------------------------------------- 4.2

#[test]
fn dispatch_size_pending_and_decode() {
    let w = world();
    // 1. Size first, even at a pending VP and from the clock.
    let mut big = Case::new(w.vp(), Some(clock_actor()), w.pending(1, 0).encode(), AttestMsg::Read);
    big.message = Msg::Raw(vec![0; 2049]);
    assert_eq!(run(&big).err(), Some(ExitCode::MessageTooLarge));
    // 2,048 bytes pass the size check (and then fail to decode).
    let mut edge = Case::new(w.app(), Some(w.vp()), vec![], AttestMsg::Read);
    edge.message = Msg::Raw(vec![0; 2048]);
    assert_eq!(run(&edge).err(), Some(ExitCode::BadMessage));
    // A valid Publish padded past 2,048 bytes.
    let mut publish = AttestMsg::Publish { statement: w.stmt.clone(), approvals: w.approvals(&[1, 2, 3]) }.encode();
    publish.resize(3_000, 0);
    let mut c = Case::new(w.vp(), None, vec![], AttestMsg::Read);
    c.message = Msg::Raw(publish);
    assert_eq!(run(&c).err(), Some(ExitCode::MessageTooLarge));
    // 2. A pending VP routes everything to its continuation: a root Publish
    // there is a sender the continuation does not accept.
    let c = Case::new(
        w.vp(),
        None,
        w.pending(1, 0).encode(),
        AttestMsg::Publish { statement: w.stmt.clone(), approvals: w.approvals(&[1, 2, 3]) },
    );
    assert_eq!(run(&c).err(), Some(ExitCode::BadSender));
    // A Read from another program's actor at a pending VP: BadSender too.
    let c = Case::new(w.vp(), Some(pda_actor(&OTHER_PROGRAM, &[1; 32])), w.pending(2, 5).encode(), AttestMsg::Read);
    assert_eq!(run(&c).err(), Some(ExitCode::BadSender));
    // 3. Strict decode: BadMessage.
    for raw in [
        vec![],                                    // empty
        vec![AttestMsg::VARIANTS],                 // unknown variant
        vec![0, 0],                                // Read and a trailing byte
        vec![9, 1, 0, 0, 0, b'a', 2],              // SetAppPaused with bool 2
        vec![8, 1, 0, 0, 0, 0xFF],                 // DisallowSet, invalid UTF-8, short
        ClockReply::BlockId(5).encode(),           // a clock reply at a non-pending actor
        StateReply { state: vec![1, 2] }.encode(), // a read reply
        read_block_id(),                           // the clock read itself
    ] {
        let mut c = Case::new(w.app(), Some(w.vp()), vec![], AttestMsg::Read);
        c.message = Msg::Raw(raw.clone());
        assert_eq!(run(&c).err(), Some(ExitCode::BadMessage), "{raw:?}");
    }
}

#[test]
fn read_at_any_actor() {
    let w = world();
    // From the root: no one to reply to.
    assert_eq!(run(&Case::new(w.vp(), None, published(&w).encode(), AttestMsg::Read)).err(), Some(ExitCode::BadSender));
    // From another program's actor: the record, unchanged, to the sender.
    let reader = pda_actor(&OTHER_PROGRAM, &[3; 32]);
    let state = published(&w).encode();
    let r = ok(&Case::new(w.vp(), Some(reader), state.clone(), AttestMsg::Read));
    assert!(r.post_state.is_none());
    assert_eq!(r.sync_messages.len(), 1);
    assert_eq!(r.sync_messages[0].to, reader);
    assert_eq!(StateReply::decode(&r.sync_messages[0].message).unwrap().state, state);
    // An absent record reads as the empty state (NP-1).
    let r = ok(&Case::new(w.vp(), Some(reader), vec![], AttestMsg::Read));
    assert_eq!(StateReply::decode(&r.sync_messages[0].message).unwrap().state, Vec::<u8>::new());
    // Every kind of P record can be read.
    for state in [w.app_record(false).encode(), SetRecord { registry: w.reg.encode() }.encode(), OutRecord { statement_hash: w.hash, vp_account: [1; 32] }.encode()] {
        let r = ok(&Case::new(w.app(), Some(reader), state.clone(), AttestMsg::Read));
        assert_eq!(StateReply::decode(&r.sync_messages[0].message).unwrap().state, state);
    }
}

#[test]
fn verified_at_a_non_pending_actor() {
    let w = world();
    let msg = AttestMsg::Verified { observer_set_id: w.set_id, statement_hash: w.hash, threshold: 3, approval_count: 3 };
    // As root (MAL-1) or from another program: BadSender.
    assert_eq!(run(&Case::new(w.vp(), None, vec![], msg.clone())).err(), Some(ExitCode::BadSender));
    let foreign = Actor::new(w.app().account_id, AccountId::new(OTHER_PROGRAM));
    assert_eq!(run(&Case::new(w.vp(), Some(foreign), vec![], msg.clone())).err(), Some(ExitCode::BadSender));
    assert_eq!(run(&Case::new(w.vp(), Some(clock_actor()), vec![], msg.clone())).err(), Some(ExitCode::BadSender));
    // From an actor of P (even this app's APP) at a VP without a pending record: BadState.
    assert_eq!(run(&Case::new(w.vp(), Some(w.app()), vec![], msg.clone())).err(), Some(ExitCode::BadState));
    let published = published(&w).encode();
    assert_eq!(run(&Case::new(w.vp(), Some(w.app()), published, msg)).err(), Some(ExitCode::BadState));
}

/// A published `VP` record of the world's agreement.
fn published(w: &World) -> VpRecord {
    VpRecord {
        protocol_version: 1,
        app_id: APP_ID.to_string(),
        agreement_id: AGREEMENT,
        statement_hash: w.hash,
        observer_set_id: w.set_id,
        threshold: 3,
        approval_count: 3,
        published_at_lez_height: 42,
        not_after_lez_height: NOT_AFTER,
    }
}

// ------------------------------------------------------------ 4.3 Publish

#[test]
fn publish_steps_p1_to_p8() {
    let w = world();
    let base = Case::new(w.vp(), None, vec![], AttestMsg::Publish { statement: w.stmt.clone(), approvals: w.approvals(&[1, 2, 3]) });
    let s = w.stmt.clone();
    let l = APP_ID.len();
    let mut dev = fixture::statement(AGREEMENT, w.set_id, NOT_AFTER, true);
    let dev_bytes = dev.encode().unwrap();
    dev.xmr_network = xmr_attest_protocol::Network::Stagenet;
    dev.xmr_chain_id = MAINNET_GENESIS;
    let wrong_chain = dev.encode().unwrap();
    let other_vp = pda_actor(&P, &vp_seed(APP_ID, &[0x0B; 32]));
    let published = published(&w).encode();
    let six = w.approvals(&[1, 2, 3, 4, 5, 1]);
    let steps = vec![
        step("P1 from an actor", &["from"], ExitCode::BadSender, {
            let a = w.app();
            move |c| c.from = Some(a)
        }),
        step("P1 from the clock", &["from"], ExitCode::BadSender, |c| c.from = Some(clock_actor())),
        step("P2 six approvals", &["message.approvals"], ExitCode::ApprovalCapExceeded, move |c| set_approvals(c, six.clone())),
        step("P3 truncated", &["message.statement"], ExitCode::Truncated, {
            let s = s.clone();
            move |c| set_statement(c, s[..s.len() - 1].to_vec())
        }),
        step("P3 trailing byte", &["message.statement"], ExitCode::TrailingBytes, {
            let s = s.clone();
            move |c| set_statement(c, [s.as_slice(), &[0]].concat())
        }),
        step("P3 version 2", &["message.statement"], ExitCode::BadVersion, {
            let s = s.clone();
            move |c| set_statement(c, edited(&s, "version", &2u16.to_le_bytes()))
        }),
        step("P3 app_id length 0", &["message.statement"], ExitCode::BadAppIdLength, {
            let s = s.clone();
            move |c| set_statement(c, edited(&s, "app_len", &0u16.to_le_bytes()))
        }),
        step("P3 app_id length 129", &["message.statement"], ExitCode::BadAppIdLength, {
            let s = s.clone();
            move |c| set_statement(c, edited(&s, "app_len", &129u16.to_le_bytes()))
        }),
        step("P3 app_id chars", &["message.statement"], ExitCode::BadAppIdChars, {
            let s = s.clone();
            move |c| set_statement(c, edited(&s, "app_id", "X".repeat(l).as_bytes()))
        }),
        step("P3 network 9", &["message.statement"], ExitCode::UnknownNetwork, {
            let s = s.clone();
            move |c| set_statement(c, edited(&s, "network", &[9]))
        }),
        step("P3 amount 0", &["message.statement"], ExitCode::ZeroAmount, {
            let s = s.clone();
            move |c| set_statement(c, edited(&s, "amount", &0u64.to_le_bytes()))
        }),
        step("P3 deposit height 0", &["message.statement"], ExitCode::ZeroDepositHeight, {
            let s = s.clone();
            move |c| set_statement(c, edited(&s, "deposit_height", &0u64.to_le_bytes()))
        }),
        step("P3 confirmations 0", &["message.statement"], ExitCode::BadConfirmations, {
            let s = s.clone();
            move |c| set_statement(c, edited(&s, "confirmations", &0u32.to_le_bytes()))
        }),
        step("P3 unlock time 1", &["message.statement"], ExitCode::NonZeroUnlockTime, {
            let s = s.clone();
            move |c| set_statement(c, edited(&s, "unlock_time", &1u64.to_le_bytes()))
        }),
        step("P4 development statement", &["message.statement"], ExitCode::PolicyNetwork, move |c| set_statement(c, dev_bytes.clone())),
        step("P4 stagenet, mainnet chain id", &["message.statement"], ExitCode::PolicyChainId, move |c| set_statement(c, wrong_chain.clone())),
        step("P5 another agreement's VP", &["receiver"], ExitCode::BadAccount, move |c| c.receiver = other_vp),
        step("P5 VP's account under another program", &["receiver"], ExitCode::BadAccount, {
            let vp = w.vp();
            move |c| c.receiver = Actor::new(vp.account_id, AccountId::new(OTHER_PROGRAM))
        }),
        step("P6 published", &["pre_state"], ExitCode::AlreadyPublished, move |c| c.pre_state = published.clone()),
        step("P6 any other state", &["pre_state"], ExitCode::AlreadyPublished, |c| c.pre_state = vec![0x12, 0]),
    ];
    check_steps("Publish", &base, &steps, None);

    // P7-P8: the pending record and the three messages, in order.
    let r = ok(&base);
    let staged = VpPending::decode(&r.post_state.clone().unwrap().into_inner()).unwrap();
    assert_eq!(staged, w.pending(VP_STAGE_AWAITING_CLOCK, 0));
    assert_eq!(r.sync_messages.len(), 3);
    let m = &r.sync_messages;
    assert_eq!(m[0].to, w.out());
    assert_eq!(m[0].pda_seeds.iter().map(|s| *s.as_bytes()).collect::<Vec<_>>(), vec![out_seed(1, &w.txid, w.output_index)]);
    assert_eq!(
        AttestMsg::decode(&m[0].message).unwrap(),
        AttestMsg::MarkOutput {
            vp_account: *w.vp().account_id.value(),
            xmr_network: 1,
            txid: w.txid,
            output_index: w.output_index,
            statement_hash: w.hash
        }
    );
    assert_eq!(m[1].to, clock_actor());
    assert_eq!(m[1].message, read_block_id());
    assert!(m[1].pda_seeds.is_empty());
    assert_eq!(m[2].to, w.app());
    assert_eq!(m[2].pda_seeds.iter().map(|s| *s.as_bytes()).collect::<Vec<_>>(), vec![app_seed(APP_ID)]);
    assert_eq!(
        AttestMsg::decode(&m[2].message).unwrap(),
        AttestMsg::Verify {
            app_id: APP_ID.to_string(),
            agreement_id: AGREEMENT,
            observer_set_id: w.set_id,
            statement_hash: w.hash,
            approvals: w.approvals(&[1, 2, 3])
        }
    );
    assert!(m.iter().all(|m| m.grants.is_empty()));
    assert!(r.async_messages.is_empty() && r.events.is_empty());
    // P2 is a cap on the count only: five approvals pass delivery 1.
    let mut five = base.clone();
    set_approvals(&mut five, w.approvals(&[1, 2, 3, 4, 5]));
    assert!(run(&five).is_ok());
    // A development deployment accepts the development statement only.
    let dev = fixture::statement(AGREEMENT, w.set_id, NOT_AFTER, true).encode().unwrap();
    let mut c = base.clone();
    set_statement(&mut c, dev);
    let dev_params = AttestParams { policy: Policy::Development };
    assert!(handle(&c.input(), &dev_params).is_ok());
    assert_eq!(handle(&base.input(), &dev_params).err(), Some(ExitCode::PolicyNetwork));
}

#[test]
fn mark_output_steps_o1_to_o4() {
    let w = world();
    let vp_account = *w.vp().account_id.value();
    let msg = AttestMsg::MarkOutput { vp_account, xmr_network: 1, txid: w.txid, output_index: w.output_index, statement_hash: w.hash };
    let base = Case::new(w.out(), Some(w.vp()), vec![], msg);
    let steps = vec![
        step("O1 root", &["from"], ExitCode::BadSender, |c| c.from = None),
        step("O1 another P actor", &["from"], ExitCode::BadSender, {
            let a = w.app();
            move |c| c.from = Some(a)
        }),
        step("O1 the VP account under another program", &["from"], ExitCode::BadSender, {
            let vp = w.vp();
            move |c| c.from = Some(Actor::new(vp.account_id, AccountId::new(OTHER_PROGRAM)))
        }),
        step("O1 the clock", &["from"], ExitCode::BadSender, |c| c.from = Some(clock_actor())),
        step("O2 another output's account", &["receiver"], ExitCode::BadAccount, {
            let other = pda_actor(&P, &out_seed(1, &w.txid, w.output_index + 1));
            move |c| c.receiver = other
        }),
        step("O2 same output, another network", &["receiver"], ExitCode::BadAccount, {
            let other = pda_actor(&P, &out_seed(3, &w.txid, w.output_index));
            move |c| c.receiver = other
        }),
        step("O3 marker exists", &["pre_state"], ExitCode::OutputAlreadyAttested, {
            let h = w.hash;
            move |c| c.pre_state = OutRecord { statement_hash: h, vp_account: [9; 32] }.encode()
        }),
    ];
    check_steps("MarkOutput", &base, &steps, None);
    let r = ok(&base);
    assert_eq!(OutRecord::decode(&r.post_state.unwrap().into_inner()).unwrap(), OutRecord { statement_hash: w.hash, vp_account });
    assert!(r.sync_messages.is_empty());
}

#[test]
fn clock_reply_steps_v1_to_v5() {
    let w = world();
    let base = Case::new(w.vp(), Some(clock_actor()), w.pending(VP_STAGE_AWAITING_CLOCK, 0).encode(), AttestMsg::Read);
    let mut base = base;
    base.message = Msg::Raw(ClockReply::BlockId(NOT_AFTER - 1).encode());
    let steps = vec![
        step("V1 root", &["from"], ExitCode::BadSender, |c| c.from = None),
        step("V1 another P actor", &["from"], ExitCode::BadSender, {
            let o = w.out();
            move |c| c.from = Some(o)
        }),
        step("V1 clock account under another program", &["from"], ExitCode::BadSender, |c| {
            c.from = Some(Actor::new(clock_actor().account_id, AccountId::new(OTHER_PROGRAM)));
        }),
        // A pending record that does not decode: listed with "from" as well,
        // because a sender other than the clock needs the record first (F1).
        step("V1 pending record does not decode", &["pre_state", "from"], ExitCode::BadRecord, |c| c.pre_state = vec![0x10, 0xFF]),
        step("V1 pending stage 3", &["pre_state", "from"], ExitCode::BadRecord, {
            let mut p = w.pending(1, 0);
            p.stage = 3;
            let bytes = p.encode();
            move |c| c.pre_state = bytes.clone()
        }),
        step("V1 stage 2", &["pre_state"], ExitCode::BadState, {
            let bytes = w.pending(VP_STAGE_AWAITING_VERIFIED, 5).encode();
            move |c| c.pre_state = bytes.clone()
        }),
        step("V2 timestamp reply", &["message"], ExitCode::BadMessage, |c| c.message = Msg::Raw(ClockReply::Timestamp(5).encode())),
        step("V2 short reply", &["message"], ExitCode::BadMessage, |c| c.message = Msg::Raw(vec![0, 1, 2])),
        step("V2 trailing byte", &["message"], ExitCode::BadMessage, |c| {
            c.message = Msg::Raw([ClockReply::BlockId(1).encode(), vec![0]].concat());
        }),
        step("V3 clock u64::MAX", &["message"], ExitCode::ClockOverflow, |c| c.message = Msg::Raw(ClockReply::BlockId(u64::MAX).encode())),
        step("V4 h = not_after + 1", &["message"], ExitCode::Expired, |c| c.message = Msg::Raw(ClockReply::BlockId(NOT_AFTER).encode())),
    ];
    check_steps("clock reply", &base, &steps, None);
    // V5: stage 2 with h; nothing sent.
    let r = ok(&base);
    assert_eq!(VpPending::decode(&r.post_state.unwrap().into_inner()).unwrap(), w.pending(VP_STAGE_AWAITING_VERIFIED, NOT_AFTER));
    assert!(r.sync_messages.is_empty());
    // A non-clock sender at a record that does not decode: BadRecord first
    // (module note).
    let mut c = base.clone();
    c.from = Some(w.out());
    c.pre_state = vec![0x10, 0xFF];
    assert_eq!(run(&c).err(), Some(ExitCode::BadRecord));
    // The edges of 9.1 at this delivery: not_after = 2^64-1, clock 2^64-2.
    let mut max = w.pending(1, 0);
    max.not_after_lez_height = u64::MAX;
    let mut c = base.clone();
    c.pre_state = max.encode();
    c.message = Msg::Raw(ClockReply::BlockId(u64::MAX - 1).encode());
    let staged = VpPending::decode(&ok(&c).post_state.unwrap().into_inner()).unwrap();
    assert_eq!((staged.stage, staged.published_at_lez_height), (2, u64::MAX));
    c.message = Msg::Raw(ClockReply::BlockId(u64::MAX).encode());
    assert_eq!(run(&c).err(), Some(ExitCode::ClockOverflow));
}

#[test]
fn verify_steps_a1_to_a8() {
    let w = world();
    let msg = AttestMsg::Verify {
        app_id: APP_ID.to_string(),
        agreement_id: AGREEMENT,
        observer_set_id: w.set_id,
        statement_hash: w.hash,
        approvals: w.approvals(&[1, 2, 3]),
    };
    let base = Case::new(w.app(), Some(w.vp()), w.app_record(false).encode(), msg);
    let other_reg = fixture::registry(2, 3, 9);
    let other_entry = AllowedSet { observer_set_id: other_reg.observer_set_id(), registry: other_reg.encode() };
    let mut bad_reg = w.app_record(false);
    bad_reg.sets[0].registry.pop();
    let mut v2_reg = w.app_record(false);
    v2_reg.sets[0].registry[0] = 2;
    let hash = w.hash;
    let sig = |i: u8| bip340::sign(&fixture::secret(i), &hash, &[0u8; 32]).unwrap();
    let steps = vec![
        step("A1 root", &["from"], ExitCode::BadSender, |c| c.from = None),
        step("A1 another agreement's VP", &["from"], ExitCode::BadSender, |c| {
            c.from = Some(pda_actor(&P, &vp_seed(APP_ID, &[0x0B; 32])));
        }),
        step("A1 the VP account under another program", &["from"], ExitCode::BadSender, {
            let vp = w.vp();
            move |c| c.from = Some(Actor::new(vp.account_id, AccountId::new(OTHER_PROGRAM)))
        }),
        step("A1 the clock", &["from"], ExitCode::BadSender, |c| c.from = Some(clock_actor())),
        step("A2 another app's APP", &["receiver"], ExitCode::BadAccount, |c| c.receiver = pda_actor(&P, &app_seed("other-app"))),
        step("A3 no list", &["pre_state"], ExitCode::SetNotAllowed, |c| c.pre_state = vec![]),
        step("A3 not an APP record", &["pre_state"], ExitCode::BadRecord, {
            let h = w.hash;
            move |c| c.pre_state = OutRecord { statement_hash: h, vp_account: [1; 32] }.encode()
        }),
        step("A3 APP record with a trailing byte", &["pre_state"], ExitCode::BadRecord, {
            let bytes = [w.app_record(false).encode(), vec![0]].concat();
            move |c| c.pre_state = bytes.clone()
        }),
        step("A4 paused", &["pre_state"], ExitCode::Paused, {
            let bytes = w.app_record(true).encode();
            move |c| c.pre_state = bytes.clone()
        }),
        step("A5 set not listed", &["pre_state"], ExitCode::SetNotAllowed, {
            let rec = AppRecord { app_id: APP_ID.to_string(), paused: false, sets: vec![other_entry.clone()] };
            move |c| c.pre_state = rec.encode()
        }),
        step("A5 empty list", &["pre_state"], ExitCode::SetNotAllowed, |c| {
            c.pre_state = AppRecord { app_id: APP_ID.to_string(), paused: false, sets: vec![] }.encode();
        }),
        step("A6 registry truncated", &["pre_state"], ExitCode::Truncated, move |c| c.pre_state = bad_reg.encode()),
        step("A6 registry version 2", &["pre_state"], ExitCode::BadRegistryVersion, move |c| c.pre_state = v2_reg.encode()),
        step("A7 six approvals", &["message.approvals"], ExitCode::TooManyApprovals, {
            let a = w.approvals(&[1, 2, 3, 4, 5, 1]);
            move |c| set_approvals(c, a.clone())
        }),
        step("A7 unknown observer", &["message.approvals"], ExitCode::UnknownObserver, {
            let mut a = w.approvals(&[1, 2, 3]);
            a[1].observer_id = "observer-9".to_string();
            move |c| set_approvals(c, a.clone())
        }),
        step("A7 duplicate observer", &["message.approvals"], ExitCode::DuplicateObserver, {
            let a = w.approvals(&[1, 2, 2]);
            move |c| set_approvals(c, a.clone())
        }),
        step("A7 another observer's signature", &["message.approvals"], ExitCode::BadSignature, {
            let mut a = w.approvals(&[1, 2, 3]);
            a[1].signature = sig(1);
            move |c| set_approvals(c, a.clone())
        }),
        step("A7 flipped signature bit", &["message.approvals"], ExitCode::BadSignature, {
            let mut a = w.approvals(&[1, 2, 3]);
            a[2].signature[63] ^= 1;
            move |c| set_approvals(c, a.clone())
        }),
        step("A7 below threshold", &["message.approvals"], ExitCode::BelowThreshold, {
            let a = w.approvals(&[1, 2]);
            move |c| set_approvals(c, a.clone())
        }),
        step("A7 no approvals", &["message.approvals"], ExitCode::BelowThreshold, |c| set_approvals(c, vec![])),
        step("A7 another hash", &["message.hash", "message.approvals"], ExitCode::BadSignature, |c| {
            if let AttestMsg::Verify { statement_hash, .. } = c.msg() {
                statement_hash[0] ^= 1;
            }
        }),
    ];
    let a7 = steps.iter().position(|s| s.name.starts_with("A7")).unwrap();
    check_steps("Verify", &base, &steps, Some(a7));
    // A7 ran exactly once for a refusal at A7.
    let mut c = base.clone();
    set_approvals(&mut c, w.approvals(&[1, 2]));
    common::reset_verifier_calls();
    assert_eq!(run(&c).err(), Some(ExitCode::BelowThreshold));
    assert_eq!(common::verifier_calls(), 1);
    // A8: state kept; Verified back to the VP, no seed, no grant.
    common::reset_verifier_calls();
    let r = ok(&base);
    assert_eq!(common::verifier_calls(), 1);
    assert!(r.post_state.is_none());
    assert_eq!(r.sync_messages.len(), 1);
    assert_eq!(r.sync_messages[0].to, w.vp());
    assert!(r.sync_messages[0].pda_seeds.is_empty() && r.sync_messages[0].grants.is_empty());
    assert_eq!(
        AttestMsg::decode(&r.sync_messages[0].message).unwrap(),
        AttestMsg::Verified { observer_set_id: w.set_id, statement_hash: w.hash, threshold: 3, approval_count: 3 }
    );
    // Five valid approvals: approval_count 5, threshold 3; any order.
    let mut c = base.clone();
    set_approvals(&mut c, w.approvals(&[5, 3, 1, 4, 2]));
    let r = ok(&c);
    assert_eq!(
        AttestMsg::decode(&r.sync_messages[0].message).unwrap(),
        AttestMsg::Verified { observer_set_id: w.set_id, statement_hash: w.hash, threshold: 3, approval_count: 5 }
    );
}

#[test]
fn verified_steps_f1_to_f3() {
    let w = world();
    let msg = AttestMsg::Verified { observer_set_id: w.set_id, statement_hash: w.hash, threshold: 3, approval_count: 4 };
    let base = Case::new(w.vp(), Some(w.app()), w.pending(VP_STAGE_AWAITING_VERIFIED, 42).encode(), msg);
    let steps = vec![
        step("F1 root", &["from"], ExitCode::BadSender, |c| c.from = None),
        step("F1 another P actor", &["from"], ExitCode::BadSender, {
            let o = w.out();
            move |c| c.from = Some(o)
        }),
        step("F1 another app's APP", &["from"], ExitCode::BadSender, |c| c.from = Some(pda_actor(&P, &app_seed("other-app")))),
        step("F1 the APP account under another program", &["from"], ExitCode::BadSender, {
            let a = w.app();
            move |c| c.from = Some(Actor::new(a.account_id, AccountId::new(OTHER_PROGRAM)))
        }),
        step("F1 pending record does not decode", &["pre_state", "from"], ExitCode::BadRecord, |c| c.pre_state = vec![0x10]),
        step("F1 stage 1", &["pre_state"], ExitCode::BadState, {
            let bytes = w.pending(VP_STAGE_AWAITING_CLOCK, 0).encode();
            move |c| c.pre_state = bytes.clone()
        }),
        step("reply is not Verified", &["message"], ExitCode::BadMessage, |c| c.message = Msg::A(AttestMsg::Read)),
        step("reply does not decode", &["message"], ExitCode::BadMessage, |c| c.message = Msg::Raw(vec![4, 1, 2])),
        step("reply is a clock reply", &["message"], ExitCode::BadMessage, |c| c.message = Msg::Raw(ClockReply::BlockId(1).encode())),
        step("F2 another hash", &["message.hash"], ExitCode::BadState, |c| {
            if let AttestMsg::Verified { statement_hash, .. } = c.msg() {
                statement_hash[31] ^= 1;
            }
        }),
        step("F2 another set", &["message.set"], ExitCode::BadState, |c| {
            if let AttestMsg::Verified { observer_set_id, .. } = c.msg() {
                observer_set_id[0] ^= 1;
            }
        }),
    ];
    check_steps("Verified", &base, &steps, None);
    // The clock at stage 2: V1's stage check, BadState (module note).
    let mut c = base.clone();
    c.from = Some(clock_actor());
    c.message = Msg::Raw(ClockReply::BlockId(1).encode());
    assert_eq!(run(&c).err(), Some(ExitCode::BadState));
    // F3: the final record, every field.
    let r = ok(&base);
    assert!(r.sync_messages.is_empty());
    assert_eq!(
        VpRecord::decode(&r.post_state.unwrap().into_inner()).unwrap(),
        VpRecord {
            protocol_version: 1,
            app_id: APP_ID.to_string(),
            agreement_id: AGREEMENT,
            statement_hash: w.hash,
            observer_set_id: w.set_id,
            threshold: 3,
            approval_count: 4,
            published_at_lez_height: 42,
            not_after_lez_height: NOT_AFTER,
        }
    );
}

// --------------------------------------------------------- 4.4 admin

/// Registry bytes with observer `i`'s keys, for byte-level edits.
fn registry_bytes(t: u8, observers: &[(&str, [u8; 32])], epoch: u64) -> Vec<u8> {
    let mut out = vec![1, 0, t, observers.len() as u8];
    for (id, key) in observers {
        out.push(id.len() as u8);
        out.extend_from_slice(id.as_bytes());
        out.extend_from_slice(key);
    }
    out.extend_from_slice(&epoch.to_le_bytes());
    out
}

fn key(i: u8) -> [u8; 32] {
    bip340::public_key(&fixture::secret(i)).unwrap()
}

fn set_registry(c: &mut Case, bytes: Vec<u8>) {
    if let AttestMsg::RegisterSet { registry } = c.msg() {
        *registry = bytes;
    }
}

#[test]
fn register_set_steps() {
    let w = world();
    let bytes = w.reg.encode();
    let base = Case::new(w.set(), None, vec![], AttestMsg::RegisterSet { registry: bytes.clone() }).admin();
    // t = 6 of n = 11: a valid registry above the cap, at its own account.
    let big = Registry::new(6, (1..=11).map(|i| Observer { observer_id: format!("o{i:02}"), public_key: key(i) }).collect(), 0).unwrap();
    let big_bytes = big.encode();
    let big_set = pda_actor(&P, &set_seed(&big.observer_set_id()));
    let ok3 = |ids: &[(&str, u8)]| -> Vec<(String, [u8; 32])> { ids.iter().map(|(id, i)| (id.to_string(), key(*i))).collect() };
    let mk = |t: u8, obs: Vec<(String, [u8; 32])>| {
        let refs: Vec<(&str, [u8; 32])> = obs.iter().map(|(a, k)| (a.as_str(), *k)).collect();
        registry_bytes(t, &refs, 0)
    };
    let edits: Vec<(&'static str, Vec<u8>, ExitCode)> = vec![
        ("registry truncated", bytes[..bytes.len() - 1].to_vec(), ExitCode::Truncated),
        ("registry trailing byte", [bytes.clone(), vec![0]].concat(), ExitCode::TrailingBytes),
        ("registry version 2", [vec![2, 0], bytes[2..].to_vec()].concat(), ExitCode::BadRegistryVersion),
        ("threshold 0", mk(0, ok3(&[("a", 1), ("b", 2), ("c", 3)])), ExitCode::BadThreshold),
        ("2t <= n", mk(1, ok3(&[("a", 1), ("b", 2), ("c", 3)])), ExitCode::BadThreshold),
        ("no observers", vec![1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0], ExitCode::BadObserverCount),
        ("empty observer id", mk(2, ok3(&[("", 1), ("b", 2), ("c", 3)])), ExitCode::BadObserverIdLength),
        ("observer id chars", mk(2, ok3(&[("A", 1), ("b", 2), ("c", 3)])), ExitCode::BadObserverIdChars),
        ("ids not increasing", mk(2, ok3(&[("b", 1), ("a", 2), ("c", 3)])), ExitCode::ObserverIdsNotStrictlyIncreasing),
        ("invalid key", mk(2, vec![("a".into(), key(1)), ("b".into(), [0xFF; 32]), ("c".into(), key(3))]), ExitCode::InvalidPublicKey),
        ("duplicate key", mk(2, ok3(&[("a", 1), ("b", 1), ("c", 3)])), ExitCode::DuplicatePublicKey),
    ];
    let mut steps = not_admin_steps(w.vp());
    for (name, b, code) in edits {
        steps.push(step(name, &["message"], code, move |c| set_registry(c, b.clone())));
    }
    steps.push(step("t = 6 of 11", &["message", "receiver"], ExitCode::ThresholdAboveCap, move |c| {
        set_registry(c, big_bytes.clone());
        c.receiver = big_set;
    }));
    steps.push(step("another set's account", &["receiver"], ExitCode::BadAccount, |c| {
        c.receiver = pda_actor(&P, &set_seed(&[7; 32]));
    }));
    steps.push(step("already registered", &["pre_state"], ExitCode::SetAlreadyRegistered, {
        let b = SetRecord { registry: bytes.clone() }.encode();
        move |c| c.pre_state = b.clone()
    }));
    check_steps("RegisterSet", &base, &steps, None);
    let r = ok(&base);
    assert_eq!(SetRecord::decode(&r.post_state.unwrap().into_inner()).unwrap(), SetRecord { registry: bytes });
    assert!(r.sync_messages.is_empty());
    // t = 5 is at the cap and accepted (n = 9).
    let five = Registry::new(5, (1..=9).map(|i| Observer { observer_id: format!("o{i}"), public_key: key(i) }).collect(), 0).unwrap();
    let c = Case::new(pda_actor(&P, &set_seed(&five.observer_set_id())), None, vec![], AttestMsg::RegisterSet { registry: five.encode() }).admin();
    assert!(run(&c).is_ok());
}

#[test]
fn allow_set_steps() {
    let w = world();
    let base = Case::new(w.set(), None, SetRecord { registry: w.reg.encode() }.encode(), AttestMsg::AllowSet { app_id: APP_ID.to_string(), observer_set_id: w.set_id }).admin();
    let mut steps = not_admin_steps(w.vp());
    steps.extend(app_id_steps());
    steps.push(step("another set's account", &["receiver"], ExitCode::BadAccount, |c| c.receiver = pda_actor(&P, &set_seed(&[7; 32]))));
    steps.push(step("set not registered", &["pre_state"], ExitCode::UnknownObserverSet, |c| c.pre_state = vec![]));
    steps.push(step("not a SET record", &["pre_state"], ExitCode::BadRecord, |c| c.pre_state = vec![0x02, 0]));
    check_steps("AllowSet", &base, &steps, None);
    let r = ok(&base);
    assert!(r.post_state.is_none());
    assert_eq!(r.sync_messages.len(), 1);
    let m = &r.sync_messages[0];
    assert_eq!(m.to, w.app());
    assert_eq!(m.pda_seeds.iter().map(|s| *s.as_bytes()).collect::<Vec<_>>(), vec![app_seed(APP_ID)]);
    assert!(m.grants.is_empty());
    assert_eq!(
        AttestMsg::decode(&m.message).unwrap(),
        AttestMsg::AddSet { app_id: APP_ID.to_string(), observer_set_id: w.set_id, registry: w.reg.encode() }
    );
}

#[test]
fn add_set_steps() {
    let w = world();
    let base = Case::new(w.app(), Some(w.set()), vec![], AttestMsg::AddSet { app_id: APP_ID.to_string(), observer_set_id: w.set_id, registry: w.reg.encode() });
    let others: Vec<AllowedSet> = (1..=4u8).map(|i| AllowedSet { observer_set_id: [i; 32], registry: vec![i] }).collect();
    let steps = vec![
        step("root", &["from"], ExitCode::BadSender, |c| c.from = None),
        step("another set's SET", &["from"], ExitCode::BadSender, |c| c.from = Some(pda_actor(&P, &set_seed(&[7; 32])))),
        step("the SET account under another program", &["from"], ExitCode::BadSender, {
            let s = w.set();
            move |c| c.from = Some(Actor::new(s.account_id, AccountId::new(OTHER_PROGRAM)))
        }),
        step("another app's APP", &["receiver"], ExitCode::BadAccount, |c| c.receiver = pda_actor(&P, &app_seed("other-app"))),
        step("not an APP record", &["pre_state"], ExitCode::BadRecord, |c| c.pre_state = vec![0x01, 0, 0, 0, 0]),
        step("already listed", &["pre_state"], ExitCode::NoChange, {
            let b = w.app_record(false).encode();
            move |c| c.pre_state = b.clone()
        }),
        step("four sets listed", &["pre_state"], ExitCode::AllowListFull, {
            let b = AppRecord { app_id: APP_ID.to_string(), paused: false, sets: others.clone() }.encode();
            move |c| c.pre_state = b.clone()
        }),
    ];
    check_steps("AddSet", &base, &steps, None);
    // NoChange before AllowListFull: four sets including this one.
    let mut full = others.clone();
    full[3] = AllowedSet { observer_set_id: w.set_id, registry: w.reg.encode() };
    let mut c = base.clone();
    c.pre_state = AppRecord { app_id: APP_ID.to_string(), paused: false, sets: full }.encode();
    assert_eq!(run(&c).err(), Some(ExitCode::NoChange));
    // A new list, unpaused.
    let r = ok(&base);
    assert_eq!(AppRecord::decode(&r.post_state.unwrap().into_inner()).unwrap(), w.app_record(false));
    // Appended to an existing list; the pause flag is kept.
    let mut c = base.clone();
    c.pre_state = AppRecord { app_id: APP_ID.to_string(), paused: true, sets: others[..3].to_vec() }.encode();
    let got = AppRecord::decode(&ok(&c).post_state.unwrap().into_inner()).unwrap();
    assert!(got.paused);
    assert_eq!(got.sets.len(), 4);
    assert_eq!(got.sets[3], AllowedSet { observer_set_id: w.set_id, registry: w.reg.encode() });
}

#[test]
fn disallow_set_steps() {
    let w = world();
    let other = AllowedSet { observer_set_id: [7; 32], registry: vec![7] };
    let mut two = w.app_record(false);
    two.sets.push(other.clone());
    let base = Case::new(w.app(), None, two.encode(), AttestMsg::DisallowSet { app_id: APP_ID.to_string(), observer_set_id: w.set_id }).admin();
    let mut steps = not_admin_steps(w.vp());
    steps.extend(app_id_steps());
    steps.push(step("another app's APP", &["receiver"], ExitCode::BadAccount, |c| c.receiver = pda_actor(&P, &app_seed("other-app"))));
    steps.push(step("no APP record", &["pre_state"], ExitCode::UnknownApp, |c| c.pre_state = vec![]));
    steps.push(step("not an APP record", &["pre_state"], ExitCode::BadRecord, |c| c.pre_state = vec![0x12]));
    steps.push(step("set not listed", &["pre_state"], ExitCode::NoChange, {
        let b = AppRecord { app_id: APP_ID.to_string(), paused: false, sets: vec![other.clone()] }.encode();
        move |c| c.pre_state = b.clone()
    }));
    check_steps("DisallowSet", &base, &steps, None);
    let got = AppRecord::decode(&ok(&base).post_state.unwrap().into_inner()).unwrap();
    assert_eq!(got.sets, vec![other]);
    // The last set: the record stays, with no sets and its pause flag.
    let mut c = base.clone();
    c.pre_state = w.app_record(true).encode();
    let got = AppRecord::decode(&ok(&c).post_state.unwrap().into_inner()).unwrap();
    assert_eq!(got, AppRecord { app_id: APP_ID.to_string(), paused: true, sets: vec![] });
}

#[test]
fn set_app_paused_steps() {
    let w = world();
    let base = Case::new(w.app(), None, w.app_record(false).encode(), AttestMsg::SetAppPaused { app_id: APP_ID.to_string(), paused: true }).admin();
    let mut steps = not_admin_steps(w.vp());
    steps.extend(app_id_steps());
    steps.push(step("another app's APP", &["receiver"], ExitCode::BadAccount, |c| c.receiver = pda_actor(&P, &app_seed("other-app"))));
    steps.push(step("no APP record", &["pre_state"], ExitCode::UnknownApp, |c| c.pre_state = vec![]));
    steps.push(step("not an APP record", &["pre_state"], ExitCode::BadRecord, |c| c.pre_state = vec![0x02]));
    steps.push(step("already paused", &["pre_state"], ExitCode::NoChange, {
        let b = w.app_record(true).encode();
        move |c| c.pre_state = b.clone()
    }));
    check_steps("SetAppPaused", &base, &steps, None);
    assert_eq!(AppRecord::decode(&ok(&base).post_state.unwrap().into_inner()).unwrap(), w.app_record(true));
    // Unpause.
    let mut c = base.clone();
    c.pre_state = w.app_record(true).encode();
    if let AttestMsg::SetAppPaused { paused, .. } = c.msg() {
        *paused = false;
    }
    assert_eq!(AppRecord::decode(&ok(&c).post_state.unwrap().into_inner()).unwrap(), w.app_record(false));
}

#[test]
fn internal_messages_as_root_are_refused() {
    // MAL-1: every message that only P's own actors send, sent as the root.
    let w = world();
    let cases = [
        (w.out(), AttestMsg::MarkOutput { vp_account: *w.vp().account_id.value(), xmr_network: 1, txid: w.txid, output_index: w.output_index, statement_hash: w.hash }),
        (w.app(), AttestMsg::Verify { app_id: APP_ID.to_string(), agreement_id: AGREEMENT, observer_set_id: w.set_id, statement_hash: w.hash, approvals: w.approvals(&[1, 2, 3]) }),
        (w.vp(), AttestMsg::Verified { observer_set_id: w.set_id, statement_hash: w.hash, threshold: 3, approval_count: 3 }),
        (w.app(), AttestMsg::AddSet { app_id: APP_ID.to_string(), observer_set_id: w.set_id, registry: w.reg.encode() }),
        (w.vp(), AttestMsg::Read),
    ];
    for (receiver, msg) in cases {
        let name = msg.name();
        // Even with the admin's grant.
        let c = Case::new(receiver, None, vec![], msg).admin();
        common::reset_verifier_calls();
        assert_eq!(run(&c).err(), Some(ExitCode::BadSender), "{name}");
        assert_eq!(common::verifier_calls(), 0);
    }
}
