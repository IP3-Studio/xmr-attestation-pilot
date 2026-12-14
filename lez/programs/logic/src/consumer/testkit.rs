//! Fixtures for C's tests: ids, records, actors, a stand-in for P that only
//! answers `Read`, and the transaction shapes of design 3.4.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use lee_core::account::{AccountId, Actor, ActorState};
use lee_core::program::ReceiveInput;
use xmr_attest_protocol::{statement_hash, Network, Policy, Statement, MAINNET_GENESIS, STAGENET_GENESIS};
use xmr_lez_wire::pda;
use xmr_lez_wire::records::{
    Agreement, AgrRecord, CfgRecord, UsedPending, VpRecord, CONSUMER_FINAL_TAGS, USED_STAGE_CONFIG,
};
use xmr_lez_wire::{AttestMsg, ConsumerMsg, Record};

use crate::common::{self, ConsumerParams, ExitCode, Outcome};
use crate::sim::{fixture, pda_actor, Receipt, Sim, SimError, Tx};

/// P's address: the one the fixtures' `SetConfig` stores in `CFG` and the
/// fixtures' `Consume` names (ABI v2, B1). It is also P's header account, so
/// P's admin grant is `Actor(P, P)`.
pub const P: [u8; 32] = [0x50; 32];
/// C's address, which is also C's header account: C's admin (A1).
pub const C: [u8; 32] = [0x43; 32];
/// Another program, e.g. a second instance of P that C must not trust.
pub const OTHER: [u8; 32] = [0x99; 32];
/// The deployment's admin account. It was the admin compiled into the v1
/// programs; in ABI v2 it only pays for admin transactions, and its grant
/// `Actor(ADMIN, C)` is refused (`NotAdmin`). Kept for those refusals.
pub const ADMIN: [u8; 32] = [0xAD; 32];
/// Somebody who is not the admin.
pub const MALLORY: [u8; 32] = [0x66; 32];
pub const BENEFICIARY: [u8; 32] = [0xBE; 32];
/// The consumer's allowed set and one it does not allow.
pub const SET: [u8; 32] = [0x5E; 32];
pub const SET_2: [u8; 32] = [0x5F; 32];
pub const APP_ID: &str = fixture::APP_ID;
pub const AGREEMENT: [u8; 32] = [0xA1; 32];
/// The amount the fixture statements carry (1 XMR) and the alpha's cap (10 XMR).
pub const AMOUNT: u64 = 1_000_000_000_000;
pub const CAP: u64 = 10_000_000_000_000;
pub const NOT_AFTER: u64 = 100;

pub const PARAMS: ConsumerParams = ConsumerParams { policy: Policy::StageA };

/// C's handler with [`PARAMS`].
pub fn c(input: &ReceiveInput) -> Outcome {
    crate::consumer::handle(input, &PARAMS)
}

/// A stand-in for P (the real one is written in parallel): `Read` exactly as
/// design 4.7 (the shared handler), every other message refused.
pub fn stub_p(input: &ReceiveInput) -> Outcome {
    common::dispatch(
        input,
        &[],
        AttestMsg::decode,
        |_| Err(ExitCode::BadState),
        |message| match message {
            AttestMsg::Read => common::handle_read(input),
            _ => Err(ExitCode::BadMessage),
        },
    )
}

/// A simulator running C and the stand-in P.
pub fn new_sim() -> Sim {
    let mut sim = Sim::new();
    sim.add_program(C, c);
    sim.add_program(P, stub_p);
    sim
}

// ------------------------------------------------------------------ records

/// A stage-a statement for `agreement_id` under [`SET`].
pub fn statement(agreement_id: [u8; 32], not_after: u64) -> Statement {
    fixture::statement(agreement_id, SET, not_after, false)
}

pub fn bytes(statement: &Statement) -> Vec<u8> {
    statement.encode().unwrap()
}

pub fn hash(statement: &Statement) -> [u8; 32] {
    statement_hash(&bytes(statement))
}

/// The agreement that matches `statement`, with the admin tool's action
/// reference and [`BENEFICIARY`].
pub fn agreement(statement: &Statement, created_at: u64) -> Agreement {
    Agreement {
        app_id: statement.app_id.clone(),
        agreement_id: statement.agreement_id,
        recipient_commitment: statement.recipient_commitment,
        amount_atomic: statement.amount_atomic,
        xmr_network: statement.xmr_network.code(),
        xmr_chain_id: statement.xmr_chain_id,
        confirmations_required: statement.confirmations_required,
        observer_set_id: statement.observer_set_id,
        not_after_lez_height: statement.not_after_lez_height,
        action_reference: pda::action_reference(&statement.agreement_id),
        beneficiary: BENEFICIARY,
        created_at_lez_height: created_at,
    }
}

/// `CFG` for [`APP_ID`]: minimum 3, cap 10 XMR, [`SET`] allowed, bound to [`P`].
pub fn cfg(paused: bool) -> CfgRecord {
    CfgRecord { app_id: APP_ID.to_string(), paused, min_threshold: 3, max_amount_atomic: CAP, allowed_sets: vec![SET], attest_program: P }
}

/// P's `VP` for `statement`, 3-of-n, published at `published_at`.
pub fn vp(statement: &Statement, published_at: u64) -> VpRecord {
    VpRecord {
        protocol_version: 1,
        app_id: statement.app_id.clone(),
        agreement_id: statement.agreement_id,
        statement_hash: hash(statement),
        observer_set_id: statement.observer_set_id,
        threshold: 3,
        approval_count: 3,
        published_at_lez_height: published_at,
        not_after_lez_height: statement.not_after_lez_height,
    }
}

/// `USED-pending` as C6 stages it for a `Consume` that names [`P`].
pub fn pending(statement: &Statement) -> UsedPending {
    UsedPending {
        stage: USED_STAGE_CONFIG,
        statement: bytes(statement),
        statement_hash: hash(statement),
        action_reference: pda::action_reference(&statement.agreement_id),
        min_threshold: 0,
        created_at_lez_height: 0,
        beneficiary: [0; 32],
        attest_program: P,
    }
}

// ------------------------------------------------------------------- actors

pub fn used_actor(s: &Statement) -> Actor {
    pda_actor(&C, &pda::used_seed(&s.app_id, &s.agreement_id))
}
pub fn cfg_actor(app_id: &str) -> Actor {
    pda_actor(&C, &pda::cfg_seed(app_id))
}
pub fn agr_actor(s: &Statement) -> Actor {
    pda_actor(&C, &pda::agr_seed(&s.app_id, &s.agreement_id))
}
pub fn act_actor(s: &Statement) -> Actor {
    pda_actor(&C, &pda::act_seed(&s.app_id, &s.agreement_id))
}
pub fn vp_actor(s: &Statement) -> Actor {
    vp_actor_of(&P, s)
}
/// `program`'s `VP` actor for the statement's keys.
pub fn vp_actor_of(program: &[u8; 32], s: &Statement) -> Actor {
    pda_actor(program, &pda::vp_seed(&s.app_id, &s.agreement_id))
}
/// C's admin grant in ABI v2 (A1): C's own header, `Actor(C, C)`.
pub fn admin_grant() -> Actor {
    Actor::new(AccountId::new(C), AccountId::new(C))
}

/// A delivery to C.
pub fn input(receiver: Actor, from: Option<Actor>, pre_state: Vec<u8>, message: Vec<u8>) -> ReceiveInput {
    ReceiveInput { receiver, from, grants: BTreeSet::new(), pre_state: ActorState::from(pre_state), message }
}

/// A root delivery holding the admin's grant.
pub fn admin_input(receiver: Actor, pre_state: Vec<u8>, message: Vec<u8>) -> ReceiveInput {
    let mut i = input(receiver, None, pre_state, message);
    i.grants.insert(admin_grant());
    i
}

// --------------------------------------------------------------- messages

/// `Consume` naming [`P`].
pub fn consume_msg(statement: &Statement, action_reference: [u8; 32]) -> Vec<u8> {
    consume_msg_with(statement, action_reference, P)
}

/// `Consume` naming `attest_program` (B1).
pub fn consume_msg_with(statement: &Statement, action_reference: [u8; 32], attest_program: [u8; 32]) -> Vec<u8> {
    ConsumerMsg::Consume { statement: bytes(statement), action_reference, attest_program }.encode()
}

pub fn create_msg(a: &Agreement) -> Vec<u8> {
    ConsumerMsg::CreateAgreement {
        app_id: a.app_id.clone(),
        agreement_id: a.agreement_id,
        recipient_commitment: a.recipient_commitment,
        amount_atomic: a.amount_atomic,
        xmr_network: a.xmr_network,
        xmr_chain_id: a.xmr_chain_id,
        confirmations_required: a.confirmations_required,
        observer_set_id: a.observer_set_id,
        not_after_lez_height: a.not_after_lez_height,
        action_reference: a.action_reference,
        beneficiary: a.beneficiary,
    }
    .encode()
}

/// `SetConfig` naming [`P`].
pub fn set_config_msg(app_id: &str, min_threshold: u8, max_amount_atomic: u64, allowed_sets: Vec<[u8; 32]>) -> Vec<u8> {
    set_config_msg_with(app_id, min_threshold, max_amount_atomic, allowed_sets, P)
}

/// `SetConfig` naming `attest_program` (B1).
pub fn set_config_msg_with(
    app_id: &str,
    min_threshold: u8,
    max_amount_atomic: u64,
    allowed_sets: Vec<[u8; 32]>,
    attest_program: [u8; 32],
) -> Vec<u8> {
    ConsumerMsg::SetConfig { app_id: app_id.to_string(), min_threshold, max_amount_atomic, allowed_sets, attest_program }.encode()
}

pub fn set_paused_msg(app_id: &str, paused: bool) -> Vec<u8> {
    ConsumerMsg::SetPaused { app_id: app_id.to_string(), paused }.encode()
}

pub fn block_msg(app_id: &str, agreement_id: [u8; 32]) -> Vec<u8> {
    ConsumerMsg::BlockAgreement { app_id: app_id.to_string(), agreement_id }.encode()
}

// --------------------------------------------------------- transactions (3.4)

/// `Consume`: root `pda:<used_seed>`; `pda:<cfg_seed>`, `pda:<agr_seed>`,
/// `pda:<P>/<vp_seed>@<P>`, `pda:<act_seed>`, the clock; nobody signs.
pub fn consume_tx(statement: &Statement, action_reference: [u8; 32]) -> Tx {
    consume_tx_with(statement, action_reference, P)
}

/// The same, naming `attest_program` in the message and declaring
/// `pda:<attest_program>/<vp_seed>@<attest_program>` (B1).
pub fn consume_tx_with(statement: &Statement, action_reference: [u8; 32], attest_program: [u8; 32]) -> Tx {
    let (app, id) = (statement.app_id.as_str(), &statement.agreement_id);
    Tx::root_pda(&C, &pda::used_seed(app, id), consume_msg_with(statement, action_reference, attest_program))
        .pda(&C, &pda::cfg_seed(app))
        .pda(&C, &pda::agr_seed(app, id))
        .pda(&attest_program, &pda::vp_seed(app, id))
        .pda(&C, &pda::act_seed(app, id))
        .clock()
}

/// `Consume` with the agreement's own action reference.
pub fn consume(statement: &Statement) -> Tx {
    consume_tx(statement, pda::action_reference(&statement.agreement_id))
}

/// `SetConfig` / `SetPaused`: root `pda:<cfg_seed>`, `<C>@<C>:sign` (C's
/// header signs, A1; the admin account pays, which the simulator ignores).
pub fn set_config_tx(app_id: &str, min_threshold: u8, max_amount_atomic: u64, allowed_sets: Vec<[u8; 32]>) -> Tx {
    set_config_tx_with(app_id, min_threshold, max_amount_atomic, allowed_sets, P)
}

/// `SetConfig` naming `attest_program` (B1).
pub fn set_config_tx_with(
    app_id: &str,
    min_threshold: u8,
    max_amount_atomic: u64,
    allowed_sets: Vec<[u8; 32]>,
    attest_program: [u8; 32],
) -> Tx {
    let msg = set_config_msg_with(app_id, min_threshold, max_amount_atomic, allowed_sets, attest_program);
    Tx::root_pda(&C, &pda::cfg_seed(app_id), msg).admin(&C, &C)
}

pub fn set_paused_tx(app_id: &str, paused: bool) -> Tx {
    Tx::root_pda(&C, &pda::cfg_seed(app_id), set_paused_msg(app_id, paused)).admin(&C, &C)
}

/// `CreateAgreement`: root `pda:<agr_seed>`, the clock, `<C>@<C>:sign`.
pub fn create_tx(a: &Agreement) -> Tx {
    Tx::root_pda(&C, &pda::agr_seed(&a.app_id, &a.agreement_id), create_msg(a)).clock().admin(&C, &C)
}

/// `BlockAgreement`: root `pda:<used_seed>`, `<C>@<C>:sign`.
pub fn block_tx(app_id: &str, agreement_id: [u8; 32]) -> Tx {
    Tx::root_pda(&C, &pda::used_seed(app_id, &agreement_id), block_msg(app_id, agreement_id)).admin(&C, &C)
}

/// The same transaction signed by someone else in place of the admin.
pub fn signed_by(mut tx: Tx, signer: Actor) -> Tx {
    tx.declared.retain(|a| *a != admin_grant());
    tx.signers.clear();
    tx.signer(signer)
}

// ------------------------------------------------------------------ running

/// Runs `tx`, which must succeed, and checks that C and P hold only final
/// tags afterwards (design 5.1).
pub fn run_ok(sim: &mut Sim, tx: &Tx) -> Receipt {
    let receipt = sim.execute(tx).unwrap_or_else(|e| panic!("transaction failed: {e:?}"));
    assert_final_tags(sim);
    receipt
}

pub fn assert_final_tags(sim: &Sim) {
    let tags = sim.tags_of(&C);
    assert!(tags.iter().all(|t| CONSUMER_FINAL_TAGS.contains(t)), "C holds a non-final tag: {tags:?}");
}

/// Runs `tx`, which must exit with `code` in delivery `delivery` (0-based),
/// and checks that it changed nothing.
pub fn run_exit(sim: &mut Sim, tx: &Tx, code: ExitCode, delivery: usize) {
    let before = sim.snapshot();
    match sim.execute(tx) {
        Err(SimError::Exit { code: got, delivery: at, .. }) => {
            assert_eq!((got, at), (code, delivery), "expected {code:?} at delivery index {delivery}");
        }
        other => panic!("expected {code:?} at delivery index {delivery}, got {other:?}"),
    }
    assert_eq!(sim.snapshot(), before, "a refused transaction changed state");
}

/// A world ready to consume `statement`: `CFG` configured and unpaused through
/// `SetConfig` and `SetPaused`, `AGR` created through `CreateAgreement` at
/// clock 4 (so `created_at` 5), P's `VP` seeded as published at 6, and the
/// clock at 9 (the consumption lands at h = 10).
pub fn ready(statement: &Statement) -> Sim {
    let mut sim = new_sim();
    run_ok(&mut sim, &set_config_tx(APP_ID, 3, CAP, vec![SET]));
    run_ok(&mut sim, &set_paused_tx(APP_ID, false));
    sim.set_clock(4);
    run_ok(&mut sim, &create_tx(&agreement(statement, 0)));
    sim.seed_record(vp_actor(statement), &vp(statement, 6));
    sim.set_clock(9);
    sim
}

/// The same, with every record seeded directly (no admin transactions).
pub fn seeded(statement: &Statement, cfg: &CfgRecord, agreement: &Agreement, vp: &VpRecord) -> Sim {
    let mut sim = new_sim();
    sim.seed_record(cfg_actor(&statement.app_id), cfg);
    sim.seed_record(agr_actor(statement), &AgrRecord(agreement.clone()));
    sim.seed_record(vp_actor(statement), vp);
    sim.set_clock(9);
    sim
}

/// The development policy's network and genesis, for policy refusals.
pub const DEV_NETWORK: Network = Network::Regtest;
pub const DEV_GENESIS: [u8; 32] = MAINNET_GENESIS;
pub const STAGE_GENESIS: [u8; 32] = STAGENET_GENESIS;

/// Encodes a record (shorthand).
pub fn enc<R: Record>(r: &R) -> Vec<u8> {
    r.encode()
}
