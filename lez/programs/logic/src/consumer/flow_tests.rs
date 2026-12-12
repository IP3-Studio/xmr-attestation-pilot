//! Whole flows of C through the simulator (design 9.1), with P stood in by a
//! program that answers `Read` with pre-seeded `VP` records, and the no-panic
//! test for C.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;

use lee_core::account::{AccountId, Actor};
use xmr_attest_protocol::Statement;
use xmr_lez_wire::clock::{read_block_id, ClockReply, StateReply};
use xmr_lez_wire::pda;
use xmr_lez_wire::records::{
    ActRecord, AgrPending, AgrRecord, Agreement, CfgRecord, UsedBlocked, UsedPending, UsedRecord, VpRecord, USED_STAGE_AGREEMENT,
    USED_STAGE_CLOCK, USED_STAGE_PUBLICATION,
};
use xmr_lez_wire::{ConsumerMsg, Record};

use super::step_tests::mismatched_agreements;
use super::testkit::*;
use crate::common::{clock_actor, ExitCode};
use crate::sim::{find_panic, random_input, Corpus, Rng, Sim, SimError};

/// 0-based delivery indices of `Consume` (design 4.5 numbers them from 1).
const ROOT: usize = 0;
const CONFIG_REPLY: usize = 2;
const AGREEMENT_REPLY: usize = 4;
const PUBLICATION_REPLY: usize = 6;
const CLOCK_REPLY: usize = 8;
const COMPLETE: usize = 9;

fn s() -> Statement {
    statement(AGREEMENT, NOT_AFTER)
}

// ------------------------------------------------------------ consumption

#[test]
fn consumption_writes_used_and_act_in_ten_deliveries() {
    let st = s();
    let mut sim = ready(&st);
    let agr: AgrRecord = sim.record(&agr_actor(&st)).unwrap().unwrap();
    assert_eq!(agr.0.created_at_lez_height, 5);
    let before_cfg = sim.state(&cfg_actor(APP_ID)).to_vec();
    let before_vp = sim.state(&vp_actor(&st)).to_vec();
    crate::common::reset_verifier_calls();
    let receipt = run_ok(&mut sim, &consume(&st));
    // Nothing in Consume verifies a signature (4.5, end).
    assert_eq!(crate::common::verifier_calls(), 0);
    // The ten deliveries of 4.5, in order.
    let to: Vec<Actor> = receipt.deliveries.iter().map(|d| d.to).collect();
    let used = used_actor(&st);
    assert_eq!(
        to,
        vec![used, cfg_actor(APP_ID), used, agr_actor(&st), used, vp_actor(&st), used, clock_actor(), used, act_actor(&st)]
    );
    let from: Vec<Option<Actor>> = receipt.deliveries.iter().map(|d| d.from).collect();
    assert_eq!(
        from,
        vec![
            None,
            Some(used),
            Some(cfg_actor(APP_ID)),
            Some(used),
            Some(agr_actor(&st)),
            Some(used),
            Some(vp_actor(&st)),
            Some(used),
            Some(clock_actor()),
            Some(used)
        ]
    );
    // Reads are [0] (C's and P's Read), the clock read is ReadBlockId { 1 }.
    assert_eq!(receipt.deliveries[1].message, vec![0]);
    assert_eq!(receipt.deliveries[3].message, vec![0]);
    assert_eq!(receipt.deliveries[5].message, vec![0]);
    assert_eq!(receipt.deliveries[7].message, read_block_id());
    // Seeds were attached for CFG, AGR and ACT (each receiver holds a grant
    // over itself), not for P's VP.
    assert!(receipt.deliveries[1].grants.contains(&cfg_actor(APP_ID)));
    assert!(receipt.deliveries[3].grants.contains(&agr_actor(&st)));
    assert!(receipt.deliveries[5].grants.is_empty());
    assert!(receipt.deliveries[9].grants.contains(&act_actor(&st)));
    // The pending record moves through stages 1 to 4 and never persists.
    let stages: Vec<u8> = [0usize, 2, 4, 6]
        .iter()
        .map(|i| UsedPending::decode(receipt.deliveries[*i].post_state.as_ref().unwrap()).unwrap().stage)
        .collect();
    assert_eq!(stages, vec![1, 2, 3, 4]);
    // USED and ACT read back; h = 10 (clock 9).
    let action = pda::action_reference(&st.agreement_id);
    let used_rec: UsedRecord = sim.record(&used).unwrap().unwrap();
    assert_eq!(used_rec, UsedRecord { statement_hash: hash(&st), action_reference: action, consumed_at_lez_height: 10 });
    let act: ActRecord = sim.record(&act_actor(&st)).unwrap().unwrap();
    assert_eq!(
        act,
        ActRecord {
            app_id: APP_ID.into(),
            agreement_id: st.agreement_id,
            action_reference: action,
            beneficiary: agr.0.beneficiary,
            statement_hash: hash(&st),
            completed_at_lez_height: 10,
        }
    );
    // Nothing else changed.
    assert_eq!(sim.state(&cfg_actor(APP_ID)), before_cfg.as_slice());
    assert_eq!(sim.state(&vp_actor(&st)), before_vp.as_slice());
    assert_eq!(sim.record::<AgrRecord>(&agr_actor(&st)).unwrap().unwrap(), agr);
}

#[test]
fn beneficiary_is_the_agreements_whoever_sends_it() {
    let st = s();
    let mut sim = ready(&st);
    // A third party's transaction: it also declares a signer of its own (the
    // wallet's payer signs the fee only and is no actor; a signer grants
    // nothing C reads). Consume has no beneficiary field to set.
    let third = Actor::new(AccountId::new([0x3D; 32]), AccountId::new(C));
    run_ok(&mut sim, &consume(&st).signer(third));
    let act: ActRecord = sim.record(&act_actor(&st)).unwrap().unwrap();
    assert_eq!(act.beneficiary, BENEFICIARY);
}

#[test]
fn a_second_consumption_is_refused_at_the_root() {
    let st = s();
    let mut sim = ready(&st);
    run_ok(&mut sim, &consume(&st));
    run_exit(&mut sim, &consume(&st), ExitCode::AlreadyConsumed, ROOT);
    // Even with another action reference, or with the consumer paused since.
    run_exit(&mut sim, &consume_tx(&st, [1; 32]), ExitCode::AlreadyConsumed, ROOT);
    run_ok(&mut sim, &set_paused_tx(APP_ID, true));
    run_exit(&mut sim, &consume(&st), ExitCode::AlreadyConsumed, ROOT);
    // And BlockAgreement has nothing left to block.
    run_exit(&mut sim, &block_tx(APP_ID, st.agreement_id), ExitCode::AlreadyConsumed, ROOT);
}

#[test]
fn a_failure_at_any_delivery_leaves_neither_used_nor_act() {
    let st = s();
    let mut sim = ready(&st);
    let before = sim.snapshot();
    // Delivery 10 (index 9) is the action: CON-004's case. Every other index too.
    for k in 0..10 {
        let err = sim.execute(&consume(&st).fail_at(k, ExitCode::BadState)).unwrap_err();
        assert!(matches!(err, SimError::Exit { code: ExitCode::BadState, delivery, .. } if delivery == k), "{k}: {err:?}");
        assert_eq!(sim.snapshot(), before, "failure at delivery index {k} left a write");
        assert!(sim.record::<UsedRecord>(&used_actor(&st)).is_none());
        assert!(sim.record::<ActRecord>(&act_actor(&st)).is_none());
    }
    // The real ACT refusal at delivery 10 (an ACT that already exists, which C
    // never writes alone) drops the USED staged in delivery 9.
    let act = ActRecord {
        app_id: APP_ID.into(),
        agreement_id: st.agreement_id,
        action_reference: [0; 32],
        beneficiary: [0; 32],
        statement_hash: [0; 32],
        completed_at_lez_height: 1,
    };
    sim.seed_record(act_actor(&st), &act);
    run_exit(&mut sim, &consume(&st), ExitCode::AlreadyConsumed, COMPLETE);
    assert!(sim.record::<UsedRecord>(&used_actor(&st)).is_none());
    // Afterwards the consumption still works once the obstacle is gone.
    sim.seed_state(act_actor(&st), vec![]);
    run_ok(&mut sim, &consume(&st));
}

// --------------------------------------------------------------- refusals

#[test]
fn action_mismatch() {
    let st = s();
    let mut sim = ready(&st);
    run_exit(&mut sim, &consume_tx(&st, [0x77; 32]), ExitCode::ActionMismatch, AGREEMENT_REPLY);
}

#[test]
fn each_agreement_mismatch_field() {
    let st = s();
    let good = agreement(&st, 5);
    for (field, bad) in mismatched_agreements(&good) {
        let mut sim = seeded(&st, &cfg(false), &bad, &vp(&st, 6));
        let before = sim.snapshot();
        match sim.execute(&consume(&st)) {
            Err(SimError::Exit { code: ExitCode::AgreementMismatch, delivery: AGREEMENT_REPLY, .. }) => {}
            other => panic!("{field}: {other:?}"),
        }
        assert_eq!(sim.snapshot(), before, "{field}");
    }
    // The matching agreement, seeded the same way, consumes.
    let mut sim = seeded(&st, &cfg(false), &good, &vp(&st, 6));
    run_ok(&mut sim, &consume(&st));
}

#[test]
fn not_configured_no_agreement_not_published() {
    let st = s();
    // No CFG.
    let mut sim = ready(&st);
    sim.seed_state(cfg_actor(APP_ID), vec![]);
    run_exit(&mut sim, &consume(&st), ExitCode::NotConfigured, CONFIG_REPLY);
    // No AGR.
    let mut sim = ready(&st);
    sim.seed_state(agr_actor(&st), vec![]);
    run_exit(&mut sim, &consume(&st), ExitCode::NoAgreement, AGREEMENT_REPLY);
    // No VP: P's Read of an absent VP replies with an empty state (NP-1). The
    // transaction's pda: evidence admits the absent account.
    let mut sim = ready(&st);
    sim.seed_state(vp_actor(&st), vec![]);
    run_exit(&mut sim, &consume(&st), ExitCode::NotPublished, PUBLICATION_REPLY);
    // An absent VP account that exists with no state (NP-2) reads the same.
    let mut fresh = new_sim();
    run_ok(&mut fresh, &set_config_tx(APP_ID, 3, CAP, vec![SET]));
    run_ok(&mut fresh, &set_paused_tx(APP_ID, false));
    run_ok(&mut fresh, &create_tx(&agreement(&st, 0)));
    fresh.create_account(vp_actor(&st).account_id);
    run_exit(&mut fresh, &consume(&st), ExitCode::NotPublished, PUBLICATION_REPLY);
    // Without the VP evidence a VP account that does not exist is not
    // admitted: the relayer must declare pda:<P>/<vp_seed>@<P> (design 3.4).
    let mut sim = new_sim();
    run_ok(&mut sim, &set_config_tx(APP_ID, 3, CAP, vec![SET]));
    run_ok(&mut sim, &set_paused_tx(APP_ID, false));
    run_ok(&mut sim, &create_tx(&agreement(&st, 0)));
    assert!(!sim.exists(&vp_actor(&st).account_id));
    let mut tx = consume(&st);
    tx.evidence.remove(&vp_actor(&st).account_id);
    let before = sim.snapshot();
    assert!(matches!(sim.execute(&tx), Err(SimError::UnadmittedPublicActor { delivery: 5, .. })));
    assert_eq!(sim.snapshot(), before);
    // CFG, AGR and ACT need no evidence: C attaches their seeds.
    let mut sim = ready(&st);
    let mut tx = consume(&st);
    for a in [cfg_actor(APP_ID), agr_actor(&st), act_actor(&st)] {
        tx.evidence.remove(&a.account_id);
    }
    run_ok(&mut sim, &tx);
}

#[test]
fn statement_hash_mismatch_below_minimum_and_too_late() {
    let st = s();
    // StatementHashMismatch: P's record names another hash.
    let mut sim = ready(&st);
    sim.seed_record(vp_actor(&st), &VpRecord { statement_hash: [9; 32], ..vp(&st, 6) });
    run_exit(&mut sim, &consume(&st), ExitCode::StatementHashMismatch, PUBLICATION_REPLY);
    // BelowConsumerMinimum: a 2-of-n VP under a minimum of 3; a 3-of-5 VP
    // under a minimum of 4 (CON-009's forced SetConfig).
    let mut sim = ready(&st);
    sim.seed_record(vp_actor(&st), &VpRecord { threshold: 2, approval_count: 2, ..vp(&st, 6) });
    run_exit(&mut sim, &consume(&st), ExitCode::BelowConsumerMinimum, PUBLICATION_REPLY);
    let mut sim = ready(&st);
    run_ok(&mut sim, &set_config_tx(APP_ID, 4, CAP, vec![SET]));
    run_exit(&mut sim, &consume(&st), ExitCode::BelowConsumerMinimum, PUBLICATION_REPLY);
    // AgreementTooLate: published at the agreement's height (equal), and before it.
    for published in [5, 4] {
        let mut sim = ready(&st);
        sim.seed_record(vp_actor(&st), &vp(&st, published));
        run_exit(&mut sim, &consume(&st), ExitCode::AgreementTooLate, PUBLICATION_REPLY);
    }
    // One block later is in time.
    let mut sim = ready(&st);
    sim.seed_record(vp_actor(&st), &vp(&st, 6));
    run_ok(&mut sim, &consume(&st));
}

#[test]
fn amount_above_cap_set_not_allowed_paused() {
    let st = s();
    let mut sim = ready(&st);
    run_ok(&mut sim, &set_config_tx(APP_ID, 3, AMOUNT - 1, vec![SET]));
    run_exit(&mut sim, &consume(&st), ExitCode::AmountAboveCap, CONFIG_REPLY);
    run_ok(&mut sim, &set_config_tx(APP_ID, 3, AMOUNT, vec![SET_2]));
    run_exit(&mut sim, &consume(&st), ExitCode::SetNotAllowed, CONFIG_REPLY);
    run_ok(&mut sim, &set_config_tx(APP_ID, 3, AMOUNT, vec![SET_2, SET]));
    run_ok(&mut sim, &set_paused_tx(APP_ID, true));
    run_exit(&mut sim, &consume(&st), ExitCode::Paused, CONFIG_REPLY);
    // CON-010: unpaused, it consumes.
    run_ok(&mut sim, &set_paused_tx(APP_ID, false));
    run_ok(&mut sim, &consume(&st));
}

#[test]
fn a_new_configuration_starts_paused() {
    // CFG created by SetConfig alone refuses Paused until SetPaused(false).
    let st = s();
    let mut sim = new_sim();
    run_ok(&mut sim, &set_config_tx(APP_ID, 3, CAP, vec![SET]));
    run_ok(&mut sim, &create_tx(&agreement(&st, 0)));
    sim.seed_record(vp_actor(&st), &vp(&st, 6));
    sim.set_clock(9);
    run_exit(&mut sim, &consume(&st), ExitCode::Paused, CONFIG_REPLY);
    run_ok(&mut sim, &set_paused_tx(APP_ID, false));
    run_ok(&mut sim, &consume(&st));
}

#[test]
fn blocked_agreement() {
    let st = s();
    // Blocked before anything else exists: no CFG, no AGR, no VP.
    let mut sim = new_sim();
    run_ok(&mut sim, &block_tx(APP_ID, st.agreement_id));
    assert_eq!(sim.state(&used_actor(&st)), &[0x26]);
    // AgreementBlocked at C4, in delivery 1, before any read.
    run_exit(&mut sim, &consume(&st), ExitCode::AgreementBlocked, ROOT);
    // With everything else in place it is still AgreementBlocked at the root.
    let mut sim = ready(&st);
    run_ok(&mut sim, &block_tx(APP_ID, st.agreement_id));
    run_exit(&mut sim, &consume(&st), ExitCode::AgreementBlocked, ROOT);
    run_exit(&mut sim, &consume_tx(&st, [1; 32]), ExitCode::AgreementBlocked, ROOT);
    // Again: NoChange. It reads neither AGR nor the clock: one delivery.
    run_exit(&mut sim, &block_tx(APP_ID, st.agreement_id), ExitCode::NoChange, ROOT);
    // It changed neither AGR nor P's VP.
    assert!(sim.record::<AgrRecord>(&agr_actor(&st)).unwrap().is_ok());
    assert!(sim.record::<VpRecord>(&vp_actor(&st)).unwrap().is_ok());
    // A consumed agreement cannot be blocked.
    let other = statement([0xB2; 32], NOT_AFTER);
    let mut sim = ready(&other);
    run_ok(&mut sim, &consume(&other));
    run_exit(&mut sim, &block_tx(APP_ID, other.agreement_id), ExitCode::AlreadyConsumed, ROOT);
    // BlockAgreement is one delivery.
    let mut sim = new_sim();
    let r = run_ok(&mut sim, &block_tx(APP_ID, [0xC3; 32]));
    assert_eq!(r.deliveries.len(), 1);
}

// ------------------------------------------------------------ expiry (9.1)

/// A world for `st` with seeded records (created 5, published 6) and the clock at `v`.
fn at_clock(st: &Statement, v: u64) -> Sim {
    let mut sim = seeded(st, &cfg(false), &agreement(st, 5), &vp(st, 6));
    sim.set_clock(v);
    sim
}

#[test]
fn consume_expiry_edges() {
    // h = not_after: accepted.
    let st = s();
    let mut sim = at_clock(&st, NOT_AFTER - 1);
    run_ok(&mut sim, &consume(&st));
    assert_eq!(sim.record::<UsedRecord>(&used_actor(&st)).unwrap().unwrap().consumed_at_lez_height, NOT_AFTER);
    // h = not_after + 1: Expired at the clock reply.
    let mut sim = at_clock(&st, NOT_AFTER);
    run_exit(&mut sim, &consume(&st), ExitCode::Expired, CLOCK_REPLY);
    // not_after = 2^64-1, clock 2^64-2: accepted at h = 2^64-1.
    let far = statement(AGREEMENT, u64::MAX);
    let mut sim = at_clock(&far, u64::MAX - 1);
    run_ok(&mut sim, &consume(&far));
    assert_eq!(sim.record::<ActRecord>(&act_actor(&far)).unwrap().unwrap().completed_at_lez_height, u64::MAX);
    // Clock 2^64-1: ClockOverflow.
    let mut sim = at_clock(&far, u64::MAX);
    run_exit(&mut sim, &consume(&far), ExitCode::ClockOverflow, CLOCK_REPLY);
}

#[test]
fn create_agreement_expiry_edges() {
    let st = s();
    let a = agreement(&st, 0);
    // h = not_after: accepted, created_at = not_after.
    let mut sim = new_sim();
    sim.set_clock(NOT_AFTER - 1);
    let r = run_ok(&mut sim, &create_tx(&a));
    assert_eq!(r.deliveries.len(), 3);
    assert_eq!(sim.record::<AgrRecord>(&agr_actor(&st)).unwrap().unwrap(), AgrRecord(agreement(&st, NOT_AFTER)));
    // h = not_after + 1: Expired at the clock reply (index 2).
    let mut sim = new_sim();
    sim.set_clock(NOT_AFTER);
    run_exit(&mut sim, &create_tx(&a), ExitCode::Expired, 2);
    // not_after = 2^64-1, clock 2^64-2: accepted, created_at = 2^64-1.
    let far = statement(AGREEMENT, u64::MAX);
    let mut sim = new_sim();
    sim.set_clock(u64::MAX - 1);
    run_ok(&mut sim, &create_tx(&agreement(&far, 0)));
    assert_eq!(sim.record::<AgrRecord>(&agr_actor(&far)).unwrap().unwrap().0.created_at_lez_height, u64::MAX);
    // Clock 2^64-1: ClockOverflow.
    let mut sim = new_sim();
    sim.set_clock(u64::MAX);
    run_exit(&mut sim, &create_tx(&agreement(&far, 0)), ExitCode::ClockOverflow, 2);
}

// ------------------------------------------------------- admin instructions

#[test]
fn set_config_creates_cfg_paused_and_never_changes_the_flag() {
    // ADM-5.
    let mut sim = new_sim();
    let r = run_ok(&mut sim, &set_config_tx(APP_ID, 3, CAP, vec![SET]));
    assert_eq!(r.deliveries.len(), 1);
    let read = |sim: &Sim| sim.record::<CfgRecord>(&cfg_actor(APP_ID)).unwrap().unwrap();
    assert_eq!(read(&sim), cfg(true));
    // New values keep the flag (still paused).
    run_ok(&mut sim, &set_config_tx(APP_ID, 4, CAP, vec![SET, SET_2]));
    assert_eq!(read(&sim), CfgRecord { min_threshold: 4, allowed_sets: vec![SET, SET_2], ..cfg(true) });
    // Only SetPaused clears it ...
    run_ok(&mut sim, &set_paused_tx(APP_ID, false));
    assert!(!read(&sim).paused);
    // ... and new values keep it cleared ...
    run_ok(&mut sim, &set_config_tx(APP_ID, 3, CAP, vec![SET]));
    assert_eq!(read(&sim), cfg(false));
    // ... until SetPaused sets it; then SetConfig keeps it set.
    run_ok(&mut sim, &set_paused_tx(APP_ID, true));
    run_ok(&mut sim, &set_config_tx(APP_ID, 5, 7, vec![SET_2]));
    assert_eq!(read(&sim), CfgRecord { min_threshold: 5, max_amount_atomic: 7, allowed_sets: vec![SET_2], ..cfg(true) });
    // The same values again: NoChange; the same flag again: NoChange.
    run_exit(&mut sim, &set_config_tx(APP_ID, 5, 7, vec![SET_2]), ExitCode::NoChange, ROOT);
    run_exit(&mut sim, &set_paused_tx(APP_ID, true), ExitCode::NoChange, ROOT);
}

/// Every refusal shared by the admin instructions: no signer, the wrong
/// signer, the admin's signature for P instead of C.
fn not_admin(sim: &mut Sim, tx: &crate::sim::Tx) {
    let mut unsigned = tx.clone();
    unsigned.signers.clear();
    run_exit(sim, &unsigned, ExitCode::NotAdmin, ROOT);
    run_exit(sim, &signed_by(tx.clone(), Actor::new(AccountId::new(MALLORY), AccountId::new(C))), ExitCode::NotAdmin, ROOT);
    run_exit(sim, &signed_by(tx.clone(), Actor::new(AccountId::new(ADMIN), AccountId::new(P))), ExitCode::NotAdmin, ROOT);
}

#[test]
fn set_config_refusals() {
    let mut sim = new_sim();
    let tx = set_config_tx(APP_ID, 3, CAP, vec![SET]);
    not_admin(&mut sim, &tx);
    let long = "a".repeat(129);
    for (app, code) in [("", ExitCode::BadAppIdLength), (long.as_str(), ExitCode::BadAppIdLength), ("x y", ExitCode::BadAppIdChars)] {
        run_exit(&mut sim, &set_config_tx(app, 3, CAP, vec![SET]), code, ROOT);
    }
    // The root at another app's CFG.
    let wrong = crate::sim::Tx::root_pda(&C, &pda::cfg_seed("another-app"), set_config_msg(APP_ID, 3, CAP, vec![SET])).admin(&ADMIN, &C);
    run_exit(&mut sim, &wrong, ExitCode::BadAccount, ROOT);
    for (min, max, sets) in [
        (0u8, CAP, vec![SET]),
        (6, CAP, vec![SET]),
        (3, 0, vec![SET]),
        (3, CAP, vec![]),
        (3, CAP, vec![[1; 32], [2; 32], [3; 32], [4; 32], [5; 32]]),
        (3, CAP, vec![SET, SET]),
    ] {
        run_exit(&mut sim, &set_config_tx(APP_ID, min, max, sets), ExitCode::BadConfig, ROOT);
    }
    // A stored state that is not CFG (never written by C; seeded).
    sim.seed_record(cfg_actor(APP_ID), &UsedBlocked);
    run_exit(&mut sim, &tx, ExitCode::BadRecord, ROOT);
    sim.seed_record(cfg_actor(APP_ID), &cfg(true));
    run_exit(&mut sim, &tx, ExitCode::NoChange, ROOT);
}

#[test]
fn set_paused_refusals() {
    let mut sim = new_sim();
    // NotConfigured before any SetConfig.
    run_exit(&mut sim, &set_paused_tx(APP_ID, false), ExitCode::NotConfigured, ROOT);
    run_ok(&mut sim, &set_config_tx(APP_ID, 3, CAP, vec![SET]));
    let tx = set_paused_tx(APP_ID, false);
    not_admin(&mut sim, &tx);
    run_exit(&mut sim, &set_paused_tx("", false), ExitCode::BadAppIdLength, ROOT);
    run_exit(&mut sim, &set_paused_tx("A", false), ExitCode::BadAppIdChars, ROOT);
    let wrong = crate::sim::Tx::root_pda(&C, &pda::cfg_seed("another-app"), set_paused_msg(APP_ID, false)).admin(&ADMIN, &C);
    run_exit(&mut sim, &wrong, ExitCode::BadAccount, ROOT);
    run_exit(&mut sim, &set_paused_tx(APP_ID, true), ExitCode::NoChange, ROOT);
    run_ok(&mut sim, &tx);
    run_exit(&mut sim, &tx, ExitCode::NoChange, ROOT);
    sim.seed_state(cfg_actor(APP_ID), vec![0x20]);
    run_exit(&mut sim, &tx, ExitCode::BadRecord, ROOT);
}

#[test]
fn block_agreement_refusals() {
    let st = s();
    let mut sim = new_sim();
    let tx = block_tx(APP_ID, st.agreement_id);
    not_admin(&mut sim, &tx);
    run_exit(&mut sim, &block_tx("", st.agreement_id), ExitCode::BadAppIdLength, ROOT);
    run_exit(&mut sim, &block_tx("x\u{e9}", st.agreement_id), ExitCode::BadAppIdChars, ROOT);
    let wrong = crate::sim::Tx::root_pda(&C, &pda::used_seed(APP_ID, &[0xEE; 32]), block_msg(APP_ID, st.agreement_id)).admin(&ADMIN, &C);
    run_exit(&mut sim, &wrong, ExitCode::BadAccount, ROOT);
    run_ok(&mut sim, &tx);
    run_exit(&mut sim, &tx, ExitCode::NoChange, ROOT);
    // Consumed: AlreadyConsumed (a_second_consumption_is_refused_at_the_root
    // and blocked_agreement run it after a real consumption).
}

#[test]
fn create_agreement_refusals_and_write_once() {
    let st = s();
    let good = agreement(&st, 0);
    let mut sim = new_sim();
    not_admin(&mut sim, &create_tx(&good));
    for (a, code) in [
        (Agreement { app_id: String::new(), ..good.clone() }, ExitCode::BadAppIdLength),
        (Agreement { app_id: "with space".into(), ..good.clone() }, ExitCode::BadAppIdChars),
        (Agreement { xmr_network: 7, ..good.clone() }, ExitCode::UnknownNetwork),
        (Agreement { amount_atomic: 0, ..good.clone() }, ExitCode::ZeroAmount),
        (Agreement { confirmations_required: 0, ..good.clone() }, ExitCode::BadConfirmations),
        (Agreement { xmr_network: DEV_NETWORK.code(), ..good.clone() }, ExitCode::PolicyNetwork),
        (Agreement { xmr_chain_id: DEV_GENESIS, ..good.clone() }, ExitCode::PolicyChainId),
    ] {
        run_exit(&mut sim, &create_tx(&a), code, ROOT);
    }
    let wrong = crate::sim::Tx::root_pda(&C, &pda::agr_seed(APP_ID, &[0xEE; 32]), create_msg(&good)).clock().admin(&ADMIN, &C);
    run_exit(&mut sim, &wrong, ExitCode::BadAccount, ROOT);
    // Created at h = 1 (clock 0); a second CreateAgreement, even with other
    // values, is AgreementExists (CON-007) and changes nothing.
    run_ok(&mut sim, &create_tx(&good));
    assert_eq!(sim.record::<AgrRecord>(&agr_actor(&st)).unwrap().unwrap(), AgrRecord(agreement(&st, 1)));
    run_exit(&mut sim, &create_tx(&good), ExitCode::AgreementExists, ROOT);
    run_exit(&mut sim, &create_tx(&Agreement { beneficiary: [1; 32], ..good }), ExitCode::AgreementExists, ROOT);
    // The clock must be declared (an engine refusal, not an exit code).
    let mut sim2 = new_sim();
    let mut tx = create_tx(&agreement(&st, 0));
    tx.declared.remove(&clock_actor());
    assert!(matches!(sim2.execute(&tx), Err(SimError::UndeclaredActor { delivery: 1, .. })));
}

#[test]
fn agreement_created_after_publication_is_too_late() {
    // CON-007's program side: VP published at 6, AGR created at 6 and at 7.
    let st = s();
    for clock in [5u64, 6] {
        let mut sim = new_sim();
        run_ok(&mut sim, &set_config_tx(APP_ID, 3, CAP, vec![SET]));
        run_ok(&mut sim, &set_paused_tx(APP_ID, false));
        sim.seed_record(vp_actor(&st), &vp(&st, 6));
        sim.set_clock(clock);
        run_ok(&mut sim, &create_tx(&agreement(&st, 0)));
        sim.set_clock(20);
        run_exit(&mut sim, &consume(&st), ExitCode::AgreementTooLate, PUBLICATION_REPLY);
    }
}

#[test]
fn read_of_c_records_by_another_program() {
    // P's stand-in cannot read C, but C's Read answers any actor: here C's own
    // USED reading CFG is the flow above; a root Read is refused.
    let mut sim = new_sim();
    run_ok(&mut sim, &set_config_tx(APP_ID, 3, CAP, vec![SET]));
    run_exit(&mut sim, &crate::sim::Tx::new(cfg_actor(APP_ID), vec![0]), ExitCode::BadSender, ROOT);
    // An internal message sent as root is refused: Complete at ACT.
    let st = s();
    let complete = ConsumerMsg::Complete {
        app_id: APP_ID.into(),
        agreement_id: st.agreement_id,
        statement_hash: hash(&st),
        action_reference: [0; 32],
        beneficiary: [0; 32],
        completed_at_lez_height: 1,
    };
    let tx = crate::sim::Tx::root_pda(&C, &pda::act_seed(APP_ID, &st.agreement_id), complete.encode());
    run_exit(&mut sim, &tx, ExitCode::BadSender, ROOT);
    // A Consume aimed at another agreement's USED.
    let wrong = crate::sim::Tx::root_pda(&C, &pda::used_seed(APP_ID, &[0xEE; 32]), consume_msg(&st, [0; 32]));
    run_exit(&mut sim, &wrong, ExitCode::BadAccount, ROOT);
}

// ------------------------------------------------------------- with real P

/// The one flow that runs P's real handler instead of the stand-in (it
/// depends on `attest::handle`'s fixed signature and the wire messages only):
/// register and allow a 3-of-5 set, configure C, create the agreement, see
/// `NotPublished`, publish through P, consume through C, then refuse a replay
/// and an agreement created after its publication. If P is unfinished when
/// this runs, the stand-in flows above still cover C.
#[test]
fn publish_with_the_real_p_then_consume() {
    use crate::common::AttestParams;
    use crate::sim::{fixture, Tx};
    use xmr_attest_protocol::Policy;
    use xmr_lez_wire::AttestMsg;
    let attest_params = AttestParams { admin: ADMIN, policy: Policy::StageA };
    let mut sim = Sim::new();
    sim.add_program(P, move |i| crate::attest::handle(i, &attest_params));
    sim.add_program(C, c);
    let reg = fixture::registry(3, 5, 0);
    let set = reg.observer_set_id();
    run_ok(&mut sim, &Tx::root_pda(&P, &pda::set_seed(&set), AttestMsg::RegisterSet { registry: reg.encode() }.encode()).admin(&ADMIN, &P));
    let allow = AttestMsg::AllowSet { app_id: APP_ID.into(), observer_set_id: set }.encode();
    run_ok(&mut sim, &Tx::root_pda(&P, &pda::set_seed(&set), allow).pda(&P, &pda::app_seed(APP_ID)).admin(&ADMIN, &P));
    run_ok(&mut sim, &set_config_tx(APP_ID, 3, CAP, vec![set]));
    run_ok(&mut sim, &set_paused_tx(APP_ID, false));
    let publish_tx = |st: &Statement, signers: &[u8]| {
        let message = AttestMsg::Publish { statement: bytes(st), approvals: fixture::approvals(signers, &hash(st)) }.encode();
        Tx::root_pda(&P, &pda::vp_seed(APP_ID, &st.agreement_id), message)
            .pda(&P, &pda::out_seed(st.xmr_network.code(), &st.txid, st.output_index))
            .pda(&P, &pda::app_seed(APP_ID))
            .clock()
    };
    // Agreement at h = 5, consume before publication, publish at h = 6, consume at h = 10.
    let st = fixture::statement(AGREEMENT, set, NOT_AFTER, false);
    sim.set_clock(4);
    run_ok(&mut sim, &create_tx(&agreement(&st, 0)));
    run_exit(&mut sim, &consume(&st), ExitCode::NotPublished, PUBLICATION_REPLY);
    sim.set_clock(5);
    assert_eq!(run_ok(&mut sim, &publish_tx(&st, &[1, 2, 3])).deliveries.len(), 6);
    let published: VpRecord = sim.record(&vp_actor(&st)).unwrap().unwrap();
    assert_eq!((published.statement_hash, published.published_at_lez_height), (hash(&st), 6));
    sim.set_clock(9);
    assert_eq!(run_ok(&mut sim, &consume(&st)).deliveries.len(), 10);
    let act: ActRecord = sim.record(&act_actor(&st)).unwrap().unwrap();
    assert_eq!((act.statement_hash, act.beneficiary, act.completed_at_lez_height), (hash(&st), BENEFICIARY, 10));
    assert!(sim.tags_of(&P).iter().all(|t| xmr_lez_wire::records::ATTEST_FINAL_TAGS.contains(t)));
    run_exit(&mut sim, &consume(&st), ExitCode::AlreadyConsumed, ROOT);
    // Published first (h = 11), agreement afterwards (h = 12): AgreementTooLate.
    let late = Statement { txid: [0x35; 32], ..fixture::statement([0xA3; 32], set, NOT_AFTER, false) };
    sim.set_clock(10);
    run_ok(&mut sim, &publish_tx(&late, &[3, 4, 5]));
    sim.set_clock(11);
    run_ok(&mut sim, &create_tx(&agreement(&late, 0)));
    run_exit(&mut sim, &consume(&late), ExitCode::AgreementTooLate, PUBLICATION_REPLY);
}

// ------------------------------------------------------- no panics (9.1)

/// 10,000 seeded random and mutated inputs per corpus, one corpus per
/// handler, so that each handler's deep paths are reached as well as the
/// dispatch: each must return a response or an exit code.
#[test]
fn no_input_panics_c() {
    let st = s();
    let other = statement([0xA2; 32], u64::MAX);
    let good_agr = agreement(&st, 5);
    let used = used_actor(&st);
    let p = |stage: u8| {
        let mut x = pending(&st);
        x.stage = stage;
        if stage >= USED_STAGE_AGREEMENT {
            x.min_threshold = 3;
        }
        if stage >= USED_STAGE_PUBLICATION {
            x.created_at_lez_height = 5;
            x.beneficiary = BENEFICIARY;
        }
        enc(&x)
    };
    let all_states = vec![
        p(1),
        p(2),
        p(3),
        p(USED_STAGE_CLOCK),
        enc(&AgrPending(agreement(&st, 0))),
        enc(&cfg(false)),
        enc(&cfg(true)),
        enc(&AgrRecord(good_agr.clone())),
        enc(&UsedRecord { statement_hash: hash(&st), action_reference: [1; 32], consumed_at_lez_height: 10 }),
        enc(&UsedBlocked),
        enc(&vp(&st, 6)),
        vec![],
    ];
    let replies = vec![
        StateReply { state: enc(&cfg(false)) }.encode(),
        StateReply { state: enc(&AgrRecord(good_agr.clone())) }.encode(),
        StateReply { state: enc(&vp(&st, 6)) }.encode(),
        StateReply { state: vec![] }.encode(),
        ClockReply::BlockId(9).encode(),
        ClockReply::BlockId(u64::MAX).encode(),
        ClockReply::BlockId(u64::MAX - 1).encode(),
        ClockReply::Timestamp(9).encode(),
    ];
    let admin_msgs = vec![
        set_config_msg(APP_ID, 3, CAP, vec![SET]),
        set_config_msg(APP_ID, 0, 0, vec![]),
        set_paused_msg(APP_ID, false),
        set_paused_msg(APP_ID, true),
        block_msg(APP_ID, st.agreement_id),
        create_msg(&agreement(&st, 0)),
        create_msg(&agreement(&other, 0)),
    ];
    let complete = ConsumerMsg::Complete {
        app_id: APP_ID.into(),
        agreement_id: st.agreement_id,
        statement_hash: hash(&st),
        action_reference: [1; 32],
        beneficiary: BENEFICIARY,
        completed_at_lez_height: 10,
    }
    .encode();
    let consume_msgs = vec![consume_msg(&st, pda::action_reference(&st.agreement_id)), consume_msg(&other, [0; 32]), bytes(&st)];
    let actors = vec![used, cfg_actor(APP_ID), agr_actor(&st), vp_actor(&st), act_actor(&st), clock_actor(), used_actor(&other)];
    let grants = vec![admin_grant(), Actor::new(AccountId::new(ADMIN), AccountId::new(P))];
    let corpora: Vec<(&str, Corpus)> = vec![
        (
            "root Consume",
            Corpus { receivers: vec![used, used_actor(&other)], senders: vec![], messages: consume_msgs.clone(), states: all_states.clone(), grants: vec![] },
        ),
        ("config reply", Corpus { receivers: vec![used], senders: vec![cfg_actor(APP_ID)], messages: replies.clone(), states: vec![p(1)], grants: vec![] }),
        ("agreement reply", Corpus { receivers: vec![used], senders: vec![agr_actor(&st)], messages: replies.clone(), states: vec![p(2)], grants: vec![] }),
        ("publication reply", Corpus { receivers: vec![used], senders: vec![vp_actor(&st)], messages: replies.clone(), states: vec![p(3)], grants: vec![] }),
        ("clock reply", Corpus { receivers: vec![used], senders: vec![clock_actor()], messages: replies.clone(), states: vec![p(4)], grants: vec![] }),
        (
            "Complete",
            Corpus { receivers: vec![act_actor(&st)], senders: vec![used], messages: vec![complete.clone()], states: vec![vec![], enc(&UsedBlocked)], grants: vec![] },
        ),
        (
            "admin",
            Corpus {
                receivers: vec![cfg_actor(APP_ID), used, agr_actor(&st)],
                senders: vec![],
                messages: admin_msgs.clone(),
                states: all_states.clone(),
                grants: grants.clone(),
            },
        ),
        (
            "CreateAgreement clock reply",
            Corpus { receivers: vec![agr_actor(&st)], senders: vec![clock_actor()], messages: replies.clone(), states: vec![enc(&AgrPending(agreement(&st, 0)))], grants: vec![] },
        ),
        (
            "everything",
            Corpus {
                receivers: actors.clone(),
                senders: actors,
                messages: [consume_msgs, replies, admin_msgs, vec![complete, vec![0]]].concat(),
                states: all_states,
                grants,
            },
        ),
    ];
    for (k, (name, corpus)) in corpora.iter().enumerate() {
        let seed = 0xC0_0000 + k as u64;
        let found = find_panic(c, corpus, 10_000, seed);
        assert!(found.is_none(), "{name}: {:?}", found.map(|(i, m)| (m, i)));
        // The same 10,000 inputs again, tallied: every corpus reaches its
        // handler's success path and several distinct refusals, so the
        // random inputs get past the dispatch.
        let mut rng = Rng::new(seed);
        let mut outcomes: BTreeMap<&'static str, usize> = BTreeMap::new();
        for _ in 0..10_000 {
            let key = match c(&random_input(&mut rng, corpus)) {
                Ok(_) => "ok",
                Err(code) => code.name(),
            };
            *outcomes.entry(key).or_default() += 1;
        }
        println!("{name}: {outcomes:?}");
        assert!(outcomes.contains_key("ok"), "{name}: no input reached the success path: {outcomes:?}");
        assert!(outcomes.len() >= 5, "{name}: too few distinct outcomes: {outcomes:?}");
    }
}
