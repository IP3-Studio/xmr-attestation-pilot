//! Per-handler step tests of design 9.1 for C: for each handler, a valid
//! delivery that passes, and for each step an input that differs from it in
//! exactly the aspect that step checks, so it fails that step and nothing
//! earlier could have caught it (every earlier aspect is the valid one's).
//! Where two steps could both fail, a combined case shows which comes first.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use lee_core::account::{AccountId, Actor};
use lee_core::program::Response;
use xmr_attest_protocol::Network;
use xmr_lez_wire::clock::{read_block_id, ClockReply, StateReply};
use xmr_lez_wire::pda;
use xmr_lez_wire::records::{
    ActRecord, AgrPending, AgrRecord, CfgRecord, UsedBlocked, UsedPending, UsedRecord, VpPending, TAG_CFG, TAG_USED_PENDING,
    USED_STAGE_AGREEMENT, USED_STAGE_CLOCK, USED_STAGE_PUBLICATION,
};
use xmr_lez_wire::{ConsumerMsg, Record};

use super::testkit::*;
use crate::common::{clock_actor, pda_actor, ExitCode};

fn code(r: Result<Response, ExitCode>) -> ExitCode {
    match r {
        Err(code) => code,
        Ok(_) => panic!("expected a refusal, got a response"),
    }
}

fn post(r: Result<Response, ExitCode>) -> Response {
    r.unwrap_or_else(|code| panic!("expected a response, got {code:?}"))
}

fn state_reply(state: Vec<u8>) -> Vec<u8> {
    StateReply { state }.encode()
}

fn s() -> xmr_attest_protocol::Statement {
    statement(AGREEMENT, NOT_AFTER)
}

fn other_agreement() -> xmr_attest_protocol::Statement {
    statement([0xA2; 32], NOT_AFTER)
}

// ------------------------------------------------------------------ dispatch

#[test]
fn dispatch_size_then_pending_then_decode() {
    let st = s();
    // Size first, whatever the state: a pending USED with a 2,049-byte message.
    let mut big = consume_msg(&st, [0; 32]);
    big.resize(2049, 0);
    assert_eq!(code(c(&input(used_actor(&st), None, vec![], big.clone()))), ExitCode::MessageTooLarge);
    assert_eq!(code(c(&input(used_actor(&st), Some(clock_actor()), enc(&pending(&st)), big))), ExitCode::MessageTooLarge);
    // Exactly 2,048 bytes passes the size check (and then fails to decode).
    let mut at_limit = consume_msg(&st, [0; 32]);
    at_limit.resize(2048, 0);
    assert_eq!(code(c(&input(used_actor(&st), None, vec![], at_limit))), ExitCode::BadMessage);
    // A pending tag routes to the continuation even if the message is a valid Consume.
    assert_eq!(code(c(&input(used_actor(&st), None, enc(&pending(&st)), consume_msg(&st, [0; 32])))), ExitCode::BadSender);
    // Not pending: strict decode. Trailing byte, unknown variant, empty, bool 2.
    let mut trailing = consume_msg(&st, [0; 32]);
    trailing.push(0);
    for message in [trailing, vec![ConsumerMsg::VARIANTS], vec![], vec![ConsumerMsg::SET_PAUSED, 1, 0, 0, 0, b'a', 2]] {
        assert_eq!(code(c(&input(used_actor(&st), None, vec![], message))), ExitCode::BadMessage);
    }
    // A clock reply or a StateReply at a non-pending actor fails the decode.
    assert_eq!(code(c(&input(used_actor(&st), Some(clock_actor()), vec![], ClockReply::BlockId(9).encode()))), ExitCode::BadMessage);
    assert_eq!(code(c(&input(used_actor(&st), Some(cfg_actor(APP_ID)), vec![], state_reply(enc(&cfg(false)))))), ExitCode::BadMessage);
}

#[test]
fn read_at_any_actor() {
    let st = s();
    // A root Read has no one to reply to (4.7).
    assert_eq!(code(c(&input(cfg_actor(APP_ID), None, enc(&cfg(false)), vec![0]))), ExitCode::BadSender);
    // Any actor gets the state, the record or empty, and the state is kept.
    for (receiver, state) in [(cfg_actor(APP_ID), enc(&cfg(false))), (agr_actor(&st), vec![]), (used_actor(&st), enc(&UsedBlocked))] {
        let reader = pda_actor(&OTHER, &[7; 32]);
        let r = post(c(&input(receiver, Some(reader), state.clone(), vec![0])));
        assert!(r.post_state.is_none());
        assert_eq!(r.sync_messages.len(), 1);
        assert_eq!(r.sync_messages[0].to, reader);
        assert_eq!(StateReply::decode(&r.sync_messages[0].message).unwrap().state, state);
    }
}

// --------------------------------------------------------- root Consume C1-C6

#[test]
fn consume_root_passes_and_stages_the_reads_in_order() {
    let st = s();
    let action = pda::action_reference(&st.agreement_id);
    let r = post(c(&input(used_actor(&st), None, vec![], consume_msg(&st, action))));
    // C6: stage 1 with the statement, its hash and the requested action.
    let staged = UsedPending::decode(&r.post_state.unwrap()).unwrap();
    assert_eq!(staged, pending(&st));
    // Four reads, in this order, seeds only on C's own PDAs.
    let to: Vec<Actor> = r.sync_messages.iter().map(|m| m.to).collect();
    assert_eq!(to, vec![cfg_actor(APP_ID), agr_actor(&st), vp_actor(&st), clock_actor()]);
    let seeds: Vec<Vec<[u8; 32]>> = r.sync_messages.iter().map(|m| m.pda_seeds.iter().map(|s| *s.as_bytes()).collect()).collect();
    assert_eq!(
        seeds,
        vec![vec![pda::cfg_seed(APP_ID)], vec![pda::agr_seed(APP_ID, &st.agreement_id)], vec![], vec![]]
    );
    let messages: Vec<Vec<u8>> = r.sync_messages.iter().map(|m| m.message.clone()).collect();
    assert_eq!(messages, vec![vec![0], vec![0], vec![0], read_block_id()]);
    assert!(r.sync_messages.iter().all(|m| m.grants.is_empty()));
}

#[test]
fn consume_root_each_step() {
    let st = s();
    let action = pda::action_reference(&st.agreement_id);
    let ok = || input(used_actor(&st), None, vec![], consume_msg(&st, action));
    assert!(c(&ok()).is_ok());
    // C1: from an actor.
    let mut i = ok();
    i.from = Some(pda_actor(&OTHER, &[1; 32]));
    assert_eq!(code(c(&i)), ExitCode::BadSender);
    // C2: each statement rule (the bytes patched, since Statement::encode
    // refuses invalid values), then the policy. Offsets for the 27-byte app_id:
    // network 63, amount 128, deposit height 172, confirmations 212, unlock 216.
    let b = bytes(&st);
    let patched = |at: usize, with: &[u8]| {
        let mut x = b.clone();
        x[at..at + with.len()].copy_from_slice(with);
        x
    };
    let cases: Vec<(Vec<u8>, ExitCode)> = vec![
        (b[..b.len() - 1].to_vec(), ExitCode::Truncated),
        ([b.clone(), vec![0]].concat(), ExitCode::TrailingBytes),
        (patched(0, &[2, 0]), ExitCode::BadVersion),
        (patched(34, &[0, 0]), ExitCode::BadAppIdLength),
        (patched(36, b" "), ExitCode::BadAppIdChars),
        (patched(63, &[9]), ExitCode::UnknownNetwork),
        (patched(128, &0u64.to_le_bytes()), ExitCode::ZeroAmount),
        (patched(172, &0u64.to_le_bytes()), ExitCode::ZeroDepositHeight),
        (patched(212, &1001u32.to_le_bytes()), ExitCode::BadConfirmations),
        (patched(216, &1u64.to_le_bytes()), ExitCode::NonZeroUnlockTime),
        (bytes(&xmr_attest_protocol::Statement { xmr_network: DEV_NETWORK, ..st.clone() }), ExitCode::PolicyNetwork),
        (bytes(&xmr_attest_protocol::Statement { xmr_chain_id: DEV_GENESIS, ..st.clone() }), ExitCode::PolicyChainId),
    ];
    for (bytes, expected) in cases {
        let i = input(used_actor(&st), None, vec![], ConsumerMsg::Consume { statement: bytes, action_reference: action, attest_program: P }.encode());
        assert_eq!(code(c(&i)), expected);
    }
    // C3: the USED account of another agreement, and the right account
    // reached under another program.
    let mut i = ok();
    i.receiver = used_actor(&other_agreement());
    assert_eq!(code(c(&i)), ExitCode::BadAccount);
    let mut i = ok();
    i.receiver = Actor::new(used_actor(&st).account_id, AccountId::new(OTHER));
    assert_eq!(code(c(&i)), ExitCode::BadAccount);
    // C4: blocked, consumed, or anything else non-empty.
    for (state, expected) in [
        (enc(&UsedBlocked), ExitCode::AgreementBlocked),
        (vec![0x26, 0xFF], ExitCode::AgreementBlocked),
        (enc(&UsedRecord { statement_hash: hash(&st), action_reference: action, consumed_at_lez_height: 10 }), ExitCode::AlreadyConsumed),
        (vec![0x01], ExitCode::AlreadyConsumed),
    ] {
        let mut i = ok();
        i.pre_state = state.into();
        assert_eq!(code(c(&i)), expected);
    }
    // Order: C1 before C2, C2 before C3, C3 before C4.
    let mut i = input(used_actor(&st), Some(clock_actor()), vec![], ConsumerMsg::Consume { statement: vec![1], action_reference: action, attest_program: P }.encode());
    assert_eq!(code(c(&i)), ExitCode::BadSender);
    i.from = None;
    i.receiver = used_actor(&other_agreement());
    assert_eq!(code(c(&i)), ExitCode::Truncated);
    let mut i = ok();
    i.receiver = used_actor(&other_agreement());
    i.pre_state = enc(&UsedBlocked).into();
    assert_eq!(code(c(&i)), ExitCode::BadAccount);
}

// ------------------------------------------------- USED continuation C7-C23

/// The pending record at `stage` as the earlier stages leave it.
fn pending_at(stage: u8) -> UsedPending {
    let st = s();
    let mut p = pending(&st);
    p.stage = stage;
    if stage >= USED_STAGE_AGREEMENT {
        p.min_threshold = 3;
    }
    if stage >= USED_STAGE_PUBLICATION {
        p.created_at_lez_height = 5;
        p.beneficiary = BENEFICIARY;
    }
    p
}

fn reply(stage: u8, from: Actor, message: Vec<u8>) -> lee_core::program::ReceiveInput {
    input(used_actor(&s()), Some(from), enc(&pending_at(stage)), message)
}

#[test]
fn continuation_record_and_sender() {
    let st = s();
    // The pending record decodes, else BadRecord (before the sender check).
    for state in [vec![TAG_USED_PENDING], vec![TAG_USED_PENDING, 9, 9], enc(&UsedPending { stage: 5, ..pending(&st) }), enc(&UsedPending { stage: 0, ..pending(&st) })] {
        assert_eq!(code(c(&input(used_actor(&st), None, state, vec![]))), ExitCode::BadRecord);
    }
    // A stored statement that no longer decodes: BadRecord.
    let mut broken = pending(&st);
    broken.statement[0] = 2;
    assert_eq!(code(c(&input(used_actor(&st), Some(cfg_actor(APP_ID)), enc(&broken), state_reply(enc(&cfg(false)))))), ExitCode::BadRecord);
    // Exactly one sender per stage; the others' senders, the root, the same
    // account under another program and another agreement's actors are refused.
    let expected = [cfg_actor(APP_ID), agr_actor(&st), vp_actor(&st), clock_actor()];
    let others = [
        pda_actor(&OTHER, &pda::vp_seed(APP_ID, &st.agreement_id)),
        Actor::new(vp_actor(&st).account_id, AccountId::new(C)),
        Actor::new(cfg_actor(APP_ID).account_id, AccountId::new(P)),
        agr_actor(&other_agreement()),
        vp_actor(&other_agreement()),
        cfg_actor("another-app"),
        used_actor(&st),
    ];
    for (k, stage) in [1u8, 2, 3, 4].into_iter().enumerate() {
        let good = expected[k];
        let mut wrong: Vec<Option<Actor>> = expected.iter().filter(|a| **a != good).map(|a| Some(*a)).collect();
        wrong.push(None);
        wrong.extend(others.iter().map(|a| Some(*a)));
        for from in wrong {
            let mut i = reply(stage, good, vec![]);
            i.from = from;
            assert_eq!(code(c(&i)), ExitCode::BadSender, "stage {stage} from {from:?}");
        }
        // The expected sender passes the sender check (and then the empty
        // message fails the reply decode).
        assert_eq!(code(c(&reply(stage, good, vec![]))), ExitCode::BadMessage, "stage {stage}");
    }
}

#[test]
fn config_reply_c7_to_c10() {
    let from = cfg_actor(APP_ID);
    let ok = |cfg: &CfgRecord| reply(1, from, state_reply(enc(cfg)));
    // Passes: stage 2 with the consumer's minimum.
    let r = post(c(&ok(&cfg(false))));
    let next = UsedPending::decode(&r.post_state.unwrap()).unwrap();
    assert_eq!(next, UsedPending { stage: USED_STAGE_AGREEMENT, min_threshold: 3, ..pending(&s()) });
    assert!(r.sync_messages.is_empty());
    // C7: not a StateReply.
    assert_eq!(code(c(&reply(1, from, vec![1, 2]))), ExitCode::BadMessage);
    assert_eq!(code(c(&reply(1, from, ClockReply::BlockId(9).encode()))), ExitCode::BadMessage);
    // C8: absent, or not a CFG record.
    assert_eq!(code(c(&reply(1, from, state_reply(vec![])))), ExitCode::NotConfigured);
    assert_eq!(code(c(&reply(1, from, state_reply(enc(&AgrRecord(agreement(&s(), 5))))))), ExitCode::BadRecord);
    assert_eq!(code(c(&reply(1, from, state_reply(vec![TAG_CFG, 1])))), ExitCode::BadRecord);
    // A v1 CFG (tag 0x20, no P address) is not a v2 CFG.
    assert_eq!(code(c(&reply(1, from, state_reply(v1_cfg(false))))), ExitCode::BadRecord);
    // C9: paused; amount above the cap (equal passes); set not allowed.
    assert_eq!(code(c(&ok(&cfg(true)))), ExitCode::Paused);
    assert_eq!(code(c(&ok(&CfgRecord { max_amount_atomic: AMOUNT - 1, ..cfg(false) }))), ExitCode::AmountAboveCap);
    assert!(c(&ok(&CfgRecord { max_amount_atomic: AMOUNT, ..cfg(false) })).is_ok());
    assert_eq!(code(c(&ok(&CfgRecord { allowed_sets: vec![SET_2], ..cfg(false) }))), ExitCode::SetNotAllowed);
    assert!(c(&ok(&CfgRecord { allowed_sets: vec![SET_2, SET], ..cfg(false) })).is_ok());
    // Order inside C9: Paused, then AmountAboveCap, then SetNotAllowed.
    let all_bad = CfgRecord { paused: true, max_amount_atomic: 1, allowed_sets: vec![SET_2], ..cfg(false) };
    assert_eq!(code(c(&ok(&all_bad))), ExitCode::Paused);
    assert_eq!(code(c(&ok(&CfgRecord { paused: false, ..all_bad }))), ExitCode::AmountAboveCap);
}

#[test]
fn agreement_reply_c11_to_c14() {
    let st = s();
    let from = agr_actor(&st);
    let ok = |a: &xmr_lez_wire::records::Agreement| reply(2, from, state_reply(enc(&AgrRecord(a.clone()))));
    let good = agreement(&st, 5);
    // Passes: stage 3 with created_at and the beneficiary.
    let r = post(c(&ok(&good)));
    let next = UsedPending::decode(&r.post_state.unwrap()).unwrap();
    assert_eq!(next, UsedPending { stage: USED_STAGE_PUBLICATION, created_at_lez_height: 5, beneficiary: BENEFICIARY, ..pending_at(2) });
    // StateReply first.
    assert_eq!(code(c(&reply(2, from, vec![0xFF]))), ExitCode::BadMessage);
    // C11: absent; a pending AGR (0x21) or anything else is BadRecord.
    assert_eq!(code(c(&reply(2, from, state_reply(vec![])))), ExitCode::NoAgreement);
    assert_eq!(code(c(&reply(2, from, state_reply(enc(&AgrPending(good.clone())))))), ExitCode::BadRecord);
    assert_eq!(code(c(&reply(2, from, state_reply(enc(&cfg(false)))))), ExitCode::BadRecord);
    // C12.
    assert_eq!(code(c(&ok(&xmr_lez_wire::records::Agreement { action_reference: [1; 32], ..good.clone() }))), ExitCode::ActionMismatch);
    // C13: each field.
    let mismatches = mismatched_agreements(&good);
    assert_eq!(mismatches.len(), 9);
    for (field, a) in &mismatches {
        assert_eq!(code(c(&ok(a))), ExitCode::AgreementMismatch, "{field}");
    }
    // C12 before C13.
    let both = xmr_lez_wire::records::Agreement { action_reference: [1; 32], amount_atomic: 7, ..good.clone() };
    assert_eq!(code(c(&ok(&both))), ExitCode::ActionMismatch);
    // Fields C13 does not compare: created_at and the beneficiary are taken over.
    let other = xmr_lez_wire::records::Agreement { created_at_lez_height: 0, beneficiary: [7; 32], ..good };
    let next = UsedPending::decode(&post(c(&ok(&other))).post_state.unwrap()).unwrap();
    assert_eq!((next.created_at_lez_height, next.beneficiary), (0, [7; 32]));
}

/// The agreement with exactly one of C13's nine fields changed.
pub(super) fn mismatched_agreements(good: &xmr_lez_wire::records::Agreement) -> Vec<(&'static str, xmr_lez_wire::records::Agreement)> {
    use xmr_lez_wire::records::Agreement;
    vec![
        ("app_id", Agreement { app_id: "another-app".into(), ..good.clone() }),
        ("agreement_id", Agreement { agreement_id: [0xEE; 32], ..good.clone() }),
        ("recipient_commitment", Agreement { recipient_commitment: [0xEE; 32], ..good.clone() }),
        ("amount_atomic", Agreement { amount_atomic: good.amount_atomic + 1, ..good.clone() }),
        ("xmr_network", Agreement { xmr_network: Network::Mainnet.code(), ..good.clone() }),
        ("xmr_chain_id", Agreement { xmr_chain_id: DEV_GENESIS, ..good.clone() }),
        ("confirmations_required", Agreement { confirmations_required: good.confirmations_required + 1, ..good.clone() }),
        ("observer_set_id", Agreement { observer_set_id: SET_2, ..good.clone() }),
        ("not_after_lez_height", Agreement { not_after_lez_height: good.not_after_lez_height + 1, ..good.clone() }),
    ]
}

#[test]
fn publication_reply_c15_to_c20() {
    let st = s();
    let from = vp_actor(&st);
    let ok = |vp: &xmr_lez_wire::records::VpRecord| reply(3, from, state_reply(enc(vp)));
    let good = vp(&st, 6);
    let r = post(c(&ok(&good)));
    assert_eq!(UsedPending::decode(&r.post_state.unwrap()).unwrap(), UsedPending { stage: USED_STAGE_CLOCK, ..pending_at(3) });
    // C15: sender (continuation_record_and_sender), then the StateReply.
    assert_eq!(code(c(&reply(3, from, vec![0, 0, 0]))), ExitCode::BadMessage);
    // C16: absent; a pending VP (0x10) or anything else is BadRecord.
    assert_eq!(code(c(&reply(3, from, state_reply(vec![])))), ExitCode::NotPublished);
    let vp_pending = VpPending {
        stage: 2,
        app_id: APP_ID.into(),
        agreement_id: st.agreement_id,
        statement_hash: hash(&st),
        observer_set_id: SET,
        not_after_lez_height: NOT_AFTER,
        published_at_lez_height: 6,
    };
    assert_eq!(code(c(&reply(3, from, state_reply(enc(&vp_pending))))), ExitCode::BadRecord);
    assert_eq!(code(c(&ok(&xmr_lez_wire::records::VpRecord { protocol_version: 2, ..good.clone() }))), ExitCode::BadRecord);
    // C17.
    assert_eq!(code(c(&ok(&xmr_lez_wire::records::VpRecord { statement_hash: [9; 32], ..good.clone() }))), ExitCode::StatementHashMismatch);
    // C18: the threshold, then the count, each below the minimum (equal passes).
    assert_eq!(code(c(&ok(&xmr_lez_wire::records::VpRecord { threshold: 2, ..good.clone() }))), ExitCode::BelowConsumerMinimum);
    assert_eq!(code(c(&ok(&xmr_lez_wire::records::VpRecord { approval_count: 2, ..good.clone() }))), ExitCode::BelowConsumerMinimum);
    assert!(c(&ok(&xmr_lez_wire::records::VpRecord { threshold: 3, approval_count: 5, ..good.clone() })).is_ok());
    // C19: created_at (5) equal to or after the publication.
    assert_eq!(code(c(&ok(&xmr_lez_wire::records::VpRecord { published_at_lez_height: 5, ..good.clone() }))), ExitCode::AgreementTooLate);
    assert_eq!(code(c(&ok(&xmr_lez_wire::records::VpRecord { published_at_lez_height: 4, ..good.clone() }))), ExitCode::AgreementTooLate);
    // Order: C17 before C18 before C19.
    let all_bad = xmr_lez_wire::records::VpRecord { statement_hash: [9; 32], threshold: 1, published_at_lez_height: 1, ..good.clone() };
    assert_eq!(code(c(&ok(&all_bad))), ExitCode::StatementHashMismatch);
    assert_eq!(code(c(&ok(&xmr_lez_wire::records::VpRecord { statement_hash: hash(&st), ..all_bad }))), ExitCode::BelowConsumerMinimum);
}

#[test]
fn clock_reply_c21_to_c23() {
    let st = s();
    let r = post(c(&reply(4, clock_actor(), ClockReply::BlockId(9).encode())));
    // C23: USED replaces the pending record ...
    let used = UsedRecord::decode(&r.post_state.unwrap()).unwrap();
    assert_eq!(used, UsedRecord { statement_hash: hash(&st), action_reference: pda::action_reference(&st.agreement_id), consumed_at_lez_height: 10 });
    // ... and Complete goes to ACT with act_seed attached and AGR's beneficiary.
    assert_eq!(r.sync_messages.len(), 1);
    let m = &r.sync_messages[0];
    assert_eq!(m.to, act_actor(&st));
    assert_eq!(m.pda_seeds.iter().map(|s| *s.as_bytes()).collect::<Vec<_>>(), vec![pda::act_seed(APP_ID, &st.agreement_id)]);
    assert!(m.grants.is_empty());
    assert_eq!(
        ConsumerMsg::decode(&m.message).unwrap(),
        ConsumerMsg::Complete {
            app_id: APP_ID.into(),
            agreement_id: st.agreement_id,
            statement_hash: hash(&st),
            action_reference: pda::action_reference(&st.agreement_id),
            beneficiary: BENEFICIARY,
            completed_at_lez_height: 10,
        }
    );
    // C21: a Timestamp reply or other bytes; v + 1 overflows.
    assert_eq!(code(c(&reply(4, clock_actor(), ClockReply::Timestamp(9).encode()))), ExitCode::BadMessage);
    assert_eq!(code(c(&reply(4, clock_actor(), vec![0, 1]))), ExitCode::BadMessage);
    assert_eq!(code(c(&reply(4, clock_actor(), ClockReply::BlockId(u64::MAX).encode()))), ExitCode::ClockOverflow);
    // C22: h = not_after passes, h = not_after + 1 is Expired.
    assert!(c(&reply(4, clock_actor(), ClockReply::BlockId(NOT_AFTER - 1).encode())).is_ok());
    assert_eq!(code(c(&reply(4, clock_actor(), ClockReply::BlockId(NOT_AFTER).encode()))), ExitCode::Expired);
    // not_after = 2^64-1: v = 2^64-2 passes (h = 2^64-1).
    let far = statement(AGREEMENT, u64::MAX);
    let mut p = pending(&far);
    p.stage = USED_STAGE_CLOCK;
    let i = input(used_actor(&far), Some(clock_actor()), enc(&p), ClockReply::BlockId(u64::MAX - 1).encode());
    assert_eq!(UsedRecord::decode(&post(c(&i)).post_state.unwrap()).unwrap().consumed_at_lez_height, u64::MAX);
}

// ------------------------------------------------------- Complete C24-C26

#[test]
fn complete_c24_to_c26() {
    let st = s();
    let act = ActRecord {
        app_id: APP_ID.into(),
        agreement_id: st.agreement_id,
        action_reference: pda::action_reference(&st.agreement_id),
        beneficiary: BENEFICIARY,
        statement_hash: hash(&st),
        completed_at_lez_height: 10,
    };
    let msg = |a: &ActRecord| {
        ConsumerMsg::Complete {
            app_id: a.app_id.clone(),
            agreement_id: a.agreement_id,
            statement_hash: a.statement_hash,
            action_reference: a.action_reference,
            beneficiary: a.beneficiary,
            completed_at_lez_height: a.completed_at_lez_height,
        }
        .encode()
    };
    let ok = || input(act_actor(&st), Some(used_actor(&st)), vec![], msg(&act));
    assert_eq!(ActRecord::decode(&post(c(&ok())).post_state.unwrap()).unwrap(), act);
    // C24: the sender is this agreement's USED actor of C.
    for from in [None, Some(used_actor(&other_agreement())), Some(Actor::new(used_actor(&st).account_id, AccountId::new(P))), Some(act_actor(&st)), Some(clock_actor())] {
        let mut i = ok();
        i.from = from;
        assert_eq!(code(c(&i)), ExitCode::BadSender, "{from:?}");
    }
    // C24: the receiver is this agreement's ACT.
    let mut i = ok();
    i.receiver = act_actor(&other_agreement());
    assert_eq!(code(c(&i)), ExitCode::BadAccount);
    // C25.
    let mut i = ok();
    i.pre_state = enc(&act).into();
    assert_eq!(code(c(&i)), ExitCode::AlreadyConsumed);
    // Order: sender before receiver before C25.
    let mut i = ok();
    i.from = None;
    i.receiver = act_actor(&other_agreement());
    assert_eq!(code(c(&i)), ExitCode::BadSender);
    let mut i = ok();
    i.receiver = act_actor(&other_agreement());
    i.pre_state = enc(&act).into();
    assert_eq!(code(c(&i)), ExitCode::BadAccount);
}

// ------------------------------------------------------------- admin (4.6)

/// The admin check's failures for a root admin delivery `ok` (ABI v2, A1:
/// only C's own header grant `Actor(C, C)`, at the root, passes).
fn not_admin_cases(ok: &lee_core::program::ReceiveInput) -> Vec<lee_core::program::ReceiveInput> {
    let mut none = ok.clone();
    none.grants.clear();
    let with = |account: [u8; 32], program: [u8; 32]| {
        let mut i = none.clone();
        i.grants.insert(Actor::new(AccountId::new(account), AccountId::new(program)));
        i
    };
    let mut from_actor = ok.clone();
    from_actor.from = Some(pda_actor(&C, &[1; 32]));
    vec![
        with(MALLORY, C),
        // The deployment's admin account: v1's admin grant, refused in v2.
        with(ADMIN, C),
        with(ADMIN, P),
        // P's own header grant administers P, not C; nor do mixed pairs.
        with(P, P),
        with(P, C),
        with(C, P),
        none,
        from_actor,
    ]
}

/// A v1 `CFG` (tag 0x20, without `attest_program`), as the frozen v1
/// programs wrote it.
fn v1_cfg(paused: bool) -> Vec<u8> {
    let mut v1 = enc(&cfg(paused));
    v1.truncate(v1.len() - 32);
    v1[0] = 0x20;
    v1
}

#[test]
fn set_config_each_step() {
    let ok_msg = set_config_msg(APP_ID, 3, CAP, vec![SET]);
    let ok = || admin_input(cfg_actor(APP_ID), vec![], ok_msg.clone());
    // Empty: CFG created paused.
    assert_eq!(CfgRecord::decode(&post(c(&ok())).post_state.unwrap()).unwrap(), cfg(true));
    for i in not_admin_cases(&ok()) {
        assert_eq!(code(c(&i)), ExitCode::NotAdmin);
    }
    let long = "a".repeat(129);
    for (app, expected) in [("", ExitCode::BadAppIdLength), (long.as_str(), ExitCode::BadAppIdLength), ("bad app", ExitCode::BadAppIdChars)] {
        assert_eq!(code(c(&admin_input(cfg_actor(app), vec![], set_config_msg(app, 3, CAP, vec![SET])))), expected, "{app:?}");
    }
    assert_eq!(code(c(&admin_input(cfg_actor("another-app"), vec![], ok_msg.clone()))), ExitCode::BadAccount);
    for (min, max, sets) in [
        (0u8, CAP, vec![SET]),
        (6, CAP, vec![SET]),
        (3, 0, vec![SET]),
        (3, CAP, vec![]),
        (3, CAP, vec![[1; 32], [2; 32], [3; 32], [4; 32], [5; 32]]),
        (3, CAP, vec![SET, SET_2, SET]),
    ] {
        let i = admin_input(cfg_actor(APP_ID), vec![], set_config_msg(APP_ID, min, max, sets.clone()));
        assert_eq!(code(c(&i)), ExitCode::BadConfig, "{min} {max} {}", sets.len());
    }
    // The bounds themselves pass.
    for (min, max, n) in [(1u8, 1u64, 1u8), (5, u64::MAX, 4)] {
        let sets: Vec<[u8; 32]> = (1..=n).map(|k| [k; 32]).collect();
        assert!(c(&admin_input(cfg_actor(APP_ID), vec![], set_config_msg(APP_ID, min, max, sets))).is_ok());
    }
    // Existing CFG: it must decode (a v1 CFG does not); equal values are
    // NoChange; new values keep the stored flag.
    let mut i = ok();
    i.pre_state = vec![TAG_CFG, 0].into();
    assert_eq!(code(c(&i)), ExitCode::BadRecord);
    let mut i = ok();
    i.pre_state = v1_cfg(true).into();
    assert_eq!(code(c(&i)), ExitCode::BadRecord);
    let mut i = ok();
    i.pre_state = enc(&AgrRecord(agreement(&s(), 5))).into();
    assert_eq!(code(c(&i)), ExitCode::BadRecord);
    for paused in [true, false] {
        let mut i = ok();
        i.pre_state = enc(&cfg(paused)).into();
        assert_eq!(code(c(&i)), ExitCode::NoChange);
        let i = admin_input(cfg_actor(APP_ID), enc(&cfg(paused)), set_config_msg(APP_ID, 4, CAP, vec![SET]));
        assert_eq!(CfgRecord::decode(&post(c(&i)).post_state.unwrap()).unwrap(), CfgRecord { min_threshold: 4, ..cfg(paused) });
    }
    // Order: NotAdmin, app id, receiver, BadConfig, BadRecord, NoChange.
    let mut i = admin_input(cfg_actor("another-app"), vec![TAG_CFG], set_config_msg("bad app", 0, 0, vec![]));
    i.grants.clear();
    assert_eq!(code(c(&i)), ExitCode::NotAdmin);
    let i = admin_input(cfg_actor("another-app"), vec![TAG_CFG], set_config_msg("bad app", 0, 0, vec![]));
    assert_eq!(code(c(&i)), ExitCode::BadAppIdChars);
    let i = admin_input(cfg_actor("another-app"), vec![TAG_CFG], set_config_msg(APP_ID, 0, 0, vec![]));
    assert_eq!(code(c(&i)), ExitCode::BadAccount);
    let i = admin_input(cfg_actor(APP_ID), vec![TAG_CFG], set_config_msg(APP_ID, 0, 0, vec![]));
    assert_eq!(code(c(&i)), ExitCode::BadConfig);
}

/// B1: the first `SetConfig` for an app stores the P address it names in
/// `CFG`; a later `SetConfig` naming another address exits `BadConfig`,
/// whatever its other values, and changes nothing.
#[test]
fn set_config_stores_p_once() {
    // The first SetConfig stores the address it names, whichever it is.
    for named in [P, OTHER] {
        let first = admin_input(cfg_actor(APP_ID), vec![], set_config_msg_with(APP_ID, 3, CAP, vec![SET], named));
        let stored = CfgRecord::decode(&post(c(&first)).post_state.unwrap()).unwrap();
        assert_eq!(stored, CfgRecord { attest_program: named, ..cfg(true) });
    }
    for paused in [true, false] {
        let stored = enc(&cfg(paused));
        // Another address: BadConfig, with the stored values or new ones.
        for other in [OTHER, C, ADMIN, [0; 32]] {
            for (min, sets) in [(3u8, vec![SET]), (4, vec![SET]), (3, vec![SET, SET_2])] {
                let i = admin_input(cfg_actor(APP_ID), stored.clone(), set_config_msg_with(APP_ID, min, CAP, sets.clone(), other));
                assert_eq!(code(c(&i)), ExitCode::BadConfig, "paused {paused}, P {:02x}, min {min}, {} sets", other[0], sets.len());
            }
        }
        // The stored address: equal values are NoChange; new values are
        // written with the stored address and flag.
        let same = admin_input(cfg_actor(APP_ID), stored.clone(), set_config_msg(APP_ID, 3, CAP, vec![SET]));
        assert_eq!(code(c(&same)), ExitCode::NoChange);
        let new = admin_input(cfg_actor(APP_ID), stored.clone(), set_config_msg_with(APP_ID, 4, CAP, vec![SET_2], P));
        let written = CfgRecord::decode(&post(c(&new)).post_state.unwrap()).unwrap();
        assert_eq!(written, CfgRecord { min_threshold: 4, allowed_sets: vec![SET_2], ..cfg(paused) });
    }
    // Order: the range check, then the stored record (BadRecord), then the
    // address, then NoChange.
    let stored = enc(&cfg(true));
    let i = admin_input(cfg_actor(APP_ID), vec![TAG_CFG, 0], set_config_msg_with(APP_ID, 3, CAP, vec![SET], OTHER));
    assert_eq!(code(c(&i)), ExitCode::BadRecord);
    let i = admin_input(cfg_actor(APP_ID), v1_cfg(true), set_config_msg_with(APP_ID, 3, CAP, vec![SET], OTHER));
    assert_eq!(code(c(&i)), ExitCode::BadRecord);
    let i = admin_input(cfg_actor(APP_ID), stored.clone(), set_config_msg_with(APP_ID, 3, CAP, vec![SET], OTHER));
    assert_eq!(code(c(&i)), ExitCode::BadConfig, "another P before NoChange");
    // Each app has its own binding.
    let other_app = admin_input(cfg_actor("another-app"), vec![], set_config_msg_with("another-app", 3, CAP, vec![SET], OTHER));
    assert_eq!(CfgRecord::decode(&post(c(&other_app)).post_state.unwrap()).unwrap().attest_program, OTHER);
    // NotAdmin comes first: neither the deployment's admin account nor P's
    // header can rebind (or bind) an app.
    for signer in [Actor::new(AccountId::new(ADMIN), AccountId::new(C)), Actor::new(AccountId::new(P), AccountId::new(P))] {
        for pre in [vec![], stored.clone()] {
            let mut i = admin_input(cfg_actor(APP_ID), pre, set_config_msg_with(APP_ID, 3, CAP, vec![SET], OTHER));
            i.grants = std::collections::BTreeSet::from([signer]);
            assert_eq!(code(c(&i)), ExitCode::NotAdmin);
        }
    }
}

/// B1 through the simulator: C's header binds P once; rebinding is refused
/// and leaves the state as it was; new values keep the address.
#[test]
fn set_config_binds_p_once_in_a_transaction() {
    let mut sim = new_sim();
    run_ok(&mut sim, &set_config_tx(APP_ID, 3, CAP, vec![SET]));
    assert_eq!(sim.record::<CfgRecord>(&cfg_actor(APP_ID)).unwrap().unwrap(), cfg(true));
    run_exit(&mut sim, &set_config_tx_with(APP_ID, 3, CAP, vec![SET], OTHER), ExitCode::BadConfig, 0);
    run_exit(&mut sim, &set_config_tx_with(APP_ID, 4, CAP, vec![SET_2], OTHER), ExitCode::BadConfig, 0);
    run_ok(&mut sim, &set_config_tx(APP_ID, 4, CAP, vec![SET]));
    assert_eq!(sim.record::<CfgRecord>(&cfg_actor(APP_ID)).unwrap().unwrap(), CfgRecord { min_threshold: 4, ..cfg(true) });
    // Signed by the deployment's admin account, or by P's header: NotAdmin.
    for signer in [Actor::new(AccountId::new(ADMIN), AccountId::new(C)), Actor::new(AccountId::new(P), AccountId::new(P))] {
        run_exit(&mut sim, &signed_by(set_config_tx_with(APP_ID, 5, CAP, vec![SET], OTHER), signer), ExitCode::NotAdmin, 0);
    }
    // The Consume shape still declares the named P's VP (B1 changes no actor list).
    let st = s();
    let tx = consume_tx_with(&st, pda::action_reference(&st.agreement_id), OTHER);
    assert!(tx.declared.contains(&vp_actor_of(&OTHER, &st)) && !tx.declared.contains(&vp_actor(&st)));
}

#[test]
fn set_paused_each_step() {
    let ok = || admin_input(cfg_actor(APP_ID), enc(&cfg(true)), set_paused_msg(APP_ID, false));
    assert_eq!(CfgRecord::decode(&post(c(&ok())).post_state.unwrap()).unwrap(), cfg(false));
    for i in not_admin_cases(&ok()) {
        assert_eq!(code(c(&i)), ExitCode::NotAdmin);
    }
    assert_eq!(code(c(&admin_input(cfg_actor(""), enc(&cfg(true)), set_paused_msg("", false)))), ExitCode::BadAppIdLength);
    assert_eq!(code(c(&admin_input(cfg_actor("a/b"), enc(&cfg(true)), set_paused_msg("a/b", false)))), ExitCode::BadAppIdChars);
    assert_eq!(code(c(&admin_input(cfg_actor("another-app"), enc(&cfg(true)), set_paused_msg(APP_ID, false)))), ExitCode::BadAccount);
    let mut i = ok();
    i.pre_state = vec![].into();
    assert_eq!(code(c(&i)), ExitCode::NotConfigured);
    let mut i = ok();
    i.pre_state = enc(&UsedBlocked).into();
    assert_eq!(code(c(&i)), ExitCode::BadRecord);
    assert_eq!(code(c(&admin_input(cfg_actor(APP_ID), enc(&cfg(false)), set_paused_msg(APP_ID, false)))), ExitCode::NoChange);
    assert_eq!(code(c(&admin_input(cfg_actor(APP_ID), enc(&cfg(true)), set_paused_msg(APP_ID, true)))), ExitCode::NoChange);
    // It changes the flag only.
    let stored = CfgRecord { min_threshold: 5, max_amount_atomic: 7, allowed_sets: vec![SET_2, SET], ..cfg(false) };
    let r = post(c(&admin_input(cfg_actor(APP_ID), enc(&stored), set_paused_msg(APP_ID, true))));
    assert_eq!(CfgRecord::decode(&r.post_state.unwrap()).unwrap(), CfgRecord { paused: true, ..stored });
    // Order: receiver before NotConfigured; NotConfigured before NoChange.
    assert_eq!(code(c(&admin_input(cfg_actor("another-app"), vec![], set_paused_msg(APP_ID, true)))), ExitCode::BadAccount);
}

#[test]
fn block_agreement_each_step() {
    let st = s();
    let ok = || admin_input(used_actor(&st), vec![], block_msg(APP_ID, st.agreement_id));
    assert_eq!(post(c(&ok())).post_state.unwrap().to_vec(), vec![0x26]);
    for i in not_admin_cases(&ok()) {
        assert_eq!(code(c(&i)), ExitCode::NotAdmin);
    }
    assert_eq!(code(c(&admin_input(used_actor(&st), vec![], block_msg("", st.agreement_id)))), ExitCode::BadAppIdLength);
    assert_eq!(code(c(&admin_input(used_actor(&st), vec![], block_msg("x y", st.agreement_id)))), ExitCode::BadAppIdChars);
    assert_eq!(code(c(&admin_input(used_actor(&other_agreement()), vec![], block_msg(APP_ID, st.agreement_id)))), ExitCode::BadAccount);
    let mut i = ok();
    i.pre_state = enc(&UsedBlocked).into();
    assert_eq!(code(c(&i)), ExitCode::NoChange);
    let used = UsedRecord { statement_hash: hash(&st), action_reference: [1; 32], consumed_at_lez_height: 10 };
    let mut i = ok();
    i.pre_state = enc(&used).into();
    assert_eq!(code(c(&i)), ExitCode::AlreadyConsumed);
    // Order: receiver before the state.
    assert_eq!(code(c(&admin_input(used_actor(&other_agreement()), enc(&UsedBlocked), block_msg(APP_ID, st.agreement_id)))), ExitCode::BadAccount);
}

#[test]
fn create_agreement_steps_1_to_5() {
    let st = s();
    let good = agreement(&st, 0);
    let ok = |a: &xmr_lez_wire::records::Agreement| admin_input(agr_actor(&st), vec![], create_msg(a));
    // Passes: AGR-pending and one clock read.
    let r = post(c(&ok(&good)));
    assert_eq!(AgrPending::decode(&r.post_state.unwrap()).unwrap(), AgrPending(good.clone()));
    assert_eq!(r.sync_messages.len(), 1);
    assert_eq!((r.sync_messages[0].to, r.sync_messages[0].message.clone()), (clock_actor(), read_block_id()));
    // A non-zero created_at in the message cannot exist (no such field); the
    // pending record always starts at 0, checked above.
    for i in not_admin_cases(&ok(&good)) {
        assert_eq!(code(c(&i)), ExitCode::NotAdmin);
    }
    use xmr_lez_wire::records::Agreement;
    // Step 2: the statement field rules (13-16, 18), then the policy (20-21).
    for (a, expected) in [
        (Agreement { app_id: String::new(), ..good.clone() }, ExitCode::BadAppIdLength),
        (Agreement { app_id: "a".repeat(129), ..good.clone() }, ExitCode::BadAppIdLength),
        (Agreement { app_id: "Bad App".into(), ..good.clone() }, ExitCode::BadAppIdChars),
        (Agreement { xmr_network: 4, ..good.clone() }, ExitCode::UnknownNetwork),
        (Agreement { amount_atomic: 0, ..good.clone() }, ExitCode::ZeroAmount),
        (Agreement { confirmations_required: 0, ..good.clone() }, ExitCode::BadConfirmations),
        (Agreement { confirmations_required: 1001, ..good.clone() }, ExitCode::BadConfirmations),
        (Agreement { xmr_network: Network::Regtest.code(), ..good.clone() }, ExitCode::PolicyNetwork),
        (Agreement { xmr_network: Network::Mainnet.code(), ..good.clone() }, ExitCode::PolicyNetwork),
        (Agreement { xmr_chain_id: DEV_GENESIS, ..good.clone() }, ExitCode::PolicyChainId),
    ] {
        assert_eq!(code(c(&ok(&a))), expected, "{a:?}");
    }
    // The rules' own order: app id before network before amount before
    // confirmations; every field rule before the policy.
    let bad = Agreement { xmr_network: 9, amount_atomic: 0, confirmations_required: 0, xmr_chain_id: DEV_GENESIS, ..good.clone() };
    assert_eq!(code(c(&ok(&Agreement { app_id: String::new(), ..bad.clone() }))), ExitCode::BadAppIdLength);
    assert_eq!(code(c(&ok(&bad))), ExitCode::UnknownNetwork);
    assert_eq!(code(c(&ok(&Agreement { xmr_network: 1, ..bad.clone() }))), ExitCode::ZeroAmount);
    assert_eq!(code(c(&ok(&Agreement { xmr_network: 1, amount_atomic: 1, ..bad.clone() }))), ExitCode::BadConfirmations);
    assert_eq!(code(c(&ok(&Agreement { xmr_network: 1, amount_atomic: 1, confirmations_required: 1, ..bad }))), ExitCode::PolicyChainId);
    // The development policy accepts what stage-a refuses, and the reverse.
    let dev = Agreement { xmr_network: DEV_NETWORK.code(), xmr_chain_id: DEV_GENESIS, ..good.clone() };
    let dev_params = crate::common::ConsumerParams { policy: xmr_attest_protocol::Policy::Development };
    assert!(crate::consumer::handle(&ok(&dev), &dev_params).is_ok());
    assert_eq!(code(crate::consumer::handle(&ok(&good), &dev_params)), ExitCode::PolicyNetwork);
    // Step 3: the AGR account of another agreement.
    assert_eq!(code(c(&admin_input(agr_actor(&other_agreement()), vec![], create_msg(&good)))), ExitCode::BadAccount);
    // Step 4: AGR exists (any state), never changed.
    for state in [enc(&AgrRecord(agreement(&st, 5))), vec![0x01]] {
        let mut i = ok(&good);
        i.pre_state = state.into();
        assert_eq!(code(c(&i)), ExitCode::AgreementExists);
    }
    // Order: policy before receiver before AgreementExists.
    let i = admin_input(agr_actor(&other_agreement()), enc(&AgrRecord(agreement(&st, 5))), create_msg(&Agreement { xmr_chain_id: DEV_GENESIS, ..good.clone() }));
    assert_eq!(code(c(&i)), ExitCode::PolicyChainId);
    let i = admin_input(agr_actor(&other_agreement()), enc(&AgrRecord(agreement(&st, 5))), create_msg(&good));
    assert_eq!(code(c(&i)), ExitCode::BadAccount);
    let _ = STAGE_GENESIS;
}

#[test]
fn create_agreement_clock_reply_step_6() {
    let st = s();
    let pending = enc(&AgrPending(agreement(&st, 0)));
    let at = |v: u64| input(agr_actor(&st), Some(clock_actor()), pending.clone(), ClockReply::BlockId(v).encode());
    let r = post(c(&at(4)));
    assert_eq!(AgrRecord::decode(&r.post_state.unwrap()).unwrap(), AgrRecord(agreement(&st, 5)));
    assert!(r.sync_messages.is_empty());
    // Sender first.
    for from in [None, Some(cfg_actor(APP_ID)), Some(Actor::new(clock_actor().account_id, AccountId::new(C)))] {
        let mut i = at(4);
        i.from = from;
        assert_eq!(code(c(&i)), ExitCode::BadSender, "{from:?}");
    }
    // The pending record, then the reply, then h, then expiry.
    let mut i = at(4);
    i.pre_state = vec![0x21, 0].into();
    assert_eq!(code(c(&i)), ExitCode::BadRecord);
    let mut i = at(4);
    i.message = ClockReply::Timestamp(4).encode();
    assert_eq!(code(c(&i)), ExitCode::BadMessage);
    assert_eq!(code(c(&at(u64::MAX))), ExitCode::ClockOverflow);
    // Edges: h = not_after accepted, h = not_after + 1 Expired.
    assert_eq!(AgrRecord::decode(&post(c(&at(NOT_AFTER - 1))).post_state.unwrap()).unwrap().0.created_at_lez_height, NOT_AFTER);
    assert_eq!(code(c(&at(NOT_AFTER))), ExitCode::Expired);
    // not_after = 2^64-1 with v = 2^64-2: accepted, created_at = 2^64-1.
    let far = statement(AGREEMENT, u64::MAX);
    let i = input(agr_actor(&far), Some(clock_actor()), enc(&AgrPending(agreement(&far, 0))), ClockReply::BlockId(u64::MAX - 1).encode());
    assert_eq!(AgrRecord::decode(&post(c(&i)).post_state.unwrap()).unwrap().0.created_at_lez_height, u64::MAX);
    // Order: sender before record.
    let mut i = at(4);
    i.from = None;
    i.pre_state = vec![0x21].into();
    assert_eq!(code(c(&i)), ExitCode::BadSender);
}

// ------------------------------------------------------- sizes and policy

#[test]
fn message_and_record_sizes_match_design_2_2_and_3_3() {
    // Alpha: the 27-byte app_id; largest: a 128-byte app_id and four sets.
    let st = s();
    let big_app = "a".repeat(128);
    let big = xmr_attest_protocol::Statement { app_id: big_app.clone(), ..st.clone() };
    // ABI v2 (B1): Consume, USED-pending and CFG each carry P's 32 bytes.
    assert_eq!(consume_msg(&st, [0; 32]).len(), 333);
    assert_eq!(consume_msg(&big, [0; 32]).len(), 434);
    let alpha_pending = pending(&st);
    let big_pending = pending(&big);
    assert_eq!((enc(&alpha_pending).len(), enc(&big_pending).len()), (407, 508));
    assert_eq!((enc(&AgrRecord(agreement(&st, 5))).len(), enc(&AgrRecord(agreement(&big, 5))).len()), (253, 354));
    let big_cfg = CfgRecord { app_id: big_app.clone(), allowed_sets: vec![[1; 32], [2; 32], [3; 32], [4; 32]], ..cfg(false) };
    assert_eq!((enc(&cfg(false)).len(), enc(&big_cfg).len()), (110, 307));
    assert_eq!(v1_cfg(false).len(), 78);
    assert_eq!(enc(&UsedRecord { statement_hash: [0; 32], action_reference: [0; 32], consumed_at_lez_height: 0 }).len(), 73);
    assert_eq!(enc(&UsedBlocked).len(), 1);
    let act = |app: &str| ActRecord {
        app_id: app.into(),
        agreement_id: [0; 32],
        action_reference: [0; 32],
        beneficiary: [0; 32],
        statement_hash: [0; 32],
        completed_at_lez_height: 0,
    };
    assert_eq!((enc(&act(APP_ID)).len(), enc(&act(&big_app)).len()), (168, 269));
    // The admin messages for the alpha's app_id (what the admin tool sends),
    // and Consume's first bytes: variant 1, then the statement's u32 length.
    assert_eq!(create_msg(&agreement(&st, 0)).len(), 245);
    assert_eq!(set_config_msg(APP_ID, 3, CAP, vec![SET]).len(), 109);
    assert_eq!(set_paused_msg(APP_ID, false).len(), 33);
    assert_eq!(block_msg(APP_ID, AGREEMENT).len(), 64);
    assert_eq!(consume_msg(&st, [0; 32])[..5], [1, 8, 1, 0, 0]);
    assert_eq!(ConsumerMsg::Read.encode(), vec![0]);
}

#[test]
fn consume_under_the_development_policy() {
    let dev_params = crate::common::ConsumerParams { policy: xmr_attest_protocol::Policy::Development };
    let dev = crate::sim::fixture::statement(AGREEMENT, SET, NOT_AFTER, true);
    let action = pda::action_reference(&dev.agreement_id);
    let i = input(used_actor(&dev), None, vec![], consume_msg(&dev, action));
    assert!(crate::consumer::handle(&i, &dev_params).is_ok());
    assert_eq!(code(c(&i)), ExitCode::PolicyNetwork);
    let st = s();
    let i = input(used_actor(&st), None, vec![], consume_msg(&st, action));
    assert_eq!(code(crate::consumer::handle(&i, &dev_params)), ExitCode::PolicyNetwork);
}
