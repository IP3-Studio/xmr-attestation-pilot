//! `Consume` (design 4.5): one transaction, ten deliveries.
//!
//! | # | Actor | Handler |
//! |--:|---|---|
//! | 1 | `USED` | root `Consume`: C1-C6 ([`consume`]) |
//! | 2 | `CFG` | `Read` (4.7) |
//! | 3 | `USED` | config reply, stage 1: C7-C10, with the binding check C9a |
//! | 4 | `AGR` | `Read` |
//! | 5 | `USED` | agreement reply, stage 2: C11-C14 |
//! | 6 | P's `VP` | P's `Read` |
//! | 7 | `USED` | publication reply, stage 3: C15-C20 |
//! | 8 | clock | `ReadBlockId { granularity: 1 }` |
//! | 9 | `USED` | clock reply, stage 4: C21-C23 |
//! | 10 | `ACT` | `Complete`: C24-C26 ([`complete`]) |
//!
//! Deliveries 3, 5, 7 and 9 are [`on_reply`]: the receiver's state is the
//! `USED-pending` record (tag 0x28), whose stage names the one sender it
//! accepts (4.2). `USED` (C23) and `ACT` (C26) are written in one
//! transaction after every check (5.3).
//!
//! P's address is not compiled in (ABI v2, B1). The `Consume` names it
//! (`attest_program`); C6 sends P's `Read` there and keeps the name in
//! `USED-pending`. Stage 1 refuses a name other than `CFG.attest_program`
//! with `AttestProgramMismatch` (C9a), and C15 accepts P's reply only from
//! the `VP` actor of the pending name. Stage 1 (delivery 3) runs before P's
//! `Read` (delivery 6), so a `Consume` naming another program ends before
//! any delivery to that program, and the whole transaction is discarded.

use lee_core::account::Actor;
use lee_core::program::ReceiveInput;
use xmr_attest_protocol::{statement_hash, Statement};
use xmr_lez_wire::pda;
use xmr_lez_wire::records::{
    ActRecord, AgrRecord, CfgRecord, UsedPending, UsedRecord, VpRecord, TAG_USED_BLOCKED, USED_STAGE_AGREEMENT, USED_STAGE_CLOCK,
    USED_STAGE_CONFIG, USED_STAGE_PUBLICATION,
};
use xmr_lez_wire::{AttestMsg, ConsumerMsg};

use crate::common::{self, ConsumerParams, Exit, ExitCode, Outcome};

/// Delivery 1, `USED`, root `Consume { statement, action_reference,
/// attest_program }` (C1-C6).
pub(super) fn consume(
    input: &ReceiveInput,
    params: &ConsumerParams,
    statement_bytes: Vec<u8>,
    action_reference: [u8; 32],
    attest_program: [u8; 32],
) -> Outcome {
    // C1. A root call only.
    common::require_root(input)?;
    // C2. The statement's own rules (10-19), then the compiled-in policy (20-21).
    let statement = common::decode_statement(&statement_bytes)?;
    common::check_policy(&statement, params.policy)?;
    // C3. The receiver is this agreement's canonical USED account.
    let app_id = statement.app_id.as_str();
    let agreement_id = &statement.agreement_id;
    common::require_receiver(input, &pda::used_seed(app_id, agreement_id))?;
    // C4. Replay check, first: any USED state, the admin's block included.
    if let Some(tag) = input.pre_state.first() {
        return Err(if *tag == TAG_USED_BLOCKED { ExitCode::AgreementBlocked } else { ExitCode::AlreadyConsumed });
    }
    // C5. The consumer recomputes the hash itself (ADDENDUM 8).
    let hash = statement_hash(&statement_bytes);
    // C6. Stage 1 and the four reads, in this order: CFG, AGR (own PDAs,
    // seeds attached), the named P's VP (no seed: seed admission needs the
    // sender to be P; the transaction carries the evidence), the clock. The
    // name is not trusted yet: stage 1 compares it with CFG (C9a) before
    // this Read is delivered, and C15 accepts the reply only from it.
    let cfg_read = common::sync_to_own_pda(input, pda::cfg_seed(app_id), ConsumerMsg::Read.encode());
    let agr_read = common::sync_to_own_pda(input, pda::agr_seed(app_id, agreement_id), ConsumerMsg::Read.encode());
    let vp_read = common::sync(vp_actor(&attest_program, &statement), AttestMsg::Read.encode());
    let pending = UsedPending {
        stage: USED_STAGE_CONFIG,
        statement: statement_bytes,
        statement_hash: hash,
        action_reference,
        min_threshold: 0,
        created_at_lez_height: 0,
        beneficiary: [0; 32],
        attest_program,
    };
    Ok(common::write(&pending).send(cfg_read).send(agr_read).send(vp_read).send(common::read_clock()))
}

/// `program`'s `VP` actor for the statement's keys:
/// `Actor(account(program, vp_seed), program)`.
fn vp_actor(program: &[u8; 32], statement: &Statement) -> Actor {
    common::pda_actor(program, &pda::vp_seed(&statement.app_id, &statement.agreement_id))
}

/// The one sender a `USED-pending` record accepts in its stage (design 4.2):
/// `Actor(CFG, C)`, `Actor(AGR, C)`, `Actor(account(P_ADDR, vp_seed), P_ADDR)`
/// for the pending statement's keys, then `clock_actor()`. `P_ADDR` is the
/// pending record's `attest_program` (C15), the one the `Consume` named; it
/// equals `CFG.attest_program` once stage 1 has passed (C9a).
fn expected_sender(input: &ReceiveInput, pending: &UsedPending, statement: &Statement) -> Result<Actor, Exit> {
    let app_id = statement.app_id.as_str();
    let agreement_id = &statement.agreement_id;
    match pending.stage {
        USED_STAGE_CONFIG => Ok(common::own_pda_actor(input, &pda::cfg_seed(app_id))),
        USED_STAGE_AGREEMENT => Ok(common::own_pda_actor(input, &pda::agr_seed(app_id, agreement_id))),
        USED_STAGE_PUBLICATION => Ok(vp_actor(&pending.attest_program, statement)),
        USED_STAGE_CLOCK => Ok(common::clock_actor()),
        // Unreachable: the record's decoder accepts stages 1 to 4 only.
        _ => Err(ExitCode::BadRecord),
    }
}

/// Deliveries 3, 5, 7 and 9: a reply at `USED` while it holds `USED-pending`.
///
/// The pending record is decoded first (`BadRecord`), because the sender it
/// accepts depends on its stage, the pending statement's keys and, at stage
/// 3, the pending P; then the sender (`BadSender`, C7, C15, C21 and 4.2);
/// then the stage's checks. `_params` is not needed here: the policy was
/// checked at C2, and P's address is the pending record's (B1). The
/// dispatcher in `consumer.rs` still passes it.
pub(super) fn on_reply(input: &ReceiveInput, _params: &ConsumerParams) -> Outcome {
    let pending: UsedPending = common::decode_record(&input.pre_state)?;
    // Decoded at C2 before it was staged, so this cannot fail unless the
    // stored record is wrong.
    let statement = Statement::decode(&pending.statement).map_err(|_| ExitCode::BadRecord)?;
    common::require_sender(input, &expected_sender(input, &pending, &statement)?)?;
    match pending.stage {
        USED_STAGE_CONFIG => config_reply(input, pending, &statement),
        USED_STAGE_AGREEMENT => agreement_reply(input, pending, &statement),
        USED_STAGE_PUBLICATION => publication_reply(input, pending),
        USED_STAGE_CLOCK => clock_reply(input, pending, statement),
        _ => Err(ExitCode::BadRecord),
    }
}

/// Delivery 3, config reply (stage 1): C7-C10, with the binding check C9a.
fn config_reply(input: &ReceiveInput, mut pending: UsedPending, statement: &Statement) -> Outcome {
    // C7. The reply decodes as lee_core's StateReply.
    let state = common::state_reply(input)?;
    // C8. No CFG for the app.
    if state.is_empty() {
        return Err(ExitCode::NotConfigured);
    }
    let cfg: CfgRecord = common::decode_record(&state)?;
    // C9. Pause, the per-agreement amount cap, the consumer's allowed sets.
    if cfg.paused {
        return Err(ExitCode::Paused);
    }
    if statement.amount_atomic > cfg.max_amount_atomic {
        return Err(ExitCode::AmountAboveCap);
    }
    if !cfg.allowed_sets.contains(&statement.observer_set_id) {
        return Err(ExitCode::SetNotAllowed);
    }
    // C9a. The binding check (B1): the P this Consume named is the one the
    // admin bound to the app. It runs at delivery 3, before P's Read
    // (delivery 6), so a Consume naming another program exits before any
    // delivery to it, and the whole transaction is discarded (5.1).
    if pending.attest_program != cfg.attest_program {
        return Err(ExitCode::AttestProgramMismatch);
    }
    // C10.
    pending.min_threshold = cfg.min_threshold;
    pending.stage = USED_STAGE_AGREEMENT;
    Ok(common::write(&pending))
}

/// Delivery 5, agreement reply (stage 2): C11-C14.
fn agreement_reply(input: &ReceiveInput, mut pending: UsedPending, statement: &Statement) -> Outcome {
    let state = common::state_reply(input)?;
    // C11. No AGR, else it must decode with tag 0x22 (a pending 0x21 is BadRecord).
    if state.is_empty() {
        return Err(ExitCode::NoAgreement);
    }
    let AgrRecord(agr) = common::decode_record(&state)?;
    // C12. The caller can only name the stored action.
    if agr.action_reference != pending.action_reference {
        return Err(ExitCode::ActionMismatch);
    }
    // C13. Every field the agreement fixes equals the statement's.
    let same = agr.app_id == statement.app_id
        && agr.agreement_id == statement.agreement_id
        && agr.recipient_commitment == statement.recipient_commitment
        && agr.amount_atomic == statement.amount_atomic
        && agr.xmr_network == statement.xmr_network.code()
        && agr.xmr_chain_id == statement.xmr_chain_id
        && agr.confirmations_required == statement.confirmations_required
        && agr.observer_set_id == statement.observer_set_id
        && agr.not_after_lez_height == statement.not_after_lez_height;
    if !same {
        return Err(ExitCode::AgreementMismatch);
    }
    // C14.
    pending.created_at_lez_height = agr.created_at_lez_height;
    pending.beneficiary = agr.beneficiary;
    pending.stage = USED_STAGE_PUBLICATION;
    Ok(common::write(&pending))
}

/// Delivery 7, publication reply (stage 3): C15-C20. The sender, the `VP`
/// actor of the pending record's P, was checked by [`on_reply`] (C15).
fn publication_reply(input: &ReceiveInput, mut pending: UsedPending) -> Outcome {
    // C15. The reply decodes as StateReply.
    let state = common::state_reply(input)?;
    // C16. No VP, else it must decode with tag 0x11.
    if state.is_empty() {
        return Err(ExitCode::NotPublished);
    }
    let vp: VpRecord = common::decode_record(&state)?;
    // C17. Equal hashes also make VP's keys, set and expiry the statement's.
    if vp.statement_hash != pending.statement_hash {
        return Err(ExitCode::StatementHashMismatch);
    }
    // C18. Both the registered threshold and the published count.
    if vp.threshold < pending.min_threshold || vp.approval_count < pending.min_threshold {
        return Err(ExitCode::BelowConsumerMinimum);
    }
    // C19. The agreement existed before the publication; equal heights are too late.
    if pending.created_at_lez_height >= vp.published_at_lez_height {
        return Err(ExitCode::AgreementTooLate);
    }
    // C20.
    pending.stage = USED_STAGE_CLOCK;
    Ok(common::write(&pending))
}

/// Delivery 9, clock reply (stage 4): C21-C23. The sender, `clock_actor()`,
/// was checked by [`on_reply`] (C21).
fn clock_reply(input: &ReceiveInput, pending: UsedPending, statement: Statement) -> Outcome {
    // C21. Reply::BlockId(v), else BadMessage; h = v + 1, else ClockOverflow.
    let h = common::next_height(common::block_id_reply(input)?)?;
    // C22. Inclusive, compared directly (ADDENDUM 6).
    if h > statement.not_after_lez_height {
        return Err(ExitCode::Expired);
    }
    // C23. USED replaces the pending record; Complete goes to ACT with its seed.
    let used = UsedRecord {
        statement_hash: pending.statement_hash,
        action_reference: pending.action_reference,
        consumed_at_lez_height: h,
    };
    let act_seed = pda::act_seed(&statement.app_id, &statement.agreement_id);
    let complete = ConsumerMsg::Complete {
        app_id: statement.app_id,
        agreement_id: statement.agreement_id,
        statement_hash: pending.statement_hash,
        action_reference: pending.action_reference,
        beneficiary: pending.beneficiary,
        completed_at_lez_height: h,
    };
    Ok(common::write(&used).send(common::sync_to_own_pda(input, act_seed, complete.encode())))
}

/// Delivery 10, `ACT`, `Complete` (C24-C26). `act` holds the message's fields.
pub(super) fn complete(input: &ReceiveInput, act: ActRecord) -> Outcome {
    // C24. Only this agreement's USED actor of C sends it, to this agreement's ACT.
    common::require_own_pda_sender(input, &pda::used_seed(&act.app_id, &act.agreement_id))?;
    common::require_receiver(input, &pda::act_seed(&act.app_id, &act.agreement_id))?;
    // C25. Unreachable: ACT is written only together with USED.
    if !input.pre_state.is_empty() {
        return Err(ExitCode::AlreadyConsumed);
    }
    // C26. The valueless "workflow completed" record (ADDENDUM 10).
    Ok(common::write(&act))
}
