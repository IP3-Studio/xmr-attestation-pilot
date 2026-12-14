//! C's admin instructions (design 4.6): `SetConfig`, `SetPaused`,
//! `BlockAgreement` and `CreateAgreement` with its clock reply. Each is a root
//! call at the record it writes, and the admin check comes first, so anyone
//! else is refused at once (`NotAdmin`). In ABI v2 C's admin is C's own
//! header account (A1): the grant `<C>@<C>:sign` ([`common::require_admin`]).

use std::collections::BTreeSet;

use lee_core::program::ReceiveInput;
use xmr_attest_protocol::statement::STATEMENT_VERSION;
use xmr_attest_protocol::RawStatement;
use xmr_lez_wire::limits::{MAX_ALLOWED_SETS, MAX_CONSUMER_THRESHOLD, MIN_CONSUMER_THRESHOLD, MIN_MAX_AMOUNT_ATOMIC};
use xmr_lez_wire::pda;
use xmr_lez_wire::records::{AgrPending, AgrRecord, Agreement, CfgRecord, UsedBlocked, TAG_USED_BLOCKED};

use crate::common::{self, ConsumerParams, ExitCode, Outcome};

/// `SetConfig { app_id, min_threshold, max_amount_atomic, allowed_sets,
/// attest_program }`, root at `CFG`. `requested` holds the message's values
/// with `paused: true`, the flag a new `CFG` starts with; an existing `CFG`
/// keeps its stored flag.
///
/// B1: the first `SetConfig` for an app stores P's address,
/// `attest_program`, in its `CFG`. It is write-once: a later `SetConfig`
/// naming another address exits `BadConfig`, whatever its other values, so
/// the P that C reads for an app never changes. The order is `NotAdmin`, the
/// app id, the receiver, `BadConfig` (range), `BadRecord`, `BadConfig` (P
/// changed), `NoChange`.
pub(super) fn set_config(input: &ReceiveInput, requested: CfgRecord) -> Outcome {
    common::require_admin(input)?;
    common::check_app_id(&requested.app_id)?;
    common::require_receiver(input, &pda::cfg_seed(&requested.app_id))?;
    if !config_in_range(&requested) {
        return Err(ExitCode::BadConfig);
    }
    match common::load::<CfgRecord>(input)? {
        // Created paused: consumption opens only with an explicit
        // SetPaused(false). P's address is fixed here for good (B1).
        None => Ok(common::write(&CfgRecord { paused: true, ..requested })),
        Some(stored) => {
            if stored.attest_program != requested.attest_program {
                return Err(ExitCode::BadConfig);
            }
            if stored.min_threshold == requested.min_threshold
                && stored.max_amount_atomic == requested.max_amount_atomic
                && stored.allowed_sets == requested.allowed_sets
            {
                return Err(ExitCode::NoChange);
            }
            // The new values with the stored flag (SetConfig never changes
            // it) and the stored P (equal to the requested one, checked above).
            Ok(common::write(&CfgRecord { paused: stored.paused, attest_program: stored.attest_program, ..requested }))
        }
    }
}

/// `1 ≤ min_threshold ≤ 5`, `max_amount_atomic ≥ 1`, 1 to 4 distinct sets.
fn config_in_range(cfg: &CfgRecord) -> bool {
    (MIN_CONSUMER_THRESHOLD..=MAX_CONSUMER_THRESHOLD).contains(&cfg.min_threshold)
        && cfg.max_amount_atomic >= MIN_MAX_AMOUNT_ATOMIC
        && (1..=MAX_ALLOWED_SETS).contains(&cfg.allowed_sets.len())
        && cfg.allowed_sets.iter().collect::<BTreeSet<_>>().len() == cfg.allowed_sets.len()
}

/// `SetPaused { app_id, paused }`, root at `CFG`: the only instruction that
/// changes `CFG.paused`.
pub(super) fn set_paused(input: &ReceiveInput, app_id: &str, paused: bool) -> Outcome {
    common::require_admin(input)?;
    common::check_app_id(app_id)?;
    common::require_receiver(input, &pda::cfg_seed(app_id))?;
    let mut cfg: CfgRecord = common::load_required(input, ExitCode::NotConfigured)?;
    if cfg.paused == paused {
        return Err(ExitCode::NoChange);
    }
    cfg.paused = paused;
    Ok(common::write(&cfg))
}

/// `BlockAgreement { app_id, agreement_id }`, root at `USED`: writes the
/// write-once blocked record (0x26). One delivery; reads neither `AGR` nor
/// the clock.
pub(super) fn block_agreement(input: &ReceiveInput, app_id: &str, agreement_id: &[u8; 32]) -> Outcome {
    common::require_admin(input)?;
    common::check_app_id(app_id)?;
    common::require_receiver(input, &pda::used_seed(app_id, agreement_id))?;
    match input.pre_state.first() {
        Some(&TAG_USED_BLOCKED) => Err(ExitCode::NoChange),
        // A consumption: there is nothing left to block.
        Some(_) => Err(ExitCode::AlreadyConsumed),
        None => Ok(common::write(&UsedBlocked)),
    }
}

/// `CreateAgreement`, root at `AGR` (steps 1-5). `agreement` holds the
/// message's fields with `created_at_lez_height: 0`.
pub(super) fn create_agreement(input: &ReceiveInput, params: &ConsumerParams, agreement: Agreement) -> Outcome {
    // 1.
    common::require_admin(input)?;
    // 2. The statement field rules in table order, through the protocol's own
    // RawStatement, with placeholders that pass for the fields an agreement
    // lacks; then the policy.
    let raw = RawStatement {
        version: STATEMENT_VERSION,
        agreement_id: agreement.agreement_id,
        app_id: agreement.app_id.clone(),
        xmr_network: agreement.xmr_network,
        xmr_chain_id: agreement.xmr_chain_id,
        recipient_commitment: agreement.recipient_commitment,
        amount_atomic: agreement.amount_atomic,
        txid: [0; 32],
        output_index: 0,
        deposit_height: 1,
        deposit_block_hash: [0; 32],
        confirmations_required: agreement.confirmations_required,
        unlock_time_required: 0,
        observer_set_id: agreement.observer_set_id,
        not_after_lez_height: agreement.not_after_lez_height,
    };
    let statement = raw.into_statement().map_err(ExitCode::from)?;
    common::check_policy(&statement, params.policy)?;
    // 3.
    common::require_receiver(input, &pda::agr_seed(&agreement.app_id, &agreement.agreement_id))?;
    // 4. Agreements are never changed.
    if !input.pre_state.is_empty() {
        return Err(ExitCode::AgreementExists);
    }
    // 5. Stage AGR-pending and read the clock.
    Ok(common::write(&AgrPending(Agreement { created_at_lez_height: 0, ..agreement })).send(common::read_clock()))
}

/// `CreateAgreement` step 6: the clock reply at `AGR` while it holds
/// `AGR-pending` (0x21).
pub(super) fn on_agreement_clock(input: &ReceiveInput) -> Outcome {
    common::require_sender(input, &common::clock_actor())?;
    let AgrPending(mut agreement) = common::decode_record(&input.pre_state)?;
    let h = common::next_height(common::block_id_reply(input)?)?;
    // An expired agreement could never be consumed.
    if h > agreement.not_after_lez_height {
        return Err(ExitCode::Expired);
    }
    agreement.created_at_lez_height = h;
    Ok(common::write(&AgrRecord(agreement)))
}
