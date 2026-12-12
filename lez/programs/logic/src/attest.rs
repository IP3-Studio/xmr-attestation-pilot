//! The attestation program P (spec/LEZ-PROGRAMS-v1-alpha.md, revision 2:
//! 2.4, 2.5, 3.1, 3.3, 3.4, 4.1-4.4, 4.7, 5.1, 5.2).
//!
//! One entry point, [`handle`], for every delivery to an actor of P:
//!
//! | Delivery | Receiver | Checks |
//! |---|---|---|
//! | root `Publish` | `VP` | P1-P8 ([`publish`]) |
//! | `MarkOutput` from `VP` | `OUT` | O1-O4 ([`mark_output`]) |
//! | clock reply (pending stage 1) | `VP` | V1-V5 ([`clock_reply`]) |
//! | `Verify` from `VP` | `APP` | A1-A8 ([`verify`]) |
//! | `Verified` from `APP` (pending stage 2) | `VP` | F1-F3 ([`verified`]) |
//! | root `RegisterSet`, admin | `SET` | 4.4 steps 1-6 ([`register_set`]) |
//! | root `AllowSet`, admin | `SET` | 4.4 steps 1-5 ([`allow_set`]) |
//! | `AddSet` from `SET` | `APP` | 4.4 steps 6-9 ([`add_set`]) |
//! | root `DisallowSet`, admin | `APP` | 4.4 ([`disallow_set`]) |
//! | root `SetAppPaused`, admin | `APP` | 4.4 ([`set_app_paused`]) |
//! | `Read` from any actor | any | 4.7 (`common::handle_read`) |
//!
//! Every check runs in the design's order and refuses with the code of the
//! first one that fails (4.1). Every refusal is an exit code, never a panic
//! (gate rule 2): nothing here unwraps, indexes, asserts or does unchecked
//! arithmetic, and records are written by P itself, never with lee_core's
//! `write_once`. Signatures are verified in one place only, A7, over the
//! statement hash that P's own `VP` actor computed in P7 and sent in
//! `Verify` (gate rule 3: the replay check P6, the output check O3 and A1-A6
//! all run before it).
//!
//! Where the design leaves an order open, this module decides as follows (and
//! the tests pin it):
//!
//! - **Continuations at `VP`** (pending tag `0x10`, design 4.2 step 2). A
//!   reply from `clock_actor()` takes the V path: the pending record must
//!   decode (`BadRecord`) with stage 1 (`BadState`). Any other sender takes
//!   the F path: the pending record must decode (`BadRecord`), because F1's
//!   expected sender `Actor(account(P, app_seed(pending.app_id)), P)` is
//!   computed from it; then `from` must be that actor (`BadSender`), then
//!   stage 2 (`BadState`). So the clock in stage 2 and `APP` in stage 1 exit
//!   `BadState` (V1, F1; 4.1 "a reply arrived in the wrong stage"), every
//!   other sender `BadSender`. Only a sender that is neither, at an actor
//!   whose pending record does not decode, sees `BadRecord` before
//!   `BadSender`; P never stages such a record.
//! - **The `Verified` reply message** is decoded right after F1 (before F2):
//!   anything but `AttestMsg::Verified` exits `BadMessage` (4.1: "a reply
//!   does not decode as the expected reply").
//! - **`Verified` at a non-pending actor** (4.2 step 3): there is no pending
//!   record to name the expected `APP` actor, so the expected sender is any
//!   actor of P: the root or another program's actor exits `BadSender`, an
//!   actor of P `BadState` (P sends `Verified` only to a pending `VP`).

use lee_core::account::Actor;
use lee_core::program::{ReceiveInput, Response};
use xmr_attest_protocol::statement_hash;
use xmr_lez_wire::limits::{MAX_ALLOWED_SETS, MAX_APPROVALS, MAX_REGISTERED_THRESHOLD, VP_PROTOCOL_VERSION};
use xmr_lez_wire::pda::{app_seed, out_seed, set_seed, vp_seed};
use xmr_lez_wire::records::{
    AllowedSet, AppRecord, OutRecord, SetRecord, VpPending, VpRecord, ATTEST_PENDING_TAGS, VP_STAGE_AWAITING_CLOCK,
    VP_STAGE_AWAITING_VERIFIED,
};
use xmr_lez_wire::{AttestMsg, WireApproval};

use crate::common::{self, AttestParams, ExitCode, Outcome};

#[cfg(test)]
mod flows;
#[cfg(test)]
mod tests;

/// P's entry point, called by the guest `xmr_attest` for every delivery
/// (design 4.2): the size check, then a pending `VP`'s continuation, then the
/// strict decode of `AttestMsg` and the handler of its variant.
pub fn handle(input: &ReceiveInput, params: &AttestParams) -> Outcome {
    common::dispatch(
        input,
        &ATTEST_PENDING_TAGS,
        AttestMsg::decode,
        |_pending_tag| continuation(input),
        |message| on_message(input, params, message),
    )
}

/// Design 4.2 step 3: dispatch on the decoded variant.
fn on_message(input: &ReceiveInput, params: &AttestParams, message: AttestMsg) -> Outcome {
    match message {
        AttestMsg::Read => common::handle_read(input),
        AttestMsg::Publish { statement, approvals } => publish(input, params, &statement, approvals),
        AttestMsg::MarkOutput { vp_account, xmr_network, txid, output_index, statement_hash } => {
            mark_output(input, vp_account, xmr_network, &txid, output_index, statement_hash)
        }
        AttestMsg::Verify { app_id, agreement_id, observer_set_id, statement_hash, approvals } => {
            verify(input, &app_id, &agreement_id, observer_set_id, statement_hash, &approvals)
        }
        AttestMsg::Verified { .. } => stray_verified(input),
        AttestMsg::RegisterSet { registry } => register_set(input, params, registry),
        AttestMsg::AllowSet { app_id, observer_set_id } => allow_set(input, params, app_id, observer_set_id),
        AttestMsg::AddSet { app_id, observer_set_id, registry } => add_set(input, app_id, observer_set_id, registry),
        AttestMsg::DisallowSet { app_id, observer_set_id } => disallow_set(input, params, &app_id, &observer_set_id),
        AttestMsg::SetAppPaused { app_id, paused } => set_app_paused(input, params, &app_id, paused),
    }
}

// ------------------------------------------------------------------ Publish

/// Delivery 1, root `Publish` at `VP` (design 4.3 P1-P8).
fn publish(input: &ReceiveInput, params: &AttestParams, statement: &[u8], approvals: Vec<WireApproval>) -> Outcome {
    // P1. A root call.
    common::require_root(input)?;
    // P2. At most five approvals, before the statement is decoded (gate rule 5).
    if approvals.len() > MAX_APPROVALS {
        return Err(ExitCode::ApprovalCapExceeded);
    }
    // P3. The canonical statement (codes 10-19).
    let decoded = common::decode_statement(statement)?;
    // P4. The compiled-in policy (codes 20, 21).
    common::check_policy(&decoded, params.policy)?;
    // P5. The receiver is this agreement's VP.
    common::require_receiver(input, &vp_seed(&decoded.app_id, &decoded.agreement_id))?;
    // P6. Replay check, first: any state means published (a pending record
    // never reaches here, dispatch routes it to its continuation).
    if !input.pre_state.is_empty() {
        return Err(ExitCode::AlreadyPublished);
    }
    // P7. The hash of the exact bytes, by P itself.
    let hash = statement_hash(statement);
    // P8. Stage the pending record and send MarkOutput, the clock read and
    // Verify, in this order (each subtree runs before the next).
    let xmr_network = decoded.xmr_network.code();
    let mark = AttestMsg::MarkOutput {
        vp_account: common::bytes_of(&input.receiver.account_id),
        xmr_network,
        txid: decoded.txid,
        output_index: decoded.output_index,
        statement_hash: hash,
    };
    let check = AttestMsg::Verify {
        app_id: decoded.app_id.clone(),
        agreement_id: decoded.agreement_id,
        observer_set_id: decoded.observer_set_id,
        statement_hash: hash,
        approvals,
    };
    let out = out_seed(xmr_network, &decoded.txid, decoded.output_index);
    let app = app_seed(&decoded.app_id);
    let pending = VpPending {
        stage: VP_STAGE_AWAITING_CLOCK,
        app_id: decoded.app_id,
        agreement_id: decoded.agreement_id,
        statement_hash: hash,
        observer_set_id: decoded.observer_set_id,
        not_after_lez_height: decoded.not_after_lez_height,
        published_at_lez_height: 0,
    };
    Ok(common::write(&pending)
        .send(common::sync_to_own_pda(input, out, mark.encode()))
        .send(common::read_clock())
        .send(common::sync_to_own_pda(input, app, check.encode())))
}

/// Delivery 2, `MarkOutput` at `OUT` (design 4.3 O1-O4).
fn mark_output(
    input: &ReceiveInput,
    vp_account: [u8; 32],
    xmr_network: u8,
    txid: &[u8; 32],
    output_index: u32,
    hash: [u8; 32],
) -> Outcome {
    // O1. From the VP actor the message names, of this program.
    let vp = Actor::new(common::account_id(vp_account), input.receiver.program_account_id);
    common::require_sender(input, &vp)?;
    // O2. The receiver is the output's marker account.
    common::require_receiver(input, &out_seed(xmr_network, txid, output_index))?;
    // O3. Output-reuse check, before any signature.
    if !input.pre_state.is_empty() {
        return Err(ExitCode::OutputAlreadyAttested);
    }
    // O4. Write the marker.
    Ok(common::write(&OutRecord { statement_hash: hash, vp_account }))
}

/// A delivery to a `VP` whose state starts with the pending tag (design 4.2
/// step 2): the clock's reply (stage 1) or `Verified` (stage 2). See the
/// module note for the order.
fn continuation(input: &ReceiveInput) -> Outcome {
    if input.from == Some(common::clock_actor()) {
        clock_reply(input)
    } else {
        verified(input)
    }
}

/// Delivery 4, the clock's reply at `VP` (design 4.3 V1-V5). The caller has
/// checked `from == clock_actor()` (V1's first half).
fn clock_reply(input: &ReceiveInput) -> Outcome {
    // V1. The pending record decodes, with stage 1.
    let pending: VpPending = common::decode_record(&input.pre_state)?;
    if pending.stage != VP_STAGE_AWAITING_CLOCK {
        return Err(ExitCode::BadState);
    }
    // V2. Reply::BlockId(v), never Reply::from_message (which panics).
    let v = common::block_id_reply(input)?;
    // V3. h = v + 1, checked.
    let h = common::next_height(v)?;
    // V4. Inclusive expiry, compared directly (ADDENDUM 6).
    if h > pending.not_after_lez_height {
        return Err(ExitCode::Expired);
    }
    // V5. Stage 2, with the height.
    Ok(common::write(&VpPending { stage: VP_STAGE_AWAITING_VERIFIED, published_at_lez_height: h, ..pending }))
}

/// Delivery 6, `Verified` at `VP` (design 4.3 F1-F3), and any other sender
/// at a pending `VP` (`BadSender`).
fn verified(input: &ReceiveInput) -> Outcome {
    // F1. From this app's APP actor, named by the pending record; stage 2.
    let pending: VpPending = common::decode_record(&input.pre_state)?;
    common::require_own_pda_sender(input, &app_seed(&pending.app_id))?;
    if pending.stage != VP_STAGE_AWAITING_VERIFIED {
        return Err(ExitCode::BadState);
    }
    // The reply must be Verified (4.1 BadMessage).
    let Ok(AttestMsg::Verified { observer_set_id, statement_hash, threshold, approval_count }) =
        AttestMsg::decode(&input.message)
    else {
        return Err(ExitCode::BadMessage);
    };
    // F2. The same hash and set as the pending record.
    if statement_hash != pending.statement_hash || observer_set_id != pending.observer_set_id {
        return Err(ExitCode::BadState);
    }
    // F3. The final record overwrites the pending one (5.1).
    Ok(common::write(&VpRecord {
        protocol_version: VP_PROTOCOL_VERSION,
        app_id: pending.app_id,
        agreement_id: pending.agreement_id,
        statement_hash,
        observer_set_id,
        threshold,
        approval_count,
        published_at_lez_height: pending.published_at_lez_height,
        not_after_lez_height: pending.not_after_lez_height,
    }))
}

/// `Verified` at an actor without a pending record (design 4.2 step 3; see
/// the module note): `BadSender` unless an actor of P sent it, else
/// `BadState`.
fn stray_verified(input: &ReceiveInput) -> Outcome {
    if input.from_own_program() {
        Err(ExitCode::BadState)
    } else {
        Err(ExitCode::BadSender)
    }
}

/// Delivery 5, `Verify` at `APP` (design 4.3 A1-A8).
fn verify(
    input: &ReceiveInput,
    app_id: &str,
    agreement_id: &[u8; 32],
    observer_set_id: [u8; 32],
    hash: [u8; 32],
    approvals: &[WireApproval],
) -> Outcome {
    // A1. From this agreement's VP actor (which computed `hash` in P7).
    let vp = common::own_pda_actor(input, &vp_seed(app_id, agreement_id));
    common::require_sender(input, &vp)?;
    // A2. The receiver is this app's APP.
    common::require_receiver(input, &app_seed(app_id))?;
    // A3. No list: the set is not allowed. Otherwise the record decodes.
    let app: AppRecord = common::load_required(input, ExitCode::SetNotAllowed)?;
    // A4. Publication paused for the app.
    if app.paused {
        return Err(ExitCode::Paused);
    }
    // A5. The set must be listed (a disallowed set has been removed).
    let entry = app.entry(&observer_set_id).ok_or(ExitCode::SetNotAllowed)?;
    // A6. The registry copied from SET (checked at registration).
    let registry = common::decode_registry(&entry.registry)?;
    // A7. The only signature verification, over VP's own hash.
    let approval_count = common::verify_approvals(&registry, &hash, approvals)?;
    // A8. Keep the state; answer VP.
    let reply = AttestMsg::Verified { observer_set_id, statement_hash: hash, threshold: registry.threshold(), approval_count };
    Ok(Response::keep_state().send(common::sync(vp, reply.encode())))
}

// --------------------------------------------------------- admin (4.4)

/// `RegisterSet { registry }`, root at `SET` (design 4.4 steps 1-6).
fn register_set(input: &ReceiveInput, params: &AttestParams, registry_bytes: Vec<u8>) -> Outcome {
    // 1. Admin.
    common::require_admin(input, &params.admin)?;
    // 2. The registry decodes (codes 10, 11, 26-33). Decoding is canonical,
    // so the bytes stored are the bytes the set id hashes.
    let registry = common::decode_registry(&registry_bytes)?;
    // 3. t ≤ 5 (with 2t > n, n ≤ 9).
    if registry.threshold() > MAX_REGISTERED_THRESHOLD {
        return Err(ExitCode::ThresholdAboveCap);
    }
    // 4. The receiver is the set's own account (content-addressed).
    common::require_receiver(input, &set_seed(&registry.observer_set_id()))?;
    // 5. Write-once.
    if !input.pre_state.is_empty() {
        return Err(ExitCode::SetAlreadyRegistered);
    }
    // 6. Write.
    Ok(common::write(&SetRecord { registry: registry_bytes }))
}

/// `AllowSet { app_id, observer_set_id }`, root at `SET` (design 4.4 steps 1-5).
fn allow_set(input: &ReceiveInput, params: &AttestParams, app_id: String, observer_set_id: [u8; 32]) -> Outcome {
    // 1. Admin.
    common::require_admin(input, &params.admin)?;
    // 2. The statement's app_id rules.
    common::check_app_id(&app_id)?;
    // 3. The receiver is the set's account.
    common::require_receiver(input, &set_seed(&observer_set_id))?;
    // 4. The set is registered.
    let set: SetRecord = common::load_required(input, ExitCode::UnknownObserverSet)?;
    // 5. Keep the state; send AddSet with the registered bytes to APP, seeded.
    let app = app_seed(&app_id);
    let add = AttestMsg::AddSet { app_id, observer_set_id, registry: set.registry };
    Ok(Response::keep_state().send(common::sync_to_own_pda(input, app, add.encode())))
}

/// `AddSet { app_id, observer_set_id, registry }` from `SET`, at `APP`
/// (design 4.4 steps 6-9).
fn add_set(input: &ReceiveInput, app_id: String, observer_set_id: [u8; 32], registry: Vec<u8>) -> Outcome {
    // 6. From the SET actor of the set; the receiver is the app's APP.
    common::require_own_pda_sender(input, &set_seed(&observer_set_id))?;
    common::require_receiver(input, &app_seed(&app_id))?;
    // 7. A new list, or the stored one.
    let mut app = match common::load::<AppRecord>(input)? {
        Some(app) => app,
        None => AppRecord { app_id, paused: false, sets: Vec::new() },
    };
    // 8. Already listed, then full.
    if app.entry(&observer_set_id).is_some() {
        return Err(ExitCode::NoChange);
    }
    if app.sets.len() >= MAX_ALLOWED_SETS {
        return Err(ExitCode::AllowListFull);
    }
    // 9. Append and write.
    app.sets.push(AllowedSet { observer_set_id, registry });
    Ok(common::write(&app))
}

/// `DisallowSet { app_id, observer_set_id }`, root at `APP` (design 4.4).
fn disallow_set(input: &ReceiveInput, params: &AttestParams, app_id: &str, observer_set_id: &[u8; 32]) -> Outcome {
    common::require_admin(input, &params.admin)?;
    common::check_app_id(app_id)?;
    common::require_receiver(input, &app_seed(app_id))?;
    let mut app: AppRecord = common::load_required(input, ExitCode::UnknownApp)?;
    if app.entry(observer_set_id).is_none() {
        return Err(ExitCode::NoChange);
    }
    // May leave no sets; the record (tag, app_id, flag) is never empty.
    app.sets.retain(|s| &s.observer_set_id != observer_set_id);
    Ok(common::write(&app))
}

/// `SetAppPaused { app_id, paused }`, root at `APP` (design 4.4).
fn set_app_paused(input: &ReceiveInput, params: &AttestParams, app_id: &str, paused: bool) -> Outcome {
    common::require_admin(input, &params.admin)?;
    common::check_app_id(app_id)?;
    common::require_receiver(input, &app_seed(app_id))?;
    let mut app: AppRecord = common::load_required(input, ExitCode::UnknownApp)?;
    if app.paused == paused {
        return Err(ExitCode::NoChange);
    }
    app.paused = paused;
    Ok(common::write(&app))
}
