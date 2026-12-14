//! The consumer program C (spec/LEZ-PROGRAMS-v1-alpha.md 2.2-2.5, 3.2-3.4,
//! 4.1, 4.2, 4.5-4.7, 5.1, 5.3).
//!
//! One entry point, [`handle`], runs the dispatch of design 4.2 for every
//! delivery to an actor of C:
//!
//! 1. more than 2,048 message bytes: `MessageTooLarge`;
//! 2. a receiver whose state starts with a pending tag is a reply in that
//!    flow: `USED-pending` (0x28) goes to the `Consume` continuations C7-C23
//!    ([`consume`]), `AGR-pending` (0x21) to `CreateAgreement`'s clock reply
//!    (step 6, [`admin`]);
//! 3. otherwise the message is decoded strictly as a [`ConsumerMsg`]
//!    (`BadMessage`) and dispatched on its variant: `Read` (4.7, the shared
//!    [`common::handle_read`]), root `Consume` (C1-C6), `Complete` at `ACT`
//!    (C24-C26), and the admin instructions of 4.6 (`SetConfig`, `SetPaused`,
//!    `CreateAgreement`, `BlockAgreement`).
//!
//! P's address is not compiled in (ABI v2, B1): the first `SetConfig` for an
//! app fixes it in that app's `CFG.attest_program`, and each `Consume` names
//! it (`attest_program`). C reads `VP` only through P's `Read` reply, from
//! `Actor(account(P_ADDR, vp_seed), P_ADDR)` (2.4 item 3). C's admin is C's
//! own header account (A1).
//!
//! Every refusal is an exit code (gate rule 2): no `unwrap`, `expect`,
//! `panic!`, `assert!`, slice indexing or unchecked arithmetic on any path,
//! no lee_core `write_once` and no `clock_core::Reply::from_message`.

use lee_core::program::ReceiveInput;
use xmr_lez_wire::records::{Agreement, CfgRecord, ActRecord, CONSUMER_PENDING_TAGS, TAG_AGR_PENDING, TAG_USED_PENDING};
use xmr_lez_wire::ConsumerMsg;

use crate::common::{self, ConsumerParams, ExitCode, Outcome};

mod admin;
mod consume;

#[cfg(test)]
mod flow_tests;
#[cfg(test)]
mod step_tests;
#[cfg(test)]
mod testkit;

/// C's entry point, called by the guest `xmr_consumer` for every delivery.
pub fn handle(input: &ReceiveInput, params: &ConsumerParams) -> Outcome {
    common::dispatch(
        input,
        &CONSUMER_PENDING_TAGS,
        ConsumerMsg::decode,
        |tag| on_pending(input, params, tag),
        |message| on_message(input, params, message),
    )
}

/// Design 4.2 step 2: the continuation for the receiver's pending tag.
fn on_pending(input: &ReceiveInput, params: &ConsumerParams, tag: u8) -> Outcome {
    match tag {
        TAG_USED_PENDING => consume::on_reply(input, params),
        TAG_AGR_PENDING => admin::on_agreement_clock(input),
        // Unreachable: dispatch calls this only for CONSUMER_PENDING_TAGS.
        _ => Err(ExitCode::BadState),
    }
}

/// Design 4.2 step 3: one handler per variant.
fn on_message(input: &ReceiveInput, params: &ConsumerParams, message: ConsumerMsg) -> Outcome {
    match message {
        ConsumerMsg::Read => common::handle_read(input),
        ConsumerMsg::Consume { statement, action_reference, attest_program } => {
            consume::consume(input, params, statement, action_reference, attest_program)
        }
        ConsumerMsg::Complete { app_id, agreement_id, statement_hash, action_reference, beneficiary, completed_at_lez_height } => {
            consume::complete(
                input,
                ActRecord { app_id, agreement_id, action_reference, beneficiary, statement_hash, completed_at_lez_height },
            )
        }
        ConsumerMsg::SetConfig { app_id, min_threshold, max_amount_atomic, allowed_sets, attest_program } => admin::set_config(
            input,
            CfgRecord { app_id, paused: true, min_threshold, max_amount_atomic, allowed_sets, attest_program },
        ),
        ConsumerMsg::SetPaused { app_id, paused } => admin::set_paused(input, &app_id, paused),
        ConsumerMsg::CreateAgreement {
            app_id,
            agreement_id,
            recipient_commitment,
            amount_atomic,
            xmr_network,
            xmr_chain_id,
            confirmations_required,
            observer_set_id,
            not_after_lez_height,
            action_reference,
            beneficiary,
        } => admin::create_agreement(
            input,
            params,
            Agreement {
                app_id,
                agreement_id,
                recipient_commitment,
                amount_atomic,
                xmr_network,
                xmr_chain_id,
                confirmations_required,
                observer_set_id,
                not_after_lez_height,
                action_reference,
                beneficiary,
                created_at_lez_height: 0,
            },
        ),
        ConsumerMsg::BlockAgreement { app_id, agreement_id } => admin::block_agreement(input, &app_id, &agreement_id),
    }
}
