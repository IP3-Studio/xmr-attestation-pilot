//! Verifier's model of the alpha attestation program on LEZ v0.4.1, as two
//! transitions of one program P:
//!
//! 1. Root call `Publish` to the observer-set record actor
//!    (PDA(P, observer_set_id), P), whose actor state holds the registry bytes:
//!    borsh-decode the message (run_actor), decode the registry from the
//!    record (the "observer-set record read"), decode the statement, check the
//!    set id and that the record is the canonical PDA, Stage A policy, hash,
//!    verify_approvals, set the expiry as a block validity window
//!    (..not_after+1), and send a sync `Record` message (with the PDA seed) to
//!    the VerifiedPayment actor (PDA(P, statement_hash), P).
//! 2. `Record` at the VerifiedPayment actor: must come from P, recomputes the
//!    statement hash, checks the PDA, write-once (rejects by exit code, not
//!    panic), stores hash || set id || count.
//!
//! Every rejection exits with a non-zero code. `Null` measures the fixed cost.
use borsh::{BorshDeserialize, BorshSerialize};
use lee_core::{
    account::{AccountId, Actor},
    program::{PdaSeed, ReceiveInput, Response, SyncMessage},
};
use risc0_zkvm::guest::env;
use xmr_attest_protocol::{Approval, Policy, Registry, Statement, statement_hash, verify_approvals};

#[derive(BorshSerialize, BorshDeserialize)]
pub struct WireApproval {
    pub observer_id: String,
    pub signature: [u8; 64],
}

#[derive(BorshSerialize, BorshDeserialize)]
pub enum Msg {
    Null,
    Publish { statement: Vec<u8>, approvals: Vec<WireApproval> },
    Record { statement: Vec<u8>, observer_set_id: [u8; 32], approvals: u8 },
}

lee_core::actor_entrypoint!(handle_message);

fn reject(code: u8) -> ! {
    env::exit(code)
}

fn handle_message(input: &ReceiveInput, message: Msg) -> Response {
    let program = input.receiver.program_account_id;
    match message {
        Msg::Null => Response::keep_state(),
        Msg::Publish { statement, approvals } => {
            if input.pre_state.is_empty() {
                reject(9); // observer set not registered
            }
            let registry = Registry::decode(&input.pre_state).unwrap_or_else(|_| reject(10));
            let decoded = Statement::decode(&statement).unwrap_or_else(|_| reject(11));
            let set_id = registry.observer_set_id();
            if decoded.observer_set_id != set_id {
                reject(12);
            }
            if input.receiver.account_id != AccountId::for_public_pda(&program, &PdaSeed::new(set_id)) {
                reject(14);
            }
            if decoded.check_policy(Policy::StageA).is_err() {
                reject(13);
            }
            let hash = statement_hash(&statement);
            let list: Vec<Approval<'_>> = approvals
                .iter()
                .map(|a| Approval { observer_id: &a.observer_id, signature: a.signature })
                .collect();
            let count = verify_approvals(&registry, &hash, &list).unwrap_or_else(|e| reject(20 + e as u8));
            let seed = PdaSeed::new(hash);
            let record_actor = Actor::new(AccountId::for_public_pda(&program, &seed), program);
            let response = Response::keep_state().send(
                SyncMessage::new(record_actor, &Msg::Record { statement, observer_set_id: set_id, approvals: count })
                    .with_pda_seeds([seed]),
            );
            match decoded.exclusive_window_end() {
                Some(end) => response.block_window(..end),
                None => response,
            }
        }
        Msg::Record { statement, observer_set_id, approvals } => {
            if !input.from_own_program() {
                reject(30);
            }
            let hash = statement_hash(&statement);
            if input.receiver.account_id != AccountId::for_public_pda(&program, &PdaSeed::new(hash)) {
                reject(31);
            }
            if !input.pre_state.is_empty() {
                reject(32); // write-once: VerifiedPayment already written
            }
            let mut record = Vec::with_capacity(65);
            record.extend_from_slice(&hash);
            record.extend_from_slice(&observer_set_id);
            record.push(approvals);
            Response::set_state(record)
        }
    }
}
