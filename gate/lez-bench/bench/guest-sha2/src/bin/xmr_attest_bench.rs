//! Phase B gate program: what the alpha's LEZ attestation program will do on
//! every publication, as a LEZ v0.4.1 actor (lee_core `actor_entrypoint!`).
//!
//! `Null` does nothing (LEZ's fixed per-call cost). `Attest` decodes the
//! registry and the statement from the message, checks the statement names
//! that registry and the Stage A policy, hashes the statement, runs
//! `verify_approvals` (threshold 3 from the registry) and writes the
//! statement hash and count once into its actor state.
//!
//! A rejection either exits with a non-zero code (LEZ charges the cycles the
//! program ran) or panics (LEZ charges the whole gas limit), chosen by the
//! message so both charging rules can be measured.

use borsh::{BorshDeserialize, BorshSerialize};
use lee_core::program::{ReceiveInput, Response, write_once};
use risc0_zkvm::guest::env;
use xmr_attest_protocol::{Approval, Policy, Registry, Statement, statement_hash, verify_approvals};

#[derive(BorshSerialize, BorshDeserialize)]
pub struct WireApproval {
    pub observer_id: String,
    pub signature: [u8; 64],
}

#[derive(BorshSerialize, BorshDeserialize)]
pub enum BenchMessage {
    Null,
    Attest {
        registry: Vec<u8>,
        statement: Vec<u8>,
        approvals: Vec<WireApproval>,
        reject_by_panic: bool,
    },
}

lee_core::actor_entrypoint!(handle_message);

fn reject(code: u8, by_panic: bool) -> ! {
    if by_panic {
        panic!("attestation rejected, code {code}");
    }
    env::exit(code)
}

fn handle_message(input: &ReceiveInput, message: BenchMessage) -> Response {
    match message {
        BenchMessage::Null => Response::keep_state(),
        BenchMessage::Attest {
            registry,
            statement,
            approvals,
            reject_by_panic,
        } => {
            let registry = Registry::decode(&registry).unwrap_or_else(|_| reject(10, reject_by_panic));
            let decoded = Statement::decode(&statement).unwrap_or_else(|_| reject(11, reject_by_panic));
            if decoded.observer_set_id != registry.observer_set_id() {
                reject(12, reject_by_panic);
            }
            if decoded.check_policy(Policy::StageA).is_err() {
                reject(13, reject_by_panic);
            }
            let hash = statement_hash(&statement);
            let approvals: Vec<Approval<'_>> = approvals
                .iter()
                .map(|a| Approval { observer_id: &a.observer_id, signature: a.signature })
                .collect();
            match verify_approvals(&registry, &hash, &approvals) {
                Ok(count) => {
                    let mut record = Vec::with_capacity(33);
                    record.extend_from_slice(&hash);
                    record.push(count);
                    Response::set_state(write_once(&input.pre_state, record))
                }
                Err(e) => reject(20 + e as u8, reject_by_panic),
            }
        }
    }
}
