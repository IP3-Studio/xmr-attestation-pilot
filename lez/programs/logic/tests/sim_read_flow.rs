//! An integration test of the shared pieces through the simulator (feature
//! `sim`, via the logic crate's dev-dependency on itself): a toy program built
//! only from `common`'s dispatch skeleton and `Read` handler (design 4.2, 4.7),
//! read by another toy program as P reads `VP` or C reads `CFG`. It does not
//! depend on the attest or consumer handlers.

use lee_core::program::{ReceiveInput, Response};
use xmr_lez_logic::common::{self, ExitCode, Outcome};
use xmr_lez_logic::sim::{pda_actor, Sim, SimError, Tx};
use xmr_lez_wire::records::OutRecord;
use xmr_lez_wire::{AttestMsg, Record};

const READER: [u8; 32] = [0x52; 32];
const CALLER: [u8; 32] = [0x43; 32];
const RECORD_SEED: [u8; 32] = [9; 32];
const CALLER_SEED: [u8; 32] = [1; 32];

/// Answers `Read` exactly as P and C do; refuses everything else.
fn reader(input: &ReceiveInput) -> Outcome {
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

/// Root `[1]`: reads the reader's record; the reply's state becomes its own.
fn caller(input: &ReceiveInput) -> Outcome {
    if input.from == Some(pda_actor(&READER, &RECORD_SEED)) {
        return Ok(Response::set_state(common::state_reply(input)?));
    }
    match input.message.as_slice() {
        [1] => Ok(Response::keep_state().send(common::sync(pda_actor(&READER, &RECORD_SEED), AttestMsg::Read.encode()))),
        _ => Err(ExitCode::BadMessage),
    }
}

fn sim() -> Sim {
    let mut sim = Sim::new();
    sim.add_program(READER, reader);
    sim.add_program(CALLER, caller);
    sim.seed_record(pda_actor(&READER, &RECORD_SEED), &OutRecord { statement_hash: [7; 32], vp_account: [8; 32] });
    sim
}

#[test]
fn a_program_reads_another_programs_record() {
    let mut sim = sim();
    let tx = Tx::root_pda(&CALLER, &CALLER_SEED, vec![1]).declare(pda_actor(&READER, &RECORD_SEED));
    let receipt = sim.execute(&tx).unwrap();
    assert_eq!(receipt.deliveries.len(), 3);
    assert_eq!(receipt.deliveries[1].post_state, None, "Read keeps the state");
    let copied = sim.state(&pda_actor(&CALLER, &CALLER_SEED)).to_vec();
    assert_eq!(OutRecord::decode(&copied), Ok(OutRecord { statement_hash: [7; 32], vp_account: [8; 32] }));
    // An absent record reads as the empty state, which the caller then writes:
    // the empty state removes nothing that is not there.
    let mut sim2 = Sim::new();
    sim2.add_program(READER, reader);
    sim2.add_program(CALLER, caller);
    let tx = Tx::root_pda(&CALLER, &CALLER_SEED, vec![1]).pda(&READER, &RECORD_SEED);
    sim2.execute(&tx).unwrap();
    assert!(sim2.state(&pda_actor(&CALLER, &CALLER_SEED)).is_empty());
}

#[test]
fn read_refusals_follow_the_dispatch_order() {
    let mut sim = sim();
    let before = sim.snapshot();
    let target = pda_actor(&READER, &RECORD_SEED);
    let exit = |sim: &mut Sim, message: Vec<u8>| -> Option<ExitCode> {
        match sim.execute(&Tx::new(target, message)) {
            Err(SimError::Exit { code, delivery: 0, .. }) => Some(code),
            other => panic!("unexpected {other:?}"),
        }
    };
    // A root Read has no one to reply to (4.7).
    assert_eq!(exit(&mut sim, AttestMsg::Read.encode()), Some(ExitCode::BadSender));
    // A trailing byte, an unknown variant, an empty message: BadMessage (4.2 step 3).
    assert_eq!(exit(&mut sim, vec![0, 0]), Some(ExitCode::BadMessage));
    assert_eq!(exit(&mut sim, vec![AttestMsg::VARIANTS]), Some(ExitCode::BadMessage));
    assert_eq!(exit(&mut sim, vec![]), Some(ExitCode::BadMessage));
    // The size check comes first (4.2 step 1), even for a message that would
    // otherwise be a Read.
    let mut big = AttestMsg::Read.encode();
    big.resize(2049, 0);
    assert_eq!(exit(&mut sim, big), Some(ExitCode::MessageTooLarge));
    assert_eq!(sim.snapshot(), before);
}
