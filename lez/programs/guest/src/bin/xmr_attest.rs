//! The attestation program P (spec/LEZ-PROGRAMS-v1-alpha.md 1, 4.2-4.4, 4.7):
//! the raw actor entry point (`lee/state_machine/core/src/program/mod.rs:14-25`),
//! one call into the logic crate, and `env::exit(code)` on a refusal
//! (design 4.1; gate rule 2). No input reaches lee_core's typed decoder.

use lee_core::program::{ReceiveInput, Response};
use xmr_lez_logic::common::AttestParams;

mod params {
    include!(concat!(env!("OUT_DIR"), "/params.rs"));
}

// ABI v2: the policy only; P's admin is its own header account (A1).
const PARAMS: AttestParams = AttestParams { policy: params::POLICY };

fn handle(input: &ReceiveInput) -> Response {
    // Keeps the parameter mark in the binary (guest/build.rs; review-programs M-1).
    core::hint::black_box(&params::MARK);
    match xmr_lez_logic::attest::handle(input, &PARAMS) {
        Ok(response) => response,
        Err(code) => risc0_zkvm::guest::env::exit(code.code()),
    }
}

lee_core::actor_entrypoint!(raw handle);
