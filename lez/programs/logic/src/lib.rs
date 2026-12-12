// Handlers run inside the LEZ guests (gate rule 2, design 4.2): every refusal
// is an exit code, never a panic. clippy enforces it outside tests and the
// simulator.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]
//! Program logic of the XMR attestation pilot's LEZ programs, v1-alpha
//! (`alpha/spec/LEZ-PROGRAMS-v1-alpha.md`): every handler of P and C as a
//! plain function from lee_core's `ReceiveInput` to a `Response` or an exit
//! code.
//!
//! - [`common`]: the shared part of 4.2 and 2.4-2.5 (size check, dispatch
//!   skeleton, sender, receiver and admin checks, the `Read` handler of 4.7,
//!   clock and reply helpers, sync messages with an attached PDA seed);
//! - [`attest`]: P, entry [`attest::handle`];
//! - [`consumer`]: C, entry [`consumer::handle`];
//! - `sim` (tests, or feature `sim`): the flow simulator of 9.1.
//!
//! Both entry functions have the signature
//! `fn handle(input: &ReceiveInput, params: &Params) -> Result<Response, ExitCode>`;
//! the guests call them and turn `Err(code)` into `env::exit(code.code())`.

pub mod attest;
pub mod common;
pub mod consumer;

#[cfg(any(test, feature = "sim"))]
pub mod sim;

#[cfg(test)]
mod crosscheck;
