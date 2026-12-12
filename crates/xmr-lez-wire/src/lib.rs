#![no_std]
// Code in this crate runs inside the LEZ guests (gate rule 2): every refusal is
// a value, never a panic. clippy enforces it where clippy runs.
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
//! Wire formats of the XMR attestation pilot's LEZ programs, v1-alpha
//! (`alpha/spec/LEZ-PROGRAMS-v1-alpha.md`, revision 2):
//!
//! - [`pda`]: `seed(domain, key)`, `account(program, seed)` and one seed
//!   function per record (design 2.1), plus the action reference (2.3);
//! - [`records`]: every record of 2.2/2.3 with its tag, Borsh body and strict
//!   decoding;
//! - [`messages`]: P's `AttestMsg`, C's `ConsumerMsg` and `WireApproval` (3.1,
//!   3.2);
//! - [`clock`]: the clock's `ReadBlockId` message and `Reply`, and lee_core's
//!   `StateReply`, byte for byte as clock_core and lee_core encode them;
//! - [`exit`]: the exit-code table of 4.1 and its total mappings from the
//!   protocol crate's error enums;
//! - [`ids`]: LEZ's fixed account ids (clock, loader) and base58;
//! - [`limits`]: the limits of 3.3.
//!
//! `no_std` + `alloc`, no LEZ dependency. The program workspace checks the PDA
//! function, the clock ids and the reply encodings against lee_core and
//! clock_core (design 9.1).

extern crate alloc;

pub mod clock;
pub mod codec;
pub mod exit;
pub mod ids;
pub mod limits;
pub mod messages;
pub mod pda;
pub mod records;

pub use codec::WireError;
pub use exit::ExitCode;
pub use messages::{AttestMsg, ConsumerMsg, WireApproval};
pub use pda::{account, seed, Pda};
pub use records::Record;
