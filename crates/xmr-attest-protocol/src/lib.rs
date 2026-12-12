#![no_std]
//! Protocol core for the XMR attestation pilot, v1-alpha.
//!
//! Implements `alpha/spec/ADDENDUM-v1-alpha.md`: the canonical statement and
//! its hash, Monero recipient addresses and the recipient commitment, the
//! observer-set registry and its identifier, BIP-340 signing and
//! verification, and threshold counting of observer approvals.
//!
//! The crate is `no_std` with `alloc`, so the same code serves the observers,
//! the coordinator, the Basecamp backend (through a C ABI later) and the LEZ
//! guest programs. Every rejection carries one of the addendum's error names.

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod address;
pub mod approvals;
mod base58;
pub mod bip340;
pub mod error;
pub mod hex;
mod idstr;
pub mod network;
mod reader;
pub mod registry;
pub mod statement;

pub use address::{recipient_commitment, Address, RECIPIENT_DOMAIN};
pub use approvals::{verify_approvals, Approval, ApprovalError};
pub use error::Error;
pub use network::{Network, MAINNET_GENESIS, STAGENET_GENESIS};
pub use registry::{Observer, Registry, SET_DOMAIN};
pub use statement::{statement_hash, Policy, RawStatement, Statement, STATEMENT_DOMAIN};
