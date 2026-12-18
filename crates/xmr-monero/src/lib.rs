//! Monero keys, addresses and RPC clients for the XMR attestation pilot's
//! observers and coordinator (`spec/OBSERVER-v1-alpha.md`).
//!
//! - [`keys`]: fresh per-agreement wallets and the view-key check that
//!   `monero-wallet-rpc` does not perform.
//! - [`daemon`]: typed calls to a (possibly restricted, possibly public)
//!   `monerod` JSON-RPC endpoint.
//! - [`wallet`]: a supervised `monero-wallet-rpc` child process, reached over
//!   loopback TLS pinned to a certificate made for each start, with its
//!   digest authentication.
//! - [`tls`]: TLS pinned to one certificate fingerprint (a daemon's, or the
//!   wallet RPC child's), or checked by a compiled-in root set and the host
//!   name ([`DaemonTls`]).
//! - [`amount`]: an output's amount, decoded with the view key from a
//!   daemon's copy of the transaction and checked against its commitment
//!   (0.2.1, design 7.1 D25), so the wallet's amount is not taken on trust.

mod digest_http;
pub mod amount;
pub mod daemon;
pub mod keys;
pub mod tls;
pub mod wallet;

pub use tls::DaemonTls;

/// Parse 64 lowercase hex characters into 32 bytes.
pub fn hex32(s: &str) -> Option<[u8; 32]> {
    xmr_attest_protocol::hex::decode32(s).ok()
}
