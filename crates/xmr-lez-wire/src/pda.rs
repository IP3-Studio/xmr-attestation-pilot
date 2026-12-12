//! Seeds and program-derived accounts (design 2.1).
//!
//! ```text
//! seed(domain, key)      = SHA256(ASCII(domain) || 0x00 || key)
//! account(program, seed) = SHA256("/LEE/v0.2/AccountId/PDA/" || 0x00 * 8 || program || seed)
//! ```
//!
//! `account` is lee_core's `AccountId::for_public_pda`
//! (`lee/state_machine/core/src/program/mod.rs:196-214`; a seed is exactly 32
//! bytes, `PdaSeed`, `:116`). In keys, `app_id` is its `u16` little-endian
//! length then its bytes (the statement's field 3); `agreement_id`,
//! `observer_set_id` and `txid` are 32 raw bytes; `xmr_network` is the
//! protocol's one-byte code; `output_index` is `u32` little-endian.

use sha2::{Digest, Sha256};

pub const DOMAIN_SET: &str = "LOGOS/XMR-LEZ/OBSERVER-SET/V1";
pub const DOMAIN_APP: &str = "LOGOS/XMR-LEZ/APP/V1";
pub const DOMAIN_VP: &str = "LOGOS/XMR-LEZ/VERIFIED-PAYMENT/V1";
pub const DOMAIN_OUT: &str = "LOGOS/XMR-LEZ/OUTPUT/V1";
pub const DOMAIN_CFG: &str = "LOGOS/XMR-LEZ/CONSUMER-CONFIG/V1";
pub const DOMAIN_AGR: &str = "LOGOS/XMR-LEZ/CONSUMER-AGREEMENT/V1";
pub const DOMAIN_USED: &str = "LOGOS/XMR-LEZ/USED-CONSUMPTION/V1";
pub const DOMAIN_ACT: &str = "LOGOS/XMR-LEZ/WORKFLOW-COMPLETED/V1";
/// The action-reference domain (design 2.3, end).
pub const DOMAIN_ACTION: &str = "LOGOS/XMR-LEZ/ACTION/V1";
/// The one action the alpha's consumer completes.
pub const ACTION_WORKFLOW_COMPLETED: &str = "workflow-completed";

/// Every domain of design 2.1 and 2.3, in table order.
pub const ALL_DOMAINS: [&str; 9] =
    [DOMAIN_SET, DOMAIN_APP, DOMAIN_VP, DOMAIN_OUT, DOMAIN_CFG, DOMAIN_AGR, DOMAIN_USED, DOMAIN_ACT, DOMAIN_ACTION];

/// lee_core's `PROGRAM_DERIVED_ACCOUNT_ID_PREFIX` (`program/mod.rs:201-202`):
/// 24 ASCII bytes and 8 zero bytes.
pub const PDA_PREFIX: &[u8; 32] = b"/LEE/v0.2/AccountId/PDA/\x00\x00\x00\x00\x00\x00\x00\x00";

/// lee_core's `SYSTEM_PROGRAM_SEED_PREFIX` (`program/mod.rs:127-128`).
pub const SYSTEM_PROGRAM_SEED_PREFIX: &[u8; 32] = b"/LEE/SystemUpgrader/v1/Name\x00\x00\x00\x00\x00";

/// A seed and the account it derives under one program.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Pda {
    pub seed: [u8; 32],
    pub account: [u8; 32],
}

impl Pda {
    pub fn new(program: &[u8; 32], seed: [u8; 32]) -> Pda {
        Pda { seed, account: account(program, &seed) }
    }
}

fn seed_from_parts(domain: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain.as_bytes());
    h.update([0u8]);
    for part in parts {
        h.update(part);
    }
    h.finalize().into()
}

/// `SHA256(ASCII(domain) || 0x00 || key)`.
pub fn seed(domain: &str, key: &[u8]) -> [u8; 32] {
    seed_from_parts(domain, &[key])
}

/// `AccountId::for_public_pda(program, seed)`.
pub fn account(program: &[u8; 32], seed: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(PDA_PREFIX);
    h.update(program);
    h.update(seed);
    h.finalize().into()
}

/// `app_id`'s length prefix: `u16` little-endian. Every valid `app_id` is 1
/// to 128 bytes and every message at most 2,048, so the saturation at
/// `u16::MAX` is never reached; it only keeps the function total.
fn app_len(app_id: &str) -> [u8; 2] {
    u16::try_from(app_id.len()).unwrap_or(u16::MAX).to_le_bytes()
}

/// `SET`: key `observer_set_id`.
pub fn set_seed(observer_set_id: &[u8; 32]) -> [u8; 32] {
    seed_from_parts(DOMAIN_SET, &[observer_set_id])
}

/// `APP`: key `u16 L || app_id`.
pub fn app_seed(app_id: &str) -> [u8; 32] {
    seed_from_parts(DOMAIN_APP, &[&app_len(app_id), app_id.as_bytes()])
}

/// `VP`: key `u16 L || app_id || agreement_id`.
pub fn vp_seed(app_id: &str, agreement_id: &[u8; 32]) -> [u8; 32] {
    seed_from_parts(DOMAIN_VP, &[&app_len(app_id), app_id.as_bytes(), agreement_id])
}

/// `OUT`: key `xmr_network || txid || u32 output_index`.
pub fn out_seed(xmr_network: u8, txid: &[u8; 32], output_index: u32) -> [u8; 32] {
    seed_from_parts(DOMAIN_OUT, &[&[xmr_network], txid, &output_index.to_le_bytes()])
}

/// `CFG`: key `u16 L || app_id`.
pub fn cfg_seed(app_id: &str) -> [u8; 32] {
    seed_from_parts(DOMAIN_CFG, &[&app_len(app_id), app_id.as_bytes()])
}

/// `AGR` (pending and final): key `u16 L || app_id || agreement_id`.
pub fn agr_seed(app_id: &str, agreement_id: &[u8; 32]) -> [u8; 32] {
    seed_from_parts(DOMAIN_AGR, &[&app_len(app_id), app_id.as_bytes(), agreement_id])
}

/// `USED` (pending, final and blocked): key `u16 L || app_id || agreement_id`.
pub fn used_seed(app_id: &str, agreement_id: &[u8; 32]) -> [u8; 32] {
    seed_from_parts(DOMAIN_USED, &[&app_len(app_id), app_id.as_bytes(), agreement_id])
}

/// `ACT`: key `u16 L || app_id || agreement_id`.
pub fn act_seed(app_id: &str, agreement_id: &[u8; 32]) -> [u8; 32] {
    seed_from_parts(DOMAIN_ACT, &[&app_len(app_id), app_id.as_bytes(), agreement_id])
}

/// The admin tool's `action_reference` (design 2.3, end):
/// `SHA256("LOGOS/XMR-LEZ/ACTION/V1" || 0x00 || u16 18 || "workflow-completed" || agreement_id)`.
pub fn action_reference(agreement_id: &[u8; 32]) -> [u8; 32] {
    let action = ACTION_WORKFLOW_COMPLETED.as_bytes();
    let len = u16::try_from(action.len()).unwrap_or(u16::MAX).to_le_bytes();
    seed_from_parts(DOMAIN_ACTION, &[&len, action, agreement_id])
}

/// lee_core's `PdaSeed::for_system_program(name)` (`program/mod.rs:124-140`):
/// `SHA256(SYSTEM_PROGRAM_SEED_PREFIX || name zero-padded to 32 bytes)`.
/// `None` for an empty name or one over 32 bytes (`SystemProgramName::new`).
pub fn system_program_seed(name: &[u8]) -> Option<[u8; 32]> {
    if name.is_empty() || name.len() > 32 {
        return None;
    }
    let mut padded = [0u8; 32];
    for (slot, byte) in padded.iter_mut().zip(name.iter()) {
        *slot = *byte;
    }
    let mut h = Sha256::new();
    h.update(SYSTEM_PROGRAM_SEED_PREFIX);
    h.update(padded);
    Some(h.finalize().into())
}

/// lee_core's `AccountId::from_system_program_name(name)`
/// (`program/mod.rs:48-56`): the `system_upgrader` PDA of the name's seed.
pub fn system_program_account(name: &[u8]) -> Option<[u8; 32]> {
    system_program_seed(name).map(|s| account(&crate::ids::SYSTEM_UPGRADER_ACCOUNT_ID, &s))
}
