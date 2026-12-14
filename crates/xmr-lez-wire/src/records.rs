//! The records of design 2.2 and their byte layouts (2.3).
//!
//! Every record is one tag byte followed by the Borsh encoding of its body,
//! so no record is ever empty (an empty actor state is no state,
//! `lee/state_machine/core/src/account.rs:143-149`). Field order is binding.
//! Decoding is strict: the tag first ([`WireError::Empty`] for no bytes,
//! [`WireError::BadTag`] for another tag), then Borsh with no trailing bytes,
//! `bool` 0 or 1 and valid UTF-8 ([`WireError::Malformed`]), then the record's
//! invariants ([`WireError::Limit`]: stage, version, set counts, `app_id`).

use alloc::string::String;
use alloc::vec::Vec;
use borsh::{BorshDeserialize, BorshSerialize};

use crate::codec::{from_bytes, to_bytes_with_prefix, WireError};
use crate::limits::{MAX_ALLOWED_SETS, STATEMENT_MAX_LEN, STATEMENT_MIN_LEN, VP_PROTOCOL_VERSION};

pub const TAG_SET: u8 = 0x01;
pub const TAG_APP: u8 = 0x02;
pub const TAG_VP_PENDING: u8 = 0x10;
pub const TAG_VP: u8 = 0x11;
pub const TAG_OUT: u8 = 0x12;
/// v2 (B1): `CFG` carries `attest_program`. v1's `CFG` was 0x20; that tag is
/// retired, so a v1 record never decodes as a v2 one (`BadTag`).
pub const TAG_CFG: u8 = 0x27;
pub const TAG_AGR_PENDING: u8 = 0x21;
pub const TAG_AGR: u8 = 0x22;
/// v2 (B1): `USED-pending` carries `attest_program`. v1's was 0x23, retired.
pub const TAG_USED_PENDING: u8 = 0x28;
pub const TAG_USED: u8 = 0x24;
pub const TAG_ACT: u8 = 0x25;
pub const TAG_USED_BLOCKED: u8 = 0x26;

/// P's pending tags: a delivery to an actor whose state starts with one of
/// these is a reply in that flow (design 4.2 step 2).
pub const ATTEST_PENDING_TAGS: [u8; 1] = [TAG_VP_PENDING];
/// C's pending tags.
pub const CONSUMER_PENDING_TAGS: [u8; 2] = [TAG_AGR_PENDING, TAG_USED_PENDING];
/// Every final tag of each program (what a successful flow may leave).
pub const ATTEST_FINAL_TAGS: [u8; 4] = [TAG_SET, TAG_APP, TAG_VP, TAG_OUT];
pub const CONSUMER_FINAL_TAGS: [u8; 5] = [TAG_CFG, TAG_AGR, TAG_USED, TAG_ACT, TAG_USED_BLOCKED];

/// `VP-pending.stage`.
pub const VP_STAGE_AWAITING_CLOCK: u8 = 1;
pub const VP_STAGE_AWAITING_VERIFIED: u8 = 2;
/// `USED-pending.stage`.
pub const USED_STAGE_CONFIG: u8 = 1;
pub const USED_STAGE_AGREEMENT: u8 = 2;
pub const USED_STAGE_PUBLICATION: u8 = 3;
pub const USED_STAGE_CLOCK: u8 = 4;

/// The tag of a stored state, `None` when the state is empty (absent).
pub fn tag_of(state: &[u8]) -> Option<u8> {
    state.first().copied()
}

/// A tagged record.
pub trait Record: BorshSerialize + BorshDeserialize + Sized {
    const TAG: u8;

    /// The record's invariants beyond Borsh (design 2.3, 3.3).
    fn within_limits(&self) -> bool {
        true
    }

    /// Tag byte, then the Borsh body.
    fn encode(&self) -> Vec<u8> {
        to_bytes_with_prefix(Self::TAG, self)
    }

    /// Strict decoding (module note).
    fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let (tag, body) = bytes.split_first().ok_or(WireError::Empty)?;
        if *tag != Self::TAG {
            return Err(WireError::BadTag);
        }
        let record: Self = from_bytes(body)?;
        if !record.within_limits() {
            return Err(WireError::Limit);
        }
        Ok(record)
    }
}

fn app_id_ok(app_id: &str) -> bool {
    xmr_attest_protocol::statement::check_app_id(app_id.as_bytes()).is_ok()
}

/// `SET (0x01) { tag, registry: Vec<u8> }`: ADDENDUM 5.1 registry bytes.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct SetRecord {
    pub registry: Vec<u8>,
}

impl Record for SetRecord {
    const TAG: u8 = TAG_SET;
}

/// One entry of `APP.sets`.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct AllowedSet {
    pub observer_set_id: [u8; 32],
    pub registry: Vec<u8>,
}

/// `APP (0x02) { tag, app_id, paused, sets: Vec<AllowedSet> }`, at most 4 sets.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct AppRecord {
    pub app_id: String,
    pub paused: bool,
    pub sets: Vec<AllowedSet>,
}

impl AppRecord {
    /// The entry for `observer_set_id`, if listed.
    pub fn entry(&self, observer_set_id: &[u8; 32]) -> Option<&AllowedSet> {
        self.sets.iter().find(|s| &s.observer_set_id == observer_set_id)
    }
}

impl Record for AppRecord {
    const TAG: u8 = TAG_APP;
    fn within_limits(&self) -> bool {
        app_id_ok(&self.app_id) && self.sets.len() <= MAX_ALLOWED_SETS
    }
}

/// `VP-pending (0x10) { tag, stage (1 awaiting clock, 2 awaiting Verified),
/// app_id, agreement_id, statement_hash, observer_set_id,
/// not_after_lez_height, published_at_lez_height (0 until stage 2) }`.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct VpPending {
    pub stage: u8,
    pub app_id: String,
    pub agreement_id: [u8; 32],
    pub statement_hash: [u8; 32],
    pub observer_set_id: [u8; 32],
    pub not_after_lez_height: u64,
    pub published_at_lez_height: u64,
}

impl Record for VpPending {
    const TAG: u8 = TAG_VP_PENDING;
    fn within_limits(&self) -> bool {
        matches!(self.stage, VP_STAGE_AWAITING_CLOCK | VP_STAGE_AWAITING_VERIFIED) && app_id_ok(&self.app_id)
    }
}

/// `VP (0x11) { tag, protocol_version (= 1), app_id, agreement_id,
/// statement_hash, observer_set_id, threshold, approval_count,
/// published_at_lez_height, not_after_lez_height }`.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct VpRecord {
    pub protocol_version: u8,
    pub app_id: String,
    pub agreement_id: [u8; 32],
    pub statement_hash: [u8; 32],
    pub observer_set_id: [u8; 32],
    pub threshold: u8,
    pub approval_count: u8,
    pub published_at_lez_height: u64,
    pub not_after_lez_height: u64,
}

impl Record for VpRecord {
    const TAG: u8 = TAG_VP;
    fn within_limits(&self) -> bool {
        self.protocol_version == VP_PROTOCOL_VERSION && app_id_ok(&self.app_id)
    }
}

/// `OUT (0x12) { tag, statement_hash, vp_account }`.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct OutRecord {
    pub statement_hash: [u8; 32],
    pub vp_account: [u8; 32],
}

impl Record for OutRecord {
    const TAG: u8 = TAG_OUT;
}

/// `CFG (0x27) { tag, app_id, paused, min_threshold, max_amount_atomic,
/// allowed_sets: Vec<[u8;32]>, attest_program: [u8;32] }`, 1 to 4 sets.
/// `attest_program` is P's program id, written by the first `SetConfig` for
/// the app and fixed after that (B1).
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct CfgRecord {
    pub app_id: String,
    pub paused: bool,
    pub min_threshold: u8,
    pub max_amount_atomic: u64,
    pub allowed_sets: Vec<[u8; 32]>,
    pub attest_program: [u8; 32],
}

impl Record for CfgRecord {
    const TAG: u8 = TAG_CFG;
    fn within_limits(&self) -> bool {
        app_id_ok(&self.app_id) && (1..=MAX_ALLOWED_SETS).contains(&self.allowed_sets.len())
    }
}

/// The body shared by `AGR-pending (0x21)` and `AGR (0x22)`:
/// `{ app_id, agreement_id, recipient_commitment, amount_atomic, xmr_network,
/// xmr_chain_id, confirmations_required, observer_set_id,
/// not_after_lez_height, action_reference, beneficiary,
/// created_at_lez_height (0 while pending) }`.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Agreement {
    pub app_id: String,
    pub agreement_id: [u8; 32],
    pub recipient_commitment: [u8; 32],
    pub amount_atomic: u64,
    pub xmr_network: u8,
    pub xmr_chain_id: [u8; 32],
    pub confirmations_required: u32,
    pub observer_set_id: [u8; 32],
    pub not_after_lez_height: u64,
    pub action_reference: [u8; 32],
    pub beneficiary: [u8; 32],
    pub created_at_lez_height: u64,
}

/// `AGR-pending (0x21)`: exists only inside its `CreateAgreement` transaction.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct AgrPending(pub Agreement);

impl Record for AgrPending {
    const TAG: u8 = TAG_AGR_PENDING;
    fn within_limits(&self) -> bool {
        app_id_ok(&self.0.app_id)
    }
}

/// `AGR (0x22)`: write-once.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct AgrRecord(pub Agreement);

impl Record for AgrRecord {
    const TAG: u8 = TAG_AGR;
    fn within_limits(&self) -> bool {
        app_id_ok(&self.0.app_id)
    }
}

/// `USED-pending (0x28) { tag, stage (1 config, 2 agreement, 3 publication,
/// 4 clock), statement: Vec<u8>, statement_hash, action_reference,
/// min_threshold, created_at_lez_height, beneficiary, attest_program }`.
/// `attest_program` is the P named in `Consume`, checked against
/// `CFG.attest_program` at stage 1 and against P's reply sender (B1).
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct UsedPending {
    pub stage: u8,
    pub statement: Vec<u8>,
    pub statement_hash: [u8; 32],
    pub action_reference: [u8; 32],
    pub min_threshold: u8,
    pub created_at_lez_height: u64,
    pub beneficiary: [u8; 32],
    pub attest_program: [u8; 32],
}

impl Record for UsedPending {
    const TAG: u8 = TAG_USED_PENDING;
    fn within_limits(&self) -> bool {
        (USED_STAGE_CONFIG..=USED_STAGE_CLOCK).contains(&self.stage)
            && (STATEMENT_MIN_LEN..=STATEMENT_MAX_LEN).contains(&self.statement.len())
    }
}

/// `USED (0x24) { tag, statement_hash, action_reference, consumed_at_lez_height }`.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct UsedRecord {
    pub statement_hash: [u8; 32],
    pub action_reference: [u8; 32],
    pub consumed_at_lez_height: u64,
}

impl Record for UsedRecord {
    const TAG: u8 = TAG_USED;
}

/// `USED-blocked (0x26) { tag }`: the admin's block (design 4.6), never removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct UsedBlocked;

impl Record for UsedBlocked {
    const TAG: u8 = TAG_USED_BLOCKED;
}

/// `ACT (0x25) { tag, app_id, agreement_id, action_reference, beneficiary,
/// statement_hash, completed_at_lez_height }`: the valueless "workflow
/// completed" record.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ActRecord {
    pub app_id: String,
    pub agreement_id: [u8; 32],
    pub action_reference: [u8; 32],
    pub beneficiary: [u8; 32],
    pub statement_hash: [u8; 32],
    pub completed_at_lez_height: u64,
}

impl Record for ActRecord {
    const TAG: u8 = TAG_ACT;
    fn within_limits(&self) -> bool {
        app_id_ok(&self.app_id)
    }
}
