//! P's and C's messages (design 3.1, 3.2): Borsh enums, the variant index one
//! byte, then the fields in order.
//!
//! Decoding is structural only: at most 2,048 bytes ([`WireError::TooLarge`]),
//! then strict Borsh ([`WireError::Malformed`]). The semantic limits of 3.3
//! (five approvals, four sets, `app_id` and statement rules) are the
//! programs' checks, each with its own exit code, so a `Publish` with six
//! approvals decodes here and is refused `ApprovalCapExceeded` by P.

use alloc::string::String;
use alloc::vec::Vec;
use borsh::{BorshDeserialize, BorshSerialize};

use crate::codec::{message_from_bytes, to_bytes, WireError};

/// `{ observer_id: String, signature: [u8; 64] }`.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct WireApproval {
    pub observer_id: String,
    pub signature: [u8; 64],
}

impl WireApproval {
    /// The protocol crate's view of this approval, for `verify_approvals`.
    pub fn as_approval(&self) -> xmr_attest_protocol::Approval<'_> {
        xmr_attest_protocol::Approval { observer_id: &self.observer_id, signature: self.signature }
    }
}

/// The attestation program's messages. Variant indices are binding.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum AttestMsg {
    /// 0. Any actor (never the root) to any P actor; reply `StateReply`.
    Read,
    /// 1. Root to `VP`.
    Publish { statement: Vec<u8>, approvals: Vec<WireApproval> },
    /// 2. `VP` to `OUT`.
    MarkOutput { vp_account: [u8; 32], xmr_network: u8, txid: [u8; 32], output_index: u32, statement_hash: [u8; 32] },
    /// 3. `VP` to `APP`.
    Verify {
        app_id: String,
        agreement_id: [u8; 32],
        observer_set_id: [u8; 32],
        statement_hash: [u8; 32],
        approvals: Vec<WireApproval>,
    },
    /// 4. `APP` to `VP`.
    Verified { observer_set_id: [u8; 32], statement_hash: [u8; 32], threshold: u8, approval_count: u8 },
    /// 5. Root, admin, to `SET`.
    RegisterSet { registry: Vec<u8> },
    /// 6. Root, admin, to `SET`.
    AllowSet { app_id: String, observer_set_id: [u8; 32] },
    /// 7. `SET` to `APP`.
    AddSet { app_id: String, observer_set_id: [u8; 32], registry: Vec<u8> },
    /// 8. Root, admin, to `APP`.
    DisallowSet { app_id: String, observer_set_id: [u8; 32] },
    /// 9. Root, admin, to `APP`.
    SetAppPaused { app_id: String, paused: bool },
}

impl AttestMsg {
    pub const READ: u8 = 0;
    pub const PUBLISH: u8 = 1;
    pub const MARK_OUTPUT: u8 = 2;
    pub const VERIFY: u8 = 3;
    pub const VERIFIED: u8 = 4;
    pub const REGISTER_SET: u8 = 5;
    pub const ALLOW_SET: u8 = 6;
    pub const ADD_SET: u8 = 7;
    pub const DISALLOW_SET: u8 = 8;
    pub const SET_APP_PAUSED: u8 = 9;
    /// Number of variants.
    pub const VARIANTS: u8 = 10;

    pub fn encode(&self) -> Vec<u8> {
        to_bytes(self)
    }

    pub fn decode(bytes: &[u8]) -> Result<AttestMsg, WireError> {
        message_from_bytes(bytes)
    }

    /// The variant index this message encodes with.
    pub const fn variant(&self) -> u8 {
        match self {
            AttestMsg::Read => Self::READ,
            AttestMsg::Publish { .. } => Self::PUBLISH,
            AttestMsg::MarkOutput { .. } => Self::MARK_OUTPUT,
            AttestMsg::Verify { .. } => Self::VERIFY,
            AttestMsg::Verified { .. } => Self::VERIFIED,
            AttestMsg::RegisterSet { .. } => Self::REGISTER_SET,
            AttestMsg::AllowSet { .. } => Self::ALLOW_SET,
            AttestMsg::AddSet { .. } => Self::ADD_SET,
            AttestMsg::DisallowSet { .. } => Self::DISALLOW_SET,
            AttestMsg::SetAppPaused { .. } => Self::SET_APP_PAUSED,
        }
    }

    pub const fn name(&self) -> &'static str {
        match self {
            AttestMsg::Read => "Read",
            AttestMsg::Publish { .. } => "Publish",
            AttestMsg::MarkOutput { .. } => "MarkOutput",
            AttestMsg::Verify { .. } => "Verify",
            AttestMsg::Verified { .. } => "Verified",
            AttestMsg::RegisterSet { .. } => "RegisterSet",
            AttestMsg::AllowSet { .. } => "AllowSet",
            AttestMsg::AddSet { .. } => "AddSet",
            AttestMsg::DisallowSet { .. } => "DisallowSet",
            AttestMsg::SetAppPaused { .. } => "SetAppPaused",
        }
    }
}

/// The consumer program's messages. Variant indices are binding.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum ConsumerMsg {
    /// 0. Any actor (never the root) to any C actor; reply `StateReply`.
    Read,
    /// 1. Root, anyone, to `USED`. `attest_program` names P; C checks it
    /// against `CFG.attest_program` at stage 1 (B1).
    Consume { statement: Vec<u8>, action_reference: [u8; 32], attest_program: [u8; 32] },
    /// 2. `USED` to `ACT`.
    Complete {
        app_id: String,
        agreement_id: [u8; 32],
        statement_hash: [u8; 32],
        action_reference: [u8; 32],
        beneficiary: [u8; 32],
        completed_at_lez_height: u64,
    },
    /// 3. Root, admin, to `CFG`. Carries no pause flag (design 4.6).
    /// `attest_program` is stored by the first `SetConfig` for the app; a
    /// later different value is C's `BadConfig` (B1).
    SetConfig {
        app_id: String,
        min_threshold: u8,
        max_amount_atomic: u64,
        allowed_sets: Vec<[u8; 32]>,
        attest_program: [u8; 32],
    },
    /// 4. Root, admin, to `CFG`.
    SetPaused { app_id: String, paused: bool },
    /// 5. Root, admin, to `AGR`.
    CreateAgreement {
        app_id: String,
        agreement_id: [u8; 32],
        recipient_commitment: [u8; 32],
        amount_atomic: u64,
        xmr_network: u8,
        xmr_chain_id: [u8; 32],
        confirmations_required: u32,
        observer_set_id: [u8; 32],
        not_after_lez_height: u64,
        action_reference: [u8; 32],
        beneficiary: [u8; 32],
    },
    /// 6. Root, admin, to `USED`.
    BlockAgreement { app_id: String, agreement_id: [u8; 32] },
}

impl ConsumerMsg {
    pub const READ: u8 = 0;
    pub const CONSUME: u8 = 1;
    pub const COMPLETE: u8 = 2;
    pub const SET_CONFIG: u8 = 3;
    pub const SET_PAUSED: u8 = 4;
    pub const CREATE_AGREEMENT: u8 = 5;
    pub const BLOCK_AGREEMENT: u8 = 6;
    /// Number of variants.
    pub const VARIANTS: u8 = 7;

    pub fn encode(&self) -> Vec<u8> {
        to_bytes(self)
    }

    pub fn decode(bytes: &[u8]) -> Result<ConsumerMsg, WireError> {
        message_from_bytes(bytes)
    }

    /// The variant index this message encodes with.
    pub const fn variant(&self) -> u8 {
        match self {
            ConsumerMsg::Read => Self::READ,
            ConsumerMsg::Consume { .. } => Self::CONSUME,
            ConsumerMsg::Complete { .. } => Self::COMPLETE,
            ConsumerMsg::SetConfig { .. } => Self::SET_CONFIG,
            ConsumerMsg::SetPaused { .. } => Self::SET_PAUSED,
            ConsumerMsg::CreateAgreement { .. } => Self::CREATE_AGREEMENT,
            ConsumerMsg::BlockAgreement { .. } => Self::BLOCK_AGREEMENT,
        }
    }

    pub const fn name(&self) -> &'static str {
        match self {
            ConsumerMsg::Read => "Read",
            ConsumerMsg::Consume { .. } => "Consume",
            ConsumerMsg::Complete { .. } => "Complete",
            ConsumerMsg::SetConfig { .. } => "SetConfig",
            ConsumerMsg::SetPaused { .. } => "SetPaused",
            ConsumerMsg::CreateAgreement { .. } => "CreateAgreement",
            ConsumerMsg::BlockAgreement { .. } => "BlockAgreement",
        }
    }
}
