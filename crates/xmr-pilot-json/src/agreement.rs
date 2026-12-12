//! An agreement's public fields: the statement fields fixed before payment.

use serde_json::{json, Value};
use xmr_attest_protocol::{hex, Error, Network, Statement};

use crate::strict_json::{object, BadJson};

pub const PROTOCOL_VERSION: &str = "xmr-lez-attestation-pilot/0.1";

const KEYS: [&str; 11] = [
    "protocol_version",
    "agreement_id",
    "app_id",
    "xmr_network",
    "xmr_chain_id",
    "recipient_commitment",
    "amount_atomic",
    "confirmations_required",
    "unlock_time_required",
    "observer_set_id",
    "not_after_lez_height",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Agreement {
    pub agreement_id: [u8; 32],
    pub app_id: String,
    pub xmr_network: Network,
    pub xmr_chain_id: [u8; 32],
    pub recipient_commitment: [u8; 32],
    pub amount_atomic: u64,
    pub confirmations_required: u32,
    pub unlock_time_required: u64,
    pub observer_set_id: [u8; 32],
    pub not_after_lez_height: u64,
}

impl Agreement {
    /// Stage 1 (addendum section 7): shapes and patterns only.
    pub fn from_json(v: &Value) -> Result<Agreement, BadJson> {
        let o = object(v, &KEYS, "agreement")?;
        if o.str("protocol_version")? != PROTOCOL_VERSION {
            return Err(BadJson(format!("agreement.protocol_version: expected {PROTOCOL_VERSION:?}")));
        }
        let network = o.str("xmr_network")?;
        let xmr_network =
            Network::from_name(network).ok_or_else(|| BadJson(format!("agreement.xmr_network: unknown network {network:?}")))?;
        Ok(Agreement {
            agreement_id: o.hex32("agreement_id")?,
            app_id: o.str("app_id")?.to_string(),
            xmr_network,
            xmr_chain_id: o.hex32("xmr_chain_id")?,
            recipient_commitment: o.hex32("recipient_commitment")?,
            amount_atomic: o.dec_u64("amount_atomic")?,
            confirmations_required: o.dec_u32("confirmations_required")?,
            unlock_time_required: o.dec_u64("unlock_time_required")?,
            observer_set_id: o.hex32("observer_set_id")?,
            not_after_lez_height: o.dec_u64("not_after_lez_height")?,
        })
    }

    pub fn to_json(&self) -> Value {
        json!({
            "protocol_version": PROTOCOL_VERSION,
            "agreement_id": hex::encode(&self.agreement_id),
            "app_id": self.app_id,
            "xmr_network": self.xmr_network.name(),
            "xmr_chain_id": hex::encode(&self.xmr_chain_id),
            "recipient_commitment": hex::encode(&self.recipient_commitment),
            "amount_atomic": self.amount_atomic.to_string(),
            "confirmations_required": self.confirmations_required.to_string(),
            "unlock_time_required": self.unlock_time_required.to_string(),
            "observer_set_id": hex::encode(&self.observer_set_id),
            "not_after_lez_height": self.not_after_lez_height.to_string(),
        })
    }

    pub fn statement(&self, txid: [u8; 32], output_index: u32, deposit_height: u64, deposit_block_hash: [u8; 32]) -> Statement {
        Statement {
            agreement_id: self.agreement_id,
            app_id: self.app_id.clone(),
            xmr_network: self.xmr_network,
            xmr_chain_id: self.xmr_chain_id,
            recipient_commitment: self.recipient_commitment,
            amount_atomic: self.amount_atomic,
            txid,
            output_index,
            deposit_height,
            deposit_block_hash,
            confirmations_required: self.confirmations_required,
            unlock_time_required: self.unlock_time_required,
            observer_set_id: self.observer_set_id,
            not_after_lez_height: self.not_after_lez_height,
        }
    }

    /// Stage 2: the statement field rules (addendum section 1) for the fields
    /// an agreement fixes, in the decoder's order.
    pub fn check_fields(&self) -> Result<(), Error> {
        self.statement([0; 32], 0, 1, [0; 32]).validate()
    }
}

/// The addendum's statement object (section 7): the fields of
/// `attestation.schema.json` `$defs/statement`, integers as decimal strings.
pub fn statement_json(st: &Statement) -> Value {
    json!({
        "protocol_version": PROTOCOL_VERSION,
        "agreement_id": hex::encode(&st.agreement_id),
        "app_id": st.app_id,
        "xmr_network": st.xmr_network.name(),
        "xmr_chain_id": hex::encode(&st.xmr_chain_id),
        "recipient_commitment": hex::encode(&st.recipient_commitment),
        "amount_atomic": st.amount_atomic.to_string(),
        "txid": hex::encode(&st.txid),
        "output_index": st.output_index.to_string(),
        "deposit_height": st.deposit_height.to_string(),
        "deposit_block_hash": hex::encode(&st.deposit_block_hash),
        "confirmations_required": st.confirmations_required.to_string(),
        "unlock_time_required": st.unlock_time_required.to_string(),
        "observer_set_id": hex::encode(&st.observer_set_id),
        "not_after_lez_height": st.not_after_lez_height.to_string(),
    })
}

/// Names of the statement fields where `a` and `b` differ, in layout order.
pub fn differing_fields(a: &Statement, b: &Statement) -> Vec<&'static str> {
    let mut out = Vec::new();
    let mut check = |same: bool, name: &'static str| {
        if !same {
            out.push(name);
        }
    };
    check(a.agreement_id == b.agreement_id, "agreement_id");
    check(a.app_id == b.app_id, "app_id");
    check(a.xmr_network == b.xmr_network, "xmr_network");
    check(a.xmr_chain_id == b.xmr_chain_id, "xmr_chain_id");
    check(a.recipient_commitment == b.recipient_commitment, "recipient_commitment");
    check(a.amount_atomic == b.amount_atomic, "amount_atomic");
    check(a.txid == b.txid, "txid");
    check(a.output_index == b.output_index, "output_index");
    check(a.deposit_height == b.deposit_height, "deposit_height");
    check(a.deposit_block_hash == b.deposit_block_hash, "deposit_block_hash");
    check(a.confirmations_required == b.confirmations_required, "confirmations_required");
    check(a.unlock_time_required == b.unlock_time_required, "unlock_time_required");
    check(a.observer_set_id == b.observer_set_id, "observer_set_id");
    check(a.not_after_lez_height == b.not_after_lez_height, "not_after_lez_height");
    out
}
