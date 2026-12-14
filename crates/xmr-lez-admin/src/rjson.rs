//! Records as JSON for the commands' output: ids as hex (hashes, sets) or
//! base58 (accounts), u64 as decimal strings (`ADDENDUM` 7).

use serde_json::{json, Value};
use xmr_attest_protocol::Registry;
use xmr_lez_client::readback::{LoaderHeader, UsedState};
use xmr_lez_client::wire::ids::{to_base58, to_hex};
use xmr_lez_client::wire::limits;
use xmr_lez_client::wire::records::{ActRecord, Agreement, AppRecord, CfgRecord, SetRecord, VpRecord};

pub fn set(set_id: &[u8; 32], r: &SetRecord) -> Value {
    match Registry::decode(&r.registry) {
        Ok(reg) => {
            let mut v = xmr_pilot_json::registry_json(&reg);
            v["registry_bytes"] = json!(r.registry.len().to_string());
            v
        }
        Err(e) => json!({"observer_set_id": to_hex(set_id), "registry_decodes": false, "error": e.name()}),
    }
}

pub fn app(r: &AppRecord) -> Value {
    json!({
        "app_id": r.app_id,
        "paused": r.paused,
        "sets": r.sets.iter().map(|s| to_hex(&s.observer_set_id)).collect::<Vec<_>>(),
    })
}

/// `attest_program` is an account id (base58), as `consumer-config`
/// prints it (B1: written once).
pub fn cfg(r: &CfgRecord) -> Value {
    json!({
        "app_id": r.app_id,
        "paused": r.paused,
        "min_threshold": r.min_threshold,
        "max_amount_atomic": r.max_amount_atomic.to_string(),
        "allowed_sets": r.allowed_sets.iter().map(|s| to_hex(s)).collect::<Vec<_>>(),
        "attest_program": to_base58(&r.attest_program),
    })
}

pub fn agreement(a: &Agreement) -> Value {
    json!({
        "app_id": a.app_id,
        "agreement_id": to_hex(&a.agreement_id),
        "recipient_commitment": to_hex(&a.recipient_commitment),
        "amount_atomic": a.amount_atomic.to_string(),
        "xmr_network": a.xmr_network,
        "xmr_chain_id": to_hex(&a.xmr_chain_id),
        "confirmations_required": a.confirmations_required.to_string(),
        "observer_set_id": to_hex(&a.observer_set_id),
        "not_after_lez_height": a.not_after_lez_height.to_string(),
        "action_reference": to_hex(&a.action_reference),
        "beneficiary": to_base58(&a.beneficiary),
        "created_at_lez_height": a.created_at_lez_height.to_string(),
    })
}

/// `protocol_version` is stored as the code 1 and read back as its string
/// (design 2.3), as the relayer's `render::vp` prints it.
pub fn vp(r: &VpRecord) -> Value {
    let version = if r.protocol_version == limits::VP_PROTOCOL_VERSION {
        json!(limits::VP_PROTOCOL_VERSION_NAME)
    } else {
        json!(format!("unknown code {}", r.protocol_version))
    };
    json!({
        "protocol_version": version,
        "app_id": r.app_id,
        "agreement_id": to_hex(&r.agreement_id),
        "statement_hash": to_hex(&r.statement_hash),
        "observer_set_id": to_hex(&r.observer_set_id),
        "threshold": r.threshold,
        "approval_count": r.approval_count,
        "published_at_lez_height": r.published_at_lez_height.to_string(),
        "not_after_lez_height": r.not_after_lez_height.to_string(),
    })
}

pub fn used(u: &UsedState) -> Value {
    match u {
        UsedState::Absent => json!({"state": "absent"}),
        UsedState::Blocked => json!({"state": "blocked", "tag": "0x26"}),
        UsedState::Consumed(r) => json!({
            "state": "consumed",
            "statement_hash": to_hex(&r.statement_hash),
            "action_reference": to_hex(&r.action_reference),
            "consumed_at_lez_height": r.consumed_at_lez_height.to_string(),
        }),
    }
}

pub fn act(r: &ActRecord) -> Value {
    json!({
        "app_id": r.app_id,
        "agreement_id": to_hex(&r.agreement_id),
        "action_reference": to_hex(&r.action_reference),
        "beneficiary": to_base58(&r.beneficiary),
        "statement_hash": to_hex(&r.statement_hash),
        "completed_at_lez_height": r.completed_at_lez_height.to_string(),
    })
}

pub fn header(h: &LoaderHeader) -> Value {
    json!({
        "image_id": h.image_id_hex(),
        "program_first_segment": to_base58(&h.program_first_segment),
        "immutable": h.immutable,
    })
}

pub fn opt<T>(v: &Option<T>, f: impl Fn(&T) -> Value) -> Value {
    v.as_ref().map(f).unwrap_or(Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vp_protocol_version_reads_back_as_its_string() {
        let mut r = VpRecord {
            protocol_version: 1,
            app_id: "xmr-attestation-pilot-alpha".into(),
            agreement_id: [1; 32],
            statement_hash: [2; 32],
            observer_set_id: [3; 32],
            threshold: 3,
            approval_count: 3,
            published_at_lez_height: 115,
            not_after_lez_height: 100_000_000,
        };
        assert_eq!(vp(&r)["protocol_version"], json!("xmr-lez-attestation-pilot/0.1"));
        assert_eq!(vp(&r)["published_at_lez_height"], json!("115"));
        r.protocol_version = 2;
        assert_eq!(vp(&r)["protocol_version"], json!("unknown code 2"));
    }

    #[test]
    fn cfg_shows_the_attest_program() {
        let r = CfgRecord {
            app_id: "xmr-attestation-pilot-alpha".into(),
            paused: false,
            min_threshold: 3,
            max_amount_atomic: 10_000_000_000_000,
            allowed_sets: vec![[4; 32]],
            attest_program: [5; 32],
        };
        let v = cfg(&r);
        assert_eq!(v["attest_program"], json!(to_base58(&[5; 32])));
        assert_eq!(v["allowed_sets"], json!([to_hex(&[4; 32])]));
        assert_eq!(v["max_amount_atomic"], json!("10000000000000"));
    }
}
