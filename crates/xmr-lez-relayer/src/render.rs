//! The JSON form of every record (design 2.3): hashes and ids as 64
//! lowercase hex digits, account ids in base58, u64 values as decimal
//! strings (`ADDENDUM` 7), `VP.protocol_version` read back as its string
//! (`schemas/verified-payment.schema.json`).

use serde_json::{json, Value};
use xmr_attest_protocol::Registry;
use xmr_lez_client::readback::{Consumption, UsedState};
use xmr_lez_client::wire::records::{ActRecord, AgrRecord, AppRecord, CfgRecord, OutRecord, UsedRecord, VpRecord};
use xmr_lez_client::wire::{ids, limits};

fn hex(b: &[u8]) -> String {
    ids::to_hex(b)
}

pub fn vp(r: &VpRecord) -> Value {
    let version = if r.protocol_version == limits::VP_PROTOCOL_VERSION {
        json!(limits::VP_PROTOCOL_VERSION_NAME)
    } else {
        json!(format!("unknown code {}", r.protocol_version))
    };
    json!({
        "protocol_version": version,
        "agreement_id": hex(&r.agreement_id),
        "app_id": r.app_id,
        "statement_hash": hex(&r.statement_hash),
        "observer_set_id": hex(&r.observer_set_id),
        "threshold": r.threshold,
        "approval_count": r.approval_count,
        "published_at_lez_height": r.published_at_lez_height.to_string(),
        "not_after_lez_height": r.not_after_lez_height.to_string(),
    })
}

pub fn out(r: &OutRecord) -> Value {
    json!({"statement_hash": hex(&r.statement_hash), "vp_account": ids::to_base58(&r.vp_account)})
}

pub fn agr(r: &AgrRecord) -> Value {
    let a = &r.0;
    json!({
        "app_id": a.app_id,
        "agreement_id": hex(&a.agreement_id),
        "recipient_commitment": hex(&a.recipient_commitment),
        "amount_atomic": a.amount_atomic.to_string(),
        "xmr_network": a.xmr_network,
        "xmr_chain_id": hex(&a.xmr_chain_id),
        "confirmations_required": a.confirmations_required.to_string(),
        "observer_set_id": hex(&a.observer_set_id),
        "not_after_lez_height": a.not_after_lez_height.to_string(),
        "action_reference": hex(&a.action_reference),
        "beneficiary": ids::to_base58(&a.beneficiary),
        "created_at_lez_height": a.created_at_lez_height.to_string(),
    })
}

pub fn used(r: &UsedRecord) -> Value {
    json!({
        "statement_hash": hex(&r.statement_hash),
        "action_reference": hex(&r.action_reference),
        "consumed_at_lez_height": r.consumed_at_lez_height.to_string(),
    })
}

pub fn used_state(u: &UsedState) -> Value {
    match u {
        UsedState::Absent => Value::Null,
        UsedState::Blocked => json!({"blocked": true}),
        UsedState::Consumed(r) => used(r),
    }
}

pub fn act(r: &ActRecord) -> Value {
    json!({
        "app_id": r.app_id,
        "agreement_id": hex(&r.agreement_id),
        "action_reference": hex(&r.action_reference),
        "beneficiary": ids::to_base58(&r.beneficiary),
        "statement_hash": hex(&r.statement_hash),
        "completed_at_lez_height": r.completed_at_lez_height.to_string(),
    })
}

/// `USED` and `ACT` together.
pub fn consumption(c: &Consumption) -> Value {
    match c {
        Consumption::NotConsumed => json!({"used": null, "act": null}),
        Consumption::Blocked => json!({"used": {"blocked": true}, "act": null}),
        Consumption::Consumed { used: u, act: a } => json!({"used": used(u), "act": act(a)}),
    }
}

/// A registry in `xmr-pilot-json`'s deployment form, plus its id.
pub fn registry(r: &Registry) -> Value {
    xmr_pilot_json::registry_json(r)
}

/// `APP` without the registry bytes (`status`).
pub fn app_summary(r: &AppRecord) -> Value {
    json!({
        "app_id": r.app_id,
        "paused": r.paused,
        "sets": r.sets.iter().map(|s| hex(&s.observer_set_id)).collect::<Vec<_>>(),
    })
}

/// `APP` with each set's registry decoded (`registry --app-id`). A registry
/// that does not decode is shown with its error (unreachable: P checked the
/// bytes at registration).
pub fn app_full(r: &AppRecord) -> Value {
    json!({
        "app_id": r.app_id,
        "paused": r.paused,
        "sets": r.sets.iter().map(|s| match Registry::decode(&s.registry) {
            Ok(reg) => json!({"observer_set_id": hex(&s.observer_set_id), "registry": registry(&reg),
                              "id_matches": reg.observer_set_id() == s.observer_set_id}),
            Err(e) => json!({"observer_set_id": hex(&s.observer_set_id), "registry_error": e.name()}),
        }).collect::<Vec<_>>(),
    })
}

pub fn cfg(r: &CfgRecord) -> Value {
    json!({
        "app_id": r.app_id,
        "paused": r.paused,
        "min_threshold": r.min_threshold,
        "max_amount_atomic": r.max_amount_atomic.to_string(),
        "allowed_sets": r.allowed_sets.iter().map(|s| hex(s)).collect::<Vec<_>>(),
    })
}

/// A record's depth (7.5, Assumption A6): how many blocks deep the block
/// holding its transaction is, 1 for the latest block.
pub fn depth(height: u64, block: u64) -> Value {
    match height.checked_sub(block).and_then(|d| d.checked_add(1)) {
        Some(d) => json!(d.to_string()),
        None => Value::Null,
    }
}
