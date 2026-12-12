//! "Pre-checked here" (`APP` section 4): when the coordinator writes an
//! attestation package, the pilot checks it itself before it reports it.
//!
//! The coordinator already ran `verify_approvals`, but the app must not take
//! its word for it: the pilot decodes the statement bytes, recomputes their
//! hash, checks that the statement is the agreement's own (every field the
//! agreement fixed, the deployment's network and chain), and verifies every
//! approval against the registry the pilot set up itself, not against
//! anything the package says. Only a package that passes all of it is
//! reported with `verified: true`.

use serde_json::Value;
use xmr_attest_protocol::{hex, statement_hash, verify_approvals, Approval, Policy, Registry, Statement};
use xmr_pilot_json::{differing_fields, Agreement};

use crate::state::Package;

/// The coordinator's package format (`xmr-coordinator attest`).
pub const FORMAT: &str = "xmr-attestation-package/v1-alpha";

/// Re-check `pkg` (the contents of `attestation.json`) for `agreement`,
/// with the deployment's `registry` and the mode's `policy`.
pub fn recheck(pkg: &Value, registry: &Registry, agreement: &Agreement, policy: Policy) -> Result<Package, String> {
    if pkg["format"].as_str() != Some(FORMAT) {
        return Err("not an alpha attestation package".into());
    }
    let bytes = pkg["statement_bytes"]
        .as_str()
        .and_then(|s| hex::decode(s).ok())
        .ok_or("statement_bytes: expected lowercase hex")?;
    let st = Statement::decode(&bytes).map_err(|e| format!("the statement bytes do not decode ({})", e.name()))?;
    // Fixed-width fields and a length-prefixed app id: decoding then
    // encoding must give the same bytes, or the hash would not be unique.
    if st.encode().ok().as_deref() != Some(&bytes[..]) {
        return Err("the statement bytes are not canonical".into());
    }
    let hash = statement_hash(&bytes);
    let hash_hex = hex::encode(&hash);
    if pkg["statement_hash"].as_str() != Some(hash_hex.as_str()) {
        return Err("the statement hash does not match the statement bytes".into());
    }
    st.check_policy(policy).map_err(|e| format!("the statement breaks the deployment policy ({})", e.name()))?;
    let set_id = hex::encode(&registry.observer_set_id());
    if st.observer_set_id != registry.observer_set_id() || pkg["observer_set_id"].as_str() != Some(set_id.as_str()) {
        return Err("the package names another observer set than this deployment's".into());
    }
    let expected = agreement.statement(st.txid, st.output_index, st.deposit_height, st.deposit_block_hash);
    let differ = differing_fields(&expected, &st);
    if !differ.is_empty() {
        return Err(format!("the statement differs from the agreement in {}", differ.join(", ")));
    }
    let list = pkg["approvals"].as_array().ok_or("approvals: expected a list")?;
    let mut ids = Vec::with_capacity(list.len());
    let mut signatures = Vec::with_capacity(list.len());
    for a in list {
        let id = a["observer_id"].as_str().ok_or("approvals[].observer_id: expected a string")?;
        if a["observer_set_id"].as_str() != Some(set_id.as_str()) || a["statement_hash"].as_str() != Some(hash_hex.as_str()) {
            return Err(format!("the approval of {id:?} is for another set or statement"));
        }
        let sig = a["signature"].as_str().and_then(|s| hex::decode64(s).ok()).ok_or("approvals[].signature: expected 128 lowercase hex characters")?;
        ids.push(id.to_string());
        signatures.push(sig);
    }
    let approvals: Vec<Approval> = ids.iter().zip(&signatures).map(|(id, s)| Approval { observer_id: id, signature: *s }).collect();
    let count = verify_approvals(registry, &hash, &approvals).map_err(|e| format!("the approvals do not verify ({})", e.name()))?;
    Ok(Package { statement_hash: hash_hex, approvals: u32::from(count), verified: true, observers: ids })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;
    use xmr_attest_protocol::{bip340, Network, Observer, MAINNET_GENESIS};
    use xmr_pilot_json::statement_json;

    pub fn registry() -> Registry {
        let observers = (1..=5u8)
            .map(|i| Observer { observer_id: format!("observer-{i}"), public_key: bip340::public_key(&[i; 32]).unwrap() })
            .collect();
        Registry::new(3, observers, 200).unwrap()
    }

    pub fn agreement(reg: &Registry) -> Agreement {
        Agreement {
            agreement_id: [7; 32],
            app_id: "xmr-attestation-pilot-alpha".into(),
            xmr_network: Network::Regtest,
            xmr_chain_id: MAINNET_GENESIS,
            recipient_commitment: [8; 32],
            amount_atomic: 1_234_567_890_123,
            confirmations_required: 10,
            unlock_time_required: 0,
            observer_set_id: reg.observer_set_id(),
            not_after_lez_height: 1_000_000,
        }
    }

    /// A package as `xmr-coordinator attest` writes it, signed by `signers`.
    pub fn package(reg: &Registry, a: &Agreement, signers: &[u8]) -> Value {
        let st = a.statement([9; 32], 0, 150, [5; 32]);
        let bytes = st.encode().unwrap();
        let hash = statement_hash(&bytes);
        let set = hex::encode(&reg.observer_set_id());
        json!({
            "format": FORMAT,
            "notice": "Alpha: every observer and the coordinator run on one operator's machine. Not a trustless bridge.",
            "statement": statement_json(&st),
            "statement_bytes": hex::encode(&bytes),
            "statement_hash": hex::encode(&hash),
            "observer_set_id": set,
            "threshold": 3,
            "approvals": signers.iter().map(|i| json!({
                "observer_id": format!("observer-{i}"), "observer_set_id": set, "statement_hash": hex::encode(&hash),
                "signature": hex::encode(&bip340::sign(&[*i; 32], &hash, &[1; 32]).unwrap())})).collect::<Vec<_>>(),
            "verified_approvals": signers.len(),
            "observer_replies": {},
            "created_at": 1_796_823_000u64,
        })
    }

    fn check(pkg: &Value) -> Result<Package, String> {
        let reg = registry();
        recheck(pkg, &reg, &agreement(&reg), Policy::Development)
    }

    #[test]
    fn a_good_package_is_verified() {
        let reg = registry();
        let p = check(&package(&reg, &agreement(&reg), &[1, 3, 5])).expect("verified");
        assert!(p.verified);
        assert_eq!(p.approvals, 3);
        assert_eq!(p.observers, ["observer-1", "observer-3", "observer-5"]);
    }

    #[test]
    fn a_forged_signature_is_refused() {
        let reg = registry();
        let a = agreement(&reg);
        // One byte of one signature changed.
        let mut pkg = package(&reg, &a, &[1, 2, 3]);
        let sig = pkg["approvals"][1]["signature"].as_str().unwrap().to_string();
        let flipped = format!("{}{}", if sig.starts_with('0') { "1" } else { "0" }, &sig[1..]);
        pkg["approvals"][1]["signature"] = json!(flipped);
        assert_eq!(check(&pkg).unwrap_err(), "the approvals do not verify (BadSignature)");
        // A valid BIP-340 signature by a key outside the registry, under a
        // registered observer's name.
        let mut pkg = package(&reg, &a, &[1, 2, 3]);
        let hash = hex::decode32(pkg["statement_hash"].as_str().unwrap()).unwrap();
        pkg["approvals"][2]["signature"] = json!(hex::encode(&bip340::sign(&[42; 32], &hash, &[1; 32]).unwrap()));
        assert_eq!(check(&pkg).unwrap_err(), "the approvals do not verify (BadSignature)");
        // An observer that is not registered at all.
        let mut pkg = package(&reg, &a, &[1, 2, 3]);
        pkg["approvals"][0]["observer_id"] = json!("observer-9");
        assert_eq!(check(&pkg).unwrap_err(), "the approvals do not verify (UnknownObserver)");
        // One observer counted twice.
        let mut pkg = package(&reg, &a, &[1, 2, 3]);
        pkg["approvals"][2] = pkg["approvals"][1].clone();
        assert_eq!(check(&pkg).unwrap_err(), "the approvals do not verify (DuplicateObserver)");
        // Too few.
        assert_eq!(check(&package(&reg, &a, &[1, 2])).unwrap_err(), "the approvals do not verify (BelowThreshold)");
    }

    #[test]
    fn the_statement_is_checked_against_the_agreement() {
        let reg = registry();
        let a = agreement(&reg);
        // Bytes changed but the hash left as it was.
        let mut pkg = package(&reg, &a, &[1, 2, 3]);
        let mut bytes = hex::decode(pkg["statement_bytes"].as_str().unwrap()).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        pkg["statement_bytes"] = json!(hex::encode(&bytes));
        assert_eq!(check(&pkg).unwrap_err(), "the statement hash does not match the statement bytes");
        // Bytes that do not decode.
        let mut pkg = package(&reg, &a, &[1, 2, 3]);
        pkg["statement_bytes"] = json!("00");
        assert!(check(&pkg).unwrap_err().starts_with("the statement bytes do not decode"));
        // A consistent, correctly signed package for a different amount.
        let mut other = a.clone();
        other.amount_atomic += 1;
        let pkg = package(&reg, &other, &[1, 2, 3]);
        assert_eq!(check(&pkg).unwrap_err(), "the statement differs from the agreement in amount_atomic");
        // The wrong policy: a regtest statement under stagenet rules.
        assert!(recheck(&package(&reg, &a, &[1, 2, 3]), &reg, &a, Policy::StageA).unwrap_err().contains("PolicyNetwork"));
        // Another deployment's registry (same keys, another epoch).
        let other_reg = Registry::new(3, reg.observers().to_vec(), 201).unwrap();
        assert!(recheck(&package(&reg, &a, &[1, 2, 3]), &other_reg, &a, Policy::Development).unwrap_err().contains("another observer set"));
        // Not a package at all.
        assert_eq!(check(&json!({"format": "x"})).unwrap_err(), "not an alpha attestation package");
    }
}
