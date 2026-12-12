//! Shared helpers for the vector tests and the vector emitter. Every helper
//! is strict (addendum section 7): it panics on any non-canonical form.
#![allow(dead_code)]

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::fmt;
use xmr_attest_protocol::{hex, Network, Observer, RawStatement, Statement};

pub const SECTIONS: [&str; 13] = [
    "statement_valid",
    "statement_invalid",
    "statement_encode_invalid",
    "statement_policy",
    "address_valid",
    "address_invalid",
    "registry_valid",
    "registry_invalid",
    "registry_encode_invalid",
    "approvals",
    "bip340_sign",
    "bip340_verify",
    "attestation_examples",
];

pub fn vectors_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors")
}

/// JSON value that refuses duplicate object keys (serde_json keeps the last).
struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Strict;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_bool<E>(self, b: bool) -> Result<Strict, E> {
                Ok(Strict(Value::Bool(b)))
            }
            fn visit_i64<E>(self, n: i64) -> Result<Strict, E> {
                Ok(Strict(Value::from(n)))
            }
            fn visit_u64<E>(self, n: u64) -> Result<Strict, E> {
                Ok(Strict(Value::from(n)))
            }
            fn visit_f64<E>(self, n: f64) -> Result<Strict, E> {
                Ok(Strict(Value::from(n)))
            }
            fn visit_str<E>(self, s: &str) -> Result<Strict, E> {
                Ok(Strict(Value::String(s.to_owned())))
            }
            fn visit_string<E>(self, s: String) -> Result<Strict, E> {
                Ok(Strict(Value::String(s)))
            }
            fn visit_unit<E>(self) -> Result<Strict, E> {
                Ok(Strict(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Strict, A::Error> {
                let mut out = Vec::new();
                while let Some(Strict(v)) = seq.next_element()? {
                    out.push(v);
                }
                Ok(Strict(Value::Array(out)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Strict, A::Error> {
                let mut out = Map::new();
                while let Some(k) = map.next_key::<String>()? {
                    let Strict(v) = map.next_value()?;
                    if out.insert(k.clone(), v).is_some() {
                        return Err(de::Error::custom(format!("duplicate JSON key {k:?}")));
                    }
                }
                Ok(Strict(Value::Object(out)))
            }
        }
        d.deserialize_any(V)
    }
}

pub fn parse_strict(text: &str) -> Value {
    let Strict(v) = serde_json::from_str(text).unwrap_or_else(|e| panic!("vector JSON: {e}"));
    v
}

pub fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("missing string field {k} in {v}"))
}

pub fn bytes(v: &Value, k: &str) -> Vec<u8> {
    hex::decode(s(v, k)).unwrap_or_else(|_| panic!("bad hex in {k}"))
}

pub fn b32(v: &Value, k: &str) -> [u8; 32] {
    hex::decode32(s(v, k)).unwrap_or_else(|_| panic!("bad 32-byte hex in {k}"))
}

pub fn b64(v: &Value, k: &str) -> [u8; 64] {
    hex::decode64(s(v, k)).unwrap_or_else(|_| panic!("bad 64-byte hex in {k}"))
}

/// Decimal string `0|[1-9][0-9]*` that fits in u64.
pub fn dec(v: &Value, k: &str) -> u64 {
    let t = s(v, k);
    assert!(!t.is_empty() && t.bytes().all(|c| c.is_ascii_digit()), "bad decimal {k}={t}");
    assert!(t == "0" || !t.starts_with('0'), "leading zero {k}={t}");
    t.parse::<u64>().unwrap_or_else(|_| panic!("out of range {k}={t}"))
}

pub fn dec32(v: &Value, k: &str) -> u32 {
    u32::try_from(dec(v, k)).unwrap_or_else(|_| panic!("{k} exceeds u32"))
}

/// JSON integer (no fraction, sign, exponent or boolean) that fits the type.
pub fn int_u8(v: &Value, k: &str) -> u8 {
    let n = v[k].as_u64().unwrap_or_else(|| panic!("{k} is not a JSON integer: {}", v[k]));
    u8::try_from(n).unwrap_or_else(|_| panic!("{k} exceeds u8"))
}

pub fn int_u16(v: &Value, k: &str) -> u16 {
    let n = v[k].as_u64().unwrap_or_else(|| panic!("{k} is not a JSON integer: {}", v[k]));
    u16::try_from(n).unwrap_or_else(|_| panic!("{k} exceeds u16"))
}

pub fn network_at(v: &Value, k: &str) -> Network {
    Network::from_code(int_u8(v, k)).unwrap_or_else(|| panic!("{k} is not a network code 0..=3"))
}

pub fn raw_statement(f: &Value) -> RawStatement {
    RawStatement {
        version: int_u16(f, "version"),
        agreement_id: b32(f, "agreement_id"),
        app_id: s(f, "app_id").to_string(),
        xmr_network: int_u8(f, "xmr_network"),
        xmr_chain_id: b32(f, "xmr_chain_id"),
        recipient_commitment: b32(f, "recipient_commitment"),
        amount_atomic: dec(f, "amount_atomic"),
        txid: b32(f, "txid"),
        output_index: dec32(f, "output_index"),
        deposit_height: dec(f, "deposit_height"),
        deposit_block_hash: b32(f, "deposit_block_hash"),
        confirmations_required: dec32(f, "confirmations_required"),
        unlock_time_required: dec(f, "unlock_time_required"),
        observer_set_id: b32(f, "observer_set_id"),
        not_after_lez_height: dec(f, "not_after_lez_height"),
    }
}

pub fn statement_fields(st: &Statement) -> Value {
    serde_json::json!({
        "version": 1,
        "agreement_id": hex::encode(&st.agreement_id),
        "app_id": st.app_id,
        "xmr_network": st.xmr_network.code(),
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

pub fn raw_fields(r: &RawStatement) -> Value {
    serde_json::json!({
        "version": r.version,
        "agreement_id": hex::encode(&r.agreement_id),
        "app_id": r.app_id,
        "xmr_network": r.xmr_network,
        "xmr_chain_id": hex::encode(&r.xmr_chain_id),
        "recipient_commitment": hex::encode(&r.recipient_commitment),
        "amount_atomic": r.amount_atomic.to_string(),
        "txid": hex::encode(&r.txid),
        "output_index": r.output_index.to_string(),
        "deposit_height": r.deposit_height.to_string(),
        "deposit_block_hash": hex::encode(&r.deposit_block_hash),
        "confirmations_required": r.confirmations_required.to_string(),
        "unlock_time_required": r.unlock_time_required.to_string(),
        "observer_set_id": hex::encode(&r.observer_set_id),
        "not_after_lez_height": r.not_after_lez_height.to_string(),
    })
}

pub fn observers(list: &Value) -> Vec<Observer> {
    list.as_array()
        .expect("observers array")
        .iter()
        .map(|o| Observer { observer_id: s(o, "observer_id").to_string(), public_key: b32(o, "public_key") })
        .collect()
}

pub fn observers_json(list: &[Observer]) -> Value {
    Value::Array(
        list.iter()
            .map(|o| serde_json::json!({"observer_id": o.observer_id, "public_key": hex::encode(&o.public_key)}))
            .collect(),
    )
}
