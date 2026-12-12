//! A deployment's observer set in JSON:
//! `{"threshold", "set_epoch", "observers": [{"observer_id", "public_key"}], "observer_set_id"}`.
//! A loader recomputes `observer_set_id` and refuses a configuration whose
//! configured value differs (`ADDENDUM` section 7).

use serde_json::{json, Value};
use xmr_attest_protocol::{hex, Observer, Registry};

use crate::strict_json::object;

/// Parse an observer set and check its configured id.
pub fn parse_registry(v: &Value, path: &str) -> Result<Registry, String> {
    let d = object(v, &["threshold", "set_epoch", "observers", "observer_set_id"], path)?;
    let threshold = d.int_u8("threshold")?;
    let set_epoch = d.dec_u64("set_epoch")?;
    let mut observers = Vec::new();
    for item in d.array("observers")? {
        let o = object(item, &["observer_id", "public_key"], "observers[]")?;
        observers.push(Observer { observer_id: o.str("observer_id")?.to_string(), public_key: o.hex32("public_key")? });
    }
    let registry = Registry::new(threshold, observers, set_epoch).map_err(|e| format!("{path}: {}", e.name()))?;
    if registry.observer_set_id() != d.hex32("observer_set_id")? {
        return Err(format!("{path}.observer_set_id does not match the set it describes"));
    }
    Ok(registry)
}

/// The JSON form [`parse_registry`] reads.
pub fn registry_json(registry: &Registry) -> Value {
    json!({
        "threshold": registry.threshold(),
        "set_epoch": registry.set_epoch().to_string(),
        "observers": registry.observers().iter()
            .map(|o| json!({"observer_id": o.observer_id, "public_key": hex::encode(&o.public_key)}))
            .collect::<Vec<_>>(),
        "observer_set_id": hex::encode(&registry.observer_set_id()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use xmr_attest_protocol::bip340;

    #[test]
    fn round_trip_and_id_check() {
        let observers = (1..=5u8)
            .map(|i| Observer { observer_id: format!("observer-{i}"), public_key: bip340::public_key(&[i; 32]).unwrap() })
            .collect();
        let reg = Registry::new(3, observers, 4).unwrap();
        let v = registry_json(&reg);
        assert_eq!(parse_registry(&v, "d").unwrap().observer_set_id(), reg.observer_set_id());
        let mut wrong = v.clone();
        wrong["set_epoch"] = json!("5");
        assert!(parse_registry(&wrong, "d").unwrap_err().contains("does not match"));
        let mut low = v.clone();
        low["threshold"] = json!(2);
        assert!(parse_registry(&low, "d").unwrap_err().contains("BadThreshold"));
    }
}
