//! The coordinator's files (design 7.6 `create-agreement`; the harness's
//! contract): `<data>/agreements/<id>/agreement.json` is read, strictly and
//! never printed (it holds the recipient address, which is never read
//! here); `<data>/agreements/<id>/lez-agreement.json` is written, atomically
//! and 0600, only after `AGR` reads back.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use xmr_lez_client::wire::ids;

use crate::checks::{check_coordinator_state, refusal, Refusal};

pub const AGREEMENT_FILE: &str = "agreement.json";
pub const LEZ_AGREEMENT_FILE: &str = "lez-agreement.json";

pub fn agreement_dir(data: &Path, agreement_hex: &str) -> PathBuf {
    data.join("agreements").join(agreement_hex)
}

/// Reads the coordinator's record of `agreement_hex` and applies the
/// precondition: `bootstrap == {}` and `candidate == null`, and
/// `address_withheld == true`, which the coordinator writes only when
/// `create` ran with `lez_agreement_required` and so left the address out of
/// its reply (review-tools H1: without it, nothing shows that the address was
/// not handed out before the agreement existed on LEZ, design 7.6 and 10.1).
/// Only the `agreement`, `bootstrap`, `candidate` and `address_withheld`
/// members are looked at.
pub fn read_agreement(data: &Path, agreement_hex: &str) -> Result<xmr_pilot_json::Agreement, Refusal> {
    let path = agreement_dir(data, agreement_hex).join(AGREEMENT_FILE);
    let bytes = std::fs::read(&path).map_err(|e| refusal("NoCoordinatorRecord", format!("{}: {e}", path.display())))?;
    let v = xmr_pilot_json::strict_json::parse(&bytes)
        .map_err(|e| refusal("BadCoordinatorRecord", format!("{}: {}", path.display(), e.0)))?;
    let (Some(agreement), Some(bootstrap), Some(candidate)) = (v.get("agreement"), v.get("bootstrap"), v.get("candidate")) else {
        return Err(refusal("BadCoordinatorRecord", format!("{}: needs agreement, bootstrap and candidate", path.display())));
    };
    let a = xmr_pilot_json::Agreement::from_json(agreement)
        .map_err(|e| refusal("BadCoordinatorRecord", format!("{}: {}", path.display(), e.0)))?;
    if ids::to_hex(&a.agreement_id) != agreement_hex {
        return Err(refusal("BadCoordinatorRecord", format!("{}: agreement_id differs from the folder name", path.display())));
    }
    check_coordinator_state(bootstrap, candidate)?;
    if v.get(ADDRESS_WITHHELD) != Some(&Value::Bool(true)) {
        return Err(refusal(
            "AddressNotWithheld",
            format!(
                "{}: the record has no \"address_withheld\": true, so its coordinator's create ran without lez_agreement_required and may have handed the address out already; create the agreement again with the option on",
                path.display()
            ),
        ));
    }
    Ok(a)
}

/// The coordinator's mark that `create` withheld the address.
pub const ADDRESS_WITHHELD: &str = "address_withheld";

/// The five keys of the contract; heights as u64 decimal strings.
pub fn lez_agreement_json(deployment: &str, zone_hex: &str, consumer_program: &str, agr_block: u64, created_at: u64) -> Value {
    json!({
        "deployment": deployment,
        "zone_id": zone_hex,
        "consumer_program": consumer_program,
        "agr_block": agr_block.to_string(),
        "created_at_lez_height": created_at.to_string(),
    })
}

/// Writes `lez-agreement.json` atomically at 0600 into the agreement's
/// folder (which the coordinator created 0700).
pub fn write_lez_agreement(data: &Path, agreement_hex: &str, v: &Value) -> Result<PathBuf, String> {
    let dir = agreement_dir(data, agreement_hex);
    if !dir.is_dir() {
        return Err(format!("{} does not exist", dir.display()));
    }
    let path = dir.join(LEZ_AGREEMENT_FILE);
    let text = serde_json::to_string_pretty(v).map_err(|e| e.to_string())? + "\n";
    xmr_lez_client::modes::write_private_file(&path, text.as_bytes()).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use xmr_attest_protocol::{Network, STAGENET_GENESIS};

    fn sample(id: [u8; 32]) -> xmr_pilot_json::Agreement {
        xmr_pilot_json::Agreement {
            agreement_id: id,
            app_id: "xmr-attestation-pilot-alpha".into(),
            xmr_network: Network::Stagenet,
            xmr_chain_id: STAGENET_GENESIS,
            recipient_commitment: [7; 32],
            amount_atomic: 5,
            confirmations_required: 10,
            unlock_time_required: 0,
            observer_set_id: [0x9b; 32],
            not_after_lez_height: 100_000_000,
        }
    }

    fn write_record(data: &Path, id: [u8; 32], bootstrap: Value, candidate: Value) -> String {
        write_record_marked(data, id, bootstrap, candidate, Some(json!(true)))
    }

    fn write_record_marked(data: &Path, id: [u8; 32], bootstrap: Value, candidate: Value, withheld: Option<Value>) -> String {
        let hex = ids::to_hex(&id);
        let dir = agreement_dir(data, &hex);
        fs::create_dir_all(&dir).unwrap();
        let mut v = json!({
            "agreement": sample(id).to_json(),
            "bootstrap": bootstrap,
            "candidate": candidate,
            "created_at": 1796822813u64,
            "restore_height": "2100000",
            "wallet_file": "w",
            "recipient_address": "5-not-read",
        });
        if let Some(w) = withheld {
            v[ADDRESS_WITHHELD] = w;
        }
        fs::write(dir.join(AGREEMENT_FILE), v.to_string()).unwrap();
        hex
    }

    /// review-tools H1: a record made without lez_agreement_required (no
    /// mark, or not `true`) is refused; bootstrap and candidate are named
    /// first.
    #[test]
    fn a_record_whose_address_was_not_withheld_is_refused() {
        let data = std::env::temp_dir().join(format!("xmr-admin-coord-withheld-{}", std::process::id()));
        let _ = fs::remove_dir_all(&data);
        for (n, mark) in [(1u8, None), (2, Some(json!(false))), (3, Some(json!("true")))] {
            let hex = write_record_marked(&data, [n; 32], json!({}), Value::Null, mark.clone());
            assert_eq!(read_agreement(&data, &hex).unwrap_err().name, "AddressNotWithheld", "{mark:?}");
        }
        let hex = write_record_marked(&data, [4; 32], json!({"observer-1": "ok"}), Value::Null, None);
        assert_eq!(read_agreement(&data, &hex).unwrap_err().name, "AgreementBootstrapped");
        let hex = write_record_marked(&data, [5; 32], json!({}), Value::Null, Some(json!(true)));
        assert!(read_agreement(&data, &hex).is_ok());
        fs::remove_dir_all(&data).unwrap();
    }

    #[test]
    fn coordinator_records_and_the_contract() {
        let data = std::env::temp_dir().join(format!("xmr-admin-coord-{}", std::process::id()));
        let _ = fs::remove_dir_all(&data);
        let fresh = write_record(&data, [1; 32], json!({}), Value::Null);
        let a = read_agreement(&data, &fresh).unwrap();
        assert_eq!(a, sample([1; 32]));
        let boot = write_record(&data, [2; 32], json!({"observer-1": "ok"}), Value::Null);
        assert_eq!(read_agreement(&data, &boot).unwrap_err().name, "AgreementBootstrapped");
        let cand = write_record(&data, [3; 32], json!({}), json!({"txid": "ab".repeat(32), "output_index": "0"}));
        assert_eq!(read_agreement(&data, &cand).unwrap_err().name, "CandidateExists");
        assert_eq!(read_agreement(&data, &"04".repeat(32)).unwrap_err().name, "NoCoordinatorRecord");
        // A duplicate key anywhere is refused (strict JSON).
        let dup = ids::to_hex(&[5; 32]);
        fs::create_dir_all(agreement_dir(&data, &dup)).unwrap();
        fs::write(agreement_dir(&data, &dup).join(AGREEMENT_FILE), r#"{"bootstrap":{},"bootstrap":{}}"#).unwrap();
        assert_eq!(read_agreement(&data, &dup).unwrap_err().name, "BadCoordinatorRecord");
        // A folder name that is not the record's id.
        let src = agreement_dir(&data, &fresh).join(AGREEMENT_FILE);
        let wrong = ids::to_hex(&[6; 32]);
        fs::create_dir_all(agreement_dir(&data, &wrong)).unwrap();
        fs::copy(&src, agreement_dir(&data, &wrong).join(AGREEMENT_FILE)).unwrap();
        assert_eq!(read_agreement(&data, &wrong).unwrap_err().name, "BadCoordinatorRecord");

        // The contract the coordinator reads: five keys, heights as strings, 0600.
        let v = lez_agreement_json("stagenet", &"ab".repeat(32), "Cprog", 12, 12);
        let path = write_lez_agreement(&data, &fresh, &v).unwrap();
        let back: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(back["agr_block"], json!("12"));
        assert_eq!(back["created_at_lez_height"], json!("12"));
        for k in ["deployment", "zone_id", "consumer_program"] {
            assert!(back[k].as_str().is_some_and(|s| !s.is_empty()), "{k}");
        }
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(write_lez_agreement(&data, &"07".repeat(32), &v).is_err(), "no folder, no file");
        fs::remove_dir_all(&data).unwrap();
    }

    #[test]
    fn every_real_stagenet_record_is_refused() {
        // CON-007 on real data (read-only; nothing printed): all seven real
        // records were bootstrapped, so create-agreement refuses each.
        let alpha = crate::layout::alpha_dir(None);
        let data = alpha.join("run/stagenet/coordinator");
        let Ok(dirs) = fs::read_dir(data.join("agreements")) else { return };
        let mut n = 0;
        for d in dirs.flatten() {
            let name = d.file_name().to_string_lossy().into_owned();
            if name.len() != 64 {
                continue;
            }
            let r = read_agreement(&data, &name).unwrap_err();
            assert!(matches!(r.name.as_str(), "AgreementBootstrapped" | "CandidateExists"), "{name}: {}", r.name);
            n += 1;
        }
        assert!(n >= 1);
    }
}
