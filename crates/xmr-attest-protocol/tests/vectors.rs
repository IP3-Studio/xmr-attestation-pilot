//! Checks every entry of a shared vector file against this crate, following
//! the consumer rules of `spec/VECTORS-FORMAT.md` (revision 2). Default file:
//! `alpha/vectors/v1-alpha.json` (the Python reference's); override with
//! `XMR_VECTORS=<path>`. A missing file fails unless `XMR_VECTORS_OPTIONAL=1`.

mod common;

use common::*;
use serde_json::Value;
use std::collections::BTreeSet;
use xmr_attest_protocol::{
    bip340, hex, recipient_commitment, statement_hash, verify_approvals, Address, Approval, Policy, Registry,
    Statement,
};

fn expect_error<T>(r: Result<T, xmr_attest_protocol::Error>, want: &str) -> Result<(), String> {
    match r {
        Ok(_) => Err(format!("accepted, want {want}")),
        Err(e) if e.name() == want => Ok(()),
        Err(e) => Err(format!("got {}, want {want}", e.name())),
    }
}

#[test]
fn shared_vectors() {
    let path = std::env::var("XMR_VECTORS")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| vectors_dir().join("v1-alpha.json"));
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if std::env::var("XMR_VECTORS_OPTIONAL").as_deref() == Ok("1") => {
            eprintln!("no vector file at {} ({e}); skipped because XMR_VECTORS_OPTIONAL=1", path.display());
            return;
        }
        Err(e) => panic!("cannot read vector file {}: {e}", path.display()),
    };
    let v = parse_strict(&text);

    // File-level rules.
    assert_eq!(v["format"], "xmr-attest-vectors/v1-alpha", "format");
    assert_eq!(v["addendum_revision"], 2, "addendum_revision");
    assert!(v["generator"].is_string(), "generator");
    let keys: BTreeSet<&str> = v.as_object().expect("top-level object").keys().map(|k| k.as_str()).collect();
    let mut want: BTreeSet<&str> = SECTIONS.iter().copied().collect();
    want.extend(["format", "addendum_revision", "generator"]);
    assert_eq!(keys, want, "top-level keys");
    let mut names = BTreeSet::new();
    for sec in SECTIONS {
        let arr = v[sec].as_array().unwrap_or_else(|| panic!("{sec} is not an array"));
        assert!(!arr.is_empty(), "{sec} is empty");
        for t in arr {
            assert!(names.insert(s(t, "name").to_string()), "duplicate name {}", s(t, "name"));
        }
    }

    let mut fails: Vec<String> = Vec::new();
    let mut checked = 0usize;
    let mut record = |name: &str, r: Result<(), String>| {
        if let Err(e) = r {
            fails.push(format!("{name}: {e}"));
        }
    };
    let sec = |k: &str| v[k].as_array().unwrap().clone();

    for t in sec("statement_valid") {
        checked += 1;
        let want = bytes(&t, "bytes");
        let r = (|| {
            let st = raw_statement(&t["fields"]).into_statement().map_err(|e| format!("fields rejected: {}", e.name()))?;
            let enc = st.encode().map_err(|e| format!("encode error {}", e.name()))?;
            if enc != want {
                return Err(format!("encode {} != {}", hex::encode(&enc), hex::encode(&want)));
            }
            match Statement::decode(&want) {
                Ok(d) if d == st => {}
                Ok(_) => return Err("decode differs from fields".into()),
                Err(e) => return Err(format!("decode error {}", e.name())),
            }
            if statement_hash(&want) != b32(&t, "statement_hash") {
                return Err("statement_hash".into());
            }
            Ok(())
        })();
        record(s(&t, "name"), r);
    }

    for t in sec("statement_invalid") {
        checked += 1;
        record(s(&t, "name"), expect_error(Statement::decode(&bytes(&t, "bytes")), s(&t, "error")));
    }

    for t in sec("statement_encode_invalid") {
        checked += 1;
        record(s(&t, "name"), expect_error(raw_statement(&t["fields"]).into_statement(), s(&t, "error")));
    }

    for t in sec("statement_policy") {
        checked += 1;
        let r = (|| {
            let policy = match s(&t, "policy") {
                "stage_a" => Policy::StageA,
                "development" => Policy::Development,
                p => return Err(format!("unknown policy {p}")),
            };
            let want = match t.get("error") {
                Some(Value::Null) => None,
                Some(Value::String(e)) if e == "PolicyNetwork" || e == "PolicyChainId" => Some(e.as_str()),
                other => return Err(format!("bad expected policy error {other:?}")),
            };
            let st = Statement::decode(&bytes(&t, "bytes")).map_err(|e| format!("does not decode: {}", e.name()))?;
            match (st.check_policy(policy), want) {
                (Ok(()), None) => Ok(()),
                (Err(e), Some(w)) if e.name() == w => Ok(()),
                (got, w) => Err(format!("policy got {got:?}, want {w:?}")),
            }
        })();
        record(s(&t, "name"), r);
    }

    for t in sec("address_valid") {
        checked += 1;
        let r = (|| {
            let a = Address::parse(s(&t, "address"), network_at(&t, "network")).map_err(|e| format!("parse error {}", e.name()))?;
            if a.prefix() != int_u8(&t, "prefix") {
                return Err("prefix".into());
            }
            if a.spend_public_key != b32(&t, "spend_public_key") || a.view_public_key != b32(&t, "view_public_key") {
                return Err("keys".into());
            }
            if a.payload().to_vec() != bytes(&t, "payload") {
                return Err("payload".into());
            }
            if recipient_commitment(&b32(&t, "agreement_id"), &a) != b32(&t, "recipient_commitment") {
                return Err("recipient_commitment".into());
            }
            if a.to_base58() != s(&t, "address") {
                return Err("re-encode".into());
            }
            Ok(())
        })();
        record(s(&t, "name"), r);
    }

    for t in sec("address_invalid") {
        checked += 1;
        record(s(&t, "name"), expect_error(Address::parse(s(&t, "address"), network_at(&t, "network")), s(&t, "error")));
    }

    for t in sec("registry_valid") {
        checked += 1;
        let r = (|| {
            let reg = Registry::new(int_u8(&t, "threshold"), observers(&t["observers"]), dec(&t, "set_epoch"))
                .map_err(|e| format!("build error {}", e.name()))?;
            if reg.encode() != bytes(&t, "bytes") {
                return Err(format!("encode {} != {}", hex::encode(&reg.encode()), s(&t, "bytes")));
            }
            if reg.observer_set_id() != b32(&t, "observer_set_id") {
                return Err("observer_set_id".into());
            }
            match Registry::decode(&bytes(&t, "bytes")) {
                Ok(d) if d == reg => Ok(()),
                Ok(_) => Err("decode differs".into()),
                Err(e) => Err(format!("decode error {}", e.name())),
            }
        })();
        record(s(&t, "name"), r);
    }

    for t in sec("registry_invalid") {
        checked += 1;
        record(s(&t, "name"), expect_error(Registry::decode(&bytes(&t, "bytes")), s(&t, "error")));
    }

    for t in sec("registry_encode_invalid") {
        checked += 1;
        let r = Registry::new(int_u8(&t, "threshold"), observers(&t["observers"]), dec(&t, "set_epoch"));
        record(s(&t, "name"), expect_error(r, s(&t, "error")));
    }

    for t in sec("approvals") {
        checked += 1;
        let r = (|| {
            let reg = Registry::decode(&bytes(&t, "registry")).map_err(|e| format!("registry does not decode: {}", e.name()))?;
            let list = t["approvals"].as_array().ok_or("approvals not an array")?;
            let approvals: Vec<Approval> = list
                .iter()
                .map(|a| Approval { observer_id: s(a, "observer_id"), signature: b64(a, "signature") })
                .collect();
            let got = verify_approvals(&reg, &b32(&t, "statement_hash"), &approvals);
            match (&t["error"], &t["count"], got) {
                (Value::Null, c, Ok(n)) if c.as_u64() == Some(n as u64) => Ok(()),
                (Value::String(w), Value::Null, Err(e)) if e.name() == w => Ok(()),
                (w, c, got) => Err(format!("got {got:?}, want error {w} count {c}")),
            }
        })();
        record(s(&t, "name"), r);
    }

    for t in sec("bip340_sign") {
        checked += 1;
        let r = (|| {
            let sk = b32(&t, "secret_key");
            if bip340::public_key(&sk).ok() != Some(b32(&t, "public_key")) {
                return Err("public key".into());
            }
            let sig = bip340::sign(&sk, &b32(&t, "message"), &b32(&t, "aux_rand")).map_err(|e| format!("sign error {e:?}"))?;
            if sig != b64(&t, "signature") {
                return Err(format!("signature {}", hex::encode(&sig)));
            }
            if !bip340::verify(&b32(&t, "public_key"), &b32(&t, "message"), &sig) {
                return Err("own signature does not verify".into());
            }
            Ok(())
        })();
        record(s(&t, "name"), r);
    }

    for t in sec("bip340_verify") {
        checked += 1;
        let got = bip340::verify_general(&b32(&t, "public_key"), &bytes(&t, "message"), &b64(&t, "signature"));
        let want = t["valid"].as_bool().expect("valid is a boolean");
        record(s(&t, "name"), if got == want { Ok(()) } else { Err(format!("verify {got}")) });
    }

    for t in sec("attestation_examples") {
        checked += 1;
        let r = (|| {
            let sb = bytes(&t, "statement_bytes");
            Statement::decode(&sb).map_err(|e| format!("statement decode {}", e.name()))?;
            let h = statement_hash(&sb);
            if h != b32(&t, "statement_hash") {
                return Err("statement_hash".into());
            }
            let sk = b32(&t, "signer_secret_key");
            if bip340::public_key(&sk).ok() != Some(b32(&t, "signer_public_key")) {
                return Err("signer key".into());
            }
            match bip340::sign(&sk, &h, &b32(&t, "aux_rand")) {
                Ok(sig) if sig == b64(&t, "signature") => Ok(()),
                other => Err(format!("signature {other:?}")),
            }
        })();
        record(s(&t, "name"), r);
    }

    eprintln!("checked {checked} vectors from {} (generator {})", path.display(), v["generator"]);
    assert!(fails.is_empty(), "{} mismatches:\n{}", fails.len(), fails.join("\n"));
}
