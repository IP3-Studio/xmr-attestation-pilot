//! R2 (design 7.3, 7.4): the coordinator's package (`OBSERVER` 6 step 7,
//! written by `xmr-coordinator attest` as `agreements/<id>/attestation.json`)
//! read with the alpha's strict JSON rules (`ADDENDUM` 7; `xmr-pilot-json`).
//!
//! Stage 1 parses the whole document, refuses duplicate keys at any depth
//! and requires exactly these keys:
//!
//! - top level: `format`, `notice`, `statement`, `statement_bytes`,
//!   `statement_hash`, `observer_set_id`, `threshold`, `approvals`,
//!   `verified_approvals`, `observer_replies`, `created_at`;
//! - `statement`: the 15 fields of `ADDENDUM` 7's statement object;
//! - each approval envelope: `observer_id`, `observer_set_id`,
//!   `statement_hash`, `signature`.
//!
//! Stage 2 runs R2's checks in the design's order: `Statement::decode` the
//! statement bytes, recompute the hash and require it to equal
//! `statement_hash` and every envelope's, require the package's
//! `observer_set_id` to equal the statement's and every envelope's, and
//! require the `statement` object to encode to the same bytes. Any failure
//! is `BadPackage`; nothing is sent.
//!
//! One departure from the letter of `ADDENDUM` 7: `created_at` is accepted
//! as a JSON integer, because the coordinator writes it so
//! (`crates/xmr-coordinator/src/main.rs:537`, `now()` is a `u64`), and the
//! real stagenet package has it in that form. It is not used (7.4).

use std::io::Read;
use std::path::Path;

use serde_json::Value;
use xmr_attest_protocol::{hex, statement_hash, Network, RawStatement, Statement};
use xmr_pilot_json::strict_json::{self, object, Obj};
use xmr_pilot_json::{differing_fields, PROTOCOL_VERSION};

pub const FORMAT: &str = "xmr-attestation-package/v1-alpha";
/// A package is about 4 KB; anything above this is refused unread.
pub const MAX_PACKAGE_BYTES: u64 = 1 << 20;

const KEYS: [&str; 11] = [
    "format",
    "notice",
    "statement",
    "statement_bytes",
    "statement_hash",
    "observer_set_id",
    "threshold",
    "approvals",
    "verified_approvals",
    "observer_replies",
    "created_at",
];

const STATEMENT_KEYS: [&str; 15] = [
    "protocol_version",
    "agreement_id",
    "app_id",
    "xmr_network",
    "xmr_chain_id",
    "recipient_commitment",
    "amount_atomic",
    "txid",
    "output_index",
    "deposit_height",
    "deposit_block_hash",
    "confirmations_required",
    "unlock_time_required",
    "observer_set_id",
    "not_after_lez_height",
];

const ENVELOPE_KEYS: [&str; 4] = ["observer_id", "observer_set_id", "statement_hash", "signature"];

/// One approval envelope (`schemas/attestation.schema.json` without the
/// repeated statement).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub observer_id: String,
    pub observer_set_id: [u8; 32],
    pub statement_hash: [u8; 32],
    pub signature: [u8; 64],
}

/// A package that passed R2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Package {
    pub statement: Statement,
    /// The exact bytes `Publish` and `Consume` carry (7.4).
    pub statement_bytes: Vec<u8>,
    pub statement_hash: [u8; 32],
    pub observer_set_id: [u8; 32],
    /// Not used: P uses the registry stored in `APP` (7.4).
    pub threshold: u8,
    pub approvals: Vec<Envelope>,
    pub verified_approvals: u8,
}

/// R2's refusal, with what was wrong.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BadPackage(pub String);

impl std::fmt::Display for BadPackage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn bad(why: impl Into<String>) -> BadPackage {
    BadPackage(why.into())
}

impl From<strict_json::BadJson> for BadPackage {
    fn from(e: strict_json::BadJson) -> BadPackage {
        BadPackage(format!("BadJson: {}", e.0))
    }
}

/// Reads and checks the package at `path`.
pub fn read(path: &Path) -> Result<Package, BadPackage> {
    let file = std::fs::File::open(path).map_err(|e| bad(format!("cannot read {}: {e}", path.display())))?;
    let mut bytes = Vec::new();
    file.take(MAX_PACKAGE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| bad(format!("cannot read {}: {e}", path.display())))?;
    if bytes.len() as u64 > MAX_PACKAGE_BYTES {
        return Err(bad(format!("{} is larger than {MAX_PACKAGE_BYTES} bytes", path.display())));
    }
    parse(&bytes)
}

/// An ID string of 1 to 64 bytes (`ADDENDUM` 0 and 7): the `app_id`
/// character rule, which is the ID-string rule, with the observer length.
fn observer_id_ok(id: &str) -> bool {
    (1..=xmr_attest_protocol::registry::OBSERVER_ID_MAX_LEN).contains(&id.len())
        && xmr_attest_protocol::statement::check_app_id(id.as_bytes()).is_ok()
}

/// The statement object, stage 1: patterns and types only.
fn raw_statement(o: &Obj<'_>) -> Result<RawStatement, BadPackage> {
    if o.str("protocol_version")? != PROTOCOL_VERSION {
        return Err(bad(format!("BadJson: package.statement.protocol_version: expected {PROTOCOL_VERSION:?}")));
    }
    let network = o.str("xmr_network")?;
    let xmr_network = Network::from_name(network)
        .ok_or_else(|| bad(format!("BadJson: package.statement.xmr_network: unknown network {network:?}")))?;
    Ok(RawStatement {
        version: xmr_attest_protocol::statement::STATEMENT_VERSION,
        agreement_id: o.hex32("agreement_id")?,
        app_id: o.str("app_id")?.to_owned(),
        xmr_network: xmr_network.code(),
        xmr_chain_id: o.hex32("xmr_chain_id")?,
        recipient_commitment: o.hex32("recipient_commitment")?,
        amount_atomic: o.dec_u64("amount_atomic")?,
        txid: o.hex32("txid")?,
        output_index: o.dec_u32("output_index")?,
        deposit_height: o.dec_u64("deposit_height")?,
        deposit_block_hash: o.hex32("deposit_block_hash")?,
        confirmations_required: o.dec_u32("confirmations_required")?,
        unlock_time_required: o.dec_u64("unlock_time_required")?,
        observer_set_id: o.hex32("observer_set_id")?,
        not_after_lez_height: o.dec_u64("not_after_lez_height")?,
    })
}

fn envelope(v: &Value, i: usize) -> Result<Envelope, BadPackage> {
    let path = format!("package.approvals[{i}]");
    let o = object(v, &ENVELOPE_KEYS, &path)?;
    let observer_id = o.str("observer_id")?;
    if !observer_id_ok(observer_id) {
        return Err(bad(format!("BadJson: {path}.observer_id: expected an ID string of 1 to 64 bytes")));
    }
    let signature = hex::decode64(o.str("signature")?)
        .map_err(|_| bad(format!("BadJson: {path}.signature: expected 128 lowercase hex characters")))?;
    Ok(Envelope {
        observer_id: observer_id.to_owned(),
        observer_set_id: o.hex32("observer_set_id")?,
        statement_hash: o.hex32("statement_hash")?,
        signature,
    })
}

/// Checks a package's bytes (stage 1, then stage 2).
pub fn parse(bytes: &[u8]) -> Result<Package, BadPackage> {
    // Stage 1.
    let v = strict_json::parse(bytes)?;
    let o = object(&v, &KEYS, "package")?;
    if o.str("format")? != FORMAT {
        return Err(bad(format!("BadJson: package.format: expected {FORMAT:?}")));
    }
    o.str("notice")?;
    let raw = raw_statement(&object(o.value("statement"), &STATEMENT_KEYS, "package.statement")?)?;
    let statement_bytes = o.hex_bytes("statement_bytes")?;
    let claimed_hash = o.hex32("statement_hash")?;
    let observer_set_id = o.hex32("observer_set_id")?;
    let threshold = o.int_u8("threshold")?;
    let approvals = o.array("approvals")?.iter().enumerate().map(|(i, a)| envelope(a, i)).collect::<Result<Vec<_>, _>>()?;
    let verified_approvals = o.int_u8("verified_approvals")?;
    let replies = o
        .value("observer_replies")
        .as_object()
        .ok_or_else(|| bad("BadJson: package.observer_replies: expected an object"))?;
    if let Some((k, _)) = replies.iter().find(|(_, r)| !r.is_string()) {
        return Err(bad(format!("BadJson: package.observer_replies.{k}: expected a string")));
    }
    if !o.value("created_at").is_u64() {
        return Err(bad("BadJson: package.created_at: expected a non-negative integer"));
    }

    // Stage 2, in R2's order.
    let statement = Statement::decode(&statement_bytes).map_err(|e| bad(format!("statement_bytes: {}", e.name())))?;
    let hash = statement_hash(&statement_bytes);
    if hash != claimed_hash {
        return Err(bad("statement_hash is not the hash of statement_bytes"));
    }
    if let Some(i) = approvals.iter().position(|a| a.statement_hash != hash) {
        return Err(bad(format!("approvals[{i}].statement_hash is not the hash of statement_bytes")));
    }
    if observer_set_id != statement.observer_set_id {
        return Err(bad("observer_set_id differs from the statement's"));
    }
    if let Some(i) = approvals.iter().position(|a| a.observer_set_id != statement.observer_set_id) {
        return Err(bad(format!("approvals[{i}].observer_set_id differs from the statement's")));
    }
    let from_object = raw.into_statement().map_err(|e| bad(format!("statement: {}", e.name())))?;
    let object_bytes = from_object.encode().map_err(|e| bad(format!("statement: {}", e.name())))?;
    if object_bytes != statement_bytes {
        return Err(bad(format!(
            "the statement object does not encode to statement_bytes (differs in {})",
            differing_fields(&from_object, &statement).join(", ")
        )));
    }
    Ok(Package { statement, statement_bytes, statement_hash: hash, observer_set_id, threshold, approvals, verified_approvals })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The real stagenet package of 10 December (read-only).
    pub(crate) const REAL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec/evidence/phase-c-stagenet-attestation-2026-12-10.json");

    fn real() -> Value {
        serde_json::from_slice(&std::fs::read(REAL).expect("the real stagenet package")).unwrap()
    }

    fn check(v: &Value) -> Result<Package, BadPackage> {
        parse(v.to_string().as_bytes())
    }

    #[test]
    fn the_real_stagenet_package_passes() {
        let p = read(Path::new(REAL)).unwrap();
        assert_eq!(p.statement.app_id, "xmr-attestation-pilot-alpha");
        assert_eq!(hex::encode(&p.statement_hash), "30bb293ef4e6658998a9af67b963cad938624050cc31228b778637e2584bb7de");
        assert_eq!(hex::encode(&p.observer_set_id), "9b609612f691fac1e2976f0dcce5679bf6f2ceed138d178ee881d0a32836fa25");
        assert_eq!(p.statement.not_after_lez_height, 100_000_000);
        assert_eq!(p.statement.xmr_network, Network::Stagenet);
        assert_eq!((p.threshold, p.verified_approvals, p.approvals.len()), (3, 5, 5));
        let ids: Vec<&str> = p.approvals.iter().map(|a| a.observer_id.as_str()).collect();
        assert_eq!(ids, ["observer-1", "observer-2", "observer-3", "observer-4", "observer-5"]);
        assert_eq!(p.statement_bytes.len(), 237 + 27);
        // The package passes the stage-a policy check (R3).
        assert!(p.statement.check_policy(xmr_attest_protocol::Policy::StageA).is_ok());
    }

    /// Replaces the value at a JSON pointer.
    fn set(v: &mut Value, pointer: &str, new: Value) {
        *v.pointer_mut(pointer).unwrap_or_else(|| panic!("{pointer}")) = new;
    }

    fn remove(v: &mut Value, pointer: &str) {
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        v.pointer_mut(parent).unwrap().as_object_mut().unwrap().remove(key).unwrap();
    }

    fn add(v: &mut Value, pointer: &str, key: &str) {
        v.pointer_mut(pointer).unwrap().as_object_mut().unwrap().insert(key.into(), json!("x"));
    }

    /// Every mutation is `BadPackage`; each names what it breaks.
    #[test]
    fn every_bad_package_mutation_is_refused() {
        let base = real();
        let text = base.to_string();
        let bytes_hex = base["statement_bytes"].as_str().unwrap().to_owned();
        let mut cases: Vec<(String, Vec<u8>)> = Vec::new();
        let mut json_case = |name: &str, f: &dyn Fn(&mut Value)| {
            let mut v = base.clone();
            f(&mut v);
            cases.push((name.to_owned(), v.to_string().into_bytes()));
        };
        // Missing keys, at every level.
        for k in KEYS {
            json_case(&format!("missing {k}"), &|v| remove(v, &format!("/{k}")));
        }
        for k in STATEMENT_KEYS {
            json_case(&format!("missing statement.{k}"), &|v| remove(v, &format!("/statement/{k}")));
        }
        for k in ENVELOPE_KEYS {
            json_case(&format!("missing approvals[2].{k}"), &|v| remove(v, &format!("/approvals/2/{k}")));
        }
        // Unknown keys.
        json_case("unknown top-level key", &|v| add(v, "", "extra"));
        json_case("unknown statement key", &|v| add(v, "/statement", "extra"));
        json_case("unknown envelope key", &|v| add(v, "/approvals/0", "extra"));
        // Wrong values.
        json_case("format", &|v| set(v, "/format", json!("xmr-attestation-package/v2")));
        json_case("notice not a string", &|v| set(v, "/notice", json!(1)));
        json_case("statement_bytes uppercase", &|v| set(v, "/statement_bytes", json!(bytes_hex.to_uppercase())));
        json_case("statement_bytes odd length", &|v| set(v, "/statement_bytes", json!(format!("{bytes_hex}0"))));
        json_case("statement_bytes truncated", &|v| set(v, "/statement_bytes", json!(&bytes_hex[..bytes_hex.len() - 2])));
        json_case("statement_bytes trailing byte", &|v| set(v, "/statement_bytes", json!(format!("{bytes_hex}00"))));
        json_case("statement_bytes version 2", &|v| set(v, "/statement_bytes", json!(format!("02{}", &bytes_hex[2..]))));
        json_case("statement_bytes one byte changed", &|v| {
            let mut b = hex::decode(&bytes_hex).unwrap();
            b[100] ^= 1;
            set(v, "/statement_bytes", json!(hex::encode(&b)))
        });
        json_case("statement_hash changed", &|v| set(v, "/statement_hash", json!("00".repeat(32))));
        json_case("statement_hash uppercase", &|v| {
            let h = v["statement_hash"].as_str().unwrap().to_uppercase();
            set(v, "/statement_hash", json!(h))
        });
        json_case("envelope hash changed", &|v| set(v, "/approvals/3/statement_hash", json!("11".repeat(32))));
        json_case("observer_set_id changed", &|v| set(v, "/observer_set_id", json!("22".repeat(32))));
        json_case("envelope set changed", &|v| set(v, "/approvals/4/observer_set_id", json!("22".repeat(32))));
        json_case("statement amount changed", &|v| set(v, "/statement/amount_atomic", json!("50000000001")));
        json_case("statement amount non-canonical", &|v| set(v, "/statement/amount_atomic", json!("050000000000")));
        json_case("statement amount a number", &|v| set(v, "/statement/amount_atomic", json!(50000000000u64)));
        json_case("statement output_index above u32", &|v| set(v, "/statement/output_index", json!("4294967296")));
        json_case("statement txid uppercase", &|v| {
            let t = v["statement"]["txid"].as_str().unwrap().to_uppercase();
            set(v, "/statement/txid", json!(t))
        });
        json_case("statement protocol_version", &|v| set(v, "/statement/protocol_version", json!("xmr-lez-attestation-pilot/0.2")));
        json_case("statement network unknown", &|v| set(v, "/statement/xmr_network", json!("moon")));
        json_case("statement network other", &|v| set(v, "/statement/xmr_network", json!("mainnet")));
        json_case("statement not_after changed", &|v| set(v, "/statement/not_after_lez_height", json!("100000001")));
        json_case("statement unlock time", &|v| set(v, "/statement/unlock_time_required", json!("1")));
        json_case("statement app_id uppercase", &|v| set(v, "/statement/app_id", json!("XMR-attestation-pilot-alpha")));
        json_case("statement not an object", &|v| set(v, "/statement", json!([])));
        json_case("threshold a string", &|v| set(v, "/threshold", json!("3")));
        json_case("threshold a float", &|v| set(v, "/threshold", json!(3.0)));
        json_case("threshold above u8", &|v| set(v, "/threshold", json!(256)));
        json_case("verified_approvals a string", &|v| set(v, "/verified_approvals", json!("5")));
        json_case("approvals not an array", &|v| set(v, "/approvals", json!({})));
        json_case("signature short", &|v| {
            let s = v["approvals"][0]["signature"].as_str().unwrap()[2..].to_owned();
            set(v, "/approvals/0/signature", json!(s))
        });
        json_case("signature uppercase", &|v| {
            let s = v["approvals"][0]["signature"].as_str().unwrap().to_uppercase();
            set(v, "/approvals/0/signature", json!(s))
        });
        json_case("observer_id empty", &|v| set(v, "/approvals/1/observer_id", json!("")));
        json_case("observer_id uppercase", &|v| set(v, "/approvals/1/observer_id", json!("Observer-2")));
        json_case("observer_id 65 bytes", &|v| set(v, "/approvals/1/observer_id", json!("o".repeat(65))));
        json_case("observer_id a number", &|v| set(v, "/approvals/1/observer_id", json!(2)));
        json_case("observer_replies not an object", &|v| set(v, "/observer_replies", json!(["signed"])));
        json_case("observer reply not a string", &|v| set(v, "/observer_replies/observer-1", json!(true)));
        json_case("created_at negative", &|v| set(v, "/created_at", json!(-1)));
        json_case("created_at a float", &|v| set(v, "/created_at", json!(1.5)));
        json_case("created_at a string", &|v| set(v, "/created_at", json!("1796908774")));
        json_case("top level an array", &|v| *v = json!([v.clone()]));
        // A consistent but different statement: bytes, hashes and envelopes
        // all moved to a new statement, the statement object left behind.
        json_case("statement object of another statement", &|v| {
            let mut b = hex::decode(&bytes_hex).unwrap();
            let last = b.len() - 1;
            b[last] ^= 1; // not_after_lez_height's top byte
            let h = hex::encode(&statement_hash(&b));
            set(v, "/statement_bytes", json!(hex::encode(&b)));
            set(v, "/statement_hash", json!(h));
            for i in 0..5 {
                set(v, &format!("/approvals/{i}/statement_hash"), json!(h));
            }
        });
        // Text-level mutations.
        cases.push(("not JSON".into(), b"{\"format\":".to_vec()));
        cases.push(("trailing garbage".into(), format!("{text} x").into_bytes()));
        cases.push(("duplicate top-level key".into(), text.replacen("{\"approvals\"", "{\"threshold\":3,\"approvals\"", 1).into_bytes()));
        cases.push(("duplicate statement key".into(), text.replacen("\"statement\":{", "\"statement\":{\"app_id\":\"a\",", 1).into_bytes()));
        cases.push(("empty".into(), Vec::new()));
        assert!(cases.len() > 70, "{}", cases.len());
        for (name, bytes) in &cases {
            match parse(bytes) {
                Err(BadPackage(why)) => assert!(!why.is_empty(), "{name}"),
                Ok(_) => panic!("{name}: accepted"),
            }
        }
        // The duplicate-key cases really were duplicates (the replacement hit).
        assert!(cases.iter().filter(|(n, _)| n.starts_with("duplicate")).all(|(_, b)| b.len() > text.len()));
        // Unchanged, it passes; key order does not matter.
        assert!(check(&base).is_ok());
        let mut reordered = serde_json::Map::new();
        for (k, val) in base.as_object().unwrap().iter().rev() {
            reordered.insert(k.clone(), val.clone());
        }
        assert!(check(&Value::Object(reordered)).is_ok());
    }

    #[test]
    fn a_missing_file_and_a_huge_file_are_bad_packages() {
        assert!(read(Path::new("/nonexistent/attestation.json")).unwrap_err().0.contains("cannot read"));
        let dir = std::env::temp_dir().join(format!("xmr-relayer-pkg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let big = dir.join("big.json");
        std::fs::write(&big, vec![b' '; (MAX_PACKAGE_BYTES + 1) as usize]).unwrap();
        assert!(read(&big).unwrap_err().0.contains("larger than"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
