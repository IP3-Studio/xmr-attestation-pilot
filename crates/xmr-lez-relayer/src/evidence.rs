//! R7's equivocation evidence (design 7.3; `docs/02` 10.2; `docs/06`
//! ATT-012). `VP` holds only the hash, so the published statement and
//! approvals are taken from the publication transaction:
//!
//! 1. `getTransaction` for each `Publish` hash this relayer logged for the
//!    agreement in `tx-log.jsonl`, newest first;
//! 2. otherwise `getBlock(VP.published_at_lez_height)`, then the blocks
//!    before and after it (finding it there would contradict the Derived
//!    reading of V3 that ATT-001 checks, so the file says where it was).
//!
//! Inside the bytes, [`xmr_lez_client::find_publish`] tries every offset for
//! an `AttestMsg::Publish` whose statement hashes to `VP.statement_hash`; the
//! hash rules out a false match, so no parser for LEZ's layouts is needed.
//! Both sides' approvals are verified against their set's registry, and the
//! observers whose valid signatures are on both hashes are named (by public
//! key, so two different sets are compared correctly). The file is
//! `<deployment>/evidence/conflict-<agreement_id>.json` (0600, folder 0700).

use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use xmr_attest_protocol::{bip340, statement_hash, Registry, Statement};
use xmr_lez_client::rpc::{Rpc, RpcError, Transport};
use xmr_lez_client::wire::records::VpRecord;
use xmr_lez_client::wire::{ids, WireApproval};
use xmr_lez_client::{find_publish, modes, TxLog};

use crate::package::Package;

/// Where the publication was found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// `getTransaction` (a logged hash) or `getBlock`.
    pub source: &'static str,
    pub tx: Option<[u8; 32]>,
    pub block: u64,
    pub statement: Vec<u8>,
    pub approvals: Vec<WireApproval>,
}

/// Steps 1 and 2 of the module note. RPC failures are errors; a block or
/// transaction the sequencer does not know is skipped.
pub fn find_publication<T: Transport>(
    rpc: &Rpc<T>,
    log: &TxLog,
    agreement_hex: &str,
    vp: &VpRecord,
) -> Result<Option<Found>, RpcError> {
    let mut hashes: Vec<[u8; 32]> = Vec::new();
    // A log that cannot be read only removes step 1.
    for e in log.entries().unwrap_or_default().iter().rev() {
        if e.op == "Publish" && e.agreement_id.as_deref() == Some(agreement_hex) {
            if let Some(h) = e.tx_hash() {
                if !hashes.contains(&h) {
                    hashes.push(h);
                }
            }
        }
    }
    for h in hashes {
        if let Some((bytes, block)) = rpc.get_transaction(&h)? {
            if let Some(f) = find_publish(&bytes, &vp.statement_hash) {
                return Ok(Some(Found { source: "getTransaction", tx: Some(h), block, statement: f.statement, approvals: f.approvals }));
            }
        }
    }
    let at = vp.published_at_lez_height;
    let blocks = [Some(at), at.checked_sub(1), at.checked_add(1)];
    for block in blocks.into_iter().flatten() {
        if let Some(bytes) = rpc.get_block(block)? {
            if let Some(f) = find_publish(&bytes, &vp.statement_hash) {
                return Ok(Some(Found { source: "getBlock", tx: None, block, statement: f.statement, approvals: f.approvals }));
            }
        }
    }
    Ok(None)
}

/// One approval, verified alone against `registry` over `hash`.
fn verify_one(registry: Option<&Registry>, hash: &[u8; 32], observer_id: &str, signature: &[u8; 64]) -> (Value, Option<[u8; 32]>) {
    let key = registry.and_then(|r| r.public_key_of(observer_id)).copied();
    let (valid, reason) = match (registry, key) {
        (None, _) => (false, Some("no registry for this set")),
        (Some(_), None) => (false, Some("UnknownObserver")),
        (Some(_), Some(k)) if bip340::verify(&k, hash, signature) => (true, None),
        (Some(_), Some(_)) => (false, Some("BadSignature")),
    };
    let mut v = json!({"observer_id": observer_id, "signature": ids::to_hex(signature), "valid": valid});
    if let Some(k) = key {
        v["public_key"] = json!(ids::to_hex(&k));
    }
    if let Some(r) = reason {
        v["reason"] = json!(r);
    }
    (v, if valid { key } else { None })
}

/// One side of the conflict: its statement, its approvals and which verify.
struct Side {
    json: Value,
    /// (public key, observer id) of every valid approval.
    valid: Vec<([u8; 32], String)>,
}

fn side(statement: &[u8], set_id: &[u8; 32], registry: Option<&Registry>, approvals: &[(String, [u8; 64])]) -> Side {
    let hash = statement_hash(statement);
    let mut list = Vec::new();
    let mut valid = Vec::new();
    for (id, sig) in approvals {
        let (v, key) = verify_one(registry, &hash, id, sig);
        list.push(v);
        if let Some(k) = key {
            valid.push((k, id.clone()));
        }
    }
    let decoded = Statement::decode(statement)
        .map(|s| xmr_pilot_json::statement_json(&s))
        .unwrap_or_else(|e| json!({"decode_error": e.name()}));
    Side {
        json: json!({
            "statement_hash": ids::to_hex(&hash),
            "statement_bytes": ids::to_hex(statement),
            "statement": decoded,
            "observer_set_id": ids::to_hex(set_id),
            "registry_known": registry.is_some(),
            "approvals": list,
        }),
        valid,
    }
}

/// What the conflict file needs besides the two sides.
pub struct Conflict<'a> {
    pub deployment: &'a str,
    pub zone_id: Option<String>,
    pub attest_program: [u8; 32],
    pub vp_account: [u8; 32],
    pub vp: &'a VpRecord,
    pub package: &'a Package,
    /// The registry of the package's set (from `APP`).
    pub package_registry: Option<&'a Registry>,
    /// The registry of `VP.observer_set_id` (from `APP`, else `SET`).
    pub published_registry: Option<&'a Registry>,
    pub found: Option<&'a Found>,
}

/// The conflict file's content, and how many observers signed both hashes.
pub fn conflict_json(c: &Conflict<'_>) -> (Value, usize) {
    let pkg_approvals: Vec<(String, [u8; 64])> =
        c.package.approvals.iter().map(|a| (a.observer_id.clone(), a.signature)).collect();
    let pkg = side(&c.package.statement_bytes, &c.package.statement.observer_set_id, c.package_registry, &pkg_approvals);
    let mut v = json!({
        "format": "xmr-lez-conflict/v1-alpha",
        "created_at": xmr_lez_client::time::now_utc(),
        "deployment": c.deployment,
        "zone_id": c.zone_id,
        "attest_program": ids::to_base58(&c.attest_program),
        "app_id": c.vp.app_id,
        "agreement_id": ids::to_hex(&c.vp.agreement_id),
        "vp_account": ids::to_base58(&c.vp_account),
        "verified_payment": crate::render::vp(c.vp),
        "package": pkg.json,
    });
    let mut both = Vec::new();
    match c.found {
        Some(f) => {
            let pub_approvals: Vec<(String, [u8; 64])> =
                f.approvals.iter().map(|a| (a.observer_id.clone(), a.signature)).collect();
            let published = side(&f.statement, &c.vp.observer_set_id, c.published_registry, &pub_approvals);
            for (key, pub_id) in &published.valid {
                for (k2, pkg_id) in &pkg.valid {
                    if key == k2 {
                        both.push(json!({"public_key": ids::to_hex(key), "published_observer_id": pub_id,
                                         "package_observer_id": pkg_id}));
                    }
                }
            }
            let mut p = published.json;
            p["found"] = json!(true);
            p["source"] = json!(f.source);
            p["block"] = json!(f.block.to_string());
            if let Some(tx) = f.tx {
                p["tx"] = json!(ids::to_hex(&tx));
            }
            if f.block != c.vp.published_at_lez_height {
                p["note"] = json!("found in a block next to VP.published_at_lez_height, not in it");
            }
            v["published"] = p;
        }
        None => {
            v["published"] = json!({
                "found": false,
                "statement_hash": ids::to_hex(&c.vp.statement_hash),
                "observer_set_id": ids::to_hex(&c.vp.observer_set_id),
                "note": "no publication transaction was found (logged hashes, the block VP names and the blocks next to it); this file holds only the package's side",
            });
        }
    }
    let count = both.len();
    v["observers_on_both_hashes"] = Value::Array(both);
    (v, count)
}

/// Writes `<dir>/evidence/conflict-<agreement_id>.json`.
pub fn write(dir: &Path, agreement_hex: &str, v: &Value) -> std::io::Result<PathBuf> {
    let folder = dir.join("evidence");
    modes::create_private_dir(&folder)?;
    let path = folder.join(format!("conflict-{agreement_hex}.json"));
    let text = serde_json::to_string_pretty(v).map_err(std::io::Error::other)? + "\n";
    modes::write_private_file(&path, text.as_bytes())?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{self, World};
    use xmr_lez_client::files::TxLogEntry;
    use xmr_lez_client::wire::AttestMsg;

    /// Random bytes with a decoy `Publish` (another statement) and the real
    /// one embedded, as a transaction or a block would hold them.
    fn noisy(seed: u64, decoy: &[u8], real: &[u8]) -> Vec<u8> {
        let mut rng = testkit::Rng(seed);
        let mut bytes: Vec<u8> = (0..300).map(|_| rng.byte()).collect();
        bytes.extend_from_slice(&(decoy.len() as u32).to_le_bytes());
        bytes.extend_from_slice(decoy);
        bytes.extend((0..57).map(|_| rng.byte()));
        bytes.extend_from_slice(&(real.len() as u32).to_le_bytes());
        bytes.extend_from_slice(real);
        bytes.extend((0..200).map(|_| rng.byte()));
        bytes
    }

    #[test]
    fn found_through_the_logged_hash_among_random_bytes_and_a_decoy() {
        let w = World::new("ev-tx");
        let published = w.statement_bytes_with(|s| s.deposit_height = 7);
        let vp = w.vp_record(&published, 30);
        let real = AttestMsg::Publish { statement: published.clone(), approvals: w.wire_approvals(&published, &[1, 2, 3]) };
        let decoy = AttestMsg::Publish { statement: w.pkg.statement_bytes.clone(), approvals: w.wire_approvals(&w.pkg.statement_bytes, &[4]) };
        for seed in 1..=10u64 {
            let w = World::new("ev-tx-r");
            let tx = [seed as u8; 32];
            let mut e = TxLogEntry::new("Publish", "published");
            e.agreement_id = Some(ids::to_hex(&testkit::AGREEMENT));
            e.tx = Some(ids::to_hex(&tx));
            w.log().append(&e).unwrap();
            w.chain.add_tx(tx, noisy(seed, &decoy.encode(), &real.encode()), 30);
            let f = find_publication(&w.conn.rpc, &w.log(), &ids::to_hex(&testkit::AGREEMENT), &vp).unwrap().unwrap();
            assert_eq!((f.source, f.tx, f.block), ("getTransaction", Some(tx), 30));
            assert_eq!(f.statement, published);
            assert_eq!(f.approvals.len(), 3);
        }
        // Only the decoy: nothing.
        let w = World::new("ev-decoy");
        w.chain.add_block(30, noisy(99, &decoy.encode(), &decoy.encode()));
        assert_eq!(find_publication(&w.conn.rpc, &w.log(), &ids::to_hex(&testkit::AGREEMENT), &vp).unwrap(), None);
    }

    #[test]
    fn found_in_the_block_or_next_to_it_and_the_file_names_both_sides() {
        let w = World::new("ev-block");
        let published = w.statement_bytes_with(|s| s.deposit_height = 7);
        let vp = w.vp_record(&published, 30);
        let real = AttestMsg::Publish { statement: published.clone(), approvals: w.wire_approvals(&published, &[3, 4, 5]) };
        // Not logged, in the block VP names.
        w.chain.add_block(30, noisy(5, &[1, 2, 3], &real.encode()));
        let f = find_publication(&w.conn.rpc, &w.log(), &ids::to_hex(&testkit::AGREEMENT), &vp).unwrap().unwrap();
        assert_eq!((f.source, f.block), ("getBlock", 30));
        // The next block only: found there, and the file says so.
        let w2 = World::new("ev-next");
        w2.chain.add_block(31, noisy(6, &[9], &real.encode()));
        let f2 = find_publication(&w2.conn.rpc, &w2.log(), &ids::to_hex(&testkit::AGREEMENT), &vp).unwrap().unwrap();
        assert_eq!(f2.block, 31);
        let reg = w.registry.clone();
        let vp_account = [7; 32];
        let (v, both) = conflict_json(&Conflict {
            deployment: "t",
            zone_id: None,
            attest_program: testkit::P,
            vp_account,
            vp: &vp,
            package: &w.pkg,
            package_registry: Some(&reg),
            published_registry: Some(&reg),
            found: Some(&f2),
        });
        // Package side: observers 1-5 signed the package's hash; published: 3, 4, 5.
        assert_eq!(both, 3);
        let names: Vec<&str> = v["observers_on_both_hashes"].as_array().unwrap().iter()
            .map(|o| o["published_observer_id"].as_str().unwrap()).collect();
        assert_eq!(names, ["observer-3", "observer-4", "observer-5"]);
        assert_eq!(v["published"]["found"], true);
        assert!(v["published"]["note"].as_str().unwrap().contains("next to"));
        assert_eq!(v["published"]["statement_hash"], ids::to_hex(&vp.statement_hash));
        assert_eq!(v["package"]["statement_hash"], ids::to_hex(&w.pkg.statement_hash));
        assert!(v["package"]["approvals"].as_array().unwrap().iter().all(|a| a["valid"] == true));
        // Not found anywhere: the file holds only the package's side.
        let w3 = World::new("ev-none");
        let (v, both) = conflict_json(&Conflict {
            deployment: "t",
            zone_id: None,
            attest_program: testkit::P,
            vp_account,
            vp: &vp,
            package: &w3.pkg,
            package_registry: Some(&reg),
            published_registry: Some(&reg),
            found: None,
        });
        assert_eq!(both, 0);
        assert_eq!(v["published"]["found"], false);
        let path = write(&w3.dir, "ab", &v).unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(path.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
    }
}
