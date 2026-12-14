//! `show` (design 7.6, 8.2 step 6): every record read back as one
//! consistent read, the header readback included; the output is also
//! written to the deployment's `evidence/`.

use std::collections::BTreeSet;

use serde_json::{json, Value};
use xmr_lez_client::connect::connect;
use xmr_lez_client::files::AgreementsLog;
use xmr_lez_client::readback::{consistent_read, Consistent, Reader, Verdict};
use xmr_lez_client::wire::ids;

use crate::args::Args;
use crate::{layout, rjson, Fail, Out};

/// The balances of LEZ's published test accounts (swept at init, 8.2).
fn published_balances(
    balance: &dyn Fn(Option<[u8; 32]>) -> Result<Value, xmr_lez_client::readback::ReadError>,
) -> Result<Value, xmr_lez_client::readback::ReadError> {
    let mut m = serde_json::Map::new();
    for p in crate::sweep::PUBLISHED {
        m.insert(p.account_id.to_owned(), balance(ids::account_id_from_base58(p.account_id))?);
    }
    Ok(Value::Object(m))
}

/// What a killed sweep can leave in the secrets folder (review-tools L12):
/// the temporary wallet's home and its first-run file, which hold the
/// published test secrets and that wallet's own recovery phrase. Init cannot
/// be resumed, so nothing deletes them later; `show` names them (paths only).
pub fn sweep_leftovers(secrets: &std::path::Path) -> Vec<String> {
    ["sweep-wallet", "sweep-wallet.first-run.txt"]
        .iter()
        .map(|n| secrets.join(n))
        .filter(|p| p.symlink_metadata().is_ok())
        .map(|p| p.display().to_string())
        .collect()
}

pub fn show(a: &Args) -> Out {
    a.allow(&["--deployment", "--root", "--alpha", "--app-id"])?;
    let l = layout(a)?;
    let c = connect(&l.dep_dir()).map_err(|e| Fail::Error(e.to_string()))?;
    let kind = l.check_deployment(&c.deployment)?;
    let warnings: Vec<String> = xmr_lez_client::modes::check_and_fix_tree(&l.secrets())
        .map_err(|e| Fail::Error(e.to_string()))?
        .iter()
        .map(|w| w.to_string())
        .collect();
    let d = &c.deployment;
    let app = a.get("--app-id").unwrap_or(&d.app_id).to_owned();
    let program = |p: &Option<xmr_lez_client::files::ProgramInfo>| {
        p.as_ref().map(|p| {
            json!({"header_account": p.header_account, "image_id": p.image_id, "bin_sha256": p.bin_sha256,
                   "segments": p.segments, "header_readback": p.header_readback})
        })
    };
    let mut v = json!({
        "deployment": d.name,
        "kind": kind.name(),
        "port": d.port.to_string(),
        "zone_id": d.zone_id,
        "policy": d.policy,
        "app_id": app,
        "lez_commit": d.lez_commit,
        "block_interval": d.block_interval,
        "binaries_sha256": d.binaries_sha256,
        "admin": {"account_id": d.admin.account_id, "initial_key": d.admin.initial_key},
        "relayer": {"account_id": d.relayer.account_id, "initial_key": d.relayer.initial_key},
        "programs": {"attest": program(&d.attest), "consumer": program(&d.consumer)},
        "init_complete": crate::setup::init_complete(d),
        "published_test_accounts_sweep": d.extra.get("published_test_accounts_sweep"),
        "relayer_funding": d.extra.get("relayer_funding"),
        "sweep_leftovers": sweep_leftovers(&l.secrets()),
        "sequencer": c.summary(),
        "mode_warnings": warnings,
    });
    if !c.is_ok() {
        // R1: nothing read from a sequencer that failed the identity check.
        v["stage"] = json!("unknown");
        return Ok((v, 1));
    }
    let progs = d.programs().ok_or_else(|| Fail::Error("deployment.json: bad program ids".into()))?;
    let r = Reader::new(&c.rpc, progs);
    let ids_of = |s: &str| ids::account_id_from_base58(s);
    let (admin, relayer) = (ids_of(&d.admin.account_id), ids_of(&d.relayer.account_id));
    let agreements: Vec<String> = AgreementsLog::in_dir(&l.dep_dir())
        .entries()
        .map_err(|e| Fail::Error(e.to_string()))?
        .into_iter()
        .filter(|e| e.app_id == app)
        .map(|e| e.agreement_id)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let read = consistent_read(&c.rpc, || {
        let balance = |id: Option<[u8; 32]>| -> Result<Value, xmr_lez_client::readback::ReadError> {
            Ok(match id {
                Some(id) => json!(c.rpc.get_account_balance(&id)?.to_string()),
                None => Value::Null,
            })
        };
        let (hp, hc) = (r.header(&progs.attest)?, r.header(&progs.consumer)?);
        // RS H1 fix 3: the deployed image ids beside the compiled-in ones.
        let verified = crate::checks::check_bound_programs(&d.policy, hp.as_ref(), hc.as_ref());
        let headers = json!({
            "attest": rjson::opt(&hp, rjson::header),
            "consumer": rjson::opt(&hc, rjson::header),
            "expected_image_ids": {
                "attest": crate::expected_images::expected(&d.policy, "xmr_attest").map(|e| e.image_id),
                "consumer": crate::expected_images::expected(&d.policy, "xmr_consumer").map(|e| e.image_id),
            },
            "verified": verified.is_ok(),
            "verify_detail": verified.err().map(|e| e.detail),
        });
        let app_rec = r.app(&app)?;
        let cfg = r.cfg(&app)?;
        let mut set_ids: BTreeSet<[u8; 32]> = BTreeSet::new();
        if let Some(rec) = &app_rec {
            set_ids.extend(rec.sets.iter().map(|s| s.observer_set_id));
        }
        if let Some(rec) = &cfg {
            set_ids.extend(rec.allowed_sets.iter().copied());
        }
        let mut sets = serde_json::Map::new();
        for s in &set_ids {
            sets.insert(ids::to_hex(s), rjson::opt(&r.set(s)?, |rec| rjson::set(s, rec)));
        }
        let mut agrs = serde_json::Map::new();
        for hex in &agreements {
            let Some(agr) = ids::bytes32_from_hex(hex) else { continue };
            agrs.insert(
                hex.clone(),
                json!({
                    "agr": rjson::opt(&r.agr(&app, &agr)?, |g| rjson::agreement(&g.0)),
                    "vp": rjson::opt(&r.vp(&app, &agr)?, rjson::vp),
                    "used": rjson::used(&r.used(&app, &agr)?),
                    "act": rjson::opt(&r.act(&app, &agr)?, rjson::act),
                }),
            );
        }
        Ok(Verdict::Ok(json!({
            "balances": {"admin": balance(admin)?, "relayer": balance(relayer)?,
                         "published_test_accounts": published_balances(&balance)?},
            "headers": headers,
            "app": rjson::opt(&app_rec, rjson::app),
            "cfg": rjson::opt(&cfg, rjson::cfg),
            // B1 (design 2.2, 2.3): the P that CFG is bound to, write-once,
            // and whether it is this deployment's P.
            "cfg_attest_program": cfg.as_ref().map(|c| json!({
                "attest_program": ids::to_base58(&c.attest_program),
                "is_this_deployments_p": c.attest_program == progs.attest,
            })),
            "sets": sets,
            "agreements": agrs,
        })))
    });
    let status = match read {
        Ok(Consistent::Ok { height, value }) => {
            v["height"] = json!(height.to_string());
            v["records"] = value;
            v["stage"] = json!("ok");
            0
        }
        Ok(Consistent::Transitional { attempts, .. }) => {
            v["stage"] = json!("transitional");
            v["detail"] = json!(format!("blocks kept landing for {attempts} reads; run again"));
            3
        }
        Ok(Consistent::LezError(e)) => {
            v["stage"] = json!("lez_error");
            v["detail"] = json!(e);
            1
        }
        Err(e) => return Err(Fail::Error(format!("RPC: {e}"))),
    };
    // The output is evidence (no secrets: ids, public keys, records).
    let name = format!("show-{}.json", xmr_lez_client::time::now_utc().replace(':', "-"));
    let path = l.evidence_dir().join(name);
    if xmr_lez_client::modes::create_private_dir(&l.evidence_dir()).is_ok() {
        let text = serde_json::to_string_pretty(&v).unwrap_or_default() + "\n";
        if xmr_lez_client::modes::write_private_file(&path, text.as_bytes()).is_ok() {
            v["evidence_file"] = json!(path.display().to_string());
        }
    }
    Ok((v, status))
}

#[cfg(test)]
mod tests {
    /// review-tools L12: leftovers of a killed sweep are named, nothing else.
    #[test]
    fn sweep_leftovers_are_named() {
        let dir = std::env::temp_dir().join(format!("xmr-lez-admin-show-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(super::sweep_leftovers(&dir).is_empty());
        std::fs::create_dir(dir.join("sweep-wallet")).unwrap();
        std::fs::write(dir.join("sweep-wallet.first-run.txt"), b"").unwrap();
        std::fs::write(dir.join("admin-wallet.first-run.txt"), b"").unwrap();
        let found = super::sweep_leftovers(&dir);
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found[0].ends_with("sweep-wallet") && found[1].ends_with("sweep-wallet.first-run.txt"), "{found:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
