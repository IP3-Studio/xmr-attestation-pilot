//! `publish` (design 7.3), R1 to R13 in the design's order, with R9 checked
//! right after R2. R1 to R10 send nothing and cost nothing; only R11 sends.
//!
//! - R1 the sequencer identity check and `checkHealth` ([`Env::r1`]);
//! - R2 the package ([`crate::package`]);
//! - R9 a `submitted` or `included` `Publish` for this agreement in
//!   `tx-log.jsonl` is followed first (R12, R13), never sent again;
//! - R3 the deployment's policy; R4 `APP` (absent, paused, set not listed);
//! - R5 the selection ([`crate::approvals`]); R6 expiry;
//! - R7 `VP` (same hash: `already_published`; another hash: `AlreadyPublished`
//!   and the evidence file of [`crate::evidence`]); R8 `OUT`, read with `VP`
//!   as one consistent read;
//! - R10 to R13 the client's submit sequence, with `VP` read back.

use std::path::Path;

use serde_json::{json, Map, Value};
use xmr_attest_protocol::{Registry, Statement};
use xmr_lez_client::readback::{Consistent, ReadError, Reader, Verdict};
use xmr_lez_client::shapes::{self, StatementKeys};
use xmr_lez_client::wire::records::VpRecord;
use xmr_lez_client::wire::{ids, pda, AttestMsg, ExitCode, WireApproval};
use xmr_lez_client::{consistent_read, find_publish, resume, submit, Op, Plan, Readback, Rpc, Stage, SubmitEnv, Transport, WalletExec};

use crate::common::{bad_package, expiry_json, expiry_ok, local, refused, Env, Ids, Report};
use crate::package::{self, Package};
use crate::{approvals, evidence, render};

const CMD: &str = "publish";

/// The keys a `Publish` needs from its statement.
pub fn statement_keys(st: &Statement) -> StatementKeys {
    StatementKeys {
        app_id: st.app_id.clone(),
        agreement_id: st.agreement_id,
        xmr_network: st.xmr_network.code(),
        txid: st.txid,
        output_index: st.output_index,
    }
}

/// The `Publish` call of 3.4 with these approvals, paid by the relayer.
pub fn publish_call(ids: &Ids, pkg: &Package, approvals: Vec<WireApproval>) -> xmr_lez_client::ProgramCall {
    let msg = AttestMsg::Publish { statement: pkg.statement_bytes.clone(), approvals };
    shapes::publish(&ids.programs.attest, &statement_keys(&pkg.statement), &msg, &ids.relayer)
}

/// R13's readback: `VP` present with the statement's hash, as one
/// consistent read. The record is kept for the output.
pub fn vp_readback<T: Transport>(
    reader: &Reader<'_, T>,
    app: &str,
    agr: &[u8; 32],
    hash: &[u8; 32],
    seen: &mut Option<VpRecord>,
) -> Readback {
    match consistent_read(reader.rpc, || Ok(Verdict::Ok(reader.vp(app, agr)?))) {
        Ok(Consistent::Ok { value: Some(vp), .. }) if &vp.statement_hash == hash => {
            *seen = Some(vp);
            Readback::Holds
        }
        Ok(Consistent::Ok { .. }) => Readback::NotHeld,
        Ok(Consistent::Transitional { last, .. }) => {
            Readback::Transitional(last.unwrap_or_else(|| "blocks kept landing while VP was read".into()))
        }
        Ok(Consistent::LezError(why)) => Readback::LezError(why),
        Err(e) => Readback::Transitional(format!("VP not read back: {e}")),
    }
}

/// R9's readback for a resumed transaction: as [`vp_readback`], and also
/// `Holds` when `VP` holds the hash of the statement that the logged
/// transaction `tx` itself carried, which happens when a `Publish` for
/// another statement of this agreement was sent before a crash. `other` is
/// then set, so that the caller records the logged transaction's outcome and
/// goes on to R3, where R7 refuses this package (`AlreadyPublished`, with the
/// evidence file). Without this, a successful receipt whose record holds
/// another hash would read as `lez_error` on every run, and the agreement
/// would never get past R9.
pub fn vp_readback_resumed<T: Transport>(
    reader: &Reader<'_, T>,
    app: &str,
    agr: &[u8; 32],
    hash: &[u8; 32],
    tx: Option<[u8; 32]>,
    seen: &mut Option<VpRecord>,
    other: &mut bool,
) -> Readback {
    *other = false;
    match consistent_read(reader.rpc, || Ok(Verdict::Ok(reader.vp(app, agr)?))) {
        Ok(Consistent::Ok { value: Some(vp), .. }) => {
            let ours = &vp.statement_hash == hash;
            let carried = !ours
                && tx
                    .and_then(|t| reader.rpc.get_transaction(&t).ok().flatten())
                    .is_some_and(|(bytes, _)| find_publish(&bytes, &vp.statement_hash).is_some());
            if !(ours || carried) {
                return Readback::NotHeld;
            }
            *other = carried;
            *seen = Some(vp);
            Readback::Holds
        }
        Ok(Consistent::Ok { value: None, .. }) => Readback::NotHeld,
        Ok(Consistent::Transitional { last, .. }) => {
            Readback::Transitional(last.unwrap_or_else(|| "blocks kept landing while VP was read".into()))
        }
        Ok(Consistent::LezError(why)) => Readback::LezError(why),
        Err(e) => Readback::Transitional(format!("VP not read back: {e}")),
    }
}

/// The dry-run arguments to learn a probable code after a resumed
/// transaction reverted (R13): the logged transaction's own `Publish` if the
/// sequencer returns it, else the selection R5 would make now.
fn resimulation<T: Transport, W: WalletExec>(
    env: &Env<'_, T, W>,
    ids: &Ids,
    reader: &Reader<'_, T>,
    pkg: &Package,
    tx: Option<[u8; 32]>,
) -> Option<Vec<String>> {
    if let Some(tx) = tx {
        if let Ok(Some((bytes, _))) = env.conn.rpc.get_transaction(&tx) {
            if let Some(f) = find_publish(&bytes, &pkg.statement_hash) {
                let msg = AttestMsg::Publish { statement: f.statement, approvals: f.approvals };
                return Some(shapes::publish(&ids.programs.attest, &statement_keys(&pkg.statement), &msg, &ids.relayer).args(true));
            }
        }
        // The logged transaction does not carry this statement, or cannot
        // be read: simulating the current package would name a code that is
        // not that transaction's (review-tools L5).
        return None;
    }
    let app = reader.app(&pkg.statement.app_id).ok()??;
    let registry = Registry::decode(&app.entry(&pkg.statement.observer_set_id)?.registry).ok()?;
    let sel = approvals::select(&registry, &pkg.statement_hash, &pkg.approvals);
    sel.verdict.ok()?;
    Some(publish_call(ids, pkg, sel.selected).args(true))
}

/// R4: the registry P will use for the statement's set, from `APP`.
pub enum AppCheck {
    Ok { registry: Registry, app: xmr_lez_client::wire::records::AppRecord },
    /// `SetNotAllowed` or `Paused`; the registry when it is known (paused).
    Refused { code: ExitCode, why: String, registry: Option<Registry> },
    LezError(String),
    Error(String),
}

/// R4 in P's order (A3 absent, A4 paused, A5 set not listed), so that the
/// relayer names the code P would exit with.
pub fn check_app<T: Transport>(reader: &Reader<'_, T>, st: &Statement) -> AppCheck {
    let app = match reader.app(&st.app_id) {
        Ok(Some(a)) => a,
        Ok(None) => {
            return AppCheck::Refused {
                code: ExitCode::SetNotAllowed,
                why: "APP is absent for this app_id: it has no allowed set".into(),
                registry: None,
            }
        }
        Err(e @ ReadError::BadRecord { .. }) => return AppCheck::LezError(e.to_string()),
        Err(ReadError::Rpc(e)) => return AppCheck::Error(format!("APP not read: {e}")),
    };
    let registry = match app.entry(&st.observer_set_id).map(|entry| Registry::decode(&entry.registry)) {
        None => None,
        Some(Ok(r)) if r.observer_set_id() == st.observer_set_id => Some(r),
        Some(Ok(_)) => return AppCheck::LezError("APP's registry for the set does not hash to the set's id".into()),
        Some(Err(e)) => return AppCheck::LezError(format!("APP's registry for the set does not decode: {}", e.name())),
    };
    if app.paused {
        return AppCheck::Refused { code: ExitCode::Paused, why: "publication is paused for this app (APP.paused)".into(), registry };
    }
    let Some(registry) = registry else {
        return AppCheck::Refused {
            code: ExitCode::SetNotAllowed,
            why: format!("the set {} is not in APP's allowed list", ids::to_hex(&st.observer_set_id)),
            registry: None,
        };
    };
    AppCheck::Ok { registry, app }
}

/// What a command found, to print: logged and reported.
pub(crate) fn finish_local<T: Transport, W: WalletExec>(
    env: &Env<'_, T, W>,
    cmd: &str,
    o: xmr_lez_client::Outcome,
    app: &str,
    agr: &[u8; 32],
    mut extra: Map<String, Value>,
) -> Report {
    if let Some(e) = env.log_local(&o, app, agr) {
        extra.insert("log_error".into(), json!(e));
    }
    env.outcome(cmd, &o, extra)
}

pub fn publish<T: Transport, W: WalletExec>(env: &Env<'_, T, W>, package_path: &Path) -> Report {
    // R1.
    let ids = match env.r1(CMD) {
        Ok(i) => i,
        Err(r) => return r,
    };
    // R2.
    let pkg = match package::read(package_path) {
        Ok(p) => p,
        Err(e) => return env.outcome(CMD, &bad_package(Op::Publish, &e.0), Map::new()),
    };
    let st = &pkg.statement;
    let app = st.app_id.as_str();
    let agr = st.agreement_id;
    let hash = pkg.statement_hash;
    let agr_hex = ids::to_hex(&agr);
    let mut extra = Map::new();
    extra.insert("app_id".into(), json!(app));
    extra.insert("agreement_id".into(), json!(agr_hex));
    extra.insert("statement_hash".into(), json!(ids::to_hex(&hash)));
    let reader = Reader::new(&env.conn.rpc, ids.programs);
    let log = env.log();
    let senv = SubmitEnv { rpc: &env.conn.rpc, wallet: env.wallet, log: &log, poll: env.poll, sleep: env.sleep, identity: env.identity };
    let mut seen: Option<VpRecord> = None;

    // R9, right after R2.
    match log.pending(Op::Publish.as_str(), Some(&agr_hex)) {
        Err(e) => return env.error(CMD, format!("tx-log.jsonl: {e}")),
        Ok(None) => {}
        Ok(Some(entry)) => {
            let logged_tx = entry.tx_hash();
            let resim = resimulation(env, &ids, &reader, &pkg, logged_tx);
            let mut other = false;
            let mut check = |_: &Rpc<T>| vp_readback_resumed(&reader, app, &agr, &hash, logged_tx, &mut seen, &mut other);
            let resumed = resume(&senv, Op::Publish, Some(app), Some(&agr), resim.as_deref(), &mut check);
            match resumed {
                Err(e) => return env.error(CMD, format!("tx-log.jsonl: {e}")),
                Ok(None) => {}
                Ok(Some(o)) if other => {
                    // The logged transaction published another statement for
                    // this agreement; its outcome is now in tx-log.jsonl.
                    // This package goes on to R3, and R7 refuses it.
                    let mut r = o.to_json();
                    r["note"] = json!("the logged transaction carried another statement for this agreement");
                    extra.insert("resumed_transaction".into(), r);
                    seen = None;
                }
                Ok(Some(o)) => {
                    if let Some(vp) = &seen {
                        extra.insert("record".into(), render::vp(vp));
                    }
                    return env.outcome(CMD, &o, extra);
                }
            }
        }
    }

    // R3.
    if let Err(e) = st.check_policy(ids.policy) {
        let o = refused(Op::Publish, ExitCode::from(e), format!("the deployment's policy refuses the statement: {}", e.name()));
        return finish_local(env, CMD, o, app, &agr, extra);
    }
    // R4.
    let (registry, app_rec) = match check_app(&reader, st) {
        AppCheck::Ok { registry, app } => (registry, app),
        AppCheck::Refused { code, why, .. } => return finish_local(env, CMD, refused(Op::Publish, code, why), app, &agr, extra),
        AppCheck::LezError(why) => return env.outcome(CMD, &local(Op::Publish, Stage::LezError, None, why), extra),
        AppCheck::Error(why) => return env.outcome(CMD, &local(Op::Publish, Stage::Error, None, why), extra),
    };
    // R5.
    let sel = approvals::select(&registry, &hash, &pkg.approvals);
    extra.insert("approvals".into(), sel.to_json());
    if let Err(code) = sel.verdict {
        let why = format!("{} valid approvals in the package for a threshold of {}", sel.selected.len(), sel.threshold);
        return finish_local(env, CMD, refused(Op::Publish, code, why), app, &agr, extra);
    }
    // R6.
    let last = match env.conn.rpc.get_last_block_id() {
        Ok(n) => n,
        Err(e) => return env.outcome(CMD, &local(Op::Publish, Stage::Error, None, format!("getLastBlockId: {e}")), extra),
    };
    let margin = env.common.expiry_margin;
    extra.insert("expiry".into(), expiry_json(last, margin, st.not_after_lez_height));
    if !expiry_ok(last, margin, st.not_after_lez_height) {
        let why = format!("the earliest block is {} and the margin {margin}, past not_after_lez_height {}", u128::from(last) + 1, st.not_after_lez_height);
        return finish_local(env, CMD, refused(Op::Publish, ExitCode::Expired, why), app, &agr, extra);
    }
    // R7 and R8, as one consistent read.
    let vp_account = pda::account(&ids.programs.attest, &pda::vp_seed(app, &agr));
    let read = consistent_read(&env.conn.rpc, || {
        let vp = reader.vp(app, &agr)?;
        let out = reader.out(st.xmr_network.code(), &st.txid, st.output_index)?;
        if let (None, Some(o)) = (&vp, &out) {
            if o.vp_account == vp_account {
                return Ok(Verdict::Impossible("OUT names this agreement's VP but VP is absent".into()));
            }
        }
        Ok(Verdict::Ok((vp, out)))
    });
    let (vp, out) = match read {
        Err(e) => return env.outcome(CMD, &local(Op::Publish, Stage::Error, None, format!("VP and OUT not read: {e}")), extra),
        Ok(Consistent::Transitional { last, .. }) => {
            let why = last.unwrap_or_else(|| "blocks kept landing while VP and OUT were read".into());
            return env.outcome(CMD, &local(Op::Publish, Stage::Transitional, None, why), extra);
        }
        Ok(Consistent::LezError(why)) => return env.outcome(CMD, &local(Op::Publish, Stage::LezError, None, why), extra),
        Ok(Consistent::Ok { value, .. }) => value,
    };
    if let Some(vp) = vp {
        extra.insert("record".into(), render::vp(&vp));
        if vp.statement_hash == hash {
            let mut o = local(Op::Publish, Stage::AlreadyPublished, None, "VP already holds this statement's hash; nothing sent");
            o.block = Some(vp.published_at_lez_height);
            return finish_local(env, CMD, o, app, &agr, extra);
        }
        // Another statement was published for this agreement: equivocation evidence.
        let found = match evidence::find_publication(&env.conn.rpc, &log, &agr_hex, &vp) {
            Ok(f) => f,
            Err(e) => {
                extra.insert("evidence_search_error".into(), json!(e.to_string()));
                None
            }
        };
        let published_registry = app_rec
            .entry(&vp.observer_set_id)
            .and_then(|e| Registry::decode(&e.registry).ok())
            .or_else(|| reader.set(&vp.observer_set_id).ok().flatten().and_then(|s| Registry::decode(&s.registry).ok()));
        let (file, both) = evidence::conflict_json(&evidence::Conflict {
            deployment: &env.conn.deployment.name,
            zone_id: env.conn.deployment.zone_id.clone(),
            attest_program: ids.programs.attest,
            vp_account,
            vp: &vp,
            package: &pkg,
            package_registry: Some(&registry),
            published_registry: published_registry.as_ref(),
            found: found.as_ref(),
        });
        match evidence::write(&env.conn.dir, &agr_hex, &file) {
            Ok(path) => {
                extra.insert("evidence".into(), json!(path.display().to_string()));
            }
            Err(e) => {
                extra.insert("evidence_error".into(), json!(format!("conflict file not written: {e}")));
            }
        }
        extra.insert("published_found".into(), json!(found.is_some()));
        extra.insert("observers_on_both_hashes".into(), json!(both));
        let why = "VP holds another statement's hash for this agreement; equivocation evidence kept";
        return finish_local(env, CMD, refused(Op::Publish, ExitCode::AlreadyPublished, why), app, &agr, extra);
    }
    if let Some(out) = out {
        extra.insert("out".into(), render::out(&out));
        let why = format!("an OUT marker exists for this output; it names the VP account {}", ids::to_base58(&out.vp_account));
        return finish_local(env, CMD, refused(Op::Publish, ExitCode::OutputAlreadyAttested, why), app, &agr, extra);
    }
    // R10 to R13.
    let call = publish_call(&ids, &pkg, sel.selected.clone());
    let Some(plan) = Plan::call(Op::Publish, &call, Some(app), Some(agr)) else {
        return env.error(CMD, "the publish call has no payer");
    };
    let mut check = |_: &Rpc<T>| vp_readback(&reader, app, &agr, &hash, &mut seen);
    let o = submit(&senv, &plan, &mut check);
    if let Some(vp) = &seen {
        extra.insert("record".into(), render::vp(vp));
    }
    env.outcome(CMD, &o, extra)
}

#[cfg(test)]
pub(crate) mod tests;
