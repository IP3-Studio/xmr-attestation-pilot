//! `consume` (design 7.3): K1 load, as R1; K2 the package's statement, as
//! R2; K6 right after K2 (a `submitted` or `included` `Consume` for this
//! agreement in `tx-log.jsonl` is followed first, never sent again); the
//! deployment's policy (C2, before the replay check as in C); K3 `USED` and
//! `ACT` as one consistent read (`blocked`, `already_consumed`,
//! `transitional`); K4 `CFG`, `AGR` and `VP` as one consistent read and C8 to
//! C19 run locally, naming the first differing field for
//! `AgreementMismatch`; the action reference is `AGR.action_reference`, and
//! an `--action-reference` that differs is refused `ActionMismatch`; K5
//! expiry, as R6; then the dry run, send, poll and receipt of R10 to R13,
//! with `consumed` only when `USED` (tag `0x24`) and `ACT` both read back
//! with the statement hash.

use std::path::Path;

use serde_json::{json, Map};
use xmr_attest_protocol::Statement;
use xmr_lez_client::readback::{Consistent, Consumption, Reader, Verdict};
use xmr_lez_client::shapes;
use xmr_lez_client::wire::records::{ActRecord, AgrRecord, CfgRecord, UsedRecord, VpRecord};
use xmr_lez_client::wire::{ids, limits, pda, ConsumerMsg, ExitCode};
use xmr_lez_client::{consistent_read, resume, submit, Op, Plan, ProgramCall, Readback, Rpc, Stage, SubmitEnv, Transport, WalletExec};

use crate::common::{bad_package, expiry_json, expiry_ok, local, refused, Env, Ids, Report};
use crate::package::{self, Package};
use crate::publish::finish_local;
use crate::render;

const CMD: &str = "consume";

/// The `Consume` call of 3.4, paid by the relayer. ABI v2 (design 2.3): the
/// message names the deployment's P (`attest_program`), the same P whose
/// `VP` the call declares; the shape builds both from one id.
pub fn consume_call(ids: &Ids, pkg: &Package, action_reference: [u8; 32]) -> ProgramCall {
    let st = &pkg.statement;
    shapes::consume(
        &ids.programs.consumer,
        &ids.programs.attest,
        &st.app_id,
        &st.agreement_id,
        pkg.statement_bytes.clone(),
        action_reference,
        &ids.relayer,
    )
}

/// C13's fields, in its order, where the agreement differs from the statement.
pub fn agreement_differences(st: &Statement, a: &AgrRecord) -> Vec<&'static str> {
    let a = &a.0;
    let mut out = Vec::new();
    let mut check = |same: bool, name: &'static str| {
        if !same {
            out.push(name);
        }
    };
    check(a.app_id == st.app_id, "app_id");
    check(a.agreement_id == st.agreement_id, "agreement_id");
    check(a.recipient_commitment == st.recipient_commitment, "recipient_commitment");
    check(a.amount_atomic == st.amount_atomic, "amount_atomic");
    check(a.xmr_network == st.xmr_network.code(), "xmr_network");
    check(a.xmr_chain_id == st.xmr_chain_id, "xmr_chain_id");
    check(a.confirmations_required == st.confirmations_required, "confirmations_required");
    check(a.observer_set_id == st.observer_set_id, "observer_set_id");
    check(a.not_after_lez_height == st.not_after_lez_height, "not_after_lez_height");
    out
}

/// A local refusal of K4: the code, why, and for `AgreementMismatch` the
/// differing fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct K4Refusal {
    pub code: ExitCode,
    pub why: String,
    pub fields: Vec<&'static str>,
}

fn k4(code: ExitCode, why: impl Into<String>) -> K4Refusal {
    K4Refusal { code, why: why.into(), fields: Vec::new() }
}

/// K4: C8 to C19 in C's order on the records read back. Returns the action
/// reference to send (`AGR.action_reference`). `attest_program` is the P
/// the `Consume` will name (the deployment's); v2's stage 1 refuses it
/// `AttestProgramMismatch` (83) unless `CFG.attest_program` holds it.
pub fn check_records(
    st: &Statement,
    hash: &[u8; 32],
    attest_program: &[u8; 32],
    cfg: Option<&CfgRecord>,
    agr: Option<&AgrRecord>,
    vp: Option<&VpRecord>,
    requested_action: Option<[u8; 32]>,
) -> Result<[u8; 32], K4Refusal> {
    // C8, then v2's stage-1 binding (B1), then C9.
    let cfg = cfg.ok_or_else(|| k4(ExitCode::NotConfigured, "no CFG record for this app"))?;
    if &cfg.attest_program != attest_program {
        return Err(k4(
            ExitCode::AttestProgramMismatch,
            format!(
                "CFG.attest_program {} is not the deployment's P {}",
                ids::to_base58(&cfg.attest_program),
                ids::to_base58(attest_program)
            ),
        ));
    }
    if cfg.paused {
        return Err(k4(ExitCode::Paused, "consumption is paused for this app (CFG.paused)"));
    }
    if st.amount_atomic > cfg.max_amount_atomic {
        return Err(k4(
            ExitCode::AmountAboveCap,
            format!("amount {} is above the cap {}", st.amount_atomic, cfg.max_amount_atomic),
        ));
    }
    if !cfg.allowed_sets.contains(&st.observer_set_id) {
        return Err(k4(ExitCode::SetNotAllowed, "the statement's set is not in CFG.allowed_sets"));
    }
    // C11, C12, C13.
    let agr = agr.ok_or_else(|| k4(ExitCode::NoAgreement, "no AGR record for this agreement"))?;
    let action = agr.0.action_reference;
    if let Some(requested) = requested_action {
        if requested != action {
            return Err(k4(
                ExitCode::ActionMismatch,
                format!("--action-reference differs from AGR.action_reference {}", ids::to_hex(&action)),
            ));
        }
    }
    let fields = agreement_differences(st, agr);
    if let Some(first) = fields.first() {
        return Err(K4Refusal {
            code: ExitCode::AgreementMismatch,
            why: format!("the statement's {first} differs from the agreement's"),
            fields,
        });
    }
    // C16 to C19.
    let vp = vp.ok_or_else(|| k4(ExitCode::NotPublished, "no VP record for this agreement"))?;
    if &vp.statement_hash != hash {
        return Err(k4(ExitCode::StatementHashMismatch, "VP holds another statement's hash"));
    }
    if vp.threshold < cfg.min_threshold || vp.approval_count < cfg.min_threshold {
        return Err(k4(
            ExitCode::BelowConsumerMinimum,
            format!(
                "VP.threshold {} / approval_count {} below CFG.min_threshold {}",
                vp.threshold, vp.approval_count, cfg.min_threshold
            ),
        ));
    }
    if agr.0.created_at_lez_height >= vp.published_at_lez_height {
        return Err(k4(
            ExitCode::AgreementTooLate,
            format!(
                "the agreement was created at {}, not before the publication at {}",
                agr.0.created_at_lez_height, vp.published_at_lez_height
            ),
        ));
    }
    Ok(action)
}

/// The consume readback: `USED` (tag `0x24`) and `ACT` both present with the
/// statement hash, as one consistent read.
pub fn consumption_readback<T: Transport>(
    reader: &Reader<'_, T>,
    app: &str,
    agr: &[u8; 32],
    hash: &[u8; 32],
    seen: &mut Option<(UsedRecord, ActRecord)>,
) -> Readback {
    match reader.consumption(app, agr) {
        Ok(Consistent::Ok { value: Consumption::Consumed { used, act }, .. })
            if &used.statement_hash == hash && &act.statement_hash == hash =>
        {
            *seen = Some((used, act));
            Readback::Holds
        }
        Ok(Consistent::Ok { .. }) => Readback::NotHeld,
        Ok(Consistent::Transitional { last, .. }) => {
            Readback::Transitional(last.unwrap_or_else(|| "blocks kept landing while USED and ACT were read".into()))
        }
        Ok(Consistent::LezError(why)) => Readback::LezError(why),
        Err(e) => Readback::Transitional(format!("USED and ACT not read back: {e}")),
    }
}

/// Whether `bytes` (a transaction) hold a Borsh `ConsumerMsg::Consume` whose
/// statement hashes to `hash`, found by trying every offset, as R7 finds a
/// `Publish`. The hash rules out a false match.
pub fn carries_consume(bytes: &[u8], hash: &[u8; 32]) -> bool {
    (0..bytes.len()).any(|at| {
        if bytes.get(at) != Some(&ConsumerMsg::CONSUME) {
            return false;
        }
        let Some(len) = at
            .checked_add(1)
            .and_then(|p| bytes.get(p..p.checked_add(4)?))
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map(|b| u32::from_le_bytes(b) as usize)
        else {
            return false;
        };
        if len > limits::MAX_MESSAGE_BYTES {
            return false;
        }
        // tag, len, statement, action_reference, attest_program (v2).
        let Some(slice) = at.checked_add(5 + 32 + 32).and_then(|e| e.checked_add(len)).and_then(|end| bytes.get(at..end)) else {
            return false;
        };
        matches!(ConsumerMsg::decode(slice), Ok(ConsumerMsg::Consume { statement, .. })
            if xmr_attest_protocol::statement_hash(&statement) == *hash)
    })
}

/// K6's readback for a resumed transaction: as [`consumption_readback`],
/// and also `Holds` when `USED` and `ACT` hold the hash of the statement the
/// logged transaction `tx` itself carried (a `Consume` of another statement
/// for this agreement, sent before a crash). `other` is then set, so that
/// the caller records the logged transaction's outcome and goes on to K3,
/// which refuses this package (`AlreadyConsumed`). Without this, that
/// receipt would read as `lez_error` on every run.
pub fn consumption_readback_resumed<T: Transport>(
    reader: &Reader<'_, T>,
    app: &str,
    agr: &[u8; 32],
    hash: &[u8; 32],
    tx: Option<[u8; 32]>,
    seen: &mut Option<(UsedRecord, ActRecord)>,
    other: &mut bool,
) -> Readback {
    *other = false;
    match reader.consumption(app, agr) {
        Ok(Consistent::Ok { value: Consumption::Consumed { used, act }, .. }) if used.statement_hash == act.statement_hash => {
            let ours = &used.statement_hash == hash;
            let carried = !ours
                && tx
                    .and_then(|t| reader.rpc.get_transaction(&t).ok().flatten())
                    .is_some_and(|(bytes, _)| carries_consume(&bytes, &used.statement_hash));
            if !(ours || carried) {
                return Readback::NotHeld;
            }
            *other = carried;
            *seen = Some((used, act));
            Readback::Holds
        }
        Ok(Consistent::Ok { .. }) => Readback::NotHeld,
        Ok(Consistent::Transitional { last, .. }) => {
            Readback::Transitional(last.unwrap_or_else(|| "blocks kept landing while USED and ACT were read".into()))
        }
        Ok(Consistent::LezError(why)) => Readback::LezError(why),
        Err(e) => Readback::Transitional(format!("USED and ACT not read back: {e}")),
    }
}

/// The action reference a resumed consume was most likely sent with:
/// `--action-reference`, else `AGR`'s, else the admin tool's formula (2.3).
fn likely_action<T: Transport>(reader: &Reader<'_, T>, st: &Statement, requested: Option<[u8; 32]>) -> [u8; 32] {
    requested
        .or_else(|| reader.agr(&st.app_id, &st.agreement_id).ok().flatten().map(|a| a.0.action_reference))
        .unwrap_or_else(|| pda::action_reference(&st.agreement_id))
}

pub fn consume<T: Transport, W: WalletExec>(env: &Env<'_, T, W>, package_path: &Path, requested_action: Option<[u8; 32]>) -> Report {
    // K1.
    let ids = match env.r1(CMD) {
        Ok(i) => i,
        Err(r) => return r,
    };
    // K2.
    let pkg = match package::read(package_path) {
        Ok(p) => p,
        Err(e) => return env.outcome(CMD, &bad_package(Op::Consume, &e.0), Map::new()),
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
    let mut seen: Option<(UsedRecord, ActRecord)> = None;
    let put_records = |extra: &mut Map<String, serde_json::Value>, seen: &Option<(UsedRecord, ActRecord)>| {
        if let Some((u, a)) = seen {
            extra.insert("records".into(), json!({"used": render::used(u), "act": render::act(a)}));
        }
    };

    // K6, right after K2.
    match log.pending(Op::Consume.as_str(), Some(&agr_hex)) {
        Err(e) => return env.error(CMD, format!("tx-log.jsonl: {e}")),
        Ok(None) => {}
        Ok(Some(entry)) => {
            let resim = consume_call(&ids, &pkg, likely_action(&reader, st, requested_action)).args(true);
            let logged_tx = entry.tx_hash();
            let mut other = false;
            let mut check =
                |_: &Rpc<T>| consumption_readback_resumed(&reader, app, &agr, &hash, logged_tx, &mut seen, &mut other);
            let resumed = resume(&senv, Op::Consume, Some(app), Some(&agr), Some(&resim), &mut check);
            match resumed {
                Err(e) => return env.error(CMD, format!("tx-log.jsonl: {e}")),
                Ok(None) => {}
                Ok(Some(o)) if other => {
                    // The logged transaction consumed another statement for
                    // this agreement; its outcome is now in tx-log.jsonl.
                    // This package goes on, and K3 refuses it.
                    let mut r = o.to_json();
                    r["note"] = json!("the logged transaction carried another statement for this agreement");
                    extra.insert("resumed_transaction".into(), r);
                    seen = None;
                }
                Ok(Some(o)) => {
                    put_records(&mut extra, &seen);
                    return env.outcome(CMD, &o, extra);
                }
            }
        }
    }

    // C2's policy check, as R3.
    if let Err(e) = st.check_policy(ids.policy) {
        let o = refused(Op::Consume, ExitCode::from(e), format!("the deployment's policy refuses the statement: {}", e.name()));
        return finish_local(env, CMD, o, app, &agr, extra);
    }
    // K3.
    match reader.consumption(app, &agr) {
        Err(e) => return env.outcome(CMD, &local(Op::Consume, Stage::Error, None, format!("USED and ACT not read: {e}")), extra),
        Ok(Consistent::Transitional { last, .. }) => {
            let why = last.unwrap_or_else(|| "blocks kept landing while USED and ACT were read".into());
            return env.outcome(CMD, &local(Op::Consume, Stage::Transitional, None, why), extra);
        }
        Ok(Consistent::LezError(why)) => return env.outcome(CMD, &local(Op::Consume, Stage::LezError, None, why), extra),
        Ok(Consistent::Ok { value: Consumption::Blocked, .. }) => {
            let o = local(
                Op::Consume,
                Stage::Blocked,
                Some(ExitCode::AgreementBlocked),
                "USED holds the admin's block (BlockAgreement); this agreement will never be consumed; nothing sent",
            );
            return finish_local(env, CMD, o, app, &agr, extra);
        }
        Ok(Consistent::Ok { value: Consumption::Consumed { used, act }, .. }) => {
            extra.insert("records".into(), json!({"used": render::used(&used), "act": render::act(&act)}));
            if used.statement_hash == hash && act.statement_hash == hash {
                let mut o = local(Op::Consume, Stage::AlreadyConsumed, None, "USED and ACT already hold this statement's hash; nothing sent");
                o.block = Some(used.consumed_at_lez_height);
                return finish_local(env, CMD, o, app, &agr, extra);
            }
            let o = refused(Op::Consume, ExitCode::AlreadyConsumed, "USED and ACT hold another statement's hash");
            return finish_local(env, CMD, o, app, &agr, extra);
        }
        Ok(Consistent::Ok { value: Consumption::NotConsumed, .. }) => {}
    }
    // K4.
    let read = consistent_read(&env.conn.rpc, || {
        Ok(Verdict::Ok((reader.cfg(app)?, reader.agr(app, &agr)?, reader.vp(app, &agr)?)))
    });
    let (cfg, agr_rec, vp) = match read {
        Err(e) => return env.outcome(CMD, &local(Op::Consume, Stage::Error, None, format!("CFG, AGR and VP not read: {e}")), extra),
        Ok(Consistent::Transitional { last, .. }) => {
            let why = last.unwrap_or_else(|| "blocks kept landing while CFG, AGR and VP were read".into());
            return env.outcome(CMD, &local(Op::Consume, Stage::Transitional, None, why), extra);
        }
        Ok(Consistent::LezError(why)) => return env.outcome(CMD, &local(Op::Consume, Stage::LezError, None, why), extra),
        Ok(Consistent::Ok { value, .. }) => value,
    };
    let action = match check_records(st, &hash, &ids.programs.attest, cfg.as_ref(), agr_rec.as_ref(), vp.as_ref(), requested_action) {
        Ok(a) => a,
        Err(r) => {
            if !r.fields.is_empty() {
                extra.insert("field".into(), json!(r.fields[0]));
                extra.insert("fields".into(), json!(r.fields));
            }
            return finish_local(env, CMD, refused(Op::Consume, r.code, r.why), app, &agr, extra);
        }
    };
    extra.insert("action_reference".into(), json!(ids::to_hex(&action)));
    // K5.
    let last = match env.conn.rpc.get_last_block_id() {
        Ok(n) => n,
        Err(e) => return env.outcome(CMD, &local(Op::Consume, Stage::Error, None, format!("getLastBlockId: {e}")), extra),
    };
    let margin = env.common.expiry_margin;
    extra.insert("expiry".into(), expiry_json(last, margin, st.not_after_lez_height));
    if !expiry_ok(last, margin, st.not_after_lez_height) {
        let why = format!("the earliest block is {} and the margin {margin}, past not_after_lez_height {}", u128::from(last) + 1, st.not_after_lez_height);
        return finish_local(env, CMD, refused(Op::Consume, ExitCode::Expired, why), app, &agr, extra);
    }
    // R10 to R13.
    let call = consume_call(&ids, &pkg, action);
    let Some(plan) = Plan::call(Op::Consume, &call, Some(app), Some(agr)) else {
        return env.error(CMD, "the consume call has no payer");
    };
    let mut check = |_: &Rpc<T>| consumption_readback(&reader, app, &agr, &hash, &mut seen);
    let o = submit(&senv, &plan, &mut check);
    put_records(&mut extra, &seen);
    env.outcome(CMD, &o, extra)
}

#[cfg(test)]
mod tests;
