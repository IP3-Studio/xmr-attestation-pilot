//! `plan` (design 7.3; LEZ-307, `docs/06` LIVE-001): prints, without
//! sending, the message hex, the seeds, the account ids and the exact
//! `wallet program call` argument list without `--payer`, so that anyone
//! can submit with any funded account by appending
//! `--payer Public/<their account>`.
//!
//! Building a `Publish` needs the selection of R5, which needs the registry
//! P will use, read from `APP` (R4); building a `Consume` needs the action
//! reference (`--action-reference`, else `AGR.action_reference`). So `plan`
//! runs R1 and R2 and reads LEZ; the remaining pre-checks (R3, R6 to R8;
//! the policy, K3 to K5) are reported under `prechecks` without stopping
//! it. It never runs the wallet and never writes `tx-log.jsonl`.
//!
//! Exit: 0 when the call was printed, 2 when it cannot be built (a refusal
//! of R2, R4 or R5, or no action reference), 1 on an unknown sequencer or
//! any other error.

use std::path::Path;

use serde_json::{json, Map, Value};
use xmr_lez_client::readback::{Consistent, Consumption, Reader, Verdict};
use xmr_lez_client::wallet::ActorArg;
use xmr_lez_client::wire::{ids, pda, ExitCode};
use xmr_lez_client::{consistent_read, Op, ProgramCall, Stage, Transport, WalletExec};

use crate::common::{bad_package, expiry_json, expiry_ok, local, refused, Env, Ids, Report};
use crate::consume::{check_records, consume_call};
use crate::package::{self, Package};
use crate::publish::{check_app, publish_call, AppCheck};
use crate::{approvals, render};

const CMD: &str = "plan";

fn actor_json(program: &[u8; 32], a: &ActorArg) -> Value {
    match a {
        ActorArg::Pda { owner, seed, program: at } => {
            let owner = owner.unwrap_or(*program);
            json!({"kind": "pda", "seed": ids::seed_arg(seed), "owner": ids::to_base58(&owner),
                   "account": ids::to_base58(&pda::account(&owner, seed)),
                   "at_program": at.map(|p| ids::to_base58(&p)), "arg": a.render()})
        }
        ActorArg::Account { id, program: at, sign } => {
            json!({"kind": "account", "account": ids::to_base58(id), "at_program": at.map(|p| ids::to_base58(&p)),
                   "signs": sign, "arg": a.render()})
        }
        ActorArg::InitialKey { key, program: at } => {
            json!({"kind": "initial_key", "key": key, "at_program": at.map(|p| ids::to_base58(&p)), "arg": a.render()})
        }
    }
}

/// The call's printed form.
pub fn call_json(op: Op, call: &ProgramCall) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("op".into(), json!(op.as_str()));
    m.insert("program".into(), json!(ids::to_base58(&call.program)));
    m.insert("message_hex".into(), json!(ids::to_hex(&call.message)));
    m.insert("message_len".into(), json!(call.message.len()));
    m.insert("to".into(), actor_json(&call.program, &call.to));
    m.insert("actors".into(), Value::Array(call.actors.iter().map(|a| actor_json(&call.program, a)).collect()));
    m.insert("wallet_args".into(), json!(call.args_without_payer()));
    m.insert("payer".into(), json!("append --payer Public/<a funded account of yours>"));
    m.insert("gas_ceiling".into(), json!(op.gas_ceiling().to_string()));
    m
}

fn check(name: &str, ok: bool, detail: Value) -> Value {
    json!({"check": name, "ok": ok, "detail": detail})
}

fn refusal(code: ExitCode, why: &str) -> Value {
    json!({"code": code.code(), "code_name": code.name(), "why": why})
}

/// R1 and R2, shared.
fn load<T: Transport, W: WalletExec>(env: &Env<'_, T, W>, op: Op, path: &Path) -> Result<(Ids, Package, Map<String, Value>), Report> {
    let ids_ = env.r1(CMD)?;
    let pkg = package::read(path).map_err(|e| env.outcome(CMD, &bad_package(op, &e.0), Map::new()))?;
    let mut extra = Map::new();
    extra.insert("app_id".into(), json!(pkg.statement.app_id));
    extra.insert("agreement_id".into(), json!(ids::to_hex(&pkg.statement.agreement_id)));
    extra.insert("statement_hash".into(), json!(ids::to_hex(&pkg.statement_hash)));
    Ok((ids_, pkg, extra))
}

fn printed<T: Transport, W: WalletExec>(env: &Env<'_, T, W>, op: Op, call: &ProgramCall, mut extra: Map<String, Value>, prechecks: Vec<Value>) -> Report {
    let mut m = env.base(CMD);
    m.extend(call_json(op, call));
    let all_ok = prechecks.iter().all(|c| c["ok"] == true);
    m.append(&mut extra);
    m.insert("prechecks".into(), Value::Array(prechecks));
    m.insert("prechecks_pass".into(), json!(all_ok));
    Report { json: Value::Object(m), exit: 0 }
}

fn expiry_check<T: Transport, W: WalletExec>(env: &Env<'_, T, W>, not_after: u64) -> Value {
    match env.conn.rpc.get_last_block_id() {
        Ok(n) => {
            let ok = expiry_ok(n, env.common.expiry_margin, not_after);
            let mut d = expiry_json(n, env.common.expiry_margin, not_after);
            if !ok {
                d["refusal"] = refusal(ExitCode::Expired, "past not_after_lez_height with the margin");
            }
            check("expiry", ok, d)
        }
        Err(e) => check("expiry", false, json!({"error": format!("getLastBlockId: {e}")})),
    }
}

pub fn plan_publish<T: Transport, W: WalletExec>(env: &Env<'_, T, W>, path: &Path) -> Report {
    let (ids_, pkg, mut extra) = match load(env, Op::Publish, path) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let st = &pkg.statement;
    let reader = Reader::new(&env.conn.rpc, ids_.programs);
    let mut prechecks = Vec::new();
    // R3.
    prechecks.push(match st.check_policy(ids_.policy) {
        Ok(()) => check("policy", true, Value::Null),
        Err(e) => check("policy", false, refusal(ExitCode::from(e), "the deployment's policy refuses the statement")),
    });
    // R4: the registry is needed to build the message.
    let registry = match check_app(&reader, st) {
        AppCheck::Ok { registry, .. } => {
            prechecks.push(check("app", true, Value::Null));
            registry
        }
        AppCheck::Refused { code, why, registry: Some(registry) } => {
            prechecks.push(check("app", false, refusal(code, &why)));
            registry
        }
        AppCheck::Refused { code, why, registry: None } => {
            return env.outcome(CMD, &refused(Op::Publish, code, format!("{why}; the approvals cannot be selected")), extra)
        }
        AppCheck::LezError(why) => return env.outcome(CMD, &local(Op::Publish, Stage::LezError, None, why), extra),
        AppCheck::Error(why) => return env.outcome(CMD, &local(Op::Publish, Stage::Error, None, why), extra),
    };
    // R5.
    let sel = approvals::select(&registry, &pkg.statement_hash, &pkg.approvals);
    extra.insert("approvals".into(), sel.to_json());
    if let Err(code) = sel.verdict {
        let why = format!("{} valid approvals for a threshold of {}", sel.selected.len(), sel.threshold);
        return env.outcome(CMD, &refused(Op::Publish, code, why), extra);
    }
    // R6.
    prechecks.push(expiry_check(env, st.not_after_lez_height));
    // R7, R8.
    let read = consistent_read(&env.conn.rpc, || {
        Ok(Verdict::Ok((reader.vp(&st.app_id, &st.agreement_id)?, reader.out(st.xmr_network.code(), &st.txid, st.output_index)?)))
    });
    match read {
        Ok(Consistent::Ok { value: (vp, out), .. }) => {
            prechecks.push(match &vp {
                None => check("vp", true, Value::Null),
                Some(v) if v.statement_hash == pkg.statement_hash => {
                    check("vp", false, json!({"already_published": true, "record": render::vp(v)}))
                }
                Some(v) => check("vp", false, json!({"refusal": refusal(ExitCode::AlreadyPublished, "VP holds another statement's hash"),
                                                     "record": render::vp(v)})),
            });
            prechecks.push(match &out {
                None => check("out", true, Value::Null),
                Some(o) => check("out", false, json!({"refusal": refusal(ExitCode::OutputAlreadyAttested, "an OUT marker exists"),
                                                      "record": render::out(o)})),
            });
        }
        Ok(Consistent::Transitional { .. }) => prechecks.push(check("vp_out", false, json!({"stage": "transitional"}))),
        Ok(Consistent::LezError(why)) => prechecks.push(check("vp_out", false, json!({"stage": "lez_error", "why": why}))),
        Err(e) => prechecks.push(check("vp_out", false, json!({"error": e.to_string()}))),
    }
    let call = publish_call(&ids_, &pkg, sel.selected.clone());
    printed(env, Op::Publish, &call, extra, prechecks)
}

pub fn plan_consume<T: Transport, W: WalletExec>(env: &Env<'_, T, W>, path: &Path, requested: Option<[u8; 32]>) -> Report {
    let (ids_, pkg, mut extra) = match load(env, Op::Consume, path) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let st = &pkg.statement;
    let app = st.app_id.as_str();
    let agr = st.agreement_id;
    let reader = Reader::new(&env.conn.rpc, ids_.programs);
    let mut prechecks = Vec::new();
    prechecks.push(match st.check_policy(ids_.policy) {
        Ok(()) => check("policy", true, Value::Null),
        Err(e) => check("policy", false, refusal(ExitCode::from(e), "the deployment's policy refuses the statement")),
    });
    // K3.
    prechecks.push(match reader.consumption(app, &agr) {
        Ok(Consistent::Ok { value: Consumption::NotConsumed, .. }) => check("used_act", true, Value::Null),
        Ok(Consistent::Ok { value: Consumption::Blocked, .. }) => {
            check("used_act", false, json!({"stage": "blocked", "refusal": refusal(ExitCode::AgreementBlocked, "USED holds the admin's block")}))
        }
        Ok(Consistent::Ok { value: Consumption::Consumed { used, act }, .. }) => {
            let same = used.statement_hash == pkg.statement_hash;
            check("used_act", false, json!({
                "already_consumed": same,
                "refusal": if same { Value::Null } else { refusal(ExitCode::AlreadyConsumed, "USED holds another statement's hash") },
                "records": {"used": render::used(&used), "act": render::act(&act)},
            }))
        }
        Ok(Consistent::Transitional { .. }) => check("used_act", false, json!({"stage": "transitional"})),
        Ok(Consistent::LezError(why)) => check("used_act", false, json!({"stage": "lez_error", "why": why})),
        Err(e) => check("used_act", false, json!({"error": e.to_string()})),
    });
    // K4: the action reference comes from AGR unless given.
    let read = consistent_read(&env.conn.rpc, || {
        Ok(Verdict::Ok((reader.cfg(app)?, reader.agr(app, &agr)?, reader.vp(app, &agr)?)))
    });
    let action = match read {
        Ok(Consistent::Ok { value: (cfg, agr_rec, vp), .. }) => {
            match check_records(st, &pkg.statement_hash, &ids_.programs.attest, cfg.as_ref(), agr_rec.as_ref(), vp.as_ref(), requested) {
                Ok(a) => {
                    prechecks.push(check("records", true, Value::Null));
                    Some(a)
                }
                Err(r) => {
                    let mut d = refusal(r.code, &r.why);
                    if !r.fields.is_empty() {
                        d["fields"] = json!(r.fields);
                    }
                    prechecks.push(check("records", false, d));
                    requested.or(agr_rec.map(|a| a.0.action_reference))
                }
            }
        }
        Ok(Consistent::Transitional { .. }) => {
            prechecks.push(check("records", false, json!({"stage": "transitional"})));
            requested
        }
        Ok(Consistent::LezError(why)) => {
            prechecks.push(check("records", false, json!({"stage": "lez_error", "why": why})));
            requested
        }
        Err(e) => {
            prechecks.push(check("records", false, json!({"error": e.to_string()})));
            requested
        }
    };
    let Some(action) = action else {
        extra.insert("prechecks".into(), Value::Array(prechecks));
        return env.outcome(
            CMD,
            &refused(Op::Consume, ExitCode::NoAgreement, "no AGR record and no --action-reference: the action reference is unknown"),
            extra,
        );
    };
    extra.insert("action_reference".into(), json!(ids::to_hex(&action)));
    // K5.
    prechecks.push(expiry_check(env, st.not_after_lez_height));
    let call = consume_call(&ids_, &pkg, action);
    printed(env, Op::Consume, &call, extra, prechecks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{self, World};
    use xmr_lez_client::wire::{AttestMsg, ConsumerMsg};

    #[test]
    fn publish_plan_prints_the_call_without_payer_and_sends_nothing() {
        let w = World::new("plan-pub");
        w.allow(false);
        let r = plan_publish(&w.env(), &w.package_path());
        assert_eq!(r.exit, 0, "{}", r.json);
        let j = &r.json;
        let bytes = xmr_attest_protocol::hex::decode(j["message_hex"].as_str().unwrap()).unwrap();
        match AttestMsg::decode(&bytes).unwrap() {
            AttestMsg::Publish { statement, approvals } => {
                assert_eq!(statement, w.pkg.statement_bytes);
                let names: Vec<&str> = approvals.iter().map(|a| a.observer_id.as_str()).collect();
                assert_eq!(names, ["observer-1", "observer-2", "observer-3"]);
            }
            other => panic!("{other:?}"),
        }
        // The same arguments publish would send, minus the payer.
        let call = publish_call(
            &Ids { programs: w.conn.deployment.programs().unwrap(), relayer: testkit::RELAYER, policy: xmr_attest_protocol::Policy::StageA },
            &w.pkg,
            w.wire_approvals(&w.pkg.statement_bytes, &[1, 2, 3]),
        );
        let args: Vec<String> = j["wallet_args"].as_array().unwrap().iter().map(|a| a.as_str().unwrap().to_owned()).collect();
        assert_eq!(args, call.args_without_payer());
        let mut with_payer = args.clone();
        with_payer.extend(["--payer".to_owned(), format!("Public/{}", ids::to_base58(&testkit::RELAYER))]);
        assert_eq!(with_payer, call.args(false));
        assert!(!args.iter().any(|a| a == "--payer"));
        assert_eq!(j["to"]["account"], ids::to_base58(&w.vp_account()));
        assert_eq!(j["actors"][2]["account"], ids::CLOCK_ACCOUNT_ID_B58);
        assert_eq!(j["prechecks_pass"], true);
        assert_eq!(j["approvals"]["unused"], json!(["observer-4", "observer-5"]));
        assert!(w.wallet.runs().is_empty());
        assert!(!w.log().path.exists());
    }

    #[test]
    fn plan_refusals_and_consume() {
        let w = World::new("plan-con");
        // No APP: the approvals cannot be selected.
        let r = plan_publish(&w.env(), &w.package_path());
        assert_eq!((r.exit, r.json["code_name"].as_str()), (2, Some("SetNotAllowed")));
        // Paused: printed, with the pre-check failing.
        w.allow(true);
        let r = plan_publish(&w.env(), &w.package_path());
        assert_eq!((r.exit, r.json["prechecks_pass"].as_bool()), (0, Some(false)));
        // Consume without AGR or --action-reference: no action reference.
        let r = plan_consume(&w.env(), &w.package_path(), None);
        assert_eq!((r.exit, r.json["code_name"].as_str()), (2, Some("NoAgreement")));
        let r = plan_consume(&w.env(), &w.package_path(), Some([5; 32]));
        assert_eq!(r.exit, 0, "{}", r.json);
        let bytes = xmr_attest_protocol::hex::decode(r.json["message_hex"].as_str().unwrap()).unwrap();
        assert_eq!(
            ConsumerMsg::decode(&bytes).unwrap(),
            ConsumerMsg::Consume { statement: w.pkg.statement_bytes.clone(), action_reference: [5; 32], attest_program: testkit::P }
        );
        assert_eq!(r.json["actors"][2]["owner"], ids::to_base58(&testkit::P));
        assert!(w.wallet.runs().is_empty());
        // A bad package.
        std::fs::write(w.package_path(), b"{}").unwrap();
        let r = plan_publish(&w.env(), &w.package_path());
        assert_eq!((r.exit, r.json["code_name"].as_str()), (2, Some("BadPackage")));
    }
}
