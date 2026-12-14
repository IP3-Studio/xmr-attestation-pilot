//! The admin instructions (design 3.4, 4.4, 4.6, 7.6): each runs its local
//! checks, then one transaction through [`crate::run::execute`], then reads
//! the record back and prints it.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use serde_json::{json, Value};
use xmr_attest_protocol::{Policy, Registry};
use xmr_lez_client::connect::Connection;
use xmr_lez_client::files::{AgreementEntry, AgreementsLog};
use xmr_lez_client::files::TxLog;
use xmr_lez_client::readback::{consistent_read, Consistent, Programs, ReadError, Reader, UsedState, Verdict};
use xmr_lez_client::rpc::{HttpTransport, Rpc, Transport};
use xmr_lez_client::shapes;
use xmr_lez_client::submit::{Op, Plan, PollPolicy};
use xmr_lez_client::wallet::{ProgramCall, Wallet, WalletExec};
use xmr_lez_client::wire::records::{AgrRecord, CfgRecord};
use xmr_lez_client::wire::{ids, pda, AttestMsg, ConsumerMsg};

use crate::args::Args;
use crate::checks::{self, refusal, AgreementFacts, ExpectedSets, LedgerEntry};
use crate::layout::{Kind, Layout};
use crate::run::{self, Done, Request};
use crate::{admin_wallet, coord, layout, open, rjson, Fail, Out};

const COMMON: [&str; 3] = ["--deployment", "--root", "--alpha"];

pub struct Ctx {
    pub l: Layout,
    pub c: Connection<HttpTransport>,
    pub warnings: Vec<String>,
    pub p: [u8; 32],
    pub cp: [u8; 32],
    pub admin: [u8; 32],
    pub w: Wallet,
}

fn ctx(a: &Args, flags: &[&str]) -> Result<Ctx, Fail> {
    let allowed: Vec<&str> = COMMON.iter().chain(flags).copied().collect();
    a.allow(&allowed)?;
    let l = layout(a)?;
    let (c, warnings) = open(&l)?;
    let deployed = |p: &Option<xmr_lez_client::files::ProgramInfo>| p.as_ref().is_some_and(|p| p.header_readback.is_some());
    if !deployed(&c.deployment.attest) || !deployed(&c.deployment.consumer) {
        return Err(refusal("NotDeployed", "deploy both programs first (install-programs, deploy --immutable)").into());
    }
    let progs = c.deployment.programs().ok_or_else(|| Fail::Error("deployment.json: bad program ids".into()))?;
    let admin = c.deployment.admin.id().ok_or_else(|| Fail::Error("deployment.json: bad admin id".into()))?;
    let w = admin_wallet(&c)?;
    Ok(Ctx { l, c, warnings, p: progs.attest, cp: progs.consumer, admin, w })
}

impl Ctx {
    fn reader(&self) -> Reader<'_, HttpTransport> {
        Reader::new(&self.c.rpc, xmr_lez_client::readback::Programs { attest: self.p, consumer: self.cp })
    }

    fn next_height(&self) -> Result<u64, Fail> {
        let h = self.c.rpc.get_last_block_id().map_err(|e| Fail::Error(format!("getLastBlockId: {e}")))?;
        Ok(h.saturating_add(1))
    }

    /// One transaction; `holds` is the readback.
    fn send(&self, op: Op, call: &ProgramCall, app: Option<&str>, agr: Option<[u8; 32]>, reason: Option<&str>, holds: &dyn Fn() -> Result<bool, ReadError>) -> Result<Done, Fail> {
        let plan = Plan::call(op, call, app, agr).ok_or_else(|| Fail::Error("the call has no payer".into()))?;
        let req = Request { plan, needle: call.message.clone(), reason, precheck: true };
        run::execute(&self.c.rpc, &self.c.tx_log(), &self.w, &req, holds, holds, PollPolicy::default(), &|| self.c.recheck())
    }

    fn out(&self, done: &Done, mut v: Value) -> (Value, i32) {
        v["deployment"] = json!(self.l.name);
        v["stage"] = json!(done.outcome.stage.as_str());
        v["outcome"] = run::done_json(done);
        v["mode_warnings"] = json!(self.warnings);
        (v, done.outcome.exit_status())
    }

    fn agreements(&self) -> Result<Vec<AgreementEntry>, Fail> {
        AgreementsLog::in_dir(&self.l.dep_dir()).entries().map_err(|e| Fail::Error(e.to_string()))
    }

    /// `VP` and `USED` of each agreement, as one consistent read.
    fn facts(&self, app: &str, cands: &[&AgreementEntry]) -> Result<BTreeMap<String, AgreementFacts>, Fail> {
        let r = self.reader();
        let read = consistent_read(&self.c.rpc, || {
            let mut m = BTreeMap::new();
            for e in cands {
                let Some(agr) = ids::bytes32_from_hex(&e.agreement_id) else { continue };
                let vp = r.vp(app, &agr)?.is_some();
                let used = !matches!(r.used(app, &agr)?, UsedState::Absent);
                m.insert(e.agreement_id.clone(), AgreementFacts { vp, used });
            }
            Ok(Verdict::Ok(m))
        });
        match read {
            Ok(Consistent::Ok { value, .. }) => Ok(value),
            Ok(Consistent::Transitional { .. }) => Err(Fail::Error("blocks kept landing while reading the agreements; run again".into())),
            Ok(Consistent::LezError(e)) => Err(Fail::Error(format!("lez_error: {e}"))),
            Err(e) => Err(Fail::Error(format!("RPC: {e}"))),
        }
    }
}

fn read_err(e: ReadError) -> Fail {
    Fail::Error(e.to_string())
}

/// A refusal of the observers file: the registry's own error name when the
/// exit-code table has it (`DuplicatePublicKey`, 33, as design 9.2 ATT-004
/// names it; cases-att), else `BadObservers`. The detail keeps the text.
fn registry_refusal(e: &str) -> Fail {
    let named = e.rsplit([':', ' ']).next().filter(|n| xmr_lez_client::wire::ExitCode::from_name(n).is_some());
    refusal(named.unwrap_or("BadObservers"), e).into()
}

/// `--app-id`, with the statement's app id rule (`BadAppIdLength`, `BadAppIdChars`).
fn app_id(a: &Args) -> Result<String, Fail> {
    let app = a.req("--app-id")?;
    xmr_attest_protocol::statement::check_app_id(app.as_bytes()).map_err(|e| refusal(e.name(), format!("--app-id {app:?}")))?;
    Ok(app.to_owned())
}

/// 64 lowercase or uppercase hex digits.
fn hex32(flag: &str, s: &str) -> Result<[u8; 32], Fail> {
    ids::bytes32_from_hex(s).filter(|_| s.len() == 64).ok_or_else(|| Fail::usage(format!("{flag} {s:?}: expected 64 hex digits")))
}

fn num<T: std::str::FromStr>(flag: &str, s: &str) -> Result<T, Fail> {
    let canonical = !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()) && !(s.len() > 1 && s.starts_with('0'));
    s.parse().ok().filter(|_| canonical).ok_or_else(|| Fail::usage(format!("{flag} {s:?}: expected a decimal number")))
}

// ---------------------------------------------------------------------------

pub fn register_set(a: &Args) -> Out {
    let x = ctx(a, &["--observers"])?;
    let file = PathBuf::from(a.req("--observers")?);
    let bytes = fs::read(&file).map_err(|e| Fail::Error(format!("{}: {e}", file.display())))?;
    let v = xmr_pilot_json::strict_json::parse(&bytes).map_err(|e| refusal("BadObservers", format!("{}: {}", file.display(), e.0)))?;
    // The observers' deployment file holds the set under "deployment"; a
    // bare set object is accepted too.
    let set_v = v.get("deployment").filter(|d| d.get("observers").is_some()).unwrap_or(&v);
    let reg: Registry = xmr_pilot_json::parse_registry(set_v, "observers").map_err(|e| registry_refusal(&e))?;
    checks::check_threshold_cap(reg.threshold())?;
    let kind = Kind::of(&x.c.deployment)?;
    // Design 2.3: the test-key list is compiled in (build.rs, from
    // vectors/*.json, the fixed secrets and LEZ's published keys).
    checks::check_test_key_rule(kind.stored(), &reg, &checks::test_keys())?;
    let set_id = reg.observer_set_id();
    let set_hex = ids::to_hex(&set_id);
    let zone = x.c.deployment.zone_id.clone().unwrap_or_default();
    let real = kind.is_real();
    // Stagenet and dev write the alpha ledger; app-dev and app-stagenet
    // their root's own (spec/APP-v1-alpha.md 9 (a), design 2.3).
    let ledger_path = x.l.ledger_of(kind);
    // The ledger is written ahead, before the send, under a lock held until
    // the send's outcome is known (review-tools M1): a line means "this set
    // may be registered on this zone", so an interrupted or open
    // registration still blocks the set on every other deployment, and two
    // runs on two deployments cannot both read an empty ledger.
    let _ledger_lock = if real { Some(checks::ledger_lock(&ledger_path).map_err(Fail::Error)?) } else { None };
    let mut ledger = Value::Null;
    if real {
        let entry = LedgerEntry {
            time: xmr_lez_client::time::now_utc(),
            observer_set_id: set_hex.clone(),
            deployment: x.l.name.clone(),
            kind: kind.name().into(),
            zone_id: zone,
            attest_program: ids::to_base58(&x.p),
            consumer_program: ids::to_base58(&x.cp),
        };
        ledger = if checks::ledger_write_ahead(&ledger_path, &entry)? {
            json!({"appended": ledger_path.display().to_string(), "before_send": true})
        } else {
            json!({"appended": false, "already_listed": true})
        };
    }
    let registry = reg.encode();
    let msg = AttestMsg::RegisterSet { registry: registry.clone() };
    let call = shapes::register_set(&x.p, &x.admin, &set_id, &msg);
    let r = x.reader();
    let holds = || Ok(r.set(&set_id)?.is_some_and(|s| s.registry == registry));
    let done = x.send(Op::RegisterSet, &call, None, None, None, &holds)?;
    let record = r.set(&set_id).map_err(read_err)?;
    Ok(x.out(
        &done,
        json!({"observer_set_id": set_hex, "set": rjson::opt(&record, |s| rjson::set(&set_id, s)), "ledger": ledger,
               "test_keys": {"compiled_in_from": checks::compiled_vector_files(), "plus": ["unit tests' fixed secrets", "LEZ's published test keys"]}}),
    ))
}

pub fn allow_set(a: &Args) -> Out {
    let x = ctx(a, &["--app-id", "--set-id"])?;
    let app = app_id(a)?;
    let set = hex32("--set-id", a.req("--set-id")?)?;
    let r = x.reader();
    let known = r.set(&set).map_err(read_err)?.is_some();
    checks::check_allow_set(known, r.app(&app).map_err(read_err)?.as_ref(), &app, &set)?;
    let msg = AttestMsg::AllowSet { app_id: app.clone(), observer_set_id: set };
    let call = shapes::allow_set(&x.p, &x.admin, &app, &set, &msg);
    let holds = || Ok(r.app(&app)?.is_some_and(|rec| rec.sets.iter().any(|s| s.observer_set_id == set)));
    let done = x.send(Op::AllowSet, &call, Some(&app), None, None, &holds)?;
    let record = r.app(&app).map_err(read_err)?;
    Ok(x.out(&done, json!({"app_id": app, "observer_set_id": ids::to_hex(&set), "app": rjson::opt(&record, rjson::app)})))
}

pub fn disallow_set(a: &Args) -> Out {
    let x = ctx(a, &["--app-id", "--set-id", "--emergency"])?;
    let app = app_id(a)?;
    let set = hex32("--set-id", a.req("--set-id")?)?;
    let r = x.reader();
    checks::check_app_known(r.app(&app).map_err(read_err)?.as_ref(), &app)?;
    let entries = x.agreements()?;
    let cands = checks::bound_unexpired(&entries, &app, &[ids::to_hex(&set)], x.next_height()?);
    let facts = x.facts(&app, &cands)?;
    let stranded = checks::stranded_by_disallow(&cands, &facts);
    checks::check_stranding(&stranded, a.switch("--emergency"))?;
    let msg = AttestMsg::DisallowSet { app_id: app.clone(), observer_set_id: set };
    let call = shapes::app_admin(&x.p, &x.admin, &app, &msg);
    let holds = || Ok(r.app(&app)?.is_some_and(|rec| !rec.sets.iter().any(|s| s.observer_set_id == set)));
    let done = x.send(Op::DisallowSet, &call, Some(&app), None, None, &holds)?;
    let record = r.app(&app).map_err(read_err)?;
    Ok(x.out(
        &done,
        json!({"app_id": app, "observer_set_id": ids::to_hex(&set), "stranded": stranded, "emergency": a.switch("--emergency"),
               "app": rjson::opt(&record, rjson::app)}),
    ))
}

pub fn app_paused(a: &Args, paused: bool) -> Out {
    let x = ctx(a, &["--app-id"])?;
    let app = app_id(a)?;
    let r = x.reader();
    checks::check_app_known(r.app(&app).map_err(read_err)?.as_ref(), &app)?;
    let msg = AttestMsg::SetAppPaused { app_id: app.clone(), paused };
    let call = shapes::app_admin(&x.p, &x.admin, &app, &msg);
    let holds = || Ok(r.app(&app)?.is_some_and(|rec| rec.paused == paused));
    let done = x.send(Op::SetAppPaused, &call, Some(&app), None, None, &holds)?;
    let record = r.app(&app).map_err(read_err)?;
    Ok(x.out(&done, json!({"app_id": app, "paused": paused, "app": rjson::opt(&record, rjson::app)})))
}

/// RS H1 fix 5: P's and C's headers read on chain, checked against the
/// compiled-in image ids of `policy` ([`checks::check_bound_programs`]).
/// Returns what was read, for the output.
pub(crate) fn verify_programs<T: Transport>(r: &Reader<'_, T>, policy: &str, p: &[u8; 32], c: &[u8; 32]) -> Result<Value, Fail> {
    let hp = r.header(p).map_err(read_err)?;
    let hc = r.header(c).map_err(read_err)?;
    checks::check_bound_programs(policy, hp.as_ref(), hc.as_ref())?;
    Ok(json!({"attest": rjson::opt(&hp, rjson::header), "consumer": rjson::opt(&hc, rjson::header), "policy": policy,
              "rule": "immutable and the compiled-in image id (expected_images.rs)"}))
}

/// F12's last compare, run as [`run::execute_gated`]'s gate: `CFG` read
/// again right before the send must still hold the expected list.
pub(crate) fn config_gate<T: Transport>(r: &Reader<'_, T>, app: &str, expect: &ExpectedSets) -> Result<(), Fail> {
    let stored = r.cfg(app).map_err(read_err)?;
    Ok(checks::check_expected_sets(Some(expect), stored.as_ref())?)
}

/// `consumer-config`'s transaction: [`run::execute`], gated by
/// [`config_gate`] when `--expect-allowed-set` is given. The caller holds
/// [`checks::config_lock`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn send_config<T: Transport, W: WalletExec>(
    rpc: &Rpc<T>,
    programs: Programs,
    log: &TxLog,
    wallet: &W,
    app: &str,
    call: &ProgramCall,
    expect: Option<&ExpectedSets>,
    holds: &dyn Fn() -> Result<bool, ReadError>,
    poll: PollPolicy,
    identity: &dyn Fn() -> Result<(), String>,
) -> Result<Done, Fail> {
    let plan = Plan::call(Op::SetConfig, call, Some(app), None).ok_or_else(|| Fail::Error("the call has no payer".into()))?;
    let req = Request { plan, needle: call.message.clone(), reason: None, precheck: true };
    let r = Reader::new(rpc, programs);
    match expect {
        Some(e) => {
            let gate = || config_gate(&r, app, e);
            run::execute_gated(rpc, log, wallet, &req, holds, holds, poll, identity, Some(&gate))
        }
        None => run::execute(rpc, log, wallet, &req, holds, holds, poll, identity),
    }
}

pub fn consumer_config(a: &Args) -> Out {
    let x = ctx(a, &["--app-id", "--allowed-set", "--min-threshold", "--max-amount", "--emergency", "--expect-allowed-set"])?;
    let app = app_id(a)?;
    let sets = a.many("--allowed-set").iter().map(|s| hex32("--allowed-set", s)).collect::<Result<Vec<_>, _>>()?;
    let min: u8 = num("--min-threshold", a.req("--min-threshold")?)?;
    let max: u64 = num("--max-amount", a.req("--max-amount")?)?;
    let expect = ExpectedSets::parse(&a.many("--expect-allowed-set")).map_err(Fail::Usage)?;
    checks::check_config_values(min, max, &sets)?;
    // F12: one consumer-config at a time on this deployment, from the first
    // CFG read until the send's outcome is known.
    let _config_lock = checks::config_lock(&x.l.dep_dir(), checks::CONFIG_LOCK_WAIT).map_err(Fail::Error)?;
    let r = x.reader();
    // RS H1 fix 5, design 2.3: bind C only to a verified P. P's (and C's)
    // header is read on chain before anything else, and must be immutable
    // with the compiled-in image id.
    let verified = verify_programs(&r, &x.c.deployment.policy, &x.p, &x.cp)?;
    let mut registered = Vec::new();
    for s in &sets {
        registered.push(r.set(s).map_err(read_err)?.and_then(|rec| Registry::decode(&rec.registry).ok()));
    }
    checks::check_config_sets(min, &sets, &registered)?;
    let stored = r.cfg(&app).map_err(read_err)?;
    checks::check_cfg_rebind(stored.as_ref(), &x.p)?;
    // The compare-and-set's first compare, before the stranding reads; the
    // gate compares again right before the send.
    checks::check_expected_sets(expect.as_ref(), stored.as_ref())?;
    let dropped = checks::dropped_sets(stored.as_ref(), &sets);
    let entries = x.agreements()?;
    let cands = checks::bound_unexpired(&entries, &app, &dropped, x.next_height()?);
    let facts = x.facts(&app, &cands)?;
    let stranded = checks::stranded_by_config(&cands, &facts);
    checks::check_stranding(&stranded, a.switch("--emergency"))?;
    // No pause flag is sent: the first SetConfig creates CFG paused, later
    // ones keep the stored flag (4.6).
    // B1: the first SetConfig stores the deployment's P in CFG.
    let msg = ConsumerMsg::SetConfig {
        app_id: app.clone(),
        min_threshold: min,
        max_amount_atomic: max,
        allowed_sets: sets.clone(),
        attest_program: x.p,
    };
    let call = shapes::consumer_config(&x.cp, &x.admin, &app, &msg);
    let same = |c: &CfgRecord| c.min_threshold == min && c.max_amount_atomic == max && c.allowed_sets == sets && c.attest_program == x.p;
    let holds = || Ok(r.cfg(&app)?.is_some_and(|c| same(&c)));
    let programs = Programs { attest: x.p, consumer: x.cp };
    let identity = || x.c.recheck();
    let done =
        send_config(&x.c.rpc, programs, &x.c.tx_log(), &x.w, &app, &call, expect.as_ref(), &holds, PollPolicy::default(), &identity)?;
    let record = r.cfg(&app).map_err(read_err)?;
    let mut v = json!({"app_id": app, "cfg": rjson::opt(&record, rjson::cfg), "paused": record.as_ref().map(|c| c.paused),
               "dropped_sets": dropped, "stranded": stranded, "emergency": a.switch("--emergency"),
               "attest_program": ids::to_base58(&x.p), "verified_programs": verified});
    if let Some(e) = &expect {
        v["expect_allowed_set"] = e.to_json();
    }
    Ok(x.out(&done, v))
}

pub fn consumer_paused(a: &Args, paused: bool) -> Out {
    let x = ctx(a, &["--app-id", "--reason"])?;
    let app = app_id(a)?;
    let r = x.reader();
    checks::check_cfg_known(r.cfg(&app).map_err(read_err)?.as_ref(), &app)?;
    let msg = ConsumerMsg::SetPaused { app_id: app.clone(), paused };
    let call = shapes::consumer_config(&x.cp, &x.admin, &app, &msg);
    let holds = || Ok(r.cfg(&app)?.is_some_and(|c| c.paused == paused));
    let done = x.send(Op::SetPaused, &call, Some(&app), None, a.get("--reason"), &holds)?;
    let record = r.cfg(&app).map_err(read_err)?;
    Ok(x.out(&done, json!({"app_id": app, "paused": paused, "reason": a.get("--reason"), "cfg": rjson::opt(&record, rjson::cfg)})))
}

pub fn block_agreement(a: &Args) -> Out {
    let x = ctx(a, &["--app-id", "--agreement", "--reason"])?;
    let app = app_id(a)?;
    let agr = hex32("--agreement", a.req("--agreement")?)?;
    let reason = a.req("--reason")?;
    if reason.trim().is_empty() {
        return Err(Fail::usage("--reason must not be empty"));
    }
    let r = x.reader();
    checks::check_blockable(&r.used(&app, &agr).map_err(read_err)?)?;
    let msg = ConsumerMsg::BlockAgreement { app_id: app.clone(), agreement_id: agr };
    let call = shapes::block_agreement(&x.cp, &x.admin, &app, &agr, &msg);
    let holds = || Ok(matches!(r.used(&app, &agr)?, UsedState::Blocked));
    let done = x.send(Op::BlockAgreement, &call, Some(&app), Some(agr), Some(reason), &holds)?;
    let used = r.used(&app, &agr).map_err(read_err)?;
    Ok(x.out(&done, json!({"app_id": app, "agreement_id": ids::to_hex(&agr), "reason": reason, "used": rjson::used(&used)})))
}

pub fn create_agreement(a: &Args) -> Out {
    let x = ctx(a, &["--coordinator-data", "--agreement", "--beneficiary"])?;
    let data = PathBuf::from(a.req("--coordinator-data")?);
    let agr_hex = a.req("--agreement")?.to_ascii_lowercase();
    let agr = hex32("--agreement", &agr_hex)?;
    let ag = coord::read_agreement(&data, &agr_hex)?;
    let policy = if x.c.deployment.policy == "development" { Policy::Development } else { Policy::StageA };
    checks::check_agreement_fields(&ag, policy)?;
    let beneficiary = match a.get("--beneficiary") {
        Some(b) => ids::account_id_from_base58(b.strip_prefix("Public/").unwrap_or(b))
            .ok_or_else(|| Fail::usage(format!("--beneficiary {b:?}: expected a base58 account id")))?,
        None => x.admin,
    };
    let app = ag.app_id.clone();
    let msg = ConsumerMsg::CreateAgreement {
        app_id: app.clone(),
        agreement_id: agr,
        recipient_commitment: ag.recipient_commitment,
        amount_atomic: ag.amount_atomic,
        xmr_network: ag.xmr_network.code(),
        xmr_chain_id: ag.xmr_chain_id,
        confirmations_required: ag.confirmations_required,
        observer_set_id: ag.observer_set_id,
        not_after_lez_height: ag.not_after_lez_height,
        action_reference: pda::action_reference(&agr),
        beneficiary,
    };
    // The record this creates; created_at_lez_height is the program's.
    let want = AgrRecord(xmr_lez_client::wire::records::Agreement {
        app_id: app.clone(),
        agreement_id: agr,
        recipient_commitment: ag.recipient_commitment,
        amount_atomic: ag.amount_atomic,
        xmr_network: ag.xmr_network.code(),
        xmr_chain_id: ag.xmr_chain_id,
        confirmations_required: ag.confirmations_required,
        observer_set_id: ag.observer_set_id,
        not_after_lez_height: ag.not_after_lez_height,
        action_reference: pda::action_reference(&agr),
        beneficiary,
        created_at_lez_height: 0,
    });
    let same = |rec: &AgrRecord| matches!(checks::check_existing_agr(Some(rec), &want), Ok(true));
    let r = x.reader();
    // Design 2.3 (ADM 4 B1): CFG must name this deployment's P, else every
    // Consume naming P would exit 83 at stage 1.
    checks::check_cfg_attest_program(r.cfg(&app).map_err(read_err)?.as_ref(), &app, &x.p)?;
    if !checks::check_existing_agr(r.agr(&app, &agr).map_err(read_err)?.as_ref(), &want)? {
        // What consumption would refuse anyway, and expiry (C8, C9; 4.6 step 6).
        let cfg = r.cfg(&app).map_err(read_err)?;
        checks::check_agreement_against_cfg(&ag, cfg.as_ref(), x.next_height()?)?;
    }
    let call = shapes::create_agreement(&x.cp, &x.admin, &app, &agr, &msg);
    let holds = || Ok(r.agr(&app, &agr)?.is_some_and(|rec| same(&rec)));
    let done = x.send(Op::CreateAgreement, &call, Some(&app), Some(agr), None, &holds)?;
    let mut v = json!({"app_id": app, "agreement_id": agr_hex});
    if !done.outcome.stage.is_success() {
        return Ok(x.out(&done, v));
    }
    let rec = r.agr(&app, &agr).map_err(read_err)?.ok_or_else(|| Fail::Error("AGR does not read back".into()))?;
    let created_at = rec.0.created_at_lez_height;
    let log = AgreementsLog::in_dir(&x.l.dep_dir());
    let logged = log.entries().map_err(|e| Fail::Error(e.to_string()))?.into_iter().find(|e| e.agreement_id == agr_hex && e.app_id == app);
    // The AGR block: this transaction's, else the one logged when it was
    // created, else the creation height (the clock reads the block's height
    // minus one, so h is the block, design 4.6 step 6).
    let agr_block = done.outcome.block.or_else(|| logged.as_ref().and_then(|e| e.agr_block)).unwrap_or(created_at);
    let contract = coord::lez_agreement_json(
        &x.l.name,
        x.c.deployment.zone_id.as_deref().unwrap_or(""),
        &ids::to_base58(&x.cp),
        agr_block,
        created_at,
    );
    // 8.1 again before any file is written (review-tools H2): the AGR read
    // just above counts only from the sequencer that passed at the start.
    x.c.recheck().map_err(|reason| Fail::Sequencer { label: "unknown".into(), reason })?;
    // agreements.jsonl first (review-tools L11): the stranding checks read
    // only it, so it must list every agreement whose address may be released.
    if logged.is_none() {
        log.append(&AgreementEntry {
            time: xmr_lez_client::time::now_utc(),
            app_id: app.clone(),
            agreement_id: agr_hex.clone(),
            observer_set_id: ids::to_hex(&ag.observer_set_id),
            not_after_lez_height: Some(ag.not_after_lez_height),
            agr_block: Some(agr_block),
            created_at_lez_height: Some(created_at),
        })
        .map_err(|e| Fail::Error(e.to_string()))?;
    }
    let path = coord::write_lez_agreement(&data, &agr_hex, &contract).map_err(Fail::Error)?;
    v["agr"] = rjson::agreement(&rec.0);
    v["lez_agreement"] = json!({"path": path.display().to_string(), "content": contract});
    v["agreements_log"] = json!({"path": log.path.display().to_string(), "appended": logged.is_none()});
    Ok(x.out(&done, v))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// cases-att ATT-004: a registry the protocol crate refuses keeps the
    /// protocol's own name (and so its exit code) when the table has one.
    #[test]
    fn a_registry_refusal_keeps_the_protocols_name() {
        for (e, want) in [
            ("observers: DuplicatePublicKey", "DuplicatePublicKey"),
            ("observers: not an array", "BadObservers"),
            ("observers", "BadObservers"),
        ] {
            match registry_refusal(e) {
                Fail::Refused(r) => assert_eq!(r.name, want, "{e}"),
                other => panic!("{e}: {other:?}"),
            }
        }
    }
    // -----------------------------------------------------------------------
    // F12: consumer-config --expect-allowed-set, through send_config with a
    // scripted sequencer and wallet.

    use std::time::Duration;
    use xmr_lez_client::files::TxLogEntry;
    use xmr_lez_client::rpc::ScriptedTransport;
    use xmr_lez_client::submit::{ScriptedWallet, Stage};
    use xmr_lez_client::wallet::ActorArg;
    use xmr_lez_client::wire::records::Record;

    const P: [u8; 32] = [0xA1; 32];
    const C: [u8; 32] = [0xC1; 32];
    const PAYER: [u8; 32] = [0xBB; 32];
    const OLD: [u8; 32] = [0x5e; 32];
    const NEW: [u8; 32] = [0x7a; 32];
    const MSG: [u8; 6] = [0xA5, 9, 8, 7, 6, 0xA5];
    const APP: &str = "xmr-attestation-pilot-alpha";
    const SET_A: [u8; 32] = [0x0a; 32];
    const SET_B: [u8; 32] = [0x0b; 32];
    const SET_S: [u8; 32] = [0x05; 32];

    fn cfg_view(sets: &[[u8; 32]]) -> String {
        let rec = CfgRecord { app_id: APP.into(), paused: false, min_threshold: 3, max_amount_atomic: 10_000_000_000_000, allowed_sets: sets.to_vec(), attest_program: P };
        json!({"nonce": 0, "data": {"actor_states": {ids::to_base58(&C): rec.encode()}}}).to_string()
    }

    fn tx(carries: bool, block: u64) -> String {
        let mut bytes = vec![0u8; 40];
        if carries {
            bytes.extend(MSG);
        }
        bytes.extend([9u8; 8]);
        format!("[\"{}\", {block}]", xmr_lez_client::b64::encode(&bytes))
    }

    fn receipt(success: bool) -> String {
        format!("{{\"success\":{success},\"fee\":{{\"gas_exec\":40000,\"gas_stor\":800,\"fee_base\":326400,\"tip\":0,\"refund\":10}}}}")
    }

    fn dry_run_text(declared: u64) -> String {
        let wire = 1500u64;
        let reserve = (declared + wire) * 8;
        format!(
            "Dry run: nothing sent\n  fee payer:        {}\n  declared gas:     {declared}\n  metered cycles:   {}\n  wire bytes:       {wire}\n  base fees:        exec 8 / stor 8 (height 40)\n  fee at head:      {} (tip 0)\n  reserve at head:  {reserve} (max fee {})\n  signer authority: none\n  action:           applies\n",
            ids::to_base58(&PAYER),
            declared * 4 / 5,
            (declared * 4 / 5 + wire) * 8,
            reserve * 2
        )
    }

    /// The SetConfig call (a stand-in message; the needle is all R7 uses).
    fn call() -> ProgramCall {
        ProgramCall { program: C, message: MSG.to_vec(), to: ActorArg::pda([0x11; 32]), actors: vec![], payer: Some(PAYER) }
    }

    struct World {
        rpc: Rpc<ScriptedTransport>,
        wallet: ScriptedWallet,
        log: TxLog,
        dir: PathBuf,
    }

    impl World {
        /// C's CFG holds `stored`; a send would be included and applied.
        fn new(label: &str, stored: Option<&[[u8; 32]]>) -> World {
            let dir = std::env::temp_dir().join(format!("xmr-lez-admin-cas-{label}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("scratch dir");
            let w = World { rpc: Rpc::new(ScriptedTransport::new()), wallet: ScriptedWallet::new(), log: TxLog::in_dir(&dir), dir };
            let t = w.rpc.transport();
            t.set("getAccountView", &stored.map(cfg_view).unwrap_or_else(|| "null".into()));
            t.set("getLastBlockId", "40").set("getAccountBalance", "1000000000000");
            t.set("getTransaction", &tx(true, 42)).set("getTransactionReceipt", &receipt(true));
            w.wallet.push(&dry_run_text(500_000), "", 0);
            w.wallet.push(&format!("Transaction hash is {}\nTransaction is included in block 42\n", ids::to_hex(&NEW)), "", 0);
            w
        }

        /// `holds`: the requested CFG reads back once the wallet has sent.
        fn go(&self, expect: Option<&ExpectedSets>) -> Result<Done, Fail> {
            self.go_holding(expect, &|| Ok(self.wallet.sends() > 0))
        }

        fn go_holding(&self, expect: Option<&ExpectedSets>, holds: &dyn Fn() -> Result<bool, ReadError>) -> Result<Done, Fail> {
            let poll = PollPolicy { wait_blocks: 3, interval: Duration::ZERO, max_polls: 50, receipt_tries: 2 };
            let programs = Programs { attest: P, consumer: C };
            send_config(&self.rpc, programs, &self.log, &self.wallet, APP, &call(), expect, holds, poll, &xmr_lez_client::submit::no_recheck)
        }

        fn stages(&self) -> Vec<String> {
            self.log.entries().expect("log").into_iter().map(|e| e.stage).collect()
        }
    }

    impl Drop for World {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    /// The exit status and JSON `main` prints for a failure.
    fn printed(f: &Fail) -> (Value, i32) {
        crate::failure_json("consumer-config", Some("d"), f)
    }

    /// With the list CFG holds now (read right before the send), the
    /// command proceeds: one simulation, one send, applied.
    #[test]
    fn cas_with_the_current_list_proceeds() {
        let w = World::new("equal", Some(&[SET_A]));
        let d = w.go(Some(&ExpectedSets::Sets(vec![SET_A]))).ok().expect("no refusal");
        assert_eq!((d.outcome.stage, d.outcome.tx), (Stage::Applied, Some(NEW)));
        assert_eq!(w.wallet.sends(), 1);
        assert!(w.rpc.transport().count("getAccountView") >= 1, "CFG was read for the compare");
        assert_eq!(w.stages(), ["submitted", "included", "applied"]);
        // `none` with no CFG record proceeds too.
        let w = World::new("none", None);
        let d = w.go(Some(&ExpectedSets::NoConfig)).ok().expect("no refusal");
        assert_eq!(d.outcome.stage, Stage::Applied);
        assert_eq!(w.wallet.sends(), 1);
    }

    /// With any other list the command exits 2 with `AllowedSetChanged` and
    /// nothing is simulated, logged or sent.
    #[test]
    fn cas_with_another_list_refuses_and_sends_nothing() {
        for (label, stored, expect) in [
            ("removed", Some(&[SET_A][..]), ExpectedSets::Sets(vec![SET_A, SET_B])),
            ("added", Some(&[SET_A, SET_B][..]), ExpectedSets::Sets(vec![SET_A])),
            ("other", Some(&[SET_B][..]), ExpectedSets::Sets(vec![SET_A])),
            ("order", Some(&[SET_B, SET_A][..]), ExpectedSets::Sets(vec![SET_A, SET_B])),
            ("created", Some(&[SET_A][..]), ExpectedSets::NoConfig),
            ("missing", None, ExpectedSets::Sets(vec![SET_A])),
        ] {
            let w = World::new(label, stored);
            let f = w.go(Some(&expect)).err().unwrap_or_else(|| panic!("{label}: not refused"));
            match &f {
                Fail::Refused(r) => assert_eq!(r.name, "AllowedSetChanged", "{label}"),
                other => panic!("{label}: {other:?}"),
            }
            let (v, status) = printed(&f);
            assert_eq!(status, 2, "{label}");
            assert_eq!(v["code_name"], "AllowedSetChanged", "{label}");
            assert_eq!(v["stage"], "refused_locally", "{label}");
            assert_eq!(v["expected_allowed_sets"], expect.to_json(), "{label}");
            assert!(w.wallet.runs().is_empty(), "{label}: nothing simulated or sent");
            assert!(w.stages().is_empty(), "{label}: nothing logged");
            assert_eq!(w.rpc.transport().count("getAccountBalance"), 0, "{label}");
        }
    }

    /// Without the option the command is unchanged: no CFG compare (no
    /// read of CFG beyond `holds`), whatever CFG holds, and it sends.
    #[test]
    fn without_the_option_nothing_is_compared() {
        let w = World::new("without", Some(&[SET_B]));
        let d = w.go(None).ok().expect("no refusal");
        assert_eq!((d.outcome.stage, d.outcome.tx), (Stage::Applied, Some(NEW)));
        assert_eq!(w.wallet.sends(), 1);
        assert_eq!(w.rpc.transport().count("getAccountView"), 0);
        assert_eq!(w.stages(), ["submitted", "included", "applied"]);
    }

    /// A retry after this configuration already applied (the caller passes
    /// the list it read before) sends nothing either way: the precheck
    /// answers `already_applied` before the compare.
    #[test]
    fn a_configuration_that_already_holds_sends_nothing() {
        let w = World::new("holds", Some(&[SET_A, SET_S]));
        let d = w.go_holding(Some(&ExpectedSets::Sets(vec![SET_A])), &|| Ok(true)).ok().expect("no refusal");
        assert_eq!(d.outcome.stage, Stage::AlreadyApplied);
        assert!(w.wallet.runs().is_empty());
    }

    /// The compare comes after an earlier open consumer-config transaction
    /// is settled: one that lands while it is followed (an operator's
    /// emergency change interrupted after its send) is seen, and this
    /// request is refused instead of undoing it.
    #[test]
    fn the_compare_reads_cfg_after_an_open_transaction_settles() {
        let w = World::new("settled", Some(&[SET_B]));
        let mut e = TxLogEntry::new(Op::SetConfig.as_str(), Stage::Submitted.as_str());
        e.app_id = Some(APP.into());
        e.tx = Some(ids::to_hex(&OLD));
        w.log.append(&e).expect("log");
        // The open transaction carries another message and applied.
        w.rpc.transport().set("getTransaction", &tx(false, 41));
        let f = w.go(Some(&ExpectedSets::Sets(vec![SET_A]))).err().expect("refused");
        assert!(matches!(&f, Fail::Refused(r) if r.name == "AllowedSetChanged"), "{f:?}");
        assert_eq!(printed(&f).1, 2);
        assert!(w.wallet.runs().is_empty(), "nothing simulated or sent");
        assert_eq!(w.stages(), ["submitted", "included", "applied"], "only the earlier transaction's lines");
    }
}
