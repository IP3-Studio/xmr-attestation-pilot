//! `init`, `build-programs`, `deploy` and `fund` (design 7.6, 8.2).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde_json::{json, Value};
use xmr_lez_client::connect::Connection;
use xmr_lez_client::files::{
    sha256_file, AccountInfo, Deployment, DeploymentKind, HeaderReadback, ProgramInfo, DEPLOYMENT_FILE, DEPLOYMENT_FORMAT,
};
use xmr_lez_client::modes;
use xmr_lez_client::rpc::{HttpTransport, Rpc};
use xmr_lez_client::submit::{Plan, PollPolicy, SubmitEnv};
use xmr_lez_client::wallet::{self, NewAccount, Purpose, Wallet, WalletExec};
use xmr_lez_client::wire::ids;

use crate::args::Args;
use crate::checks::{self, refusal};
use crate::layout::{check_kind_port, Kind, Layout, APP_DEV_MARKER};
use crate::run::{self, Request};
use crate::sweep;
use crate::{admin_wallet, layout, open, open_any, Fail, Out};

pub const LEZ_COMMIT: &str = "347821138182b9daf09b5a8472ef003d959f51b2";
/// 3 × 10^13, the sum of `local.json`'s two public supplies (8.2).
pub const GENESIS_BALANCE: u64 = 30_000_000_000_000;
/// The relayer's funding (8.2 step 1).
pub const RELAYER_FUNDING: u128 = 1_000_000_000_000;
pub const DEFAULT_APP_ID: &str = "xmr-attestation-pilot-alpha";

/// The stored kinds by name (`app-dev` is parsed by [`Kind::parse`]).
#[cfg_attr(not(test), allow(dead_code))]
fn parse_kind(s: &str) -> Result<DeploymentKind, Fail> {
    match s {
        "stagenet" => Ok(DeploymentKind::Stagenet),
        "dev" => Ok(DeploymentKind::Dev),
        "throwaway" => Ok(DeploymentKind::Throwaway),
        other => Err(Fail::usage(format!("--kind {other:?}: stagenet, dev or throwaway"))),
    }
}

pub fn kind_name(k: DeploymentKind) -> &'static str {
    match k {
        DeploymentKind::Stagenet => "stagenet",
        DeploymentKind::Dev => "dev",
        DeploymentKind::Throwaway => "throwaway",
    }
}

/// `init`'s default policy: `development` for dev and app-dev, else `stage-a`.
pub fn default_policy(kind: Kind) -> &'static str {
    match kind {
        Kind::Dev | Kind::AppDev => "development",
        Kind::Stagenet | Kind::Throwaway => "stage-a",
    }
}

/// Stagenet takes only `stage-a`; dev and app-dev only `development`;
/// throwaway either.
pub fn check_policy(kind: Kind, policy: &str) -> Result<(), Fail> {
    match (kind, policy) {
        (Kind::Stagenet, "stage-a") | (Kind::Dev | Kind::AppDev, "development") | (Kind::Throwaway, "stage-a" | "development") => Ok(()),
        _ => Err(Fail::usage(format!("--policy {policy:?} does not fit kind {}", kind.name()))),
    }
}

/// `init`'s default block interval: 2 s for throwaway and app-dev (spec/APP-v1-alpha.md 9 (a)), else 15 s.
pub fn default_interval(kind: Kind) -> &'static str {
    match kind {
        Kind::Throwaway | Kind::AppDev => "2s",
        Kind::Stagenet | Kind::Dev => "15s",
    }
}

/// `lez_standalone.py setup`'s arguments. An app-dev home is created with
/// `--app-dev`, so it records its port pair outside 18800-18899 (T01).
pub fn standalone_setup_args(kind: Kind, home: &str, port: u16, interval: &str, genesis_key: &str, genesis_balance: u64) -> Vec<String> {
    let mut v: Vec<String> = ["setup", "--home", home, "--port", &port.to_string(), "--block-interval", interval, "--genesis-key", genesis_key]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    v.extend(["--genesis-balance".to_owned(), genesis_balance.to_string()]);
    if kind == Kind::AppDev {
        v.push("--app-dev".to_owned());
    }
    v
}

/// A canonical decimal (no sign, no leading zero), at least 1.
pub fn positive<T: std::str::FromStr + PartialEq + Default>(flag: &str, s: &str) -> Result<T, Fail> {
    let canonical = !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()) && !(s.len() > 1 && s.starts_with('0'));
    let v: T = s.parse().ok().filter(|_| canonical).ok_or_else(|| Fail::usage(format!("{flag} {s:?}: expected a decimal number")))?;
    if v == T::default() {
        return Err(Fail::usage(format!("{flag}: must be at least 1")));
    }
    Ok(v)
}

/// `15s`, `2s`, `500ms`.
fn check_interval(s: &str) -> Result<(), Fail> {
    let digits = s.strip_suffix("ms").or_else(|| s.strip_suffix('s')).unwrap_or("");
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return Err(Fail::usage(format!("--block-interval {s:?}: expected e.g. 15s or 2s")));
    }
    Ok(())
}

fn bin_dir(flag: Option<&str>) -> PathBuf {
    flag.map(PathBuf::from)
        .or_else(|| std::env::var_os("LEZ_BIN_DIR").map(PathBuf::from))
        .unwrap_or_else(|| std::env::temp_dir().join("lez-standalone-d/target-prove/release"))
}

/// `wallet account new public --label L` in `w`; the id and initial key.
pub fn create_account(w: &Wallet, label: &str) -> Result<NewAccount, Fail> {
    let out = w.run(&wallet::account_new_args(label), Purpose::CreateAccount).map_err(|e| Fail::Error(e.to_string()))?;
    let acct = wallet::parse_account_new(&out.stdout).ok_or_else(|| {
        Fail::Error(format!(
            "wallet account new --label {label} in {} printed no account (exit status {:?}); output not kept",
            w.home.display(),
            out.status
        ))
    })?;
    // The id must be the one the key names (the fresh-key genesis and every
    // funding name accounts by key).
    if checks::account_id_from_initial_key(&acct.initial_key) != Some(acct.account_id) {
        return Err(Fail::Error(format!("account {label}: its id does not derive from its initial key")));
    }
    Ok(acct)
}

/// Runs `lez_standalone.py` (sandbox off); its output goes to a 0600 log in
/// the deployment's secrets folder, never to stdout.
fn standalone(l: &Layout, bin: &Path, args: &[&str]) -> Result<(), Fail> {
    let log = l.secrets().join("lez_standalone.log");
    let out = Command::new("python3")
        .arg("-I")
        .arg(l.standalone_py())
        .arg("--bin-dir")
        .arg(bin)
        .args(args)
        .output()
        .map_err(|e| Fail::Error(format!("cannot run lez_standalone.py: {e}")))?;
    let mut record = format!("# lez_standalone.py {}\n", args.join(" ")).into_bytes();
    record.extend(&out.stdout);
    record.extend(&out.stderr);
    modes::append_private_file(&log, &record).map_err(|e| Fail::Error(format!("{}: {e}", log.display())))?;
    if !out.status.success() {
        return Err(Fail::Error(format!(
            "lez_standalone.py {} failed ({}); see {}",
            args.first().copied().unwrap_or(""),
            out.status,
            log.display()
        )));
    }
    Ok(())
}

/// Copies `sequencer_service` and `wallet` into `<root>/bin` with
/// `SHA256SUMS` (design 8.1), unless the same files are already there.
fn copy_binaries(src: &Path, root: &Path) -> Result<PathBuf, Fail> {
    let dst = root.join("bin");
    modes::create_private_dir(&dst).map_err(|e| Fail::Error(format!("{}: {e}", dst.display())))?;
    let mut sums = String::new();
    for name in ["sequencer_service", "wallet"] {
        let (from, to) = (src.join(name), dst.join(name));
        let want = sha256_file(&from).map_err(|e| Fail::Error(format!("{}: {e}", from.display())))?;
        if sha256_file(&to).ok().as_deref() != Some(want.as_str()) {
            fs::copy(&from, &to).map_err(|e| Fail::Error(format!("{}: {e}", to.display())))?;
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&to, fs::Permissions::from_mode(0o700)).map_err(|e| Fail::Error(e.to_string()))?;
        }
        sums.push_str(&format!("{want}  {name}\n"));
    }
    modes::write_private_file(&dst.join("SHA256SUMS"), sums.as_bytes()).map_err(|e| Fail::Error(e.to_string()))?;
    Ok(dst)
}

pub fn init(a: &Args) -> Out {
    a.allow(&[
        "--deployment", "--root", "--alpha", "--port", "--kind", "--block-interval", "--bin-dir", "--copy-binaries", "--policy",
        "--app-id", "--genesis-balance", "--relayer-funding",
    ])?;
    let kind = Kind::parse(a.get("--kind").unwrap_or("stagenet"))?;
    let l = layout(a)?;
    l.check_admin_kind(kind)?;
    let port: u16 = positive("--port", a.req("--port")?)?;
    check_kind_port(kind, port)?;
    let policy = a.get("--policy").unwrap_or(default_policy(kind));
    check_policy(kind, policy)?;
    let app_id = a.get("--app-id").unwrap_or(DEFAULT_APP_ID);
    xmr_attest_protocol::statement::check_app_id(app_id.as_bytes()).map_err(|e| Fail::usage(format!("--app-id: {}", e.name())))?;
    let interval = a.get("--block-interval").unwrap_or(default_interval(kind));
    check_interval(interval)?;
    let genesis_balance: u64 = a.get("--genesis-balance").map(|s| positive("--genesis-balance", s)).transpose()?.unwrap_or(GENESIS_BALANCE);
    let relayer_funding: u128 =
        a.get("--relayer-funding").map(|s| positive("--relayer-funding", s)).transpose()?.unwrap_or(RELAYER_FUNDING);
    if relayer_funding >= u128::from(genesis_balance) {
        return Err(Fail::usage("--relayer-funding must be below --genesis-balance"));
    }
    let mut bin = bin_dir(a.get("--bin-dir"));
    for b in ["sequencer_service", "wallet"] {
        if !bin.join(b).is_file() {
            return Err(Fail::usage(format!("{} not found; pass --bin-dir (the in-process build, PROVE=1)", bin.join(b).display())));
        }
    }
    bin = bin.canonicalize().map_err(|e| Fail::Error(e.to_string()))?;
    if l.dep_dir().join(DEPLOYMENT_FILE).exists() || l.secrets().exists() {
        return Err(refusal(
            "AlreadyInitialized",
            format!("{} or {} exists; a deployment is initialized once (stop it and remove both for a fresh chain)", l.dep_dir().display(), l.secrets().display()),
        )
        .into());
    }

    // Folders, all 0700 (7.1).
    for d in [l.root.clone(), l.dep_dir(), l.evidence_dir(), l.root.join("secrets"), l.secrets()] {
        modes::create_private_dir(&d).map_err(|e| Fail::Error(format!("{}: {e}", d.display())))?;
    }
    if a.switch("--copy-binaries") {
        bin = copy_binaries(&bin, &l.root)?;
    }
    let mut sums = BTreeMap::new();
    for b in ["sequencer_service", "wallet"] {
        sums.insert(b.to_owned(), sha256_file(&bin.join(b)).map_err(|e| Fail::Error(e.to_string()))?);
    }

    // Accounts, created inside their wallet homes before the chain exists.
    let (admin_home, relayer_home) = (l.admin_wallet(), l.relayer_wallet());
    for h in [&admin_home, &relayer_home] {
        wallet::write_config(h, port, None).map_err(|e| Fail::Error(format!("{}: {e}", h.display())))?;
    }
    let aw = Wallet::new(bin.join("wallet"), &admin_home, port, None).with_first_run_file(l.first_run_file("admin-wallet"));
    let admin = create_account(&aw, "admin")?;
    let attest_header = create_account(&aw, "attest-header")?;
    let consumer_header = create_account(&aw, "consumer-header")?;
    let rw = Wallet::new(bin.join("wallet"), &relayer_home, port, None).with_first_run_file(l.first_run_file("relayer-wallet"));
    let relayer = create_account(&rw, "relayer")?;

    let info = |acct: &NewAccount, home: Option<&Path>| AccountInfo {
        account_id: ids::to_base58(&acct.account_id),
        initial_key: acct.initial_key.clone(),
        wallet_home: home.map(|h| h.display().to_string()),
    };
    let program = |acct: &NewAccount| ProgramInfo {
        header_account: ids::to_base58(&acct.account_id),
        header_initial_key: Some(acct.initial_key.clone()),
        ..Default::default()
    };
    let mut extra = BTreeMap::new();
    extra.insert("genesis_supply".into(), json!({"initial_key": admin.initial_key, "balance": genesis_balance.to_string()}));
    extra.insert("initialized_at".into(), json!(xmr_lez_client::time::now_utc()));
    if kind == Kind::AppDev {
        extra.insert(APP_DEV_MARKER.into(), json!(true));
    }
    let mut d = Deployment {
        format: DEPLOYMENT_FORMAT.into(),
        name: l.name.clone(),
        kind: kind.stored(),
        port,
        zone_id: None,
        policy: policy.into(),
        app_id: app_id.into(),
        lez_commit: LEZ_COMMIT.into(),
        block_interval: interval.into(),
        sequencer_home: l.sequencer_home().display().to_string(),
        bin_dir: bin.display().to_string(),
        binaries_sha256: sums,
        admin: info(&admin, Some(&admin_home)),
        relayer: info(&relayer, Some(&relayer_home)),
        attest: Some(program(&attest_header)),
        consumer: Some(program(&consumer_header)),
        extra,
    };
    d.save(&l.dep_dir()).map_err(|e| Fail::Error(e.to_string()))?;

    // The sequencer: the fresh-key genesis (8.2), then start.
    let home = l.sequencer_home().display().to_string();
    let setup_args = standalone_setup_args(kind, &home, port, interval, &admin.initial_key, genesis_balance);
    standalone(&l, &bin, &setup_args.iter().map(String::as_str).collect::<Vec<_>>())?;
    standalone(&l, &bin, &["start", "--home", &home])?;

    // From here on a failure leaves a chain that must not be used (the
    // published test accounts may still hold funds, 8.2): init stops its
    // sequencer and says so. The deployment stays marked incomplete, so no
    // command of this tool will use it (`open`).
    let accounts = InitAccounts { admin: &admin, relayer: &relayer, attest_header: &attest_header, consumer_header: &consumer_header };
    match after_start(&l, &bin, &mut d, &accounts, genesis_balance, relayer_funding) {
        Ok(out) => Ok(out),
        Err(f) => {
            let stopped = standalone(&l, &bin, &["stop", "--home", &home]).is_ok();
            let note = format!(
                "init did not complete, so this deployment must not be used; its sequencer {}. Remove {} and {} and run init again",
                if stopped { "was stopped" } else { "could not be stopped: run lez_standalone.py stop --home <its sequencer home>" },
                l.dep_dir().display(),
                l.secrets().display()
            );
            Err(match f {
                Fail::Error(why) => Fail::Error(format!("{why}. {note}")),
                Fail::Sequencer { label, reason } => Fail::Sequencer { label, reason: format!("{reason}. {note}") },
                Fail::Refused(r) => Fail::Refused(checks::Refusal { detail: format!("{}. {note}", r.detail), ..r }),
                Fail::Usage(why) => Fail::Usage(format!("{why}. {note}")),
            })
        }
    }
}

/// The accounts `init` created.
struct InitAccounts<'a> {
    admin: &'a NewAccount,
    relayer: &'a NewAccount,
    attest_header: &'a NewAccount,
    consumer_header: &'a NewAccount,
}

/// `deployment.json`'s marker of a finished `init`; every other command
/// refuses a deployment without it (8.2 step 1: "the deployment is not used").
pub const INIT_MARKER: &str = "init";

pub fn init_complete(d: &Deployment) -> bool {
    d.extra.get(INIT_MARKER).and_then(|v| v.get("complete")).and_then(Value::as_bool) == Some(true)
}

/// `init` after the sequencer started: the zone (8.1), the identity check,
/// the genesis supply, the sweep of the published test accounts, the
/// relayer's funding, and the marker.
fn after_start(
    l: &Layout,
    bin: &Path,
    d: &mut Deployment,
    acc: &InitAccounts,
    genesis_balance: u64,
    relayer_funding: u128,
) -> Result<(Value, i32), Fail> {
    let port = d.port;
    // The zone, pinned in deployment.json and in every wallet config (8.1).
    let zone = Rpc::<HttpTransport>::loopback(port).get_zone_id().map_err(|e| Fail::Error(format!("getZoneId: {e}")))?;
    d.zone_id = Some(ids::to_hex(&zone));
    d.extra.insert(INIT_MARKER.into(), json!({"complete": false, "stage": "started"}));
    d.save(&l.dep_dir()).map_err(|e| Fail::Error(e.to_string()))?;
    for h in [l.admin_wallet(), l.relayer_wallet()] {
        wallet::write_config(&h, port, Some(&zone)).map_err(|e| Fail::Error(format!("{}: {e}", h.display())))?;
    }

    // From here on the identity check holds every step (R1).
    let (c, warnings) = open_any(l)?;
    let admin_balance = c.rpc.get_account_balance(&acc.admin.account_id).map_err(|e| Fail::Error(e.to_string()))?;
    if admin_balance != u128::from(genesis_balance) {
        return Err(Fail::Error(format!("the admin holds {admin_balance}, not the genesis supply {genesis_balance}")));
    }

    // The published test accounts, right after the chain starts (8.2).
    let swept = sweep_published(l, &c, bin)?;
    d.extra.insert("published_test_accounts_sweep".into(), swept.clone());
    d.extra.insert(INIT_MARKER.into(), json!({"complete": false, "stage": "swept"}));
    d.save(&l.dep_dir()).map_err(|e| Fail::Error(e.to_string()))?;

    // The relayer, funded by its initial key (7.2).
    let (c, _) = open_any(l)?;
    let funded = fund_account(&c, &acc.relayer.initial_key, relayer_funding)?;
    let status = funded.0.outcome.exit_status();
    if status != 0 {
        return Err(Fail::Error(format!(
            "funding the relayer ended {}: {}",
            funded.0.outcome.stage.as_str(),
            funded.1
        )));
    }
    let admin_after = c.rpc.get_account_balance(&acc.admin.account_id).map_err(|e| Fail::Error(e.to_string()))?;
    d.extra.insert(
        "relayer_funding".into(),
        json!({"amount": relayer_funding.to_string(), "tx": funded.1["outcome"]["tx"], "block": funded.1["outcome"]["block"],
               "balance_after": funded.1["balance_after"]}),
    );
    d.extra.insert(INIT_MARKER.into(), json!({"complete": true, "at": xmr_lez_client::time::now_utc()}));
    d.save(&l.dep_dir()).map_err(|e| Fail::Error(e.to_string()))?;
    let home = l.sequencer_home().display().to_string();
    let out = json!({
        "deployment": l.name,
        "kind": Kind::of(d).map(Kind::name).unwrap_or(kind_name(d.kind)),
        "stage": "applied",
        "init_complete": true,
        "deployment_dir": l.dep_dir().display().to_string(),
        "secrets_dir": l.secrets().display().to_string(),
        "port": port.to_string(),
        "zone_id": ids::to_hex(&zone),
        "policy": d.policy,
        "app_id": d.app_id,
        "block_interval": d.block_interval,
        "sequencer": c.summary(),
        "accounts": {
            "admin": {"account_id": d.admin.account_id, "initial_key": d.admin.initial_key},
            "relayer": {"account_id": d.relayer.account_id, "initial_key": d.relayer.initial_key},
            "attest_header": ids::to_base58(&acc.attest_header.account_id),
            "consumer_header": ids::to_base58(&acc.consumer_header.account_id),
        },
        "genesis_supply": {"to": d.admin.account_id, "balance": genesis_balance.to_string()},
        "published_test_accounts_sweep": swept,
        "fund_relayer": funded.1,
        "admin_balance": admin_after.to_string(),
        "binaries_sha256": d.binaries_sha256,
        "mode_warnings": warnings,
        "note": format!("the sequencer runs; stop it with lez_standalone.py stop --home {home}"),
    });
    Ok((out, 0))
}

/// The sweep of 8.2 step 1 in a temporary wallet home under the
/// deployment's secrets folder, deleted whatever happens.
fn sweep_published(l: &Layout, c: &Connection<HttpTransport>, bin: &Path) -> Result<Value, Fail> {
    let home = l.secrets().join("sweep-wallet");
    let first_run = l.secrets().join("sweep-wallet.first-run.txt");
    let zone = c.deployment.zone().ok_or_else(|| Fail::Error("deployment.json has no zone".into()))?;
    let admin = c.deployment.admin.id().ok_or_else(|| Fail::Error("deployment.json: bad admin id".into()))?;
    let remove = || {
        let _ = fs::remove_dir_all(&home);
        let _ = fs::remove_file(&first_run);
        !home.exists() && !first_run.exists()
    };
    remove();
    let result = (|| -> Result<Vec<sweep::AccountSweep>, String> {
        modes::create_private_dir(&home).map_err(|e| format!("{}: {e}", home.display()))?;
        wallet::write_config(&home, c.deployment.port, Some(&zone)).map_err(|e| format!("{}: {e}", home.display()))?;
        let w = Wallet::new(bin.join("wallet"), &home, c.deployment.port, Some(zone)).with_first_run_file(&first_run);
        let log = c.tx_log();
        let recheck = || c.recheck();
        let env =
            SubmitEnv { rpc: &c.rpc, wallet: &w, log: &log, poll: PollPolicy::default(), sleep: &run::sleep, identity: &recheck };
        sweep::sweep_all(&env, &admin)
    })();
    // The temporary home holds the imported secrets and its own seed: it
    // goes whatever happened (7.1).
    let deleted = remove();
    if !deleted {
        return Err(Fail::Error(format!(
            "the temporary wallet home {} or {} could not be deleted; delete both",
            home.display(),
            first_run.display()
        )));
    }
    let sweeps = result.map_err(|e| Fail::Error(format!("the sweep of LEZ's published test accounts did not complete: {e}")))?;
    Ok(sweep::record(&sweeps, deleted))
}

/// A transfer from the admin to the account with `initial_key` (7.2), read
/// back as its balance growing by `amount`.
pub fn fund_account(c: &Connection<HttpTransport>, initial_key: &str, amount: u128) -> Result<(run::Done, Value), Fail> {
    if !checks::is_initial_key(initial_key) {
        return Err(Fail::usage("--initial-key: expected 00 and 64 lowercase hex digits"));
    }
    let recipient = checks::account_id_from_initial_key(initial_key).ok_or_else(|| Fail::usage("--initial-key: not a key"))?;
    let admin = c.deployment.admin.id().ok_or_else(|| Fail::Error("deployment.json: bad admin id".into()))?;
    if recipient == admin {
        return Err(Fail::usage("--initial-key names the admin itself"));
    }
    let before = c.rpc.get_account_balance(&recipient).map_err(|e| Fail::Error(e.to_string()))?;
    let target = before.saturating_add(amount);
    // The recipient's id, not its key: a transfer to an account that exists
    // already carries no key evidence (measured on the smoke chain: the
    // first funding's 621 bytes hold the key, a later 554-byte one only the id).
    let needle = recipient.to_vec();
    let req = Request { plan: Plan::fund(admin, initial_key, amount), needle, reason: None, precheck: false };
    let holds = || Ok(c.rpc.get_account_balance(&recipient)? >= target);
    let resume_holds = || Ok(c.rpc.get_account_balance(&recipient)? >= amount);
    let w = admin_wallet(c)?;
    let done = run::execute(&c.rpc, &c.tx_log(), &w, &req, &holds, &resume_holds, PollPolicy::default(), &|| c.recheck())?;
    let after = c.rpc.get_account_balance(&recipient).map_err(|e| Fail::Error(e.to_string()))?;
    let v = json!({
        "outcome": run::done_json(&done),
        "recipient": ids::to_base58(&recipient),
        "amount": amount.to_string(),
        "balance_before": before.to_string(),
        "balance_after": after.to_string(),
    });
    Ok((done, v))
}

pub fn fund(a: &Args) -> Out {
    a.allow(&["--deployment", "--root", "--alpha", "--initial-key", "--amount"])?;
    let l = layout(a)?;
    let amount: u128 = positive("--amount", a.req("--amount")?)?;
    let key = a.req("--initial-key")?;
    let (c, warnings) = open(&l)?;
    let (done, mut v) = fund_account(&c, key, amount)?;
    v["deployment"] = json!(l.name);
    v["stage"] = json!(done.outcome.stage.as_str());
    v["mode_warnings"] = json!(warnings);
    Ok((v, done.outcome.exit_status()))
}

// ---------------------------------------------------------------------------
// build-programs

const PROGRAMS: [(&str, &str); 2] = [("xmr_attest", "attest"), ("xmr_consumer", "consumer")];

fn program_mut<'a>(d: &'a mut Deployment, which: &str) -> Result<&'a mut ProgramInfo, Fail> {
    let p = if which == "attest" { d.attest.as_mut() } else { d.consumer.as_mut() };
    p.ok_or_else(|| Fail::Error(format!("deployment.json has no {which} program; run init")))
}

pub fn build_programs(a: &Args) -> Out {
    a.allow(&["--deployment", "--root", "--alpha", "--build-root"])?;
    let l = layout(a)?;
    let mut d = Deployment::load(&l.dep_dir()).map_err(|e| Fail::Error(e.to_string()))?;
    l.check_deployment(&d)?;
    crate::require_init(&d)?;
    let attest = d.attest.as_ref().map(|p| p.header_account.clone()).ok_or_else(|| Fail::Error("no attest header; run init".into()))?;
    let out_dir = l.programs_dir();
    modes::create_private_dir(&out_dir).map_err(|e| Fail::Error(e.to_string()))?;
    let json_path = out_dir.join("programs.json");
    let mut cmd = Command::new("/bin/sh");
    cmd.arg(l.build_sh())
        .arg(&json_path)
        .env("XMR_LEZ_ADMIN", &d.admin.account_id)
        .env("XMR_LEZ_ATTEST_PROGRAM", &attest)
        .env("XMR_LEZ_POLICY", &d.policy)
        .env("XMR_LEZ_OUT_DIR", &out_dir)
        .env("CARGO_HOME", l.alpha.join(".cargo-home"));
    // The default build root is this deployment's own (review-programs M-1):
    // a build root shared with another deployment's build could swap the
    // binaries. build.sh also locks it and checks the binaries' parameters.
    let build_root = build_root(a.get("--build-root"), &d.admin.account_id)?;
    cmd.env("XMR_LEZ_BUILD_ROOT", &build_root);
    let out = cmd.output().map_err(|e| Fail::Error(format!("cannot run build.sh: {e}")))?;
    modes::create_private_dir(&l.evidence_dir()).map_err(|e| Fail::Error(e.to_string()))?;
    let log = l.evidence_dir().join("build-programs.log");
    let mut record = out.stdout.clone();
    record.extend(&out.stderr);
    modes::write_private_file(&log, &record).map_err(|e| Fail::Error(e.to_string()))?;
    if !out.status.success() {
        return Err(Fail::Error(format!("build.sh failed ({}); see {}", out.status, log.display())));
    }
    let built: Value = serde_json::from_slice(&fs::read(&json_path).map_err(|e| Fail::Error(e.to_string()))?)
        .map_err(|e| Fail::Error(format!("{}: {e}", json_path.display())))?;
    if built["admin"]["base58"] != json!(d.admin.account_id)
        || built["attest_program"]["base58"] != json!(attest)
        || built["policy"] != json!(d.policy)
    {
        return Err(Fail::Error("programs.json does not carry this deployment's admin, attest program and policy".into()));
    }
    let mark = params_mark(&built)?;
    let mut programs = json!({"programs_json": json_path.display().to_string(), "log": log.display().to_string(),
                              "build_root": build_root.display().to_string()});
    for (bin, which) in PROGRAMS {
        let rec = &built["programs"][bin];
        let image = rec["image_id"].as_str().filter(|s| s.len() == 64).ok_or_else(|| Fail::Error(format!("{bin}: no image id")))?;
        let path = PathBuf::from(rec["bin"].as_str().unwrap_or(""));
        let sha = sha256_file(&path).map_err(|e| Fail::Error(format!("{}: {e}", path.display())))?;
        if rec["bin_sha256"] != json!(sha) {
            return Err(Fail::Error(format!("{bin}: the .bin's sha256 differs from programs.json")));
        }
        let bytes = fs::read(&path).map_err(|e| Fail::Error(e.to_string()))?;
        if !run::contains(&bytes, &mark) {
            return Err(Fail::Error(format!(
                "{bin}: the .bin does not carry this deployment's admin, attest program and policy (review-programs M-1); build again"
            )));
        }
        let ulen = checks::user_elf_len(&bytes).ok_or_else(|| Fail::Error(format!("{bin}: not a ProgramBinary")))?;
        let segments = checks::segment_count(ulen);
        if !(1..=checks::MAX_SEGMENTS).contains(&segments) || rec["segments"] != json!(segments) {
            return Err(Fail::Error(format!("{bin}: {segments} segments (programs.json {}; the loader allows 1 to 20)", rec["segments"])));
        }
        let p = program_mut(&mut d, which)?;
        if p.header_readback.is_some() && p.image_id.as_deref() != Some(image) {
            return Err(refusal("AlreadyDeployed", format!("{which} is deployed with image {:?}; this build gives {image}: a new program needs a new deployment (8.3)", p.image_id)).into());
        }
        p.image_id = Some(image.to_owned());
        p.bin_sha256 = Some(sha.clone());
        programs[which] = json!({
            "image_id": image, "bin": path.display().to_string(), "bin_sha256": sha,
            "user_elf_bytes": ulen.to_string(), "segments": segments,
        });
    }
    d.extra.insert("programs_build".into(), programs.clone());
    d.save(&l.dep_dir()).map_err(|e| Fail::Error(e.to_string()))?;
    Ok((json!({"deployment": l.name, "stage": "applied", "programs": programs, "policy": d.policy,
               "admin": d.admin.account_id, "attest_program": attest}), 0))
}

/// `--build-root` when given (the app passes `$TMPDIR/xmr-pilot-build-<instance>/src`,
/// spec/APP-v1-alpha.md 4), else [`default_build_root`].
pub fn build_root(flag: Option<&str>, admin_b58: &str) -> Result<PathBuf, Fail> {
    match flag {
        // fix-pilot (review-tools L6): never relative to wherever the tool
        // was started.
        Some(r) if !Path::new(r).is_absolute() => Err(Fail::usage(format!("--build-root {r}: must be an absolute path"))),
        Some(r) => Ok(PathBuf::from(r)),
        None => Ok(default_build_root(admin_b58)),
    }
}

/// `$TMPDIR/xmr-lez-programs-<admin>/src`: one build root per deployment,
/// since the admin account is new on every deployment.
pub fn default_build_root(admin_b58: &str) -> PathBuf {
    std::env::temp_dir().join(format!("xmr-lez-programs-{admin_b58}")).join("src")
}

/// The parameter mark the guests carry (guest/build.rs `MARK`), from the
/// build record's admin, attest program and policy.
pub fn params_mark(built: &Value) -> Result<Vec<u8>, Fail> {
    let id = |k: &str| {
        built[k]["hex"].as_str().and_then(ids::bytes32_from_hex).ok_or_else(|| Fail::Error(format!("programs.json: bad {k}")))
    };
    let policy = match built["policy"].as_str() {
        Some("stage-a") => b'S',
        Some("development") => b'D',
        _ => return Err(Fail::Error("programs.json: bad policy".into())),
    };
    let mut mark = b"XMR-LEZ-PARAMS/1".to_vec();
    mark.extend_from_slice(&id("admin")?);
    mark.extend_from_slice(&id("attest_program")?);
    mark.push(policy);
    Ok(mark)
}

// ---------------------------------------------------------------------------
// deploy

/// Waits for `hash` to be in a block and returns (block, receipt success).
fn included(rpc: &Rpc<HttpTransport>, hash: &[u8; 32]) -> Result<(u64, bool, Value), Fail> {
    for _ in 0..180 {
        if let Some((_, block)) = rpc.get_transaction(hash).map_err(|e| Fail::Error(e.to_string()))? {
            for _ in 0..10 {
                if let Some(r) = rpc.get_transaction_receipt(hash).map_err(|e| Fail::Error(e.to_string()))? {
                    let fee = serde_json::to_value(xmr_lez_client::files::LoggedFee::from(&r.fee)).unwrap_or(Value::Null);
                    return Ok((block, r.success, fee));
                }
                run::sleep(Duration::from_secs(1));
            }
            return Err(Fail::Error(format!("{} is in block {block} but has no receipt", ids::to_hex(hash))));
        }
        run::sleep(Duration::from_secs(1));
    }
    Err(Fail::Error(format!("{} was not included", ids::to_hex(hash))))
}

pub fn deploy(a: &Args) -> Out {
    a.allow(&["--deployment", "--root", "--alpha", "--immutable"])?;
    let l = layout(a)?;
    let (c, warnings) = open(&l)?;
    let immutable = a.switch("--immutable");
    if c.deployment.kind == DeploymentKind::Stagenet && !immutable {
        return Err(refusal("ImmutableRequired", "a stagenet deployment deploys both programs with --immutable (2.5)").into());
    }
    let build = c.deployment.extra.get("programs_build").cloned().ok_or_else(|| Fail::from(refusal("NotBuilt", "run build-programs first")))?;
    let built: Value = serde_json::from_slice(&fs::read(build["programs_json"].as_str().unwrap_or("")).map_err(|e| Fail::Error(e.to_string()))?)
        .map_err(|e| Fail::Error(e.to_string()))?;
    let attest_id = c.deployment.attest.as_ref().map(|p| p.header_account.clone()).unwrap_or_default();
    if built["attest_program"]["base58"] != json!(attest_id) {
        return Err(Fail::Error("C was built for another P header id; run build-programs again".into()));
    }
    let admin = c.deployment.admin.id().ok_or_else(|| Fail::Error("bad admin id".into()))?;
    let w = admin_wallet(&c)?;
    let reader = c.reader().ok_or_else(|| Fail::Error("deployment.json lacks program ids".into()))?;
    let mut d = c.deployment.clone();
    let mut report = json!({});
    let mut sent = false;
    for (bin, which) in PROGRAMS {
        let p = program_mut(&mut d, which)?.clone();
        let header = p.id().ok_or_else(|| Fail::Error(format!("{which}: bad header id")))?;
        let image = p.image_id.clone().ok_or_else(|| Fail::from(refusal("NotBuilt", "run build-programs first")))?;
        let check_header = |h: &xmr_lez_client::readback::LoaderHeader| -> Result<(), Fail> {
            if h.image_id_hex() != image || h.immutable != immutable {
                return Err(refusal(
                    "HeaderMismatch",
                    format!("{which}'s header reads image {} immutable {}; expected {image} immutable {immutable}", h.image_id_hex(), h.immutable),
                )
                .into());
            }
            Ok(())
        };
        let mut entry = json!({"header_account": p.header_account});
        let existing = reader.header(&header).map_err(|e| Fail::Error(e.to_string()))?;
        if let Some(h) = existing {
            check_header(&h)?;
            entry["deploy"] = json!("already deployed; nothing sent");
        } else {
            let path = PathBuf::from(build[which]["bin"].as_str().unwrap_or(""));
            let bytes = fs::read(&path).map_err(|e| Fail::Error(format!("{}: {e}", path.display())))?;
            if p.bin_sha256.as_deref() != Some(sha256_file(&path).map_err(|e| Fail::Error(e.to_string()))?.as_str()) {
                return Err(Fail::Error(format!("{}: sha256 differs from the build record", path.display())));
            }
            let n = checks::user_elf_len(&bytes).map(checks::segment_count).ok_or_else(|| Fail::Error(format!("{bin}: not a ProgramBinary")))?;
            if !(1..=checks::MAX_SEGMENTS).contains(&n) {
                return Err(Fail::Error(format!("{bin}: {n} segments; the loader allows 1 to 20")));
            }
            // A fresh set of exactly n segment accounts for every attempt (8.2 step 3).
            let attempt = d.extra.get("deploy_attempts").and_then(|v| v[which].as_u64()).unwrap_or(0) + 1;
            let mut attempts = d.extra.get("deploy_attempts").cloned().unwrap_or_else(|| json!({}));
            attempts[which] = json!(attempt);
            d.extra.insert("deploy_attempts".into(), attempts);
            let mut segs = Vec::new();
            for i in 0..n {
                segs.push(create_account(&w, &format!("{which}-seg-{attempt}-{i}"))?.account_id);
            }
            program_mut(&mut d, which)?.segments = segs.iter().map(|s| ids::to_base58(s)).collect();
            d.save(&l.dep_dir()).map_err(|e| Fail::Error(e.to_string()))?;
            sent = true;
            let out = w
                .run(&wallet::deploy_args(&path, &header, &segs, immutable, &admin), Purpose::Transact)
                .map_err(|e| Fail::Error(e.to_string()))?;
            let hashes = wallet::parse_tx_hashes(&out.stdout);
            let mut txs = Vec::new();
            let mut all_ok = true;
            for h in &hashes {
                let (block, success, fee) = included(&c.rpc, h)?;
                all_ok &= success;
                txs.push(json!({"tx": ids::to_hex(h), "block": block.to_string(), "success": success, "fee": fee}));
            }
            entry["transactions"] = json!(txs);
            entry["segments"] = json!(program_mut(&mut d, which)?.segments);
            let printed = wallet::parse_deployed_header(&out.stdout);
            if printed != Some(header) || !all_ok || hashes.len() != n + 1 {
                d.save(&l.dep_dir()).map_err(|e| Fail::Error(e.to_string()))?;
                return Err(Fail::Error(format!(
                    "deploying {which} failed part-way (header printed: {}, {} of {} transactions, all successful: {all_ok}); the next deploy uses a fresh set of {n} segment accounts",
                    printed.is_some(),
                    hashes.len(),
                    n + 1
                )));
            }
        }
        // The readback of 2.5: immutable and the recorded image id.
        let height = c.rpc.get_last_block_id().map_err(|e| Fail::Error(e.to_string()))?;
        let h = reader
            .header(&header)
            .map_err(|e| Fail::Error(e.to_string()))?
            .ok_or_else(|| Fail::Error(format!("{which}: no header at the loader after deploying")))?;
        check_header(&h)?;
        let segs = &program_mut(&mut d, which)?.segments;
        if let Some(first) = segs.first() {
            if *first != ids::to_base58(&h.program_first_segment) {
                return Err(Fail::Error(format!("{which}: the header's first segment is not the recorded one")));
            }
        }
        // 8.1 again before the readback is recorded (review-tools H2): it
        // counts only from the sequencer that passed at the start.
        c.recheck().map_err(|reason| Fail::Sequencer { label: "unknown".into(), reason })?;
        program_mut(&mut d, which)?.header_readback = Some(HeaderReadback {
            image_id: h.image_id_hex(),
            program_first_segment: ids::to_base58(&h.program_first_segment),
            immutable: h.immutable,
            read_at_height: height.to_string(),
        });
        d.save(&l.dep_dir()).map_err(|e| Fail::Error(e.to_string()))?;
        entry["header"] = crate::rjson::header(&h);
        entry["read_at_height"] = json!(height.to_string());
        report[which] = entry;
    }
    let stage = if sent { "applied" } else { "already_applied" };
    Ok((json!({"deployment": l.name, "stage": stage, "immutable": immutable, "programs": report, "mode_warnings": warnings}), 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deployment(init: Option<Value>) -> Deployment {
        let mut v = json!({
            "format": DEPLOYMENT_FORMAT, "name": "t", "kind": "throwaway", "port": 18856,
            "zone_id": "ab".repeat(32), "policy": "stage-a", "app_id": DEFAULT_APP_ID, "lez_commit": LEZ_COMMIT,
            "block_interval": "2s", "sequencer_home": "/tmp/x/sequencer", "bin_dir": "/tmp/x/bin",
            "admin": {"account_id": ids::to_base58(&[0xAD; 32]), "initial_key": format!("00{}", "11".repeat(32))},
            "relayer": {"account_id": ids::to_base58(&[0xBE; 32]), "initial_key": format!("00{}", "22".repeat(32))},
        });
        if let Some(i) = init {
            v[INIT_MARKER] = i;
        }
        serde_json::from_value(v).expect("a deployment")
    }

    #[test]
    fn only_a_complete_init_is_used() {
        assert!(init_complete(&deployment(Some(json!({"complete": true, "at": "t"})))));
        assert!(crate::require_init(&deployment(Some(json!({"complete": true})))).is_ok());
        for marker in [None, Some(json!({"complete": false, "stage": "swept"})), Some(json!({"complete": "true"})), Some(json!(true))] {
            let d = deployment(marker.clone());
            assert!(!init_complete(&d), "{marker:?}");
            match crate::require_init(&d) {
                Err(Fail::Refused(r)) => assert_eq!(r.name, "InitIncomplete"),
                other => panic!("{marker:?}: {other:?}"),
            }
        }
    }

    #[test]
    fn numbers_and_intervals() {
        assert_eq!(positive::<u64>("--amount", "250000000000").ok(), Some(250_000_000_000));
        for bad in ["0", "", "01", "-1", "+1", "1_000", " 1", "1e3"] {
            assert!(positive::<u64>("--amount", bad).is_err(), "{bad:?}");
        }
        assert!(positive::<u16>("--port", "70000").is_err());
        assert!(check_interval("2s").is_ok() && check_interval("15s").is_ok() && check_interval("500ms").is_ok());
        for bad in ["", "s", "2", "2 s", "-2s", "2m"] {
            assert!(check_interval(bad).is_err(), "{bad:?}");
        }
        for (k, n) in [("stagenet", DeploymentKind::Stagenet), ("dev", DeploymentKind::Dev), ("throwaway", DeploymentKind::Throwaway)] {
            assert_eq!(parse_kind(k).ok(), Some(n));
            assert_eq!(kind_name(n), k);
        }
        assert!(parse_kind("mainnet").is_err());
    }

    /// review-programs M-1: the mark the guests must carry, and one build
    /// root per deployment by default.
    #[test]
    fn params_mark_and_default_build_root() {
        let built = json!({
            "admin": {"hex": "ad".repeat(32)}, "attest_program": {"hex": "a1".repeat(32)}, "policy": "development",
        });
        let mark = params_mark(&built).unwrap();
        assert_eq!(mark.len(), 16 + 32 + 32 + 1);
        assert!(mark.starts_with(b"XMR-LEZ-PARAMS/1"));
        assert_eq!(&mark[16..48], &[0xad; 32]);
        assert_eq!(&mark[48..80], &[0xa1; 32]);
        assert_eq!(mark[80], b'D');
        let mut stage_a = built.clone();
        stage_a["policy"] = json!("stage-a");
        assert_eq!(params_mark(&stage_a).unwrap()[80], b'S');
        stage_a["policy"] = json!("other");
        assert!(params_mark(&stage_a).is_err());
        let (a, b) = (default_build_root("Admin1"), default_build_root("Admin2"));
        assert_ne!(a, b);
        assert!(a.ends_with("xmr-lez-programs-Admin1/src"));
    }

    fn args(v: &[&str]) -> Args {
        Args::parse(&v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()).unwrap()
    }

    /// spec/APP-v1-alpha.md 9 (a): app-dev takes only the development policy;
    /// the other kinds as before.
    #[test]
    fn app_dev_policy_interval_and_setup_arguments() {
        assert_eq!(default_policy(Kind::AppDev), "development");
        assert!(check_policy(Kind::AppDev, "development").is_ok());
        assert!(check_policy(Kind::AppDev, "stage-a").is_err());
        assert!(check_policy(Kind::AppDev, "other").is_err());
        assert_eq!(default_interval(Kind::AppDev), "2s");
        // Unchanged: stagenet stage-a only, dev development only, throwaway either.
        assert!(check_policy(Kind::Stagenet, "stage-a").is_ok() && check_policy(Kind::Stagenet, "development").is_err());
        assert!(check_policy(Kind::Dev, "development").is_ok() && check_policy(Kind::Dev, "stage-a").is_err());
        assert!(check_policy(Kind::Throwaway, "stage-a").is_ok() && check_policy(Kind::Throwaway, "development").is_ok());
        assert_eq!((default_policy(Kind::Stagenet), default_policy(Kind::Dev), default_policy(Kind::Throwaway)), ("stage-a", "development", "stage-a"));
        assert_eq!((default_interval(Kind::Stagenet), default_interval(Kind::Dev), default_interval(Kind::Throwaway)), ("15s", "15s", "2s"));

        // init passes --app-dev to lez_standalone.py setup for app-dev only (T01).
        let key = format!("00{}", "11".repeat(32));
        let home = "/tmp/x/app dev/lez/secrets/dev/sequencer";
        let v = standalone_setup_args(Kind::AppDev, home, 19140, "2s", &key, GENESIS_BALANCE);
        assert_eq!(
            v,
            ["setup", "--home", home, "--port", "19140", "--block-interval", "2s", "--genesis-key", &key, "--genesis-balance", "30000000000000", "--app-dev"]
        );
        for k in [Kind::Stagenet, Kind::Dev, Kind::Throwaway] {
            let v = standalone_setup_args(k, "/h", 18856, "2s", &key, 5);
            assert!(!v.iter().any(|a| a == "--app-dev"), "{k:?}");
            assert_eq!(v, ["setup", "--home", "/h", "--port", "18856", "--block-interval", "2s", "--genesis-key", &key, "--genesis-balance", "5"]);
        }
    }

    /// init refuses an app-dev deployment's bad root, policy and ports
    /// before it creates anything (no chain, no wallet).
    #[test]
    fn init_refuses_app_dev_misuse_before_creating_anything() {
        let tmp = std::env::temp_dir().join(format!("xmr-admin-init-appdev-{}", std::process::id()));
        let root = tmp.join("lez");
        let r = root.to_str().unwrap();
        let usage = |v: &[&str]| match init(&args(v)) {
            Err(Fail::Usage(why)) => why,
            other => panic!("{v:?}: {other:?}"),
        };
        assert!(usage(&["init", "--deployment", "dev", "--kind", "app-dev", "--port", "19140"]).contains("needs --root"));
        assert!(usage(&["init", "--deployment", "dev", "--kind", "app-dev", "--root", "rel/lez", "--port", "19140"]).contains("absolute"));
        let why = usage(&["init", "--deployment", "dev", "--kind", "app-dev", "--root", r, "--port", "18840"]);
        assert!(why.contains("kept for the real LEZ deployments"), "{why}");
        let why = usage(&["init", "--deployment", "dev", "--kind", "app-dev", "--root", r, "--port", "18850"]);
        assert!(why.contains("outside 18800-18899"), "{why}");
        let why = usage(&["init", "--deployment", "dev", "--kind", "app-dev", "--root", r, "--port", "19140", "--policy", "stage-a"]);
        assert!(why.contains("does not fit kind app-dev"), "{why}");
        // Kind dev still refuses --root, and app-dev ports.
        assert!(usage(&["init", "--deployment", "dev", "--kind", "dev", "--root", r, "--port", "18844"]).contains("--root is for throwaway and app-dev"));
        let missing_bin = usage(&["init", "--deployment", "dev", "--kind", "app-dev", "--root", r, "--port", "19140", "--bin-dir", tmp.join("no-bin").to_str().unwrap()]);
        assert!(missing_bin.contains("not found"), "{missing_bin}");
        assert!(!root.join("dev").exists() && !root.join("secrets").exists(), "nothing of the deployment was created");
        std::fs::remove_dir_all(&tmp).unwrap();
    }

    /// build-programs runs build.sh with XMR_LEZ_BUILD_ROOT = --build-root
    /// (the app's `$TMPDIR/xmr-pilot-build-<instance>/src`), else this
    /// deployment's default; checked with a stand-in build.sh in a scratch
    /// alpha folder, on an app-dev deployment.
    #[test]
    fn build_programs_honours_build_root() {
        let admin = ids::to_base58(&[0xAD; 32]);
        assert_eq!(build_root(Some("/tmp/b/src"), &admin).unwrap(), PathBuf::from("/tmp/b/src"));
        assert_eq!(build_root(None, &admin).unwrap(), default_build_root(&admin));
        // fix-pilot, review-tools L6: a relative build root is refused.
        assert!(build_root(Some("b/src"), &admin).is_err());

        let tmp = std::env::temp_dir().join(format!("xmr-admin-build-root-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let alpha = tmp.join("alpha");
        fs::create_dir_all(alpha.join("lez/programs")).unwrap();
        fs::create_dir_all(alpha.join("run")).unwrap();
        let record = tmp.join("env.txt");
        fs::write(
            alpha.join("lez/programs/build.sh"),
            format!(
                "printf '%s\\n%s\\n%s\\n' \"$XMR_LEZ_BUILD_ROOT\" \"$XMR_LEZ_POLICY\" \"$XMR_LEZ_OUT_DIR\" > '{}'\necho stand-in build.sh; exit 7\n",
                record.display()
            ),
        )
        .unwrap();
        let root = tmp.join("data dir").join("dev").join("lez");
        let mut d = deployment(Some(json!({"complete": true, "at": "t"})));
        d.name = "dev".into();
        d.kind = DeploymentKind::Dev;
        d.policy = "development".into();
        d.port = 19140;
        d.extra.insert(APP_DEV_MARKER.into(), json!(true));
        d.attest = Some(ProgramInfo { header_account: ids::to_base58(&[0xA1; 32]), ..Default::default() });
        let (alpha_s, root_s) = (alpha.to_str().unwrap().to_owned(), root.to_str().unwrap().to_owned());
        let l = Layout::new(alpha.canonicalize().unwrap(), Some(&root_s), "dev").unwrap();
        d.sequencer_home = l.sequencer_home().display().to_string();
        modes::create_private_dir(&l.dep_dir()).unwrap();
        d.save(&l.dep_dir()).unwrap();

        let wanted = tmp.join("xmr-pilot-build-7").join("src");
        let run_with = |extra: &[&str]| {
            let mut v = vec!["build-programs", "--deployment", "dev", "--alpha", &alpha_s, "--root", &root_s];
            v.extend(extra);
            match build_programs(&args(&v)) {
                Err(Fail::Error(why)) => assert!(why.contains("build.sh failed"), "{why}"),
                other => panic!("{other:?}"),
            }
            let lines: Vec<String> = fs::read_to_string(&record).unwrap().lines().map(str::to_owned).collect();
            fs::remove_file(&record).unwrap();
            lines
        };
        let lines = run_with(&["--build-root", wanted.to_str().unwrap()]);
        assert_eq!(lines[0], wanted.display().to_string());
        assert_eq!(lines[1], "development");
        assert_eq!(lines[2], l.programs_dir().display().to_string());
        assert!(fs::read_to_string(l.evidence_dir().join("build-programs.log")).unwrap().contains("stand-in build.sh"));
        let lines = run_with(&[]);
        assert_eq!(lines[0], default_build_root(&d.admin.account_id).display().to_string());
        // The same deployment without --root is refused (it is app-dev).
        assert!(build_programs(&args(&["build-programs", "--deployment", "dev", "--alpha", &alpha_s])).is_err());
        fs::remove_dir_all(&tmp).unwrap();
    }
}

#[cfg(test)]
mod build_sh_tests {
    //! fix-pilot: `lez/programs/build.sh`'s checks of the build root, run
    //! up to the toolchain check (an empty `HOME` stops it there, before
    //! anything is copied or built).
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    fn alpha() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xmr-fix-buildsh-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        d
    }

    fn build_sh(dir: &Path, root: &str, path: &str) -> (i32, String) {
        std::fs::create_dir_all(dir.join("home")).unwrap();
        let out = Command::new("/bin/sh")
            .arg(alpha().join("lez/programs/build.sh"))
            .env_clear()
            .env("PATH", path)
            .env("HOME", dir.join("home"))
            .env("TMPDIR", dir)
            .env("CARGO_HOME", alpha().join(".cargo-home"))
            .env("XMR_LEZ_ADMIN", "x")
            .env("XMR_LEZ_ATTEST_PROGRAM", "y")
            .env("XMR_LEZ_POLICY", "development")
            .env("XMR_LEZ_BUILD_ROOT", root)
            .output()
            .unwrap();
        (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr).into_owned())
    }

    /// E2 Finding 1: a GNU `stat` first on `PATH` (as under the dev
    /// launcher) no longer refuses a good build root.
    #[test]
    fn a_gnu_stat_first_on_path_passes_the_owner_check() {
        let dir = scratch("gnu");
        let gnubin = dir.join("gnubin");
        std::fs::create_dir_all(&gnubin).unwrap();
        // GNU stat reads -f as --file-system and "%u" as a file name.
        let stat = gnubin.join("stat");
        std::fs::write(&stat, "#!/bin/sh\necho \"stat: cannot read file system information for '$2': No such file or directory\" >&2\nexit 1\n").unwrap();
        std::fs::set_permissions(&stat, std::fs::Permissions::from_mode(0o755)).unwrap();
        let root = dir.join("base/src");
        let path = format!("{}:/usr/bin:/bin", gnubin.display());
        let (code, err) = build_sh(&dir, root.to_str().unwrap(), &path);
        assert!(!err.contains("refusing the build root") && !err.contains("cannot read file system"), "{err}");
        // It got past the owner check and the lock, to the toolchain check.
        assert_eq!(code, 1, "{err}");
        assert!(err.contains("build.sh: missing"), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// review-tools L6: a build root inside alpha is refused before anything
    /// is created, and a relative or `..` root is refused.
    #[test]
    fn a_bad_build_root_is_refused_before_it_is_created() {
        let dir = scratch("l6");
        let probe = alpha().join(format!(".fix-pilot-l6-probe-{}", std::process::id()));
        let root = probe.join("src");
        let (code, err) = build_sh(&dir, root.to_str().unwrap(), "/usr/bin:/bin");
        let created = probe.exists();
        let _ = std::fs::remove_dir_all(&probe);
        assert_eq!(code, 2, "{err}");
        assert!(err.contains("it is inside"), "{err}");
        assert!(!created, "build.sh created {} before refusing it", probe.display());
        for bad in ["relative/src", &format!("{}/a/../src", dir.display())] {
            let (code, err) = build_sh(&dir, bad, "/usr/bin:/bin");
            assert_eq!(code, 2, "{bad}: {err}");
            assert!(err.contains("absolute path") || err.contains("must not contain .."), "{bad}: {err}");
        }
        assert!(!dir.join("a").exists() && !dir.join("relative").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
