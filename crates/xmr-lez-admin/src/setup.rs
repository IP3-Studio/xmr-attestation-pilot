//! `init`, `install-programs`, `deploy` and `fund` (design 7.6, 8.2;
//! phase G design 2.3: ABI v2 only, prebuilt guests, immutable deploys).
//!
//! `init` sets up, starts and (after a failure) stops the sequencer through
//! the Rust standalone module `xmr-lez-standalone` (phase G design 3.6,
//! D11): no `python3`, and nothing read from the alpha folder.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use xmr_lez_standalone::{home as lez_home, run as lez_run};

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
use crate::expected_images::{self, ExpectedImage};
use crate::layout::{check_kind_port, Kind, Layout};
use crate::run::{self, Request};
use crate::sweep;
use crate::{admin_wallet, layout, open, open_any, Fail, Out};

pub const LEZ_COMMIT: &str = "347821138182b9daf09b5a8472ef003d959f51b2";
/// 3 × 10^13, the sum of `local.json`'s two public supplies (8.2).
pub const GENESIS_BALANCE: u64 = 30_000_000_000_000;
/// The relayer's funding (8.2 step 1).
pub const RELAYER_FUNDING: u128 = 1_000_000_000_000;
pub const DEFAULT_APP_ID: &str = "xmr-attestation-pilot-alpha";
/// `deployment.json`'s LEZ version (design 2.3): 0.4.1 at [`LEZ_COMMIT`].
pub const LEZ_VERSION: &str = "0.4.1-3478211";

/// The stored kind's name. `--kind` is parsed only by [`Kind::parse`], whose
/// refusal lists every kind it accepts.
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
        Kind::Stagenet | Kind::AppStagenet | Kind::Throwaway => "stage-a",
    }
}

/// Stagenet takes only `stage-a`; dev and app-dev only `development`;
/// throwaway either.
pub fn check_policy(kind: Kind, policy: &str) -> Result<(), Fail> {
    match (kind, policy) {
        (Kind::Stagenet | Kind::AppStagenet, "stage-a") | (Kind::Dev | Kind::AppDev, "development") | (Kind::Throwaway, "stage-a" | "development") => Ok(()),
        _ => Err(Fail::usage(format!("--policy {policy:?} does not fit kind {}", kind.name()))),
    }
}

/// `init`'s default block interval: 2 s for throwaway and app-dev (spec/APP-v1-alpha.md 9 (a)), else 15 s.
pub fn default_interval(kind: Kind) -> &'static str {
    match kind {
        Kind::Throwaway | Kind::AppDev => "2s",
        Kind::Stagenet | Kind::AppStagenet | Kind::Dev => "15s",
    }
}

/// The standalone module's `setup` options (`lez_standalone.py setup`'s
/// arguments as they were). An app-dev home is created with `app_dev`, so it
/// records its port pair outside 18800-18899 (T01).
pub fn standalone_setup_options(
    kind: Kind,
    home: &Path,
    port: u16,
    interval: &str,
    genesis_key: &str,
    genesis_balance: u64,
    bin: &Path,
) -> lez_home::SetupOptions {
    lez_home::SetupOptions {
        home: home.to_path_buf(),
        port,
        app_dev: kind.is_app(),
        block_interval: Some(interval.to_owned()),
        genesis_key: Some(genesis_key.to_owned()),
        genesis_balance: Some(genesis_balance),
        bin_dir: Some(bin.to_path_buf()),
    }
}

/// How long `init` waits for its sequencer to stop (the Python's default).
pub const STOP_TIMEOUT: Duration = Duration::from_secs(30);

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

/// The 0600 log of the standalone module's steps, in the deployment's
/// secrets folder; their output never goes to stdout.
fn standalone_log(l: &Layout) -> PathBuf {
    l.secrets().join("lez_standalone.log")
}

/// Appends one step's record (`# <step>`, then its output) to the log.
fn log_step(l: &Layout, step: &str, body: &[u8]) -> Result<(), Fail> {
    let log = standalone_log(l);
    let mut record = format!("# {step}\n").into_bytes();
    record.extend(body);
    if !record.ends_with(b"\n") {
        record.push(b'\n');
    }
    modes::append_private_file(&log, &record).map_err(|e| Fail::Error(format!("{}: {e}", log.display())))
}

/// A standalone step's failure, its message logged first.
fn standalone_failed(l: &Layout, step: &str, e: &xmr_lez_standalone::Error) -> Fail {
    let mut body = format!("error: {e}\n").into_bytes();
    if let xmr_lez_standalone::Error::SequencerSetup { stdout, stderr, .. } = e {
        body.extend(stdout);
        body.extend(stderr);
    }
    let logged = log_step(l, step, &body).is_ok();
    Fail::Error(format!(
        "the sequencer's {step} failed: {e}{}",
        if logged { format!("; see {}", standalone_log(l).display()) } else { String::new() }
    ))
}

/// The sequencer home's setup (the fresh-key genesis, 8.2), in process.
fn standalone_setup(l: &Layout, opts: &lez_home::SetupOptions) -> Result<(), Fail> {
    let done = lez_home::setup(opts).map_err(|e| standalone_failed(l, "setup", &e))?;
    let mut body = done.sequencer_stdout.clone();
    body.extend(&done.sequencer_stderr);
    body.extend(done.transcript().as_bytes());
    log_step(l, "setup", &body)
}

/// Starts the sequencer and waits until it answers and the spawned pid holds
/// both listeners (the standalone module's `start`).
fn standalone_start(l: &Layout, bin: &Path, home: &Path, port: u16) -> Result<lez_run::Started, Fail> {
    let opts = lez_run::StartOptions { port: Some(i64::from(port)), bin_dir: Some(bin.to_path_buf()), ..lez_run::StartOptions::new(home) };
    let started = lez_run::start(&opts).map_err(|e| standalone_failed(l, "start", &e))?;
    log_step(l, "start", started.to_json().as_bytes())?;
    Ok(started)
}

/// Stops the sequencer this home vouches for (none: "was not running").
fn standalone_stop(l: &Layout, home: &Path) -> Result<(), Fail> {
    let stopped = lez_run::stop(home, STOP_TIMEOUT).map_err(|e| standalone_failed(l, "stop", &e))?;
    log_step(l, "stop", stopped.to_json().as_bytes())?;
    if stopped.stopped {
        Ok(())
    } else {
        Err(Fail::Error(format!("the sequencer at {} did not stop", home.display())))
    }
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
    if let Some(marker) = kind.marker() {
        extra.insert(marker.into(), json!(true));
    }
    // Design 2.3, RS M5: every other command refuses a deployment without it.
    extra.insert(crate::PROGRAMS_ABI_KEY.into(), json!(crate::PROGRAMS_ABI));
    extra.insert("lez_version".into(), json!(LEZ_VERSION));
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

    // The sequencer: the fresh-key genesis (8.2), then start, both in
    // process (design 3.6, D11).
    let home = l.sequencer_home();
    standalone_setup(&l, &standalone_setup_options(kind, &home, port, interval, &admin.initial_key, genesis_balance, &bin))?;
    let started = standalone_start(&l, &bin, &home, port)?;

    // From here on a failure leaves a chain that must not be used (the
    // published test accounts may still hold funds, 8.2): init stops its
    // sequencer and says so. The deployment stays marked incomplete, so no
    // command of this tool will use it (`open`).
    let accounts = InitAccounts { admin: &admin, relayer: &relayer, attest_header: &attest_header, consumer_header: &consumer_header };
    match after_start(&l, &bin, &mut d, &accounts, genesis_balance, relayer_funding) {
        Ok((mut out, status)) => {
            out["sequencer_pid"] = json!(started.pid);
            Ok((out, status))
        }
        Err(f) => {
            let stopped = standalone_stop(&l, &home).is_ok();
            let note = format!(
                "init did not complete, so this deployment must not be used; its sequencer {}. Remove {} and {} and run init again",
                if stopped {
                    "was stopped".to_owned()
                } else {
                    format!("(pid {}) could not be stopped: stop it before removing its folders", started.pid)
                },
                l.dep_dir().display(),
                l.secrets().display()
            );
            Err(with_note(f, &note))
        }
    }
}

/// `f` with `note` appended to its message; its kind (and a refusal's name,
/// e.g. `InitIncomplete`) is kept.
fn with_note(f: Fail, note: &str) -> Fail {
    match f {
        Fail::Error(why) => Fail::Error(format!("{why}. {note}")),
        Fail::Sequencer { label, reason } => Fail::Sequencer { label, reason: format!("{reason}. {note}") },
        Fail::Refused(r) => Fail::Refused(checks::Refusal { detail: format!("{}. {note}", r.detail), ..r }),
        Fail::Usage(why) => Fail::Usage(format!("{why}. {note}")),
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
        "note": format!("the sequencer runs (pid in {}/sequencer.pid); the app stops it with the standalone module's stop", home),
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
    let result = (|| -> Result<sweep::Swept, sweep::SweepError> {
        modes::create_private_dir(&home).map_err(|e| sweep::SweepError::Failed(format!("{}: {e}", home.display())))?;
        wallet::write_config(&home, c.deployment.port, Some(&zone))
            .map_err(|e| sweep::SweepError::Failed(format!("{}: {e}", home.display())))?;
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
    sweep_outcome(result, deleted)
}

/// The sweep's result as `init` records it. A beaten race (RS M2) is the
/// refusal `InitIncomplete`; any other failure is an error. Either way the
/// deployment stays marked incomplete and is not used.
pub fn sweep_outcome(result: Result<sweep::Swept, sweep::SweepError>, home_deleted: bool) -> Result<Value, Fail> {
    match result {
        Ok(swept) => Ok(sweep::record(&swept, home_deleted)),
        Err(sweep::SweepError::Beaten(why)) => Err(refusal(
            "InitIncomplete",
            format!("the sweep of LEZ's published test accounts was beaten (review-security M2): {why}"),
        )
        .into()),
        Err(sweep::SweepError::Failed(why)) => {
            Err(Fail::Error(format!("the sweep of LEZ's published test accounts did not complete: {why}")))
        }
    }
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
// install-programs (design 2.3, 3.7 D16; review-security H1 fix 2)

const PROGRAMS: [(&str, &str); 2] = [("xmr_attest", "attest"), ("xmr_consumer", "consumer")];

/// The prebuilt guests' manifest (P05) and its format.
pub const MANIFEST_FILE: &str = "MANIFEST.json";
pub const PREBUILT_FORMAT: &str = "xmr-lez-prebuilt/v2";
/// The v1 mark's prefix: a v2 guest never carries it.
const V1_MARK: &[u8] = b"XMR-LEZ-PARAMS/1";

fn program_mut<'a>(d: &'a mut Deployment, which: &str) -> Result<&'a mut ProgramInfo, Fail> {
    let p = if which == "attest" { d.attest.as_mut() } else { d.consumer.as_mut() };
    p.ok_or_else(|| Fail::Error(format!("deployment.json has no {which} program; run init")))
}

/// The ABI v2 parameter mark (guest/build.rs `MARK`): `XMR-LEZ-PARAMS/2`
/// and the policy byte, `D` for development and `S` for stage-a.
pub fn v2_mark(policy: &str) -> Result<Vec<u8>, Fail> {
    let byte = match policy {
        "development" => b'D',
        "stage-a" => b'S',
        other => return Err(Fail::Error(format!("policy {other:?}: expected development or stage-a"))),
    };
    let mut mark = b"XMR-LEZ-PARAMS/2".to_vec();
    mark.push(byte);
    Ok(mark)
}

/// The trusted image of `program` (`xmr_attest`, `xmr_consumer`) under
/// `policy`: compiled in from reviewed source, never read from the shipped
/// manifest (review-security H1 fix 2).
pub fn expected_image(policy: &str, program: &str) -> Result<&'static ExpectedImage, Fail> {
    expected_images::expected(policy, program)
        .ok_or_else(|| Fail::Error(format!("no compiled-in image id for {program} under policy {policy:?}")))
}

fn occurrences(hay: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || hay.len() < needle.len() {
        return 0;
    }
    hay.windows(needle.len()).filter(|w| *w == needle).count()
}

fn prebuilt_refusal(detail: impl Into<String>) -> Fail {
    refusal("PrebuiltMismatch", detail).into()
}

/// The folder that holds `MANIFEST.json`: `from` itself, or its parent when
/// `from` is that folder's `<policy>` subfolder (the pilot's guests folder
/// of a mode, `xmr-pilot` layout `guests_dir`).
pub fn manifest_root(from: &Path, policy: &str) -> Result<PathBuf, Fail> {
    if !from.is_absolute() {
        return Err(Fail::usage(format!("--from {}: must be an absolute path", from.display())));
    }
    if from.join(MANIFEST_FILE).is_file() {
        return Ok(from.to_path_buf());
    }
    if from.file_name().and_then(|n| n.to_str()) == Some(policy) {
        if let Some(parent) = from.parent().filter(|p| p.join(MANIFEST_FILE).is_file()) {
            return Ok(parent.to_path_buf());
        }
    }
    Err(Fail::usage(format!("--from {}: no {MANIFEST_FILE} there (nor in its parent, for a {policy} folder)", from.display())))
}

/// One guest that passed every check of `install-programs`.
#[derive(Debug)]
pub struct Verified {
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub image: &'static ExpectedImage,
    pub user_elf_bytes: usize,
    pub segments: usize,
}

/// The checks of design 2.3 on one guest, in this order: the manifest's
/// format and ABI; its entry's file name; the file's sha256 and length
/// against the manifest; the manifest's image id, words and mark against the
/// compiled-in [`ExpectedImage`] (so a `.bin` and manifest swapped together
/// still fail, RS H1); the v2 mark of the deployment's policy exactly once,
/// and neither the other policy's mark nor a v1 mark; the user ELF length
/// and segment count, as the manifest records them and the loader allows.
pub fn verify_prebuilt(manifest: &Value, root: &Path, policy: &str, program: &str) -> Result<Verified, Fail> {
    if manifest["format"] != json!(PREBUILT_FORMAT) || manifest["programs_abi"] != json!(crate::PROGRAMS_ABI) {
        return Err(prebuilt_refusal(format!(
            "{MANIFEST_FILE} is format {} programs_abi {}, not {PREBUILT_FORMAT} v2",
            manifest["format"], manifest["programs_abi"]
        )));
    }
    let image = expected_image(policy, program)?;
    let rec = &manifest["programs"][policy][program];
    let want_file = format!("{policy}/{program}.bin");
    if rec["file"] != json!(want_file) {
        return Err(prebuilt_refusal(format!("{MANIFEST_FILE}: {policy} {program} names file {}, not {want_file}", rec["file"])));
    }
    let path = root.join(&want_file);
    let bytes = fs::read(&path).map_err(|e| Fail::Error(format!("{}: {e}", path.display())))?;
    let sha = sha256_hex(&bytes);
    if rec["sha256"] != json!(sha) || rec["bytes"] != json!(bytes.len()) {
        return Err(prebuilt_refusal(format!(
            "{}: sha256 {sha} ({} bytes) differs from {MANIFEST_FILE} ({}, {} bytes)",
            path.display(),
            bytes.len(),
            rec["sha256"],
            rec["bytes"]
        )));
    }
    let words: Vec<Value> = image.words.iter().map(|w| json!(w)).collect();
    if rec["image_id"] != json!(image.image_id) || rec["image_id_words"] != json!(words) {
        return Err(prebuilt_refusal(format!(
            "{policy} {program}: {MANIFEST_FILE} gives image id {}, but this tool trusts only {} (expected_images.rs; review-security H1)",
            rec["image_id"], image.image_id
        )));
    }
    let mark = v2_mark(policy)?;
    if image.mark.as_bytes() != mark.as_slice() || rec["mark"] != json!(image.mark) {
        return Err(prebuilt_refusal(format!("{policy} {program}: the mark {} is not {}", rec["mark"], String::from_utf8_lossy(&mark))));
    }
    let other = v2_mark(if policy == "development" { "stage-a" } else { "development" })?;
    let (own, foreign, v1) = (occurrences(&bytes, &mark), occurrences(&bytes, &other), occurrences(&bytes, V1_MARK));
    if own != 1 || foreign != 0 || v1 != 0 {
        return Err(prebuilt_refusal(format!(
            "{}: carries the {policy} v2 mark {own} times (must be once), the other policy's {foreign} times and a v1 mark {v1} times (both must be 0)",
            path.display()
        )));
    }
    let ulen = checks::user_elf_len(&bytes).ok_or_else(|| prebuilt_refusal(format!("{}: not a ProgramBinary", path.display())))?;
    let segments = checks::segment_count(ulen);
    if !(1..=checks::MAX_SEGMENTS).contains(&segments) || rec["segments"] != json!(segments) || rec["user_elf_bytes"] != json!(ulen) {
        return Err(prebuilt_refusal(format!(
            "{}: user ELF {ulen} bytes in {segments} segments ({MANIFEST_FILE}: {} bytes, {}; the loader allows 1 to {})",
            path.display(),
            rec["user_elf_bytes"],
            rec["segments"],
            checks::MAX_SEGMENTS
        )));
    }
    Ok(Verified { sha256: sha, bytes, image, user_elf_bytes: ulen, segments })
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    ids::to_hex(&sha2::Sha256::digest(bytes))
}

/// `install-programs --from DIR`: checks the deployment's policy's two
/// prebuilt guests ([`verify_prebuilt`]), copies them into the deployment's
/// own `programs/` folder (0600 in a 0700 folder, so the shipped folder can
/// change without changing what `deploy` uploads), and records
/// `programs_build`, the image ids and the sha256s as `build-programs` did.
pub fn install_programs(a: &Args) -> Out {
    a.allow(&["--deployment", "--root", "--alpha", "--from"])?;
    let l = layout(a)?;
    let mut d = Deployment::load(&l.dep_dir()).map_err(|e| Fail::Error(e.to_string()))?;
    crate::require_abi(&d)?;
    l.check_deployment(&d)?;
    crate::require_init(&d)?;
    let policy = d.policy.clone();
    let root = manifest_root(Path::new(a.req("--from")?), &policy)?;
    let manifest_path = root.join(MANIFEST_FILE);
    let manifest_bytes = fs::read(&manifest_path).map_err(|e| Fail::Error(format!("{}: {e}", manifest_path.display())))?;
    let manifest: Value =
        serde_json::from_slice(&manifest_bytes).map_err(|e| Fail::Error(format!("{}: {e}", manifest_path.display())))?;
    // Every check of both guests before anything is written.
    let mut verified = Vec::new();
    for (bin, which) in PROGRAMS {
        let v = verify_prebuilt(&manifest, &root, &policy, bin)?;
        let p = program_mut(&mut d, which)?;
        if p.header_readback.is_some() && p.image_id.as_deref() != Some(v.image.image_id) {
            return Err(refusal(
                "AlreadyDeployed",
                format!("{which} is deployed with image {:?}; these guests give {}: a new program needs a new deployment (8.3)", p.image_id, v.image.image_id),
            )
            .into());
        }
        verified.push((bin, which, v));
    }
    let out_dir = l.programs_dir();
    modes::create_private_dir(&out_dir).map_err(|e| Fail::Error(format!("{}: {e}", out_dir.display())))?;
    let mut programs = json!({
        "source": "prebuilt", "programs_abi": crate::PROGRAMS_ABI, "from": root.display().to_string(),
        "manifest": manifest_path.display().to_string(), "manifest_sha256": sha256_hex(&manifest_bytes),
    });
    for (bin, which, v) in verified {
        let path = out_dir.join(format!("{bin}.bin"));
        modes::write_private_file(&path, &v.bytes).map_err(|e| Fail::Error(format!("{}: {e}", path.display())))?;
        if sha256_file(&path).map_err(|e| Fail::Error(format!("{}: {e}", path.display())))? != v.sha256 {
            return Err(Fail::Error(format!("{}: the copy's sha256 differs from the checked file", path.display())));
        }
        let p = program_mut(&mut d, which)?;
        p.image_id = Some(v.image.image_id.to_owned());
        p.bin_sha256 = Some(v.sha256.clone());
        programs[which] = json!({
            "image_id": v.image.image_id, "bin": path.display().to_string(), "bin_sha256": v.sha256,
            "user_elf_bytes": v.user_elf_bytes.to_string(), "segments": v.segments, "mark": v.image.mark,
        });
    }
    d.extra.insert("programs_build".into(), programs.clone());
    d.save(&l.dep_dir()).map_err(|e| Fail::Error(e.to_string()))?;
    Ok((json!({"deployment": l.name, "stage": "applied", "programs": programs, "policy": policy}), 0))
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

/// Design 2.3 D7: an ABI v2 deploy is immutable for every kind, so the
/// header key can never replace the code (2.4 item 4).
pub fn require_immutable(a: &Args) -> Result<(), Fail> {
    if a.switch("--immutable") {
        return Ok(());
    }
    Err(refusal("ImmutableRequired", "ABI v2 deploys both programs with --immutable, for every kind (design 2.3 D7)").into())
}

/// The installed guest's record, checked again just before it is sent:
/// the recorded image id is the compiled-in one, and the file still has
/// the recorded sha256, the policy's v2 mark once, and 1 to 20 segments.
fn installed_bin(d: &Deployment, build: &Value, bin: &str, which: &str, p: &ProgramInfo) -> Result<(PathBuf, usize), Fail> {
    let image = expected_image(&d.policy, bin)?;
    if p.image_id.as_deref() != Some(image.image_id) || build[which]["image_id"] != json!(image.image_id) {
        return Err(refusal("NotInstalled", format!("{which}: the recorded image is not the compiled-in {}; run install-programs", image.image_id)).into());
    }
    let path = PathBuf::from(build[which]["bin"].as_str().unwrap_or(""));
    let bytes = fs::read(&path).map_err(|e| Fail::Error(format!("{}: {e}", path.display())))?;
    if p.bin_sha256.as_deref() != Some(sha256_hex(&bytes).as_str()) {
        return Err(refusal("NotInstalled", format!("{}: sha256 differs from the install-programs record; run install-programs", path.display())).into());
    }
    if occurrences(&bytes, &v2_mark(&d.policy)?) != 1 {
        return Err(refusal("NotInstalled", format!("{}: does not carry the {} v2 mark once", path.display(), d.policy)).into());
    }
    let n = checks::user_elf_len(&bytes).map(checks::segment_count).ok_or_else(|| Fail::Error(format!("{bin}: not a ProgramBinary")))?;
    if !(1..=checks::MAX_SEGMENTS).contains(&n) {
        return Err(Fail::Error(format!("{bin}: {n} segments; the loader allows 1 to 20")));
    }
    Ok((path, n))
}

/// The read-back check of design 2.3 and 2.4 item 7: the chain's own image
/// id (computed by the loader from the uploaded segments) must equal the
/// compiled-in one, and the header must be immutable.
pub fn check_readback(which: &str, image: &ExpectedImage, h: &xmr_lez_client::readback::LoaderHeader) -> Result<(), Fail> {
    if h.image_id != image.words || h.image_id_hex() != image.image_id || !h.immutable {
        return Err(refusal(
            "HeaderMismatch",
            format!(
                "{which}'s header reads image {} immutable {}; expected the compiled-in {} immutable true (expected_images.rs)",
                h.image_id_hex(),
                h.immutable,
                image.image_id
            ),
        )
        .into());
    }
    Ok(())
}

pub fn deploy(a: &Args) -> Out {
    a.allow(&["--deployment", "--root", "--alpha", "--immutable"])?;
    require_immutable(a)?;
    let l = layout(a)?;
    let (c, warnings) = open(&l)?;
    let immutable = true;
    let build = c
        .deployment
        .extra
        .get("programs_build")
        .cloned()
        .filter(|b| b["programs_abi"] == json!(crate::PROGRAMS_ABI))
        .ok_or_else(|| Fail::from(refusal("NotInstalled", "run install-programs first")))?;
    let admin = c.deployment.admin.id().ok_or_else(|| Fail::Error("bad admin id".into()))?;
    let w = admin_wallet(&c)?;
    let reader = c.reader().ok_or_else(|| Fail::Error("deployment.json lacks program ids".into()))?;
    let mut d = c.deployment.clone();
    let mut report = json!({});
    let mut sent = false;
    for (bin, which) in PROGRAMS {
        let p = program_mut(&mut d, which)?.clone();
        let header = p.id().ok_or_else(|| Fail::Error(format!("{which}: bad header id")))?;
        let image = expected_image(&d.policy, bin)?;
        let check_header = |h: &xmr_lez_client::readback::LoaderHeader| check_readback(which, image, h);
        let mut entry = json!({"header_account": p.header_account});
        let existing = reader.header(&header).map_err(|e| Fail::Error(e.to_string()))?;
        if let Some(h) = existing {
            check_header(&h)?;
            entry["deploy"] = json!("already deployed; nothing sent");
        } else {
            let (path, n) = installed_bin(&d, &build, bin, which, &p)?;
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
        // The readback of 2.5: immutable and the compiled-in image id.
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
            assert_eq!(Kind::parse(k).ok().map(Kind::stored), Some(n));
            assert_eq!(kind_name(n), k);
        }
        assert!(Kind::parse("mainnet").is_err());
    }

    /// R4-D7: both `--kind` texts, `Kind::parse`'s refusal and `init`'s line
    /// in USAGE, list exactly the kinds the parser accepts.
    #[test]
    fn the_kind_texts_list_exactly_the_accepted_kinds() {
        let all = [Kind::Stagenet, Kind::Dev, Kind::AppDev, Kind::AppStagenet, Kind::Throwaway];
        // A new kind stops this match from compiling until `all` has it.
        for k in all {
            match k {
                Kind::Stagenet | Kind::Dev | Kind::AppDev | Kind::AppStagenet | Kind::Throwaway => {}
            }
            assert_eq!(Kind::parse(k.name()).ok(), Some(k));
        }
        let sorted = |mut v: Vec<String>| {
            v.sort_unstable();
            v
        };
        let want = sorted(all.iter().map(|k| k.name().to_owned()).collect());
        let refusal = match Kind::parse("mainnet") {
            Err(Fail::Usage(m)) => m,
            other => panic!("{other:?}"),
        };
        let listed = refusal.split_once(": ").expect(&refusal).1.replace(" or ", ", ");
        assert_eq!(sorted(listed.split(", ").map(str::to_owned).collect()), want, "{refusal}");
        let lines: Vec<&str> = crate::USAGE.lines().filter(|l| l.contains("--kind ")).collect();
        assert_eq!(lines.len(), 1, "{lines:?}");
        let flag = lines[0].split("--kind ").nth(1).unwrap().split(|c: char| c == ']' || c.is_whitespace()).next().unwrap();
        assert_eq!(sorted(flag.split('|').map(str::to_owned).collect()), want, "{}", lines[0]);
    }

    /// The v2 mark: `XMR-LEZ-PARAMS/2` and the policy byte (guest/build.rs),
    /// equal to the compiled-in marks.
    #[test]
    fn v2_mark_and_compiled_in_marks() {
        assert_eq!(v2_mark("development").unwrap(), b"XMR-LEZ-PARAMS/2D");
        assert_eq!(v2_mark("stage-a").unwrap(), b"XMR-LEZ-PARAMS/2S");
        assert!(v2_mark("other").is_err());
        for (policy, program) in [("development", "xmr_attest"), ("development", "xmr_consumer"), ("stage-a", "xmr_attest"), ("stage-a", "xmr_consumer")] {
            let e = expected_image(policy, program).unwrap();
            assert_eq!(e.mark.as_bytes(), v2_mark(policy).unwrap().as_slice());
        }
        assert!(expected_image("stage-b", "xmr_attest").is_err());
        assert_eq!(occurrences(b"abcabc", b"abc"), 2);
        assert_eq!(occurrences(b"ab", b"abc"), 0);
        assert_eq!(occurrences(b"abc", b""), 0);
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

        // init sets up an app home (app_dev) for app-dev only (T01), with
        // the fresh-key genesis and the bin dir it checked.
        let key = format!("00{}", "11".repeat(32));
        let home = Path::new("/tmp/x/app dev/lez/secrets/dev/sequencer");
        let bin = Path::new("/tmp/x/app dev/lez/bin");
        let o = standalone_setup_options(Kind::AppDev, home, 19140, "2s", &key, GENESIS_BALANCE, bin);
        assert_eq!((o.home.as_path(), o.port, o.app_dev), (home, 19140, true));
        assert_eq!((o.block_interval.as_deref(), o.genesis_key.as_deref(), o.genesis_balance), (Some("2s"), Some(key.as_str()), Some(30_000_000_000_000)));
        assert_eq!(o.bin_dir.as_deref(), Some(bin));
        for k in [Kind::Stagenet, Kind::Dev, Kind::Throwaway] {
            let o = standalone_setup_options(k, Path::new("/h"), 18856, "2s", &key, 5, bin);
            assert!(!o.app_dev, "{k:?}");
            assert_eq!((o.port, o.genesis_balance), (18856, Some(5)));
        }
    }

    /// RS M2 through init's own mapping, with a fake RPC and wallet: a
    /// beaten sweep is the refusal InitIncomplete (exit 2, refused_locally),
    /// and stays so once init appends its note; other failures are errors.
    #[test]
    fn a_beaten_sweep_is_init_incomplete() {
        use xmr_lez_client::files::TxLog;
        use xmr_lez_client::rpc::ScriptedTransport;
        use xmr_lez_client::submit::ScriptedWallet;
        let dir = std::env::temp_dir().join(format!("xmr-admin-beaten-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (rpc, w, log) = (Rpc::new(ScriptedTransport::new()), ScriptedWallet::new(), TxLog::in_dir(&dir));
        static NOSLEEP: fn(Duration) = |_| {};
        let env = SubmitEnv {
            rpc: &rpc,
            wallet: &w,
            log: &log,
            poll: PollPolicy { wait_blocks: 3, interval: Duration::ZERO, max_polls: 5, receipt_tries: 1 },
            sleep: &NOSLEEP,
            identity: &xmr_lez_client::submit::no_recheck,
        };
        // A stranger has already emptied account A: balance 0 with nonce 1
        // (it sent), on a LEZ that funds it. The sweep reads both accounts
        // before it imports anything.
        let t = rpc.transport();
        t.push("getAccountBalance", "0"); // A, first read
        t.push("getAccountsNonces", "[1]");
        let admin = [0xAD; 32];
        let f = sweep_outcome(sweep::sweep_all(&env, &admin), true).unwrap_err();
        let f = with_note(f, "init did not complete");
        let (v, status) = crate::failure_json("init", Some("dev"), &f);
        assert_eq!(status, 2);
        assert_eq!((v["stage"].as_str(), v["code_name"].as_str()), (Some("refused_locally"), Some("InitIncomplete")));
        let detail = v["detail"].as_str().unwrap();
        assert!(detail.contains("nonce 1") && detail.contains("M2") && detail.ends_with("init did not complete"), "{detail}");
        // Refused before anything was imported, simulated or sent.
        assert!(w.runs().is_empty(), "{:?}", w.runs());
        // A plain failure (the wallet refuses an import) stays an error.
        let f = sweep_outcome(Err(sweep::SweepError::Failed("x".into())), true).unwrap_err();
        assert_eq!(crate::failure_json("init", None, &f).1, 1);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Design 1.2, 2.3 (D3): kind app-stagenet takes policy stage-a only,
    /// defaults to 15 s blocks and sets up an app home (app_dev: the port
    /// rule outside 18800-18899); init writes its marker. init refuses its
    /// misuse (no root, the 18840-18849 ports by name, the tools' range,
    /// policy development) before it creates anything.
    #[test]
    fn app_stagenet_policy_interval_setup_and_init_refusals() {
        assert_eq!((default_policy(Kind::AppStagenet), default_interval(Kind::AppStagenet)), ("stage-a", "15s"));
        assert!(check_policy(Kind::AppStagenet, "stage-a").is_ok());
        for bad in ["development", "other", ""] {
            assert!(check_policy(Kind::AppStagenet, bad).is_err(), "{bad:?}");
        }
        let key = format!("00{}", "11".repeat(32));
        let o = standalone_setup_options(Kind::AppStagenet, Path::new("/h"), 19390, "15s", &key, GENESIS_BALANCE, Path::new("/b"));
        assert!(o.app_dev && o.port == 19390 && o.block_interval.as_deref() == Some("15s"));
        assert_eq!(Kind::AppStagenet.marker(), Some(crate::layout::APP_STAGENET_MARKER));

        let tmp = std::env::temp_dir().join(format!("xmr-admin-init-appstagenet-{}", std::process::id()));
        let root = tmp.join("stagenet").join("lez");
        let r = root.to_str().unwrap();
        let usage = |v: &[&str]| match init(&args(v)) {
            Err(Fail::Usage(why)) => why,
            other => panic!("{v:?}: {other:?}"),
        };
        let base = ["init", "--deployment", "stagenet", "--kind", "app-stagenet"];
        fn with<'a>(base: &[&'a str], extra: &[&'a str]) -> Vec<&'a str> {
            base.iter().chain(extra).copied().collect()
        }
        assert!(usage(&with(&base, &["--port", "19390"])).contains("needs --root"));
        assert!(usage(&with(&base, &["--root", "rel/lez", "--port", "19390"])).contains("absolute"));
        for named in ["18839", "18840", "18849"] {
            let why = usage(&with(&base, &["--root", r, "--port", named]));
            assert!(why.contains("kept for the real LEZ deployments") && why.contains("app-stagenet"), "{named}: {why}");
        }
        for range in ["18799", "18850", "18898"] {
            let why = usage(&with(&base, &["--root", r, "--port", range]));
            assert!(why.contains("outside 18800-18899") && why.contains("app-stagenet"), "{range}: {why}");
        }
        let why = usage(&with(&base, &["--root", r, "--port", "19390", "--policy", "development"]));
        assert!(why.contains("does not fit kind app-stagenet"), "{why}");
        // Plain stagenet never takes --root.
        assert!(usage(&["init", "--deployment", "stagenet", "--kind", "stagenet", "--root", r, "--port", "19390"]).contains("--root is for"));
        assert!(!root.join("stagenet").exists() && !root.join("secrets").exists(), "nothing of the deployment was created");
        let _ = std::fs::remove_dir_all(&tmp);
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

    /// REPO/lez/programs/prebuilt/v2 (P05).
    fn prebuilt() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lez/programs/prebuilt/v2").canonicalize().unwrap()
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xmr-a01-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        modes::create_private_dir(&d).unwrap();
        d.canonicalize().unwrap()
    }

    /// A copy of the prebuilt folder, to tamper with.
    fn prebuilt_copy(dir: &Path) -> PathBuf {
        let to = dir.join("programs");
        for policy in ["development", "stage-a"] {
            fs::create_dir_all(to.join(policy)).unwrap();
            for bin in ["xmr_attest", "xmr_consumer"] {
                fs::copy(prebuilt().join(policy).join(format!("{bin}.bin")), to.join(policy).join(format!("{bin}.bin"))).unwrap();
            }
        }
        fs::copy(prebuilt().join(MANIFEST_FILE), to.join(MANIFEST_FILE)).unwrap();
        to
    }

    fn manifest(root: &Path) -> Value {
        serde_json::from_slice(&fs::read(root.join(MANIFEST_FILE)).unwrap()).unwrap()
    }

    fn refused_name(r: Result<impl std::fmt::Debug, Fail>) -> String {
        match r {
            Err(Fail::Refused(r)) => r.name,
            other => panic!("expected a refusal: {other:?}"),
        }
    }

    /// The committed guests pass every check, under the image ids compiled
    /// into the tool.
    #[test]
    fn the_committed_prebuilt_guests_verify() {
        let root = prebuilt();
        let m = manifest(&root);
        for policy in ["development", "stage-a"] {
            for program in ["xmr_attest", "xmr_consumer"] {
                let v = verify_prebuilt(&m, &root, policy, program).unwrap_or_else(|e| panic!("{policy} {program}: {e:?}"));
                assert_eq!(v.image, expected_image(policy, program).unwrap());
                assert_eq!(v.sha256, sha256_file(&root.join(policy).join(format!("{program}.bin"))).unwrap());
                assert_eq!(v.segments, 4);
                assert!((1..=checks::MAX_SEGMENTS).contains(&v.segments));
            }
        }
    }

    /// Design 2.3 and RS H1: each tampering is refused, with the file's
    /// sha256 kept consistent with the manifest where the attack would do so.
    #[test]
    fn tampered_guests_and_manifests_are_refused() {
        let dir = scratch("tamper");
        let set_sha = |m: &mut Value, root: &Path, policy: &str, program: &str| {
            let bytes = fs::read(root.join(policy).join(format!("{program}.bin"))).unwrap();
            m["programs"][policy][program]["sha256"] = json!(sha256_hex(&bytes));
            m["programs"][policy][program]["bytes"] = json!(bytes.len());
        };

        // 1. One byte of the .bin changed, manifest untouched: the sha256.
        let root = prebuilt_copy(&dir.join("1"));
        let path = root.join("development/xmr_attest.bin");
        let mut b = fs::read(&path).unwrap();
        let last = b.len() - 1;
        b[last] ^= 1;
        fs::write(&path, &b).unwrap();
        let m = manifest(&root);
        assert_eq!(refused_name(verify_prebuilt(&m, &root, "development", "xmr_attest")), "PrebuiltMismatch");
        assert!(verify_prebuilt(&m, &root, "development", "xmr_consumer").is_ok());

        // 2. The coordinated swap of RS H1: another guest's .bin and a
        // manifest that names its sha256 and its image id. The compiled-in
        // id refuses it.
        let root = prebuilt_copy(&dir.join("2"));
        fs::copy(root.join("development/xmr_consumer.bin"), root.join("development/xmr_attest.bin")).unwrap();
        let mut m = manifest(&root);
        set_sha(&mut m, &root, "development", "xmr_attest");
        m["programs"]["development"]["xmr_attest"]["image_id"] = m["programs"]["development"]["xmr_consumer"]["image_id"].clone();
        m["programs"]["development"]["xmr_attest"]["image_id_words"] = m["programs"]["development"]["xmr_consumer"]["image_id_words"].clone();
        let why = match verify_prebuilt(&m, &root, "development", "xmr_attest") {
            Err(Fail::Refused(r)) => r.detail,
            other => panic!("{other:?}"),
        };
        assert!(why.contains("trusts only"), "{why}");
        // The words alone changed are refused too.
        let root = prebuilt_copy(&dir.join("2b"));
        let mut m = manifest(&root);
        m["programs"]["stage-a"]["xmr_consumer"]["image_id_words"][0] = json!(1);
        assert_eq!(refused_name(verify_prebuilt(&m, &root, "stage-a", "xmr_consumer")), "PrebuiltMismatch");

        // 3. The policy byte: a stage-a guest in the development slot, with
        // the manifest's sha256 updated and its image id left at the trusted
        // development one, carries the wrong mark.
        let root = prebuilt_copy(&dir.join("3"));
        fs::copy(root.join("stage-a/xmr_attest.bin"), root.join("development/xmr_attest.bin")).unwrap();
        let mut m = manifest(&root);
        set_sha(&mut m, &root, "development", "xmr_attest");
        let why = match verify_prebuilt(&m, &root, "development", "xmr_attest") {
            Err(Fail::Refused(r)) => r.detail,
            other => panic!("{other:?}"),
        };
        assert!(why.contains("mark 0 times") && why.contains("other policy's 1 times"), "{why}");

        // 4. A v1 mark appended (still once the v2 mark): refused.
        let root = prebuilt_copy(&dir.join("4"));
        let path = root.join("stage-a/xmr_consumer.bin");
        let mut b = fs::read(&path).unwrap();
        b.extend_from_slice(V1_MARK);
        fs::write(&path, &b).unwrap();
        let mut m = manifest(&root);
        set_sha(&mut m, &root, "stage-a", "xmr_consumer");
        let why = match verify_prebuilt(&m, &root, "stage-a", "xmr_consumer") {
            Err(Fail::Refused(r)) => r.detail,
            other => panic!("{other:?}"),
        };
        assert!(why.contains("v1 mark 1 times"), "{why}");

        // 5. The manifest's format, ABI, file name, mark and segment count.
        let root = prebuilt_copy(&dir.join("5"));
        let base = manifest(&root);
        let cases: [(&str, fn(&mut Value)); 6] = [
            ("format", |m| m["format"] = json!("xmr-lez-prebuilt/v1")),
            ("abi", |m| m["programs_abi"] = json!("v1")),
            ("no abi", |m| {
                m.as_object_mut().unwrap().remove("programs_abi");
            }),
            ("file", |m| m["programs"]["development"]["xmr_attest"]["file"] = json!("../development/xmr_attest.bin")),
            ("mark", |m| m["programs"]["development"]["xmr_attest"]["mark"] = json!("XMR-LEZ-PARAMS/2S")),
            ("segments", |m| m["programs"]["development"]["xmr_attest"]["segments"] = json!(5)),
        ];
        for (what, change) in cases {
            let mut m = base.clone();
            change(&mut m);
            assert_eq!(refused_name(verify_prebuilt(&m, &root, "development", "xmr_attest")), "PrebuiltMismatch", "{what}");
        }
        // No entry for the policy at all.
        let mut m = base.clone();
        m["programs"].as_object_mut().unwrap().remove("development");
        assert!(verify_prebuilt(&m, &root, "development", "xmr_attest").is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// `--from` names the manifest's folder or its `<policy>` subfolder.
    #[test]
    fn manifest_root_takes_the_folder_or_its_policy_subfolder() {
        let root = prebuilt();
        assert_eq!(manifest_root(&root, "development").unwrap(), root);
        assert_eq!(manifest_root(&root.join("development"), "development").unwrap(), root);
        assert_eq!(manifest_root(&root.join("stage-a"), "stage-a").unwrap(), root);
        // The other policy's subfolder, a relative path and a folder without a manifest.
        assert!(manifest_root(&root.join("stage-a"), "development").is_err());
        assert!(manifest_root(Path::new("lez/programs/prebuilt/v2"), "development").is_err());
        assert!(manifest_root(&root.join("../.."), "development").is_err());
    }

    /// A deployment.json on disk for `install-programs` (throwaway under
    /// `$TMPDIR`, init complete), with `abi` as its programs_abi.
    fn on_disk(dir: &Path, policy: &str, abi: Option<Value>) -> (Layout, String) {
        let root = dir.join("lez");
        let root_s = root.to_str().unwrap().to_owned();
        let l = Layout::new(layout::alpha_dir(None), Some(&root_s), "t").unwrap();
        let mut d = deployment(Some(json!({"complete": true, "at": "t"})));
        d.policy = policy.into();
        d.sequencer_home = l.sequencer_home().display().to_string();
        d.attest = Some(ProgramInfo { header_account: ids::to_base58(&[0xA1; 32]), ..Default::default() });
        d.consumer = Some(ProgramInfo { header_account: ids::to_base58(&[0xC1; 32]), ..Default::default() });
        if let Some(abi) = abi {
            d.extra.insert(crate::PROGRAMS_ABI_KEY.into(), abi);
        }
        modes::create_private_dir(&l.dep_dir()).unwrap();
        d.save(&l.dep_dir()).unwrap();
        (l, root_s)
    }

    /// install-programs: the policy's two guests, copied into the
    /// deployment's own folder, and `programs_build` as build-programs wrote
    /// it (image_id, bin, bin_sha256, user_elf_bytes, segments per program),
    /// which deploy then checks again ([`installed_bin`]).
    #[test]
    fn install_programs_records_what_deploy_uses() {
        for policy in ["stage-a", "development"] {
            let dir = scratch(&format!("install-{policy}"));
            let (l, root_s) = on_disk(&dir, policy, Some(json!("v2")));
            let from = prebuilt();
            let run = |from: &Path| install_programs(&args(&["install-programs", "--deployment", "t", "--root", &root_s, "--from", from.to_str().unwrap()]));
            let (v, status) = run(&from).unwrap();
            assert_eq!(status, 0);
            assert_eq!(v["stage"], json!("applied"));
            let d = Deployment::load(&l.dep_dir()).unwrap();
            let build = d.extra.get("programs_build").unwrap().clone();
            assert_eq!(build["programs_abi"], json!("v2"));
            assert_eq!(build["source"], json!("prebuilt"));
            for (bin, which) in PROGRAMS {
                let e = expected_image(policy, bin).unwrap();
                let rec = &build[which];
                assert_eq!(rec["image_id"], json!(e.image_id));
                assert_eq!(rec["segments"], json!(4));
                assert!(rec["user_elf_bytes"].as_str().unwrap().parse::<usize>().unwrap() > 0);
                let copy = PathBuf::from(rec["bin"].as_str().unwrap());
                assert_eq!(copy, l.programs_dir().join(format!("{bin}.bin")));
                assert_eq!(rec["bin_sha256"], json!(sha256_file(&copy).unwrap()));
                assert_eq!(rec["bin_sha256"], json!(sha256_file(&from.join(policy).join(format!("{bin}.bin"))).unwrap()));
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(fs::metadata(&copy).unwrap().permissions().mode() & 0o777, 0o600);
                let p = if which == "attest" { d.attest.as_ref() } else { d.consumer.as_ref() }.unwrap();
                assert_eq!(p.image_id.as_deref(), Some(e.image_id));
                assert_eq!(installed_bin(&d, &build, bin, which, p).unwrap(), (copy.clone(), 4));
                // A changed copy is refused before deploy sends it.
                let good = fs::read(&copy).unwrap();
                let mut bad = good.clone();
                bad[0] ^= 1;
                modes::write_private_file(&copy, &bad).unwrap();
                assert_eq!(refused_name(installed_bin(&d, &build, bin, which, p)), "NotInstalled");
                modes::write_private_file(&copy, &good).unwrap();
                // A recorded image other than the compiled-in one is refused.
                let mut other = p.clone();
                other.image_id = Some("00".repeat(32));
                assert_eq!(refused_name(installed_bin(&d, &build, bin, which, &other)), "NotInstalled");
            }
            // Again, from the policy's subfolder: the same record.
            run(&from.join(policy)).unwrap();
            let again = Deployment::load(&l.dep_dir()).unwrap().extra.get("programs_build").unwrap().clone();
            assert_eq!(again["attest"], build["attest"]);
            assert_eq!(again["consumer"], build["consumer"]);
            // A tampered folder is refused and leaves the record as it was.
            let bad_from = prebuilt_copy(&dir.join("bad"));
            fs::write(bad_from.join(policy).join("xmr_consumer.bin"), b"R0BF").unwrap();
            assert_eq!(refused_name(run(&bad_from)), "PrebuiltMismatch");
            assert_eq!(Deployment::load(&l.dep_dir()).unwrap().extra.get("programs_build"), Some(&build));
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// RS M5: install-programs refuses a deployment without programs_abi
    /// "v2" (absent, "v1", a number) before reading anything else.
    #[test]
    fn install_programs_refuses_other_abis() {
        for abi in [None, Some(json!("v1")), Some(json!(2)), Some(json!("V2"))] {
            let dir = scratch("abi");
            let (l, root_s) = on_disk(&dir, "stage-a", abi.clone());
            let r = install_programs(&args(&["install-programs", "--deployment", "t", "--root", &root_s, "--from", prebuilt().to_str().unwrap()]));
            assert_eq!(refused_name(r), "UnsupportedProgramsAbi", "{abi:?}");
            assert!(!l.programs_dir().exists());
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// D7: deploy refuses without --immutable before it reads anything, for
    /// every kind; the read-back must be the compiled-in id and immutable.
    #[test]
    fn deploy_requires_immutable_and_the_compiled_in_readback() {
        for kind_args in [&["--root", "/tmp/claude-none/x"][..], &[][..]] {
            let mut v = vec!["deploy", "--deployment", "nowhere"];
            v.extend(kind_args);
            assert_eq!(refused_name(deploy(&args(&v))), "ImmutableRequired");
        }
        let e = expected_image("stage-a", "xmr_attest").unwrap();
        let header = |words: [u32; 8], immutable: bool| xmr_lez_client::readback::LoaderHeader { image_id: words, program_first_segment: [7; 32], immutable };
        assert!(check_readback("attest", e, &header(e.words, true)).is_ok());
        assert_eq!(refused_name(check_readback("attest", e, &header(e.words, false))), "HeaderMismatch");
        let mut w = e.words;
        w[7] ^= 1;
        assert_eq!(refused_name(check_readback("attest", e, &header(w, true))), "HeaderMismatch");
        // Another policy's id of the same program is refused.
        let dev = expected_image("development", "xmr_attest").unwrap();
        assert_eq!(refused_name(check_readback("attest", e, &header(dev.words, true))), "HeaderMismatch");
    }

    /// RS M5: only the string "v2" passes; absent is not read as v1.
    #[test]
    fn require_abi_is_fail_closed() {
        assert_eq!(refused_name(crate::require_abi(&deployment(None))), "UnsupportedProgramsAbi");
        for (abi, ok) in [(json!("v2"), true), (json!("v1"), false), (json!(""), false), (json!(null), false), (json!(["v2"]), false), (json!(2), false)] {
            let mut d = deployment(None);
            d.extra.insert(crate::PROGRAMS_ABI_KEY.into(), abi.clone());
            assert_eq!(crate::require_abi(&d).is_ok(), ok, "{abi}");
        }
    }
}

#[cfg(test)]
mod build_sh_tests {
    //! fix-pilot: `lez/programs/build.sh`'s checks of the build root, run
    //! up to the toolchain check (an empty `HOME` stops it there, before
    //! anything is copied or built). build.sh v2 (P04) takes only the policy
    //! and the two rzup archives (stand-in files here: they are only checked
    //! to exist before the toolchain check) and refuses v1's variables.
    //! `CARGO_HOME` is an empty scratch folder (R4-D3): build.sh only resolves
    //! it before the toolchain check, so the tests need neither
    //! `<repo>/.cargo-home` nor any crate, and pass with cargo's default home.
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

    fn build_sh_env(dir: &Path, root: &str, path: &str, v1: bool) -> (i32, String) {
        std::fs::create_dir_all(dir.join("home")).unwrap();
        std::fs::create_dir_all(dir.join("cargo-home")).unwrap();
        let (rust, cpp) = (dir.join("rust-archive.tar.gz"), dir.join("cpp-archive.tar.xz"));
        std::fs::write(&rust, b"stand-in").unwrap();
        std::fs::write(&cpp, b"stand-in").unwrap();
        let mut cmd = Command::new("/bin/sh");
        cmd.arg(alpha().join("lez/programs/build.sh"))
            .env_clear()
            .env("PATH", path)
            .env("HOME", dir.join("home"))
            .env("TMPDIR", dir)
            .env("CARGO_HOME", dir.join("cargo-home"))
            .env("XMR_LEZ_POLICY", "development")
            .env("XMR_LEZ_RZUP_RUST_ARCHIVE", &rust)
            .env("XMR_LEZ_RZUP_CPP_ARCHIVE", &cpp)
            .env("XMR_LEZ_BUILD_ROOT", root);
        if v1 {
            cmd.env("XMR_LEZ_ADMIN", "x");
        }
        let out = cmd.output().unwrap();
        (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr).into_owned())
    }

    fn build_sh(dir: &Path, root: &str, path: &str) -> (i32, String) {
        build_sh_env(dir, root, path, false)
    }

    /// Design 2.6: build.sh v2 refuses v1's admin variable before anything.
    #[test]
    fn a_v1_variable_is_refused() {
        let dir = scratch("v1");
        let root = dir.join("base/src");
        let (code, err) = build_sh_env(&dir, root.to_str().unwrap(), "/usr/bin:/bin", true);
        assert_eq!(code, 2, "{err}");
        assert!(err.contains("XMR_LEZ_ADMIN is set"), "{err}");
        assert!(!dir.join("base").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// E2 Finding 1: a GNU `stat` first on `PATH` (as under the dev
    /// launcher) no longer refuses a good build root.
    #[test]
    fn a_gnu_stat_first_on_path_passes_the_owner_check() {
        // build.sh runs on macOS only: past the root checks it calls BSD
        // /usr/bin/stat -f and /usr/bin/lockf by their full paths (GNU stat
        // and no lockf on Linux) and wants the aarch64-apple-darwin rzup
        // toolchain. The refusals before that are tested on every system.
        if !cfg!(target_os = "macos") {
            eprintln!("skipped: lez/programs/build.sh gets past its root checks only on macOS (BSD stat, lockf)");
            return;
        }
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
