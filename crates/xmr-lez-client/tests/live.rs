//! Records the JSON-RPC reply shapes and the wallet's outputs from a live
//! throwaway sequencer, and runs the wallet driver, the identity check and
//! the submit sequence against it. Ignored by default: it needs the sandbox
//! off (loopback, the wallet binary), a sequencer started with
//! `lez_standalone.py` (default genesis) and these variables:
//!
//! - `XMR_LEZ_LIVE_PORT`: its RPC port P;
//! - `XMR_LEZ_LIVE_HOME`: its `lez_standalone.py` home;
//! - `XMR_LEZ_LIVE_BIN`: the folder of the in-process `wallet`;
//! - `XMR_LEZ_LIVE_DIR`: a scratch folder for the wallet home.
//!
//! With `XMR_LEZ_LIVE_RECORD=1` it (re)writes the fixtures under
//! `tests/fixtures/{rpc,wallet}/`; without, it only checks. It funds nothing
//! and sends nothing: the only payer is a fresh, unfunded account, so the
//! submit sequence must stop at `PayerUnderfunded` or earlier.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};
use xmr_lez_client::identity::{check_sequencer, SystemProbe};
use xmr_lez_client::rpc::{HttpTransport, Rpc, Transport};
use xmr_lez_client::submit::{self, Op, Plan, PollPolicy, Readback, Stage, SubmitEnv};
use xmr_lez_client::wallet::{self, ActorArg, ProgramCall, Purpose, Wallet, WalletExec};
use xmr_lez_client::wire::ids;
use xmr_lez_client::TxLog;

/// LEZ's published test account `PRIVATE_KEY_PUB_ACC_A` (standalone README,
/// "Funded test accounts"): funded by the pre-genesis state on every chain.
/// Only read here.
const TEST_ACCOUNT_B58: &str = "7VDm7YRPvimbZgCzuFqCGf6RwPsTV3XY5W9DzT71oain";

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// Writes a fixture when recording.
fn save(rel: &str, contents: &str) {
    if std::env::var_os("XMR_LEZ_LIVE_RECORD").is_some() {
        std::fs::write(fixtures().join(rel), contents).unwrap();
    }
}

/// Posts one request and saves the raw reply body.
fn record(t: &HttpTransport, name: &str, method: &str, params: Value) -> String {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
    let text = t.post(method, &body).unwrap_or_else(|e| panic!("{method}: {e}"));
    save(&format!("rpc/{name}.json"), &format!("{text}\n"));
    println!("{name}: {}", if text.len() > 300 { format!("{}…", &text[..300]) } else { text.clone() });
    text
}

#[test]
#[ignore = "needs a live throwaway sequencer and the sandbox off"]
fn live_shapes_and_driver() {
    let port: u16 = env("XMR_LEZ_LIVE_PORT").parse().unwrap();
    let seq_home = PathBuf::from(env("XMR_LEZ_LIVE_HOME"));
    let bin = PathBuf::from(env("XMR_LEZ_LIVE_BIN")).join("wallet");
    let dir = PathBuf::from(env("XMR_LEZ_LIVE_DIR"));
    std::fs::create_dir_all(fixtures().join("rpc")).unwrap();
    std::fs::create_dir_all(fixtures().join("wallet")).unwrap();

    // 1. RPC shapes.
    let t = HttpTransport::loopback(port);
    let test_account = ids::account_id_from_base58(TEST_ACCOUNT_B58).unwrap();
    let absent = [0x5c; 32];
    record(&t, "checkHealth", "checkHealth", json!([]));
    record(&t, "getZoneId", "getZoneId", json!([]));
    record(&t, "getLastBlockId", "getLastBlockId", json!([]));
    record(&t, "getBlock", "getBlock", json!([1]));
    record(&t, "getBlock-unknown", "getBlock", json!([u64::MAX]));
    record(&t, "getTransaction-unknown", "getTransaction", json!([ids::to_hex(&[7; 32])]));
    record(&t, "getTransactionReceipt-unknown", "getTransactionReceipt", json!([ids::to_hex(&[7; 32])]));
    record(&t, "getFeeState", "getFeeState", json!([]));
    record(&t, "getSequencerStatus", "getSequencerStatus", json!([]));
    record(&t, "getAccount-absent", "getAccount", json!([ids::to_base58(&absent)]));
    record(&t, "getAccount-test-account", "getAccount", json!([TEST_ACCOUNT_B58]));
    record(&t, "getAccountBalance-test-account", "getAccountBalance", json!([TEST_ACCOUNT_B58]));
    record(&t, "getAccountsNonces", "getAccountsNonces", json!([[TEST_ACCOUNT_B58]]));
    let view = |account: &[u8; 32], program: &[u8; 32]| {
        json!([{"account_id": ids::to_base58(account), "program_account_id": ids::to_base58(program)}])
    };
    record(&t, "getAccountView-native", "getAccountView", view(&test_account, &ids::NATIVE_TOKEN_PROGRAM_ID));
    record(&t, "getAccountView-other-program", "getAccountView", view(&test_account, &ids::PROGRAM_LOADER_ACCOUNT_ID));
    record(&t, "getAccountView-absent", "getAccountView", view(&absent, &ids::PROGRAM_LOADER_ACCOUNT_ID));
    record(&t, "getAccountView-clock", "getAccountView", view(&ids::CLOCK_ACCOUNT_ID, &ids::CLOCK_PROGRAM_ID));

    // The typed client on the same server.
    let rpc = Rpc::new(HttpTransport::loopback(port));
    rpc.check_health().unwrap();
    let zone = rpc.get_zone_id().unwrap();
    assert_eq!(rpc.get_account_balance(&test_account).unwrap(), 10_000_000_000_000);
    let clock = rpc.get_account_view(&ids::CLOCK_ACCOUNT_ID, &ids::CLOCK_PROGRAM_ID).unwrap().unwrap();
    assert!(!clock.state(&ids::CLOCK_PROGRAM_ID).is_empty(), "the wire crate's clock ids name the clock's state");
    let other = rpc.get_account_view(&test_account, &ids::PROGRAM_LOADER_ACCOUNT_ID).unwrap().unwrap();
    assert!(other.state(&ids::PROGRAM_LOADER_ACCOUNT_ID).is_empty(), "exists, no state for that program");
    assert_eq!(rpc.get_account_view(&absent, &ids::PROGRAM_LOADER_ACCOUNT_ID).unwrap(), None);

    // 2. The identity check (8.1): ok with the right zone, unknown with another.
    let state = check_sequencer(&SystemProbe, &rpc, &seq_home, port, &zone);
    println!("identity: {state:?}");
    assert!(state.is_ok(), "{state:?}");
    assert_eq!(check_sequencer(&SystemProbe, &rpc, &seq_home, port, &[0; 32]).label(), "unknown");
    // A home that is not the sequencer's: down or unknown, never ok.
    let other_home = dir.join("not-a-home");
    std::fs::create_dir_all(&other_home).unwrap();
    assert_eq!(check_sequencer(&SystemProbe, &rpc, &other_home, port, &zone).label(), "unknown");

    // 3. The wallet driver: config first, account creation before the zone is
    // pinned (as init does), then the zone pinned.
    let home = dir.join("wallet-shapes");
    let first_run = dir.join("wallet-shapes.first-run.txt");
    wallet::write_config(&home, port, None).unwrap();
    let w = Wallet::new(&bin, &home, port, None).with_first_run_file(&first_run);
    let out = w.run(&wallet::account_new_args("shapes"), Purpose::CreateAccount).unwrap();
    assert!(out.first_run);
    let acct = wallet::parse_account_new(&out.stdout).expect("account new parsed");
    save("wallet/account-new-live.txt", &out.stdout);
    println!("account: {} key {} mode warnings {:?}", ids::to_base58(&acct.account_id), acct.initial_key, out.mode_warnings);
    let first = std::fs::read_to_string(&first_run).unwrap();
    assert!(first.contains("Recovery phrase"), "the phrase went to the first-run file");
    assert!(!out.stdout.contains("Recovery"));

    let w = Wallet::new(&bin, &home, port, Some(zone)).with_first_run_file(&first_run);
    // Not pinned yet: refused.
    assert!(w.run(&["check-health".to_owned()], Purpose::Transact).is_err());
    w.write_config().unwrap();
    let health = w.run(&["check-health".to_owned()], Purpose::Transact).unwrap();
    println!("check-health status {:?}, {} mode warnings", health.status, health.mode_warnings.len());

    // 4. Dry runs (nothing is sent by a dry run).
    let call = ProgramCall {
        program: ids::CLOCK_PROGRAM_ID,
        message: vec![0xff],
        to: ActorArg::Account { id: ids::CLOCK_ACCOUNT_ID, program: Some(ids::CLOCK_PROGRAM_ID), sign: false },
        actors: vec![],
        payer: Some(acct.account_id),
    };
    let dry = w.run(&call.args(true), Purpose::Transact).unwrap();
    save("wallet/dry-run-live.txt", &dry.stdout);
    save("wallet/dry-run-live.stderr.txt", &dry.stderr);
    println!("dry run (clock, bad message): status {:?}\n{}{}", dry.status, dry.stdout, dry.stderr);
    let parsed = wallet::parse_dry_run(&dry.stdout);
    println!("parsed: {parsed:?}");

    let transfer = w.run(&wallet::transfer_args(&acct.account_id, &acct.initial_key, 1, true), Purpose::Transact).unwrap();
    save("wallet/dry-run-live-transfer.txt", &transfer.stdout);
    save("wallet/dry-run-live-transfer.stderr.txt", &transfer.stderr);
    println!("dry run (transfer from an unfunded account): status {:?}\n{}{}", transfer.status, transfer.stdout, transfer.stderr);

    // 5. The submit sequence with an unfunded payer: it must stop before
    // sending (refused in simulation, lez_error, or PayerUnderfunded).
    let log_dir = dir.join("deployment");
    std::fs::create_dir_all(&log_dir).unwrap();
    let log = TxLog::in_dir(&log_dir);
    let sleep = |d: Duration| std::thread::sleep(d);
    let env = SubmitEnv { rpc: &rpc, wallet: &w, log: &log, poll: PollPolicy::default(), sleep: &sleep, identity: &submit::no_recheck };
    let plan = Plan::call(Op::SetPaused, &call, None, None).unwrap();
    let o = submit::submit(&env, &plan, &mut |_| Readback::NotHeld);
    println!("submit outcome: {}", o.to_json());
    assert!(
        matches!(o.stage, Stage::RefusedInSimulation | Stage::LezError | Stage::RefusedLocally),
        "nothing may be sent: {o:?}"
    );
    let fund = Plan::fund(acct.account_id, &acct.initial_key, 1);
    let o = submit::submit(&env, &fund, &mut |_| Readback::NotHeld);
    println!("fund outcome: {}", o.to_json());
    // The wallet's own pre-check refuses before any report (`Can not pay for operation`).
    assert_eq!((o.stage, o.code_name.as_deref()), (Stage::RefusedLocally, Some("PayerUnderfunded")), "{o:?}");
    // The clock call above: the guest panics, so lez_error, never sent.
    assert_eq!(log.entries().unwrap().len(), 2);
    // The account was never funded: it does not exist on chain.
    assert_eq!(rpc.get_account_balance(&acct.account_id).unwrap(), 0);
    println!("tx-log:\n{}", std::fs::read_to_string(&log.path).unwrap_or_default());
}
