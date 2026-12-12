//! The `lez_agreement_required` gate through the built binary (phase D,
//! `spec/LEZ-PROGRAMS-v1-alpha.md` sections 1 and 7.6): exit status and the
//! one JSON object on stdout. Nothing reaches a daemon, a wallet RPC or an
//! observer: the observers' token files do not exist, so `bootstrap` stops at
//! each one before connecting.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{json, Value};
use xmr_attest_protocol::{bip340, hex, Network, Observer, Registry, MAINNET_GENESIS};
use xmr_pilot_json::{registry_json, Agreement};

/// Not a Monero address: a marker to look for in every output.
const ADDRESS: &str = "placeholder-recipient-address-for-cli-tests";

/// A coordinator folder with one agreement that was never bootstrapped.
fn coordinator(name: &str, lez_agreement_required: Option<bool>) -> (PathBuf, String) {
    let dir = std::env::temp_dir().join(format!("xmr-coordinator-cli-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let registry = Registry::new(
        3,
        (1..=5u8).map(|i| Observer { observer_id: format!("observer-{i}"), public_key: bip340::public_key(&[i; 32]).unwrap() }).collect(),
        1,
    )
    .unwrap();
    let observers: Vec<Value> = (1..=5u8)
        .map(|i| {
            json!({
                "observer_id": format!("observer-{i}"),
                "api_url": format!("https://127.0.0.1:{}", 47980 + u16::from(i)),
                "tls_fingerprint": hex::encode(&[i; 32]),
                "token_file": dir.join(format!("missing-token-{i}")).display().to_string(),
            })
        })
        .collect();
    let mut cfg = json!({
        "network": "regtest",
        "daemon": {"url": "http://127.0.0.1:18081", "tls_fingerprint": ""},
        "wallet_rpc_binary": "/nonexistent/monero-wallet-rpc", "wallet_rpc_port": 18300,
        "app_id": "xmr-attestation-pilot-test", "confirmations_required": "10", "not_after_lez_height": "100",
        "deployment": registry_json(&registry),
        "observers": observers,
    });
    if let Some(required) = lez_agreement_required {
        cfg["lez_agreement_required"] = json!(required);
    }
    fs::write(dir.join("coordinator.json"), cfg.to_string()).unwrap();
    let agreement_id = [9u8; 32];
    let id = hex::encode(&agreement_id);
    let agreement = Agreement {
        agreement_id,
        app_id: "xmr-attestation-pilot-test".into(),
        xmr_network: Network::Regtest,
        xmr_chain_id: MAINNET_GENESIS,
        recipient_commitment: [8; 32],
        amount_atomic: 1_000_000,
        confirmations_required: 10,
        unlock_time_required: 0,
        observer_set_id: registry.observer_set_id(),
        not_after_lez_height: 100,
    };
    fs::create_dir_all(dir.join("agreements").join(&id)).unwrap();
    let record = json!({
        "agreement": agreement.to_json(), "recipient_address": ADDRESS, "restore_height": "1",
        "wallet_file": "test", "created_at": 0, "bootstrap": {}, "candidate": null,
    });
    fs::write(dir.join("agreements").join(&id).join("agreement.json"), record.to_string()).unwrap();
    let secrets = dir.join("secrets").join("agreements");
    fs::create_dir_all(&secrets).unwrap();
    let secrets_file = secrets.join(format!("{id}.json"));
    fs::write(&secrets_file, json!({"spend_key": "00", "view_key": "00", "wallet_password": "test"}).to_string()).unwrap();
    fs::set_permissions(&secrets_file, fs::Permissions::from_mode(0o600)).unwrap();
    (dir, id)
}

/// Runs the binary; returns its exit status and the JSON object it printed.
fn coordinator_cmd(args: &[&str]) -> (Option<i32>, Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_xmr-coordinator")).args(args).output().unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    let value: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| panic!("{e}: {stdout:?}"));
    (out.status.code(), value)
}

fn agreement_cmd(cmd: &str, dir: &Path, id: &str) -> (Option<i32>, Value) {
    coordinator_cmd(&[cmd, "--data", dir.to_str().unwrap(), "--agreement", id])
}

#[test]
fn address_and_bootstrap_exit_1_until_the_lez_agreement_exists() {
    let (dir, id) = coordinator("gated", Some(true));
    for cmd in ["address", "bootstrap"] {
        let (code, v) = agreement_cmd(cmd, &dir, &id);
        assert_eq!(code, Some(1), "{cmd}: {v}");
        assert_eq!(v["status"], json!("error"));
        let detail = v["detail"].as_str().unwrap();
        assert!(detail.starts_with("lez_agreement_required: the agreement does not exist on LEZ yet"), "{cmd}: {detail}");
        assert!(!v.to_string().contains(ADDRESS), "{cmd}: {v}");
    }
    // `admin create-agreement` writes the file once AGR reads back.
    let lez = json!({"deployment": "throwaway-test", "zone_id": "zone", "consumer_program": "program",
                     "agr_block": "42", "created_at_lez_height": "41"});
    fs::write(dir.join("agreements").join(&id).join("lez-agreement.json"), lez.to_string()).unwrap();
    let (code, v) = agreement_cmd("address", &dir, &id);
    assert_eq!(code, Some(0), "{v}");
    assert_eq!(v["recipient_address"], json!(ADDRESS));
    assert_eq!(v["lez_agreement"], lez);
    let (code, v) = agreement_cmd("bootstrap", &dir, &id);
    assert_eq!(code, Some(0), "{v}");
    assert_eq!(v["accepted"], json!(0));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn without_the_option_address_needs_no_lez_agreement() {
    let (dir, id) = coordinator("open", None);
    let (code, v) = agreement_cmd("address", &dir, &id);
    assert_eq!(code, Some(0), "{v}");
    assert_eq!(v, json!({"agreement_id": id, "recipient_address": ADDRESS, "amount_atomic": "1000000", "xmr_network": "regtest"}));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn usage_names_the_address_command() {
    let (code, v) = coordinator_cmd(&[]);
    assert_eq!(code, Some(1));
    assert!(v["detail"].as_str().unwrap().contains("| address |"), "{v}");
}
