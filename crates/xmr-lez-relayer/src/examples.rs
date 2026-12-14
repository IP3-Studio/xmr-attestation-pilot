//! The README's example outputs, produced against the fake chain:
//! `cargo test -p xmr-lez-relayer examples -- --ignored --nocapture`.

use serde_json::Value;
use xmr_lez_client::wire::records::{Agreement, AgrRecord, CfgRecord};
use xmr_lez_client::wire::records::{ActRecord, OutRecord, SetRecord, UsedRecord};
use xmr_lez_client::wire::{pda, AttestMsg, ConsumerMsg, Record};

use crate::args::{Command, PlanOp, RegistryTarget};
use crate::testkit::{dry_run_text, sent_text, tx_bytes, World, AGREEMENT, APP_ID, C, P};

fn show(title: &str, r: &crate::Report) {
    println!("### {title} (exit {})\n{}\n", r.exit, serde_json::to_string_pretty(&r.json).unwrap());
}

/// Replaces the scratch folder in printed paths.
fn tidy(mut v: Value, w: &World) -> Value {
    if let Some(s) = v.get("evidence").and_then(Value::as_str) {
        v["evidence"] = Value::String(s.replace(&w.dir.display().to_string(), "<deployment>"));
    }
    v
}

#[test]
#[ignore]
fn print_examples() {
    let w = World::new("examples");
    let st = w.statement.clone();
    let hash = w.pkg.statement_hash;
    w.allow(false);
    w.chain.put_record(P, pda::set_seed(&w.registry.observer_set_id()), &SetRecord { registry: w.registry.encode() });
    let pkg = w.package_path();
    let run = |c: Command| crate::run(&w.env(), &c);

    show("plan publish", &run(Command::Plan { op: PlanOp::Publish, package: pkg.clone(), action_reference: None }));

    let tx = [0x7a; 32];
    let msg = AttestMsg::Publish { statement: w.pkg.statement_bytes.clone(), approvals: w.wire_approvals(&w.pkg.statement_bytes, &[1, 2, 3]) };
    w.wallet.push(&dry_run_text(None, 1_500_000), "", 0).push(&sent_text(&tx), "", 0);
    let out_account = pda::account(&P, &pda::out_seed(st.xmr_network.code(), &st.txid, st.output_index));
    let out = OutRecord { statement_hash: hash, vp_account: w.vp_account() };
    w.chain.include_on_poll(tx, 41, true, tx_bytes(&msg.encode()), vec![
        (w.vp_account(), P, w.vp_record(&w.pkg.statement_bytes, 41).encode()),
        (out_account, P, out.encode()),
    ]);
    show("publish", &run(Command::Publish { package: pkg.clone() }));
    show("publish, again", &run(Command::Publish { package: pkg.clone() }));

    // The admin's records for consumption.
    let action = pda::action_reference(&AGREEMENT);
    w.chain.put_record(C, pda::cfg_seed(APP_ID), &CfgRecord {
        app_id: APP_ID.into(),
        paused: false,
        min_threshold: 3,
        max_amount_atomic: 10_000_000_000_000,
        allowed_sets: vec![w.registry.observer_set_id()],
        attest_program: P,
    });
    w.chain.put_record(C, pda::agr_seed(APP_ID, &AGREEMENT), &AgrRecord(Agreement {
        app_id: APP_ID.into(),
        agreement_id: AGREEMENT,
        recipient_commitment: st.recipient_commitment,
        amount_atomic: st.amount_atomic,
        xmr_network: st.xmr_network.code(),
        xmr_chain_id: st.xmr_chain_id,
        confirmations_required: st.confirmations_required,
        observer_set_id: st.observer_set_id,
        not_after_lez_height: st.not_after_lez_height,
        action_reference: action,
        beneficiary: [0xbf; 32],
        created_at_lez_height: 12,
    }));
    show("plan consume", &run(Command::Plan { op: PlanOp::Consume, package: pkg.clone(), action_reference: None }));
    let tx2 = [0x6b; 32];
    let cmsg = ConsumerMsg::Consume { statement: w.pkg.statement_bytes.clone(), action_reference: action, attest_program: P };
    let used = UsedRecord { statement_hash: hash, action_reference: action, consumed_at_lez_height: 44 };
    let act = ActRecord { app_id: APP_ID.into(), agreement_id: AGREEMENT, action_reference: action, beneficiary: [0xbf; 32], statement_hash: hash, completed_at_lez_height: 44 };
    w.wallet.push(&dry_run_text(None, 400_000), "", 0).push(&sent_text(&tx2), "", 0);
    w.chain.include_on_poll(tx2, 44, true, tx_bytes(&cmsg.encode()), vec![
        (pda::account(&C, &pda::used_seed(APP_ID, &AGREEMENT)), C, used.encode()),
        (pda::account(&C, &pda::act_seed(APP_ID, &AGREEMENT)), C, act.encode()),
    ]);
    show("consume", &run(Command::Consume { package: pkg.clone(), action_reference: None }));
    show("status", &run(Command::Status { app_id: APP_ID.into(), agreement_id: AGREEMENT }));
    show("registry --set-id", &run(Command::Registry(RegistryTarget::SetId(w.registry.observer_set_id()))));

    // Refusals.
    let w2 = World::new("examples-2");
    w2.allow(true);
    show("publish, app paused", &crate::run(&w2.env(), &Command::Publish { package: w2.package_path() }));
    let other = w2.statement_bytes_with(|s| s.deposit_height = 7);
    w2.allow(false);
    w2.chain.put(w2.vp_account(), P, w2.vp_record(&other, 30).encode());
    let omsg = AttestMsg::Publish { statement: other.clone(), approvals: w2.wire_approvals(&other, &[2, 3, 4]) };
    w2.chain.add_block(30, tx_bytes(&omsg.encode()));
    let r = crate::run(&w2.env(), &Command::Publish { package: w2.package_path() });
    show("publish, another statement already published", &crate::Report { json: tidy(r.json, &w2), exit: r.exit });
    std::fs::write(w2.package_path(), b"{\"format\": \"xmr-attestation-package/v1-alpha\"}").unwrap();
    show("publish, bad package", &crate::run(&w2.env(), &Command::Publish { package: w2.package_path() }));
}

/// Writes the inputs of a live run on a throwaway deployment into
/// `$XMR_RELAYER_LIVE_OUT`: `observers.json` (the fixed test set, 3 of 5,
/// for `xmr-lez-admin register-set`), `attestation.json` (a package signed by
/// observers 5 to 1, in that order, so that R5's sorting shows) and
/// `attestation-other.json` (another statement for the same agreement, for
/// R7's conflict evidence). Test keys only: `[i; 32]`.
/// `XMR_RELAYER_LIVE_OUT=DIR cargo test -p xmr-lez-relayer write_live_inputs -- --ignored`
#[test]
#[ignore]
fn write_live_inputs() {
    let Some(dir) = std::env::var_os("XMR_RELAYER_LIVE_OUT").map(std::path::PathBuf::from) else {
        return;
    };
    let reg = crate::testkit::registry(3, 5);
    let st = crate::testkit::statement(reg.observer_set_id(), crate::testkit::NOT_AFTER);
    let mut other = st.clone();
    other.deposit_height += 1;
    let write = |name: &str, v: &Value| std::fs::write(dir.join(name), serde_json::to_vec_pretty(v).unwrap()).unwrap();
    write("observers.json", &xmr_pilot_json::registry_json(&reg));
    write("attestation.json", &crate::testkit::package_json(&st, &reg, &[5, 4, 3, 2, 1]));
    write("attestation-other.json", &crate::testkit::package_json(&other, &reg, &[1, 2, 3]));
    // A second agreement, for `plan` submitted by another payer.
    let mut b = st.clone();
    b.agreement_id = [0x43; 32];
    b.txid = [0x34; 32];
    write("attestation-b.json", &crate::testkit::package_json(&b, &reg, &[1, 2, 3, 4, 5]));
    // The coordinator's records, never bootstrapped, for `xmr-lez-admin
    // create-agreement --coordinator-data DIR/coord`: the first agreement,
    // and two more with their packages (`attestation-c.json`, for
    // `block-agreement`; `attestation-d.json`, for a consume that reverts).
    let coord = |st: &xmr_attest_protocol::Statement| {
        let a = xmr_pilot_json::Agreement {
            agreement_id: st.agreement_id,
            app_id: st.app_id.clone(),
            xmr_network: st.xmr_network,
            xmr_chain_id: st.xmr_chain_id,
            recipient_commitment: st.recipient_commitment,
            amount_atomic: st.amount_atomic,
            confirmations_required: st.confirmations_required,
            unlock_time_required: st.unlock_time_required,
            observer_set_id: st.observer_set_id,
            not_after_lez_height: st.not_after_lez_height,
        };
        let folder = dir.join("coord").join("agreements").join(xmr_lez_client::wire::ids::to_hex(&st.agreement_id));
        std::fs::create_dir_all(&folder).unwrap();
        let record = serde_json::json!({"agreement": a.to_json(), "bootstrap": {}, "candidate": null, "address_withheld": true});
        std::fs::write(folder.join("agreement.json"), serde_json::to_vec_pretty(&record).unwrap()).unwrap();
    };
    coord(&st);
    for (name, n) in [("attestation-c.json", 0x44u8), ("attestation-d.json", 0x45)] {
        let mut x = st.clone();
        x.agreement_id = [n; 32];
        x.txid = [n; 32];
        write(name, &crate::testkit::package_json(&x, &reg, &[1, 2, 3]));
        coord(&x);
    }
}
