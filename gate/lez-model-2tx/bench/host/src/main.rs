//! Verifier's bench: runs the two-transition model of the attestation program
//! (../guest) through LEZ v0.4.1's own metered public execution
//! (`lee::ValidatedStateDiff::from_public_transaction_metered`, the call
//! lez/chain_state/src/apply.rs:732-734 makes) at gas limit MAX_GAS_EXEC, and
//! re-runs each transition alone on the plain executor to split the charge.
//!
//! The observer-set record (registry bytes) lives at genesis in the actor state
//! of PDA(P, observer_set_id); the VerifiedPayment record is created by the
//! program at PDA(P, statement_hash).
//!
//! Usage: xmr_attest_full_bench <user-elf> <vectors.json> <out.json>

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
};

use borsh::{BorshDeserialize, BorshSerialize};
use lee::{
    Account, AccountId, Actor, ActorState, Authority, GenesisBuilder, PublicTransaction,
    ValidatedStateDiff,
    program::Program,
    public_transaction::{Message, WitnessSet},
};
use lee_core::program::{PdaSeed, ReceiveInput};
use risc0_zkvm::{ExecutorEnv, default_executor};
use serde_json::{Value, json};
use xmr_attest_protocol::{Network, Observer, Registry, STAGENET_GENESIS, Statement, bip340, statement_hash};

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
struct WireApproval {
    observer_id: String,
    signature: [u8; 64],
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
enum Msg {
    Null,
    Publish { statement: Vec<u8>, approvals: Vec<WireApproval> },
    Record { statement: Vec<u8>, observer_set_id: [u8; 32], approvals: u8 },
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn named<'a>(list: &'a Value, name: &str) -> &'a Value {
    list.as_array().unwrap().iter().find(|v| v["name"] == name).unwrap_or_else(|| panic!("{name}"))
}

fn approvals_of(v: &Value) -> Vec<WireApproval> {
    v["approvals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| WireApproval {
            observer_id: a["observer_id"].as_str().unwrap().to_owned(),
            signature: unhex(a["signature"].as_str().unwrap()).try_into().unwrap(),
        })
        .collect()
}

fn direct(program: &Program, input: &ReceiveInput, limit: u64) -> Value {
    let mut b = ExecutorEnv::builder();
    b.session_limit(Some(limit));
    Program::write_receive_input(input, &mut b).unwrap();
    match default_executor().execute(b.build().unwrap(), program.elf()) {
        Ok(info) => json!({
            "info_cycles": info.cycles(),
            "sum_2pow_po2": info.segments.iter().map(|s| 1u64 << s.po2).sum::<u64>(),
            "segments": info.segments.iter().map(|s| (s.po2, s.cycles)).collect::<Vec<_>>(),
            "exit": format!("{:?}", info.exit_code),
            "input_frame_bytes": borsh::to_vec(input).unwrap().len() + 4,
        }),
        Err(e) => json!({"error": e.root_cause().to_string()}),
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (elf_path, vectors_path, out_path) = (&a[1], &a[2], &a[3]);
    let vectors: Value = serde_json::from_str(&std::fs::read_to_string(vectors_path).unwrap()).unwrap();
    let v3 = named(&vectors["approvals"], "approvals-valid-exactly-t-3-of-5");
    let v5 = named(&vectors["approvals"], "approvals-valid-all-n-5-of-5");
    let forged = named(&vectors["approvals"], "approvals-bad-signature-s-bit-flipped");
    let example = named(&vectors["attestation_examples"], "attest-typical-observer-1");
    let registry_bytes = unhex(v3["registry"].as_str().unwrap());
    let statement_bytes = unhex(example["statement_bytes"].as_str().unwrap());
    assert_eq!(v5["registry"], v3["registry"]);
    assert_eq!(forged["registry"], v3["registry"]);

    // Off-guest checks.
    let registry = Registry::decode(&registry_bytes).unwrap();
    let statement = Statement::decode(&statement_bytes).unwrap();
    let set_id = registry.observer_set_id();
    assert_eq!(statement.observer_set_id, set_id);
    let hash = statement_hash(&statement_bytes);
    assert_eq!(hex(&hash), v3["statement_hash"].as_str().unwrap());
    for ap in approvals_of(v5) {
        assert!(bip340::verify(registry.public_key_of(&ap.observer_id).unwrap(), &hash, &ap.signature));
    }
    let fo: Vec<bool> = approvals_of(forged)
        .iter()
        .map(|ap| bip340::verify(registry.public_key_of(&ap.observer_id).unwrap(), &hash, &ap.signature))
        .collect();
    assert_eq!(fo, vec![true, true, false]);
    println!(
        "off-guest: registry {} bytes, statement {} bytes, hash {}, 5/5 verify, forged [ok, ok, bad], not_after_lez_height {}",
        registry_bytes.len(),
        statement_bytes.len(),
        hex(&hash),
        statement.not_after_lez_height
    );

    let user_elf = std::fs::read(elf_path).unwrap();
    let binary = risc0_binfmt::ProgramBinary::new(&user_elf, risc0_zkos_v1compat::V1COMPAT_ELF).encode();
    let program = Program::new(Cow::Owned(binary.clone())).unwrap();
    let p = AccountId::from_builtin_program(program.id());
    let set_account = AccountId::for_public_pda(&p, &PdaSeed::new(set_id));
    let record_account = AccountId::for_public_pda(&p, &PdaSeed::new(hash));
    let set_actor = Actor::new(set_account, p);
    let record_actor = Actor::new(record_account, p);
    let set_record = Account::default().with_actor_state(p, ActorState::from(registry_bytes.clone()));
    let state = GenesisBuilder::new()
        .with_public_accounts([(set_account, set_record.clone())])
        .with_programs_at([(p, program.clone(), true)])
        .build();
    let mut written = hash.to_vec();
    written.extend_from_slice(&set_id);
    written.push(3);
    let replay_state = GenesisBuilder::new()
        .with_public_accounts([
            (set_account, set_record.clone()),
            (record_account, Account::default().with_actor_state(p, ActorState::from(written.clone()))),
        ])
        .with_programs_at([(p, program.clone(), true)])
        .build();
    let gas_limit = fee_core::market::MAX_GAS_EXEC;
    let (load_segments, loadable) = program_loader_core::loadable_memory(&user_elf).unwrap();
    println!(
        "program image id {:08x?}; user ELF {} bytes; ProgramBinary {} bytes; PT_LOAD {}; loadable {}; gas limit {}; prove feature {}",
        program.id(),
        user_elf.len(),
        binary.len(),
        load_segments,
        loadable,
        gas_limit,
        cfg!(feature = "prove")
    );

    let publish = |ap: Vec<WireApproval>| Msg::Publish { statement: statement_bytes.clone(), approvals: ap };
    let one = vec![approvals_of(v3)[0].clone()];
    let cases: Vec<(&str, usize, Msg, &lee::V03State, u64, Option<u8>)> = vec![
        ("null message to the observer-set record actor", 0, Msg::Null, &state, 1, None),
        ("1 approval: BelowThreshold, exit 24", 1, publish(one), &state, 1, None),
        ("3 approvals: accepted, VerifiedPayment written", 3, publish(approvals_of(v3)), &state, 1, Some(3)),
        ("5 approvals: accepted, VerifiedPayment written", 5, publish(approvals_of(v5)), &state, 1, Some(5)),
        ("3 approvals, 3rd forged: BadSignature, exit 23", 3, publish(approvals_of(forged)), &state, 1, None),
        ("replay of the 3-approval publication: write-once, exit 32", 3, publish(approvals_of(v3)), &replay_state, 1, Some(3)),
        (
            "3 approvals at block not_after+1: expired (validity window)",
            3,
            publish(approvals_of(v3)),
            &state,
            statement.not_after_lez_height + 1,
            None,
        ),
    ];

    let mut rows = Vec::new();
    for (name, n, msg, st, block_id, t2_count) in cases {
        let tx = PublicTransaction::new(
            Message::try_new(set_actor, [(set_actor, Authority::None), (record_actor, Authority::None)], BTreeMap::new(), &msg)
                .unwrap(),
            WitnessSet::from_raw_parts(Vec::new()),
        );
        let tx_bytes = borsh::to_vec(&tx).unwrap().len();
        let (charge, result) = ValidatedStateDiff::from_public_transaction_metered(&tx, st, block_id, 0, gas_limit);
        let gas_charged = charge.cycles.min(gas_limit);
        let (status, record) = match &result {
            Ok(diff) => (
                charge.revert.clone().unwrap_or_else(|| "success".into()),
                diff.public_diff().get(&record_account).map(|acc| hex(acc.data.actor_state(p))).unwrap_or_default(),
            ),
            Err(e) => (format!("block-invalid: {e}"), String::new()),
        };
        // Each transition alone on the plain executor.
        let t1_input = ReceiveInput {
            receiver: set_actor,
            from: None,
            grants: BTreeSet::new(),
            pre_state: ActorState::from(registry_bytes.clone()),
            message: borsh::to_vec(&msg).unwrap(),
        };
        let t1 = direct(&program, &t1_input, gas_limit);
        let t2 = t2_count.map(|count| {
            let t2_input = ReceiveInput {
                receiver: record_actor,
                from: Some(set_actor),
                // execution_state.rs:1594-1597: a delivery whose PDA seed derives the receiver
                // carries a grant over the receiver.
                grants: BTreeSet::from([record_actor]),
                pre_state: st
                    .get_account_by_id_ref(record_account)
                    .map(|acc| acc.data.actor_state(p).clone())
                    .unwrap_or_else(ActorState::empty),
                message: borsh::to_vec(&Msg::Record { statement: statement_bytes.clone(), observer_set_id: set_id, approvals: count })
                    .unwrap(),
            };
            direct(&program, &t2_input, gas_limit)
        });
        let t1c = t1["info_cycles"].as_u64();
        let t2c = t2.as_ref().and_then(|v| v["info_cycles"].as_u64());
        println!(
            "{name:<62} appr {n}  LEZ charge {:>9}  gas charged {:>9}  [{status}]\n    direct T1 {:?} (exit {}), direct T2 {:?} (exit {}), T1+T2 {:?}; tx {} bytes; record {}",
            charge.cycles,
            gas_charged,
            t1c,
            t1["exit"],
            t2c,
            t2.as_ref().map(|v| v["exit"].clone()).unwrap_or(Value::Null),
            t1c.zip(t2c).map(|(x, y)| x + y),
            tx_bytes,
            if record.is_empty() { "-" } else { &record }
        );
        rows.push(json!({
            "case": name, "approvals": n, "block_id": block_id,
            "lez_charge_cycles": charge.cycles, "gas_limit": gas_limit, "gas_charged": gas_charged,
            "status": status, "record_written": record, "tx_borsh_bytes": tx_bytes,
            "direct_t1": t1, "direct_t2": t2,
        }));
    }

    // ---- Maximum-size inputs the addendum allows, from fixed test keys ---------------------
    // Secret keys [i; 32] (i = 1..=n), aux_rand [0; 32]; observer ids of 64 characters
    // (OBSERVER_ID_MAX_LEN), app_id of 128 characters (APP_ID_MAX_LEN). Every signature is
    // verified off-guest before use. n = 5 (the alpha's 3-of-5) and n = 16 (MAX_OBSERVERS, 9-of-16).
    let mut max_rows = Vec::new();
    for (n, t, counts) in [(5usize, 3u8, vec![3usize, 5]), (16, 9, vec![9, 16])] {
        let secrets: Vec<[u8; 32]> = (1..=n as u8).map(|i| [i; 32]).collect();
        let ids: Vec<String> = (1..=n).map(|i| format!("{i:02}{}", "x".repeat(62))).collect();
        let observers = secrets
            .iter()
            .zip(&ids)
            .map(|(s, id)| Observer { observer_id: id.clone(), public_key: bip340::public_key(s).unwrap() })
            .collect();
        let reg = Registry::new(t, observers, 7).unwrap();
        let reg_bytes = reg.encode();
        let st = Statement {
            agreement_id: [0x11; 32],
            app_id: "a".repeat(128),
            xmr_network: Network::Stagenet,
            xmr_chain_id: STAGENET_GENESIS,
            recipient_commitment: [0x22; 32],
            amount_atomic: 100_000_000_000,
            txid: [0x33; 32],
            output_index: 1,
            deposit_height: 2_267_600,
            deposit_block_hash: [0x44; 32],
            confirmations_required: 10,
            unlock_time_required: 0,
            observer_set_id: reg.observer_set_id(),
            not_after_lez_height: 920_000,
        };
        let st_bytes = st.encode().unwrap();
        let h = statement_hash(&st_bytes);
        let sigs: Vec<[u8; 64]> = secrets.iter().map(|s| bip340::sign(s, &h, &[0u8; 32]).unwrap()).collect();
        for (i, sig) in sigs.iter().enumerate() {
            assert!(bip340::verify(reg.public_key_of(&ids[i]).unwrap(), &h, sig), "max-size signature {i} verifies");
        }
        let sid = reg.observer_set_id();
        let s_acc = AccountId::for_public_pda(&p, &PdaSeed::new(sid));
        let r_acc = AccountId::for_public_pda(&p, &PdaSeed::new(h));
        let (s_act, r_act) = (Actor::new(s_acc, p), Actor::new(r_acc, p));
        let st_state = GenesisBuilder::new()
            .with_public_accounts([(s_acc, Account::default().with_actor_state(p, ActorState::from(reg_bytes.clone())))])
            .with_programs_at([(p, program.clone(), true)])
            .build();
        println!(
            "max-size inputs: n {n}, t {t}, registry {} bytes, statement {} bytes, hash {}, {n}/{n} signatures verify off-guest",
            reg_bytes.len(),
            st_bytes.len(),
            hex(&h)
        );
        for k in counts {
            let msg = Msg::Publish {
                statement: st_bytes.clone(),
                approvals: (0..k).map(|i| WireApproval { observer_id: ids[i].clone(), signature: sigs[i] }).collect(),
            };
            let tx = PublicTransaction::new(
                Message::try_new(s_act, [(s_act, Authority::None), (r_act, Authority::None)], BTreeMap::new(), &msg).unwrap(),
                WitnessSet::from_raw_parts(Vec::new()),
            );
            let tx_bytes = borsh::to_vec(&tx).unwrap().len();
            let (charge, result) = ValidatedStateDiff::from_public_transaction_metered(&tx, &st_state, 1, 0, gas_limit);
            let status = match &result {
                Ok(_) => charge.revert.clone().unwrap_or_else(|| "success".into()),
                Err(e) => format!("block-invalid: {e}"),
            };
            let record = result
                .ok()
                .and_then(|d| d.public_diff().get(&r_acc).map(|a| hex(a.data.actor_state(p))))
                .unwrap_or_default();
            println!(
                "max-size n={n} t={t} approvals {k:>2}: LEZ charge {:>9}  gas charged {:>9}  [{status}]  tx {tx_bytes} bytes  record {}",
                charge.cycles,
                charge.cycles.min(gas_limit),
                if record.is_empty() { "-" } else { &record[..16] }
            );
            max_rows.push(json!({"n": n, "t": t, "approvals": k, "registry_bytes": reg_bytes.len(),
                "statement_bytes": st_bytes.len(), "statement_hash": hex(&h), "lez_charge_cycles": charge.cycles,
                "gas_charged": charge.cycles.min(gas_limit), "status": status, "tx_borsh_bytes": tx_bytes,
                "record_written": record}));
        }
    }

    let out = json!({
        "lez_commit": "347821138182b9daf09b5a8472ef003d959f51b2",
        "prove_feature": cfg!(feature = "prove"),
        "gas_limit": gas_limit,
        "program": {"image_id": format!("{:08x?}", program.id()), "user_elf_bytes": user_elf.len(),
                    "program_binary_bytes": binary.len(), "pt_load": load_segments, "loadable_memory": loadable},
        "statement_hash": hex(&hash), "observer_set_id": hex(&set_id),
        "cases": rows,
        "max_size_cases": max_rows,
    });
    std::fs::write(out_path, serde_json::to_string_pretty(&out).unwrap()).unwrap();
    println!("wrote {out_path}");
}
