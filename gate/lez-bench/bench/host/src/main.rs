//! Phase B gate bench: runs the gate program (bench/guest) through LEZ
//! v0.4.1's own public-execution path and reports the gas LEZ charges.
//!
//! The program's user ELF (built by ../../build-guest.sh) gets the RISC Zero
//! v1compat kernel attached exactly as LEZ attaches it to deployed programs
//! (lee/state_machine/src/program/mod.rs:207-209 `attach_kernel`).
//!
//! For each case it builds a LEZ genesis state that holds the program
//! (`lee::GenesisBuilder::with_programs_at`: a loader header plus segment
//! chain, as genesis deploys built-ins) and the receiving account, a public
//! transaction whose root call delivers the case's message to an actor of
//! that program, and calls
//! `lee::ValidatedStateDiff::from_public_transaction_metered` with the largest
//! gas limit a transaction may declare, `fee_core::market::MAX_GAS_EXEC`. That
//! is the call the sequencer makes for every charged public transaction
//! (lez/chain_state/src/apply.rs:732-734), which then charges
//! `min(charge.cycles + 0, gas_limit)` (apply.rs:752).
//!
//! Inputs come from the alpha's cross-checked vectors (alpha/vectors/v1-alpha.json)
//! and every signature is verified off-guest with the protocol crate first.
//!
//! Usage: xmr_attest_lez_bench <user-elf> <vectors.json> <out.json>

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};

use borsh::{BorshDeserialize, BorshSerialize};
use lee::{
    Account, AccountId, Actor, ActorState, Authority, GenesisBuilder, PublicTransaction,
    ValidatedStateDiff,
    program::Program,
    public_transaction::{Message, WitnessSet},
};
use lee_core::program::ReceiveInput;
use risc0_zkvm::{ExecutorEnv, default_executor};
use serde_json::{Value, json};
use xmr_attest_protocol::{
    Approval, ApprovalError, Policy, Registry, Statement, bip340, statement_hash, verify_approvals,
};

/// Same borsh layout as the guest's `WireApproval`.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
struct WireApproval {
    observer_id: String,
    signature: [u8; 64],
}

/// Same borsh layout as the guest's `BenchMessage`.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
enum BenchMessage {
    Null,
    Attest {
        registry: Vec<u8>,
        statement: Vec<u8>,
        approvals: Vec<WireApproval>,
        reject_by_panic: bool,
    },
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn named<'a>(list: &'a Value, name: &str) -> &'a Value {
    list.as_array()
        .expect("array")
        .iter()
        .find(|v| v["name"] == name)
        .unwrap_or_else(|| panic!("vector {name} not found"))
}

fn approvals_of(v: &Value) -> Vec<WireApproval> {
    v["approvals"]
        .as_array()
        .expect("approvals")
        .iter()
        .map(|a| WireApproval {
            observer_id: a["observer_id"].as_str().expect("id").to_owned(),
            signature: unhex(a["signature"].as_str().expect("sig")).try_into().expect("64 bytes"),
        })
        .collect()
}

struct Case {
    name: &'static str,
    source: String,
    approvals: usize,
    message: BenchMessage,
    /// What the protocol crate says on the host, checked before running.
    expected: Result<u8, ApprovalError>,
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let usage = "usage: <user-elf> <vectors.json> <out.json>";
    let elf_path = args.get(1).expect(usage);
    let vectors_path = args.get(2).expect(usage);
    let out_path = args.get(3).expect(usage);
    let vectors: Value =
        serde_json::from_str(&std::fs::read_to_string(vectors_path).expect("read vectors")).expect("json");

    // ---- Inputs, from the cross-checked vectors --------------------------------------------
    let v3 = named(&vectors["approvals"], "approvals-valid-exactly-t-3-of-5");
    let v5 = named(&vectors["approvals"], "approvals-valid-all-n-5-of-5");
    let forged = named(&vectors["approvals"], "approvals-bad-signature-s-bit-flipped");
    let example = named(&vectors["attestation_examples"], "attest-typical-observer-1");
    let registry_bytes = unhex(v3["registry"].as_str().unwrap());
    let statement_bytes = unhex(example["statement_bytes"].as_str().unwrap());
    for v in [v5, forged] {
        assert_eq!(v["registry"], v3["registry"], "one registry for every case");
        assert_eq!(v["statement_hash"], v3["statement_hash"], "one statement for every case");
    }

    // ---- Off-guest checks with the protocol crate -------------------------------------------
    let registry = Registry::decode(&registry_bytes).expect("registry decodes");
    let statement = Statement::decode(&statement_bytes).expect("statement decodes");
    assert_eq!(registry.threshold(), 3, "3-of-5 registry");
    assert_eq!(registry.observers().len(), 5, "3-of-5 registry");
    assert_eq!(statement.observer_set_id, registry.observer_set_id(), "statement names the registry");
    statement.check_policy(Policy::StageA).expect("Stage A policy");
    let hash = statement_hash(&statement_bytes);
    assert_eq!(hex(&hash), v3["statement_hash"].as_str().unwrap(), "statement hash matches vectors");
    assert_eq!(hex(&hash), example["statement_hash"].as_str().unwrap());
    // Every signature individually.
    let all5 = approvals_of(v5);
    for a in &all5 {
        let key = registry.public_key_of(&a.observer_id).expect("registered");
        assert!(bip340::verify(key, &hash, &a.signature), "{} verifies", a.observer_id);
    }
    let forged_approvals = approvals_of(forged);
    let forged_ok: Vec<bool> = forged_approvals
        .iter()
        .map(|a| bip340::verify(registry.public_key_of(&a.observer_id).unwrap(), &hash, &a.signature))
        .collect();
    assert_eq!(forged_ok, vec![true, true, false], "forged case: third signature is the forgery");
    println!(
        "off-guest: registry 3-of-5 ok, statement {} bytes ok, hash {}, 5/5 signatures verify, forged case [ok, ok, bad]",
        statement_bytes.len(),
        hex(&hash)
    );

    let attest = |approvals: Vec<WireApproval>, reject_by_panic: bool| BenchMessage::Attest {
        registry: registry_bytes.clone(),
        statement: statement_bytes.clone(),
        approvals,
        reject_by_panic,
    };
    let one = vec![approvals_of(v3)[0].clone()];
    let mut cases = vec![
        Case { name: "null message", source: "-".into(), approvals: 0, message: BenchMessage::Null, expected: Ok(0) },
        Case {
            name: "1 approval (valid, below threshold 3: rejected, exit code)",
            source: "approvals-valid-exactly-t-3-of-5, first approval only".into(),
            approvals: 1,
            message: attest(one.clone(), false),
            expected: Err(ApprovalError::BelowThreshold),
        },
        Case {
            name: "3 approvals (valid, accepted)",
            source: "approvals-valid-exactly-t-3-of-5".into(),
            approvals: 3,
            message: attest(approvals_of(v3), false),
            expected: Ok(3),
        },
        Case {
            name: "5 approvals (valid, accepted)",
            source: "approvals-valid-all-n-5-of-5".into(),
            approvals: 5,
            message: attest(all5.clone(), false),
            expected: Ok(5),
        },
        Case {
            name: "forged: 3rd of 3 signatures forged (rejected, exit code)",
            source: "approvals-bad-signature-s-bit-flipped".into(),
            approvals: 3,
            message: attest(forged_approvals.clone(), false),
            expected: Err(ApprovalError::BadSignature),
        },
        Case {
            name: "forged: same, rejected by panic",
            source: "approvals-bad-signature-s-bit-flipped".into(),
            approvals: 3,
            message: attest(forged_approvals.clone(), true),
            expected: Err(ApprovalError::BadSignature),
        },
    ];
    // Native result of each case must match its expectation.
    for c in &mut cases {
        if let BenchMessage::Attest { approvals, .. } = &c.message {
            let a: Vec<Approval<'_>> = approvals
                .iter()
                .map(|w| Approval { observer_id: &w.observer_id, signature: w.signature })
                .collect();
            assert_eq!(verify_approvals(&registry, &hash, &a), c.expected, "native result for {}", c.name);
        }
    }

    // ---- The program, deployed into a LEZ genesis state --------------------------------------
    let user_elf_file = std::fs::read(elf_path).expect("read user ELF");
    // lee/state_machine/src/program/mod.rs:207-209, `attach_kernel`.
    let binary = risc0_binfmt::ProgramBinary::new(&user_elf_file, risc0_zkos_v1compat::V1COMPAT_ELF).encode();
    let binary_len = binary.len();
    let program = Program::new(Cow::Owned(binary)).expect("valid program binary");
    let user_elf = program.user_elf().expect("user elf");
    let program_account_id = AccountId::from_builtin_program(program.id());
    let receiver_id = AccountId::new([0xA7; 32]);
    let receiver = Actor::new(receiver_id, program_account_id);
    let state = GenesisBuilder::new()
        .with_public_accounts([(receiver_id, Account::default())])
        .with_programs_at([(program_account_id, program.clone(), true)])
        .build();
    let gas_limit = fee_core::market::MAX_GAS_EXEC;
    let (load_segments, loadable) = program_loader_core::loadable_memory(&user_elf).expect("ELF32 program headers");
    println!(
        "program: image id {:08x?}, full binary {} bytes, user ELF {} bytes, PT_LOAD segments {}, loadable memory {} bytes",
        program.id(),
        binary_len,
        user_elf.len(),
        load_segments,
        loadable
    );
    println!("gas limit used: fee_core::market::MAX_GAS_EXEC = {gas_limit}");
    println!("lee prove feature: {}", cfg!(feature = "prove"));

    let mut rows = Vec::new();
    println!(
        "\n{:<62} {:>4} {:>12} {:>12} {:>9}  {}",
        "case", "appr", "LEZ cycles", "gas charged", "success", "revert / error"
    );
    for c in &cases {
        let message_bytes = borsh::to_vec(&c.message).unwrap();
        let tx = PublicTransaction::new(
            Message::try_new(receiver, [(receiver, Authority::None)], BTreeMap::new(), &c.message)
                .expect("message"),
            WitnessSet::from_raw_parts(Vec::new()),
        );
        let started = Instant::now();
        let (charge, result) = ValidatedStateDiff::from_public_transaction_metered(&tx, &state, 1, 0, gas_limit);
        let wall_ms = started.elapsed().as_secs_f64() * 1e3;
        // lez/chain_state/src/apply.rs:752 (public tx: verify_gas = 0).
        let gas_charged = charge.cycles.saturating_add(0).min(gas_limit);
        let (ok, detail, record) = match &result {
            Ok(diff) => {
                let record = diff
                    .public_diff()
                    .get(&receiver_id)
                    .map(|acc| hex(acc.data.actor_state(program_account_id)))
                    .unwrap_or_default();
                (charge.revert.is_none(), charge.revert.clone().unwrap_or_default(), record)
            }
            Err(e) => (false, format!("block-invalid: {e}"), String::new()),
        };
        println!(
            "{:<62} {:>4} {:>12} {:>12} {:>9}  {}",
            c.name, c.approvals, charge.cycles, gas_charged, ok, detail
        );

        // Breakdown outside LEZ: the same ReceiveInput through the same executor, to see the
        // session's segments (user cycles vs. power-of-two padded segment sizes).
        let input = ReceiveInput {
            receiver,
            from: None,
            grants: BTreeSet::new(),
            pre_state: ActorState::empty(),
            message: message_bytes.clone(),
        };
        let mut builder = ExecutorEnv::builder();
        builder.session_limit(Some(gas_limit));
        Program::write_receive_input(&input, &mut builder).expect("input");
        let direct = default_executor().execute(builder.build().unwrap(), program.elf());
        let direct_json = match &direct {
            Ok(info) => {
                let segs: Vec<Value> = info
                    .segments
                    .iter()
                    .map(|s| json!({"po2": s.po2, "user_cycles": s.cycles}))
                    .collect();
                let user: u64 = info.segments.iter().map(|s| u64::from(s.cycles)).sum();
                let padded: u64 = info.segments.iter().map(|s| 1u64 << s.po2).sum();
                println!(
                    "{:<62}      direct executor: info.cycles() = {}, sum(segment user cycles) = {}, sum(2^po2) = {}, segments = {:?}, exit = {:?}",
                    "", info.cycles(), user, padded,
                    info.segments.iter().map(|s| (s.po2, s.cycles)).collect::<Vec<_>>(),
                    info.exit_code
                );
                json!({"info_cycles": info.cycles(), "sum_segment_user_cycles": user, "sum_pow2_segment_sizes": padded,
                       "segments": segs, "exit_code": format!("{:?}", info.exit_code)})
            }
            Err(e) => {
                println!("{:<62}      direct executor: error: {}", "", e.root_cause());
                json!({"error": e.root_cause().to_string()})
            }
        };

        rows.push(json!({
            "case": c.name,
            "vector": c.source,
            "approvals": c.approvals,
            "native_expected": format!("{:?}", c.expected),
            "message_bytes": message_bytes.len(),
            "lez_charge_cycles": charge.cycles,
            "gas_limit": gas_limit,
            "gas_charged": gas_charged,
            "success": ok,
            "revert_or_error": detail,
            "record_written": record,
            "wall_ms_lez_call": wall_ms,
            "direct_executor": direct_json,
        }));
    }

    let out = json!({
        "lez_commit": "347821138182b9daf09b5a8472ef003d959f51b2",
        "lee_prove_feature": cfg!(feature = "prove"),
        "gas_limit": gas_limit,
        "program": {
            "image_id": format!("{:08x?}", program.id()),
            "program_binary_bytes": binary_len,
            "user_elf_path": elf_path,
            "user_elf_bytes": user_elf.len(),
            "pt_load_segments": load_segments,
            "loadable_memory_bytes": loadable,
        },
        "statement_hash": hex(&hash),
        "cases": rows,
    });
    std::fs::write(out_path, serde_json::to_string_pretty(&out).unwrap()).expect("write out");
    println!("\nwrote {out_path}");
}
