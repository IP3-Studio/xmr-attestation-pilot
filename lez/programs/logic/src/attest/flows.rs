//! P's whole flows through the simulator (design 9.1: "Flow simulator",
//! "Expiry edges", "No panics"; 5.1, 5.2; the host-side halves of 9.2's ATT,
//! OUT, EXP, ADM and MAL cases).
//!
//! Every refusal is checked to leave the committed state exactly as it was
//! (`Sim::snapshot`), every success to leave only final tags, and every
//! refusal before A7 to have verified no signature (`common::verifier_calls`
//! counts across all deliveries of a transaction).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use lee_core::account::{AccountId, Actor};
use lee_core::program::{ReceiveInput, Response};
use xmr_attest_protocol::{Observer, Registry, Statement};
use xmr_lez_wire::clock::{ClockReply, StateReply};
use xmr_lez_wire::pda::{app_seed, out_seed, set_seed, vp_seed};
use xmr_lez_wire::records::{
    AllowedSet, AppRecord, OutRecord, SetRecord, VpPending, VpRecord, ATTEST_FINAL_TAGS, TAG_OUT, TAG_VP,
};
use xmr_lez_wire::{AttestMsg, Record, WireApproval};

use super::handle;
use super::tests::{params, ADMIN, P};
use crate::common::{self, clock_actor, ExitCode, Outcome};
use crate::sim::{self, fixture, pda_actor, Corpus, Receipt, Sim, SimError, Tx};

const RELAYER: [u8; 32] = [0x7E; 32];
const APP_ID: &str = fixture::APP_ID;

fn chain() -> Sim {
    let mut sim = Sim::new();
    sim.add_program(P, |input| handle(input, &params()));
    sim
}

// ------------------------------------------------------- transactions (3.4)

fn register_tx(registry: &[u8], set_id: &[u8; 32]) -> Tx {
    Tx::root_pda(&P, &set_seed(set_id), AttestMsg::RegisterSet { registry: registry.to_vec() }.encode()).admin(&P, &P)
}

fn register(reg: &Registry) -> Tx {
    register_tx(&reg.encode(), &reg.observer_set_id())
}

fn allow(app_id: &str, set_id: &[u8; 32]) -> Tx {
    Tx::root_pda(&P, &set_seed(set_id), AttestMsg::AllowSet { app_id: app_id.to_string(), observer_set_id: *set_id }.encode())
        .pda(&P, &app_seed(app_id))
        .admin(&P, &P)
}

fn disallow(app_id: &str, set_id: &[u8; 32]) -> Tx {
    Tx::root_pda(&P, &app_seed(app_id), AttestMsg::DisallowSet { app_id: app_id.to_string(), observer_set_id: *set_id }.encode())
        .admin(&P, &P)
}

fn pause(app_id: &str, paused: bool) -> Tx {
    Tx::root_pda(&P, &app_seed(app_id), AttestMsg::SetAppPaused { app_id: app_id.to_string(), paused }.encode()).admin(&P, &P)
}

/// `Publish` as the relayer sends it: root `pda:<vp_seed>`, actors
/// `pda:<out_seed>`, `pda:<app_seed>` and the clock (design 3.4).
fn publish_bytes(statement: &[u8], approvals: Vec<WireApproval>) -> Tx {
    let s = Statement::decode(statement).unwrap();
    Tx::root_pda(&P, &vp_seed(&s.app_id, &s.agreement_id), AttestMsg::Publish { statement: statement.to_vec(), approvals }.encode())
        .pda(&P, &out_seed(s.xmr_network.code(), &s.txid, s.output_index))
        .pda(&P, &app_seed(&s.app_id))
        .clock()
}

fn publish(statement: &Statement, signers: &[u8]) -> Tx {
    let bytes = statement.encode().unwrap();
    let hash = xmr_attest_protocol::statement_hash(&bytes);
    publish_bytes(&bytes, fixture::approvals(signers, &hash))
}

// ------------------------------------------------------------- assertions

fn only_final_tags(sim: &Sim) {
    let tags = sim.tags_of(&P);
    assert!(tags.iter().all(|t| ATTEST_FINAL_TAGS.contains(t)), "tags {tags:?}");
}

/// Runs `tx`, which must succeed; then only final tags remain.
fn accept(sim: &mut Sim, tx: &Tx) -> Receipt {
    let r = sim.execute(tx).unwrap_or_else(|e| panic!("expected success: {e:?}"));
    only_final_tags(sim);
    r
}

/// Runs `tx`, which must exit with `code` at `delivery` and change nothing.
/// Returns the number of signature verifications it ran.
fn refuse(sim: &mut Sim, tx: &Tx, code: ExitCode, delivery: usize) -> u64 {
    let before = sim.snapshot();
    common::reset_verifier_calls();
    match sim.execute(tx) {
        Err(SimError::Exit { code: got, delivery: at, .. }) => {
            assert_eq!((got, at), (code, delivery), "exit code and delivery");
        }
        other => panic!("expected {code:?} at delivery {delivery}, got {other:?}"),
    }
    assert_eq!(sim.snapshot(), before, "a refused transaction wrote something");
    common::verifier_calls()
}

fn vp_of(s: &Statement) -> Actor {
    pda_actor(&P, &vp_seed(&s.app_id, &s.agreement_id))
}

fn out_of(s: &Statement) -> Actor {
    pda_actor(&P, &out_seed(s.xmr_network.code(), &s.txid, s.output_index))
}

fn app_actor(app_id: &str) -> Actor {
    pda_actor(&P, &app_seed(app_id))
}

/// A chain with the 3-of-5 set registered and allowed for the alpha's app.
fn ready() -> (Sim, Registry) {
    let mut sim = chain();
    let reg = fixture::registry(3, 5, 0);
    accept(&mut sim, &register(&reg));
    accept(&mut sim, &allow(APP_ID, &reg.observer_set_id()));
    (sim, reg)
}

fn statement(agreement: u8, reg: &Registry, not_after: u64) -> Statement {
    fixture::statement([agreement; 32], reg.observer_set_id(), not_after, false)
}

// ------------------------------------------------------------------ flows

#[test]
fn publication_with_three_valid_approvals() {
    let (mut sim, reg) = ready();
    sim.set_clock(41);
    let s = statement(1, &reg, 1_000);
    common::reset_verifier_calls();
    let r = accept(&mut sim, &publish(&s, &[1, 2, 3]));
    assert_eq!(common::verifier_calls(), 1, "A7 runs once");
    // Six deliveries, in the order of 4.3.
    let (vp, out, app) = (vp_of(&s), out_of(&s), app_actor(APP_ID));
    let route: Vec<(Option<Actor>, Actor)> = r.deliveries.iter().map(|d| (d.from, d.to)).collect();
    assert_eq!(
        route,
        vec![(None, vp), (Some(vp), out), (Some(vp), clock_actor()), (Some(clock_actor()), vp), (Some(vp), app), (Some(app), vp)]
    );
    // VP-pending stage 1, then stage 2 with h, then the final record.
    let pending = |i: usize| VpPending::decode(r.deliveries[i].post_state.as_ref().unwrap()).unwrap();
    assert_eq!((pending(0).stage, pending(0).published_at_lez_height), (1, 0));
    assert_eq!((pending(3).stage, pending(3).published_at_lez_height), (2, 42));
    assert!(r.deliveries[4].post_state.is_none(), "APP keeps its state");
    let bytes = s.encode().unwrap();
    let hash = xmr_attest_protocol::statement_hash(&bytes);
    let expected = VpRecord {
        protocol_version: 1,
        app_id: APP_ID.to_string(),
        agreement_id: s.agreement_id,
        statement_hash: hash,
        observer_set_id: reg.observer_set_id(),
        threshold: 3,
        approval_count: 3,
        published_at_lez_height: 42,
        not_after_lez_height: 1_000,
    };
    assert_eq!(sim.record::<VpRecord>(&vp), Some(Ok(expected)));
    // OUT names this VP (5.2).
    assert_eq!(sim.record::<OutRecord>(&out), Some(Ok(OutRecord { statement_hash: hash, vp_account: *vp.account_id.value() })));
    // Exactly the records the flow wrote, all final.
    assert_eq!(sim.states_of(&P).len(), 4, "SET, APP, VP, OUT");
    // The alpha sizes of design 2.2 (27-byte app_id, five 10-byte observer
    // ids, one allowed set): SET 232, APP 300, VP-pending 145, VP 147, OUT 65.
    let size = |a: &Actor| sim.state(a).len();
    assert_eq!(size(&pda_actor(&P, &set_seed(&reg.observer_set_id()))), 232);
    assert_eq!(size(&app), 300);
    assert_eq!(r.deliveries[0].post_state.as_ref().unwrap().len(), 145);
    assert_eq!((size(&vp), size(&out)), (147, 65));
    assert!(sim.tags_of(&P).contains(&TAG_VP) && sim.tags_of(&P).contains(&TAG_OUT));
}

#[test]
fn publication_of_the_reference_vectors() {
    // The independent Python reference's statement, registry and signatures
    // (alpha/vectors/v1-alpha.json, from alpha/reference/python/gen_vectors.py).
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../../vectors/v1-alpha.json")).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    let hex = |s: &serde_json::Value| -> Vec<u8> {
        let s = s.as_str().unwrap();
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
    };
    let approvals_of = |x: &serde_json::Value| -> Vec<WireApproval> {
        x["approvals"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| WireApproval { observer_id: a["observer_id"].as_str().unwrap().to_string(), signature: hex(&a["signature"]).try_into().unwrap() })
            .collect()
    };
    let example = v["attestation_examples"].as_array().unwrap().iter().find(|e| e["name"] == "attest-typical-observer-1").unwrap();
    let three = v["approvals"].as_array().unwrap().iter().find(|e| e["name"] == "approvals-valid-exactly-t-3-of-5").unwrap();
    let statement = hex(&example["statement_bytes"]);
    let registry = hex(&three["registry"]);
    let s = Statement::decode(&statement).unwrap();
    let reg = Registry::decode(&registry).unwrap();
    assert_eq!(s.observer_set_id, reg.observer_set_id());
    let hash: [u8; 32] = hex(&example["statement_hash"]).try_into().unwrap();
    assert_eq!(xmr_attest_protocol::statement_hash(&statement), hash);

    let mut sim = chain();
    accept(&mut sim, &register_tx(&registry, &reg.observer_set_id()));
    accept(&mut sim, &allow(&s.app_id, &reg.observer_set_id()));
    sim.set_clock(919_999); // h = not_after = 920,000: the last block it is valid in
    accept(&mut sim, &publish_bytes(&statement, approvals_of(three)));
    let vp = sim.record::<VpRecord>(&vp_of(&s)).unwrap().unwrap();
    assert_eq!((vp.statement_hash, vp.threshold, vp.approval_count, vp.published_at_lez_height), (hash, 3, 3, 920_000));
    assert_eq!(vp.not_after_lez_height, s.not_after_lez_height);

    // A7 against every approvals vector of the reference, at APP directly:
    // the same count, or the same error, as the Python implementation.
    let mut ran = 0;
    for x in v["approvals"].as_array().unwrap() {
        let registry = hex(&x["registry"]);
        let reg = Registry::decode(&registry).unwrap();
        let hash: [u8; 32] = hex(&x["statement_hash"]).try_into().unwrap();
        let agreement = [0x5A; 32];
        let msg = AttestMsg::Verify { app_id: APP_ID.to_string(), agreement_id: agreement, observer_set_id: reg.observer_set_id(), statement_hash: hash, approvals: approvals_of(x) }.encode();
        if msg.len() > 2_048 {
            continue;
        }
        let app = AppRecord { app_id: APP_ID.to_string(), paused: false, sets: vec![AllowedSet { observer_set_id: reg.observer_set_id(), registry }] };
        let input = ReceiveInput {
            receiver: app_actor(APP_ID),
            from: Some(pda_actor(&P, &vp_seed(APP_ID, &agreement))),
            grants: Default::default(),
            pre_state: app.encode().into(),
            message: msg,
        };
        let got = handle(&input, &params());
        match x["error"].as_str() {
            None => {
                let r = got.unwrap_or_else(|e| panic!("{}: {e:?}", x["name"]));
                let reply = AttestMsg::decode(&r.sync_messages[0].message).unwrap();
                let AttestMsg::Verified { approval_count, threshold, .. } = reply else { panic!("{reply:?}") };
                assert_eq!(u64::from(approval_count), x["count"].as_u64().unwrap(), "{}", x["name"]);
                assert_eq!(threshold, reg.threshold());
            }
            Some(name) => assert_eq!(got.err(), ExitCode::from_name(name), "{}", x["name"]),
        }
        ran += 1;
    }
    assert!(ran >= 50, "only {ran} approval vectors ran");
}

#[test]
fn replay_is_refused_at_delivery_1_with_nothing_written() {
    let (mut sim, reg) = ready();
    let s = statement(1, &reg, 1_000);
    accept(&mut sim, &publish(&s, &[1, 2, 3]));
    let first = sim.record::<VpRecord>(&vp_of(&s));
    // The same package again (ATT-011).
    assert_eq!(refuse(&mut sim, &publish(&s, &[1, 2, 3]), ExitCode::AlreadyPublished, 0), 0);
    // Another validly signed statement for the published agreement (ATT-012).
    let mut other = s.clone();
    other.txid = [0x99; 32];
    assert_eq!(refuse(&mut sim, &publish(&other, &[3, 4, 5]), ExitCode::AlreadyPublished, 0), 0);
    assert_eq!(sim.record::<VpRecord>(&vp_of(&s)), first);
}

#[test]
fn output_reuse_is_refused_with_nothing_written() {
    let (mut sim, reg) = ready();
    let s = statement(1, &reg, 1_000);
    accept(&mut sim, &publish(&s, &[1, 2, 3]));
    // OUT-1: a second agreement whose statement reuses the output.
    let reuse = statement(2, &reg, 1_000);
    assert_eq!((reuse.txid, reuse.output_index), (s.txid, s.output_index));
    assert_eq!(refuse(&mut sim, &publish(&reuse, &[1, 2, 3]), ExitCode::OutputAlreadyAttested, 1), 0);
    assert_eq!(sim.record::<VpRecord>(&vp_of(&reuse)), None);
    // OUT-2: the same output under a second app_id with the set allowed.
    accept(&mut sim, &allow("second-app", &reg.observer_set_id()));
    let mut second = statement(3, &reg, 1_000);
    second.app_id = "second-app".to_string();
    assert_eq!(refuse(&mut sim, &publish(&second, &[1, 2, 3]), ExitCode::OutputAlreadyAttested, 1), 0);
    // Another output index of the same transaction is another output.
    let mut next = statement(4, &reg, 1_000);
    next.output_index = s.output_index + 1;
    accept(&mut sim, &publish(&next, &[1, 2, 3]));
}

#[test]
fn expiry_edges() {
    let (mut sim, reg) = ready();
    // h = not_after: accepted.
    sim.set_clock(49);
    accept(&mut sim, &publish(&statement(1, &reg, 50), &[1, 2, 3]));
    assert_eq!(sim.record::<VpRecord>(&vp_of(&statement(1, &reg, 50))).unwrap().unwrap().published_at_lez_height, 50);
    // h = not_after + 1: Expired at delivery 4 (index 3), before any signature.
    sim.set_clock(50);
    let mut s = statement(2, &reg, 50);
    s.txid = [2; 32];
    assert_eq!(refuse(&mut sim, &publish(&s, &[1, 2, 3]), ExitCode::Expired, 3), 0);
    // not_after = 2^64-1 with a clock of 2^64-2: h = 2^64-1, accepted.
    sim.set_clock(u64::MAX - 1);
    let mut s = statement(3, &reg, u64::MAX);
    s.txid = [3; 32];
    accept(&mut sim, &publish(&s, &[1, 2, 3]));
    assert_eq!(sim.record::<VpRecord>(&vp_of(&s)).unwrap().unwrap().published_at_lez_height, u64::MAX);
    // A clock of 2^64-1: ClockOverflow, nothing written.
    sim.set_clock(u64::MAX);
    let mut s = statement(4, &reg, u64::MAX);
    s.txid = [4; 32];
    assert_eq!(refuse(&mut sim, &publish(&s, &[1, 2, 3]), ExitCode::ClockOverflow, 3), 0);
}

#[test]
fn paused_app_set_never_allowed_and_disallowed_set() {
    let (mut sim, reg) = ready();
    // ATT-008: app paused.
    accept(&mut sim, &pause(APP_ID, true));
    assert_eq!(refuse(&mut sim, &publish(&statement(1, &reg, 1_000), &[1, 2, 3]), ExitCode::Paused, 4), 0);
    accept(&mut sim, &pause(APP_ID, false));
    accept(&mut sim, &publish(&statement(1, &reg, 1_000), &[1, 2, 3]));
    // Set never allowed: an app with no list at all ...
    let mut lone = statement(2, &reg, 1_000);
    lone.app_id = "never-allowed-app".to_string();
    lone.txid = [2; 32];
    assert_eq!(refuse(&mut sim, &publish(&lone, &[1, 2, 3]), ExitCode::SetNotAllowed, 4), 0);
    // ... and a registered set that this app never allowed.
    let reg2 = fixture::registry(3, 5, 7);
    accept(&mut sim, &register(&reg2));
    let mut s2 = statement(3, &reg2, 1_000);
    s2.txid = [3; 32];
    assert_eq!(refuse(&mut sim, &publish(&s2, &[1, 2, 3]), ExitCode::SetNotAllowed, 4), 0);
    // A disallowed set.
    accept(&mut sim, &disallow(APP_ID, &reg.observer_set_id()));
    let mut s4 = statement(4, &reg, 1_000);
    s4.txid = [4; 32];
    assert_eq!(refuse(&mut sim, &publish(&s4, &[1, 2, 3]), ExitCode::SetNotAllowed, 4), 0);
}

#[test]
fn approval_failures_write_nothing() {
    let (mut sim, reg) = ready();
    let s = statement(1, &reg, 1_000);
    let bytes = s.encode().unwrap();
    let hash = xmr_attest_protocol::statement_hash(&bytes);
    // ATT-002: two valid approvals.
    assert_eq!(refuse(&mut sim, &publish(&s, &[1, 2]), ExitCode::BelowThreshold, 4), 1);
    // ATT-003: two from one observer.
    assert_eq!(refuse(&mut sim, &publish(&s, &[1, 2, 2]), ExitCode::DuplicateObserver, 4), 1);
    // ATT-004: one observer's record carries another's signature.
    let mut a = fixture::approvals(&[1, 2, 3], &hash);
    a[1].signature = a[0].signature;
    assert_eq!(refuse(&mut sim, &publish_bytes(&bytes, a), ExitCode::BadSignature, 4), 1);
    // ATT-005 / LIVE-003: one statement byte changed, original signatures.
    let mut changed = s.clone();
    changed.amount_atomic += 1;
    let changed = changed.encode().unwrap();
    assert_eq!(refuse(&mut sim, &publish_bytes(&changed, fixture::approvals(&[1, 2, 3], &hash)), ExitCode::BadSignature, 4), 1);
    // ATT-006: one invalid signature among three.
    let mut a = fixture::approvals(&[1, 2, 3], &hash);
    a[2].signature[0] ^= 1;
    assert_eq!(refuse(&mut sim, &publish_bytes(&bytes, a), ExitCode::BadSignature, 4), 1);
    // ATT-007: an observer not in the set.
    let mut a = fixture::approvals(&[1, 2, 3], &hash);
    a[0].observer_id = "observer-6".to_string();
    assert_eq!(refuse(&mut sim, &publish_bytes(&bytes, a), ExitCode::UnknownObserver, 4), 1);
    // ATT-014: six approvals, at the root, before any signature.
    assert_eq!(refuse(&mut sim, &publish(&s, &[1, 2, 3, 4, 5, 1]), ExitCode::ApprovalCapExceeded, 0), 0);
    // ATT-009: version 2, trailing byte, truncated.
    let mut v2 = bytes.clone();
    v2[0] = 2;
    let as_publish = |statement: Vec<u8>| {
        Tx::root_pda(&P, &vp_seed(APP_ID, &s.agreement_id), AttestMsg::Publish { statement, approvals: fixture::approvals(&[1, 2, 3], &hash) }.encode())
            .pda(&P, &out_seed(1, &s.txid, s.output_index))
            .pda(&P, &app_seed(APP_ID))
            .clock()
    };
    assert_eq!(refuse(&mut sim, &as_publish(v2), ExitCode::BadVersion, 0), 0);
    assert_eq!(refuse(&mut sim, &as_publish([bytes.clone(), vec![0]].concat()), ExitCode::TrailingBytes, 0), 0);
    assert_eq!(refuse(&mut sim, &as_publish(bytes[..bytes.len() - 1].to_vec()), ExitCode::Truncated, 0), 0);
    // ATT-013: reverse order publishes; nothing above was written.
    assert!(sim.record::<VpRecord>(&vp_of(&s)).is_none());
    accept(&mut sim, &publish(&s, &[3, 2, 1]));
    // Five approvals: count 5.
    let s5 = statement(5, &reg, 1_000);
    let mut s5 = s5;
    s5.txid = [5; 32];
    accept(&mut sim, &publish(&s5, &[1, 2, 3, 4, 5]));
    assert_eq!(sim.record::<VpRecord>(&vp_of(&s5)).unwrap().unwrap().approval_count, 5);
}

#[test]
fn malformed_and_misdirected_publications() {
    let (mut sim, reg) = ready();
    let s = statement(1, &reg, 1_000);
    let bytes = s.encode().unwrap();
    let hash = xmr_attest_protocol::statement_hash(&bytes);
    // MAL-2: Publish at the VP account of another agreement.
    let other_vp = vp_seed(APP_ID, &[0x77; 32]);
    let tx = Tx::root_pda(&P, &other_vp, AttestMsg::Publish { statement: bytes.clone(), approvals: fixture::approvals(&[1, 2, 3], &hash) }.encode())
        .pda(&P, &out_seed(1, &s.txid, s.output_index))
        .pda(&P, &app_seed(APP_ID))
        .clock();
    assert_eq!(refuse(&mut sim, &tx, ExitCode::BadAccount, 0), 0);
    // MAL-1: not Borsh; unknown variant; Read and internal messages as root.
    let at_vp = |message: Vec<u8>| Tx::root_pda(&P, &vp_seed(APP_ID, &s.agreement_id), message);
    assert_eq!(refuse(&mut sim, &at_vp(vec![0xFF, 1, 2]), ExitCode::BadMessage, 0), 0);
    assert_eq!(refuse(&mut sim, &at_vp(vec![AttestMsg::VARIANTS]), ExitCode::BadMessage, 0), 0);
    assert_eq!(refuse(&mut sim, &at_vp(AttestMsg::Read.encode()), ExitCode::BadSender, 0), 0);
    let verified = AttestMsg::Verified { observer_set_id: reg.observer_set_id(), statement_hash: hash, threshold: 3, approval_count: 3 };
    assert_eq!(refuse(&mut sim, &at_vp(verified.encode()), ExitCode::BadSender, 0), 0);
    let add = AttestMsg::AddSet { app_id: APP_ID.to_string(), observer_set_id: reg.observer_set_id(), registry: reg.encode() };
    assert_eq!(refuse(&mut sim, &Tx::root_pda(&P, &app_seed(APP_ID), add.encode()).admin(&P, &P), ExitCode::BadSender, 0), 0);
    // ATT-014: a 3 KB message.
    let mut big = AttestMsg::Publish { statement: bytes.clone(), approvals: fixture::approvals(&[1, 2, 3], &hash) }.encode();
    big.resize(3_000, 0);
    assert_eq!(refuse(&mut sim, &at_vp(big), ExitCode::MessageTooLarge, 0), 0);
    // The design's sizes (3.3): this Publish with 3 approvals is 507 bytes.
    assert_eq!(AttestMsg::Publish { statement: bytes, approvals: fixture::approvals(&[1, 2, 3], &hash) }.encode().len(), 1 + 4 + 264 + 4 + 3 * (4 + 10 + 64));
}

#[test]
fn accounts_that_exist_without_state_are_absent() {
    // NP-2: an OUT and a VP account that exist (e.g. credited native tokens)
    // with no P state: P sees them empty and publishes.
    let (mut sim, reg) = ready();
    let s = statement(1, &reg, 1_000);
    sim.create_account(out_of(&s).account_id);
    sim.create_account(vp_of(&s).account_id);
    accept(&mut sim, &publish(&s, &[1, 2, 3]));
    assert!(sim.record::<OutRecord>(&out_of(&s)).is_some());
}

#[test]
fn rotation_keeps_old_records_and_refuses_the_old_set() {
    // ATT-015 (P's half): register and allow set 2, disallow set 1.
    let (mut sim, reg1) = ready();
    let s1 = statement(1, &reg1, 1_000);
    accept(&mut sim, &publish(&s1, &[1, 2, 3]));
    let reg2 = Registry::new(
        2,
        (6..=8).map(|i| Observer { observer_id: fixture::observer_id(i), public_key: xmr_attest_protocol::bip340::public_key(&fixture::secret(i)).unwrap() }).collect(),
        1,
    )
    .unwrap();
    accept(&mut sim, &register(&reg2));
    accept(&mut sim, &allow(APP_ID, &reg2.observer_set_id()));
    accept(&mut sim, &disallow(APP_ID, &reg1.observer_set_id()));
    let mut old = statement(2, &reg1, 1_000);
    old.txid = [2; 32];
    assert_eq!(refuse(&mut sim, &publish(&old, &[1, 2, 3]), ExitCode::SetNotAllowed, 4), 0);
    let mut new = statement(3, &reg2, 1_000);
    new.txid = [3; 32];
    accept(&mut sim, &publish(&new, &[6, 7]));
    assert_eq!(sim.record::<VpRecord>(&vp_of(&new)).unwrap().unwrap().threshold, 2);
    // The set-1 record still reads back unchanged.
    assert_eq!(sim.record::<VpRecord>(&vp_of(&s1)).unwrap().unwrap().observer_set_id, reg1.observer_set_id());
    let app = sim.record::<AppRecord>(&app_actor(APP_ID)).unwrap().unwrap();
    assert_eq!(app.sets.iter().map(|e| e.observer_set_id).collect::<Vec<_>>(), vec![reg2.observer_set_id()]);
}

#[test]
fn the_actors_a_publication_must_declare() {
    // Design 3.4: root pda:<vp_seed>, actors pda:<out_seed>, pda:<app_seed>
    // and the clock. Each undeclared one fails at its delivery, which in LEZ
    // is charged the whole gas limit; nothing is written.
    let (mut sim, reg) = ready();
    let s = statement(1, &reg, 1_000);
    let full = publish(&s, &[1, 2, 3]);
    for (actor, delivery) in [(out_of(&s), 1), (clock_actor(), 2), (app_actor(APP_ID), 4)] {
        let mut tx = full.clone();
        tx.declared.remove(&actor);
        let before = sim.snapshot();
        match sim.execute(&tx) {
            Err(SimError::UndeclaredActor { delivery: d, actor: a }) => assert_eq!((d, a), (delivery, actor)),
            other => panic!("undeclared {actor:?}: {other:?}"),
        }
        assert_eq!(sim.snapshot(), before);
    }
    // The root VP does not exist yet: without its pda: evidence it is not
    // admitted.
    let mut tx = full.clone();
    tx.evidence.remove(&vp_of(&s).account_id);
    assert!(matches!(sim.execute(&tx), Err(SimError::UnadmittedPublicActor { delivery: 0, .. })));
    // OUT and APP need no evidence: P attaches their seeds (P8 a and c), so
    // an absent APP is admitted and refuses by its own check (A3).
    let mut lone = statement(2, &reg, 1_000);
    lone.app_id = "no-list-yet".to_string();
    lone.txid = [2; 32];
    let mut tx = publish(&lone, &[1, 2, 3]);
    tx.evidence.remove(&out_of(&lone).account_id);
    tx.evidence.remove(&app_actor("no-list-yet").account_id);
    assert!(!sim.exists(&app_actor("no-list-yet").account_id));
    assert_eq!(refuse(&mut sim, &tx, ExitCode::SetNotAllowed, 4), 0);
    let mut tx = full.clone();
    tx.evidence.remove(&out_of(&s).account_id);
    tx.evidence.remove(&app_actor(APP_ID).account_id);
    accept(&mut sim, &tx);
}

// ------------------------------------------------------------------ admin

#[test]
fn register_set_and_its_refusals() {
    let mut sim = chain();
    let reg = fixture::registry(3, 5, 0);
    let id = reg.observer_set_id();
    // ADM-2: no admin signature; the relayer's signature.
    let unsigned = Tx::root_pda(&P, &set_seed(&id), AttestMsg::RegisterSet { registry: reg.encode() }.encode());
    assert_eq!(refuse(&mut sim, &unsigned, ExitCode::NotAdmin, 0), 0);
    let relayer = unsigned.clone().signer(Actor::new(AccountId::new(RELAYER), AccountId::new(P)));
    assert_eq!(refuse(&mut sim, &relayer, ExitCode::NotAdmin, 0), 0);
    // ABI v2 (A1): the deployment's admin account (v1's admin) is refused;
    // only P's own header signs as admin.
    assert_eq!(refuse(&mut sim, &unsigned.clone().admin(&ADMIN, &P), ExitCode::NotAdmin, 0), 0);
    // Malformed registry; the wrong SET account.
    let bytes = reg.encode();
    assert_eq!(refuse(&mut sim, &register_tx(&bytes[..bytes.len() - 1], &id), ExitCode::Truncated, 0), 0);
    assert_eq!(refuse(&mut sim, &register_tx(&bytes, &[9; 32]), ExitCode::BadAccount, 0), 0);
    // ADM-3: t = 6 of n = 11.
    let big = Registry::new(
        6,
        (1..=11).map(|i| Observer { observer_id: format!("o{i:02}"), public_key: xmr_attest_protocol::bip340::public_key(&fixture::secret(i)).unwrap() }).collect(),
        0,
    )
    .unwrap();
    assert_eq!(refuse(&mut sim, &register(&big), ExitCode::ThresholdAboveCap, 0), 0);
    // ADM-1: registered; read back.
    let r = accept(&mut sim, &register(&reg));
    assert_eq!(r.deliveries.len(), 1);
    assert_eq!(sim.record::<SetRecord>(&pda_actor(&P, &set_seed(&id))), Some(Ok(SetRecord { registry: bytes })));
    // ADM-3: register twice.
    assert_eq!(refuse(&mut sim, &register(&reg), ExitCode::SetAlreadyRegistered, 0), 0);
}

#[test]
fn allow_set_and_its_refusals() {
    let mut sim = chain();
    let reg = fixture::registry(3, 5, 0);
    let id = reg.observer_set_id();
    // ADM-3: allow an unregistered set.
    assert_eq!(refuse(&mut sim, &allow(APP_ID, &id), ExitCode::UnknownObserverSet, 0), 0);
    accept(&mut sim, &register(&reg));
    // ADM-2: not the admin.
    let unsigned = Tx::root_pda(&P, &set_seed(&id), AttestMsg::AllowSet { app_id: APP_ID.to_string(), observer_set_id: id }.encode()).pda(&P, &app_seed(APP_ID));
    assert_eq!(refuse(&mut sim, &unsigned, ExitCode::NotAdmin, 0), 0);
    // Bad app ids.
    assert_eq!(refuse(&mut sim, &allow("Bad-App", &id), ExitCode::BadAppIdChars, 0), 0);
    assert_eq!(refuse(&mut sim, &allow(&"a".repeat(129), &id), ExitCode::BadAppIdLength, 0), 0);
    // The wrong SET account (root at another set's account).
    let wrong = Tx::root_pda(&P, &set_seed(&[9; 32]), AttestMsg::AllowSet { app_id: APP_ID.to_string(), observer_set_id: id }.encode())
        .pda(&P, &app_seed(APP_ID))
        .admin(&P, &P);
    assert_eq!(refuse(&mut sim, &wrong, ExitCode::BadAccount, 0), 0);
    // Allowed: two deliveries; APP created unpaused with the registry copy.
    let r = accept(&mut sim, &allow(APP_ID, &id));
    assert_eq!(r.deliveries.len(), 2);
    assert_eq!(r.deliveries[1].from, Some(pda_actor(&P, &set_seed(&id))));
    let app = sim.record::<AppRecord>(&app_actor(APP_ID)).unwrap().unwrap();
    assert_eq!(app, AppRecord { app_id: APP_ID.to_string(), paused: false, sets: vec![AllowedSet { observer_set_id: id, registry: reg.encode() }] });
    // Again: NoChange at APP (delivery 2).
    assert_eq!(refuse(&mut sim, &allow(APP_ID, &id), ExitCode::NoChange, 1), 0);
    // Three more sets, then a fifth: AllowListFull (ADM-3).
    for epoch in 1..=3 {
        let r = fixture::registry(3, 5, epoch);
        accept(&mut sim, &register(&r));
        accept(&mut sim, &allow(APP_ID, &r.observer_set_id()));
    }
    let fifth = fixture::registry(3, 5, 4);
    accept(&mut sim, &register(&fifth));
    assert_eq!(refuse(&mut sim, &allow(APP_ID, &fifth.observer_set_id()), ExitCode::AllowListFull, 1), 0);
    // The same set can be allowed for another app.
    accept(&mut sim, &allow("another-app", &fifth.observer_set_id()));
    // A paused app stays paused when a set is added.
    accept(&mut sim, &pause("another-app", true));
    accept(&mut sim, &allow("another-app", &id));
    assert!(sim.record::<AppRecord>(&app_actor("another-app")).unwrap().unwrap().paused);
}

#[test]
fn disallow_and_pause_and_their_refusals() {
    let (mut sim, reg) = ready();
    let id = reg.observer_set_id();
    // ADM-3: unknown app.
    assert_eq!(refuse(&mut sim, &disallow("unknown-app", &id), ExitCode::UnknownApp, 0), 0);
    assert_eq!(refuse(&mut sim, &pause("unknown-app", true), ExitCode::UnknownApp, 0), 0);
    // ADM-2: not the admin.
    let unsigned = Tx::root_pda(&P, &app_seed(APP_ID), AttestMsg::DisallowSet { app_id: APP_ID.to_string(), observer_set_id: id }.encode());
    assert_eq!(refuse(&mut sim, &unsigned, ExitCode::NotAdmin, 0), 0);
    let unsigned = Tx::root_pda(&P, &app_seed(APP_ID), AttestMsg::SetAppPaused { app_id: APP_ID.to_string(), paused: true }.encode())
        .signer(Actor::new(AccountId::new(RELAYER), AccountId::new(P)));
    assert_eq!(refuse(&mut sim, &unsigned, ExitCode::NotAdmin, 0), 0);
    // Bad app ids; the wrong APP account.
    assert_eq!(refuse(&mut sim, &disallow("", &id), ExitCode::BadAppIdLength, 0), 0);
    assert_eq!(refuse(&mut sim, &pause("x y", true), ExitCode::BadAppIdChars, 0), 0);
    let wrong = Tx::root_pda(&P, &app_seed("other-app"), AttestMsg::SetAppPaused { app_id: APP_ID.to_string(), paused: true }.encode()).admin(&P, &P);
    assert_eq!(refuse(&mut sim, &wrong, ExitCode::BadAccount, 0), 0);
    let wrong = Tx::root_pda(&P, &app_seed("other-app"), AttestMsg::DisallowSet { app_id: APP_ID.to_string(), observer_set_id: id }.encode()).admin(&P, &P);
    assert_eq!(refuse(&mut sim, &wrong, ExitCode::BadAccount, 0), 0);
    // ADM-3: an unchanged pause; a set not listed.
    assert_eq!(refuse(&mut sim, &pause(APP_ID, false), ExitCode::NoChange, 0), 0);
    assert_eq!(refuse(&mut sim, &disallow(APP_ID, &[9; 32]), ExitCode::NoChange, 0), 0);
    // Pause, unpause; disallow the only set: the record stays, empty list.
    accept(&mut sim, &pause(APP_ID, true));
    assert!(sim.record::<AppRecord>(&app_actor(APP_ID)).unwrap().unwrap().paused);
    assert_eq!(refuse(&mut sim, &pause(APP_ID, true), ExitCode::NoChange, 0), 0);
    accept(&mut sim, &disallow(APP_ID, &id));
    let app = sim.record::<AppRecord>(&app_actor(APP_ID)).unwrap().unwrap();
    assert!(app.paused && app.sets.is_empty());
    assert_eq!(refuse(&mut sim, &disallow(APP_ID, &id), ExitCode::NoChange, 0), 0);
    accept(&mut sim, &pause(APP_ID, false));
    // Allowed again later (a re-allow is an AddSet like any other).
    accept(&mut sim, &allow(APP_ID, &id));
    accept(&mut sim, &publish(&statement(1, &reg, 1_000), &[1, 2, 3]));
}

// ------------------------------------------------------------ atomicity

#[test]
fn a_failure_injected_at_any_delivery_writes_nothing() {
    let reg = fixture::registry(3, 5, 0);
    let reg2 = fixture::registry(3, 5, 1);
    let s = statement(1, &reg, 1_000);
    let registered = |regs: &[&Registry]| {
        let mut sim = chain();
        for r in regs {
            accept(&mut sim, &register(r));
        }
        sim
    };
    let with_app = {
        let mut sim = registered(&[&reg, &reg2]);
        accept(&mut sim, &allow(APP_ID, &reg.observer_set_id()));
        sim
    };
    let mut cases: Vec<(&str, Sim, Tx, usize)> = vec![
        ("Publish", ready().0, publish(&s, &[1, 2, 3]), 6),
        ("RegisterSet", chain(), register(&reg), 1),
        ("AllowSet, new APP", registered(&[&reg]), allow(APP_ID, &reg.observer_set_id()), 2),
        ("AllowSet, existing APP", with_app, allow(APP_ID, &reg2.observer_set_id()), 2),
        ("DisallowSet", ready().0, disallow(APP_ID, &reg.observer_set_id()), 1),
        ("SetAppPaused", ready().0, pause(APP_ID, true), 1),
    ];
    for (name, sim, tx, deliveries) in cases.iter_mut() {
        for k in 0..*deliveries {
            let before = sim.snapshot();
            match sim.execute(&tx.clone().fail_at(k, ExitCode::BadState)) {
                Err(SimError::Exit { code: ExitCode::BadState, delivery, .. }) => assert_eq!(delivery, k, "{name}"),
                other => panic!("{name}: injected at {k}: {other:?}"),
            }
            assert_eq!(sim.snapshot(), before, "{name}: failure at delivery {k} left a write");
        }
        let r = accept(sim, tx);
        assert_eq!(r.deliveries.len(), *deliveries, "{name}");
    }
}

// ---------------------------------------------------------------- reads

/// A toy program that reads an actor of P the way C reads `VP` (design
/// 4.5 C6, 4.7): root `[1]` sends `Read` to the VP of agreement `[1; 32]`;
/// the reply's state becomes its own.
const READER: [u8; 32] = [0x52; 32];

fn reader(input: &ReceiveInput) -> Outcome {
    let target = pda_actor(&P, &vp_seed(APP_ID, &[1; 32]));
    if input.from == Some(target) {
        return Ok(Response::set_state(common::state_reply(input)?));
    }
    match input.message.as_slice() {
        [1] => Ok(Response::keep_state().send(common::sync(target, AttestMsg::Read.encode()))),
        _ => Err(ExitCode::BadMessage),
    }
}

#[test]
fn another_program_reads_p_records() {
    let (mut sim, reg) = ready();
    sim.add_program(READER, reader);
    let s = statement(1, &reg, 1_000);
    let read = Tx::root_pda(&READER, &[1; 32], vec![1]).pda(&P, &vp_seed(APP_ID, &s.agreement_id));
    // Before publication: the empty state (NP-1).
    let r = accept(&mut sim, &read);
    assert_eq!(r.deliveries.len(), 3);
    assert!(sim.state(&pda_actor(&READER, &[1; 32])).is_empty());
    // After: the VP record, byte for byte; P's state unchanged by the read.
    accept(&mut sim, &publish(&s, &[1, 2, 3]));
    let before = sim.state(&vp_of(&s)).to_vec();
    let r = accept(&mut sim, &read);
    assert_eq!(r.deliveries[1].post_state, None);
    assert_eq!(StateReply::decode(&StateReply { state: before.clone() }.encode()).unwrap().state, before);
    assert_eq!(sim.state(&pda_actor(&READER, &[1; 32])), before.as_slice());
    assert_eq!(sim.state(&vp_of(&s)), before.as_slice());
}

// -------------------------------------------------------------- no panics

/// Design 9.1 "No panics": P's handler on 10,000 seeded random and mutated
/// messages, states and senders per seed; `catch_unwind` must find none.
#[test]
fn no_panics_on_random_and_mutated_inputs() {
    let reg = fixture::registry(3, 5, 0);
    let set_id = reg.observer_set_id();
    let s = statement(1, &reg, 1_000);
    let bytes = s.encode().unwrap();
    let hash = xmr_attest_protocol::statement_hash(&bytes);
    let (vp, out, app, set) = (vp_of(&s), out_of(&s), app_actor(APP_ID), pda_actor(&P, &set_seed(&set_id)));
    let approvals = fixture::approvals(&[1, 2, 3], &hash);
    let pending = |stage: u8| VpPending {
        stage,
        app_id: APP_ID.to_string(),
        agreement_id: s.agreement_id,
        statement_hash: hash,
        observer_set_id: set_id,
        not_after_lez_height: 1_000,
        published_at_lez_height: if stage == 2 { 42 } else { 0 },
    };
    let app_rec = AppRecord { app_id: APP_ID.to_string(), paused: false, sets: vec![AllowedSet { observer_set_id: set_id, registry: reg.encode() }] };
    let corpus = Corpus {
        receivers: vec![vp, out, app, set, pda_actor(&P, &vp_seed(APP_ID, &[2; 32]))],
        senders: vec![vp, out, app, set, Actor::new(vp.account_id, AccountId::new([0x43; 32]))],
        messages: vec![
            AttestMsg::Read.encode(),
            AttestMsg::Publish { statement: bytes.clone(), approvals: approvals.clone() }.encode(),
            AttestMsg::MarkOutput { vp_account: *vp.account_id.value(), xmr_network: 1, txid: s.txid, output_index: s.output_index, statement_hash: hash }.encode(),
            AttestMsg::Verify { app_id: APP_ID.to_string(), agreement_id: s.agreement_id, observer_set_id: set_id, statement_hash: hash, approvals: approvals.clone() }.encode(),
            AttestMsg::Verified { observer_set_id: set_id, statement_hash: hash, threshold: 3, approval_count: 3 }.encode(),
            AttestMsg::RegisterSet { registry: reg.encode() }.encode(),
            AttestMsg::AllowSet { app_id: APP_ID.to_string(), observer_set_id: set_id }.encode(),
            AttestMsg::AddSet { app_id: APP_ID.to_string(), observer_set_id: set_id, registry: reg.encode() }.encode(),
            AttestMsg::DisallowSet { app_id: APP_ID.to_string(), observer_set_id: set_id }.encode(),
            AttestMsg::SetAppPaused { app_id: APP_ID.to_string(), paused: true }.encode(),
            ClockReply::BlockId(41).encode(),
            ClockReply::BlockId(u64::MAX).encode(),
            ClockReply::BlockId(u64::MAX - 1).encode(),
            StateReply { state: vec![0x11, 1] }.encode(),
        ],
        states: vec![
            Vec::new(),
            pending(1).encode(),
            pending(2).encode(),
            VpRecord {
                protocol_version: 1,
                app_id: APP_ID.to_string(),
                agreement_id: s.agreement_id,
                statement_hash: hash,
                observer_set_id: set_id,
                threshold: 3,
                approval_count: 3,
                published_at_lez_height: 42,
                not_after_lez_height: 1_000,
            }
            .encode(),
            OutRecord { statement_hash: hash, vp_account: *vp.account_id.value() }.encode(),
            SetRecord { registry: reg.encode() }.encode(),
            app_rec.encode(),
            AppRecord { paused: true, ..app_rec.clone() }.encode(),
        ],
        // P's header (the v2 admin), v1's admin under P, and another program's header.
        grants: vec![
            Actor::new(AccountId::new(P), AccountId::new(P)),
            Actor::new(AccountId::new(ADMIN), AccountId::new(P)),
            Actor::new(AccountId::new([0x43; 32]), AccountId::new([0x43; 32])),
        ],
    };
    let handler = |input: &ReceiveInput| handle(input, &params());
    for seed in [0x5EED_0001_u64, 0x5EED_0002, 0x5EED_0003] {
        if let Some((input, message)) = sim::find_panic(handler, &corpus, 10_000, seed) {
            panic!("P panicked on seed {seed:#x}: {message}\ninput: {input:?}");
        }
    }
    // The same corpus decodes and refuses as it should when not mutated:
    // a sanity check that the random inputs reach the deep handlers.
    let mut rng = sim::Rng::new(7);
    let mut outcomes = std::collections::BTreeMap::<Option<ExitCode>, usize>::new();
    for _ in 0..2_000 {
        let input = sim::random_input(&mut rng, &corpus);
        *outcomes.entry(handler(&input).err()).or_default() += 1;
    }
    for code in [None, Some(ExitCode::BadMessage), Some(ExitCode::BadSender), Some(ExitCode::BadAccount), Some(ExitCode::MessageTooLarge), Some(ExitCode::NotAdmin)] {
        assert!(outcomes.contains_key(&code), "no input reached {code:?}: {outcomes:?}");
    }
}

// ------------------------------------------------- with the consumer C

/// Design 4.5 with this P (not a stand-in): C's transactions built here
/// from design 3.4 and the wire crate alone, so the test also checks that P
/// and C agree on the bytes and actors of the `VP` read (C6, C15-C16).
#[test]
fn the_consumer_consumes_what_this_p_published() {
    use xmr_lez_wire::pda::{act_seed, action_reference, agr_seed, cfg_seed, used_seed};
    use xmr_lez_wire::records::{ActRecord, UsedRecord};
    use xmr_lez_wire::ConsumerMsg;

    const C: [u8; 32] = [0x43; 32];
    const BENEFICIARY: [u8; 32] = [0xBE; 32];
    let c_params = common::ConsumerParams { policy: xmr_attest_protocol::Policy::StageA };
    let (mut sim, reg) = ready();
    sim.add_program(C, move |input| crate::consumer::handle(input, &c_params));
    let s = statement(1, &reg, 1_000);
    let bytes = s.encode().unwrap();
    let hash = xmr_attest_protocol::statement_hash(&bytes);
    let action = action_reference(&s.agreement_id);
    // C's admin is C's own header (A1).
    let c_admin = |tx: Tx| tx.admin(&C, &C);
    // Configure, open, and create the agreement before publication (C19).
    sim.set_clock(10);
    // B1: the first SetConfig binds the app to this P.
    let set_config = ConsumerMsg::SetConfig {
        app_id: APP_ID.to_string(),
        min_threshold: 3,
        max_amount_atomic: 10_000_000_000_000,
        allowed_sets: vec![reg.observer_set_id()],
        attest_program: P,
    };
    sim.execute(&c_admin(Tx::root_pda(&C, &cfg_seed(APP_ID), set_config.encode()))).unwrap();
    sim.execute(&c_admin(Tx::root_pda(&C, &cfg_seed(APP_ID), ConsumerMsg::SetPaused { app_id: APP_ID.to_string(), paused: false }.encode()))).unwrap();
    let create = ConsumerMsg::CreateAgreement {
        app_id: APP_ID.to_string(),
        agreement_id: s.agreement_id,
        recipient_commitment: s.recipient_commitment,
        amount_atomic: s.amount_atomic,
        xmr_network: s.xmr_network.code(),
        xmr_chain_id: s.xmr_chain_id,
        confirmations_required: s.confirmations_required,
        observer_set_id: s.observer_set_id,
        not_after_lez_height: s.not_after_lez_height,
        action_reference: action,
        beneficiary: BENEFICIARY,
    };
    sim.execute(&c_admin(Tx::root_pda(&C, &agr_seed(APP_ID, &s.agreement_id), create.encode()).clock())).unwrap();
    // Publish with this P.
    sim.set_clock(20);
    accept(&mut sim, &publish(&s, &[1, 2, 3]));
    // Consume: root pda:<used_seed>; pda:<cfg_seed>, pda:<agr_seed>,
    // pda:<P>/<vp_seed>@<P>, pda:<act_seed>, the clock (design 3.4).
    sim.set_clock(30);
    let consume_msg = ConsumerMsg::Consume { statement: bytes.clone(), action_reference: action, attest_program: P };
    let consume = Tx::root_pda(&C, &used_seed(APP_ID, &s.agreement_id), consume_msg.encode())
        .pda(&C, &cfg_seed(APP_ID))
        .pda(&C, &agr_seed(APP_ID, &s.agreement_id))
        .pda(&P, &vp_seed(APP_ID, &s.agreement_id))
        .pda(&C, &act_seed(APP_ID, &s.agreement_id))
        .clock();
    let p_before = sim.states_of(&P);
    let r = sim.execute(&consume).unwrap_or_else(|e| panic!("consume: {e:?}"));
    assert_eq!(r.deliveries.len(), 10);
    // Delivery 6 is P's Read of VP, answered to C's USED actor.
    assert_eq!(r.deliveries[5].to, vp_of(&s));
    assert_eq!(r.deliveries[5].from, Some(pda_actor(&C, &used_seed(APP_ID, &s.agreement_id))));
    assert_eq!(r.deliveries[5].post_state, None);
    assert_eq!(sim.states_of(&P), p_before, "consumption changes nothing of P's");
    let used = sim.record::<UsedRecord>(&pda_actor(&C, &used_seed(APP_ID, &s.agreement_id))).unwrap().unwrap();
    assert_eq!((used.statement_hash, used.consumed_at_lez_height), (hash, 31));
    let act = sim.record::<ActRecord>(&pda_actor(&C, &act_seed(APP_ID, &s.agreement_id))).unwrap().unwrap();
    assert_eq!((act.beneficiary, act.statement_hash, act.completed_at_lez_height), (BENEFICIARY, hash, 31));
    // CON-002: the same consume again.
    let before = sim.snapshot();
    assert_eq!(sim.execute(&consume).err().and_then(|e| e.exit_code()), Some(ExitCode::AlreadyConsumed));
    assert_eq!(sim.snapshot(), before);
}
