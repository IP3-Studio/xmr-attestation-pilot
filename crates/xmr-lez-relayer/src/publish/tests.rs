//! `publish` against the fake chain: each exit status, R3 to R8's
//! refusals, R9 resuming from each `tx-log.jsonl` stage, and R6's edges
//! through the command.

use super::*;
use crate::testkit::{self, dry_run_text, sent_text, tx_bytes, World, AGREEMENT, P};
use serde_json::{json, Value};
use xmr_lez_client::files::TxLogEntry;
use xmr_lez_client::wire::records::{AllowedSet, AppRecord, OutRecord};
use xmr_lez_client::wire::Record;
use xmr_lez_client::SequencerState;

const TX: [u8; 32] = [0x7A; 32];
const GAS: u64 = 2_000_000;

fn publish_msg(w: &World, signers: &[u8]) -> Vec<u8> {
    AttestMsg::Publish { statement: w.pkg.statement_bytes.clone(), approvals: w.wire_approvals(&w.pkg.statement_bytes, signers) }
        .encode()
}

fn vp_write(w: &World, block: u64) -> ([u8; 32], [u8; 32], Vec<u8>) {
    (w.vp_account(), P, w.vp_record(&w.pkg.statement_bytes, block).encode())
}

fn run(w: &World) -> Report {
    publish(&w.env(), &w.package_path())
}

fn stage(r: &Report) -> &str {
    r.json["stage"].as_str().unwrap_or("")
}

fn log_entry(w: &World, op: &str, stage: &str, agreement: [u8; 32], tx: [u8; 32], block: Option<u64>) {
    let mut e = TxLogEntry::new(op, stage);
    e.app_id = Some(testkit::APP_ID.into());
    e.agreement_id = Some(ids::to_hex(&agreement));
    e.tx = Some(ids::to_hex(&tx));
    e.block = block;
    w.log().append(&e).unwrap();
}

fn message_arg(args: &[String]) -> String {
    let at = args.iter().position(|a| a == "--message-hex").unwrap();
    args[at + 1].clone()
}

#[test]
fn published_with_observers_one_two_three() {
    let w = World::new("pub-ok");
    w.allow(false);
    w.wallet.push(&dry_run_text(None, GAS), "", 0).push(&sent_text(&TX), "", 0);
    w.chain.include_on_poll(TX, 41, true, tx_bytes(&publish_msg(&w, &[1, 2, 3])), vec![vp_write(&w, 41)]);
    let r = crate::run(&w.env(), &crate::args::Command::Publish { package: w.package_path() });
    assert_eq!((r.exit, stage(&r)), (0, "published"), "{}", r.json);
    assert_eq!(r.json["block"], "41");
    assert_eq!(r.json["tx"], ids::to_hex(&TX));
    assert_eq!(r.json["shown_as"], "accepted by LEZ (one sequencer on this computer), block 41");
    assert_eq!(r.json["record"]["statement_hash"], ids::to_hex(&w.pkg.statement_hash));
    assert_eq!(r.json["record"]["published_at_lez_height"], "41");
    assert_eq!(r.json["approvals"]["submitted"], json!(["observer-1", "observer-2", "observer-3"]));
    assert_eq!(r.json["sequencer"], "ok");
    let runs = w.wallet.runs();
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0][0], "--dry-run");
    assert_eq!(runs[0][1..], runs[1][..]);
    assert_eq!(message_arg(&runs[1]), ids::to_hex(&publish_msg(&w, &[1, 2, 3])));
    assert!(runs[1].windows(2).any(|p| p[0] == "--payer" && p[1] == format!("Public/{}", ids::to_base58(&testkit::RELAYER))));
    assert_eq!(w.stages(), ["submitted", "included", "published"]);
}

#[test]
fn already_published_sends_nothing() {
    let w = World::new("pub-already");
    w.allow(false);
    w.chain.put(w.vp_account(), P, w.vp_record(&w.pkg.statement_bytes, 30).encode());
    let r = run(&w);
    assert_eq!((r.exit, stage(&r)), (0, "already_published"), "{}", r.json);
    assert_eq!(r.json["record"]["published_at_lez_height"], "30");
    assert!(w.wallet.runs().is_empty());
    assert_eq!(w.stages(), ["already_published"]);
    assert_eq!(w.chain.count("getTransaction"), 0);
}

#[test]
fn another_hash_is_refused_with_the_evidence_file() {
    let w = World::new("pub-conflict");
    w.allow(false);
    let other = w.statement_bytes_with(|s| s.deposit_height = 7);
    w.chain.put(w.vp_account(), P, w.vp_record(&other, 30).encode());
    let other_msg = AttestMsg::Publish { statement: other.clone(), approvals: w.wire_approvals(&other, &[2, 3, 4]) }.encode();
    w.chain.add_block(30, tx_bytes(&other_msg));
    let r = run(&w);
    assert_eq!((r.exit, stage(&r), r.json["code"].as_u64()), (2, "refused_locally", Some(50)), "{}", r.json);
    assert_eq!(r.json["code_name"], "AlreadyPublished");
    let path = w.dir.join("evidence").join(format!("conflict-{}.json", ids::to_hex(&AGREEMENT)));
    assert_eq!(r.json["evidence"], path.display().to_string());
    let file: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(file["format"], "xmr-lez-conflict/v1-alpha");
    assert_eq!(file["published"]["found"], true);
    assert_eq!(file["published"]["source"], "getBlock");
    assert_eq!(file["published"]["statement_bytes"], ids::to_hex(&other));
    assert_eq!(file["package"]["statement_hash"], ids::to_hex(&w.pkg.statement_hash));
    assert_eq!(file["observers_on_both_hashes"].as_array().unwrap().len(), 3);
    assert_eq!(r.json["observers_on_both_hashes"], 3);
    assert!(w.wallet.runs().is_empty());
    assert_eq!(w.stages(), ["refused_locally"]);
}

#[test]
fn an_out_marker_is_refused_and_one_naming_an_absent_vp_is_impossible() {
    let w = World::new("pub-out");
    w.allow(false);
    let st = &w.statement;
    let seed = pda::out_seed(st.xmr_network.code(), &st.txid, st.output_index);
    w.chain.put_record(P, seed, &OutRecord { statement_hash: [1; 32], vp_account: [7; 32] });
    let r = run(&w);
    assert_eq!((r.exit, r.json["code_name"].as_str()), (2, Some("OutputAlreadyAttested")), "{}", r.json);
    assert_eq!(r.json["out"]["vp_account"], ids::to_base58(&[7; 32]));
    assert!(r.json["detail"].as_str().unwrap().contains(&ids::to_base58(&[7; 32])));
    // OUT names this agreement's VP, which is absent: impossible at a stable height.
    w.chain.put_record(P, seed, &OutRecord { statement_hash: w.pkg.statement_hash, vp_account: w.vp_account() });
    let r = run(&w);
    assert_eq!((r.exit, stage(&r)), (1, "lez_error"), "{}", r.json);
    assert!(w.wallet.runs().is_empty());
}

#[test]
fn local_refusals_exit_2_and_send_nothing() {
    // APP absent.
    let w = World::new("pub-noapp");
    let r = run(&w);
    assert_eq!((r.exit, stage(&r), r.json["code_name"].as_str()), (2, "refused_locally", Some("SetNotAllowed")));
    assert_eq!(r.json["shown_as"], "refused before sending: SetNotAllowed");
    // Paused.
    w.allow(true);
    let r = run(&w);
    assert_eq!((r.exit, r.json["code"].as_u64()), (2, Some(54)));
    // The set is not listed.
    let other = testkit::registry(2, 3);
    let app = AppRecord {
        app_id: testkit::APP_ID.into(),
        paused: false,
        sets: vec![AllowedSet { observer_set_id: other.observer_set_id(), registry: other.encode() }],
    };
    w.chain.put_record(P, pda::app_seed(testkit::APP_ID), &app);
    let r = run(&w);
    assert_eq!((r.exit, r.json["code_name"].as_str()), (2, Some("SetNotAllowed")));
    // Paused and the set not listed: Paused, P's order (A4 before A5).
    w.chain.put_record(P, pda::app_seed(testkit::APP_ID), &AppRecord { paused: true, ..app });
    let r = run(&w);
    assert_eq!((r.exit, r.json["code_name"].as_str()), (2, Some("Paused")), "{}", r.json);
    // Below threshold: two signers.
    w.allow(false);
    w.write_package(&testkit::package_json(&w.statement, &w.registry, &[1, 2]));
    let r = run(&w);
    assert_eq!((r.exit, r.json["code_name"].as_str()), (2, Some("BelowThreshold")), "{}", r.json);
    assert_eq!(r.json["approvals"]["submitted"], json!(["observer-1", "observer-2"]));
    assert!(w.wallet.runs().is_empty());
    assert_eq!(w.stages(), ["refused_locally"; 5]);
    // A bad package: refused, not logged.
    std::fs::write(w.package_path(), b"{\"format\": 1}").unwrap();
    let r = run(&w);
    assert_eq!((r.exit, r.json["code_name"].as_str(), r.json["code"].as_u64()), (2, Some("BadPackage"), None));
    assert_eq!(w.stages().len(), 5);
    // The deployment's policy (stage-a: stagenet's genesis).
    let w = World::with_statement("pub-policy", |s| s.xmr_chain_id = [1; 32]);
    w.allow(false);
    let r = run(&w);
    assert_eq!((r.exit, r.json["code_name"].as_str()), (2, Some("PolicyChainId")), "{}", r.json);
    assert!(w.wallet.runs().is_empty());
}

#[test]
fn expiry_edges_through_the_command() {
    // Height 40, margin 3: not_after 43 is refused, 44 passes R6.
    let w = World::with_statement("pub-exp43", |s| s.not_after_lez_height = 43);
    w.allow(false);
    let r = run(&w);
    assert_eq!((r.exit, r.json["code_name"].as_str()), (2, Some("Expired")), "{}", r.json);
    assert_eq!(r.json["expiry"]["earliest_block"], "41");
    let w = World::with_statement("pub-exp44", |s| s.not_after_lez_height = 44);
    w.allow(false);
    w.chain.put(w.vp_account(), P, w.vp_record(&w.pkg.statement_bytes, 30).encode());
    assert_eq!(stage(&run(&w)), "already_published");
    // not_after = 2^64−1 at height 2^64−2: margin 0 passes, margin 1 does not.
    let mut w = World::with_statement("pub-expmax", |s| s.not_after_lez_height = u64::MAX);
    w.allow(false);
    w.chain.set_height(u64::MAX - 1);
    w.chain.put(w.vp_account(), P, w.vp_record(&w.pkg.statement_bytes, 30).encode());
    w.common.expiry_margin = 0;
    let r = run(&w);
    assert_eq!((r.exit, stage(&r)), (0, "already_published"), "{}", r.json);
    w.common.expiry_margin = 1;
    let r = run(&w);
    assert_eq!((r.exit, r.json["code_name"].as_str()), (2, Some("Expired")));
    assert_eq!(r.json["expiry"]["earliest_block"], "18446744073709551615");
    // At height 2^64−1 nothing can land: refused without overflow.
    w.chain.set_height(u64::MAX);
    w.common.expiry_margin = 0;
    let r = run(&w);
    assert_eq!((r.exit, r.json["code_name"].as_str()), (2, Some("Expired")));
    assert_eq!(r.json["expiry"]["earliest_block"], "18446744073709551616");
}

#[test]
fn each_exit_status_of_the_submit_steps() {
    // refused_in_simulation: 2.
    let w = World::new("pub-sim");
    w.allow(false);
    w.wallet.push(&dry_run_text(Some("guest exited with non-zero code 54"), GAS), "", 0);
    let r = run(&w);
    assert_eq!((r.exit, stage(&r), r.json["code_name"].as_str()), (2, "refused_in_simulation", Some("Paused")));
    assert_eq!(r.json["shown_as"], "LEZ would refuse: Paused");
    assert_eq!(w.wallet.sends(), 0);
    // dropped: 3.
    let w = World::new("pub-drop");
    w.allow(false);
    w.wallet.push(&dry_run_text(None, GAS), "", 0).push(&sent_text(&TX), "", 0);
    let r = run(&w);
    assert_eq!((r.exit, stage(&r)), (3, "dropped"), "{}", r.json);
    assert_eq!(w.stages(), ["submitted", "dropped"]);
    // reverted: 2, with the code learned after the fact.
    let w = World::new("pub-rev");
    w.allow(false);
    w.wallet
        .push(&dry_run_text(None, GAS), "", 0)
        .push(&sent_text(&TX), "", 0)
        .push(&dry_run_text(Some("guest exited with non-zero code 51"), GAS), "", 0);
    w.chain.include_on_poll(TX, 41, false, tx_bytes(&publish_msg(&w, &[1, 2, 3])), vec![]);
    let r = run(&w);
    assert_eq!((r.exit, stage(&r), r.json["code"].as_u64()), (2, "reverted", Some(51)), "{}", r.json);
    assert_eq!(r.json["code_learned_after_the_fact"], true);
    assert_eq!(r.json["shown_as"], "LEZ refused it in block 41; fee paid");
    assert_eq!(w.stages(), ["submitted", "included", "reverted"]);
    // Receipt failed but VP holds the hash: another submission won, 0.
    let w = World::new("pub-won");
    w.allow(false);
    w.wallet.push(&dry_run_text(None, GAS), "", 0).push(&sent_text(&TX), "", 0);
    w.chain.include_on_poll(TX, 41, false, tx_bytes(&publish_msg(&w, &[1, 2, 3])), vec![vp_write(&w, 40)]);
    let r = run(&w);
    assert_eq!((r.exit, stage(&r)), (0, "already_published"), "{}", r.json);
    // lez_error: a VP state that does not decode, 1.
    let w = World::new("pub-bad");
    w.allow(false);
    w.chain.put(w.vp_account(), P, vec![0x11, 1, 2]);
    let r = run(&w);
    assert_eq!((r.exit, stage(&r)), (1, "lez_error"), "{}", r.json);
    // transitional: blocks keep landing, 3.
    let w = World::new("pub-trans");
    w.allow(false);
    *w.chain.moving.lock().unwrap() = 1000;
    let r = run(&w);
    assert_eq!((r.exit, stage(&r)), (3, "transitional"), "{}", r.json);
    assert!(w.wallet.runs().is_empty());
}

#[test]
fn an_unknown_sequencer_exits_1() {
    let mut w = World::new("pub-unknown");
    w.allow(false);
    w.conn.sequencer = SequencerState::Unknown {
        kind: xmr_lez_client::identity::UnknownKind::OtherChain,
        reason: "getZoneId differs from deployment.json".into(),
    };
    let r = run(&w);
    assert_eq!((r.exit, stage(&r), r.json["sequencer"].as_str()), (1, "unknown", Some("unknown")));
    assert_eq!(r.json["shown_as"], "sequencer: unknown");
    assert!(w.wallet.runs().is_empty());
    let w = World::new("pub-health");
    w.chain.down.lock().unwrap().push("checkHealth".into());
    let r = run(&w);
    assert_eq!((r.exit, stage(&r), r.json["sequencer"].as_str()), (1, "unknown", Some("unknown")));
    // The CLI's own errors: 1.
    assert_eq!(crate::run_cli(&["publish".into()]).exit, 1);
    let missing = w.dir.join("no-such-deployment");
    let r = crate::run_cli(&["--deployment".into(), missing.display().to_string(), "publish".into(), "--package".into(), "p".into()]);
    assert_eq!((r.exit, r.json["stage"].as_str()), (1, Some("error")));
}

#[test]
fn r9_follows_a_submitted_hash_without_sending_even_when_paused_since() {
    let w = World::new("r9-sub");
    w.allow(true);
    log_entry(&w, "Publish", "submitted", AGREEMENT, TX, None);
    w.chain.include_on_poll(TX, 41, true, tx_bytes(&publish_msg(&w, &[1, 2, 3])), vec![vp_write(&w, 41)]);
    let r = run(&w);
    assert_eq!((r.exit, stage(&r)), (0, "published"), "{}", r.json);
    assert_eq!(r.json["resumed"], true);
    assert!(w.wallet.runs().is_empty());
    assert_eq!(w.stages(), ["submitted", "included", "published"]);
}

#[test]
fn r9_follows_an_included_hash_and_does_not_log_included_again() {
    let w = World::new("r9-inc");
    w.allow(false);
    log_entry(&w, "Publish", "included", AGREEMENT, TX, Some(41));
    w.chain.add_tx(TX, tx_bytes(&publish_msg(&w, &[1, 2, 3])), 41);
    w.chain.add_receipt(TX, true);
    let (a, p, s) = vp_write(&w, 41);
    w.chain.put(a, p, s);
    let r = run(&w);
    assert_eq!((r.exit, stage(&r), r.json["block"].as_str()), (0, "published", Some("41")), "{}", r.json);
    assert!(w.wallet.runs().is_empty());
    assert_eq!(w.stages(), ["included", "published"]);
}

#[test]
fn r9_resimulates_the_logged_transactions_own_publish_after_a_revert() {
    let w = World::new("r9-rev");
    w.allow(false);
    log_entry(&w, "Publish", "included", AGREEMENT, TX, Some(41));
    // The logged transaction carried observers 3, 4, 5.
    let logged = publish_msg(&w, &[3, 4, 5]);
    w.chain.add_tx(TX, tx_bytes(&logged), 41);
    w.chain.add_receipt(TX, false);
    w.wallet.push(&dry_run_text(Some("guest exited with non-zero code 54"), GAS), "", 0);
    let r = run(&w);
    assert_eq!((r.exit, stage(&r), r.json["code_name"].as_str()), (2, "reverted", Some("Paused")), "{}", r.json);
    assert_eq!(r.json["code_learned_after_the_fact"], true);
    let runs = w.wallet.runs();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0][0], "--dry-run");
    assert_eq!(message_arg(&runs[0]), ids::to_hex(&logged));
    assert_eq!(w.stages(), ["included", "reverted"]);
}

/// review-tools L5: a logged transaction that carried another statement and
/// reverted is not re-simulated with the current package, whose code would
/// not be that transaction's.
#[test]
fn r9_does_not_resimulate_the_current_package_for_another_statements_revert() {
    let w = World::new("r9-rev-other");
    w.allow(false);
    log_entry(&w, "Publish", "included", AGREEMENT, TX, Some(41));
    let other = w.statement_bytes_with(|s| s.deposit_height = 7);
    let other_msg = AttestMsg::Publish { statement: other.clone(), approvals: w.wire_approvals(&other, &[1, 2, 3]) }.encode();
    w.chain.add_tx(TX, tx_bytes(&other_msg), 41);
    w.chain.add_receipt(TX, false);
    // What a re-simulation of the current package would answer; never asked.
    w.wallet.push(&dry_run_text(Some("guest exited with non-zero code 54"), GAS), "", 0);
    let r = run(&w);
    assert_eq!((r.exit, stage(&r)), (2, "reverted"), "{}", r.json);
    assert!(r.json.get("code_learned_after_the_fact").is_none() && r.json.get("code_name").is_none(), "{}", r.json);
    assert!(w.wallet.runs().is_empty(), "the current package was not simulated");
    assert_eq!(w.stages(), ["included", "reverted"]);
}

#[test]
fn r9_a_submitted_hash_never_included_is_dropped_without_sending() {
    let w = World::new("r9-drop");
    w.allow(false);
    log_entry(&w, "Publish", "submitted", AGREEMENT, TX, None);
    let r = run(&w);
    assert_eq!((r.exit, stage(&r)), (3, "dropped"), "{}", r.json);
    assert!(w.wallet.runs().is_empty());
    assert_eq!(w.stages(), ["submitted", "dropped"]);
    // The next run starts again at R7 (here: VP holds the hash).
    w.chain.put(w.vp_account(), P, w.vp_record(&w.pkg.statement_bytes, 45).encode());
    let r = run(&w);
    assert_eq!((stage(&r), r.json["resumed"].as_bool()), ("already_published", None));
}

#[test]
fn r9_final_stages_and_other_agreements_are_not_resumed() {
    for logged in ["published", "already_published", "dropped", "reverted", "refused_in_simulation", "refused_locally", "error"] {
        let w = World::new("r9-final");
        w.allow(false);
        log_entry(&w, "Publish", logged, AGREEMENT, TX, Some(41));
        // A pending entry for another agreement and for Consume.
        log_entry(&w, "Publish", "submitted", [0x43; 32], [0x55; 32], None);
        log_entry(&w, "Consume", "submitted", AGREEMENT, [0x56; 32], None);
        w.chain.put(w.vp_account(), P, w.vp_record(&w.pkg.statement_bytes, 30).encode());
        let r = run(&w);
        assert_eq!((stage(&r), r.json["resumed"].as_bool()), ("already_published", None), "{logged}: {}", r.json);
        assert_eq!(w.chain.count("getTransaction"), 0, "{logged}");
        assert!(w.wallet.runs().is_empty());
    }
}

/// Every stage `tx-log.jsonl` can hold (7.5 and the client's additions).
pub(crate) const ALL_STAGES: [Stage; 18] = [
    Stage::NotSubmitted,
    Stage::RefusedLocally,
    Stage::Blocked,
    Stage::RefusedInSimulation,
    Stage::Submitted,
    Stage::Included,
    Stage::Reverted,
    Stage::Dropped,
    Stage::Published,
    Stage::AlreadyPublished,
    Stage::Consumed,
    Stage::AlreadyConsumed,
    Stage::Applied,
    Stage::AlreadyApplied,
    Stage::Transitional,
    Stage::LezError,
    Stage::Unknown,
    Stage::Error,
];

#[test]
fn r9_resumes_from_each_tx_log_stage_exactly_when_it_is_open() {
    for s in ALL_STAGES {
        let w = World::new("r9-each");
        w.allow(false);
        let block = (s != Stage::Submitted).then_some(41);
        log_entry(&w, "Publish", s.as_str(), AGREEMENT, TX, block);
        w.chain.add_tx(TX, tx_bytes(&publish_msg(&w, &[1, 2, 3])), 41);
        w.chain.add_receipt(TX, true);
        let (a, p, st) = vp_write(&w, 41);
        w.chain.put(a, p, st);
        let r = run(&w);
        assert!(w.wallet.runs().is_empty(), "{s:?}: nothing is ever sent here");
        if matches!(s, Stage::Submitted | Stage::Included) {
            // R12 and R13 on the logged hash: published, not already_published.
            assert_eq!((r.exit, stage(&r), r.json["resumed"].as_bool()), (0, "published", Some(true)), "{s:?}: {}", r.json);
            assert_eq!(r.json["tx"], ids::to_hex(&TX));
            assert!(w.chain.count("getTransaction") >= 1);
        } else {
            // Not open: R3 to R8 run, and R7 finds the record.
            assert_eq!((r.exit, stage(&r), r.json["resumed"].as_bool()), (0, "already_published", None), "{s:?}: {}", r.json);
            assert_eq!(w.chain.count("getTransaction"), 0, "{s:?}");
        }
    }
    // An open stage without a hash cannot be followed: R3 onwards run.
    let w = World::new("r9-nohash");
    w.allow(false);
    let mut e = TxLogEntry::new("Publish", "submitted");
    e.agreement_id = Some(ids::to_hex(&AGREEMENT));
    w.log().append(&e).unwrap();
    w.chain.put(w.vp_account(), P, w.vp_record(&w.pkg.statement_bytes, 30).encode());
    let r = run(&w);
    assert_eq!((stage(&r), r.json["resumed"].as_bool()), ("already_published", None), "{}", r.json);
}

#[test]
fn open_outcomes_exit_3_and_stay_resumable() {
    // Polling fails after the send: still `submitted` (3), and the log says so.
    let w = World::new("pub-submitted");
    w.allow(false);
    w.wallet.push(&dry_run_text(None, GAS), "", 0).push(&sent_text(&TX), "", 0);
    w.chain.down.lock().unwrap().push("getTransaction".into());
    let r = run(&w);
    assert_eq!((r.exit, stage(&r)), (3, "submitted"), "{}", r.json);
    assert_eq!(r.json["shown_as"], "sent, not confirmed");
    assert_eq!(w.stages(), ["submitted"]);
    // The next run follows the logged hash and sends nothing.
    w.chain.down.lock().unwrap().clear();
    w.chain.include_on_poll(TX, 42, true, tx_bytes(&publish_msg(&w, &[1, 2, 3])), vec![vp_write(&w, 42)]);
    let r = run(&w);
    assert_eq!((r.exit, stage(&r), r.json["resumed"].as_bool()), (0, "published", Some(true)), "{}", r.json);
    assert_eq!(w.wallet.sends(), 1);
    // The receipt cannot be read: `included` (3), resumable.
    let w = World::new("pub-included");
    w.allow(false);
    w.wallet.push(&dry_run_text(None, GAS), "", 0).push(&sent_text(&TX), "", 0);
    w.chain.include_on_poll(TX, 41, true, tx_bytes(&publish_msg(&w, &[1, 2, 3])), vec![vp_write(&w, 41)]);
    w.chain.down.lock().unwrap().push("getTransactionReceipt".into());
    let r = run(&w);
    assert_eq!((r.exit, stage(&r), r.json["block"].as_str()), (3, "included", Some("41")), "{}", r.json);
    assert_eq!(r.json["shown_as"], "in block 41, checking");
    assert_eq!(w.stages(), ["submitted", "included"]);
}

#[test]
fn a_wallet_that_prints_no_hash_is_an_error_and_a_simulated_lez_error_too() {
    // The wallet ran but printed no hash: error (1); nothing known sent.
    let w = World::new("pub-nohash");
    w.allow(false);
    w.wallet.push(&dry_run_text(None, GAS), "", 0).push("", "connection refused", 1);
    let r = run(&w);
    assert_eq!((r.exit, stage(&r)), (1, "error"), "{}", r.json);
    assert_eq!(w.stages(), ["error"]);
    // A revert without an exit code (a panic, an undeclared actor): lez_error (1).
    let w = World::new("pub-simpanic");
    w.allow(false);
    w.wallet.push(&dry_run_text(Some("Failed to execute program: Guest panicked: boom"), GAS), "", 0);
    let r = run(&w);
    assert_eq!((r.exit, stage(&r)), (1, "lez_error"), "{}", r.json);
    assert_eq!(w.wallet.sends(), 0);
    // A dry run above the Publish ceiling of 3,000,000: refused locally (2).
    let w = World::new("pub-gas");
    w.allow(false);
    w.wallet.push(&dry_run_text(None, 3_000_001), "", 0);
    let r = run(&w);
    assert_eq!((r.exit, r.json["code_name"].as_str()), (2, Some("GasAboveCeiling")), "{}", r.json);
    assert_eq!(w.wallet.sends(), 0);
}

#[test]
fn r9_settles_a_logged_publish_of_another_statement_then_r7_refuses_the_package() {
    // Before a crash this relayer sent a Publish of another statement for
    // the agreement; it landed. The rerun with this package must neither
    // report lez_error forever nor send: it settles the logged transaction
    // and goes on to R7 (AlreadyPublished, evidence from the logged hash).
    let w = World::new("r9-other");
    w.allow(false);
    let other = w.statement_bytes_with(|s| s.deposit_height = 7);
    let other_msg = AttestMsg::Publish { statement: other.clone(), approvals: w.wire_approvals(&other, &[1, 2, 3]) }.encode();
    log_entry(&w, "Publish", "submitted", AGREEMENT, TX, None);
    w.chain.include_on_poll(TX, 41, true, tx_bytes(&other_msg), vec![(w.vp_account(), P, w.vp_record(&other, 41).encode())]);
    let r = run(&w);
    assert_eq!((r.exit, stage(&r), r.json["code_name"].as_str()), (2, "refused_locally", Some("AlreadyPublished")), "{}", r.json);
    assert_eq!(r.json["resumed_transaction"]["stage"], "published");
    assert_eq!(r.json["resumed_transaction"]["tx"], ids::to_hex(&TX));
    assert_eq!(r.json["record"]["statement_hash"], ids::to_hex(&xmr_attest_protocol::statement_hash(&other)));
    let file: Value = serde_json::from_slice(&std::fs::read(w.dir.join("evidence").join(format!("conflict-{}.json", ids::to_hex(&AGREEMENT)))).unwrap()).unwrap();
    assert_eq!((file["published"]["source"].as_str(), file["published"]["tx"].as_str()), (Some("getTransaction"), Some(ids::to_hex(&TX).as_str())));
    assert!(w.wallet.runs().is_empty());
    assert_eq!(w.stages(), ["submitted", "included", "published", "refused_locally"]);
    // The next run is not stuck on the logged hash either.
    let r = run(&w);
    assert_eq!((r.exit, r.json["code_name"].as_str(), r.json.get("resumed_transaction")), (2, Some("AlreadyPublished"), None));
}
