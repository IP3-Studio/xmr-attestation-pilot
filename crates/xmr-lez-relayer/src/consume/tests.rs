//! `consume` against the fake chain: K3 to K5 and C8 to C19 run locally,
//! each exit status, and K6 resuming from each `tx-log.jsonl` stage.

use super::*;
use crate::testkit::{self, dry_run_text, sent_text, World, AGREEMENT, C, P};
use xmr_lez_client::files::TxLogEntry;
use xmr_lez_client::wire::records::{Agreement, UsedBlocked};
use xmr_lez_client::wire::Record;
use xmr_lez_client::SequencerState;

const TX: [u8; 32] = [0x6B; 32];
const ACTION: [u8; 32] = [0xAC; 32];
const BENEFICIARY: [u8; 32] = [0xBF; 32];
const GAS: u64 = 900_000;

fn agreement(w: &World) -> AgrRecord {
    let st = &w.statement;
    AgrRecord(Agreement {
        app_id: st.app_id.clone(),
        agreement_id: st.agreement_id,
        recipient_commitment: st.recipient_commitment,
        amount_atomic: st.amount_atomic,
        xmr_network: st.xmr_network.code(),
        xmr_chain_id: st.xmr_chain_id,
        confirmations_required: st.confirmations_required,
        observer_set_id: st.observer_set_id,
        not_after_lez_height: st.not_after_lez_height,
        action_reference: ACTION,
        beneficiary: BENEFICIARY,
        created_at_lez_height: 10,
    })
}

fn config(w: &World) -> CfgRecord {
    CfgRecord {
        app_id: testkit::APP_ID.into(),
        paused: false,
        min_threshold: 3,
        max_amount_atomic: 100_000_000_000,
        allowed_sets: vec![w.registry.observer_set_id()],
        attest_program: P,
    }
}

/// CFG, AGR and VP (published at 30) as the admin tool and `publish` leave them.
fn ready(label: &str) -> World {
    let w = World::new(label);
    put_cfg(&w, &config(&w));
    put_agr(&w, &agreement(&w));
    w.chain.put(w.vp_account(), P, w.vp_record(&w.pkg.statement_bytes, 30).encode());
    w
}

fn put_cfg(w: &World, r: &CfgRecord) {
    w.chain.put_record(C, pda::cfg_seed(testkit::APP_ID), r);
}

fn put_agr(w: &World, r: &AgrRecord) {
    w.chain.put_record(C, pda::agr_seed(testkit::APP_ID, &AGREEMENT), r);
}

fn used_account() -> [u8; 32] {
    pda::account(&C, &pda::used_seed(testkit::APP_ID, &AGREEMENT))
}

fn act_account() -> [u8; 32] {
    pda::account(&C, &pda::act_seed(testkit::APP_ID, &AGREEMENT))
}

fn used(hash: [u8; 32]) -> UsedRecord {
    UsedRecord { statement_hash: hash, action_reference: ACTION, consumed_at_lez_height: 41 }
}

fn act(hash: [u8; 32]) -> ActRecord {
    ActRecord {
        app_id: testkit::APP_ID.into(),
        agreement_id: AGREEMENT,
        action_reference: ACTION,
        beneficiary: BENEFICIARY,
        statement_hash: hash,
        completed_at_lez_height: 41,
    }
}

fn consumed_writes(hash: [u8; 32]) -> Vec<([u8; 32], [u8; 32], Vec<u8>)> {
    vec![(used_account(), C, used(hash).encode()), (act_account(), C, act(hash).encode())]
}

/// The v2 `Consume` (design 2.3): it names the deployment's P.
fn consume_msg(w: &World, action: [u8; 32]) -> Vec<u8> {
    ConsumerMsg::Consume { statement: w.pkg.statement_bytes.clone(), action_reference: action, attest_program: P }.encode()
}

fn run(w: &World, action: Option<[u8; 32]>) -> Report {
    consume(&w.env(), &w.package_path(), action)
}

fn stage(r: &Report) -> &str {
    r.json["stage"].as_str().unwrap_or("")
}

fn message_arg(args: &[String]) -> String {
    let at = args.iter().position(|a| a == "--message-hex").unwrap();
    args[at + 1].clone()
}

fn log_entry(w: &World, stage: &str, block: Option<u64>) {
    let mut e = TxLogEntry::new("Consume", stage);
    e.app_id = Some(testkit::APP_ID.into());
    e.agreement_id = Some(ids::to_hex(&AGREEMENT));
    e.tx = Some(ids::to_hex(&TX));
    e.block = block;
    w.log().append(&e).unwrap();
}

#[test]
fn consumed_with_agrs_action_reference() {
    let w = ready("con-ok");
    w.wallet.push(&dry_run_text(None, GAS), "", 0).push(&sent_text(&TX), "", 0);
    w.chain.include_on_poll(TX, 41, true, testkit::tx_bytes(&consume_msg(&w, ACTION)), consumed_writes(w.pkg.statement_hash));
    let r = run(&w, None);
    assert_eq!((r.exit, stage(&r)), (0, "consumed"), "{}", r.json);
    assert_eq!(r.json["block"], "41");
    assert_eq!(r.json["action_reference"], ids::to_hex(&ACTION));
    assert_eq!(r.json["records"]["used"]["statement_hash"], ids::to_hex(&w.pkg.statement_hash));
    assert_eq!(r.json["records"]["act"]["beneficiary"], ids::to_base58(&BENEFICIARY));
    assert_eq!(r.json["shown_as"], "accepted by LEZ (one sequencer on this computer), block 41");
    let runs = w.wallet.runs();
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0][1..], runs[1][..]);
    assert_eq!(message_arg(&runs[1]), ids::to_hex(&consume_msg(&w, ACTION)));
    // The dry run is kept (R10): it runs first, with the same v2 message.
    assert_eq!(runs[0][0], "--dry-run", "{:?}", runs[0]);
    assert_eq!(message_arg(&runs[0]), message_arg(&runs[1]));
    assert_eq!(w.stages(), ["submitted", "included", "consumed"]);
    // An --action-reference equal to AGR's is accepted (and now already consumed).
    let r = run(&w, Some(ACTION));
    assert_eq!((r.exit, stage(&r)), (0, "already_consumed"), "{}", r.json);
    assert_eq!(w.wallet.runs().len(), 2);
}

#[test]
fn already_consumed_blocked_and_another_hash() {
    let w = ready("con-states");
    for (a, p, s) in consumed_writes(w.pkg.statement_hash) {
        w.chain.put(a, p, s);
    }
    let r = run(&w, None);
    assert_eq!((r.exit, stage(&r)), (0, "already_consumed"), "{}", r.json);
    assert_eq!(r.json["block"], "41");
    for (a, p, s) in consumed_writes([9; 32]) {
        w.chain.put(a, p, s);
    }
    let r = run(&w, None);
    assert_eq!((r.exit, r.json["code"].as_u64(), r.json["code_name"].as_str()), (2, Some(70), Some("AlreadyConsumed")));
    // Blocked: exit 2, code 82, nothing sent.
    let w = ready("con-blocked");
    w.chain.put(used_account(), C, UsedBlocked.encode());
    let r = run(&w, None);
    assert_eq!((r.exit, stage(&r), r.json["code"].as_u64()), (2, "blocked", Some(82)), "{}", r.json);
    assert_eq!(r.json["shown_as"], "blocked by the operator after review; will not be consumed");
    assert!(w.wallet.runs().is_empty());
    assert_eq!(w.stages(), ["blocked"]);
}

#[test]
fn exactly_one_of_used_and_act_is_transitional_or_lez_error() {
    let w = ready("con-one");
    w.chain.put(used_account(), C, used(w.pkg.statement_hash).encode());
    let r = run(&w, None);
    assert_eq!((r.exit, stage(&r)), (1, "lez_error"), "{}", r.json);
    *w.chain.moving.lock().unwrap() = 1000;
    let r = run(&w, None);
    assert_eq!((r.exit, stage(&r)), (3, "transitional"), "{}", r.json);
    assert!(r.json["detail"].as_str().unwrap().contains("ACT is absent"));
    assert!(w.wallet.runs().is_empty());
}

#[test]
fn k4_runs_c8_to_c19_locally() {
    let w = ready("con-k4");
    let st = &w.statement;
    let h = w.pkg.statement_hash;
    let cfg = config(&w);
    let agr = agreement(&w);
    let vp = w.vp_record(&w.pkg.statement_bytes, 30);
    let code = |c: Option<&CfgRecord>, a: Option<&AgrRecord>, v: Option<&VpRecord>, req: Option<[u8; 32]>| {
        check_records(st, &h, &P, c, a, v, req).map_err(|r| r.code)
    };
    assert_eq!(code(Some(&cfg), Some(&agr), Some(&vp), None), Ok(ACTION));
    assert_eq!(code(None, Some(&agr), Some(&vp), None), Err(ExitCode::NotConfigured));
    // v2 (B1): CFG bound to another P is refused before C9, even when paused.
    let other_p = CfgRecord { attest_program: [0x77; 32], ..cfg.clone() };
    assert_eq!(code(Some(&other_p), Some(&agr), Some(&vp), None), Err(ExitCode::AttestProgramMismatch));
    let other_p_paused = CfgRecord { paused: true, ..other_p.clone() };
    assert_eq!(code(Some(&other_p_paused), Some(&agr), Some(&vp), None), Err(ExitCode::AttestProgramMismatch));
    // The deployment's P is what is compared: the same CFG passes for it.
    assert_eq!(check_records(st, &h, &[0x77; 32], Some(&other_p), Some(&agr), Some(&vp), None).map_err(|r| r.code), Ok(ACTION));
    let paused = CfgRecord { paused: true, ..cfg.clone() };
    assert_eq!(code(Some(&paused), Some(&agr), Some(&vp), None), Err(ExitCode::Paused));
    let capped = CfgRecord { max_amount_atomic: st.amount_atomic - 1, ..cfg.clone() };
    assert_eq!(code(Some(&capped), Some(&agr), Some(&vp), None), Err(ExitCode::AmountAboveCap));
    let at_cap = CfgRecord { max_amount_atomic: st.amount_atomic, ..cfg.clone() };
    assert_eq!(code(Some(&at_cap), Some(&agr), Some(&vp), None), Ok(ACTION));
    let other_set = CfgRecord { allowed_sets: vec![[3; 32]], ..cfg.clone() };
    assert_eq!(code(Some(&other_set), Some(&agr), Some(&vp), None), Err(ExitCode::SetNotAllowed));
    assert_eq!(code(Some(&cfg), None, Some(&vp), None), Err(ExitCode::NoAgreement));
    assert_eq!(code(Some(&cfg), Some(&agr), Some(&vp), Some([1; 32])), Err(ExitCode::ActionMismatch));
    assert_eq!(code(Some(&cfg), Some(&agr), Some(&vp), Some(ACTION)), Ok(ACTION));
    // AgreementMismatch names the first differing field, in C13's order.
    let mut differs = agreement(&w);
    differs.0.not_after_lez_height += 1;
    differs.0.amount_atomic += 1;
    let r = check_records(st, &h, &P, Some(&cfg), Some(&differs), Some(&vp), None).unwrap_err();
    assert_eq!((r.code, r.fields.clone()), (ExitCode::AgreementMismatch, vec!["amount_atomic", "not_after_lez_height"]));
    for (field, edit) in [
        ("app_id", Box::new(|a: &mut Agreement| a.app_id = "other".into()) as Box<dyn Fn(&mut Agreement)>),
        ("agreement_id", Box::new(|a: &mut Agreement| a.agreement_id = [1; 32])),
        ("recipient_commitment", Box::new(|a: &mut Agreement| a.recipient_commitment = [1; 32])),
        ("xmr_network", Box::new(|a: &mut Agreement| a.xmr_network = 99)),
        ("xmr_chain_id", Box::new(|a: &mut Agreement| a.xmr_chain_id = [1; 32])),
        ("confirmations_required", Box::new(|a: &mut Agreement| a.confirmations_required = 11)),
        ("observer_set_id", Box::new(|a: &mut Agreement| a.observer_set_id = [1; 32])),
    ] {
        let mut a = agreement(&w);
        edit(&mut a.0);
        let r = check_records(st, &h, &P, Some(&cfg), Some(&a), Some(&vp), None).unwrap_err();
        assert_eq!((r.code, r.fields.as_slice()), (ExitCode::AgreementMismatch, [field].as_slice()));
    }
    assert_eq!(code(Some(&cfg), Some(&agr), None, None), Err(ExitCode::NotPublished));
    let other_vp = w.vp_record(&w.statement_bytes_with(|s| s.deposit_height = 7), 30);
    assert_eq!(code(Some(&cfg), Some(&agr), Some(&other_vp), None), Err(ExitCode::StatementHashMismatch));
    let low = VpRecord { threshold: 2, ..vp.clone() };
    assert_eq!(code(Some(&cfg), Some(&agr), Some(&low), None), Err(ExitCode::BelowConsumerMinimum));
    let low_count = VpRecord { approval_count: 2, ..vp.clone() };
    assert_eq!(code(Some(&cfg), Some(&agr), Some(&low_count), None), Err(ExitCode::BelowConsumerMinimum));
    let mut late = agreement(&w);
    late.0.created_at_lez_height = 30;
    assert_eq!(code(Some(&cfg), Some(&late), Some(&vp), None), Err(ExitCode::AgreementTooLate));
    late.0.created_at_lez_height = 29;
    assert_eq!(code(Some(&cfg), Some(&late), Some(&vp), None), Ok(ACTION));
}

#[test]
fn local_refusals_through_the_command() {
    // AgreementMismatch: the field is printed, nothing sent.
    let w = ready("con-mismatch");
    let mut a = agreement(&w);
    a.0.confirmations_required = 20;
    put_agr(&w, &a);
    let r = run(&w, None);
    assert_eq!((r.exit, r.json["code"].as_u64(), r.json["field"].as_str()), (2, Some(74), Some("confirmations_required")), "{}", r.json);
    // ActionMismatch.
    put_agr(&w, &agreement(&w));
    let r = run(&w, Some([1; 32]));
    assert_eq!((r.exit, r.json["code_name"].as_str()), (2, Some("ActionMismatch")));
    // CFG paused.
    put_cfg(&w, &CfgRecord { paused: true, ..config(&w) });
    let r = run(&w, None);
    assert_eq!((r.exit, r.json["code_name"].as_str()), (2, Some("Paused")));
    assert!(w.wallet.runs().is_empty());
    assert_eq!(w.stages(), ["refused_locally"; 3]);
    // v2 (B1): CFG bound to another P: 83 locally, no dry run, nothing sent.
    let w = ready("con-other-p");
    put_cfg(&w, &CfgRecord { attest_program: [0x77; 32], ..config(&w) });
    let r = run(&w, None);
    assert_eq!((r.exit, r.json["code"].as_u64(), r.json["code_name"].as_str()), (2, Some(83), Some("AttestProgramMismatch")), "{}", r.json);
    assert!(w.wallet.runs().is_empty());
    assert_eq!(w.stages(), ["refused_locally"]);
    // K5: not_after 43 at height 40 with margin 3.
    let w = World::with_statement("con-exp", |s| s.not_after_lez_height = 43);
    put_cfg(&w, &config(&w));
    put_agr(&w, &agreement(&w));
    w.chain.put(w.vp_account(), P, w.vp_record(&w.pkg.statement_bytes, 30).encode());
    let r = run(&w, None);
    assert_eq!((r.exit, r.json["code_name"].as_str()), (2, Some("Expired")), "{}", r.json);
    // C2: the deployment's policy.
    let w = World::with_statement("con-policy", |s| s.xmr_chain_id = [1; 32]);
    let r = run(&w, None);
    assert_eq!((r.exit, r.json["code_name"].as_str()), (2, Some("PolicyChainId")), "{}", r.json);
    // A bad package.
    std::fs::write(w.package_path(), b"[]").unwrap();
    let r = run(&w, None);
    assert_eq!((r.exit, r.json["code_name"].as_str()), (2, Some("BadPackage")));
    assert!(w.wallet.runs().is_empty());
}

#[test]
fn each_exit_status_of_the_submit_steps() {
    // refused_in_simulation: 2.
    let w = ready("con-sim");
    w.wallet.push(&dry_run_text(Some("guest exited with non-zero code 78"), GAS), "", 0);
    let r = run(&w, None);
    assert_eq!((r.exit, stage(&r), r.json["code_name"].as_str()), (2, "refused_in_simulation", Some("AgreementTooLate")));
    // Gas above the 1,000,000 ceiling: refused locally, 2.
    let w = ready("con-gas");
    w.wallet.push(&dry_run_text(None, 1_000_001), "", 0);
    let r = run(&w, None);
    assert_eq!((r.exit, r.json["code_name"].as_str()), (2, Some("GasAboveCeiling")), "{}", r.json);
    // Payer under twice the reserve: refused locally, 2.
    let w = ready("con-poor");
    *w.chain.balance.lock().unwrap() = 1000;
    w.wallet.push(&dry_run_text(None, GAS), "", 0);
    let r = run(&w, None);
    assert_eq!((r.exit, r.json["code_name"].as_str()), (2, Some("PayerUnderfunded")), "{}", r.json);
    assert_eq!(w.wallet.sends(), 0);
    // dropped: 3.
    let w = ready("con-drop");
    w.wallet.push(&dry_run_text(None, GAS), "", 0).push(&sent_text(&TX), "", 0);
    let r = run(&w, None);
    assert_eq!((r.exit, stage(&r)), (3, "dropped"));
    // reverted: 2.
    let w = ready("con-rev");
    w.wallet
        .push(&dry_run_text(None, GAS), "", 0)
        .push(&sent_text(&TX), "", 0)
        .push(&dry_run_text(Some("guest exited with non-zero code 70"), GAS), "", 0);
    w.chain.include_on_poll(TX, 41, false, vec![1, 2, 3], vec![]);
    let r = run(&w, None);
    assert_eq!((r.exit, stage(&r), r.json["code"].as_u64()), (2, "reverted", Some(70)), "{}", r.json);
    assert_eq!(r.json["code_learned_after_the_fact"], true);
    // Receipt failed but USED and ACT hold the hash: already_consumed, 0.
    let w = ready("con-won");
    w.wallet.push(&dry_run_text(None, GAS), "", 0).push(&sent_text(&TX), "", 0);
    w.chain.include_on_poll(TX, 41, false, vec![1, 2, 3], consumed_writes(w.pkg.statement_hash));
    let r = run(&w, None);
    assert_eq!((r.exit, stage(&r)), (0, "already_consumed"), "{}", r.json);
    // Receipt succeeded but only USED reads back: impossible, 1.
    let w = ready("con-half");
    w.wallet.push(&dry_run_text(None, GAS), "", 0).push(&sent_text(&TX), "", 0);
    w.chain.include_on_poll(TX, 41, true, vec![1, 2, 3], vec![(used_account(), C, used(w.pkg.statement_hash).encode())]);
    let r = run(&w, None);
    assert_eq!((r.exit, stage(&r)), (1, "lez_error"), "{}", r.json);
    // Unknown sequencer: 1.
    let mut w = ready("con-unknown");
    w.conn.sequencer = SequencerState::Down { reason: "nothing listens on the port".into() };
    let r = run(&w, None);
    assert_eq!((r.exit, r.json["sequencer"].as_str()), (1, Some("unknown")));
    assert!(w.wallet.runs().is_empty());
}

#[test]
fn k6_follows_a_logged_consume_first_without_sending() {
    // submitted, and CFG paused since: followed, not refused, not sent again.
    let w = ready("k6-sub");
    put_cfg(&w, &CfgRecord { paused: true, ..config(&w) });
    log_entry(&w, "submitted", None);
    w.chain.include_on_poll(TX, 41, true, vec![1, 2, 3], consumed_writes(w.pkg.statement_hash));
    let r = run(&w, None);
    assert_eq!((r.exit, stage(&r), r.json["resumed"].as_bool()), (0, "consumed", Some(true)), "{}", r.json);
    assert!(w.wallet.runs().is_empty());
    assert_eq!(w.stages(), ["submitted", "included", "consumed"]);
    // included, receipt failed, nothing written: reverted, resimulated with AGR's action reference.
    let w = ready("k6-inc");
    log_entry(&w, "included", Some(41));
    w.chain.add_tx(TX, vec![1, 2, 3], 41);
    w.chain.add_receipt(TX, false);
    w.wallet.push(&dry_run_text(Some("guest exited with non-zero code 78"), GAS), "", 0);
    let r = run(&w, None);
    assert_eq!((r.exit, stage(&r), r.json["code_name"].as_str()), (2, "reverted", Some("AgreementTooLate")), "{}", r.json);
    let runs = w.wallet.runs();
    assert_eq!(runs.len(), 1);
    assert_eq!(message_arg(&runs[0]), ids::to_hex(&consume_msg(&w, ACTION)));
    assert_eq!(w.stages(), ["included", "reverted"]);
    // submitted, never included: dropped, nothing sent.
    let w = ready("k6-drop");
    log_entry(&w, "submitted", None);
    let r = run(&w, None);
    assert_eq!((r.exit, stage(&r)), (3, "dropped"));
    assert!(w.wallet.runs().is_empty());
    // Final stages are not resumed.
    for logged in ["consumed", "dropped", "reverted", "blocked", "refused_locally"] {
        let w = ready("k6-final");
        log_entry(&w, logged, Some(41));
        for (a, p, s) in consumed_writes(w.pkg.statement_hash) {
            w.chain.put(a, p, s);
        }
        let r = run(&w, None);
        assert_eq!((stage(&r), r.json["resumed"].as_bool()), ("already_consumed", None), "{logged}");
        assert_eq!(w.chain.count("getTransaction"), 0);
    }
}

#[test]
fn k6_resumes_from_each_tx_log_stage_exactly_when_it_is_open() {
    for s in crate::publish::tests::ALL_STAGES {
        let w = ready("k6-each");
        let block = (s != Stage::Submitted).then_some(41);
        log_entry(&w, s.as_str(), block);
        w.chain.add_tx(TX, testkit::tx_bytes(&consume_msg(&w, ACTION)), 41);
        w.chain.add_receipt(TX, true);
        for (a, p, st) in consumed_writes(w.pkg.statement_hash) {
            w.chain.put(a, p, st);
        }
        let r = run(&w, None);
        assert!(w.wallet.runs().is_empty(), "{s:?}: nothing is ever sent here");
        if matches!(s, Stage::Submitted | Stage::Included) {
            assert_eq!((r.exit, stage(&r), r.json["resumed"].as_bool()), (0, "consumed", Some(true)), "{s:?}: {}", r.json);
            assert_eq!(r.json["records"]["act"]["statement_hash"], ids::to_hex(&w.pkg.statement_hash));
        } else {
            assert_eq!((r.exit, stage(&r), r.json["resumed"].as_bool()), (0, "already_consumed", None), "{s:?}: {}", r.json);
            assert_eq!(w.chain.count("getTransaction"), 0, "{s:?}");
        }
    }
    // A logged Publish for the agreement, or a Consume for another one, is not followed.
    let w = ready("k6-other");
    let mut e = TxLogEntry::new("Publish", "submitted");
    e.agreement_id = Some(ids::to_hex(&AGREEMENT));
    e.tx = Some(ids::to_hex(&[0x55; 32]));
    w.log().append(&e).unwrap();
    let mut e = TxLogEntry::new("Consume", "included");
    e.agreement_id = Some(ids::to_hex(&[0x43; 32]));
    e.tx = Some(ids::to_hex(&[0x56; 32]));
    w.log().append(&e).unwrap();
    for (a, p, st) in consumed_writes(w.pkg.statement_hash) {
        w.chain.put(a, p, st);
    }
    let r = run(&w, None);
    assert_eq!((stage(&r), r.json["resumed"].as_bool()), ("already_consumed", None), "{}", r.json);
    assert_eq!(w.chain.count("getTransaction"), 0);
}

#[test]
fn k6_follows_the_logged_hash_even_when_blocked_since() {
    // Sent, then the admin blocked the agreement before inclusion: the
    // transaction reverts (AgreementBlocked), and the run says so instead of
    // stopping at K3's `blocked`.
    let w = ready("k6-blocked");
    log_entry(&w, "submitted", None);
    w.chain.include_on_poll(TX, 41, false, testkit::tx_bytes(&consume_msg(&w, ACTION)), vec![(used_account(), C, UsedBlocked.encode())]);
    w.wallet.push(&dry_run_text(Some("guest exited with non-zero code 82"), GAS), "", 0);
    let r = run(&w, None);
    assert_eq!((r.exit, stage(&r), r.json["code_name"].as_str()), (2, "reverted", Some("AgreementBlocked")), "{}", r.json);
    assert_eq!(r.json["code_learned_after_the_fact"], true);
    assert_eq!(w.wallet.sends(), 0);
    // The next run: K3 reports `blocked`, nothing sent.
    let r = run(&w, None);
    assert_eq!((r.exit, stage(&r)), (2, "blocked"), "{}", r.json);
    assert_eq!(w.wallet.sends(), 0);
}

#[test]
fn k6_settles_a_logged_consume_of_another_statement_then_k3_refuses_the_package() {
    let w = ready("k6-other");
    let other = w.statement_bytes_with(|s| s.deposit_height = 7);
    let other_hash = xmr_attest_protocol::statement_hash(&other);
    let other_msg = ConsumerMsg::Consume { statement: other.clone(), action_reference: ACTION, attest_program: P }.encode();
    log_entry(&w, "submitted", None);
    w.chain.include_on_poll(TX, 41, true, testkit::tx_bytes(&other_msg), consumed_writes(other_hash));
    let r = run(&w, None);
    assert_eq!((r.exit, stage(&r), r.json["code_name"].as_str()), (2, "refused_locally", Some("AlreadyConsumed")), "{}", r.json);
    assert_eq!(r.json["resumed_transaction"]["stage"], "consumed");
    assert_eq!(r.json["records"]["used"]["statement_hash"], ids::to_hex(&other_hash));
    assert!(w.wallet.runs().is_empty());
    assert_eq!(w.stages(), ["submitted", "included", "consumed", "refused_locally"]);
    // A logged consume that did not carry the recorded statement still reads
    // as before: success with another statement's record is impossible.
    let w = ready("k6-foreign");
    log_entry(&w, "submitted", None);
    w.chain.include_on_poll(TX, 41, true, testkit::tx_bytes(&consume_msg(&w, ACTION)), consumed_writes(other_hash));
    let r = run(&w, None);
    assert_eq!((r.exit, stage(&r)), (1, "lez_error"), "{}", r.json);
}

#[test]
fn carries_consume_finds_the_statement_among_random_bytes_and_decoys() {
    let w = World::new("carries");
    let real = consume_msg(&w, ACTION);
    let decoy_statement = w.statement_bytes_with(|s| s.deposit_height = 7);
    let decoy = ConsumerMsg::Consume { statement: decoy_statement.clone(), action_reference: ACTION, attest_program: P }.encode();
    let mut rng = testkit::Rng(7);
    for round in 0..10 {
        let mut bytes: Vec<u8> = (0..(100 + round * 13)).map(|_| rng.byte()).collect();
        bytes.extend_from_slice(&decoy);
        bytes.extend((0..31).map(|_| rng.byte()));
        bytes.extend_from_slice(&(real.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&real);
        bytes.extend((0..50).map(|_| rng.byte()));
        assert!(carries_consume(&bytes, &w.pkg.statement_hash), "round {round}");
        assert!(carries_consume(&bytes, &xmr_attest_protocol::statement_hash(&decoy_statement)));
        assert!(!carries_consume(&bytes, &[0; 32]));
    }
    // Truncated by one byte: not found; only the decoy: not the real one.
    assert!(!carries_consume(&real[..real.len() - 1], &w.pkg.statement_hash));
    assert!(!carries_consume(&decoy, &w.pkg.statement_hash));
    assert!(!carries_consume(&[], &w.pkg.statement_hash));
}

#[test]
fn v2_consume_layout_names_p_and_declares_ps_vp() {
    let w = ready("con-v2");
    let call = consume_call(
        &Ids { programs: w.conn.deployment.programs().unwrap(), relayer: testkit::RELAYER, policy: xmr_attest_protocol::Policy::StageA },
        &w.pkg,
        ACTION,
    );
    let args = call.args(false);
    let bytes = xmr_attest_protocol::hex::decode(&message_arg(&args)).unwrap();
    // Borsh: tag, u32 length, statement, action_reference, attest_program.
    assert_eq!(bytes.len(), 1 + 4 + w.pkg.statement_bytes.len() + 32 + 32);
    assert_eq!(bytes[0], ConsumerMsg::CONSUME);
    assert_eq!(bytes[bytes.len() - 32..], P);
    assert_eq!(
        ConsumerMsg::decode(&bytes).unwrap(),
        ConsumerMsg::Consume { statement: w.pkg.statement_bytes.clone(), action_reference: ACTION, attest_program: P }
    );
    // The VP actor is P's, the same P the message names.
    let vp = format!("pda:{}/", ids::to_base58(&P));
    assert!(args.iter().any(|a| a.starts_with(&vp) && a.ends_with(&format!("@{}", ids::to_base58(&P)))), "{args:?}");
    // The dry-run form differs only by the flag.
    let dry = call.args(true);
    assert_eq!(dry[0], "--dry-run");
    assert_eq!(dry[1..], args[..]);
    // A v1 Consume (no attest_program) is not found by carries_consume.
    let mut v1 = bytes.clone();
    v1.truncate(bytes.len() - 32);
    assert!(!carries_consume(&v1, &w.pkg.statement_hash));
    assert!(carries_consume(&bytes, &w.pkg.statement_hash));
}
