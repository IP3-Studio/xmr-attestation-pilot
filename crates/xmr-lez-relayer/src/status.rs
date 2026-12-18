//! `status` (design 7.3): `VP`, `OUT`, `AGR`, `USED`, `ACT`, `APP` and `CFG`
//! of one agreement as one consistent read, decoded, with the current
//! height, the latest `tx-log.jsonl` entries for the agreement, and the
//! stages of 7.5 for its publication and its consumption (`blocked`
//! included). `docs/02` 12's `get_verified_payment` and `get_consumption`.
//!
//! The command line names no output, so `OUT`'s key (the statement's
//! network, txid and output index) is taken from the publication
//! transaction when `VP` is present ([`crate::evidence::find_publication`]:
//! the logged hash, else the block `VP` names). When it cannot be found,
//! `OUT` is reported as not read.
//!
//! Stages: a record read back is the stage (`published`, `consumed`,
//! `blocked`); otherwise the latest logged stage for the op, or
//! `not_submitted`. A logged success (or `blocked`) whose record does not
//! read back is `lez_error`. The command exits 0 when it read the records
//! consistently (the stages carry the outcome), 3 when blocks kept landing,
//! and 1 when the sequencer is unknown or LEZ answered something
//! impossible.

use serde_json::{json, Map, Value};
use xmr_attest_protocol::Statement;
use xmr_lez_client::readback::{AgreementRecords, Consistent, Consumption, Reader};
use xmr_lez_client::wire::{ids, pda};
use xmr_lez_client::{Stage, Transport, TxLogEntry, WalletExec};

use crate::common::{Env, Report};
use crate::{evidence, render};

const CMD: &str = "status";

fn unknown_ops() -> Value {
    json!({"stage": Stage::Unknown.as_str(), "shown_as": Stage::Unknown.shown_as()})
}

/// One op's stage from its record (if read back) and its latest log entry.
fn op_stage(
    read_back: Option<(Stage, u64)>,
    logged: Option<&TxLogEntry>,
    height: u64,
    claims: &[Stage],
) -> Map<String, Value> {
    let mut m = Map::new();
    let (stage, block) = match (read_back, logged) {
        (Some((stage, block)), _) => (stage, Some(block)),
        (None, Some(e)) => {
            let logged_stage = Stage::parse(&e.stage);
            match logged_stage {
                Some(s) if s.is_success() || claims.contains(&s) => {
                    m.insert(
                        "detail".into(),
                        json!(format!("tx-log.jsonl says {} but the record does not read back", e.stage)),
                    );
                    (Stage::LezError, e.block)
                }
                Some(s) => (s, e.block),
                None => {
                    m.insert("detail".into(), json!(format!("tx-log.jsonl holds an unknown stage {:?}", e.stage)));
                    (Stage::Error, e.block)
                }
            }
        }
        (None, None) => (Stage::NotSubmitted, None),
    };
    m.insert("stage".into(), json!(stage.as_str()));
    let mut o = crate::common::local(xmr_lez_client::Op::Publish, stage, None, "");
    o.block = block;
    if let Some(e) = logged {
        if read_back.is_none() {
            o.code_name = e.code_name.clone();
            if let Some(c) = e.code {
                m.insert("code".into(), json!(c));
            }
            if let Some(n) = &e.code_name {
                m.insert("code_name".into(), json!(n));
            }
        }
        if let Some(tx) = &e.tx {
            m.insert("tx".into(), json!(tx));
        }
        m.insert("logged_stage".into(), json!(e.stage));
        m.insert("logged_at".into(), json!(e.time));
    }
    m.insert("shown_as".into(), json!(crate::common::shown_as(&o)));
    if let Some(b) = block {
        m.insert("block".into(), json!(b.to_string()));
        if read_back.is_some() {
            m.insert("depth".into(), render::depth(height, b));
        }
    }
    m
}

/// The stages and records of one consistent read.
pub fn describe(
    r: &AgreementRecords,
    height: u64,
    publish_log: Option<&TxLogEntry>,
    consume_log: Option<&TxLogEntry>,
) -> (Value, Value, Value) {
    let publish = op_stage(r.vp.as_ref().map(|vp| (Stage::Published, vp.published_at_lez_height)), publish_log, height, &[]);
    let consume = match &r.consumption {
        Consumption::Blocked => {
            let mut m = Map::new();
            m.insert("stage".into(), json!(Stage::Blocked.as_str()));
            m.insert("code".into(), json!(xmr_lez_client::wire::ExitCode::AgreementBlocked.code()));
            m.insert("code_name".into(), json!("AgreementBlocked"));
            m.insert("shown_as".into(), json!(Stage::Blocked.shown_as()));
            m
        }
        Consumption::Consumed { used, .. } => {
            op_stage(Some((Stage::Consumed, used.consumed_at_lez_height)), consume_log, height, &[Stage::Blocked])
        }
        Consumption::NotConsumed => {
            let mut m = op_stage(None, consume_log, height, &[Stage::Blocked]);
            // 7.5's text for `not_submitted` names publication; for the
            // consumption of a published agreement it would mislead.
            if m.get("stage") == Some(&json!(Stage::NotSubmitted.as_str())) {
                m.insert("shown_as".into(), json!("not consumed yet"));
            }
            m
        }
    };
    let records = json!({
        "vp": r.vp.as_ref().map(render::vp),
        "out": r.out.as_ref().map(render::out),
        "agr": r.agr.as_ref().map(render::agr),
        "used": match &r.consumption {
            Consumption::NotConsumed => Value::Null,
            Consumption::Blocked => json!({"blocked": true}),
            Consumption::Consumed { used, .. } => render::used(used),
        },
        "act": match &r.consumption {
            Consumption::Consumed { act, .. } => render::act(act),
            _ => Value::Null,
        },
        "app": r.app.as_ref().map(render::app_summary),
        "cfg": r.cfg.as_ref().map(render::cfg),
    });
    (Value::Object(publish), Value::Object(consume), records)
}

pub fn status<T: Transport, W: WalletExec>(env: &Env<'_, T, W>, app_id: &str, agreement_id: &[u8; 32]) -> Report {
    let ids_ = match env.r1(CMD) {
        Ok(i) => i,
        Err(r) => return r.with("publish", unknown_ops()).with("consume", unknown_ops()),
    };
    if let Err(e) = xmr_attest_protocol::statement::check_app_id(app_id.as_bytes()) {
        return env.error(CMD, format!("--app-id is not an ID string: {}", e.name()));
    }
    let agr_hex = ids::to_hex(agreement_id);
    let reader = Reader::new(&env.conn.rpc, ids_.programs);
    let log = env.log();
    let mut m = env.base(CMD);
    m.insert("app_id".into(), json!(app_id));
    m.insert("agreement_id".into(), json!(agr_hex));
    m.insert("accounts".into(), json!({
        "vp": ids::to_base58(&pda::account(&ids_.programs.attest, &pda::vp_seed(app_id, agreement_id))),
        "agr": ids::to_base58(&pda::account(&ids_.programs.consumer, &pda::agr_seed(app_id, agreement_id))),
        "used": ids::to_base58(&pda::account(&ids_.programs.consumer, &pda::used_seed(app_id, agreement_id))),
        "act": ids::to_base58(&pda::account(&ids_.programs.consumer, &pda::act_seed(app_id, agreement_id))),
    }));

    // OUT's key, from the publication transaction.
    let mut out_key = None;
    let mut out_note = json!({"read": false, "why": "VP is absent, so no statement names the output"});
    match reader.vp(app_id, agreement_id) {
        Ok(Some(vp)) => match evidence::find_publication(&env.conn.rpc, &log, &agr_hex, &vp) {
            Ok(Some(found)) => match Statement::decode(&found.statement) {
                Ok(st) => {
                    out_key = Some((st.xmr_network.code(), st.txid, st.output_index));
                    out_note = json!({"read": true, "from": found.source, "block": found.block.to_string(),
                                      "txid": ids::to_hex(&st.txid), "output_index": st.output_index.to_string(),
                                      "account": ids::to_base58(&pda::account(&ids_.programs.attest,
                                          &pda::out_seed(st.xmr_network.code(), &st.txid, st.output_index)))});
                }
                Err(e) => out_note = json!({"read": false, "why": format!("the published statement does not decode: {}", e.name())}),
            },
            Ok(None) => out_note = json!({"read": false, "why": "the publication transaction was not found"}),
            Err(e) => out_note = json!({"read": false, "why": format!("the publication transaction was not read: {e}")}),
        },
        Ok(None) => {}
        // The consistent read below reports these.
        Err(_) => {}
    }
    m.insert("out_key".into(), out_note);

    let read = match reader.agreement_status(app_id, agreement_id, out_key) {
        Ok(r) => r,
        Err(e) => {
            m.insert("stage".into(), json!("error"));
            m.insert("detail".into(), json!(format!("records not read: {e}")));
            return Report { json: Value::Object(m), exit: 1 };
        }
    };
    let entries: Vec<TxLogEntry> = match log.latest_per_op() {
        Ok(all) => all.into_iter().filter(|e| e.agreement_id.as_deref() == Some(agr_hex.as_str())).collect(),
        Err(e) => {
            m.insert("log_error".into(), json!(format!("tx-log.jsonl not read: {e}")));
            Vec::new()
        }
    };
    m.insert("tx_log".into(), serde_json::to_value(&entries).unwrap_or(Value::Null));
    let (records, height) = match read {
        Consistent::Transitional { last, .. } => {
            m.insert("stage".into(), json!(Stage::Transitional.as_str()));
            m.insert("shown_as".into(), json!(Stage::Transitional.shown_as()));
            m.insert("detail".into(), json!(last.unwrap_or_else(|| "blocks kept landing while the records were read".into())));
            return Report { json: Value::Object(m), exit: 3 };
        }
        Consistent::LezError(why) => {
            m.insert("stage".into(), json!(Stage::LezError.as_str()));
            m.insert("shown_as".into(), json!(Stage::LezError.shown_as()));
            m.insert("detail".into(), json!(why));
            return Report { json: Value::Object(m), exit: 1 };
        }
        Consistent::Ok { height, value } => (value, height),
    };
    let find = |op: &str| entries.iter().find(|e| e.op == op);
    let (publish, consume, recs) = describe(&records, height, find("Publish"), find("Consume"));
    let impossible = publish["stage"] == "lez_error" || consume["stage"] == "lez_error";
    m.insert("height".into(), json!(height.to_string()));
    m.insert("publish".into(), publish);
    m.insert("consume".into(), consume);
    m.insert("records".into(), recs);
    Report { json: Value::Object(m), exit: if impossible { 1 } else { 0 } }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{tx_bytes, World, AGREEMENT, APP_ID, C, P};
    use xmr_lez_client::wire::records::{ActRecord, OutRecord, UsedBlocked, UsedRecord};
    use xmr_lez_client::wire::{AttestMsg, Record};
    use xmr_lez_client::SequencerState;

    fn run(w: &World) -> Report {
        status(&w.env(), APP_ID, &AGREEMENT)
    }

    fn log(w: &World, op: &str, stage: &str, tx: [u8; 32], block: Option<u64>, code: Option<(u8, &str)>) {
        let mut e = TxLogEntry::new(op, stage);
        e.app_id = Some(APP_ID.into());
        e.agreement_id = Some(ids::to_hex(&AGREEMENT));
        e.tx = Some(ids::to_hex(&tx));
        e.block = block;
        e.code = code.map(|c| c.0);
        e.code_name = code.map(|c| c.1.to_owned());
        w.log().append(&e).unwrap();
    }

    fn act(hash: [u8; 32], at: u64) -> ActRecord {
        ActRecord {
            app_id: APP_ID.into(),
            agreement_id: AGREEMENT,
            action_reference: [0xAC; 32],
            beneficiary: [0xBF; 32],
            statement_hash: hash,
            completed_at_lez_height: at,
        }
    }

    #[test]
    fn nothing_yet() {
        let w = World::new("st-none");
        let r = run(&w);
        assert_eq!(r.exit, 0, "{}", r.json);
        assert_eq!(r.json["publish"]["stage"], "not_submitted");
        assert_eq!(r.json["publish"]["shown_as"], "not published yet");
        assert_eq!(r.json["consume"]["stage"], "not_submitted");
        assert_eq!(r.json["consume"]["shown_as"], "not consumed yet");
        assert_eq!(r.json["height"], "40");
        assert_eq!(r.json["records"]["vp"], Value::Null);
        assert_eq!(r.json["out_key"]["read"], false);
        assert_eq!(r.json["tx_log"], json!([]));
    }

    #[test]
    fn published_and_consumed_with_depths_and_out_from_the_logged_transaction() {
        let w = World::new("st-done");
        let tx = [0x7A; 32];
        let hash = w.pkg.statement_hash;
        let msg = AttestMsg::Publish { statement: w.pkg.statement_bytes.clone(), approvals: w.wire_approvals(&w.pkg.statement_bytes, &[1, 2, 3]) };
        w.chain.add_tx(tx, tx_bytes(&msg.encode()), 30);
        log(&w, "Publish", "submitted", tx, None, None);
        log(&w, "Publish", "published", tx, Some(30), None);
        w.chain.put(w.vp_account(), P, w.vp_record(&w.pkg.statement_bytes, 30).encode());
        let st = &w.statement;
        w.chain.put_record(
            P,
            pda::out_seed(st.xmr_network.code(), &st.txid, st.output_index),
            &OutRecord { statement_hash: hash, vp_account: w.vp_account() },
        );
        w.chain.put_record(
            C,
            pda::used_seed(APP_ID, &AGREEMENT),
            &UsedRecord { statement_hash: hash, action_reference: [0xAC; 32], consumed_at_lez_height: 38 },
        );
        w.chain.put_record(C, pda::act_seed(APP_ID, &AGREEMENT), &act(hash, 38));
        w.allow(false);
        let r = run(&w);
        assert_eq!(r.exit, 0, "{}", r.json);
        let p = &r.json["publish"];
        assert_eq!((p["stage"].as_str(), p["block"].as_str(), p["depth"].as_str()), (Some("published"), Some("30"), Some("11")));
        assert_eq!(p["tx"], ids::to_hex(&tx));
        assert_eq!(p["shown_as"], "accepted by LEZ (one sequencer on this computer), block 30");
        let c = &r.json["consume"];
        assert_eq!((c["stage"].as_str(), c["block"].as_str(), c["depth"].as_str()), (Some("consumed"), Some("38"), Some("3")));
        assert_eq!(r.json["out_key"]["read"], true);
        assert_eq!(r.json["out_key"]["from"], "getTransaction");
        assert_eq!(r.json["records"]["out"]["vp_account"], ids::to_base58(&w.vp_account()));
        assert_eq!(r.json["records"]["act"]["completed_at_lez_height"], "38");
        assert_eq!(r.json["records"]["app"]["paused"], false);
        assert_eq!(r.json["tx_log"].as_array().unwrap().len(), 1);
        assert_eq!(r.json["tx_log"][0]["stage"], "published");
    }

    #[test]
    fn blocked_logged_stages_and_a_logged_success_without_its_record() {
        let w = World::new("st-blocked");
        w.chain.put(pda::account(&C, &pda::used_seed(APP_ID, &AGREEMENT)), C, UsedBlocked.encode());
        log(&w, "Publish", "submitted", [1; 32], None, None);
        let r = run(&w);
        assert_eq!(r.exit, 0, "{}", r.json);
        assert_eq!((r.json["consume"]["stage"].as_str(), r.json["consume"]["code"].as_u64()), (Some("blocked"), Some(82)));
        assert_eq!(r.json["publish"]["stage"], "submitted");
        assert_eq!(r.json["publish"]["shown_as"], "sent, not confirmed");
        assert_eq!(r.json["records"]["used"]["blocked"], true);
        let w = World::new("st-rev");
        log(&w, "Publish", "reverted", [2; 32], Some(39), Some((54, "Paused")));
        let r = run(&w);
        assert_eq!(r.json["publish"]["stage"], "reverted");
        assert_eq!(r.json["publish"]["shown_as"], "LEZ refused it in block 39; fee paid");
        assert_eq!(r.json["publish"]["code_name"], "Paused");
        // tx-log.jsonl says consumed, the records say nothing: lez_error, 1.
        let w = World::new("st-lie");
        log(&w, "Consume", "consumed", [3; 32], Some(39), None);
        let r = run(&w);
        assert_eq!((r.exit, r.json["consume"]["stage"].as_str()), (1, Some("lez_error")), "{}", r.json);
    }

    #[test]
    fn unknown_transitional_impossible_and_a_bad_app_id() {
        let mut w = World::new("st-unknown");
        w.conn.sequencer = SequencerState::Unknown {
            kind: xmr_lez_client::identity::UnknownKind::PortHeld,
            reason: "another process owns the port".into(),
        };
        let r = run(&w);
        assert_eq!((r.exit, r.json["sequencer"].as_str()), (1, Some("unknown")));
        assert_eq!(r.json["publish"]["stage"], "unknown");
        assert_eq!(r.json["consume"]["stage"], "unknown");
        let w = World::new("st-moving");
        *w.chain.moving.lock().unwrap() = 1000;
        let r = run(&w);
        assert_eq!((r.exit, r.json["stage"].as_str()), (3, Some("transitional")), "{}", r.json);
        let w = World::new("st-impossible");
        w.chain.put_record(C, pda::act_seed(APP_ID, &AGREEMENT), &act([4; 32], 38));
        let r = run(&w);
        assert_eq!((r.exit, r.json["stage"].as_str()), (1, Some("lez_error")), "{}", r.json);
        let r = status(&w.env(), "Not An Id", &AGREEMENT);
        assert_eq!((r.exit, r.json["stage"].as_str()), (1, Some("error")));
    }
}
