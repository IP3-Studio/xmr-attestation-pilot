//! Replies recorded from a live throwaway chain on 11 December 2026
//! (`tests/fixtures/live-2026-12-11/`, ports 18854-18855): the `Publish` and
//! the `Consume` that `xmr-lez-relayer` sent against P and C as built and
//! deployed by `xmr-lez-admin` (`--kind throwaway`, `--immutable`), with the
//! testkit's statement and test keys `[i; 32]`. They make design 9.1's
//! "extraction of a `Publish` from transaction bytes (R7) on the bytes of a
//! real publication" a host test, and pin the shapes of a found
//! `getTransaction`, a `getBlock` and a `getTransactionReceipt` reply.

use xmr_attest_protocol::statement_hash;
use xmr_lez_client::extract::find_publish;
use xmr_lez_client::rpc::{Rpc, Scripted, ScriptedTransport};
use xmr_lez_client::wire::ids;

use crate::consume::carries_consume;
use crate::testkit::{registry, statement, NOT_AFTER};

const PUBLISH_TX: &str = "998238067b20799441759d6ecaca17cb51d72268cdd6f0e315e086a267faa3a8";
const CONSUME_TX: &str = "3f50df949809feb5ae3f192e50f030cc12d304bd228f5aba0591eb1ec8d93088";

fn fixture(name: &str) -> String {
    let path = format!("{}/tests/fixtures/live-2026-12-11/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// An RPC that answers `method` once with the recorded body.
fn recorded(method: &str, file: &str) -> Rpc<ScriptedTransport> {
    let t = ScriptedTransport::new();
    t.push_reply(method, Scripted::Raw(fixture(file)));
    Rpc::new(t)
}

/// The statement both transactions carry, and its hash.
fn published() -> (Vec<u8>, [u8; 32]) {
    let bytes = statement(registry(3, 5).observer_set_id(), NOT_AFTER).encode().unwrap();
    let hash = statement_hash(&bytes);
    (bytes, hash)
}

#[test]
fn r7_finds_the_publish_in_a_real_transaction_and_in_its_block() {
    let (statement, hash) = published();
    assert_eq!(ids::to_hex(&hash), "f7b5114c0f1e4c191956f566a175221ebe5c63e9a2d886aad05b46adc4b162cd");
    let tx = ids::bytes32_from_hex(PUBLISH_TX).unwrap();
    let (bytes, block) = recorded("getTransaction", "getTransaction-publish.json").get_transaction(&tx).unwrap().unwrap();
    assert_eq!(block, 61);
    let found = find_publish(&bytes, &hash).expect("the Publish in the transaction's bytes");
    assert_eq!(found.statement, statement);
    let ids_sent: Vec<&str> = found.approvals.iter().map(|a| a.observer_id.as_str()).collect();
    assert_eq!(ids_sent, ["observer-1", "observer-2", "observer-3"]);
    // Each approval verifies against the registry, as the evidence file
    // re-verifies them.
    let reg = registry(3, 5);
    for a in &found.approvals {
        let key = reg.observers().iter().find(|o| o.observer_id == a.observer_id).unwrap().public_key;
        assert!(xmr_attest_protocol::bip340::verify(&key, &hash, &a.signature));
    }
    assert!(find_publish(&bytes, &[0; 32]).is_none());
    // The block that holds it: found at another offset, the same message.
    let block_bytes = recorded("getBlock", "getBlock-61-publish.json").get_block(61).unwrap().unwrap();
    let in_block = find_publish(&block_bytes, &hash).expect("the Publish in block 61");
    assert_eq!((in_block.statement, in_block.approvals), (found.statement, found.approvals));
    assert!(block_bytes.len() > bytes.len());
    // The receipt: success, and the fee the relayer printed.
    let r = recorded("getTransactionReceipt", "getTransactionReceipt-publish.json").get_transaction_receipt(&tx).unwrap().unwrap();
    assert!(r.success);
    assert_eq!((r.fee.gas_exec, r.fee.gas_stor, r.fee.fee_base, r.fee.tip, r.fee.refund), (1_081_495, 1_305, 8_662_400, 0, 2_162_992));
}

/// The recorded `Consume` is ABI v1 (sent 11 December, before phase G). The
/// v2 decoder still finds its statement here because the message is followed
/// by more than 32 bytes in the transaction, read as `attest_program`; the
/// hash check is what matters (a v1 message at the very end is not found, as
/// `v2_consume_layout_names_p_and_declares_ps_vp` shows).
#[test]
fn k6_recognizes_the_consume_in_a_real_transaction() {
    let (_, hash) = published();
    let tx = ids::bytes32_from_hex(CONSUME_TX).unwrap();
    let (bytes, block) = recorded("getTransaction", "getTransaction-consume.json").get_transaction(&tx).unwrap().unwrap();
    assert_eq!(block, 67);
    assert!(carries_consume(&bytes, &hash));
    assert!(!carries_consume(&bytes, &[0; 32]));
    assert!(find_publish(&bytes, &hash).is_none(), "a Consume is not a Publish");
    let r = recorded("getTransactionReceipt", "getTransactionReceipt-consume.json").get_transaction_receipt(&tx).unwrap().unwrap();
    assert!(r.success);
    assert_eq!((r.fee.gas_exec, r.fee.gas_stor), (191_563, 1_196));
}

#[test]
fn a_reverted_receipt_from_a_live_chain() {
    // The consume the runner sent with `--allow-revert` while C was paused
    // (9.2 CON-012); the relayer followed it from tx-log.jsonl and reported
    // `reverted`, probable code Paused (54), learned after the fact.
    let tx = ids::bytes32_from_hex("6d9658bcf9f89bf697143d28a8a8c8590d378aca938f875ec30fb640e14e740b").unwrap();
    let r = recorded("getTransactionReceipt", "getTransactionReceipt-consume-reverted.json").get_transaction_receipt(&tx).unwrap().unwrap();
    assert!(!r.success);
    assert_eq!((r.fee.gas_exec, r.fee.gas_stor, r.fee.fee_base, r.fee.refund), (61_005, 1_196, 497_608, 122_016));
}
