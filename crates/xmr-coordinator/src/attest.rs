//! The coordinator's attest loop (`OBSERVER` spec section 6, step 6), with
//! its outside world behind [`AttestIo`] so it can be tested.
//!
//! Every round rebuilds the expected statement from a fresh read of the
//! coordinator's daemon. Signatures and rejections are kept per statement
//! hash: a reorg that moves the deposit gives a new hash, for which old
//! signatures do not count and old rejections (Equivocation from observers
//! that signed the old hash) do not apply; if the view flips back, the
//! signatures and rejections for that hash are used again. The loop stops
//! when t observers have signed the current hash, when fewer than t can
//! still sign it, or at the deadline. A daemon that cannot answer this round
//! only skips the round; a daemon on another network or chain stops it.
//! Observers' replies are kept per hash too, and a report carries the
//! replies about the hash it reports, so the replies written into a package
//! agree with its approvals.

use std::collections::BTreeMap;

use serde_json::{json, Value};
use xmr_attest_protocol::{bip340, hex, Registry, Statement};

use crate::config::Endpoint;

/// Why the coordinator has no statement this round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ViewError {
    /// Its daemon is on another network or chain: stop.
    Config(String),
    /// Unreachable, not synchronized, a malformed or implausible reply: try
    /// again next round.
    Transient(String),
}

pub trait AttestIo {
    /// The statement the coordinator's daemon supports now, once K deep;
    /// `Ok(None)` while the deposit is not mined or not deep enough.
    fn expected_statement(&mut self) -> Result<Option<Statement>, ViewError>;
    /// POST `{"statement": ...}` to one observer's attest endpoint.
    fn attest(&mut self, observer: &Endpoint, body: &Value) -> Result<Value, String>;
    /// Wait before the next round; false once the deadline has passed.
    fn wait(&mut self) -> bool;
}

pub enum Outcome {
    Attested {
        statement: Statement,
        bytes: Vec<u8>,
        hash: [u8; 32],
        signatures: BTreeMap<String, [u8; 64]>,
        replies: BTreeMap<String, String>,
    },
    /// A `pending` or `failed` report.
    Stopped(Value),
}

#[derive(Default)]
struct PerHash {
    signatures: BTreeMap<String, [u8; 64]>,
    /// Observers that will not sign this hash, with their reason.
    done: BTreeMap<String, String>,
    /// Each observer's last reply about this hash, "signed" for those in
    /// `signatures`. Observers in `signatures` or `done` are not asked about
    /// this hash again, so after the view flips back their entry is still
    /// their answer about this hash, not their later answer about another.
    replies: BTreeMap<String, String>,
}

pub fn summary(reply: &Value) -> String {
    match (reply["status"].as_str(), reply["reason"].as_str()) {
        (Some(s), Some(r)) => format!("{s} {r}"),
        (Some(s), None) => s.to_string(),
        _ => "unexpected reply".to_string(),
    }
}

/// Run rounds until an outcome. `observers` holds distinct observer ids
/// (the configuration loader refuses duplicates).
pub fn run(io: &mut dyn AttestIo, registry: &Registry, observers: &[Endpoint], id_hex: &str) -> Result<Outcome, String> {
    let threshold = usize::from(registry.threshold());
    let mut by_hash: BTreeMap<[u8; 32], PerHash> = BTreeMap::new();
    let mut current: Option<[u8; 32]> = None;
    let mut view_changes = 0u32;
    let mut last_daemon_error: Option<String> = None;
    loop {
        match io.expected_statement() {
            Err(ViewError::Config(e)) => return Err(e),
            Err(ViewError::Transient(e)) => last_daemon_error = Some(e),
            Ok(None) => {}
            Ok(Some(st)) => {
                let bytes = st.encode().map_err(|e| e.name().to_string())?;
                let hash = st.hash().map_err(|e| e.name().to_string())?;
                if current.is_some_and(|h| h != hash) {
                    view_changes += 1;
                }
                current = Some(hash);
                let body = json!({"statement": hex::encode(&bytes)});
                let ph = by_hash.entry(hash).or_default();
                for e in observers {
                    if ph.done.contains_key(&e.observer_id) || ph.signatures.contains_key(&e.observer_id) {
                        continue;
                    }
                    let reply = match io.attest(e, &body) {
                        Ok(r) => r,
                        Err(err) => {
                            ph.replies.insert(e.observer_id.clone(), format!("unreachable {err}"));
                            continue;
                        }
                    };
                    let said = match reply["status"].as_str() {
                        Some("signed") => {
                            let key = registry.public_key_of(&e.observer_id).ok_or("observer not in the registry")?;
                            let sig = reply["signature"].as_str().and_then(|s| hex::decode64(s).ok());
                            let good = reply["observer_id"].as_str() == Some(e.observer_id.as_str())
                                && reply["statement_hash"].as_str() == Some(hex::encode(&hash).as_str())
                                && sig.is_some_and(|s| bip340::verify(key, &hash, &s));
                            match sig.filter(|_| good) {
                                Some(s) => {
                                    ph.signatures.insert(e.observer_id.clone(), s);
                                    "signed".to_string()
                                }
                                None => {
                                    ph.done.insert(e.observer_id.clone(), "bad signature".into());
                                    "signed, but the signature does not verify".to_string()
                                }
                            }
                        }
                        Some("retryable") => summary(&reply),
                        _ => {
                            let refusal = summary(&reply);
                            ph.done.insert(e.observer_id.clone(), refusal.clone());
                            refusal
                        }
                    };
                    ph.replies.insert(e.observer_id.clone(), said);
                }
                if ph.signatures.len() >= threshold {
                    let (signatures, replies) = (ph.signatures.clone(), ph.replies.clone());
                    return Ok(Outcome::Attested { statement: st, bytes, hash, signatures, replies });
                }
                if observers.len().saturating_sub(ph.done.len()) < threshold {
                    return Ok(Outcome::Stopped(json!({
                        "agreement_id": id_hex, "status": "failed",
                        "detail": "too few observers can still sign this statement",
                        "statement_hash": hex::encode(&hash),
                        "signatures": ph.signatures.len(), "threshold": threshold,
                        "deposit_view_changes": view_changes, "replies": ph.replies,
                    })));
                }
            }
        }
        if !io.wait() {
            let ph = current.and_then(|h| by_hash.get(&h));
            let signatures = ph.map_or(0, |ph| ph.signatures.len());
            let replies = ph.map(|ph| ph.replies.clone()).unwrap_or_default();
            return Ok(Outcome::Stopped(json!({
                "agreement_id": id_hex, "status": "pending",
                "detail": if current.is_none() { "the deposit is not mined or not K deep on the coordinator's daemon" } else { "below the threshold so far" },
                "signatures": signatures, "threshold": threshold,
                "deposit_view_changes": view_changes,
                "last_daemon_error": last_daemon_error,
                "replies": replies,
            })));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use xmr_attest_protocol::{Network, Observer, MAINNET_GENESIS};
    use xmr_pilot_json::Agreement;

    fn registry() -> Registry {
        let observers = (1..=5u8)
            .map(|i| Observer { observer_id: format!("observer-{i}"), public_key: bip340::public_key(&[i; 32]).unwrap() })
            .collect();
        Registry::new(3, observers, 1).unwrap()
    }

    fn endpoints() -> Vec<Endpoint> {
        (1..=5u8)
            .map(|i| Endpoint {
                observer_id: format!("observer-{i}"),
                api_url: format!("https://127.0.0.1:{}", 18570 + u16::from(i)),
                tls_pin: [i; 32],
                token_file: PathBuf::from("/nonexistent"),
            })
            .collect()
    }

    fn statement(block: u8) -> Statement {
        let a = Agreement {
            agreement_id: [7; 32],
            app_id: "xmr-pilot-test".into(),
            xmr_network: Network::Regtest,
            xmr_chain_id: MAINNET_GENESIS,
            recipient_commitment: [8; 32],
            amount_atomic: 1_000_000,
            confirmations_required: 10,
            unlock_time_required: 0,
            observer_set_id: registry().observer_set_id(),
            not_after_lez_height: 1000,
        };
        a.statement([9; 32], 1, 150, [block; 32])
    }

    /// An observer as the real one behaves: one signature per agreement,
    /// Equivocation for any other hash, retryable until it is ready, and
    /// (optionally) only able to see one deposit block.
    struct SimObserver {
        secret: [u8; 32],
        ready_round: usize,
        only_block: Option<u8>,
        reject: Option<&'static str>,
        bad_signature: bool,
        signed: Option<[u8; 32]>,
    }

    struct Script {
        views: Vec<Result<Option<Statement>, ViewError>>,
        round: usize,
        max_rounds: usize,
        sims: BTreeMap<String, SimObserver>,
        asked: Vec<(usize, String)>,
    }

    impl AttestIo for Script {
        fn expected_statement(&mut self) -> Result<Option<Statement>, ViewError> {
            self.views[self.round.min(self.views.len() - 1)].clone()
        }
        fn attest(&mut self, e: &Endpoint, body: &Value) -> Result<Value, String> {
            self.asked.push((self.round, e.observer_id.clone()));
            let bytes = hex::decode(body["statement"].as_str().unwrap()).unwrap();
            let st = Statement::decode(&bytes).unwrap();
            let hash = st.hash().unwrap();
            let round = self.round;
            let sim = self.sims.get_mut(&e.observer_id).unwrap();
            if let Some(r) = sim.reject {
                return Ok(json!({"status": "rejected", "reason": r}));
            }
            if let Some(h) = sim.signed {
                return Ok(if h == hash {
                    json!({"status": "signed", "observer_id": e.observer_id, "statement_hash": hex::encode(&hash),
                           "signature": hex::encode(&bip340::sign(&sim.secret, &hash, &[1; 32]).unwrap())})
                } else {
                    json!({"status": "rejected", "reason": "Equivocation"})
                });
            }
            if round < sim.ready_round {
                return Ok(json!({"status": "retryable", "reason": "Shallow"}));
            }
            if sim.only_block.is_some_and(|b| st.deposit_block_hash != [b; 32]) {
                return Ok(json!({"status": "retryable", "reason": "DepositViewMismatch"}));
            }
            sim.signed = Some(hash);
            let key = if sim.bad_signature { [42u8; 32] } else { sim.secret };
            Ok(json!({"status": "signed", "observer_id": e.observer_id, "statement_hash": hex::encode(&hash),
                      "signature": hex::encode(&bip340::sign(&key, &hash, &[1; 32]).unwrap())}))
        }
        fn wait(&mut self) -> bool {
            self.round += 1;
            self.round < self.max_rounds
        }
    }

    fn script(views: Vec<Result<Option<Statement>, ViewError>>, max_rounds: usize) -> Script {
        let sims = (1..=5u8)
            .map(|i| {
                (format!("observer-{i}"), SimObserver {
                    secret: [i; 32],
                    ready_round: 0,
                    only_block: None,
                    reject: None,
                    bad_signature: false,
                    signed: None,
                })
            })
            .collect();
        Script { views, round: 0, max_rounds, sims, asked: Vec::new() }
    }

    fn attested(o: Outcome) -> (Statement, BTreeMap<String, [u8; 64]>) {
        match o {
            Outcome::Attested { statement, signatures, .. } => (statement, signatures),
            Outcome::Stopped(v) => panic!("not attested: {v}"),
        }
    }

    fn stopped(o: Outcome) -> Value {
        match o {
            Outcome::Stopped(v) => v,
            Outcome::Attested { .. } => panic!("attested"),
        }
    }

    #[test]
    fn signs_in_one_round() {
        let mut s = script(vec![Ok(Some(statement(1)))], 1);
        let (st, sigs) = attested(run(&mut s, &registry(), &endpoints(), "id").unwrap());
        assert_eq!(st, statement(1));
        assert_eq!(sigs.len(), 5);
    }

    #[test]
    fn a_view_that_flips_back_reuses_its_signatures() {
        // Round 0 sees block 1: observers 1 and 2 sign, observer 3 only sees
        // block 2, 4 and 5 are not ready. Round 1 sees block 2: 1 and 2 say
        // Equivocation, 3 signs. Round 2 sees block 1 again: 1 and 2's
        // signatures still count, 3 says Equivocation, 4 and 5 sign.
        let mut s = script(vec![Ok(Some(statement(1))), Ok(Some(statement(2))), Ok(Some(statement(1)))], 10);
        s.sims.get_mut("observer-3").unwrap().only_block = Some(2);
        s.sims.get_mut("observer-3").unwrap().ready_round = 1;
        for i in [4, 5] {
            s.sims.get_mut(&format!("observer-{i}")).unwrap().ready_round = 2;
        }
        let Outcome::Attested { statement: st, signatures: sigs, replies, .. } = run(&mut s, &registry(), &endpoints(), "id").unwrap() else {
            panic!("not attested");
        };
        assert_eq!(st, statement(1));
        assert_eq!(sigs.keys().cloned().collect::<Vec<_>>(), ["observer-1", "observer-2", "observer-4", "observer-5"]);
        // Observers 1 and 2 were not asked again for block 1 in round 2.
        assert!(!s.asked.contains(&(2, "observer-1".to_string())));
        // The replies that go into the package are about block 1 and agree
        // with its approvals: 1 and 2 signed it (their Equivocation was about
        // block 2), and 3 refused it.
        let signed: Vec<&String> = replies.iter().filter(|(_, r)| r.as_str() == "signed").map(|(id, _)| id).collect();
        assert_eq!(signed, sigs.keys().collect::<Vec<_>>());
        assert_eq!(replies.get("observer-3").map(String::as_str), Some("rejected Equivocation"));
        assert_eq!(replies.len(), 5);
    }

    #[test]
    fn a_pending_report_has_the_replies_about_its_hash() {
        // Observer 1 signs block 1 in round 0 and refuses block 2 in round
        // 1; the others never get ready. At the deadline the view is block 1
        // again, and the report's replies say observer 1 signed it.
        let mut s = script(vec![Ok(Some(statement(1))), Ok(Some(statement(2))), Ok(Some(statement(1)))], 3);
        for i in 2..=5 {
            s.sims.get_mut(&format!("observer-{i}")).unwrap().ready_round = 99;
        }
        let v = stopped(run(&mut s, &registry(), &endpoints(), "id").unwrap());
        assert_eq!((v["status"].as_str(), v["signatures"].as_u64()), (Some("pending"), Some(1)));
        assert_eq!(v["replies"]["observer-1"], "signed");
        assert_eq!(v["replies"]["observer-2"], "retryable Shallow");
    }

    #[test]
    fn a_transient_daemon_error_skips_one_round() {
        let mut s = script(vec![Err(ViewError::Transient("connection refused".into())), Ok(Some(statement(1)))], 5);
        let (_, sigs) = attested(run(&mut s, &registry(), &endpoints(), "id").unwrap());
        assert_eq!(sigs.len(), 5);
        assert_eq!(s.round, 1);
    }

    #[test]
    fn a_daemon_on_another_chain_stops() {
        let mut s = script(vec![Err(ViewError::Config("daemon is on another chain".into()))], 5);
        assert_eq!(run(&mut s, &registry(), &endpoints(), "id").err().unwrap(), "daemon is on another chain");
    }

    #[test]
    fn too_few_can_still_sign() {
        let mut s = script(vec![Ok(Some(statement(1)))], 50);
        for i in [1, 2, 3] {
            s.sims.get_mut(&format!("observer-{i}")).unwrap().reject = Some("NotPaidToAgreement");
        }
        let v = stopped(run(&mut s, &registry(), &endpoints(), "id").unwrap());
        assert_eq!(v["status"], "failed");
        assert_eq!(s.round, 0, "stops at once, without waiting for the deadline");
    }

    #[test]
    fn a_bad_signature_does_not_count() {
        let mut s = script(vec![Ok(Some(statement(1)))], 1);
        s.sims.get_mut("observer-1").unwrap().bad_signature = true;
        let (_, sigs) = attested(run(&mut s, &registry(), &endpoints(), "id").unwrap());
        assert!(!sigs.contains_key("observer-1"));
        assert_eq!(sigs.len(), 4);
    }

    #[test]
    fn deadline_before_the_deposit_is_deep() {
        let mut s = script(vec![Ok(None)], 3);
        let v = stopped(run(&mut s, &registry(), &endpoints(), "id").unwrap());
        assert_eq!(v["status"], "pending");
        assert_eq!(v["replies"], json!({}), "no observer is asked before the deposit is K deep");
        assert!(s.asked.is_empty());
    }
}
