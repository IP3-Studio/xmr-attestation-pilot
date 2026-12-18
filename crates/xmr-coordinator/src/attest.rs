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
//!
//! 0.2.1 (design 3.2 D11): the observers are asked in parallel, one thread
//! each ([`AttestIo::ask`]), and each reply comes back tagged with the hash
//! it was asked about and is filed under that hash, so a reorg in the middle
//! of a round never mixes hashes. An observer with a request in flight is
//! not asked again until its reply (or its timeout, D12) arrives. The loop
//! returns as soon as the current hash has t signatures, leaving the other
//! requests unanswered: one slow observer no longer holds up an attestation.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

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

/// One observer's answer about one statement hash.
#[derive(Debug)]
pub struct Reply {
    pub observer_id: String,
    /// The hash this observer was asked to sign.
    pub hash: [u8; 32],
    /// Its JSON reply, or why there is none (unreachable, timed out).
    pub result: Result<Value, String>,
}

pub trait AttestIo {
    /// The statement the coordinator's daemon supports now, once K deep;
    /// `Ok(None)` while the deposit is not mined or not deep enough.
    fn expected_statement(&mut self) -> Result<Option<Statement>, ViewError>;
    /// Ask each of `observers` at once, one thread each, to sign the
    /// statement in `body` (`{"statement": ...}`), whose hash is `hash`.
    /// Returns without waiting; each thread sends exactly one [`Reply`],
    /// tagged with `hash`, to `replies` when its observer answers or its
    /// request fails or times out.
    fn ask(&mut self, observers: &[Endpoint], hash: [u8; 32], body: &Value, replies: &Sender<Reply>);
    /// The time to wait for replies before the next round, or `None` once
    /// the deadline has passed: then only the replies still in flight are
    /// awaited before the loop reports.
    fn wait(&mut self) -> Option<Duration>;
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

/// File one reply under the hash it was asked about.
fn file(registry: &Registry, by_hash: &mut BTreeMap<[u8; 32], PerHash>, in_flight: &mut BTreeSet<String>, r: Reply) -> Result<(), String> {
    in_flight.remove(&r.observer_id);
    let ph = by_hash.entry(r.hash).or_default();
    let id = r.observer_id;
    let reply = match r.result {
        Ok(reply) => reply,
        Err(err) => {
            ph.replies.insert(id, format!("unreachable {err}"));
            return Ok(());
        }
    };
    let said = match reply["status"].as_str() {
        Some("signed") => {
            let key = registry.public_key_of(&id).ok_or("observer not in the registry")?;
            let sig = reply["signature"].as_str().and_then(|s| hex::decode64(s).ok());
            let good = reply["observer_id"].as_str() == Some(id.as_str())
                && reply["statement_hash"].as_str() == Some(hex::encode(&r.hash).as_str())
                && sig.is_some_and(|s| bip340::verify(key, &r.hash, &s));
            match sig.filter(|_| good) {
                Some(s) => {
                    ph.signatures.insert(id.clone(), s);
                    "signed".to_string()
                }
                None => {
                    ph.done.insert(id.clone(), "bad signature".into());
                    "signed, but the signature does not verify".to_string()
                }
            }
        }
        Some("retryable") => summary(&reply),
        _ => {
            let refusal = summary(&reply);
            ph.done.insert(id.clone(), refusal.clone());
            refusal
        }
    };
    ph.replies.insert(id, said);
    Ok(())
}

/// The statement of the current view, with its encoding and hash.
struct View {
    statement: Statement,
    bytes: Vec<u8>,
    hash: [u8; 32],
}

/// Run rounds until an outcome. `observers` holds distinct observer ids
/// (the configuration loader refuses duplicates): the observers that took
/// the agreement's bootstrap (design 1.4 D3).
pub fn run(io: &mut dyn AttestIo, registry: &Registry, observers: &[Endpoint], id_hex: &str) -> Result<Outcome, String> {
    let threshold = usize::from(registry.threshold());
    let mut by_hash: BTreeMap<[u8; 32], PerHash> = BTreeMap::new();
    let mut current: Option<View> = None;
    // Whether the last view the daemon gave (a transient error is none)
    // had the deposit K deep: replies for `current` decide only then, as
    // 0.2.0 decided only right after such a view.
    let mut deep = false;
    let mut view_changes = 0u32;
    let mut last_daemon_error: Option<String> = None;
    let (tx, rx) = mpsc::channel::<Reply>();
    // Observers asked and not answered yet, about whichever hash.
    let mut in_flight: BTreeSet<String> = BTreeSet::new();
    loop {
        match io.expected_statement() {
            Err(ViewError::Config(e)) => return Err(e),
            Err(ViewError::Transient(e)) => last_daemon_error = Some(e),
            Ok(None) => deep = false,
            Ok(Some(st)) => {
                deep = true;
                let bytes = st.encode().map_err(|e| e.name().to_string())?;
                let hash = st.hash().map_err(|e| e.name().to_string())?;
                if current.as_ref().is_some_and(|v| v.hash != hash) {
                    view_changes += 1;
                }
                let ph = by_hash.entry(hash).or_default();
                let ask: Vec<Endpoint> = observers
                    .iter()
                    .filter(|e| {
                        let id = &e.observer_id;
                        !in_flight.contains(id) && !ph.done.contains_key(id) && !ph.signatures.contains_key(id)
                    })
                    .cloned()
                    .collect();
                if !ask.is_empty() {
                    in_flight.extend(ask.iter().map(|e| e.observer_id.clone()));
                    io.ask(&ask, hash, &json!({"statement": hex::encode(&bytes)}), &tx);
                }
                current = Some(View { statement: st, bytes, hash });
            }
        }
        // Collect replies until this round's time is up (then the next
        // round), or, past the deadline, until none is in flight.
        let until = io.wait().map(|d| Instant::now() + d);
        loop {
            while let Ok(r) = rx.try_recv() {
                file(registry, &mut by_hash, &mut in_flight, r)?;
            }
            if let Some(v) = current.as_ref().filter(|_| deep) {
                let ph = by_hash.entry(v.hash).or_default();
                if ph.signatures.len() >= threshold {
                    let (signatures, replies) = (ph.signatures.clone(), ph.replies.clone());
                    let v = current.take().expect("current");
                    return Ok(Outcome::Attested { statement: v.statement, bytes: v.bytes, hash: v.hash, signatures, replies });
                }
                if observers.len().saturating_sub(ph.done.len()) < threshold {
                    return Ok(Outcome::Stopped(json!({
                        "agreement_id": id_hex, "status": "failed",
                        "detail": "too few observers can still sign this statement",
                        "statement_hash": hex::encode(&v.hash),
                        "signatures": ph.signatures.len(), "threshold": threshold,
                        "deposit_view_changes": view_changes, "replies": ph.replies,
                    })));
                }
            }
            let next = match until {
                Some(t) if in_flight.is_empty() => {
                    std::thread::sleep(t.saturating_duration_since(Instant::now()));
                    break;
                }
                Some(t) => match rx.recv_timeout(t.saturating_duration_since(Instant::now())) {
                    Ok(r) => r,
                    Err(RecvTimeoutError::Timeout) => break,
                    Err(RecvTimeoutError::Disconnected) => unreachable!("the loop holds a sender"),
                },
                None if in_flight.is_empty() => {
                    let ph = current.as_ref().and_then(|v| by_hash.get(&v.hash));
                    let signatures = ph.map_or(0, |ph| ph.signatures.len());
                    let replies = ph.map(|ph| ph.replies.clone()).unwrap_or_default();
                    return Ok(Outcome::Stopped(json!({
                        "agreement_id": id_hex, "status": "pending",
                        "detail": if deep { "below the threshold so far" } else { "the deposit is not mined or not K deep on the coordinator's daemon" },
                        "signatures": signatures, "threshold": threshold,
                        "deposit_view_changes": view_changes,
                        "last_daemon_error": last_daemon_error,
                        "replies": replies,
                    })));
                }
                None => rx.recv().map_err(|_| "the attest loop lost its reply channel".to_string())?,
            };
            file(registry, &mut by_hash, &mut in_flight, next)?;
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
        /// Its reply arrives this many rounds after it was asked (decided
        /// when asked, as the real observer decides while the coordinator
        /// waits).
        late_rounds: usize,
        /// It never answers.
        hangs: bool,
    }

    struct Script {
        views: Vec<Result<Option<Statement>, ViewError>>,
        round: usize,
        max_rounds: usize,
        sims: BTreeMap<String, SimObserver>,
        asked: Vec<(usize, String)>,
        /// Replies held back: (round to deliver in, sender, reply).
        late: Vec<(usize, Sender<Reply>, Reply)>,
        /// Senders of observers that never answer, kept so nothing tells the
        /// loop that they gave up.
        hung: Vec<Sender<Reply>>,
    }

    impl Script {
        fn answer(&mut self, e: &Endpoint, body: &Value) -> Result<Value, String> {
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
    }

    impl AttestIo for Script {
        fn expected_statement(&mut self) -> Result<Option<Statement>, ViewError> {
            self.views[self.round.min(self.views.len() - 1)].clone()
        }
        fn ask(&mut self, observers: &[Endpoint], hash: [u8; 32], body: &Value, replies: &Sender<Reply>) {
            for e in observers {
                self.asked.push((self.round, e.observer_id.clone()));
                let (hangs, late) = (self.sims[&e.observer_id].hangs, self.sims[&e.observer_id].late_rounds);
                if hangs {
                    self.hung.push(replies.clone());
                    continue;
                }
                let reply = Reply { observer_id: e.observer_id.clone(), hash, result: self.answer(e, body) };
                if late > 0 {
                    self.late.push((self.round + late, replies.clone(), reply));
                } else {
                    replies.send(reply).unwrap();
                }
            }
        }
        fn wait(&mut self) -> Option<Duration> {
            self.round += 1;
            let more = self.round < self.max_rounds;
            for (at, tx, reply) in std::mem::take(&mut self.late) {
                if at <= self.round {
                    tx.send(reply).unwrap();
                } else if !more {
                    // Past the deadline the loop waits for the replies in
                    // flight: they come a little later, from a thread.
                    std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_millis(50));
                        let _ = tx.send(reply);
                    });
                } else {
                    self.late.push((at, tx, reply));
                }
            }
            more.then_some(Duration::ZERO)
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
                    late_rounds: 0,
                    hangs: false,
                })
            })
            .collect();
        Script { views, round: 0, max_rounds, sims, asked: Vec::new(), late: Vec::new(), hung: Vec::new() }
    }

    fn sim(s: &mut Script, i: u8) -> &mut SimObserver {
        s.sims.get_mut(&format!("observer-{i}")).unwrap()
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

    fn ids(m: &BTreeMap<String, [u8; 64]>) -> Vec<String> {
        m.keys().cloned().collect()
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
        // Nobody was asked in round 0; all five in round 1, which attested.
        assert_eq!(s.asked.len(), 5);
        assert!(s.asked.iter().all(|(r, _)| *r == 1), "{:?}", s.asked);
        assert_eq!(s.round, 2);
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
        assert_eq!((v["signatures"].as_u64(), v["replies"]["observer-1"].as_str()), (Some(2), Some("rejected NotPaidToAgreement")));
        // It stops with round 0's replies, without another round.
        assert_eq!(s.round, 1, "stops at once, without waiting for the deadline");
        assert!(s.asked.iter().all(|(r, _)| *r == 0));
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

    // ---- 0.2.1: parallel asks (design 3.2 D11, 3.7) ----

    /// Observers 1-3 sign once K deep; observer 5 answers after a while
    /// only; observer 4 never answers.
    #[test]
    fn one_observer_that_never_answers_holds_nothing_up() {
        struct Threads {
            asked: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        }
        impl AttestIo for Threads {
            fn expected_statement(&mut self) -> Result<Option<Statement>, ViewError> {
                Ok(Some(statement(1)))
            }
            fn ask(&mut self, observers: &[Endpoint], hash: [u8; 32], _: &Value, replies: &Sender<Reply>) {
                for e in observers {
                    self.asked.lock().unwrap().push(e.observer_id.clone());
                    let (id, tx) = (e.observer_id.clone(), replies.clone());
                    std::thread::spawn(move || {
                        let i: u8 = id.strip_prefix("observer-").unwrap().parse().unwrap();
                        match i {
                            4 => std::thread::sleep(Duration::from_secs(3600)),
                            5 => std::thread::sleep(Duration::from_secs(60)),
                            _ => std::thread::sleep(Duration::from_millis(50 * u64::from(i))),
                        }
                        let signed = json!({"status": "signed", "observer_id": id, "statement_hash": hex::encode(&hash),
                                            "signature": hex::encode(&bip340::sign(&[i; 32], &hash, &[1; 32]).unwrap())});
                        let _ = tx.send(Reply { observer_id: id, hash, result: Ok(signed) });
                    });
                }
            }
            fn wait(&mut self) -> Option<Duration> {
                // `attest --wait 0`, as the pilot runs it: one round, then
                // only the replies in flight are awaited.
                None
            }
        }
        let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut io = Threads { asked: asked.clone() };
        let (done, outcome) = mpsc::channel();
        let started = Instant::now();
        std::thread::spawn(move || {
            let o = run(&mut io, &registry(), &endpoints(), "id").map(|o| match o {
                Outcome::Attested { hash, signatures, replies, .. } => (hash, ids(&signatures), replies),
                Outcome::Stopped(v) => panic!("not attested: {v}"),
            });
            let _ = done.send(o);
        });
        let (hash, signers, replies) = outcome.recv_timeout(Duration::from_secs(2)).expect("attested within 2 s").unwrap();
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(hash, statement(1).hash().unwrap());
        assert_eq!(signers, ["observer-1", "observer-2", "observer-3"]);
        // The package's replies are those in at the return: 4 and 5 are not.
        assert_eq!(replies.keys().cloned().collect::<Vec<_>>(), signers);
        // All five were asked at once, each once.
        let mut asked = asked.lock().unwrap().clone();
        asked.sort();
        assert_eq!(asked, ["observer-1", "observer-2", "observer-3", "observer-4", "observer-5"]);
    }

    /// Round 0 sees block 1 (hash H1): observers 1-3 sign it, but their
    /// replies arrive only in round 2; 4 and 5 see only block 2 (H2). Round
    /// 1 sees block 2: 4 and 5 sign H2.
    fn late_signatures(views: Vec<Result<Option<Statement>, ViewError>>) -> Script {
        let mut s = script(views, 10);
        for i in 1..=3 {
            sim(&mut s, i).late_rounds = 2;
        }
        for i in [4, 5] {
            sim(&mut s, i).only_block = Some(2);
        }
        s
    }

    #[test]
    fn late_replies_count_only_for_the_hash_they_were_asked_about() {
        // The H1 signatures of 1-3 arrive in round 2, while the view is H2
        // (2 signatures): they do not make H2 attested. Round 2 sees H1
        // again: 4 and 5 refuse it (they signed H2), and H1 is attested by
        // exactly 1-3, without H2's signatures of 4 and 5.
        let mut s = late_signatures(vec![Ok(Some(statement(1))), Ok(Some(statement(2))), Ok(Some(statement(1)))]);
        let Outcome::Attested { hash, signatures, replies, .. } = run(&mut s, &registry(), &endpoints(), "id").unwrap() else {
            panic!("not attested");
        };
        assert_eq!(hash, statement(1).hash().unwrap());
        assert_eq!(ids(&signatures), ["observer-1", "observer-2", "observer-3"]);
        for (id, sig) in &signatures {
            let i: u8 = id.strip_prefix("observer-").unwrap().parse().unwrap();
            assert!(bip340::verify(&bip340::public_key(&[i; 32]).unwrap(), &hash, sig), "{id}");
        }
        assert_eq!(replies["observer-4"], "rejected Equivocation");
        assert_eq!(replies["observer-5"], "rejected Equivocation");
        // 1-3 were in flight in round 1 and were not asked about H2.
        assert!(!s.asked.iter().any(|(r, id)| *r == 1 && ["observer-1", "observer-2", "observer-3"].contains(&id.as_str())), "{:?}", s.asked);
    }

    #[test]
    fn late_replies_for_an_old_hash_never_count_for_the_new_one() {
        // The view stays at H2. The H1 signatures of 1-3 arrive in round 2
        // and do not count for H2; asked about H2, 1-3 refuse it, and H2
        // fails with the 2 signatures it has.
        let mut s = late_signatures(vec![Ok(Some(statement(1))), Ok(Some(statement(2)))]);
        let v = stopped(run(&mut s, &registry(), &endpoints(), "id").unwrap());
        assert_eq!(v["status"], "failed");
        assert_eq!(v["statement_hash"], hex::encode(&statement(2).hash().unwrap()));
        assert_eq!(v["signatures"], 2);
        assert_eq!(v["deposit_view_changes"], 1);
        assert_eq!(v["replies"]["observer-1"], "rejected Equivocation");
        assert_eq!(v["replies"]["observer-4"], "signed");
    }

    #[test]
    fn an_observer_in_flight_is_not_asked_again() {
        // 1 and 2 sign at once; 3-5 are ready in round 3; 4's reply to round
        // 0 arrives in round 2. 3 and 5 are asked every round; 4 not in
        // round 1, while its first request is in flight.
        let mut s = script(vec![Ok(Some(statement(1)))], 10);
        for i in [3, 4, 5] {
            sim(&mut s, i).ready_round = 3;
        }
        sim(&mut s, 4).late_rounds = 2;
        let (_, sigs) = attested(run(&mut s, &registry(), &endpoints(), "id").unwrap());
        // 4's second request (round 2) is still in flight at round 3, when
        // 3 and 5 sign: attested without it.
        assert_eq!(ids(&sigs), ["observer-1", "observer-2", "observer-3", "observer-5"]);
        let rounds = |id: &str| s.asked.iter().filter(|(_, a)| a == id).map(|(r, _)| *r).collect::<Vec<_>>();
        assert_eq!(rounds("observer-3"), [0, 1, 2, 3]);
        assert_eq!(rounds("observer-4"), [0, 2]);
        assert_eq!(rounds("observer-1"), [0]);
    }

    #[test]
    fn past_the_deadline_the_replies_in_flight_are_awaited() {
        // `--wait 0`: one round. 1 and 2 sign at once, 3's signature comes
        // later: the loop waits for it and attests instead of reporting
        // pending.
        let mut s = script(vec![Ok(Some(statement(1)))], 1);
        for i in [4, 5] {
            sim(&mut s, i).reject = Some("NotYetPaid");
        }
        sim(&mut s, 3).late_rounds = 5;
        let (_, sigs) = attested(run(&mut s, &registry(), &endpoints(), "id").unwrap());
        assert_eq!(ids(&sigs), ["observer-1", "observer-2", "observer-3"]);
        // 2 signed, 2 not ready, and 5's reply still in flight: the loop
        // waits for it, and since 5 is not ready either, reports pending
        // with its reply.
        let mut s = script(vec![Ok(Some(statement(1)))], 1);
        for i in [3, 4] {
            sim(&mut s, i).ready_round = 9;
        }
        sim(&mut s, 5).late_rounds = 5;
        sim(&mut s, 5).ready_round = 9;
        let v = stopped(run(&mut s, &registry(), &endpoints(), "id").unwrap());
        assert_eq!((v["status"].as_str(), v["signatures"].as_u64()), (Some("pending"), Some(2)));
        assert_eq!(v["replies"]["observer-5"], "retryable Shallow");
    }

    #[test]
    fn only_the_observers_given_are_asked() {
        // The coordinator passes the observers that took the bootstrap
        // (design 1.4 D3): with 1, 2 and 4, those three must sign.
        let some: Vec<Endpoint> = endpoints().into_iter().filter(|e| ["observer-1", "observer-2", "observer-4"].contains(&e.observer_id.as_str())).collect();
        let mut s = script(vec![Ok(Some(statement(1)))], 1);
        let (_, sigs) = attested(run(&mut s, &registry(), &some, "id").unwrap());
        assert_eq!(ids(&sigs), ["observer-1", "observer-2", "observer-4"]);
        assert_eq!(s.asked.len(), 3);
        // One of the three refuses: too few at once.
        let mut s = script(vec![Ok(Some(statement(1)))], 50);
        sim(&mut s, 2).reject = Some("NotPaidToAgreement");
        let v = stopped(run(&mut s, &registry(), &some, "id").unwrap());
        assert_eq!(v["status"], "failed");
    }

    #[test]
    fn replies_decide_nothing_while_the_deposit_is_not_k_deep() {
        // 1 and 2 sign block 1 at once, 3's signature arrives in round 2;
        // from round 1 the coordinator's daemon no longer has the deposit K
        // deep (a reorg): no attestation while it does not.
        let mut s = script(vec![Ok(Some(statement(1))), Ok(None)], 4);
        sim(&mut s, 3).late_rounds = 2;
        for i in [4, 5] {
            sim(&mut s, i).ready_round = 9;
        }
        let v = stopped(run(&mut s, &registry(), &endpoints(), "id").unwrap());
        assert_eq!(v["status"], "pending");
        assert_eq!(v["detail"], "the deposit is not mined or not K deep on the coordinator's daemon");
        // Once it is K deep again, the three signatures attest it.
        let mut s = script(vec![Ok(Some(statement(1))), Ok(None), Ok(None), Ok(Some(statement(1)))], 6);
        sim(&mut s, 3).late_rounds = 2;
        for i in [4, 5] {
            sim(&mut s, i).ready_round = 9;
        }
        let (_, sigs) = attested(run(&mut s, &registry(), &endpoints(), "id").unwrap());
        assert_eq!(ids(&sigs), ["observer-1", "observer-2", "observer-3"]);
        assert!(s.round >= 4);
    }
}
