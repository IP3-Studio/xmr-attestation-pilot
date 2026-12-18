//! The observer's checks (`spec/OBSERVER-v1-alpha.md` section 4) and the
//! replies of its API (section 3). Requests are handled one at a time, so a
//! check never interleaves with another request's wallet calls or guard
//! update. Between requests the same thread runs the idle work: the
//! recheck, the pre-scan of agreements waiting for their payment (design
//! 3.4 D14) and the re-verify of a CA node (design 2.5).
//!
//! Since 0.2.1 (design 7.1 D25) the observer also decodes the candidate
//! output's amount itself, from a second daemon's copy of the transaction
//! (step 12): the wallet's amount comes only from the node it scans.

use std::io::Write;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xmr_attest_protocol::Network;

use serde_json::{json, Value};
use xmr_attest_protocol::{bip340, hex, recipient_commitment, statement_hash, Address, Statement};
use xmr_monero::amount::{decode_amount, AmountReader, TxAmounts};
use xmr_monero::daemon::{BlockHeader, DaemonError, DaemonInfo, TxInfo};
use xmr_monero::keys::view_key_matches;
use xmr_monero::wallet::WalletError;
use xmr_pilot_json::strict_json::{self, object, BadJson};
use xmr_pilot_json::{differing_fields, Agreement};
use zeroize::Zeroizing;

use crate::backend::{Chain, Wallets};
use crate::config::{nettype_name, Config};
use crate::store::{
    key_id, output_id, AgreementRecord, AgreementSecrets, CandidateRecord, OutputGuard, ResultRecord, SignatureLogEntry,
    SignedRecord, Store, SuspectRecord,
};

/// Longest canonical statement: 237 fixed bytes plus a 128-byte `app_id`.
pub const MAX_STATEMENT_LEN: usize = 237 + 128;
/// The only Monero hard-fork version the alpha's checks were written for.
pub const REQUIRED_HARD_FORK: u64 = 16;
/// Agreements that are not closed, per observer (each holds a wallet).
pub const MAX_OPEN_AGREEMENTS: usize = 64;
/// The amount reader's per-request timeout, as `main.rs` sets for the
/// daemon clients.
const AMOUNT_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Reads a transaction's amount data (step 12, design 7.1 D25): `None` if
/// the daemon does not know it. [`Observer::new`] makes one from the
/// configuration; tests replace it.
pub type ReadAmounts = Box<dyn FnMut(&[u8; 32]) -> Result<Option<TxAmounts>, DaemonError>>;

#[derive(Debug, Clone, PartialEq)]
pub enum Reply {
    /// A successful non-signing call; the value is the reply body.
    Ok(Value),
    Signed { statement_hash: [u8; 32], signature: [u8; 64] },
    /// Nothing was signed; the same request may succeed later.
    Retryable { reason: &'static str, detail: String },
    /// Nothing was signed, and repeating this request unchanged will not
    /// help: the coordinator must change it, or an operator must fix the
    /// observer's configuration. Rejections are not cached.
    Rejected { reason: &'static str, detail: String },
    /// HTTP 400: the body broke the JSON rules.
    BadRequest { detail: String },
    /// HTTP 404: no such agreement.
    NotFound { detail: String },
}

pub fn retry(reason: &'static str, detail: impl Into<String>) -> Reply {
    Reply::Retryable { reason, detail: detail.into() }
}

pub fn reject(reason: &'static str, detail: impl Into<String>) -> Reply {
    Reply::Rejected { reason, detail: detail.into() }
}

impl From<BadJson> for Reply {
    fn from(e: BadJson) -> Reply {
        Reply::BadRequest { detail: e.0 }
    }
}

fn daemon_err(e: DaemonError) -> Reply {
    match e {
        DaemonError::Unreachable(d) => retry("DaemonUnreachable", d),
        DaemonError::Untrusted(d) => retry("DaemonUntrusted", d),
        DaemonError::Rpc(d) => retry("DaemonError", d),
        DaemonError::Malformed(d) => retry("DaemonError", format!("unexpected reply shape: {d}")),
    }
}

fn cross_err(e: DaemonError) -> Reply {
    retry("CrossCheckUnavailable", format!("cross-check daemon: {e:?}"))
}

fn wallet_err(e: WalletError) -> Reply {
    retry("WalletUnavailable", format!("{e:?}"))
}

fn storage_err(e: std::io::Error) -> Reply {
    retry("StorageError", e.to_string())
}

impl Reply {
    /// HTTP status and JSON body.
    pub fn to_http(&self, observer_id: &str) -> (u16, Value) {
        match self {
            Reply::Ok(v) => (200, v.clone()),
            Reply::Signed { statement_hash, signature } => (
                200,
                json!({"status": "signed", "observer_id": observer_id,
                       "statement_hash": hex::encode(statement_hash), "signature": hex::encode(signature)}),
            ),
            Reply::Retryable { reason, detail } => (200, json!({"status": "retryable", "reason": reason, "detail": detail})),
            Reply::Rejected { reason, detail } => (200, json!({"status": "rejected", "reason": reason, "detail": detail})),
            Reply::BadRequest { detail } => (400, json!({"status": "rejected", "reason": "BadJson", "detail": detail})),
            Reply::NotFound { detail } => (404, json!({"status": "rejected", "reason": "UnknownAgreement", "detail": detail})),
        }
    }

    fn record(&self, at: u64) -> ResultRecord {
        let (status, reason, detail) = match self {
            Reply::Ok(_) => ("ok", None, None),
            Reply::Signed { .. } => ("signed", None, None),
            Reply::Retryable { reason, detail } => ("retryable", Some(reason.to_string()), Some(detail.clone())),
            Reply::Rejected { reason, detail } => ("rejected", Some(reason.to_string()), Some(detail.clone())),
            Reply::BadRequest { detail } => ("rejected", Some("BadJson".to_string()), Some(detail.clone())),
            Reply::NotFound { detail } => ("rejected", Some("UnknownAgreement".to_string()), Some(detail.clone())),
        };
        ResultRecord { status: status.into(), reason, detail, at }
    }
}

pub fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn random32() -> Result<Zeroizing<[u8; 32]>, Reply> {
    let mut b = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut b[..]).map_err(|_| retry("RandomnessUnavailable", "the OS random source failed"))?;
    Ok(b)
}

/// The idle re-verify of a CA node's certificate (design 2.5, outcome B),
/// which the observer's `main.rs` plugs in. The observer's thread runs it
/// between requests once it is due, shown as busy with "recheck".
pub struct Reverify<W> {
    /// When it is next due.
    pub due: Instant,
    /// Verifies the daemon's certificate again (CA and host) and, when the
    /// verified fingerprint changed, calls [`Wallets::repin_daemon`] with
    /// it; a certificate that fails the check changes nothing. Returns how
    /// long until it is due again: 30 s while no fingerprint has been
    /// verified, `recheck_seconds` after.
    pub run: Box<dyn FnMut(&mut W) -> Duration>,
}

pub struct Observer<C: Chain, W: Wallets> {
    pub cfg: Config,
    pub chain: C,
    /// The second operator's daemon (`cross_check_daemon`), if configured.
    pub cross: Option<Box<dyn Chain>>,
    pub wallets: W,
    pub store: Store,
    secret_key: Zeroizing<[u8; 32]>,
    pub public_key: [u8; 32],
    /// Seconds since the epoch; replaceable in tests.
    pub clock: fn() -> u64,
    /// The re-verify of a CA node, if this observer's daemon is one.
    pub reverify: Option<Reverify<W>>,
    /// How often an idle observer pre-scans one waiting agreement's wallet
    /// (D14): 120 s on stagenet, 10 s in dev.
    pub prescan_every: Duration,
    /// The agreement whose candidate was just accepted: pre-scanned first.
    prescan_first: Option<String>,
    /// The agreement pre-scanned last; the next turn goes to the one after
    /// it, in id order.
    prescan_last: Option<String>,
    /// Reads the amount data of step 12 from the cross-check daemon or,
    /// without one (dev), from the observer's own daemon.
    pub read_amounts: ReadAmounts,
}

struct Candidate {
    txid: [u8; 32],
    output_index: u32,
}

/// What steps 1 to 12 established: the statement and the output's one-time key.
struct Verified {
    statement: Statement,
    one_time_key: [u8; 32],
}

/// The header at `height` and the confirmations it implies (`depth` + 1).
/// monerod computes `depth` from a second, unlocked read of its tip
/// (`core_rpc_server.cpp`, `fill_block_header_response`), so a reorg between
/// the reads can pair a hash with a depth that wrapped to nearly 2^64. The
/// depth is therefore checked against a tip read after the header:
/// `height + depth + 1` cannot exceed it.
fn header_with_confirmations(chain: &mut dyn Chain, height: u64) -> Result<(BlockHeader, u64), DaemonError> {
    let header = chain.block_header_at(height)?;
    let tip = chain.info()?.height;
    let confirmations = header
        .depth
        .checked_add(1)
        .filter(|c| height.checked_add(*c).is_some_and(|end| end <= tip))
        .ok_or_else(|| DaemonError::Malformed(format!("implausible depth {} at height {height} with the tip at {tip}", header.depth)))?;
    Ok((header, confirmations))
}

/// The chain facts a deposit needs, read from one daemon: the transaction,
/// the header at `height` and its confirmations.
fn deposit_view(chain: &mut dyn Chain, txid: &[u8; 32], height: u64) -> Result<(TxInfo, BlockHeader, u64), DaemonError> {
    let tx = chain.transaction(txid)?.ok_or_else(|| DaemonError::Rpc("transaction not found".into()))?;
    let (header, confirmations) = header_with_confirmations(chain, height)?;
    Ok((tx, header, confirmations))
}

impl<C: Chain, W: Wallets> Observer<C, W> {
    /// Refuses to start unless the key is the one the deployment registers
    /// for this observer.
    pub fn new(
        cfg: Config,
        chain: C,
        cross: Option<Box<dyn Chain>>,
        wallets: W,
        store: Store,
        secret_key: Zeroizing<[u8; 32]>,
    ) -> Result<Self, String> {
        let public_key = bip340::public_key(&secret_key).map_err(|e| format!("observer key: {e:?}"))?;
        if cfg.registry.public_key_of(&cfg.observer_id) != Some(&public_key) {
            return Err(format!(
                "the deployment registers a different public key for {:?} than this observer's key ({})",
                cfg.observer_id,
                hex::encode(&public_key)
            ));
        }
        if cfg.cross_check_daemon.is_some() != cross.is_some() {
            return Err("cross-check daemon configured but not connected, or the reverse".into());
        }
        let prescan_every = Duration::from_secs(if cfg.network == Network::Stagenet { 120 } else { 10 });
        // Step 12's amount: from the cross-check daemon, the second
        // operator's node. Without one (dev: the local regtest daemon) it
        // reads the observer's own daemon, which adds no security there but
        // runs the decoding on every dev attestation (the dev e2e's
        // regtest transactions are its real-data vectors).
        let amounts_from = cfg.cross_check_daemon.as_ref().unwrap_or(&cfg.daemon);
        let reader = AmountReader::new(&amounts_from.url, AMOUNT_READ_TIMEOUT, amounts_from.tls_pin.as_ref())
            .map_err(|e| format!("amount reader: {e}"))?;
        Ok(Observer {
            cfg,
            chain,
            cross,
            wallets,
            store,
            secret_key,
            public_key,
            clock: unix_now,
            reverify: None,
            prescan_every,
            prescan_first: None,
            prescan_last: None,
            read_amounts: Box::new(move |txid| reader.tx_amounts(txid)),
        })
    }

    fn identity(&self) -> Value {
        json!({
            "observer_id": self.cfg.observer_id,
            "public_key": hex::encode(&self.public_key),
            "xmr_network": self.cfg.network.name(),
            "observer_set_id": hex::encode(&self.cfg.observer_set_id()),
        })
    }

    // ----- 4.1 daemon health -------------------------------------------------

    /// In order: the daemon answers with its own data (status OK, not
    /// relayed), is on the configured network and chain, is synchronized,
    /// has a fresh tip, and runs hard fork 16.
    pub fn daemon_health(&mut self) -> Result<DaemonInfo, Reply> {
        let info = self.chain.info().map_err(daemon_err)?;
        let want = nettype_name(self.cfg.network);
        if info.nettype != want {
            return Err(reject("WrongNetwork", format!("daemon nettype is {:?}, this observer needs {want:?}", info.nettype)));
        }
        let genesis = self.chain.block_header_at(0).map_err(daemon_err)?.hash;
        if genesis != self.cfg.chain_id() {
            return Err(reject("WrongChain", format!("daemon block 0 is {}", hex::encode(&genesis))));
        }
        if !info.synchronized || info.busy_syncing {
            return Err(retry("DaemonNotSynced", format!("height {} of target {}", info.height, info.target_height)));
        }
        if self.cfg.max_tip_age_seconds > 0 {
            let ts = self.chain.last_block_timestamp().map_err(daemon_err)?;
            let age = (self.clock)().saturating_sub(ts);
            if age > self.cfg.max_tip_age_seconds {
                return Err(retry("StaleTip", format!("the daemon's newest block is {age} s old")));
            }
        }
        let hf = self.chain.hard_fork_version().map_err(daemon_err)?;
        if hf != REQUIRED_HARD_FORK {
            return Err(reject("UnsupportedHardFork", format!("daemon is at hard fork {hf}, the alpha needs {REQUIRED_HARD_FORK}")));
        }
        Ok(info)
    }

    /// The cross-check daemon answers with its own data, on the configured
    /// network and chain, synchronized. Returns its height, or `None` when
    /// no cross-check daemon is configured.
    fn cross_health(&mut self) -> Result<Option<u64>, Reply> {
        let (network, chain_id) = (self.cfg.network, self.cfg.chain_id());
        let Some(cross) = self.cross.as_mut() else { return Ok(None) };
        let info = cross.info().map_err(cross_err)?;
        if info.nettype != nettype_name(network) || cross.block_header_at(0).map_err(cross_err)?.hash != chain_id {
            return Err(retry("CrossCheckUnavailable", "the cross-check daemon is on another network or chain"));
        }
        if !info.synchronized || info.busy_syncing {
            return Err(retry("CrossCheckUnavailable", "the cross-check daemon is not synchronized"));
        }
        Ok(Some(info.height))
    }

    pub fn health(&mut self) -> Reply {
        let mut body = self.identity();
        if let Err(r) = self.daemon_health() {
            return r;
        }
        let cross_height = match self.cross_health() {
            Ok(h) => h,
            Err(r) => return r,
        };
        self.recheck(None);
        let info = match self.chain.info() {
            Ok(i) => i,
            Err(e) => return daemon_err(e),
        };
        let st = &self.store.state;
        let suspect: Vec<&String> = st.agreements.iter().filter(|(_, r)| r.suspect_reorg.is_some()).map(|(k, _)| k).collect();
        body["status"] = json!("ok");
        body["daemon"] = json!({"nettype": info.nettype, "height": info.height.to_string()});
        body["cross_check_daemon"] = match cross_height {
            Some(h) => json!({"height": h.to_string()}),
            None => json!(null),
        };
        body["agreements"] = json!({
            "open": st.agreements.values().filter(|r| r.closed_at.is_none()).count(),
            "signed": st.agreements.values().filter(|r| r.signed.is_some()).count(),
        });
        body["suspect_reorg"] = json!(suspect);
        Reply::Ok(body)
    }

    // ----- 4.2 bootstrap -----------------------------------------------------

    pub fn bootstrap(&mut self, body: &[u8]) -> Reply {
        match self.bootstrap_inner(body) {
            Ok(r) | Err(r) => r,
        }
    }

    fn bootstrap_inner(&mut self, body: &[u8]) -> Result<Reply, Reply> {
        let v = strict_json::parse(body)?;
        let o = object(&v, &["agreement", "recipient_address", "private_view_key", "restore_height"], "bootstrap")?;
        let agreement = Agreement::from_json(o.value("agreement"))?;
        let address_text = o.str("recipient_address")?;
        let view_key = Zeroizing::new(o.hex32("private_view_key")?);
        let restore_height = o.dec_u64("restore_height")?;
        let id_hex = hex::encode(&agreement.agreement_id);

        if let Some(rec) = self.store.state.agreements.get(&id_hex) {
            if rec.closed_at.is_some() {
                return Err(reject("AgreementClosed", "this agreement was closed"));
            }
            let stored_key = self.store.read_agreement_secrets(&id_hex).map_err(|e| retry("StorageError", e))?;
            let identical = rec.agreement == agreement.to_json()
                && rec.recipient_address == address_text
                && rec.restore_height == restore_height
                && stored_key.private_view_key.as_str() == hex::encode(&view_key[..]);
            return if identical {
                Ok(Reply::Ok(self.public_view(&id_hex)))
            } else {
                Err(reject("AgreementConflict", "a different bootstrap was accepted for this agreement_id"))
            };
        }

        agreement.check_fields().map_err(|e| reject(e.name(), "agreement field rules (ADDENDUM section 1)"))?;
        let probe = agreement.statement([0; 32], 0, 1, [0; 32]);
        probe.check_policy(self.cfg.policy()).map_err(|e| reject(e.name(), "deployment policy (ADDENDUM section 3)"))?;
        if agreement.app_id != self.cfg.app_id {
            return Err(reject("WrongAppId", format!("this observer signs only for app_id {:?}", self.cfg.app_id)));
        }
        if agreement.observer_set_id != self.cfg.observer_set_id() {
            return Err(reject("WrongObserverSet", "observer_set_id is not this observer's deployment"));
        }
        if agreement.confirmations_required < self.cfg.min_confirmations {
            return Err(reject(
                "ConfirmationsBelowPolicy",
                format!("this observer requires at least {} confirmations", self.cfg.min_confirmations),
            ));
        }
        if agreement.amount_atomic > self.cfg.max_amount_atomic {
            return Err(reject("AmountAboveLimit", format!("this observer's limit is {} atomic units", self.cfg.max_amount_atomic)));
        }
        if agreement.not_after_lez_height > self.cfg.max_not_after_lez_height {
            return Err(reject(
                "ExpiryBeyondLimit",
                format!("not_after_lez_height may be at most {}", self.cfg.max_not_after_lez_height),
            ));
        }
        let address =
            Address::parse(address_text, agreement.xmr_network).map_err(|e| reject("BadAddress", e.name()))?;
        if address.to_base58() != address_text {
            return Err(reject("BadAddress", "address is not in canonical form"));
        }
        if address.spend_public_key == address.view_public_key {
            return Err(reject("SpendKeyMaterial", "the address's view key would also be its spend key"));
        }
        if !view_key_matches(&address, &view_key) {
            return Err(reject("ViewKeyMismatch", "the private view key does not match the address's view public key"));
        }
        if recipient_commitment(&agreement.agreement_id, &address) != agreement.recipient_commitment {
            return Err(reject("CommitmentMismatch", "recipient_commitment does not commit to this agreement_id and address"));
        }
        if self.store.state.agreements.values().any(|r| r.recipient_address == address_text) {
            return Err(reject("AddressReused", "another agreement already uses this address"));
        }
        let open = self.store.state.agreements.values().filter(|r| r.closed_at.is_none()).count();
        if open >= MAX_OPEN_AGREEMENTS {
            return Err(reject("TooManyAgreements", format!("this observer holds {open} open agreements; close some first")));
        }

        let info = self.daemon_health()?;
        let lowest = info.height.saturating_sub(self.cfg.restore_span_blocks);
        if restore_height > info.height {
            return Err(retry("DaemonBehind", format!("this observer's daemon is at height {}", info.height)));
        }
        if restore_height < lowest {
            return Err(reject("RestoreHeightOutOfRange", format!("restore_height must be at least {lowest}")));
        }

        let suffix = random32()?;
        let wallet_file = format!("{id_hex}-{}", hex::encode(&suffix[..4]));
        let password = random32()?;
        let secrets = AgreementSecrets {
            private_view_key: Zeroizing::new(hex::encode(&view_key[..])),
            wallet_password: Zeroizing::new(hex::encode(&password[..])),
        };
        self.store.write_agreement_secrets(&id_hex, &secrets).map_err(storage_err)?;
        if let Err(e) = self.wallets.create(&wallet_file, address_text, &secrets.private_view_key, restore_height, &secrets.wallet_password)
        {
            let _ = self.store.remove_agreement_secrets(&id_hex);
            return Err(wallet_err(e));
        }
        let now = (self.clock)();
        self.store.state.agreements.insert(
            id_hex.clone(),
            AgreementRecord {
                agreement: agreement.to_json(),
                recipient_address: address_text.to_string(),
                restore_height,
                wallet_file,
                created_at: now,
                candidate: None,
                signed: None,
                last_result: None,
                suspect_reorg: None,
                closed_at: None,
            },
        );
        if let Err(e) = self.store.save() {
            self.store.state.agreements.remove(&id_hex);
            return Err(storage_err(e));
        }
        Ok(Reply::Ok(self.public_view(&id_hex)))
    }

    // ----- public state --------------------------------------------------------

    fn public_view(&self, id_hex: &str) -> Value {
        let rec = &self.store.state.agreements[id_hex];
        let phase = if rec.closed_at.is_some() {
            "closed"
        } else if rec.suspect_reorg.is_some() {
            "suspect_reorg"
        } else if rec.signed.is_some() {
            "signed"
        } else if rec.candidate.is_some() {
            "candidate"
        } else {
            "bootstrapped"
        };
        json!({
            "status": "ok",
            "observer_id": self.cfg.observer_id,
            "agreement_id": id_hex,
            "phase": phase,
            "agreement": rec.agreement,
            "restore_height": rec.restore_height.to_string(),
            "candidate": rec.candidate.as_ref().map(|c| json!({"txid": c.txid, "output_index": c.output_index.to_string()})),
            // A suspect agreement's signature is not handed out again, by
            // any reply (4.4 step 0, 4.5): the hash stays, the signature does not.
            "signed": rec.signed.as_ref().map(|s| json!({
                "statement_hash": s.statement_hash,
                "signature": if rec.suspect_reorg.is_some() { Value::Null } else { json!(s.signature) },
            })),
            "suspect_reorg": rec.suspect_reorg,
            "last_result": rec.last_result,
        })
    }

    pub fn get(&mut self, id_hex: &str) -> Reply {
        if !self.store.state.agreements.contains_key(id_hex) {
            return Reply::NotFound { detail: "no bootstrap for this agreement_id".into() };
        }
        self.recheck(Some(id_hex));
        Reply::Ok(self.public_view(id_hex))
    }

    // ----- 4.3 candidate -----------------------------------------------------

    pub fn candidate(&mut self, id_hex: &str, body: &[u8]) -> Reply {
        let Some(rec) = self.store.state.agreements.get(id_hex) else {
            return Reply::NotFound { detail: "no bootstrap for this agreement_id".into() };
        };
        let parsed = strict_json::parse(body).and_then(|v| {
            let o = object(&v, &["txid", "output_index"], "candidate")?;
            Ok(CandidateRecord { txid: hex::encode(&o.hex32("txid")?), output_index: o.dec_u32("output_index")? })
        });
        let cand = match parsed {
            Ok(c) => c,
            Err(e) => return e.into(),
        };
        if rec.closed_at.is_some() {
            return reject("AgreementClosed", "this agreement was closed");
        }
        if rec.candidate.as_ref() == Some(&cand) {
            return Reply::Ok(self.public_view(id_hex));
        }
        if self.store.state.guard_agreements.contains_key(id_hex) {
            return reject("CandidateLocked", "this observer has signed for this agreement; its candidate cannot change");
        }
        let previous = rec.candidate.clone();
        self.store.state.agreements.get_mut(id_hex).expect("present").candidate = Some(cand);
        if let Err(e) = self.store.save() {
            self.store.state.agreements.get_mut(id_hex).expect("present").candidate = previous;
            return storage_err(e);
        }
        // D14: its wallet's first long scan starts now, while the payment
        // gathers its confirmations.
        self.prescan_first = Some(id_hex.to_string());
        Reply::Ok(self.public_view(id_hex))
    }

    // ----- pre-scan (design 3.4 D14) -----------------------------------------------

    /// Whether an agreement's candidate was just accepted, so a pre-scan is
    /// due at the next idle moment.
    pub fn prescan_soon(&self) -> bool {
        self.prescan_first.is_some()
    }

    /// The agreement to pre-scan now, and its turn taken: the one whose
    /// candidate was just accepted, else the next one in id order after the
    /// last (round robin). Only agreements with a candidate that are not
    /// signed, closed or suspect are pre-scanned: a bootstrap-only one may
    /// never be paid.
    pub fn next_prescan(&mut self) -> Option<String> {
        let agreements = &self.store.state.agreements;
        let waiting = |id: &str| {
            agreements.get(id).is_some_and(|r| {
                r.candidate.is_some() && r.signed.is_none() && r.closed_at.is_none() && r.suspect_reorg.is_none()
            })
        };
        let next = match self.prescan_first.take() {
            Some(first) if waiting(&first) => Some(first),
            _ => {
                let ids: Vec<&String> = agreements.keys().filter(|k| waiting(k)).collect();
                let after = self.prescan_last.as_deref().and_then(|last| ids.iter().find(|k| k.as_str() > last));
                after.or(ids.first()).map(|k| (*k).clone())
            }
        };
        if next.is_some() {
            self.prescan_last = next.clone();
        }
        next
    }

    /// Scans `id_hex`'s wallet to the daemon's tip between requests (D14),
    /// by attest's own wallet path (4.4 step 6): open it, refresh, and check
    /// that the open wallet is the agreement's. It reads no daemon and
    /// signs, records and guards nothing; the attest that follows scans
    /// only what came since. Returns the blocks the wallet has scanned.
    pub fn prescan(&mut self, id_hex: &str) -> Result<u64, Reply> {
        let Some(rec) = self.store.state.agreements.get(id_hex).cloned() else {
            return Err(Reply::NotFound { detail: "no bootstrap for this agreement_id".into() });
        };
        if rec.closed_at.is_some() {
            return Err(reject("AgreementClosed", "this agreement was closed"));
        }
        let secrets = self.store.read_agreement_secrets(id_hex).map_err(|e| retry("StorageError", e))?;
        let height = self.wallets.sync(&rec.wallet_file, &secrets.wallet_password).map_err(wallet_err)?;
        if self.wallets.address().map_err(wallet_err)? != rec.recipient_address {
            return Err(retry("WalletUnavailable", "the open wallet is not this agreement's"));
        }
        Ok(height)
    }

    // ----- closing -------------------------------------------------------------

    /// Delete the agreement's view key and wallet files (`docs/04` 8). The
    /// public record and the guard stay, so it is never signed again.
    pub fn close(&mut self, id_hex: &str) -> Reply {
        let Some(rec) = self.store.state.agreements.get(id_hex).cloned() else {
            return Reply::NotFound { detail: "no bootstrap for this agreement_id".into() };
        };
        if rec.closed_at.is_none() {
            if let Err(e) = self.wallets.remove(&rec.wallet_file) {
                return wallet_err(e);
            }
            if let Err(e) = self.store.remove_agreement_secrets(id_hex) {
                return storage_err(e);
            }
            self.store.state.agreements.get_mut(id_hex).expect("present").closed_at = Some((self.clock)());
            if let Err(e) = self.store.save() {
                return storage_err(e);
            }
        }
        Reply::Ok(self.public_view(id_hex))
    }

    // ----- 4.5 recheck after signing ---------------------------------------------

    /// Re-read each signed deposit (or just `only`), closed agreements
    /// included (closing deletes only the view key and wallet, which the
    /// recheck does not use); mark the agreement SUSPECT_REORG if the
    /// transaction left its block or the block at the deposit height changed.
    /// Skipped while the daemon is unhealthy. The mark is never cleared by
    /// the observer itself: an operator reviews it.
    pub fn recheck(&mut self, only: Option<&str>) {
        let ids: Vec<String> = self
            .store
            .state
            .agreements
            .iter()
            .filter(|(k, r)| r.signed.is_some() && r.suspect_reorg.is_none() && only.map_or(true, |o| o == k.as_str()))
            .map(|(k, _)| k.clone())
            .collect();
        if ids.is_empty() || self.daemon_health().is_err() {
            return;
        }
        let mut changed = false;
        for id in ids {
            let signed = self.store.state.agreements[&id].signed.clone().expect("filtered");
            let Ok(st) = hex::decode(&signed.statement).map_err(|_| ()).and_then(|b| Statement::decode(&b).map_err(|_| ())) else {
                continue;
            };
            // The transaction's state decides on its own; the header read only
            // matters for the hash, and a failed read is judged next time.
            let Ok(tx) = self.chain.transaction(&st.txid) else { continue };
            let problem = match tx {
                None => Some("the signed transaction is no longer known to the daemon".to_string()),
                Some(t) if t.in_pool => Some("the signed transaction is back in the pool".to_string()),
                Some(t) if t.block_height != Some(st.deposit_height) => {
                    Some(format!("the signed transaction is now at height {:?}", t.block_height))
                }
                _ => match self.chain.block_header_at(st.deposit_height) {
                    Ok(h) if h.hash != st.deposit_block_hash => {
                        Some(format!("the block at the deposit height is now {}", hex::encode(&h.hash)))
                    }
                    _ => None,
                },
            };
            if let Some(detail) = problem {
                // On the worker thread: a failed log write must not panic it.
                let _ = writeln!(std::io::stderr().lock(), "[{}] SUSPECT_REORG {}…: {detail}", self.cfg.observer_id, &id[..8]);
                self.store.state.agreements.get_mut(&id).expect("present").suspect_reorg =
                    Some(SuspectRecord { detected_at: (self.clock)(), detail });
                changed = true;
            }
        }
        if changed {
            let _ = self.store.save();
        }
    }

    // ----- 4.4 attestation ---------------------------------------------------

    pub fn attest(&mut self, id_hex: &str, body: &[u8]) -> Reply {
        if !self.store.state.agreements.contains_key(id_hex) {
            return Reply::NotFound { detail: "no bootstrap for this agreement_id".into() };
        }
        let reply = match self.attest_inner(id_hex, body) {
            Ok(r) | Err(r) => r,
        };
        let at = (self.clock)();
        if let Some(rec) = self.store.state.agreements.get_mut(id_hex) {
            rec.last_result = Some(reply.record(at));
            // Best effort: the result record is informational.
            let _ = self.store.save();
        }
        reply
    }

    /// The equivocation guard: may this observer sign `hash` for this
    /// agreement, output and (when known) one-time key?
    fn guard(&self, id_hex: &str, out: &str, key: Option<&str>, hash_hex: &str) -> Result<(), Reply> {
        if let Some(h) = self.store.state.guard_agreements.get(id_hex) {
            if h != hash_hex {
                return Err(reject("Equivocation", "this observer has signed a different statement for this agreement"));
            }
        }
        let same = |g: &OutputGuard| g.agreement_id == id_hex && g.statement_hash == hash_hex;
        if let Some(g) = self.store.state.guard_outputs.get(out) {
            if !same(g) {
                return Err(reject("Equivocation", "this observer has signed a different statement for this output"));
            }
        }
        if let Some(k) = key {
            if let Some(g) = self.store.state.guard_keys.get(k) {
                if !same(g) {
                    return Err(reject("Equivocation", "this observer has signed a different statement for this one-time output key"));
                }
            }
        }
        Ok(())
    }

    fn attest_inner(&mut self, id_hex: &str, body: &[u8]) -> Result<Reply, Reply> {
        let v = strict_json::parse(body)?;
        let o = object(&v, &["statement"], "attest")?;
        let theirs = o.hex_bytes("statement")?;
        if theirs.is_empty() || theirs.len() > MAX_STATEMENT_LEN {
            return Err(Reply::BadRequest { detail: "attest.statement: not a statement length".into() });
        }
        let their_hash = statement_hash(&theirs);
        let their_hash_hex = hex::encode(&their_hash);

        let rec = self.store.state.agreements[id_hex].clone();
        let agreement = Agreement::from_json(&rec.agreement).map_err(|e| retry("StorageError", e.0))?;
        let cand = match &rec.candidate {
            None => return Err(reject("NoCandidate", "post a candidate before asking for an attestation")),
            Some(c) => Candidate {
                txid: hex::decode32(&c.txid).map_err(|_| retry("StorageError", "stored candidate txid"))?,
                output_index: c.output_index,
            },
        };
        let out = output_id(agreement.xmr_network.code(), &hex::encode(&cand.txid), cand.output_index);

        // Requests this observer has already decided: any other hash is
        // refused; once a signed deposit is suspect, not even its own
        // signature is handed out again; otherwise the same hash returns the
        // stored signature.
        self.guard(id_hex, &out, None, &their_hash_hex)?;
        if rec.suspect_reorg.is_some() {
            return Err(reject("SuspectReorg", "this agreement's signed deposit was reorganized; an operator must review it"));
        }
        if let Some(s) = &rec.signed {
            if s.statement_hash == their_hash_hex {
                return Ok(Reply::Signed {
                    statement_hash: their_hash,
                    signature: hex::decode64(&s.signature).map_err(|_| retry("StorageError", "stored signature"))?,
                });
            }
        }
        if rec.closed_at.is_some() {
            return Err(reject("AgreementClosed", "this agreement was closed"));
        }

        let v = self.verify_payment(&rec, &agreement, &cand)?;
        let ours = v.statement;
        let our_bytes = ours.encode().map_err(|e| reject(e.name(), "statement built from the chain breaks a field rule"))?;

        // Step 13: the coordinator's bytes must be the observer's own.
        if our_bytes != theirs {
            return Err(match Statement::decode(&theirs) {
                Ok(t) => {
                    let diff = differing_fields(&ours, &t);
                    let detail = format!("fields that differ: {}", diff.join(", "));
                    if diff.iter().all(|f| *f == "deposit_height" || *f == "deposit_block_hash") {
                        retry("DepositViewMismatch", detail)
                    } else {
                        reject("StatementMismatch", detail)
                    }
                }
                Err(e) => reject("StatementMismatch", format!("the coordinator's bytes do not decode ({})", e.name())),
            });
        }

        // Step 14: the deposit block still stands, K deep, just before signing.
        let (header, confirmations) = header_with_confirmations(&mut self.chain, ours.deposit_height).map_err(daemon_err)?;
        if header.hash != ours.deposit_block_hash {
            return Err(retry("DepositBlockMismatch", "the block at the deposit height changed while checking"));
        }
        if confirmations < u64::from(ours.confirmations_required) {
            return Err(retry("Shallow", "the tip moved back below K while checking"));
        }

        // Step 15: record the decision before signing.
        let key = key_id(agreement.xmr_network.code(), &hex::encode(&v.one_time_key));
        self.guard(id_hex, &out, Some(&key), &their_hash_hex)?;
        let g = OutputGuard { agreement_id: id_hex.to_string(), statement_hash: their_hash_hex.clone() };
        let st = &mut self.store.state;
        let new_guard = st.guard_agreements.get(id_hex).is_none() || st.guard_outputs.get(&out).is_none() || st.guard_keys.get(&key).is_none();
        if new_guard {
            st.guard_agreements.insert(id_hex.to_string(), their_hash_hex.clone());
            st.guard_outputs.insert(out.clone(), g.clone());
            st.guard_keys.insert(key.clone(), g);
            // On failure the in-memory guard stays: stricter than the disk,
            // and nothing has been signed.
            self.store.save().map_err(storage_err)?;
        }

        // Step 16: sign, verify, log durably, and only then reply.
        let aux = random32()?;
        let signature = bip340::sign(&self.secret_key, &their_hash, &aux)
            .map_err(|e| retry("SigningFailed", format!("{e:?}")))?;
        if !bip340::verify(&self.public_key, &their_hash, &signature) {
            return Err(retry("SigningFailed", "the new signature does not verify under this observer's key"));
        }
        let now = (self.clock)();
        let entry = SignatureLogEntry {
            observer_id: self.cfg.observer_id.clone(),
            agreement_id: id_hex.to_string(),
            output: out,
            output_key: key,
            statement_hash: their_hash_hex.clone(),
            statement: hex::encode(&theirs),
            signature: hex::encode(&signature),
            signed_at: now,
        };
        self.store.append_signature(&entry).map_err(storage_err)?;
        let signed = SignedRecord { statement_hash: their_hash_hex, statement: entry.statement, signature: entry.signature, signed_at: now };
        self.store.state.agreements.get_mut(id_hex).expect("present").signed = Some(signed);
        self.store.save().map_err(storage_err)?;
        Ok(Reply::Signed { statement_hash: their_hash, signature })
    }

    /// Steps 1 to 12: everything the statement asserts, from this observer's
    /// own daemon and wallet (and the cross-check daemon, if configured).
    fn verify_payment(&mut self, rec: &AgreementRecord, agreement: &Agreement, cand: &Candidate) -> Result<Verified, Reply> {
        // 1. Daemon health.
        self.daemon_health()?;

        // 2. The transaction, from the daemon.
        let tx: TxInfo = match self.chain.transaction(&cand.txid).map_err(daemon_err)? {
            None => return Err(retry("TxNotFound", "the daemon does not know this transaction")),
            Some(t) => t,
        };
        if tx.in_pool {
            return Err(retry("TxInPool", "the transaction is not in a block yet"));
        }
        if tx.double_spend_seen {
            return Err(reject("DoubleSpendSeen", "the daemon reports a double spend attempt"));
        }
        let h = tx.block_height.ok_or_else(|| retry("DaemonError", "mined transaction without block_height"))?;

        // 3. Transaction rules.
        if tx.is_coinbase {
            return Err(reject("Coinbase", "coinbase outputs are not payments"));
        }
        if tx.unlock_time != 0 {
            return Err(reject("NonZeroUnlockTime", format!("unlock_time is {}", tx.unlock_time)));
        }
        let idx = cand.output_index as usize;
        if idx >= tx.output_keys.len() {
            return Err(reject("OutputIndexOutOfRange", format!("the transaction has {} outputs", tx.output_keys.len())));
        }
        let key = tx.output_keys[idx];
        let mut keys = tx.output_keys.clone();
        keys.sort_unstable();
        keys.dedup();
        if keys.len() != tx.output_keys.len() {
            return Err(reject("AmbiguousOutputs", "an output key appears twice in the transaction"));
        }
        if tx.output_indices.len() != tx.output_keys.len() {
            return Err(retry("DaemonError", "output_indices does not cover every output"));
        }

        // 4. Restore height: the wallet never scans below it.
        if h < rec.restore_height {
            return Err(reject("RestoreHeightAboveDeposit", "the deposit is below the wallet's restore height"));
        }

        // 5. The deposit block, from the daemon.
        let header = self.chain.block_header_at(h).map_err(daemon_err)?;
        let txs = self.chain.block_tx_hashes(&header.hash).map_err(daemon_err)?;
        if !txs.contains(&cand.txid) {
            return Err(retry("DepositBlockMismatch", "the block at the deposit height does not contain the transaction"));
        }

        // 6. The agreement's wallet: open, check it is the right one, scan.
        let id_hex = hex::encode(&agreement.agreement_id);
        let secrets = self.store.read_agreement_secrets(&id_hex).map_err(|e| retry("StorageError", e))?;
        let wallet_height = self.wallets.sync(&rec.wallet_file, &secrets.wallet_password).map_err(wallet_err)?;
        if self.wallets.address().map_err(wallet_err)? != rec.recipient_address {
            return Err(retry("WalletUnavailable", "the open wallet is not this agreement's"));
        }
        if wallet_height <= h {
            return Err(retry("WalletSyncing", format!("wallet has scanned {wallet_height} blocks; deposit is at {h}")));
        }

        // 7. Wallet reads, then the open wallet is checked again.
        let owned = self.wallets.incoming().map_err(wallet_err)?;
        let entries = self.wallets.transfers_by_txid(&cand.txid).map_err(wallet_err)?;
        if self.wallets.address().map_err(wallet_err)? != rec.recipient_address {
            return Err(retry("WalletUnavailable", "the open wallet changed while reading"));
        }

        // 8. Re-read the daemon: decisions below rely on the wallet having
        // scanned the same block the daemon still reports.
        let (tx2, header2, confirmations) = deposit_view(&mut self.chain, &cand.txid, h).map_err(|e| match e {
            DaemonError::Rpc(ref d) if d == "transaction not found" => retry("DepositBlockMismatch", "the transaction disappeared while checking"),
            e => daemon_err(e),
        })?;
        if tx2.in_pool || tx2.block_height != Some(h) || header2.hash != header.hash || tx2.output_indices != tx.output_indices {
            return Err(retry("DepositBlockMismatch", "the deposit moved while checking"));
        }

        // 9. Ownership.
        let in_tx: Vec<_> = owned.iter().filter(|o| o.tx_hash == cand.txid).collect();
        let Some(mine) = in_tx.iter().find(|o| o.pubkey == key) else {
            return Err(reject("NotPaidToAgreement", "the candidate output does not belong to the agreement's address"));
        };
        if (mine.subaddr_major, mine.subaddr_minor) != (0, 0) {
            return Err(reject("NotPaidToAgreement", "the candidate output pays a subaddress, not the agreement's address"));
        }
        if owned.iter().any(|o| o.pubkey == key && o.tx_hash != cand.txid) {
            return Err(reject("AmbiguousOutputs", "the candidate's one-time key also appears in another transaction"));
        }
        if mine.global_index != tx.output_indices[idx] || mine.block_height != h {
            return Err(retry("WalletDaemonMismatch", "the wallet and the daemon disagree about the candidate output"));
        }

        // 10. Amount.
        let wallet_amount = mine.amount;
        if mine.amount != agreement.amount_atomic {
            return Err(reject("WrongAmount", format!("the output pays {} atomic units", mine.amount)));
        }
        if in_tx.iter().any(|o| o.pubkey != key && o.amount == agreement.amount_atomic) {
            return Err(reject("AmbiguousOutputs", "another output of this transaction pays the same amount to the agreement"));
        }
        let entries = entries.ok_or_else(|| retry("WalletDaemonMismatch", "the wallet owns the output but has no transfer record"))?;
        if entries.len() != 1 {
            return Err(reject("AmbiguousOutputs", "the transaction pays more than one address of the agreement wallet"));
        }
        let t = &entries[0];
        match t.kind.as_str() {
            "in" => {}
            "pool" => return Err(retry("TxInPool", "the wallet still sees the transaction in the pool")),
            "block" => return Err(reject("Coinbase", "the wallet reports a coinbase transfer")),
            other => return Err(reject("NotPaidToAgreement", format!("wallet transfer type {other:?}"))),
        }
        if (t.subaddr_major, t.subaddr_minor) != (0, 0) {
            return Err(reject("NotPaidToAgreement", "the wallet records the payment on a subaddress"));
        }
        if t.double_spend_seen {
            return Err(reject("DoubleSpendSeen", "the wallet reports a double spend attempt"));
        }
        if t.unlock_time != 0 {
            return Err(reject("NonZeroUnlockTime", "the wallet reports a non-zero unlock_time"));
        }
        if t.height != h {
            return Err(retry("WalletDaemonMismatch", "the wallet and the daemon disagree about the deposit height"));
        }
        let owned_sum: u128 = in_tx.iter().map(|o| u128::from(o.amount)).sum();
        if owned_sum != u128::from(t.amount) {
            return Err(reject("AmbiguousOutputs", "the wallet's transfer amount differs from its owned outputs (duplicate keys?)"));
        }

        // 11. Depth, from the same header reply as the hash (bounded by the
        // tip read after it); and spendable.
        if confirmations < u64::from(agreement.confirmations_required) {
            return Err(retry("Shallow", format!("{confirmations} of {} confirmations", agreement.confirmations_required)));
        }
        if !mine.unlocked {
            return Err(retry("OutputLocked", "the wallet does not report the output as spendable yet"));
        }

        // 12. Cross-check with the second operator's daemon.
        self.cross_health()?;
        if let Some(cross) = self.cross.as_mut() {
            let (ctx, ch, cross_confirmations) = match deposit_view(cross.as_mut(), &cand.txid, h) {
                Ok(v) => v,
                Err(DaemonError::Rpc(d)) if d == "transaction not found" => {
                    return Err(retry("DaemonDisagreement", "the cross-check daemon does not know the transaction"))
                }
                Err(e) => return Err(cross_err(e)),
            };
            if ctx.in_pool || ctx.block_height != Some(h) || ch.hash != header.hash || ctx.output_keys != tx.output_keys {
                return Err(retry("DaemonDisagreement", "the cross-check daemon reports a different deposit"));
            }
            if cross_confirmations < u64::from(agreement.confirmations_required) {
                return Err(retry("DaemonDisagreement", "the deposit is not K deep on the cross-check daemon"));
            }
        }

        // 12, the amount (0.2.1, design 7.1 D25). The wallet's amount comes
        // only from the node it scans: monero-wallet-rpc never hashes the
        // transactions it is sent, so a lying main node can re-encrypt an
        // output's amount and commitment unseen. The observer decodes the
        // candidate output's amount itself, with the agreement's view key,
        // from the cross-check daemon's copy (the observer's own daemon's
        // in dev), and it must open that copy's commitment and equal the
        // wallet's. The view key stays out of every reply.
        let node = if self.cross.is_some() { "the cross-check daemon" } else { "the daemon" };
        let view_key = Zeroizing::new(
            hex::decode32(&secrets.private_view_key).map_err(|_| retry("StorageError", "the stored view key does not parse"))?,
        );
        let amounts = match (self.read_amounts)(&cand.txid) {
            Ok(Some(a)) => a,
            Ok(None) => return Err(retry("AmountDisagreement", format!("{node} does not return the transaction's amount data"))),
            Err(e) if self.cross.is_some() => return Err(cross_err(e)),
            Err(e) => return Err(daemon_err(e)),
        };
        if amounts.output_keys != tx.output_keys {
            return Err(retry("AmountDisagreement", format!("{node} returns other output keys with the amount data")));
        }
        match decode_amount(&view_key, &amounts, idx) {
            Ok(a) if a == wallet_amount => {}
            Ok(a) => {
                return Err(retry(
                    "AmountDisagreement",
                    format!("{node}'s copy of the transaction pays {a} atomic units in this output; the wallet reports {wallet_amount}"),
                ))
            }
            Err(e) => return Err(retry("AmountDisagreement", format!("{node}'s copy of the transaction: {e}"))),
        }

        Ok(Verified { statement: agreement.statement(cand.txid, cand.output_index, h, header.hash), one_time_key: key })
    }
}
