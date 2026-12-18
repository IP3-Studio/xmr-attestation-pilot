//! The observer's checks against scripted chains and wallets. The regtest
//! harness (`scripts/phase_c_regtest.py`) runs the same flows against real
//! Monero processes.

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use curve25519_dalek::scalar::Scalar;
use serde_json::{json, Value};
use xmr_attest_protocol::{
    bip340, hex, recipient_commitment, Address, Network, Observer as RegObserver, Registry, MAINNET_GENESIS,
};
use xmr_monero::amount::testing::encode_output;
use xmr_monero::amount::TxAmounts;
use xmr_monero::daemon::{BlockHeader, DaemonError, DaemonInfo, TxInfo};
use xmr_monero::keys::keys_from_spend;
use xmr_monero::wallet::{OwnedOutput, WalletError, WalletTransfer};
use xmr_pilot_json::Agreement;
use zeroize::Zeroizing;

use crate::backend::{Chain, Wallets};
use crate::config::{Config, DaemonEndpoint};
use crate::service::{Observer, Reply, MAX_OPEN_AGREEMENTS};
use crate::store::Store;

// ----- scripted chain and wallet --------------------------------------------

/// What the HTTP tests (`http.rs`) see of a scripted observer that runs on
/// another thread: its daemon and wallet calls, counted and slowed.
#[derive(Default)]
pub(crate) struct Probe {
    /// Wallet syncs started, by wallet file.
    pub synced: Mutex<Vec<String>>,
    /// Each wallet sync takes this long, in milliseconds.
    pub sync_ms: AtomicU64,
    /// Each daemon `info` takes this long, in milliseconds.
    pub info_ms: AtomicU64,
    /// Slowed calls running now, and a count of calls that began while
    /// another one ran: two jobs at once.
    pub running: AtomicUsize,
    pub overlaps: AtomicUsize,
}

impl Probe {
    /// Runs as one slowed call: counted, overlapping ones noted.
    fn slow(&self, ms: &AtomicU64) {
        if self.running.fetch_add(1, Ordering::SeqCst) > 0 {
            self.overlaps.fetch_add(1, Ordering::SeqCst);
        }
        std::thread::sleep(Duration::from_millis(ms.load(Ordering::SeqCst)));
        self.running.fetch_sub(1, Ordering::SeqCst);
    }

    /// The agreements (by 8 hex digits of the id) whose wallet was synced.
    pub fn synced_agreements(&self) -> Vec<String> {
        self.synced.lock().unwrap().iter().map(|f| f[..8].to_string()).collect()
    }
}

#[derive(Clone)]
struct ChainState {
    nettype: String,
    genesis: [u8; 32],
    hard_fork: u64,
    synchronized: bool,
    height: u64,
    tip_timestamp: u64,
    down: bool,
    untrusted: bool,
    blocks: HashMap<u64, ([u8; 32], Vec<[u8; 32]>)>,
    txs: HashMap<[u8; 32], TxInfo>,
    /// After this many reads of `block_header_at(h)`, return the other hash.
    reorg_after_reads: Option<(u64, u32, [u8; 32])>,
    /// Only reads `first..=last` of `block_header_at(h)` return the other hash.
    reorg_window: Option<(u64, u32, u32, [u8; 32])>,
    reads: HashMap<u64, u32>,
    malformed: bool,
    /// `block_header_at(h)` reports this depth.
    depth_override: Option<(u64, u64)>,
    /// Only the n-th read of `block_header_at(h)` (1-based) reports this depth.
    depth_on_read: Option<(u64, u32, u64)>,
    /// From this `transaction()` call on (1-based), the transaction is back in the pool.
    tx_pool_from_read: Option<u32>,
    tx_reads: u32,
    probe: Option<Arc<Probe>>,
    /// Step 12's amount data, by txid (design 7.1 D25).
    amounts: HashMap<[u8; 32], TxAmounts>,
    /// The amount data read fails, the other calls do not.
    amounts_down: bool,
    amount_reads: u32,
}

#[derive(Clone)]
struct MockChain(Rc<RefCell<ChainState>>);

impl MockChain {
    fn up(&self) -> Result<(), DaemonError> {
        let s = self.0.borrow();
        if s.down {
            return Err(DaemonError::Unreachable("connection refused".into()));
        }
        if s.untrusted {
            return Err(DaemonError::Untrusted("relayed".into()));
        }
        if s.malformed {
            return Err(DaemonError::Malformed("height".into()));
        }
        Ok(())
    }

    /// What the observer's amount reader gets from this daemon.
    fn tx_amounts(&self, txid: &[u8; 32]) -> Result<Option<TxAmounts>, DaemonError> {
        self.up()?;
        let mut s = self.0.borrow_mut();
        s.amount_reads += 1;
        if s.amounts_down {
            return Err(DaemonError::Unreachable("get_transactions: connection refused".into()));
        }
        Ok(s.amounts.get(txid).cloned())
    }
}

impl Chain for MockChain {
    fn info(&mut self) -> Result<DaemonInfo, DaemonError> {
        let probe = self.0.borrow().probe.clone();
        if let Some(p) = probe {
            p.slow(&p.info_ms);
        }
        self.up()?;
        let s = self.0.borrow();
        Ok(DaemonInfo {
            nettype: s.nettype.clone(),
            height: s.height,
            target_height: 0,
            synchronized: s.synchronized,
            busy_syncing: false,
        })
    }
    fn hard_fork_version(&mut self) -> Result<u64, DaemonError> {
        self.up()?;
        Ok(self.0.borrow().hard_fork)
    }
    fn last_block_timestamp(&mut self) -> Result<u64, DaemonError> {
        self.up()?;
        Ok(self.0.borrow().tip_timestamp)
    }
    fn block_header_at(&mut self, height: u64) -> Result<BlockHeader, DaemonError> {
        self.up()?;
        let mut s = self.0.borrow_mut();
        let depth = match s.depth_override {
            Some((h, d)) if h == height => d,
            _ => s.height.saturating_sub(height + 1),
        };
        if height == 0 {
            return Ok(BlockHeader { hash: s.genesis, depth });
        }
        let n = {
            let c = s.reads.entry(height).or_insert(0);
            *c += 1;
            *c
        };
        if let Some((h, after, other)) = s.reorg_after_reads {
            if h == height && n > after {
                return Ok(BlockHeader { hash: other, depth });
            }
        }
        let depth = match s.depth_on_read {
            Some((h, read, d)) if h == height && read == n => d,
            _ => depth,
        };
        if let Some((h, first, last, other)) = s.reorg_window {
            if h == height && (first..=last).contains(&n) {
                return Ok(BlockHeader { hash: other, depth });
            }
        }
        if height >= s.height {
            return Err(DaemonError::Rpc("no such height".into()));
        }
        s.blocks.get(&height).map(|b| BlockHeader { hash: b.0, depth }).ok_or_else(|| DaemonError::Rpc("no such height".into()))
    }
    fn block_tx_hashes(&mut self, block_hash: &[u8; 32]) -> Result<Vec<[u8; 32]>, DaemonError> {
        self.up()?;
        let s = self.0.borrow();
        Ok(s.blocks.values().find(|b| &b.0 == block_hash).map(|b| b.1.clone()).unwrap_or_default())
    }
    fn transaction(&mut self, txid: &[u8; 32]) -> Result<Option<TxInfo>, DaemonError> {
        self.up()?;
        let mut s = self.0.borrow_mut();
        s.tx_reads += 1;
        let mut tx = s.txs.get(txid).cloned();
        if s.tx_pool_from_read.is_some_and(|n| s.tx_reads >= n) {
            if let Some(t) = tx.as_mut() {
                t.in_pool = true;
                t.block_height = None;
            }
        }
        Ok(tx)
    }
}

#[derive(Clone, Default)]
struct WalletState {
    height: u64,
    address: Option<String>,
    /// From this `address()` call on (1-based), report this other address.
    address_from_call: Option<(u32, String)>,
    address_calls: u32,
    incoming: Vec<OwnedOutput>,
    transfers: HashMap<[u8; 32], Vec<WalletTransfer>>,
    created: Vec<(String, String, String, u64)>,
    removed: Vec<String>,
    fail_create: bool,
    /// Per wallet file, the blocks it has scanned; and per sync, how many
    /// blocks that sync scanned (the long first scan, then increments).
    scanned: HashMap<String, u64>,
    scans: Vec<(String, u64)>,
    repins: Vec<[u8; 32]>,
    probe: Option<Arc<Probe>>,
}

#[derive(Clone)]
struct MockWallets(Rc<RefCell<WalletState>>, Rc<RefCell<Option<String>>>);

impl Wallets for MockWallets {
    fn create(&mut self, file: &str, address: &str, view_key_hex: &str, restore_height: u64, _password: &str)
        -> Result<(), WalletError> {
        let mut s = self.0.borrow_mut();
        if s.fail_create {
            return Err(WalletError::Http("down".into()));
        }
        s.created.push((file.into(), address.into(), view_key_hex.into(), restore_height));
        *self.1.borrow_mut() = Some(address.into());
        Ok(())
    }
    fn sync(&mut self, file: &str, _password: &str) -> Result<u64, WalletError> {
        let probe = self.0.borrow().probe.clone();
        if let Some(p) = probe {
            p.synced.lock().unwrap().push(file.to_string());
            p.slow(&p.sync_ms);
        }
        let mut s = self.0.borrow_mut();
        let created = s.created.iter().find(|c| c.0 == file).cloned();
        *self.1.borrow_mut() = created.as_ref().map(|c| c.1.clone());
        let height = s.height;
        let from = s.scanned.get(file).copied().or(created.map(|c| c.3)).unwrap_or(0);
        s.scans.push((file.to_string(), height.saturating_sub(from)));
        s.scanned.insert(file.to_string(), height.max(from));
        Ok(height)
    }
    fn address(&mut self) -> Result<String, WalletError> {
        let mut s = self.0.borrow_mut();
        s.address_calls += 1;
        if let Some((n, other)) = &s.address_from_call {
            if s.address_calls >= *n {
                return Ok(other.clone());
            }
        }
        let forced = s.address.clone();
        drop(s);
        forced.or_else(|| self.1.borrow().clone()).ok_or(WalletError::Rpc { code: -13, message: "No wallet file".into() })
    }
    fn transfers_by_txid(&mut self, txid: &[u8; 32]) -> Result<Option<Vec<WalletTransfer>>, WalletError> {
        Ok(self.0.borrow().transfers.get(txid).cloned())
    }
    fn incoming(&mut self) -> Result<Vec<OwnedOutput>, WalletError> {
        Ok(self.0.borrow().incoming.clone())
    }
    fn remove(&mut self, file: &str) -> Result<(), WalletError> {
        self.0.borrow_mut().removed.push(file.into());
        Ok(())
    }
    fn repin_daemon(&mut self, fingerprint: [u8; 32]) -> Result<(), WalletError> {
        self.0.borrow_mut().repins.push(fingerprint);
        Ok(())
    }
}

// ----- fixture ----------------------------------------------------------------

const DEPOSIT: u64 = 150;
const AMOUNT: u64 = 1_000_000;
const TXID: [u8; 32] = [0x7a; 32];
const KEY0: [u8; 32] = [0x10; 32];
const KEY1: [u8; 32] = [0x11; 32];

fn block_hash(h: u64) -> [u8; 32] {
    let mut b = [0xb0; 32];
    b[..8].copy_from_slice(&h.to_le_bytes());
    b
}

fn temp_dir() -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let d = std::env::temp_dir().join(format!("xmr-observer-test-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn registry() -> Registry {
    let observers = (1..=5u8)
        .map(|i| RegObserver { observer_id: format!("observer-{i}"), public_key: bip340::public_key(&[i; 32]).unwrap() })
        .collect();
    Registry::new(3, observers, 7).unwrap()
}

fn config(cross: bool) -> Config {
    Config {
        observer_id: "observer-1".into(),
        network: Network::Regtest,
        daemon: DaemonEndpoint { url: "http://127.0.0.1:1".into(), tls_pin: None },
        cross_check_daemon: cross.then(|| DaemonEndpoint { url: "http://127.0.0.1:4".into(), tls_pin: None }),
        wallet_rpc_binary: "/nonexistent".into(),
        wallet_rpc_port: 2,
        api_port: 3,
        app_id: "xmr-pilot-test".into(),
        min_confirmations: 10,
        max_amount_atomic: 10 * AMOUNT,
        max_not_after_lez_height: 1_000_000,
        max_tip_age_seconds: 0,
        restore_span_blocks: 21_600,
        recheck_seconds: 60,
        registry: registry(),
    }
}

struct Fixture {
    dir: PathBuf,
    chain: MockChain,
    cross: Option<MockChain>,
    wallet: MockWallets,
    obs: Observer<MockChain, MockWallets>,
    agreement: Agreement,
    address: String,
    view_key: [u8; 32],
}

fn agreement_for(id: [u8; 32], spend: u64) -> (Agreement, String, [u8; 32]) {
    let keys = keys_from_spend(Network::Regtest, Scalar::from(spend).to_bytes()).unwrap();
    let agreement = Agreement {
        agreement_id: id,
        app_id: "xmr-pilot-test".into(),
        xmr_network: Network::Regtest,
        xmr_chain_id: MAINNET_GENESIS,
        recipient_commitment: recipient_commitment(&id, &keys.address),
        amount_atomic: AMOUNT,
        confirmations_required: 10,
        unlock_time_required: 0,
        observer_set_id: registry().observer_set_id(),
        not_after_lez_height: 1000,
    };
    (agreement, keys.address.to_base58(), *keys.view_secret)
}

/// The amount data of a type-6 transaction with these output keys whose
/// outputs `paid` pay, by index, `amount` to the agreement wallet of
/// `agreement_for(_, spend)` (transaction secret key 5); the other outputs
/// pay 42 to an unrelated address.
fn amount_data(output_keys: Vec<[u8; 32]>, paid: &[(usize, u64, u64)]) -> TxAmounts {
    let r = Scalar::from(5u64);
    let view_public = |spend: u64| keys_from_spend(Network::Regtest, Scalar::from(spend).to_bytes()).unwrap().address.view_public_key;
    let outs: Vec<_> = (0..output_keys.len())
        .map(|i| match paid.iter().find(|p| p.0 == i) {
            Some(&(_, spend, amount)) => encode_output(&view_public(spend), &r, i as u64, amount),
            None => encode_output(&view_public(4242), &r, i as u64, 42),
        })
        .collect();
    TxAmounts {
        rct_type: 6,
        output_keys,
        tx_public_keys: vec![outs[0].0],
        additional_keys: Vec::new(),
        encrypted_amounts: outs.iter().map(|o| o.1).collect(),
        commitments: outs.iter().map(|o| o.2).collect(),
    }
}

fn chain_state() -> ChainState {
    let mut blocks = HashMap::new();
    for h in 1..=300 {
        let txs = if h == DEPOSIT { vec![TXID] } else { vec![] };
        blocks.insert(h, (block_hash(h), txs));
    }
    let mut txs = HashMap::new();
    txs.insert(
        TXID,
        TxInfo {
            in_pool: false,
            double_spend_seen: false,
            block_height: Some(DEPOSIT),
            output_indices: vec![500, 501],
            unlock_time: 0,
            is_coinbase: false,
            output_keys: vec![KEY0, KEY1],
        },
    );
    ChainState {
        nettype: "fakechain".into(),
        genesis: MAINNET_GENESIS,
        hard_fork: 16,
        synchronized: true,
        height: 200,
        tip_timestamp: 1_000_000,
        down: false,
        untrusted: false,
        blocks,
        txs,
        reorg_after_reads: None,
        reorg_window: None,
        reads: HashMap::new(),
        malformed: false,
        depth_override: None,
        depth_on_read: None,
        tx_pool_from_read: None,
        tx_reads: 0,
        probe: None,
        // Output 1 pays AMOUNT to the fixture's agreement (spend 7).
        amounts: HashMap::from([(TXID, amount_data(vec![KEY0, KEY1], &[(1, 7, AMOUNT)]))]),
        amounts_down: false,
        amount_reads: 0,
    }
}

fn owned(pubkey: [u8; 32], amount: u64, global_index: u64) -> OwnedOutput {
    OwnedOutput {
        tx_hash: TXID,
        pubkey,
        amount,
        global_index,
        block_height: DEPOSIT,
        subaddr_major: 0,
        subaddr_minor: 0,
        unlocked: true,
    }
}

fn transfer(amount: u64, amounts: Vec<u64>) -> WalletTransfer {
    WalletTransfer {
        kind: "in".into(),
        amount,
        amounts,
        height: DEPOSIT,
        subaddr_major: 0,
        subaddr_minor: 0,
        double_spend_seen: false,
        unlock_time: 0,
    }
}

fn wallet_state() -> WalletState {
    let mut transfers = HashMap::new();
    transfers.insert(TXID, vec![transfer(AMOUNT, vec![AMOUNT])]);
    WalletState { height: 201, incoming: vec![owned(KEY1, AMOUNT, 501)], transfers, ..Default::default() }
}

fn observer_in(dir: &PathBuf, chain: &MockChain, cross: &Option<MockChain>, wallet: &MockWallets) -> Observer<MockChain, MockWallets> {
    let store = Store::open(dir, "observer-1").unwrap();
    let cross_box: Option<Box<dyn Chain>> = cross.as_ref().map(|c| Box::new(c.clone()) as Box<dyn Chain>);
    let mut obs =
        Observer::new(config(cross.is_some()), chain.clone(), cross_box, wallet.clone(), store, Zeroizing::new([1u8; 32])).unwrap();
    obs.clock = || 1_000_100;
    // Step 12's amount data: from the cross-check daemon, else the daemon.
    let source = cross.clone().unwrap_or_else(|| chain.clone());
    obs.read_amounts = Box::new(move |txid| source.tx_amounts(txid));
    obs
}

fn fixture_with(cross: bool) -> Fixture {
    let dir = temp_dir();
    let chain = MockChain(Rc::new(RefCell::new(chain_state())));
    let cross = cross.then(|| MockChain(Rc::new(RefCell::new(chain_state()))));
    let wallet = MockWallets(Rc::new(RefCell::new(wallet_state())), Rc::new(RefCell::new(None)));
    let obs = observer_in(&dir, &chain, &cross, &wallet);
    let (agreement, address, view_key) = agreement_for([0x11; 32], 7);
    Fixture { dir, chain, cross, wallet, obs, agreement, address, view_key }
}

fn fixture() -> Fixture {
    fixture_with(false)
}

/// An observer on the scripted chain and wallets, for the HTTP tests in
/// `http.rs`. It is not `Send`: build it on the thread that serves it.
pub(crate) fn scripted_observer() -> Observer<impl Chain, impl Wallets> {
    fixture().obs
}

/// The second agreement of [`probed_observer`].
fn second_agreement() -> (Agreement, String, [u8; 32]) {
    agreement_for([0x22; 32], 9)
}

/// A scripted observer whose daemon and wallet calls `probe` counts and
/// slows, holding two agreements with a candidate each, ids `11…` and
/// `22…`; [`probed_attests`] are their attest requests. No pre-scan runs
/// unless a test sets `prescan_every`. For the HTTP tests in `http.rs`;
/// build it on the thread that serves it.
pub(crate) fn probed_observer(probe: Arc<Probe>, recheck_seconds: u64) -> Observer<impl Chain, impl Wallets> {
    let mut f = fixture();
    f.ready(1);
    let (b, address, view_key) = second_agreement();
    assert!(matches!(f.obs.bootstrap(&bootstrap_body(&b, &address, &view_key, 100)), Reply::Ok(_)));
    assert!(matches!(f.obs.candidate(&id_hex(&b), &candidate_body(&TXID, 0)), Reply::Ok(_)));
    // Set up: from here on the calls are the test's.
    assert_eq!(f.obs.next_prescan().as_deref(), Some(id_hex(&b).as_str()));
    f.obs.prescan_every = Duration::from_secs(3600);
    f.obs.cfg.recheck_seconds = recheck_seconds;
    f.chain.0.borrow_mut().probe = Some(Arc::clone(&probe));
    f.wallet.0.borrow_mut().probe = Some(probe);
    f.obs
}

/// The two agreements' ids and attest bodies, each for output 1. The
/// second agreement's candidate is output 0, which its wallet does not
/// own: its attest scans the wallet, then is refused.
pub(crate) fn probed_attests() -> [(String, Vec<u8>); 2] {
    let (a, _, _) = agreement_for([0x11; 32], 7);
    let (b, _, _) = second_agreement();
    [a, b].map(|x| (id_hex(&x), attest_body(&statement_bytes(&x, 1, DEPOSIT))))
}

fn bootstrap_body(a: &Agreement, address: &str, view_key: &[u8; 32], restore: u64) -> Vec<u8> {
    json!({"agreement": a.to_json(), "recipient_address": address,
           "private_view_key": hex::encode(view_key), "restore_height": restore.to_string()})
    .to_string()
    .into_bytes()
}

fn candidate_body(txid: &[u8; 32], index: u32) -> Vec<u8> {
    json!({"txid": hex::encode(txid), "output_index": index.to_string()}).to_string().into_bytes()
}

fn statement_bytes(a: &Agreement, index: u32, height: u64) -> Vec<u8> {
    a.statement(TXID, index, height, block_hash(height)).encode().unwrap()
}

fn attest_body(bytes: &[u8]) -> Vec<u8> {
    json!({"statement": hex::encode(bytes)}).to_string().into_bytes()
}

fn id_hex(a: &Agreement) -> String {
    hex::encode(&a.agreement_id)
}

impl Fixture {
    fn bootstrap(&mut self) -> Reply {
        let body = bootstrap_body(&self.agreement, &self.address, &self.view_key, 100);
        self.obs.bootstrap(&body)
    }
    fn ready(&mut self, index: u32) {
        assert!(matches!(self.bootstrap(), Reply::Ok(_)));
        let id = id_hex(&self.agreement);
        assert!(matches!(self.obs.candidate(&id, &candidate_body(&TXID, index)), Reply::Ok(_)));
    }
    fn attest(&mut self) -> Reply {
        let id = id_hex(&self.agreement);
        self.obs.attest(&id, &attest_body(&statement_bytes(&self.agreement, 1, DEPOSIT)))
    }
}

fn reason(r: &Reply) -> &'static str {
    match r {
        Reply::Retryable { reason, .. } | Reply::Rejected { reason, .. } => reason,
        Reply::Signed { .. } => "signed",
        Reply::Ok(_) => "ok",
        Reply::BadRequest { .. } => "BadJson",
        Reply::NotFound { .. } => "UnknownAgreement",
    }
}

fn is_retryable(r: &Reply) -> bool {
    matches!(r, Reply::Retryable { .. })
}

// ----- tests ------------------------------------------------------------------

#[test]
fn exact_payment_is_signed_once() {
    let mut f = fixture();
    f.ready(1);
    let r = f.attest();
    let Reply::Signed { statement_hash, signature } = r else { panic!("{r:?}") };
    let expected = f.agreement.statement(TXID, 1, DEPOSIT, block_hash(DEPOSIT)).hash().unwrap();
    assert_eq!(statement_hash, expected);
    assert!(bip340::verify(&bip340::public_key(&[1u8; 32]).unwrap(), &statement_hash, &signature));
    // The same request returns the stored signature.
    assert_eq!(f.attest(), Reply::Signed { statement_hash, signature });
    let log = std::fs::read_to_string(f.dir.join("signatures.jsonl")).unwrap();
    assert_eq!(log.lines().count(), 1);
    let entry: Value = serde_json::from_str(log.lines().next().unwrap()).unwrap();
    assert_eq!(entry["output_key"], format!("3/{}", hex::encode(&KEY1)));
    let id = id_hex(&f.agreement);
    let Reply::Ok(v) = f.obs.get(&id) else { panic!() };
    assert_eq!(v["phase"], "signed");
    assert!(v.get("recipient_address").is_none());
    assert!(!v.to_string().contains(&hex::encode(&f.view_key)));
}

#[test]
fn depth_boundary() {
    let mut f = fixture();
    f.ready(1);
    f.chain.0.borrow_mut().height = DEPOSIT + 9;
    assert_eq!(reason(&f.attest()), "Shallow");
    f.chain.0.borrow_mut().height = DEPOSIT + 10;
    assert_eq!(reason(&f.attest()), "signed");
}

#[test]
fn transaction_states() {
    let mut f = fixture();
    f.ready(1);
    let saved = f.chain.0.borrow().txs.clone();
    f.chain.0.borrow_mut().txs.clear();
    assert_eq!(reason(&f.attest()), "TxNotFound");
    f.chain.0.borrow_mut().txs = saved.clone();
    {
        let mut c = f.chain.0.borrow_mut();
        let t = c.txs.get_mut(&TXID).unwrap();
        t.in_pool = true;
        t.block_height = None;
    }
    let r = f.attest();
    assert_eq!(reason(&r), "TxInPool");
    assert!(is_retryable(&r));
    // What monerod v0.18.5.5 actually reports: double_spend_seen only on a
    // pool entry (core_rpc_server.cpp), which is retryable TxInPool.
    {
        let mut c = f.chain.0.borrow_mut();
        let t = c.txs.get_mut(&TXID).unwrap();
        t.in_pool = true;
        t.block_height = None;
        t.double_spend_seen = true;
    }
    assert_eq!(reason(&f.attest()), "TxInPool");
    // Defensive: a daemon reporting a mined double spend is refused.
    f.chain.0.borrow_mut().txs = saved.clone();
    f.chain.0.borrow_mut().txs.get_mut(&TXID).unwrap().double_spend_seen = true;
    assert_eq!(reason(&f.attest()), "DoubleSpendSeen");
    f.chain.0.borrow_mut().txs = saved.clone();
    f.chain.0.borrow_mut().txs.get_mut(&TXID).unwrap().is_coinbase = true;
    assert_eq!(reason(&f.attest()), "Coinbase");
    f.chain.0.borrow_mut().txs = saved.clone();
    f.chain.0.borrow_mut().txs.get_mut(&TXID).unwrap().unlock_time = 5;
    assert_eq!(reason(&f.attest()), "NonZeroUnlockTime");
    f.chain.0.borrow_mut().txs = saved.clone();
    f.chain.0.borrow_mut().txs.get_mut(&TXID).unwrap().output_keys = vec![KEY1, KEY1];
    assert_eq!(reason(&f.attest()), "AmbiguousOutputs");
    f.chain.0.borrow_mut().txs = saved;
    assert_eq!(reason(&f.attest()), "signed");
}

#[test]
fn output_index_out_of_range() {
    let mut f = fixture();
    f.ready(2);
    let id = id_hex(&f.agreement);
    let r = f.obs.attest(&id, &attest_body(&statement_bytes(&f.agreement, 2, DEPOSIT)));
    assert_eq!(reason(&r), "OutputIndexOutOfRange");
}

#[test]
fn output_not_owned() {
    let mut f = fixture();
    f.ready(0);
    let id = id_hex(&f.agreement);
    let r = f.obs.attest(&id, &attest_body(&statement_bytes(&f.agreement, 0, DEPOSIT)));
    assert_eq!(reason(&r), "NotPaidToAgreement");
}

#[test]
fn subaddress_payment_is_refused() {
    let mut f = fixture();
    f.ready(1);
    f.wallet.0.borrow_mut().incoming[0].subaddr_minor = 3;
    assert_eq!(reason(&f.attest()), "NotPaidToAgreement");
}

#[test]
fn wrong_and_ambiguous_amounts() {
    let mut f = fixture();
    f.ready(1);
    for wrong in [AMOUNT - 1, AMOUNT + 1] {
        f.wallet.0.borrow_mut().incoming[0].amount = wrong;
        assert_eq!(reason(&f.attest()), "WrongAmount");
    }
    // Two outputs paying the exact amount.
    {
        let mut w = f.wallet.0.borrow_mut();
        w.incoming = vec![owned(KEY0, AMOUNT, 500), owned(KEY1, AMOUNT, 501)];
        w.transfers.insert(TXID, vec![transfer(2 * AMOUNT, vec![AMOUNT, AMOUNT])]);
    }
    assert_eq!(reason(&f.attest()), "AmbiguousOutputs");
    // Burning-bug guard: the transfer total differs from the owned outputs.
    {
        let mut w = f.wallet.0.borrow_mut();
        w.incoming = vec![owned(KEY1, AMOUNT, 501)];
        w.transfers.insert(TXID, vec![transfer(AMOUNT + 5, vec![AMOUNT, 5])]);
    }
    assert_eq!(reason(&f.attest()), "AmbiguousOutputs");
    // Two transfer entries (a second subaddress paid in the same transaction).
    {
        let mut w = f.wallet.0.borrow_mut();
        let mut sub = transfer(7, vec![7]);
        sub.subaddr_minor = 1;
        w.transfers.insert(TXID, vec![transfer(AMOUNT, vec![AMOUNT]), sub]);
    }
    assert_eq!(reason(&f.attest()), "AmbiguousOutputs");
    // Defensive: the same one-time key in another transaction (wallet2
    // normally keeps one entry per key; the one-time-key guard is the main
    // protection, see one_time_key_one_statement).
    {
        let mut w = f.wallet.0.borrow_mut();
        w.transfers.insert(TXID, vec![transfer(AMOUNT, vec![AMOUNT])]);
        let mut other = owned(KEY1, 1, 9);
        other.tx_hash = [0x99; 32];
        w.incoming.push(other);
    }
    assert_eq!(reason(&f.attest()), "AmbiguousOutputs");
}

#[test]
fn wallet_and_daemon_must_agree() {
    let mut f = fixture();
    f.ready(1);
    f.wallet.0.borrow_mut().height = DEPOSIT;
    assert_eq!(reason(&f.attest()), "WalletSyncing");
    f.wallet.0.borrow_mut().height = 201;
    f.wallet.0.borrow_mut().incoming[0].global_index = 77;
    let r = f.attest();
    assert_eq!(reason(&r), "WalletDaemonMismatch");
    assert!(is_retryable(&r));
    f.wallet.0.borrow_mut().incoming[0].global_index = 501;
    f.wallet.0.borrow_mut().incoming[0].unlocked = false;
    let r = f.attest();
    assert_eq!(reason(&r), "OutputLocked");
    assert!(is_retryable(&r));
}

#[test]
fn the_open_wallet_must_be_the_agreements() {
    let mut f = fixture();
    f.ready(1);
    let (_, other_address, _) = agreement_for([0x44; 32], 44);
    f.wallet.0.borrow_mut().address = Some(other_address);
    let r = f.attest();
    assert_eq!(reason(&r), "WalletUnavailable");
    assert!(is_retryable(&r));
    f.wallet.0.borrow_mut().address = None;
    assert_eq!(reason(&f.attest()), "signed");
}

#[test]
fn reorg_while_checking() {
    let mut f = fixture();
    f.ready(1);
    // The block at the deposit height no longer contains the transaction.
    f.chain.0.borrow_mut().blocks.get_mut(&DEPOSIT).unwrap().1.clear();
    assert_eq!(reason(&f.attest()), "DepositBlockMismatch");
    f.chain.0.borrow_mut().blocks.get_mut(&DEPOSIT).unwrap().1.push(TXID);
    // The hash changes after the wallet reads (step 8), then just before
    // signing (step 14).
    for after in [1, 2] {
        {
            let mut c = f.chain.0.borrow_mut();
            c.reads.clear();
            c.reorg_after_reads = Some((DEPOSIT, after, [0xee; 32]));
        }
        let r = f.attest();
        assert_eq!(reason(&r), "DepositBlockMismatch", "after {after} reads");
        assert!(is_retryable(&r));
    }
    f.chain.0.borrow_mut().reorg_after_reads = None;
    assert_eq!(reason(&f.attest()), "signed");
}

#[test]
fn coordinator_statement_must_match() {
    let mut f = fixture();
    f.ready(1);
    let id = id_hex(&f.agreement);
    let mut wrong = f.agreement.clone();
    wrong.amount_atomic = AMOUNT + 1;
    let r = f.obs.attest(&id, &attest_body(&statement_bytes(&wrong, 1, DEPOSIT)));
    assert_eq!(reason(&r), "StatementMismatch");
    let Reply::Rejected { detail, .. } = r else { panic!() };
    assert_eq!(detail, "fields that differ: amount_atomic");
    // A different view of the deposit block is a reorg or a lagging node.
    let stale = f.agreement.statement(TXID, 1, DEPOSIT, [0x01; 32]).encode().unwrap();
    let r = f.obs.attest(&id, &attest_body(&stale));
    assert_eq!(reason(&r), "DepositViewMismatch");
    assert!(is_retryable(&r));
    let r = f.obs.attest(&id, br#"{"statement":"00"}"#);
    assert_eq!(reason(&r), "StatementMismatch");
    let r = f.obs.attest(&id, br#"{"statement":"0g"}"#);
    assert_eq!(reason(&r), "BadJson");
    // Nothing was signed by any of these.
    assert!(!f.dir.join("signatures.jsonl").exists());
}

#[test]
fn equivocation_guard_survives_restart() {
    let mut f = fixture();
    f.ready(1);
    let Reply::Signed { statement_hash, signature } = f.attest() else { panic!() };
    let id = id_hex(&f.agreement);
    assert_eq!(reason(&f.obs.candidate(&id, &candidate_body(&TXID, 0))), "CandidateLocked");
    let other = f.agreement.statement(TXID, 1, DEPOSIT, [0x02; 32]).encode().unwrap();
    assert_eq!(reason(&f.obs.attest(&id, &attest_body(&other))), "Equivocation");
    drop(f.obs);
    let mut obs = observer_in(&f.dir, &f.chain, &f.cross, &f.wallet);
    assert_eq!(reason(&obs.attest(&id, &attest_body(&other))), "Equivocation");
    assert_eq!(reason(&obs.candidate(&id, &candidate_body(&TXID, 0))), "CandidateLocked");
    let same = statement_bytes(&f.agreement, 1, DEPOSIT);
    assert_eq!(obs.attest(&id, &attest_body(&same)), Reply::Signed { statement_hash, signature });
}

#[test]
fn guard_is_rebuilt_from_the_signature_log() {
    let mut f = fixture();
    f.ready(1);
    assert_eq!(reason(&f.attest()), "signed");
    drop(f.obs);
    let path = f.dir.join("state.json");
    let mut state: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    state["guard_agreements"] = json!({});
    state["guard_outputs"] = json!({});
    state["guard_keys"] = json!({});
    state["agreements"][id_hex(&f.agreement)]["signed"] = Value::Null;
    std::fs::write(&path, serde_json::to_vec(&state).unwrap()).unwrap();
    let mut obs = observer_in(&f.dir, &f.chain, &f.cross, &f.wallet);
    assert_eq!(obs.store.state.guard_keys.len(), 1);
    let other = f.agreement.statement(TXID, 1, DEPOSIT, [0x02; 32]).encode().unwrap();
    assert_eq!(reason(&obs.attest(&id_hex(&f.agreement), &attest_body(&other))), "Equivocation");
}

#[test]
fn torn_and_corrupt_signature_logs() {
    use std::io::Write;
    let mut f = fixture();
    f.ready(1);
    assert_eq!(reason(&f.attest()), "signed");
    drop(f.obs);
    let log = f.dir.join("signatures.jsonl");
    let good = std::fs::read(&log).unwrap();
    std::fs::OpenOptions::new().append(true).open(&log).unwrap().write_all(br#"{"observer_id":"observer-1","agr"#).unwrap();
    let obs = observer_in(&f.dir, &f.chain, &f.cross, &f.wallet);
    assert_eq!(std::fs::read(&log).unwrap(), good, "the torn final line is dropped");
    drop(obs);
    let mut corrupt = b"{not json}\n".to_vec();
    corrupt.extend_from_slice(&good);
    std::fs::write(&log, &corrupt).unwrap();
    assert!(Store::open(&f.dir, "observer-1").is_err(), "a corrupt complete line stops the observer");
}

#[test]
fn reserved_but_unsigned_is_signed_after_rechecking() {
    let mut f = fixture();
    f.ready(1);
    let hash = hex::encode(&f.agreement.statement(TXID, 1, DEPOSIT, block_hash(DEPOSIT)).hash().unwrap());
    let id = id_hex(&f.agreement);
    f.obs.store.state.guard_agreements.insert(id.clone(), hash);
    f.chain.0.borrow_mut().height = DEPOSIT + 5;
    assert_eq!(reason(&f.attest()), "Shallow");
    f.chain.0.borrow_mut().height = 200;
    assert_eq!(reason(&f.attest()), "signed");
}

#[test]
fn one_output_one_statement_across_agreements() {
    let mut f = fixture();
    f.ready(1);
    assert_eq!(reason(&f.attest()), "signed");
    let (b, b_address, b_view) = agreement_for([0x22; 32], 9);
    assert!(matches!(f.obs.bootstrap(&bootstrap_body(&b, &b_address, &b_view, 100)), Reply::Ok(_)));
    let b_id = id_hex(&b);
    assert!(matches!(f.obs.candidate(&b_id, &candidate_body(&TXID, 1)), Reply::Ok(_)));
    let r = f.obs.attest(&b_id, &attest_body(&statement_bytes(&b, 1, DEPOSIT)));
    assert_eq!(reason(&r), "Equivocation");
}

#[test]
fn one_time_key_one_statement() {
    // A second transaction reuses the signed output's one-time key (the
    // payer reused its transaction key). Only one of the two can ever be
    // spent, so the observer refuses to back the second, even for an
    // agreement whose wallet never saw the first.
    let mut f = fixture();
    f.ready(1);
    assert_eq!(reason(&f.attest()), "signed");
    let tx2 = [0x7b; 32];
    {
        let mut c = f.chain.0.borrow_mut();
        c.blocks.get_mut(&160).unwrap().1.push(tx2);
        c.txs.insert(
            tx2,
            TxInfo {
                in_pool: false,
                double_spend_seen: false,
                block_height: Some(160),
                output_indices: vec![600, 601],
                unlock_time: 0,
                is_coinbase: false,
                output_keys: vec![KEY1, [0x12; 32]],
            },
        );
        c.amounts.insert(tx2, amount_data(vec![KEY1, [0x12; 32]], &[(0, 9, AMOUNT)]));
    }
    let (b, b_address, b_view) = agreement_for([0x22; 32], 9);
    assert!(matches!(f.obs.bootstrap(&bootstrap_body(&b, &b_address, &b_view, 155)), Reply::Ok(_)));
    let b_id = id_hex(&b);
    assert!(matches!(f.obs.candidate(&b_id, &candidate_body(&tx2, 0)), Reply::Ok(_)));
    {
        let mut w = f.wallet.0.borrow_mut();
        let mut o = owned(KEY1, AMOUNT, 600);
        o.tx_hash = tx2;
        o.block_height = 160;
        w.incoming = vec![o];
        let mut t = transfer(AMOUNT, vec![AMOUNT]);
        t.height = 160;
        w.transfers.insert(tx2, vec![t]);
    }
    let st = b.statement(tx2, 0, 160, block_hash(160)).encode().unwrap();
    let r = f.obs.attest(&b_id, &attest_body(&st));
    assert_eq!(reason(&r), "Equivocation");
    let Reply::Rejected { detail, .. } = r else { panic!() };
    assert!(detail.contains("one-time output key"), "{detail}");
}

#[test]
fn bootstrap_checks() {
    let mut f = fixture();
    let a = f.agreement.clone();
    let (addr, vk) = (f.address.clone(), f.view_key);
    let mut try_with = |a: &Agreement, addr: &str, vk: &[u8; 32], restore: u64| reason(&f.obs.bootstrap(&bootstrap_body(a, addr, vk, restore)));

    let mut wrong_vk = vk;
    wrong_vk[0] ^= 1;
    assert_eq!(try_with(&a, &addr, &wrong_vk, 100), "ViewKeyMismatch");
    let mut c = a.clone();
    c.recipient_commitment[0] ^= 1;
    assert_eq!(try_with(&c, &addr, &vk, 100), "CommitmentMismatch");
    let stagenet = keys_from_spend(Network::Stagenet, Scalar::from(7u64).to_bytes()).unwrap().address.to_base58();
    assert_eq!(try_with(&a, &stagenet, &vk, 100), "BadAddress");
    let mut c = a.clone();
    c.observer_set_id = [0; 32];
    assert_eq!(try_with(&c, &addr, &vk, 100), "WrongObserverSet");
    let mut c = a.clone();
    c.confirmations_required = 9;
    assert_eq!(try_with(&c, &addr, &vk, 100), "ConfirmationsBelowPolicy");
    let mut c = a.clone();
    c.amount_atomic = 10 * AMOUNT + 1;
    assert_eq!(try_with(&c, &addr, &vk, 100), "AmountAboveLimit");
    let mut c = a.clone();
    c.not_after_lez_height = 1_000_001;
    assert_eq!(try_with(&c, &addr, &vk, 100), "ExpiryBeyondLimit");
    let mut c = a.clone();
    c.app_id = "other-app".into();
    assert_eq!(try_with(&c, &addr, &vk, 100), "WrongAppId");
    let mut c = a.clone();
    c.app_id = "Bad App".into();
    assert_eq!(try_with(&c, &addr, &vk, 100), "BadAppIdChars");
    let mut c = a.clone();
    c.xmr_network = Network::Stagenet;
    assert_eq!(try_with(&c, &addr, &vk, 100), "PolicyNetwork");
    let mut c = a.clone();
    c.xmr_chain_id = [0; 32];
    assert_eq!(try_with(&c, &addr, &vk, 100), "PolicyChainId");
    assert_eq!(try_with(&a, &addr, &vk, 201), "DaemonBehind");
    // 200 - 21,600 saturates at 0, so use a small span to see the lower bound.
    f.obs.cfg.restore_span_blocks = 50;
    let mut try_with = |a: &Agreement, addr: &str, vk: &[u8; 32], restore: u64| reason(&f.obs.bootstrap(&bootstrap_body(a, addr, vk, restore)));
    assert_eq!(try_with(&a, &addr, &vk, 149), "RestoreHeightOutOfRange");
    assert_eq!(try_with(&a, &addr, &vk, 150), "ok");
    assert_eq!(try_with(&a, &addr, &vk, 150), "ok", "identical re-send");
    assert_eq!(try_with(&a, &addr, &vk, 151), "AgreementConflict");
    // A second agreement may not reuse the address.
    let mut c = a.clone();
    c.agreement_id = [0x33; 32];
    c.recipient_commitment = recipient_commitment(&c.agreement_id, &Address::parse(&addr, Network::Regtest).unwrap());
    assert_eq!(try_with(&c, &addr, &vk, 150), "AddressReused");
}

#[test]
fn spend_key_material_is_refused() {
    // An address whose view public key equals its spend public key: its view
    // key is its spend key, which observers must never hold.
    let mut f = fixture();
    let a_secret = Scalar::from(5u64).to_bytes();
    let a_pub = xmr_monero::keys::public_key(&a_secret).unwrap();
    let address = Address { network: Network::Regtest, spend_public_key: a_pub, view_public_key: a_pub };
    let mut a = f.agreement.clone();
    a.recipient_commitment = recipient_commitment(&a.agreement_id, &address);
    let r = f.obs.bootstrap(&bootstrap_body(&a, &address.to_base58(), &a_secret, 150));
    assert_eq!(reason(&r), "SpendKeyMaterial");
}

#[test]
fn open_agreements_are_bounded() {
    let mut f = fixture();
    for i in 0..MAX_OPEN_AGREEMENTS as u64 {
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&(i + 1000).to_le_bytes());
        let (a, addr, vk) = agreement_for(id, 1000 + i);
        assert_eq!(reason(&f.obs.bootstrap(&bootstrap_body(&a, &addr, &vk, 150))), "ok");
    }
    let (a, addr, vk) = agreement_for([0x55; 32], 5555);
    assert_eq!(reason(&f.obs.bootstrap(&bootstrap_body(&a, &addr, &vk, 150))), "TooManyAgreements");
    let first = {
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&1000u64.to_le_bytes());
        hex::encode(&id)
    };
    assert_eq!(reason(&f.obs.close(&first)), "ok");
    assert_eq!(reason(&f.obs.bootstrap(&bootstrap_body(&a, &addr, &vk, 150))), "ok");
}

#[test]
fn bootstrap_json_rules() {
    let mut f = fixture();
    let good: Value = serde_json::from_slice(&bootstrap_body(&f.agreement, &f.address, &f.view_key, 100)).unwrap();
    let mut cases = Vec::new();
    let mut v = good.clone();
    v["agreement"]["amount_atomic"] = json!(1000000);
    cases.push(v.to_string());
    let mut v = good.clone();
    v["agreement"]["amount_atomic"] = json!("01000000");
    cases.push(v.to_string());
    let mut v = good.clone();
    v["spend_key"] = json!("00".repeat(32));
    cases.push(v.to_string());
    let mut v = good.clone();
    v.as_object_mut().unwrap().remove("restore_height");
    cases.push(v.to_string());
    let mut v = good.clone();
    v["private_view_key"] = json!(hex::encode(&f.view_key).to_uppercase());
    cases.push(v.to_string());
    let mut v = good.clone();
    v["agreement"]["protocol_version"] = json!("xmr-lez-attestation-pilot/0.2");
    cases.push(v.to_string());
    let s = good.to_string();
    cases.push(s.replacen("\"restore_height\"", "\"restore_height\":\"1\",\"restore_height\"", 1));
    for c in cases {
        assert_eq!(reason(&f.obs.bootstrap(c.as_bytes())), "BadJson", "{c}");
    }
    assert!(f.wallet.0.borrow().created.is_empty());
}

#[test]
fn daemon_health_failures() {
    let mut f = fixture();
    f.ready(1);
    let base = f.chain.0.borrow().clone();
    let cases: Vec<(Box<dyn Fn(&mut ChainState)>, &str, bool)> = vec![
        (Box::new(|c| c.nettype = "stagenet".into()), "WrongNetwork", false),
        (Box::new(|c| c.nettype = "mainnet".into()), "WrongNetwork", false),
        (Box::new(|c| c.genesis = [9; 32]), "WrongChain", false),
        (Box::new(|c| c.synchronized = false), "DaemonNotSynced", true),
        // A resyncing daemon reports an old hard fork: not synced comes first.
        (Box::new(|c| {
            c.synchronized = false;
            c.hard_fork = 15
        }), "DaemonNotSynced", true),
        (Box::new(|c| c.hard_fork = 17), "UnsupportedHardFork", false),
        (Box::new(|c| c.down = true), "DaemonUnreachable", true),
        (Box::new(|c| c.untrusted = true), "DaemonUntrusted", true),
    ];
    for (change, want, retryable) in cases {
        *f.chain.0.borrow_mut() = base.clone();
        change(&mut f.chain.0.borrow_mut());
        let r = f.attest();
        assert_eq!(reason(&r), want);
        assert_eq!(is_retryable(&r), retryable, "{want}");
    }
    *f.chain.0.borrow_mut() = base;
    f.obs.cfg.max_tip_age_seconds = 60;
    f.obs.clock = || 1_000_061;
    assert_eq!(reason(&f.attest()), "StaleTip");
    f.obs.clock = || 1_000_060;
    assert_eq!(reason(&f.attest()), "signed");
}

#[test]
fn cross_check_daemon() {
    let mut f = fixture_with(true);
    f.ready(1);
    let cross = f.cross.clone().unwrap();
    let base = cross.0.borrow().clone();
    cross.0.borrow_mut().blocks.get_mut(&DEPOSIT).unwrap().0 = [0xcc; 32];
    assert_eq!(reason(&f.attest()), "DaemonDisagreement");
    *cross.0.borrow_mut() = base.clone();
    cross.0.borrow_mut().txs.clear();
    assert_eq!(reason(&f.attest()), "DaemonDisagreement");
    *cross.0.borrow_mut() = base.clone();
    cross.0.borrow_mut().height = DEPOSIT + 5;
    assert_eq!(reason(&f.attest()), "DaemonDisagreement");
    *cross.0.borrow_mut() = base.clone();
    cross.0.borrow_mut().down = true;
    let r = f.attest();
    assert_eq!(reason(&r), "CrossCheckUnavailable");
    assert!(is_retryable(&r));
    *cross.0.borrow_mut() = base.clone();
    cross.0.borrow_mut().nettype = "stagenet".into();
    assert_eq!(reason(&f.attest()), "CrossCheckUnavailable");
    assert_eq!(reason(&f.obs.health()), "CrossCheckUnavailable", "health probes the cross-check daemon too");
    *cross.0.borrow_mut() = base.clone();
    cross.0.borrow_mut().synchronized = false;
    assert_eq!(reason(&f.attest()), "CrossCheckUnavailable");
    *cross.0.borrow_mut() = base;
    let Reply::Ok(h) = f.obs.health() else { panic!() };
    assert_eq!(h["cross_check_daemon"]["height"], "200");
    assert_eq!(reason(&f.attest()), "signed");
}

/// QA1's finding (design 7.1 D25): the main node decides what the wallet
/// sees, so a lying main node can show the wallet AMOUNT where the payer
/// paid 1. The observer decodes the amount from the cross-check daemon's
/// copy of the transaction and refuses, retryably, until they agree.
#[test]
fn the_amount_is_decoded_from_the_cross_check_daemons_copy() {
    let mut f = fixture_with(true);
    f.ready(1);
    let cross = f.cross.clone().unwrap();
    let base = cross.0.borrow().clone();
    let id = id_hex(&f.agreement);
    let detail = |r: &Reply| match r {
        Reply::Retryable { detail, .. } => detail.clone(),
        other => panic!("{other:?}"),
    };

    // The payer paid 1 atomic unit; the wallet (main node) says AMOUNT.
    cross.0.borrow_mut().amounts.insert(TXID, amount_data(vec![KEY0, KEY1], &[(1, 7, 1)]));
    let r = f.attest();
    assert_eq!(reason(&r), "AmountDisagreement");
    let d = detail(&r);
    assert!(d.contains("cross-check daemon") && d.contains("pays 1 atomic units") && d.contains(&AMOUNT.to_string()), "{d}");
    assert!(!d.contains(&hex::encode(&f.view_key)));
    assert!(f.obs.store.state.agreements[&id].signed.is_none());
    assert!(f.obs.store.state.guard_agreements.is_empty(), "nothing reserved");

    // A copy whose commitment does not open with the agreement's key.
    *cross.0.borrow_mut() = base.clone();
    cross.0.borrow_mut().amounts.get_mut(&TXID).unwrap().commitments[1][0] ^= 1;
    let r = f.attest();
    assert_eq!(reason(&r), "AmountDisagreement");
    assert!(detail(&r).contains("opens the output's commitment"), "{}", detail(&r));
    // Paid to someone else's key; other output keys; a RingCT type it
    // does not decode; no amount data.
    for change in [
        (|a: &mut TxAmounts| *a = amount_data(vec![KEY0, KEY1], &[(1, 9, AMOUNT)])) as fn(&mut TxAmounts),
        |a| a.output_keys[0] = [0x66; 32],
        |a| a.rct_type = 3,
    ] {
        *cross.0.borrow_mut() = base.clone();
        change(cross.0.borrow_mut().amounts.get_mut(&TXID).unwrap());
        let r = f.attest();
        assert_eq!(reason(&r), "AmountDisagreement", "{r:?}");
        assert!(is_retryable(&r));
    }
    *cross.0.borrow_mut() = base.clone();
    cross.0.borrow_mut().amounts.clear();
    assert_eq!(reason(&f.attest()), "AmountDisagreement");
    // The read fails: the cross-check daemon cannot answer.
    *cross.0.borrow_mut() = base.clone();
    cross.0.borrow_mut().amounts_down = true;
    assert_eq!(reason(&f.attest()), "CrossCheckUnavailable");

    // Only the cross-check daemon's copy is read: the main node's own
    // amount data is never asked for.
    *cross.0.borrow_mut() = base;
    f.chain.0.borrow_mut().amounts.clear();
    f.chain.0.borrow_mut().amounts_down = true;
    assert_eq!(reason(&f.attest()), "signed");
    assert_eq!(f.chain.0.borrow().amount_reads, 0);
    assert!(cross.0.borrow().amount_reads >= 1);
}

/// Without a cross-check daemon (dev) the observer's own daemon's copy is
/// decoded: no security there, but the dev e2e runs the decoding on real
/// regtest transactions.
#[test]
fn without_a_cross_check_daemon_the_daemons_copy_is_decoded() {
    let mut f = fixture();
    f.ready(1);
    let base = f.chain.0.borrow().clone();
    f.chain.0.borrow_mut().amounts.insert(TXID, amount_data(vec![KEY0, KEY1], &[(1, 7, AMOUNT + 1)]));
    let r = f.attest();
    assert_eq!(reason(&r), "AmountDisagreement");
    let Reply::Retryable { detail, .. } = r else { panic!() };
    assert!(detail.starts_with("the daemon's copy"), "{detail}");
    *f.chain.0.borrow_mut() = base.clone();
    f.chain.0.borrow_mut().amounts_down = true;
    assert_eq!(reason(&f.attest()), "DaemonUnreachable");
    *f.chain.0.borrow_mut() = base;
    assert_eq!(reason(&f.attest()), "signed");
    assert_eq!(f.chain.0.borrow().amount_reads, 1);
}

#[test]
fn the_amount_reader_takes_the_daemon_rules() {
    // An https daemon without a pin or root set is refused when the
    // observer starts, as `main.rs` refuses it for the daemon client.
    for cross in [false, true] {
        let dir = temp_dir();
        let mut cfg = config(cross);
        let bad = DaemonEndpoint { url: "https://node.example:38089".into(), tls_pin: None };
        if cross {
            cfg.cross_check_daemon = Some(bad);
        } else {
            cfg.daemon = bad;
        }
        let chain = MockChain(Rc::new(RefCell::new(chain_state())));
        let cross_box: Option<Box<dyn Chain>> = cross.then(|| Box::new(chain.clone()) as Box<dyn Chain>);
        let wallet = MockWallets(Rc::new(RefCell::new(wallet_state())), Rc::new(RefCell::new(None)));
        let store = Store::open(&dir, "observer-1").unwrap();
        let r = Observer::new(cfg, chain, cross_box, wallet, store, Zeroizing::new([1u8; 32]));
        assert!(matches!(&r, Err(e) if e.starts_with("amount reader")), "{}", r.err().unwrap_or_default());
    }
}

#[test]
fn reorg_after_signing_is_flagged() {
    let mut f = fixture();
    f.ready(1);
    let Reply::Signed { .. } = f.attest() else { panic!() };
    let id = id_hex(&f.agreement);
    // Still the same deposit: nothing to flag.
    let Reply::Ok(v) = f.obs.get(&id) else { panic!() };
    assert_eq!(v["phase"], "signed");
    // A longer branch replaces the deposit block.
    f.chain.0.borrow_mut().blocks.get_mut(&DEPOSIT).unwrap().0 = [0xdd; 32];
    let Reply::Ok(v) = f.obs.get(&id) else { panic!() };
    assert_eq!(v["phase"], "suspect_reorg");
    assert!(v["suspect_reorg"]["detail"].as_str().unwrap().contains("block at the deposit height"));
    let Reply::Ok(h) = f.obs.health() else { panic!() };
    assert_eq!(h["suspect_reorg"], json!([id]));
    // Never signs anything else for it, and it survives a restart.
    let other = f.agreement.statement(TXID, 1, DEPOSIT, [0xdd; 32]).encode().unwrap();
    assert_eq!(reason(&f.obs.attest(&id, &attest_body(&other))), "Equivocation");
    drop(f.obs);
    let mut obs = observer_in(&f.dir, &f.chain, &f.cross, &f.wallet);
    let Reply::Ok(v) = obs.get(&id) else { panic!() };
    assert_eq!(v["phase"], "suspect_reorg");
}

#[test]
fn transaction_back_in_pool_after_signing_is_flagged() {
    let mut f = fixture();
    f.ready(1);
    let Reply::Signed { .. } = f.attest() else { panic!() };
    {
        let mut c = f.chain.0.borrow_mut();
        let t = c.txs.get_mut(&TXID).unwrap();
        t.in_pool = true;
        t.block_height = None;
    }
    f.obs.recheck(None);
    assert!(f.obs.store.state.agreements[&id_hex(&f.agreement)].suspect_reorg.is_some());
}

#[test]
fn closing_deletes_secrets_and_keeps_the_guard() {
    let mut f = fixture();
    f.ready(1);
    assert_eq!(reason(&f.attest()), "signed");
    let id = id_hex(&f.agreement);
    let secrets = f.dir.join("secrets").join("agreements").join(format!("{id}.json"));
    assert!(secrets.exists());
    let Reply::Ok(v) = f.obs.close(&id) else { panic!() };
    assert_eq!(v["phase"], "closed");
    assert!(!secrets.exists());
    assert_eq!(f.wallet.0.borrow().removed.len(), 1);
    assert_eq!(reason(&f.attest()), "signed", "the stored signature is still returned");
    let other = f.agreement.statement(TXID, 1, DEPOSIT, [0x02; 32]).encode().unwrap();
    assert_eq!(reason(&f.obs.attest(&id, &attest_body(&other))), "Equivocation");
    assert_eq!(reason(&f.obs.candidate(&id, &candidate_body(&TXID, 0))), "AgreementClosed");
    assert_eq!(reason(&f.bootstrap()), "AgreementClosed");
}

#[test]
fn restore_height_above_deposit() {
    let mut f = fixture();
    let body = bootstrap_body(&f.agreement, &f.address, &f.view_key, DEPOSIT + 1);
    assert!(matches!(f.obs.bootstrap(&body), Reply::Ok(_)));
    let id = id_hex(&f.agreement);
    assert!(matches!(f.obs.candidate(&id, &candidate_body(&TXID, 1)), Reply::Ok(_)));
    assert_eq!(reason(&f.attest()), "RestoreHeightAboveDeposit");
}

#[test]
fn unknown_agreement_and_missing_candidate() {
    let mut f = fixture();
    let id = id_hex(&f.agreement);
    assert_eq!(reason(&f.obs.attest(&id, br#"{"statement":"00"}"#)), "UnknownAgreement");
    assert!(matches!(f.bootstrap(), Reply::Ok(_)));
    assert_eq!(reason(&f.attest()), "NoCandidate");
}

#[test]
fn secrets_files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let mut f = fixture();
    f.ready(1);
    assert_eq!(reason(&f.attest()), "signed");
    for p in [
        f.dir.join("state.json"),
        f.dir.join("signatures.jsonl"),
        f.dir.join("secrets").join("agreements").join(format!("{}.json", id_hex(&f.agreement))),
    ] {
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{}", p.display());
    }
    let state = std::fs::read_to_string(f.dir.join("state.json")).unwrap();
    assert!(!state.contains(&hex::encode(&f.view_key)));
}

#[test]
fn reorg_during_the_wallet_reads_stays_retryable() {
    // The block at the deposit height changes after step 5 and changes back
    // before step 14, and the wallet has followed the other branch: step 8
    // must turn this into a retryable reply, never NotPaidToAgreement.
    let mut f = fixture();
    f.ready(1);
    {
        let mut c = f.chain.0.borrow_mut();
        c.reorg_window = Some((DEPOSIT, 2, 2, [0xee; 32]));
    }
    {
        let mut w = f.wallet.0.borrow_mut();
        w.incoming.clear();
        w.transfers.clear();
    }
    let r = f.attest();
    assert_eq!(reason(&r), "DepositBlockMismatch");
    assert!(is_retryable(&r));
}

#[test]
fn transaction_back_in_the_pool_between_reads() {
    let mut f = fixture();
    f.ready(1);
    f.chain.0.borrow_mut().tx_pool_from_read = Some(2);
    let r = f.attest();
    assert_eq!(reason(&r), "DepositBlockMismatch");
    assert!(is_retryable(&r));
}

#[test]
fn the_open_wallet_changes_while_reading() {
    let mut f = fixture();
    f.ready(1);
    let (_, other_address, _) = agreement_for([0x44; 32], 44);
    f.wallet.0.borrow_mut().address_from_call = Some((2, other_address));
    let r = f.attest();
    assert_eq!(reason(&r), "WalletUnavailable");
    let Reply::Retryable { detail, .. } = r else { panic!() };
    assert!(detail.contains("changed while reading"), "{detail}");
}

#[test]
fn a_storage_failure_blocks_signing() {
    use std::os::unix::fs::PermissionsExt;
    let mut f = fixture();
    f.ready(1);
    std::fs::set_permissions(&f.dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    let r = f.attest();
    std::fs::set_permissions(&f.dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(reason(&r), "StorageError");
    assert!(is_retryable(&r));
    assert!(!f.dir.join("signatures.jsonl").exists(), "nothing was signed");
    assert_eq!(reason(&f.attest()), "signed");
}

#[test]
fn a_malformed_daemon_reply_is_retryable() {
    let mut f = fixture();
    f.ready(1);
    f.chain.0.borrow_mut().malformed = true;
    let r = f.attest();
    assert_eq!(reason(&r), "DaemonError");
    assert!(is_retryable(&r));
}

#[test]
fn an_implausible_depth_is_never_deep() {
    let mut f = fixture_with(true);
    f.ready(1);
    // A depth that would overflow, or that exceeds the tip, on either daemon.
    for depth in [u64::MAX, u64::MAX - 1, 200] {
        f.chain.0.borrow_mut().depth_override = Some((DEPOSIT, depth));
        let r = f.attest();
        assert_eq!(reason(&r), "DaemonError", "depth {depth}");
    }
    f.chain.0.borrow_mut().depth_override = None;
    let cross = f.cross.clone().unwrap();
    cross.0.borrow_mut().depth_override = Some((DEPOSIT, u64::MAX));
    assert_eq!(reason(&f.attest()), "CrossCheckUnavailable");
    cross.0.borrow_mut().depth_override = None;
    // A one-block-deep deposit with a huge reported depth is not signed.
    f.chain.0.borrow_mut().height = DEPOSIT + 1;
    f.chain.0.borrow_mut().depth_override = Some((DEPOSIT, u64::MAX - 1));
    assert_ne!(reason(&f.attest()), "signed");
}

#[test]
fn closed_agreements_are_still_rechecked() {
    let mut f = fixture();
    f.ready(1);
    assert_eq!(reason(&f.attest()), "signed");
    let id = id_hex(&f.agreement);
    assert_eq!(reason(&f.obs.close(&id)), "ok");
    f.chain.0.borrow_mut().blocks.get_mut(&DEPOSIT).unwrap().0 = [0xdd; 32];
    f.obs.recheck(None);
    assert!(f.obs.store.state.agreements[&id].suspect_reorg.is_some());
    let Reply::Ok(h) = f.obs.health() else { panic!() };
    assert_eq!(h["suspect_reorg"], json!([id]));
}

#[test]
fn the_recheck_judges_the_transaction_without_the_header() {
    // A heavier, shorter branch: the tip drops below the deposit height, so
    // the header read fails, and the payment is back in the pool.
    let mut f = fixture();
    f.ready(1);
    assert_eq!(reason(&f.attest()), "signed");
    {
        let mut c = f.chain.0.borrow_mut();
        c.height = DEPOSIT - 3;
        let t = c.txs.get_mut(&TXID).unwrap();
        t.in_pool = true;
        t.block_height = None;
    }
    f.obs.recheck(None);
    let rec = &f.obs.store.state.agreements[&id_hex(&f.agreement)];
    assert!(rec.suspect_reorg.as_ref().is_some_and(|s| s.detail.contains("back in the pool")));
}

#[test]
fn a_suspect_agreement_no_longer_hands_out_its_signature() {
    let mut f = fixture();
    f.ready(1);
    assert_eq!(reason(&f.attest()), "signed");
    f.chain.0.borrow_mut().blocks.get_mut(&DEPOSIT).unwrap().0 = [0xdd; 32];
    f.obs.recheck(None);
    assert_eq!(reason(&f.attest()), "SuspectReorg");
}

#[test]
fn a_log_line_without_its_newline_is_repaired() {
    let mut f = fixture();
    f.ready(1);
    assert_eq!(reason(&f.attest()), "signed");
    drop(f.obs);
    let log = f.dir.join("signatures.jsonl");
    let mut bytes = std::fs::read(&log).unwrap();
    assert_eq!(bytes.pop(), Some(b'\n'));
    std::fs::write(&log, &bytes).unwrap();
    // The record parses, so it is kept, and its newline is restored.
    let mut obs = observer_in(&f.dir, &f.chain, &f.cross, &f.wallet);
    assert!(std::fs::read(&log).unwrap().ends_with(b"\n"));
    assert_eq!(obs.store.state.guard_agreements.len(), 1);
    // A second signature, then a restart: both records are read.
    let (b, b_address, b_view) = agreement_for([0x22; 32], 9);
    assert!(matches!(obs.bootstrap(&bootstrap_body(&b, &b_address, &b_view, 100)), Reply::Ok(_)));
    let tx2 = [0x7b; 32];
    {
        let mut c = f.chain.0.borrow_mut();
        c.blocks.get_mut(&160).unwrap().1.push(tx2);
        c.txs.insert(tx2, TxInfo { in_pool: false, double_spend_seen: false, block_height: Some(160),
                                   output_indices: vec![700, 701], unlock_time: 0, is_coinbase: false,
                                   output_keys: vec![[0x31; 32], [0x32; 32]] });
        c.amounts.insert(tx2, amount_data(vec![[0x31; 32], [0x32; 32]], &[(1, 9, AMOUNT)]));
        let mut w = f.wallet.0.borrow_mut();
        let mut o = owned([0x32; 32], AMOUNT, 701);
        o.tx_hash = tx2;
        o.block_height = 160;
        w.incoming.push(o);
        let mut t = transfer(AMOUNT, vec![AMOUNT]);
        t.height = 160;
        w.transfers.insert(tx2, vec![t]);
    }
    let b_id = id_hex(&b);
    assert!(matches!(obs.candidate(&b_id, &candidate_body(&tx2, 1)), Reply::Ok(_)));
    let st = b.statement(tx2, 1, 160, block_hash(160)).encode().unwrap();
    assert_eq!(reason(&obs.attest(&b_id, &attest_body(&st))), "signed");
    drop(obs);
    let obs = observer_in(&f.dir, &f.chain, &f.cross, &f.wallet);
    assert_eq!(obs.store.state.guard_agreements.len(), 2);
    assert_eq!(std::fs::read_to_string(&log).unwrap().lines().count(), 2);
}

#[test]
fn an_append_starts_on_a_new_line() {
    use crate::store::SignatureLogEntry;
    let dir = temp_dir();
    let store = Store::open(&dir, "observer-1").unwrap();
    let entry = |n: u8| SignatureLogEntry {
        observer_id: "observer-1".into(),
        agreement_id: hex::encode(&[n; 32]),
        output: format!("3/{}/0", hex::encode(&[n; 32])),
        output_key: format!("3/{}", hex::encode(&[n + 100; 32])),
        statement_hash: hex::encode(&[n + 50; 32]),
        statement: "00".into(),
        signature: "00".into(),
        signed_at: 1,
    };
    store.append_signature(&entry(1)).unwrap();
    let log = dir.join("signatures.jsonl");
    let mut bytes = std::fs::read(&log).unwrap();
    bytes.pop();
    std::fs::write(&log, &bytes).unwrap();
    store.append_signature(&entry(2)).unwrap();
    drop(store);
    let reopened = Store::open(&dir, "observer-1").unwrap();
    assert_eq!(reopened.state.guard_agreements.len(), 2);
}

#[test]
fn a_suspect_agreements_signature_is_in_no_reply() {
    let mut f = fixture();
    f.ready(1);
    let Reply::Signed { signature, .. } = f.attest() else { panic!() };
    let sig_hex = hex::encode(&signature);
    let id = id_hex(&f.agreement);
    f.chain.0.borrow_mut().blocks.get_mut(&DEPOSIT).unwrap().0 = [0xdd; 32];
    f.obs.recheck(None);
    let replies = [
        f.obs.get(&id),
        f.obs.bootstrap(&bootstrap_body(&f.agreement, &f.address, &f.view_key, 100)),
        f.obs.candidate(&id, &candidate_body(&TXID, 1)),
        f.obs.close(&id),
    ];
    for r in replies {
        let Reply::Ok(v) = r else { panic!("{r:?}") };
        assert!(!v.to_string().contains(&sig_hex), "{v}");
        assert!(v["signed"]["signature"].is_null());
        assert!(v["signed"]["statement_hash"].is_string());
    }
    assert_eq!(reason(&f.attest()), "SuspectReorg");
}

#[test]
fn the_depth_bound_holds_just_before_signing() {
    // Step 14's header read pairs the right hash with a depth that wrapped
    // (monerod reads its tip again for `depth`; a reorg in between can put
    // the tip below the deposit). Reads 1 and 2 are steps 5 and 8.
    let mut f = fixture();
    f.ready(1);
    f.chain.0.borrow_mut().depth_on_read = Some((DEPOSIT, 3, u64::MAX - 2));
    let r = f.attest();
    assert_eq!(reason(&r), "DaemonError");
    assert!(is_retryable(&r));
    assert!(!f.dir.join("signatures.jsonl").exists());
}

#[test]
fn the_recheck_flags_an_unknown_or_moved_transaction_without_the_header() {
    for case in ["unknown", "lower"] {
        let mut f = fixture();
        f.ready(1);
        assert_eq!(reason(&f.attest()), "signed");
        {
            let mut c = f.chain.0.borrow_mut();
            // A heavier, shorter branch: the header at the deposit height is
            // gone, so only the transaction's state can decide.
            c.height = DEPOSIT - 2;
            match case {
                "unknown" => {
                    c.txs.remove(&TXID);
                }
                _ => {
                    c.txs.get_mut(&TXID).unwrap().block_height = Some(DEPOSIT - 5);
                }
            }
        }
        f.obs.recheck(None);
        let rec = &f.obs.store.state.agreements[&id_hex(&f.agreement)];
        let detail = rec.suspect_reorg.as_ref().map(|s| s.detail.clone()).unwrap_or_default();
        let want = if case == "unknown" { "no longer known" } else { "now at height" };
        assert!(detail.contains(want), "{case}: {detail:?}");
    }
}

#[test]
fn a_failed_append_is_cut_back_off() {
    let mut f = fixture();
    f.ready(1);
    f.obs.store.fail_append_after.set(Some(100));
    let r = f.attest();
    assert_eq!(reason(&r), "StorageError");
    assert!(is_retryable(&r));
    let log = f.dir.join("signatures.jsonl");
    assert_eq!(std::fs::metadata(&log).map(|m| m.len()).unwrap_or(0), 0, "no fragment stays behind");
    // The retry signs the same statement (the guard kept it) and logs it.
    assert_eq!(reason(&f.attest()), "signed");
    drop(f.obs);
    let obs = observer_in(&f.dir, &f.chain, &f.cross, &f.wallet);
    assert_eq!(std::fs::read_to_string(&log).unwrap().lines().count(), 1);
    assert_eq!(obs.store.state.guard_agreements.len(), 1);
}

// ----- pre-scan (design 3.4 D14) and the re-pin hook ------------------------------

fn scans(f: &Fixture) -> Vec<u64> {
    f.wallet.0.borrow().scans.iter().map(|(_, n)| *n).collect()
}

#[test]
fn a_prescan_does_the_long_scan_and_the_attest_after_it_scans_only_what_came_since() {
    let mut f = fixture();
    assert_eq!(f.obs.next_prescan(), None, "nothing to pre-scan");
    assert!(matches!(f.bootstrap(), Reply::Ok(_)));
    assert_eq!(f.obs.next_prescan(), None, "a bootstrap-only agreement may never be paid");
    let id = id_hex(&f.agreement);
    assert!(matches!(f.obs.candidate(&id, &candidate_body(&TXID, 1)), Reply::Ok(_)));
    assert!(f.obs.prescan_soon(), "a new candidate is pre-scanned at the next idle moment");
    assert_eq!(f.obs.next_prescan().as_deref(), Some(id.as_str()));
    assert!(!f.obs.prescan_soon());
    // One refresh per tick: from the restore height (100) to the tip (201).
    assert_eq!(f.obs.prescan(&id), Ok(201));
    assert_eq!(scans(&f), [101]);
    // Nothing signed, recorded or guarded.
    let rec = &f.obs.store.state.agreements[&id];
    assert!(rec.signed.is_none() && rec.last_result.is_none());
    assert!(f.obs.store.state.guard_agreements.is_empty());
    // Two blocks later the attest scans those two only.
    f.wallet.0.borrow_mut().height = 203;
    f.chain.0.borrow_mut().height = 202;
    assert_eq!(reason(&f.attest()), "signed");
    assert_eq!(scans(&f), [101, 2]);
    // Signed: no more pre-scans for it.
    assert_eq!(f.obs.next_prescan(), None);
}

#[test]
fn prescans_take_turns_and_skip_signed_closed_and_suspect_agreements() {
    let mut f = fixture();
    let mut ids = Vec::new();
    for (n, spend) in [(0x33u8, 11u64), (0x11, 7), (0x22, 9)] {
        let (a, address, view_key) = agreement_for([n; 32], spend);
        assert!(matches!(f.obs.bootstrap(&bootstrap_body(&a, &address, &view_key, 100)), Reply::Ok(_)));
        assert!(matches!(f.obs.candidate(&id_hex(&a), &candidate_body(&TXID, 0)), Reply::Ok(_)));
        ids.push(id_hex(&a));
    }
    ids.sort();
    // The last candidate first, then round robin in id order.
    let turns: Vec<String> = (0..5).filter_map(|_| f.obs.next_prescan()).collect();
    assert_eq!(turns, [1, 2, 0, 1, 2].map(|i| ids[i].clone()));
    f.obs.store.state.agreements.get_mut(&ids[0]).unwrap().closed_at = Some(1);
    f.obs.store.state.agreements.get_mut(&ids[1]).unwrap().suspect_reorg =
        Some(crate::store::SuspectRecord { detected_at: 1, detail: "test".into() });
    let turns: Vec<String> = (0..3).filter_map(|_| f.obs.next_prescan()).collect();
    assert_eq!(turns, [2, 2, 2].map(|i| ids[i].clone()));
    assert!(matches!(f.obs.prescan(&ids[0]), Err(Reply::Rejected { reason: "AgreementClosed", .. })));
    assert!(matches!(f.obs.prescan(&"ab".repeat(32)), Err(Reply::NotFound { .. })));
}

#[test]
fn a_prescan_that_finds_another_wallet_open_is_retryable() {
    let mut f = fixture();
    f.ready(1);
    f.wallet.0.borrow_mut().address = Some("someone else".into());
    let r = f.obs.prescan(&id_hex(&f.agreement)).unwrap_err();
    assert_eq!(reason(&r), "WalletUnavailable");
    assert!(is_retryable(&r));
}

#[test]
fn the_reverify_hook_reaches_the_wallets() {
    let mut f = fixture();
    let mut reverify = crate::service::Reverify::<MockWallets> {
        due: std::time::Instant::now(),
        run: Box::new(|w: &mut MockWallets| {
            w.repin_daemon([9; 32]).unwrap();
            Duration::from_secs(600)
        }),
    };
    assert_eq!((reverify.run)(&mut f.obs.wallets), Duration::from_secs(600));
    assert_eq!(f.wallet.0.borrow().repins, [[9; 32]]);
}
