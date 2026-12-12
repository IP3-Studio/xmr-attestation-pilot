//! Test fixtures: a fake chain behind the client's `Transport` (records by
//! account and program, transactions, blocks, receipts, heights), the
//! client's `ScriptedWallet`, a 3-of-5 set from fixed test secrets
//! (`[i; 32]`, as the unit tests' fixtures), and a package written as the
//! coordinator writes it. Nothing here reaches a network or a process.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use xmr_attest_protocol::{bip340, hex, statement_hash, Network, Observer, Registry, Statement, STAGENET_GENESIS};
use xmr_lez_client::files::{AccountInfo, DeploymentKind, ProgramInfo, DEPLOYMENT_FORMAT};
use xmr_lez_client::rpc::TransportError;
use xmr_lez_client::submit::ScriptedWallet;
use xmr_lez_client::wire::records::{AllowedSet, AppRecord, VpRecord};
use xmr_lez_client::wire::{ids, pda, Record, WireApproval};
use xmr_lez_client::{Connection, Deployment, PollPolicy, Rpc, SequencerState, Transport, TxLog};

use crate::args::Common;
use crate::common::Env;
use crate::package::{Envelope, Package};

pub const APP_ID: &str = "xmr-attestation-pilot-alpha";
pub const AGREEMENT: [u8; 32] = [0x42; 32];
pub const P: [u8; 32] = [0xA1; 32];
pub const C: [u8; 32] = [0xC1; 32];
pub const RELAYER: [u8; 32] = [0xBE; 32];
pub const ZONE: [u8; 32] = [0x5A; 32];
pub const HASH_INPUT: &[u8] = b"a statement";
pub const NOT_AFTER: u64 = 100_000_000;

/// A seeded xorshift generator.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    pub fn byte(&mut self) -> u8 {
        (self.next() & 0xff) as u8
    }
}

pub fn secret(i: u8) -> [u8; 32] {
    [i; 32]
}

/// `observer-1` … `observer-n` with the secrets `[i; 32]`, set epoch 7.
pub fn registry(t: u8, n: u8) -> Registry {
    let observers = (1..=n)
        .map(|i| Observer { observer_id: format!("observer-{i}"), public_key: bip340::public_key(&secret(i)).unwrap() })
        .collect();
    Registry::new(t, observers, 7).unwrap()
}

pub fn sign(i: u8, hash: &[u8; 32]) -> [u8; 64] {
    bip340::sign(&secret(i), hash, &[0u8; 32]).unwrap()
}

pub fn envelope(i: u8, hash: &[u8; 32], reg: &Registry) -> Envelope {
    Envelope {
        observer_id: format!("observer-{i}"),
        observer_set_id: reg.observer_set_id(),
        statement_hash: *hash,
        signature: sign(i, hash),
    }
}

pub fn statement(set_id: [u8; 32], not_after: u64) -> Statement {
    Statement {
        agreement_id: AGREEMENT,
        app_id: APP_ID.into(),
        xmr_network: Network::Stagenet,
        xmr_chain_id: STAGENET_GENESIS,
        recipient_commitment: [0x22; 32],
        amount_atomic: 50_000_000_000,
        txid: [0x33; 32],
        output_index: 1,
        deposit_height: 2_268_868,
        deposit_block_hash: [0x44; 32],
        confirmations_required: 10,
        unlock_time_required: 0,
        observer_set_id: set_id,
        not_after_lez_height: not_after,
    }
}

/// The package as `xmr-coordinator attest` writes it (`main.rs:512-537`),
/// signed by `signers` in that order.
pub fn package_json(st: &Statement, reg: &Registry, signers: &[u8]) -> Value {
    let bytes = st.encode().unwrap();
    let hash = statement_hash(&bytes);
    let set = hex::encode(&reg.observer_set_id());
    json!({
        "format": "xmr-attestation-package/v1-alpha",
        "notice": "Alpha: every observer and the coordinator run on one operator's machine. Not a trustless bridge.",
        "statement": xmr_pilot_json::statement_json(st),
        "statement_bytes": hex::encode(&bytes),
        "statement_hash": hex::encode(&hash),
        "observer_set_id": set,
        "threshold": reg.threshold(),
        "approvals": signers.iter().map(|i| json!({"observer_id": format!("observer-{i}"), "observer_set_id": set,
            "statement_hash": hex::encode(&hash), "signature": hex::encode(&sign(*i, &hash))})).collect::<Vec<_>>(),
        "verified_approvals": signers.len(),
        "observer_replies": signers.iter().map(|i| (format!("observer-{i}"), json!("signed"))).collect::<serde_json::Map<_, _>>(),
        "created_at": 1_796_908_774u64,
    })
}

/// A pending inclusion: applied when `getTransaction` first asks for it.
struct Pending {
    block: u64,
    bytes: Vec<u8>,
    success: bool,
    writes: Vec<([u8; 32], [u8; 32], Vec<u8>)>,
}

/// Actor states by program, of one account.
type States = BTreeMap<[u8; 32], Vec<u8>>;
/// A transaction's bytes and its block.
type Included = (Vec<u8>, u64);

/// The fake sequencer.
#[derive(Default)]
pub struct FakeChain {
    pub height: Mutex<u64>,
    /// The next n `getLastBlockId` calls each advance the height first.
    pub moving: Mutex<u32>,
    accounts: Mutex<HashMap<[u8; 32], States>>,
    txs: Mutex<HashMap<[u8; 32], Included>>,
    pending: Mutex<HashMap<[u8; 32], Pending>>,
    receipts: Mutex<HashMap<[u8; 32], String>>,
    blocks: Mutex<HashMap<u64, Vec<u8>>>,
    pub balance: Mutex<u128>,
    pub calls: Mutex<Vec<(String, Value)>>,
    /// Methods that fail as unreachable.
    pub down: Mutex<Vec<String>>,
}

pub fn receipt_json(success: bool) -> String {
    format!("{{\"success\":{success},\"fee\":{{\"gas_exec\":1200000,\"gas_stor\":1500,\"fee_base\":9612000,\"tip\":0,\"refund\":100}}}}")
}

impl FakeChain {
    pub fn set_height(&self, h: u64) {
        *self.height.lock().unwrap() = h;
    }
    pub fn put(&self, account: [u8; 32], program: [u8; 32], state: Vec<u8>) {
        self.accounts.lock().unwrap().entry(account).or_default().insert(program, state);
    }
    /// A record of `program` at its PDA for `seed`.
    pub fn put_record<R: Record>(&self, program: [u8; 32], seed: [u8; 32], r: &R) {
        self.put(pda::account(&program, &seed), program, r.encode());
    }
    pub fn add_tx(&self, hash: [u8; 32], bytes: Vec<u8>, block: u64) {
        self.txs.lock().unwrap().insert(hash, (bytes, block));
    }
    pub fn add_receipt(&self, hash: [u8; 32], success: bool) {
        self.receipts.lock().unwrap().insert(hash, receipt_json(success));
    }
    pub fn add_block(&self, n: u64, bytes: Vec<u8>) {
        self.blocks.lock().unwrap().insert(n, bytes);
    }
    /// `hash` lands in `block` the first time it is polled, with these
    /// writes (account, program, state) and this receipt.
    pub fn include_on_poll(&self, hash: [u8; 32], block: u64, success: bool, bytes: Vec<u8>, writes: Vec<([u8; 32], [u8; 32], Vec<u8>)>) {
        self.pending.lock().unwrap().insert(hash, Pending { block, bytes, success, writes });
    }
    pub fn count(&self, method: &str) -> usize {
        self.calls.lock().unwrap().iter().filter(|(m, _)| m == method).count()
    }
}

/// The handle the connection holds.
pub struct ChainRef(pub Arc<FakeChain>);

fn b58_param(v: &Value) -> [u8; 32] {
    ids::account_id_from_base58(v.as_str().unwrap()).unwrap()
}

impl Transport for ChainRef {
    fn post(&self, method: &str, body: &str) -> Result<String, TransportError> {
        let c = &self.0;
        let req: Value = serde_json::from_str(body).unwrap();
        let params = req["params"].clone();
        c.calls.lock().unwrap().push((method.to_owned(), params.clone()));
        if c.down.lock().unwrap().iter().any(|m| m == method) {
            return Err(TransportError::Unreachable("scripted outage".into()));
        }
        let result = match method {
            "checkHealth" => "null".to_owned(),
            "getZoneId" => format!("\"{}\"", ids::to_hex(&ZONE)),
            "getLastBlockId" => {
                let mut moving = c.moving.lock().unwrap();
                let mut h = c.height.lock().unwrap();
                if *moving > 0 {
                    *moving -= 1;
                    *h += 1;
                }
                h.to_string()
            }
            "getAccountView" => {
                let account = b58_param(&params[0]["account_id"]);
                let program = b58_param(&params[0]["program_account_id"]);
                match c.accounts.lock().unwrap().get(&account) {
                    None => "null".to_owned(),
                    Some(states) => json!({"nonce": 0, "data": {"actor_states":
                        {ids::to_base58(&program): states.get(&program).cloned().unwrap_or_default()}}})
                    .to_string(),
                }
            }
            "getAccountBalance" => c.balance.lock().unwrap().to_string(),
            "getTransaction" => {
                let hash = ids::bytes32_from_hex(params[0].as_str().unwrap()).unwrap();
                if let Some(p) = c.pending.lock().unwrap().remove(&hash) {
                    for (account, program, state) in p.writes {
                        c.put(account, program, state);
                    }
                    c.txs.lock().unwrap().insert(hash, (p.bytes, p.block));
                    c.receipts.lock().unwrap().insert(hash, receipt_json(p.success));
                    let mut h = c.height.lock().unwrap();
                    *h = (*h).max(p.block);
                }
                match c.txs.lock().unwrap().get(&hash) {
                    Some((bytes, block)) => json!([xmr_lez_client::b64::encode(bytes), block]).to_string(),
                    None => {
                        // A miss means a block went by.
                        *c.height.lock().unwrap() += 1;
                        "null".to_owned()
                    }
                }
            }
            "getTransactionReceipt" => {
                let hash = ids::bytes32_from_hex(params[0].as_str().unwrap()).unwrap();
                c.receipts.lock().unwrap().get(&hash).cloned().unwrap_or_else(|| "null".into())
            }
            "getBlock" => {
                let n = params[0].as_u64().unwrap();
                match c.blocks.lock().unwrap().get(&n) {
                    Some(b) => format!("\"{}\"", xmr_lez_client::b64::encode(b)),
                    None => "null".to_owned(),
                }
            }
            other => return Err(TransportError::Unreachable(format!("no fake for {other}"))),
        };
        Ok(format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{result}}}", req["id"]))
    }
}

/// The wallet's dry-run report (`lez/wallet/src/fees.rs:126-147`).
pub fn dry_run_text(revert: Option<&str>, declared: u64) -> String {
    let action = match revert {
        None => "  action:           applies".to_owned(),
        Some(r) => format!("  action REVERTS:   {r} (fee is still charged)"),
    };
    let wire = 1500u64;
    let reserve = (declared + wire) * 8;
    format!(
        "Dry run: nothing sent\n  fee payer:        {}\n  declared gas:     {declared}\n  metered cycles:   {}\n  wire bytes:       {wire}\n  base fees:        exec 8 / stor 8 (height 40)\n  fee at head:      {} (tip 0)\n  reserve at head:  {reserve} (max fee {})\n  signer authority: none\n{action}\n",
        ids::to_base58(&RELAYER),
        declared * 4 / 5,
        (declared * 4 / 5 + wire) * 8,
        reserve * 2
    )
}

/// A transaction's bytes: some header, the message as a Borsh `Vec<u8>`
/// (`MessageData`, `lee/state_machine/core/src/program/mod.rs:59`), a tail.
pub fn tx_bytes(msg: &[u8]) -> Vec<u8> {
    let mut b = vec![9u8; 40];
    b.extend_from_slice(&(msg.len() as u32).to_le_bytes());
    b.extend_from_slice(msg);
    b.extend_from_slice(&[0u8; 70]);
    b
}

pub fn sent_text(hash: &[u8; 32]) -> String {
    format!("Transaction hash is {}\nTransaction is included in block 41\n", ids::to_hex(hash))
}

pub fn scratch(label: &str) -> PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "xmr-relayer-test-{label}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    xmr_lez_client::modes::create_private_dir(&dir).unwrap();
    dir
}

pub fn deployment(dir: &Path) -> Deployment {
    Deployment {
        format: DEPLOYMENT_FORMAT.into(),
        name: "relayer-test".into(),
        kind: DeploymentKind::Throwaway,
        port: 18854,
        zone_id: Some(ids::to_hex(&ZONE)),
        policy: "stage-a".into(),
        app_id: APP_ID.into(),
        lez_commit: "347821138182b9daf09b5a8472ef003d959f51b2".into(),
        block_interval: "2s".into(),
        sequencer_home: dir.join("sequencer").display().to_string(),
        bin_dir: "/nonexistent/bin".into(),
        binaries_sha256: BTreeMap::new(),
        admin: AccountInfo { account_id: ids::to_base58(&[0xAD; 32]), initial_key: format!("00{}", "11".repeat(32)), wallet_home: None },
        relayer: AccountInfo { account_id: ids::to_base58(&RELAYER), initial_key: format!("00{}", "22".repeat(32)), wallet_home: None },
        attest: Some(ProgramInfo { header_account: ids::to_base58(&P), ..Default::default() }),
        consumer: Some(ProgramInfo { header_account: ids::to_base58(&C), ..Default::default() }),
        extra: BTreeMap::new(),
    }
}

static NOSLEEP: fn(Duration) = |_| {};

fn write_package_at(path: &Path, v: &Value) -> Package {
    std::fs::write(path, serde_json::to_vec_pretty(v).unwrap()).unwrap();
    crate::package::read(path).unwrap()
}

/// One test's world: a scratch deployment folder, the fake chain, the
/// scripted wallet, and the package (signed by observers 1 to 5) at
/// `<dir>/attestation.json`.
pub struct World {
    pub dir: PathBuf,
    pub chain: Arc<FakeChain>,
    pub conn: Connection<ChainRef>,
    pub wallet: ScriptedWallet,
    pub registry: Registry,
    pub statement: Statement,
    pub pkg: Package,
    pub common: Common,
}

impl World {
    pub fn new(label: &str) -> World {
        World::with_statement(label, |_| {})
    }

    pub fn with_statement(label: &str, edit: impl FnOnce(&mut Statement)) -> World {
        let dir = scratch(label);
        let reg = registry(3, 5);
        let mut st = statement(reg.observer_set_id(), NOT_AFTER);
        edit(&mut st);
        let chain = Arc::new(FakeChain::default());
        chain.set_height(40);
        *chain.balance.lock().unwrap() = 1_000_000_000_000;
        let conn = Connection {
            dir: dir.clone(),
            deployment: deployment(&dir),
            rpc: Rpc::new(ChainRef(chain.clone())),
            sequencer: SequencerState::Ok { pid: 1, zone_id: ZONE },
        };
        let v = package_json(&st, &reg, &[1, 2, 3, 4, 5]);
        let pkg = write_package_at(&dir.join("attestation.json"), &v);
        World { dir, chain, conn, wallet: ScriptedWallet::new(), pkg, registry: reg, statement: st, common: Common::default() }
    }

    pub fn package_path(&self) -> PathBuf {
        self.dir.join("attestation.json")
    }

    /// Writes `v` as the package and returns it parsed (it must pass R2).
    pub fn write_package(&self, v: &Value) -> Package {
        write_package_at(&self.package_path(), v)
    }

    pub fn log(&self) -> TxLog {
        TxLog::in_dir(&self.dir)
    }

    pub fn stages(&self) -> Vec<String> {
        self.log().entries().unwrap().into_iter().map(|e| e.stage).collect()
    }

    pub fn env(&self) -> Env<'_, ChainRef, ScriptedWallet> {
        Env {
            conn: &self.conn,
            wallet: &self.wallet,
            common: self.common,
            poll: PollPolicy { wait_blocks: 3, interval: Duration::ZERO, max_polls: 50, receipt_tries: 2 },
            sleep: &NOSLEEP,
            identity: &xmr_lez_client::submit::no_recheck,
        }
    }

    /// `APP` allowing the package's set (and paused or not).
    pub fn allow(&self, paused: bool) {
        let app = AppRecord {
            app_id: APP_ID.into(),
            paused,
            sets: vec![AllowedSet { observer_set_id: self.registry.observer_set_id(), registry: self.registry.encode() }],
        };
        self.chain.put_record(P, pda::app_seed(APP_ID), &app);
    }

    /// This world's statement with `edit` applied, encoded.
    pub fn statement_bytes_with(&self, edit: impl FnOnce(&mut Statement)) -> Vec<u8> {
        let mut st = self.statement.clone();
        edit(&mut st);
        st.encode().unwrap()
    }

    pub fn vp_record(&self, statement: &[u8], published_at: u64) -> VpRecord {
        VpRecord {
            protocol_version: 1,
            app_id: APP_ID.into(),
            agreement_id: AGREEMENT,
            statement_hash: statement_hash(statement),
            observer_set_id: self.registry.observer_set_id(),
            threshold: 3,
            approval_count: 3,
            published_at_lez_height: published_at,
            not_after_lez_height: self.statement.not_after_lez_height,
        }
    }

    pub fn wire_approvals(&self, statement: &[u8], signers: &[u8]) -> Vec<WireApproval> {
        let hash = statement_hash(statement);
        signers.iter().map(|i| WireApproval { observer_id: format!("observer-{i}"), signature: sign(*i, &hash) }).collect()
    }

    /// The `VP` account of this world's agreement.
    pub fn vp_account(&self) -> [u8; 32] {
        pda::account(&P, &pda::vp_seed(APP_ID, &AGREEMENT))
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
