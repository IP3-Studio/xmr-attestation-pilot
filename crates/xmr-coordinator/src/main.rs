//! `xmr-coordinator`: agreements, observer bootstrap, candidate selection and
//! the attestation package (`spec/OBSERVER-v1-alpha.md` section 6).
//!
//! ```text
//! xmr-coordinator deployment --threshold T --set-epoch E --observer ID=PUBKEY ...
//! xmr-coordinator create    --data DIR --amount ATOMIC
//! xmr-coordinator address   --data DIR --agreement ID
//! xmr-coordinator bootstrap --data DIR --agreement ID
//! xmr-coordinator candidate --data DIR --agreement ID [--txid HEX --output-index N]
//! xmr-coordinator attest    --data DIR --agreement ID [--wait SECONDS]
//! xmr-coordinator show      --data DIR --agreement ID
//! ```
//!
//! The coordinator is not trusted to declare a payment valid: observers
//! recompute everything they sign. Every command prints one JSON object.
//!
//! With `"lez_agreement_required": true` in `coordinator.json` (phase D,
//! `spec/LEZ-PROGRAMS-v1-alpha.md` sections 1 and 7.6), `create` does not
//! return the recipient address, and `address` and `bootstrap` refuse until
//! `agreements/<id>/lez-agreement.json` exists. Only `xmr-lez-admin
//! create-agreement` writes that file, after the agreement read back from
//! LEZ; the coordinator never does. Without the option nothing changes.

mod attest;
mod chain;
mod client;
mod config;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use xmr_attest_protocol::{hex, recipient_commitment, verify_approvals, Approval, Observer, Registry, Statement};
use xmr_monero::daemon::DaemonClient;
use xmr_monero::keys::new_agreement_keys;
use xmr_monero::wallet::{WalletNetwork, WalletRpc, WalletRpcConfig};
use xmr_pilot_json::{registry_json, statement_json, Agreement};
use zeroize::Zeroizing;

use crate::attest::{summary, AttestIo, Outcome, ViewError};
use crate::client::call_observer;
use crate::config::{Config, Endpoint};

const USAGE: &str =
    "usage: xmr-coordinator (deployment | create | address | bootstrap | candidate | attest | show) [options]; see the crate documentation";

/// The keys `xmr-lez-admin create-agreement` writes into
/// `agreements/<id>/lez-agreement.json` once the agreement's `AGR` record
/// reads back from LEZ (`spec/LEZ-PROGRAMS-v1-alpha.md` 7.6): the
/// deployment's name, its zone id, the consumer program's id, the block
/// holding the `CreateAgreement` transaction and `AGR.created_at_lez_height`.
const LEZ_AGREEMENT_STRINGS: [&str; 3] = ["deployment", "zone_id", "consumer_program"];
const LEZ_AGREEMENT_HEIGHTS: [&str; 2] = ["agr_block", "created_at_lez_height"];

/// The wallet RPC's settings beside `coordinator.json`, written by the
/// pilot: `{"shared_ringdb_dir": ABSOLUTE_PATH}` ([`Coordinator::ringdb_dir`]).
/// Optional; `coordinator.json` itself keeps its fixed keys.
const WALLET_RPC_FILE: &str = "wallet-rpc.json";

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn random32() -> Result<Zeroizing<[u8; 32]>, String> {
    let mut b = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut b[..]).map_err(|e| format!("random source: {e}"))?;
    Ok(b)
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.set_permissions(fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    f.write_all(bytes).and_then(|_| f.sync_all()).map_err(|e| format!("{}: {e}", path.display()))
}

/// Write via a temporary file and rename, so readers never see half a file.
fn write_atomic(path: &Path, value: &Value) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    write_private(&tmp, serde_json::to_string_pretty(value).map_err(|e| e.to_string())?.as_bytes())?;
    fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

fn private_dir(path: &Path) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|e| format!("{}: {e}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())
}

fn read_json(path: &Path) -> Result<Value, String> {
    let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))
}

// ----- arguments --------------------------------------------------------------

struct Args(BTreeMap<String, Vec<String>>);

impl Args {
    fn parse(args: &[String]) -> Result<Args, String> {
        let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut it = args.iter();
        while let Some(flag) = it.next() {
            let name = flag.strip_prefix("--").ok_or_else(|| format!("unexpected argument {flag:?}"))?;
            let value = it.next().ok_or_else(|| format!("--{name} needs a value"))?;
            m.entry(name.to_string()).or_default().push(value.clone());
        }
        Ok(Args(m))
    }
    fn one(&self, name: &str) -> Result<&str, String> {
        match self.0.get(name).map(Vec::as_slice) {
            Some([v]) => Ok(v),
            _ => Err(format!("expected exactly one --{name}")),
        }
    }
    fn opt(&self, name: &str) -> Option<&str> {
        self.0.get(name).and_then(|v| v.first()).map(String::as_str)
    }
    fn all(&self, name: &str) -> &[String] {
        self.0.get(name).map(Vec::as_slice).unwrap_or(&[])
    }
}

fn dec<T: std::str::FromStr>(s: &str, what: &str) -> Result<T, String> {
    if xmr_pilot_json::strict_json::dec_u64(s).is_none() {
        return Err(format!("{what}: expected a decimal number"));
    }
    s.parse().map_err(|_| format!("{what}: out of range"))
}

// ----- the coordinator's own files ---------------------------------------------

struct Coordinator {
    dir: PathBuf,
    cfg: Config,
}

impl Coordinator {
    fn open(dir: &Path) -> Result<Coordinator, String> {
        let path = dir.join("coordinator.json");
        let cfg = Config::parse(&fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(Coordinator { dir: dir.to_path_buf(), cfg })
    }

    fn agreement_dir(&self, id_hex: &str) -> PathBuf {
        self.dir.join("agreements").join(id_hex)
    }

    fn record_path(&self, id_hex: &str) -> PathBuf {
        self.agreement_dir(id_hex).join("agreement.json")
    }

    fn secrets_path(&self, id_hex: &str) -> PathBuf {
        self.dir.join("secrets").join("agreements").join(format!("{id_hex}.json"))
    }

    fn load(&self, id_hex: &str) -> Result<(Value, Agreement), String> {
        if hex::decode32(id_hex).is_err() {
            return Err("--agreement: expected 64 lowercase hex characters".into());
        }
        let rec = read_json(&self.record_path(id_hex))?;
        let agreement = Agreement::from_json(&rec["agreement"]).map_err(|e| e.0)?;
        Ok((rec, agreement))
    }

    fn secrets(&self, id_hex: &str) -> Result<Value, String> {
        let path = self.secrets_path(id_hex);
        let meta = fs::metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(format!("{}: mode must be 0600", path.display()));
        }
        read_json(&path)
    }

    fn lez_agreement_path(&self, id_hex: &str) -> PathBuf {
        self.agreement_dir(id_hex).join("lez-agreement.json")
    }

    /// The gate of `lez_agreement_required`: the recipient address leaves the
    /// coordinator's commands (`address`, and `bootstrap` to the observers)
    /// only once `agreements/<id>/lez-agreement.json` exists and is a JSON
    /// object with the five keys of `LEZ_AGREEMENT_STRINGS` and
    /// `LEZ_AGREEMENT_HEIGHTS` (other keys are allowed). Returns those five
    /// keys, or `None` without the option, which checks nothing. Call it only
    /// after `load` has checked `id_hex`.
    fn lez_agreement(&self, id_hex: &str) -> Result<Option<Value>, String> {
        if !self.cfg.lez_agreement_required {
            return Ok(None);
        }
        let path = self.lez_agreement_path(id_hex);
        let refuse = |why: String| {
            format!(
                "lez_agreement_required: {why}. The recipient address is released only after `xmr-lez-admin create-agreement` \
                 has created this agreement on LEZ and written {}",
                path.display()
            )
        };
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(refuse("the agreement does not exist on LEZ yet".into())),
            Err(e) => return Err(refuse(format!("{}: {e}", path.display()))),
        };
        let v = xmr_pilot_json::strict_json::parse(&bytes).map_err(|e| refuse(format!("lez-agreement.json: {}", e.0)))?;
        let o = v.as_object().ok_or_else(|| refuse("lez-agreement.json: expected a JSON object".into()))?;
        let mut out = serde_json::Map::new();
        for k in LEZ_AGREEMENT_STRINGS.into_iter().chain(LEZ_AGREEMENT_HEIGHTS) {
            let value = o.get(k).ok_or_else(|| refuse(format!("lez-agreement.json: missing key {k:?}")))?;
            let ok = match value.as_str() {
                Some(s) if LEZ_AGREEMENT_HEIGHTS.contains(&k) => xmr_pilot_json::strict_json::dec_u64(s).is_some(),
                Some(s) => !s.is_empty(),
                None => false,
            };
            if !ok {
                let expected = if LEZ_AGREEMENT_HEIGHTS.contains(&k) { "a u64 decimal string" } else { "a non-empty string" };
                return Err(refuse(format!("lez-agreement.json: {k}: expected {expected}")));
            }
            out.insert(k.to_string(), value.clone());
        }
        Ok(Some(Value::Object(out)))
    }

    fn daemon(&self) -> Result<DaemonClient, String> {
        DaemonClient::new(&self.cfg.daemon.url, Duration::from_secs(30), self.cfg.daemon.tls_pin)
    }

    /// The coordinator's own daemon must be on the deployment's network.
    fn check_daemon(&self, d: &DaemonClient) -> Result<u64, String> {
        let info = d.info().map_err(|e| format!("daemon: {e:?}"))?;
        if info.nettype != self.cfg.nettype() {
            return Err(format!("daemon nettype {:?}, expected {:?}", info.nettype, self.cfg.nettype()));
        }
        let genesis = d.block_hash_at(0).map_err(|e| format!("daemon: {e:?}"))?;
        if genesis != self.cfg.chain_id() {
            return Err("daemon is on another chain (block 0 differs)".into());
        }
        if !info.synchronized || info.busy_syncing {
            return Err("daemon is not synchronized".into());
        }
        Ok(info.height)
    }

    /// The wallet RPC's shared ring database (`--shared-ringdb-dir`, review
    /// RS L1): `shared_ringdb_dir` of [`WALLET_RPC_FILE`] beside
    /// `coordinator.json` when that file exists (the pilot writes it with
    /// its mode's `<data>/<mode>/secrets/ringdb`), else `wallets/ringdb` in
    /// this folder. Never `~/.shared-ringdb`. A file that is there but not
    /// exactly `{"shared_ringdb_dir": ABSOLUTE_PATH}` is refused.
    fn ringdb_dir(&self, wallet_cfg: &WalletRpcConfig) -> Result<PathBuf, String> {
        let path = self.dir.join(WALLET_RPC_FILE);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(wallet_cfg.fallback_ringdb_dir(None)),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        let bad = |why: &str| format!("{}: {why}", path.display());
        let v = xmr_pilot_json::strict_json::parse(&bytes).map_err(|e| bad(&e.0))?;
        let o = v.as_object().ok_or_else(|| bad("expected a JSON object"))?;
        if o.len() != 1 {
            return Err(bad("expected exactly the key \"shared_ringdb_dir\""));
        }
        let dir = o.get("shared_ringdb_dir").and_then(Value::as_str).ok_or_else(|| bad("shared_ringdb_dir: expected a string"))?;
        let dir = PathBuf::from(dir);
        if !dir.is_absolute() {
            return Err(bad("shared_ringdb_dir: expected an absolute path"));
        }
        Ok(dir)
    }

    fn wallet_rpc(&self) -> Result<WalletRpc, String> {
        private_dir(&self.dir.join("wallets"))?;
        private_dir(&self.dir.join("logs"))?;
        let cfg = WalletRpcConfig {
            binary: self.cfg.wallet_rpc_binary.clone(),
            network: match self.cfg.network {
                xmr_attest_protocol::Network::Stagenet => WalletNetwork::Stagenet,
                _ => WalletNetwork::Regtest,
            },
            daemon_address: self.cfg.daemon.host_port().to_string(),
            daemon_tls_pin: self.cfg.daemon.tls_pin,
            trusted_daemon: self.cfg.daemon.is_loopback(),
            wallet_dir: self.dir.join("wallets"),
            port: self.cfg.wallet_rpc_port,
            log_file: self.dir.join("logs").join("wallet-rpc.log"),
        };
        let ringdb = self.ringdb_dir(&cfg)?;
        let mut rpc = WalletRpc::spawn_with(&cfg, None, &ringdb).map_err(|e| format!("wallet RPC: {e:?}"))?;
        let _ = rpc.disable_auto_refresh();
        Ok(rpc)
    }
}

// ----- commands -------------------------------------------------------------------

fn cmd_deployment(args: &Args) -> Result<Value, String> {
    let threshold: u8 = dec(args.one("threshold")?, "--threshold")?;
    let set_epoch: u64 = dec(args.one("set-epoch")?, "--set-epoch")?;
    let mut observers = Vec::new();
    for o in args.all("observer") {
        let (id, key) = o.split_once('=').ok_or("--observer: expected ID=PUBLIC_KEY")?;
        let public_key = hex::decode32(key).map_err(|_| "--observer: public key must be 64 lowercase hex characters")?;
        observers.push(Observer { observer_id: id.to_string(), public_key });
    }
    let registry = Registry::new(threshold, observers, set_epoch).map_err(|e| e.name().to_string())?;
    Ok(registry_json(&registry))
}

fn cmd_create(c: &Coordinator, args: &Args) -> Result<Value, String> {
    let amount_atomic: u64 = dec(args.one("amount")?, "--amount")?;
    let daemon = c.daemon()?;
    let height = c.check_daemon(&daemon)?;
    let keys = new_agreement_keys(c.cfg.network).map_err(|e| format!("{e:?}"))?;
    let agreement_id = *random32()?;
    let id_hex = hex::encode(&agreement_id);
    let agreement = Agreement {
        agreement_id,
        app_id: c.cfg.app_id.clone(),
        xmr_network: c.cfg.network,
        xmr_chain_id: c.cfg.chain_id(),
        recipient_commitment: recipient_commitment(&agreement_id, &keys.address),
        amount_atomic,
        confirmations_required: c.cfg.confirmations_required,
        unlock_time_required: 0,
        observer_set_id: c.cfg.registry.observer_set_id(),
        not_after_lez_height: c.cfg.not_after_lez_height,
    };
    agreement.check_fields().map_err(|e| format!("agreement fields: {}", e.name()))?;
    // A margin below the tip, so observers whose daemons are a few blocks
    // behind still accept the restore height. The address is new, so no
    // earlier payment to it can exist.
    let restore_height = height.saturating_sub(20);
    let address = keys.address.to_base58();
    let wallet_file = format!("{}-{}", &id_hex[..16], hex::encode(&random32()?[..4]));
    let password = Zeroizing::new(hex::encode(&random32()?[..]));
    let view_hex = Zeroizing::new(hex::encode(&keys.view_secret[..]));

    private_dir(&c.dir.join("secrets").join("agreements"))?;
    private_dir(&c.agreement_dir(&id_hex))?;
    let secrets = Zeroizing::new(
        json!({"spend_key": hex::encode(&keys.spend_secret[..]), "view_key": view_hex.as_str(), "wallet_password": password.as_str()})
            .to_string(),
    );
    write_private(&c.secrets_path(&id_hex), secrets.as_bytes())?;

    let mut rpc = c.wallet_rpc()?;
    let made = rpc.generate_view_only(&wallet_file, &address, &view_hex, restore_height, &password);
    rpc.stop();
    made.map_err(|e| format!("creating the coordinator's view-only wallet: {e:?}"))?;

    let record = create_record(&c.cfg, &agreement, &address, restore_height, &wallet_file, now());
    write_atomic(&c.record_path(&id_hex), &record)?;
    Ok(create_reply(&c.cfg, &id_hex, &address, amount_atomic, restore_height))
}

/// The record `create` writes. With `lez_agreement_required` it carries
/// `"address_withheld": true`: `create` left the address out of its reply,
/// so `xmr-lez-admin create-agreement` can tell that the address was not
/// handed out before the agreement exists on LEZ (review-tools H1). A
/// record without it was made with the option off, and create-agreement
/// refuses it.
fn create_record(cfg: &Config, agreement: &Agreement, address: &str, restore_height: u64, wallet_file: &str, created_at: u64) -> Value {
    let mut record = json!({
        "agreement": agreement.to_json(),
        "recipient_address": address,
        "restore_height": restore_height.to_string(),
        "wallet_file": wallet_file,
        "created_at": created_at,
        "bootstrap": {},
        "candidate": null,
    });
    if cfg.lez_agreement_required {
        record["address_withheld"] = json!(true);
    }
    record
}

/// What `create` returns. With `lez_agreement_required` the recipient
/// address is left out (`address` releases it once the agreement exists on
/// LEZ) and `"lez_agreement_required": true` is added; without it the reply
/// is unchanged.
fn create_reply(cfg: &Config, id_hex: &str, address: &str, amount_atomic: u64, restore_height: u64) -> Value {
    let mut reply = json!({
        "agreement_id": id_hex,
        "amount_atomic": amount_atomic.to_string(),
        "restore_height": restore_height.to_string(),
        "xmr_network": cfg.network.name(),
    });
    if cfg.lez_agreement_required {
        reply["lez_agreement_required"] = json!(true);
    } else {
        reply["recipient_address"] = json!(address);
    }
    reply
}

/// The recipient address of an agreement; with `lez_agreement_required`
/// only once the agreement exists on LEZ (`lez-agreement.json`, whose five
/// keys are returned too).
fn cmd_address(c: &Coordinator, args: &Args) -> Result<Value, String> {
    let id_hex = args.one("agreement")?;
    let (rec, agreement) = c.load(id_hex)?;
    let lez = c.lez_agreement(id_hex)?;
    let address = rec["recipient_address"].as_str().ok_or("record lacks recipient_address")?;
    let mut reply = json!({
        "agreement_id": id_hex,
        "recipient_address": address,
        "amount_atomic": agreement.amount_atomic.to_string(),
        "xmr_network": agreement.xmr_network.name(),
    });
    if let Some(lez) = lez {
        reply["lez_agreement"] = lez;
    }
    Ok(reply)
}

fn cmd_bootstrap(c: &Coordinator, args: &Args) -> Result<Value, String> {
    let id_hex = args.one("agreement")?;
    let (mut rec, agreement) = c.load(id_hex)?;
    // Before anything is sent: the bootstrap gives the observers the address.
    c.lez_agreement(id_hex)?;
    let secrets = c.secrets(id_hex)?;
    // Carries the private view key: sent only to the observer APIs, over TLS
    // pinned to each observer's certificate (client.rs).
    let body = json!({
        "agreement": agreement.to_json(),
        "recipient_address": rec["recipient_address"],
        "private_view_key": secrets["view_key"],
        "restore_height": rec["restore_height"],
    });
    let mut results = serde_json::Map::new();
    for e in &c.cfg.observers {
        let outcome = match call_observer(e, "POST", "/v1/agreements", Some(&body)) {
            Ok(reply) => summary(&reply),
            Err(err) => format!("unreachable {err}"),
        };
        results.insert(e.observer_id.clone(), json!(outcome));
    }
    rec["bootstrap"] = Value::Object(results.clone());
    write_atomic(&c.record_path(id_hex), &rec)?;
    let accepted = results.values().filter(|v| v.as_str() == Some("ok")).count();
    Ok(json!({"agreement_id": id_hex, "accepted": accepted, "results": results}))
}

/// The one output of a mined, non-coinbase, unlock-time-0 transaction that
/// pays exactly the agreement's amount to its primary address.
fn find_candidate(c: &Coordinator, rec: &Value, agreement: &Agreement, id_hex: &str) -> Result<(String, u32), String> {
    let secrets = c.secrets(id_hex)?;
    let file = rec["wallet_file"].as_str().ok_or("record lacks wallet_file")?;
    let mut rpc = c.wallet_rpc()?;
    let found = (|| -> Result<Vec<(String, u32)>, String> {
        rpc.open(file, secrets["wallet_password"].as_str().unwrap_or(""))
            .map_err(|e| format!("open wallet: {e:?}"))?;
        rpc.refresh().map_err(|e| format!("refresh: {e:?}"))?;
        let owned = rpc.incoming_transfers().map_err(|e| format!("incoming_transfers: {e:?}"))?;
        let daemon = c.daemon()?;
        let mut out = Vec::new();
        for o in owned.iter().filter(|o| o.amount == agreement.amount_atomic && (o.subaddr_major, o.subaddr_minor) == (0, 0)) {
            let Some(tx) = daemon.transaction(&o.tx_hash).map_err(|e| format!("daemon: {e:?}"))? else { continue };
            if tx.in_pool || tx.is_coinbase || tx.unlock_time != 0 {
                continue;
            }
            if let Some(i) = tx.output_keys.iter().position(|k| *k == o.pubkey) {
                out.push((hex::encode(&o.tx_hash), i as u32));
            }
        }
        Ok(out)
    })();
    rpc.stop();
    let found = found?;
    match found.as_slice() {
        [one] => Ok(one.clone()),
        [] => Err("no mined output pays exactly the agreement's amount to its address yet".into()),
        many => Err(format!("{} outputs pay the exact amount; choose one with --txid and --output-index", many.len())),
    }
}

fn cmd_candidate(c: &Coordinator, args: &Args) -> Result<Value, String> {
    let id_hex = args.one("agreement")?;
    let (mut rec, agreement) = c.load(id_hex)?;
    let (txid, output_index) = match (args.opt("txid"), args.opt("output-index")) {
        (Some(t), Some(i)) => {
            hex::decode32(t).map_err(|_| "--txid: expected 64 lowercase hex characters")?;
            (t.to_string(), dec::<u32>(i, "--output-index")?)
        }
        (None, None) => find_candidate(c, &rec, &agreement, id_hex)?,
        _ => return Err("give both --txid and --output-index, or neither".into()),
    };
    let body = json!({"txid": txid, "output_index": output_index.to_string()});
    let mut results = serde_json::Map::new();
    for e in &c.cfg.observers {
        let outcome = match call_observer(e, "POST", &format!("/v1/agreements/{id_hex}/candidate"), Some(&body)) {
            Ok(reply) => summary(&reply),
            Err(err) => format!("unreachable {err}"),
        };
        results.insert(e.observer_id.clone(), json!(outcome));
    }
    rec["candidate"] = json!({"txid": txid, "output_index": output_index.to_string()});
    write_atomic(&c.record_path(id_hex), &rec)?;
    Ok(json!({"agreement_id": id_hex, "candidate": rec["candidate"], "results": results}))
}

/// The real outside world of the attest loop.
struct LiveIo<'a> {
    c: &'a Coordinator,
    daemon: DaemonClient,
    agreement: &'a Agreement,
    txid: [u8; 32],
    output_index: u32,
    id_hex: &'a str,
    deadline: Instant,
}

impl AttestIo for LiveIo<'_> {
    fn expected_statement(&mut self) -> Result<Option<Statement>, ViewError> {
        let cfg = &self.c.cfg;
        chain::expected_statement(&mut self.daemon, cfg.nettype(), &cfg.chain_id(), self.agreement, &self.txid, self.output_index)
    }
    fn attest(&mut self, e: &Endpoint, body: &Value) -> Result<Value, String> {
        call_observer(e, "POST", &format!("/v1/agreements/{}/attest", self.id_hex), Some(body))
    }
    fn wait(&mut self) -> bool {
        let now = Instant::now();
        if now >= self.deadline {
            return false;
        }
        std::thread::sleep((self.deadline - now).min(Duration::from_secs(5)));
        true
    }
}

fn cmd_attest(c: &Coordinator, args: &Args) -> Result<Value, String> {
    let id_hex = args.one("agreement")?;
    let wait: u64 = match args.opt("wait") {
        Some(w) => dec(w, "--wait")?,
        None => 0,
    };
    let (rec, agreement) = c.load(id_hex)?;
    let cand = &rec["candidate"];
    let txid = cand["txid"].as_str().and_then(|t| hex::decode32(t).ok()).ok_or("no candidate yet; run candidate first")?;
    let output_index: u32 = dec(cand["output_index"].as_str().unwrap_or(""), "candidate.output_index")?;
    let daemon = c.daemon()?;
    let mut io = LiveIo { c, daemon, agreement: &agreement, txid, output_index, id_hex, deadline: Instant::now() + Duration::from_secs(wait) };
    match attest::run(&mut io, &c.cfg.registry, &c.cfg.observers, id_hex)? {
        Outcome::Attested { statement, bytes, hash, signatures, replies } => {
            package(c, id_hex, &statement, &bytes, &hash, &signatures, &replies)
        }
        Outcome::Stopped(report) => Ok(report),
    }
}

fn package(
    c: &Coordinator,
    id_hex: &str,
    st: &Statement,
    bytes: &[u8],
    hash: &[u8; 32],
    signatures: &BTreeMap<String, [u8; 64]>,
    replies: &BTreeMap<String, String>,
) -> Result<Value, String> {
    let approvals: Vec<Approval> = signatures.iter().map(|(id, s)| Approval { observer_id: id, signature: *s }).collect();
    let count = verify_approvals(&c.cfg.registry, hash, &approvals).map_err(|e| format!("verify_approvals: {}", e.name()))?;
    let set_id = hex::encode(&c.cfg.registry.observer_set_id());
    let pkg = json!({
        "format": "xmr-attestation-package/v1-alpha",
        "notice": "Alpha: every observer and the coordinator run on one operator's machine. Not a trustless bridge.",
        "statement": statement_json(st),
        "statement_bytes": hex::encode(bytes),
        "statement_hash": hex::encode(hash),
        "observer_set_id": set_id,
        "threshold": c.cfg.registry.threshold(),
        "approvals": signatures.iter().map(|(id, s)| json!({
            "observer_id": id, "observer_set_id": set_id,
            "statement_hash": hex::encode(hash), "signature": hex::encode(s)})).collect::<Vec<_>>(),
        "verified_approvals": count,
        "observer_replies": replies,
        "created_at": now(),
    });
    let path = c.agreement_dir(id_hex).join("attestation.json");
    write_atomic(&path, &pkg)?;
    Ok(json!({"agreement_id": id_hex, "status": "attested", "statement_hash": hex::encode(hash),
              "verified_approvals": count, "package": path.display().to_string(), "replies": replies}))
}

fn cmd_show(c: &Coordinator, args: &Args) -> Result<Value, String> {
    let id_hex = args.one("agreement")?;
    let (rec, _) = c.load(id_hex)?;
    let mut observers = serde_json::Map::new();
    for e in &c.cfg.observers {
        let v = call_observer(e, "GET", &format!("/v1/agreements/{id_hex}"), None).unwrap_or_else(|err| json!({"error": err}));
        observers.insert(e.observer_id.clone(), v);
    }
    let pkg = c.agreement_dir(id_hex).join("attestation.json");
    Ok(json!({"agreement": rec["agreement"], "candidate": rec["candidate"], "bootstrap": rec["bootstrap"],
              "attestation": pkg.exists().then(|| pkg.display().to_string()), "observers": observers}))
}

fn run(argv: &[String]) -> Result<Value, String> {
    let cmd = argv.get(1).map(String::as_str).ok_or(USAGE)?;
    let args = Args::parse(&argv[2..])?;
    if cmd == "deployment" {
        return cmd_deployment(&args);
    }
    let c = Coordinator::open(Path::new(args.one("data")?))?;
    match cmd {
        "create" => cmd_create(&c, &args),
        "address" => cmd_address(&c, &args),
        "bootstrap" => cmd_bootstrap(&c, &args),
        "candidate" => cmd_candidate(&c, &args),
        "attest" => cmd_attest(&c, &args),
        "show" => cmd_show(&c, &args),
        _ => Err(USAGE.into()),
    }
}

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    match run(&argv) {
        Ok(v) => println!("{v}"),
        Err(e) => {
            println!("{}", json!({"status": "error", "detail": e}));
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    //! The `lez_agreement_required` gate (phase D). Each test uses its own
    //! coordinator folder under the system temporary folder. Nothing reaches
    //! a daemon, a wallet RPC or an observer: the configured observers' token
    //! files do not exist, so `bootstrap` stops at each one before connecting
    //! and reports it unreachable.

    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use xmr_attest_protocol::{bip340, Network, MAINNET_GENESIS};

    /// Not a Monero address: a marker to look for in every output.
    const ADDRESS: &str = "placeholder-recipient-address-for-tests";

    /// A coordinator folder, removed when dropped.
    struct Data(PathBuf);

    impl Drop for Data {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// A coordinator with `lez_agreement_required` absent (`None`) or set,
    /// and one agreement record that was never bootstrapped.
    fn data(option: Option<bool>) -> (Data, String) {
        static N: AtomicUsize = AtomicUsize::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("xmr-coordinator-lez-gate-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        private_dir(&dir).unwrap();
        let registry = Registry::new(
            3,
            (1..=5u8).map(|i| Observer { observer_id: format!("observer-{i}"), public_key: bip340::public_key(&[i; 32]).unwrap() }).collect(),
            1,
        )
        .unwrap();
        let observers: Vec<Value> = (1..=5u8)
            .map(|i| {
                json!({
                    "observer_id": format!("observer-{i}"),
                    "api_url": format!("https://127.0.0.1:{}", 47970 + u16::from(i)),
                    "tls_fingerprint": hex::encode(&[i; 32]),
                    "token_file": dir.join(format!("missing-token-{i}")).display().to_string(),
                })
            })
            .collect();
        let mut cfg = json!({
            "network": "regtest",
            "daemon": {"url": "http://127.0.0.1:18081", "tls_fingerprint": ""},
            "wallet_rpc_binary": "/nonexistent/monero-wallet-rpc", "wallet_rpc_port": 18300,
            "app_id": "xmr-attestation-pilot-test", "confirmations_required": "10", "not_after_lez_height": "100",
            "deployment": registry_json(&registry),
            "observers": observers,
        });
        if let Some(required) = option {
            cfg["lez_agreement_required"] = json!(required);
        }
        fs::write(dir.join("coordinator.json"), cfg.to_string()).unwrap();
        let c = Coordinator::open(&dir).unwrap();
        let agreement_id = [7u8; 32];
        let id_hex = hex::encode(&agreement_id);
        let agreement = Agreement {
            agreement_id,
            app_id: "xmr-attestation-pilot-test".into(),
            xmr_network: Network::Regtest,
            xmr_chain_id: MAINNET_GENESIS,
            recipient_commitment: [8; 32],
            amount_atomic: 1_000_000,
            confirmations_required: 10,
            unlock_time_required: 0,
            observer_set_id: registry.observer_set_id(),
            not_after_lez_height: 100,
        };
        private_dir(&c.agreement_dir(&id_hex)).unwrap();
        private_dir(&dir.join("secrets").join("agreements")).unwrap();
        let secrets = json!({"spend_key": "00", "view_key": "00", "wallet_password": "test"});
        write_private(&c.secrets_path(&id_hex), secrets.to_string().as_bytes()).unwrap();
        let record = json!({
            "agreement": agreement.to_json(), "recipient_address": ADDRESS, "restore_height": "1",
            "wallet_file": "test", "created_at": 0, "bootstrap": {}, "candidate": null,
        });
        write_atomic(&c.record_path(&id_hex), &record).unwrap();
        (Data(dir), id_hex)
    }

    fn cmd(name: &str, data: &Data, id_hex: &str) -> Result<Value, String> {
        let dir = data.0.display().to_string();
        let argv: Vec<String> =
            ["xmr-coordinator", name, "--data", dir.as_str(), "--agreement", id_hex].iter().map(|s| s.to_string()).collect();
        run(&argv)
    }

    /// The record's `bootstrap` field: `{}` until `bootstrap` got as far as
    /// the observers.
    fn bootstrapped(data: &Data, id_hex: &str) -> Value {
        read_json(&data.0.join("agreements").join(id_hex).join("agreement.json")).unwrap()["bootstrap"].clone()
    }

    fn write_lez(data: &Data, id_hex: &str, text: &str) {
        fs::write(data.0.join("agreements").join(id_hex).join("lez-agreement.json"), text).unwrap();
    }

    fn lez_file() -> Value {
        json!({
            "deployment": "throwaway-test", "zone_id": "zone-id-as-getZoneId-returns-it",
            "consumer_program": "consumer-program-id", "agr_block": "42", "created_at_lez_height": "41",
        })
    }

    /// `bootstrap` got past the gate: every observer was tried (and was
    /// unreachable, having no token file) and the record was written.
    fn assert_bootstrap_ran(reply: &Value, data: &Data, id_hex: &str) {
        assert_eq!(reply["accepted"], json!(0));
        let results = reply["results"].as_object().unwrap();
        assert_eq!(results.len(), 5);
        assert!(results.values().all(|r| r.as_str().is_some_and(|s| s.starts_with("unreachable"))), "{reply}");
        assert_eq!(bootstrapped(data, id_hex).as_object().map(|o| o.len()), Some(5));
    }

    #[test]
    fn create_withholds_the_address_only_with_the_option() {
        let (d, _) = data(None);
        let open = create_reply(&Coordinator::open(&d.0).unwrap().cfg, "ab", ADDRESS, 5, 9);
        // Phase C's reply, unchanged.
        assert_eq!(
            open,
            json!({"agreement_id": "ab", "recipient_address": ADDRESS, "amount_atomic": "5", "restore_height": "9", "xmr_network": "regtest"})
        );
        let (d, _) = data(Some(false));
        assert_eq!(create_reply(&Coordinator::open(&d.0).unwrap().cfg, "ab", ADDRESS, 5, 9), open);
        let (d, _) = data(Some(true));
        let held = create_reply(&Coordinator::open(&d.0).unwrap().cfg, "ab", ADDRESS, 5, 9);
        assert_eq!(
            held,
            json!({"agreement_id": "ab", "amount_atomic": "5", "restore_height": "9", "xmr_network": "regtest", "lez_agreement_required": true})
        );
        assert!(!held.to_string().contains(ADDRESS));
    }

    /// review-tools H1: the record says whether `create` withheld the address.
    #[test]
    fn create_record_marks_a_withheld_address() {
        let agreement = |cfg: &Config| Agreement {
            agreement_id: [1; 32],
            app_id: cfg.app_id.clone(),
            xmr_network: cfg.network,
            xmr_chain_id: cfg.chain_id(),
            recipient_commitment: [8; 32],
            amount_atomic: 5,
            confirmations_required: cfg.confirmations_required,
            unlock_time_required: 0,
            observer_set_id: cfg.registry.observer_set_id(),
            not_after_lez_height: cfg.not_after_lez_height,
        };
        for (option, marked) in [(None, false), (Some(false), false), (Some(true), true)] {
            let (d, _) = data(option);
            let cfg = Coordinator::open(&d.0).unwrap().cfg;
            let rec = create_record(&cfg, &agreement(&cfg), ADDRESS, 9, "w", 0);
            assert_eq!(rec.get("address_withheld"), marked.then_some(&json!(true)), "{option:?}");
            assert_eq!((rec["bootstrap"].clone(), rec["candidate"].clone()), (json!({}), Value::Null));
        }
    }

    #[test]
    fn address_and_bootstrap_refuse_until_the_lez_agreement_exists() {
        let (d, id) = data(Some(true));
        for name in ["address", "bootstrap"] {
            let err = cmd(name, &d, &id).unwrap_err();
            assert!(err.contains("lez_agreement_required: the agreement does not exist on LEZ yet"), "{name}: {err}");
            assert!(err.contains("xmr-lez-admin create-agreement") && err.contains("lez-agreement.json"), "{name}: {err}");
            assert!(!err.contains(ADDRESS), "{name}: {err}");
        }
        // Nothing went to the observers.
        assert_eq!(bootstrapped(&d, &id), json!({}));
        // Files that do not meet the contract are refused the same way.
        let mut bad: Vec<(String, String)> = vec![
            (String::new(), "invalid JSON".into()),
            ("not json".into(), "invalid JSON".into()),
            ("[]".into(), "expected a JSON object".into()),
            ("null".into(), "expected a JSON object".into()),
            (
                r#"{"deployment":"a","deployment":"b","zone_id":"z","consumer_program":"c","agr_block":"1","created_at_lez_height":"1"}"#.into(),
                "duplicate key".into(),
            ),
        ];
        for k in LEZ_AGREEMENT_STRINGS.into_iter().chain(LEZ_AGREEMENT_HEIGHTS) {
            let mut v = lez_file();
            v.as_object_mut().unwrap().remove(k);
            bad.push((v.to_string(), format!("missing key {k:?}")));
        }
        for k in LEZ_AGREEMENT_STRINGS {
            for wrong in [json!(""), json!(5), json!(null), json!({})] {
                let mut v = lez_file();
                v[k] = wrong;
                bad.push((v.to_string(), format!("{k}: expected a non-empty string")));
            }
        }
        for k in LEZ_AGREEMENT_HEIGHTS {
            // u64 values are decimal strings (ADDENDUM 7).
            for wrong in [json!(42), json!(""), json!("042"), json!("-1"), json!("18446744073709551616"), json!("0x2a")] {
                let mut v = lez_file();
                v[k] = wrong;
                bad.push((v.to_string(), format!("{k}: expected a u64 decimal string")));
            }
        }
        for (text, expected) in &bad {
            write_lez(&d, &id, text);
            for name in ["address", "bootstrap"] {
                let err = cmd(name, &d, &id).unwrap_err();
                assert!(err.starts_with("lez_agreement_required: ") && err.contains(expected.as_str()), "{name} {text:?}: {err}");
                assert!(!err.contains(ADDRESS));
            }
        }
        assert_eq!(bootstrapped(&d, &id), json!({}));
        // The contract met (other keys are allowed): both go ahead.
        let mut file = lez_file();
        file["agreement_id"] = json!(id);
        write_lez(&d, &id, &file.to_string());
        let reply = cmd("address", &d, &id).unwrap();
        assert_eq!(
            reply,
            json!({"agreement_id": id, "recipient_address": ADDRESS, "amount_atomic": "1000000", "xmr_network": "regtest",
                   "lez_agreement": lez_file()})
        );
        let reply = cmd("bootstrap", &d, &id).unwrap();
        assert_bootstrap_ran(&reply, &d, &id);
        // The id is checked before any path is built from it.
        let err = cmd("address", &d, "../../etc").unwrap_err();
        assert!(err.contains("expected 64 lowercase hex characters"), "{err}");
    }

    #[test]
    fn without_the_option_nothing_is_gated() {
        for option in [None, Some(false)] {
            let (d, id) = data(option);
            let reply = cmd("address", &d, &id).unwrap();
            assert_eq!(reply, json!({"agreement_id": id, "recipient_address": ADDRESS, "amount_atomic": "1000000", "xmr_network": "regtest"}));
            let reply = cmd("bootstrap", &d, &id).unwrap();
            assert_bootstrap_ran(&reply, &d, &id);
            assert!(!d.0.join("agreements").join(&id).join("lez-agreement.json").exists());
        }
    }

    #[test]
    fn a_directory_is_not_a_lez_agreement() {
        let (d, id) = data(Some(true));
        fs::create_dir(d.0.join("agreements").join(&id).join("lez-agreement.json")).unwrap();
        for name in ["address", "bootstrap"] {
            let err = cmd(name, &d, &id).unwrap_err();
            assert!(err.starts_with("lez_agreement_required: ") && err.contains("lez-agreement.json"), "{name}: {err}");
        }
        assert_eq!(bootstrapped(&d, &id), json!({}));
    }
}

#[cfg(test)]
mod ringdb_tests {
    //! Review RS L1 (F01): the wallet RPC the coordinator starts gets
    //! `--shared-ringdb-dir` from `wallet-rpc.json` (written by the pilot),
    //! else a folder inside its own data. A stand-in for `monero-wallet-rpc`
    //! records its arguments and exits; binds 127.0.0.1:19706 for the port
    //! check only (F01's block).

    use std::io::Write as _;

    use super::*;
    use xmr_attest_protocol::bip340;

    fn coordinator(tag: &str) -> (PathBuf, Coordinator, PathBuf) {
        let dir = std::env::temp_dir().join(format!("xmr-coordinator-f01-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        private_dir(&dir).unwrap();
        let dir = fs::canonicalize(&dir).unwrap();
        let out = dir.join("args");
        let bin = dir.join("monero-wallet-rpc");
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o700).open(&bin).unwrap();
        f.write_all(format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > '{0}.tmp' && mv '{0}.tmp' '{0}'\n", out.display()).as_bytes()).unwrap();
        drop(f);
        let registry = Registry::new(1, vec![Observer { observer_id: "observer-1".into(), public_key: bip340::public_key(&[1; 32]).unwrap() }], 1).unwrap();
        let cfg = json!({
            "network": "stagenet",
            "daemon": {"url": "http://127.0.0.1:19707", "tls_fingerprint": ""},
            "wallet_rpc_binary": bin.display().to_string(), "wallet_rpc_port": 19706,
            "app_id": "xmr-attestation-pilot-test", "confirmations_required": "10", "not_after_lez_height": "100",
            "deployment": registry_json(&registry),
            "observers": [{"observer_id": "observer-1", "api_url": "https://127.0.0.1:19708", "tls_fingerprint": hex::encode(&[1; 32]), "token_file": dir.join("token").display().to_string()}],
        });
        fs::write(dir.join("coordinator.json"), cfg.to_string()).unwrap();
        let c = Coordinator::open(&dir).unwrap();
        (dir, c, out)
    }

    fn ringdb_arg(c: &Coordinator, out: &Path) -> Vec<String> {
        let _ = fs::remove_file(out);
        let e = c.wallet_rpc().err().expect("the stand-in never answers");
        assert!(e.contains("wallet RPC"), "{e}");
        let args: Vec<String> = fs::read_to_string(out).expect("the stand-in ran").lines().map(str::to_string).collect();
        args.iter().enumerate().filter(|(_, a)| *a == "--shared-ringdb-dir").map(|(i, _)| args[i + 1].clone()).collect()
    }

    #[test]
    fn the_wallet_rpc_gets_the_pilots_ringdb_or_one_inside_its_own_data() {
        let (dir, c, out) = coordinator("ringdb");
        // No file (a coordinator run by hand): inside its own folder.
        assert_eq!(ringdb_arg(&c, &out), vec![dir.join("wallets/ringdb").display().to_string()]);
        // The pilot's file: the mode's ring database, made 0700.
        let ringdb = dir.join("data/stagenet/secrets/ringdb");
        fs::write(dir.join(WALLET_RPC_FILE), json!({"shared_ringdb_dir": ringdb.display().to_string()}).to_string()).unwrap();
        assert_eq!(ringdb_arg(&c, &out), vec![ringdb.display().to_string()]);
        assert_eq!(fs::metadata(&ringdb).unwrap().permissions().mode() & 0o777, 0o700);
        // A file that is there but wrong is refused before anything starts.
        for bad in [r#"{"shared_ringdb_dir":"relative/ringdb"}"#, r#"{"shared_ringdb_dir":"/r","x":1}"#, r#"{"shared_ringdb_dir":7}"#, "[]", "not json"] {
            fs::write(dir.join(WALLET_RPC_FILE), bad).unwrap();
            let _ = fs::remove_file(&out);
            let e = c.wallet_rpc().err().expect("refused");
            assert!(e.contains(WALLET_RPC_FILE), "{bad}: {e}");
            assert!(!out.exists(), "{bad}: nothing started");
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
