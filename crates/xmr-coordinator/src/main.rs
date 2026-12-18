//! `xmr-coordinator`: agreements, observer bootstrap, candidate selection and
//! the attestation package (`spec/OBSERVER-v1-alpha.md` section 6).
//!
//! ```text
//! xmr-coordinator deployment --threshold T --set-epoch E --observer ID=PUBKEY ...
//! xmr-coordinator create    --data DIR --amount ATOMIC
//! xmr-coordinator address   --data DIR --agreement ID
//! xmr-coordinator bootstrap --data DIR --agreement ID [--skip OBSERVER ...]
//! xmr-coordinator candidate --data DIR --agreement ID [--txid HEX --output-index N]
//! xmr-coordinator attest    --data DIR --agreement ID [--wait SECONDS]
//! xmr-coordinator show      --data DIR --agreement ID [--skip OBSERVER ...]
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
//!
//! 0.2.1 (design 1.4 D3, 3.2 D11, 3.3 D12, 2.5 D8):
//! - every per-observer fan-out (`bootstrap`, `candidate`, `attest`, `show`)
//!   asks the observers at once, one thread each, and each request may take
//!   `observer_timeout_seconds` of `coordinator.json` (default 120);
//! - `bootstrap` merges its results across runs: an observer that accepted
//!   it stays "ok" and is not asked again; nor is one named by `--skip`
//!   (the pilot's observers that refused a later pass, design section 17),
//!   whose entry is kept;
//! - `candidate` and `attest` ask only the observers whose bootstrap is
//!   "ok"; `attest` first posts the candidate again, in the same fan-out, to
//!   each of them without an accepted candidate (`candidate_results` in the
//!   agreement record);
//! - the daemon may be checked by its certificate authority (`tls_roots`):
//!   the daemon client checks it at each connection, and each wallet RPC
//!   start verifies it first and gives the wallet RPC that certificate's
//!   fingerprint as its pin.

mod attest;
mod chain;
mod client;
mod config;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use xmr_attest_protocol::{hex, recipient_commitment, verify_approvals, Approval, Observer, Registry, Statement};
use xmr_monero::daemon::DaemonClient;
use xmr_monero::keys::new_agreement_keys;
use xmr_monero::tls::{self, CaRefusal, DaemonTls, Roots};
use xmr_monero::wallet::{WalletNetwork, WalletRpc, WalletRpcConfig};
use xmr_pilot_json::{https_host_port, registry_json, statement_json, Agreement, Daemon};
use zeroize::Zeroizing;

use crate::attest::{summary, AttestIo, Outcome, Reply, ViewError};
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

/// The agreement record's per-observer answers to its current candidate,
/// merged across runs like `bootstrap` (0.2.1, design 1.4 D3); reset when
/// the candidate changes. A record without it (0.2.0) has none on record,
/// so `attest` posts the candidate again before it asks.
const CANDIDATE_RESULTS: &str = "candidate_results";

/// How long the CA check of the coordinator's daemon may take before a
/// wallet RPC start (design D8).
const CA_CHECK_TIMEOUT: Duration = Duration::from_secs(30);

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

    /// The coordinator's daemon: loopback, pinned, or (CA mode) checked by
    /// its certificate authority and host name at each connection.
    fn daemon(&self) -> Result<DaemonClient, String> {
        DaemonClient::with_tls(&self.cfg.daemon.url, Duration::from_secs(30), self.cfg.daemon_tls()?.as_ref())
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
        self.wallet_rpc_with(|host, port, roots| tls::verified_fingerprint(host, port, roots, CA_CHECK_TIMEOUT))
    }

    /// [`Coordinator::wallet_rpc`] with the CA check `verify` (tests use
    /// their own anchors).
    fn wallet_rpc_with(&self, verify: impl FnOnce(&str, u16, Roots) -> Result<[u8; 32], CaRefusal>) -> Result<WalletRpc, String> {
        // Before anything else: in CA mode, nothing starts unless the node
        // passes the check now.
        let daemon_tls_pin = wallet_daemon_pin(&self.cfg.daemon, verify)?;
        private_dir(&self.dir.join("wallets"))?;
        private_dir(&self.dir.join("logs"))?;
        let cfg = WalletRpcConfig {
            binary: self.cfg.wallet_rpc_binary.clone(),
            network: match self.cfg.network {
                xmr_attest_protocol::Network::Stagenet => WalletNetwork::Stagenet,
                _ => WalletNetwork::Regtest,
            },
            daemon_address: self.cfg.daemon.host_port().to_string(),
            daemon_tls_pin,
            // Read from the URL: a CA-mode daemon has no pin in its
            // configuration and is never trusted.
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

/// The pin a wallet RPC gets for the coordinator's daemon (design 2.5 D8,
/// outcome B): none on loopback; the configured pin; or, in CA mode, the
/// SHA-256 of the certificate that passes `verify` (the CA check for the
/// URL's host under its compiled-in roots) at this start. The wallet RPC
/// never gets a CA file, and never an unverified certificate.
fn wallet_daemon_pin(d: &Daemon, verify: impl FnOnce(&str, u16, Roots) -> Result<[u8; 32], CaRefusal>) -> Result<Option<[u8; 32]>, String> {
    match config::daemon_tls(d)? {
        None => Ok(None),
        Some(DaemonTls::Pin(pin)) => Ok(Some(pin)),
        Some(DaemonTls::Ca { roots, host }) => {
            let (_, port) = https_host_port(&d.url).ok_or("config.daemon.url: expected https://host:port")?;
            verify(&host, port, roots).map(Some).map_err(|r| {
                format!(
                    "the daemon {host}:{port} failed its certificate authority check ({}): no wallet RPC was started",
                    r.reason()
                )
            })
        }
    }
}

// ----- asking the observers -----------------------------------------------------

/// Run `f` for each observer at once, one thread each, and wait for all
/// (design 3.2 D11): results in `observers`' order. Each `f` is bounded by
/// the client's timeout (D12).
fn fan_out<T: Send>(observers: &[&Endpoint], f: impl Fn(&Endpoint) -> T + Sync) -> Vec<(String, T)> {
    let f = &f;
    std::thread::scope(|s| {
        let threads: Vec<_> = observers.iter().map(|e| (e.observer_id.clone(), s.spawn(move || f(e)))).collect();
        threads.into_iter().map(|(id, t)| (id, t.join().unwrap_or_else(|p| std::panic::resume_unwind(p)))).collect()
    })
}

/// An observer's reply in one word or two, as the records keep it.
fn outcome(reply: Result<Value, String>) -> String {
    match reply {
        Ok(reply) => summary(&reply),
        Err(err) => format!("unreachable {err}"),
    }
}

fn is_ok(v: Option<&Value>) -> bool {
    v.and_then(Value::as_str) == Some("ok")
}

/// The observers that accepted the agreement's bootstrap (design 1.4 D3):
/// the only ones `candidate` and `attest` ask. A 0.2.0 record that the
/// pilot carried on has all five.
fn bootstrapped(rec: &Value, observers: &[Endpoint]) -> Vec<Endpoint> {
    observers.iter().filter(|e| is_ok(rec["bootstrap"].get(&e.observer_id))).cloned().collect()
}

/// A bootstrap pass (design 1.4 D3): the observers not yet "ok" in `prior`
/// (the record's `bootstrap`) are asked at once, and their entries replaced
/// by this pass's outcome. An observer once "ok" stays "ok" and is not asked
/// again (the observer's bootstrap is idempotent, and its thread may be busy
/// scanning). Nor is an observer in `skip` (design section 17: one that
/// refused a later pass is not asked again for this agreement); its entry
/// stays as it was.
fn bootstrap_pass(
    prior: &Value,
    observers: &[Endpoint],
    skip: &[String],
    ask: impl Fn(&Endpoint) -> String + Sync,
) -> serde_json::Map<String, Value> {
    let mut merged = prior.as_object().cloned().unwrap_or_default();
    let to_ask: Vec<&Endpoint> =
        observers.iter().filter(|e| !is_ok(merged.get(&e.observer_id)) && !skip.contains(&e.observer_id)).collect();
    for (id, said) in fan_out(&to_ask, ask) {
        merged.insert(id, json!(said));
    }
    merged
}

/// A candidate pass (design 1.4 D3): only the observers that took the
/// bootstrap, and of those only the ones that have not accepted `cand` yet
/// (`candidate_results` of the record, kept while the candidate is the
/// same), are asked at once. Returns the answers of every bootstrapped
/// observer.
fn candidate_pass(rec: &Value, cand: &Value, observers: &[Endpoint], ask: impl Fn(&Endpoint) -> String + Sync) -> serde_json::Map<String, Value> {
    let prior = if rec["candidate"] == *cand { rec[CANDIDATE_RESULTS].as_object().cloned().unwrap_or_default() } else { serde_json::Map::new() };
    let boot = bootstrapped(rec, observers);
    let to_ask: Vec<&Endpoint> = boot.iter().filter(|e| !is_ok(prior.get(&e.observer_id))).collect();
    let mut fresh: BTreeMap<String, String> = fan_out(&to_ask, ask).into_iter().collect();
    boot.iter()
        .map(|e| {
            let said = fresh.remove(&e.observer_id).map(Value::from).unwrap_or_else(|| prior[&e.observer_id].clone());
            (e.observer_id.clone(), said)
        })
        .collect()
}

/// One observer's turn in an attest round (design 1.4 D3, draft 2): when it
/// has no accepted candidate on record, the candidate is posted first, in
/// the same thread; an answer other than "ok" is then its answer (it would
/// refuse the attest with `NoCandidate`). Each candidate answer is noted in
/// `reposted`.
fn candidate_then_attest(
    post: impl Fn(&str, &Value) -> Result<Value, String>,
    id_hex: &str,
    observer_id: &str,
    candidate: Option<&Value>,
    body: &Value,
    reposted: &Mutex<BTreeMap<String, String>>,
) -> Result<Value, String> {
    if let Some(cand) = candidate {
        let reply = post(&format!("/v1/agreements/{id_hex}/candidate"), cand);
        let said = outcome(reply.clone());
        reposted.lock().unwrap_or_else(|e| e.into_inner()).insert(observer_id.to_string(), said.clone());
        if said != "ok" {
            return reply;
        }
    }
    post(&format!("/v1/agreements/{id_hex}/attest"), body)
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
    let timeout = c.cfg.observer_timeout;
    let skip = args.all("skip");
    let results =
        bootstrap_pass(&rec["bootstrap"], &c.cfg.observers, skip, |e| outcome(call_observer(e, timeout, "POST", "/v1/agreements", Some(&body))));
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
    let (timeout, path) = (c.cfg.observer_timeout, format!("/v1/agreements/{id_hex}/candidate"));
    let results = candidate_pass(&rec, &body, &c.cfg.observers, |e| outcome(call_observer(e, timeout, "POST", &path, Some(&body))));
    rec["candidate"] = body;
    rec[CANDIDATE_RESULTS] = Value::Object(results.clone());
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
    /// The record's candidate, `{"txid", "output_index"}`.
    candidate: Value,
    /// Observers whose acceptance of that candidate is on record.
    candidate_ok: BTreeSet<String>,
    /// The candidate answers of this run's posts.
    reposted: Arc<Mutex<BTreeMap<String, String>>>,
}

impl AttestIo for LiveIo<'_> {
    fn expected_statement(&mut self) -> Result<Option<Statement>, ViewError> {
        let cfg = &self.c.cfg;
        chain::expected_statement(&mut self.daemon, cfg.nettype(), &cfg.chain_id(), self.agreement, &self.txid, self.output_index)
    }
    fn ask(&mut self, observers: &[Endpoint], hash: [u8; 32], body: &Value, replies: &Sender<Reply>) {
        for e in observers {
            let accepted = self.candidate_ok.contains(&e.observer_id)
                || self.reposted.lock().unwrap_or_else(|p| p.into_inner()).get(&e.observer_id).map(String::as_str) == Some("ok");
            let candidate = (!accepted).then(|| self.candidate.clone());
            let (e, body, replies, reposted) = (e.clone(), body.clone(), replies.clone(), self.reposted.clone());
            let (id_hex, timeout) = (self.id_hex.to_string(), self.c.cfg.observer_timeout);
            // Detached: the loop may return at t signatures while this
            // request is still in flight, and the command then exits.
            std::thread::spawn(move || {
                let post = |path: &str, b: &Value| call_observer(&e, timeout, "POST", path, Some(b));
                // Exactly one reply, even if the request panics: the loop
                // waits for every observer in flight.
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    candidate_then_attest(post, &id_hex, &e.observer_id, candidate.as_ref(), &body, &reposted)
                }))
                .unwrap_or_else(|_| Err("the request failed in the coordinator".into()));
                let _ = replies.send(Reply { observer_id: e.observer_id.clone(), hash, result });
            });
        }
    }
    fn wait(&mut self) -> Option<Duration> {
        let now = Instant::now();
        (now < self.deadline).then(|| (self.deadline - now).min(Duration::from_secs(5)))
    }
}

fn cmd_attest(c: &Coordinator, args: &Args) -> Result<Value, String> {
    let id_hex = args.one("agreement")?;
    let wait: u64 = match args.opt("wait") {
        Some(w) => dec(w, "--wait")?,
        None => 0,
    };
    let (mut rec, agreement) = c.load(id_hex)?;
    let cand = &rec["candidate"];
    let txid = cand["txid"].as_str().and_then(|t| hex::decode32(t).ok()).ok_or("no candidate yet; run candidate first")?;
    let output_index: u32 = dec(cand["output_index"].as_str().unwrap_or(""), "candidate.output_index")?;
    let candidate = json!({"txid": hex::encode(&txid), "output_index": output_index.to_string()});
    let candidate_ok: BTreeSet<String> = rec[CANDIDATE_RESULTS]
        .as_object()
        .map(|m| m.iter().filter(|(_, v)| is_ok(Some(v))).map(|(id, _)| id.clone()).collect())
        .unwrap_or_default();
    // Only the observers that took the bootstrap are asked (design 1.4 D3).
    let observers = bootstrapped(&rec, &c.cfg.observers);
    let daemon = c.daemon()?;
    let reposted = Arc::new(Mutex::new(BTreeMap::new()));
    let mut io = LiveIo {
        c,
        daemon,
        agreement: &agreement,
        txid,
        output_index,
        id_hex,
        deadline: Instant::now() + Duration::from_secs(wait),
        candidate,
        candidate_ok,
        reposted: reposted.clone(),
    };
    let result = attest::run(&mut io, &c.cfg.registry, &observers, id_hex);
    // The candidate answers of this run go on record, whatever the outcome,
    // so the next run does not post an accepted candidate again.
    let answers = std::mem::take(&mut *reposted.lock().unwrap_or_else(|p| p.into_inner()));
    if !answers.is_empty() {
        let mut results = rec[CANDIDATE_RESULTS].as_object().cloned().unwrap_or_default();
        for (id, said) in answers {
            if !is_ok(results.get(&id)) {
                results.insert(id, json!(said));
            }
        }
        rec[CANDIDATE_RESULTS] = Value::Object(results);
        write_atomic(&c.record_path(id_hex), &rec)?;
    }
    match result? {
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
    let (timeout, path) = (c.cfg.observer_timeout, format!("/v1/agreements/{id_hex}"));
    // `--skip observer-N` (repeatable, K2 of 0.2.1): an observer the caller
    // saw busy is not asked, so `show` never waits behind its work.
    let skip = args.all("skip");
    let all: Vec<&Endpoint> = c.cfg.observers.iter().filter(|e| !skip.contains(&e.observer_id)).collect();
    let mut observers: serde_json::Map<String, Value> =
        fan_out(&all, |e| call_observer(e, timeout, "GET", &path, None).unwrap_or_else(|err| json!({"error": err}))).into_iter().collect();
    for e in c.cfg.observers.iter().filter(|e| skip.contains(&e.observer_id)) {
        observers.insert(e.observer_id.clone(), json!({"skipped": "busy"}));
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

    /// K2 (0.2.1): `show --skip observer-N` does not ask that observer
    /// (the pilot saw it busy); the others are asked as before.
    #[test]
    fn show_skips_the_observers_named() {
        let (d, id_hex) = data(None);
        let dir = d.0.display().to_string();
        let argv: Vec<String> = ["xmr-coordinator", "show", "--data", dir.as_str(), "--agreement", id_hex.as_str(), "--skip", "observer-4", "--skip", "observer-2"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let v = run(&argv).unwrap();
        let obs = v["observers"].as_object().unwrap();
        assert_eq!(obs.len(), 5, "{v}");
        for i in 1..=5 {
            let o = &obs[&format!("observer-{i}")];
            if i == 2 || i == 4 {
                assert_eq!(o, &json!({"skipped": "busy"}));
            } else {
                assert!(o.get("error").is_some(), "observer-{i} asked (no token file): {o}");
            }
        }
        // Without --skip, all five are asked.
        let v = cmd("show", &d, &id_hex).unwrap();
        assert!(v["observers"].as_object().unwrap().values().all(|o| o.get("error").is_some()), "{v}");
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

#[cfg(test)]
mod parallel_tests {
    //! 0.2.1 (design 1.4 D3, 3.2 D11): the fan-out, the merged bootstrap,
    //! the candidate only for bootstrapped observers, and the candidate
    //! posted again before an attest. Stand-ins for the observers; no port.

    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn endpoints() -> Vec<Endpoint> {
        (1..=5u8)
            .map(|i| Endpoint {
                observer_id: format!("observer-{i}"),
                api_url: format!("https://127.0.0.1:{}", 47970 + u16::from(i)),
                tls_pin: [i; 32],
                token_file: PathBuf::from("/nonexistent"),
            })
            .collect()
    }

    /// A stand-in observer call that takes `ms`, counting how many run at
    /// once.
    struct Concurrency {
        now: AtomicUsize,
        most: AtomicUsize,
        calls: Mutex<Vec<String>>,
    }

    impl Concurrency {
        fn new() -> Concurrency {
            Concurrency { now: AtomicUsize::new(0), most: AtomicUsize::new(0), calls: Mutex::new(Vec::new()) }
        }
        fn call(&self, e: &Endpoint, ms: u64, said: &str) -> String {
            let n = self.now.fetch_add(1, Ordering::SeqCst) + 1;
            self.most.fetch_max(n, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(ms));
            self.now.fetch_sub(1, Ordering::SeqCst);
            self.calls.lock().unwrap().push(e.observer_id.clone());
            said.to_string()
        }
        fn calls(&self) -> Vec<String> {
            let mut c = self.calls.lock().unwrap().clone();
            c.sort();
            c
        }
    }

    #[test]
    fn bootstrap_asks_in_parallel_and_merges_across_runs() {
        let obs = endpoints();
        // First pass: 1, 2 and 4 accept, 3 is busy (times out), 5 is down.
        // All five at once: about 300 ms, not 1.5 s.
        let c = Concurrency::new();
        let started = Instant::now();
        let first = bootstrap_pass(&json!({}), &obs, &[], |e| match e.observer_id.as_str() {
            "observer-3" => c.call(e, 300, "unreachable timed out reading response"),
            "observer-5" => c.call(e, 300, "unreachable Connection refused"),
            _ => c.call(e, 300, "ok"),
        });
        assert!(started.elapsed() < Duration::from_millis(1200), "{:?}", started.elapsed());
        assert_eq!(c.most.load(Ordering::SeqCst), 5, "all five asked at once");
        assert_eq!(first.len(), 5);
        assert_eq!(first.values().filter(|v| is_ok(Some(v))).count(), 3);
        // Second pass: only 3 and 5 are asked; 3 accepts, 5 is still down;
        // 1, 2 and 4 stay ok (once ok, stays ok).
        let c = Concurrency::new();
        let second = bootstrap_pass(&Value::Object(first), &obs, &[], |e| match e.observer_id.as_str() {
            "observer-5" => c.call(e, 10, "unreachable Connection refused"),
            "observer-1" | "observer-2" | "observer-4" => c.call(e, 10, "rejected ShouldNotBeAsked"),
            _ => c.call(e, 10, "ok"),
        });
        assert_eq!(c.calls(), ["observer-3", "observer-5"]);
        let ok: Vec<&String> = second.iter().filter(|(_, v)| is_ok(Some(v))).map(|(k, _)| k).collect();
        assert_eq!(ok, ["observer-1", "observer-2", "observer-3", "observer-4"]);
        assert_eq!(second["observer-5"], "unreachable Connection refused");
        // A refusal replaces an earlier non-ok entry; an ok is never lost.
        let third = bootstrap_pass(&Value::Object(second), &obs, &[], |_| "rejected AgreementConflict".to_string());
        assert_eq!(third["observer-5"], "rejected AgreementConflict");
        assert_eq!(third["observer-1"], "ok");
        // Section 17: `--skip observer-5` (it refused a later pass): not
        // asked again, its refusal kept; the others without an ok are asked.
        let mut prior = third.clone();
        prior.insert("observer-3".into(), json!("unreachable timed out"));
        let c = Concurrency::new();
        let fourth = bootstrap_pass(&Value::Object(prior), &obs, &["observer-5".to_string()], |e| c.call(e, 1, "ok"));
        assert_eq!(c.calls(), ["observer-3"]);
        assert_eq!((fourth["observer-5"].as_str(), fourth["observer-3"].as_str()), (Some("rejected AgreementConflict"), Some("ok")));
        // A 0.2.0 record (all five ok): nobody is asked.
        let all_ok = json!({"observer-1": "ok", "observer-2": "ok", "observer-3": "ok", "observer-4": "ok", "observer-5": "ok"});
        let c = Concurrency::new();
        assert_eq!(Value::Object(bootstrap_pass(&all_ok, &obs, &[], |e| c.call(e, 1, "x"))), all_ok);
        assert!(c.calls().is_empty());
    }

    fn record(bootstrap: Value, candidate: Value, results: Option<Value>) -> Value {
        let mut rec = json!({"bootstrap": bootstrap, "candidate": candidate});
        if let Some(r) = results {
            rec[CANDIDATE_RESULTS] = r;
        }
        rec
    }

    fn cand(txid: u8) -> Value {
        json!({"txid": hex::encode(&[txid; 32]), "output_index": "0"})
    }

    #[test]
    fn candidate_asks_only_bootstrapped_observers_in_parallel_and_merges() {
        let obs = endpoints();
        let boot = json!({"observer-1": "ok", "observer-2": "ok", "observer-3": "unreachable timed out", "observer-4": "ok", "observer-5": "ok"});
        // First post: 1, 2, 4 and 5 at once (3 never took the bootstrap);
        // 5 is busy.
        let c = Concurrency::new();
        let started = Instant::now();
        let rec = record(boot.clone(), Value::Null, None);
        let first = candidate_pass(&rec, &cand(1), &obs, |e| match e.observer_id.as_str() {
            "observer-5" => c.call(e, 300, "unreachable timed out reading response"),
            _ => c.call(e, 300, "ok"),
        });
        assert!(started.elapsed() < Duration::from_millis(1000), "{:?}", started.elapsed());
        assert_eq!(c.most.load(Ordering::SeqCst), 4);
        assert_eq!(c.calls(), ["observer-1", "observer-2", "observer-4", "observer-5"]);
        assert_eq!(first.keys().cloned().collect::<Vec<_>>(), ["observer-1", "observer-2", "observer-4", "observer-5"]);
        // Same candidate again: only 5 is asked; the others stay ok.
        let rec = record(boot.clone(), cand(1), Some(Value::Object(first.clone())));
        let c = Concurrency::new();
        let second = candidate_pass(&rec, &cand(1), &obs, |e| c.call(e, 1, "ok"));
        assert_eq!(c.calls(), ["observer-5"]);
        assert!(second.values().all(|v| is_ok(Some(v))) && second.len() == 4);
        // Another candidate: the earlier answers do not count; all four
        // are asked again.
        let rec = record(boot, cand(1), Some(Value::Object(second)));
        let c = Concurrency::new();
        let third = candidate_pass(&rec, &cand(2), &obs, |e| c.call(e, 1, "rejected CandidateLocked"));
        assert_eq!(c.calls(), ["observer-1", "observer-2", "observer-4", "observer-5"]);
        assert!(third.values().all(|v| v == "rejected CandidateLocked"));
        // Never bootstrapped: nobody is asked.
        let c = Concurrency::new();
        assert!(candidate_pass(&record(json!({}), Value::Null, None), &cand(1), &obs, |e| c.call(e, 1, "ok")).is_empty());
        assert!(c.calls().is_empty());
    }

    #[test]
    fn attest_asks_only_bootstrapped_observers() {
        let rec = record(json!({"observer-2": "ok", "observer-3": "rejected AddressReused", "observer-5": "ok"}), Value::Null, None);
        let ids: Vec<String> = bootstrapped(&rec, &endpoints()).into_iter().map(|e| e.observer_id).collect();
        assert_eq!(ids, ["observer-2", "observer-5"]);
        assert!(bootstrapped(&json!({"bootstrap": {}}), &endpoints()).is_empty());
    }

    /// The paths one observer was sent, in order.
    fn posted(candidate: Option<&Value>, candidate_reply: Result<Value, String>) -> (Vec<String>, Result<Value, String>, BTreeMap<String, String>) {
        let paths = Mutex::new(Vec::new());
        let reposted = Mutex::new(BTreeMap::new());
        let post = |path: &str, body: &Value| {
            paths.lock().unwrap().push(path.to_string());
            if path.ends_with("/candidate") {
                assert_eq!(body, &cand(1));
                candidate_reply.clone()
            } else {
                assert_eq!(body, &json!({"statement": "00"}));
                Ok(json!({"status": "signed"}))
            }
        };
        let reply = candidate_then_attest(post, "ab", "observer-2", candidate, &json!({"statement": "00"}), &reposted);
        (paths.into_inner().unwrap(), reply, reposted.into_inner().unwrap())
    }

    #[test]
    fn attest_posts_the_candidate_first_where_none_is_on_record() {
        // Accepted on record: the attest only.
        let (paths, reply, reposted) = posted(None, Ok(json!({"status": "ok"})));
        assert_eq!(paths, ["/v1/agreements/ab/attest"]);
        assert_eq!(reply, Ok(json!({"status": "signed"})));
        assert!(reposted.is_empty());
        // Not on record: the candidate, then the attest, in that order.
        let (paths, reply, reposted) = posted(Some(&cand(1)), Ok(json!({"status": "ok", "phase": "candidate"})));
        assert_eq!(paths, ["/v1/agreements/ab/candidate", "/v1/agreements/ab/attest"]);
        assert_eq!(reply, Ok(json!({"status": "signed"})));
        assert_eq!(reposted["observer-2"], "ok");
        // A candidate it does not accept is its answer; no attest is sent.
        for (answer, said) in [
            (Ok(json!({"status": "rejected", "reason": "CandidateLocked"})), "rejected CandidateLocked"),
            (Ok(json!({"status": "retryable", "reason": "StorageError"})), "retryable StorageError"),
            (Err("timed out reading response".to_string()), "unreachable timed out reading response"),
        ] {
            let (paths, reply, reposted) = posted(Some(&cand(1)), answer.clone());
            assert_eq!(paths, ["/v1/agreements/ab/candidate"]);
            assert_eq!(reply, answer);
            assert_eq!(reposted["observer-2"], said);
        }
    }

    #[test]
    fn fan_out_keeps_the_observers_order() {
        let obs = endpoints();
        let all: Vec<&Endpoint> = obs.iter().rev().collect();
        let out = fan_out(&all, |e| {
            // The last asked answers first.
            let i: u64 = e.observer_id.strip_prefix("observer-").unwrap().parse().unwrap();
            std::thread::sleep(Duration::from_millis(20 * i));
            i
        });
        assert_eq!(out.iter().map(|(_, i)| *i).collect::<Vec<_>>(), [5, 4, 3, 2, 1]);
        assert!(fan_out(&[], |_: &Endpoint| 0).is_empty());
    }
}

#[cfg(test)]
mod ca_tests {
    //! Design 2.5 D8, outcome B: in CA mode each wallet RPC start verifies
    //! the coordinator's node first and gives the wallet RPC the verified
    //! certificate's fingerprint as its pin. A stand-in for
    //! `monero-wallet-rpc` records its arguments and exits; the start's
    //! port check binds 127.0.0.1:19705 (the root suites' block, D27).

    use std::io::Write as _;

    use super::*;
    use xmr_attest_protocol::bip340;

    fn coordinator(tag: &str, daemon: Value) -> (PathBuf, Coordinator, PathBuf) {
        let dir = std::env::temp_dir().join(format!("xmr-coordinator-ca-{tag}-{}", std::process::id()));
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
            "daemon": daemon,
            "wallet_rpc_binary": bin.display().to_string(), "wallet_rpc_port": 19705,
            "app_id": "xmr-attestation-pilot-test", "confirmations_required": "10", "not_after_lez_height": "100",
            "observer_timeout_seconds": "120",
            "deployment": registry_json(&registry),
            "observers": [{"observer_id": "observer-1", "api_url": "https://127.0.0.1:19708", "tls_fingerprint": hex::encode(&[1; 32]), "token_file": dir.join("token").display().to_string()}],
        });
        fs::write(dir.join("coordinator.json"), cfg.to_string()).unwrap();
        let c = Coordinator::open(&dir).unwrap();
        (dir, c, out)
    }

    fn args(out: &Path) -> Vec<String> {
        fs::read_to_string(out).expect("the stand-in ran").lines().map(str::to_string).collect()
    }

    fn after<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
        args.iter().position(|a| a == flag).map(|i| args[i + 1].as_str())
    }

    #[test]
    fn each_wallet_rpc_start_verifies_a_ca_node_and_pins_what_passed() {
        let kernal = json!({"url": "https://stagenet.xmr.kernal.eu:38089", "tls_fingerprint": "", "tls_roots": "kernal"});
        let (dir, c, out) = coordinator("valid", kernal);
        // The daemon client is built for CA mode (no connection yet).
        assert!(c.daemon().is_ok());
        let checked = Mutex::new(Vec::new());
        for fp in [[0x4e; 32], [0x5f; 32]] {
            let _ = fs::remove_file(&out);
            let e = c
                .wallet_rpc_with(|host, port, roots| {
                    checked.lock().unwrap().push((host.to_string(), port, roots));
                    Ok(fp)
                })
                .err()
                .expect("the stand-in never answers");
            assert!(e.contains("wallet RPC"), "{e}");
            let a = args(&out);
            // The certificate verified at this start, and nothing else.
            assert_eq!(after(&a, "--daemon-ssl-allowed-fingerprints"), Some(hex::encode(&fp).as_str()), "{a:?}");
            assert_eq!(after(&a, "--daemon-address"), Some("stagenet.xmr.kernal.eu:38089"));
            assert!(!a.iter().any(|x| x == "--trusted-daemon" || x.contains("ca-certificates")), "{a:?}");
        }
        // Verified at each start, for the URL's host and port, with its roots.
        let expected = ("stagenet.xmr.kernal.eu".to_string(), 38089, Roots::Kernal);
        assert_eq!(*checked.lock().unwrap(), [expected.clone(), expected]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_ca_node_that_fails_its_check_gets_no_wallet_rpc() {
        let boldsuck = json!({"url": "https://xmr-lux.boldsuck.org:38081", "tls_fingerprint": "", "tls_roots": "boldsuck"});
        let (dir, c, out) = coordinator("refused", boldsuck);
        for refusal in [
            CaRefusal::NotValidForName { seen: [9; 32] },
            CaRefusal::Expired { seen: [9; 32] },
            CaRefusal::UnknownIssuer { seen: [9; 32] },
            CaRefusal::Other { seen: None, why: "connection refused".into() },
        ] {
            let e = c
                .wallet_rpc_with(|_, _, roots| {
                    assert_eq!(roots, Roots::Boldsuck);
                    Err(refusal.clone())
                })
                .err()
                .expect("refused");
            assert!(e.contains("failed its certificate authority check") && e.contains(&refusal.reason()), "{e}");
            assert!(!out.exists(), "nothing was started");
            assert!(!dir.join("wallets").exists(), "nothing was written");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pin_and_loopback_daemons_are_not_checked_again() {
        let pinned = json!({"url": "https://node.example:38081", "tls_fingerprint": "ab".repeat(32)});
        let (dir, c, out) = coordinator("pin", pinned);
        let e = c.wallet_rpc_with(|_, _, _| panic!("no CA check in pin mode")).err().expect("stand-in");
        assert!(e.contains("wallet RPC"), "{e}");
        let a = args(&out);
        assert_eq!(after(&a, "--daemon-ssl-allowed-fingerprints"), Some("ab".repeat(32).as_str()));
        assert!(!a.iter().any(|x| x == "--trusted-daemon"));
        let _ = fs::remove_dir_all(&dir);
        let (dir, c, out) = coordinator("loopback", json!({"url": "http://127.0.0.1:19707", "tls_fingerprint": ""}));
        let _ = c.wallet_rpc_with(|_, _, _| panic!("no CA check on loopback")).err().expect("stand-in");
        let a = args(&out);
        assert!(a.iter().any(|x| x == "--trusted-daemon") && after(&a, "--daemon-ssl-allowed-fingerprints").is_none(), "{a:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// The real CA check against a local TLS server with a test CA (the
    /// compiled-in roots are swapped for the test root): the pin is that
    /// server's leaf; a leaf for another name starts nothing.
    #[test]
    #[ignore = "binds 127.0.0.1:19500 (C4a's block)"]
    fn e2e_the_wallet_rpc_gets_the_leaf_that_passed() {
        use xmr_monero::tls::testing::{serve, TestPki};
        let pki = TestPki::new("C4a test");
        for (names, passes) in [(&["localhost"][..], true), (&["elsewhere.example"][..], false)] {
            let leaf = pki.leaf(names, false);
            let fp = leaf.fingerprint;
            let listener = std::net::TcpListener::bind(("127.0.0.1", 19500)).expect("port 19500");
            let server = serve(listener, leaf, 1, "{}");
            let daemon = json!({"url": "https://localhost:19500", "tls_fingerprint": "", "tls_roots": "kernal"});
            let (dir, c, out) = coordinator(if passes { "e2e-valid" } else { "e2e-name" }, daemon);
            let anchors = pki.anchors();
            let e = c
                .wallet_rpc_with(|host, port, _| tls::verified_fingerprint_with(host, port, anchors, Duration::from_secs(10)))
                .err()
                .expect("stand-in or refusal");
            // `serve` counts only the handshakes the client completed.
            let completed = server.join().unwrap();
            if passes {
                assert_eq!(completed, 1, "one handshake: {e}");
                assert_eq!(after(&args(&out), "--daemon-ssl-allowed-fingerprints"), Some(hex::encode(&fp).as_str()));
            } else {
                assert!(e.contains("not_valid_for_name") && !out.exists(), "{e}");
            }
            let _ = fs::remove_dir_all(&dir);
        }
    }
}
