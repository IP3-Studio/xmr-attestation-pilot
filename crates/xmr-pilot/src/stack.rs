//! A mode's stack: its first-use setup, starting it, stopping it, and
//! stopping a stack that a crash left behind (`APP` sections 2 and 3).
//!
//! Dev: one `monerod --regtest --offline` with its own chain folder, the
//! payer's `monero-wallet-rpc` (mined to maturity at setup), five
//! `xmr-observer serve` on that daemon (no cross-check, no tip-age check,
//! K = 10) and the coordinator on it. Stagenet: five observers on public
//! nodes, each pinned and cross-checked against another operator's node as
//! `scripts/phase_c_stagenet.py` assigns them, the coordinator on a pinned
//! node, and the alpha's funder wallet opened through `WalletRpc`.
//!
//! Stopping fits one 6 s budget ([`stop_run_for`], `APP` section 2): the
//! process groups of running LEZ CLIs are killed first; then, in parallel,
//! the coordinator command (its group, with the wallet RPC it started), the
//! observers (`POST /v1/shutdown`: an observer has no SIGTERM handler, so a
//! signal would orphan its wallet RPC), the payer's or funder's wallet RPC
//! (`stop_wallet`; with a transfer in flight, only after the in-flight hook
//! has marked its intent uncertain), monerod (`stop_daemon`) and the LEZ
//! sequencer the pilot owns (`lez_standalone.py stop`). Each step falls back
//! to signals, and every child group still alive at 6.5 s gets SIGKILL, well
//! within the 8 seconds the backend waits. [`stop_stale`] sweeps what a crash
//! left; [`reset_dev`] and [`clear_failed_dev_init`] delete only when nothing
//! of theirs is alive.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use xmr_attest_protocol::{hex, Registry};
use xmr_monero::daemon::DaemonClient;
use xmr_monero::wallet::{WalletNetwork, WalletRpc, WalletRpcConfig};
use xmr_pilot_json::parse_registry;
use zeroize::Zeroizing;

use crate::chain::DevDaemon;
use crate::coordinator::{run_captured, run_cli, Coordinator, Lane};
use crate::layout::{self, Layout, ModeDir, Ports, APP_ID, ASSIGN, CA_NODES, COORD_ORDER, FUNDER_ORDER, K, NODES, OBSERVERS, THRESHOLD, WALLET_CONNECTIONS_PER_NODE};
use crate::observer_api::ObserverApi;
use crate::pins::{NodeCheck, NodeSeen, Trust};
use crate::procs::{self, Proc};
use crate::protocol::{Mode, MAX_AMOUNT_ATOMIC};
use crate::util::{now, private_dir, read_json, scrub, write_json_atomic, write_private};

pub const SETUP_FORMAT: &str = "xmr-pilot-setup/v1";

/// The stagenet observer set's epoch from 0.2.0 on (design 1.2, review-
/// security L6). 0.1.0 used 201 and may have registered that set on the
/// user's own v1 zone; 0.2.0 has its own chain, so a 0.1.0 set is never
/// carried over: one set, one zone.
pub const STAGENET_SET_EPOCH: u64 = 202;

/// The `set_epoch` a new setup of `mode` uses: dev's from `layout`, and
/// [`STAGENET_SET_EPOCH`] on stagenet.
pub fn set_epoch(mode: Mode) -> u64 {
    match mode {
        Mode::Stagenet => STAGENET_SET_EPOCH,
        Mode::Dev => layout::set_epoch(Mode::Dev),
    }
}

/// Whether a saved `setup.json` (its JSON) belongs to an earlier version's
/// stagenet set: its deployment's `set_epoch` is not this version's. Such a
/// file is never loaded as this version's setup.
fn is_retired_stagenet_setup(mode: Mode, v: &Value) -> bool {
    if mode != Mode::Stagenet {
        return false;
    }
    let e = &v["deployment"]["set_epoch"];
    e.as_u64().or_else(|| e.as_str().and_then(|s| s.parse().ok())) != Some(STAGENET_SET_EPOCH)
}

/// Move an earlier version's stagenet `setup.json` aside, to
/// `setup.retired-epoch-<E>-<unix time>.json` beside it (kept, never
/// deleted), so that the first start of this version sets up a new set.
/// The observers' keys are kept: the new epoch alone gives a new set id.
/// Returns the new name of a file moved aside.
pub fn retire_old_setup(md: &ModeDir) -> Result<Option<PathBuf>, String> {
    let path = md.setup_file();
    if md.mode != Mode::Stagenet || !path.exists() {
        return Ok(None);
    }
    let v = read_json(&path)?;
    if !is_retired_stagenet_setup(md.mode, &v) {
        return Ok(None);
    }
    let e = &v["deployment"]["set_epoch"];
    let epoch = e.as_u64().map(|e| e.to_string()).or_else(|| e.as_str().map(str::to_owned)).unwrap_or_else(|| "unknown".into());
    let epoch: String = epoch.chars().filter(char::is_ascii_alphanumeric).take(20).collect();
    let to = md.root.join(format!("setup.retired-epoch-{epoch}-{}.json", now()));
    fs::rename(&path, &to).map_err(|e| format!("the earlier version's stagenet setup could not be moved aside: {e}"))?;
    crate::diag!("an earlier version's stagenet setup (set epoch {epoch}) was moved aside; a new set with epoch {STAGENET_SET_EPOCH} is set up");
    Ok(Some(to))
}

/// What a mode's first start sets up once: the observers' keys (in their
/// folders), the deployment, the observers' API certificate pins and, on
/// stagenet, the nodes' certificate pins. Public data only.
///
/// 0.2.1 (D10): `setup.json` keeps 0.2.0's shape. `node_pins` holds one
/// entry per node that passed at some start (for kernal and boldsuck the
/// last certificate seen) and may lack a node that waited at the first
/// setup. A recorded pin is context for a question, never a reason to pass
/// (D1, `pins`). The file also holds `node_trust`, the CA nodes
/// (`{"boldsuck":"ca","kernal":"ca"}`, from [`CA_NODES`]); it is checked
/// when loaded and not kept here, so this struct keeps 0.2.0's fields.
#[derive(Debug, Clone)]
pub struct Setup {
    pub registry: Registry,
    pub deployment: Value,
    /// Observer `i` at index `i - 1`.
    pub api_pins: Vec<[u8; 32]>,
    /// Stagenet: by node; a node may be missing (D10).
    pub node_pins: BTreeMap<String, [u8; 32]>,
    /// The port base the mode was set up with (`APP` section 3). `None`
    /// for a setup written before bases existed, which always used 18700.
    pub port_base: Option<u16>,
}

impl Setup {
    pub fn load(md: &ModeDir) -> Result<Option<Setup>, String> {
        let path = md.setup_file();
        if !path.exists() {
            return Ok(None);
        }
        let v = read_json(&path)?;
        if v["format"].as_str() != Some(SETUP_FORMAT) || v["mode"].as_str() != Some(md.mode.name()) {
            return Err("setup.json is not this version's setup for this mode".into());
        }
        // RS L6: a 0.1.0 stagenet set (epoch 201) is not this version's
        // set; the next start moves it aside ([`retire_old_setup`]).
        if is_retired_stagenet_setup(md.mode, &v) {
            return Ok(None);
        }
        let registry = parse_registry(&v["deployment"], "setup.deployment")?;
        let api_pins = v["api_pins"]
            .as_array()
            .filter(|a| a.len() == OBSERVERS)
            .and_then(|a| a.iter().map(|p| p.as_str().and_then(|s| hex::decode32(s).ok())).collect::<Option<Vec<_>>>())
            .ok_or("setup.json: api_pins")?;
        let mut node_pins = BTreeMap::new();
        if md.mode == Mode::Stagenet {
            let recorded = v["node_pins"].as_object().ok_or("setup.json: node_pins")?;
            for (name, ..) in NODES {
                // D10: a node that waited at the first setup has no entry.
                if let Some(p) = recorded.get(name) {
                    let pin = p.as_str().and_then(|s| hex::decode32(s).ok()).ok_or("setup.json: node_pins")?;
                    node_pins.insert(name.to_string(), pin);
                }
            }
            match &v["node_trust"] {
                Value::Null => {}
                t => {
                    let ok = t.as_object().is_some_and(|m| {
                        m.iter().all(|(k, x)| layout::node(k).is_some() && matches!(x.as_str(), Some("ca") | Some("pin")))
                    });
                    if !ok {
                        return Err("setup.json: node_trust".into());
                    }
                }
            }
        }
        let port_base = match &v["port_base"] {
            Value::Null => None,
            b => Some(
                b.as_u64()
                    .and_then(|b| u16::try_from(b).ok())
                    .filter(|b| layout::check_base(*b).is_ok())
                    .ok_or("setup.json: port_base")?,
            ),
        };
        Ok(Some(Setup { registry, deployment: v["deployment"].clone(), api_pins, node_pins, port_base }))
    }

    /// The base this mode's ports come from: the recorded one, else 18700.
    pub fn base(&self) -> u16 {
        self.port_base.unwrap_or(layout::DEFAULT_BASE)
    }

    fn save(&self, md: &ModeDir) -> Result<(), String> {
        let mut v = json!({
            "format": SETUP_FORMAT,
            "mode": md.mode.name(),
            "deployment": self.deployment,
            "api_pins": self.api_pins.iter().map(|p| hex::encode(p)).collect::<Vec<_>>(),
            "node_pins": self.node_pins.iter().map(|(k, p)| (k.clone(), json!(hex::encode(p)))).collect::<serde_json::Map<_, _>>(),
            "port_base": self.base(),
            "created_at": now(),
        });
        if md.mode == Mode::Stagenet {
            v["node_trust"] = node_trust();
        }
        write_json_atomic(&md.setup_file(), &v)
    }
}

/// `setup.json`'s `node_trust` (D10): `{"boldsuck":"ca","kernal":"ca"}`.
pub fn node_trust() -> Value {
    Value::Object(CA_NODES.iter().map(|c| (c.0.to_string(), json!("ca"))).collect())
}

/// Whether the stagenet `setup.json` lacks this version's `node_trust`
/// (a 0.2.0 file): the next check that passes saves it.
fn lacks_node_trust(md: &ModeDir) -> bool {
    md.mode == Mode::Stagenet && read_json(&md.setup_file()).map(|v| v["node_trust"] != node_trust()).unwrap_or(true)
}

/// Node `name`'s daemon endpoint as observer.json and coordinator.json take
/// it (shared input ENDPOINT_JSON): `{"url","tls_fingerprint":HEX}` for a
/// pin, `{"url","tls_fingerprint":"","tls_roots":"kernal"|"boldsuck"}` in
/// CA mode.
pub fn node_endpoint(name: &str, trust: &Trust) -> Result<Value, String> {
    let (_, _, host, port) = layout::node(name).ok_or("unknown node")?;
    let url = format!("https://{host}:{port}");
    Ok(match trust {
        Trust::Pin(p) => json!({"url": url, "tls_fingerprint": hex::encode(p)}),
        Trust::Ca { roots, .. } => json!({"url": url, "tls_fingerprint": "", "tls_roots": roots.name()}),
    })
}

/// The pilot's daemon client for node `name` (its own chain reads, design
/// D2): pinned, or in CA mode, checked again at each connection.
fn node_client(name: &str, trust: &Trust, timeout: Duration) -> Result<DaemonClient, String> {
    let (_, _, host, port) = layout::node(name).ok_or("unknown node")?;
    let url = format!("https://{host}:{port}");
    let tls = match trust {
        Trust::Pin(p) => xmr_monero::DaemonTls::Pin(*p),
        Trust::Ca { roots, .. } => xmr_monero::DaemonTls::Ca {
            roots: xmr_monero::tls::Roots::from_name(roots.name()).ok_or("an unknown root set")?,
            host: host.to_string(),
        },
    };
    DaemonClient::with_tls(&url, timeout, Some(&tls))
}

/// Run one of the alpha's programs and read the one line of 64 lowercase
/// hex characters it prints (a key, a fingerprint).
fn hex_line(bin: &Path, args: &[String], lane: &Lane, what: &str) -> Result<[u8; 32], String> {
    let (ok, out) = run_captured(&bin.to_path_buf(), args, lane, Duration::from_secs(60)).map_err(|e| format!("{what}: {}", e.text()))?;
    let line = out.trim();
    match hex::decode32(line) {
        Ok(v) if ok => Ok(v),
        _ => Err(format!("{what}: no answer")),
    }
}

/// Set the mode up on first use, or load what was set up, with the default
/// port base (18700). [`ensure_setup_at`] takes the base.
pub fn ensure_setup(
    layout: &Layout,
    md: &ModeDir,
    lane: &Lane,
    progress: &dyn Fn(&str),
    cancelled: &dyn Fn() -> bool,
) -> Result<Setup, String> {
    ensure_setup_at(layout, md, lane, progress, cancelled, layout::DEFAULT_BASE)
}

/// The 0.2.0 entry point, kept until the engine moves to
/// [`ensure_setup_planned`] (P1b): the same check, but any waiting node
/// stops the start, as in 0.2.0.
pub fn ensure_setup_at(
    layout: &Layout,
    md: &ModeDir,
    lane: &Lane,
    progress: &dyn Fn(&str),
    cancelled: &dyn Fn() -> bool,
    base: u16,
) -> Result<Setup, String> {
    let (setup, plan) = ensure_setup_planned(layout, md, lane, progress, cancelled, base)?;
    match plan.check.wait.values().next() {
        Some(w) => Err(w.text.clone()),
        None => Ok(setup),
    }
}

/// Set the mode up on first use with port base `base`, which `setup.json`
/// then records, or load what was set up; on stagenet, check the five nodes
/// (design D1) and plan the start: which observers run and the
/// coordinator's and funder's nodes (D2). A mode set up with another base
/// is refused ("this mode was set up with port base N", `APP` section 3).
/// Fewer than [`THRESHOLD`] runnable observers stop the start with one
/// message naming every waiting node ([`plan_start`]); the questions are
/// asked either way.
pub fn ensure_setup_planned(
    layout: &Layout,
    md: &ModeDir,
    lane: &Lane,
    progress: &dyn Fn(&str),
    cancelled: &dyn Fn() -> bool,
    base: u16,
) -> Result<(Setup, StartPlan), String> {
    let look = |name: &str, host: &str, port: u16, lane: &Lane| look_node(layout, name, host, port, lane);
    ensure_setup_with(layout, md, lane, progress, cancelled, base, &look, &crate::pins::emit)
}

/// What a stagenet node shows now: the observer's `tls-verify` for a CA
/// node, `tls-fingerprint` for the others (tests give a stand-in).
type NodeLook<'a> = &'a (dyn Fn(&str, &str, u16, &Lane) -> NodeSeen + Sync);

/// Run `xmr-observer tls-verify HOST:PORT --roots NAME` (CA nodes, shared
/// input TLS_VERIFY_CLI) or `tls-fingerprint HOST:PORT` (pinned nodes):
/// one handshake each, which only reads the certificate.
pub fn look_node(layout: &Layout, name: &str, host: &str, port: u16, lane: &Lane) -> NodeSeen {
    let obs = &layout.programs.observer;
    let at = format!("{host}:{port}");
    match layout::ca_roots(name) {
        Some(roots) => {
            let args = ["tls-verify".to_string(), at, "--roots".into(), roots.name().into()];
            match run_captured(&obs.to_path_buf(), &args, lane, Duration::from_secs(60)) {
                Ok((true, out)) => parse_tls_verify(&out).unwrap_or_else(NodeSeen::Unreachable),
                Ok((false, _)) => NodeSeen::Unreachable("tls-verify saw no certificate".into()),
                Err(e) => NodeSeen::Unreachable(format!("tls-verify: {}", e.text())),
            }
        }
        None => match hex_line(obs, &["tls-fingerprint".into(), at], lane, &format!("fetching the certificate of the stagenet node {name}")) {
            Ok(fingerprint) => NodeSeen::Pinless { fingerprint },
            Err(e) => NodeSeen::Unreachable(e),
        },
    }
}

/// `tls-verify`'s line: `{"valid":bool,"fingerprint":HEX,"reason":null|TEXT}`
/// (the last non-empty line of its output), strictly.
pub fn parse_tls_verify(out: &str) -> Result<NodeSeen, String> {
    let line = out.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("");
    let text = |e: xmr_pilot_json::BadJson| format!("tls-verify: {}", e.0);
    let v = xmr_pilot_json::strict_json::parse(line.as_bytes()).map_err(text)?;
    let o = xmr_pilot_json::strict_json::object(&v, &["valid", "fingerprint", "reason"], "tls-verify").map_err(text)?;
    let valid = o.bool("valid").map_err(text)?;
    let fingerprint = o.hex32("fingerprint").map_err(text)?;
    let reason = match o.value("reason") {
        Value::Null => None,
        Value::String(r) => Some(r.chars().filter(|c| !c.is_control()).take(200).collect()),
        _ => return Err("tls-verify.reason: expected null or a text".into()),
    };
    if valid && reason.is_some() {
        return Err("tls-verify: a valid certificate with a reason".into());
    }
    Ok(NodeSeen::Checked { valid, fingerprint, reason })
}

/// What each of `names` shows now, looked at once (each on its own lane, so
/// the check takes one handshake's time).
fn look_nodes(look: NodeLook, names: &[&str]) -> BTreeMap<String, NodeSeen> {
    thread::scope(|sc| {
        let jobs: Vec<_> = NODES
            .iter()
            .filter(|n| names.contains(&n.0))
            .map(|&(name, _, host, port)| (name, sc.spawn(move || look(name, host, port, &Lane::default()))))
            .collect();
        jobs.into_iter()
            .map(|(name, job)| (name.to_string(), job.join().unwrap_or_else(|_| NodeSeen::Unreachable("the check panicked".into()))))
            .collect()
    })
}

/// [`ensure_setup_planned`] with the node look `look` and the questions'
/// outbox `out`.
#[allow(clippy::too_many_arguments)]
fn ensure_setup_with(
    layout: &Layout,
    md: &ModeDir,
    lane: &Lane,
    progress: &dyn Fn(&str),
    cancelled: &dyn Fn() -> bool,
    base: u16,
    look: NodeLook,
    out: &dyn Fn(&Value),
) -> Result<(Setup, StartPlan), String> {
    let check = || if cancelled() { Err("stopped while setting up".to_string()) } else { Ok(()) };
    layout::check_mode_start(md.mode, base, &layout.data)?;
    if retire_old_setup(md)?.is_some() {
        progress("This version sets up its own stagenet observer set; the earlier version's set is kept aside, unused.");
    }
    // At every stagenet start each node is looked at and judged on its own
    // before any node is used (D1; RS L5, VB2-1 in 0.2.0). A node that
    // passes has its certificate recorded (D10); one that waits is shown
    // and asked, and its observers wait.
    let check_nodes = |pins: &mut BTreeMap<String, [u8; 32]>| -> Result<NodeCheck, String> {
        progress("Checking the certificates of the five stagenet nodes…");
        check()?;
        let names: Vec<&str> = NODES.iter().map(|n| n.0).collect();
        let seen = look_nodes(look, &names);
        check()?;
        Ok(crate::pins::check_nodes(md, pins, &seen, out))
    };
    if let Some(mut s) = Setup::load(md)? {
        layout::check_recorded_base(Some(s.base()), base)?;
        if md.mode == Mode::Dev {
            return Ok((s, StartPlan::dev()));
        }
        let before = s.node_pins.clone();
        let nodes = check_nodes(&mut s.node_pins)?;
        if s.node_pins != before || lacks_node_trust(md) {
            s.save(md)?;
        }
        let plan = plan_start(md.mode, nodes)?;
        return Ok((s, plan));
    }
    progress(&format!("Setting up {} mode (first use): observer keys and the deployment…", md.mode.name()));
    private_dir(&md.root)?;
    private_dir(&md.observers_dir())?;
    let obs = &layout.programs.observer;
    let mut keys = Vec::new();
    let mut api_pins = Vec::new();
    for i in 1..=OBSERVERS {
        check()?;
        let dir = md.observer_dir(i).display().to_string();
        // A key made by an earlier, interrupted setup is kept: `init`
        // refuses to replace one.
        let cmd = if md.observer_dir(i).join("secrets").join("observer.key").exists() { "public-key" } else { "init" };
        keys.push(hex_line(obs, &[cmd.into(), "--data".into(), dir.clone()], lane, &format!("observer-{i} key"))?);
        api_pins.push(hex_line(obs, &["api-fingerprint".into(), "--data".into(), dir], lane, &format!("observer-{i} API certificate"))?);
    }
    let full = deployment_args(md.mode, &keys);
    let deployment = run_cli(&layout.programs.coordinator, &full, lane, Duration::from_secs(60)).map_err(|e| format!("deployment: {}", e.text()))?;
    let registry = parse_registry(&deployment, "deployment")?;
    let mut node_pins = BTreeMap::new();
    let nodes = if md.mode == Mode::Stagenet { Some(check_nodes(&mut node_pins)?) } else { None };
    // Saved with the nodes that passed (D10): a node that waits is pinned
    // only once it passes, at a later check.
    let setup = Setup { registry, deployment, api_pins, node_pins, port_base: Some(base) };
    setup.save(md)?;
    let plan = match nodes {
        Some(nodes) => plan_start(md.mode, nodes)?,
        None => StartPlan::dev(),
    };
    Ok((setup, plan))
}

/// The coordinator's and the funder's nodes for one start (design D2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChosenNodes {
    pub coordinator: &'static str,
    /// `None`: no node can take the funder; the funder is unavailable and
    /// the stack runs.
    pub funder: Option<&'static str>,
}

/// What a start runs with (design D1, D2): the node check, the observers
/// that run, and the chosen nodes. Dev: all five observers, no nodes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartPlan {
    /// Empty in dev.
    pub check: NodeCheck,
    /// Observers 1 to 5 that run.
    pub runnable: BTreeSet<usize>,
    /// Stagenet only.
    pub nodes: Option<ChosenNodes>,
}

impl StartPlan {
    pub fn dev() -> StartPlan {
        StartPlan { check: NodeCheck::default(), runnable: (1..=OBSERVERS).collect(), nodes: None }
    }

    /// The 0.2.0 plan of a loaded setup, for the 0.2.0 entry points: every
    /// node with a recorded pin passes by it, a node without one waits.
    /// Tests only (VR V5): a recorded pin alone never passes in a start
    /// (D1, R1-H1).
    #[cfg(test)]
    pub fn from_setup(mode: Mode, setup: &Setup) -> StartPlan {
        if mode == Mode::Dev {
            return StartPlan::dev();
        }
        let check = NodeCheck::passing(|n| setup.node_pins.get(n).map(|p| Trust::Pin(*p)));
        let runnable = runnable(&check);
        let nodes = choose_nodes(&check, &runnable).ok();
        StartPlan { check, runnable, nodes }
    }

    /// Node `name`'s trust at this start, if it passed.
    pub fn trust(&self, name: &str) -> Option<&Trust> {
        self.check.pass.get(name)
    }

    /// The waiting nodes that observer `i` (1 to 5) uses: empty for an
    /// observer that runs.
    pub fn waiting_for(&self, i: usize) -> Vec<String> {
        let (main, cross) = ASSIGN[i - 1];
        [main, cross].into_iter().filter(|n| self.check.wait.contains_key(*n)).map(str::to_string).collect()
    }

    /// The state's `nodes` (shared input STATE): `{"coordinator", "funder":
    /// NODE|null, "waiting": [node]}`; `null` in dev.
    pub fn nodes_json(&self) -> Value {
        match self.nodes {
            None => Value::Null,
            Some(c) => json!({"coordinator": c.coordinator, "funder": c.funder, "waiting": self.check.wait.keys().collect::<Vec<_>>()}),
        }
    }
}

/// Design D1: observer `i` runs iff both nodes of `ASSIGN[i]` pass.
pub fn runnable(check: &NodeCheck) -> BTreeSet<usize> {
    check.runnable()
}

/// Each node's count of this computer's wallet connections (design D2):
/// one per running observer on its main node, the coordinator's and the
/// funder's.
pub fn wallet_connections(runnable: &BTreeSet<usize>, nodes: Option<&ChosenNodes>) -> BTreeMap<&'static str, usize> {
    let mut count: BTreeMap<&'static str, usize> = NODES.iter().map(|n| (n.0, 0)).collect();
    for i in runnable {
        *count.entry(ASSIGN[i - 1].0).or_default() += 1;
    }
    if let Some(c) = nodes {
        *count.entry(c.coordinator).or_default() += 1;
        if let Some(f) = c.funder {
            *count.entry(f).or_default() += 1;
        }
    }
    count
}

/// Design D2: the coordinator's node is the first of [`COORD_ORDER`] that
/// passes and stays within [`WALLET_CONNECTIONS_PER_NODE`]; then the
/// funder's, from [`FUNDER_ORDER`], among the nodes that also give its
/// wallet RPC a certificate to pin (D8: a CA node not reached at this start
/// does not). No coordinator node stops the start; no funder node leaves
/// the funder unavailable.
pub fn choose_nodes(check: &NodeCheck, runnable: &BTreeSet<usize>) -> Result<ChosenNodes, String> {
    let mut count = wallet_connections(runnable, None);
    let fits = |count: &BTreeMap<&'static str, usize>, n: &str| count.get(n).copied().unwrap_or(0) < WALLET_CONNECTIONS_PER_NODE;
    // VR V2: a node reached at this start first; one that was not reached
    // only when no reached node fits.
    let first = |order: [&'static str; 5], ok: &dyn Fn(&str) -> bool, count: &BTreeMap<&'static str, usize>| {
        let fit = |n: &&'static str| ok(n) && fits(count, n);
        order.into_iter().filter(|n| check.reached.contains(*n)).find(fit).or_else(|| order.into_iter().find(fit))
    };
    let coordinator = first(COORD_ORDER, &|n| check.pass.contains_key(n), &count).ok_or_else(|| {
        let waiting: Vec<String> = check.wait.keys().cloned().collect();
        format!(
            "No stagenet node can take the coordinator: {} wait{}, and the others carry {WALLET_CONNECTIONS_PER_NODE} of this computer's wallet connections.",
            crate::pins::and_list(&waiting),
            if waiting.len() == 1 { "s" } else { "" }
        )
    })?;
    *count.entry(coordinator).or_default() += 1;
    let funder = first(FUNDER_ORDER, &|n| check.pass.get(n).and_then(Trust::wallet_pin).is_some(), &count);
    Ok(ChosenNodes { coordinator, funder })
}

/// "observers 1, 3 and 4" (or "observer 2").
fn observer_numbers(users: &[usize]) -> String {
    let n: Vec<String> = users.iter().map(usize::to_string).collect();
    format!("observer{} {}", if n.len() == 1 { "" } else { "s" }, crate::pins::and_list(&n))
}

/// Design D1 and D2 from a mode's node check: the observers that run, and
/// the chosen nodes. Fewer than [`THRESHOLD`] runnable observers stop the
/// start, with one message naming every waiting node and the observers it
/// holds: "Only 2 of 5 observers can run: the certificate of boldsuck
/// changed (observers 1, 3 and 4 use it). Answer the question below, then
/// start again."
pub fn plan_start(mode: Mode, check: NodeCheck) -> Result<StartPlan, String> {
    if mode == Mode::Dev {
        return Ok(StartPlan::dev());
    }
    let runnable = runnable(&check);
    if runnable.len() < usize::from(THRESHOLD) {
        let parts: Vec<String> = check
            .wait
            .iter()
            .map(|(n, w)| {
                let users = observer_numbers(&layout::users_of(n));
                match w.asked {
                    true => format!("the certificate of {n} changed ({users} use it)"),
                    false => format!("{n} could not be reached ({users} use it)"),
                }
            })
            .collect();
        let asked = check.wait.values().filter(|w| w.asked).count();
        let tail = match asked {
            0 => "Start again when the nodes can be reached.",
            1 => "Answer the question below, then start again.",
            _ => "Answer the questions below, then start again.",
        };
        return Err(format!("Only {} of {OBSERVERS} observers can run: {}. {tail}", runnable.len(), parts.join("; ")));
    }
    let nodes = choose_nodes(&check, &runnable)?;
    debug_assert!(wallet_connections(&runnable, Some(&nodes)).values().all(|c| *c <= WALLET_CONNECTIONS_PER_NODE));
    Ok(StartPlan { check, runnable, nodes: Some(nodes) })
}

/// D4's join, while the stack of the mode runs: look at `names` again
/// (the node the user just trusted), judge them on top of `current`
/// without forgetting any question (R1-M2), record what passed in
/// `setup.json`, and return the new plan with the observers that can now
/// run and did not. The coordinator's and funder's nodes stay as chosen
/// (D2). The caller writes their configs ([`write_observer_config`]) and
/// starts them ([`start_observer_in`]).
pub fn join_check(layout: &Layout, md: &ModeDir, setup: &mut Setup, current: &StartPlan, names: &[&str]) -> Result<(StartPlan, Vec<usize>), String> {
    let look = |name: &str, host: &str, port: u16, lane: &Lane| look_node(layout, name, host, port, lane);
    join_check_with(md, setup, current, names, &look, &crate::pins::emit)
}

fn join_check_with(md: &ModeDir, setup: &mut Setup, current: &StartPlan, names: &[&str], look: NodeLook, out: &dyn Fn(&Value)) -> Result<(StartPlan, Vec<usize>), String> {
    if md.mode != Mode::Stagenet {
        return Ok((current.clone(), Vec::new()));
    }
    let seen = look_nodes(look, names);
    let before = setup.node_pins.clone();
    let check = crate::pins::check_some(md, &mut setup.node_pins, &seen, &current.check, out);
    if setup.node_pins != before || lacks_node_trust(md) {
        setup.save(md)?;
    }
    let runnable = runnable(&check);
    let joining: Vec<usize> = runnable.difference(&current.runnable).copied().collect();
    let plan = StartPlan { check, runnable, nodes: current.nodes };
    debug_assert!(wallet_connections(&plan.runnable, plan.nodes.as_ref()).values().all(|c| *c <= WALLET_CONNECTIONS_PER_NODE));
    Ok((plan, joining))
}

/// `xmr-coordinator deployment …` for a new set of `mode` with the
/// observers' public keys (observer `i` at index `i - 1`), at
/// [`set_epoch`]`(mode)`.
fn deployment_args(mode: Mode, keys: &[[u8; 32]]) -> Vec<String> {
    let mut args = vec!["deployment".to_string(), "--threshold".into(), THRESHOLD.to_string(), "--set-epoch".into(), set_epoch(mode).to_string()];
    for (i, k) in keys.iter().enumerate() {
        args.push("--observer".into());
        args.push(format!("observer-{}={}", i + 1, hex::encode(k)));
    }
    args
}

/// The LEZ height limit of every agreement, in both modes: the
/// coordinator's `not_after_lez_height` and the observers'
/// `max_not_after_lez_height` (review L2: dev's old 1,000,000 ran out after
/// about 23 days of 2 s blocks).
pub const NOT_AFTER_LEZ_HEIGHT: &str = "100000000";

/// Write each observer's `observer.json` and the coordinator's
/// `coordinator.json` from the setup alone (the 0.2.0 entry point, kept
/// until the engine moves to [`write_configs_for`]): every node by its
/// recorded pin ([`StartPlan::from_setup`]). Tests only (VR V5).
#[cfg(test)]
pub fn write_configs(layout: &Layout, md: &ModeDir, setup: &Setup) -> Result<(), String> {
    write_configs_for(layout, md, setup, &StartPlan::from_setup(md.mode, setup))
}

/// The per-request timeout of the coordinator's asks to the observers, in
/// seconds (design D12, shared input COORD_CONFIG): `coordinator.json`'s
/// `observer_timeout_seconds`, a decimal string like the other seconds.
pub fn observer_timeout_seconds(mode: Mode) -> &'static str {
    match mode {
        Mode::Dev => "60",
        Mode::Stagenet => "120",
    }
}

/// Write `observer.json` for each observer of `plan.runnable` (a waiting
/// one keeps its old file, design 1.6) and the coordinator's
/// `coordinator.json` from the setup, the plan and the alpha folder's
/// programs. Done at every start, so the programs' paths follow the alpha
/// folder. The ports come from the setup's recorded base. On stagenet each
/// node's endpoint follows its trust at this start (pin or `tls_roots`), and
/// the coordinator gets the chosen node (D2). The coordinator lists all
/// five observers (a waiting one refuses connections at once, and one that
/// joins later is already listed), always runs with `lez_agreement_required`
/// (`APP` section 3), and gets `observer_timeout_seconds` (D12).
pub fn write_configs_for(layout: &Layout, md: &ModeDir, setup: &Setup, plan: &StartPlan) -> Result<(), String> {
    let ports = Ports::at(md.mode, setup.base());
    for i in plan.runnable.iter().copied() {
        write_observer_config(layout, md, setup, plan, i)?;
    }
    let cdir = md.coordinator_dir();
    private_dir(&cdir)?;
    let daemon = match md.mode {
        Mode::Dev => dev_daemon(&ports),
        Mode::Stagenet => {
            let c = plan.nodes.as_ref().ok_or("no stagenet node can take the coordinator")?.coordinator;
            node_endpoint(c, plan.trust(c).ok_or("the coordinator's node did not pass")?)?
        }
    };
    let observers: Vec<Value> = (1..=OBSERVERS)
        .map(|i| {
            json!({
                "observer_id": format!("observer-{i}"),
                "api_url": format!("https://127.0.0.1:{}", ports.observer_api[i - 1]),
                "tls_fingerprint": hex::encode(&setup.api_pins[i - 1]),
                "token_file": md.observer_dir(i).join("secrets").join("api.token").display().to_string(),
            })
        })
        .collect();
    // The coordinator's wallet RPCs share the mode's ring database under
    // `<data>` (RS L1, F01). `coordinator.json`'s keys are fixed by
    // xmr-coordinator's config parser, so the folder has its own file,
    // which the coordinator reads where it starts a wallet RPC.
    write_json_atomic(&cdir.join(COORDINATOR_WALLET_RPC_FILE), &json!({"shared_ringdb_dir": md.ringdb_dir().display().to_string()}))?;
    write_json_atomic(
        &cdir.join("coordinator.json"),
        &json!({
            "network": md.mode.network(),
            "daemon": daemon,
            "wallet_rpc_binary": layout.programs.wallet_rpc.display().to_string(),
            "wallet_rpc_port": ports.coordinator_wallet,
            "app_id": APP_ID,
            "confirmations_required": K.to_string(),
            "not_after_lez_height": NOT_AFTER_LEZ_HEIGHT,
            "lez_agreement_required": true,
            "observer_timeout_seconds": observer_timeout_seconds(md.mode),
            "deployment": setup.deployment,
            "observers": observers,
        }),
    )
}

/// The dev daemon's endpoint: the mode's own regtest monerod.
fn dev_daemon(ports: &Ports) -> Value {
    json!({"url": format!("http://127.0.0.1:{}", ports.monerod_rpc), "tls_fingerprint": ""})
}

/// Write observer `i`'s `observer.json` (1 to 5) for `plan`: also used by
/// D4's join for an observer that can run now. Its main and cross-check
/// nodes must both pass (stagenet). With a test port base,
/// `XMR_PILOT_TEST_OBSERVER_DAEMON=i=URL` replaces observer `i`'s main
/// daemon (the e2e run with a slow observer; ignored otherwise).
pub fn write_observer_config(layout: &Layout, md: &ModeDir, setup: &Setup, plan: &StartPlan, i: usize) -> Result<(), String> {
    let overrides = layout::test_observer_daemons(std::env::var(layout::TEST_OBSERVER_DAEMON_ENV).ok().as_deref(), setup.base(), &layout.data)?;
    write_observer_config_with(layout, md, setup, plan, i, &overrides)
}

fn write_observer_config_with(layout: &Layout, md: &ModeDir, setup: &Setup, plan: &StartPlan, i: usize, overrides: &BTreeMap<usize, String>) -> Result<(), String> {
    if !(1..=OBSERVERS).contains(&i) {
        return Err(format!("observer-{i}: no such observer"));
    }
    let ports = Ports::at(md.mode, setup.base());
    let (tip_age, recheck) = match md.mode {
        Mode::Dev => ("0", "30"),
        Mode::Stagenet => ("1800", "600"),
    };
    let (mut daemon, cross, mut notes) = match md.mode {
        Mode::Dev => (dev_daemon(&ports), Value::Null, "xmr-pilot dev mode: the local regtest daemon".to_string()),
        Mode::Stagenet => {
            let (main, cross) = ASSIGN[i - 1];
            let trust = |n: &str| plan.trust(n).ok_or_else(|| format!("observer-{i} waits for the stagenet node {n}"));
            (node_endpoint(main, trust(main)?)?, node_endpoint(cross, trust(cross)?)?, format!("xmr-pilot stagenet: main {main}, cross-check {cross}"))
        }
    };
    if let Some(url) = overrides.get(&i) {
        daemon = json!({"url": url, "tls_fingerprint": ""});
        notes = format!("{notes}; test override: main daemon {url}");
    }
    let cfg = json!({
        "observer_id": format!("observer-{i}"),
        "network": md.mode.network(),
        "daemon": daemon,
        "cross_check_daemon": cross,
        "wallet_rpc_binary": layout.programs.wallet_rpc.display().to_string(),
        "wallet_rpc_port": ports.observer_wallet[i - 1],
        "api_port": ports.observer_api[i - 1],
        "app_id": APP_ID,
        "min_confirmations": K.to_string(),
        "max_amount_atomic": MAX_AMOUNT_ATOMIC.to_string(),
        "max_not_after_lez_height": NOT_AFTER_LEZ_HEIGHT,
        "max_tip_age_seconds": tip_age,
        "restore_span_blocks": "21600",
        "recheck_seconds": recheck,
        "deployment": setup.deployment,
        "notes": notes,
    });
    write_json_atomic(&md.observer_dir(i).join("observer.json"), &cfg)
}

/// The coordinator's wallet RPC settings beside its `coordinator.json`:
/// `{"shared_ringdb_dir": PATH}` (F01; read by xmr-coordinator).
pub const COORDINATOR_WALLET_RPC_FILE: &str = "wallet-rpc.json";

/// The observers' API clients.
pub fn observer_apis(md: &ModeDir, setup: &Setup) -> Vec<ObserverApi> {
    let ports = Ports::at(md.mode, setup.base());
    (1..=OBSERVERS)
        .map(|i| ObserverApi {
            id: format!("observer-{i}"),
            port: ports.observer_api[i - 1],
            pin: setup.api_pins[i - 1],
            token_file: md.observer_dir(i).join("secrets").join("api.token"),
        })
        .collect()
}

/// The folder of the wallet RPC's runtime files (its RPC login, TLS key and
/// certificate, and log): for the funder `<data>/stagenet/secrets/funder-rpc`,
/// so nothing of the run is written into `run/wallets` (`APP` section 3,
/// review F7). The dev payer's wallet folder is in `<data>` already, so its
/// files stay there (`None`).
pub fn wallet_runtime_dir(md: &ModeDir) -> Option<PathBuf> {
    match md.mode {
        Mode::Dev => None,
        Mode::Stagenet => Some(md.secrets_dir().join("funder-rpc")),
    }
}

/// The payer's (dev) or funder's (stagenet) wallet RPC configuration, with
/// the funder on the first node of [`FUNDER_ORDER`] that has a recorded pin
/// (the 0.2.0 node; the stale sweep needs only its folder and port). A
/// start uses [`wallet_config_on`] with the plan's funder node.
fn wallet_config(layout: &Layout, md: &ModeDir, setup: &Setup) -> Result<WalletRpcConfig, String> {
    let funder = FUNDER_ORDER.into_iter().find_map(|n| setup.node_pins.get(n).map(|p| (n, *p)));
    wallet_config_on(layout, md, setup, funder)
}

/// The funder's node at this start (design D2, D8): its name and the
/// certificate its wallet RPC is pinned to (the pin, or the CA-valid
/// certificate just seen).
pub fn funder_node(plan: &StartPlan) -> Result<(&'static str, [u8; 32]), String> {
    let name = plan.nodes.as_ref().and_then(|c| c.funder).ok_or("no stagenet node can take the funder at this start")?;
    let pin = plan.trust(name).and_then(Trust::wallet_pin).ok_or("the funder's node has no certificate to pin")?;
    Ok((name, pin))
}

/// [`wallet_config`] with the funder on `funder` (name, pinned
/// certificate); ignored in dev.
fn wallet_config_on(layout: &Layout, md: &ModeDir, setup: &Setup, funder: Option<(&str, [u8; 32])>) -> Result<WalletRpcConfig, String> {
    let ports = Ports::at(md.mode, setup.base());
    Ok(match md.mode {
        Mode::Dev => WalletRpcConfig {
            binary: layout.programs.wallet_rpc.clone(),
            network: WalletNetwork::Regtest,
            daemon_address: format!("127.0.0.1:{}", ports.monerod_rpc),
            daemon_tls_pin: None,
            trusted_daemon: true,
            wallet_dir: md.payer_dir(),
            port: ports.wallet,
            // wallet-rpc logs addresses and amounts: kept with the secrets.
            log_file: md.secrets_dir().join("payer-wallet-rpc.log"),
        },
        Mode::Stagenet => {
            let (name, pin) = funder.ok_or("no pin for the funder's node")?;
            let (_, _, host, port) = layout::node(name).ok_or("unknown node")?;
            WalletRpcConfig {
                binary: layout.programs.wallet_rpc.clone(),
                network: WalletNetwork::Stagenet,
                daemon_address: format!("{host}:{port}"),
                daemon_tls_pin: Some(pin),
                trusted_daemon: false,
                wallet_dir: layout.funder_wallet_dir(),
                port: ports.wallet,
                // wallet-rpc logs addresses and amounts, and rotates its log
                // beside it: in the runtime folder, inside `<data>`.
                log_file: wallet_runtime_dir(md).ok_or("no runtime folder")?.join("funder-wallet-rpc.log"),
            }
        }
    })
}

/// The hook a stop calls for a transfer in flight, with its agreement id,
/// before it kills the wallet RPC (`APP` section 4, Payments, rule 4): it
/// must mark that agreement's payment intent uncertain, durably, and return
/// only then. The payment code supplies it with [`Run::set_in_flight_hook`]
/// (P07, P08). An error is reported as a stop problem; the wallet RPC is
/// still killed afterwards (the open intent reads as uncertain at the next
/// start, rule 3).
pub type InFlightHook = Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

/// The hook that receives the process group ids of the run's long-running
/// children whenever that set changes (the `children` event, `APP`
/// section 4). The engine supplies it with [`Run::set_children_hook`].
pub type ChildrenHook = Arc<dyn Fn(&[u32]) + Send + Sync>;

/// While it lives, a transfer of the agreement it names is in flight on the
/// run's wallet RPC ([`Run::begin_transfer`]).
pub struct TransferGuard<'a> {
    run: &'a Run,
}

impl Drop for TransferGuard<'_> {
    fn drop(&mut self) {
        *self.run.transfer.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

/// Why a run stops. All three stop the same things the same way, within the
/// same budget (`APP` section 2); the cause is only reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopCause {
    /// The `stop` command.
    Stop,
    /// The `shutdown` command.
    Shutdown,
    /// The pilot's stdin reached end of file (the backend died).
    EndOfInput,
}

/// The whole stop's budget: every graceful step ends within it.
pub const STOP_BUDGET: Duration = Duration::from_secs(6);
/// When every child group still alive gets SIGKILL.
pub const STOP_KILL_AT: Duration = Duration::from_millis(6500);

/// What a stop did.
#[derive(Debug, Clone, Default)]
pub struct StopReport {
    /// Problems worth a notice.
    pub problems: Vec<String>,
    /// The child process groups (and the wallet RPC's pid) that got SIGKILL
    /// in the final sweep.
    pub killed: Vec<u32>,
    pub elapsed: Duration,
}

/// A running stack and the threads that watch it.
pub struct Run {
    pub mode: Mode,
    /// The port base of the run (the setup's recorded one).
    pub base: u16,
    pub md: ModeDir,
    pub layout: Layout,
    pub stop: AtomicBool,
    pub lane: Lane,
    pub coordinator: Coordinator,
    pub registry: Registry,
    pub apis: Vec<ObserverApi>,
    /// The pilot's own chain reads: the dev monerod, or the stagenet
    /// coordinator's node (D2), pinned or in CA mode.
    pub reads: Mutex<DaemonClient>,
    /// What the start runs with (D1, D2); D4's join updates it.
    pub plan: Mutex<StartPlan>,
    pub dev: Option<DevDaemon>,
    pub monerod: Mutex<Option<Proc>>,
    pub observers: Mutex<Vec<Option<Proc>>>,
    pub restarts: Mutex<[u32; OBSERVERS]>,
    pub wallet: Mutex<Option<WalletRpc>>,
    pub wallet_pid: Mutex<Option<u32>>,
    /// The payer's address (dev: blocks are mined to it) or the funder's.
    pub wallet_address: OnceLock<String>,
    /// Blocks asked for with `mine`.
    pub mine_requests: AtomicU64,
    pub health_now: AtomicBool,
    wake_lock: Mutex<u64>,
    wake: Condvar,
    /// One receiver per thread of the run; each is dropped (disconnected)
    /// when its thread ends.
    pub threads: Mutex<Vec<mpsc::Receiver<()>>>,
    /// The process groups of the LEZ CLIs running now (relayer, admin tool),
    /// killed first by a stop ([`Run::register_lez_cli`]).
    pub lez_clis: Mutex<BTreeSet<u32>>,
    /// The LEZ sequencer the run started or found ([`Run::set_sequencer`]).
    pub sequencer: Mutex<Option<SequencerRun>>,
    /// The agreement whose transfer is in flight on the wallet RPC.
    pub transfer: Mutex<Option<String>>,
    pub in_flight_hook: Mutex<Option<InFlightHook>>,
    pub children_hook: Mutex<Option<ChildrenHook>>,
    /// The last list given to the children hook.
    last_children: Mutex<Option<Vec<u32>>>,
}

impl Run {
    /// The 0.2.0 entry point, kept until the engine moves to
    /// [`Run::with_plan`]: every node by its recorded pin. Tests only (VR
    /// V5).
    #[cfg(test)]
    pub fn new(layout: &Layout, md: ModeDir, setup: &Setup) -> Result<Run, String> {
        let plan = StartPlan::from_setup(md.mode, setup);
        Run::with_plan(layout, md, setup, plan)
    }

    /// A run of `plan` (D1, D2): on stagenet the pilot reads its chain from
    /// the coordinator's chosen node.
    pub fn with_plan(layout: &Layout, md: ModeDir, setup: &Setup, plan: StartPlan) -> Result<Run, String> {
        let base = setup.base();
        let ports = Ports::at(md.mode, base);
        let (reads, dev) = match md.mode {
            Mode::Dev => {
                let dev = DevDaemon { url: format!("http://127.0.0.1:{}", ports.monerod_rpc) };
                (dev.client()?, Some(dev))
            }
            Mode::Stagenet => {
                let c = plan.nodes.as_ref().ok_or("no stagenet node can take the coordinator")?.coordinator;
                let trust = plan.trust(c).ok_or("the coordinator's node did not pass")?;
                (node_client(c, trust, Duration::from_secs(30))?, None)
            }
        };
        Ok(Run {
            plan: Mutex::new(plan),
            mode: md.mode,
            base,
            apis: observer_apis(&md, setup),
            coordinator: Coordinator { bin: layout.programs.coordinator.clone(), dir: md.coordinator_dir() },
            md,
            layout: layout.clone(),
            stop: AtomicBool::new(false),
            lane: Lane::default(),
            registry: setup.registry.clone(),
            reads: Mutex::new(reads),
            dev,
            monerod: Mutex::new(None),
            observers: Mutex::new((0..OBSERVERS).map(|_| None).collect()),
            restarts: Mutex::new([0; OBSERVERS]),
            wallet: Mutex::new(None),
            wallet_pid: Mutex::new(None),
            wallet_address: OnceLock::new(),
            mine_requests: AtomicU64::new(0),
            health_now: AtomicBool::new(true),
            wake_lock: Mutex::new(0),
            wake: Condvar::new(),
            threads: Mutex::new(Vec::new()),
            lez_clis: Mutex::new(BTreeSet::new()),
            sequencer: Mutex::new(None),
            transfer: Mutex::new(None),
            in_flight_hook: Mutex::new(None),
            children_hook: Mutex::new(None),
            last_children: Mutex::new(None),
        })
    }

    pub fn set_in_flight_hook(&self, hook: InFlightHook) {
        *self.in_flight_hook.lock().unwrap_or_else(|e| e.into_inner()) = Some(hook);
    }

    pub fn set_children_hook(&self, hook: ChildrenHook) {
        *self.children_hook.lock().unwrap_or_else(|e| e.into_inner()) = Some(hook);
        self.report_children();
    }

    /// Mark a transfer of `agreement` in flight on the wallet RPC until the
    /// guard is dropped. Refused once the stop has begun: a stop either
    /// sees the transfer (and runs the in-flight hook before it kills the
    /// wallet RPC) or the transfer never starts.
    pub fn begin_transfer(&self, agreement: &str) -> Result<TransferGuard<'_>, String> {
        let mut t = self.transfer.lock().unwrap_or_else(|e| e.into_inner());
        if self.stopping() {
            return Err("the stack is stopping".into());
        }
        if t.is_some() {
            return Err("another transfer is in flight".into());
        }
        *t = Some(agreement.to_string());
        Ok(TransferGuard { run: self })
    }

    /// The agreement whose transfer is in flight, if any.
    pub fn transfer_in_flight(&self) -> Option<String> {
        self.transfer.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Record a LEZ CLI's process group while it runs. Refused once the stop
    /// has begun; the caller then kills the group itself.
    pub fn register_lez_cli(&self, pgid: u32) -> Result<(), String> {
        {
            let mut set = self.lez_clis.lock().unwrap_or_else(|e| e.into_inner());
            if self.stopping() {
                return Err("the stack is stopping".into());
            }
            set.insert(pgid);
        }
        record_cli(&self.md, pgid);
        self.report_children();
        Ok(())
    }

    pub fn unregister_lez_cli(&self, pgid: u32) {
        let removed = self.lez_clis.lock().unwrap_or_else(|e| e.into_inner()).remove(&pgid);
        forget_cli(&self.md, pgid);
        if removed && !self.stopping() {
            self.report_children();
        }
    }

    /// Record the sequencer the run started or found (or clear it).
    pub fn set_sequencer(&self, s: Option<SequencerRun>) {
        *self.sequencer.lock().unwrap_or_else(|e| e.into_inner()) = s;
        self.report_children();
    }

    /// The process group ids of the run's long-running children: monerod,
    /// the observers (each group holds its wallet RPC) and a LEZ sequencer
    /// the pilot owns (`lez_standalone.py` starts it in its own session).
    /// The payer's or funder's wallet RPC is in the pilot's own group, which
    /// the backend kills anyway.
    pub fn children_pgids(&self) -> Vec<u32> {
        let mut out = BTreeSet::new();
        if let Some(m) = self.monerod.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
            if m.exited().is_none() {
                out.insert(m.pid());
            }
        }
        for p in self.observers.lock().unwrap_or_else(|e| e.into_inner()).iter_mut().flatten() {
            if p.exited().is_none() {
                out.insert(p.pid());
            }
        }
        if let Some(s) = self.sequencer.lock().unwrap_or_else(|e| e.into_inner()).as_ref().filter(|s| s.ours) {
            if procs::running(s.pid) {
                out.insert(procs::pgid_of(s.pid).unwrap_or(s.pid));
            }
        }
        // The LEZ CLIs while they run (fix-pilot, review-pilot H2): setup's
        // `init` runs up to 15 minutes or more, a stagenet relayer run up
        // to 510 s.
        out.extend(self.lez_clis.lock().unwrap_or_else(|e| e.into_inner()).iter().copied());
        out.into_iter().collect()
    }

    /// Give the children hook the current list, if it changed.
    pub fn report_children(&self) {
        let list = self.children_pgids();
        self.report_children_list(list);
    }

    fn report_children_list(&self, list: Vec<u32>) {
        let mut last = self.last_children.lock().unwrap_or_else(|e| e.into_inner());
        if last.as_ref() == Some(&list) {
            return;
        }
        let hook = self.children_hook.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(h) = hook {
            h(&list);
            *last = Some(list);
        }
    }

    pub fn stopping(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// Wake the run's threads (a command arrived, or the stop began).
    pub fn wake(&self) {
        let mut n = self.wake_lock.lock().unwrap_or_else(|e| e.into_inner());
        *n = n.wrapping_add(1);
        self.wake.notify_all();
    }

    /// Sleep `d`, or less if woken or stopping.
    pub fn sleep(&self, d: Duration) {
        let guard = self.wake_lock.lock().unwrap_or_else(|e| e.into_inner());
        let seen = *guard;
        let deadline = Instant::now() + d;
        let mut guard = guard;
        while *guard == seen && !self.stopping() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            guard = self.wake.wait_timeout(guard, left).unwrap_or_else(|e| e.into_inner()).0;
        }
    }

    /// Start one of the run's threads; the stop waits for it.
    pub fn spawn(&self, name: &str, f: impl FnOnce() + Send + 'static) {
        let (tx, rx) = mpsc::channel::<()>();
        self.threads.lock().unwrap_or_else(|e| e.into_inner()).push(rx);
        let _ = thread::Builder::new().name(name.into()).spawn(move || {
            let _done = tx;
            f();
        });
    }
}

/// The dev monerod's arguments: a regtest chain in `chain`, listening only
/// on 127.0.0.1 at B+0 (RPC) and B+1 (P2P), with no ZMQ and no peers
/// (`--no-zmq`, `--p2p-bind-ip 127.0.0.1`, `--offline`; `APP` section 3,
/// review F15).
pub fn monerod_args(chain: &Path, ports: &Ports) -> Vec<std::ffi::OsString> {
    let mut a: Vec<std::ffi::OsString> = Vec::new();
    let mut push = |xs: &[&str]| a.extend(xs.iter().map(|x| std::ffi::OsString::from(*x)));
    push(&["--regtest", "--fixed-difficulty", "1", "--keep-fakechain", "--data-dir"]);
    a.push(chain.as_os_str().to_owned());
    let (rpc, p2p) = (ports.monerod_rpc.to_string(), ports.monerod_p2p.to_string());
    let mut push = |xs: &[&str]| a.extend(xs.iter().map(|x| std::ffi::OsString::from(*x)));
    push(&["--rpc-bind-ip", "127.0.0.1", "--rpc-bind-port", &rpc]);
    push(&["--p2p-bind-ip", "127.0.0.1", "--p2p-bind-port", &p2p]);
    push(&["--no-zmq", "--non-interactive", "--disable-dns-checkpoints", "--check-updates", "disabled", "--no-igd"]);
    push(&["--allow-local-ip", "--log-level", "0", "--log-file"]);
    a.push(chain.join("monerod.log").into_os_string());
    a.push("--offline".into());
    a
}

/// Start the dev monerod and wait until it answers.
pub fn start_monerod(run: &Run, progress: &dyn Fn(&str)) -> Result<(), String> {
    progress("Starting monerod (a private regtest chain)…");
    let ports = Ports::at(run.mode, run.base);
    let chain = run.md.chain_dir();
    private_dir(&chain)?;
    let mut cmd = Command::new(&run.layout.programs.monerod);
    cmd.args(monerod_args(&chain, &ports))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let child = procs::spawn_in_own_group(&mut cmd).map_err(|e| format!("monerod did not start: {e}"))?;
    *run.monerod.lock().unwrap_or_else(|e| e.into_inner()) = Some(Proc { name: "monerod".into(), child });
    run.report_children();
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if run.stopping() {
            return Err("stopped while starting".into());
        }
        let info = run.reads.lock().unwrap_or_else(|e| e.into_inner()).info();
        if let Ok(info) = info {
            if info.nettype != "fakechain" {
                return Err(format!("the daemon on port {} is not a regtest daemon", ports.monerod_rpc));
            }
            return Ok(());
        }
        if let Some(how) = run.monerod.lock().unwrap_or_else(|e| e.into_inner()).as_mut().and_then(Proc::exited) {
            return Err(format!("monerod {how} while starting (its log is chain/monerod.log in the data folder)"));
        }
        if Instant::now() >= deadline {
            return Err("monerod did not answer within 120 s".into());
        }
        thread::sleep(Duration::from_millis(250));
    }
}

/// Start the payer's (dev) or funder's (stagenet) wallet RPC and open its
/// wallet. The pid file is written as soon as the child exists, so a crash
/// during the start still leaves its pid for the next start.
pub fn start_wallet(run: &Run, setup: &Setup, progress: &dyn Fn(&str)) -> Result<(), String> {
    // Stagenet: the funder on the node chosen at this start (D2), pinned to
    // the certificate checked at this start (D8). No such node: the funder
    // is unavailable and the stack runs (the engine's existing path).
    let funder = match run.mode {
        Mode::Dev => None,
        Mode::Stagenet => Some(funder_node(&run.plan.lock().unwrap_or_else(|e| e.into_inner()))?),
    };
    let cfg = wallet_config_on(&run.layout, &run.md, setup, funder)?;
    private_dir(&run.md.secrets_dir())?;
    let (file, password) = match run.mode {
        Mode::Dev => {
            progress("Starting the payer wallet…");
            private_dir(&cfg.wallet_dir)?;
            let pw_file = run.md.secrets_dir().join("payer.password");
            if !pw_file.exists() {
                let mut b = [0u8; 24];
                getrandom_fill(&mut b)?;
                write_private(&pw_file, hex::encode(&b).as_bytes())?;
            }
            ("payer", read_secret(&pw_file)?)
        }
        Mode::Stagenet => {
            progress("Opening the funder wallet…");
            if !cfg.wallet_dir.join("funder.keys").exists() {
                return Err("the funder wallet is not in the alpha folder (run/wallets/funder)".into());
            }
            ("funder", read_secret(&run.layout.funder_password_file()).map_err(|_| "the funder's password file cannot be read".to_string())?)
        }
    };
    let mut rpc = start_wallet_rpc(&cfg, &run.md).map_err(|e| format!("the wallet RPC did not start: {}", scrub(&format!("{e:?}"))))?;
    record_wallet_rpc(&run.md, rpc.pid());
    write_private(&run.md.wallet_pid_file(), rpc.pid().to_string().as_bytes())?;
    *run.wallet_pid.lock().unwrap_or_else(|e| e.into_inner()) = Some(rpc.pid());
    let opened = (|| -> Result<String, String> {
        rpc.wait_ready().map_err(|e| format!("the wallet RPC did not answer: {}", scrub(&format!("{e:?}"))))?;
        let exists = cfg.wallet_dir.join(format!("{file}.keys")).exists();
        if exists {
            rpc.open(file, &password).map_err(|e| format!("the {file} wallet did not open: {}", scrub(&format!("{e:?}"))))?;
        } else if run.mode == Mode::Dev {
            rpc.call("create_wallet", json!({"filename": file, "password": password.as_str(), "language": "English"}))
                .map_err(|e| format!("the payer wallet was not created: {}", scrub(&format!("{e:?}"))))?;
        }
        let _ = rpc.disable_auto_refresh();
        rpc.address().map_err(|e| format!("the {file} wallet has no address: {}", scrub(&format!("{e:?}"))))
    })();
    match opened {
        Ok(address) => {
            let _ = run.wallet_address.set(address);
            *run.wallet.lock().unwrap_or_else(|e| e.into_inner()) = Some(rpc);
            Ok(())
        }
        Err(e) => {
            let pid = rpc.pid();
            rpc.stop();
            forget_wallet_rpc_if_gone(&run.md, pid);
            let _ = fs::remove_file(run.md.wallet_pid_file());
            *run.wallet_pid.lock().unwrap_or_else(|e| e.into_inner()) = None;
            Err(e)
        }
    }
}

/// Start the payer's or funder's `monero-wallet-rpc` for `cfg` (no wait):
/// its runtime files in [`wallet_runtime_dir`], and its shared ring
/// database in the mode's `<data>/<mode>/secrets/ringdb`
/// (`--shared-ringdb-dir`, RS L1), never `~/.shared-ringdb`.
fn start_wallet_rpc(cfg: &WalletRpcConfig, md: &ModeDir) -> Result<WalletRpc, xmr_monero::wallet::WalletError> {
    WalletRpc::start_with(cfg, wallet_runtime_dir(md).as_deref(), &md.ringdb_dir())
}

fn getrandom_fill(b: &mut [u8]) -> Result<(), String> {
    // The OS random source, through /dev/urandom: getrandom is not a
    // dependency of this crate.
    use std::io::Read;
    fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(b)).map_err(|e| format!("random source: {e}"))
}

/// Read a secret file, refusing one that others may read.
pub fn read_secret(path: &Path) -> Result<Zeroizing<String>, String> {
    let meta = fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(format!("{}: mode must be 0600", path.display()));
    }
    let s = Zeroizing::new(fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?);
    Ok(Zeroizing::new(s.trim().to_string()))
}

/// Mine the dev chain to [`layout::DEV_MATURE_HEIGHT`], so the payer holds
/// spendable coinbase outputs.
pub fn mine_to_maturity(run: &Run, progress: &dyn Fn(&str)) -> Result<(), String> {
    let (Some(dev), Some(address)) = (&run.dev, run.wallet_address.get()) else { return Ok(()) };
    let height = run.reads.lock().unwrap_or_else(|e| e.into_inner()).info().map_err(|e| format!("monerod: {e:?}"))?.height;
    if height < layout::DEV_MATURE_HEIGHT {
        let n = layout::DEV_MATURE_HEIGHT - height;
        progress(&format!("Mining {n} blocks so the payer has coins…"));
        dev.generate_blocks(n, address)?;
    }
    Ok(())
}

/// Start observer `i` and wait for its ready line.
pub fn spawn_observer(layout: &Layout, md: &ModeDir, i: usize) -> Result<Proc, String> {
    spawn_observer_with(layout, md, i, &|_| true, &|| false)
}

/// [`spawn_observer`], with `on_spawn` told the observer's group as soon as
/// it exists (false: kill it, the stop has begun) and the wait for its
/// ready line ended by `stopping` (fix-pilot, review-pilot H3).
pub fn spawn_observer_with(
    layout: &Layout,
    md: &ModeDir,
    i: usize,
    on_spawn: &dyn Fn(u32) -> bool,
    stopping: &dyn Fn() -> bool,
) -> Result<Proc, String> {
    let dir = md.observer_dir(i);
    let log = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(dir.join("observer.log"))
        .map_err(|e| format!("observer-{i} log: {e}"))?;
    let mut cmd = Command::new(&layout.programs.observer);
    // `--ringdb-dir`: the observer's wallet RPC shares the mode's ring
    // database under `<data>` (RS L1, F01).
    cmd.args(["serve", "--data"]).arg(&dir).arg("--ringdb-dir").arg(md.ringdb_dir()).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(log);
    let child = procs::spawn_in_own_group(&mut cmd).map_err(|e| format!("observer-{i} did not start: {e}"))?;
    let mut p = Proc { name: format!("observer-{i}"), child };
    if !on_spawn(p.pid()) {
        if let Ok(g) = libc::pid_t::try_from(p.pid()) {
            procs::killpg(g, libc::SIGKILL);
        }
        let _ = p.child.wait();
        return Err(format!("observer-{i}: the stack is stopping"));
    }
    let stdout = p.child.stdout.take().expect("piped");
    let (tx, rx) = mpsc::channel();
    let _ = thread::Builder::new().name(format!("observer-{i}-stdout")).spawn(move || {
        let mut lines = BufReader::new(stdout).lines();
        if let Some(Ok(first)) = lines.next() {
            let _ = tx.send(first);
        }
        // Keep reading so the observer never blocks on a full pipe.
        for _ in lines {}
    });
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(line) => {
                let ready: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
                if ready["event"].as_str() == Some("ready") && ready["observer_id"].as_str() == Some(p.name.as_str()) {
                    return Ok(p);
                }
                p.terminate_group(Duration::from_secs(2));
                return Err(format!("observer-{i} printed no ready line"));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let how = p.exited().unwrap_or_else(|| "closed its output".into());
                p.terminate_group(Duration::from_secs(2));
                return Err(format!("observer-{i} {how} while starting (see observer.log in its folder)"));
            }
            Err(mpsc::RecvTimeoutError::Timeout) if Instant::now() >= deadline => {
                p.terminate_group(Duration::from_secs(2));
                return Err(format!("observer-{i} was not ready within 90 s"));
            }
            Err(mpsc::RecvTimeoutError::Timeout) if stopping() => {
                p.terminate_group(Duration::from_secs(2));
                return Err(format!("observer-{i}: the stack is stopping"));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
}

/// Start observer `i` (1 to 5) for `run` and keep it in the run's slot
/// (fix-pilot, review-pilot H3). While it starts, its group is one of the
/// run's registered groups: the stop kills it and `children` names it. The
/// wait for its ready line ends when the stop begins, and one that became
/// ready after the stop took the slots is stopped here.
pub fn start_observer_in(run: &Run, i: usize) -> Result<(), String> {
    let registered = std::cell::Cell::new(None::<u32>);
    let on_spawn = |pgid: u32| {
        let ok = run.register_lez_cli(pgid).is_ok();
        if ok {
            registered.set(Some(pgid));
        }
        ok
    };
    let release = || {
        if let Some(g) = registered.get() {
            run.unregister_lez_cli(g);
        }
    };
    match spawn_observer_with(&run.layout, &run.md, i, &on_spawn, &|| run.stopping()) {
        Ok(mut p) => {
            let mut slots = run.observers.lock().unwrap_or_else(|e| e.into_inner());
            if run.stopping() {
                drop(slots);
                p.terminate_group(Duration::from_secs(2));
                release();
                return Err(format!("observer-{i}: the stack is stopping"));
            }
            slots[i - 1] = Some(p);
            drop(slots);
            release();
            run.report_children();
            Ok(())
        }
        Err(e) => {
            release();
            Err(e)
        }
    }
}

/// Start the five observers at once.
pub fn start_observers(run: &Run, progress: &dyn Fn(&str)) -> Result<(), String> {
    let all: BTreeSet<usize> = (1..=OBSERVERS).collect();
    start_observers_of(run, &all, progress)
}

/// Start the observers of `which` (1 to 5; the plan's runnable set, D1) at
/// once. Any failure fails the start.
pub fn start_observers_of(run: &Run, which: &BTreeSet<usize>, progress: &dyn Fn(&str)) -> Result<(), String> {
    progress(&match which.len() {
        OBSERVERS => "Starting the five observers…".to_string(),
        n => format!("Starting {n} of the {OBSERVERS} observers…"),
    });
    let results: Vec<Result<(), String>> = thread::scope(|sc| {
        let handles: Vec<_> = which.iter().copied().filter(|i| (1..=OBSERVERS).contains(i)).map(|i| sc.spawn(move || start_observer_in(run, i))).collect();
        handles
            .into_iter()
            .enumerate()
            .map(|(i, h)| h.join().unwrap_or_else(|_| Err(format!("observer-{} start panicked", i + 1))))
            .collect()
    });
    run.report_children();
    match results.into_iter().find_map(Result::err) {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// fix-pilot (review-pilot H4): each registered group's leader pid and start
/// time, in `<data>/<mode>/lez-clis/<pid>` while it runs, so that the stale
/// sweep finds one a crash orphaned whatever its arguments (stagenet's
/// `--deployment` is under `alpha/run/lez`, or the name `stagenet`).
pub fn cli_records_dir(md: &ModeDir) -> PathBuf {
    md.root.join("lez-clis")
}

/// Record `pid` (best effort: a record that cannot be written only loses
/// the sweep's second chance).
pub fn record_cli(md: &ModeDir, pid: u32) {
    record_in(&cli_records_dir(md), pid, "a LEZ command");
}

fn forget_cli(md: &ModeDir, pid: u32) {
    let _ = fs::remove_file(cli_records_dir(md).join(pid.to_string()));
}

/// The recorded groups whose leader still runs with its recorded start time
/// (vouched: never a reused pid). Every record is removed.
fn take_recorded_clis(md: &ModeDir) -> Vec<u32> {
    take_records(&cli_records_dir(md))
}

/// Review-security M4: the run record of each wallet RPC the pilot starts
/// itself (the dev payer's, the stagenet funder's), `<data>/<mode>/wallet-
/// rpcs/<pid>` holding its start time, written as soon as it exists and
/// removed once it has stopped. The stale sweep finds it by this record,
/// not by its parent: on Linux an orphan's parent is the session's
/// subreaper (`systemd --user`) as often as pid 1.
pub fn wallet_records_dir(md: &ModeDir) -> PathBuf {
    md.root.join("wallet-rpcs")
}

pub fn record_wallet_rpc(md: &ModeDir, pid: u32) {
    record_in(&wallet_records_dir(md), pid, "the wallet RPC");
}

/// Remove `pid`'s wallet RPC record unless that process still runs with
/// the recorded start time (then the next start's sweep stops it).
fn forget_wallet_rpc_if_gone(md: &ModeDir, pid: u32) {
    let file = wallet_records_dir(md).join(pid.to_string());
    let still = fs::read_to_string(&file).ok().is_some_and(|s| procs::live_start_time(pid).as_deref() == Some(s.trim()));
    if !still {
        let _ = fs::remove_file(file);
    }
}

fn record_in(dir: &Path, pid: u32, what: &str) {
    let Some(start) = procs::start_time(pid) else { return };
    if crate::util::private_dir(dir).is_ok() {
        if let Err(e) = crate::util::write_private(&dir.join(pid.to_string()), start.as_bytes()) {
            crate::diag!("cannot record {what}: {e}");
        }
    }
}

/// The pids of `dir`'s records that still run with their recorded start
/// time (vouched: never a reused pid). Every record is removed.
fn take_records(dir: &Path) -> Vec<u32> {
    let Ok(rd) = fs::read_dir(dir) else { return Vec::new() };
    let mut out = Vec::new();
    for e in rd.flatten() {
        let pid = e.file_name().to_str().and_then(|n| n.parse::<u32>().ok());
        let start = fs::read_to_string(e.path()).ok();
        if let (Some(pid), Some(start)) = (pid, start) {
            if pid != std::process::id() && procs::live_start_time(pid).as_deref() == Some(start.trim()) {
                out.push(pid);
            }
        }
        let _ = fs::remove_file(e.path());
    }
    out
}

/// Review-security M4: whether `e` was left behind, judged by its parent
/// and not by `ppid == 1`: its parent is neither this pilot nor one of the
/// stale processes the sweep stops with their groups (`stack`), so nothing
/// of a live stack will stop it.
fn orphaned(e: &procs::PsEntry, stack: &BTreeSet<u32>) -> bool {
    e.pid != std::process::id() && e.ppid != std::process::id() && !stack.contains(&e.ppid)
}

/// SIGKILL every group the run knows (its children and registered groups)
/// and its wallet RPC: the last resort of an exit that cannot wait longer.
pub fn kill_all_known(run: &Run) {
    for g in run.children_pgids() {
        if let Ok(g) = libc::pid_t::try_from(g) {
            procs::killpg(g, libc::SIGKILL);
        }
    }
    if let Some(pid) = *run.wallet_pid.lock().unwrap_or_else(|e| e.into_inner()) {
        procs::kill(pid, libc::SIGKILL);
    }
}

/// Stop a run's processes within the budget (`APP` section 2). Returns a
/// problem worth reporting, if any.
pub fn stop_run(run: &Run, progress: &dyn Fn(&str)) -> Option<String> {
    let r = stop_run_for(run, StopCause::Stop, progress);
    (!r.problems.is_empty()).then(|| r.problems.join("; "))
}

/// Stop a run for `cause`, within one 6 s budget:
///
/// 1. the process groups of running LEZ CLIs get SIGKILL at once (a send
///    resumes from the deployment's `tx-log.jsonl`);
/// 2. then, in parallel: the coordinator command that is running (its
///    group, with the wallet RPC it started); each observer
///    (`POST /v1/shutdown`, then its group by signal at 4.5 s); the payer's
///    or funder's wallet RPC (`stop_wallet`; with a transfer in flight, the
///    in-flight hook first marks its intent uncertain, and only then is the
///    process killed); monerod (`stop_daemon`, then its group at 4.5 s); the
///    mode's own LEZ sequencer (the standalone module's stop, 3 s; dev's
///    and, since X02, the install's own stagenet chain's alike);
/// 3. at 6.5 s at the latest, or as soon as step 2 is over, every child
///    group still alive gets SIGKILL, and so does the wallet RPC.
///
/// The children hook then gets an empty list.
pub fn stop_run_for(run: &Run, cause: StopCause, progress: &dyn Fn(&str)) -> StopReport {
    let t0 = Instant::now();
    let at = |d: Duration| t0 + d;
    let graceful_until = at(Duration::from_millis(4500));
    {
        // The stop flag is set under the locks that begin_transfer and
        // register_lez_cli take, so neither slips past it.
        let _t = run.transfer.lock().unwrap_or_else(|e| e.into_inner());
        let _c = run.lez_clis.lock().unwrap_or_else(|e| e.into_inner());
        run.stop.store(true, Ordering::SeqCst);
    }
    run.wake();
    crate::diag!("stopping the {} stack ({cause:?})", run.mode.name());
    progress("Stopping the observers, the wallet, the chain and the LEZ sequencer…");
    let problems = Mutex::new(Vec::<String>::new());
    let problem = |p: String| problems.lock().unwrap_or_else(|e| e.into_inner()).push(p);

    // 1. LEZ CLIs, first.
    let clis: Vec<u32> = run.lez_clis.lock().unwrap_or_else(|e| e.into_inner()).iter().copied().collect();
    for g in &clis {
        if let Ok(g) = libc::pid_t::try_from(*g) {
            procs::killpg(g, libc::SIGKILL);
        }
    }

    // Every child group, for the final sweep.
    let mut groups: Vec<(String, u32)> = clis.iter().map(|g| ("a LEZ command".to_string(), *g)).collect();
    if let Some(pid) = run.lane.running() {
        groups.push(("the coordinator command".into(), pid));
    }
    let observers: Vec<(ObserverApi, Proc)> = {
        let mut slots = run.observers.lock().unwrap_or_else(|e| e.into_inner());
        slots.iter_mut().enumerate().filter_map(|(i, s)| s.take().map(|p| (run.apis[i].clone(), p))).collect()
    };
    groups.extend(observers.iter().map(|(_, p)| (p.name.clone(), p.pid())));
    let monerod = run.monerod.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(m) = &monerod {
        groups.push(("monerod".into(), m.pid()));
    }
    let sequencer = run.sequencer.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if let Some(s) = sequencer.as_ref().filter(|s| s.ours) {
        if procs::running(s.pid) {
            groups.push(("the LEZ sequencer".into(), procs::pgid_of(s.pid).unwrap_or(s.pid)));
        }
    }
    let wallet_pid = *run.wallet_pid.lock().unwrap_or_else(|e| e.into_inner());
    let wallet_started = wallet_pid.and_then(procs::live_start_time);

    let killed_out = Mutex::new(Vec::<u32>::new());
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let mut jobs: Vec<Box<dyn FnOnce() + Send + '_>> = Vec::new();
    {
        // 2a. The coordinator command, with the wallet RPC it started.
        jobs.push(Box::new(|| run.lane.stop(Duration::from_secs(1))));
        // 2b. The observers.
        for (api, mut p) in observers {
            let problem = &problem;
            jobs.push(Box::new(move || {
                if p.exited().is_some() {
                    return;
                }
                let asked = api.shutdown(Duration::from_secs(2)).is_ok();
                let left = graceful_until.saturating_duration_since(Instant::now());
                if p.wait_exit(if asked { left } else { left.min(Duration::from_secs(1)) }) {
                    // Its group may still hold its wallet RPC for a moment.
                    let deadline = Instant::now() + Duration::from_millis(500);
                    while procs::group_running(p.pid()) && Instant::now() < deadline {
                        thread::sleep(Duration::from_millis(50));
                    }
                    return;
                }
                // It did not stop (it may be inside a long check): its
                // group holds its wallet RPC too.
                p.terminate_group(Duration::from_millis(500));
                problem(format!("{} did not stop when asked and was ended", p.name));
            }));
        }
        // 2c. The payer's or funder's wallet RPC.
        {
            let problem = &problem;
            jobs.push(Box::new(move || stop_wallet_rpc(run, wallet_pid, at(Duration::from_secs(5)), problem)));
        }
        // 2d. monerod.
        if let Some(mut m) = monerod {
            let problem = &problem;
            jobs.push(Box::new(move || {
                if m.exited().is_some() {
                    return;
                }
                let asked = run.dev.as_ref().is_some_and(|d| d.stop_daemon(Duration::from_secs(2)).is_ok());
                let left = graceful_until.saturating_duration_since(Instant::now());
                if !m.wait_exit(if asked { left } else { left.min(Duration::from_secs(1)) }) {
                    m.terminate_group(Duration::from_millis(500));
                    problem("monerod did not stop when asked and was ended".into());
                }
            }));
        }
        // 2e. The LEZ sequencer.
        {
            let problem = &problem;
            jobs.push(Box::new(move || match run.mode {
                Mode::Dev => {
                    if let Err(e) = stop_dev_sequencer(&run.layout, &run.md, 3) {
                        problem(format!("the dev LEZ sequencer: {e}"));
                    }
                }
                Mode::Stagenet => {
                    // The install's own chain (design D3, RS L7): stopped as
                    // dev's is, by its home (X02).
                    if let Err(e) = stop_stagenet_sequencer(&run.layout, &run.md, 3) {
                        problem(format!("the stagenet LEZ sequencer: {e}"));
                    }
                }
            }));
        }
    }
    let workers = jobs.len();
    thread::scope(|scope| {
        for f in jobs {
            let tx = done_tx.clone();
            scope.spawn(move || {
                f();
                let _ = tx.send(());
            });
        }
        // 3. Wait for step 2, at most until 6.5 s, then SIGKILL what is left.
        let kill_at = at(STOP_KILL_AT);
        let mut finished = 0;
        while finished < workers {
            match done_rx.recv_timeout(kill_at.saturating_duration_since(Instant::now())) {
                Ok(()) => finished += 1,
                Err(_) => break,
            }
        }
        let late = finished < workers;
        let mut killed = Vec::new();
        for (name, g) in &groups {
            if procs::group_alive(*g) {
                if let Ok(pg) = libc::pid_t::try_from(*g) {
                    procs::killpg(pg, libc::SIGKILL);
                }
                killed.push(*g);
                if late {
                    problem(format!("{name} was still running at {:.1} s and was killed", STOP_KILL_AT.as_secs_f64()));
                }
            }
        }
        if let (Some(pid), Some(started)) = (wallet_pid, &wallet_started) {
            if procs::live_start_time(pid).as_ref() == Some(started) {
                procs::kill(pid, libc::SIGKILL);
                killed.push(pid);
                problem("the wallet RPC was still running and was killed".into());
            }
        }
        *killed_out.lock().unwrap_or_else(|e| e.into_inner()) = killed;
    });
    let killed = killed_out.into_inner().unwrap_or_else(|e| e.into_inner());
    if let Some(pid) = run.wallet_pid.lock().unwrap_or_else(|e| e.into_inner()).take() {
        let _ = fs::remove_file(run.md.wallet_pid_file());
        forget_wallet_rpc_if_gone(&run.md, pid);
    }
    *run.sequencer.lock().unwrap_or_else(|e| e.into_inner()) = None;
    // The run's own threads end once they see the stop.
    let receivers: Vec<_> = run.threads.lock().unwrap_or_else(|e| e.into_inner()).drain(..).collect();
    let deadline = at(STOP_KILL_AT);
    for rx in receivers {
        let _ = rx.recv_timeout(deadline.saturating_duration_since(Instant::now()));
    }
    run.report_children_list(Vec::new());
    let problems = problems.into_inner().unwrap_or_else(|e| e.into_inner());
    StopReport { problems, killed, elapsed: t0.elapsed() }
}

/// Stop the payer's or funder's wallet RPC by `until`. With a transfer in
/// flight, the in-flight hook marks its intent uncertain first, and only
/// then is the process killed (`APP` section 4, Payments, rule 4).
fn stop_wallet_rpc(run: &Run, pid: Option<u32>, until: Instant, problem: &dyn Fn(String)) {
    if let Some(agreement) = run.transfer_in_flight() {
        let hook = run.in_flight_hook.lock().unwrap_or_else(|e| e.into_inner()).clone();
        match hook {
            Some(h) => {
                if let Err(e) = h(&agreement) {
                    problem(format!("the payment in flight could not be marked uncertain: {e}"));
                }
            }
            None => problem("a payment was in flight; it is shown as uncertain at the next start".into()),
        }
        if let Some(pid) = pid {
            procs::stop_pid(pid, Duration::from_millis(500));
        }
        return;
    }
    // No transfer: take the client if nothing holds it for long, and ask the
    // wallet to save and stop.
    let take_until = Instant::now() + Duration::from_secs(1);
    let rpc = loop {
        match run.wallet.try_lock() {
            Ok(mut w) => break w.take(),
            Err(_) if Instant::now() < take_until => thread::sleep(Duration::from_millis(50)),
            Err(_) => break None,
        }
    };
    match rpc {
        Some(rpc) => {
            let (tx, rx) = mpsc::channel();
            thread::spawn(move || {
                rpc.stop();
                let _ = tx.send(());
            });
            if rx.recv_timeout(until.saturating_duration_since(Instant::now())).is_err() {
                if let Some(pid) = pid {
                    procs::stop_pid(pid, Duration::from_millis(500));
                }
                problem("the wallet RPC did not stop when asked and was ended".into());
            }
        }
        None => {
            if let Some(pid) = pid {
                if procs::running(pid) {
                    procs::stop_pid(pid, Duration::from_millis(500));
                }
            }
        }
    }
}

/// Whether `<dir>/observer.lock` is held: an `xmr-observer serve` runs on
/// that folder. The file is never created here.
pub fn observer_running(dir: &Path) -> bool {
    match fs::OpenOptions::new().write(true).open(dir.join("observer.lock")) {
        Ok(f) => f.try_lock().is_err(),
        Err(_) => false,
    }
}

/// Find and stop what a crashed run of this mode left running. Returns
/// whether anything was found.
pub fn stop_stale(layout: &Layout, mode: Mode, progress: &dyn Fn(&str)) -> Result<bool, String> {
    let md = layout.mode(mode);
    if !md.root.exists() {
        return Ok(false);
    }
    let all = procs::ps_all();
    let coord = md.coordinator_dir();
    let coordinators: Vec<&procs::PsEntry> = all.iter().filter(|e| procs::has_arg_pair(&e.args, "--data", &coord)).collect();
    let observers: Vec<usize> = (1..=OBSERVERS).filter(|i| observer_running(&md.observer_dir(*i))).collect();
    let setup = Setup::load(&md).ok().flatten();
    let chain = md.chain_dir();
    let daemons: Vec<&procs::PsEntry> = all.iter().filter(|e| procs::has_arg_pair(&e.args, "--data-dir", &chain)).collect();
    let roots = folder_forms(&md.root);
    // Review-security M4: what was left is found by the run's records and by
    // arguments naming this data folder (which this pilot holds locked), and
    // judged orphaned by `orphaned`, never by `ppid == 1`. `stack` is every
    // stale process stopped with its group: a child of one goes with it.
    let observer_entries: Vec<&procs::PsEntry> = all
        .iter()
        .filter(|e| e.args.contains(" serve ") && (1..=OBSERVERS).any(|i| procs::has_arg_pair(&e.args, "--data", &md.observer_dir(i))))
        .collect();
    let mut stack: BTreeSet<u32> = coordinators.iter().chain(&observer_entries).chain(&daemons).map(|e| e.pid).collect();
    // The LEZ CLIs: any the run recorded (H4: stagenet's CLIs name no
    // folder under <data>), and orphans with a --deployment or --root under
    // this mode's folder; each with its group, which holds the `wallet` it
    // ran.
    let recorded = take_recorded_clis(&md);
    let cli_like = |e: &procs::PsEntry| ["--root", "--deployment"].iter().any(|f| roots.iter().any(|r| procs::has_arg_under(&e.args, f, r)));
    let mut clis: Vec<&procs::PsEntry> = all.iter().filter(|e| e.pid != std::process::id() && recorded.contains(&e.pid)).collect();
    stack.extend(clis.iter().map(|e| e.pid));
    // A CLI's own children (its `wallet`) name the same folder: the parent
    // is in `stack`, or is another such CLI, which is then the one stopped.
    let named: BTreeSet<u32> = all.iter().filter(|e| cli_like(e)).map(|e| e.pid).collect();
    clis.extend(all.iter().filter(|e| cli_like(e) && !recorded.contains(&e.pid) && !named.contains(&e.ppid) && orphaned(e, &stack)));
    stack.extend(clis.iter().map(|e| e.pid));
    // The pilot's own wallet RPC (payer or funder), by its record, and,
    // for one started before its record was written, by its arguments when
    // its wallet folder is under <data> (the alpha's funder folder is not:
    // only the record names that one).
    let wallet_cfg = setup.as_ref().and_then(|s| wallet_config(layout, &md, s).ok());
    let recorded_wallets = take_records(&wallet_records_dir(&md));
    let marker_ours = wallet_cfg.as_ref().filter(|c| roots.iter().any(|r| c.wallet_dir.starts_with(r))).map(|c| c.args_marker());
    let wallets: Vec<&procs::PsEntry> = all
        .iter()
        .filter(|e| {
            (recorded_wallets.contains(&e.pid) && e.ppid != std::process::id())
                || (marker_ours.as_ref().is_some_and(|m| e.args.contains(m.as_str())) && orphaned(e, &stack))
        })
        .collect();
    // The coordinator commands' wallet RPCs: their wallet folder is under
    // <data>; one whose coordinator command is stale goes with its group.
    let coordinator_wallets: Vec<&procs::PsEntry> = all
        .iter()
        .filter(|e| procs::has_arg_pair(&e.args, "--wallet-dir", &coord.join("wallets")) && orphaned(e, &stack))
        .collect();
    // The own chain's sequencer (dev, and the install's own stagenet chain,
    // X02), by its home's sequencer.pid, vouched.
    let sequencer = own_sequencer_left(layout, &md);
    if coordinators.is_empty()
        && observers.is_empty()
        && wallets.is_empty()
        && coordinator_wallets.is_empty()
        && daemons.is_empty()
        && clis.is_empty()
        && sequencer.is_none()
    {
        return Ok(false);
    }
    progress(&format!("Stopping a {} stack that an earlier run left behind…", mode.name()));
    crate::diag!(
        "found a stale {} stack: {} LEZ commands, {} coordinator commands, {} observers, {} wallet RPCs, {} daemons, {} LEZ sequencers",
        mode.name(),
        clis.len(),
        coordinators.len(),
        observers.len(),
        wallets.len() + coordinator_wallets.len(),
        daemons.len(),
        usize::from(sequencer.is_some())
    );
    let mut left = Vec::new();
    // The LEZ CLIs first, each with its group (a send resumes from the
    // deployment's tx-log.jsonl).
    for e in &clis {
        let gone = if e.pgid == e.pid { procs::stop_group(e.pid, Duration::from_secs(1)) } else { procs::stop_pid(e.pid, Duration::from_secs(1)) };
        if !gone {
            left.push("a LEZ command".to_string());
        }
    }
    // The coordinator commands first, each with its group (and wallet RPC).
    for e in &coordinators {
        if e.pgid == e.pid {
            procs::stop_group(e.pid, Duration::from_secs(2));
        } else {
            procs::stop_pid(e.pid, Duration::from_secs(2));
        }
    }
    for e in &coordinator_wallets {
        procs::stop_pid(e.pid, Duration::from_secs(10));
    }
    // The observers through their API; one that does not answer, by its
    // process group (its wallet RPC is in it, or the observer's own
    // stale-process rule stops it at the next start).
    let apis = setup.as_ref().map(|s| observer_apis(&md, s));
    let threads: Vec<_> = observers
        .iter()
        .map(|i| {
            let (api, dir) = (apis.as_ref().map(|a| a[i - 1].clone()), md.observer_dir(*i));
            let entry = all.iter().find(|e| procs::has_arg_pair(&e.args, "--data", &dir) && e.args.contains(" serve ")).cloned();
            thread::spawn(move || {
                if let Some(api) = api {
                    let _ = api.shutdown(Duration::from_secs(3));
                }
                let deadline = Instant::now() + Duration::from_secs(8);
                while observer_running(&dir) && Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(100));
                }
                if observer_running(&dir) {
                    if let Some(e) = entry {
                        if e.pgid == e.pid {
                            procs::stop_group(e.pid, Duration::from_secs(2));
                        } else {
                            procs::stop_pid(e.pid, Duration::from_secs(2));
                        }
                    }
                }
                !observer_running(&dir)
            })
        })
        .collect();
    for (t, i) in threads.into_iter().zip(&observers) {
        if !t.join().unwrap_or(false) {
            left.push(format!("observer-{i}"));
        }
    }
    for e in &wallets {
        procs::stop_pid(e.pid, Duration::from_secs(10));
    }
    let _ = fs::remove_file(md.wallet_pid_file());
    // monerod last: by its RPC port, then by its pid.
    let base = setup.as_ref().map_or(layout::DEFAULT_BASE, Setup::base);
    for e in &daemons {
        let port = Ports::at(mode, base).monerod_rpc;
        let asked = DevDaemon { url: format!("http://127.0.0.1:{port}") }.stop_daemon(Duration::from_secs(3)).is_ok();
        let deadline = Instant::now() + Duration::from_secs(if asked { 20 } else { 0 });
        while procs::alive(e.pid) && Instant::now() < deadline && procs::start_time(e.pid).is_some() {
            thread::sleep(Duration::from_millis(200));
        }
        if procs::start_time(e.pid).is_some() && !procs::stop_pid(e.pid, Duration::from_secs(10)) {
            left.push("monerod".into());
        }
    }
    // The own chain's sequencer, through the standalone module's stop --home only.
    if let Some((dep, pid)) = sequencer {
        let m = mode.name();
        if let Err(e) = sequencer_stop(layout, &md, &dep, 3) {
            crate::diag!("the {m} LEZ sequencer left by an earlier run did not stop: {e}");
        }
        if own_sequencer_pid(&dep.home) == Some(pid) {
            left.push(format!("the {m} LEZ sequencer (pid {pid})"));
        } else if mode == Mode::Stagenet {
            let _ = write_sequencer_record(&md, None);
        }
    }
    if left.is_empty() {
        Ok(true)
    } else {
        Err(format!("could not stop what an earlier run left: {}", left.join(", ")))
    }
}

/// `dir` as given and resolved (`/tmp` is `/private/tmp`): a command line
/// holds whichever form the pilot passed.
fn folder_forms(dir: &Path) -> Vec<PathBuf> {
    let mut v = vec![dir.to_path_buf()];
    if let Ok(c) = fs::canonicalize(dir) {
        if c != dir {
            v.push(c);
        }
    }
    v
}

/// The pid a sequencer home's `sequencer.pid` names, if that process runs
/// and its command line vouches for the home (`LEZ` 8.1 item 3).
pub fn vouched_sequencer(home: &Path) -> Option<u32> {
    let pid = xmr_lez_client::identity::read_pid(home)?;
    let entry = procs::ps_all().into_iter().find(|e| e.pid == pid)?;
    let vouched = folder_forms(home).iter().any(|h| xmr_lez_client::identity::vouches_for(&entry.args, h));
    (vouched && procs::running(pid)).then_some(pid)
}

/// The dev LEZ sequencer a crash left running: its deployment and the
/// vouched pid of its home's `sequencer.pid`.
fn dev_sequencer_left(md: &ModeDir) -> Option<(SequencerDeployment, u32)> {
    let dir = dev_lez_deployment_dir(md);
    if !dir.join("deployment.json").exists() {
        return None;
    }
    let dep = SequencerDeployment::load(&dir).ok()?;
    let pid = own_sequencer_pid(&dep.home)?;
    Some((dep, pid))
}

/// The home's sequencer that is the install's own: the one the home vouches
/// for, else the process its `start` recorded as spawned while that very
/// process still runs (R3-D2: start time, group and owner checked, no `ps`
/// needed). Anything else on the home's ports is never the app's.
pub fn own_sequencer_pid(home: &Path) -> Option<u32> {
    vouched_sequencer(home).or_else(|| xmr_lez_standalone::run::spawned_alive(home))
}

/// Whether `args` names `dir`, or a path below it, as one whole argument.
fn names_folder(args: &str, dir: &Path) -> bool {
    let needle = format!(" {}", dir.display());
    let mut from = 0;
    while let Some(i) = args[from..].find(&needle) {
        let end = from + i + needle.len();
        if end == args.len() || args[end..].starts_with(' ') || args[end..].starts_with('/') {
            return true;
        }
        from = from + i + 1;
    }
    false
}

/// Why dev cannot be deleted now: a process tied to `<data>/dev` that is
/// alive (the vouched sequencer pid, an observer's held lock, the payer's
/// wallet RPC by its pid file, any process with a path under `<data>/dev`
/// in its arguments), or a listener on a port of the blocks of `bases`.
fn dev_still_alive(md: &ModeDir, bases: &[u16]) -> Option<String> {
    let dep = SequencerDeployment::load(&dev_lez_deployment_dir(md)).ok();
    let home = dep.map(|d| d.home).unwrap_or_else(|| md.root.join("lez").join("secrets").join("dev").join("sequencer"));
    if let Some(pid) = vouched_sequencer(&home) {
        return Some(format!("the dev LEZ sequencer (pid {pid}) is still running"));
    }
    if let Some(i) = (1..=OBSERVERS).find(|i| observer_running(&md.observer_dir(*i))) {
        return Some(format!("observer-{i} is still running (its lock is held)"));
    }
    if let Some(pid) = fs::read_to_string(md.wallet_pid_file()).ok().and_then(|s| s.trim().parse::<u32>().ok()) {
        if procs::running(pid) && procs::ps_all().iter().any(|e| e.pid == pid && e.args.contains("monero-wallet-rpc")) {
            return Some(format!("the payer's wallet RPC (pid {pid}) is still running"));
        }
    }
    let roots = folder_forms(&md.root);
    let me = std::process::id();
    if let Some(e) = procs::ps_all().iter().find(|e| e.pid != me && procs::running(e.pid) && roots.iter().any(|r| names_folder(&e.args, r))) {
        return Some(format!("a process of dev (pid {}) is still running", e.pid));
    }
    for b in bases {
        let to = b.saturating_add(99);
        if let Some((port, pid)) = procs::listeners_in(*b, to).into_iter().next() {
            let who = pid.map(|p| format!(" (pid {p})")).unwrap_or_default();
            return Some(format!("port {port}, in dev's block {b}-{to}, is in use{who}"));
        }
    }
    None
}

/// `reset_dev` (`APP` section 4), while the stack is stopped: run the stale
/// sweep and `lez_standalone.py stop --home` for the dev sequencer, then
/// delete `<data>/dev` as a whole. Refused, deleting nothing, while any
/// process tied to `<data>/dev` is alive or anything listens on B to B+99
/// (for `base` and for the base dev's setup recorded); the error names the
/// problem.
pub fn reset_dev(layout: &Layout, base: u16, progress: &dyn Fn(&str)) -> Result<(), String> {
    let md = layout.mode(Mode::Dev);
    if !md.root.exists() {
        return Ok(());
    }
    let refuse = |why: String| Err(format!("Dev was not reset and nothing was deleted: {why}."));
    progress("Stopping whatever of dev an earlier run left…");
    if let Err(e) = stop_stale(layout, Mode::Dev, progress) {
        return refuse(e);
    }
    if let Err(e) = stop_dev_sequencer(layout, &md, 3) {
        crate::diag!("reset_dev: the dev LEZ sequencer's stop failed: {e}");
    }
    let mut bases = vec![base];
    if let Ok(Some(s)) = Setup::load(&md) {
        if s.base() != base {
            bases.push(s.base());
        }
    }
    if let Some(why) = dev_still_alive(&md, &bases) {
        return refuse(why);
    }
    progress("Deleting dev…");
    fs::remove_dir_all(&md.root).map_err(|e| format!("Dev could not be deleted: {e}"))
}

/// The cleanup before `init` runs once more after a failed one (`APP`
/// section 4, LEZ setup): `lez_standalone.py stop --home
/// <data>/dev/lez/secrets/dev/sequencer`, then, only if no vouched pid of
/// that home runs and nothing listens on B+40 or B+41, delete `dev/lez/dev`
/// and `dev/lez/secrets/dev`. Otherwise nothing is deleted and the error
/// names the problem. The rest of `dev/lez` (its ledger) is kept.
pub fn clear_failed_dev_init(layout: &Layout, md: &ModeDir, base: u16) -> Result<(), String> {
    let lez = md.root.join("lez");
    let home = lez.join("secrets").join("dev").join("sequencer");
    let refuse = |why: String| Err(format!("the failed dev LEZ init was not cleared and nothing was deleted: {why}"));
    if home.exists() {
        let bin = SequencerDeployment::load(&dev_lez_deployment_dir(md)).map(|d| d.bin_dir).unwrap_or_else(|_| layout.programs.lez_bin(Mode::Dev).to_path_buf());
        let args: [&std::ffi::OsStr; 5] = ["stop".as_ref(), "--home".as_ref(), home.as_os_str(), "--timeout".as_ref(), "3".as_ref()];
        match lez_standalone(layout, md, &bin, &args, Duration::from_secs(6)) {
            Ok((0, _)) => {}
            Ok((c, _)) => crate::diag!("lez_standalone.py stop exited {c} before the init retry"),
            Err(e) => crate::diag!("before the init retry: {e}"),
        }
    }
    if let Some(pid) = vouched_sequencer(&home) {
        return refuse(format!("its sequencer (pid {pid}) is still running"));
    }
    let ports = Ports::at(Mode::Dev, base);
    for (port, what) in [(ports.lez_rpc, "the dev LEZ sequencer's RPC"), (ports.lez_ops, "the dev LEZ sequencer's ops port")] {
        if let Some((_, pid)) = procs::listeners_in(port, port).into_iter().next() {
            let who = pid.map(|p| format!(" by pid {p}")).unwrap_or_default();
            return refuse(format!("port {port}, {what}, is in use{who}"));
        }
    }
    for dir in [lez.join("dev"), lez.join("secrets").join("dev")] {
        if dir.exists() {
            fs::remove_dir_all(&dir).map_err(|e| format!("the failed dev LEZ init could not be cleared: {e}"))?;
        }
    }
    Ok(())
}

/// The pilot's exclusive lock on its data folder, waiting up to `limit` for
/// a previous pilot that is still stopping.
pub fn lock_data(path: &PathBuf, limit: Duration) -> Result<fs::File, String> {
    let f = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("pilot.lock: {e}"))?;
    let deadline = Instant::now() + limit;
    loop {
        if f.try_lock().is_ok() {
            return Ok(f);
        }
        if Instant::now() >= deadline {
            return Err("another xmr-pilot is using this data folder".into());
        }
        thread::sleep(Duration::from_millis(200));
    }
}

// ----- the checks before a mode starts (`APP` section 3) -------------------

/// Every check before mode `mode` starts with port base `base`: the base
/// itself, the base with the data folder (test bases only on temporary
/// data, stagenet only on 18700 and real data), the base `setup.json`
/// recorded, and the block probe of every port of the mode's part of the
/// block. Returns the mode's ports. A taken port refuses the start with its
/// use ("port 18721, observer-1's API, is in use"); nothing is stopped.
pub fn check_start(layout: &Layout, mode: Mode, base: u16) -> Result<Ports, String> {
    let ports = Ports::at(mode, base);
    check_start_on(layout, mode, base, &ports, &procs::port_free)?;
    Ok(ports)
}

/// [`check_start`] on given ports and a given free-port test (tests map a
/// listener on an ephemeral port into the ports).
pub fn check_start_on(layout: &Layout, mode: Mode, base: u16, ports: &Ports, free: &dyn Fn(u16) -> bool) -> Result<(), String> {
    layout::check_mode_start(mode, base, &layout.data)?;
    if let Some(s) = Setup::load(&layout.mode(mode))? {
        layout::check_recorded_base(Some(s.base()), base)?;
    }
    layout::probe(&ports.probe_list(), free)
}

// ----- the LEZ sequencers (`APP` section 2) --------------------------------

/// What the pilot reads of a LEZ deployment's `deployment.json` to start
/// and stop its sequencer. Read only: the file is never rewritten here (the
/// stagenet one belongs to `run/lez`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequencerDeployment {
    /// The `lez_standalone.py` home.
    pub home: PathBuf,
    /// The folder of `sequencer_service` and `wallet`.
    pub bin_dir: PathBuf,
    /// The RPC port P (ops P+1).
    pub port: u16,
    /// sha256 of the binaries, by file name, as recorded at `init`.
    pub binaries_sha256: BTreeMap<String, String>,
}

/// The binaries a sequencer start checks against `binaries_sha256`.
pub const LEZ_BINARIES: [&str; 2] = ["sequencer_service", "wallet"];

impl SequencerDeployment {
    pub fn load(dir: &Path) -> Result<SequencerDeployment, String> {
        let v = read_json(&dir.join("deployment.json")).map_err(|_| "the LEZ deployment file cannot be read".to_string())?;
        let field = |k: &str| v[k].as_str().filter(|s| !s.is_empty()).ok_or(format!("the LEZ deployment file has no {k}"));
        let home = PathBuf::from(field("sequencer_home")?);
        let bin_dir = PathBuf::from(field("bin_dir")?);
        if !home.is_absolute() || !bin_dir.is_absolute() {
            return Err("the LEZ deployment file names a relative folder".into());
        }
        let port = v["port"].as_u64().and_then(|p| u16::try_from(p).ok()).ok_or("the LEZ deployment file has no port")?;
        let binaries_sha256 = v["binaries_sha256"]
            .as_object()
            .map(|m| m.iter().filter_map(|(k, h)| Some((k.clone(), h.as_str()?.to_string()))).collect())
            .unwrap_or_default();
        Ok(SequencerDeployment { home, bin_dir, port, binaries_sha256 })
    }

    /// Both binaries match the sha256s the deployment recorded at `init`
    /// (`APP` section 3), checked before each sequencer start. Its refusals
    /// are the texts of [`binaries_refusal`] (0.2.1 design D18:
    /// `binaries_changed`).
    pub fn check_binaries(&self) -> Result<(), String> {
        for name in LEZ_BINARIES {
            let want = self.binaries_sha256.get(name).ok_or_else(|| binaries_refusal(name, BinariesWhy::NotRecorded))?;
            let have = xmr_lez_client::files::sha256_file(&self.bin_dir.join(name)).map_err(|_| binaries_refusal(name, BinariesWhy::Unreadable))?;
            if &have != want {
                return Err(binaries_refusal(name, BinariesWhy::Differs));
            }
        }
        Ok(())
    }

    /// The home in the form `lez_standalone.py` puts on the sequencer's
    /// command line (resolved: `/tmp` becomes `/private/tmp`).
    pub fn canonical_home(&self) -> PathBuf {
        fs::canonicalize(&self.home).unwrap_or_else(|_| self.home.clone())
    }
}

/// Why [`SequencerDeployment::check_binaries`] refused a binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinariesWhy {
    NotRecorded,
    Unreadable,
    Differs,
}

/// The text of a `check_binaries` refusal for `name`.
pub fn binaries_refusal(name: &str, why: BinariesWhy) -> String {
    match why {
        BinariesWhy::NotRecorded => format!("the LEZ deployment recorded no sha256 for {name}"),
        BinariesWhy::Unreadable => format!("the LEZ binary {name} cannot be read"),
        BinariesWhy::Differs => format!("the LEZ binary {name} is not the one the deployment recorded (sha256 differs)"),
    }
}

/// Whether a sequencer start's error is a `check_binaries` refusal (0.2.1
/// design D18, reason `binaries_changed`): the start functions pass its
/// text on unchanged.
pub fn is_binaries_refusal(e: &str) -> bool {
    LEZ_BINARIES.iter().any(|n| [BinariesWhy::NotRecorded, BinariesWhy::Unreadable, BinariesWhy::Differs].iter().any(|w| e == binaries_refusal(n, *w)))
}

/// The dev LEZ deployment's folder, `<data>/dev/lez/dev` (`APP` section 3).
pub fn dev_lez_deployment_dir(md: &ModeDir) -> PathBuf {
    md.root.join("lez").join("dev")
}

/// The stagenet LEZ deployment's folder: the install's own chain,
/// `<data>/stagenet/lez/stagenet` (design D3, Q3; X02). The app never
/// reaches an operator's stagenet deployment (`run/lez`) any more.
pub fn stagenet_lez_deployment_dir(layout: &Layout) -> PathBuf {
    layout.mode(Mode::Stagenet).lez_dir().join("stagenet")
}

/// Whether a deployment's sequencer home lies in this mode's folder of the
/// data folder (as given or resolved). Review-security L6 (X02): a home
/// anywhere else is not the install's, and the app neither starts nor stops
/// its sequencer, nor trusts a record that names it.
fn home_in_mode(md: &ModeDir, home: &Path) -> bool {
    let roots = folder_forms(&md.root);
    folder_forms(home).iter().any(|h| roots.iter().any(|r| h.starts_with(r)))
}

/// The pilot's time limits for `lez_standalone.py`: `start` waits up to
/// 120 s for health itself.
const SEQ_START_LIMIT: Duration = Duration::from_secs(150);
const SEQ_QUICK_LIMIT: Duration = Duration::from_secs(20);

/// Whether the layout names `lez_standalone.py` and a `python3` (alpha
/// mode, the developer override, and the tests' stand-in). Resources mode
/// has neither (design 3.6, D11): the Rust module
/// (`xmr_lez_standalone::run`) starts, asks and stops the sequencer there.
fn uses_python(layout: &Layout) -> bool {
    !layout.programs.python3.as_os_str().is_empty() && !layout.programs.lez_standalone.as_os_str().is_empty()
}

/// Appends one `# <verb> <report>` line to the mode's 0600
/// `secrets/logs/lez_standalone.log` (the Rust module's reports; the
/// Python's stderr goes to the same file).
fn seq_log(md: &ModeDir, verb: &str, line: &str) {
    let logs = md.secrets_dir().join("logs");
    if private_dir(&md.secrets_dir()).is_err() || private_dir(&logs).is_err() {
        return;
    }
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).mode(0o600).open(logs.join("lez_standalone.log")) {
        let _ = std::io::Write::write_all(&mut f, format!("# {verb} {}\n", line.trim_end()).as_bytes());
    }
}

/// Run `python3 -I lez_standalone.py --bin-dir <bin> <args…>` with stdin
/// `/dev/null`, a cleared environment (`PATH`, `HOME`, `TMPDIR`), stdout
/// parsed and stderr appended to the mode's 0600 `secrets/logs/lez_standalone.log`.
/// Returns the exit code and stdout. On timeout the process group is killed.
/// Alpha mode only ([`uses_python`]).
fn lez_standalone(layout: &Layout, md: &ModeDir, bin_dir: &Path, args: &[&std::ffi::OsStr], limit: Duration) -> Result<(i32, String), String> {
    let logs = md.secrets_dir().join("logs");
    private_dir(&md.secrets_dir())?;
    private_dir(&logs)?;
    let log = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(logs.join("lez_standalone.log"))
        .map_err(|e| format!("lez_standalone log: {e}"))?;
    let mut cmd = Command::new(&layout.programs.python3);
    cmd.arg("-I").arg(&layout.programs.lez_standalone).arg("--bin-dir").arg(bin_dir).args(args);
    cmd.env_clear().env("PATH", layout::CHILD_PATH);
    for k in ["HOME", "TMPDIR"] {
        if let Some(v) = std::env::var_os(k) {
            cmd.env(k, v);
        }
    }
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(log);
    let mut child = procs::spawn_in_own_group(&mut cmd).map_err(|e| format!("lez_standalone.py did not start: {e}"))?;
    let mut stdout = child.stdout.take().expect("piped");
    let reader = thread::spawn(move || {
        let mut s = String::new();
        let _ = std::io::Read::read_to_string(&mut stdout, &mut s);
        s
    });
    let deadline = Instant::now() + limit;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
            _ => {
                if let Ok(pgid) = libc::pid_t::try_from(child.id()) {
                    procs::killpg(pgid, libc::SIGKILL);
                }
                let _ = child.wait();
                return Err(format!("lez_standalone.py {} did not finish within {} s", verb(args), limit.as_secs()));
            }
        }
    };
    let out = reader.join().unwrap_or_default();
    Ok((status.code().unwrap_or(-1), out))
}

fn verb(args: &[&std::ffi::OsStr]) -> String {
    args.first().map(|a| a.to_string_lossy().into_owned()).unwrap_or_default()
}

fn pid_of(out: &str) -> Option<u32> {
    serde_json::from_str::<Value>(out.trim()).ok()?["pid"].as_u64().and_then(|p| u32::try_from(p).ok()).filter(|p| *p > 1)
}

/// The home's `status`: `Some(pid)` when it vouches for a running sequencer
/// (exit 0), `None` when not running (exit 3); an `unknown` one (something
/// else on its ports, spec 8.1) is an error. The Rust module's identity
/// check, or `lez_standalone.py status --home H` in alpha mode.
fn sequencer_status(layout: &Layout, md: &ModeDir, dep: &SequencerDeployment) -> Result<Option<u32>, String> {
    if !uses_python(layout) {
        let st = xmr_lez_standalone::run::status(&dep.home, None).map_err(|e| format!("the LEZ sequencer's status could not be read: {e}"))?;
        return match st.exit_code() {
            0 => st.identity.pid().map(Some).ok_or_else(|| "the LEZ sequencer's status named no pid".to_string()),
            3 => Ok(None),
            _ => Err(format!("the LEZ sequencer's ports are held by a process its home does not vouch for ({})", st.identity.reason().unwrap_or("unknown"))),
        };
    }
    let (code, out) = lez_standalone(layout, md, &dep.bin_dir, &["status".as_ref(), "--home".as_ref(), dep.home.as_os_str()], SEQ_QUICK_LIMIT)?;
    match code {
        0 => pid_of(&out).map(Some).ok_or_else(|| "lez_standalone.py status named no pid".to_string()),
        3 => Ok(None),
        c => Err(format!("lez_standalone.py status exited {c}")),
    }
}

/// Starts the home's sequencer after the binaries' sha256 check, from the
/// deployment's own `bin_dir` (the chain's copy, D12): the Rust module's
/// `start` in process (it returns once the sequencer answers and holds both
/// ports), or `lez_standalone.py start --home H` in alpha mode.
fn sequencer_start(layout: &Layout, md: &ModeDir, dep: &SequencerDeployment) -> Result<u32, String> {
    dep.check_binaries()?;
    if !uses_python(layout) {
        let mut opts = xmr_lez_standalone::run::StartOptions::new(&dep.home);
        opts.bin_dir = Some(dep.bin_dir.clone());
        let before = xmr_lez_standalone::run::read_spawn_record(&dep.home);
        let r = xmr_lez_standalone::run::start(&opts);
        seq_log(md, "start", &r.as_ref().map(|s| s.to_json()).unwrap_or_else(|e| format!("error: {e}")));
        let mut stopped = None;
        if r.is_err() && xmr_lez_standalone::run::read_spawn_record(&dep.home).is_some_and(|now| Some(&now) != before.as_ref()) {
            // R3-D2: a failed start (not healthy in time, or the identity
            // check never vouched) stops exactly what it spawned, by its
            // record when nothing vouches for it.
            let s = xmr_lez_standalone::run::stop(&dep.home, Duration::from_secs(3));
            seq_log(md, "stop", &s.as_ref().map(|s| s.to_json()).unwrap_or_else(|e| format!("error: {e}")));
            stopped = s.ok();
        }
        return r.map(|s| s.pid).map_err(|e| failed_start_cause(&e.to_string(), stopped.as_ref()));
    }
    let (code, out) = lez_standalone(layout, md, &dep.bin_dir, &["start".as_ref(), "--home".as_ref(), dep.home.as_os_str()], SEQ_START_LIMIT)?;
    if code != 0 {
        return Err(format!("lez_standalone.py start exited {code}; see secrets/logs/lez_standalone.log"));
    }
    pid_of(&out).ok_or_else(|| "lez_standalone.py start named no pid".to_string())
}

/// The cause of a failed start of the Rust module, without "did not
/// start" (the caller says that once, VB1-1). `run.rs` keeps the Python's
/// text ("…; still running as pid N, see LOG"); when the pilot then stopped
/// that process by its record, the cause says so instead.
fn failed_start_cause(e: &str, stopped: Option<&xmr_lez_standalone::run::Stopped>) -> String {
    const LOG: &str = "see secrets/logs/lez_standalone.log";
    const STILL: &str = "; still running as pid ";
    match (e.find(STILL), stopped) {
        (Some(at), Some(s)) if s.stopped => {
            let pid = s.pid.map(|p| p.to_string()).unwrap_or_else(|| e[at + STILL.len()..].chars().take_while(char::is_ascii_digit).collect());
            format!("{}; the app stopped it (pid {pid}); {LOG}", &e[..at])
        }
        _ => format!("{e}; {LOG}"),
    }
}

/// Stops the home's sequencer: SIGTERM to the process the home vouches
/// for, SIGKILL after `timeout_s`. The Rust module's `stop`, or
/// `lez_standalone.py stop --home H --timeout T` in alpha mode (the pilot
/// allows T + 3 s).
fn sequencer_stop(layout: &Layout, md: &ModeDir, dep: &SequencerDeployment, timeout_s: u32) -> Result<(), String> {
    if !uses_python(layout) {
        let r = xmr_lez_standalone::run::stop(&dep.home, Duration::from_secs(u64::from(timeout_s)));
        seq_log(md, "stop", &r.as_ref().map(|s| s.to_json()).unwrap_or_else(|e| format!("error: {e}")));
        return r.map(|_| ()).map_err(|e| format!("the LEZ sequencer's stop failed: {e}"));
    }
    let t = timeout_s.to_string();
    let args: [&std::ffi::OsStr; 5] = ["stop".as_ref(), "--home".as_ref(), dep.home.as_os_str(), "--timeout".as_ref(), t.as_ref()];
    let (code, _) = lez_standalone(layout, md, &dep.bin_dir, &args, Duration::from_secs(u64::from(timeout_s) + 3))?;
    if code != 0 {
        return Err(format!("lez_standalone.py stop exited {code}"));
    }
    Ok(())
}

/// A sequencer the pilot started or found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequencerRun {
    pub pid: u32,
    /// Its start time as `ps` shows it (`None` if it was already gone).
    pub start_time: Option<String>,
    /// The pilot started it (or an earlier pilot did, recorded with the
    /// same pid and start time); stop and shutdown stop only such a one.
    pub ours: bool,
}

/// Start the dev LEZ sequencer of `<data>/dev/lez` (the standalone
/// module's `start --home <home>`). Its RPC port must be the base's B+40.
/// One that a crash left running on this home is stopped first (the data
/// folder is this pilot's, so the home is too).
pub fn start_dev_sequencer(layout: &Layout, md: &ModeDir, base: u16) -> Result<SequencerRun, String> {
    if md.mode != Mode::Dev {
        return Err("the dev LEZ sequencer belongs to dev mode".into());
    }
    let dep = SequencerDeployment::load(&dev_lez_deployment_dir(md))?;
    let want = Ports::at(Mode::Dev, base).lez_rpc;
    if dep.port != want {
        return Err(format!("the dev LEZ deployment was set up with port {}, not {want}", dep.port));
    }
    if sequencer_status(layout, md, &dep)?.is_some() {
        crate::diag!("a dev LEZ sequencer was left running; stopping it first");
        sequencer_stop(layout, md, &dep, 3)?;
    }
    let pid = sequencer_start(layout, md, &dep)?;
    Ok(SequencerRun { pid, start_time: procs::start_time(pid), ours: true })
}

/// Stop the dev LEZ sequencer (the standalone module's `stop --home <home>
/// --timeout <t>`; 3 s within the shutdown budget). Nothing to do when dev
/// LEZ was never set up.
pub fn stop_dev_sequencer(layout: &Layout, md: &ModeDir, timeout_s: u32) -> Result<(), String> {
    let dir = dev_lez_deployment_dir(md);
    if !dir.join("deployment.json").exists() {
        return Ok(());
    }
    let dep = SequencerDeployment::load(&dir)?;
    sequencer_stop(layout, md, &dep, timeout_s)
}

/// The key of `pilot-state.json` that records the stagenet sequencer the
/// pilot started: `{"pid": N, "start_time": "<start time>", "home":
/// "<sequencer home>", "started_at": unix}`.
pub const SEQUENCER_RECORD_KEY: &str = "lez_sequencer";

/// The pilot's record of a stagenet sequencer it started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequencerRecord {
    pub pid: u32,
    pub start_time: String,
    /// The home it was started on (resolved). Review-security L6: a record
    /// without one (0.1.0's, whose sequencer ran on the user's own v1
    /// deployment), or whose home is not under `<data>/stagenet` (X02), is
    /// not read; one is ours only on this home.
    pub home: PathBuf,
}

/// The record, if it names a pid, a start time and a home in this mode's
/// folder; anything else is not read ([`foreign_sequencer_record`]).
pub fn read_sequencer_record(md: &ModeDir) -> Option<SequencerRecord> {
    let v = read_json(&md.state_file()).ok()?;
    let r = &v[SEQUENCER_RECORD_KEY];
    let pid = r["pid"].as_u64().and_then(|p| u32::try_from(p).ok()).filter(|p| *p > 1)?;
    let start_time = r["start_time"].as_str().filter(|s| !s.is_empty())?.to_string();
    let home = PathBuf::from(r["home"].as_str().filter(|s| !s.is_empty())?);
    if !home_in_mode(md, &home) {
        return None;
    }
    Some(SequencerRecord { pid, start_time, home })
}

/// Whether `pilot-state.json` holds a sequencer record this version does
/// not read (0.1.0's, without a home, or one whose home is outside
/// `<data>`): it is cleared, never acted on.
fn foreign_sequencer_record(md: &ModeDir) -> bool {
    read_json(&md.state_file()).ok().is_some_and(|v| !v[SEQUENCER_RECORD_KEY].is_null()) && read_sequencer_record(md).is_none()
}

/// Write or clear the record, keeping every other key of `pilot-state.json`.
fn write_sequencer_record(md: &ModeDir, record: Option<&SequencerRecord>) -> Result<(), String> {
    // Under the state file's one-writer lock, so that no agreement save is
    // lost between the read and the write (fix-pilot, review-pilot L4), and
    // refused on a file that cannot be read in full (H1).
    crate::agreement::update_state_file(&md.state_file(), |obj| match record {
        Some(r) => {
            obj.insert(
                SEQUENCER_RECORD_KEY.into(),
                json!({"pid": r.pid, "start_time": r.start_time, "home": r.home.display().to_string(), "started_at": now()}),
            );
            true
        }
        None => obj.remove(SEQUENCER_RECORD_KEY).is_some(),
    })
}

/// The install's own stagenet deployment, checked: its home is in
/// `<data>/stagenet` (review-security L6) and its RPC port is B+90 of the
/// base the stagenet setup recorded (design D3).
fn own_stagenet_deployment(md: &ModeDir, dir: &Path) -> Result<SequencerDeployment, String> {
    let dep = SequencerDeployment::load(dir)?;
    if !home_in_mode(md, &dep.home) {
        return Err("the stagenet LEZ deployment's sequencer home is not in this data folder; the app starts and stops only its own".into());
    }
    let base = Setup::load(md)?.ok_or("the stagenet setup file is missing")?.base();
    let want = layout::lez_ports(Mode::Stagenet, base).0;
    if dep.port != want {
        return Err(format!("the stagenet LEZ deployment was set up with port {}, not {want}", dep.port));
    }
    Ok(dep)
}

/// Start the install's own stagenet LEZ sequencer (design D3, RS L7: the
/// app owns it and stops it, as in dev). One that a crash left running on
/// its home is stopped first. Its pid, start time and home are recorded in
/// `stagenet/pilot-state.json` for the crash sweep.
pub fn start_stagenet_sequencer(layout: &Layout, md: &ModeDir) -> Result<SequencerRun, String> {
    start_stagenet_sequencer_in(layout, md, &stagenet_lez_deployment_dir(layout))
}

fn start_stagenet_sequencer_in(layout: &Layout, md: &ModeDir, dir: &Path) -> Result<SequencerRun, String> {
    if md.mode != Mode::Stagenet {
        return Err("the stagenet LEZ sequencer belongs to stagenet mode".into());
    }
    if foreign_sequencer_record(md) {
        write_sequencer_record(md, None)?;
    }
    let dep = own_stagenet_deployment(md, dir)?;
    if sequencer_status(layout, md, &dep)?.is_some() {
        crate::diag!("a stagenet LEZ sequencer was left running; stopping it first");
        sequencer_stop(layout, md, &dep, 3)?;
    }
    let pid = sequencer_start(layout, md, &dep)?;
    let start_time = procs::start_time(pid).ok_or("the LEZ sequencer exited right after its start")?;
    write_sequencer_record(md, Some(&SequencerRecord { pid, start_time: start_time.clone(), home: dep.canonical_home() }))?;
    Ok(SequencerRun { pid, start_time: Some(start_time), ours: true })
}

/// Stop the install's own stagenet LEZ sequencer, as dev's: the process its
/// home vouches for. Also after a crash. Nothing is done for a deployment
/// whose home is not in `<data>/stagenet`. Returns whether one was running.
/// The record is cleared either way.
pub fn stop_stagenet_sequencer(layout: &Layout, md: &ModeDir, timeout_s: u32) -> Result<bool, String> {
    stop_stagenet_sequencer_in(layout, md, &stagenet_lez_deployment_dir(layout), timeout_s)
}

fn stop_stagenet_sequencer_in(layout: &Layout, md: &ModeDir, dir: &Path, timeout_s: u32) -> Result<bool, String> {
    if !dir.join("deployment.json").exists() {
        write_sequencer_record(md, None)?;
        return Ok(false);
    }
    let dep = SequencerDeployment::load(dir)?;
    if !home_in_mode(md, &dep.home) {
        write_sequencer_record(md, None)?;
        return Ok(false);
    }
    let running = own_sequencer_pid(&dep.home).is_some();
    sequencer_stop(layout, md, &dep, timeout_s)?;
    write_sequencer_record(md, None)?;
    Ok(running)
}

/// The own chain's sequencer a crash left running (dev: `<data>/dev/lez`;
/// stagenet: `<data>/stagenet/lez`, only with its home there): its
/// deployment and the vouched pid of its home's `sequencer.pid`.
fn own_sequencer_left(layout: &Layout, md: &ModeDir) -> Option<(SequencerDeployment, u32)> {
    match md.mode {
        Mode::Dev => dev_sequencer_left(md),
        Mode::Stagenet => {
            let dir = stagenet_lez_deployment_dir(layout);
            if !dir.join("deployment.json").exists() {
                return None;
            }
            let dep = SequencerDeployment::load(&dir).ok()?;
            if !home_in_mode(md, &dep.home) {
                return None;
            }
            let pid = own_sequencer_pid(&dep.home)?;
            Some((dep, pid))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, TcpListener};
    use std::sync::atomic::AtomicUsize;

    /// A scratch folder under the temporary folder, resolved (`/private/tmp`),
    /// removed at the end.
    struct Scratch(PathBuf);
    impl Scratch {
        fn new(tag: &str) -> Scratch {
            static N: AtomicUsize = AtomicUsize::new(0);
            let n = N.fetch_add(1, Ordering::SeqCst);
            let p = std::env::temp_dir().join(format!("xmr-e-P06a-{tag}-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Scratch(fs::canonicalize(&p).unwrap())
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// A fake alpha folder and data folder: nothing of the real alpha
    /// (`run/wallets`, `run/lez`) is ever named.
    fn layout(s: &Scratch) -> Layout {
        let alpha = s.0.join("alpha");
        let data = s.0.join("data");
        fs::create_dir_all(&alpha).unwrap();
        fs::create_dir_all(&data).unwrap();
        Layout::with_programs(data, alpha.clone(), layout::Programs::in_alpha(&alpha))
    }

    fn setup(base: Option<u16>) -> Setup {
        let reg = crate::package::tests::registry();
        Setup {
            deployment: xmr_pilot_json::registry_json(&reg),
            registry: reg,
            api_pins: (1..=OBSERVERS as u8).map(|i| [i; 32]).collect(),
            node_pins: NODES.iter().map(|n| (n.0.to_string(), [9; 32])).collect(),
            port_base: base,
        }
    }

    #[test]
    fn configs_require_lez_agreements_with_the_long_height_limit_on_the_recorded_base() {
        let s = Scratch::new("configs");
        let l = layout(&s);
        for (mode, base) in [(Mode::Dev, 19300), (Mode::Dev, 18700), (Mode::Stagenet, 18700)] {
            let md = l.mode(mode);
            // The observer folders exist once the setup has run.
            (1..=OBSERVERS).for_each(|i| fs::create_dir_all(md.observer_dir(i)).unwrap());
            let st = setup(Some(base));
            write_configs(&l, &md, &st).unwrap();
            let ports = Ports::at(mode, base);
            let c = read_json(&md.coordinator_dir().join("coordinator.json")).unwrap();
            assert_eq!(c["lez_agreement_required"], json!(true), "{mode:?}");
            assert_eq!(c["not_after_lez_height"], json!("100000000"), "{mode:?}");
            assert_eq!(c["wallet_rpc_port"], json!(ports.coordinator_wallet));
            let urls: Vec<&str> = c["observers"].as_array().unwrap().iter().map(|o| o["api_url"].as_str().unwrap()).collect();
            let want: Vec<String> = ports.observer_api.iter().map(|p| format!("https://127.0.0.1:{p}")).collect();
            assert_eq!(urls, want);
            if mode == Mode::Dev {
                assert_eq!(c["daemon"]["url"], json!(format!("http://127.0.0.1:{}", base)));
            }
            for i in 1..=OBSERVERS {
                let o = read_json(&md.observer_dir(i).join("observer.json")).unwrap();
                assert_eq!(o["max_not_after_lez_height"], json!("100000000"), "{mode:?} observer-{i}");
                assert_eq!(o["wallet_rpc_port"], json!(ports.observer_wallet[i - 1]));
                assert_eq!(o["api_port"], json!(ports.observer_api[i - 1]));
            }
        }
        // A setup from before bases (no port_base) keeps 18700.
        let md = l.mode(Mode::Dev);
        write_configs(&l, &md, &setup(None)).unwrap();
        let c = read_json(&md.coordinator_dir().join("coordinator.json")).unwrap();
        assert_eq!(c["wallet_rpc_port"], json!(18703));
        assert_eq!(c["lez_agreement_required"], json!(true));
    }

    #[test]
    fn monerod_listens_only_on_loopback_with_no_zmq_and_no_peers() {
        let ports = Ports::at(Mode::Dev, 19300);
        let args: Vec<String> = monerod_args(Path::new("/d e/dev/chain"), &ports).into_iter().map(|a| a.into_string().unwrap()).collect();
        let pair = |flag: &str| args.iter().position(|a| a == flag).map(|i| args[i + 1].as_str());
        assert!(args.iter().any(|a| a == "--no-zmq"));
        assert!(args.iter().any(|a| a == "--offline"));
        assert!(args.iter().any(|a| a == "--regtest"));
        assert_eq!(pair("--p2p-bind-ip"), Some("127.0.0.1"));
        assert_eq!(pair("--rpc-bind-ip"), Some("127.0.0.1"));
        assert_eq!(pair("--rpc-bind-port"), Some("19300"));
        assert_eq!(pair("--p2p-bind-port"), Some("19301"));
        assert_eq!(pair("--data-dir"), Some("/d e/dev/chain"));
        assert!(!args.iter().any(|a| a.contains("0.0.0.0") || a.starts_with("--zmq") || a.starts_with("--add-") || a.starts_with("--seed-node")));
    }

    #[test]
    fn the_funder_rpc_keeps_its_runtime_files_in_data() {
        let s = Scratch::new("funder");
        let l = layout(&s);
        let md = l.mode(Mode::Stagenet);
        let rt = wallet_runtime_dir(&md).unwrap();
        assert_eq!(rt, l.data.join("stagenet").join("secrets").join("funder-rpc"));
        let cfg = wallet_config(&l, &md, &setup(Some(18700))).unwrap();
        assert_eq!(cfg.wallet_dir, l.alpha.join("run").join("wallets"));
        assert_eq!(cfg.port, 18760);
        assert!(cfg.log_file.starts_with(&rt), "the log goes in the runtime folder");
        for f in cfg.run_files(Some(&rt)) {
            assert!(f.starts_with(&rt), "{}", f.display());
            assert!(!f.starts_with(&cfg.wallet_dir));
        }
        // Dev: the payer's wallet folder is in <data>, and the files stay there.
        let dev = l.mode(Mode::Dev);
        assert_eq!(wallet_runtime_dir(&dev), None);
        let cfg = wallet_config(&l, &dev, &setup(Some(19300))).unwrap();
        assert_eq!(cfg.port, 19302);
        for f in cfg.run_files(None) {
            assert!(f.starts_with(&l.data));
        }
        assert!(cfg.log_file.starts_with(&l.data));
    }

    #[test]
    fn setup_records_its_base_and_a_mode_refuses_another() {
        let s = Scratch::new("base");
        let l = layout(&s);
        let md = l.mode(Mode::Dev);
        private_dir(&md.root).unwrap();
        setup(Some(19300)).save(&md).unwrap();
        assert_eq!(read_json(&md.setup_file()).unwrap()["port_base"], json!(19300));
        assert_eq!(Setup::load(&md).unwrap().unwrap().base(), 19300);
        let lane = Lane::default();
        let (progress, cancelled) = (|_: &str| {}, || false);
        assert_eq!(ensure_setup_at(&l, &md, &lane, &progress, &cancelled, 19300).unwrap().base(), 19300);
        let e = ensure_setup_at(&l, &md, &lane, &progress, &cancelled, 19400).unwrap_err();
        assert_eq!(e, "this mode was set up with port base 19300");
        let free = |_: u16| true;
        assert_eq!(check_start_on(&l, Mode::Dev, 19400, &Ports::at(Mode::Dev, 19400), &free).unwrap_err(), e);
        assert!(check_start_on(&l, Mode::Dev, 19300, &Ports::at(Mode::Dev, 19300), &free).is_ok());
        // A setup from before bases loads as 18700.
        let mut v = read_json(&md.setup_file()).unwrap();
        v.as_object_mut().unwrap().remove("port_base");
        write_json_atomic(&md.setup_file(), &v).unwrap();
        assert_eq!(Setup::load(&md).unwrap().unwrap().port_base, None);
        assert_eq!(Setup::load(&md).unwrap().unwrap().base(), 18700);
        // A bad recorded base is refused.
        v["port_base"] = json!(18800);
        write_json_atomic(&md.setup_file(), &v).unwrap();
        assert!(Setup::load(&md).unwrap_err().contains("port_base"));
        // Stagenet never on temporary data; a test base not on real data.
        let e = check_start_on(&l, Mode::Stagenet, 18700, &Ports::at(Mode::Stagenet, 18700), &free).unwrap_err();
        assert!(e.contains("temporary"), "{e}");
        let real = Layout::with_programs(PathBuf::from("/Users/nobody/Library/Application Support/x"), l.alpha.clone(), l.programs.clone());
        assert!(check_start_on(&real, Mode::Dev, 19300, &Ports::at(Mode::Dev, 19300), &free).unwrap_err().contains("test base"));
    }

    #[test]
    fn the_start_refuses_a_taken_port_with_its_use() {
        let s = Scratch::new("probe");
        let l = layout(&s);
        // Only the held ephemeral port below is ever probed for real, and it
        // is held until the probes end; no fixed port is bound. A port that
        // was bound and dropped is never probed again: another test may take
        // it in between (the flake F01 and I01 saw).
        let held = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let p = held.local_addr().unwrap().port();
        // The free case: a port the probe reports free without a bind.
        let q = if p == 19399 { 19398 } else { 19399 };
        let free = |port: u16| if port == p { procs::port_free(port) } else { true };
        let cases: [(fn(&mut Ports, u16), &str); 4] = [
            (|ports, p| ports.observer_api[0] = p, "observer-1's API"),
            (|ports, p| ports.monerod_p2p = p, "monerod's P2P"),
            (|ports, p| ports.wallet = p, "the payer's wallet RPC"),
            (|ports, p| ports.lez_rpc = p, "the dev LEZ sequencer's RPC"),
        ];
        for (map, use_) in cases {
            let mut ports = Ports::at(Mode::Dev, 19300);
            map(&mut ports, p);
            let e = check_start_on(&l, Mode::Dev, 19300, &ports, &free).unwrap_err();
            assert_eq!(e, format!("port {p}, {use_}, is in use"));
            // The same use on a free port passes.
            let mut ports = Ports::at(Mode::Dev, 19300);
            map(&mut ports, q);
            check_start_on(&l, Mode::Dev, 19300, &ports, &free).unwrap();
        }
        // The held port really is taken: the real probe said so above.
        assert!(!procs::port_free(p));
        drop(held);
    }

    // ----- the sequencers, with a fake lez_standalone.py -------------------

    /// A stand-in for `lez_standalone.py`: `start`, `status` and `stop`
    /// with the real script's arguments, exits and pid file. It records each
    /// call (argv and environment names) in `<home>/calls.jsonl`, and its
    /// "sequencer" is a shell script named `sequencer_service` started on
    /// the home, so the command line vouches as the real one does.
    const FAKE_LEZ_STANDALONE: &str = r#"
import json, os, signal, subprocess, sys, time
from pathlib import Path
a = sys.argv[1:]
assert a[0] == "--bin-dir"
bin_dir, verb, rest = a[1], a[2], a[3:]
home = Path(rest[rest.index("--home") + 1]).resolve()
with open(home / "calls.jsonl", "a") as f:
    f.write(json.dumps({"argv": a, "env": sorted(os.environ)}) + "\n")
pidf = home / "sequencer.pid"
def pid():
    try:
        return int(pidf.read_text())
    except Exception:
        return None
def alive(p):
    try:
        os.kill(p, 0)
        return True
    except OSError:
        return False
if verb == "start":
    p = pid()
    if p and alive(p):
        print(f"already running as pid {p}", file=sys.stderr)
        sys.exit(1)
    proc = subprocess.Popen([bin_dir + "/sequencer_service", "start", str(home), "--rpc-listen-address", "127.0.0.1:1",
                             "--metrics-listen-address", "127.0.0.1:2"], stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    pidf.write_text(f"{proc.pid}\n")
    time.sleep(0.2)
    print(json.dumps({"pid": proc.pid, "ready_after_s": 0.2}))
elif verb == "status":
    p = pid()
    if p and alive(p):
        print(json.dumps({"pid": p, "running": True}))
        sys.exit(0)
    print(json.dumps({"pid": None, "running": False}))
    sys.exit(3)
elif verb == "stop":
    p = pid()
    if p and alive(p):
        os.kill(p, signal.SIGTERM)
        for _ in range(50):
            if not alive(p):
                break
            time.sleep(0.1)
    pidf.unlink(missing_ok=True)
    print(json.dumps({"stopped": True}))
else:
    sys.exit(2)
"#;

    /// One fake LEZ deployment: its folder with `deployment.json`, its
    /// home, its bin folder. Kills whatever its home's pid file names when
    /// dropped.
    struct FakeLez {
        dir: PathBuf,
        home: PathBuf,
        bin: PathBuf,
    }
    impl FakeLez {
        fn new(root: &Path, dir: PathBuf, port: u16) -> FakeLez {
            let home = root.join("seq home").join("sequencer");
            let bin = root.join("lez bin");
            fs::create_dir_all(&home).unwrap();
            fs::create_dir_all(&bin).unwrap();
            fs::create_dir_all(&dir).unwrap();
            let seq = bin.join("sequencer_service");
            fs::write(&seq, "#!/bin/sh\nwhile :; do sleep 1; done\n").unwrap();
            fs::set_permissions(&seq, fs::Permissions::from_mode(0o755)).unwrap();
            fs::write(bin.join("wallet"), "fake wallet\n").unwrap();
            let sha = |n: &str| xmr_lez_client::files::sha256_file(&bin.join(n)).unwrap();
            write_json_atomic(
                &dir.join("deployment.json"),
                &json!({"format": "x", "port": port, "sequencer_home": home, "bin_dir": bin,
                        "binaries_sha256": {"sequencer_service": sha("sequencer_service"), "wallet": sha("wallet")}}),
            )
            .unwrap();
            FakeLez { dir, home, bin }
        }
        fn calls(&self) -> Vec<Value> {
            fs::read_to_string(self.home.join("calls.jsonl"))
                .unwrap_or_default()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect()
        }
        fn verbs(&self) -> Vec<String> {
            self.calls().iter().map(|c| c["argv"][2].as_str().unwrap().to_string()).collect()
        }
        fn pid(&self) -> Option<u32> {
            xmr_lez_client::identity::read_pid(&self.home)
        }
    }
    impl Drop for FakeLez {
        fn drop(&mut self) {
            if let Some(p) = self.pid() {
                procs::kill(p, libc::SIGKILL);
            }
        }
    }

    fn fake_layout(s: &Scratch) -> Layout {
        let mut l = layout(s);
        let script = s.0.join("fake_lez_standalone.py");
        fs::write(&script, FAKE_LEZ_STANDALONE).unwrap();
        l.programs.lez_standalone = script;
        l
    }

    fn gone(pid: u32) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if procs::start_time(pid).is_none() {
                return true;
            }
            thread::sleep(Duration::from_millis(50));
        }
        false
    }

    #[test]
    fn the_dev_sequencer_starts_with_lez_standalone_start_home() {
        let s = Scratch::new("devseq");
        let l = fake_layout(&s);
        let md = l.mode(Mode::Dev);
        let fake = FakeLez::new(&s.0, dev_lez_deployment_dir(&md), 19340);
        // Wrong base: the deployment holds B+40 of 19300.
        let e = start_dev_sequencer(&l, &md, 19200).unwrap_err();
        assert_eq!(e, "the dev LEZ deployment was set up with port 19340, not 19240");
        assert!(fake.calls().is_empty());

        let run = start_dev_sequencer(&l, &md, 19300).unwrap();
        assert!(run.ours);
        assert_eq!(Some(run.pid), fake.pid());
        assert!(run.start_time.is_some());
        let calls = fake.calls();
        assert_eq!(fake.verbs(), ["status", "start"]);
        let home = fake.home.display().to_string();
        let bin = fake.bin.display().to_string();
        assert_eq!(calls[1]["argv"], json!(["--bin-dir", bin, "start", "--home", home]));
        // A cleared environment: PATH, HOME and TMPDIR only, plus what the
        // /usr/bin/python3 shim adds by itself to an empty one (SDKROOT,
        // CPATH and the like), measured here.
        let shim = Command::new("/usr/bin/python3")
            .args(["-I", "-c", "import os; print(chr(10).join(os.environ))"])
            .env_clear()
            .env("PATH", layout::CHILD_PATH)
            .output()
            .unwrap();
        let mut allowed: Vec<String> = String::from_utf8_lossy(&shim.stdout).lines().map(str::to_string).collect();
        allowed.extend(["HOME".to_string(), "TMPDIR".to_string()]);
        for c in &calls {
            for k in c["env"].as_array().unwrap() {
                let k = k.as_str().unwrap();
                assert!(allowed.iter().any(|a| a == k), "{k} is not in {allowed:?}");
            }
            assert!(c["env"].as_array().unwrap().iter().any(|k| k == "PATH"));
        }
        // Its stderr goes to a 0600 log in the mode's secrets.
        let log = md.secrets_dir().join("logs").join("lez_standalone.log");
        assert_eq!(fs::metadata(&log).unwrap().permissions().mode() & 0o777, 0o600);

        // One left running (a crash) is stopped before the next start.
        let again = start_dev_sequencer(&l, &md, 19300).unwrap();
        assert_eq!(fake.verbs(), ["status", "start", "status", "stop", "start"]);
        assert!(gone(run.pid));
        assert_ne!(again.pid, run.pid);
        let stop = fake.calls().pop().unwrap();
        assert_eq!(fake.calls()[3]["argv"], json!(["--bin-dir", bin, "stop", "--home", home, "--timeout", "3"]));
        drop(stop);

        stop_dev_sequencer(&l, &md, 3).unwrap();
        assert!(gone(again.pid));
        assert_eq!(fake.pid(), None);

        // A binary that is not the recorded one: no start.
        fs::write(fake.bin.join("wallet"), "another wallet\n").unwrap();
        let e = start_dev_sequencer(&l, &md, 19300).unwrap_err();
        assert!(e.contains("wallet") && e.contains("sha256"), "{e}");
        assert_eq!(fake.verbs().last().map(String::as_str), Some("status"));
        assert_eq!(fake.pid(), None);
    }

    #[test]
    fn the_installs_own_stagenet_sequencer_is_started_and_stopped_as_devs() {
        let s = Scratch::new("stgseq");
        let l = fake_layout(&s);
        let md = l.mode(Mode::Stagenet);
        private_dir(&md.root).unwrap();
        // This version's stagenet setup (epoch 202) on base 19000: B+90 is 19090.
        let mut st = setup(Some(19000));
        st.registry = Registry::new(3, crate::package::tests::registry().observers().to_vec(), set_epoch(Mode::Stagenet)).unwrap();
        st.deployment = xmr_pilot_json::registry_json(&st.registry);
        st.save(&md).unwrap();
        // Whatever else pilot-state.json holds is kept.
        write_json_atomic(&md.state_file(), &json!({"format": "xmr-pilot-state/v1", "auto_mine": false, "agreements": []})).unwrap();
        let state = || read_json(&md.state_file()).unwrap();
        // Design D3 (X02): the deployment is the install's own, under <data>.
        let dir = stagenet_lez_deployment_dir(&l);
        assert_eq!(dir, l.data.join("stagenet/lez/stagenet"));
        assert!(!dir.starts_with(&l.alpha), "never the alpha's run/lez");

        // 1. A deployment whose home is not under <data>/stagenet (an
        //    operator's, or 0.1.0's): never started, never stopped, and a
        //    record naming it is not read (review-security L6).
        let foreign = FakeLez::new(&s.0, s.0.join("elsewhere"), 19090);
        let e = start_stagenet_sequencer_in(&l, &md, &foreign.dir).unwrap_err();
        assert!(e.contains("not in this data folder"), "{e}");
        write_sequencer_record(&md, Some(&SequencerRecord { pid: 4242, start_time: "x".into(), home: foreign.home.clone() })).unwrap();
        assert_eq!(read_sequencer_record(&md), None);
        assert!(foreign_sequencer_record(&md));
        assert!(!stop_stagenet_sequencer_in(&l, &md, &foreign.dir, 3).unwrap());
        assert!(foreign.verbs().is_empty(), "nothing was run on a home outside <data>");
        assert!(!foreign_sequencer_record(&md), "cleared");

        // 2. The own chain, not running: started (ours), its pid, start time
        //    and home recorded; the other keys kept.
        let own = FakeLez::new(&md.root.join("lez"), dir.clone(), 19090);
        assert!(own.home.starts_with(&md.root));
        let run = start_stagenet_sequencer_in(&l, &md, &own.dir).unwrap();
        assert!(run.ours);
        let rec = read_sequencer_record(&md).unwrap();
        assert_eq!((rec.pid, Some(rec.start_time.clone())), (run.pid, procs::start_time(run.pid)));
        assert_eq!(rec.home, fs::canonicalize(&own.home).unwrap());
        assert_eq!(state()["auto_mine"], json!(false), "other keys kept");
        assert_eq!(own.verbs(), ["status", "start"]);

        // 3. A crash left it running: the next start stops it first and
        //    starts its own, as dev does (RS L7: the app owns it).
        let again = start_stagenet_sequencer_in(&l, &md, &own.dir).unwrap();
        assert!(again.ours && again.pid != run.pid);
        assert!(gone(run.pid));
        assert_eq!(own.verbs()[2..], ["status", "stop", "start"]);
        assert_eq!(read_sequencer_record(&md).unwrap().pid, again.pid);
        // The crash sweep finds it by its home.
        assert_eq!(own_sequencer_left(&l, &md).map(|(_, p)| p), Some(again.pid));

        // 4. The stop stops it by its home, and clears the record.
        assert!(stop_stagenet_sequencer_in(&l, &md, &own.dir, 3).unwrap());
        assert!(gone(again.pid));
        assert_eq!(own.verbs().last().map(String::as_str), Some("stop"));
        assert_eq!(read_sequencer_record(&md), None);
        assert!(state().get("lez_sequencer").is_none());
        assert_eq!(state()["format"], json!("xmr-pilot-state/v1"));
        assert_eq!(own_sequencer_left(&l, &md), None);
        // Not running: nothing to stop, as dev's.
        assert!(!stop_stagenet_sequencer_in(&l, &md, &own.dir, 3).unwrap());

        // 5. A deployment on another port than B+90 is refused before anything runs.
        let n = own.verbs().len();
        let wrong = FakeLez::new(&md.root.join("lez2"), md.root.join("lez2/stagenet"), 19040);
        let e = start_stagenet_sequencer_in(&l, &md, &wrong.dir).unwrap_err();
        assert!(e.contains("not 19090"), "{e}");
        assert!(wrong.verbs().is_empty() && own.verbs().len() == n);
        // No setup file: refused (the port base is unknown).
        fs::remove_file(md.setup_file()).unwrap();
        assert!(start_stagenet_sequencer_in(&l, &md, &own.dir).unwrap_err().contains("setup file"));
    }

    #[test]
    fn resources_mode_runs_no_python() {
        // X01's resources layout has no python3 and no script: the Rust
        // module starts, asks and stops the sequencers (design D11).
        let s = Scratch::new("respy");
        let res = s.0.join("res");
        fs::create_dir_all(&res).unwrap();
        let l = Layout::in_resources(s.0.join("data"), res);
        assert!(!uses_python(&l));
        assert!(uses_python(&fake_layout(&s)));
        // A home with no sequencer: the Rust status says not running, the
        // Rust stop has nothing to stop, and no process was spawned for it.
        let md = l.mode(Mode::Dev);
        private_dir(&md.root).unwrap();
        let home = md.root.join("lez/secrets/dev/sequencer");
        fs::create_dir_all(&home).unwrap();
        fs::write(home.join("lez_standalone.json"), r#"{"port": 19040, "app_dev": true, "ports": [19040, 19041]}"#).unwrap();
        let dep = SequencerDeployment { home: home.clone(), bin_dir: s.0.join("bin"), port: 19040, binaries_sha256: BTreeMap::new() };
        match sequencer_status(&l, &md, &dep) {
            Ok(None) => {}
            other => panic!("{other:?}"),
        }
        sequencer_stop(&l, &md, &dep, 1).unwrap();
        let log = fs::read_to_string(md.secrets_dir().join("logs/lez_standalone.log")).unwrap();
        assert!(log.starts_with("# stop ") && log.contains("was not running"), "{log}");
        assert_eq!(fs::metadata(md.secrets_dir().join("logs/lez_standalone.log")).unwrap().permissions().mode() & 0o777, 0o600);
        // A start checks the recorded binaries first.
        assert!(sequencer_start(&l, &md, &dep).unwrap_err().contains("no sha256"));
    }

    // ----- live: the install's own stagenet chain (X02) ---------------------

    /// X02, design D3: the pilot's own stagenet chain setup and its
    /// start and stop, on real binaries. Ignored: it needs a resources
    /// folder (`XMR_X02_LIVE_RES`: the five programs, LEZ's two, `programs/`),
    /// a data folder whose `dev/setup.json` a dev start wrote
    /// (`XMR_X02_LIVE_DATA`; its observer keys are reused at epoch 202), and
    /// a port base (`XMR_X02_LIVE_BASE`; the chain takes B+90 and B+91).
    /// It takes about 4 minutes on 15 s blocks.
    #[test]
    #[ignore]
    fn live_the_installs_own_stagenet_chain_is_set_up_started_and_stopped() {
        use crate::engine::{ClientReads, LezReads};
        use crate::lez_setup::{self, AdminRun, InitState, Readback, SetupHost, StagenetSetup, StandaloneProbe};
        let var = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("{k} is not set"));
        let (res, data) = (PathBuf::from(var("XMR_X02_LIVE_RES")), PathBuf::from(var("XMR_X02_LIVE_DATA")));
        let base: u16 = var("XMR_X02_LIVE_BASE").parse().unwrap();
        let l = Layout::in_resources(data.clone(), res.clone());
        assert!(l.programs.is_resources() && !uses_python(&l));
        let md = l.mode(Mode::Stagenet);
        private_dir(&md.root).unwrap();
        // This version's stagenet set (epoch 202) from the dev start's real keys.
        let dev = Setup::load(&l.mode(Mode::Dev)).unwrap().expect("a dev start wrote dev/setup.json");
        let mut st = dev.clone();
        st.registry = Registry::new(THRESHOLD, dev.registry.observers().to_vec(), set_epoch(Mode::Stagenet)).unwrap();
        st.deployment = xmr_pilot_json::registry_json(&st.registry);
        st.node_pins = NODES.iter().map(|n| (n.0.to_string(), [9; 32])).collect();
        st.port_base = Some(base);
        st.save(&md).unwrap();
        let logs = md.secrets_dir().join("logs");
        private_dir(&md.secrets_dir()).unwrap();
        private_dir(&logs).unwrap();
        let env: Vec<(String, String)> = ["PATH", "HOME", "TMPDIR"].iter().filter_map(|k| std::env::var(k).ok().map(|v| (k.to_string(), v))).collect();
        // As the engine builds it for stagenet.
        let run = AdminRun {
            programs: l.programs.release.clone(),
            alpha: l.alpha.clone(),
            env,
            cargo: None,
            lez_bin: None,
            stderr_log: Some(logs.join("xmr-lez-admin.log")),
            busy: Default::default(),
            exec: None,
        };
        struct LiveHost {
            dep_dir: PathBuf,
            secrets: PathBuf,
            probe: StandaloneProbe,
        }
        impl SetupHost for LiveHost {
            // As `EngineSetupHost::readback`: the files, then LEZ.
            fn readback(&self, _mode: Mode, set_id: &str) -> Readback {
                let (init, built, deployed) = lez_setup::file_readback(&self.dep_dir, &self.secrets);
                let mut rb = Readback { init, built, deployed, ..Readback::default() };
                if init == InitState::Complete {
                    if let Ok(r) = (ClientReads { dep_dir: self.dep_dir.clone() }).deployment(Some(set_id)) {
                        rb.set_registered = r.set_registered;
                        rb.app_sets = r.app.map(|(_, s)| s);
                        rb.cfg = r.cfg;
                    }
                }
                rb
            }
            fn stop_sequencer(&self, home: &Path) -> Result<(), String> {
                self.probe.stop(home)
            }
            fn vouched(&self, home: &Path) -> Option<u32> {
                StandaloneProbe::vouched(home)
            }
            fn listener(&self, port: u16) -> Option<Option<u32>> {
                StandaloneProbe::listener(port)
            }
            fn wait_block(&self) {
                thread::sleep(Duration::from_secs(15));
            }
        }
        let dep_dir = stagenet_lez_deployment_dir(&l);
        let host = LiveHost {
            dep_dir: dep_dir.clone(),
            secrets: dep_dir.parent().unwrap().join("secrets").join("stagenet"),
            probe: StandaloneProbe { python3: l.programs.python3.clone(), lez_standalone: l.programs.lez_standalone.clone(), bin_dir: res.clone(), log: Some(logs.join("lez_standalone.log")) },
        };
        let t0 = Instant::now();
        let setup = StagenetSetup { data: data.clone(), observers_file: md.setup_file() };
        let out = lez_setup::run_stagenet_setup(&setup, &run, &host, &crate::lez_setup::MemoryStore::default());
        let setup_s = t0.elapsed().as_secs_f64();
        eprintln!("X02-LIVE setup {:.1} s: {:?} ran {:?}", setup_s, out.view, out.ran);
        assert_eq!(out.view.phase, crate::state::SetupPhase::Done, "{out:?}");
        let d = read_json(&dep_dir.join("deployment.json")).unwrap();
        eprintln!(
            "X02-LIVE deployment kind {} app_stagenet {} policy {} interval {} port {} abi {} bin_dir {} home {}",
            d["kind"], d["app_stagenet"], d["policy"], d["block_interval"], d["port"], d["programs_abi"], d["bin_dir"], d["sequencer_home"]
        );
        assert_eq!((d["kind"].as_str(), d["app_stagenet"].as_bool(), d["policy"].as_str()), (Some("stagenet"), Some(true), Some("stage-a")));
        assert_eq!((d["block_interval"].as_str(), d["port"].as_u64()), (Some("15s"), Some(u64::from(base) + 90)));
        assert!(home_in_mode(&md, Path::new(d["sequencer_home"].as_str().unwrap())));
        assert!(Path::new(d["bin_dir"].as_str().unwrap()).ends_with("stagenet/lez/bin"));
        // The app starts it (init's own sequencer, still running, is stopped
        // first) and stops it, as in dev, through the Rust module.
        let t1 = Instant::now();
        let seq = start_stagenet_sequencer(&l, &md).unwrap();
        eprintln!("X02-LIVE start {:.1} s: pid {} ours {}", t1.elapsed().as_secs_f64(), seq.pid, seq.ours);
        assert!(seq.ours);
        let (p, p1) = layout::lez_ports(Mode::Stagenet, base);
        assert_eq!(procs::listeners_in(p, p1).into_iter().map(|(port, pid)| (port, pid)).collect::<Vec<_>>(), [(p, Some(seq.pid)), (p1, Some(seq.pid))]);
        assert_eq!(read_sequencer_record(&md).map(|r| r.pid), Some(seq.pid));
        assert!(stop_stagenet_sequencer(&l, &md, 3).unwrap());
        assert!(gone(seq.pid));
        assert!(procs::listeners_in(p, p1).is_empty(), "nothing listens on B+90 and B+91");
        assert_eq!(read_sequencer_record(&md), None);
        let log = fs::read_to_string(logs.join("lez_standalone.log")).unwrap();
        eprintln!("X02-LIVE lez_standalone.log:\n{log}");
        eprintln!("X02-LIVE total {:.1} s", t0.elapsed().as_secs_f64());
    }

    #[test]
    fn deployment_files_are_read_and_checked() {
        let s = Scratch::new("dep");
        let fake = FakeLez::new(&s.0, s.0.join("d"), 19340);
        let d = SequencerDeployment::load(&fake.dir).unwrap();
        assert_eq!((d.port, d.home.clone(), d.bin_dir.clone()), (19340, fake.home.clone(), fake.bin.clone()));
        d.check_binaries().unwrap();
        // 0.2.1 (D18): each refusal of check_binaries is `binaries_changed`;
        // the start's other errors are not.
        let wallet = fake.bin.join("wallet");
        let kept = fs::read(&wallet).unwrap();
        fs::write(&wallet, b"another build").unwrap();
        let e = d.check_binaries().unwrap_err();
        assert!(e.contains("wallet is not the one the deployment recorded") && is_binaries_refusal(&e), "{e}");
        fs::remove_file(&wallet).unwrap();
        let e = d.check_binaries().unwrap_err();
        assert!(e.contains("wallet cannot be read") && is_binaries_refusal(&e), "{e}");
        fs::write(&wallet, kept).unwrap();
        d.check_binaries().unwrap();
        for other in ["the LEZ deployment file cannot be read", "the dev LEZ deployment was set up with port 1, not 2", "lez_standalone.py start exited 1", ""] {
            assert!(!is_binaries_refusal(other), "{other}");
        }
        let mut v = read_json(&fake.dir.join("deployment.json")).unwrap();
        v["binaries_sha256"].as_object_mut().unwrap().remove("sequencer_service");
        write_json_atomic(&fake.dir.join("deployment.json"), &v).unwrap();
        let e = SequencerDeployment::load(&fake.dir).unwrap().check_binaries().unwrap_err();
        assert!(e.contains("no sha256 for sequencer_service") && is_binaries_refusal(&e), "{e}");
        v["sequencer_home"] = json!("relative/home");
        write_json_atomic(&fake.dir.join("deployment.json"), &v).unwrap();
        assert!(SequencerDeployment::load(&fake.dir).unwrap_err().contains("relative"));
        assert!(SequencerDeployment::load(&s.0.join("none")).is_err());
    }
    /// Review-security L6, design 1.2 and T9 (synthetic, never the user's
    /// real profile): a 0.1.0 stagenet setup (set epoch 201) is not reused.
    /// It is moved aside, kept; the next setup is a new set with epoch 202
    /// and the same observer keys, so a new set id; 0.1.0's sequencer
    /// record (no home) is never acted on.
    #[test]
    fn a_0_1_0_stagenet_setup_is_not_reused_and_a_new_set_has_epoch_202() {
        let s = Scratch::new("upgrade");
        let l = layout(&s);
        let md = l.mode(Mode::Stagenet);
        private_dir(&md.root).unwrap();
        let keys: Vec<[u8; 32]> = crate::package::tests::registry().observers().iter().map(|o| o.public_key).collect();
        let at = |epoch: u64| Registry::new(3, crate::package::tests::registry().observers().to_vec(), epoch).unwrap();
        let mut old = setup(Some(18700));
        old.registry = at(201);
        old.deployment = xmr_pilot_json::registry_json(&old.registry);
        old.save(&md).unwrap();
        let old_text = fs::read_to_string(md.setup_file()).unwrap();
        assert_eq!(read_json(&md.setup_file()).unwrap()["deployment"]["set_epoch"], json!("201"), "{old_text}");
        // 0.1.0's record of the user's v1 sequencer, without a home.
        write_json_atomic(&md.state_file(), &json!({"format": "xmr-pilot-state/v1", "lez_sequencer": {"pid": 4242, "start_time": "x"}})).unwrap();

        // Never loaded as this version's setup, and the recorded base does
        // not bind the new one.
        assert!(Setup::load(&md).unwrap().is_none());
        let free = |_: u16| true;
        assert!(check_start_on(&l, Mode::Dev, 19300, &Ports::at(Mode::Dev, 19300), &free).is_ok());
        // Moved aside, byte for byte; a second call finds nothing.
        let kept = retire_old_setup(&md).unwrap().expect("moved aside");
        assert!(!md.setup_file().exists());
        assert!(kept.starts_with(&md.root) && kept.file_name().unwrap().to_str().unwrap().starts_with("setup.retired-epoch-201-"));
        assert_eq!(fs::read_to_string(&kept).unwrap(), old_text);
        assert_eq!(retire_old_setup(&md).unwrap(), None);

        // The new set: epoch 202, same keys, another set id.
        assert_eq!(STAGENET_SET_EPOCH, 202);
        assert_eq!(set_epoch(Mode::Stagenet), 202);
        assert_eq!(set_epoch(Mode::Dev), 200);
        let args = deployment_args(Mode::Stagenet, &keys);
        assert_eq!(args[..5], ["deployment", "--threshold", "3", "--set-epoch", "202"]);
        assert_eq!(args.iter().filter(|a| *a == "--observer").count(), OBSERVERS);
        assert_eq!(deployment_args(Mode::Dev, &keys)[4], "200");
        let new = at(set_epoch(Mode::Stagenet));
        assert_ne!(new.observer_set_id(), at(201).observer_set_id());
        let mut fresh = setup(Some(18700));
        fresh.registry = new;
        fresh.deployment = xmr_pilot_json::registry_json(&fresh.registry);
        fresh.save(&md).unwrap();
        let loaded = Setup::load(&md).unwrap().expect("this version's set loads");
        assert_eq!(loaded.registry.set_epoch(), 202);
        assert_eq!(retire_old_setup(&md).unwrap(), None, "this version's set stays");
        // Dev's setup is never moved aside.
        let dev = l.mode(Mode::Dev);
        private_dir(&dev.root).unwrap();
        setup(Some(19300)).save(&dev).unwrap();
        assert_eq!(retire_old_setup(&dev).unwrap(), None);
        assert!(Setup::load(&dev).unwrap().is_some());

        // 0.1.0's sequencer record is not read, and is cleared, not used.
        assert_eq!(read_sequencer_record(&md), None);
        assert!(foreign_sequencer_record(&md));
        let fake = FakeLez::new(&s.0, stagenet_lez_deployment_dir(&l), 19341);
        let fl = fake_layout(&s);
        assert!(!stop_stagenet_sequencer_in(&fl, &md, &fake.dir, 3).unwrap());
        assert!(!foreign_sequencer_record(&md));
        assert!(fake.verbs().is_empty(), "nothing was run for 0.1.0's record");
        let v = read_json(&md.state_file()).unwrap();
        assert!(v.get("lez_sequencer").is_none() && v["format"] == json!("xmr-pilot-state/v1"));
    }
    /// Kills every pid it holds (SIGKILL) when dropped: whatever happens in
    /// a test, nothing of it is left running.
    struct Reap(Vec<u32>);
    impl Drop for Reap {
        fn drop(&mut self) {
            for p in &self.0 {
                procs::kill(*p, libc::SIGKILL);
            }
        }
    }

    /// Start `script args…` in the background of a `sh` that stays alive:
    /// the child's parent is a live process that is not the pilot, as
    /// `systemd --user` (a subreaper) is for an orphan on Linux. Returns the
    /// `sh` and the child's pid. Both pids go into `reap` before anything is
    /// asserted, so a failed run leaves nothing running (F02; I01-r1's
    /// minor item: four such pairs were left by sandboxed runs).
    fn under_live_parent(reap: &mut Reap, script: &Path, args: &[&std::ffi::OsStr]) -> (std::process::Child, u32) {
        use std::os::unix::process::CommandExt as _;
        // The arguments go in a wrapper that execs the script, so that the
        // `sh` parent's own command line names nothing of the data folder.
        static N: AtomicUsize = AtomicUsize::new(0);
        let q = |a: &std::ffi::OsStr| format!("'{}'", a.to_string_lossy().replace('\'', "'\\''"));
        let mut line = format!("#!/bin/sh\nexec {}", q(script.as_os_str()));
        for a in args {
            line.push(' ');
            line.push_str(&q(a));
        }
        let wrapper = script.with_extension(format!("w{}.sh", N.fetch_add(1, Ordering::SeqCst)));
        fs::write(&wrapper, line + "\n").unwrap();
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
        let mut sh = Command::new("/bin/sh");
        sh.arg("-c").arg("\"$0\" & echo $!; wait").arg(&wrapper).stdin(Stdio::null()).stdout(Stdio::piped());
        let mut sh = sh.process_group(0).spawn().unwrap();
        reap.0.push(sh.id());
        let mut line = String::new();
        BufReader::new(sh.stdout.take().unwrap()).read_line(&mut line).unwrap();
        let pid: u32 = line.trim().parse().unwrap();
        reap.0.push(pid);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !procs::ps_all().iter().any(|e| e.pid == pid && e.ppid == sh.id() && e.args.contains("--")) {
            assert!(Instant::now() < deadline, "the child did not show up");
            thread::sleep(Duration::from_millis(50));
        }
        (sh, pid)
    }

    /// Review-security M4: the stale sweep finds what a crash left by run
    /// records and arguments, with the parent alive and not pid 1 (a
    /// subreaper's child), and never a child of the pilot itself.
    #[test]
    fn the_sweep_finds_orphans_by_run_record_whatever_their_parent() {
        use std::os::unix::process::CommandExt as _;
        let s = Scratch::new("sweep");
        let l = layout(&s);
        let md = l.mode(Mode::Dev);
        private_dir(&md.root).unwrap();
        setup(Some(19300)).save(&md).unwrap();
        let fake = s.0.join("monero-wallet-rpc");
        fs::write(&fake, "#!/bin/sh\nwhile :; do sleep 1; done\n").unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
        // Whatever happens, nothing of this test is left running.
        let mut reap = Reap(Vec::new());
        let os = |x: &str| std::ffi::OsString::from(x);
        let pair = |flag: &str, p: &Path| vec![os(flag), p.as_os_str().to_owned()];
        let refs = |v: &[std::ffi::OsString]| v.iter().map(|a| a.to_owned()).collect::<Vec<_>>();

        // 1. A wallet RPC the pilot started, by its record only: its wallet
        //    folder is outside <data> (the alpha's funder folder), so no
        //    argument names this install.
        let outside = s.0.join("alpha").join("run").join("wallets");
        let a1 = refs(&[pair("--wallet-dir", &outside), vec![os("--rpc-bind-port"), os("19302")]].concat());
        let (mut sh1, recorded) = under_live_parent(&mut reap, &fake, &a1.iter().map(|a| a.as_os_str()).collect::<Vec<_>>());
        record_wallet_rpc(&md, recorded);
        assert!(wallet_records_dir(&md).join(recorded.to_string()).exists());
        // 2. A coordinator command's wallet RPC whose coordinator is gone.
        let a2 = pair("--wallet-dir", &md.coordinator_dir().join("wallets"));
        let (mut sh2, coord_wallet) = under_live_parent(&mut reap, &fake, &a2.iter().map(|a| a.as_os_str()).collect::<Vec<_>>());
        // 3. A LEZ command on this mode's chain.
        let a3 = pair("--root", &md.lez_dir());
        let (mut sh3, cli) = under_live_parent(&mut reap, &fake, &a3.iter().map(|a| a.as_os_str()).collect::<Vec<_>>());
        // 4. The same arguments, a child of this pilot: not left behind.
        let mut own = Command::new(&fake);
        own.args(&a2).stdin(Stdio::null());
        let mut own = own.process_group(0).spawn().unwrap();
        reap.0.push(own.id());
        // 5. A record whose pid now names another process (reused pid).
        let reused = s.0.join("other");
        fs::write(&reused, "#!/bin/sh\nwhile :; do sleep 1; done\n").unwrap();
        fs::set_permissions(&reused, fs::Permissions::from_mode(0o755)).unwrap();
        let mut other = Command::new(&reused).arg("--unrelated").stdin(Stdio::null()).process_group(0).spawn().unwrap();
        reap.0.push(other.id());
        crate::util::write_private(&wallet_records_dir(&md).join(other.id().to_string()), b"Thu Jan  1 00:00:00 1970").unwrap();
        for pid in [recorded, coord_wallet, cli] {
            let e = procs::ps_all().into_iter().find(|e| e.pid == pid).unwrap();
            assert!(e.ppid != 1 && e.ppid != std::process::id(), "a live parent that is not pid 1");
        }

        assert!(stop_stale(&l, Mode::Dev, &|_| {}).unwrap(), "the sweep found what was left");
        for pid in [recorded, coord_wallet, cli] {
            let deadline = Instant::now() + Duration::from_secs(5);
            while procs::running(pid) && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(50));
            }
            assert!(!procs::running(pid), "pid {pid} ({pid_name}) was stopped", pid_name = if pid == recorded { "recorded" } else if pid == cli { "cli" } else { "coordinator wallet" });
        }
        assert!(own.try_wait().unwrap().is_none(), "the pilot's own child is left alone");
        assert!(other.try_wait().unwrap().is_none(), "a reused pid is left alone");
        assert!(fs::read_dir(wallet_records_dir(&md)).unwrap().next().is_none(), "every record was taken");
        for c in [&mut own, &mut other] {
            let _ = c.kill();
            let _ = c.wait();
        }
        for sh in [&mut sh1, &mut sh2, &mut sh3] {
            let _ = sh.kill();
            let _ = sh.wait();
        }
        // Nothing left: a second sweep finds nothing.
        assert!(!stop_stale(&l, Mode::Dev, &|_| {}).unwrap());
    }

    // ----- F01: ring database and node pins --------------------------------

    /// A stand-in for `monero-wallet-rpc` or `xmr-observer` that writes its
    /// arguments, one per line, to `<dir>/<name>.args` and exits.
    fn arg_recorder(dir: &Path, name: &str) -> (PathBuf, PathBuf) {
        let bin = dir.join(name);
        let out = dir.join(format!("{name}.args"));
        let text = format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > '{0}.tmp' && mv '{0}.tmp' '{0}'\n", out.display());
        fs::OpenOptions::new().write(true).create_new(true).mode(0o700).open(&bin).and_then(|mut f| std::io::Write::write_all(&mut f, text.as_bytes())).unwrap();
        (bin, out)
    }

    /// The arguments `arg_recorder` wrote, once it has (at most 10 s).
    fn recorded_args(out: &Path) -> Vec<String> {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !out.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        fs::read_to_string(out).expect("the stand-in ran").lines().map(str::to_string).collect()
    }

    /// Every value given with `flag`.
    fn values_of(args: &[String], flag: &str) -> Vec<String> {
        args.iter().enumerate().filter(|(_, a)| *a == flag).map(|(i, _)| args.get(i + 1).cloned().unwrap_or_default()).collect()
    }

    /// RS L1 (F01): the payer's and funder's wallet RPC, each observer and
    /// the coordinator are all given the mode's `<data>/<mode>/secrets/ringdb`,
    /// through `WalletRpc::start_with` (`--shared-ringdb-dir`). Binds
    /// 127.0.0.1:19701-19702 for the port check only (F01's block).
    #[test]
    fn f01_every_wallet_rpc_of_the_pilot_gets_the_modes_ringdb_under_data() {
        let s = Scratch::new("ringdb");
        let mut l = layout(&s);
        for (mode, port) in [(Mode::Dev, 19701), (Mode::Stagenet, 19702)] {
            let md = l.mode(mode);
            let want = l.data.join(mode.name()).join("secrets").join("ringdb");
            assert_eq!(md.ringdb_dir(), want);
            // The payer (dev) or the funder (stagenet).
            let (bin, out) = arg_recorder(&s.0, &format!("wallet-rpc-{}", mode.name()));
            let mut cfg = wallet_config(&l, &md, &setup(Some(19700))).unwrap();
            cfg.binary = bin;
            cfg.port = port;
            let rpc = start_wallet_rpc(&cfg, &md).expect("started");
            let args = recorded_args(&out);
            drop(rpc);
            assert_eq!(values_of(&args, "--shared-ringdb-dir"), vec![want.display().to_string()], "{args:?}");
            assert_eq!(fs::metadata(&want).unwrap().permissions().mode() & 0o777, 0o700);
            // An observer: `serve --data <its folder> --ringdb-dir <ringdb>`.
            let (bin, out) = arg_recorder(&s.0, &format!("observer-{}", mode.name()));
            l.programs.observer = bin;
            private_dir(&md.observer_dir(1)).unwrap();
            assert!(spawn_observer(&l, &md, 1).is_err(), "the stand-in prints no ready line");
            let args = recorded_args(&out);
            assert_eq!(args, vec!["serve".to_string(), "--data".into(), md.observer_dir(1).display().to_string(), "--ringdb-dir".into(), want.display().to_string()]);
            // The coordinator: its wallet RPC file beside coordinator.json.
            for i in 1..=OBSERVERS {
                private_dir(&md.observer_dir(i)).unwrap();
            }
            write_configs(&l, &md, &setup(Some(19700))).unwrap();
            let file = md.coordinator_dir().join(COORDINATOR_WALLET_RPC_FILE);
            assert_eq!(read_json(&file).unwrap(), json!({"shared_ringdb_dir": want.display().to_string()}));
            assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
            assert!(want.starts_with(&l.data));
        }
    }

    /// The five nodes' expected certificates, as pins.
    fn shipped_pins() -> BTreeMap<String, [u8; 32]> {
        NODES.iter().map(|n| (n.0.to_string(), crate::pins::expected(n.0).unwrap())).collect()
    }

    /// What a node shows by its shipped certificate (CA nodes: valid).
    fn shipped_seen(name: &str) -> NodeSeen {
        let fingerprint = crate::pins::expected(name).unwrap();
        match layout::ca_roots(name) {
            Some(_) => NodeSeen::Checked { valid: true, fingerprint, reason: None },
            None => NodeSeen::Pinless { fingerprint },
        }
    }

    /// A check where the nodes of `pass` pass (CA nodes in CA mode with
    /// their shipped certificate seen) and the others wait.
    fn check_of(pass: &BTreeSet<&str>) -> NodeCheck {
        NodeCheck::passing(|n| {
            pass.contains(n).then(|| match layout::ca_roots(n) {
                Some(roots) => Trust::Ca { roots, seen: crate::pins::expected(n) },
                None => Trust::Pin(crate::pins::expected(n).unwrap()),
            })
        })
    }

    /// Design 1.10, T14: over all 32 pass/wait subsets of the five nodes,
    /// the runnable set is D1's, the start runs iff at least 3 can, the
    /// coordinator is always found then, no node carries more than 3 wallet
    /// connections, and both chosen nodes pass.
    #[test]
    fn the_32_pass_wait_subsets_give_d1s_observers_and_d2s_nodes() {
        let mut starts = 0;
        for mask in 0u32..32 {
            let pass: BTreeSet<&str> = NODES.iter().enumerate().filter(|(k, _)| mask & (1 << k) != 0).map(|(_, n)| n.0).collect();
            let check = check_of(&pass);
            let want: BTreeSet<usize> = (1..=OBSERVERS).filter(|i| pass.contains(ASSIGN[i - 1].0) && pass.contains(ASSIGN[i - 1].1)).collect();
            assert_eq!(runnable(&check), want, "{pass:?}");
            match plan_start(Mode::Stagenet, check.clone()) {
                Ok(plan) => {
                    starts += 1;
                    assert!(want.len() >= 3, "{pass:?}");
                    assert_eq!(plan.runnable, want);
                    let nodes = plan.nodes.unwrap();
                    assert!(pass.contains(nodes.coordinator));
                    // The first passing node of the order: the budget never
                    // binds, since each node is one observer's main node.
                    assert_eq!(Some(nodes.coordinator), COORD_ORDER.into_iter().find(|n| pass.contains(n)), "{pass:?}");
                    assert_eq!(nodes.funder, FUNDER_ORDER.into_iter().find(|n| pass.contains(n)), "{pass:?}");
                    let count = wallet_connections(&plan.runnable, Some(&nodes));
                    assert!(count.values().all(|c| *c <= WALLET_CONNECTIONS_PER_NODE), "{pass:?}: {count:?}");
                    for i in 1..=OBSERVERS {
                        assert_eq!(plan.waiting_for(i).is_empty(), want.contains(&i));
                    }
                }
                Err(e) => {
                    assert!(want.len() < 3, "{pass:?}: {e}");
                    assert!(e.starts_with(&format!("Only {} of 5 observers can run: ", want.len())), "{e}");
                    // choose_nodes alone still finds a coordinator whenever any node passes.
                    assert_eq!(choose_nodes(&check, &want).is_ok(), !pass.is_empty());
                }
            }
        }
        // All five pass (1); one waits, except boldsuck (4); monerodevs-2
        // and kernal, which serve the same two observers (1).
        assert_eq!(starts, 6);
        // PLAN's examples: monerodevs-2 waits → 1, 3 and 4 run on kernal;
        // kernal waits → boldsuck takes the coordinator; boldsuck waits →
        // 2 of 5, the start stops with one message.
        let all: BTreeSet<&str> = NODES.iter().map(|n| n.0).collect();
        let but = |n: &str| all.iter().copied().filter(|x| *x != n).collect::<BTreeSet<_>>();
        let p = plan_start(Mode::Stagenet, check_of(&but("monerodevs-2"))).unwrap();
        assert_eq!(p.runnable, BTreeSet::from([1, 3, 4]));
        assert_eq!(p.nodes, Some(ChosenNodes { coordinator: "kernal", funder: Some("monerodevs-3") }));
        assert_eq!(p.waiting_for(2), ["monerodevs-2"]);
        assert_eq!(p.nodes_json(), json!({"coordinator": "kernal", "funder": "monerodevs-3", "waiting": ["monerodevs-2"]}));
        let p = plan_start(Mode::Stagenet, check_of(&but("kernal"))).unwrap();
        assert_eq!(p.nodes.unwrap().coordinator, "boldsuck");
        let p = plan_start(Mode::Stagenet, check_of(&but("monerodevs-3"))).unwrap();
        assert_eq!(p.nodes, Some(ChosenNodes { coordinator: "kernal", funder: Some("boldsuck") }));
        let mut c = check_of(&but("boldsuck"));
        c.wait.get_mut("boldsuck").unwrap().asked = true;
        assert_eq!(
            plan_start(Mode::Stagenet, c).unwrap_err(),
            "Only 2 of 5 observers can run: the certificate of boldsuck changed (observers 1, 3 and 4 use it). Answer the question below, then start again."
        );
        let mut c = check_of(&all.iter().copied().filter(|x| !x.starts_with("monerodevs-1") && *x != "monerodevs-2").collect());
        c.wait.get_mut("monerodevs-1").unwrap().asked = true;
        assert_eq!(
            plan_start(Mode::Stagenet, c).unwrap_err(),
            "Only 1 of 5 observers can run: the certificate of monerodevs-1 changed (observers 1 and 4 use it); monerodevs-2 could not be reached (observers 2 and 5 use it). Answer the question below, then start again."
        );
        // Dev: all five, no nodes.
        assert_eq!(plan_start(Mode::Dev, NodeCheck::default()).unwrap(), StartPlan::dev());
        assert_eq!(StartPlan::dev().nodes_json(), Value::Null);
    }

    /// D2, D8: the funder needs a certificate to pin; a CA node not reached
    /// at this start is passed over, and with no funder node the funder is
    /// unavailable while the stack runs.
    #[test]
    fn the_funder_takes_a_node_it_can_pin() {
        let mut c = check_of(&NODES.iter().map(|n| n.0).filter(|n| *n != "monerodevs-3").collect());
        c.pass.insert("boldsuck".into(), Trust::Ca { roots: xmr_pilot_json::TlsRoots::Boldsuck, seen: None });
        let p = plan_start(Mode::Stagenet, c.clone()).unwrap();
        assert_eq!(p.nodes, Some(ChosenNodes { coordinator: "kernal", funder: Some("monerodevs-1") }));
        assert_eq!(funder_node(&p).unwrap(), ("monerodevs-1", crate::pins::expected("monerodevs-1").unwrap()));
        let s = Scratch::new("funder-node");
        let l = layout(&s);
        let md = l.mode(Mode::Stagenet);
        let cfg = wallet_config_on(&l, &md, &setup(Some(18700)), Some(funder_node(&p).unwrap())).unwrap();
        assert_eq!(cfg.daemon_address, "node.monerodevs.org:38089");
        assert_eq!(cfg.daemon_tls_pin, crate::pins::expected("monerodevs-1"));
        assert!(!cfg.trusted_daemon);
        // A CA node verified at this start pins its wallet RPC to the
        // certificate seen (D8).
        let mut c2 = c.clone();
        c2.pass.insert("boldsuck".into(), Trust::Ca { roots: xmr_pilot_json::TlsRoots::Boldsuck, seen: Some([0xb0; 32]) });
        let p2 = plan_start(Mode::Stagenet, c2).unwrap();
        assert_eq!(funder_node(&p2).unwrap(), ("boldsuck", [0xb0; 32]));
        // No node to pin: the funder is unavailable, the coordinator still runs.
        let mut none = c.clone();
        for n in ["monerodevs-1", "monerodevs-2"] {
            none.pass.remove(n);
        }
        none.pass.insert("kernal".into(), Trust::Ca { roots: xmr_pilot_json::TlsRoots::Kernal, seen: None });
        let runnable: BTreeSet<usize> = [1, 2, 3].into();
        let nodes = choose_nodes(&none, &runnable).unwrap();
        assert_eq!(nodes, ChosenNodes { coordinator: "kernal", funder: None });
        let p3 = StartPlan { check: none, runnable, nodes: Some(nodes) };
        assert!(funder_node(&p3).unwrap_err().contains("no stagenet node can take the funder"));
        assert!(choose_nodes(&NodeCheck::passing(|_| None), &BTreeSet::new()).unwrap_err().starts_with("No stagenet node can take the coordinator"));
    }

    /// VR2 W1 (design D1, D2, D8): the wallet RPC that creates the funder
    /// runs on this start's funder node, pinned to the certificate checked
    /// at this start, as `start_wallet` opens it next; never on the pin
    /// recorded in `setup.json` alone. With monerodevs-3 waiting it takes
    /// the plan's fallback node, recorded pin or not.
    #[test]
    fn the_funder_is_created_on_this_starts_node_with_the_checked_certificate() {
        let s = Scratch::new("funder-create");
        let l = layout(&s);
        let md = l.mode(Mode::Stagenet);
        let creating = |st: &Setup, plan: &StartPlan| {
            let run = Run::with_plan(&l, md.clone(), st, plan.clone()).unwrap();
            crate::payment::funder::creating_config(&run, st)
        };
        // setup.json records [9;32] for every node: neither shipped nor
        // accepted. monerodevs-3 waits; the other four pass.
        let mut st = setup(Some(19600));
        let plan = plan_start(Mode::Stagenet, check_of(&NODES.iter().map(|n| n.0).filter(|n| *n != "monerodevs-3").collect())).unwrap();
        let (name, pin) = funder_node(&plan).unwrap();
        assert_eq!((name, Some(pin)), ("boldsuck", crate::pins::expected("boldsuck")));
        let cfg = creating(&st, &plan).unwrap();
        let opens = wallet_config_on(&l, &md, &st, Some((name, pin))).unwrap();
        assert_eq!((cfg.daemon_address.as_str(), cfg.daemon_tls_pin), (opens.daemon_address.as_str(), Some(pin)));
        let (_, _, host, port) = layout::node("boldsuck").unwrap();
        assert_eq!(cfg.daemon_address, format!("{host}:{port}"));
        assert_eq!((cfg.wallet_dir.clone(), cfg.port, cfg.log_file.clone()), (opens.wallet_dir, opens.port, opens.log_file));
        assert!(!cfg.trusted_daemon);
        // A setup made at this start has no entry for the waiting node: the
        // funder is still created, on the plan's node.
        st.node_pins.remove("monerodevs-3");
        assert_eq!(creating(&st, &plan).unwrap().daemon_tls_pin, Some(pin));
        // All five pass: monerodevs-3, pinned to its shipped certificate,
        // not to the recorded [9;32].
        let all = plan_start(Mode::Stagenet, check_of(&NODES.iter().map(|n| n.0).collect())).unwrap();
        let cfg = creating(&setup(Some(19600)), &all).unwrap();
        assert_eq!(cfg.daemon_address, "node3.monerodevs.org:38089");
        assert_eq!(cfg.daemon_tls_pin, crate::pins::expected("monerodevs-3"));
        assert_ne!(cfg.daemon_tls_pin, Some([9; 32]));
        // No node can take the funder: it is not created (the engine's
        // "funder not available" notice), whatever is recorded.
        let none = StartPlan { nodes: Some(ChosenNodes { coordinator: "kernal", funder: None }), ..plan };
        assert!(creating(&setup(Some(19600)), &none).err().expect("no funder node").contains("no stagenet node can take the funder"));
    }

    /// VR V2: the coordinator and the funder take a node reached at this
    /// start first, and one that was not reached only when no reached node
    /// fits; with nothing recorded as reached, D2's order as before.
    #[test]
    fn the_coordinator_and_funder_prefer_nodes_reached_at_this_start() {
        use xmr_pilot_json::TlsRoots;
        let all = NodeCheck::passing(|n| {
            Some(match n {
                "kernal" => Trust::Ca { roots: TlsRoots::Kernal, seen: None },
                _ => Trust::Pin(crate::pins::expected(n).unwrap()),
            })
        });
        let with_reached = |reached: &[&str]| NodeCheck { reached: reached.iter().map(|n| n.to_string()).collect(), ..all.clone() };
        let five: BTreeSet<usize> = (1..=OBSERVERS).collect();
        // kernal not reached (VR's case): boldsuck takes the coordinator.
        let c = with_reached(&["boldsuck", "monerodevs-1", "monerodevs-2", "monerodevs-3"]);
        assert_eq!(choose_nodes(&c, &five).unwrap(), ChosenNodes { coordinator: "boldsuck", funder: Some("monerodevs-3") });
        // kernal and boldsuck not reached: monerodevs-1.
        let c = with_reached(&["monerodevs-1", "monerodevs-2", "monerodevs-3"]);
        assert_eq!(choose_nodes(&c, &five).unwrap().coordinator, "monerodevs-1");
        // monerodevs-3 not reached: the funder takes boldsuck.
        let c = with_reached(&["kernal", "boldsuck", "monerodevs-1", "monerodevs-2"]);
        assert_eq!(choose_nodes(&c, &five).unwrap(), ChosenNodes { coordinator: "kernal", funder: Some("boldsuck") });
        // Nothing reached: D2's order, unreached nodes as a fallback.
        assert_eq!(choose_nodes(&all, &five).unwrap(), ChosenNodes { coordinator: "kernal", funder: Some("monerodevs-3") });
        // Only an unreached node fits the budget: it is taken.
        let one: BTreeSet<usize> = [1, 3, 4].into();
        let c = NodeCheck { reached: ["monerodevs-1".to_string()].into(), ..check_of(&["kernal", "monerodevs-1", "boldsuck", "monerodevs-3"].into()) };
        let chosen = choose_nodes(&c, &one).unwrap();
        assert!(c.pass.contains_key(chosen.coordinator));
    }

    /// Design 2.4 D7: kernal and boldsuck are looked at with `tls-verify
    /// HOST:PORT --roots NAME`, the monerodevs nodes with `tls-fingerprint
    /// HOST:PORT` (a stand-in observer that records its arguments and
    /// answers; it contacts nothing). A failed or silent program is "not
    /// reached".
    #[test]
    fn nodes_are_looked_at_with_the_observers_two_commands() {
        let s = Scratch::new("look");
        let mut l = layout(&s);
        let log = s.0.join("calls");
        let fp = "cd".repeat(32);
        let script = format!(
            "#!/bin/sh\nprintf '%s ' \"$@\" >> '{log}'; printf '\\n' >> '{log}'\ncase \"$1 $2\" in\n  'tls-verify stagenet.xmr.kernal.eu:38089') echo '{{\"valid\":true,\"fingerprint\":\"{fp}\",\"reason\":null}}' ;;\n  'tls-verify xmr-lux.boldsuck.org:38081') echo '{{\"valid\":false,\"fingerprint\":\"{fp}\",\"reason\":\"expired\"}}' ;;\n  'tls-fingerprint node.monerodevs.org:38089') echo {fp} ;;\n  *) echo 'no certificate' >&2; exit 1 ;;\nesac\n",
            log = log.display()
        );
        let bin = s.0.join("observer-standin");
        fs::OpenOptions::new().write(true).create_new(true).mode(0o700).open(&bin).and_then(|mut f| std::io::Write::write_all(&mut f, script.as_bytes())).unwrap();
        l.programs.observer = bin;
        let lane = Lane::default();
        let look = |n: &str| {
            let (_, _, host, port) = layout::node(n).unwrap();
            look_node(&l, n, host, port, &lane)
        };
        assert_eq!(look("kernal"), NodeSeen::Checked { valid: true, fingerprint: [0xcd; 32], reason: None });
        assert_eq!(look("boldsuck"), NodeSeen::Checked { valid: false, fingerprint: [0xcd; 32], reason: Some("expired".into()) });
        assert_eq!(look("monerodevs-1"), NodeSeen::Pinless { fingerprint: [0xcd; 32] });
        assert!(matches!(look("monerodevs-2"), NodeSeen::Unreachable(_)));
        let calls: Vec<String> = fs::read_to_string(&log).unwrap().lines().map(|l| l.trim_end().to_string()).collect();
        assert_eq!(
            calls,
            [
                "tls-verify stagenet.xmr.kernal.eu:38089 --roots kernal",
                "tls-verify xmr-lux.boldsuck.org:38081 --roots boldsuck",
                "tls-fingerprint node.monerodevs.org:38089",
                "tls-fingerprint node2.monerodevs.org:38089",
            ]
        );
    }

    /// `tls-verify`'s line (shared input TLS_VERIFY_CLI), strictly.
    #[test]
    fn tls_verify_lines_are_read_strictly() {
        let fp = "ab".repeat(32);
        assert_eq!(
            parse_tls_verify(&format!("{{\"valid\":true,\"fingerprint\":\"{fp}\",\"reason\":null}}\n")),
            Ok(NodeSeen::Checked { valid: true, fingerprint: [0xab; 32], reason: None })
        );
        assert_eq!(
            parse_tls_verify(&format!("noise\n{{\"valid\":false,\"fingerprint\":\"{fp}\",\"reason\":\"not_valid_for_name\"}}\n\n")),
            Ok(NodeSeen::Checked { valid: false, fingerprint: [0xab; 32], reason: Some("not_valid_for_name".into()) })
        );
        for bad in [
            String::new(),
            "not json".to_string(),
            format!("{{\"valid\":true,\"fingerprint\":\"{fp}\"}}"),
            format!("{{\"valid\":true,\"fingerprint\":\"{fp}\",\"reason\":null,\"x\":1}}"),
            format!("{{\"valid\":\"yes\",\"fingerprint\":\"{fp}\",\"reason\":null}}"),
            "{\"valid\":true,\"fingerprint\":\"AB\",\"reason\":null}".to_string(),
            format!("{{\"valid\":true,\"fingerprint\":\"{fp}\",\"reason\":\"expired\"}}"),
            format!("{{\"valid\":false,\"fingerprint\":\"{fp}\",\"reason\":3}}"),
        ] {
            assert!(parse_tls_verify(&bad).is_err(), "{bad}");
        }
    }

    /// Design 1.6, 3.5, D10, shared inputs ENDPOINT_JSON and COORD_CONFIG:
    /// observer.json only for the observers that run, each node by its
    /// trust at this start; the coordinator on the chosen node with
    /// `observer_timeout_seconds`; every endpoint passes the strict parser.
    #[test]
    fn configs_follow_the_plan() {
        let s = Scratch::new("plan-configs");
        let l = layout(&s);
        let md = l.mode(Mode::Stagenet);
        (1..=OBSERVERS).for_each(|i| fs::create_dir_all(md.observer_dir(i)).unwrap());
        let st = setup(Some(18700));
        let all: BTreeSet<&str> = NODES.iter().map(|n| n.0).collect();
        // All pass; kernal and boldsuck in CA mode.
        let plan = plan_start(Mode::Stagenet, check_of(&all)).unwrap();
        write_configs_for(&l, &md, &st, &plan).unwrap();
        let obs = |i: usize| read_json(&md.observer_dir(i).join("observer.json")).unwrap();
        let parse = |v: &Value| xmr_pilot_json::parse_daemon_tls(v, "d").unwrap();
        let o5 = obs(5);
        assert_eq!(o5["daemon"], json!({"url": "https://stagenet.xmr.kernal.eu:38089", "tls_fingerprint": "", "tls_roots": "kernal"}));
        assert_eq!(o5["cross_check_daemon"], json!({"url": "https://node2.monerodevs.org:38089", "tls_fingerprint": EXPECTED_HEX("monerodevs-2")}));
        assert_eq!(obs(4)["daemon"]["tls_roots"], "boldsuck");
        for i in 1..=OBSERVERS {
            let o = obs(i);
            for k in ["daemon", "cross_check_daemon"] {
                let d = parse(&o[k]);
                assert!(!d.is_loopback(), "observer-{i} {k}");
            }
        }
        let c = read_json(&md.coordinator_dir().join("coordinator.json")).unwrap();
        assert_eq!(c["daemon"]["tls_roots"], "kernal");
        assert_eq!(c["observer_timeout_seconds"], "120");
        assert_eq!(c["observers"].as_array().unwrap().len(), OBSERVERS, "the coordinator lists all five");
        // kernal and monerodevs-2 wait: observers 2 and 5 keep their old
        // files; the coordinator moves to boldsuck, by its pin when its CA
        // check refused but its shipped pin passed.
        let mut check = check_of(&all.iter().copied().filter(|n| *n != "kernal" && *n != "monerodevs-2").collect());
        check.pass.insert("boldsuck".into(), Trust::Pin(crate::pins::expected("boldsuck").unwrap()));
        let plan = plan_start(Mode::Stagenet, check).unwrap();
        let before: Vec<Value> = (1..=OBSERVERS).map(obs).collect();
        fs::write(md.observer_dir(2).join("observer.json"), b"{\"old\":true}").unwrap();
        write_configs_for(&l, &md, &st, &plan).unwrap();
        assert_eq!(fs::read(md.observer_dir(2).join("observer.json")).unwrap(), b"{\"old\":true}");
        assert_eq!(obs(5), before[4], "a waiting observer's file is not rewritten");
        assert_eq!(obs(4)["daemon"], json!({"url": "https://xmr-lux.boldsuck.org:38081", "tls_fingerprint": EXPECTED_HEX("boldsuck")}));
        let c = read_json(&md.coordinator_dir().join("coordinator.json")).unwrap();
        assert_eq!(c["daemon"], obs(4)["daemon"]);
        // A waiting observer's config is refused by name.
        assert!(write_observer_config_with(&l, &md, &st, &plan, 2, &BTreeMap::new()).unwrap_err().contains("observer-2 waits for the stagenet node"));
        // Dev: all five, 60 s, and the test override replaces one main
        // daemon only.
        let dev = l.mode(Mode::Dev);
        (1..=OBSERVERS).for_each(|i| fs::create_dir_all(dev.observer_dir(i)).unwrap());
        let st = setup(Some(19800));
        write_configs_for(&l, &dev, &st, &StartPlan::dev()).unwrap();
        let c = read_json(&dev.coordinator_dir().join("coordinator.json")).unwrap();
        assert_eq!(c["observer_timeout_seconds"], "60");
        let overrides = BTreeMap::from([(4, "http://127.0.0.1:19850".to_string())]);
        write_observer_config_with(&l, &dev, &st, &StartPlan::dev(), 4, &overrides).unwrap();
        let o4 = read_json(&dev.observer_dir(4).join("observer.json")).unwrap();
        assert_eq!(o4["daemon"], json!({"url": "http://127.0.0.1:19850", "tls_fingerprint": ""}));
        assert!(parse(&o4["daemon"]).is_loopback());
        assert_eq!(read_json(&dev.observer_dir(3).join("observer.json")).unwrap()["daemon"]["url"], "http://127.0.0.1:19800");
    }

    #[allow(non_snake_case)]
    fn EXPECTED_HEX(name: &str) -> String {
        hex::encode(&crate::pins::expected(name).unwrap())
    }

    /// D10, design 9: `setup.json` keeps 0.2.0's shape. A 0.2.0 file loads
    /// unchanged, one without a node's pin loads, `node_trust` is written by
    /// this version and checked when present.
    #[test]
    fn setup_json_loads_0_2_0s_shape_and_a_missing_node_pin() {
        let s = Scratch::new("setup-shape");
        let l = layout(&s);
        let md = l.mode(Mode::Stagenet);
        private_dir(&md.root).unwrap();
        let mut st = setup(Some(18700));
        st.registry = Registry::new(3, crate::package::tests::registry().observers().to_vec(), STAGENET_SET_EPOCH).unwrap();
        st.deployment = xmr_pilot_json::registry_json(&st.registry);
        // 0.2.0's file: every pin, no node_trust.
        let v020 = json!({"format": SETUP_FORMAT, "mode": "stagenet", "deployment": st.deployment,
            "api_pins": st.api_pins.iter().map(|p| hex::encode(p)).collect::<Vec<_>>(),
            "node_pins": shipped_pins().iter().map(|(k, p)| (k.clone(), json!(hex::encode(p)))).collect::<serde_json::Map<_, _>>(),
            "port_base": 18700, "created_at": 1});
        write_json_atomic(&md.setup_file(), &v020).unwrap();
        assert_eq!(Setup::load(&md).unwrap().unwrap().node_pins, shipped_pins());
        assert!(lacks_node_trust(&md));
        // This version writes node_trust.
        Setup::load(&md).unwrap().unwrap().save(&md).unwrap();
        assert_eq!(read_json(&md.setup_file()).unwrap()["node_trust"], json!({"boldsuck": "ca", "kernal": "ca"}));
        assert!(!lacks_node_trust(&md));
        // A node that waited at the first setup has no entry.
        let mut v = read_json(&md.setup_file()).unwrap();
        v["node_pins"].as_object_mut().unwrap().remove("monerodevs-2");
        write_json_atomic(&md.setup_file(), &v).unwrap();
        let loaded = Setup::load(&md).unwrap().unwrap();
        assert_eq!(loaded.node_pins.len(), 4);
        assert!(!loaded.node_pins.contains_key("monerodevs-2"));
        // Malformed pins and node_trust are refused.
        for (key, bad) in [("node_pins", json!({"kernal": "zz"})), ("node_pins", json!(["x"])), ("node_trust", json!({"kernal": "maybe"})), ("node_trust", json!({"mainnet": "ca"})), ("node_trust", json!("ca"))] {
            let mut w = v.clone();
            w[key] = bad;
            write_json_atomic(&md.setup_file(), &w).unwrap();
            assert_eq!(Setup::load(&md).unwrap_err(), format!("setup.json: {key}"));
        }
        // Dev writes no node_trust.
        let dev = l.mode(Mode::Dev);
        private_dir(&dev.root).unwrap();
        let mut d = setup(Some(19800));
        d.node_pins = BTreeMap::new();
        d.save(&dev).unwrap();
        assert_eq!(read_json(&dev.setup_file()).unwrap()["node_trust"], Value::Null);
    }

    /// RS L5 (F01), VB2-1, design D1, D4, D10: a recorded stagenet
    /// `setup.json` is checked at every start against what the nodes show,
    /// before any node is used; each node on its own. One changed node
    /// leaves the stack running with the others; boldsuck's change stops it
    /// with one message; an answer while running joins the waiting
    /// observers (D4).
    #[test]
    fn f01_a_loaded_stagenet_setup_is_checked_node_by_node_before_any_node_is_used() {
        let _l = crate::pins::test_lock();
        // Stagenet refuses a data folder in a temporary folder: this one is
        // in the workspace's target folder, removed at the end. A checkout
        // that itself lies in a temporary folder cannot run this (VC-2).
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target");
        let workspace = fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap();
        if layout::looks_temporary(&workspace) {
            eprintln!("skipped: the workspace {} lies in a temporary folder, where stagenet does not run", workspace.display());
            return;
        }
        let root = target.join(format!("p1a-pins-loaded-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let s = Scratch(fs::canonicalize(&root).unwrap());
        let l = layout(&s);
        let md = l.mode(Mode::Stagenet);
        private_dir(&md.root).unwrap();
        let lane = Lane::default();
        let (progress, cancelled) = (|_: &str| {}, || false);
        let shown: Mutex<Vec<Value>> = Mutex::new(Vec::new());
        let out = |v: &Value| shown.lock().unwrap().push(v.clone());
        // Stagenet runs only at base 18700; nothing is bound here.
        let mut st = setup(Some(18700));
        st.registry = Registry::new(3, crate::package::tests::registry().observers().to_vec(), STAGENET_SET_EPOCH).unwrap();
        st.deployment = xmr_pilot_json::registry_json(&st.registry);
        st.node_pins = shipped_pins();
        st.save(&md).unwrap();
        // The stand-in for `tls-verify`/`tls-fingerprint`, per node.
        let showing: Mutex<BTreeMap<String, NodeSeen>> = Mutex::new(NODES.iter().map(|n| (n.0.to_string(), shipped_seen(n.0))).collect());
        let looked = AtomicUsize::new(0);
        let look = |name: &str, _: &str, _: u16, _: &Lane| {
            looked.fetch_add(1, Ordering::SeqCst);
            showing.lock().unwrap()[name].clone()
        };
        let start = || ensure_setup_with(&l, &md, &lane, &progress, &cancelled, 18700, &look, &out);
        let (loaded, plan) = start().expect("shipped pins load silently");
        assert_eq!(loaded.node_pins, shipped_pins());
        assert_eq!(looked.load(Ordering::SeqCst), 5, "every start looks at the five nodes");
        assert_eq!(plan.runnable.len(), 5);
        assert_eq!(plan.trust("kernal"), Some(&Trust::Ca { roots: xmr_pilot_json::TlsRoots::Kernal, seen: crate::pins::expected("kernal") }));
        assert_eq!(plan.nodes, Some(ChosenNodes { coordinator: "kernal", funder: Some("monerodevs-3") }));
        assert!(shown.lock().unwrap().is_empty());
        assert_eq!(read_json(&md.setup_file()).unwrap()["node_trust"], node_trust(), "added at the first 0.2.1 start");
        // kernal renews (CA-valid): it passes, and its new certificate is
        // recorded; the pilot's reads and the coordinator use CA mode.
        let renewed = [0x6b; 32];
        showing.lock().unwrap().insert("kernal".into(), NodeSeen::Checked { valid: true, fingerprint: renewed, reason: None });
        let (loaded, plan) = start().unwrap();
        assert_eq!(loaded.node_pins.get("kernal"), Some(&renewed));
        assert_eq!(Setup::load(&md).unwrap().unwrap().node_pins.get("kernal"), Some(&renewed));
        assert!(shown.lock().unwrap().is_empty());
        let run = Run::with_plan(&l, md.clone(), &loaded, plan.clone()).unwrap();
        assert_eq!(*run.plan.lock().unwrap(), plan);
        drop(run);
        // monerodevs-2 shows a new certificate: observers 2 and 5 wait, the
        // start goes on with 1, 3 and 4; the question is shown, nothing of
        // monerodevs-2 is recorded.
        let new2 = [0x22; 32];
        showing.lock().unwrap().insert("monerodevs-2".into(), NodeSeen::Pinless { fingerprint: new2 });
        let (mut loaded, plan) = start().unwrap();
        assert_eq!(plan.runnable, BTreeSet::from([1, 3, 4]));
        assert_eq!(plan.check.wait.keys().collect::<Vec<_>>(), ["monerodevs-2"]);
        assert_eq!(loaded.node_pins.get("monerodevs-2"), crate::pins::expected("monerodevs-2").as_ref());
        {
            let s = shown.lock().unwrap();
            assert_eq!(s.len(), 2);
            assert_eq!(s[0]["event"], "node_pin_mismatch");
            assert_eq!(s[0]["node"], "monerodevs-2");
            assert_eq!(s[0]["got"], hex::encode(&new2));
            assert_eq!(s[0]["expected"], EXPECTED_HEX("monerodevs-2"), "the recorded pin");
            let t = s[1]["text"].as_str().unwrap();
            assert!(t.starts_with("The stagenet node monerodevs-2 shows a new certificate, so observer-2 and observer-5 wait: it is not the pinned one (sha256 222222222222…, pinned f7dfea72ead7…). Nothing was pinned."), "{t}");
        }
        // The 0.2.0 entry point still stops on any waiting node.
        let wrapped = start().and_then(|(s, p)| match p.check.wait.values().next() {
            Some(w) => Err(w.text.clone()),
            None => Ok(s),
        });
        assert!(wrapped.unwrap_err().contains("monerodevs-2"));
        // D4: she trusts it while the stack runs; only that node is looked
        // at again; observers 2 and 5 join; the nodes stay as chosen.
        shown.lock().unwrap().clear();
        crate::pins::accept("monerodevs-2", &new2).unwrap();
        looked.store(0, Ordering::SeqCst);
        let (joined, joining) = join_check_with(&md, &mut loaded, &plan, &["monerodevs-2"], &look, &out).unwrap();
        assert_eq!(looked.load(Ordering::SeqCst), 1);
        assert_eq!(joining, vec![2, 5]);
        assert_eq!(joined.runnable.len(), 5);
        assert_eq!(joined.nodes, plan.nodes);
        assert_eq!(Setup::load(&md).unwrap().unwrap().node_pins.get("monerodevs-2"), Some(&new2));
        assert!(shown.lock().unwrap().is_empty());
        // boldsuck changes: 2 of 5, the start stops with one message, and
        // its question is shown with the stopped wording.
        showing.lock().unwrap().insert("boldsuck".into(), NodeSeen::Checked { valid: false, fingerprint: [0xbb; 32], reason: Some("expired".into()) });
        let before = fs::read(md.setup_file()).unwrap();
        let e = start().unwrap_err();
        assert_eq!(e, "Only 2 of 5 observers can run: the certificate of boldsuck changed (observers 1, 3 and 4 use it). Answer the question below, then start again.");
        assert_eq!(fs::read(md.setup_file()).unwrap(), before, "nothing written");
        assert_eq!(
            shown.lock().unwrap()[1]["text"],
            "The stagenet node boldsuck shows a new certificate: its certificate authority refuses it (expired). Nothing was pinned. Accept it only if you trust this network, then start again."
        );
        crate::pins::clear_pending(Mode::Stagenet);
        // Dev has no node pins: nothing is looked at.
        looked.store(0, Ordering::SeqCst);
        let dev = l.mode(Mode::Dev);
        private_dir(&dev.root).unwrap();
        let mut d = setup(Some(18700));
        d.node_pins = BTreeMap::new();
        d.save(&dev).unwrap();
        let (_, p) = ensure_setup_with(&l, &dev, &lane, &progress, &cancelled, 18700, &look, &out).unwrap();
        assert_eq!(p, StartPlan::dev());
        assert_eq!(looked.load(Ordering::SeqCst), 0);
    }

    /// VB1-1: a failed start's cause, which the engine wraps once in "did
    /// not start (…)": the process the pilot stopped is not "still running".
    #[test]
    fn vb1_a_failed_start_says_the_app_stopped_it() {
        use xmr_lez_standalone::run::Stopped;
        let e = "not healthy after 60.0s (last: connection refused); still running as pid 4242, see /x/sequencer.log";
        let s = Stopped { home: "/h".into(), pid: Some(4242), stopped: true, forced: true, took_s: 3.0 };
        let c = failed_start_cause(e, Some(&s));
        assert_eq!(c, "not healthy after 60.0s (last: connection refused); the app stopped it (pid 4242); see secrets/logs/lez_standalone.log");
        assert!(!c.contains("still running") && !c.contains("did not start"), "{c}");
        // No stop, or one that did not stop it: the module's text stays.
        assert_eq!(failed_start_cause(e, None), format!("{e}; see secrets/logs/lez_standalone.log"));
        let not = Stopped { stopped: false, ..s.clone() };
        assert!(failed_start_cause(e, Some(&not)).contains("still running as pid 4242"));
        // Another cause is kept as it is.
        assert_eq!(failed_start_cause("sequencer exited with 1 during startup; see /x/l", Some(&s)), "sequencer exited with 1 during startup; see /x/l; see secrets/logs/lez_standalone.log");
    }
}
