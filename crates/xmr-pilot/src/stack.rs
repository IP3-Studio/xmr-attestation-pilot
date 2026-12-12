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
use crate::layout::{self, Layout, ModeDir, Ports, APP_ID, ASSIGN, COORD_NODE, FUNDER_NODE, K, NODES, OBSERVERS, THRESHOLD};
use crate::observer_api::ObserverApi;
use crate::procs::{self, Proc};
use crate::protocol::{Mode, MAX_AMOUNT_ATOMIC};
use crate::util::{now, private_dir, read_json, scrub, write_json_atomic, write_private};

pub const SETUP_FORMAT: &str = "xmr-pilot-setup/v1";

/// What a mode's first start sets up once: the observers' keys (in their
/// folders), the deployment, the observers' API certificate pins and, on
/// stagenet, the nodes' certificate pins. Public data only.
#[derive(Debug, Clone)]
pub struct Setup {
    pub registry: Registry,
    pub deployment: Value,
    /// Observer `i` at index `i - 1`.
    pub api_pins: Vec<[u8; 32]>,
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
        let registry = parse_registry(&v["deployment"], "setup.deployment")?;
        let api_pins = v["api_pins"]
            .as_array()
            .filter(|a| a.len() == OBSERVERS)
            .and_then(|a| a.iter().map(|p| p.as_str().and_then(|s| hex::decode32(s).ok())).collect::<Option<Vec<_>>>())
            .ok_or("setup.json: api_pins")?;
        let mut node_pins = BTreeMap::new();
        if md.mode == Mode::Stagenet {
            for (name, ..) in NODES {
                let pin = v["node_pins"][name].as_str().and_then(|s| hex::decode32(s).ok()).ok_or("setup.json: node_pins")?;
                node_pins.insert(name.to_string(), pin);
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
        write_json_atomic(
            &md.setup_file(),
            &json!({
                "format": SETUP_FORMAT,
                "mode": md.mode.name(),
                "deployment": self.deployment,
                "api_pins": self.api_pins.iter().map(|p| hex::encode(p)).collect::<Vec<_>>(),
                "node_pins": self.node_pins.iter().map(|(k, p)| (k.clone(), json!(hex::encode(p)))).collect::<serde_json::Map<_, _>>(),
                "port_base": self.base(),
                "created_at": now(),
            }),
        )
    }

    pub fn node_endpoint(&self, name: &str) -> Result<Value, String> {
        let (_, _, host, port) = layout::node(name).ok_or("unknown node")?;
        let pin = self.node_pins.get(name).ok_or("no pin for node")?;
        Ok(json!({"url": format!("https://{host}:{port}"), "tls_fingerprint": hex::encode(pin)}))
    }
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

/// Set the mode up on first use with port base `base`, which `setup.json`
/// then records, or load what was set up. A mode set up with another base
/// is refused ("this mode was set up with port base N", `APP` section 3).
pub fn ensure_setup_at(
    layout: &Layout,
    md: &ModeDir,
    lane: &Lane,
    progress: &dyn Fn(&str),
    cancelled: &dyn Fn() -> bool,
    base: u16,
) -> Result<Setup, String> {
    let check = || if cancelled() { Err("stopped while setting up".to_string()) } else { Ok(()) };
    layout::check_mode_start(md.mode, base, &layout.data)?;
    if let Some(s) = Setup::load(md)? {
        layout::check_recorded_base(Some(s.base()), base)?;
        return Ok(s);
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
    let mut args = vec!["--threshold".to_string(), THRESHOLD.to_string(), "--set-epoch".into(), layout::set_epoch(md.mode).to_string()];
    for (i, k) in keys.iter().enumerate() {
        args.push("--observer".into());
        args.push(format!("observer-{}={}", i + 1, hex::encode(k)));
    }
    let mut full = vec!["deployment".to_string()];
    full.extend(args);
    let deployment = run_cli(&layout.programs.coordinator, &full, lane, Duration::from_secs(60)).map_err(|e| format!("deployment: {}", e.text()))?;
    let registry = parse_registry(&deployment, "deployment")?;
    let mut node_pins = BTreeMap::new();
    if md.mode == Mode::Stagenet {
        progress("Pinning the certificates of the five stagenet nodes…");
        for (name, _, host, port) in NODES {
            check()?;
            let pin = hex_line(obs, &["tls-fingerprint".into(), format!("{host}:{port}")], lane, &format!("pinning the stagenet node {name}"))?;
            node_pins.insert(name.to_string(), pin);
        }
    }
    let setup = Setup { registry, deployment, api_pins, node_pins, port_base: Some(base) };
    setup.save(md)?;
    Ok(setup)
}

/// The LEZ height limit of every agreement, in both modes: the
/// coordinator's `not_after_lez_height` and the observers'
/// `max_not_after_lez_height` (review L2: dev's old 1,000,000 ran out after
/// about 23 days of 2 s blocks).
pub const NOT_AFTER_LEZ_HEIGHT: &str = "100000000";

/// Write each observer's `observer.json` and the coordinator's
/// `coordinator.json` from the setup and the alpha folder's programs. Done
/// at every start, so the programs' paths follow the alpha folder. The
/// ports come from the setup's recorded base. The coordinator always runs
/// with `lez_agreement_required` (`APP` section 3): it refuses to attest an
/// agreement whose LEZ agreement record is missing.
pub fn write_configs(layout: &Layout, md: &ModeDir, setup: &Setup) -> Result<(), String> {
    let ports = Ports::at(md.mode, setup.base());
    let dev_daemon = json!({"url": format!("http://127.0.0.1:{}", ports.monerod_rpc), "tls_fingerprint": ""});
    let wallet_rpc = layout.programs.wallet_rpc.display().to_string();
    let not_after = NOT_AFTER_LEZ_HEIGHT;
    let (tip_age, recheck) = match md.mode {
        Mode::Dev => ("0", "30"),
        Mode::Stagenet => ("1800", "600"),
    };
    for i in 1..=OBSERVERS {
        let (daemon, cross, notes) = match md.mode {
            Mode::Dev => (dev_daemon.clone(), Value::Null, "xmr-pilot dev mode: the local regtest daemon".to_string()),
            Mode::Stagenet => {
                let (main, cross) = ASSIGN[i - 1];
                (setup.node_endpoint(main)?, setup.node_endpoint(cross)?, format!("xmr-pilot stagenet: main {main}, cross-check {cross}"))
            }
        };
        let cfg = json!({
            "observer_id": format!("observer-{i}"),
            "network": md.mode.network(),
            "daemon": daemon,
            "cross_check_daemon": cross,
            "wallet_rpc_binary": wallet_rpc,
            "wallet_rpc_port": ports.observer_wallet[i - 1],
            "api_port": ports.observer_api[i - 1],
            "app_id": APP_ID,
            "min_confirmations": K.to_string(),
            "max_amount_atomic": MAX_AMOUNT_ATOMIC.to_string(),
            "max_not_after_lez_height": not_after,
            "max_tip_age_seconds": tip_age,
            "restore_span_blocks": "21600",
            "recheck_seconds": recheck,
            "deployment": setup.deployment,
            "notes": notes,
        });
        write_json_atomic(&md.observer_dir(i).join("observer.json"), &cfg)?;
    }
    let cdir = md.coordinator_dir();
    private_dir(&cdir)?;
    let daemon = match md.mode {
        Mode::Dev => dev_daemon,
        Mode::Stagenet => setup.node_endpoint(COORD_NODE)?,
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
    write_json_atomic(
        &cdir.join("coordinator.json"),
        &json!({
            "network": md.mode.network(),
            "daemon": daemon,
            "wallet_rpc_binary": wallet_rpc,
            "wallet_rpc_port": ports.coordinator_wallet,
            "app_id": APP_ID,
            "confirmations_required": K.to_string(),
            "not_after_lez_height": not_after,
            "lez_agreement_required": true,
            "deployment": setup.deployment,
            "observers": observers,
        }),
    )
}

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

/// The payer's (dev) or funder's (stagenet) wallet RPC configuration.
fn wallet_config(layout: &Layout, md: &ModeDir, setup: &Setup) -> Result<WalletRpcConfig, String> {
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
            let (_, _, host, port) = layout::node(FUNDER_NODE).ok_or("unknown node")?;
            WalletRpcConfig {
                binary: layout.programs.wallet_rpc.clone(),
                network: WalletNetwork::Stagenet,
                daemon_address: format!("{host}:{port}"),
                daemon_tls_pin: Some(*setup.node_pins.get(FUNDER_NODE).ok_or("no pin for the funder's node")?),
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
    /// coordinator's pinned node.
    pub reads: Mutex<DaemonClient>,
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
    pub fn new(layout: &Layout, md: ModeDir, setup: &Setup) -> Result<Run, String> {
        let base = setup.base();
        let ports = Ports::at(md.mode, base);
        let (reads, dev) = match md.mode {
            Mode::Dev => {
                let dev = DevDaemon { url: format!("http://127.0.0.1:{}", ports.monerod_rpc) };
                (dev.client()?, Some(dev))
            }
            Mode::Stagenet => {
                let (_, _, host, port) = layout::node(COORD_NODE).ok_or("unknown node")?;
                let pin = *setup.node_pins.get(COORD_NODE).ok_or("no pin for the coordinator's node")?;
                (DaemonClient::new(&format!("https://{host}:{port}"), Duration::from_secs(30), Some(pin))?, None)
            }
        };
        Ok(Run {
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
        // `build-programs` runs up to 20 minutes, a stagenet relayer run up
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
    let cfg = wallet_config(&run.layout, &run.md, setup)?;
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
    let mut rpc = WalletRpc::start_in(&cfg, wallet_runtime_dir(&run.md).as_deref()).map_err(|e| format!("the wallet RPC did not start: {}", scrub(&format!("{e:?}"))))?;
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
            rpc.stop();
            let _ = fs::remove_file(run.md.wallet_pid_file());
            *run.wallet_pid.lock().unwrap_or_else(|e| e.into_inner()) = None;
            Err(e)
        }
    }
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
    cmd.args(["serve", "--data"]).arg(&dir).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(log);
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
    progress("Starting the five observers…");
    let results: Vec<Result<(), String>> = thread::scope(|sc| {
        let handles: Vec<_> = (1..=OBSERVERS).map(|i| sc.spawn(move || start_observer_in(run, i))).collect();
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
    let Some(start) = procs::start_time(pid) else { return };
    let dir = cli_records_dir(md);
    if crate::util::private_dir(&dir).is_ok() {
        if let Err(e) = crate::util::write_private(&dir.join(pid.to_string()), start.as_bytes()) {
            crate::diag!("cannot record a LEZ command: {e}");
        }
    }
}

fn forget_cli(md: &ModeDir, pid: u32) {
    let _ = fs::remove_file(cli_records_dir(md).join(pid.to_string()));
}

/// The recorded groups whose leader still runs with its recorded start time
/// (vouched: never a reused pid). Every record is removed.
fn take_recorded_clis(md: &ModeDir) -> Vec<u32> {
    let Ok(rd) = fs::read_dir(cli_records_dir(md)) else { return Vec::new() };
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
///    dev sequencer (`lez_standalone.py stop --timeout 3`), or a stagenet one
///    the pilot started (its record vouched);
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
                    // Only one the pilot started: its record, vouched.
                    if read_sequencer_record(&run.md).is_some() {
                        if let Err(e) = stop_stagenet_sequencer(&run.layout, &run.md, 3) {
                            problem(format!("the stagenet LEZ sequencer: {e}"));
                        }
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
    if run.wallet_pid.lock().unwrap_or_else(|e| e.into_inner()).take().is_some() {
        let _ = fs::remove_file(run.md.wallet_pid_file());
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
    let wallet_marker = setup.as_ref().and_then(|s| wallet_config(layout, &md, s).ok()).map(|c| c.args_marker());
    let wallets: Vec<&procs::PsEntry> = all
        .iter()
        .filter(|e| e.ppid == 1 && wallet_marker.as_ref().is_some_and(|m| e.args.contains(m.as_str())))
        .collect();
    let coordinator_wallets: Vec<&procs::PsEntry> =
        all.iter().filter(|e| e.ppid == 1 && procs::has_arg_pair(&e.args, "--wallet-dir", &coord.join("wallets"))).collect();
    let chain = md.chain_dir();
    let daemons: Vec<&procs::PsEntry> = all.iter().filter(|e| procs::has_arg_pair(&e.args, "--data-dir", &chain)).collect();
    // LEZ CLIs a crash orphaned (ppid 1), by a --deployment or --root under
    // this mode's folder; each with its group, which holds the `wallet` it
    // ran.
    let roots = folder_forms(&md.root);
    // And any the run recorded (H4): stagenet's CLIs name no folder under
    // <data>.
    let recorded = take_recorded_clis(&md);
    let clis: Vec<&procs::PsEntry> = all
        .iter()
        .filter(|e| e.ppid == 1 && e.pid != std::process::id())
        .filter(|e| {
            recorded.contains(&e.pid) || ["--root", "--deployment"].iter().any(|f| roots.iter().any(|r| procs::has_arg_under(&e.args, f, r)))
        })
        .collect();
    // The dev sequencer, by its home's sequencer.pid, vouched.
    let sequencer = if mode == Mode::Dev { dev_sequencer_left(&md) } else { None };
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
    // The dev sequencer, through `lez_standalone.py stop --home` only.
    if let Some((dep, pid)) = sequencer {
        if let Err(e) = sequencer_stop(layout, &md, &dep, 3) {
            crate::diag!("the dev LEZ sequencer left by an earlier run did not stop: {e}");
        }
        if vouched_sequencer(&dep.home) == Some(pid) {
            left.push(format!("the dev LEZ sequencer (pid {pid})"));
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
    let pid = vouched_sequencer(&dep.home)?;
    Some((dep, pid))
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
    /// (`APP` section 3), checked before each sequencer start.
    pub fn check_binaries(&self) -> Result<(), String> {
        for name in LEZ_BINARIES {
            let want = self.binaries_sha256.get(name).ok_or(format!("the LEZ deployment recorded no sha256 for {name}"))?;
            let have = xmr_lez_client::files::sha256_file(&self.bin_dir.join(name)).map_err(|_| format!("the LEZ binary {name} cannot be read"))?;
            if &have != want {
                return Err(format!("the LEZ binary {name} is not the one the deployment recorded (sha256 differs)"));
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

/// The dev LEZ deployment's folder, `<data>/dev/lez/dev` (`APP` section 3).
pub fn dev_lez_deployment_dir(md: &ModeDir) -> PathBuf {
    md.root.join("lez").join("dev")
}

/// The stagenet LEZ deployment's folder, `run/lez/stagenet`.
pub fn stagenet_lez_deployment_dir(layout: &Layout) -> PathBuf {
    layout.alpha.join("run").join("lez").join("stagenet")
}

/// The pilot's time limits for `lez_standalone.py`: `start` waits up to
/// 120 s for health itself.
const SEQ_START_LIMIT: Duration = Duration::from_secs(150);
const SEQ_QUICK_LIMIT: Duration = Duration::from_secs(20);

/// Run `python3 -I lez_standalone.py --bin-dir <bin> <args…>` with stdin
/// `/dev/null`, a cleared environment (`PATH`, `HOME`, `TMPDIR`), stdout
/// parsed and stderr appended to the mode's 0600 `secrets/logs/lez_standalone.log`.
/// Returns the exit code and stdout. On timeout the process group is killed.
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
    cmd.env_clear().env("PATH", layout::LAUNCHD_PATH);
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

/// `lez_standalone.py status --home H`: `Some(pid)` when the home vouches
/// for a running sequencer (exit 0), `None` when not running (exit 3).
fn sequencer_status(layout: &Layout, md: &ModeDir, dep: &SequencerDeployment) -> Result<Option<u32>, String> {
    let (code, out) = lez_standalone(layout, md, &dep.bin_dir, &["status".as_ref(), "--home".as_ref(), dep.home.as_os_str()], SEQ_QUICK_LIMIT)?;
    match code {
        0 => pid_of(&out).map(Some).ok_or_else(|| "lez_standalone.py status named no pid".to_string()),
        3 => Ok(None),
        c => Err(format!("lez_standalone.py status exited {c}")),
    }
}

/// `lez_standalone.py start --home H`, after the binaries' sha256 check.
fn sequencer_start(layout: &Layout, md: &ModeDir, dep: &SequencerDeployment) -> Result<u32, String> {
    dep.check_binaries()?;
    let (code, out) = lez_standalone(layout, md, &dep.bin_dir, &["start".as_ref(), "--home".as_ref(), dep.home.as_os_str()], SEQ_START_LIMIT)?;
    if code != 0 {
        return Err(format!("the LEZ sequencer did not start (lez_standalone.py start exited {code}; see secrets/logs/lez_standalone.log)"));
    }
    pid_of(&out).ok_or_else(|| "lez_standalone.py start named no pid".to_string())
}

/// `lez_standalone.py stop --home H --timeout T`: SIGTERM to the process
/// the home vouches for, SIGKILL after T. The pilot allows T + 3 s.
fn sequencer_stop(layout: &Layout, md: &ModeDir, dep: &SequencerDeployment, timeout_s: u32) -> Result<(), String> {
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

/// Start the dev LEZ sequencer of `<data>/dev/lez` with
/// `lez_standalone.py start --home <home>`. Its RPC port must be the base's
/// B+40. One that a crash left running on this home is stopped first (the
/// data folder is this pilot's, so the home is too).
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

/// Stop the dev LEZ sequencer (`lez_standalone.py stop --home <home>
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
/// pilot started: `{"pid": N, "start_time": "<ps lstart>", "started_at": unix}`.
pub const SEQUENCER_RECORD_KEY: &str = "lez_sequencer";

/// The pilot's record of a stagenet sequencer it started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequencerRecord {
    pub pid: u32,
    pub start_time: String,
}

pub fn read_sequencer_record(md: &ModeDir) -> Option<SequencerRecord> {
    let v = read_json(&md.state_file()).ok()?;
    let r = &v[SEQUENCER_RECORD_KEY];
    let pid = r["pid"].as_u64().and_then(|p| u32::try_from(p).ok()).filter(|p| *p > 1)?;
    let start_time = r["start_time"].as_str().filter(|s| !s.is_empty())?.to_string();
    Some(SequencerRecord { pid, start_time })
}

/// Write or clear the record, keeping every other key of `pilot-state.json`.
fn write_sequencer_record(md: &ModeDir, record: Option<&SequencerRecord>) -> Result<(), String> {
    // Under the state file's one-writer lock, so that no agreement save is
    // lost between the read and the write (fix-pilot, review-pilot L4), and
    // refused on a file that cannot be read in full (H1).
    crate::agreement::update_state_file(&md.state_file(), |obj| match record {
        Some(r) => {
            obj.insert(SEQUENCER_RECORD_KEY.into(), json!({"pid": r.pid, "start_time": r.start_time, "started_at": now()}));
            true
        }
        None => obj.remove(SEQUENCER_RECORD_KEY).is_some(),
    })
}

/// Whether `pid` is still the process `record` names (same start time) and
/// a `sequencer_service` started on `home` (one exact argument, `LEZ` 8.1).
fn record_holds(record: &SequencerRecord, home: &Path) -> bool {
    procs::start_time(record.pid).as_deref() == Some(record.start_time.as_str())
        && procs::ps_all()
            .iter()
            .find(|e| e.pid == record.pid)
            .is_some_and(|e| xmr_lez_client::identity::vouches_for(&e.args, home))
}

/// Start the stagenet LEZ sequencer only when `lez_standalone.py status`
/// says it is not running, and record its pid and start time in
/// `stagenet/pilot-state.json`. A running one is used and left alone,
/// unless the record names it (same pid, same start time, vouched): then an
/// earlier pilot started it, and it is still ours.
pub fn start_stagenet_sequencer(layout: &Layout, md: &ModeDir) -> Result<SequencerRun, String> {
    start_stagenet_sequencer_in(layout, md, &stagenet_lez_deployment_dir(layout))
}

fn start_stagenet_sequencer_in(layout: &Layout, md: &ModeDir, dir: &Path) -> Result<SequencerRun, String> {
    if md.mode != Mode::Stagenet {
        return Err("the stagenet LEZ sequencer belongs to stagenet mode".into());
    }
    let dep = SequencerDeployment::load(dir)?;
    let home = dep.canonical_home();
    if let Some(pid) = sequencer_status(layout, md, &dep)? {
        let record = read_sequencer_record(md);
        let ours = record.as_ref().is_some_and(|r| r.pid == pid && record_holds(r, &home));
        if !ours && record.is_some() {
            write_sequencer_record(md, None)?;
        }
        return Ok(SequencerRun { pid, start_time: procs::start_time(pid), ours });
    }
    let pid = sequencer_start(layout, md, &dep)?;
    let start_time = procs::start_time(pid).ok_or("the LEZ sequencer exited right after its start")?;
    write_sequencer_record(md, Some(&SequencerRecord { pid, start_time: start_time.clone() }))?;
    Ok(SequencerRun { pid, start_time: Some(start_time), ours: true })
}

/// Stop the stagenet LEZ sequencer only if the pilot started it: the
/// recorded pid, still with the recorded start time, vouched for by the
/// home and named by its `sequencer.pid`. Also after a crash. Returns
/// whether it was stopped. The record is cleared either way.
pub fn stop_stagenet_sequencer(layout: &Layout, md: &ModeDir, timeout_s: u32) -> Result<bool, String> {
    stop_stagenet_sequencer_in(layout, md, &stagenet_lez_deployment_dir(layout), timeout_s)
}

fn stop_stagenet_sequencer_in(layout: &Layout, md: &ModeDir, dir: &Path, timeout_s: u32) -> Result<bool, String> {
    let Some(record) = read_sequencer_record(md) else { return Ok(false) };
    let dep = SequencerDeployment::load(dir)?;
    let home = dep.canonical_home();
    let named = xmr_lez_client::identity::read_pid(&home) == Some(record.pid);
    let ours = named && record_holds(&record, &home);
    if ours {
        sequencer_stop(layout, md, &dep, timeout_s)?;
    }
    write_sequencer_record(md, None)?;
    Ok(ours)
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
        // Only the ephemeral ports below are ever probed; no fixed port is bound.
        let held = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let p = held.local_addr().unwrap().port();
        let spare = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let q = spare.local_addr().unwrap().port();
        drop(spare);
        let mapped = [p, q];
        let free = |port: u16| if mapped.contains(&port) { procs::port_free(port) } else { true };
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
        drop(held);
        let mut ports = Ports::at(Mode::Dev, 19300);
        ports.observer_api[0] = p;
        check_start_on(&l, Mode::Dev, 19300, &ports, &free).unwrap();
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
            .env("PATH", layout::LAUNCHD_PATH)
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
    fn the_stagenet_sequencer_is_recorded_with_pid_and_start_time_and_only_ours_is_stopped() {
        let s = Scratch::new("stgseq");
        let l = fake_layout(&s);
        let md = l.mode(Mode::Stagenet);
        private_dir(&md.root).unwrap();
        // Whatever else pilot-state.json holds is kept.
        write_json_atomic(&md.state_file(), &json!({"format": "xmr-pilot-state/v1", "auto_mine": false, "agreements": []})).unwrap();
        let fake = FakeLez::new(&s.0, s.0.join("lez-stagenet"), 18840);
        let state = || read_json(&md.state_file()).unwrap();

        // 1. The operator's own sequencer, already running: used, not recorded, never stopped.
        let out = Command::new("/usr/bin/python3")
            .arg("-I")
            .arg(&l.programs.lez_standalone)
            .args(["--bin-dir".as_ref(), fake.bin.as_os_str(), "start".as_ref(), "--home".as_ref(), fake.home.as_os_str()])
            .output()
            .unwrap();
        assert!(out.status.success());
        let operators = fake.pid().unwrap();
        let run = start_stagenet_sequencer_in(&l, &md, &fake.dir).unwrap();
        assert_eq!((run.pid, run.ours), (operators, false));
        assert_eq!(read_sequencer_record(&md), None);
        assert!(!stop_stagenet_sequencer_in(&l, &md, &fake.dir, 3).unwrap());
        assert!(procs::start_time(operators).is_some(), "the operator's sequencer is left running");
        assert_eq!(fake.verbs(), ["start", "status"]);
        procs::kill(operators, libc::SIGTERM);
        assert!(gone(operators));
        fs::remove_file(fake.home.join("sequencer.pid")).unwrap();

        // 2. Not running: started, with its pid and start time recorded.
        let run = start_stagenet_sequencer_in(&l, &md, &fake.dir).unwrap();
        assert!(run.ours);
        let rec = read_sequencer_record(&md).unwrap();
        assert_eq!(rec.pid, run.pid);
        assert_eq!(Some(rec.start_time.clone()), procs::start_time(run.pid));
        let v = state();
        assert_eq!(v["lez_sequencer"]["pid"], json!(run.pid));
        assert_eq!(v["auto_mine"], json!(false), "other keys kept");
        assert_eq!(v["format"], json!("xmr-pilot-state/v1"));
        assert_eq!(fake.verbs()[2..], ["status", "start"]);

        // 3. A later pilot (after a crash) finds it running with the same pid
        //    and start time: still ours.
        let found = start_stagenet_sequencer_in(&l, &md, &fake.dir).unwrap();
        assert_eq!((found.pid, found.ours), (run.pid, true));

        // 4. Same pid, another start time (pid reuse): not ours, not stopped,
        //    the stale record cleared.
        write_sequencer_record(&md, Some(&SequencerRecord { pid: run.pid, start_time: "Thu Jan  1 00:00:00 1970".into() })).unwrap();
        assert!(!stop_stagenet_sequencer_in(&l, &md, &fake.dir, 3).unwrap());
        assert!(procs::start_time(run.pid).is_some());
        assert_eq!(read_sequencer_record(&md), None);
        assert_eq!(fake.verbs().last().map(String::as_str), Some("status"));

        // 5. The true record: stopped through lez_standalone.py stop.
        write_sequencer_record(&md, Some(&rec)).unwrap();
        assert!(stop_stagenet_sequencer_in(&l, &md, &fake.dir, 3).unwrap());
        assert!(gone(run.pid));
        assert_eq!(fake.verbs().last().map(String::as_str), Some("stop"));
        assert_eq!(read_sequencer_record(&md), None);
        assert!(state().get("lez_sequencer").is_none());
        assert_eq!(state()["auto_mine"], json!(false));
        // Nothing recorded: nothing stopped.
        assert!(!stop_stagenet_sequencer_in(&l, &md, &fake.dir, 3).unwrap());
    }

    #[test]
    fn deployment_files_are_read_and_checked() {
        let s = Scratch::new("dep");
        let fake = FakeLez::new(&s.0, s.0.join("d"), 19340);
        let d = SequencerDeployment::load(&fake.dir).unwrap();
        assert_eq!((d.port, d.home.clone(), d.bin_dir.clone()), (19340, fake.home.clone(), fake.bin.clone()));
        d.check_binaries().unwrap();
        let mut v = read_json(&fake.dir.join("deployment.json")).unwrap();
        v["binaries_sha256"].as_object_mut().unwrap().remove("sequencer_service");
        write_json_atomic(&fake.dir.join("deployment.json"), &v).unwrap();
        let e = SequencerDeployment::load(&fake.dir).unwrap().check_binaries().unwrap_err();
        assert!(e.contains("no sha256 for sequencer_service"), "{e}");
        v["sequencer_home"] = json!("relative/home");
        write_json_atomic(&fake.dir.join("deployment.json"), &v).unwrap();
        assert!(SequencerDeployment::load(&fake.dir).unwrap_err().contains("relative"));
        assert!(SequencerDeployment::load(&s.0.join("none")).is_err());
    }
}
