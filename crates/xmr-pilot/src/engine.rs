//! The supervisor behind `xmr-pilot serve` (real mode): the model it
//! reports, the commands, the stack worker that starts and stops stacks one
//! at a time, and each running stack's threads.
//!
//! - The command handler (the main thread) only checks a command and hands
//!   the work over, so every command is answered at once and exactly once.
//! - The stack worker runs starts, stops, the startup clean-up of a stack a
//!   crash left behind, and the final stop, in order.
//! - A running stack has three threads: the driver moves each agreement
//!   along its lane (coordinator commands, one at a time); the poller
//!   watches the children, the chain height, the observers' health and the
//!   funder's balance; the miner (dev) mines on request and, while an
//!   agreement waits for the chain, one block every 2 seconds.
//!
//! The model lock is never held across a process, network or file call.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use xmr_attest_protocol::hex;

use crate::agreement::{self, amount_words, attested_detail, Agr, Context, CoordRecord, PaidBy};
use crate::chain::{tx_state, TxState};
use crate::coordinator::{self, attest_report, AttestReport, CoordError, Coordinator, LezExpect};
use crate::lanes::{
    self, Job as LaneJob, JobKind, Lane, LaneEvent, LaneHost, LaneSet, Op as RelayOp, Refused, RunKind, RunResult, Runner, ToolRunner,
    Workers,
};
use crate::layout::{Layout, ModeDir, OBSERVERS, THRESHOLD};
use crate::lez::{self, BusyRetry, Next, PauseWhy, ReplyKind, StatusDecision, StatusReply, Tool, ToolCommand, ToolEnv, ToolReply};
use crate::lez_setup::{
    self, AdminRun, CfgRead, DevSetup, InitState, PauseNext, Readback, SetupHost, SetupProgress, SetupStore, StagenetSetup, StandaloneProbe,
};
use crate::observer_api::{health_as_of, health_busy, health_line, AgreementView as ObserverView, ObserverMiss};
use crate::outbox::Outbox;
use crate::payment::{self, Op, PayError, PayRecord, Resolved};
use crate::protocol::{format_xmr, AddedCommand, AnyCommand, AnyRequest, Command, Level, Mode, Request, XMR};
use crate::qr;
use crate::stack::{self, Run, Setup, StartPlan};
use crate::state::{
    observer_ids, AgreementLez, Alert, ConsumerView, Funder, LezSetupView, LezStage, LezView, NotStarted, ObserverHealth, PauseMark, PayState,
    Phase, Sequencer, SetupPhase, SetupStep, StackView, Stage, StateExtra, StateView, UnknownKind,
};
use crate::util::scrub;
use crate::wording;

/// The stagenet funder must keep this much for the fee: amount + 0.01 sXMR.
pub const FEE_RESERVE: u64 = XMR / 100;

/// What the pilot reports, and what it knows about the current mode.
pub struct Model {
    pub mode: Mode,
    pub alpha_ok: bool,
    pub phase: Phase,
    pub detail: String,
    pub height: Option<u64>,
    /// Dev's auto-mine setting.
    pub auto_mine: bool,
    pub funder: Option<Funder>,
    pub observers: Vec<ObserverHealth>,
    pub agreements: BTreeMap<String, Agr>,
    pub creating: bool,
    /// The mode's LEZ deployment as last read (the poll of P08 fills it):
    /// the create order's pre-checks read `ready`, the consumer's maximum
    /// amount and the sequencer.
    pub lez: LezView,
    /// Set when this pilot cannot work at all (another pilot holds the data
    /// folder).
    pub blocked: Option<String>,
    /// The port base (`XMR_PILOT_PORT_BASE`, else 18700) for state's
    /// `port_base` (fix-pilot, E1 Finding 1).
    pub port_base: u16,
    /// What the mode needs and does not find, for state's `missing` (APP 3;
    /// fix-pilot, E1 Finding 6).
    pub missing: Vec<String>,
    /// The mode's `pilot-state.json` cannot be read in full: the mode does
    /// not start, and nothing overwrites the file (fix-pilot, review-pilot
    /// H1).
    pub state_error: Option<String>,
    /// The startup sweep (the first job, `Cleanup`) has not finished. A
    /// `start` is then accepted even while the sweep shows `stopping`, and
    /// waits behind it: the sweep never takes `starting` away (Y01 F1,
    /// R3-D1).
    pub sweeping: bool,
    /// Counts accepted starts. A start job runs only if it is the latest
    /// accepted start, and a stop job leaves a start accepted after it
    /// alone: with jobs queued behind the sweep (or behind a cancelled
    /// start), start, stop, start must end started (R3-D1).
    pub start_gen: u64,
    /// State's `stack.nodes` (design D2, shared input STATE): the stagenet
    /// start's coordinator and funder nodes and the nodes that wait;
    /// `null` in dev and while no stagenet stack starts or runs.
    pub nodes: Value,
}

impl Model {
    pub fn view(&self) -> StateView {
        let mut agreements: Vec<_> = self.agreements.values().map(Agr::view).collect();
        agreements.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(a.agreement_id.cmp(&b.agreement_id)));
        StateView {
            mode: self.mode,
            alpha_dir_ok: self.alpha_ok,
            stack: StackView {
                phase: self.phase,
                detail: self.detail.clone(),
                height: self.height,
                auto_mine: self.mode == Mode::Dev && self.auto_mine,
                funder: if self.mode == Mode::Stagenet { Some(self.funder.clone().unwrap_or_default()) } else { None },
                observers: self.observers.clone(),
                nodes: self.nodes.clone(),
            },
            agreements,
        }
    }

    /// Protocol 2's parts of state: `lez`, and each agreement's `pay` and
    /// `lez.agreement`.
    pub fn extra(&self) -> StateExtra {
        let mut x = StateExtra::new(self.mode);
        x.port_base = self.port_base;
        x.missing = self.missing.clone();
        x.lez = self.lez.clone();
        x.agreements = self.agreements.iter().map(|(id, a)| (id.clone(), a.extra())).collect();
        x
    }
}

/// A mode's agreements, or the reason its state file cannot be read (then
/// none, and the mode does not start).
fn loaded(r: Result<(bool, BTreeMap<String, Agr>), String>) -> (Option<String>, (bool, BTreeMap<String, Agr>)) {
    match r {
        Ok(x) => (None, x),
        Err(e) => {
            crate::diag!("{e}");
            (Some(e), (true, BTreeMap::new()))
        }
    }
}

/// What `mode` needs and does not find (state's `missing`, APP 3): dev adds
/// `cargo` and the RISC Zero files, resolved without `PATH`.
fn missing_for(layout: &Layout, mode: Mode) -> Vec<String> {
    let tc = (mode == Mode::Dev).then(crate::layout::Toolchain::from_env);
    layout.programs.missing(&layout.alpha, mode, tc.as_ref())
}

/// Why the programs check (`Programs::all_present`) failed, as a
/// sentence without its full stop (VD-11): the installed app names its own
/// programs and says to reinstall; a developer's alpha folder keeps the
/// alpha-folder text.
fn programs_problem(layout: &Layout) -> String {
    let p = &layout.programs;
    if !p.is_resources() {
        return "The alpha's programs are missing from the alpha folder".into();
    }
    let mut what: Vec<String> = [&p.observer, &p.coordinator, &p.monerod, &p.wallet_rpc]
        .into_iter()
        .filter(|b| !crate::layout::is_executable(b))
        .map(|b| b.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| b.display().to_string()))
        .collect();
    what.extend(p.unsafe_files());
    format!("Some of the app's own programs are missing or unsafe ({}); reinstall XMR Attestation (Alpha)", what.join(", "))
}

/// [`programs_problem`] as a detail line.
fn programs_detail(layout: &Layout) -> String {
    scrub(&format!("{}.", programs_problem(layout)))
}

/// [`programs_problem`] as a command's refusal.
fn programs_refusal(layout: &Layout) -> String {
    let s = programs_problem(layout);
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_lowercase().chain(c).collect(),
        None => s,
    }
}

/// The cross-check node's name of observer `i` (stagenet).
fn cross_check_of(mode: Mode, i: usize) -> Option<&'static str> {
    (mode == Mode::Stagenet).then(|| crate::layout::ASSIGN[i].1)
}

pub fn idle_observers(mode: Mode) -> Vec<ObserverHealth> {
    observer_ids().iter().enumerate().map(|(i, id)| ObserverHealth::stopped(id, cross_check_of(mode, i))).collect()
}

enum Job {
    Cleanup,
    /// The start accepted as number N (`Model::start_gen`).
    Start(Mode, u64),
    /// A stop, with the number of the last start accepted before it.
    Stop(u64),
    /// A child the stack needs stopped: stop the rest, phase error.
    Fail(String),
    /// `reset_dev` at this port base (the stack is stopped).
    ResetDev(u16),
    /// Design D4: the user trusted the new certificate of this node of the
    /// mode; its waiting observers whose two nodes now pass start.
    Join(Mode, String),
    Exit(mpsc::Sender<()>),
}

pub struct Pilot {
    pub layout: Layout,
    pub model: Mutex<Model>,
    out: OnceLock<Outbox>,
    jobs: Mutex<mpsc::Sender<Job>>,
    jobs_rx: Mutex<Option<mpsc::Receiver<Job>>>,
    run: Mutex<Option<Arc<Run>>>,
    _lock: Mutex<Option<std::fs::File>>,
    exiting: AtomicBool,
    /// A stop (or the exit) arrived while a start was running.
    cancel_start: AtomicBool,
    /// LEZ of the running stack: its lanes, store and reads (P08).
    lez: Mutex<Option<Arc<LezCtl>>>,
}

const STOPPED: &str = "Stopped. Agreements stay on disk.";

impl Pilot {
    pub fn new(layout: Layout) -> Arc<Pilot> {
        let alpha_ok = layout.programs.all_present();
        let missing = missing_for(&layout, Mode::Dev);
        let port_base = crate::layout::base_from_env().unwrap_or(crate::layout::DEFAULT_BASE);
        let (tx, rx) = mpsc::channel();
        let mode = Mode::Dev;
        let md = layout.mode(mode);
        let registry = Setup::load(&md).ok().flatten().map(|s| s.registry);
        let (state_error, (auto_mine, agreements)) = loaded(agreement::reconcile(&md, registry.as_ref()));
        let lez = lez_view_of(&layout, mode);
        Arc::new(Pilot {
            model: Mutex::new(Model {
                mode,
                alpha_ok,
                phase: if state_error.is_some() { Phase::Error } else { Phase::Stopped },
                detail: match &state_error {
                    Some(e) => scrub(&format!("{e}.")),
                    None if alpha_ok => STOPPED.into(),
                    None => programs_detail(&layout),
                },
                height: None,
                auto_mine,
                funder: None,
                observers: idle_observers(mode),
                agreements,
                creating: false,
                lez,
                blocked: None,
                port_base,
                missing,
                state_error,
                sweeping: false,
                start_gen: 0,
                nodes: Value::Null,
            }),
            layout,
            out: OnceLock::new(),
            jobs: Mutex::new(tx),
            jobs_rx: Mutex::new(Some(rx)),
            run: Mutex::new(None),
            _lock: Mutex::new(None),
            exiting: AtomicBool::new(false),
            cancel_start: AtomicBool::new(false),
            lez: Mutex::new(None),
        })
    }

    /// Attach the output and start the stack worker, whose first job is the
    /// data folder's lock and the clean-up of a crashed run's stack.
    pub fn start(self: &Arc<Self>, out: Outbox) {
        let _ = self.out.set(out);
        let rx = self.jobs_rx.lock().unwrap_or_else(|e| e.into_inner()).take().expect("started once");
        let me = self.clone();
        // Set before the job is queued, so that a `start` that comes first
        // already waits behind the sweep (R3-D1).
        self.model.lock().unwrap_or_else(|e| e.into_inner()).sweeping = true;
        thread::Builder::new().name("stack".into()).spawn(move || me.worker(rx)).expect("the stack thread starts");
        self.send(Job::Cleanup);
    }

    fn send(&self, job: Job) {
        let _ = self.jobs.lock().unwrap_or_else(|e| e.into_inner()).send(job);
    }

    fn out(&self) -> Option<&Outbox> {
        self.out.get()
    }

    pub fn notice(&self, level: Level, text: &str) {
        if let Some(o) = self.out() {
            o.notice(level, &scrub(text));
        }
    }

    fn changed(&self) {
        if let Some(o) = self.out() {
            o.state_changed();
        }
    }

    pub fn state_json(&self) -> Value {
        let m = self.model.lock().unwrap_or_else(|e| e.into_inner());
        let mut x = m.extra();
        if m.mode == Mode::Stagenet {
            x.lez.admin = Some(operator_admin(&self.layout));
        }
        m.view().to_json_with(&x)
    }

    /// Change the model and report the change.
    pub fn with_model<T>(&self, f: impl FnOnce(&mut Model) -> T) -> T {
        let r = f(&mut self.model.lock().unwrap_or_else(|e| e.into_inner()));
        self.changed();
        r
    }

    fn set_phase(&self, phase: Phase, detail: &str) {
        self.with_model(|m| {
            m.phase = phase;
            m.detail = scrub(detail);
        });
    }

    fn current_run(&self) -> Option<Arc<Run>> {
        self.run.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Persist the current mode's agreements.
    fn save(&self) {
        let (md, auto_mine, agreements) = {
            let m = self.model.lock().unwrap_or_else(|e| e.into_inner());
            (self.layout.mode(m.mode), m.auto_mine, m.agreements.clone())
        };
        if md.root.exists() {
            if let Err(e) = agreement::save_state(&md, auto_mine, &agreements) {
                crate::diag!("cannot save pilot-state.json: {e}");
            }
        }
    }

    /// Persist the current mode's agreements, or say why not. Used where the
    /// write must land before anything else happens (the pay intent, the
    /// reveal).
    fn save_strict(&self) -> Result<(), String> {
        let (md, auto_mine, agreements) = {
            let m = self.model.lock().unwrap_or_else(|e| e.into_inner());
            (self.layout.mode(m.mode), m.auto_mine, m.agreements.clone())
        };
        if !md.root.exists() {
            return Err("the mode's data folder does not exist".into());
        }
        agreement::save_state(&md, auto_mine, &agreements)
    }

    /// Take the pay worker's record into agreement `id` and persist it
    /// (`payment::transfer_and_relay`'s `save`).
    fn save_pay(&self, id: &str, rec: &PayRecord) -> Result<(), String> {
        self.with_model(|m| {
            if let Some(a) = m.agreements.get_mut(id) {
                a.pay.absorb(rec);
            }
        });
        self.save_strict()
    }

    /// The stop's in-flight hook: a transfer is in flight while the wallet
    /// RPC is about to be killed, so its intent becomes uncertain, on disk,
    /// first (`Payments` item 4).
    fn mark_uncertain(&self, id: &str) -> Result<(), String> {
        self.with_model(|m| {
            if let Some(a) = m.agreements.get_mut(id) {
                if a.pay.mark_uncertain() {
                    a.detail = "payment uncertain: the stack stopped during the payment".into();
                }
            }
        });
        self.save_strict()
    }

    /// Change agreement `id` (if it exists), report and persist.
    fn update(&self, id: &str, f: impl FnOnce(&mut Agr)) {
        let found = self.with_model(|m| match m.agreements.get_mut(id) {
            Some(a) => {
                f(a);
                true
            }
            None => false,
        });
        if found {
            self.save();
        }
    }

    fn agreement(&self, id: &str) -> Option<Agr> {
        self.model.lock().unwrap_or_else(|e| e.into_inner()).agreements.get(id).cloned()
    }

    // ----- commands ------------------------------------------------------------

    /// Check a command and hand its work over; the reply's result or error.
    pub fn handle(self: &Arc<Self>, req: &Request) -> Result<Value, String> {
        if let Some(b) = self.model.lock().unwrap_or_else(|e| e.into_inner()).blocked.clone() {
            if !matches!(req.command, Command::Status) {
                return Err(b);
            }
        }
        match &req.command {
            Command::Status => Ok(self.state_json()),
            Command::SetMode(mode) => self.set_mode(*mode),
            Command::Start => self
                .with_model(|m| {
                    if !m.alpha_ok {
                        return Err(programs_refusal(&self.layout));
                    }
                    if let Some(e) = &m.state_error {
                        return Err(e.clone());
                    }
                    match m.phase {
                        Phase::Starting | Phase::Running => Err("the stack is already running".into()),
                        // The startup sweep's `stopping` is no stop of the
                        // user's: the start is accepted and waits behind
                        // the sweep (Y01 F1, R3-D1).
                        Phase::Stopping if !m.sweeping => Err("the stack is stopping; start it again once it has stopped".into()),
                        Phase::Stopped | Phase::Error | Phase::Stopping => {
                            m.phase = Phase::Starting;
                            m.detail = "Starting…".into();
                            m.start_gen += 1;
                            Ok((m.mode, m.start_gen))
                        }
                    }
                })
                .map(|(mode, gen)| {
                    self.send(Job::Start(mode, gen));
                    json!({})
                }),
            Command::Stop => {
                let stop = self.with_model(|m| match m.phase {
                    Phase::Stopped | Phase::Stopping => None,
                    Phase::Error => {
                        m.phase = Phase::Stopped;
                        m.detail = STOPPED.into();
                        None
                    }
                    Phase::Starting | Phase::Running => {
                        m.phase = Phase::Stopping;
                        m.detail = "Stopping…".into();
                        Some(m.start_gen)
                    }
                });
                if let Some(gen) = stop {
                    self.cancel_start.store(true, Ordering::SeqCst);
                    if let Some(run) = self.current_run() {
                        // A start in progress sees this at its next step.
                        run.stop.store(true, Ordering::SeqCst);
                        run.wake();
                    }
                    self.send(Job::Stop(gen));
                }
                Ok(json!({}))
            }
            Command::Create { amount_atomic } => self.create(*amount_atomic),
            Command::Pay { agreement_id } => self.pay(agreement_id),
            Command::RevealPayment { agreement_id } => self.reveal(agreement_id),
            Command::Mine { blocks } => {
                let run = self.dev_run()?;
                run.mine_requests.fetch_add(u64::from(*blocks), Ordering::SeqCst);
                run.wake();
                Ok(json!({}))
            }
            Command::SetAutoMine { on } => {
                self.with_model(|m| {
                    if m.mode != Mode::Dev {
                        return Err("auto-mine is a dev mode setting".to_string());
                    }
                    m.auto_mine = *on;
                    Ok(())
                })?;
                self.save();
                if let Some(run) = self.current_run() {
                    run.wake();
                }
                Ok(json!({}))
            }
            Command::CheckObservers => {
                let run = self.running_run()?;
                run.health_now.store(true, Ordering::SeqCst);
                run.wake();
                Ok(json!({}))
            }
            Command::Close { agreement_id } => {
                let run = self.running_run()?;
                self.with_model(|m| {
                    let a = m.agreements.get_mut(agreement_id).ok_or("no such agreement in this mode")?;
                    if a.stage == Stage::Closed {
                        return Err("the agreement is already closed".to_string());
                    }
                    a.closing = true;
                    a.next_try = None;
                    a.detail = "closing it at the observers".into();
                    Ok(())
                })?;
                self.save();
                run.wake();
                Ok(json!({}))
            }
            // The serve loop answers shutdown itself, then calls `exit`.
            Command::Shutdown => Ok(json!({})),
        }
    }

    fn running_run(&self) -> Result<Arc<Run>, String> {
        let running = self.model.lock().unwrap_or_else(|e| e.into_inner()).phase == Phase::Running;
        match self.current_run() {
            Some(run) if running && !run.stopping() => Ok(run),
            _ => Err("the stack is not running; start it first".into()),
        }
    }

    fn dev_run(&self) -> Result<Arc<Run>, String> {
        if self.model.lock().unwrap_or_else(|e| e.into_inner()).mode != Mode::Dev {
            return Err("only in dev mode".into());
        }
        self.running_run()
    }

    fn set_mode(&self, mode: Mode) -> Result<Value, String> {
        let current = self.model.lock().unwrap_or_else(|e| e.into_inner()).mode;
        if current == mode {
            return Ok(json!({}));
        }
        // fix-pilot (review-pilot L2): APP 3 refuses stagenet on a test base
        // or a temporary data folder already at set_mode, not only at start.
        if mode == Mode::Stagenet {
            crate::layout::check_stagenet(crate::layout::base_from_env()?, &self.layout.data)?;
        }
        let md = self.layout.mode(mode);
        let registry = Setup::load(&md).ok().flatten().map(|s| s.registry);
        let (state_error, (auto_mine, agreements)) = loaded(agreement::reconcile(&md, registry.as_ref()));
        let missing = missing_for(&self.layout, mode);
        let lez = lez_view_of(&self.layout, mode);
        self.with_model(|m| {
            if !matches!(m.phase, Phase::Stopped | Phase::Error) {
                return Err("stop the stack before switching mode".to_string());
            }
            m.mode = mode;
            m.missing = missing;
            m.phase = Phase::Stopped;
            m.detail = if m.alpha_ok { STOPPED.into() } else { programs_detail(&self.layout) };
            if let Some(e) = &state_error {
                m.phase = Phase::Error;
                m.detail = scrub(&format!("{e}."));
            }
            m.state_error = state_error;
            m.height = None;
            m.funder = None;
            m.observers = idle_observers(mode);
            m.auto_mine = auto_mine;
            m.agreements = agreements;
            m.lez = lez;
            Ok(json!({}))
        })
    }

    fn create(self: &Arc<Self>, amount_atomic: u64) -> Result<Value, String> {
        let run = self.running_run()?;
        self.with_model(|m| {
            // Create step 1: nothing is created unless these hold.
            create_prechecks(&m.lez, amount_atomic)?;
            if m.creating {
                return Err("an agreement is already being created".to_string());
            }
            m.creating = true;
            m.detail = format!("Creating an agreement for {} XMR…", format_xmr(amount_atomic));
            Ok(())
        })?;
        let me = self.clone();
        run.clone().spawn("create", move || me.create_work(&run, amount_atomic));
        Ok(json!({}))
    }

    /// Create step 2; steps 3 and 4 run on the driver ([`Pilot::create_order`]).
    fn create_work(&self, run: &Run, amount_atomic: u64) {
        let t = Instant::now();
        let made = order_create(&run.coordinator, &run.lane, run.mode, amount_atomic);
        let running_detail = running_detail(run.mode);
        let record = |id: &str| {
            let created = CoordRecord::read(&run.md, id);
            created.as_ref().map(|r| (r.created_at, r.agreement.confirmations_required)).unwrap_or((crate::util::now(), crate::layout::K))
        };
        match made {
            Ok(id) => {
                crate::diag!("created agreement {} in {:.1} s", &id[..8], t.elapsed().as_secs_f64());
                let (created_at, k) = record(&id);
                self.with_model(|m| {
                    m.creating = false;
                    m.detail = running_detail.into();
                    let mut a = Agr::new(&id, amount_atomic, created_at, k);
                    a.detail = "creating the consumer agreement on LEZ".into();
                    m.agreements.insert(id.clone(), a);
                });
                self.save();
                run.wake();
            }
            Err((Some(id), why)) => {
                // The coordinator handed the address out (or did not say it
                // withheld it): this agreement is never paid, revealed or
                // created on LEZ.
                let (created_at, k) = record(&id);
                self.with_model(|m| {
                    m.creating = false;
                    m.detail = running_detail.into();
                    m.agreements.insert(id.clone(), withheld_failure(&id, amount_atomic, created_at, k, &why));
                });
                self.save();
                self.notice(Level::Error, &format!("Agreement {}: {why}; the app will not use it.", &id[..8]));
            }
            Err((None, why)) => {
                self.with_model(|m| {
                    m.creating = false;
                    m.detail = running_detail.into();
                });
                if !run.stopping() {
                    self.notice(Level::Error, &format!("The agreement was not created: {why}"));
                }
            }
        }
    }

    /// The address for `pay` and `reveal_payment`: only `xmr-coordinator
    /// address`, after the step-4 field check of the `lez_agreement` object
    /// it prints (create step 5). It runs on a lane of its own: `address`
    /// reads files and starts no wallet RPC, so it never waits behind a
    /// long `bootstrap`.
    fn address_of(&self, md: &ModeDir, a: &Agr) -> Result<zeroize::Zeroizing<String>, String> {
        let target = LezTarget::of(&self.layout, md);
        let expect = LezExpect::from_deployment_dir(&target.dep_dir)?;
        let c = Coordinator { bin: self.layout.programs.coordinator.clone(), dir: md.coordinator_dir() };
        c.address(&coordinator::Lane::default(), &a.id, &expect, a.lez_agreement.created_at_lez_height, timeout(md.mode, 30, 60))
    }

    fn pay(self: &Arc<Self>, id: &str) -> Result<Value, String> {
        let run = self.running_run()?;
        let mode = run.mode;
        let (amount, before) = self.with_model(|m| {
            let funder = m.funder.clone();
            let a = m.agreements.get_mut(id).ok_or("no such agreement in this mode")?;
            if a.busy {
                return Err("a payment for this agreement is being made".to_string());
            }
            payment::preconditions(Op::Pay, mode, a.stage, a.closing, &a.lez_agreement, a.lez_agreement_checked)?;
            a.pay.check_pay()?;
            if a.paid_by.is_some_and(|p| p != PaidBy::External) || a.txid.is_some() {
                return Err(payment::REFUSED_PAID.into());
            }
            if mode == Mode::Stagenet {
                let unlocked = funder.as_ref().and_then(|f| f.unlocked_atomic);
                match unlocked {
                    None => return Err("the funder wallet's balance is not known yet".into()),
                    Some(u) if u < a.amount_atomic.saturating_add(FEE_RESERVE) => {
                        return Err(format!(
                            "the funder's unlocked balance ({} sXMR) is below the amount plus 0.01 sXMR for the fee",
                            format_xmr(u)
                        ))
                    }
                    Some(_) => {}
                }
            }
            let before = a.pay.clone();
            a.pay.begin(id, a.amount_atomic, crate::util::now())?;
            a.busy = true;
            a.detail = "paying…".into();
            Ok((a.amount_atomic, before))
        })?;
        // The intent is on disk before any wallet call (`Payments` item 2).
        if let Err(e) = self.save_strict() {
            self.with_model(|m| {
                if let Some(a) = m.agreements.get_mut(id) {
                    a.pay = before;
                    a.busy = false;
                }
            });
            return Err(format!("the payment intent could not be recorded, so nothing was paid: {}", scrub(&e)));
        }
        let me = self.clone();
        let id = id.to_string();
        run.clone().spawn("pay", move || me.pay_work(&run, &id, amount));
        Ok(json!({}))
    }

    fn pay_work(&self, run: &Run, id: &str, amount: u64) {
        let who = if run.mode == Mode::Dev { "payer" } else { "funder" };
        let Some(a) = self.agreement(id) else { return };
        let mut rec = a.pay.clone();
        let result = (|| -> Result<String, PayError> {
            // Taken when needed and dropped after the transfer: never kept.
            let address = self.address_of(&run.md, &a).map_err(PayError::Failed)?;
            let mut guard = run.wallet.lock().unwrap_or_else(|e| e.into_inner());
            let rpc = guard.as_mut().ok_or(PayError::Failed(format!("the {who} wallet is not open")))?;
            rpc.refresh().map_err(|e| PayError::Failed(format!("the {who} wallet did not refresh: {}", wallet_error(&e))))?;
            if run.mode == Mode::Stagenet {
                let unlocked = rpc
                    .call("get_balance", json!({"account_index": 0}))
                    .ok()
                    .and_then(|b| b["unlocked_balance"].as_u64())
                    .ok_or(PayError::Failed("the funder's balance cannot be read".into()))?;
                if unlocked < amount.saturating_add(FEE_RESERVE) {
                    return Err(PayError::Failed(format!(
                        "the funder's unlocked balance ({} sXMR) is below the amount plus 0.01 sXMR",
                        format_xmr(unlocked)
                    )));
                }
            }
            // A stop either sees this transfer (and marks it uncertain before
            // it kills the wallet RPC) or the transfer never starts.
            let _in_flight = run.begin_transfer(id).map_err(PayError::Failed)?;
            let mut save = |r: &PayRecord| self.save_pay(id, r);
            payment::transfer_and_relay(rpc, &mut rec, &address, amount, &mut save)
        })();
        if let Err(PayError::Failed(_)) = &result {
            // Nothing was sent: payable again, unless a stop already made
            // it uncertain (absorb keeps that).
            rec.state = PayState::Failed;
        }
        let paid_by = if run.mode == Mode::Dev { PaidBy::Payer } else { PaidBy::Funder };
        let mut now = PayState::None;
        self.update(id, |a| {
            a.busy = false;
            a.pay.absorb(&rec);
            now = a.pay.state;
            match &result {
                Ok(txid) => {
                    a.txid = Some(txid.clone());
                    a.paid_by = Some(paid_by);
                    a.set(Stage::WaitingPayment, "paid; waiting for the payment to reach the node");
                    a.next_try = None;
                }
                Err(e) if now == PayState::Uncertain => {
                    a.detail = scrub(&format!("payment uncertain: checking the {who} wallet ({})", e.text()));
                    a.alert(Alert::warning("Payment uncertain: the pilot checks the wallet before this agreement can be paid again."));
                    a.next_try = None;
                }
                Err(e) => {
                    let e = scrub(&e.text());
                    a.detail = e.clone();
                    a.alert(Alert::error(format!("Payment failed: {e}")));
                }
            }
        });
        match &result {
            Ok(_) => {
                crate::diag!("agreement {}: paid by the {who}", &id[..8]);
                run.wake();
            }
            Err(e) if now == PayState::Uncertain => {
                self.notice(Level::Warning, &format!("Agreement {}: {}", &id[..8], e.text()));
                run.wake();
            }
            Err(e) => self.notice(Level::Error, &format!("Payment failed: {}", e.text())),
        }
    }

    /// `Payments` item 3: an uncertain payment is settled only by the
    /// wallet's `get_transfers`.
    fn resolve_step(&self, run: &Run, a: &Agr) {
        let outcome = {
            let Ok(mut w) = run.wallet.try_lock() else { return };
            let Some(rpc) = w.as_mut() else {
                return self.later(&a.id, run, 5, 60, Some("payment uncertain: the wallet is not open, so it cannot be checked".into()));
            };
            let mut rec = a.pay.clone();
            let r = payment::resolve(rpc, &mut rec);
            (r, rec)
        };
        let paid_by = if run.mode == Mode::Dev { PaidBy::Payer } else { PaidBy::Funder };
        match outcome {
            (Resolved::Sent(txid), rec) => {
                self.update(&a.id, |x| {
                    x.pay.absorb(&rec);
                    x.txid = Some(txid);
                    x.paid_by = Some(paid_by);
                    x.set(Stage::WaitingPayment, "the uncertain payment was found in the wallet; waiting for it to reach the node");
                    x.next_try = None;
                });
                self.notice(Level::Info, &format!("Agreement {}: the uncertain payment was sent after all.", a.short_id()));
                run.wake();
            }
            (Resolved::Failed, rec) => {
                self.update(&a.id, |x| {
                    if x.pay.state == PayState::Uncertain {
                        x.pay = rec;
                    }
                    x.detail = "the uncertain payment was not sent; the agreement can be paid again".into();
                });
                self.notice(
                    Level::Warning,
                    &format!("Agreement {}: the uncertain payment was not sent; it can be paid again.", a.short_id()),
                );
            }
            (Resolved::NotSeen, _) => self.later(
                &a.id,
                run,
                5,
                60,
                Some("payment uncertain: the transaction may have been sent; it is not paid again, and is checked until the wallet sees it".into()),
            ),
            (Resolved::Unknown(why), _) => {
                self.later(&a.id, run, 5, 60, Some(format!("payment uncertain: the wallet cannot be checked right now ({why})")))
            }
        }
    }

    fn reveal(&self, id: &str) -> Result<Value, String> {
        let mode = self.model.lock().unwrap_or_else(|e| e.into_inner()).mode;
        let a = self.agreement(id).ok_or("no such agreement in this mode")?;
        payment::preconditions(Op::Reveal, mode, a.stage, a.closing, &a.lez_agreement, a.lez_agreement_checked)?;
        if a.busy {
            return Err("a payment for this agreement is being made".into());
        }
        a.pay.clone().reveal()?;
        let md = self.layout.mode(mode);
        let address = self.address_of(&md, &a)?;
        let details = qr::payment_details(&address, a.amount_atomic)?;
        drop(address);
        // Recorded (and on disk) before the address leaves: pay is refused
        // from now on. A pay that began meanwhile wins, and nothing is shown.
        self.with_model(|m| {
            let x = m.agreements.get_mut(id).ok_or("no such agreement in this mode")?;
            if x.busy {
                return Err("a payment for this agreement is being made".to_string());
            }
            x.pay.reveal()?;
            if x.stage == Stage::Bootstrapped {
                x.paid_by.get_or_insert(PaidBy::External);
                x.set(Stage::WaitingPayment, "waiting for a payment from another wallet");
            }
            Ok(())
        })?;
        self.save_strict().map_err(|e| format!("the reveal could not be recorded, so the address is not shown: {}", scrub(&e)))?;
        if let Some(run) = self.current_run() {
            run.wake();
        }
        Ok(details)
    }

    // ----- the stack worker ------------------------------------------------------

    fn worker(self: Arc<Self>, rx: mpsc::Receiver<Job>) {
        for job in rx {
            match job {
                Job::Cleanup => self.cleanup(),
                Job::Start(mode, gen) => self.start_stack(mode, gen),
                Job::Stop(gen) => self.stop_stack_for(None, Some(gen)),
                Job::Fail(why) => self.stop_stack(Some(why)),
                Job::ResetDev(base) => self.reset_dev_work(base),
                Job::Join(mode, node) => self.join_work(mode, &node),
                Job::Exit(done) => {
                    self.stop_stack(None);
                    let _ = done.send(());
                    return;
                }
            }
        }
    }

    /// The first job: the data folder's lock, then the sweep of what a
    /// crashed run left. A `start` accepted before or during the sweep keeps
    /// its `starting` (the sweep's progress shows as its detail) and runs
    /// next, since its job is queued behind this one (Y01 F1, R3-D1).
    fn cleanup(&self) {
        match stack::lock_data(&self.layout.lock_file(), Duration::from_secs(10)) {
            Ok(f) => *self._lock.lock().unwrap_or_else(|e| e.into_inner()) = Some(f),
            Err(e) => {
                self.with_model(|m| {
                    m.sweeping = false;
                    m.blocked = Some(e.clone());
                    m.phase = Phase::Error;
                    m.detail = format!("{e}.");
                });
                self.notice(Level::Error, &e);
                return;
            }
        }
        for mode in [Mode::Dev, Mode::Stagenet] {
            let progress = |s: &str| self.sweep_progress(s);
            match stack::stop_stale(&self.layout, mode, &progress) {
                Ok(true) => self.notice(Level::Warning, &format!("Stopped a {} stack that an earlier run left behind.", mode.name())),
                Ok(false) => {}
                Err(e) => self.notice(Level::Error, &e),
            }
        }
        let alpha_ok = self.layout.programs.all_present();
        self.with_model(|m| {
            m.sweeping = false;
            match m.phase {
                Phase::Stopping => {
                    m.phase = Phase::Stopped;
                    m.detail = if alpha_ok { STOPPED.into() } else { programs_detail(&self.layout) };
                }
                // The accepted start runs next.
                Phase::Starting => m.detail = "Starting…".into(),
                _ => {}
            }
        });
    }

    /// The startup sweep's progress: `stopping`, unless a start was
    /// accepted, whose `starting` it never overwrites (Y01 F1: the sweep
    /// used to turn it into `stopping`, then `stopped`, and the start was
    /// dropped without a word).
    fn sweep_progress(&self, s: &str) {
        self.with_model(|m| {
            if m.phase != Phase::Starting {
                m.phase = Phase::Stopping;
            }
            m.detail = scrub(s);
        });
    }

    fn start_stack(self: &Arc<Self>, mode: Mode, gen: u64) {
        let started = Instant::now();
        // Cleared before the phase is read: a stop that comes after the read
        // sets it again (the Stop command), one before it left the phase.
        self.cancel_start.store(false, Ordering::SeqCst);
        // VR1-1: an exit that came before this job (or between the clear
        // above and this read) wins: its cancel is kept and nothing starts.
        if self.exiting.load(Ordering::SeqCst) {
            self.cancel_start.store(true, Ordering::SeqCst);
            crate::diag!("the queued start did not run: the pilot is exiting");
            return;
        }
        let (phase, latest) = {
            let m = self.model.lock().unwrap_or_else(|e| e.into_inner());
            (m.phase, m.start_gen)
        };
        if latest != gen {
            // A later start was accepted: its own job, queued behind this
            // one, does the start.
            crate::diag!("start {gen} is followed by start {latest}, which runs instead");
            return;
        }
        if phase != Phase::Starting {
            // Only a stop (or the exit, or a data folder another pilot
            // holds) takes `starting` away before this job runs.
            crate::diag!("the queued start did not run: the stack is {} (a stop came first)", phase.name());
            return;
        }
        let alpha_ok = self.layout.programs.all_present();
        let missing = missing_for(&self.layout, mode);
        self.with_model(|m| {
            m.alpha_ok = alpha_ok;
            m.missing = missing;
            if let Ok(b) = crate::layout::base_from_env() {
                m.port_base = b;
            }
        });
        if !alpha_ok {
            self.set_phase(Phase::Error, &programs_detail(&self.layout));
            return;
        }
        let cancelled = || self.cancel_start.load(Ordering::SeqCst);
        let progress = |s: &str| {
            crate::diag!("{s}");
            self.with_model(|m| {
                if m.phase == Phase::Starting {
                    m.detail = scrub(s);
                }
            });
        };
        let md = self.layout.mode(mode);
        let prepared = (|| -> Result<(Run, Setup, StartPlan), String> {
            crate::util::private_dir(&md.root)?;
            if stack::stop_stale(&self.layout, mode, &progress)? {
                self.notice(Level::Warning, &format!("Stopped a {} stack that an earlier run left behind.", mode.name()));
            }
            // The port base (`XMR_PILOT_PORT_BASE`), its checks with the data
            // folder and the recorded base, and every port of the mode's block.
            let base = crate::layout::base_from_env()?;
            stack::check_start(&self.layout, mode, base)?;
            // Design D1, D2: each stagenet node is checked on its own; the
            // observers whose two nodes pass run, at least three of them.
            let (setup, plan) =
                stack::ensure_setup_planned(&self.layout, &md, &crate::coordinator::Lane::default(), &progress, &cancelled, base)?;
            stack::write_configs_for(&self.layout, &md, &setup, &plan)?;
            Ok((Run::with_plan(&self.layout, md.clone(), &setup, plan.clone())?, setup, plan))
        })();
        let (run, setup, plan) = match prepared {
            Ok(r) if !cancelled() => r,
            Ok(_) => return self.set_phase(Phase::Stopped, STOPPED),
            Err(_) if cancelled() => return self.set_phase(Phase::Stopped, STOPPED),
            Err(e) => {
                crate::diag!("start failed: {e}");
                self.set_phase(Phase::Error, &format!("Start failed: {e}"));
                self.notice(Level::Error, &format!("The {} stack did not start: {e}", mode.name()));
                return;
            }
        };
        let run = Arc::new(run);
        // A stop with a transfer in flight marks its intent uncertain, on
        // disk, before it kills the wallet RPC.
        let weak = Arc::downgrade(self);
        run.set_in_flight_hook(Arc::new(move |id: &str| match weak.upgrade() {
            Some(me) => me.mark_uncertain(id),
            None => Err("the pilot is gone".into()),
        }));
        // The backend learns the long-running children's groups.
        if let Some(out) = self.out().cloned() {
            run.set_children_hook(Arc::new(move |pgids: &[u32]| {
                let v: Vec<i32> = pgids.iter().filter_map(|g| i32::try_from(*g).ok()).collect();
                out.children(&v);
            }));
        }
        *self.run.lock().unwrap_or_else(|e| e.into_inner()) = Some(run.clone());
        if cancelled() {
            run.stop.store(true, Ordering::SeqCst);
        }
        // The registry may be new (first use): agreements are reloaded with it.
        // A state file that became unreadable since keeps the agreements
        // as loaded, and every save is refused (review-pilot H1).
        let reloaded = agreement::reconcile(&md, Some(&setup.registry));
        if let Err(e) = &reloaded {
            self.notice(Level::Error, e);
        }
        self.with_model(|m| {
            match reloaded {
                Ok((auto_mine, agreements)) => {
                    m.auto_mine = auto_mine;
                    m.agreements = agreements;
                }
                Err(e) => m.state_error = Some(e),
            }
            m.observers = idle_observers(mode);
            for (i, o) in m.observers.iter_mut().enumerate() {
                let waits = plan.waiting_for(i + 1);
                if !waits.is_empty() {
                    *o = ObserverHealth::waiting(&o.id.clone(), cross_check_of(mode, i), waits);
                } else if plan.runnable.contains(&(i + 1)) {
                    o.health = "starting".into();
                    o.friendly = wording::health_words("starting");
                }
            }
            m.nodes = plan.nodes_json();
        });
        let started_ok = (|| -> Result<(), String> {
            match mode {
                Mode::Dev => {
                    stack::start_monerod(&run, &progress)?;
                    stack::start_wallet(&run, &setup, &progress)?;
                    stack::mine_to_maturity(&run, &progress)?;
                }
                Mode::Stagenet => {
                    // The install's own funder is created at the first
                    // stagenet start (design D2); alpha mode keeps the alpha's.
                    let funder = payment::funder::create_if_missing(&run, &setup, &progress)
                        .and_then(|_| stack::start_wallet(&run, &setup, &progress));
                    if let Err(e) = funder {
                        self.notice(Level::Warning, &format!("The funder wallet is not available ({e}); pay from another wallet instead."));
                        self.with_model(|m| m.funder = Some(Funder::default()));
                    }
                }
            }
            if run.stopping() {
                return Err("stopped while starting".into());
            }
            stack::start_observers_of(&run, &plan.runnable, &progress)?;
            if run.stopping() {
                return Err("stopped while starting".into());
            }
            Ok(())
        })();
        if let Err(e) = started_ok {
            let stopping_on_request = run.stopping();
            let progress = |s: &str| self.set_phase(Phase::Stopping, s);
            stack::stop_run(&run, &progress);
            *self.run.lock().unwrap_or_else(|e| e.into_inner()) = None;
            if stopping_on_request {
                self.set_phase(Phase::Stopped, STOPPED);
            } else {
                crate::diag!("start failed: {e}");
                self.set_phase(Phase::Error, &format!("Start failed: {e}"));
                self.notice(Level::Error, &format!("The {} stack did not start: {e}", mode.name()));
            }
            self.with_model(|m| {
                m.observers = idle_observers(mode);
                m.height = None;
                m.nodes = Value::Null;
            });
            return;
        }
        crate::diag!("the {} stack is running ({:.1} s)", mode.name(), started.elapsed().as_secs_f64());
        let address = (mode == Mode::Stagenet).then(|| run.wallet_address.get().cloned()).flatten();
        let running = plan.runnable.len();
        self.with_model(|m| {
            m.phase = Phase::Running;
            m.detail = running_detail_of(mode, running);
            if mode == Mode::Stagenet && address.is_some() {
                m.funder = Some(Funder { unlocked_atomic: None, address: address.clone(), ok_to_pay: false });
            }
        });
        self.notice(Level::Info, &match running {
            OBSERVERS => format!("The {} stack is running.", mode.name()),
            n => format!("The {} stack is running with {n} of {OBSERVERS} observers; the others wait for an answer about a node's certificate.", mode.name()),
        });
        let ctl = self.start_lez(&run);
        self.start_lez_sequencer(&run, &ctl);
        let me = self.clone();
        let r = run.clone();
        run.spawn("lez", move || me.lez_poller(&r, &ctl));
        let me = self.clone();
        let r = run.clone();
        run.spawn("driver", move || me.driver(&r));
        let me = self.clone();
        let r = run.clone();
        run.spawn("poller", move || me.poller(&r));
        if mode == Mode::Dev {
            let me = self.clone();
            let r = run.clone();
            run.spawn("miner", move || me.miner(&r));
        }
    }

    /// Stop the running stack (if any). `failure` puts the phase to error.
    fn stop_stack(&self, failure: Option<String>) {
        self.stop_stack_for(failure, None);
    }

    /// [`Pilot::stop_stack`] for a stop job: `after` is the number of the
    /// last start accepted before that stop. A start accepted after it
    /// keeps its `starting` (its job comes next), so the stop does not
    /// drop it (R3-D1).
    fn stop_stack_for(&self, failure: Option<String>, after: Option<u64>) {
        // The LEZ lanes first: nothing new starts, running tools are killed.
        if let Some(ctl) = self.lez.lock().unwrap_or_else(|e| e.into_inner()).take() {
            ctl.stop();
        }
        let run = self.run.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(run) = run {
            let mode = run.mode;
            let started = Instant::now();
            let progress = |s: &str| {
                self.with_model(|m| {
                    m.phase = Phase::Stopping;
                    m.detail = scrub(s);
                })
            };
            let problem = stack::stop_run(&run, &progress);
            crate::diag!("the {} stack stopped in {:.1} s", mode.name(), started.elapsed().as_secs_f64());
            if let Some(p) = &problem {
                self.notice(Level::Warning, p);
            }
            self.save();
        }
        self.with_model(|m| {
            m.observers = idle_observers(m.mode);
            m.height = None;
            m.nodes = Value::Null;
            m.creating = false;
            // fix-pilot (E1 Finding 2): the LEZ reads stop with the stack, and
            // the dev sequencer is stopped with it. The view must not keep
            // `ok` and `ready` until the next start's first read.
            m.lez.sequencer = Sequencer::Down;
            m.lez.height = None;
            m.lez.started_here = false;
            if let Some(f) = &mut m.funder {
                f.ok_to_pay = false;
            }
            for a in m.agreements.values_mut() {
                a.busy = false;
                a.lez_publish.running = false;
                a.lez_consume.running = false;
            }
            match &failure {
                Some(e) => {
                    m.phase = Phase::Error;
                    m.detail = scrub(e);
                }
                None => {
                    let newer_start = m.phase == Phase::Starting && after.is_some_and(|g| g != m.start_gen);
                    if !newer_start && (m.phase != Phase::Error || m.blocked.is_none()) {
                        m.phase = Phase::Stopped;
                        m.detail = STOPPED.into();
                    }
                }
            }
        });
    }

    /// Stop everything and wait (the stack worker's last job).
    pub fn exit(&self) {
        if self.exiting.swap(true, Ordering::SeqCst) {
            return;
        }
        self.cancel_start.store(true, Ordering::SeqCst);
        if let Some(run) = self.current_run() {
            run.stop.store(true, Ordering::SeqCst);
            run.wake();
        }
        let (tx, rx) = mpsc::channel();
        self.send(Job::Exit(tx));
        if rx.recv_timeout(Duration::from_secs(30)).is_err() {
            // fix-pilot (review-pilot H3): the stack worker did not finish in
            // time. Never leave a known child behind: kill every group the
            // run knows, and the wallet RPC in the pilot's own group.
            if let Some(run) = self.current_run() {
                crate::diag!("the stop did not end within 30 s; killing every known child");
                stack::kill_all_known(&run);
            }
        }
    }

    // ----- a running stack's threads -------------------------------------------------

    /// A child the stack cannot do without stopped: stop the stack (on the
    /// stack worker, once this thread has ended) and show why.
    fn fail_run(&self, run: &Run, why: &str) {
        if run.stop.swap(true, Ordering::SeqCst) {
            return;
        }
        run.wake();
        crate::diag!("{why}");
        let failure = format!("{why}; the stack was stopped.");
        self.notice(Level::Error, &failure);
        self.set_phase(Phase::Stopping, "Stopping…");
        self.send(Job::Fail(failure));
    }

    fn poller(&self, run: &Run) {
        let (height_every, health_every, funder_every) = match run.mode {
            Mode::Dev => (Duration::from_secs(2), Duration::from_secs(10), Duration::from_secs(3600)),
            Mode::Stagenet => (Duration::from_secs(30), Duration::from_secs(60), Duration::from_secs(60)),
        };
        let (mut next_height, mut next_health, mut next_funder, mut next_wallet_check) =
            (Instant::now(), Instant::now(), Instant::now(), Instant::now() + Duration::from_secs(10));
        while !run.stopping() {
            self.watch_children(run);
            if run.stopping() {
                break;
            }
            let now = Instant::now();
            if now >= next_height {
                let h = run.reads.lock().unwrap_or_else(|e| e.into_inner()).info().map(|i| i.height);
                if let Ok(h) = h {
                    self.with_model(|m| m.height = Some(h));
                }
                next_height = now + height_every;
            }
            if now >= next_health || run.health_now.swap(false, Ordering::SeqCst) {
                self.check_health(run);
                next_health = Instant::now() + health_every;
            }
            if run.mode == Mode::Stagenet && now >= next_funder {
                self.check_funder(run);
                next_funder = Instant::now() + funder_every;
            }
            if run.mode == Mode::Dev && now >= next_wallet_check {
                // The payer must stay alive: without it nothing can be paid.
                let alive = match run.wallet.try_lock() {
                    Ok(mut w) => w.as_mut().map(|rpc| rpc.call("get_version", json!({})).is_ok()),
                    Err(_) => Some(true),
                };
                if alive == Some(false) {
                    self.fail_run(run, "the payer wallet RPC stopped unexpectedly");
                    break;
                }
                next_wallet_check = Instant::now() + Duration::from_secs(10);
            }
            run.sleep(Duration::from_millis(500));
        }
    }

    /// monerod must stay up; an observer that died is started again (three
    /// times per run at most).
    fn watch_children(&self, run: &Run) {
        let monerod_gone = run.monerod.lock().unwrap_or_else(|e| e.into_inner()).as_mut().and_then(|m| m.exited());
        if let Some(how) = monerod_gone {
            self.fail_run(run, &format!("monerod {how} unexpectedly"));
            return;
        }
        for i in 0..OBSERVERS {
            let gone = run.observers.lock().unwrap_or_else(|e| e.into_inner())[i].as_mut().and_then(|p| p.exited());
            let Some(how) = gone else { continue };
            if run.stopping() {
                return;
            }
            let id = format!("observer-{}", i + 1);
            let tries = {
                let mut r = run.restarts.lock().unwrap_or_else(|e| e.into_inner());
                r[i] += 1;
                r[i]
            };
            run.observers.lock().unwrap_or_else(|e| e.into_inner())[i] = None;
            if tries > 3 {
                self.with_model(|m| {
                    m.observers[i] = ObserverHealth::stopped(&id, cross_check_of(run.mode, i));
                });
                if tries == 4 {
                    self.notice(Level::Error, &format!("{id} keeps stopping; it is left stopped until the stack restarts."));
                }
                continue;
            }
            self.notice(Level::Warning, &format!("{id} {how} unexpectedly; starting it again."));
            if let Err(e) = stack::start_observer_in(run, i + 1) {
                if !run.stopping() {
                    self.notice(Level::Error, &e);
                }
            }
            run.report_children();
        }
    }

    fn check_health(&self, run: &Run) {
        // Design 3.5: the observer answers within 15 s (5 s dev), from its
        // cache if need be, so a timeout means not answering.
        let timeout = health_timeout(run.mode);
        let running: Vec<bool> = run.observers.lock().unwrap_or_else(|e| e.into_inner()).iter().map(Option::is_some).collect();
        let waiting: Vec<Vec<String>> = {
            let plan = run.plan.lock().unwrap_or_else(|e| e.into_inner());
            (1..=OBSERVERS).map(|i| plan.waiting_for(i)).collect()
        };
        // Only the observers that run are asked.
        let handles: Vec<_> = run
            .apis
            .iter()
            .enumerate()
            .map(|(i, api)| {
                let api = api.clone();
                running.get(i).copied().unwrap_or(false).then(|| thread::spawn(move || api.health(timeout)))
            })
            .collect();
        let results: Vec<Option<Result<crate::observer_api::Answer, String>>> =
            handles.into_iter().map(|h| h.map(|h| h.join().unwrap_or_else(|_| Err("the health check panicked".into())))).collect();
        let now = crate::util::now();
        let mut suspects: Vec<(String, String)> = Vec::new();
        self.with_model(|m| {
            for (i, r) in results.into_iter().enumerate() {
                let Some(id) = run.apis.get(i).map(|a| a.id.clone()) else { continue };
                let cross = cross_check_of(run.mode, i);
                let mut h = ObserverHealth::stopped(&id, cross);
                let Some(r) = r else {
                    // Not running: it waits for a node's certificate (D1),
                    // or it stopped.
                    m.observers[i] = match waiting.get(i) {
                        Some(w) if !w.is_empty() => ObserverHealth::waiting(&id, cross, w.clone()),
                        _ => h,
                    };
                    continue;
                };
                match r {
                    Ok(ans) => {
                        h.health = health_line(&ans);
                        h.busy = health_busy(&ans);
                        h.as_of = health_as_of(&ans);
                        h.daemon_height = ans.body["daemon"]["height"].as_str().and_then(xmr_pilot_json::strict_json::dec_u64);
                        h.open = ans.body["agreements"]["open"].as_u64().unwrap_or(0);
                        h.signed = ans.body["agreements"]["signed"].as_u64().unwrap_or(0);
                        h.suspect = ans.body["suspect_reorg"]
                            .as_array()
                            .map(|l| l.iter().filter_map(|s| s.as_str().filter(|s| hex::decode32(s).is_ok()).map(str::to_string)).collect())
                            .unwrap_or_default();
                        for s in &h.suspect {
                            suspects.push((id.clone(), s.clone()));
                        }
                    }
                    Err(_) => h.health = "unreachable".into(),
                }
                h.friendly = match &h.busy {
                    Some(b) => wording::busy_words(&b.what, b.since, h.as_of, now),
                    None => wording::health_words(&h.health),
                };
                m.observers[i] = h;
            }
        });
        for (observer, agreement_id) in &suspects {
            self.lez_marks_from(agreement_id, std::slice::from_ref(observer), &[]);
        }
        for (observer, agreement_id) in suspects {
            let alert = wording::suspect_alert(&observer);
            let mut new = false;
            self.update(&agreement_id, |a| new = a.alert(alert.clone()));
            if new {
                self.notice(Level::Error, &format!("Agreement {}: {}", &agreement_id[..8], alert.text));
            }
        }
    }

    fn check_funder(&self, run: &Run) {
        let balance = {
            let Ok(mut w) = run.wallet.try_lock() else { return };
            let Some(rpc) = w.as_mut() else { return };
            let _ = rpc.refresh();
            rpc.call("get_balance", json!({"account_index": 0})).ok().and_then(|b| b["unlocked_balance"].as_u64())
        };
        let address = run.wallet_address.get().cloned();
        self.with_model(|m| {
            let f = m.funder.get_or_insert_with(Funder::default);
            f.address = address;
            if let Some(b) = balance {
                f.unlocked_atomic = Some(b);
            }
            f.ok_to_pay = f.unlocked_atomic.is_some_and(|u| u > FEE_RESERVE);
        });
    }

    fn miner(&self, run: &Run) {
        let Some(dev) = run.dev.clone() else { return };
        let Some(address) = run.wallet_address.get().cloned() else { return };
        let mut next_auto = Instant::now() + Duration::from_secs(2);
        while !run.stopping() {
            let asked = run.mine_requests.swap(0, Ordering::SeqCst);
            if asked > 0 {
                match dev.generate_blocks(asked, &address) {
                    Ok(h) => self.with_model(|m| m.height = Some(h)),
                    Err(e) => self.notice(Level::Warning, &format!("Mining failed: {e}")),
                }
                run.wake();
            }
            let waiting = {
                let m = self.model.lock().unwrap_or_else(|e| e.into_inner());
                m.auto_mine && m.agreements.values().any(|a| a.stage.waits_for_chain() && !a.closing)
            };
            if waiting && Instant::now() >= next_auto {
                if let Ok(h) = dev.generate_blocks(1, &address) {
                    self.with_model(|m| m.height = Some(h));
                    run.wake();
                }
                next_auto = Instant::now() + Duration::from_secs(2);
            }
            if !waiting {
                next_auto = Instant::now() + Duration::from_secs(2);
            }
            run.sleep(next_auto.saturating_duration_since(Instant::now()).max(Duration::from_millis(100)).min(Duration::from_secs(1)));
        }
    }

    fn driver(&self, run: &Run) {
        let tick = match run.mode {
            Mode::Dev => Duration::from_millis(500),
            Mode::Stagenet => Duration::from_secs(5),
        };
        while !run.stopping() {
            let ids: Vec<String> = {
                let m = self.model.lock().unwrap_or_else(|e| e.into_inner());
                let mut v: Vec<&Agr> = m.agreements.values().collect();
                v.sort_by_key(|a| a.created_at);
                v.into_iter().map(|a| a.id.clone()).collect()
            };
            for id in ids {
                if run.stopping() {
                    break;
                }
                self.step(run, &id);
            }
            run.sleep(tick);
        }
    }

    /// One step of agreement `id`.
    fn step(&self, run: &Run, id: &str) {
        let Some(a) = self.agreement(id) else { return };
        if a.busy || a.next_try.is_some_and(|t| Instant::now() < t) {
            return;
        }
        if a.closing && a.stage != Stage::Closed {
            return self.close_step(run, &a);
        }
        if a.pay.state == PayState::Uncertain {
            return self.resolve_step(run, &a);
        }
        // D3: observers that did not take the bootstrap merge in until the
        // candidate is posted.
        let a = if self.merge_due(run, &a) {
            self.merge_step(run, &a);
            match self.agreement(id) {
                Some(a) => a,
                None => return,
            }
        } else {
            a
        };
        match a.stage {
            Stage::Created => self.create_order(run, &a),
            Stage::Bootstrapped | Stage::Failed | Stage::Closed => {}
            Stage::WaitingPayment | Stage::InPool => self.payment_step(run, &a),
            Stage::Confirming => self.confirming_step(run, &a),
            Stage::Attesting => self.attest_step(run, &a),
            Stage::Attested => self.watch_step(run, &a),
        }
    }

    fn later(&self, id: &str, run: &Run, dev_secs: u64, stagenet_secs: u64, detail: Option<String>) {
        let wait = Duration::from_secs(if run.mode == Mode::Dev { dev_secs } else { stagenet_secs });
        self.update(id, |a| {
            a.next_try = Some(Instant::now() + wait);
            if let Some(d) = detail {
                a.detail = scrub(&d);
            }
        });
    }

    /// Create steps 3 and 4 for agreement `a`, then its bootstrap. The admin
    /// tool runs outside the model lock; only the order's own fields, the
    /// detail and new alerts are written back.
    fn create_order(&self, run: &Run, a: &Agr) {
        let sequencer_ok = self.model.lock().unwrap_or_else(|e| e.into_inner()).lez.sequencer == Sequencer::Ok;
        let register = |pgid: u32| run.register_lez_cli(pgid).is_ok();
        let unregister = |pgid: u32| run.unregister_lez_cli(pgid);
        let target = LezTarget::of(&run.layout, &run.md);
        let ctx = OrderCtx {
            mode: run.mode,
            coordinator: &run.coordinator,
            lane: &run.lane,
            programs: run.layout.programs.release.clone(),
            alpha: run.layout.alpha.clone(),
            expect: LezExpect::from_deployment_dir(&target.dep_dir),
            target,
            sequencer_ok,
            register: &register,
            unregister: &unregister,
            tool_timeout: lez::tool_timeout(run.mode),
        };
        let mut x = a.clone();
        let order = order_step(&ctx, &mut x);
        let new_alerts: Vec<Alert> = x.alerts.iter().filter(|al| !a.alerts.iter().any(|o| o.text == al.text)).cloned().collect();
        self.update(&a.id, |m| {
            m.lez_agreement = x.lez_agreement.clone();
            m.lez_agreement_checked = x.lez_agreement_checked;
            m.create_tries = x.create_tries;
            m.wait_sequencer = x.wait_sequencer;
            m.detail = x.detail.clone();
            for al in &new_alerts {
                m.alert(al.clone());
            }
            match &order {
                Order::Failed => m.stage = Stage::Failed,
                Order::Later(d) => m.next_try = Some(Instant::now() + *d),
                Order::WaitSequencer => m.next_try = Some(Instant::now() + timeout(run.mode, 2, 5)),
                Order::Checked => m.next_try = None,
            }
        });
        self.raise(&a.id, new_alerts);
        if order == Order::Checked {
            // fix-pilot (review-pilot L7): the pass is on disk before the
            // bootstrap (APP 4 step 4); if it cannot be saved, the bootstrap
            // waits for the next pass.
            if let Err(e) = self.save_strict() {
                return self.later(&a.id, run, 2, 30, Some(format!("the check could not be saved ({}); trying again soon", scrub(&e))));
            }
            if let Some(a) = self.agreement(&a.id) {
                self.bootstrap_step(run, &a);
            }
        }
    }

    fn bootstrap_step(&self, run: &Run, a: &Agr) {
        // Never before the consumer agreement read back from LEZ and passed
        // step 4 (BASE-404).
        let out = order_bootstrap(&run.coordinator, &run.lane, a, timeout(run.mode, 120, 1800));
        let v = match out {
            Ok(v) => v,
            Err(e) => return self.later(&a.id, run, 2, 30, Some(format!("asking the observers again soon ({})", e.text()))),
        };
        // The coordinator asked every observer without an ok at once and
        // waited for each to answer or time out (D11); its results are
        // merged across passes (D3).
        let results = coordinator::results(&v);
        let refused = refusals(&results);
        let mut alerts = Vec::new();
        let mode = run.mode;
        let running = running_ids(run);
        let waiting = waiting_ids(run);
        self.update(&a.id, |x| {
            alerts = x.apply_replies(&results, Context::Bootstrap);
            x.merge_bootstrap(&results);
            x.last_merge = Some(Instant::now());
            let taken = x.taken_by();
            if !refused.is_empty() {
                // D3: a refused bootstrap stays a failure, as in 0.2.0, even
                // when three or more accepted (VR V1): a refusal such as
                // AgreementConflict or ViewKeyMismatch is the operator's
                // red alert.
                refuse_bootstrap(x, &refused);
            } else if taken.len() >= usize::from(THRESHOLD) {
                // D3: done at three, once every running observer answered
                // or timed out once (this pass); later oks merge in until
                // the candidate is posted.
                x.set(Stage::Bootstrapped, bootstrapped_detail(mode, &taken, &waiting, &x.refused_later));
                x.next_try = None;
            } else {
                let n_running = running.len();
                x.detail = if n_running < usize::from(THRESHOLD) {
                    format!("waiting: only {n_running} observers run")
                } else {
                    format!("{} of {OBSERVERS} observers have the agreement; asking the others again", taken.len())
                };
                x.next_try = Some(Instant::now() + Duration::from_secs(if mode == Mode::Dev { 2 } else { 20 }));
            }
        });
        self.raise(&a.id, alerts);
    }

    /// D3: a later bootstrap pass, until the candidate is posted, for the
    /// running observers that do not have the agreement yet (one that
    /// joined, D4, or one that timed out). It runs only when each of them
    /// answers its health (not busy, not "not answering"), so that a hung
    /// observer does not hold the lane for a whole timeout at every pass.
    fn merge_due(&self, run: &Run, a: &Agr) -> bool {
        if !a.takes_more() || a.last_merge.is_some_and(|t| t.elapsed() < timeout(run.mode, 5, 60)) {
            return false;
        }
        let running = running_ids(run);
        let outside: Vec<&String> = running.iter().filter(|id| !a.taken_by().contains(*id) && !a.refused_later.contains(*id)).collect();
        if outside.is_empty() {
            return false;
        }
        let m = self.model.lock().unwrap_or_else(|e| e.into_inner());
        outside.iter().all(|id| m.observers.iter().any(|o| &o.id == *id && answers(o)))
    }

    fn merge_step(&self, run: &Run, a: &Agr) {
        let out = order_bootstrap(&run.coordinator, &run.lane, a, timeout(run.mode, 120, 1800));
        let mode = run.mode;
        let waiting = waiting_ids(run);
        let mut alerts = Vec::new();
        self.update(&a.id, |x| {
            x.last_merge = Some(Instant::now());
            let Ok(v) = &out else { return };
            let results = coordinator::results(v);
            let before = x.taken_by();
            let new: Vec<(String, String)> =
                results.iter().filter(|(id, _)| !before.contains(id) && !x.refused_later.contains(id)).cloned().collect();
            alerts = x.apply_replies(&new, Context::Bootstrap);
            // Section 17 (V1): a refusal in a later pass does not fail the
            // agreement. The observer is left out of `observers_in`, is not
            // asked again for this agreement (`--skip`), and a red alert
            // names it and its reason; the agreement carries on.
            let mut refused_now = false;
            for (id, r) in &new {
                // A refusal by the raw prefix, as the first pass's
                // `refusals` (VR2 W5); its reason as recorded (a reason code
                // only, else "unexpected reply").
                if r.starts_with("rejected ") {
                    let n = agreement::normalize(r);
                    let why = n.strip_prefix("rejected ").unwrap_or(&n);
                    refused_now |= x.refused_later.insert(id.clone());
                    let al = wording::refused_later_alert(id, why);
                    if x.alert(al.clone()) {
                        alerts.push(al);
                    }
                }
            }
            x.merge_bootstrap(&results);
            let taken = x.taken_by();
            if taken.len() > before.len() || refused_now {
                crate::diag!("agreement {}: {} of {OBSERVERS} observers have it now", x.short_id(), taken.len());
                if x.stage == Stage::Bootstrapped {
                    x.detail = scrub(&bootstrapped_detail(mode, &taken, &waiting, &x.refused_later));
                }
            }
        });
        self.raise(&a.id, alerts);
    }

    /// Notices for new red alerts.
    fn raise(&self, id: &str, alerts: Vec<Alert>) {
        for al in alerts {
            self.notice(al.level, &format!("Agreement {}: {}", &id[..8.min(id.len())], al.text));
        }
    }

    fn txid_bytes(a: &Agr) -> Option<[u8; 32]> {
        a.txid.as_deref().and_then(|t| hex::decode32(t).ok())
    }

    fn payment_step(&self, run: &Run, a: &Agr) {
        let Some(txid) = Self::txid_bytes(a) else {
            // Paid from another wallet: the coordinator's view-only wallet
            // finds the payment once it is mined.
            return self.find_candidate(run, a);
        };
        let state = tx_state(&mut *run.reads.lock().unwrap_or_else(|e| e.into_inner()), &txid);
        match state {
            Ok(TxState::Unknown) => self.later(&a.id, run, 1, 30, Some("paid; waiting for the payment to reach the node".into())),
            Ok(TxState::InPool) => self.update(&a.id, |x| {
                if x.stage != Stage::InPool {
                    x.set(Stage::InPool, "the payment is in the pool; waiting for a block");
                }
                x.next_try = Some(Instant::now() + Duration::from_secs(if run.mode == Mode::Dev { 1 } else { 20 }));
            }),
            Ok(TxState::Mined { confirmations, .. }) => {
                self.update(&a.id, |x| {
                    x.confirmations = confirmations;
                    x.set(Stage::Confirming, format!("{confirmations} of {} confirmations", x.k));
                });
                if let Some(a) = self.agreement(&a.id) {
                    self.find_candidate(run, &a);
                }
            }
            Err(e) => self.later(&a.id, run, 2, 30, Some(format!("can't read the chain right now ({e})"))),
        }
    }

    /// `candidate`: find the payment (or post the known one again) and give
    /// it to every observer.
    fn find_candidate(&self, run: &Run, a: &Agr) {
        let explicit = match (&a.txid, a.output_index) {
            (Some(t), Some(i)) => Some((t.clone(), i.to_string())),
            _ => None,
        };
        let mut args = vec!["--agreement", a.id.as_str()];
        if let Some((t, i)) = &explicit {
            args.extend(["--txid", t.as_str(), "--output-index", i.as_str()]);
        }
        let out = run.coordinator.run(&run.lane, "candidate", &args, timeout(run.mode, 300, 1800));
        match out {
            Ok(v) => {
                let txid = v["candidate"]["txid"].as_str().filter(|t| hex::decode32(t).is_ok()).map(str::to_string);
                let index = v["candidate"]["output_index"]
                    .as_str()
                    .and_then(xmr_pilot_json::strict_json::dec_u64)
                    .and_then(|i| u32::try_from(i).ok());
                // D3: the coordinator asks only the observers that took the
                // bootstrap, and merges their answers to this candidate; it
                // is posted at three of them.
                let results = coordinator::results(&v);
                let mut alerts = Vec::new();
                self.update(&a.id, |x| {
                    if let (Some(t), Some(i)) = (txid, index) {
                        if x.txid.as_deref().is_some_and(|known| known != t) {
                            x.alert(Alert::warning("The coordinator found a different payment than the one the pilot made."));
                        }
                        x.txid = Some(t);
                        x.output_index = Some(i);
                    }
                    if x.stage < Stage::Confirming {
                        x.set(Stage::Confirming, "the payment is mined; counting confirmations");
                    }
                    alerts = x.apply_replies(&results, Context::Candidate);
                    let taken = x.taken_by();
                    let oks = results.iter().filter(|(id, r)| r == "ok" && taken.contains(id)).count();
                    x.candidate_posted = oks >= usize::from(THRESHOLD);
                    if !x.candidate_posted {
                        x.detail = format!("the payment is mined; {oks} of {} observers have it so far", taken.len());
                        x.next_try = Some(Instant::now() + Duration::from_secs(if run.mode == Mode::Dev { 2 } else { 30 }));
                    }
                });
                self.raise(&a.id, alerts);
            }
            Err(CoordError::Refused(d)) if d.contains("no mined output pays exactly") => {
                self.later(&a.id, run, 2, 60, Some(format!("waiting for a payment of exactly {} to be mined", amount_words(a))));
            }
            Err(CoordError::Refused(d)) if d.contains("outputs pay the exact amount") => {
                self.update(&a.id, |x| {
                    x.alert(Alert::error(
                        "Two or more payments match this agreement exactly; the coordinator will not choose between them.",
                    ));
                    x.set(Stage::Failed, "two or more payments match this agreement exactly");
                });
                self.notice(Level::Error, &format!("Agreement {}: two or more payments match it exactly.", a.short_id()));
            }
            Err(e) => self.later(&a.id, run, 2, 60, Some(format!("looking for the payment again soon ({})", e.text()))),
        }
    }

    /// Count confirmations on the pilot's own daemon; at K, attest.
    fn confirming_step(&self, run: &Run, a: &Agr) {
        if a.output_index.is_none() || !a.candidate_posted {
            return self.find_candidate(run, a);
        }
        let Some(txid) = Self::txid_bytes(a) else { return self.find_candidate(run, a) };
        let state = tx_state(&mut *run.reads.lock().unwrap_or_else(|e| e.into_inner()), &txid);
        match state {
            Ok(TxState::Mined { confirmations, .. }) => {
                let deep = confirmations >= u64::from(a.k);
                self.update(&a.id, |x| {
                    x.confirmations = confirmations;
                    if deep {
                        x.set(Stage::Attesting, format!("{confirmations} confirmations; asking the observers to sign"));
                    } else {
                        x.detail = format!("{confirmations} of {} confirmations", x.k);
                        x.next_try = Some(Instant::now() + Duration::from_secs(if run.mode == Mode::Dev { 1 } else { 20 }));
                    }
                });
                if deep {
                    if let Some(a) = self.agreement(&a.id) {
                        self.attest_step(run, &a);
                    }
                }
            }
            Ok(other) => self.left_its_block(run, a, other),
            Err(e) => self.later(&a.id, run, 2, 30, Some(format!("can't read the chain right now ({e})"))),
        }
    }

    /// The payment is no longer mined: a reorg moved it.
    fn left_its_block(&self, run: &Run, a: &Agr, now: TxState) {
        let (stage, detail) = match now {
            TxState::InPool => (Stage::InPool, "the payment went back to the pool (a reorg); waiting for a block"),
            _ => (Stage::WaitingPayment, "the payment is no longer on the chain (a reorg); waiting for it"),
        };
        self.update(&a.id, |x| {
            x.alert(Alert::warning("The payment left its block (a reorg); the observers will check the new one."));
            x.confirmations = 0;
            x.set(stage, detail);
        });
        self.notice(Level::Warning, &format!("Agreement {}: the payment left its block (a reorg).", a.short_id()));
        let _ = run;
    }

    fn attest_step(&self, run: &Run, a: &Agr) {
        if let Some(txid) = Self::txid_bytes(a) {
            if let Ok(TxState::Mined { confirmations, .. }) = tx_state(&mut *run.reads.lock().unwrap_or_else(|e| e.into_inner()), &txid) {
                self.update(&a.id, |x| x.confirmations = confirmations);
            }
        }
        // D12: the coordinator asks in parallel with a 60 s (120 s) timeout
        // per request, and may post the candidate first.
        let out = run.coordinator.run(&run.lane, "attest", &["--agreement", &a.id, "--wait", "0"], attest_timeout(run.mode));
        let report = match out.map_err(|e| e).and_then(|v| attest_report(&v).map_err(CoordError::Failed)) {
            Ok(r) => r,
            Err(CoordError::Refused(d)) if d.contains("no candidate yet") => {
                return self.update(&a.id, |x| {
                    x.candidate_posted = false;
                    x.set(Stage::Confirming, "posting the payment to the observers again");
                })
            }
            Err(CoordError::Refused(d)) if d.contains("nettype") || d.contains("another chain") => {
                self.update(&a.id, |x| {
                    x.alert(Alert::error(format!("The coordinator's node is misconfigured: {d}")));
                    x.set(Stage::Failed, "the coordinator's node is on another network or chain");
                });
                return;
            }
            Err(e) => return self.later(&a.id, run, 2, 60, Some(format!("asking the observers again soon ({})", e.text()))),
        };
        let mut alerts = Vec::new();
        let mut attested = false;
        match &report {
            AttestReport::Attested { replies } => {
                self.update(&a.id, |x| alerts = x.apply_replies(replies, Context::Attest));
                attested = true;
            }
            AttestReport::Pending { not_deep, signatures, replies } => {
                let no_candidate = replies.iter().any(|(id, r)| r == "rejected NoCandidate" && !a.outside(id));
                let running = running_ids(run);
                let busy = self.busy_checking(&a.taken_by());
                self.update(&a.id, |x| {
                    alerts = x.apply_replies(replies, Context::Attest);
                    let taken = x.taken_by();
                    let n_running = taken.iter().filter(|id| running.contains(*id)).count();
                    x.detail = if *not_deep {
                        "waiting for K confirmations on the coordinator's node".into()
                    } else if n_running < usize::from(THRESHOLD) {
                        format!("waiting: only {n_running} observers run")
                    } else {
                        pending_detail(*signatures, &busy)
                    };
                    if no_candidate {
                        x.candidate_posted = false;
                    }
                    x.next_try = Some(Instant::now() + Duration::from_secs(if run.mode == Mode::Dev { 1 } else { 30 }));
                });
            }
            AttestReport::Failed { replies } => {
                self.update(&a.id, |x| {
                    alerts = x.apply_replies(replies, Context::Attest);
                    x.alert(Alert::error("Fewer than three observers can still sign this payment."));
                    x.set(Stage::Failed, "too few observers can still sign this payment");
                });
                self.notice(Level::Error, &format!("Agreement {}: too few observers can still sign it.", a.short_id()));
            }
        }
        self.raise(&a.id, alerts);
        let equivocation: Vec<String> = match &report {
            AttestReport::Attested { replies } | AttestReport::Pending { replies, .. } | AttestReport::Failed { replies } => {
                replies.iter().filter(|(_, r)| is_equivocation(r)).map(|(o, _)| o.clone()).collect()
            }
        };
        self.lez_marks_from(&a.id, &[], &equivocation);
        // K2 (I1): attested as soon as the package passes the pilot's own
        // check; `show` (every observer's view) comes after, so a busy
        // observer that did not sign never holds up "attested".
        if attested {
            self.finish_attested(run, &a.id);
        }
        self.show(run, &a.id);
    }

    /// The coordinator wrote a package: re-check it here before reporting.
    fn finish_attested(&self, run: &Run, id: &str) {
        let checked = CoordRecord::read(&run.md, id).map_err(|_| "the coordinator's record cannot be read".to_string()).and_then(|rec| {
            agreement::recheck_package(&run.md, id, &run.registry, &rec.agreement).unwrap_or(Err("no package was written".into()))
        });
        match checked {
            Ok(p) => {
                let approvals = p.approvals;
                self.update(id, |x| {
                    x.package = Some(p);
                    let d = attested_detail(x.package.as_ref());
                    x.set(Stage::Attested, d);
                    x.last_watch = Some(Instant::now());
                });
                crate::diag!("agreement {}: attested, {approvals} approvals pre-checked", &id[..8]);
                self.notice(
                    Level::Info,
                    &format!("Agreement {}: attested, and the package passed the pilot's own check ({approvals} approvals).", &id[..8]),
                );
            }
            Err(e) => {
                let hash = agreement::package_hash(&run.md, id);
                self.update(id, |x| {
                    x.package = hash.map(|h| crate::state::Package { statement_hash: h, approvals: 0, verified: false, observers: vec![] });
                    x.alert(Alert::error(format!("The package failed the pilot's own re-check: {e}")));
                    x.set(Stage::Failed, "the package failed the pilot's own re-check");
                });
                self.notice(Level::Error, &format!("Agreement {}: the package failed the pilot's own re-check: {e}", &id[..8]));
            }
        }
    }

    /// `show`: each observer's view of the agreement (and its reorg mark).
    fn show(&self, run: &Run, id: &str) {
        // K2 (I1): an observer whose last health said busy is not asked, so
        // `show` never queues behind its work (nor holds the lane for it).
        let busy: Vec<String> = self.model.lock().unwrap_or_else(|e| e.into_inner()).observers.iter().filter(|o| o.busy.is_some()).map(|o| o.id.clone()).collect();
        let mut args = vec!["--agreement", id];
        for o in &busy {
            args.extend(["--skip", o.as_str()]);
        }
        if let Ok(v) = run.coordinator.run(&run.lane, "show", &args, timeout(run.mode, 120, 1800)) {
            let views = coordinator::show_views(&v);
            let mut alerts = Vec::new();
            self.update(id, |x| alerts = x.apply_show(&views));
            self.raise(id, alerts);
            let suspect: Vec<String> = views.iter().filter(|(_, v)| v.suspect).map(|(o, _)| o.clone()).collect();
            let equivocation: Vec<String> =
                views.iter().filter(|(_, v)| v.reply.as_deref().is_some_and(is_equivocation)).map(|(o, _)| o.clone()).collect();
            self.lez_marks_from(id, &suspect, &equivocation);
        }
    }

    /// An attested agreement: ask the observers now and then, so a reorg
    /// after signing (SUSPECT_REORG) shows while the app runs.
    fn watch_step(&self, run: &Run, a: &Agr) {
        let every = Duration::from_secs(if run.mode == Mode::Dev { 30 } else { 300 });
        if a.last_watch.is_some_and(|t| t.elapsed() < every) {
            return;
        }
        // K2 (0.2.1): while a LEZ publish or consume of it runs, its gate
        // reads every observer's view (suspect, equivocation) itself; a
        // `show` beside it would queue before the gate's read on a slow
        // observer (a signed agreement's read rechecks the deposit: several
        // daemon calls) and push it past the gate's timeout. Asked after.
        if a.lez_publish.running || a.lez_consume.running {
            return;
        }
        self.update(&a.id, |x| x.last_watch = Some(Instant::now()));
        self.show(run, &a.id);
    }

    /// Close the agreement at the observers that took it (design D3; all
    /// five for a 0.2.0 record), asked at once; a 404 counts, as in 0.2.0.
    /// Another observer that runs is asked too, in case it kept a late
    /// bootstrap, but is not waited for.
    fn close_step(&self, run: &Run, a: &Agr) {
        let mut closed = a.closed_by.clone();
        let timeout = Duration::from_secs(if run.mode == Mode::Dev { 30 } else { 120 });
        let taken = a.taken_by();
        let running = running_ids(run);
        let ask: Vec<&crate::observer_api::ObserverApi> =
            run.apis.iter().filter(|api| !closed.contains(&api.id) && (taken.contains(&api.id) || running.contains(&api.id))).collect();
        let answers: Vec<(String, bool)> = thread::scope(|sc| {
            let jobs: Vec<_> = ask
                .iter()
                .map(|api| {
                    let id = api.id.clone();
                    let stopping = run.stopping();
                    (id, sc.spawn(move || !stopping && matches!(api.close(&a.id, timeout), Ok(ans) if ans.status == 200 || ans.status == 404)))
                })
                .collect();
            // 404: the observer never had it; nothing to delete there.
            jobs.into_iter().map(|(id, j)| (id, j.join().unwrap_or(false))).collect()
        });
        closed.extend(answers.into_iter().filter(|(_, ok)| *ok).map(|(id, _)| id));
        let (done, detail) = close_outcome(&taken, &closed, &running);
        let replies: Vec<(String, String)> = closed.iter().map(|id| (id.clone(), "closed".to_string())).collect();
        self.update(&a.id, |x| {
            x.closed_by = closed;
            x.apply_replies(&replies, Context::Close);
            if done {
                x.closing = false;
                x.set(Stage::Closed, detail.clone());
            } else {
                x.detail = scrub(&detail);
                x.next_try = Some(Instant::now() + Duration::from_secs(if run.mode == Mode::Dev { 3 } else { 30 }));
            }
        });
        if done {
            let at = match taken.len() {
                OBSERVERS => "all five observers".to_string(),
                n => format!("the {n} observers that took it"),
            };
            self.notice(Level::Info, &format!("Agreement {} is closed at {at}.", a.short_id()));
        }
    }

    /// The observers whose health says they are busy checking a payment
    /// (attest or candidate), among `ids` (design 3.6).
    fn busy_checking(&self, ids: &std::collections::BTreeSet<String>) -> Vec<String> {
        let m = self.model.lock().unwrap_or_else(|e| e.into_inner());
        m.observers
            .iter()
            .filter(|o| ids.contains(&o.id) && o.busy.as_ref().is_some_and(|b| b.what == "attest" || b.what == "candidate"))
            .map(|o| o.id.clone())
            .collect()
    }

    /// Design D4: the user trusted the new certificate of the stagenet node
    /// `node` (an ok `accept_node_pin`). While a stack of `mode` runs, the
    /// node alone is checked again (no other question is forgotten, R1-M2),
    /// `setup.json` records it, and each waiting observer whose two nodes
    /// now pass gets its `observer.json` and starts. The coordinator's and
    /// funder's nodes stay as chosen (D2). Not running: the next start
    /// uses the answer.
    pub fn join(&self, node: &str) {
        self.send(Job::Join(Mode::Stagenet, node.to_string()));
    }

    fn join_work(&self, mode: Mode, node: &str) {
        let Some(run) = self.current_run() else { return };
        if run.mode != mode || run.stopping() {
            return;
        }
        let current = run.plan.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if !current.check.wait.contains_key(node) {
            return;
        }
        let joined = (|| -> Result<Vec<usize>, String> {
            let mut setup = Setup::load(&run.md)?.ok_or("the mode has no setup")?;
            let (plan, joining) = stack::join_check(&self.layout, &run.md, &mut setup, &current, &[node])?;
            *run.plan.lock().unwrap_or_else(|e| e.into_inner()) = plan.clone();
            let nodes = plan.nodes_json();
            let running = running_ids(&run);
            self.with_model(|m| {
                m.nodes = nodes;
                for (i, o) in m.observers.iter_mut().enumerate() {
                    let id = o.id.clone();
                    let waits = plan.waiting_for(i + 1);
                    if joining.contains(&(i + 1)) {
                        *o = ObserverHealth {
                            health: "starting".into(),
                            friendly: wording::health_words("starting"),
                            ..ObserverHealth::stopped(&id, cross_check_of(mode, i))
                        };
                    } else if !running.contains(&id) {
                        *o = if waits.is_empty() {
                            ObserverHealth::stopped(&id, cross_check_of(mode, i))
                        } else {
                            ObserverHealth::waiting(&id, cross_check_of(mode, i), waits)
                        };
                    }
                }
            });
            let mut started = Vec::new();
            for i in &joining {
                if run.stopping() {
                    break;
                }
                let r = stack::write_observer_config(&self.layout, &run.md, &setup, &plan, *i).and_then(|_| stack::start_observer_in(&run, *i));
                match r {
                    Ok(()) => started.push(*i),
                    Err(e) if !run.stopping() => self.notice(Level::Error, &format!("observer-{i} did not start: {e}")),
                    Err(_) => {}
                }
            }
            Ok(started)
        })();
        match joined {
            Ok(started) if !started.is_empty() => {
                let names: Vec<String> = started.iter().map(|i| format!("observer-{i}")).collect();
                let n = run.observers.lock().unwrap_or_else(|e| e.into_inner()).iter().filter(|o| o.is_some()).count();
                self.notice(
                    Level::Info,
                    &format!(
                        "{} started with the new certificate of {node}; the {} stack runs with {n} of {OBSERVERS} observers.",
                        crate::pins::and_list(&names),
                        mode.name()
                    ),
                );
                self.with_model(|m| {
                    if m.phase == Phase::Running {
                        m.detail = running_detail_of(mode, n);
                    }
                });
                run.health_now.store(true, Ordering::SeqCst);
                run.wake();
            }
            Ok(_) => {}
            Err(e) if !run.stopping() => self.notice(Level::Error, &format!("The observers waiting for {node} did not start: {e}")),
            Err(_) => {}
        }
    }
}

// ----- LEZ: publish, consume, status, setup and the pause (`APP` 2 and 4; P08) -------

/// What brings a relayer step, or a pause, back to its lane. Not persisted:
/// after a restart an open step is read by `status` and the operator asks
/// again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pending {
    /// Exit 3, an `error` with tries left, a busy lock: the same command at
    /// the next LEZ block, gated unless it only follows a logged hash.
    Rerun,
    /// `dropped` with resends left: sent again at the next block, gated.
    Resend,
    /// Exit 1 `unknown`: again once a poll finds the sequencer `ok`.
    WhenSequencerOk,
}

/// What started the reorg and equivocation rule (`APP` 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkCause {
    SuspectReorg,
    Equivocation,
    /// A publish ended `AlreadyPublished`.
    AlreadyPublished,
}

/// The in-process LEZ reads (`APP` 2). They need no key; each is bracketed
/// by the identity check of `LEZ` 8.1.
pub trait LezReads: Send + Sync {
    /// The pilot's own identity check.
    fn identity(&self) -> Sequencer;
    /// The identity check and the height; the height only when the bracket
    /// held.
    fn height(&self) -> (Sequencer, Option<u64>);
    /// `APP`, `CFG`, `SET` (of `set_id`) and the relayer's balance. `Err`
    /// is the sequencer's state when the bracket failed (the read is
    /// discarded).
    fn deployment(&self, set_id: Option<&str>) -> Result<DeploymentRead, Sequencer>;
}

/// One bracketed read of the deployment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeploymentRead {
    pub height: Option<u64>,
    pub zone_id: Option<String>,
    pub block_interval: Option<String>,
    pub attest_program: Option<String>,
    pub consumer_program: Option<String>,
    pub admin_account: Option<String>,
    pub relayer_account: Option<String>,
    pub relayer_balance: Option<u128>,
    /// `APP`: paused, and the allowed set ids; `None` when unreadable.
    pub app: Option<(bool, Vec<String>)>,
    /// `CFG`; `Some(None)` when there is no `CFG` record.
    pub cfg: Option<Option<CfgRead>>,
    /// `SET` exists for the mode's set.
    pub set_registered: Option<bool>,
}

/// The client's state as `lez.sequencer`, an `unknown` one with its kind
/// (0.2.1 design D18; `unreadable` if the client gave none).
fn sequencer_of(s: &xmr_lez_client::identity::SequencerState) -> Sequencer {
    match s.label() {
        "ok" => Sequencer::Ok,
        "down" => Sequencer::Down,
        _ => Sequencer::Unknown(s.unknown_kind().unwrap_or(UnknownKind::Unreadable)),
    }
}

/// The real reads: `xmr-lez-client` on the deployment's folder.
#[derive(Debug, Clone)]
pub struct ClientReads {
    pub dep_dir: PathBuf,
}

impl LezReads for ClientReads {
    fn identity(&self) -> Sequencer {
        match xmr_lez_client::connect::connect(&self.dep_dir) {
            Ok(c) => sequencer_of(&c.sequencer),
            // No deployment file yet: nothing runs that could be checked.
            Err(_) => Sequencer::Down,
        }
    }

    fn height(&self) -> (Sequencer, Option<u64>) {
        let Ok(c) = xmr_lez_client::connect::connect(&self.dep_dir) else { return (Sequencer::Down, None) };
        if !c.is_ok() {
            return (sequencer_of(&c.sequencer), None);
        }
        let h = c.rpc.get_last_block_id().ok();
        match c.recheck() {
            Ok(()) => (Sequencer::Ok, h),
            Err(_) => (Sequencer::Unknown(UnknownKind::Unreadable), None),
        }
    }

    fn deployment(&self, set_id: Option<&str>) -> Result<DeploymentRead, Sequencer> {
        use xmr_lez_client::wire::ids;
        let c = xmr_lez_client::connect::connect(&self.dep_dir).map_err(|_| Sequencer::Down)?;
        if !c.is_ok() {
            return Err(sequencer_of(&c.sequencer));
        }
        let d = &c.deployment;
        let mut r = DeploymentRead {
            zone_id: d.zone_id.clone(),
            block_interval: Some(d.block_interval.clone()),
            attest_program: d.attest.as_ref().map(|p| p.header_account.clone()),
            consumer_program: d.consumer.as_ref().map(|p| p.header_account.clone()),
            admin_account: Some(d.admin.account_id.clone()),
            relayer_account: Some(d.relayer.account_id.clone()),
            ..DeploymentRead::default()
        };
        r.height = c.rpc.get_last_block_id().ok();
        r.relayer_balance = d.relayer.id().and_then(|id| c.rpc.get_account_balance(&id).ok());
        if let Some(reader) = c.reader() {
            r.app = match reader.app(lez::APP_ID) {
                Ok(Some(a)) => Some((a.paused, a.sets.iter().map(|s| ids::to_hex(&s.observer_set_id)).collect())),
                Ok(None) => Some((false, Vec::new())),
                Err(_) => None,
            };
            r.cfg = match reader.cfg(lez::APP_ID) {
                Ok(Some(k)) => Some(Some(CfgRead {
                    allowed_sets: k.allowed_sets.iter().map(|s| ids::to_hex(s)).collect(),
                    min_threshold: k.min_threshold,
                    max_amount: k.max_amount_atomic,
                    paused: k.paused,
                })),
                Ok(None) => Some(None),
                Err(_) => None,
            };
            if let Some(s) = set_id.and_then(|s| hex::decode32(s).ok()) {
                r.set_registered = reader.set(&s).ok().map(|x| x.is_some());
            }
        }
        // The bracket: the same pid must still pass, or the read is dropped.
        c.recheck().map_err(|_| Sequencer::Unknown(UnknownKind::Unreadable))?;
        Ok(r)
    }
}

/// Copies a deployment read into `lez`, for the mode's set `set_id`.
pub fn apply_deployment_read(v: &mut LezView, r: &DeploymentRead, set_id: Option<&str>) {
    if r.height.is_some() {
        v.height = r.height;
    }
    v.zone_id = r.zone_id.clone();
    v.block_interval = r.block_interval.clone();
    v.attest_program = r.attest_program.clone();
    v.consumer_program = r.consumer_program.clone();
    v.admin_account = r.admin_account.clone();
    v.relayer_account = r.relayer_account.clone();
    if r.relayer_balance.is_some() {
        v.relayer_balance = r.relayer_balance;
    }
    v.set.observer_set_id = set_id.map(str::to_owned);
    if let Some((paused, sets)) = &r.app {
        v.app_paused = *paused;
        v.set.allowed = set_id.is_some_and(|s| sets.iter().any(|x| x == s));
    }
    match &r.cfg {
        Some(Some(c)) => {
            v.consumer = ConsumerView {
                configured: true,
                paused: c.paused,
                min_threshold: Some(c.min_threshold),
                max_amount_atomic: Some(c.max_amount),
            };
            v.set.in_consumer = set_id.is_some_and(|s| c.allowed_sets.iter().any(|x| x == s));
        }
        Some(None) => {
            v.consumer = ConsumerView::default();
            v.set.in_consumer = false;
        }
        None => {}
    }
    if let Some(reg) = r.set_registered {
        v.set.registered = reg;
    }
}

/// `lez.setup` once nothing runs: dev is done when every step is recorded,
/// stagenet when the set is registered, allowed and in the consumer.
fn setup_phase_from(v: &mut LezView, p: &SetupProgress, mode: Mode) {
    // An older chain's record may list every step (D17): it stays older.
    if matches!(v.setup.phase, SetupPhase::Running | SetupPhase::OlderVersion) {
        return;
    }
    let done = match mode {
        Mode::Dev => SetupStep::ALL.iter().all(|s| p.has(*s)),
        Mode::Stagenet => v.set.registered && v.set.allowed && v.set.in_consumer,
    };
    if done && v.setup.phase != SetupPhase::Done {
        v.setup = LezSetupView { phase: SetupPhase::Done, step: None, code_name: None, detail: String::new() };
    }
}

/// The observer's node on stagenet (its main node), for the pause alert.
fn node_of(mode: Mode, observer: &str) -> Option<&'static str> {
    if mode != Mode::Stagenet {
        return None;
    }
    let i: usize = observer.strip_prefix("observer-")?.parse().ok()?;
    crate::layout::ASSIGN.get(i.checked_sub(1)?).map(|x| x.0)
}

fn op_word(op: RelayOp) -> &'static str {
    match op {
        RelayOp::Publish => "publish",
        RelayOp::Consume => "consume",
    }
}

fn op_key(op: RelayOp) -> u8 {
    match op {
        RelayOp::Publish => 0,
        RelayOp::Consume => 1,
    }
}

fn op_of(k: u8) -> RelayOp {
    if k == 0 {
        RelayOp::Publish
    } else {
        RelayOp::Consume
    }
}

/// `lez_publish` and `lez_consume` at acceptance (`APP` 4); the gate checks
/// again at execution.
pub fn request_check(a: &Agr, op: RelayOp, lez: &LezView) -> Result<(), String> {
    if a.marks.any() {
        return Err(Refused::Marked.words().into());
    }
    if matches!(a.stage, Stage::Failed | Stage::Closed) || a.closing {
        return Err("the agreement is failed or closed".into());
    }
    if a.verified_hash().is_none() {
        return Err("the package has not passed the pilot's own check".into());
    }
    if !lez.ready() {
        return Err("LEZ is not ready".into());
    }
    let step = a.lez_step(op);
    if step.running {
        return Err(format!("the {} is already running", op_word(op)));
    }
    if !step.can_send {
        return Err(format!("the {} cannot be sent again ({})", op_word(op), step.shown_as));
    }
    if op == RelayOp::Consume {
        if !matches!(a.lez_publish.stage, LezStage::Published | LezStage::AlreadyPublished) {
            return Err("the package is not published on LEZ yet".into());
        }
        if lez.consumer.paused {
            return Err("consumption is paused on LEZ".into());
        }
    }
    Ok(())
}

/// The views of an agreement of the observers named (the agreement's own,
/// section 17), for the gate.
pub type ObserversFn =
    Arc<dyn Fn(&str, &std::collections::BTreeSet<String>) -> Vec<(String, Result<ObserverView, ObserverMiss>)> + Send + Sync>;

/// How the pilot runs LEZ for the running stack's mode.
pub struct LezCfg {
    pub mode: Mode,
    /// The run's port base (dev setup's sequencer ports).
    pub base: u16,
    /// The deployment's folder: the relayer's `--deployment`, the reads.
    pub dep_dir: PathBuf,
    /// The admin tool's `--root` (dev).
    pub root: Option<PathBuf>,
    /// Packages are `<coordinator>/agreements/ID/attestation.json`.
    pub coordinator_dir: PathBuf,
    /// The folder of `xmr-lez-relayer`.
    pub programs: PathBuf,
    pub relayer_env: ToolEnv,
    /// `<data>/<mode>/secrets/logs`; `None` drops the tools' stderr.
    pub logs: Option<PathBuf>,
    pub admin: AdminRun,
    pub store: Arc<dyn SetupStore>,
    pub reads: Arc<dyn LezReads>,
    pub observers: ObserversFn,
    /// The mode's set S.
    pub set_id: Option<String>,
    /// `status` runs outside the lanes.
    pub status_timeout: Duration,
    /// `APP`, `CFG`, `SET` and the balance (30 s); depths (a minute).
    pub deployment_every: Duration,
    pub depth_every: Duration,
}

impl LezCfg {
    fn relayer_command(&self, args: Vec<OsString>, timeout: Duration) -> ToolCommand {
        let c = ToolCommand::new(Tool::Relayer, &self.programs, args, self.relayer_env.clone(), timeout);
        match &self.logs {
            Some(l) => c.stderr_to(l.join("xmr-lez-relayer.log")),
            None => c,
        }
    }

    /// `xmr-lez-relayer publish` or `consume` for agreement `id`.
    pub fn relayer_job(&self, id: &str, op: RelayOp, run: RunKind) -> LaneJob {
        let package = self.coordinator_dir.join("agreements").join(id).join("attestation.json");
        let args = match op {
            RelayOp::Publish => lez::relayer_publish_args(&self.dep_dir, &package, self.mode),
            RelayOp::Consume => lez::relayer_consume_args(&self.dep_dir, &package, self.mode),
        };
        LaneJob {
            kind: JobKind::Relayer { agreement_id: id.to_owned(), op, run },
            command: self.relayer_command(args, lez::tool_timeout(self.mode)),
        }
    }

    /// A recorded pause tried again in this run (exit 3, `unknown`,
    /// `error`); never a new request.
    pub fn pause_retry_job(&self, id: &str, why: PauseWhy) -> LaneJob {
        let args = lez::admin_consumer_pause_args(self.mode.name(), self.root.as_deref(), why, id);
        LaneJob {
            kind: JobKind::ConsumerPause { agreement_id: id.to_owned(), why },
            command: self.admin.command(args, lez::tool_timeout(self.mode)),
        }
    }
}

#[derive(Default)]
struct Sched {
    /// Relayer steps waiting to run again, by (agreement, op).
    pending: BTreeMap<(String, u8), Pending>,
    /// Exit-1 `error` tries of the current request.
    tries: BTreeMap<(String, u8), u32>,
    /// Pauses waiting to run again, and their `error` tries.
    pause_pending: BTreeMap<String, (PauseWhy, Pending)>,
    pause_tries: BTreeMap<String, u32>,
    last_height: Option<u64>,
    next_deployment: Option<Instant>,
    next_depth: Option<Instant>,
    /// The running tool's group, per lane.
    pgids: [Option<i32>; 2],
}

/// LEZ for one running stack: the two lanes and their workers, and what
/// waits for the next block.
pub struct LezCtl {
    pub cfg: Arc<LezCfg>,
    pub lanes: Arc<LaneSet>,
    workers: Mutex<Option<Workers>>,
    sched: Mutex<Sched>,
    /// The lane events, when the caller applies them itself (tests).
    events: Mutex<Option<mpsc::Receiver<LaneEvent>>>,
    stopping: AtomicBool,
}

/// fix-pilot (review-pilot M1): a rerun only follows a logged hash when the
/// relayer will too. The relayer decides on its own `tx-log.jsonl` (R9, K6):
/// its latest entry for (op, agreement) must be `submitted` or `included`
/// with the step's tx. Otherwise (a `dropped` logged before a kill or an
/// exit-1 `error`) the rerun may send, so it passes the gate.
fn log_follows(dep_dir: &std::path::Path, agreement_id: &str, op: RelayOp, tx: Option<&str>) -> bool {
    let name = match op {
        RelayOp::Publish => "Publish",
        RelayOp::Consume => "Consume",
    };
    match xmr_lez_client::files::TxLog::in_dir(dep_dir).pending(name, Some(agreement_id)) {
        Ok(Some(e)) => tx.is_some() && e.tx.as_deref() == tx,
        _ => false,
    }
}

/// A mark whose pause request could not be recorded (L6): nothing was sent.
const PAUSE_NOT_RECORDED: &str =
    "the pause could not be recorded, so nothing was sent; pause consumption on LEZ by hand (xmr-lez-admin consumer-pause)";

/// What the lanes ask the engine.
struct LezHost {
    cfg: Arc<LezCfg>,
    pilot: Weak<Pilot>,
}

impl LaneHost for LezHost {
    /// N1 (section 17): the agreement's `observers_in`; all five for a
    /// 0.2.0 record, or an agreement the pilot does not hold.
    fn gate_observers(&self, agreement_id: &str) -> std::collections::BTreeSet<String> {
        match self.pilot.upgrade().and_then(|p| p.agreement(agreement_id)) {
            Some(a) => a.gate_set(),
            None => crate::state::observer_ids().into_iter().collect(),
        }
    }

    fn observers(&self, agreement_id: &str, only: &std::collections::BTreeSet<String>) -> Vec<(String, Result<ObserverView, ObserverMiss>)> {
        (self.cfg.observers)(agreement_id, only)
    }

    fn cfg_paused(&self) -> Option<bool> {
        self.cfg.reads.deployment(None).ok()?.cfg?.map(|c| c.paused)
    }

    fn follows_logged_hash(&self, agreement_id: &str, op: RelayOp) -> bool {
        let Some(a) = self.pilot.upgrade().and_then(|p| p.agreement(agreement_id)) else { return false };
        lanes::follows_logged_hash(a.lez_step(op)) && log_follows(&self.cfg.dep_dir, agreement_id, op, a.lez_step(op).tx.as_deref())
    }

    fn before_spawn(&self, kind: &JobKind) {
        if let JobKind::ConsumerPause { agreement_id, .. } = kind {
            if let Err(e) = lez_setup::mark_pause_sent(self.cfg.store.as_ref(), agreement_id) {
                crate::diag!("the pause could not be recorded as sent: {e}");
            }
        }
    }

    fn pause_job(&self, agreement_id: &str, why: PauseWhy) -> Option<LaneJob> {
        lez_setup::pause_job(
            self.cfg.store.as_ref(),
            &self.cfg.admin,
            self.cfg.mode,
            self.cfg.root.as_deref(),
            agreement_id,
            why,
            None,
            None,
        )
    }
}

impl LezCtl {
    /// Starts the lanes' workers. With `drive_events` the caller applies
    /// the lane events itself ([`LezCtl::next_event`]); otherwise a thread
    /// applies them to `pilot`.
    pub fn start(cfg: LezCfg, pilot: &Arc<Pilot>, runner: Arc<dyn Runner>, drive_events: bool) -> Arc<LezCtl> {
        let cfg = Arc::new(cfg);
        let set = LaneSet::new();
        let (tx, rx) = mpsc::channel();
        let host = Arc::new(LezHost { cfg: cfg.clone(), pilot: Arc::downgrade(pilot) });
        let workers = lanes::start_workers(set.clone(), host, runner, tx);
        let ctl = Arc::new(LezCtl {
            cfg,
            lanes: set,
            workers: Mutex::new(Some(workers)),
            sched: Mutex::new(Sched::default()),
            events: Mutex::new(None),
            stopping: AtomicBool::new(false),
        });
        if drive_events {
            *ctl.events.lock().unwrap_or_else(|e| e.into_inner()) = Some(rx);
        } else {
            let (p, c) = (Arc::downgrade(pilot), Arc::downgrade(&ctl));
            let spawned = thread::Builder::new().name("lez-events".into()).spawn(move || {
                for ev in rx {
                    match (p.upgrade(), c.upgrade()) {
                        (Some(p), Some(c)) => p.lez_event(&c, ev),
                        _ => {
                            if let LaneEvent::Started { pgid, .. } = ev {
                                crate::procs::killpg(pgid, libc::SIGKILL);
                            }
                        }
                    }
                }
            });
            if spawned.is_err() {
                crate::diag!("the LEZ event thread did not start");
            }
        }
        ctl
    }

    fn sched(&self) -> std::sync::MutexGuard<'_, Sched> {
        self.sched.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The next lane event, when the caller applies them (tests).
    pub fn next_event(&self, timeout: Duration) -> Option<LaneEvent> {
        self.events.lock().unwrap_or_else(|e| e.into_inner()).as_ref()?.recv_timeout(timeout).ok()
    }

    /// What waits for the next block (tests and state).
    pub fn pending(&self, id: &str, op: RelayOp) -> Option<Pending> {
        self.sched().pending.get(&(id.to_owned(), op_key(op))).copied()
    }

    /// Stops the lanes: nothing new starts and the running tools' groups get
    /// SIGKILL (their sends resume from `tx-log.jsonl`). The workers are
    /// reaped off this thread, because a gate may still be asking the
    /// observers; a tool whose start is reported after this is killed.
    pub fn stop(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        self.lanes.shutdown();
        if let Some(w) = self.workers.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = thread::Builder::new().name("lez-stop".into()).spawn(move || w.stop());
        }
    }
}

/// [`SetupHost`] for the engine: file readbacks plus the bracketed reads,
/// the real sequencer probe, and `lez.setup` in state.
struct EngineSetupHost {
    pilot: Arc<Pilot>,
    ctl: Arc<LezCtl>,
    probe: StandaloneProbe,
    dep_dir: PathBuf,
    secrets: PathBuf,
}

impl SetupHost for EngineSetupHost {
    fn readback(&self, _mode: Mode, set_id: &str) -> Readback {
        let (init, built, deployed) = lez_setup::file_readback(&self.dep_dir, &self.secrets);
        let mut rb = Readback { init, built, deployed, ..Readback::default() };
        if init == InitState::Complete {
            if let Ok(r) = self.ctl.cfg.reads.deployment(Some(set_id)) {
                rb.set_registered = r.set_registered;
                rb.app_sets = r.app.map(|(_, s)| s);
                rb.cfg = r.cfg;
            }
        }
        rb
    }

    fn stop_sequencer(&self, home: &std::path::Path) -> Result<(), String> {
        self.probe.stop(home)
    }

    fn vouched(&self, home: &std::path::Path) -> Option<u32> {
        StandaloneProbe::vouched(home)
    }

    fn listener(&self, port: u16) -> Option<Option<u32>> {
        StandaloneProbe::listener(port)
    }

    fn wait_block(&self) {
        thread::sleep(lez::block_interval(self.ctl.cfg.mode));
    }

    fn running(&self, step: SetupStep) {
        self.pilot.with_model(|m| {
            m.lez.setup = LezSetupView { phase: SetupPhase::Running, step: Some(step), code_name: None, detail: String::new() }
        });
    }

    // fix-pilot (review-pilot H2): the admin commands of setup are the
    // run's LEZ CLIs, killed by the stop and named in `children`.
    fn register_cli(&self, pgid: u32) -> bool {
        !self.ctl.stopping.load(Ordering::SeqCst) && self.pilot.current_run().is_some_and(|r| r.register_lez_cli(pgid).is_ok())
    }

    fn unregister_cli(&self, pgid: u32) {
        if let Some(r) = self.pilot.current_run() {
            r.unregister_lez_cli(pgid);
        }
    }

    fn stopping(&self) -> bool {
        self.ctl.stopping.load(Ordering::SeqCst) || self.pilot.current_run().is_none_or(|r| r.stopping())
    }
}

/// The gate's wait for each observer's `GET /v1/agreements/{id}`, which
/// reruns its recheck (P04: about 35 s).
pub const GATE_TIMEOUT: Duration = Duration::from_secs(35);

/// The gate's wait in a run (K2 of 0.2.1): one request the observer may
/// still be running (D12's per-request bound: since D11 a slow observer
/// finishes its attest after the agreement is attested), then the read
/// itself ([`GATE_TIMEOUT`]). With 35 s alone, a publish right after
/// "attested" was held by the slow observer's own attest (RP r2, r3). The
/// rule is unchanged: all five answer, none marks it.
pub fn gate_timeout(mode: Mode) -> Duration {
    let request: u64 = stack::observer_timeout_seconds(mode).parse().unwrap_or(120);
    GATE_TIMEOUT + Duration::from_secs(request)
}

impl Pilot {
    fn lez_ctl(&self) -> Result<Arc<LezCtl>, String> {
        self.lez.lock().unwrap_or_else(|e| e.into_inner()).clone().ok_or_else(|| "the stack is not running; start it first".to_string())
    }

    /// Installs or removes the running stack's LEZ controller.
    pub fn set_lez_ctl(&self, ctl: Option<Arc<LezCtl>>) {
        *self.lez.lock().unwrap_or_else(|e| e.into_inner()) = ctl;
    }

    /// The commands protocol 2 added (`APP` 4).
    pub fn handle_added(self: &Arc<Self>, c: &AddedCommand) -> Result<Value, String> {
        if let Some(b) = self.model.lock().unwrap_or_else(|e| e.into_inner()).blocked.clone() {
            return Err(b);
        }
        match c {
            AddedCommand::LezPublish { agreement_id } => self.lez_request(agreement_id, RelayOp::Publish),
            AddedCommand::LezConsume { agreement_id } => self.lez_request(agreement_id, RelayOp::Consume),
            AddedCommand::LezStatus { agreement_id } => self.lez_status(agreement_id.as_deref()),
            AddedCommand::LezSetup => self.lez_setup(),
            AddedCommand::ResetDev => self.reset_dev(),
            AddedCommand::FunderDetails => self.funder_details(),
        }
    }

    /// Any command of protocol 2: the engine's own, or an added one.
    pub fn handle_any(self: &Arc<Self>, req: &AnyRequest) -> Result<Value, String> {
        match &req.command {
            AnyCommand::Engine(c) => self.handle(&Request { id: req.id.clone(), command: c.clone() }),
            AnyCommand::Added(c) => self.handle_added(c),
        }
    }

    /// `lez_publish`, `lez_consume`: checked now, queued on the relayer
    /// lane, and checked again by the gate when it runs.
    fn lez_request(&self, id: &str, op: RelayOp) -> Result<Value, String> {
        let ctl = self.lez_ctl()?;
        if ctl.lanes.is_marked(id) {
            return Err(Refused::Marked.words().into());
        }
        self.with_model(|m| {
            let lez = m.lez.clone();
            let a = m.agreements.get_mut(id).ok_or_else(|| "no such agreement in this mode".to_string())?;
            request_check(a, op, &lez)?;
            let st = a.lez_step_mut(op);
            // The operator's request starts afresh: its resends and tries.
            st.resends = 0;
            st.running = true;
            Ok::<(), String>(())
        })?;
        {
            let mut s = ctl.sched();
            s.tries.remove(&(id.to_owned(), op_key(op)));
            s.pending.remove(&(id.to_owned(), op_key(op)));
        }
        match ctl.lanes.push(ctl.cfg.relayer_job(id, op, RunKind::Operator)) {
            Ok(_) => {
                self.save();
                Ok(json!({}))
            }
            Err(e) => {
                self.update(id, |a| a.lez_step_mut(op).running = false);
                Err(e.words().into())
            }
        }
    }

    /// Queues a rerun or resend (running is set first, so the run's own
    /// end clears it).
    fn lez_push(&self, ctl: &LezCtl, id: &str, op: RelayOp, run: RunKind) {
        let Some(a) = self.agreement(id) else { return };
        if a.lez_step(op).stage.is_success() || a.marks.any() || matches!(a.stage, Stage::Failed | Stage::Closed) {
            return;
        }
        self.update(id, |a| a.lez_step_mut(op).running = true);
        if ctl.lanes.push(ctl.cfg.relayer_job(id, op, run)).is_err() {
            self.update(id, |a| a.lez_step_mut(op).running = false);
        }
    }

    /// `lez_status`: with an id, that agreement's `status` now; without, the
    /// deployment read. The reply is the `lez` object it refreshed.
    fn lez_status(&self, id: Option<&str>) -> Result<Value, String> {
        let ctl = self.lez_ctl()?;
        match id {
            Some(id) => {
                if self.agreement(id).is_none() {
                    return Err("no such agreement in this mode".into());
                }
                let r = self.lez_status_run(&ctl, id);
                self.lez_apply_status(&ctl, id, &r);
                let a = self.agreement(id).ok_or_else(|| "no such agreement in this mode".to_string())?;
                Ok(a.extra().lez.to_json())
            }
            None => {
                let _ = self.lez_read_deployment(&ctl);
                Ok(self.model.lock().unwrap_or_else(|e| e.into_inner()).lez.to_json())
            }
        }
    }

    /// `lez_setup`: runs or resumes the setup of the mode's own LEZ chain
    /// (dev's, and since X02 the install's own stagenet chain; design D3).
    fn lez_setup(self: &Arc<Self>) -> Result<Value, String> {
        let ctl = self.lez_ctl()?;
        self.with_model(|m| {
            if m.lez.setup.phase == SetupPhase::Running {
                return Err("LEZ setup is already running".to_string());
            }
            // D17: an older chain is never set up again in place.
            if m.lez.setup.phase == SetupPhase::OlderVersion {
                return Err(wording::older_chain(m.mode).to_string());
            }
            m.lez.setup = LezSetupView { phase: SetupPhase::Running, step: None, code_name: None, detail: "LEZ setup is starting".into() };
            Ok(())
        })?;
        let me = self.clone();
        // A thread of the run (review-pilot H2): the stop waits for it.
        match self.current_run() {
            Some(run) if !run.stopping() => run.spawn("lez-setup", move || me.lez_setup_work(&ctl)),
            _ => {
                self.with_model(|m| m.lez.setup.phase = SetupPhase::NotStarted);
                return Err("the stack is stopping".into());
            }
        }
        Ok(json!({}))
    }

    fn lez_setup_work(self: &Arc<Self>, ctl: &Arc<LezCtl>) {
        let mode = ctl.cfg.mode;
        let md = self.layout.mode(mode);
        let probe = StandaloneProbe {
            python3: self.layout.programs.python3.clone(),
            lez_standalone: self.layout.programs.lez_standalone.clone(),
            bin_dir: self.layout.programs.lez_bin(mode).to_path_buf(),
            log: ctl.cfg.logs.as_ref().map(|l| l.join("lez_standalone.log")),
        };
        let out = match mode {
            Mode::Dev => {
                let cfg = DevSetup {
                    dev: md.root.clone(),
                    base: ctl.cfg.base,
                    lez_bin: self.layout.programs.lez_bin(Mode::Dev).to_path_buf(),
                    tmp: std::env::temp_dir(),
                };
                let host = EngineSetupHost { pilot: self.clone(), ctl: ctl.clone(), probe, dep_dir: cfg.dep_dir(), secrets: cfg.secrets() };
                lez_setup::run_dev_setup(&cfg, &ctl.cfg.admin, &host, ctl.cfg.store.as_ref())
            }
            Mode::Stagenet => {
                let cfg = StagenetSetup { data: self.layout.data.clone(), observers_file: md.setup_file() };
                let secrets = ctl.cfg.dep_dir.parent().map(|p| p.join("secrets").join("stagenet")).unwrap_or_default();
                let host = EngineSetupHost { pilot: self.clone(), ctl: ctl.clone(), probe, dep_dir: ctl.cfg.dep_dir.clone(), secrets };
                lez_setup::run_stagenet_setup(&cfg, &ctl.cfg.admin, &host, ctl.cfg.store.as_ref())
            }
        };
        self.with_model(|m| {
            m.lez.setup = out.view.clone();
            if out.ledger.is_some() {
                m.lez.set.ledger = out.ledger.clone();
            }
            if let Some(s) = &out.set_id {
                m.lez.set.observer_set_id = Some(s.clone());
            }
        });
        for al in &out.alerts {
            self.notice(al.level, &al.text);
        }
        if mode == Mode::Dev && out.view.phase == SetupPhase::Done {
            // `init` started the dev sequencer: the run owns it (the
            // `children` event, the stop).
            let home = md.root.join("lez").join("secrets").join("dev").join("sequencer");
            if let (Some(run), Some(pid)) = (self.current_run(), stack::vouched_sequencer(&home)) {
                run.set_sequencer(Some(stack::SequencerRun { pid, start_time: crate::procs::start_time(pid), ours: true }));
                self.with_model(|m| {
                    m.lez.started_here = true;
                    m.lez.not_started = None;
                });
            }
        }
        match out.view.phase {
            SetupPhase::Done => self.notice(Level::Info, &format!("LEZ setup is done: {}.", out.view.detail)),
            SetupPhase::Failed => self.notice(Level::Error, &format!("LEZ setup stopped: {}.", out.view.detail)),
            _ => {}
        }
        let _ = self.lez_read_deployment(ctl);
    }

    /// `reset_dev`: dev only, with the stack stopped; the stack worker runs
    /// the sweep, the dev sequencer's stop and the delete.
    fn reset_dev(&self) -> Result<Value, String> {
        let base = crate::layout::base_from_env()?;
        self.with_model(|m| {
            if m.mode != Mode::Dev {
                return Err("reset_dev is for dev mode only".to_string());
            }
            if !matches!(m.phase, Phase::Stopped | Phase::Error) {
                return Err("stop the stack before resetting dev".to_string());
            }
            m.phase = Phase::Stopping;
            m.detail = "Resetting dev…".into();
            Ok(())
        })?;
        self.send(Job::ResetDev(base));
        Ok(json!({}))
    }

    fn reset_dev_work(&self, base: u16) {
        let progress = |s: &str| self.set_phase(Phase::Stopping, s);
        let result = stack::reset_dev(&self.layout, base, &progress);
        let md = self.layout.mode(Mode::Dev);
        let (state_error, (auto_mine, agreements)) = loaded(agreement::reconcile(&md, None));
        self.with_model(|m| {
            m.phase = Phase::Stopped;
            m.detail = STOPPED.into();
            if result.is_ok() && m.mode == Mode::Dev {
                m.agreements = agreements;
                m.auto_mine = auto_mine;
                m.state_error = state_error;
                m.lez = LezView::new(Mode::Dev);
            }
        });
        match result {
            Ok(()) => self.notice(Level::Info, "Dev was reset; the next start sets it up again with new keys."),
            Err(e) => self.notice(Level::Error, &e),
        }
    }

    /// `funder_details`: the funder's own address (with its URI and QR) and
    /// unlocked balance, in the reply alone. Stagenet only, and only for a
    /// standard stagenet address (design D2, RS L4; `payment::funder::details`).
    fn funder_details(&self) -> Result<Value, String> {
        let (mode, unlocked) = {
            let m = self.model.lock().unwrap_or_else(|e| e.into_inner());
            (m.mode, m.funder.as_ref().and_then(|f| f.unlocked_atomic))
        };
        if mode != Mode::Stagenet {
            return Err(payment::funder::STAGENET_ONLY.into());
        }
        let run = self.running_run()?;
        if run.mode != Mode::Stagenet {
            return Err(payment::funder::STAGENET_ONLY.into());
        }
        payment::funder::details(run.mode, run.wallet_address.get().map(String::as_str), unlocked)
    }

    /// One lane event (`lanes::LaneEvent`), applied to the model.
    pub fn lez_event(&self, ctl: &LezCtl, ev: LaneEvent) {
        match ev {
            LaneEvent::Started { lane, pgid, .. } => {
                ctl.sched().pgids[lane_index(lane)] = Some(pgid);
                let registered = match self.current_run() {
                    Some(run) => u32::try_from(pgid).is_ok_and(|g| run.register_lez_cli(g).is_ok()),
                    None => true,
                };
                if !registered || ctl.stopping.load(Ordering::SeqCst) {
                    crate::procs::killpg(pgid, libc::SIGKILL);
                }
            }
            LaneEvent::Finished { lane, kind, result } => {
                if let Some(g) = ctl.sched().pgids[lane_index(lane)].take() {
                    if let (Some(run), Ok(g)) = (self.current_run(), u32::try_from(g)) {
                        run.unregister_lez_cli(g);
                    }
                }
                match kind {
                    JobKind::Relayer { agreement_id, op, .. } => self.lez_finished(ctl, &agreement_id, op, result),
                    JobKind::ConsumerPause { agreement_id, why } => self.pause_finished(ctl, &agreement_id, why, result),
                    JobKind::Admin { .. } => {}
                }
            }
            LaneEvent::Held { kind, reason } => {
                if let JobKind::Relayer { agreement_id, op, run } = kind {
                    // Reruns and resends come back at the next block; the
                    // operator asks again.
                    let back = match run {
                        RunKind::Rerun => Some(Pending::Rerun),
                        RunKind::Resend => Some(Pending::Resend),
                        RunKind::Operator => None,
                    };
                    if let Some(p) = back {
                        ctl.sched().pending.insert((agreement_id.clone(), op_key(op)), p);
                    }
                    self.update(&agreement_id, |a| {
                        a.lez_step_mut(op).running = false;
                        a.detail = scrub(&format!("LEZ {}: {reason}", op_word(op)));
                    });
                }
            }
            LaneEvent::Marked { agreement_id, found, pause_queued } => {
                self.update(&agreement_id, |a| {
                    a.marks.suspect_reorg |= !found.suspect_reorg.is_empty();
                    a.marks.equivocation |= !found.equivocation.is_empty();
                });
                // The gate's pause record names the observer that marked it.
                let first = found.equivocation.first().or(found.suspect_reorg.first()).cloned();
                if let (Some(o), Ok(Some(mut r))) = (first, ctl.cfg.store.pause_record(&agreement_id)) {
                    if r.observer.is_none() {
                        r.node = node_of(ctl.cfg.mode, &o).map(str::to_owned);
                        r.observer = Some(o);
                        let _ = ctl.cfg.store.save_pause_record(&r);
                    }
                }
                self.lez_after_mark(ctl, &agreement_id, &[], pause_queued);
            }
            LaneEvent::Dropped { kind } => {
                if let JobKind::Relayer { agreement_id, op, .. } = kind {
                    ctl.sched().pending.remove(&(agreement_id.clone(), op_key(op)));
                    self.update(&agreement_id, |a| a.lez_step_mut(op).running = false);
                }
            }
        }
    }

    /// A publish or consume ended: apply its reply (`lez::apply_run`) and
    /// schedule what follows.
    fn lez_finished(&self, ctl: &LezCtl, id: &str, op: RelayOp, result: Result<RunResult, String>) {
        let reply = match result {
            Ok(r) => r.reply,
            Err(_) => lez::parse_reply(op.reply_kind(), None, false, ""),
        };
        let key = (id.to_owned(), op_key(op));
        let tries = ctl.sched().tries.get(&key).copied().unwrap_or(0) + 1;
        let mut decision = None;
        let mut new_alerts = Vec::new();
        self.update(id, |a| {
            let hash = a.verified_hash().unwrap_or("").to_owned();
            let d = lez::apply_run(a.lez_step_mut(op), &reply, tries, &hash);
            if let Some(al) = &d.alert {
                if a.alert(al.clone()) {
                    new_alerts.push(al.clone());
                }
            }
            decision = Some(d);
        });
        let Some(d) = decision else { return };
        {
            let mut s = ctl.sched();
            match d.next {
                Next::RetryError => {
                    s.tries.insert(key.clone(), tries);
                }
                Next::RetryLockBusy | Next::RetryWhenSequencerOk => {}
                _ => {
                    s.tries.remove(&key);
                }
            }
            match d.next {
                Next::Rerun | Next::RetryError | Next::RetryLockBusy => {
                    s.pending.insert(key, Pending::Rerun);
                }
                Next::Resend => {
                    s.pending.insert(key, Pending::Resend);
                }
                Next::RetryWhenSequencerOk => {
                    s.pending.insert(key, Pending::WhenSequencerOk);
                }
                Next::Done | Next::WaitForOperator | Next::Failed => {
                    s.pending.remove(&key);
                }
            }
        }
        if d.sequencer_check {
            self.lez_identity(ctl);
        }
        self.raise(id, new_alerts);
        if d.pause_trigger {
            self.lez_mark(ctl, id, MarkCause::AlreadyPublished, None);
        }
    }

    /// A `consumer-pause` ended (`lez_setup::apply_pause_reply`).
    fn pause_finished(&self, ctl: &LezCtl, id: &str, why: PauseWhy, result: Result<RunResult, String>) {
        let reply = match result {
            Ok(r) => r.reply,
            Err(_) => lez::parse_reply(ReplyKind::Admin, None, false, ""),
        };
        let tries = {
            let mut s = ctl.sched();
            let t = s.pause_tries.entry(id.to_owned()).or_insert(0);
            if reply.stage == LezStage::Error && !reply.lock_busy {
                *t += 1;
            }
            *t
        };
        let (next, alert) = lez_setup::apply_pause_reply(ctl.cfg.store.as_ref(), id, &reply, tries);
        {
            let mut s = ctl.sched();
            match next {
                PauseNext::Rerun | PauseNext::RetryError => {
                    s.pause_pending.insert(id.to_owned(), (why, Pending::Rerun));
                }
                PauseNext::RetryWhenSequencerOk => {
                    s.pause_pending.insert(id.to_owned(), (why, Pending::WhenSequencerOk));
                }
                PauseNext::Applied | PauseNext::Stopped => {
                    s.pause_pending.remove(id);
                    s.pause_tries.remove(id);
                }
            }
        }
        if next == PauseNext::RetryWhenSequencerOk {
            self.lez_identity(ctl);
        }
        let mark = match next {
            PauseNext::Applied => Some(PauseMark::Applied),
            PauseNext::Stopped => Some(PauseMark::Failed),
            _ => None,
        };
        let mut new = Vec::new();
        self.update(id, |a| {
            if let Some(m) = mark {
                a.marks.pause = m;
            }
            if let Some(al) = &alert {
                if a.alert(al.clone()) {
                    new.push(al.clone());
                }
            }
        });
        self.raise(id, new);
    }

    /// The reorg and equivocation rule (`APP` 4) for a mark the pilot
    /// found itself (an observer's SUSPECT_REORG or `Equivocation` reply, a
    /// publish ending `AlreadyPublished`): the mark is saved; "pause
    /// requested" is recorded before anything is sent; the agreement's
    /// queued runs are dropped and the pause goes to the head of the admin
    /// lane under one lock. A recorded pause is never sent again.
    pub fn lez_mark(&self, ctl: &LezCtl, id: &str, cause: MarkCause, observer: Option<&str>) {
        let Some(a) = self.agreement(id) else { return };
        // An observer's SUSPECT_REORG counts for an agreement not consumed.
        if cause == MarkCause::SuspectReorg && a.lez_consume.stage.is_success() {
            return;
        }
        // fix-pilot (review-pilot M3): two statements for one agreement, each
        // with 3 of the set's 5 approvals, share an observer that signed
        // both: `AlreadyPublished` is equivocation evidence. It sets the
        // equivocation mark (kept across a restart) and pauses as such.
        let known = match cause {
            MarkCause::SuspectReorg => a.marks.suspect_reorg,
            MarkCause::Equivocation | MarkCause::AlreadyPublished => a.marks.equivocation,
        };
        if known && ctl.lanes.is_marked(id) {
            return;
        }
        if !known {
            self.update(id, |a| match cause {
                MarkCause::SuspectReorg => a.marks.suspect_reorg = true,
                MarkCause::Equivocation | MarkCause::AlreadyPublished => a.marks.equivocation = true,
            });
        }
        let why = if cause == MarkCause::SuspectReorg { PauseWhy::SuspectReorg } else { PauseWhy::Equivocation };
        let node = observer.and_then(|o| node_of(ctl.cfg.mode, o));
        let job =
            lez_setup::pause_job(ctl.cfg.store.as_ref(), &ctl.cfg.admin, ctl.cfg.mode, ctl.cfg.root.as_deref(), id, why, observer, node);
        let queued = job.is_some();
        let dropped = ctl.lanes.mark(id, job);
        self.lez_after_mark(ctl, id, &dropped, queued);
        if !known {
            let who = observer.map(|o| format!("{o} reported it")).unwrap_or_else(|| "LEZ holds another statement".into());
            let what = match cause {
                MarkCause::SuspectReorg => "SUSPECT_REORG",
                MarkCause::Equivocation => "equivocation",
                MarkCause::AlreadyPublished => "AlreadyPublished",
            };
            // fix-pilot (review-pilot L6): the words follow what happened to
            // the pause; one that could not be recorded was not sent.
            let pause = if queued {
                "consumption is being paused on LEZ"
            } else if ctl.cfg.store.pause_record(id).ok().flatten().is_some() {
                "a pause was requested for it before"
            } else {
                self.update(id, |a| {
                    a.alert(Alert::error(PAUSE_NOT_RECORDED));
                });
                PAUSE_NOT_RECORDED
            };
            self.notice(
                Level::Error,
                &format!("Agreement {}: {what} ({who}); it is not published or consumed, and {pause}.", &id[..8.min(id.len())]),
            );
        }
    }

    /// After a mark: nothing of the agreement waits or runs, and its pause
    /// mark follows the record.
    fn lez_after_mark(&self, ctl: &LezCtl, id: &str, dropped: &[LaneJob], pause_queued: bool) {
        {
            let mut s = ctl.sched();
            s.pending.retain(|(a, _), _| a != id);
            s.tries.retain(|(a, _), _| a != id);
        }
        let ops: Vec<RelayOp> = dropped
            .iter()
            .filter_map(|j| match &j.kind {
                JobKind::Relayer { op, .. } => Some(*op),
                _ => None,
            })
            .collect();
        let pause = if pause_queued { Some(PauseMark::Requested) } else { ctl.cfg.store.pause_record(id).ok().flatten().map(|r| r.state) };
        self.update(id, |a| {
            for op in &ops {
                a.lez_step_mut(*op).running = false;
            }
            if let Some(p) = pause {
                a.marks.pause = p;
            }
        });
    }

    /// The pilot's own identity check sets `lez.sequencer` (L14: the
    /// relayer says `unknown` for a stopped sequencer, the client `down`).
    pub fn lez_identity(&self, ctl: &LezCtl) -> Sequencer {
        let s = ctl.cfg.reads.identity();
        self.with_model(|m| m.lez.set_sequencer(s));
        s
    }

    /// `APP`, `CFG`, `SET` and the relayer's balance, into `lez`.
    fn lez_read_deployment(&self, ctl: &LezCtl) -> Result<(), Sequencer> {
        let r = ctl.cfg.reads.deployment(ctl.cfg.set_id.as_deref());
        let progress = ctl.cfg.store.setup_progress(ctl.cfg.mode).unwrap_or_default();
        self.with_model(|m| match &r {
            Ok(r) => {
                apply_deployment_read(&mut m.lez, r, ctl.cfg.set_id.as_deref());
                m.lez.set_sequencer(Sequencer::Ok);
                setup_phase_from(&mut m.lez, &progress, ctl.cfg.mode);
            }
            Err(s) => m.lez.set_sequencer(*s),
        });
        r.map(|_| ())
    }

    /// `xmr-lez-relayer status` for one agreement, outside the lanes (it
    /// takes no lock); its group is registered so a stop kills it.
    fn lez_status_run(&self, ctl: &LezCtl, id: &str) -> StatusReply {
        let cmd = ctl.cfg.relayer_command(lez::relayer_status_args(&ctl.cfg.dep_dir, id), ctl.cfg.status_timeout);
        let Ok(mut running) = lez::spawn(&cmd) else { return StatusReply::Error };
        let pgid = running.pgid();
        let run = self.current_run();
        let registered = run.as_ref().map_or(true, |r| u32::try_from(pgid).is_ok_and(|g| r.register_lez_cli(g).is_ok()));
        if !registered {
            running.kill_group();
        }
        let out = running.wait();
        if let (Some(r), Ok(g), true) = (run, u32::try_from(pgid), registered) {
            r.unregister_lez_cli(g);
        }
        lez::parse_status(out.exit, out.timed_out, out.stdout())
    }

    /// Applies a `status` read (`lez::apply_status`): the trust check, the
    /// last values kept on exit 3 and errors, `read_at_height`.
    fn lez_apply_status(&self, ctl: &LezCtl, id: &str, reply: &StatusReply) -> Option<StatusDecision> {
        let mut out = None;
        let mut new = Vec::new();
        self.update(id, |a| {
            let verified = a.verified_hash().map(str::to_owned);
            let mut l = AgreementLez {
                read_at_height: a.lez_read_at_height,
                agreement: a.lez_agreement.clone(),
                publish: a.lez_publish.clone(),
                consume: a.lez_consume.clone(),
            };
            let d = lez::apply_status(&mut l, reply, verified.as_deref());
            // A `dropped` step whose resends are spent waits for the
            // operator: a read of the same `dropped` keeps it sendable
            // (`lez::apply_status` alone would clear `can_send`).
            for st in [&mut l.publish, &mut l.consume] {
                if st.stage == LezStage::Dropped && st.resends >= lez::MAX_RESENDS && !st.running {
                    st.can_send = true;
                }
            }
            a.lez_read_at_height = l.read_at_height;
            a.lez_publish = l.publish;
            a.lez_consume = l.consume;
            if let Some(al) = &d.alert {
                if a.alert(al.clone()) {
                    new.push(al.clone());
                }
            }
            out = Some(d);
        });
        if out.as_ref().is_some_and(|d| d.sequencer_check) {
            self.lez_identity(ctl);
        }
        self.raise(id, new);
        // fix-pilot (review-pilot M2): another statement in VP (or USED and
        // ACT) for this verified agreement, found by `status`, is the same
        // evidence as a publish ending `AlreadyPublished`, which can then no
        // longer run: it starts the mark and the pause.
        if out.as_ref().is_some_and(|d| d.foreign_record) {
            self.lez_mark(ctl, id, MarkCause::AlreadyPublished, None);
        }
        out
    }

    /// The LEZ poll (`APP` 4), every 5 s: the identity check and the height,
    /// skipped while dev setup's `init` runs (L4); `APP`, `CFG`, `SET` and
    /// the balance every 30 s; on a new block, [`Pilot::lez_on_block`].
    /// Returns the new block's height.
    pub fn lez_poll_tick(&self, ctl: &LezCtl) -> Option<u64> {
        // Nothing is read from an older chain (D17): nothing of it runs.
        let skip = {
            let m = self.model.lock().unwrap_or_else(|e| e.into_inner());
            (m.lez.setup.phase == SetupPhase::Running && m.lez.setup.step == Some(SetupStep::Init)) || m.lez.setup.phase == SetupPhase::OlderVersion
        };
        if skip {
            return None;
        }
        let (seq, height) = ctl.cfg.reads.height();
        self.with_model(|m| {
            m.lez.set_sequencer(seq);
            if height.is_some() {
                m.lez.height = height;
            }
        });
        let now = Instant::now();
        let due = ctl.sched().next_deployment.map_or(true, |t| now >= t);
        if due && seq == Sequencer::Ok {
            ctl.sched().next_deployment = Some(now + ctl.cfg.deployment_every);
            let _ = self.lez_read_deployment(ctl);
        }
        let h = height.filter(|_| seq == Sequencer::Ok)?;
        let new = {
            let mut s = ctl.sched();
            let new = s.last_height.map_or(true, |l| h > l);
            if new {
                s.last_height = Some(h);
            }
            new
        };
        if !new {
            return None;
        }
        self.lez_on_block(ctl, h);
        Some(h)
    }

    /// A new LEZ block (the sequencer passed the identity check): the waiting
    /// reruns, resends and pause retries go back to their lanes (each run
    /// through the gate), and `status` runs only for agreements with a LEZ
    /// step that is running or open (M8); depths of records that landed
    /// within 100 blocks are refreshed once a minute.
    pub fn lez_on_block(&self, ctl: &LezCtl, height: u64) {
        let (runs, pauses) = {
            let mut s = ctl.sched();
            (std::mem::take(&mut s.pending), std::mem::take(&mut s.pause_pending))
        };
        for ((id, k), p) in runs {
            let run = if p == Pending::Resend { RunKind::Resend } else { RunKind::Rerun };
            self.lez_push(ctl, &id, op_of(k), run);
        }
        for (id, (why, _)) in pauses {
            let _ = ctl.lanes.push(ctl.cfg.pause_retry_job(&id, why));
        }
        let (open, landed): (Vec<String>, Vec<String>) = {
            let m = self.model.lock().unwrap_or_else(|e| e.into_inner());
            let open = m.agreements.values().filter(|a| a.lez_open()).map(|a| a.id.clone()).collect();
            let landed = m.agreements.values().filter(|a| !a.lez_open() && landed_recently(a, height)).map(|a| a.id.clone()).collect();
            (open, landed)
        };
        for id in &open {
            let r = self.lez_status_run(ctl, id);
            self.lez_apply_status(ctl, id, &r);
        }
        let depth_due = {
            let mut s = ctl.sched();
            let now = Instant::now();
            let due = s.next_depth.map_or(true, |t| now >= t);
            if due {
                s.next_depth = Some(now + ctl.cfg.depth_every);
            }
            due
        };
        if depth_due {
            for id in &landed {
                let r = self.lez_status_run(ctl, id);
                self.lez_apply_status(ctl, id, &r);
            }
        }
    }

    /// Marks the pilot finds in observers' answers: SUSPECT_REORG views and
    /// `Equivocation` replies.
    fn lez_marks_from(&self, id: &str, suspect: &[String], equivocation: &[String]) {
        let Ok(ctl) = self.lez_ctl() else { return };
        for o in equivocation {
            self.lez_mark(&ctl, id, MarkCause::Equivocation, Some(o));
        }
        for o in suspect {
            self.lez_mark(&ctl, id, MarkCause::SuspectReorg, Some(o));
        }
    }

    /// The LEZ thread of a running stack.
    fn lez_poller(&self, run: &Run, ctl: &LezCtl) {
        while !run.stopping() {
            let _ = self.lez_poll_tick(ctl);
            run.sleep(Duration::from_secs(5));
        }
    }

    /// Builds and starts LEZ for a running stack: lanes, store, reads, the
    /// gate's observers. Pause requests recorded before a restart are never
    /// sent again (a warning each); marked agreements stay refused.
    fn start_lez(self: &Arc<Self>, run: &Arc<Run>) -> Arc<LezCtl> {
        let md = &run.md;
        let target = LezTarget::of(&self.layout, md);
        let logs = md.secrets_dir().join("logs");
        let logs = crate::util::private_dir(&logs).ok().map(|()| logs);
        let env: Vec<(String, String)> =
            ["PATH", "HOME", "TMPDIR"].iter().filter_map(|k| std::env::var(k).ok().map(|v| (k.to_string(), v))).collect();
        let admin = AdminRun {
            programs: self.layout.programs.release.clone(),
            alpha: self.layout.alpha.clone(),
            env,
            cargo: crate::layout::Toolchain::from_env().cargo,
            lez_bin: (run.mode == Mode::Dev).then(|| self.layout.programs.lez_bin(Mode::Dev).to_path_buf()),
            stderr_log: logs.as_ref().map(|l| l.join("xmr-lez-admin.log")),
            busy: BusyRetry::default(),
            exec: None,
        };
        let apis = run.apis.clone();
        let gate = gate_timeout(run.mode);
        let cfg = LezCfg {
            mode: run.mode,
            base: run.base,
            dep_dir: target.dep_dir.clone(),
            root: target.root.clone(),
            coordinator_dir: md.coordinator_dir(),
            programs: self.layout.programs.release.clone(),
            relayer_env: ToolEnv::from_process(Tool::Relayer),
            logs,
            admin,
            store: Arc::new(agreement::StateFileStore::new(&self.layout, run.mode)),
            reads: Arc::new(ClientReads { dep_dir: target.dep_dir.clone() }),
            observers: Arc::new(move |id: &str, only: &std::collections::BTreeSet<String>| {
                let asked: Vec<_> = apis.iter().filter(|a| only.contains(&a.id)).cloned().collect();
                crate::observer_api::ask_all(&asked, id, gate)
            }),
            set_id: lez_setup::set_id_of(&md.setup_file()).ok(),
            // `lez_status` with an id waits for it on the command thread.
            status_timeout: Duration::from_secs(20),
            deployment_every: Duration::from_secs(30),
            depth_every: Duration::from_secs(60),
        };
        let ctl = LezCtl::start(cfg, self, Arc::new(ToolRunner::default()), false);
        self.adopt_lez(&ctl);
        ctl
    }

    /// The mode's LEZ sequencer once the stack runs (`APP` 2). Both modes
    /// (the install's own chains, design D3): a set-up deployment's sequencer
    /// is started (the standalone module's `start`); a setup that is not done
    /// runs or resumes now (its `init` starts the sequencer). A failure leaves
    /// the Monero side running, with `lez.ready` false.
    ///
    /// 0.2.1 (design 5.2-5.3, D17, D18): first, a chain made by an earlier
    /// version starts nothing and runs no setup (the setup phase and the
    /// reason `older_version`, and the mode's message); a start that
    /// `check_binaries` refuses gives the reason `binaries_changed`.
    fn start_lez_sequencer(self: &Arc<Self>, run: &Arc<Run>, ctl: &Arc<LezCtl>) {
        let mode = run.mode;
        let secrets = lez_secrets_of(&ctl.cfg.dep_dir, mode);
        if let Some(why) = older_chain(&ctl.cfg.dep_dir, &secrets, &self.layout.mode(mode).state_file()) {
            crate::diag!("the {} LEZ chain was made by an earlier version ({}): no setup, no sequencer", mode.name(), why.text());
            self.with_model(|m| {
                m.lez.sequencer = Sequencer::Down;
                m.lez.started_here = false;
                m.lez.mark_older();
            });
            self.notice(Level::Warning, wording::older_chain(mode));
            return;
        }
        self.with_model(|m| {
            // Not older (any more): a mark from the load goes.
            if m.lez.setup.phase == SetupPhase::OlderVersion {
                m.lez.setup = LezSetupView::default();
            }
            m.lez.not_started = Some(NotStarted::NeverStarted);
        });
        let (init, _, _) = lez_setup::file_readback(&ctl.cfg.dep_dir, &secrets);
        // VR V4: no chain at all, so a stored record with steps done is
        // stale; the setup below starts from a clean one.
        match lez_setup::forget_progress_without_chain(ctl.cfg.store.as_ref(), mode, init) {
            Ok(true) => crate::diag!("the {} LEZ setup record named steps of a chain that is gone: the setup starts afresh", mode.name()),
            Ok(false) => {}
            Err(e) => crate::diag!("the stale {} LEZ setup record could not be dropped: {}", mode.name(), scrub(&e)),
        }
        if init == InitState::Complete {
            let started = match mode {
                Mode::Dev => stack::start_dev_sequencer(&self.layout, &run.md, run.base),
                // The install's own chain (design D3, Q2, RS L7): as dev's.
                Mode::Stagenet => stack::start_stagenet_sequencer(&self.layout, &run.md),
            };
            match started {
                Ok(seq) => {
                    run.set_sequencer(Some(seq));
                    self.with_model(|m| {
                        m.lez.started_here = true;
                        m.lez.not_started = None;
                    });
                }
                Err(e) => {
                    if stack::is_binaries_refusal(&e) {
                        self.with_model(|m| m.lez.not_started = Some(NotStarted::BinariesChanged));
                    }
                    self.notice(Level::Warning, &format!("The {} LEZ sequencer did not start ({e}); LEZ is not ready.", mode.name()));
                }
            }
        }
        let progress = ctl.cfg.store.setup_progress(mode).unwrap_or_default();
        if !SetupStep::ALL.iter().all(|s| progress.has(*s)) {
            if let Err(e) = self.lez_setup() {
                self.notice(Level::Warning, &format!("The {} LEZ setup did not start: {e}.", mode.name()));
            }
        }
    }

    /// Installs `ctl` and carries the marks and pause records over from
    /// before (a restart).
    pub fn adopt_lez(&self, ctl: &Arc<LezCtl>) {
        self.set_lez_ctl(Some(ctl.clone()));
        let marked: Vec<String> = {
            let m = self.model.lock().unwrap_or_else(|e| e.into_inner());
            m.agreements.values().filter(|a| a.marks.any()).map(|a| a.id.clone()).collect()
        };
        for id in marked {
            ctl.lanes.mark(&id, None);
        }
        // fix-pilot (review-pilot M5): a pause recorded but never sent (the
        // pilot stopped in between) is sent now.
        for r in lez_setup::pauses_never_sent(ctl.cfg.store.as_ref()) {
            let job = lez_setup::pause_command(&ctl.cfg.admin, ctl.cfg.mode, ctl.cfg.root.as_deref(), &r.agreement_id, r.why);
            ctl.lanes.mark(&r.agreement_id, Some(job));
            self.update(&r.agreement_id, |a| a.marks.pause = PauseMark::Requested);
        }
        for (r, al) in lez_setup::pauses_after_restart(ctl.cfg.store.as_ref()) {
            let mut new = false;
            self.update(&r.agreement_id, |a| {
                a.marks.pause = r.state;
                new = a.alert(al.clone());
            });
            if new {
                self.notice(Level::Warning, &al.text);
            }
        }
    }
}

/// An observer's reply `Equivocation` ("rejected Equivocation", "retryable
/// Equivocation").
fn is_equivocation(reply: &str) -> bool {
    reply.split(' ').nth(1) == Some("Equivocation")
}

fn lane_index(lane: Lane) -> usize {
    match lane {
        Lane::Admin => 0,
        Lane::Relayer => 1,
    }
}

/// A record that landed within the last 100 blocks: its depth is refreshed.
fn landed_recently(a: &Agr, height: u64) -> bool {
    !matches!(a.stage, Stage::Failed | Stage::Closed)
        && [&a.lez_publish, &a.lez_consume].iter().any(|s| s.stage.is_success() && s.block.is_some_and(|b| height.saturating_sub(b) <= 100))
}

// ----- the create order (`APP` section 4, BASE-404; H1, F10) ------------------------

/// Where the mode's LEZ deployment is, as the admin tool names it: dev is
/// `--deployment dev --root <data>/dev/lez` (kind app-dev), stagenet is
/// `--deployment stagenet` under `run/lez`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LezTarget {
    pub deployment: String,
    pub root: Option<PathBuf>,
    /// The folder of its `deployment.json`.
    pub dep_dir: PathBuf,
}

impl LezTarget {
    pub fn of(layout: &Layout, md: &ModeDir) -> LezTarget {
        match md.mode {
            Mode::Dev => {
                LezTarget { deployment: "dev".into(), root: Some(md.root.join("lez")), dep_dir: stack::dev_lez_deployment_dir(md) }
            }
            Mode::Stagenet => {
                LezTarget { deployment: "stagenet".into(), root: Some(md.lez_dir()), dep_dir: stack::stagenet_lez_deployment_dir(layout) }
            }
        }
    }
}

/// The mode's LEZ secrets folder beside its deployment's folder:
/// `<root>/secrets/<mode>` (dev `<data>/dev/lez/secrets/dev`, stagenet
/// `<data>/stagenet/lez/secrets/stagenet`).
fn lez_secrets_of(dep_dir: &std::path::Path, mode: Mode) -> PathBuf {
    dep_dir.parent().map(|p| p.join("secrets").join(mode.name())).unwrap_or_default()
}

/// D17 (0.2.1): why the chain at `dep_dir` is one this version cannot use,
/// or `None`. `state_file` is the mode's `pilot-state.json`: its raw
/// `lez_setup` record is read as stored (rule 4), before any save.
pub fn older_chain(dep_dir: &std::path::Path, secrets: &std::path::Path, state_file: &std::path::Path) -> Option<lez_setup::OlderWhy> {
    let raw = crate::util::read_json(state_file).map(|v| v["lez_setup"].clone()).unwrap_or(Value::Null);
    match lez_setup::chain_compat(dep_dir, secrets, &raw) {
        lez_setup::Compat::Usable => None,
        lez_setup::Compat::Older(why) => Some(why),
    }
}

/// `lez` for a mode before its stack starts: nothing read yet, and an
/// older chain already marked (D17), so that the view offers Start dev
/// over without a start. Each start checks again.
fn lez_view_of(layout: &Layout, mode: Mode) -> LezView {
    let mut v = LezView::new(mode);
    let md = layout.mode(mode);
    let dep_dir = LezTarget::of(layout, &md).dep_dir;
    if older_chain(&dep_dir, &lez_secrets_of(&dep_dir, mode), &md.state_file()).is_some() {
        v.mark_older();
    }
    v
}

/// Stagenet's `lez.admin` (R3-D5): the operator's commands for the
/// install's own deployment run as the pilot runs its own admin commands.
/// `prefix` is `env -i`, the variables the pilot passes the tool
/// (`lez::ADMIN_ENV`, from its own environment) and the tool's absolute
/// path; `args` names the deployment, its root and the app id. A command is
/// `prefix subcommand args options`, every part shell-quoted, and it runs
/// from any folder whatever the terminal's environment holds.
pub fn operator_admin(layout: &Layout) -> crate::state::LezAdmin {
    use crate::state::sh_quote;
    let abs = |p: &std::path::Path| std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf()).to_string_lossy().into_owned();
    let md = layout.mode(Mode::Stagenet);
    let target = LezTarget::of(layout, &md);
    let mut prefix = vec!["env".to_string(), "-i".to_string()];
    for (k, v) in ToolEnv::from_process(Tool::Admin).vars() {
        prefix.push(sh_quote(&format!("{k}={v}")));
    }
    prefix.push(sh_quote(&abs(&layout.programs.release.join(Tool::Admin.program_name()))));
    let mut args = vec!["--deployment".to_string(), sh_quote(&target.deployment)];
    if let Some(r) = &target.root {
        args.push("--root".into());
        args.push(sh_quote(&abs(r)));
    }
    args.push("--app-id".into());
    args.push(sh_quote(lez::APP_ID));
    crate::state::LezAdmin { prefix: prefix.join(" "), args: args.join(" ") }
}

/// What steps 2 to 4 of the create order need.
pub struct OrderCtx<'a> {
    pub mode: Mode,
    pub coordinator: &'a Coordinator,
    pub lane: &'a coordinator::Lane,
    /// The folder of `xmr-lez-admin`.
    pub programs: PathBuf,
    pub alpha: PathBuf,
    pub target: LezTarget,
    /// Step 4's expected fields, from the deployment's own file.
    pub expect: Result<LezExpect, String>,
    /// A poll found the sequencer `ok` (for a step 3 that exited `unknown`).
    pub sequencer_ok: bool,
    /// Records a running admin tool's process group with the run; false
    /// once the stop has begun (the tool is then killed).
    pub register: &'a dyn Fn(u32) -> bool,
    pub unregister: &'a dyn Fn(u32),
    pub tool_timeout: Duration,
}

/// What one pass of steps 3 and 4 left.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Order {
    /// Again after this long (exit 3, an `error` with tries left, a busy
    /// wallet home lock).
    Later(Duration),
    /// Exit 1 `unknown`: again once a poll finds the sequencer `ok`.
    WaitSequencer,
    /// The agreement failed: its detail and alerts are set; the caller sets
    /// the stage.
    Failed,
    /// Step 4 passed and `lez_agreement_checked` is set: bootstrap may run.
    Checked,
}

/// The most a create may ask: 10 XMR (`APP` section 4, step 1).
pub const MAX_CREATE_ATOMIC: u64 = 10 * XMR;

/// Create step 1. The stack-running check is the caller's.
pub fn create_prechecks(lez: &LezView, amount_atomic: u64) -> Result<(), String> {
    if !lez.ready() {
        return Err(
            "LEZ is not ready: the sequencer, its setup and this observer set must all be ready before an agreement is created".into()
        );
    }
    if amount_atomic > MAX_CREATE_ATOMIC {
        return Err("the alpha creates agreements of at most 10 XMR".into());
    }
    match lez.consumer.max_amount_atomic {
        None => Err("the consumer's maximum amount on LEZ is not known yet".into()),
        Some(max) if amount_atomic > max => Err(format!("the amount is above the consumer's maximum on LEZ ({} XMR)", format_xmr(max))),
        Some(_) => Ok(()),
    }
}

/// Create step 2: `xmr-coordinator create --data <coordinator> --amount A`,
/// whose reply must withhold the address. `Err((Some(id), why))` names an
/// agreement that must be failed and never used.
pub fn order_create(c: &Coordinator, lane: &coordinator::Lane, mode: Mode, amount_atomic: u64) -> Result<String, (Option<String>, String)> {
    // The reply is parsed and dropped, never logged.
    let v = c
        .run(lane, "create", &["--amount", &amount_atomic.to_string()], timeout(mode, 120, 600))
        .map_err(|e| (None, e.text().to_string()))?;
    coordinator::check_create_reply(&v).map_err(|(id, why)| (id, why.to_string()))
}

/// The agreement of a `create` reply that did not withhold the address:
/// failed, with a red alert, never paid, revealed or created on LEZ.
pub fn withheld_failure(id: &str, amount_atomic: u64, created_at: u64, k: u32, why: &str) -> Agr {
    let mut a = Agr::new(id, amount_atomic, created_at, k);
    a.alert(Alert::error(format!("{why}: the app will not pay, reveal or create this agreement on LEZ.")));
    a.set(Stage::Failed, why.to_string());
    a
}

/// `xmr-lez-admin create-agreement …` for agreement `id`, read field by
/// field (`lez::parse_reply`).
fn run_create_agreement(ctx: &OrderCtx, id: &str) -> ToolReply {
    let args = lez::admin_create_agreement_args(&ctx.target.deployment, ctx.target.root.as_deref(), &ctx.coordinator.dir, id);
    let mut env = ToolEnv::from_process(Tool::Admin);
    let _ = env.set("XMR_ALPHA_DIR", ctx.alpha.display().to_string());
    let cmd = ToolCommand::new(Tool::Admin, &ctx.programs, args, env, ctx.tool_timeout);
    let not_run = || lez::parse_reply(ReplyKind::CreateAgreement, Some(1), false, "");
    let Ok(mut running) = lez::spawn(&cmd) else { return not_run() };
    let pgid = running.pgid() as u32;
    if !(ctx.register)(pgid) {
        running.kill_group();
        let _ = running.wait();
        return lez::parse_reply(ReplyKind::CreateAgreement, None, false, "");
    }
    let out = running.wait();
    (ctx.unregister)(pgid);
    lez::parse_reply(ReplyKind::CreateAgreement, out.exit, out.timed_out, out.stdout())
}

/// How long to wait before a step-3 rerun: the next poll.
fn order_poll(mode: Mode) -> Duration {
    timeout(mode, 2, 10)
}

/// One pass of create steps 3 and 4 for `a` (stage `created`). Step 3 runs
/// only until `lez.agreement` reads back (`applied`, `already_applied`);
/// step 4 then checks `lez-agreement.json` and records
/// `lez_agreement_checked`. Changes only `a`; the caller persists it.
pub fn order_step(ctx: &OrderCtx, a: &mut Agr) -> Order {
    if a.lez_agreement_checked && a.lez_agreement_ok() {
        return Order::Checked;
    }
    if a.stage != Stage::Created {
        return Order::Failed;
    }
    if !a.lez_agreement_ok() {
        if a.wait_sequencer && !ctx.sequencer_ok {
            a.detail = "waiting for the LEZ sequencer to pass its identity check".into();
            return Order::WaitSequencer;
        }
        let reply = run_create_agreement(ctx, &a.id);
        let d = lez::apply_create(&mut a.lez_agreement, &reply, a.create_tries + 1);
        match d.next {
            Next::Done => a.wait_sequencer = false,
            Next::Rerun => {
                a.wait_sequencer = false;
                a.detail = format!("creating it on LEZ: {}", d.shown_as);
                return Order::Later(order_poll(ctx.mode));
            }
            Next::RetryWhenSequencerOk => {
                a.wait_sequencer = true;
                a.detail = "waiting for the LEZ sequencer to pass its identity check".into();
                return Order::WaitSequencer;
            }
            Next::RetryError => {
                a.create_tries += 1;
                a.detail = format!("LEZ create-agreement did not run ({} of {} tries); trying again", a.create_tries, lez::MAX_ERROR_TRIES);
                return Order::Later(order_poll(ctx.mode));
            }
            Next::RetryLockBusy => return Order::Later(order_poll(ctx.mode)),
            Next::Failed | Next::Resend | Next::WaitForOperator => {
                if reply.stage == crate::state::LezStage::Error {
                    a.create_tries += 1;
                }
                let words = d.words.clone().unwrap_or_else(|| d.shown_as.clone());
                if let Some(al) = d.alert {
                    a.alert(al);
                }
                a.detail = scrub(&words);
                return Order::Failed;
            }
        }
    }
    // Step 4: the file the admin tool wrote must name this mode's
    // deployment and the AGR record's creation height.
    let checked = ctx.expect.clone().and_then(|expect| {
        let file = coordinator::read_lez_agreement(&ctx.coordinator.dir, &a.id)?;
        coordinator::check_lez_agreement(&file, &expect, a.lez_agreement.created_at_lez_height)
    });
    match checked {
        Ok(()) => {
            a.lez_agreement_checked = true;
            a.detail = "created on LEZ; asking the five observers to accept it".into();
            Order::Checked
        }
        Err(e) => {
            a.alert(Alert::error(format!(
                "The agreement's LEZ record failed the pilot's check: {e}. The app will not use this agreement."
            )));
            a.detail = "its LEZ record failed the pilot's check".into();
            Order::Failed
        }
    }
}

/// `xmr-coordinator bootstrap --agreement ID`, only after step 4 passed.
pub fn order_bootstrap(c: &Coordinator, lane: &coordinator::Lane, a: &Agr, t: Duration) -> Result<Value, CoordError> {
    if !(a.lez_agreement_checked && a.lez_agreement_ok()) {
        return Err(CoordError::Refused("the agreement has not been created on LEZ and checked yet".into()));
    }
    // Section 17 (V1): an observer that refused a later pass is not asked
    // again for this agreement.
    let mut args = vec!["--agreement", a.id.as_str()];
    for o in &a.refused_later {
        args.extend(["--skip", o.as_str()]);
    }
    c.run(lane, "bootstrap", &args, t)
}

fn running_detail(mode: Mode) -> &'static str {
    match mode {
        Mode::Dev => "Running: a private regtest chain, five observers and the coordinator on this computer.",
        Mode::Stagenet => "Running: five observers on public stagenet nodes and the coordinator, on this computer.",
    }
}

/// The observers whose process runs (ids).
fn running_ids(run: &Run) -> std::collections::BTreeSet<String> {
    run.observers
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .enumerate()
        .filter(|(_, p)| p.is_some())
        .map(|(i, _)| format!("observer-{}", i + 1))
        .collect()
}

/// The observers that wait for a node's certificate (design D1; ids).
fn waiting_ids(run: &Run) -> std::collections::BTreeSet<String> {
    let plan = run.plan.lock().unwrap_or_else(|e| e.into_inner());
    (1..=OBSERVERS).filter(|i| !plan.waiting_for(*i).is_empty()).map(|i| format!("observer-{i}")).collect()
}

/// An observer whose last health was an answer of its own (not busy, not
/// "not answering", not starting): a request to it is expected back soon.
fn answers(o: &ObserverHealth) -> bool {
    o.busy.is_none() && (o.health == "ok" || o.health.starts_with("retryable ") || o.health.starts_with("rejected "))
}

/// The bootstrap's refusals, as "observer-2 (AgreementConflict)".
fn refusals(results: &[(String, String)]) -> Vec<String> {
    results.iter().filter_map(|(id, r)| r.strip_prefix("rejected ").map(|why| format!("{id} ({why})"))).collect()
}

/// Design D3: a refused bootstrap stays a failure, as in 0.2.0, with 0.2.0's
/// red alert, however many observers accepted it (VR V1).
fn refuse_bootstrap(x: &mut Agr, refused: &[String]) {
    let text = format!("refused by {}", refused.join(", "));
    x.alert(Alert::error(format!("The agreement cannot reach five observers: {text}.")));
    x.set(Stage::Failed, text);
    x.next_try = None;
}

/// The bootstrap's detail once done (design D3): "all five observers have
/// the agreement; pay it", or "4 of 5 observers have the agreement
/// (observer-2 is waiting); pay it…".
fn bootstrapped_detail(
    mode: Mode,
    taken: &std::collections::BTreeSet<String>,
    waiting: &std::collections::BTreeSet<String>,
    refused: &std::collections::BTreeSet<String>,
) -> String {
    let pay = match mode {
        Mode::Dev => "pay it",
        Mode::Stagenet => "pay it from the funder or another stagenet wallet",
    };
    if taken.len() >= OBSERVERS {
        return format!("all five observers have the agreement; {pay}");
    }
    let missing: Vec<String> = crate::state::observer_ids().into_iter().filter(|id| !taken.contains(id)).collect();
    let (r, missing): (Vec<String>, Vec<String>) = missing.into_iter().partition(|id| refused.contains(id));
    let (w, other): (Vec<String>, Vec<String>) = missing.into_iter().partition(|id| waiting.contains(id));
    let mut why = Vec::new();
    if !w.is_empty() {
        why.push(format!("{} {} waiting", crate::pins::and_list(&w), if w.len() == 1 { "is" } else { "are" }));
    }
    if !r.is_empty() {
        why.push(format!("{} refused it", crate::pins::and_list(&r)));
    }
    if !other.is_empty() {
        why.push(format!("{} did not take it in time", crate::pins::and_list(&other)));
    }
    format!("{} of {OBSERVERS} observers have the agreement ({}); {pay}", taken.len(), why.join("; "))
}

/// Design 3.6: "2 of 3 signatures so far; observer-4 is busy checking the
/// payment".
fn pending_detail(signatures: u64, busy: &[String]) -> String {
    let mut d = format!("{signatures} of {THRESHOLD} signatures so far");
    if !busy.is_empty() {
        d.push_str(&format!("; {} {} busy checking the payment", crate::pins::and_list(busy), if busy.len() == 1 { "is" } else { "are" }));
    }
    d
}

/// Whether the close is done, and its detail (design D3): done when every
/// observer that took the agreement has closed it.
fn close_outcome(
    taken: &std::collections::BTreeSet<String>,
    closed: &std::collections::BTreeSet<String>,
    running: &std::collections::BTreeSet<String>,
) -> (bool, String) {
    if taken.is_empty() {
        return (true, "closed: no observer had taken it".into());
    }
    let missing: Vec<String> = taken.iter().filter(|id| !closed.contains(*id)).cloned().collect();
    let at = taken.len() - missing.len();
    if missing.is_empty() {
        return (
            true,
            match taken.len() {
                OBSERVERS => "closed at all five observers: their view keys and wallets are deleted".into(),
                n => format!("closed at the {n} observers that took it: their view keys and wallets are deleted"),
            },
        );
    }
    let stopped: Vec<String> = missing.iter().filter(|id| !running.contains(*id)).cloned().collect();
    if stopped.len() == missing.len() {
        let verb = if stopped.len() == 1 { "closes it when it runs" } else { "close it when they run" };
        return (false, format!("closed at {at} of {}; {} {verb}", taken.len(), crate::pins::and_list(&stopped)));
    }
    (false, format!("closed at {at} of {} observers; trying the others again", taken.len()))
}

/// The pilot's wait for `attest --wait 0` (design D12): 180 s in dev,
/// 600 s on stagenet. The coordinator's own requests time out at 60 s and
/// 120 s, at most twice in a row when it posts the candidate first.
fn attest_timeout(mode: Mode) -> Duration {
    timeout(mode, 180, 600)
}

/// The running detail with `running` of the five observers (design 1.6:
/// "The stagenet stack is running with 3 of 5 observers.").
fn running_detail_of(mode: Mode, running: usize) -> String {
    match running {
        OBSERVERS => running_detail(mode).into(),
        n => format!("The {} stack is running with {n} of {OBSERVERS} observers.", mode.name()),
    }
}

/// The pilot's wait for an observer's health (design 3.5): 10 s in dev,
/// 20 s on stagenet, above the observer's own 5 s and 15 s.
fn health_timeout(mode: Mode) -> Duration {
    timeout(mode, 10, 20)
}

fn timeout(mode: Mode, dev_secs: u64, stagenet_secs: u64) -> Duration {
    Duration::from_secs(if mode == Mode::Dev { dev_secs } else { stagenet_secs })
}

/// A wallet error in a short sentence, without the RPC's own text when it
/// could name an address.
fn wallet_error(e: &xmr_monero::wallet::WalletError) -> String {
    use xmr_monero::wallet::WalletError;
    match e {
        WalletError::Rpc { message, .. } => scrub(message),
        WalletError::Http(_) => "the wallet RPC did not answer".into(),
        WalletError::Spawn(_) => "the wallet RPC is not running".into(),
        WalletError::Malformed(_) => "the wallet RPC gave an unexpected answer".into(),
    }
}

#[cfg(test)]
mod tests {
    //! The create order with fake `xmr-coordinator` and `xmr-lez-admin`
    //! programs (shell scripts that log each command and answer from a
    //! script), and the create pre-checks.
    use super::*;
    use crate::state::{ConsumerView, LezStage, SetupPhase};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    const ID: &str = "abababababababababababababababababababababababababababababababab";
    const ZONE: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const CONSUMER: &str = "ConsumerProgram1111111111111111111111111111";

    const FAKE_COORDINATOR: &str = r#"#!/bin/sh
d=$(cd "$(dirname "$0")" && pwd)
cmd=$1; shift
echo "$cmd" >> "$d/calls.log"
data=""; agr=""
while [ $# -gt 0 ]; do
  case "$1" in --data) data=$2; shift 2;; --agreement) agr=$2; shift 2;; *) shift;; esac
done
lez="$data/agreements/$agr/lez-agreement.json"
case "$cmd" in
  create) cat "$d/create.reply"; exit 0;;
  bootstrap)
    if [ -f "$lez" ]; then
      echo '{"results":{"observer-1":"ok","observer-2":"ok","observer-3":"ok","observer-4":"ok","observer-5":"ok"}}'; exit 0
    fi
    echo '{"status":"error","detail":"lez_agreement_required: the agreement does not exist on LEZ yet"}'; exit 1;;
  address)
    if [ -f "$lez" ]; then
      printf '{"agreement_id":"%s","recipient_address":"FAKEADDRESS","amount_atomic":"5","xmr_network":"regtest","lez_agreement":%s}\n' "$agr" "$(cat "$lez")"; exit 0
    fi
    echo '{"status":"error","detail":"lez_agreement_required: the agreement does not exist on LEZ yet"}'; exit 1;;
esac
echo '{"status":"error","detail":"unknown command"}'; exit 1
"#;

    const FAKE_ADMIN: &str = r#"#!/bin/sh
d=$(cd "$(dirname "$0")" && pwd)
echo "$1" >> "$d/calls.log"
data=""; agr=""
while [ $# -gt 0 ]; do
  case "$1" in --coordinator-data) data=$2; shift 2;; --agreement) agr=$2; shift 2;; *) shift;; esac
done
n=$(cat "$d/admin.n" 2>/dev/null || echo 0); n=$((n+1)); echo $n > "$d/admin.n"
line=$(sed -n "${n}p" "$d/admin.replies")
code=${line%% *}; json=${line#* }
case "$json" in
  *'"stage":"applied"'*|*'"stage":"already_applied"'*) [ -f "$d/lez-agreement.src" ] && cp "$d/lez-agreement.src" "$data/agreements/$agr/lez-agreement.json";;
esac
echo "$json"
exit $code
"#;

    struct Fake {
        root: PathBuf,
        bin: PathBuf,
        coord: Coordinator,
        lane: coordinator::Lane,
    }

    impl Drop for Fake {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn lez_file(deployment: &str, zone: &str, consumer: &str, height: &str) -> String {
        format!(
            r#"{{"deployment":"{deployment}","zone_id":"{zone}","consumer_program":"{consumer}","agr_block":"{height}","created_at_lez_height":"{height}"}}"#
        )
    }

    fn fake(name: &str, admin_replies: &[&str]) -> Fake {
        let root = std::env::temp_dir().join(format!("xmr-p07-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let bin = root.join("bin");
        let dir = root.join("coordinator");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(dir.join("agreements").join(ID)).unwrap();
        fs::write(dir.join("coordinator.json"), r#"{"lez_agreement_required": true}"#).unwrap();
        for (n, text) in [("xmr-coordinator", FAKE_COORDINATOR), ("xmr-lez-admin", FAKE_ADMIN)] {
            fs::write(bin.join(n), text).unwrap();
            fs::set_permissions(bin.join(n), fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::write(bin.join("admin.replies"), admin_replies.join("\n") + "\n").unwrap();
        fs::write(bin.join("lez-agreement.src"), lez_file("dev", ZONE, CONSUMER, "57") + "\n").unwrap();
        fs::write(
            bin.join("create.reply"),
            format!(r#"{{"agreement_id":"{ID}","amount_atomic":"5","restore_height":"1","xmr_network":"regtest","lez_agreement_required":true}}"#),
        )
        .unwrap();
        let coord = Coordinator { bin: bin.join("xmr-coordinator"), dir };
        Fake { root, bin, coord, lane: coordinator::Lane::default() }
    }

    fn expect() -> LezExpect {
        LezExpect { deployment: "dev".into(), zone_id: ZONE.into(), consumer_program: CONSUMER.into() }
    }

    fn calls(f: &Fake) -> Vec<String> {
        fs::read_to_string(f.bin.join("calls.log")).unwrap_or_default().lines().map(str::to_string).collect()
    }

    fn admin_runs(f: &Fake) -> usize {
        calls(f).iter().filter(|c| *c == "create-agreement").count()
    }

    fn with_ctx<T>(f: &Fake, sequencer_ok: bool, body: impl FnOnce(&OrderCtx) -> T) -> T {
        let register = |_: u32| true;
        let unregister = |_: u32| {};
        let ctx = OrderCtx {
            mode: Mode::Dev,
            coordinator: &f.coord,
            lane: &f.lane,
            programs: f.bin.clone(),
            alpha: f.root.clone(),
            target: LezTarget { deployment: "dev".into(), root: Some(f.root.join("lez")), dep_dir: f.root.join("lez/dev") },
            expect: Ok(expect()),
            sequencer_ok,
            register: &register,
            unregister: &unregister,
            tool_timeout: Duration::from_secs(20),
        };
        body(&ctx)
    }

    fn created(f: &Fake) -> Agr {
        let id = order_create(&f.coord, &f.lane, Mode::Dev, 5).expect("create step 2 passes");
        assert_eq!(id, ID);
        Agr::new(&id, 5, 1, 10)
    }

    const APPLIED: &str = r#"0 {"stage":"applied","block":"57","agr":{"created_at_lez_height":"57"}}"#;

    #[test]
    fn agr_reads_back_before_bootstrap_and_the_check_is_recorded() {
        let f = fake("order", &[APPLIED]);
        let mut a = created(&f);
        // Bootstrap is refused, without a run, before step 4 passed.
        assert!(matches!(order_bootstrap(&f.coord, &f.lane, &a, Duration::from_secs(5)), Err(CoordError::Refused(_))));
        // The address too: the coordinator refuses before lez-agreement.json.
        let addr = f.coord.address(&f.lane, ID, &expect(), Some(57), Duration::from_secs(5));
        assert!(addr.is_err());
        assert_eq!(with_ctx(&f, true, |c| order_step(c, &mut a)), Order::Checked);
        assert_eq!(a.lez_agreement.stage, LezStage::Applied);
        assert_eq!((a.lez_agreement.block, a.lez_agreement.created_at_lez_height), (Some(57), Some(57)));
        assert!(a.lez_agreement_checked);
        // Recorded in what pilot-state.json keeps.
        let saved = a.to_persist();
        assert_eq!(saved["lez_agreement_checked"], json!(true));
        let back = Agr::from_persist(&saved).unwrap();
        assert!(back.lez_agreement_checked && back.lez_agreement_ok());
        let v = order_bootstrap(&f.coord, &f.lane, &a, Duration::from_secs(5)).expect("bootstrap after the check");
        assert_eq!(coordinator::results(&v).len(), 5);
        // A second pass sends nothing more.
        assert_eq!(with_ctx(&f, true, |c| order_step(c, &mut a)), Order::Checked);
        assert_eq!(calls(&f), ["create", "address", "create-agreement", "bootstrap"]);
        // The state carries lez.agreement.
        let x = a.extra();
        assert_eq!(x.lez.agreement.to_json()["stage"], json!("applied"));
        // Now `address` releases it, after the field check.
        let addr = f.coord.address(&f.lane, ID, &expect(), Some(57), Duration::from_secs(5)).expect("released");
        assert_eq!(addr.as_str(), "FAKEADDRESS");
    }

    #[test]
    fn refusals_fail_the_agreement() {
        // AddressNotWithheld: a red alert; NotConfigured: plain words.
        for (code, red, words) in [
            (r#"2 {"stage":"refused_locally","code_name":"AddressNotWithheld"}"#, true, "handed out the address before LEZ"),
            (
                r#"2 {"stage":"refused_in_simulation","code":3,"code_name":"NotConfigured"}"#,
                false,
                "LEZ is not set up for this observer set",
            ),
            (r#"2 {"stage":"refused_in_simulation","code":9,"code_name":"AgreementExists"}"#, true, "rules out"),
            (r#"1 {"stage":"lez_error"}"#, true, ""),
        ] {
            let f = fake("refused", &[code]);
            let mut a = created(&f);
            assert_eq!(with_ctx(&f, true, |c| order_step(c, &mut a)), Order::Failed, "{code}");
            assert!(a.detail.contains(words), "{code}: {}", a.detail);
            assert_eq!(a.alerts.iter().any(|al| al.level == Level::Error), red, "{code}: {:?}", a.alerts);
            assert!(!a.lez_agreement_checked);
            assert!(order_bootstrap(&f.coord, &f.lane, &a, Duration::from_secs(5)).is_err());
            assert!(!calls(&f).contains(&"bootstrap".to_string()));
        }
    }

    #[test]
    fn exit_3_runs_again_and_finds_agr() {
        let tx = "cd".repeat(32);
        let submitted = format!(r#"3 {{"stage":"submitted","tx":"{tx}"}}"#);
        let already = r#"0 {"stage":"already_applied","agr":{"created_at_lez_height":"57"}}"#;
        let f = fake("exit3", &[&submitted, already]);
        let mut a = created(&f);
        assert!(matches!(with_ctx(&f, true, |c| order_step(c, &mut a)), Order::Later(_)));
        assert_eq!(a.lez_agreement.stage, LezStage::Submitted);
        assert!(!a.lez_agreement_checked);
        assert_eq!(with_ctx(&f, true, |c| order_step(c, &mut a)), Order::Checked);
        assert_eq!(a.lez_agreement.stage, LezStage::AlreadyApplied);
        assert_eq!(admin_runs(&f), 2);
    }

    #[test]
    fn unknown_waits_for_the_sequencer() {
        let f = fake("unknown", &[r#"1 {"stage":"unknown","sequencer":"unknown"}"#, APPLIED]);
        let mut a = created(&f);
        assert_eq!(with_ctx(&f, true, |c| order_step(c, &mut a)), Order::WaitSequencer);
        // Not run again while no poll found the sequencer ok; no try counted.
        assert_eq!(with_ctx(&f, false, |c| order_step(c, &mut a)), Order::WaitSequencer);
        assert_eq!((admin_runs(&f), a.create_tries), (1, 0));
        assert_eq!(with_ctx(&f, true, |c| order_step(c, &mut a)), Order::Checked);
        assert_eq!(admin_runs(&f), 2);
    }

    #[test]
    fn three_errors_fail_the_agreement() {
        let e = r#"1 {"stage":"error"}"#;
        let f = fake("errors", &[e, e, e, APPLIED]);
        let mut a = created(&f);
        assert!(matches!(with_ctx(&f, true, |c| order_step(c, &mut a)), Order::Later(_)));
        assert!(matches!(with_ctx(&f, true, |c| order_step(c, &mut a)), Order::Later(_)));
        assert_eq!(with_ctx(&f, true, |c| order_step(c, &mut a)), Order::Failed);
        assert_eq!((admin_runs(&f), a.create_tries), (3, 3));
        assert!(a.detail.contains("3 times"), "{}", a.detail);
        // A failed agreement is never run again.
        a.stage = Stage::Failed;
        assert_eq!(with_ctx(&f, true, |c| order_step(c, &mut a)), Order::Failed);
        assert_eq!(admin_runs(&f), 3);
    }

    #[test]
    fn a_lez_agreement_file_that_differs_fails_with_a_red_alert() {
        for (dep, zone, cons, h) in [
            ("stagenet", ZONE, CONSUMER, "57"),
            ("dev", &"22".repeat(32)[..], CONSUMER, "57"),
            ("dev", ZONE, "OtherConsumer11111111111111111111111111111", "57"),
            ("dev", ZONE, CONSUMER, "58"),
        ] {
            let f = fake("mismatch", &[APPLIED]);
            fs::write(f.bin.join("lez-agreement.src"), lez_file(dep, zone, cons, h) + "\n").unwrap();
            let mut a = created(&f);
            assert_eq!(with_ctx(&f, true, |c| order_step(c, &mut a)), Order::Failed, "{dep} {zone} {cons} {h}");
            assert!(!a.lez_agreement_checked);
            assert!(a.alerts.iter().any(|al| al.level == Level::Error && al.text.contains("LEZ record")), "{:?}", a.alerts);
            assert!(order_bootstrap(&f.coord, &f.lane, &a, Duration::from_secs(5)).is_err());
            // `address` checks the printed object the same way.
            let addr = f.coord.address(&f.lane, ID, &expect(), Some(57), Duration::from_secs(5));
            assert!(addr.is_err(), "{dep} {zone} {cons} {h}");
        }
        // A missing file fails too.
        let f = fake("nofile", &[APPLIED]);
        fs::remove_file(f.bin.join("lez-agreement.src")).unwrap();
        let mut a = created(&f);
        assert_eq!(with_ctx(&f, true, |c| order_step(c, &mut a)), Order::Failed);
    }

    #[test]
    fn a_create_reply_that_names_the_address_fails_the_agreement() {
        for reply in [
            format!(r#"{{"agreement_id":"{ID}","recipient_address":"FAKEADDRESS","amount_atomic":"5"}}"#),
            format!(r#"{{"agreement_id":"{ID}","recipient_address":"FAKEADDRESS","lez_agreement_required":true}}"#),
            format!(r#"{{"agreement_id":"{ID}","amount_atomic":"5"}}"#),
        ] {
            let f = fake("withheld", &[APPLIED]);
            fs::write(f.bin.join("create.reply"), reply.clone() + "\n").unwrap();
            let got = order_create(&f.coord, &f.lane, Mode::Dev, 5);
            assert_eq!(got, Err((Some(ID.to_string()), coordinator::NOT_WITHHELD.to_string())), "{reply}");
            let a = withheld_failure(ID, 5, 1, 10, coordinator::NOT_WITHHELD);
            assert_eq!(a.stage, Stage::Failed);
            assert!(a.alerts.iter().any(|al| al.level == Level::Error));
            // Never created on LEZ, paid or revealed.
            let mut b = a.clone();
            assert_eq!(with_ctx(&f, true, |c| order_step(c, &mut b)), Order::Failed);
            assert_eq!(admin_runs(&f), 0);
            for op in [Op::Pay, Op::Reveal] {
                assert!(payment::preconditions(op, Mode::Stagenet, a.stage, false, &a.lez_agreement, a.lez_agreement_checked).is_err());
            }
        }
    }

    #[test]
    fn address_is_refused_without_lez_agreement_required() {
        let f = fake("flag", &[APPLIED]);
        let mut a = created(&f);
        assert_eq!(with_ctx(&f, true, |c| order_step(c, &mut a)), Order::Checked);
        fs::write(f.coord.dir.join("coordinator.json"), r#"{"lez_agreement_required": false}"#).unwrap();
        let before = calls(&f).len();
        let e = f.coord.address(&f.lane, ID, &expect(), Some(57), Duration::from_secs(5)).unwrap_err();
        assert!(e.contains("lez_agreement_required"), "{e}");
        // Refused before the coordinator ran.
        assert_eq!(calls(&f).len(), before);
        // A height that differs from the AGR record refuses too.
        fs::write(f.coord.dir.join("coordinator.json"), r#"{"lez_agreement_required": true}"#).unwrap();
        assert!(f.coord.address(&f.lane, ID, &expect(), Some(58), Duration::from_secs(5)).is_err());
        // Error texts never carry the reply (the address).
        assert!(!e.contains("FAKEADDRESS"));
    }

    #[test]
    fn create_prechecks_need_lez_ready_and_the_caps() {
        let mut lez = LezView::new(Mode::Dev);
        assert!(create_prechecks(&lez, 5).unwrap_err().contains("LEZ is not ready"));
        lez.sequencer = Sequencer::Ok;
        lez.setup.phase = SetupPhase::Done;
        lez.set.registered = true;
        lez.set.allowed = true;
        lez.set.in_consumer = true;
        assert!(lez.ready());
        assert!(create_prechecks(&lez, 5).unwrap_err().contains("maximum amount"));
        lez.consumer = ConsumerView { configured: true, paused: false, min_threshold: Some(3), max_amount_atomic: Some(2 * XMR) };
        assert!(create_prechecks(&lez, 2 * XMR).is_ok());
        assert!(create_prechecks(&lez, 2 * XMR + 1).is_err());
        lez.consumer.max_amount_atomic = Some(100 * XMR);
        assert!(create_prechecks(&lez, 10 * XMR).is_ok());
        assert!(create_prechecks(&lez, 10 * XMR + 1).unwrap_err().contains("10 XMR"));
        lez.sequencer = Sequencer::Unknown(UnknownKind::NotOurs);
        assert!(create_prechecks(&lez, 5).is_err());
    }

    #[test]
    fn lez_targets() {
        let layout = Layout::new(PathBuf::from("/d"), PathBuf::from("/a"));
        let t = LezTarget::of(&layout, &layout.mode(Mode::Dev));
        assert_eq!((t.deployment.as_str(), t.root.as_deref()), ("dev", Some(Path::new("/d/dev/lez"))));
        assert_eq!(t.dep_dir, Path::new("/d/dev/lez/dev"));
        let t = LezTarget::of(&layout, &layout.mode(Mode::Stagenet));
        assert_eq!((t.deployment.as_str(), t.root.as_deref()), ("stagenet", Some(Path::new("/d/stagenet/lez"))));
        assert_eq!(t.dep_dir, Path::new("/d/stagenet/lez/stagenet"));
    }
}

#[cfg(test)]
mod lez_tests {
    //! The LEZ engine (P08) with fake tools: `/bin/sh` stand-ins for
    //! `xmr-lez-relayer` and `xmr-lez-admin` that log their argv and answer
    //! from scripted reply files, fake in-process reads, and a fake gate.
    use super::*;
    use crate::lez_setup::MemoryStore;
    use crate::state::{LezAgreementStep, Package};
    use std::collections::BTreeSet;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::AtomicU32;

    static N: AtomicU32 = AtomicU32::new(0);

    const S: &str = "5555555555555555555555555555555555555555555555555555555555555555";
    const A: &str = "aa00000000000000000000000000000000000000000000000000000000000001";
    const B: &str = "bb00000000000000000000000000000000000000000000000000000000000002";
    const C: &str = "cc00000000000000000000000000000000000000000000000000000000000003";
    const D: &str = "dd00000000000000000000000000000000000000000000000000000000000004";
    const T1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const T2: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const REF: &str = "3333333333333333333333333333333333333333333333333333333333333333";
    const BEN: &str = "9TXqi3hrWmdgUGoBXpemhSyqcGu1ZFZTdNXmPvn6P3Pp";

    /// The verified package hash of agreement `id`.
    fn hash_of(id: &str) -> String {
        format!("{}{}", &id[..2], "e".repeat(62))
    }

    const FAKE: &str = r#"#!/bin/sh
d="$(dirname "$0")"
name="$(basename "$0")"
echo "$name $*" >> "$d/calls.log"
op=""
for a in "$@"; do
  case "$a" in publish|consume|status|consumer-pause) op="$a";; esac
done
f="$d/$op.replies"
line=""
if [ -s "$f" ]; then
  line="$(head -n 1 "$f")"
  tail -n +2 "$f" > "$f.tmp"; mv "$f.tmp" "$f"
elif [ -f "$d/$op.default" ]; then
  line="$(cat "$d/$op.default")"
fi
case "$line" in
  sleep\ *) s="$(echo "$line" | cut -d' ' -f2)"; sleep "$s"; line="$(echo "$line" | cut -d' ' -f3-)";;
esac
code="${line%% *}"
json="${line#* }"
echo "$json"
exit "$code"
"#;

    struct FakeReads {
        seq: Mutex<Sequencer>,
        height: Mutex<u64>,
        paused: Mutex<bool>,
        identity_answer: Mutex<Sequencer>,
        identity_calls: AtomicU32,
        height_calls: AtomicU32,
    }

    impl LezReads for FakeReads {
        fn identity(&self) -> Sequencer {
            self.identity_calls.fetch_add(1, Ordering::SeqCst);
            *self.identity_answer.lock().unwrap()
        }
        fn height(&self) -> (Sequencer, Option<u64>) {
            self.height_calls.fetch_add(1, Ordering::SeqCst);
            let s = *self.seq.lock().unwrap();
            (s, (s == Sequencer::Ok).then(|| *self.height.lock().unwrap()))
        }
        fn deployment(&self, _set: Option<&str>) -> Result<DeploymentRead, Sequencer> {
            Ok(DeploymentRead {
                height: Some(*self.height.lock().unwrap()),
                app: Some((false, vec![S.into()])),
                cfg: Some(Some(CfgRead {
                    allowed_sets: vec![S.into()],
                    min_threshold: 3,
                    max_amount: 10_000_000_000_000,
                    paused: *self.paused.lock().unwrap(),
                })),
                set_registered: Some(true),
                ..DeploymentRead::default()
            })
        }
    }

    /// Per observer (1 to 5): answers, SUSPECT_REORG, Equivocation.
    type Gate = Arc<Mutex<[(bool, bool, bool); 5]>>;

    struct H {
        dir: PathBuf,
        bin: PathBuf,
        pilot: Arc<Pilot>,
        ctl: Arc<LezCtl>,
        reads: Arc<FakeReads>,
        store: Arc<MemoryStore>,
        gate: Gate,
        gate_calls: Arc<AtomicU32>,
        /// The observers the gate asked last (N1).
        gate_asked: Arc<Mutex<BTreeSet<String>>>,
    }

    impl Drop for H {
        fn drop(&mut self) {
            self.ctl.stop();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn ready_view() -> LezView {
        let mut v = LezView::new(Mode::Dev);
        v.sequencer = Sequencer::Ok;
        v.setup.phase = SetupPhase::Done;
        v.set =
            crate::state::LezSetView { observer_set_id: Some(S.into()), registered: true, allowed: true, in_consumer: true, ledger: None };
        v.consumer = ConsumerView { configured: true, paused: false, min_threshold: Some(3), max_amount_atomic: Some(10_000_000_000_000) };
        v
    }

    fn ids(l: &[usize]) -> BTreeSet<String> {
        l.iter().map(|i| format!("observer-{i}")).collect()
    }

    fn attested(id: &str) -> Agr {
        let mut a = Agr::new(id, 1_000_000_000_000, 1_796_823_000, 10);
        a.stage = Stage::Attested;
        a.package = Some(Package { statement_hash: hash_of(id), approvals: 3, verified: true, observers: vec![] });
        a.lez_agreement =
            LezAgreementStep { stage: LezStage::Applied, code: None, code_name: None, block: Some(5), created_at_lez_height: Some(5) };
        a.lez_agreement_checked = true;
        a
    }

    fn harness(name: &str, ids: &[&str]) -> H {
        let dir = std::env::temp_dir().join(format!("xmr-p08-{name}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&dir);
        let bin = dir.join("bin");
        for d in [bin.clone(), dir.join("data/dev"), dir.join("alpha"), dir.join("coord/agreements")] {
            std::fs::create_dir_all(d).unwrap();
        }
        for tool in ["xmr-lez-relayer", "xmr-lez-admin"] {
            let p = bin.join(tool);
            std::fs::write(&p, FAKE).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::write(bin.join("consumer-pause.default"), r#"0 {"stage":"applied","block":"90"}"#).unwrap();
        std::fs::write(bin.join("status.default"), r#"3 {"stage":"transitional"}"#).unwrap();
        let pilot = Pilot::new(Layout::new(dir.join("data"), dir.join("alpha")));
        pilot.with_model(|m| {
            m.lez = ready_view();
            for id in ids {
                m.agreements.insert(id.to_string(), attested(id));
            }
        });
        let reads = Arc::new(FakeReads {
            seq: Mutex::new(Sequencer::Ok),
            height: Mutex::new(10),
            paused: Mutex::new(false),
            identity_answer: Mutex::new(Sequencer::Ok),
            identity_calls: AtomicU32::new(0),
            height_calls: AtomicU32::new(0),
        });
        let store = Arc::new(MemoryStore::default());
        let gate: Gate = Arc::new(Mutex::new([(true, false, false); 5]));
        let gate_calls = Arc::new(AtomicU32::new(0));
        let gate_asked = Arc::new(Mutex::new(BTreeSet::new()));
        let (g, gc, ga) = (gate.clone(), gate_calls.clone(), gate_asked.clone());
        let observers: ObserversFn = Arc::new(move |_id: &str, only: &BTreeSet<String>| {
            gc.fetch_add(1, Ordering::SeqCst);
            *ga.lock().unwrap() = only.clone();
            let g = *g.lock().unwrap();
            (0..5)
                .filter(|i| only.contains(&format!("observer-{}", i + 1)))
                .map(|i| {
                    let (answers, suspect, equivocation) = g[i];
                    let v = if answers {
                        Ok(ObserverView { phase: "signed".into(), suspect_reorg: suspect, equivocation, signed_hash: None })
                    } else {
                        Err(ObserverMiss::NoAnswer)
                    };
                    (format!("observer-{}", i + 1), v)
                })
                .collect()
        });
        let admin = AdminRun {
            programs: bin.clone(),
            alpha: dir.join("alpha"),
            env: vec![("PATH".into(), "/usr/bin:/bin".into())],
            cargo: None,
            lez_bin: None,
            stderr_log: None,
            busy: BusyRetry::default(),
            exec: None,
        };
        let cfg = LezCfg {
            mode: Mode::Dev,
            base: 19900,
            dep_dir: dir.join("root/dev"),
            root: Some(dir.join("root")),
            coordinator_dir: dir.join("coord"),
            programs: bin.clone(),
            relayer_env: ToolEnv::new(Tool::Relayer, [("PATH", "/usr/bin:/bin")]),
            logs: None,
            admin,
            store: store.clone(),
            reads: reads.clone(),
            observers,
            set_id: Some(S.into()),
            status_timeout: Duration::from_secs(10),
            deployment_every: Duration::from_secs(3600),
            depth_every: Duration::from_secs(3600),
        };
        let ctl = LezCtl::start(cfg, &pilot, Arc::new(ToolRunner::default()), true);
        pilot.adopt_lez(&ctl);
        H { dir, bin, pilot, ctl, reads, store, gate, gate_calls, gate_asked }
    }

    impl H {
        fn replies(&self, op: &str, lines: &[String]) {
            let mut t = lines.join("\n");
            t.push('\n');
            std::fs::write(self.bin.join(format!("{op}.replies")), t).unwrap();
        }
        fn calls(&self) -> Vec<String> {
            std::fs::read_to_string(self.bin.join("calls.log")).unwrap_or_default().lines().map(str::to_string).collect()
        }
        fn count(&self, tool: &str, op: &str) -> usize {
            self.calls().iter().filter(|l| l.starts_with(tool) && l.split(' ').any(|w| w == op)).count()
        }
        /// Applies lane events until one matches `want` (a label prefix).
        fn until(&self, want: &str) -> Vec<String> {
            let mut seen = Vec::new();
            let deadline = Instant::now() + Duration::from_secs(20);
            while Instant::now() < deadline {
                let Some(ev) = self.ctl.next_event(Duration::from_millis(200)) else { continue };
                let label = label(&ev);
                self.pilot.lez_event(&self.ctl, ev);
                seen.push(label.clone());
                if label.starts_with(want) {
                    return seen;
                }
            }
            panic!("no {want} event; saw {seen:?}");
        }
        /// No event comes within `ms`.
        fn quiet(&self, ms: u64) {
            if let Some(ev) = self.ctl.next_event(Duration::from_millis(ms)) {
                panic!("unexpected event {}", label(&ev));
            }
        }
        fn agr(&self, id: &str) -> Agr {
            self.pilot.agreement(id).unwrap()
        }
        fn cmd(&self, c: AddedCommand) -> Result<Value, String> {
            self.pilot.handle_added(&c)
        }
        fn block(&self, h: u64) -> Option<u64> {
            *self.reads.height.lock().unwrap() = h;
            self.pilot.lez_poll_tick(&self.ctl)
        }
    }

    fn label(ev: &LaneEvent) -> String {
        let what = |k: &JobKind| match k {
            JobKind::Relayer { op, agreement_id, .. } => format!("{}:{}", op_word(*op), &agreement_id[..2]),
            JobKind::ConsumerPause { agreement_id, .. } => format!("pause:{}", &agreement_id[..2]),
            JobKind::Admin { label, .. } => label.clone(),
        };
        match ev {
            LaneEvent::Started { kind, .. } => format!("started {}", what(kind)),
            LaneEvent::Finished { kind, .. } => format!("finished {}", what(kind)),
            LaneEvent::Held { kind, reason } => format!("held {} {reason}", what(kind)),
            LaneEvent::Marked { agreement_id, .. } => format!("marked {}", &agreement_id[..2]),
            LaneEvent::Dropped { kind } => format!("dropped {}", what(kind)),
        }
    }

    fn published(id: &str, tx: &str, block: u64) -> String {
        format!(
            r#"0 {{"stage":"published","tx":"{tx}","block":"{block}","fee":{{"fee_base":"8662400"}},"record":{{"statement_hash":"{}"}}}}"#,
            hash_of(id)
        )
    }

    fn consumed(id: &str, block: u64) -> String {
        let h = hash_of(id);
        format!(
            r#"0 {{"stage":"consumed","tx":"{T2}","block":"{block}","fee":{{"fee_base":"1542072"}},"records":{{"used":{{"statement_hash":"{h}"}},"act":{{"action_reference":"{REF}","beneficiary":"{BEN}","statement_hash":"{h}","completed_at_lez_height":"{block}"}}}}}}"#
        )
    }

    #[test]
    fn publish_then_consume_reach_published_and_consumed() {
        let h = harness("flow", &[A]);
        h.replies("publish", &[published(A, T1, 61)]);
        h.replies("consume", &[consumed(A, 67)]);
        // Consume first: refused, nothing queued.
        let e = h.cmd(AddedCommand::LezConsume { agreement_id: A.into() }).unwrap_err();
        assert!(e.contains("not published"), "{e}");
        h.cmd(AddedCommand::LezPublish { agreement_id: A.into() }).unwrap();
        assert!(h.agr(A).lez_publish.running);
        let seen = h.until("finished publish:aa");
        assert_eq!(seen, ["started publish:aa", "finished publish:aa"]);
        let p = h.agr(A).lez_publish;
        assert_eq!(
            (p.stage, p.tx.as_deref(), p.block, p.fee, p.can_send, p.running),
            (LezStage::Published, Some(T1), Some(61), Some(8662400), false, false)
        );
        assert_eq!(h.gate_calls.load(Ordering::SeqCst), 1, "the operator's publish passed the gate once");
        let again = h.cmd(AddedCommand::LezPublish { agreement_id: A.into() }).unwrap_err();
        assert!(again.contains("cannot be sent again"), "{again}");
        h.cmd(AddedCommand::LezConsume { agreement_id: A.into() }).unwrap();
        h.until("finished consume:aa");
        let c = h.agr(A).lez_consume;
        assert_eq!((c.stage, c.tx.as_deref(), c.block, c.can_send), (LezStage::Consumed, Some(T2), Some(67), false));
        assert_eq!(c.act.as_ref().map(|a| a.action_reference.as_str()), Some(REF));
        assert_eq!(h.gate_calls.load(Ordering::SeqCst), 2);
        // The exact command lines: dev passes no --wait-blocks.
        let calls = h.calls();
        let pkg = h.dir.join("coord/agreements").join(A).join("attestation.json");
        let dep = h.dir.join("root/dev");
        assert_eq!(calls[0], format!("xmr-lez-relayer --deployment {} publish --package {}", dep.display(), pkg.display()));
        assert_eq!(calls[1], format!("xmr-lez-relayer --deployment {} consume --package {}", dep.display(), pkg.display()));
        // State and pilot-state.json carry both steps.
        let st = h.pilot.state_json();
        let l = &st["agreements"][0]["lez"];
        assert_eq!((l["publish"]["stage"].as_str(), l["consume"]["stage"].as_str()), (Some("published"), Some("consumed")));
        assert_eq!(l["consume"]["act"]["beneficiary"], BEN);
        assert_eq!(l["publish"]["fee"], "8662400");
        let saved = agreement::read_state(&h.pilot.layout.mode(Mode::Dev).state_file()).unwrap();
        let back = saved.agreements.iter().find(|a| a.id == A).unwrap();
        assert_eq!((back.lez_publish.stage, back.lez_consume.stage), (LezStage::Published, LezStage::Consumed));
        assert_eq!(back.lez_consume.act, c.act);
    }

    /// N1 (design section 17): the gate asks the agreement's own observers
    /// (`observers_in`). With 3 or 4 of them, the others not running, the
    /// publish and the consume run; one of them silent holds; a 0.2.0
    /// record (no `observers_in`) still needs all five.
    #[test]
    fn the_gate_asks_only_the_agreements_observers() {
        let h = harness("n1", &[A, B]);
        h.replies("publish", &[published(A, T1, 61)]);
        h.replies("consume", &[consumed(A, 67)]);
        // A: taken by 1, 3 and 4; observers 2 and 5 do not run.
        h.pilot.with_model(|m| m.agreements.get_mut(A).unwrap().observers_in = Some(ids(&[1, 3, 4])));
        {
            let mut g = h.gate.lock().unwrap();
            g[1].0 = false;
            g[4].0 = false;
        }
        h.cmd(AddedCommand::LezPublish { agreement_id: A.into() }).unwrap();
        let seen = h.until("finished publish:aa");
        assert_eq!(seen, ["started publish:aa", "finished publish:aa"]);
        assert_eq!(*h.gate_asked.lock().unwrap(), ids(&[1, 3, 4]), "only the agreement's observers are asked");
        h.cmd(AddedCommand::LezConsume { agreement_id: A.into() }).unwrap();
        h.until("finished consume:aa");
        assert_eq!(h.agr(A).lez_consume.stage, LezStage::Consumed);
        assert_eq!(*h.gate_asked.lock().unwrap(), ids(&[1, 3, 4]));
        // B: taken by four (observer-5 waits). Observer-4, one of them, is
        // silent (busy or not answering): held, not skipped.
        h.pilot.with_model(|m| m.agreements.get_mut(B).unwrap().observers_in = Some(ids(&[1, 2, 3, 4])));
        h.gate.lock().unwrap()[1].0 = true;
        h.gate.lock().unwrap()[3].0 = false;
        h.cmd(AddedCommand::LezPublish { agreement_id: B.into() }).unwrap();
        let seen = h.until("held publish:bb");
        assert!(seen.last().unwrap().ends_with("held: observer-4 did not answer"), "{seen:?}");
        assert_eq!(*h.gate_asked.lock().unwrap(), ids(&[1, 2, 3, 4]));
        // A mark by one of them still stops it.
        h.gate.lock().unwrap()[3] = (true, true, false);
        h.cmd(AddedCommand::LezPublish { agreement_id: B.into() }).unwrap();
        h.until("marked bb");
        assert_eq!(h.count("xmr-lez-relayer", "publish"), 1, "only A was sent");
        // A 0.2.0 record (no observers_in) needs all five, as in 0.2.0.
        let c = harness("n1-v020", &[A]);
        c.pilot.with_model(|m| m.agreements.get_mut(A).unwrap().observers_in = None);
        c.gate.lock().unwrap()[4].0 = false;
        c.cmd(AddedCommand::LezPublish { agreement_id: A.into() }).unwrap();
        let seen = c.until("held publish:aa");
        assert!(seen.last().unwrap().ends_with("held: observer-5 did not answer"), "{seen:?}");
        assert_eq!(*c.gate_asked.lock().unwrap(), ids(&[1, 2, 3, 4, 5]));
    }

    #[test]
    fn exit_3_reruns_per_new_block_and_pass_the_gate() {
        let h = harness("rerun", &[A]);
        h.replies(
            "publish",
            &[r#"3 {"stage":"transitional"}"#.into(), format!(r#"3 {{"stage":"submitted","tx":"{T1}"}}"#), published(A, T1, 63)],
        );
        assert_eq!(h.block(10), Some(10));
        h.cmd(AddedCommand::LezPublish { agreement_id: A.into() }).unwrap();
        h.until("finished publish:aa");
        assert_eq!(h.agr(A).lez_publish.stage, LezStage::Transitional);
        assert_eq!(h.ctl.pending(A, RelayOp::Publish), Some(Pending::Rerun));
        // No new block: nothing runs again.
        assert_eq!(h.block(10), None);
        h.quiet(400);
        assert_eq!(h.count("xmr-lez-relayer", "publish"), 1);
        // Block 11 with observer-4 silent: the rerun is gated and held.
        h.gate.lock().unwrap()[3].0 = false;
        assert_eq!(h.block(11), Some(11));
        let seen = h.until("held publish:aa");
        assert!(seen.last().unwrap().contains("observer-4 did not answer"), "{seen:?}");
        assert_eq!(h.count("xmr-lez-relayer", "publish"), 1, "a held rerun sends nothing");
        assert_eq!(h.ctl.pending(A, RelayOp::Publish), Some(Pending::Rerun), "a held rerun comes back at the next block");
        // Block 12, all answer: the rerun passes the gate and runs.
        h.gate.lock().unwrap()[3].0 = true;
        let gated = h.gate_calls.load(Ordering::SeqCst);
        h.block(12);
        h.until("finished publish:aa");
        assert_eq!(h.gate_calls.load(Ordering::SeqCst), gated + 1);
        let p = h.agr(A).lez_publish;
        assert_eq!((p.stage, p.tx.as_deref()), (LezStage::Submitted, Some(T1)));
        // Block 13: the rerun only follows the logged hash: not gated. The
        // relayer logged it (fix-pilot, M1: follow-only needs the log too).
        let mut e = xmr_lez_client::files::TxLogEntry::new("Publish", "submitted");
        e.agreement_id = Some(A.to_string());
        e.tx = Some(T1.to_string());
        std::fs::create_dir_all(&h.ctl.cfg.dep_dir).unwrap();
        xmr_lez_client::files::TxLog::in_dir(&h.ctl.cfg.dep_dir).append(&e).unwrap();
        h.block(13);
        h.until("finished publish:aa");
        assert_eq!(h.gate_calls.load(Ordering::SeqCst), gated + 1, "a following rerun is not gated");
        let p = h.agr(A).lez_publish;
        assert_eq!((p.stage, p.block, p.can_send), (LezStage::Published, Some(63), false));
        assert_eq!(h.ctl.pending(A, RelayOp::Publish), None);
        assert_eq!(h.count("xmr-lez-relayer", "publish"), 3);
        // Open steps were read by status at blocks 11 to 13; transitional keeps the last values.
        assert!(h.count("xmr-lez-relayer", "status") >= 2);
    }

    #[test]
    fn dropped_resends_at_most_three_times() {
        let h = harness("dropped", &[A]);
        let dropped = format!(r#"3 {{"stage":"dropped","tx":"{T1}"}}"#);
        h.replies("publish", &[dropped.clone(), dropped.clone(), dropped.clone(), dropped.clone(), published(A, T1, 70)]);
        std::fs::write(
            h.bin.join("status.default"),
            format!(
                r#"0 {{"height":"20","publish":{{"stage":"dropped","tx":"{T1}"}},"consume":{{"stage":"not_submitted"}},"records":{{}}}}"#
            ),
        )
        .unwrap();
        h.block(10);
        h.cmd(AddedCommand::LezPublish { agreement_id: A.into() }).unwrap();
        h.until("finished publish:aa");
        for (i, b) in [11u64, 12, 13].iter().enumerate() {
            assert_eq!(h.ctl.pending(A, RelayOp::Publish), Some(Pending::Resend));
            assert_eq!(h.agr(A).lez_publish.resends, i as u32 + 1);
            h.block(*b);
            h.until("finished publish:aa");
        }
        let p = h.agr(A).lez_publish;
        assert_eq!((p.stage, p.resends, p.can_send), (LezStage::Dropped, 3, true), "after 3 resends it waits for the operator");
        assert_eq!(h.ctl.pending(A, RelayOp::Publish), None);
        h.block(14);
        h.quiet(400);
        assert_eq!(h.count("xmr-lez-relayer", "publish"), 4, "one send and three resends");
        assert_eq!(h.gate_calls.load(Ordering::SeqCst), 4, "every resend passed the gate");
        // The operator's next request starts afresh.
        h.cmd(AddedCommand::LezPublish { agreement_id: A.into() }).unwrap();
        assert_eq!(h.agr(A).lez_publish.resends, 0);
        h.until("finished publish:aa");
        assert_eq!(h.agr(A).lez_publish.stage, LezStage::Published);
    }

    #[test]
    fn a_new_mark_drops_queued_runs_and_pauses_once() {
        let h = harness("mark", &[A, B, C]);
        h.replies("publish", &[format!("sleep 1.5 {}", published(B, T1, 61))]);
        h.cmd(AddedCommand::LezPublish { agreement_id: B.into() }).unwrap();
        h.until("started publish:bb");
        // A's publish is queued behind B's.
        h.cmd(AddedCommand::LezPublish { agreement_id: A.into() }).unwrap();
        assert!(h.agr(A).lez_publish.running);
        h.pilot.lez_mark(&h.ctl, A, MarkCause::SuspectReorg, Some("observer-3"));
        let a = h.agr(A);
        assert!(!a.lez_publish.running, "the queued run was dropped");
        assert!(a.marks.suspect_reorg);
        assert_eq!(a.marks.pause, PauseMark::Requested);
        let rec = h.store.pause_record(A).unwrap().unwrap();
        assert_eq!((rec.state, rec.observer.as_deref()), (PauseMark::Requested, Some("observer-3")));
        // The pause runs on the admin lane while B's publish still runs.
        let seen = h.until("finished pause:aa");
        assert!(!seen.iter().any(|l| l == "finished publish:bb"), "the pause did not wait for the relayer: {seen:?}");
        assert_eq!(h.agr(A).marks.pause, PauseMark::Applied);
        h.until("finished publish:bb");
        assert_eq!(h.agr(B).lez_publish.stage, LezStage::Published);
        assert_eq!(h.count("xmr-lez-relayer", "publish"), 1, "A's queued publish never ran");
        let pauses: Vec<String> = h.calls().into_iter().filter(|l| l.contains("consumer-pause")).collect();
        let root = h.dir.join("root");
        assert_eq!(
            pauses,
            [format!(
                "xmr-lez-admin consumer-pause --deployment dev --root {} --app-id xmr-attestation-pilot-alpha --reason SUSPECT_REORG {}",
                root.display(),
                &A[..16]
            )]
        );
        // Refused from now on; a second mark asks for no second pause.
        let e = h.cmd(AddedCommand::LezPublish { agreement_id: A.into() }).unwrap_err();
        assert!(e.contains("SUSPECT_REORG"), "{e}");
        h.pilot.lez_mark(&h.ctl, A, MarkCause::Equivocation, Some("observer-2"));
        assert!(h.agr(A).marks.equivocation);
        h.quiet(400);
        assert_eq!(h.count("xmr-lez-admin", "consumer-pause"), 1, "paused once");
        // A mark found by the gate: C's publish is not sent, and C pauses once.
        h.gate.lock().unwrap()[4].1 = true;
        h.cmd(AddedCommand::LezPublish { agreement_id: C.into() }).unwrap();
        let seen = h.until("finished pause:cc");
        assert!(seen.contains(&"marked cc".to_string()) && seen.contains(&"dropped publish:cc".to_string()), "{seen:?}");
        let c = h.agr(C);
        assert!(c.marks.suspect_reorg && !c.lez_publish.running);
        assert_eq!(c.marks.pause, PauseMark::Applied);
        assert_eq!(h.store.pause_record(C).unwrap().unwrap().observer.as_deref(), Some("observer-5"));
        assert_eq!(h.count("xmr-lez-relayer", "publish"), 1, "C's publish was never sent");
        // After a restart: the marks hold, and no pause is sent again.
        h.ctl.stop();
        let ctl2 = LezCtl::start(
            LezCfg {
                observers: h.ctl.cfg.observers.clone(),
                reads: h.reads.clone(),
                store: h.store.clone(),
                admin: h.ctl.cfg.admin.clone(),
                ..cfg_copy(&h.ctl.cfg)
            },
            &h.pilot,
            Arc::new(ToolRunner::default()),
            true,
        );
        h.pilot.adopt_lez(&ctl2);
        assert!(ctl2.lanes.is_marked(A) && ctl2.lanes.is_marked(C));
        h.pilot.lez_mark(&ctl2, A, MarkCause::SuspectReorg, Some("observer-1"));
        assert!(ctl2.next_event(Duration::from_millis(400)).is_none());
        assert_eq!(h.count("xmr-lez-admin", "consumer-pause"), 2, "one pause for A, one for C, never again");
        ctl2.stop();
    }

    /// fix-pilot, review-pilot L6: a mark whose pause cannot be recorded
    /// says so (red alert) instead of claiming a pause.
    #[test]
    fn a_pause_that_cannot_be_recorded_is_not_claimed() {
        let h = harness("unrecorded", &[A]);
        *h.store.fail_saves.lock().unwrap() = true;
        h.pilot.lez_mark(&h.ctl, A, MarkCause::SuspectReorg, Some("observer-2"));
        let a = h.agr(A);
        assert!(a.marks.suspect_reorg);
        assert!(a.alerts.iter().any(|al| al.text == PAUSE_NOT_RECORDED), "{:?}", a.alerts);
        h.quiet(300);
        assert_eq!(h.count("xmr-lez-admin", "consumer-pause"), 0, "nothing was sent");
    }

    /// fix-pilot, review-pilot L2: `set_mode stagenet` is refused on a
    /// temporary data folder (or a test base), as the start is.
    #[test]
    fn set_mode_stagenet_is_refused_on_a_temporary_data_folder() {
        let dir = std::env::temp_dir().join(format!("xmr-fix-l2-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        std::fs::create_dir_all(dir.join("data")).unwrap();
        let pilot = Pilot::new(Layout::new(dir.join("data"), dir.join("alpha")));
        let e = pilot.handle(&Request { id: "1".into(), command: Command::SetMode(Mode::Stagenet) }).unwrap_err();
        assert!(e.contains("temporary folder") || e.contains("port base"), "{e}");
        assert_eq!(pilot.model.lock().unwrap().mode, Mode::Dev, "the mode is unchanged");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// fix-pilot, review-pilot M2 and M3: another statement in VP for a
    /// verified agreement, found by `status`, marks equivocation (kept in
    /// state and across a restart) and pauses consumption as EQUIVOCATION.
    #[test]
    fn a_foreign_statement_found_by_status_marks_equivocation_and_pauses() {
        let h = harness("foreign", &[A]);
        let f: Value = serde_json::from_str(
            &std::fs::read_to_string(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/lez/live/smoke-status-published-consumed.json"),
            )
            .unwrap(),
        )
        .unwrap();
        let mut out = f["stdout"].clone();
        out["agreement_id"] = json!(A);
        // A statement that is not this agreement's verified package.
        out["records"]["vp"]["statement_hash"] = json!("ee".repeat(32));
        out["consume"] = json!({"stage": "not_submitted"});
        out["records"]["used"] = Value::Null;
        out["records"]["act"] = Value::Null;
        h.replies("status", &[format!("0 {out}")]);
        h.cmd(AddedCommand::LezStatus { agreement_id: Some(A.into()) }).unwrap();
        let a = h.agr(A);
        assert_eq!(a.lez_publish.code_name.as_deref(), Some("AlreadyPublished"));
        assert!(a.marks.equivocation && !a.marks.suspect_reorg, "{:?}", a.marks);
        h.until("finished pause:aa");
        let pauses: Vec<String> = h.calls().into_iter().filter(|l| l.contains("consumer-pause")).collect();
        assert_eq!(pauses.len(), 1, "{pauses:?}");
        assert!(pauses[0].contains("--reason EQUIVOCATION"), "{pauses:?}");
        assert_eq!(h.store.pause_record(A).unwrap().unwrap().why, PauseWhy::Equivocation);
        // A second read finds the same: no second pause.
        h.replies("status", &[format!("0 {out}")]);
        h.cmd(AddedCommand::LezStatus { agreement_id: Some(A.into()) }).unwrap();
        h.quiet(400);
        assert_eq!(h.count("xmr-lez-admin", "consumer-pause"), 1);
    }

    fn cfg_copy(c: &LezCfg) -> LezCfg {
        LezCfg {
            mode: c.mode,
            base: c.base,
            dep_dir: c.dep_dir.clone(),
            root: c.root.clone(),
            coordinator_dir: c.coordinator_dir.clone(),
            programs: c.programs.clone(),
            relayer_env: c.relayer_env.clone(),
            logs: c.logs.clone(),
            admin: c.admin.clone(),
            store: c.store.clone(),
            reads: c.reads.clone(),
            observers: c.observers.clone(),
            set_id: c.set_id.clone(),
            status_timeout: c.status_timeout,
            deployment_every: c.deployment_every,
            depth_every: c.depth_every,
        }
    }

    #[test]
    fn polling_reads_only_open_steps_and_keeps_read_at_height() {
        let h = harness("poll", &[A, B, C, D]);
        h.pilot.with_model(|m| {
            // A: open (submitted). B: published long ago. C: nothing sent. D: failed.
            let a = m.agreements.get_mut(A).unwrap();
            a.lez_publish.stage = LezStage::Submitted;
            a.lez_publish.tx = Some(T1.into());
            let b = m.agreements.get_mut(B).unwrap();
            b.lez_publish.stage = LezStage::Published;
            b.lez_publish.block = Some(5);
            let d = m.agreements.get_mut(D).unwrap();
            d.stage = Stage::Failed;
            d.lez_publish.stage = LezStage::Submitted;
        });
        // No identity poll while dev setup's init runs.
        h.pilot.with_model(|m| {
            m.lez.setup = LezSetupView { phase: SetupPhase::Running, step: Some(SetupStep::Init), code_name: None, detail: String::new() }
        });
        assert_eq!(h.block(200), None);
        assert_eq!(h.reads.height_calls.load(Ordering::SeqCst), 0);
        assert_eq!(h.count("xmr-lez-relayer", "status"), 0);
        h.pilot.with_model(|m| m.lez.setup.phase = SetupPhase::Done);
        // A good read: status for A only, read_at_height 200.
        h.replies(
            "status",
            &[format!(
                r#"0 {{"height":"200","publish":{{"stage":"submitted","tx":"{T1}"}},"consume":{{"stage":"not_submitted"}},"records":{{}}}}"#
            )],
        );
        assert_eq!(h.block(200), Some(200));
        assert_eq!(h.reads.height_calls.load(Ordering::SeqCst), 1);
        let status: Vec<String> = h.calls().into_iter().filter(|l| l.contains(" status ")).collect();
        assert_eq!(status.len(), 1, "{status:?}");
        assert!(status[0].ends_with(&format!("status --app-id xmr-attestation-pilot-alpha --agreement-id {A}")), "{status:?}");
        assert_eq!(h.agr(A).lez_read_at_height, Some(200));
        // Exit 3 and errors keep the last values and the read height.
        h.replies("status", &[r#"3 {"stage":"transitional"}"#.into(), r#"1 {"stage":"error"}"#.into()]);
        h.block(201);
        h.block(202);
        let a = h.agr(A);
        assert_eq!((a.lez_read_at_height, a.lez_publish.stage, a.lez_publish.tx.as_deref()), (Some(200), LezStage::Submitted, Some(T1)));
        assert_eq!(h.count("xmr-lez-relayer", "status"), 3, "only A is read at each block");
        // A relayer `unknown`: the pilot's own identity check sets the sequencer.
        *h.reads.identity_answer.lock().unwrap() = Sequencer::Down;
        h.replies("status", &[r#"1 {"stage":"unknown","sequencer":"unknown"}"#.into()]);
        h.block(203);
        assert_eq!(h.reads.identity_calls.load(Ordering::SeqCst), 1);
        assert_eq!(h.pilot.model.lock().unwrap().lez.sequencer, Sequencer::Down, "down from the identity check, not the relayer's unknown");
        assert_eq!(h.agr(A).lez_read_at_height, Some(200));
        // The same after a publish run's `unknown`.
        h.pilot.with_model(|m| m.lez = ready_view());
        h.replies("publish", &[r#"1 {"stage":"unknown","sequencer":"unknown"}"#.into()]);
        h.cmd(AddedCommand::LezPublish { agreement_id: C.into() }).unwrap();
        h.until("finished publish:cc");
        assert_eq!(h.reads.identity_calls.load(Ordering::SeqCst), 2);
        assert_eq!(h.pilot.model.lock().unwrap().lez.sequencer, Sequencer::Down);
        assert_eq!(h.ctl.pending(C, RelayOp::Publish), Some(Pending::WhenSequencerOk));
        // read_at_height is in pilot-state.json and comes back.
        let saved = agreement::read_state(&h.pilot.layout.mode(Mode::Dev).state_file()).unwrap();
        assert_eq!(saved.agreements.iter().find(|x| x.id == A).unwrap().lez_read_at_height, Some(200));
        assert_eq!(
            h.pilot.state_json()["agreements"].as_array().unwrap().iter().find(|x| x["agreement_id"] == A).unwrap()["lez"]
                ["read_at_height"],
            "200"
        );
    }

    #[test]
    fn the_state_file_keeps_other_keys_and_stores_setup_and_pauses() {
        let dir = std::env::temp_dir().join(format!("xmr-p08-store-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        let layout = Layout::new(dir.join("data"), dir.join("alpha"));
        let md = layout.mode(Mode::Stagenet);
        std::fs::create_dir_all(&md.root).unwrap();
        // P06a's sequencer record is kept by every writer.
        std::fs::write(md.state_file(), r#"{"lez_sequencer":{"pid":123,"start_time":"x"}}"#).unwrap();
        let store = agreement::StateFileStore::new(&layout, Mode::Stagenet);
        let mut p = SetupProgress::default();
        p.ledger = Some("before_send".into());
        store.save_setup_progress(Mode::Stagenet, &p).unwrap();
        assert!(lez_setup::request_pause(&store, A, PauseWhy::Equivocation, Some("observer-2"), Some("node")).unwrap());
        assert!(!lez_setup::request_pause(&store, A, PauseWhy::SuspectReorg, None, None).unwrap(), "never twice");
        let mut ags = BTreeMap::new();
        ags.insert(A.to_string(), attested(A));
        agreement::save_state(&md, true, &ags).unwrap();
        let v: Value = serde_json::from_str(&std::fs::read_to_string(md.state_file()).unwrap()).unwrap();
        assert_eq!(v["lez_sequencer"]["pid"], 123);
        assert_eq!(store.setup_progress(Mode::Stagenet).unwrap().ledger.as_deref(), Some("before_send"));
        assert_eq!(store.pause_record(A).unwrap().unwrap().state, PauseMark::Requested);
        assert_eq!(agreement::read_state(&md.state_file()).unwrap().agreements.len(), 1);
        // The dev file is separate; a missing mode folder refuses the save.
        assert!(store.save_setup_progress(Mode::Dev, &p).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_added_commands_reach_the_engine() {
        let dir = std::env::temp_dir().join(format!("xmr-p08-cmds-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        std::fs::create_dir_all(dir.join("data")).unwrap();
        let pilot = Pilot::new(Layout::new(dir.join("data"), dir.join("alpha")));
        let stopped = "the stack is not running; start it first";
        for c in [
            AddedCommand::LezPublish { agreement_id: A.into() },
            AddedCommand::LezConsume { agreement_id: A.into() },
            AddedCommand::LezStatus { agreement_id: None },
            AddedCommand::LezSetup,
        ] {
            assert_eq!(pilot.handle_added(&c).unwrap_err(), stopped, "{c:?}");
        }
        assert_eq!(pilot.handle_added(&AddedCommand::FunderDetails).unwrap_err(), "funder_details is for stagenet only");
        // reset_dev is accepted while stopped and in dev, refused otherwise.
        pilot.with_model(|m| m.phase = Phase::Running);
        assert_eq!(pilot.handle_added(&AddedCommand::ResetDev).unwrap_err(), "stop the stack before resetting dev");
        let any = crate::protocol::parse_any(r#"{"id":"1","cmd":"status"}"#).unwrap();
        assert_eq!(pilot.handle_any(&any).unwrap()["mode"], "dev");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// X03 (design D2, RS L4): the funder card is never offered in dev. Dev's
    /// state has no funder, even one left in the model, and `funder_details`
    /// is refused there whatever the run holds; in stagenet it needs a
    /// running stack.
    #[test]
    fn the_funder_is_never_offered_in_dev() {
        let dir = std::env::temp_dir().join(format!("xmr-x03-dev-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        std::fs::create_dir_all(dir.join("data")).unwrap();
        let pilot = Pilot::new(Layout::new(dir.join("data"), dir.join("alpha")));
        let stagenet = "5AzcQbQ2PnceVArcbKZCXeLM3NUdndCcM8fA2HLXWHumHhhzSDGMXMi7fTraRku2HBBVegC7ZV1UzGpbGfvCTy1TC4r7vuy";
        pilot.with_model(|m| {
            m.phase = Phase::Running;
            m.funder = Some(Funder { unlocked_atomic: Some(XMR), address: Some(stagenet.into()), ok_to_pay: true });
        });
        assert_eq!(pilot.state_json()["stack"]["funder"], Value::Null);
        assert_eq!(pilot.handle_added(&AddedCommand::FunderDetails).unwrap_err(), payment::funder::STAGENET_ONLY);
        // Stagenet shows the card in state (no address there) and answers
        // funder_details only with a running stack.
        pilot.with_model(|m| m.mode = Mode::Stagenet);
        let st = pilot.state_json();
        assert_eq!(st["stack"]["funder"]["unlocked_xmr"], "1.000000000000");
        assert!(st["stack"]["funder"].get("address").is_none());
        assert_eq!(pilot.handle_added(&AddedCommand::FunderDetails).unwrap_err(), "the stack is not running; start it first");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// fix-pilot, review-pilot M1: a rerun is follow-only (not gated) only
    /// while the relayer's own tx-log will follow the same hash.
    #[test]
    fn a_rerun_follows_only_what_the_tx_log_follows() {
        let dir = std::env::temp_dir().join(format!("xmr-fix-m1-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        std::fs::create_dir_all(&dir).unwrap();
        let (tx, other) = ("ab".repeat(32), "cd".repeat(32));
        let log = xmr_lez_client::files::TxLog::in_dir(&dir);
        let entry = |op: &str, stage: &str, t: Option<&str>| {
            let mut e = xmr_lez_client::files::TxLogEntry::new(op, stage);
            e.agreement_id = Some(A.to_string());
            e.tx = t.map(str::to_string);
            log.append(&e).unwrap();
        };
        assert!(!log_follows(&dir, A, RelayOp::Consume, Some(&tx)), "no log: gated");
        entry("Consume", "submitted", Some(&tx));
        assert!(log_follows(&dir, A, RelayOp::Consume, Some(&tx)));
        assert!(!log_follows(&dir, A, RelayOp::Consume, Some(&other)), "another hash: gated");
        assert!(!log_follows(&dir, A, RelayOp::Publish, Some(&tx)), "another op: gated");
        // The relayer logged `dropped`, then was killed or ended exit 1: its
        // next run sends again, so the rerun is gated.
        entry("Consume", "dropped", Some(&tx));
        assert!(!log_follows(&dir, A, RelayOp::Consume, Some(&tx)));
        entry("Consume", "included", Some(&tx));
        assert!(log_follows(&dir, A, RelayOp::Consume, Some(&tx)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// fix-pilot, E1 Findings 1, 2 and 6: state's `port_base` is the run's
    /// base, `missing` names what is missing, and the LEZ part is no longer
    /// `ok` and ready after a stop.
    #[test]
    fn state_has_the_base_and_what_is_missing_and_lez_is_down_after_stop() {
        let dir = std::env::temp_dir().join(format!("xmr-fix-e1-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        std::fs::create_dir_all(dir.join("data")).unwrap();
        let pilot = Pilot::new(Layout::new(dir.join("data"), dir.join("alpha")));
        let s = pilot.state_json();
        assert_eq!(s["port_base"], json!(crate::layout::base_from_env().unwrap_or(crate::layout::DEFAULT_BASE)));
        // An empty alpha folder: not ok, and `missing` names the programs.
        assert_eq!(s["alpha_dir_ok"], json!(false));
        let missing: Vec<String> = serde_json::from_value(s["missing"].clone()).unwrap();
        assert!(missing.iter().any(|m| m.ends_with("/xmr-observer")), "{missing:?}");
        assert!(missing.iter().any(|m| m.ends_with("/monerod")), "{missing:?}");
        assert!(missing.iter().all(|m| !m.starts_with('/')), "never an absolute path: {missing:?}");
        // The base of the run, not the default.
        pilot.with_model(|m| m.port_base = 19600);
        assert_eq!(pilot.state_json()["port_base"], json!(19600));
        // A ready LEZ view while running; then stop.
        pilot.with_model(|m| {
            m.phase = Phase::Running;
            m.lez = ready_view();
            m.lez.height = Some(40);
            m.lez.started_here = true;
        });
        assert!(pilot.model.lock().unwrap().lez.ready());
        pilot.stop_stack(None);
        let m = pilot.model.lock().unwrap();
        assert_eq!((m.phase, m.lez.sequencer, m.lez.height, m.lez.ready()), (Phase::Stopped, Sequencer::Down, None, false));
        drop(m);
        assert_eq!(pilot.state_json()["lez"]["sequencer"], json!("down"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod f02_tests {
    //! F02: Y01 F1 (R3-D1), a `start` accepted before or during the startup
    //! sweep (the `Cleanup` job) is never dropped by it; and stagenet's
    //! `lez.admin` (R3-D5).
    use super::*;
    use std::os::unix::process::CommandExt;

    /// Kills the stand-in's group and reaps it, also when an assert fails.
    struct Reap(Option<std::process::Child>);
    impl Drop for Reap {
        fn drop(&mut self) {
            if let Some(mut c) = self.0.take() {
                if let Ok(g) = libc::pid_t::try_from(c.id()) {
                    // SAFETY: killpg has no memory preconditions.
                    unsafe { libc::killpg(g, libc::SIGKILL) };
                }
                let _ = c.wait();
            }
        }
    }

    fn scratch(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("xmr-f02-sweep-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(p.join("data")).unwrap();
        std::fs::create_dir_all(p.join("alpha")).unwrap();
        std::fs::canonicalize(&p).unwrap()
    }

    fn start(p: &Arc<Pilot>) -> Result<Value, String> {
        p.handle(&Request { id: "1".into(), command: Command::Start })
    }

    /// Y01's race, made exact: the start is accepted while the sweep is
    /// queued, and the sweep then finds a stale dev stack (a coordinator
    /// command an earlier run left, here a shell loop naming the dev
    /// coordinator folder). Before the fix the sweep turned `starting` into
    /// `stopping`, then `stopped`, and the queued start returned without a
    /// word. Needs `ps` (sandbox off), as the other sweep tests.
    #[test]
    fn a_start_accepted_before_the_startup_sweep_is_not_dropped_by_it() {
        let dir = scratch("before");
        let layout = Layout::new(dir.join("data"), dir.join("alpha"));
        let coord = layout.mode(Mode::Dev).coordinator_dir();
        std::fs::create_dir_all(&coord).unwrap();
        let child = std::process::Command::new("/bin/sh")
            .args(["-c", "while :; do sleep 1; done", "stale", "--data"])
            .arg(&coord)
            .process_group(0)
            .spawn()
            .unwrap();
        let pid = child.id();
        let mut guard = Reap(Some(child));
        let deadline = Instant::now() + Duration::from_secs(5);
        while !crate::procs::ps_all().iter().any(|e| e.pid == pid && crate::procs::has_arg_pair(&e.args, "--data", &coord)) {
            assert!(Instant::now() < deadline, "the stand-in does not show in ps");
            thread::sleep(Duration::from_millis(50));
        }
        let pilot = Pilot::new(layout);
        pilot.with_model(|m| m.alpha_ok = true);
        assert_eq!(start(&pilot), Ok(json!({})));
        assert_eq!(pilot.model.lock().unwrap().phase, Phase::Starting);
        // The startup sweep, as the stack worker runs it first.
        pilot.cleanup();
        // It stopped the stale command with its group...
        let gone = guard.0.as_mut().unwrap().try_wait().unwrap().is_some() || {
            thread::sleep(Duration::from_millis(500));
            guard.0.as_mut().unwrap().try_wait().unwrap().is_some()
        };
        assert!(gone, "the sweep did not stop the stale command");
        // ...and the accepted start is still `starting`, so its queued job
        // runs (`start_stack` goes on only from `starting`).
        let m = pilot.model.lock().unwrap();
        assert_eq!((m.phase, m.detail.as_str()), (Phase::Starting, "Starting…"));
        drop(m);
        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// R3-D5: stagenet's state carries `lez.admin`; dev's has none. The
    /// composed command splits, in `sh`, into exactly the words the pilot's
    /// own admin run uses: `env -i`, the passed variables, the tool, the
    /// subcommand, the deployment, its root (with a space) and the app id.
    #[test]
    fn stagenet_state_has_the_operators_command_parts_and_dev_has_none() {
        let dir = scratch("admin");
        let data = dir.join("data dir");
        std::fs::create_dir_all(&data).unwrap();
        let alpha = dir.join("alpha");
        let layout = Layout::with_programs(data.clone(), alpha.clone(), crate::layout::Programs::in_alpha(&alpha));
        let pilot = Pilot::new(layout);
        assert!(pilot.state_json()["lez"].get("admin").is_none(), "dev sends no lez.admin");
        pilot.with_model(|m| m.mode = Mode::Stagenet);
        let st = pilot.state_json();
        let admin = &st["lez"]["admin"];
        let (prefix, args) = (admin["prefix"].as_str().unwrap(), admin["args"].as_str().unwrap());
        let tool = alpha.join("target/release/xmr-lez-admin");
        assert!(prefix.starts_with("env -i ") && prefix.ends_with(&crate::state::sh_quote(&tool.to_string_lossy())), "{prefix}");
        let root = data.join("stagenet/lez");
        assert_eq!(args, format!("--deployment stagenet --root {} --app-id xmr-attestation-pilot-alpha", crate::state::sh_quote(&root.to_string_lossy())));
        let command = format!("{prefix} consumer-pause {args} --reason \"SUSPECT_REORG 0123456789abcdef\"");
        let out = std::process::Command::new("/bin/sh").arg("-c").arg(format!("set -- {command}; printf '%s\\n' \"$@\"")).output().unwrap();
        let words: Vec<String> = String::from_utf8(out.stdout).unwrap().lines().map(str::to_owned).collect();
        let mut want = vec!["env".to_string(), "-i".into()];
        want.extend(ToolEnv::from_process(Tool::Admin).vars().iter().map(|(k, v)| format!("{k}={v}")));
        want.extend([tool.to_string_lossy().into_owned(), "consumer-pause".into(), "--deployment".into(), "stagenet".into(), "--root".into()]);
        want.extend([root.to_string_lossy().into_owned(), "--app-id".into(), "xmr-attestation-pilot-alpha".into(), "--reason".into(), "SUSPECT_REORG 0123456789abcdef".into()]);
        assert_eq!(words, want);
        assert!(want.iter().all(|w| !w.starts_with("XMR_")), "no XMR_ variable reaches the tool");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// R3-D5 live: the pause and unpause commands composed from stagenet's
    /// `lez.admin` run verbatim through `sh -c`, from `/` and with an empty
    /// environment but `PATH`, against a scratch app-stagenet deployment
    /// that `xmr-lez-admin` set up at `$XMR_F02_LIVE_DATA/stagenet/lez`
    /// (resources `$XMR_F02_LIVE_RES`). The prefix carries this process's
    /// `PATH`, `HOME` and `TMPDIR`, as the pilot's own admin runs do.
    #[test]
    #[ignore = "needs a set-up app-stagenet deployment (XMR_F02_LIVE_DATA, XMR_F02_LIVE_RES) and the sandbox off"]
    fn live_the_operators_pause_and_unpause_run_as_shown() {
        let var = |k: &str| PathBuf::from(std::env::var_os(k).unwrap_or_else(|| panic!("{k} is required")));
        let layout = Layout::in_resources(var("XMR_F02_LIVE_DATA"), var("XMR_F02_LIVE_RES"));
        let admin = operator_admin(&layout);
        println!("PREFIX {}\nARGS {}", admin.prefix, admin.args);
        let steps = [("consumer-pause", " --reason \"SUSPECT_REORG 0123456789abcdef\"", true), ("consumer-unpause", "", false)];
        for (sub, rest, paused) in steps {
            let command = format!("{} {sub} {}{rest}", admin.prefix, admin.args);
            println!("COMMAND {command}");
            let out = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(&command)
                .current_dir("/")
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
            println!("EXIT {:?}\nSTDOUT {}\nSTDERR {}", out.status.code(), stdout.trim(), String::from_utf8_lossy(&out.stderr).trim());
            assert!(out.status.success(), "{sub} failed");
            let v: Value = serde_json::from_str(stdout.trim()).unwrap();
            assert_eq!(v["paused"], json!(paused), "{sub}: {v}");
            assert_eq!(v["cfg"]["paused"], json!(paused), "{sub}: CFG read back");
        }
    }

    /// R3-D1, the job queue's order: start, stop, start, where the first
    /// start's job had not run yet (it waits behind the sweep, or it was
    /// being cancelled). The jobs then run as start 1, stop, start 2:
    /// start 1's job must not start (start 2 does), and the stop must not
    /// take start 2's `starting` away, or start 2 would be dropped.
    #[test]
    fn start_stop_start_ends_with_the_second_start_queued_to_run() {
        let dir = scratch("gen");
        let pilot = Pilot::new(Layout::new(dir.join("data"), dir.join("alpha")));
        pilot.with_model(|m| m.alpha_ok = true);
        let stop = |p: &Arc<Pilot>| p.handle(&Request { id: "2".into(), command: Command::Stop });
        assert_eq!(start(&pilot), Ok(json!({})));
        assert_eq!(stop(&pilot), Ok(json!({})));
        // The sweep ends (an empty data folder: nothing to stop), so the
        // stop's `stopping` becomes `stopped`, and a start is accepted.
        pilot.cleanup();
        assert_eq!(pilot.model.lock().unwrap().phase, Phase::Stopped);
        assert_eq!(start(&pilot), Ok(json!({})));
        assert_eq!(pilot.model.lock().unwrap().start_gen, 2);
        // The queued jobs, in order.
        pilot.start_stack(Mode::Dev, 1);
        assert_eq!(pilot.model.lock().unwrap().phase, Phase::Starting, "start 1's job did nothing");
        pilot.stop_stack_for(None, Some(1));
        assert_eq!(pilot.model.lock().unwrap().phase, Phase::Starting, "the stop left start 2 alone");
        // A stop after start 2 is a stop of start 2.
        pilot.with_model(|m| m.phase = Phase::Stopping);
        pilot.stop_stack_for(None, Some(2));
        assert_eq!(pilot.model.lock().unwrap().phase, Phase::Stopped);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// While the sweep shows `stopping`, a start is accepted (and the
    /// sweep's progress keeps it `starting`); a user's stop still refuses
    /// one, as before.
    #[test]
    fn a_start_during_the_startup_sweep_is_accepted_and_a_users_stop_still_refuses_one() {
        let dir = scratch("during");
        let pilot = Pilot::new(Layout::new(dir.join("data"), dir.join("alpha")));
        pilot.with_model(|m| {
            m.alpha_ok = true;
            m.sweeping = true;
        });
        pilot.sweep_progress("Stopping a dev stack that an earlier run left behind…");
        assert_eq!(pilot.model.lock().unwrap().phase, Phase::Stopping);
        assert_eq!(start(&pilot), Ok(json!({})));
        pilot.sweep_progress("Stopping a stagenet stack that an earlier run left behind…");
        {
            let m = pilot.model.lock().unwrap();
            assert_eq!(m.phase, Phase::Starting, "the sweep's progress keeps the start");
            assert!(m.detail.starts_with("Stopping a stagenet stack"), "{}", m.detail);
        }
        // A second start is refused as for any start in progress.
        assert_eq!(start(&pilot), Err("the stack is already running".into()));
        // A user's stop (no sweep): `stopping` still refuses a start.
        pilot.with_model(|m| {
            m.sweeping = false;
            m.phase = Phase::Stopping;
        });
        assert_eq!(start(&pilot), Err("the stack is stopping; start it again once it has stopped".into()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// VR1-1: the user quits (the backend's `shutdown`, or stdin ends) while
    /// a start accepted during the startup sweep waits behind it. `exit()`
    /// sets `cancel_start` and queues `Exit` behind that start; the start's
    /// job must then not run. Before the fix it cleared the exit's cancel
    /// and went on with the start (with an empty alpha folder it reached
    /// the programs check; with real programs it would have started the
    /// stack while the pilot exits). No worker thread, no port, no `ps`.
    #[test]
    fn vr1_a_start_queued_behind_the_sweep_does_not_run_after_the_exit() {
        let dir = scratch("vr1-exit");
        let pilot = Pilot::new(Layout::new(dir.join("data"), dir.join("alpha")));
        pilot.with_model(|m| {
            m.alpha_ok = true;
            m.sweeping = true;
        });
        // The sweep found a stale stack: `stopping`; a start is accepted.
        pilot.sweep_progress("Stopping a dev stack that an earlier run left behind…");
        assert_eq!(start(&pilot), Ok(json!({})));
        // `exit()` up to its `Job::Exit` (queued behind the start's job).
        pilot.exiting.store(true, Ordering::SeqCst);
        pilot.cancel_start.store(true, Ordering::SeqCst);
        // The worker: the sweep ends, then the queued start, then the exit.
        pilot.with_model(|m| m.sweeping = false);
        pilot.start_stack(Mode::Dev, 1);
        let (phase, detail) = {
            let m = pilot.model.lock().unwrap();
            (m.phase, m.detail.clone())
        };
        assert!(
            pilot.cancel_start.load(Ordering::SeqCst),
            "the queued start cleared the exit's cancel and ran on: phase {phase:?}, detail {detail:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// VR1-1 with the real stack worker and `exit()`: a stale dev command
    /// (ignoring SIGTERM, so the sweep needs about a second for it) keeps
    /// the startup sweep busy; a start is accepted during the sweep (R3-D1),
    /// then the pilot exits (`shutdown`). The worker then runs the sweep's
    /// end, the queued start, and only then the exit. The start must not
    /// run: `start_stack` writes `alpha_ok` from the programs (false here),
    /// so a flipped `alpha_ok` shows that it did. Needs `ps` (sandbox off);
    /// no port.
    #[test]
    fn vr1_exit_during_the_sweep_with_a_start_queued_does_not_run_the_start() {
        let dir = scratch("vr1-worker");
        let layout = Layout::new(dir.join("data"), dir.join("alpha"));
        let coord = layout.mode(Mode::Dev).coordinator_dir();
        std::fs::create_dir_all(&coord).unwrap();
        let child = std::process::Command::new("/bin/sh")
            .args(["-c", "trap '' TERM; while :; do sleep 0.1; done", "stale", "--data"])
            .arg(&coord)
            .process_group(0)
            .spawn()
            .unwrap();
        let pid = child.id();
        let _guard = Reap(Some(child));
        let deadline = Instant::now() + Duration::from_secs(5);
        while !crate::procs::ps_all().iter().any(|e| e.pid == pid && crate::procs::has_arg_pair(&e.args, "--data", &coord)) {
            assert!(Instant::now() < deadline, "the stand-in does not show in ps");
            thread::sleep(Duration::from_millis(50));
        }
        let pilot = Pilot::new(layout);
        pilot.with_model(|m| m.alpha_ok = true);
        let (out, _writer) = crate::outbox::Outbox::start(Box::new(std::io::sink()), || json!({}), || {});
        pilot.start(out);
        let deadline = Instant::now() + Duration::from_secs(5);
        while pilot.model.lock().unwrap().phase != Phase::Stopping {
            assert!(Instant::now() < deadline, "the sweep did not show stopping");
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(start(&pilot), Ok(json!({})), "R3-D1: accepted during the sweep");
        let t = Instant::now();
        pilot.exit();
        let m = pilot.model.lock().unwrap();
        let (phase, alpha_ok) = (m.phase, m.alpha_ok);
        drop(m);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(alpha_ok, "the queued start ran after exit() (alpha_ok rewritten; phase now {phase:?}; exit took {:.1} s)", t.elapsed().as_secs_f64());
    }

    /// VD-11: the installed app's missing or unsafe programs are named and
    /// the user is told to reinstall; a developer's alpha folder keeps its
    /// own text. Both the detail and the start's refusal.
    #[test]
    fn vd11_the_installed_app_says_to_reinstall_not_the_alpha_folder() {
        let dir = scratch("vd11");
        let res = dir.join("res");
        std::fs::create_dir_all(&res).unwrap();
        let layout = Layout::with_programs(dir.join("data"), res.clone(), crate::layout::Programs::in_resources(&res));
        let pilot = Pilot::new(layout);
        let detail = pilot.model.lock().unwrap().detail.clone();
        assert!(detail.starts_with("Some of the app's own programs are missing or unsafe ("), "{detail}");
        assert!(detail.contains("monerod") && detail.ends_with("; reinstall XMR Attestation (Alpha)."), "{detail}");
        assert!(!detail.contains("alpha folder"), "{detail}");
        let e = start(&pilot).unwrap_err();
        assert!(e.starts_with("some of the app's own programs are missing or unsafe (") && e.ends_with("reinstall XMR Attestation (Alpha)"), "{e}");
        let alpha = Pilot::new(Layout::new(dir.join("data2"), dir.join("alpha")));
        assert_eq!(alpha.model.lock().unwrap().detail, "The alpha's programs are missing from the alpha folder.");
        assert_eq!(start(&alpha), Err("the alpha's programs are missing from the alpha folder".into()));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod d3_tests {
    //! P1b (0.2.1, design D3, D4, 3.5): agreements set up with, and closed
    //! at, the observers that run; a waiting observer that joins; the busy
    //! words. A dev run whose `xmr-coordinator` is a stand-in (a shell
    //! script that logs each command and answers it from a file), with
    //! `sleep` processes as the observers that run. Nothing listens: the
    //! observers' API ports (the run's base 19900) refuse at once.
    use super::*;
    use crate::state::Busy;
    use std::collections::BTreeSet;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command as Cmd;
    use std::sync::atomic::AtomicU32;

    static N: AtomicU32 = AtomicU32::new(0);
    const ID: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
    const BASE: u16 = 19900;

    /// `xmr-coordinator CMD …`: answers `CMD.<n>.reply` for its n-th call,
    /// else `CMD.reply`; logs the command.
    const STAND_IN_COORDINATOR: &str = r#"#!/bin/sh
d=$(cd "$(dirname "$0")" && pwd)
cmd=$1
echo "$cmd" >> "$d/calls.log"
echo "$*" >> "$d/args.log"
n=$(cat "$d/$cmd.n" 2>/dev/null || echo 0); n=$((n+1)); echo $n > "$d/$cmd.n"
f="$d/$cmd.$n.reply"; [ -f "$f" ] || f="$d/$cmd.reply"
if [ -f "$f" ]; then cat "$f"; exit 0; fi
echo '{"status":"error","detail":"no reply"}'; exit 1
"#;

    /// `xmr-observer`: the node looks of the join (a fingerprint, or a
    /// tls-verify line, from a file per host), and `serve`, which prints
    /// the ready line and sleeps.
    const STAND_IN_OBSERVER: &str = r#"#!/bin/sh
d=$(cd "$(dirname "$0")" && pwd)
echo "$1 $2" >> "$d/observer-calls.log"
case "$1" in
  tls-fingerprint) cat "$d/fp.${2%%:*}"; exit 0;;
  tls-verify) cat "$d/verify.${2%%:*}"; exit 0;;
  serve) id=$(basename "$3"); echo "{\"event\":\"ready\",\"observer_id\":\"$id\"}"; exec sleep 120;;
esac
exit 2
"#;

    struct T {
        dir: PathBuf,
        bin: PathBuf,
        pilot: Arc<Pilot>,
        run: Arc<Run>,
    }

    impl Drop for T {
        fn drop(&mut self) {
            for p in self.run.observers.lock().unwrap_or_else(|e| e.into_inner()).iter_mut().flatten() {
                p.terminate_group(Duration::from_secs(1));
            }
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    impl T {
        fn reply(&self, cmd: &str, n: Option<u32>, v: Value) {
            let name = match n {
                Some(n) => format!("{cmd}.{n}.reply"),
                None => format!("{cmd}.reply"),
            };
            std::fs::write(self.bin.join(name), format!("{v}\n")).unwrap();
        }
        fn calls(&self, cmd: &str) -> usize {
            std::fs::read_to_string(self.bin.join("calls.log")).unwrap_or_default().lines().filter(|l| *l == cmd).count()
        }
        fn agr(&self) -> Agr {
            self.pilot.agreement(ID).expect("the agreement")
        }
        fn set(&self, f: impl FnOnce(&mut Agr)) {
            self.pilot.update(ID, f);
        }
        /// Observer `i` (1 to 5) runs: a `sleep` in its slot.
        fn running(&self, i: usize) {
            let child = crate::procs::spawn_in_own_group(Cmd::new("/bin/sleep").arg("120")).unwrap();
            self.run.observers.lock().unwrap()[i - 1] = Some(crate::procs::Proc { name: format!("observer-{i}"), child });
        }
        fn health(&self, i: usize, health: &str, busy: Option<Busy>) {
            self.pilot.with_model(|m| {
                m.observers[i - 1].health = health.into();
                m.observers[i - 1].busy = busy;
            });
        }
    }

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xmr-p1b-{tag}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.canonicalize().unwrap()
    }

    fn setup() -> Setup {
        let reg = crate::package::tests::registry();
        Setup {
            deployment: xmr_pilot_json::registry_json(&reg),
            registry: reg,
            api_pins: vec![[7; 32]; OBSERVERS],
            node_pins: BTreeMap::new(),
            port_base: Some(BASE),
        }
    }

    fn stand_ins(dir: &std::path::Path) -> (Layout, PathBuf) {
        let layout = Layout::new(dir.join("data"), dir.join("alpha"));
        let bin = layout.programs.coordinator.parent().unwrap().to_path_buf();
        std::fs::create_dir_all(&bin).unwrap();
        for (p, text) in [(&layout.programs.coordinator, STAND_IN_COORDINATOR), (&layout.programs.observer, STAND_IN_OBSERVER)] {
            std::fs::write(p, text).unwrap();
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        (layout, bin)
    }

    /// A dev run with the agreement `ID` checked on LEZ (bootstrap may run)
    /// and observers `running` started.
    fn dev(tag: &str, running: &[usize], a: Agr) -> T {
        let dir = scratch(tag);
        let (layout, bin) = stand_ins(&dir);
        let md = layout.mode(Mode::Dev);
        std::fs::create_dir_all(md.coordinator_dir().join("agreements").join(ID)).unwrap();
        let run = Arc::new(Run::with_plan(&layout, md, &setup(), StartPlan::dev()).unwrap());
        let pilot = Pilot::new(layout);
        pilot.with_model(|m| {
            m.agreements.insert(ID.into(), a);
        });
        let t = T { dir, bin, pilot, run };
        for i in running {
            t.running(*i);
        }
        t
    }

    fn checked() -> Agr {
        let mut a = Agr::new(ID, 5_000_000_000, 1_796_823_000, 10);
        a.lez_agreement =
            crate::state::LezAgreementStep { stage: LezStage::Applied, code: None, code_name: None, block: Some(5), created_at_lez_height: Some(5) };
        a.lez_agreement_checked = true;
        a
    }

    fn results(r: &[(usize, &str)]) -> Value {
        let m: serde_json::Map<String, Value> = r.iter().map(|(i, s)| (format!("observer-{i}"), json!(s))).collect();
        json!({"agreement_id": ID, "accepted": r.iter().filter(|(_, s)| *s == "ok").count(), "results": m})
    }

    fn ids(l: &[usize]) -> BTreeSet<String> {
        l.iter().map(|i| format!("observer-{i}")).collect()
    }

    /// D3 with four running (observer-2 waits for a node): the bootstrap is
    /// done at four, the candidate is posted by them, and observer-2 is
    /// never part of the agreement or an alert.
    #[test]
    fn four_running_set_up_post_and_ask_only_their_observers() {
        let t = dev("four", &[1, 3, 4, 5], checked());
        t.reply("bootstrap", None, results(&[(1, "ok"), (2, "unreachable connection refused"), (3, "ok"), (4, "ok"), (5, "ok")]));
        t.pilot.bootstrap_step(&t.run, &t.agr());
        let a = t.agr();
        assert_eq!(a.stage, Stage::Bootstrapped);
        assert_eq!(a.observers_in, Some(ids(&[1, 3, 4, 5])));
        assert!(a.detail.starts_with("4 of 5 observers have the agreement (observer-2 did not take it in time); pay it"), "{}", a.detail);
        assert!(a.takes_more());
        assert_eq!(a.view().observers[1].friendly, wording::NOT_TAKEN_YET);
        // The candidate: the coordinator lists only the four; posted at three.
        t.set(|x| x.set(Stage::Confirming, "mined"));
        t.reply("candidate", None, json!({"candidate": {"txid": "ab".repeat(32), "output_index": "0"}, "results": {"observer-1": "ok", "observer-3": "ok", "observer-4": "ok", "observer-5": "retryable DaemonBehind"}}));
        t.pilot.find_candidate(&t.run, &t.agr());
        let a = t.agr();
        assert!(a.candidate_posted && a.stage == Stage::Confirming);
        assert!(!a.takes_more(), "no more bootstrap passes once the candidate is posted");
        assert_eq!(a.view().observers[1].friendly, wording::NOT_IN_AGREEMENT);
        // An attest reply from outside the set is not shown and raises no
        // alert; a busy observer is named in the detail (design 3.6).
        t.health(4, "busy attest 1796823000", Some(Busy { what: "attest".into(), since: 1_796_823_000 }));
        t.set(|x| x.set(Stage::Attesting, "asking"));
        t.reply("attest", None, json!({"status": "pending", "signatures": 2, "replies": {"observer-1": "signed", "observer-3": "signed", "observer-2": "rejected StatementMismatch"}}));
        t.reply("show", None, json!({"observers": {}}));
        t.pilot.attest_step(&t.run, &t.agr());
        let a = t.agr();
        assert!(a.alerts.is_empty(), "{:?}", a.alerts);
        assert_eq!(a.detail, "2 of 3 signatures so far; observer-4 is busy checking the payment");
        assert_eq!(a.slots["observer-2"].reply, "unreachable", "the bootstrap's answer, not the attest's");
        assert_eq!(t.calls("bootstrap"), 1);
    }

    /// D3 with three running: done at three; a refusal below three is a
    /// failure, as in 0.2.0.
    #[test]
    fn three_running_are_enough_and_a_refusal_below_three_fails() {
        let t = dev("three", &[1, 3, 4], checked());
        let r = results(&[(1, "ok"), (2, "unreachable refused"), (3, "ok"), (4, "ok"), (5, "unreachable refused")]);
        t.reply("bootstrap", None, r);
        t.pilot.bootstrap_step(&t.run, &t.agr());
        let a = t.agr();
        assert_eq!((a.stage, a.observers_in.clone()), (Stage::Bootstrapped, Some(ids(&[1, 3, 4]))));
        t.set(|x| x.set(Stage::Confirming, "mined"));
        t.reply("candidate", None, json!({"candidate": {"txid": "ab".repeat(32), "output_index": "0"}, "results": {"observer-1": "ok", "observer-3": "ok", "observer-4": "ok"}}));
        t.pilot.find_candidate(&t.run, &t.agr());
        assert!(t.agr().candidate_posted);

        let t = dev("refused", &[1, 3, 4], checked());
        t.reply("bootstrap", None, results(&[(1, "ok"), (2, "unreachable refused"), (3, "rejected NotAfterTooFar"), (4, "ok"), (5, "unreachable")]));
        t.pilot.bootstrap_step(&t.run, &t.agr());
        let a = t.agr();
        assert_eq!(a.stage, Stage::Failed);
        assert!(a.alerts[0].text.contains("refused by observer-3 (NotAfterTooFar)"), "{:?}", a.alerts);

        // Fewer than three run: it waits, it does not fail.
        let t = dev("two", &[1, 3], checked());
        t.reply("bootstrap", None, results(&[(1, "ok"), (2, "unreachable"), (3, "ok"), (4, "unreachable"), (5, "unreachable")]));
        t.pilot.bootstrap_step(&t.run, &t.agr());
        let a = t.agr();
        assert_eq!((a.stage, a.detail.as_str()), (Stage::Created, "waiting: only 2 observers run"));
    }

    /// K2 (I1): `show` skips an observer the pilot saw busy (`--skip`),
    /// whose last answer then stays; attested comes before `show`.
    #[test]
    fn show_skips_a_busy_observer_and_attested_comes_first() {
        let t = dev("skip", &[1, 2, 3, 4, 5], checked());
        t.reply("bootstrap", None, results(&[(1, "ok"), (2, "ok"), (3, "ok"), (4, "ok"), (5, "ok")]));
        t.pilot.bootstrap_step(&t.run, &t.agr());
        let before = t.agr().slots["observer-4"].reply.clone();
        t.health(4, "busy prescan 1796823000", Some(Busy { what: "prescan".into(), since: 1_796_823_000 }));
        t.reply("show", None, json!({"observers": {"observer-1": {"phase": "signed"}, "observer-4": {"skipped": "busy"}}}));
        t.pilot.show(&t.run, ID);
        let args = std::fs::read_to_string(t.bin.join("args.log")).unwrap();
        let show = args.lines().find(|l| l.starts_with("show ")).expect("show ran");
        assert!(show.ends_with(&format!("--agreement {ID} --skip observer-4")), "{show}");
        assert_eq!(t.agr().slots["observer-4"].reply, before, "a skipped observer keeps its last answer");
        assert_eq!(t.agr().slots["observer-1"].reply, "signed");
        // The order in attest_step (a check of the source): attested is
        // marked before show asks anyone.
        let src = include_str!("engine.rs");
        let step = &src[src.find("fn attest_step").unwrap()..src.find("fn finish_attested").unwrap()];
        let (fin, show) = (step.rfind("self.finish_attested(run, &a.id)").unwrap(), step.rfind("self.show(run, &a.id)").unwrap());
        assert!(fin < show, "attest_step calls show before finish_attested");
    }

    /// K2 (0.2.1): the gate waits out one request an observer may still be
    /// running (D12), then the read.
    #[test]
    fn the_gate_waits_out_one_running_request() {
        assert_eq!(gate_timeout(Mode::Dev), Duration::from_secs(95));
        assert_eq!(gate_timeout(Mode::Stagenet), Duration::from_secs(155));
    }

    /// K2 (0.2.1): the watch's `show` waits while a LEZ publish or consume
    /// of the agreement runs (its gate reads every observer itself).
    #[test]
    fn the_watch_waits_while_a_lez_step_runs() {
        let t = dev("watch", &[1, 2, 3, 4, 5], checked());
        t.reply("show", None, json!({"observers": {}}));
        t.set(|x| {
            x.set(Stage::Attested, "attested");
            x.last_watch = None;
            x.lez_publish.running = true;
        });
        t.pilot.watch_step(&t.run, &t.agr());
        assert_eq!(t.calls("show"), 0, "show beside a running publish");
        assert!(t.agr().last_watch.is_none(), "asked as soon as it ends");
        t.set(|x| {
            x.lez_publish.running = false;
            x.lez_consume.running = true;
        });
        t.pilot.watch_step(&t.run, &t.agr());
        assert_eq!(t.calls("show"), 0, "show beside a running consume");
        t.set(|x| x.lez_consume.running = false);
        t.pilot.watch_step(&t.run, &t.agr());
        assert_eq!(t.calls("show"), 1);
    }

    /// D3 as written (VR V1, section 17): a refused first bootstrap pass
    /// fails the agreement with 0.2.0's red alert even when four accept;
    /// the refusing observer is never asked again.
    #[test]
    fn a_refused_bootstrap_fails_even_when_three_or_more_accept() {
        for reason in ["AgreementConflict", "ViewKeyMismatch", "WrongObserverSet"] {
            let t = dev("refused-four", &[1, 2, 3, 4, 5], checked());
            t.reply("bootstrap", None, results(&[(1, "ok"), (2, &format!("rejected {reason}")), (3, "ok"), (4, "ok"), (5, "ok")]));
            t.pilot.bootstrap_step(&t.run, &t.agr());
            let a = t.agr();
            assert_eq!((a.stage, a.detail.clone()), (Stage::Failed, format!("refused by observer-2 ({reason})")));
            let alert = format!("The agreement cannot reach five observers: refused by observer-2 ({reason}).");
            assert!(a.alerts.iter().any(|al| al.text == alert && al.level == Level::Error), "{reason}: {:?}", a.alerts);
            assert!(!a.takes_more(), "{reason}: no later pass asks the refusing observer again");
            assert_eq!(t.calls("bootstrap"), 1);
        }
    }

    /// Section 17 (V1): a refusal in a later bootstrap pass does not fail
    /// the agreement. The observer is left out of `observers_in`, is never
    /// asked again for it (`--skip`, no merge pass for it), and a red alert
    /// names it and its reason; the agreement carries on (paid here).
    #[test]
    fn a_refusal_in_a_later_pass_leaves_that_observer_out() {
        let t = dev("refused-late", &[1, 2, 3, 4, 5], checked());
        t.reply("bootstrap", Some(1), results(&[(1, "ok"), (2, "unreachable timed out"), (3, "ok"), (4, "ok"), (5, "unreachable timed out")]));
        t.pilot.bootstrap_step(&t.run, &t.agr());
        assert!(t.agr().stage == Stage::Bootstrapped && t.agr().takes_more());
        for i in 1..=5 {
            t.health(i, "ok", None);
        }
        // The later pass, after the payment: observer-2 refuses, observer-5
        // still times out.
        t.set(|x| {
            x.last_merge = None;
            x.set(Stage::WaitingPayment, "paid");
        });
        t.reply("bootstrap", Some(2), results(&[(1, "ok"), (2, "rejected AgreementConflict"), (3, "ok"), (4, "ok"), (5, "unreachable timed out")]));
        assert!(t.pilot.merge_due(&t.run, &t.agr()));
        t.pilot.step(&t.run, ID);
        let a = t.agr();
        assert_eq!(a.stage, Stage::WaitingPayment, "the agreement carries on");
        assert_eq!(a.observers_in, Some(ids(&[1, 3, 4])), "a refusal never joins the agreement");
        assert_eq!(a.refused_later, ids(&[2]));
        let alert = "observer-2 refused the agreement (AgreementConflict); it is left out of this agreement and not asked again, and the agreement carries on with the observers that took it";
        assert_eq!(a.alerts.iter().filter(|al| al.text == alert && al.level == Level::Error).count(), 1, "{:?}", a.alerts);
        assert!(!a.alerts.iter().any(|al| al.text.starts_with("The agreement cannot reach")), "{:?}", a.alerts);
        assert_eq!(a.view().observers[1].friendly, "refused (AgreementConflict)");
        assert!(a.takes_more(), "observer-5 may still join");
        // The next pass skips observer-2 and merges observer-5.
        t.reply("bootstrap", Some(3), results(&[(1, "ok"), (2, "rejected AgreementConflict"), (3, "ok"), (4, "ok"), (5, "ok")]));
        t.set(|x| {
            x.last_merge = None;
            x.next_try = None;
        });
        assert!(t.pilot.merge_due(&t.run, &t.agr()));
        t.pilot.step(&t.run, ID);
        let args = std::fs::read_to_string(t.bin.join("args.log")).unwrap();
        let boots: Vec<&str> = args.lines().filter(|l| l.starts_with("bootstrap ")).collect();
        assert_eq!(boots.len(), 3, "{args}");
        assert!(!boots[1].contains("--skip"), "{}", boots[1]);
        assert!(boots[2].ends_with(&format!("--agreement {ID} --skip observer-2")), "{}", boots[2]);
        let a = t.agr();
        assert_eq!((a.stage, a.observers_in.clone()), (Stage::WaitingPayment, Some(ids(&[1, 3, 4, 5]))));
        assert_eq!(a.alerts.len(), 1, "no second alert: {:?}", a.alerts);
        assert!(!a.takes_more(), "nobody left to ask");
        t.set(|x| x.last_merge = None);
        assert!(!t.pilot.merge_due(&t.run, &t.agr()), "observer-2 is not asked again");
        // Kept across a restart.
        let back = Agr::from_persist(&a.to_persist()).unwrap();
        assert_eq!((back.refused_later, back.observers_in), (ids(&[2]), Some(ids(&[1, 3, 4, 5]))));
        // In the Bootstrapped stage the detail names it.
        let t = dev("refused-late-detail", &[1, 2, 3, 4, 5], checked());
        t.reply("bootstrap", Some(1), results(&[(1, "ok"), (2, "unreachable timed out"), (3, "ok"), (4, "ok"), (5, "ok")]));
        t.reply("bootstrap", Some(2), results(&[(1, "ok"), (2, "rejected ViewKeyMismatch"), (3, "ok"), (4, "ok"), (5, "ok")]));
        t.pilot.bootstrap_step(&t.run, &t.agr());
        t.pilot.merge_step(&t.run, &t.agr());
        let a = t.agr();
        assert_eq!(a.stage, Stage::Bootstrapped);
        assert_eq!(a.detail, "4 of 5 observers have the agreement (observer-2 refused it); pay it");
        assert!(a.alerts[0].text.starts_with("observer-2 refused the agreement (ViewKeyMismatch); it is left out"), "{:?}", a.alerts);
    }

    /// VR2 W5: a later-pass refusal whose reason is not a reason code is
    /// still a refusal (the raw prefix, as the first pass): left out, not
    /// asked again, its red alert with the reason as recorded.
    #[test]
    fn a_later_refusal_with_a_non_conforming_reason_is_still_a_refusal() {
        let t = dev("refused-late-odd", &[1, 2, 3, 4, 5], checked());
        t.reply("bootstrap", Some(1), results(&[(1, "ok"), (2, "unreachable timed out"), (3, "ok"), (4, "ok"), (5, "ok")]));
        t.reply("bootstrap", Some(2), results(&[(1, "ok"), (2, "rejected Agreement-Conflict!"), (3, "ok"), (4, "ok"), (5, "ok")]));
        t.pilot.bootstrap_step(&t.run, &t.agr());
        t.pilot.merge_step(&t.run, &t.agr());
        let a = t.agr();
        assert_eq!(a.stage, Stage::Bootstrapped);
        assert_eq!(a.refused_later, ids(&[2]));
        assert_eq!(a.observers_in, Some(ids(&[1, 3, 4, 5])));
        assert!(!a.takes_more(), "observer-2 is not asked again");
        assert!(a.alerts[0].text.starts_with("observer-2 refused the agreement (unexpected reply); it is left out"), "{:?}", a.alerts);
    }

    /// D3 (R1-H3): observer-4 runs but hangs through the bootstrap and the
    /// candidate; the agreement still reaches Confirming with the candidate
    /// posted, and no later bootstrap pass waits on the hung observer.
    #[test]
    fn one_observer_hung_through_bootstrap_and_candidate_still_reaches_confirming() {
        let t = dev("hung", &[1, 2, 3, 4, 5], checked());
        t.reply("bootstrap", None, results(&[(1, "ok"), (2, "ok"), (3, "ok"), (4, "unreachable timed out"), (5, "ok")]));
        t.pilot.bootstrap_step(&t.run, &t.agr());
        assert_eq!(t.agr().stage, Stage::Bootstrapped);
        // Observer-4 does not answer its health: no merge pass is due.
        t.health(4, "unreachable", None);
        t.set(|x| x.last_merge = None);
        assert!(!t.pilot.merge_due(&t.run, &t.agr()));
        // The candidate, with observer-4 outside the set and observer-5
        // timing out too: three of four is enough.
        t.set(|x| x.set(Stage::Confirming, "mined"));
        t.reply("candidate", None, json!({"candidate": {"txid": "ab".repeat(32), "output_index": "0"}, "results": {"observer-1": "ok", "observer-2": "ok", "observer-3": "ok", "observer-5": "unreachable timed out"}}));
        t.pilot.confirming_step(&t.run, &t.agr());
        let a = t.agr();
        assert!(a.candidate_posted && a.stage == Stage::Confirming, "{a:?}");
        assert_eq!(a.output_index, Some(0));
        assert_eq!(t.calls("bootstrap"), 1);
    }

    /// D3: an observer that answers its health again (or joined) merges in
    /// at a later bootstrap pass, until the candidate is posted.
    #[test]
    fn a_later_pass_merges_an_observer_that_answers_again() {
        let t = dev("merge", &[1, 2, 3, 4, 5], checked());
        t.reply("bootstrap", Some(1), results(&[(1, "ok"), (2, "ok"), (3, "ok"), (4, "unreachable timed out"), (5, "ok")]));
        t.reply("bootstrap", Some(2), results(&[(1, "ok"), (2, "ok"), (3, "ok"), (4, "ok"), (5, "ok")]));
        t.pilot.bootstrap_step(&t.run, &t.agr());
        for i in 1..=5 {
            t.health(i, "ok", None);
        }
        t.set(|x| {
            x.last_merge = None;
            x.set(Stage::WaitingPayment, "paid");
        });
        assert!(t.pilot.merge_due(&t.run, &t.agr()));
        t.pilot.step(&t.run, ID);
        let a = t.agr();
        assert_eq!(a.observers_in, Some(ids(&[1, 2, 3, 4, 5])));
        assert_eq!(a.view().observers[3].friendly, "has the agreement; waiting for the payment");
        assert!(!a.takes_more());
        assert_eq!(t.calls("bootstrap"), 2);
    }

    /// A 0.2.0 record (no `observers_in`) means all five: candidate at
    /// three, close at all five; and a close waits for one that is not
    /// running.
    #[test]
    fn a_0_2_0_record_means_all_five() {
        let mut v = checked().to_persist();
        v.as_object_mut().unwrap().remove("observers_in");
        v["stage"] = json!("confirming");
        let a = Agr::from_persist(&v).unwrap();
        assert_eq!(a.observers_in, None);
        assert_eq!(a.taken_by(), ids(&[1, 2, 3, 4, 5]));
        assert!(!a.outside("observer-2") && !a.takes_more());
        assert!(Agr::from_persist(&a.to_persist()).unwrap().observers_in.is_none(), "kept as all five");
        let t = dev("v020", &[1, 3, 4, 5], a);
        t.reply("candidate", None, json!({"candidate": {"txid": "ab".repeat(32), "output_index": "0"}, "results": {"observer-1": "ok", "observer-2": "unreachable", "observer-3": "ok", "observer-4": "ok", "observer-5": "ok"}}));
        t.pilot.find_candidate(&t.run, &t.agr());
        assert!(t.agr().candidate_posted);
        // The close: four closed; observer-2 does not run (it is asked and
        // refuses at once), so the agreement stays closing.
        t.set(|x| {
            x.closing = true;
            x.closed_by = ids(&[1, 3, 4, 5]);
        });
        t.pilot.close_step(&t.run, &t.agr());
        let a = t.agr();
        assert_eq!((a.stage, a.closing), (Stage::Confirming, true));
        assert_eq!(a.detail, "closed at 4 of 5; observer-2 closes it when it runs");
    }

    #[test]
    fn close_outcomes() {
        let running = ids(&[1, 3, 4]);
        assert_eq!(
            close_outcome(&ids(&[1, 3, 4, 5]), &ids(&[1, 3, 4, 5]), &running),
            (true, "closed at the 4 observers that took it: their view keys and wallets are deleted".into())
        );
        assert_eq!(close_outcome(&ids(&[1, 2, 3, 4, 5]), &ids(&[1, 2, 3, 4, 5]), &running).1, "closed at all five observers: their view keys and wallets are deleted");
        assert_eq!(close_outcome(&ids(&[1, 3, 4, 5]), &ids(&[1, 3, 4]), &running), (false, "closed at 3 of 4; observer-5 closes it when it runs".into()));
        assert_eq!(close_outcome(&ids(&[1, 2, 3, 4, 5]), &ids(&[1, 3]), &running), (false, "closed at 2 of 5 observers; trying the others again".into()));
        // Observers outside the set that closed (404) do not count.
        assert!(close_outcome(&ids(&[1, 3, 4]), &ids(&[1, 2, 3, 4]), &running).0);
        assert_eq!(close_outcome(&ids(&[]), &ids(&[]), &running), (true, "closed: no observer had taken it".into()));
    }

    #[test]
    fn details_and_timeouts() {
        let waiting = ids(&[2, 5]);
        let none = BTreeSet::new();
        assert_eq!(bootstrapped_detail(Mode::Dev, &ids(&[1, 2, 3, 4, 5]), &waiting, &none), "all five observers have the agreement; pay it");
        assert_eq!(
            bootstrapped_detail(Mode::Stagenet, &ids(&[1, 3, 4]), &waiting, &none),
            "3 of 5 observers have the agreement (observer-2 and observer-5 are waiting); pay it from the funder or another stagenet wallet"
        );
        assert_eq!(
            bootstrapped_detail(Mode::Dev, &ids(&[1, 3, 5]), &ids(&[2]), &none),
            "3 of 5 observers have the agreement (observer-2 is waiting; observer-4 did not take it in time); pay it"
        );
        // Section 17 (V1): an observer that refused a later pass.
        assert_eq!(
            bootstrapped_detail(Mode::Dev, &ids(&[1, 3, 5]), &ids(&[2]), &ids(&[4])),
            "3 of 5 observers have the agreement (observer-2 is waiting; observer-4 refused it); pay it"
        );
        assert_eq!(pending_detail(2, &[]), "2 of 3 signatures so far");
        assert_eq!(pending_detail(1, &["observer-2".into(), "observer-4".into()]), "1 of 3 signatures so far; observer-2 and observer-4 are busy checking the payment");
        assert_eq!(running_detail_of(Mode::Stagenet, 3), "The stagenet stack is running with 3 of 5 observers.");
        assert_eq!(running_detail_of(Mode::Dev, 5), running_detail(Mode::Dev));
        // Design 3.5 and D12.
        assert_eq!((health_timeout(Mode::Dev), health_timeout(Mode::Stagenet)), (Duration::from_secs(10), Duration::from_secs(20)));
        assert_eq!((attest_timeout(Mode::Dev), attest_timeout(Mode::Stagenet)), (Duration::from_secs(180), Duration::from_secs(600)));
    }

    /// D4 (R1-M2): monerodevs-2 and kernal wait (observers 2 and 5 use
    /// both); the user trusts kernal while the stack runs (nobody can join
    /// yet, and monerodevs-2's question stays open), then monerodevs-2:
    /// both answers are taken, and observers 2 and 5 start.
    #[test]
    fn join_two_waiting_nodes_accepted_one_after_the_other() {
        let _pins = crate::pins::test_lock();
        let dir = scratch("join");
        let (layout, bin) = stand_ins(&dir);
        let md = layout.mode(Mode::Stagenet);
        for i in 1..=OBSERVERS {
            std::fs::create_dir_all(md.observer_dir(i)).unwrap();
        }
        let host = |n: &str| crate::layout::node(n).unwrap().2;
        let (fp2, fpk, fpb) = ([0x22; 32], [0x44; 32], [0x55; 32]);
        let exp = |n: &str| crate::pins::expected(n).unwrap();
        let mut seen = BTreeMap::new();
        for n in ["monerodevs-1", "monerodevs-3"] {
            seen.insert(n.to_string(), crate::pins::NodeSeen::Pinless { fingerprint: exp(n) });
        }
        seen.insert("monerodevs-2".into(), crate::pins::NodeSeen::Pinless { fingerprint: fp2 });
        seen.insert("boldsuck".into(), crate::pins::NodeSeen::Checked { valid: true, fingerprint: fpb, reason: None });
        seen.insert("kernal".into(), crate::pins::NodeSeen::Checked { valid: false, fingerprint: fpk, reason: Some("expired".into()) });
        // This version's stagenet set (an earlier epoch's setup.json is set
        // aside, stack::retire_old_setup).
        let reg = xmr_attest_protocol::Registry::new(3, crate::package::tests::registry().observers().to_vec(), stack::STAGENET_SET_EPOCH).unwrap();
        let mut s = Setup { deployment: xmr_pilot_json::registry_json(&reg), registry: reg, ..setup() };
        let check = crate::pins::check_nodes(&md, &mut s.node_pins, &seen, &|_| {});
        let plan = stack::plan_start(Mode::Stagenet, check).expect("three can run");
        assert_eq!(plan.runnable, [1, 3, 4].into_iter().collect());
        let mut pending = crate::pins::pending_nodes(Mode::Stagenet);
        pending.sort();
        assert_eq!(pending, ["kernal", "monerodevs-2"]);
        // setup.json as a start saves it.
        std::fs::create_dir_all(&md.root).unwrap();
        let file = json!({
            "format": stack::SETUP_FORMAT, "mode": "stagenet", "deployment": s.deployment,
            "api_pins": s.api_pins.iter().map(|p| hex::encode(p)).collect::<Vec<_>>(),
            "node_pins": s.node_pins.iter().map(|(k, p)| (k.clone(), json!(hex::encode(p)))).collect::<serde_json::Map<_, _>>(),
            "port_base": BASE, "node_trust": stack::node_trust(),
        });
        std::fs::write(md.setup_file(), file.to_string()).unwrap();
        std::fs::write(bin.join(format!("fp.{}", host("monerodevs-2"))), format!("{}\n", hex::encode(&fp2))).unwrap();
        std::fs::write(bin.join(format!("verify.{}", host("kernal"))), format!("{{\"valid\":false,\"fingerprint\":\"{}\",\"reason\":\"expired\"}}\n", hex::encode(&fpk))).unwrap();
        let run = Arc::new(Run::with_plan(&layout, md.clone(), &s, plan).unwrap());
        let pilot = Pilot::new(layout);
        *pilot.run.lock().unwrap() = Some(run.clone());
        let t = T { dir, bin, pilot, run };
        for i in [1, 3, 4] {
            t.running(i);
        }

        // kernal first: accepted, but observers 2 and 5 still wait for
        // monerodevs-2, whose question stays answerable.
        assert!(crate::pins::accept("kernal", &fpk).is_ok());
        t.pilot.join_work(Mode::Stagenet, "kernal");
        assert_eq!(crate::pins::pending_nodes(Mode::Stagenet), ["monerodevs-2"]);
        {
            let p = t.run.plan.lock().unwrap();
            assert_eq!(p.check.wait.keys().collect::<Vec<_>>(), ["monerodevs-2"]);
            assert_eq!(p.runnable.len(), 3);
        }
        assert!(t.run.observers.lock().unwrap()[1].is_none());
        let state = t.pilot.state_json();
        assert_eq!(state["stack"]["observers"][1]["waiting_for"], json!(["monerodevs-2"]));
        assert_eq!(state["stack"]["observers"][1]["friendly"], "waiting: the certificate of monerodevs-2 changed");
        assert_eq!(state["stack"]["nodes"]["waiting"], json!(["monerodevs-2"]));

        // Then monerodevs-2: accepted too, and observers 2 and 5 start.
        assert!(crate::pins::accept("monerodevs-2", &fp2).is_ok(), "the second answer is still taken");
        t.pilot.join_work(Mode::Stagenet, "monerodevs-2");
        assert!(crate::pins::pending_nodes(Mode::Stagenet).is_empty());
        let slots: Vec<bool> = t.run.observers.lock().unwrap().iter().map(Option::is_some).collect();
        assert_eq!(slots, [true; 5]);
        assert_eq!(t.run.plan.lock().unwrap().runnable.len(), 5);
        let state = t.pilot.state_json();
        assert_eq!(state["stack"]["nodes"]["waiting"], json!([]));
        assert_eq!(state["stack"]["observers"][4]["health"], "starting");
        assert_eq!(state["stack"]["observers"][4]["waiting_for"], json!([]));
        // Their configs name both nodes by the accepted pins.
        let cfg: Value = serde_json::from_str(&std::fs::read_to_string(md.observer_dir(5).join("observer.json")).unwrap()).unwrap();
        assert_eq!(cfg["daemon"]["tls_fingerprint"], hex::encode(&fpk));
        assert_eq!(cfg["cross_check_daemon"]["tls_fingerprint"], hex::encode(&fp2));
        // setup.json records both (D10).
        let saved = Setup::load(&md).unwrap().unwrap();
        assert_eq!((saved.node_pins.get("kernal"), saved.node_pins.get("monerodevs-2")), (Some(&fpk), Some(&fp2)));
        // A join for a node that no longer waits does nothing.
        t.pilot.join_work(Mode::Stagenet, "kernal");
        assert_eq!(t.run.plan.lock().unwrap().runnable.len(), 5);
    }
}

#[cfg(test)]
mod older_chain_tests {
    //! P6b (0.2.1, design 5.2-5.4, D17, D18): a Dev chain from an earlier
    //! version starts nothing on the LEZ side and runs no setup; Start dev
    //! over then sets up a fresh chain. The 16 Dec shape is P6a's fixture
    //! (`tests/fixtures/old-dev-chain`, no keys), in a scratch data folder.
    //! The admin tool is a stand-in that logs its calls and fails; nothing
    //! listens (port base 20100, P6b's block).
    use super::*;
    use crate::lez_setup::test_support;
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::AtomicU32;

    static N: AtomicU32 = AtomicU32::new(0);
    const BASE: u16 = 20100;
    const SET: &str = "abababababababababababababababababababababababababababababababab";

    const STAND_IN_ADMIN: &str = "#!/bin/sh\necho \"xmr-lez-admin $*\" >> \"$(dirname \"$0\")/calls.log\"\necho '{\"status\":\"error\"}'\nexit 1\n";

    /// Nothing runs: every read says `down`; the height reads are counted.
    #[derive(Default)]
    struct DownReads {
        calls: AtomicU32,
    }

    impl LezReads for DownReads {
        fn identity(&self) -> Sequencer {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Sequencer::Down
        }
        fn height(&self) -> (Sequencer, Option<u64>) {
            self.calls.fetch_add(1, Ordering::SeqCst);
            (Sequencer::Down, None)
        }
        fn deployment(&self, _set: Option<&str>) -> Result<DeploymentRead, Sequencer> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(Sequencer::Down)
        }
    }

    /// The pilot's stdout, for the notices.
    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Lines {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Lines {
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
        }

        /// Waits up to 5 s for a line holding `text`.
        fn has(&self, text: &str) -> bool {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if String::from_utf8_lossy(&self.0.lock().unwrap()).contains(text) {
                    return true;
                }
                if Instant::now() > deadline {
                    return false;
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
    }

    struct T {
        dir: PathBuf,
        bin: PathBuf,
        layout: Layout,
        pilot: Arc<Pilot>,
        lines: Lines,
    }

    impl Drop for T {
        fn drop(&mut self) {
            if let Some(c) = self.pilot.lez.lock().unwrap_or_else(|e| e.into_inner()).take() {
                c.stop();
            }
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn setup() -> Setup {
        let reg = crate::package::tests::registry();
        Setup {
            deployment: xmr_pilot_json::registry_json(&reg),
            registry: reg,
            api_pins: vec![[7; 32]; OBSERVERS],
            node_pins: BTreeMap::new(),
            port_base: Some(BASE),
        }
    }

    /// A scratch data folder holding the 16 Dec Dev chain (or none), and a
    /// pilot on it with its stdout captured.
    fn pilot(tag: &str, old_chain: bool) -> T {
        let dir = std::env::temp_dir().join(format!("xmr-p6b-{tag}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir = dir.canonicalize().unwrap();
        let (data, bin) = (dir.join("data"), dir.join("bin"));
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        let admin = bin.join("xmr-lez-admin");
        std::fs::write(&admin, STAND_IN_ADMIN).unwrap();
        std::fs::set_permissions(&admin, std::fs::Permissions::from_mode(0o755)).unwrap();
        if old_chain {
            test_support::install_old_dev_chain(&data);
        }
        // Resources mode, as installed: the sequencer's status and start
        // are the standalone module's, in process.
        let layout = Layout::in_resources(data, dir.join("resources"));
        let pilot = Pilot::new(layout.clone());
        let lines = Lines::default();
        let (out, _writer) = crate::outbox::Outbox::start(Box::new(lines.clone()), || json!({}), || {});
        let _ = pilot.out.set(out);
        T { dir, bin, layout, pilot, lines }
    }

    impl T {
        /// What `start_stack` has done by the time it calls
        /// `start_lez_sequencer`: the Monero side runs (phase running), the
        /// run is current, and the run's LEZ controller is adopted.
        fn running(&self) -> (Arc<Run>, Arc<LezCtl>, Arc<DownReads>) {
            let md = self.layout.mode(Mode::Dev);
            let run = Arc::new(Run::with_plan(&self.layout, md.clone(), &setup(), StartPlan::dev()).unwrap());
            *self.pilot.run.lock().unwrap() = Some(run.clone());
            self.pilot.with_model(|m| {
                m.phase = Phase::Running;
                m.detail = "The dev stack is running.".into();
            });
            let reads = Arc::new(DownReads::default());
            let target = LezTarget::of(&self.layout, &md);
            let cfg = LezCfg {
                mode: Mode::Dev,
                base: BASE,
                dep_dir: target.dep_dir.clone(),
                root: target.root.clone(),
                coordinator_dir: md.coordinator_dir(),
                programs: self.bin.clone(),
                relayer_env: ToolEnv::new(Tool::Relayer, [("PATH", "/usr/bin:/bin")]),
                logs: None,
                admin: AdminRun {
                    programs: self.bin.clone(),
                    alpha: self.dir.join("alpha"),
                    env: vec![("PATH".into(), "/usr/bin:/bin".into())],
                    cargo: None,
                    lez_bin: None,
                    stderr_log: None,
                    busy: BusyRetry::default(),
                    exec: None,
                },
                store: Arc::new(agreement::StateFileStore::new(&self.layout, Mode::Dev)),
                reads: reads.clone(),
                observers: Arc::new(|_id: &str, _only: &std::collections::BTreeSet<String>| Vec::new()),
                set_id: Some(SET.into()),
                status_timeout: Duration::from_secs(5),
                deployment_every: Duration::from_secs(3600),
                depth_every: Duration::from_secs(3600),
            };
            let ctl = LezCtl::start(cfg, &self.pilot, Arc::new(ToolRunner::default()), true);
            self.pilot.adopt_lez(&ctl);
            (run, ctl, reads)
        }

        /// The stop, as far as LEZ goes: the controller and the run go.
        fn stopped(&self, ctl: &Arc<LezCtl>) {
            ctl.stop();
            self.pilot.set_lez_ctl(None);
            *self.pilot.run.lock().unwrap() = None;
            self.pilot.with_model(|m| {
                m.phase = Phase::Stopped;
                m.lez.sequencer = Sequencer::Down;
                m.lez.started_here = false;
            });
        }

        fn lez(&self) -> Value {
            self.pilot.state_json()["lez"].clone()
        }

        fn admin_calls(&self) -> Vec<String> {
            std::fs::read_to_string(self.bin.join("calls.log")).unwrap_or_default().lines().map(str::to_owned).collect()
        }
    }

    /// Design 5.4: the 16 Dec Dev shape gives the message, runs no setup,
    /// starts no sequencer, and the Monero side runs; Start dev over then
    /// sets up a fresh chain.
    #[test]
    fn the_16_dec_dev_chain_starts_nothing_and_start_dev_over_sets_up_a_fresh_one() {
        let t = pilot("16dec", true);
        let state = t.layout.mode(Mode::Dev).state_file();
        let record = std::fs::read_to_string(&state).unwrap();
        // Before any start the view already has the older chain (and so
        // Start dev over).
        let older = json!({"phase": "older_version", "step": null, "code_name": null, "detail": wording::OLDER_DEV_CHAIN});
        assert_eq!((t.lez()["setup"].clone(), t.lez()["sequencer_reason"].clone()), (older.clone(), json!("older_version")));

        let (run, ctl, reads) = t.running();
        t.pilot.start_lez_sequencer(&run, &ctl);
        let lez = t.lez();
        assert_eq!(lez["setup"], older);
        assert_eq!((&lez["sequencer"], &lez["sequencer_reason"], &lez["ready"], &lez["started_here"]), (&json!("down"), &json!("older_version"), &json!(false), &json!(false)));
        assert!(t.lines.has(wording::OLDER_DEV_CHAIN), "the notice");
        // No sequencer, no setup, no admin call; the Monero side runs.
        assert!(run.sequencer.lock().unwrap().is_none());
        thread::sleep(Duration::from_millis(300));
        assert_eq!(t.lez()["setup"]["phase"], "older_version", "no setup started");
        assert!(t.admin_calls().is_empty(), "{:?}", t.admin_calls());
        let m = t.pilot.state_json();
        assert_eq!((&m["stack"]["phase"], &m["stack"]["detail"]), (&json!("running"), &json!("The dev stack is running.")));
        // The record keeps build-programs (nothing saved over it).
        assert_eq!(std::fs::read_to_string(&state).unwrap(), record);
        // lez_setup is refused with the message; the poll reads nothing.
        assert_eq!(t.pilot.lez_setup().unwrap_err(), wording::OLDER_DEV_CHAIN);
        assert_eq!(t.pilot.lez_poll_tick(&ctl), None);
        assert_eq!(reads.calls.load(Ordering::SeqCst), 0);
        assert_eq!(t.lez()["setup"]["phase"], "older_version");

        // Stop, then Start dev over (the stack worker's reset).
        t.stopped(&ctl);
        assert_eq!(t.lez()["setup"]["phase"], "older_version", "kept while stopped");
        t.pilot.reset_dev_work(BASE);
        assert!(t.lines.has("\"text\":\"Dev was"), "{}", t.lines.text());
        assert!(!t.layout.mode(Mode::Dev).root.exists(), "dev was not deleted: {}", t.lines.text());
        let lez = t.lez();
        assert_eq!((&lez["setup"]["phase"], &lez["sequencer_reason"]), (&json!("not_started"), &json!("never_started")));

        // The next start sets up a fresh chain: the setup runs (`init` is
        // asked of the stand-in, which fails it).
        let md = t.layout.mode(Mode::Dev);
        std::fs::create_dir_all(&md.root).unwrap();
        std::fs::write(md.setup_file(), json!({"mode": "dev", "deployment": {"observer_set_id": SET}}).to_string()).unwrap();
        let (run, ctl, _) = t.running();
        t.pilot.start_lez_sequencer(&run, &ctl);
        let deadline = Instant::now() + Duration::from_secs(30);
        while t.lez()["setup"]["phase"] == "running" || t.lez()["setup"]["phase"] == "not_started" {
            assert!(Instant::now() < deadline, "the setup did not end: {}", t.lez()["setup"]);
            thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(t.lez()["setup"]["phase"], "failed", "{}", t.lez()["setup"]);
        assert!(t.admin_calls().iter().any(|c| c.split(' ').nth(1) == Some("init")), "{:?}", t.admin_calls());
        assert_eq!(t.lez()["sequencer_reason"], "never_started");
        assert!(run.sequencer.lock().unwrap().is_none());
        t.stopped(&ctl);
    }

    /// VR V4: no chain at all and a stale record naming `build-programs`
    /// with every step done: not an older chain, the record is dropped and
    /// the setup runs from its first step (`init` is asked of the
    /// stand-in, which fails it).
    #[test]
    fn a_stale_record_without_a_chain_is_not_older_and_the_setup_runs() {
        let t = pilot("v4", false);
        let md = t.layout.mode(Mode::Dev);
        std::fs::create_dir_all(&md.root).unwrap();
        std::fs::write(md.setup_file(), json!({"mode": "dev", "deployment": {"observer_set_id": SET}}).to_string()).unwrap();
        let mut done: Vec<&str> = SetupStep::ALL.iter().map(|s| s.name()).collect();
        *done.iter_mut().find(|s| **s == "install-programs").unwrap() = crate::state::OLD_INSTALL_PROGRAMS;
        std::fs::write(md.state_file(), json!({"format": "xmr-pilot-state/v1", "mode": "dev", "lez_setup": {"done": done, "init_retried": false, "failed": null}}).to_string()).unwrap();
        assert_ne!(t.lez()["setup"]["phase"], "older_version", "not marked older at the load");
        let (run, ctl, _) = t.running();
        t.pilot.start_lez_sequencer(&run, &ctl);
        let deadline = Instant::now() + Duration::from_secs(30);
        while t.lez()["setup"]["phase"] != "failed" {
            assert!(Instant::now() < deadline, "the setup did not run: {}", t.lez()["setup"]);
            thread::sleep(Duration::from_millis(50));
        }
        assert!(t.admin_calls().iter().any(|c| c.split(' ').nth(1) == Some("init")), "{:?}", t.admin_calls());
        assert!(!t.lines.text().contains(wording::OLDER_DEV_CHAIN), "no older-chain notice");
        let p = agreement::StateFileStore::new(&t.layout, Mode::Dev).setup_progress(Mode::Dev).unwrap();
        assert!(p.done.is_empty(), "the stale steps are gone: {p:?}");
        t.stopped(&ctl);
    }

    /// A 0.2.0 chain (programs_abi v2, its own bin) is not older: its
    /// sequencer start is tried, and a `check_binaries` refusal gives the
    /// reason `binaries_changed`, not `older_version` (design 5.2 rule 3,
    /// D18). Its setup is done, so none runs.
    #[test]
    fn a_020_chain_is_started_and_changed_binaries_are_binaries_changed() {
        let t = pilot("020", false);
        let md = t.layout.mode(Mode::Dev);
        let dep = test_support::make_020_chain(&md.root, "dev");
        // As 0.2.0 recorded it: every step done, and its own sha256s, which
        // the fixture's stand-in binaries do not match (the port is B+40).
        let mut d = test_support::read_deployment(&dep);
        let port = crate::layout::Ports::at(Mode::Dev, BASE).lez_rpc;
        let home = md.root.join("lez/secrets/dev/sequencer");
        // A home the standalone module set up, with nothing running.
        std::fs::write(home.join("lez_standalone.json"), json!({"port": port, "app_dev": true, "ports": [port, port + 1]}).to_string()).unwrap();
        d["port"] = json!(port);
        d["sequencer_home"] = json!(home);
        d["binaries_sha256"] = json!({"sequencer_service": "11".repeat(32), "wallet": "22".repeat(32)});
        test_support::write_deployment(&dep, &d);
        let done: Vec<&str> = SetupStep::ALL.iter().map(|s| s.name()).collect();
        std::fs::write(md.state_file(), json!({"format": "xmr-pilot-state/v1", "mode": "dev", "lez_setup": {"done": done, "init_retried": false, "failed": null}}).to_string()).unwrap();
        assert_eq!(t.lez()["setup"]["phase"], "not_started", "not marked older at the load");
        assert_eq!(t.lez()["sequencer_reason"], "never_started");
        let (run, ctl, _) = t.running();
        t.pilot.start_lez_sequencer(&run, &ctl);
        let lez = t.lez();
        assert_eq!((&lez["sequencer"], &lez["sequencer_reason"]), (&json!("down"), &json!("binaries_changed")));
        assert_ne!(lez["setup"]["phase"], "older_version");
        assert!(t.lines.has("is not the one the deployment recorded"), "the notice names the refusal");
        assert!(t.admin_calls().is_empty(), "every step is done: no setup");
        assert!(run.sequencer.lock().unwrap().is_none());
        t.stopped(&ctl);
    }

    /// D18: `lez.sequencer_reason` follows the sequencer: each identity
    /// kind while `unknown`, `null` once it was `ok` (also when it is down
    /// again), and the reason a start gave while `down`.
    #[test]
    fn the_sequencer_reason_follows_the_reads() {
        let mut v = LezView::new(Mode::Dev);
        assert_eq!(v.sequencer_reason(), Some("never_started"));
        for k in UnknownKind::ALL {
            v.set_sequencer(Sequencer::Unknown(k));
            assert_eq!((v.sequencer.name(), v.sequencer_reason()), ("unknown", Some(k.name())));
            assert_eq!(sequencer_of(&xmr_lez_client::identity::SequencerState::Unknown { kind: k, reason: "x".into() }), Sequencer::Unknown(k));
        }
        v.set_sequencer(Sequencer::Down);
        assert_eq!(v.sequencer_reason(), Some("never_started"), "never ok in this session");
        v.set_sequencer(Sequencer::Ok);
        assert_eq!(v.sequencer_reason(), None);
        v.set_sequencer(Sequencer::Down);
        assert_eq!(v.sequencer_reason(), None, "it ran in this session");
        v.not_started = Some(NotStarted::BinariesChanged);
        assert_eq!(v.to_json()["sequencer_reason"], "binaries_changed");
        v.mark_older();
        let j = v.to_json();
        assert_eq!((&j["sequencer_reason"], &j["setup"]["phase"], &j["setup"]["detail"]), (&json!("older_version"), &json!("older_version"), &json!(wording::OLDER_DEV_CHAIN)));
        // An older chain's record listing every step stays older.
        let mut p = SetupProgress::default();
        for s in SetupStep::ALL {
            p.done.push(s);
        }
        setup_phase_from(&mut v, &p, Mode::Dev);
        assert_eq!(v.setup.phase, SetupPhase::OlderVersion);
        let mut s = LezView::new(Mode::Stagenet);
        s.mark_older();
        assert_eq!(s.to_json()["setup"]["detail"], wording::OLDER_STAGENET_CHAIN);
        assert_eq!(sequencer_of(&xmr_lez_client::identity::SequencerState::Down { reason: "x".into() }), Sequencer::Down);
    }

    /// The stagenet chain: the same check, its own message (no button).
    #[test]
    fn an_older_stagenet_chain_gets_its_message_at_the_load() {
        let t = pilot("stagenet", false);
        let st = t.layout.mode(Mode::Stagenet);
        let dep = test_support::make_020_chain(&st.root, "stagenet");
        let mut d = test_support::read_deployment(&dep);
        d.as_object_mut().unwrap().remove("programs_abi");
        test_support::write_deployment(&dep, &d);
        let v = lez_view_of(&t.layout, Mode::Stagenet);
        assert_eq!((v.setup.phase, v.sequencer_reason()), (SetupPhase::OlderVersion, Some("older_version")));
        assert_eq!(v.setup.detail, wording::OLDER_STAGENET_CHAIN);
        assert_eq!(lez_view_of(&t.layout, Mode::Dev).setup.phase, SetupPhase::NotStarted, "no dev chain");
        let _ = std::io::stderr().flush();
    }
}
