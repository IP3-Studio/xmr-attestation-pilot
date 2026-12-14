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
use crate::layout::{Layout, ModeDir, OBSERVERS};
use crate::lez::{self, BusyRetry, Next, PauseWhy, ReplyKind, StatusDecision, StatusReply, Tool, ToolCommand, ToolEnv, ToolReply};
use crate::lez_setup::{
    self, AdminRun, CfgRead, DevSetup, InitState, PauseNext, Readback, SetupHost, SetupProgress, SetupStore, StagenetSetup, StandaloneProbe,
};
use crate::observer_api::{health_line, AgreementView as ObserverView, ObserverMiss};
use crate::outbox::Outbox;
use crate::payment::{self, Op, PayError, PayRecord, Resolved};
use crate::protocol::{format_xmr, AddedCommand, AnyCommand, AnyRequest, Command, Level, Mode, Request, XMR};
use crate::qr;
use crate::stack::{self, Run, Setup};
use crate::state::{
    observer_ids, AgreementLez, Alert, ConsumerView, Funder, LezSetupView, LezStage, LezView, ObserverHealth, PauseMark, PayState, Phase,
    Sequencer, SetupPhase, SetupStep, StackView, Stage, StateExtra, StateView,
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
                lez: LezView::new(mode),
                blocked: None,
                port_base,
                missing,
                state_error,
                sweeping: false,
                start_gen: 0,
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
            m.lez = LezView::new(mode);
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
        let prepared = (|| -> Result<(Run, Setup), String> {
            crate::util::private_dir(&md.root)?;
            if stack::stop_stale(&self.layout, mode, &progress)? {
                self.notice(Level::Warning, &format!("Stopped a {} stack that an earlier run left behind.", mode.name()));
            }
            // The port base (`XMR_PILOT_PORT_BASE`), its checks with the data
            // folder and the recorded base, and every port of the mode's block.
            let base = crate::layout::base_from_env()?;
            stack::check_start(&self.layout, mode, base)?;
            let setup = stack::ensure_setup_at(&self.layout, &md, &crate::coordinator::Lane::default(), &progress, &cancelled, base)?;
            stack::write_configs(&self.layout, &md, &setup)?;
            Ok((Run::new(&self.layout, md.clone(), &setup)?, setup))
        })();
        let (run, setup) = match prepared {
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
            for o in &mut m.observers {
                o.health = "starting".into();
                o.friendly = wording::health_words("starting");
            }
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
            stack::start_observers(&run, &progress)?;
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
            });
            return;
        }
        crate::diag!("the {} stack is running ({:.1} s)", mode.name(), started.elapsed().as_secs_f64());
        let address = (mode == Mode::Stagenet).then(|| run.wallet_address.get().cloned()).flatten();
        self.with_model(|m| {
            m.phase = Phase::Running;
            m.detail = running_detail(mode).into();
            if mode == Mode::Stagenet && address.is_some() {
                m.funder = Some(Funder { unlocked_atomic: None, address: address.clone(), ok_to_pay: false });
            }
        });
        self.notice(Level::Info, &format!("The {} stack is running.", mode.name()));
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
        let timeout = match run.mode {
            Mode::Dev => Duration::from_secs(15),
            Mode::Stagenet => Duration::from_secs(90),
        };
        let handles: Vec<_> = run.apis.iter().cloned().map(|api| thread::spawn(move || (api.id.clone(), api.health(timeout)))).collect();
        let mut suspects: Vec<(String, String)> = Vec::new();
        let mut results = Vec::new();
        for h in handles {
            let Ok((id, r)) = h.join() else { continue };
            results.push((id, r));
        }
        let running: Vec<bool> = run.observers.lock().unwrap_or_else(|e| e.into_inner()).iter().map(Option::is_some).collect();
        self.with_model(|m| {
            for (i, (id, r)) in results.into_iter().enumerate() {
                let cross = cross_check_of(run.mode, i);
                let mut h = ObserverHealth::stopped(&id, cross);
                if !running[i] {
                    m.observers[i] = h;
                    continue;
                }
                match r {
                    Ok(ans) => {
                        h.health = health_line(&ans);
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
                h.friendly = wording::health_words(&h.health);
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
        let results = coordinator::results(&v);
        let accepted = results.iter().filter(|(_, r)| r == "ok").count();
        let refused: Vec<String> =
            results.iter().filter(|(_, r)| r.starts_with("rejected ")).map(|(id, r)| format!("{id} ({})", &r[9..])).collect();
        let mut alerts = Vec::new();
        let mode = run.mode;
        self.update(&a.id, |x| {
            alerts = x.apply_replies(&results, Context::Bootstrap);
            if accepted == OBSERVERS {
                x.set(
                    Stage::Bootstrapped,
                    match mode {
                        Mode::Dev => "all five observers have the agreement; pay it",
                        Mode::Stagenet => "all five observers have the agreement; pay it from the funder or another stagenet wallet",
                    },
                );
                x.next_try = None;
            } else if !refused.is_empty() {
                let text = format!("refused by {}", refused.join(", "));
                x.alert(Alert::error(format!("The agreement cannot reach five observers: {text}.")));
                x.set(Stage::Failed, text);
            } else {
                x.detail = format!("{accepted} of {OBSERVERS} observers have the agreement; asking the others again");
                x.next_try = Some(Instant::now() + Duration::from_secs(if mode == Mode::Dev { 2 } else { 20 }));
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
                let results = coordinator::results(&v);
                let all_ok = results.len() == OBSERVERS && results.iter().all(|(_, r)| r == "ok");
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
                    x.candidate_posted = all_ok;
                    if !all_ok {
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
        let out = run.coordinator.run(&run.lane, "attest", &["--agreement", &a.id, "--wait", "0"], timeout(run.mode, 300, 3600));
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
                let no_candidate = replies.iter().any(|(_, r)| r == "rejected NoCandidate");
                self.update(&a.id, |x| {
                    alerts = x.apply_replies(replies, Context::Attest);
                    x.detail = if *not_deep {
                        "waiting for K confirmations on the coordinator's node".into()
                    } else {
                        format!("{signatures} of {} signatures so far", crate::layout::THRESHOLD)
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
        self.show(run, &a.id);
        if attested {
            self.finish_attested(run, &a.id);
        }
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
        if let Ok(v) = run.coordinator.run(&run.lane, "show", &["--agreement", id], timeout(run.mode, 120, 1800)) {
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
        self.update(&a.id, |x| x.last_watch = Some(Instant::now()));
        self.show(run, &a.id);
    }

    fn close_step(&self, run: &Run, a: &Agr) {
        let mut closed = a.closed_by.clone();
        let timeout = Duration::from_secs(if run.mode == Mode::Dev { 30 } else { 120 });
        for api in &run.apis {
            if closed.contains(&api.id) || run.stopping() {
                continue;
            }
            match api.close(&a.id, timeout) {
                // 404: the observer never had it; nothing to delete there.
                Ok(ans) if ans.status == 200 || ans.status == 404 => {
                    closed.insert(api.id.clone());
                }
                _ => {}
            }
        }
        let done = closed.len() == OBSERVERS;
        let replies: Vec<(String, String)> = closed.iter().map(|id| (id.clone(), "closed".to_string())).collect();
        self.update(&a.id, |x| {
            x.closed_by = closed;
            x.apply_replies(&replies, Context::Close);
            if done {
                x.closing = false;
                x.set(Stage::Closed, "closed at all five observers: their view keys and wallets are deleted");
            } else {
                x.detail = format!("closed at {} of {OBSERVERS} observers; trying the others again", x.closed_by.len());
                x.next_try = Some(Instant::now() + Duration::from_secs(if run.mode == Mode::Dev { 3 } else { 30 }));
            }
        });
        if done {
            self.notice(Level::Info, &format!("Agreement {} is closed at all five observers.", a.short_id()));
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

fn sequencer_of(s: &xmr_lez_client::identity::SequencerState) -> Sequencer {
    match s.label() {
        "ok" => Sequencer::Ok,
        "down" => Sequencer::Down,
        _ => Sequencer::Unknown,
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
            Err(_) => (Sequencer::Unknown, None),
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
        c.recheck().map_err(|_| Sequencer::Unknown)?;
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
    if v.setup.phase == SetupPhase::Running {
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

/// The observers' views of an agreement, for the gate.
pub type ObserversFn = Arc<dyn Fn(&str) -> Vec<(String, Result<ObserverView, ObserverMiss>)> + Send + Sync>;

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
    fn observers(&self, agreement_id: &str) -> Vec<(String, Result<ObserverView, ObserverMiss>)> {
        (self.cfg.observers)(agreement_id)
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
                self.with_model(|m| m.lez.started_here = true);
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
        self.with_model(|m| m.lez.sequencer = s);
        s
    }

    /// `APP`, `CFG`, `SET` and the relayer's balance, into `lez`.
    fn lez_read_deployment(&self, ctl: &LezCtl) -> Result<(), Sequencer> {
        let r = ctl.cfg.reads.deployment(ctl.cfg.set_id.as_deref());
        let progress = ctl.cfg.store.setup_progress(ctl.cfg.mode).unwrap_or_default();
        self.with_model(|m| match &r {
            Ok(r) => {
                apply_deployment_read(&mut m.lez, r, ctl.cfg.set_id.as_deref());
                m.lez.sequencer = Sequencer::Ok;
                setup_phase_from(&mut m.lez, &progress, ctl.cfg.mode);
            }
            Err(s) => m.lez.sequencer = *s,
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
        let init_running = {
            let m = self.model.lock().unwrap_or_else(|e| e.into_inner());
            m.lez.setup.phase == SetupPhase::Running && m.lez.setup.step == Some(SetupStep::Init)
        };
        if init_running {
            return None;
        }
        let (seq, height) = ctl.cfg.reads.height();
        self.with_model(|m| {
            m.lez.sequencer = seq;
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
            observers: Arc::new(move |id: &str| crate::observer_api::ask_all(&apis, id, GATE_TIMEOUT)),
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
    fn start_lez_sequencer(self: &Arc<Self>, run: &Arc<Run>, ctl: &Arc<LezCtl>) {
        match run.mode {
            Mode::Dev => {
                let (init, _, _) = lez_setup::file_readback(&ctl.cfg.dep_dir, &run.md.root.join("lez").join("secrets").join("dev"));
                if init == InitState::Complete {
                    match stack::start_dev_sequencer(&self.layout, &run.md, run.base) {
                        Ok(seq) => {
                            run.set_sequencer(Some(seq));
                            self.with_model(|m| m.lez.started_here = true);
                        }
                        Err(e) => self.notice(Level::Warning, &format!("The dev LEZ sequencer did not start ({e}); LEZ is not ready.")),
                    }
                }
                let progress = ctl.cfg.store.setup_progress(Mode::Dev).unwrap_or_default();
                if !SetupStep::ALL.iter().all(|s| progress.has(*s)) {
                    if let Err(e) = self.lez_setup() {
                        self.notice(Level::Warning, &format!("The dev LEZ setup did not start: {e}."));
                    }
                }
            }
            Mode::Stagenet => {
                // The install's own chain (design D3, Q2, RS L7): as dev's.
                let secrets = ctl.cfg.dep_dir.parent().map(|p| p.join("secrets").join("stagenet")).unwrap_or_default();
                let (init, _, _) = lez_setup::file_readback(&ctl.cfg.dep_dir, &secrets);
                if init == InitState::Complete {
                    match stack::start_stagenet_sequencer(&self.layout, &run.md) {
                        Ok(seq) => {
                            run.set_sequencer(Some(seq));
                            self.with_model(|m| m.lez.started_here = true);
                        }
                        Err(e) => {
                            self.notice(Level::Warning, &format!("The stagenet LEZ sequencer did not start ({e}); LEZ is not ready."))
                        }
                    }
                }
                let progress = ctl.cfg.store.setup_progress(Mode::Stagenet).unwrap_or_default();
                if !SetupStep::ALL.iter().all(|s| progress.has(*s)) {
                    if let Err(e) = self.lez_setup() {
                        self.notice(Level::Warning, &format!("The stagenet LEZ setup did not start: {e}."));
                    }
                }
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
    c.run(lane, "bootstrap", &["--agreement", &a.id], t)
}

fn running_detail(mode: Mode) -> &'static str {
    match mode {
        Mode::Dev => "Running: a private regtest chain, five observers and the coordinator on this computer.",
        Mode::Stagenet => "Running: five observers on public stagenet nodes and the coordinator, on this computer.",
    }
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
        lez.sequencer = Sequencer::Unknown;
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
        let (g, gc) = (gate.clone(), gate_calls.clone());
        let observers: ObserversFn = Arc::new(move |_id: &str| {
            gc.fetch_add(1, Ordering::SeqCst);
            let g = *g.lock().unwrap();
            (0..5)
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
        H { dir, bin, pilot, ctl, reads, store, gate, gate_calls }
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
