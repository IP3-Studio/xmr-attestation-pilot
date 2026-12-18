//! The two LEZ lanes per deployment (`APP` section 2): the admin lane and
//! the relayer lane, one command at a time each, merged duplicates,
//! `consumer-pause` at the head of the admin lane, and the gate at
//! execution.
//!
//! Task P04 (phase E, 12 December). Three parts:
//!
//! - **[`Lanes`]**, the queues alone (no threads): the admin lane runs
//!   `xmr-lez-admin` commands, the relayer lane `xmr-lez-relayer publish`
//!   and `consume`. A command identical to a queued one (same tool, program
//!   and arguments) is merged into it. A `consumer-pause` goes to the head
//!   of the admin lane, behind earlier pauses only. [`Lanes::mark`] drops an
//!   agreement's queued publish and consume runs and refuses new ones for
//!   good (`APP` section 4, the reorg and equivocation rule, step 1). While
//!   a `consumer-pause` is queued or running, the relayer lane starts no
//!   consume ("pause first"): it is held.
//! - **The gate at execution** ([`check_gate`]): every publish or consume
//!   run is checked again just before it starts, whether the operator asked
//!   for it, it is an exit-3 rerun or a `dropped` resend. Every observer of
//!   the agreement's `observers_in` (all five for a 0.2.0 record; design
//!   section 17, N1) must answer `GET /v1/agreements/{id}` and none may mark
//!   the agreement SUSPECT_REORG or report `Equivocation`; a busy one is
//!   waited for, not skipped. For a consume, `CFG.paused`
//!   must read false. An exit-3 rerun that only follows an already logged
//!   hash (the step is `submitted` or `included` with its `tx`; the tools'
//!   R9 and K6) sends nothing and is not held.
//! - **Workers** ([`start_workers`]): one thread per lane, so a
//!   `consumer-pause` never waits behind a relayer run. Each run reports its
//!   process group ([`LaneEvent::Started`], for the `children` event) and
//!   its reply ([`LaneEvent::Finished`]); [`LaneSet::shutdown`] kills the
//!   running groups. A run that ends only on a busy wallet-home lock is run
//!   again and not counted, as in `lez::run_with_lock_retry`.
//!
//! The engine (P08) owns state: it implements [`LaneHost`] (the observers,
//! `CFG`, which steps follow a logged hash, and the pause job, recorded as
//! requested before it is returned) and applies each reply with
//! `lez::apply_run` / `apply_create`.

use std::collections::{BTreeSet, VecDeque};
use std::io;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::lez::{self, BusyRetry, PauseWhy, ReplyKind, ToolCommand, ToolReply};
use crate::observer_api::{AgreementView, ObserverMiss};
use crate::state::{LezStage, LezStep};

/// Fewer observers than this cannot have the agreement attested.
const THRESHOLD: usize = crate::layout::THRESHOLD as usize;

/// Which lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lane {
    Admin,
    Relayer,
}

impl Lane {
    fn index(self) -> usize {
        match self {
            Lane::Admin => 0,
            Lane::Relayer => 1,
        }
    }
}

/// A relayer run's operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Publish,
    Consume,
}

impl Op {
    pub fn reply_kind(self) -> ReplyKind {
        match self {
            Op::Publish => ReplyKind::Publish,
            Op::Consume => ReplyKind::Consume,
        }
    }
}

/// Why a relayer run was queued. Merging keeps the strictest: an operator's
/// request is gated in full; a resend may send; a rerun may skip the gate
/// only if, at execution, it follows a logged hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RunKind {
    /// Exit 3: the same command at the next LEZ block.
    Rerun,
    /// `dropped`, with resends left: the same command, which sends again.
    Resend,
    /// The operator's `lez_publish` or `lez_consume`.
    Operator,
}

/// What a queued command is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobKind {
    /// `xmr-lez-relayer publish` or `consume` for an agreement.
    Relayer { agreement_id: String, op: Op, run: RunKind },
    /// `xmr-lez-admin consumer-pause` for an agreement's mark: the head of
    /// the admin lane.
    ConsumerPause { agreement_id: String, why: PauseWhy },
    /// Any other admin command (`create-agreement`, setup steps). `label`
    /// is the pilot's own name for it.
    Admin { label: String, agreement_id: Option<String>, reply: ReplyKind },
}

impl JobKind {
    pub fn lane(&self) -> Lane {
        match self {
            JobKind::Relayer { .. } => Lane::Relayer,
            JobKind::ConsumerPause { .. } | JobKind::Admin { .. } => Lane::Admin,
        }
    }

    pub fn reply_kind(&self) -> ReplyKind {
        match self {
            JobKind::Relayer { op, .. } => op.reply_kind(),
            JobKind::ConsumerPause { .. } => ReplyKind::Admin,
            JobKind::Admin { reply, .. } => *reply,
        }
    }

    pub fn agreement_id(&self) -> Option<&str> {
        match self {
            JobKind::Relayer { agreement_id, .. } | JobKind::ConsumerPause { agreement_id, .. } => Some(agreement_id),
            JobKind::Admin { agreement_id, .. } => agreement_id.as_deref(),
        }
    }

    fn is_pause(&self) -> bool {
        matches!(self, JobKind::ConsumerPause { .. })
    }

    fn is_consume(&self) -> bool {
        matches!(self, JobKind::Relayer { op: Op::Consume, .. })
    }

    /// The same target, ignoring a relayer run's `RunKind`.
    fn same_target(&self, other: &JobKind) -> bool {
        match (self, other) {
            (JobKind::Relayer { agreement_id: a, op: o, .. }, JobKind::Relayer { agreement_id: b, op: p, .. }) => a == b && o == p,
            (a, b) => a == b,
        }
    }
}

/// One command for a lane.
#[derive(Debug, Clone)]
pub struct Job {
    pub kind: JobKind,
    pub command: ToolCommand,
}

impl Job {
    /// Identical commands: the same target, tool, program and arguments.
    fn identical(&self, other: &Job) -> bool {
        self.kind.same_target(&other.kind)
            && self.command.tool == other.command.tool
            && self.command.program == other.command.program
            && self.command.args == other.command.args
    }
}

/// What [`Lanes::push`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pushed {
    /// Queued at this position (0 is the head).
    Queued(usize),
    /// Merged into an identical queued (or, for a pause, running) command.
    Merged,
}

/// Why [`Lanes::push`] refused a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// A publish or consume for an agreement with a SUSPECT_REORG or
    /// equivocation mark (the mark is permanent).
    Marked,
    /// The lanes are shutting down.
    ShuttingDown,
}

impl Refused {
    pub fn words(self) -> &'static str {
        match self {
            Refused::Marked => "this agreement is marked SUSPECT_REORG or equivocation; it is not published or consumed",
            Refused::ShuttingDown => "the pilot is stopping",
        }
    }
}

/// What [`Lanes::take`] found at the head of a lane.
#[derive(Debug)]
pub enum Taken {
    /// Run it; the lane is now busy until [`Lanes::finish`].
    Run(Job),
    /// Removed without running, for this reason (the pilot's own words).
    Held(Job, &'static str),
}

/// Words for a consume held while a `consumer-pause` is queued or running.
pub const HELD_FOR_PAUSE: &str = "consumption is being paused on LEZ";

#[derive(Debug, Default)]
struct Queue {
    queue: VecDeque<Job>,
    running: Option<JobKind>,
}

/// The two lanes of one deployment, without threads.
#[derive(Debug, Default)]
pub struct Lanes {
    q: [Queue; 2],
    marked: BTreeSet<String>,
}

impl Lanes {
    pub fn new() -> Lanes {
        Lanes::default()
    }

    /// Queues `job` on its lane. A relayer run for a marked agreement is
    /// refused; an identical queued command absorbs it (a relayer run keeps
    /// the strictest [`RunKind`]); a `consumer-pause` goes to the head of the
    /// admin lane, behind earlier pauses.
    pub fn push(&mut self, mut job: Job) -> Result<Pushed, Refused> {
        if let JobKind::Relayer { agreement_id, .. } = &job.kind {
            if self.marked.contains(agreement_id) {
                return Err(Refused::Marked);
            }
        }
        let q = &mut self.q[job.kind.lane().index()];
        if job.kind.is_pause() && q.running.as_ref() == Some(&job.kind) {
            return Ok(Pushed::Merged);
        }
        if let Some(same) = q.queue.iter_mut().find(|j| j.identical(&job)) {
            if let (JobKind::Relayer { run: kept, .. }, JobKind::Relayer { run: new, .. }) = (&mut same.kind, &mut job.kind) {
                *kept = (*kept).max(*new);
            }
            return Ok(Pushed::Merged);
        }
        if job.kind.is_pause() {
            let at = q.queue.iter().take_while(|j| j.kind.is_pause()).count();
            q.queue.insert(at, job);
            Ok(Pushed::Queued(at))
        } else {
            q.queue.push_back(job);
            Ok(Pushed::Queued(q.queue.len() - 1))
        }
    }

    /// A SUSPECT_REORG or equivocation mark: drops the agreement's queued
    /// publish and consume runs and refuses new ones from now on. Returns
    /// the dropped jobs. A run already started is not killed (`APP` 9, C1's
    /// rejected part); it ends, and nothing follows it.
    pub fn mark(&mut self, agreement_id: &str) -> Vec<Job> {
        self.marked.insert(agreement_id.to_string());
        let q = &mut self.q[Lane::Relayer.index()];
        let (dropped, kept): (Vec<Job>, Vec<Job>) =
            q.queue.drain(..).partition(|j| matches!(&j.kind, JobKind::Relayer { agreement_id: a, .. } if a == agreement_id));
        q.queue = kept.into();
        dropped
    }

    pub fn is_marked(&self, agreement_id: &str) -> bool {
        self.marked.contains(agreement_id)
    }

    /// A `consumer-pause` is queued or running.
    pub fn pause_pending(&self) -> bool {
        let a = &self.q[Lane::Admin.index()];
        a.running.as_ref().is_some_and(JobKind::is_pause) || a.queue.iter().any(|j| j.kind.is_pause())
    }

    /// The next job of an idle lane. A consume is held while a pause is
    /// pending.
    pub fn take(&mut self, lane: Lane) -> Option<Taken> {
        let pause = self.pause_pending();
        let q = &mut self.q[lane.index()];
        if q.running.is_some() {
            return None;
        }
        let job = q.queue.pop_front()?;
        if pause && job.kind.is_consume() {
            return Some(Taken::Held(job, HELD_FOR_PAUSE));
        }
        q.running = Some(job.kind.clone());
        Some(Taken::Run(job))
    }

    /// The lane's run ended.
    pub fn finish(&mut self, lane: Lane) {
        self.q[lane.index()].running = None;
    }

    pub fn running(&self, lane: Lane) -> Option<&JobKind> {
        self.q[lane.index()].running.as_ref()
    }

    pub fn queued(&self, lane: Lane) -> Vec<JobKind> {
        self.q[lane.index()].queue.iter().map(|j| j.kind.clone()).collect()
    }
}

/// Whether a relayer step's next run only follows an already logged hash:
/// it is `submitted` or `included` with its `tx`, so the relayer goes to
/// R12 with that hash (R9, K6) and sends nothing in this run.
pub fn follows_logged_hash(step: &LezStep) -> bool {
    matches!(step.stage, LezStage::Submitted | LezStage::Included) && step.tx.is_some()
}

// ----- the gate at execution -------------------------------------------------------

/// What the lanes ask the engine.
pub trait LaneHost: Send + Sync {
    /// The observers the gate asks (design section 17, N1): those of the
    /// agreement's `observers_in`; all five for a record without it (0.2.0
    /// data).
    fn gate_observers(&self, agreement_id: &str) -> BTreeSet<String>;
    /// The views of the agreement of the observers in `only`, from `GET
    /// /v1/agreements/{id}` (`observer_api::ask_all`), one entry per
    /// configured observer of `only`.
    fn observers(&self, agreement_id: &str, only: &BTreeSet<String>) -> Vec<(String, Result<AgreementView, ObserverMiss>)>;
    /// `CFG.paused`, re-read in process now (bracketed by the identity
    /// check). `None` when the read failed.
    fn cfg_paused(&self) -> Option<bool>;
    /// Whether the step's next run only follows a logged hash
    /// ([`follows_logged_hash`] on the step as it is now).
    fn follows_logged_hash(&self, agreement_id: &str, op: Op) -> bool;
    /// The gate found a mark: record it and "pause requested" (before
    /// anything is sent), and return the `consumer-pause` job, or `None` if
    /// a pause was requested for this agreement before (it is never sent
    /// twice, `APP` 4).
    fn pause_job(&self, agreement_id: &str, why: PauseWhy) -> Option<Job>;
    /// Just before a job's process is spawned (fix-pilot, review-pilot M5:
    /// a pause is recorded as sent first).
    fn before_spawn(&self, _kind: &JobKind) {}
}

/// Marks found by the gate.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MarkFound {
    pub suspect_reorg: Vec<String>,
    pub equivocation: Vec<String>,
}

impl MarkFound {
    /// Equivocation is named first when both are found.
    pub fn why(&self) -> PauseWhy {
        if self.equivocation.is_empty() {
            PauseWhy::SuspectReorg
        } else {
            PauseWhy::Equivocation
        }
    }
}

/// The gate's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateVerdict {
    /// Every observer of the agreement answered, no mark, and (consume)
    /// `CFG` not paused.
    Pass,
    /// A rerun that only follows a logged hash: not gated.
    FollowOnly,
    /// Not run now; the reason in the pilot's own words.
    Held(String),
    /// An observer marks the agreement: not run, and the mark rule starts.
    Marked(MarkFound),
}

/// The gate at execution for one relayer run (`APP` section 2).
pub fn check_gate(host: &dyn LaneHost, agreement_id: &str, op: Op, run: RunKind) -> GateVerdict {
    if run == RunKind::Rerun && host.follows_logged_hash(agreement_id, op) {
        return GateVerdict::FollowOnly;
    }
    // N1 (section 17): the agreement's own observers, each of them waited
    // for (a busy one too); an observer outside it is not asked.
    let want = host.gate_observers(agreement_id);
    if want.len() < THRESHOLD {
        return GateVerdict::Held(format!("held: only {} observers have the agreement", want.len()));
    }
    let answers: Vec<_> = host.observers(agreement_id, &want).into_iter().filter(|(id, _)| want.contains(id)).collect();
    let mut found = MarkFound::default();
    let mut missing = Vec::new();
    for (id, a) in &answers {
        match a {
            Ok(v) => {
                if v.suspect_reorg {
                    found.suspect_reorg.push(id.clone());
                }
                if v.equivocation {
                    found.equivocation.push(id.clone());
                }
            }
            Err(miss) => missing.push(format!("{id} {}", miss.words())),
        }
    }
    // A mark wins over a silent observer: it must start the pause.
    if !found.suspect_reorg.is_empty() || !found.equivocation.is_empty() {
        return GateVerdict::Marked(found);
    }
    if !missing.is_empty() {
        return GateVerdict::Held(format!("held: {}", missing.join("; ")));
    }
    if answers.len() < want.len() {
        return GateVerdict::Held(format!("held: only {} of {} observers are configured", answers.len(), want.len()));
    }
    if op == Op::Consume {
        match host.cfg_paused() {
            Some(false) => {}
            Some(true) => return GateVerdict::Held("held: consumption is paused on LEZ".into()),
            None => return GateVerdict::Held("held: the consumer's configuration could not be read from LEZ".into()),
        }
    }
    GateVerdict::Pass
}

// ----- running ------------------------------------------------------------------------

/// A finished run: the reply of the counted try, and the lock-busy runs
/// before it (not counted).
#[derive(Debug, Clone)]
pub struct RunResult {
    pub reply: ToolReply,
    pub busy_retries: u32,
    pub elapsed: Duration,
}

/// Runs a job's command. `started` is called with each child's process
/// group as it starts; `stopping` says the lanes are shutting down.
pub trait Runner: Send + Sync {
    fn run(&self, job: &Job, started: &mut dyn FnMut(i32), stopping: &dyn Fn() -> bool) -> io::Result<RunResult>;
}

/// The real runner: `lez::spawn` (stdin `/dev/null`, cleared environment,
/// stderr to its 0600 log, own process group, timeout), with lock-busy
/// reruns that are not counted.
#[derive(Debug, Clone, Copy, Default)]
pub struct ToolRunner {
    pub busy: BusyRetry,
}

impl Runner for ToolRunner {
    fn run(&self, job: &Job, started: &mut dyn FnMut(i32), stopping: &dyn Fn() -> bool) -> io::Result<RunResult> {
        let kind = job.kind.reply_kind();
        busy_loop(
            self.busy,
            started,
            stopping,
            &mut || {
                let running = lez::spawn(&job.command)?;
                let pgid = running.pgid();
                Ok((pgid, running))
            },
            &mut |running| {
                let out = running.wait();
                lez::parse_reply(kind, out.exit, out.timed_out, out.stdout())
            },
        )
    }
}

/// Runs `start` then `finish` until the reply is not only a busy lock, at
/// most `busy.max_busy` extra times, pausing `busy.pause` between runs (cut
/// short by `stopping`). Each child's group goes to `started` before it is
/// waited for.
fn busy_loop<R>(
    busy: BusyRetry,
    started: &mut dyn FnMut(i32),
    stopping: &dyn Fn() -> bool,
    start: &mut dyn FnMut() -> io::Result<(i32, R)>,
    finish: &mut dyn FnMut(R) -> ToolReply,
) -> io::Result<RunResult> {
    let t0 = Instant::now();
    let mut busy_retries = 0;
    loop {
        let (pgid, running) = start()?;
        started(pgid);
        let reply = finish(running);
        if reply.lock_busy && busy_retries < busy.max_busy && !stopping() {
            busy_retries += 1;
            let until = Instant::now() + busy.pause;
            while Instant::now() < until && !stopping() {
                thread::sleep(Duration::from_millis(20));
            }
            if !stopping() {
                continue;
            }
        }
        return Ok(RunResult { reply, busy_retries, elapsed: t0.elapsed() });
    }
}

/// What the workers report to the engine.
#[derive(Debug)]
pub enum LaneEvent {
    /// A child started (report its group in `children`).
    Started { lane: Lane, kind: JobKind, pgid: i32 },
    /// The run ended (`pgid` no longer running). Apply the reply with
    /// `lez::apply_run` / `apply_create`.
    Finished { lane: Lane, kind: JobKind, result: Result<RunResult, String> },
    /// Not run: the gate held it, or a pause was pending.
    Held { kind: JobKind, reason: String },
    /// The gate found a mark: the job and the agreement's queued runs were
    /// dropped, and the pause job (if any) went to the admin lane's head.
    Marked { agreement_id: String, found: MarkFound, pause_queued: bool },
    /// Dropped by a mark, never sent.
    Dropped { kind: JobKind },
}

#[derive(Debug, Default)]
struct Inner {
    lanes: Lanes,
    stopping: bool,
    pgid: [Option<i32>; 2],
}

/// The lanes of one deployment, shared by the engine and the two workers.
#[derive(Debug, Default)]
pub struct LaneSet {
    inner: Mutex<Inner>,
    cv: Condvar,
}

impl LaneSet {
    pub fn new() -> Arc<LaneSet> {
        Arc::new(LaneSet::default())
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn push(&self, job: Job) -> Result<Pushed, Refused> {
        let mut g = self.lock();
        if g.stopping {
            return Err(Refused::ShuttingDown);
        }
        let r = g.lanes.push(job);
        self.cv.notify_all();
        r
    }

    /// The engine's mark (an observer's SUSPECT_REORG seen while polling,
    /// `Equivocation`, a publish ending `AlreadyPublished`): drops the
    /// agreement's queued runs and, with `pause` (built after "pause
    /// requested" was recorded), queues it at the admin lane's head, all
    /// under one lock, so no relayer run of this agreement starts in
    /// between and no consume starts before the pause has run.
    pub fn mark(&self, agreement_id: &str, pause: Option<Job>) -> Vec<Job> {
        let mut g = self.lock();
        let dropped = g.lanes.mark(agreement_id);
        if let Some(p) = pause {
            let _ = g.lanes.push(p);
        }
        self.cv.notify_all();
        dropped
    }

    pub fn is_marked(&self, agreement_id: &str) -> bool {
        self.lock().lanes.is_marked(agreement_id)
    }

    /// The process groups of the running tools.
    pub fn running_pgids(&self) -> Vec<i32> {
        self.lock().pgid.iter().flatten().copied().collect()
    }

    pub fn queued(&self, lane: Lane) -> Vec<JobKind> {
        self.lock().lanes.queued(lane)
    }

    /// Stops the lanes: nothing new starts, and the running tools' process
    /// groups get SIGKILL (their sends resume from `tx-log.jsonl`, `APP`
    /// section 2). The workers end after their current run.
    pub fn shutdown(&self) {
        let mut g = self.lock();
        g.stopping = true;
        for p in g.pgid.iter().flatten() {
            crate::procs::killpg(*p, libc::SIGKILL);
        }
        self.cv.notify_all();
    }

    fn stopping(&self) -> bool {
        self.lock().stopping
    }
}

/// The two worker threads.
pub struct Workers {
    set: Arc<LaneSet>,
    threads: Vec<JoinHandle<()>>,
}

impl Workers {
    /// Shuts the lanes down and waits for both workers.
    pub fn stop(self) {
        self.set.shutdown();
        for t in self.threads {
            let _ = t.join();
        }
    }
}

/// Starts one worker per lane.
pub fn start_workers(set: Arc<LaneSet>, host: Arc<dyn LaneHost>, runner: Arc<dyn Runner>, events: Sender<LaneEvent>) -> Workers {
    let threads = [Lane::Admin, Lane::Relayer]
        .into_iter()
        .map(|lane| {
            let (set, host, runner, events) = (set.clone(), host.clone(), runner.clone(), events.clone());
            thread::spawn(move || worker(lane, &set, host.as_ref(), runner.as_ref(), &events))
        })
        .collect();
    Workers { set, threads }
}

fn worker(lane: Lane, set: &LaneSet, host: &dyn LaneHost, runner: &dyn Runner, events: &Sender<LaneEvent>) {
    loop {
        let job = {
            let mut g = set.lock();
            loop {
                if g.stopping {
                    return;
                }
                match g.lanes.take(lane) {
                    Some(Taken::Run(job)) => break job,
                    Some(Taken::Held(job, why)) => {
                        let _ = events.send(LaneEvent::Held { kind: job.kind, reason: format!("held: {why}") });
                    }
                    None => g = set.cv.wait(g).unwrap_or_else(|p| p.into_inner()),
                }
            }
        };
        if let JobKind::Relayer { agreement_id, op, run } = &job.kind {
            if !gate_passes(set, host, events, &job, agreement_id, *op, *run) {
                let mut g = set.lock();
                g.lanes.finish(lane);
                set.cv.notify_all();
                continue;
            }
        }
        // fix-pilot (review-pilot M6): a stop that began while the gate
        // asked the observers sends nothing more.
        if set.stopping() {
            let mut g = set.lock();
            g.lanes.finish(lane);
            set.cv.notify_all();
            let _ = events.send(LaneEvent::Dropped { kind: job.kind });
            continue;
        }
        host.before_spawn(&job.kind);
        let result = runner
            .run(
                &job,
                &mut |pgid| {
                    set.lock().pgid[lane.index()] = Some(pgid);
                    let _ = events.send(LaneEvent::Started { lane, kind: job.kind.clone(), pgid });
                },
                &|| set.stopping(),
            )
            .map_err(|_| "the tool could not be started".to_string());
        {
            let mut g = set.lock();
            g.pgid[lane.index()] = None;
            g.lanes.finish(lane);
            set.cv.notify_all();
        }
        let _ = events.send(LaneEvent::Finished { lane, kind: job.kind, result });
    }
}

/// The gate, then a last look under the lock (a mark or a pause may have
/// come while the observers were asked). `false`: not run, and the event
/// was sent.
fn gate_passes(
    set: &LaneSet,
    host: &dyn LaneHost,
    events: &Sender<LaneEvent>,
    job: &Job,
    agreement_id: &str,
    op: Op,
    run: RunKind,
) -> bool {
    match check_gate(host, agreement_id, op, run) {
        GateVerdict::Pass | GateVerdict::FollowOnly => {}
        GateVerdict::Held(reason) => {
            let _ = events.send(LaneEvent::Held { kind: job.kind.clone(), reason });
            return false;
        }
        GateVerdict::Marked(found) => {
            let mut dropped = set.lock().lanes.mark(agreement_id);
            dropped.insert(0, job.clone());
            let pause = host.pause_job(agreement_id, found.why());
            let pause_queued = pause.is_some();
            if let Some(p) = pause {
                let _ = set.lock().lanes.push(p);
                set.cv.notify_all();
            }
            let _ = events.send(LaneEvent::Marked { agreement_id: agreement_id.to_string(), found, pause_queued });
            for j in dropped {
                let _ = events.send(LaneEvent::Dropped { kind: j.kind });
            }
            return false;
        }
    }
    let g = set.lock();
    if g.lanes.is_marked(agreement_id) {
        let _ = events.send(LaneEvent::Dropped { kind: job.kind.clone() });
        return false;
    }
    if op == Op::Consume && g.lanes.pause_pending() {
        let _ = events.send(LaneEvent::Held { kind: job.kind.clone(), reason: format!("held: {HELD_FOR_PAUSE}") });
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lez::{Tool, ToolEnv};
    use crate::protocol::Mode;
    use std::path::{Path, PathBuf};
    use std::sync::mpsc::{self, Receiver};

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const T: Duration = Duration::from_secs(10);

    fn programs() -> PathBuf {
        PathBuf::from("/nonexistent/programs")
    }

    fn package(id: &str) -> PathBuf {
        PathBuf::from(format!("/data/stagenet/coordinator/agreements/{id}/attestation.json"))
    }

    fn relayer(id: &str, op: Op, run: RunKind) -> Job {
        let dep = Path::new("/data/run lez/stagenet");
        let args = match op {
            Op::Publish => lez::relayer_publish_args(dep, &package(id), Mode::Stagenet),
            Op::Consume => lez::relayer_consume_args(dep, &package(id), Mode::Stagenet),
        };
        let cmd = ToolCommand::new(Tool::Relayer, &programs(), args, ToolEnv::new(Tool::Relayer, Vec::<(String, String)>::new()), T);
        Job { kind: JobKind::Relayer { agreement_id: id.into(), op, run }, command: cmd }
    }

    fn pause(id: &str, why: PauseWhy) -> Job {
        let args = lez::admin_consumer_pause_args("stagenet", None, why, id);
        let cmd = ToolCommand::new(Tool::Admin, &programs(), args, ToolEnv::new(Tool::Admin, Vec::<(String, String)>::new()), T);
        Job { kind: JobKind::ConsumerPause { agreement_id: id.into(), why }, command: cmd }
    }

    fn admin(label: &str) -> Job {
        let args = lez::admin_args(label, "dev", Some(Path::new("/data/dev/lez")), &[]);
        let cmd = ToolCommand::new(Tool::Admin, &programs(), args, ToolEnv::new(Tool::Admin, Vec::<(String, String)>::new()), T);
        Job { kind: JobKind::Admin { label: label.into(), agreement_id: None, reply: ReplyKind::Admin }, command: cmd }
    }

    fn short(k: &JobKind) -> String {
        match k {
            JobKind::Relayer { agreement_id, op, run } => format!("{op:?}:{}:{run:?}", &agreement_id[..1]),
            JobKind::ConsumerPause { agreement_id, .. } => format!("pause:{}", &agreement_id[..1]),
            JobKind::Admin { label, .. } => format!("admin:{label}"),
        }
    }

    // ----- a scripted host and runner ---------------------------------------------

    struct Host {
        /// observer index → its answer for every agreement.
        observers: Mutex<Vec<Result<AgreementView, ObserverMiss>>>,
        /// The agreement's observers (`observers_in`, N1); all five by
        /// default; and the ones the gate asked last.
        gate_set: Mutex<BTreeSet<String>>,
        gate_asked: Mutex<BTreeSet<String>>,
        cfg_paused: Mutex<Option<bool>>,
        follows: Mutex<bool>,
        asked: Mutex<u32>,
        pauses_requested: Mutex<BTreeSet<String>>,
        /// M6: the stop begins while the observers are asked.
        stop_on_ask: Mutex<Option<Arc<LaneSet>>>,
    }

    fn view(suspect: bool, equivocation: bool) -> Result<AgreementView, ObserverMiss> {
        Ok(AgreementView {
            phase: if suspect { "suspect_reorg" } else { "signed" }.into(),
            suspect_reorg: suspect,
            equivocation,
            signed_hash: None,
        })
    }

    impl Host {
        fn healthy() -> Arc<Host> {
            Arc::new(Host {
                observers: Mutex::new((0..5).map(|_| view(false, false)).collect()),
                gate_set: Mutex::new(ids(&[1, 2, 3, 4, 5])),
                gate_asked: Mutex::new(BTreeSet::new()),
                cfg_paused: Mutex::new(Some(false)),
                follows: Mutex::new(false),
                asked: Mutex::new(0),
                pauses_requested: Mutex::new(BTreeSet::new()),
                stop_on_ask: Mutex::new(None),
            })
        }
    }

    fn ids(l: &[usize]) -> BTreeSet<String> {
        l.iter().map(|i| format!("observer-{i}")).collect()
    }

    impl LaneHost for Host {
        fn gate_observers(&self, _id: &str) -> BTreeSet<String> {
            self.gate_set.lock().unwrap().clone()
        }
        fn observers(&self, _id: &str, only: &BTreeSet<String>) -> Vec<(String, Result<AgreementView, ObserverMiss>)> {
            *self.asked.lock().unwrap() += 1;
            *self.gate_asked.lock().unwrap() = only.clone();
            if let Some(set) = self.stop_on_ask.lock().unwrap().as_ref() {
                set.shutdown();
            }
            self.observers
                .lock()
                .unwrap()
                .iter()
                .enumerate()
                .map(|(i, a)| (format!("observer-{}", i + 1), a.clone()))
                .filter(|(id, _)| only.contains(id))
                .collect()
        }
        fn cfg_paused(&self) -> Option<bool> {
            *self.cfg_paused.lock().unwrap()
        }
        fn follows_logged_hash(&self, _id: &str, _op: Op) -> bool {
            *self.follows.lock().unwrap()
        }
        fn pause_job(&self, id: &str, why: PauseWhy) -> Option<Job> {
            self.pauses_requested.lock().unwrap().insert(id.to_string()).then(|| pause(id, why))
        }
    }

    /// Records each run in order ("start X" / "end X"); a run whose label is
    /// in `block` waits for a release; `replies` scripts stdout per label.
    struct Fake {
        log: Mutex<Vec<String>>,
        block: Mutex<BTreeSet<String>>,
        released: Arc<Mutex<BTreeSet<String>>>,
        stdout: Mutex<std::collections::BTreeMap<String, (i32, String)>>,
    }

    impl Fake {
        fn new() -> (Arc<Fake>, Sender<String>) {
            let (tx, rx) = mpsc::channel::<String>();
            let released = Arc::new(Mutex::new(BTreeSet::new()));
            let r = released.clone();
            // Each release is kept until its run takes it, whichever run
            // is waiting when it comes.
            thread::spawn(move || {
                for l in rx {
                    r.lock().unwrap().insert(l);
                }
            });
            let f = Fake { log: Mutex::new(vec![]), block: Mutex::new(BTreeSet::new()), released, stdout: Mutex::new(Default::default()) };
            (Arc::new(f), tx)
        }
        fn log(&self) -> Vec<String> {
            self.log.lock().unwrap().clone()
        }
        fn sends(&self, label: &str) -> usize {
            self.log().iter().filter(|l| *l == &format!("start {label}")).count()
        }
    }

    fn label(k: &JobKind) -> String {
        match k {
            JobKind::Relayer { agreement_id, op, .. } => format!("{op:?}:{}", &agreement_id[..1]),
            other => short(other),
        }
    }

    impl Runner for Fake {
        fn run(&self, job: &Job, started: &mut dyn FnMut(i32), _stopping: &dyn Fn() -> bool) -> io::Result<RunResult> {
            let l = label(&job.kind);
            self.log.lock().unwrap().push(format!("start {l}"));
            // No process group is reported: shutdown would signal it.
            let _ = started;
            if self.block.lock().unwrap().contains(&l) {
                let end = Instant::now() + T;
                while !self.released.lock().unwrap().remove(&l) {
                    assert!(Instant::now() < end, "{l} never released");
                    thread::sleep(Duration::from_millis(10));
                }
            }
            let (exit, out) = self.stdout.lock().unwrap().get(&l).cloned().unwrap_or((0, r#"{"stage":"published","block":"9"}"#.into()));
            self.log.lock().unwrap().push(format!("end {l}"));
            Ok(RunResult {
                reply: lez::parse_reply(job.kind.reply_kind(), Some(exit), false, &out),
                busy_retries: 0,
                elapsed: Duration::ZERO,
            })
        }
    }

    fn until(events: &Receiver<LaneEvent>, mut want: impl FnMut(&LaneEvent) -> bool) -> Vec<LaneEvent> {
        let mut seen = vec![];
        let end = Instant::now() + T;
        while Instant::now() < end {
            if let Ok(e) = events.recv_timeout(Duration::from_millis(100)) {
                let done = want(&e);
                seen.push(e);
                if done {
                    return seen;
                }
            }
        }
        panic!("event never came; saw {seen:?}");
    }

    fn finished(e: &LaneEvent, l: &str) -> bool {
        matches!(e, LaneEvent::Finished { kind, .. } if label(kind) == l)
    }

    /// Waits until the fake has started `l`.
    fn wait_started(f: &Fake, l: &str) {
        let end = Instant::now() + T;
        while f.sends(l) == 0 {
            assert!(Instant::now() < end, "{l} never started");
            thread::sleep(Duration::from_millis(10));
        }
    }

    struct Rig {
        set: Arc<LaneSet>,
        host: Arc<Host>,
        fake: Arc<Fake>,
        release: Sender<String>,
        events: Receiver<LaneEvent>,
        workers: Workers,
    }

    fn rig() -> Rig {
        let set = LaneSet::new();
        let host = Host::healthy();
        let (fake, release) = Fake::new();
        let (tx, events) = mpsc::channel();
        let workers = start_workers(set.clone(), host.clone(), fake.clone(), tx);
        Rig { set, host, fake, release, events, workers }
    }

    // ----- the acceptance cases ------------------------------------------------------

    /// A mark while a consume is queued: the consume is dropped and never
    /// sent; the pause runs.
    #[test]
    fn mark_while_consume_queued_drops_it() {
        let r = rig();
        r.fake.block.lock().unwrap().insert("Publish:b".into());
        r.set.push(relayer(B, Op::Publish, RunKind::Operator)).unwrap();
        wait_started(&r.fake, "Publish:b");
        assert_eq!(r.set.push(relayer(A, Op::Consume, RunKind::Operator)), Ok(Pushed::Queued(0)));

        let dropped = r.set.mark(A, r.host.pause_job(A, PauseWhy::SuspectReorg));
        assert_eq!(dropped.iter().map(|j| short(&j.kind)).collect::<Vec<_>>(), ["Consume:a:Operator"]);
        assert!(r.set.queued(Lane::Relayer).is_empty());
        until(&r.events, |e| finished(e, "pause:a"));
        r.release.send("Publish:b".into()).unwrap();
        until(&r.events, |e| finished(e, "Publish:b"));
        // Refused from now on, whatever the kind.
        for k in [RunKind::Operator, RunKind::Rerun, RunKind::Resend] {
            assert_eq!(r.set.push(relayer(A, Op::Consume, k)), Err(Refused::Marked));
            assert_eq!(r.set.push(relayer(A, Op::Publish, k)), Err(Refused::Marked));
        }
        thread::sleep(Duration::from_millis(200));
        assert_eq!(r.fake.sends("Consume:a"), 0, "{:?}", r.fake.log());
        assert_eq!(r.fake.sends("pause:a"), 1);
        r.workers.stop();
    }

    /// A mark during an exit-3 consume: the running consume is not killed;
    /// the pause runs on the admin lane while it runs (pause first), and
    /// its rerun is refused (none sent).
    #[test]
    fn mark_during_exit_3_consume_pauses_first_and_sends_nothing_more() {
        let r = rig();
        r.fake.block.lock().unwrap().insert("Consume:a".into());
        r.fake.stdout.lock().unwrap().insert("Consume:a".into(), (3, format!(r#"{{"stage":"submitted","tx":"{}"}}"#, "c".repeat(64))));
        r.set.push(relayer(A, Op::Consume, RunKind::Operator)).unwrap();
        wait_started(&r.fake, "Consume:a");

        r.set.mark(A, r.host.pause_job(A, PauseWhy::SuspectReorg));
        until(&r.events, |e| finished(e, "pause:a"));
        assert!(r.fake.log().contains(&"end pause:a".to_string()));
        assert!(!r.fake.log().contains(&"end Consume:a".to_string()), "the pause landed while the consume still ran");
        r.release.send("Consume:a".into()).unwrap();
        let ev = until(&r.events, |e| finished(e, "Consume:a"));
        let LaneEvent::Finished { result: Ok(res), .. } = ev.last().unwrap() else { panic!() };
        assert_eq!(res.reply.stage, LezStage::Submitted);
        // The engine's rerun at the next block: refused.
        assert_eq!(r.set.push(relayer(A, Op::Consume, RunKind::Rerun)), Err(Refused::Marked));
        thread::sleep(Duration::from_millis(200));
        assert_eq!(r.fake.sends("Consume:a"), 1);
        r.workers.stop();

        // The same with the rerun already queued when the mark comes.
        let mut l = Lanes::new();
        l.push(relayer(A, Op::Consume, RunKind::Operator)).unwrap();
        let Some(Taken::Run(_)) = l.take(Lane::Relayer) else { panic!() };
        l.push(relayer(A, Op::Consume, RunKind::Rerun)).unwrap();
        assert_eq!(l.mark(A).len(), 1);
        l.push(pause(A, PauseWhy::SuspectReorg)).unwrap();
        l.finish(Lane::Relayer);
        assert!(l.take(Lane::Relayer).is_none(), "no further send");
        assert!(matches!(l.take(Lane::Admin), Some(Taken::Run(Job { kind: JobKind::ConsumerPause { .. }, .. }))));
    }

    /// A mark during a dropped resend: the queued resend is dropped, the
    /// pause runs first, the consume is sent no more.
    #[test]
    fn mark_during_dropped_resend_pauses_first_and_sends_nothing_more() {
        let r = rig();
        r.fake.stdout.lock().unwrap().insert("Consume:a".into(), (3, format!(r#"{{"stage":"dropped","tx":"{}"}}"#, "d".repeat(64))));
        r.set.push(relayer(A, Op::Consume, RunKind::Operator)).unwrap();
        let ev = until(&r.events, |e| finished(e, "Consume:a"));
        let LaneEvent::Finished { result: Ok(res), .. } = ev.last().unwrap() else { panic!() };
        assert_eq!(res.reply.stage, LezStage::Dropped);

        // The resend waits behind another agreement's publish; the mark comes.
        r.fake.block.lock().unwrap().insert("Publish:b".into());
        r.set.push(relayer(B, Op::Publish, RunKind::Operator)).unwrap();
        wait_started(&r.fake, "Publish:b");
        r.set.push(relayer(A, Op::Consume, RunKind::Resend)).unwrap();
        let dropped = r.set.mark(A, r.host.pause_job(A, PauseWhy::Equivocation));
        assert_eq!(dropped.len(), 1);
        until(&r.events, |e| finished(e, "pause:a"));
        r.release.send("Publish:b".into()).unwrap();
        until(&r.events, |e| finished(e, "Publish:b"));
        thread::sleep(Duration::from_millis(200));
        let log = r.fake.log();
        assert_eq!(r.fake.sends("Consume:a"), 1, "{log:?}");
        let pause_at = log.iter().position(|l| l == "end pause:a").unwrap();
        assert!(log.iter().skip(pause_at).all(|l| !l.contains("Consume:a")));
        r.workers.stop();
    }

    /// The gate finds the mark itself (an observer reports SUSPECT_REORG at
    /// execution): the resend is not sent, the agreement's other runs are
    /// dropped, and the host's pause job goes to the admin lane's head.
    #[test]
    fn gate_mark_drops_the_run_and_queues_the_pause() {
        let r = rig();
        r.host.observers.lock().unwrap()[2] = view(true, false);
        r.fake.block.lock().unwrap().insert("admin:show".into());
        r.set.push(admin("show")).unwrap();
        wait_started(&r.fake, "admin:show");
        r.set.push(admin("allow-set")).unwrap();
        r.set.push(relayer(A, Op::Consume, RunKind::Resend)).unwrap();
        let ev = until(&r.events, |e| matches!(e, LaneEvent::Marked { .. }));
        let LaneEvent::Marked { found, pause_queued, .. } = ev.last().unwrap() else { panic!() };
        assert_eq!(found.suspect_reorg, ["observer-3"]);
        assert!(*pause_queued);
        assert_eq!(r.set.queued(Lane::Admin).iter().map(short).collect::<Vec<_>>(), ["pause:a", "admin:allow-set"]);
        r.release.send("admin:show".into()).unwrap();
        until(&r.events, |e| finished(e, "admin:allow-set"));
        let log = r.fake.log();
        assert!(log.iter().position(|l| l == "start pause:a") < log.iter().position(|l| l == "start admin:allow-set"));
        assert_eq!(r.fake.sends("Consume:a"), 0);
        // Equivocation is named when both are found; a second mark asks no second pause.
        r.host.observers.lock().unwrap()[0] = view(false, true);
        assert_eq!(
            check_gate(r.host.as_ref(), A, Op::Publish, RunKind::Operator),
            GateVerdict::Marked(MarkFound { suspect_reorg: vec!["observer-3".into()], equivocation: vec!["observer-1".into()] })
        );
        assert!(r.host.pause_job(A, PauseWhy::Equivocation).is_none());
        r.workers.stop();
    }

    /// One observer not answering holds the run, with the reason shown.
    #[test]
    fn one_observer_not_answering_holds_the_run() {
        let r = rig();
        r.host.observers.lock().unwrap()[3] = Err(ObserverMiss::NoAnswer);
        r.set.push(relayer(A, Op::Publish, RunKind::Operator)).unwrap();
        let ev = until(&r.events, |e| matches!(e, LaneEvent::Held { .. }));
        let LaneEvent::Held { reason, .. } = ev.last().unwrap() else { panic!() };
        assert_eq!(reason, "held: observer-4 did not answer");
        assert_eq!(r.fake.sends("Publish:a"), 0);
        // Exit-3 resends are held the same way; so is a missing observer.
        r.set.push(relayer(A, Op::Publish, RunKind::Resend)).unwrap();
        until(&r.events, |e| matches!(e, LaneEvent::Held { .. }));
        r.host.observers.lock().unwrap()[3] = Err(ObserverMiss::UnknownAgreement);
        assert_eq!(
            check_gate(r.host.as_ref(), A, Op::Publish, RunKind::Operator),
            GateVerdict::Held("held: observer-4 does not know this agreement".into())
        );
        r.host.observers.lock().unwrap().truncate(3);
        assert_eq!(
            check_gate(r.host.as_ref(), A, Op::Publish, RunKind::Operator),
            GateVerdict::Held("held: only 3 of 5 observers are configured".into())
        );
        assert_eq!(r.fake.sends("Publish:a"), 0);
        // The lane is free again: another agreement runs.
        *r.host.observers.lock().unwrap() = (0..5).map(|_| view(false, false)).collect();
        r.set.push(relayer(B, Op::Publish, RunKind::Operator)).unwrap();
        until(&r.events, |e| finished(e, "Publish:b"));
        r.workers.stop();
    }

    /// N1 (design section 17): the gate asks the agreement's own observers.
    /// With 3 or 4 of them running and the others silent, publish and
    /// consume run; one of them silent (busy too) holds; a mark by one of
    /// them stops it; an observer outside the agreement is never asked.
    #[test]
    fn the_gate_asks_the_agreements_observers_only() {
        let r = rig();
        for (set, silent) in [(&[1, 3, 4][..], &[2, 5][..]), (&[1, 2, 3, 4][..], &[5][..]), (&[2, 3, 5][..], &[1, 4][..])] {
            *r.host.gate_set.lock().unwrap() = ids(set);
            *r.host.observers.lock().unwrap() = (1..=5)
                .map(|i| if silent.contains(&i) { Err(ObserverMiss::NoAnswer) } else { view(false, false) })
                .collect();
            for op in [Op::Publish, Op::Consume] {
                assert_eq!(check_gate(r.host.as_ref(), A, op, RunKind::Operator), GateVerdict::Pass, "{set:?} {op:?}");
                assert_eq!(*r.host.gate_asked.lock().unwrap(), ids(set), "only the agreement's observers are asked");
            }
            // A mark from outside the agreement is never seen (not asked).
            r.host.observers.lock().unwrap()[silent[0] - 1] = view(true, true);
            assert_eq!(check_gate(r.host.as_ref(), A, Op::Publish, RunKind::Operator), GateVerdict::Pass, "{set:?}");
        }
        // Through the lanes: three observers of the agreement, publish then
        // consume are sent.
        *r.host.gate_set.lock().unwrap() = ids(&[1, 3, 4]);
        *r.host.observers.lock().unwrap() =
            (1..=5).map(|i| if [2, 5].contains(&i) { Err(ObserverMiss::NoAnswer) } else { view(false, false) }).collect();
        r.set.push(relayer(A, Op::Publish, RunKind::Operator)).unwrap();
        until(&r.events, |e| finished(e, "Publish:a"));
        r.set.push(relayer(A, Op::Consume, RunKind::Operator)).unwrap();
        until(&r.events, |e| finished(e, "Consume:a"));
        assert_eq!((r.fake.sends("Publish:a"), r.fake.sends("Consume:a")), (1, 1));
        // One of the agreement's observers silent (busy or not answering):
        // held, not skipped.
        r.host.observers.lock().unwrap()[3] = Err(ObserverMiss::NoAnswer);
        assert_eq!(
            check_gate(r.host.as_ref(), A, Op::Publish, RunKind::Operator),
            GateVerdict::Held("held: observer-4 did not answer".into())
        );
        // A mark by one of them stops it.
        r.host.observers.lock().unwrap()[3] = view(true, false);
        assert_eq!(
            check_gate(r.host.as_ref(), A, Op::Publish, RunKind::Operator),
            GateVerdict::Marked(MarkFound { suspect_reorg: vec!["observer-4".into()], equivocation: vec![] })
        );
        // One of them not configured: held.
        r.host.observers.lock().unwrap()[3] = view(false, false);
        *r.host.gate_set.lock().unwrap() = ids(&[1, 3, 4, 6]);
        assert_eq!(
            check_gate(r.host.as_ref(), A, Op::Publish, RunKind::Operator),
            GateVerdict::Held("held: only 3 of 4 observers are configured".into())
        );
        // Fewer than three observers have it: held (never reached in use:
        // the bootstrap is done at three).
        *r.host.gate_set.lock().unwrap() = ids(&[1, 3]);
        assert_eq!(
            check_gate(r.host.as_ref(), A, Op::Publish, RunKind::Operator),
            GateVerdict::Held("held: only 2 observers have the agreement".into())
        );
        r.workers.stop();
    }

    /// fix-pilot, review-pilot M6: a stop that begins while the gate asks
    /// the observers (up to 35 s) sends nothing: the run is dropped.
    #[test]
    fn a_stop_during_the_gate_sends_nothing() {
        let r = rig();
        *r.host.stop_on_ask.lock().unwrap() = Some(r.set.clone());
        r.set.push(relayer(A, Op::Consume, RunKind::Operator)).unwrap();
        let ev = until(&r.events, |e| matches!(e, LaneEvent::Dropped { .. }));
        assert!(!ev.iter().any(|e| matches!(e, LaneEvent::Started { .. })), "{ev:?}");
        assert_eq!(*r.host.asked.lock().unwrap(), 1, "the gate ran");
        assert_eq!(r.fake.sends("Consume:a"), 0, "nothing sent after the stop began");
        r.workers.stop();
    }

    /// CFG paused (or unreadable) holds a consume, not a publish.
    #[test]
    fn cfg_paused_holds_a_consume() {
        let r = rig();
        *r.host.cfg_paused.lock().unwrap() = Some(true);
        r.set.push(relayer(A, Op::Consume, RunKind::Operator)).unwrap();
        let ev = until(&r.events, |e| matches!(e, LaneEvent::Held { .. }));
        let LaneEvent::Held { reason, .. } = ev.last().unwrap() else { panic!() };
        assert_eq!(reason, "held: consumption is paused on LEZ");
        r.set.push(relayer(A, Op::Consume, RunKind::Resend)).unwrap();
        until(&r.events, |e| matches!(e, LaneEvent::Held { .. }));
        *r.host.cfg_paused.lock().unwrap() = None;
        assert!(matches!(check_gate(r.host.as_ref(), A, Op::Consume, RunKind::Operator), GateVerdict::Held(_)));
        assert_eq!(r.fake.sends("Consume:a"), 0);
        // A publish does not depend on CFG.
        r.set.push(relayer(A, Op::Publish, RunKind::Operator)).unwrap();
        until(&r.events, |e| finished(e, "Publish:a"));
        r.workers.stop();
    }

    /// A rerun that only follows a logged hash is not held: no observer is
    /// asked, CFG is not read. A resend, an operator's request and a rerun
    /// that does not follow a hash are gated.
    #[test]
    fn rerun_following_a_logged_hash_is_not_held() {
        let r = rig();
        *r.host.observers.lock().unwrap() = (0..5).map(|_| Err(ObserverMiss::NoAnswer)).collect();
        *r.host.cfg_paused.lock().unwrap() = Some(true);
        *r.host.follows.lock().unwrap() = true;
        r.set.push(relayer(A, Op::Consume, RunKind::Rerun)).unwrap();
        until(&r.events, |e| finished(e, "Consume:a"));
        assert_eq!(*r.host.asked.lock().unwrap(), 0);
        for k in [RunKind::Resend, RunKind::Operator] {
            assert!(matches!(check_gate(r.host.as_ref(), A, Op::Consume, k), GateVerdict::Held(_)), "{k:?}");
        }
        *r.host.follows.lock().unwrap() = false;
        assert!(matches!(check_gate(r.host.as_ref(), A, Op::Consume, RunKind::Rerun), GateVerdict::Held(_)));
        r.workers.stop();

        // follows_logged_hash: submitted or included with its tx.
        let mut s = LezStep::not_submitted("not sent");
        assert!(!follows_logged_hash(&s));
        s.tx = Some("e".repeat(64));
        for (stage, f) in [
            (LezStage::Submitted, true),
            (LezStage::Included, true),
            (LezStage::Dropped, false),
            (LezStage::Transitional, false),
            (LezStage::Error, false),
            (LezStage::Unknown, false),
        ] {
            s.stage = stage;
            assert_eq!(follows_logged_hash(&s), f, "{stage:?}");
        }
        s.stage = LezStage::Submitted;
        s.tx = None;
        assert!(!follows_logged_hash(&s));
    }

    /// Identical queued commands merge (keeping the strictest run kind);
    /// different agreements, operations or a running command do not.
    #[test]
    fn identical_commands_merge() {
        let mut l = Lanes::new();
        assert_eq!(l.push(relayer(A, Op::Publish, RunKind::Rerun)), Ok(Pushed::Queued(0)));
        assert_eq!(l.push(relayer(A, Op::Publish, RunKind::Rerun)), Ok(Pushed::Merged));
        assert_eq!(l.push(relayer(A, Op::Publish, RunKind::Operator)), Ok(Pushed::Merged));
        assert_eq!(l.push(relayer(A, Op::Publish, RunKind::Resend)), Ok(Pushed::Merged));
        assert_eq!(l.queued(Lane::Relayer).iter().map(short).collect::<Vec<_>>(), ["Publish:a:Operator"]);
        assert_eq!(l.push(relayer(A, Op::Consume, RunKind::Operator)), Ok(Pushed::Queued(1)));
        assert_eq!(l.push(relayer(B, Op::Publish, RunKind::Operator)), Ok(Pushed::Queued(2)));
        assert_eq!(l.push(admin("show")), Ok(Pushed::Queued(0)));
        assert_eq!(l.push(admin("show")), Ok(Pushed::Merged));
        assert_eq!(l.push(admin("deploy")), Ok(Pushed::Queued(1)));
        // Same agreement, other deployment directory: not identical.
        let mut other = relayer(A, Op::Publish, RunKind::Operator);
        other.command.args[1] = "/data/run lez/elsewhere".into();
        assert_eq!(l.push(other), Ok(Pushed::Queued(3)));
        // A running command takes no merge: the next one queues behind it.
        let Some(Taken::Run(_)) = l.take(Lane::Relayer) else { panic!() };
        assert_eq!(l.push(relayer(A, Op::Publish, RunKind::Rerun)), Ok(Pushed::Queued(3)));
        // Pauses merge with a queued or running identical pause.
        assert_eq!(l.push(pause(A, PauseWhy::SuspectReorg)), Ok(Pushed::Queued(0)));
        assert_eq!(l.push(pause(A, PauseWhy::SuspectReorg)), Ok(Pushed::Merged));
        assert_eq!(l.push(pause(B, PauseWhy::Equivocation)), Ok(Pushed::Queued(1)));
        assert_eq!(l.queued(Lane::Admin).iter().map(short).collect::<Vec<_>>(), ["pause:a", "pause:b", "admin:show", "admin:deploy"]);
        let Some(Taken::Run(_)) = l.take(Lane::Admin) else { panic!() };
        assert_eq!(l.push(pause(A, PauseWhy::SuspectReorg)), Ok(Pushed::Merged));
    }

    /// consumer-pause never waits behind a relayer run: a relayer run that
    /// does not end and a queue of admin commands; the pause runs at once,
    /// and a consume queued meanwhile is held until it has run.
    #[test]
    fn consumer_pause_never_waits_behind_a_relayer_run() {
        let r = rig();
        r.fake.block.lock().unwrap().extend(["Publish:b".to_string(), "admin:show".to_string(), "pause:a".to_string()]);
        r.set.push(relayer(B, Op::Publish, RunKind::Operator)).unwrap();
        wait_started(&r.fake, "Publish:b");
        r.set.push(admin("show")).unwrap();
        wait_started(&r.fake, "admin:show");
        r.set.push(admin("deploy")).unwrap();
        r.set.push(admin("allow-set")).unwrap();
        r.set.push(pause(A, PauseWhy::SuspectReorg)).unwrap();
        r.set.push(relayer(A, Op::Consume, RunKind::Operator)).unwrap();
        assert_eq!(r.set.queued(Lane::Admin).iter().map(short).collect::<Vec<_>>(), ["pause:a", "admin:deploy", "admin:allow-set"]);
        r.release.send("admin:show".into()).unwrap();
        wait_started(&r.fake, "pause:a");
        let log = r.fake.log();
        assert!(!log.contains(&"end Publish:b".to_string()), "the relayer run still runs: {log:?}");
        assert_eq!(r.fake.sends("admin:deploy"), 0, "the pause went first");
        // The relayer run ends while the pause runs: the consume is held.
        r.release.send("Publish:b".into()).unwrap();
        until(
            &r.events,
            |e| matches!(e, LaneEvent::Held { kind, reason } if label(kind) == "Consume:a" && reason.contains(HELD_FOR_PAUSE)),
        );
        r.release.send("pause:a".into()).unwrap();
        until(&r.events, |e| finished(e, "admin:allow-set"));
        let log = r.fake.log();
        assert!(log.iter().position(|l| l == "end pause:a") < log.iter().position(|l| l == "start admin:deploy"));
        assert_eq!(r.fake.sends("Consume:a"), 0);
        r.workers.stop();

        // Without workers: a consume at the relayer head is held while a
        // pause is queued or running; a publish is not.
        let mut l = Lanes::new();
        l.push(pause(A, PauseWhy::SuspectReorg)).unwrap();
        l.push(relayer(B, Op::Consume, RunKind::Operator)).unwrap();
        l.push(relayer(B, Op::Publish, RunKind::Operator)).unwrap();
        assert!(matches!(l.take(Lane::Relayer), Some(Taken::Held(_, HELD_FOR_PAUSE))));
        assert!(matches!(l.take(Lane::Relayer), Some(Taken::Run(_))));
    }

    /// The real runner on a fake tool script: each child's process group is
    /// reported as it starts; a lock-busy exit is run again and not counted;
    /// shutdown kills a running group.
    #[test]
    fn tool_runner_reports_groups_and_reruns_lock_busy() {
        let dir = std::env::temp_dir().join(format!("xmr-p04-runner-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script = |name: &str, body: &str| {
            use std::os::unix::fs::PermissionsExt;
            let p = dir.join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        // The lock-busy loop, on scripted replies (no process: P03's
        // fake-tool tests time their children tightly, and extra children
        // running beside them made its 0.7 s timeout test flaky).
        let busy = r#"{"stage":"error","detail":"another process holds /x/wallet.lock; one wallet run per wallet home"}"#;
        let replies = [(1, busy), (1, busy), (0, r#"{"stage":"published","block":"12"}"#)];
        let mut n = 0;
        let mut pgids = vec![];
        let retry = BusyRetry { max_busy: 5, pause: Duration::from_millis(20) };
        let res = busy_loop(
            retry,
            &mut |p| pgids.push(p),
            &|| false,
            &mut || {
                n += 1;
                Ok((1000 + n, replies[n as usize - 1]))
            },
            &mut |(exit, out)| lez::parse_reply(ReplyKind::Publish, Some(exit), false, out),
        )
        .unwrap();
        assert_eq!((res.busy_retries, res.reply.stage), (2, LezStage::Published));
        assert_eq!(pgids, [1001, 1002, 1003], "each child's group is reported as it starts");
        // Still busy after the allowance: the busy reply comes back.
        let mut m = 0;
        let res = busy_loop(
            BusyRetry { max_busy: 1, ..retry },
            &mut |_| {},
            &|| false,
            &mut || {
                m += 1;
                Ok((1, busy))
            },
            &mut |out| lez::parse_reply(ReplyKind::Publish, Some(1), false, out),
        )
        .unwrap();
        assert!(res.reply.lock_busy && res.busy_retries == 1 && m == 2);
        // Stopping ends the loop at once.
        let res = busy_loop(retry, &mut |_| {}, &|| true, &mut || Ok((1, busy)), &mut |out| {
            lez::parse_reply(ReplyKind::Publish, Some(1), false, out)
        })
        .unwrap();
        assert_eq!(res.busy_retries, 0);

        script("xmr-lez-admin", "sleep 300 & wait");
        let env = |tool| ToolEnv::new(tool, [("PATH", "/usr/bin:/bin"), ("TMPDIR", dir.to_str().unwrap())]);
        // Shutdown kills the admin lane's running group.
        let set = LaneSet::new();
        let (tx, events) = mpsc::channel();
        let workers = start_workers(set.clone(), Host::healthy(), Arc::new(ToolRunner::default()), tx);
        let mut slow = admin("show");
        slow.command = ToolCommand::new(Tool::Admin, &dir, slow.command.args.clone(), env(Tool::Admin), Duration::from_secs(60));
        set.push(slow).unwrap();
        let ev = until(&events, |e| matches!(e, LaneEvent::Started { .. }));
        let LaneEvent::Started { pgid, .. } = ev.last().unwrap() else { panic!() };
        let pgid = *pgid;
        assert_eq!(set.running_pgids(), vec![pgid]);
        let t0 = Instant::now();
        workers.stop();
        assert!(t0.elapsed() < Duration::from_secs(10));
        assert!(!crate::procs::killpg(pgid, 0), "the group is gone");
        let ev = until(&events, |e| matches!(e, LaneEvent::Finished { .. }));
        let LaneEvent::Finished { result: Ok(res), .. } = ev.last().unwrap() else { panic!() };
        assert_eq!(res.reply.stage, LezStage::Error);
        assert_eq!(set.push(admin("deploy")), Err(Refused::ShuttingDown));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
