//! The state the pilot reports (`APP` section 4, "State"), as plain values
//! and their JSON.
//!
//! Nothing here may hold a secret, a Monero address, an absolute path or
//! a user name: the JSON goes to the backend, which copies it into the
//! Basecamp UI process. The one exception is stagenet's `lez.admin`
//! (R3-D5): the installed `xmr-lez-admin` and the install's own deployment,
//! so that the view can show operator commands that run as shown. The stagenet funder's address is kept in [`Funder`]
//! for the engine but never written to state: it goes out only in a
//! `funder_details` reply.
//!
//! Protocol 2 adds `missing`, `port_base` and `lez` at the top, and `pay`,
//! `marks` and `lez` to each agreement. The engine and the agreement code
//! build [`StateView`] and [`AgreementView`] with struct literals, so the
//! new parts live beside them ([`StateExtra`], [`AgreementExtra`]) instead
//! of in them: [`StateView::to_json`] writes every key with the parts'
//! defaults, and [`StateView::to_json_with`] writes the parts given.

use std::collections::BTreeMap;

use serde_json::{json, Value};

use crate::protocol::{format_xmr, Level, Mode};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Stopped,
    Starting,
    Running,
    Stopping,
    Error,
}

impl Phase {
    pub fn name(self) -> &'static str {
        match self {
            Phase::Stopped => "stopped",
            Phase::Starting => "starting",
            Phase::Running => "running",
            Phase::Stopping => "stopping",
            Phase::Error => "error",
        }
    }
}

/// Where an agreement is. The order is the order of the lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    /// The coordinator made it; not every observer has accepted it yet.
    Created,
    /// At least three observers accepted it (design D3; all five in
    /// 0.2.0); nobody has paid yet.
    Bootstrapped,
    /// Paid (or its address revealed); the payment is not in view yet.
    WaitingPayment,
    /// The payment is in the daemon's pool.
    InPool,
    /// Mined, fewer than K confirmations on the pilot's daemon.
    Confirming,
    /// K deep: the observers are being asked.
    Attesting,
    /// A package exists (see `package.verified`).
    Attested,
    Failed,
    Closed,
}

impl Stage {
    pub const ALL: [Stage; 9] = [
        Stage::Created,
        Stage::Bootstrapped,
        Stage::WaitingPayment,
        Stage::InPool,
        Stage::Confirming,
        Stage::Attesting,
        Stage::Attested,
        Stage::Failed,
        Stage::Closed,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Stage::Created => "created",
            Stage::Bootstrapped => "bootstrapped",
            Stage::WaitingPayment => "waiting_payment",
            Stage::InPool => "in_pool",
            Stage::Confirming => "confirming",
            Stage::Attesting => "attesting",
            Stage::Attested => "attested",
            Stage::Failed => "failed",
            Stage::Closed => "closed",
        }
    }

    pub fn parse(s: &str) -> Option<Stage> {
        Stage::ALL.into_iter().find(|st| st.name() == s)
    }

    /// No more work is done for the agreement (apart from closing it, and
    /// the reorg watch of an attested one).
    pub fn is_final(self) -> bool {
        matches!(self, Stage::Attested | Stage::Failed | Stage::Closed)
    }

    /// The payment is on its way: auto-mine (dev) mines while an agreement
    /// is here.
    pub fn waits_for_chain(self) -> bool {
        matches!(self, Stage::WaitingPayment | Stage::InPool | Stage::Confirming | Stage::Attesting)
    }
}

/// One observer's health, from its `GET /v1/health`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObserverHealth {
    pub id: String,
    /// "ok", "retryable DaemonUnreachable", "rejected WrongNetwork",
    /// "unreachable", "starting" or "stopped".
    pub health: String,
    pub friendly: String,
    pub daemon_height: Option<u64>,
    /// The name of the cross-check node (stagenet), or `None`.
    pub cross_check: Option<String>,
    pub open: u64,
    pub signed: u64,
    /// Agreements this observer marks SUSPECT_REORG.
    pub suspect: Vec<String>,
    /// The stagenet nodes whose certificate it waits for (design D1):
    /// empty when it runs.
    pub waiting_for: Vec<String>,
    /// What its thread is busy with, from a health answered from its cache
    /// (design D13).
    pub busy: Option<Busy>,
    /// When the observer computed the health shown (unix seconds).
    pub as_of: Option<u64>,
}

/// What a busy observer is doing (shared input STATE): `what` is
/// `attest`, `candidate`, `bootstrap`, `close` or `prescan`; `since` unix
/// seconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Busy {
    pub what: String,
    pub since: u64,
}

impl Busy {
    fn to_json(&self) -> Value {
        json!({"what": self.what, "since": self.since})
    }
}

impl ObserverHealth {
    pub fn stopped(id: &str, cross_check: Option<&str>) -> ObserverHealth {
        ObserverHealth {
            id: id.to_string(),
            health: "stopped".into(),
            friendly: "not running".into(),
            daemon_height: None,
            cross_check: cross_check.map(str::to_string),
            open: 0,
            signed: 0,
            suspect: Vec::new(),
            waiting_for: Vec::new(),
            busy: None,
            as_of: None,
        }
    }

    /// An observer that waits for the certificates of `nodes` (design D1).
    pub fn waiting(id: &str, cross_check: Option<&str>, nodes: Vec<String>) -> ObserverHealth {
        ObserverHealth {
            health: "waiting".into(),
            friendly: crate::wording::waiting_words(&nodes),
            waiting_for: nodes,
            ..ObserverHealth::stopped(id, cross_check)
        }
    }

    fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "health": self.health,
            "friendly": self.friendly,
            "daemon_height": self.daemon_height.map(|h| h.to_string()),
            "cross_check": self.cross_check,
            "open": self.open,
            "signed": self.signed,
            "suspect": self.suspect,
            "waiting_for": self.waiting_for,
            "busy": self.busy.as_ref().map(Busy::to_json),
            "as_of": self.as_of,
        })
    }
}

/// The stagenet funder wallet.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Funder {
    /// `None` until the wallet has answered.
    pub unlocked_atomic: Option<u64>,
    /// Its primary address: the operator's own test wallet.
    pub address: Option<String>,
    pub ok_to_pay: bool,
}

impl Funder {
    /// The funder in state: no address (`APP` section 4).
    fn to_json(&self) -> Value {
        json!({
            "unlocked_xmr": self.unlocked_atomic.map(format_xmr),
            "ok_to_pay": self.ok_to_pay,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObserverReply {
    pub id: String,
    /// The observer's answer as the coordinator words it ("signed",
    /// "retryable Shallow", "rejected WrongAmount", "ok", "unreachable"),
    /// or `None` while it has not been asked.
    pub reply: Option<String>,
    pub friendly: String,
}

/// The attestation package, as the pilot re-checked it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    pub statement_hash: String,
    pub approvals: u32,
    /// The pilot decoded the statement, recomputed its hash and verified
    /// every approval against the deployment's registry itself.
    pub verified: bool,
    pub observers: Vec<String>,
}

impl Package {
    pub fn to_json(&self) -> Value {
        json!({
            "statement_hash": self.statement_hash,
            "approvals": self.approvals,
            "verified": self.verified,
            "observers": self.observers,
        })
    }

    pub fn from_json(v: &Value) -> Option<Package> {
        Some(Package {
            statement_hash: v["statement_hash"].as_str()?.to_string(),
            approvals: u32::try_from(v["approvals"].as_u64()?).ok()?,
            verified: v["verified"].as_bool()?,
            observers: v["observers"].as_array()?.iter().map(|o| o.as_str().map(str::to_string)).collect::<Option<_>>()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    pub level: Level,
    pub text: String,
}

impl Alert {
    pub fn error(text: impl Into<String>) -> Alert {
        Alert { level: Level::Error, text: text.into() }
    }

    pub fn warning(text: impl Into<String>) -> Alert {
        Alert { level: Level::Warning, text: text.into() }
    }

    pub fn to_json(&self) -> Value {
        json!({"level": self.level.name(), "text": self.text})
    }

    pub fn from_json(v: &Value) -> Option<Alert> {
        let level = match v["level"].as_str()? {
            "info" => Level::Info,
            "warning" => Level::Warning,
            "error" => Level::Error,
            _ => return None,
        };
        Some(Alert { level, text: v["text"].as_str()?.to_string() })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgreementView {
    pub agreement_id: String,
    pub amount_atomic: u64,
    pub created_at: u64,
    pub stage: Stage,
    pub detail: String,
    pub txid: Option<String>,
    pub confirmations: u64,
    pub k: u32,
    pub observers: Vec<ObserverReply>,
    pub package: Option<Package>,
    pub alerts: Vec<Alert>,
}

impl AgreementView {
    pub fn to_json(&self) -> Value {
        json!({
            "agreement_id": self.agreement_id,
            "amount_atomic": self.amount_atomic.to_string(),
            "amount_xmr": format_xmr(self.amount_atomic),
            "created_at": self.created_at,
            "stage": self.stage.name(),
            "detail": self.detail,
            "txid": self.txid,
            "confirmations": self.confirmations,
            "k": self.k,
            "observers": self.observers.iter().map(|o| json!({"id": o.id, "reply": o.reply, "friendly": o.friendly})).collect::<Vec<_>>(),
            "package": self.package.as_ref().map(Package::to_json),
            "alerts": self.alerts.iter().map(Alert::to_json).collect::<Vec<_>>(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackView {
    pub phase: Phase,
    pub detail: String,
    pub height: Option<u64>,
    pub auto_mine: bool,
    /// Stagenet only.
    pub funder: Option<Funder>,
    pub observers: Vec<ObserverHealth>,
    /// Stagenet while a stack starts or runs (shared input STATE, design
    /// D2): `{"coordinator": NODE, "funder": NODE|null, "waiting": [NODE]}`;
    /// `null` otherwise.
    pub nodes: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateView {
    pub mode: Mode,
    pub alpha_dir_ok: bool,
    pub stack: StackView,
    /// Newest first.
    pub agreements: Vec<AgreementView>,
}

impl StateView {
    /// Every key of `APP` section 4's state, the LEZ parts at their
    /// defaults (nothing read, nothing sent).
    pub fn to_json(&self) -> Value {
        self.to_json_with(&StateExtra::new(self.mode))
    }

    /// Every key of `APP` section 4's state, with protocol 2's parts.
    pub fn to_json_with(&self, extra: &StateExtra) -> Value {
        let s = &self.stack;
        let none = AgreementExtra::default();
        json!({
            "mode": self.mode.name(),
            "alpha_dir_ok": self.alpha_dir_ok,
            "missing": extra.missing,
            "port_base": extra.port_base,
            "stack": {
                "phase": s.phase.name(),
                "detail": s.detail,
                "chain": {"network": self.mode.network(), "height": s.height.map(|h| h.to_string())},
                "auto_mine": s.auto_mine,
                "funder": s.funder.as_ref().map(Funder::to_json),
                "observers": s.observers.iter().map(ObserverHealth::to_json).collect::<Vec<_>>(),
                "nodes": s.nodes,
            },
            "lez": extra.lez.to_json(),
            "agreements": self.agreements.iter()
                .map(|a| a.to_json_with(extra.agreements.get(&a.agreement_id).unwrap_or(&none)))
                .collect::<Vec<_>>(),
        })
    }
}

// ----- protocol 2: the LEZ parts ---------------------------------------------

/// The default port base B (`APP` section 3), shown until the run's own base
/// is given in [`StateExtra`].
pub const DEFAULT_PORT_BASE: u16 = 18700;

fn dec<T: ToString>(v: Option<T>) -> Value {
    v.map_or(Value::Null, |n| Value::String(n.to_string()))
}

/// Which part of the identity check failed (0.2.1 design D18): the
/// client's kind, named `port_held`, `not_ours`, `other_chain` or
/// `unreadable` in `lez.sequencer_reason`.
pub use xmr_lez_client::identity::UnknownKind;

/// `lez.sequencer`: the result of the identity check of `LEZ` 8.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Sequencer {
    Ok,
    /// Not running; nothing listens.
    #[default]
    Down,
    /// Something failed the identity check, for the reason given (D18).
    Unknown(UnknownKind),
}

impl Sequencer {
    pub fn name(self) -> &'static str {
        match self {
            Sequencer::Ok => "ok",
            Sequencer::Down => "down",
            Sequencer::Unknown(_) => "unknown",
        }
    }
}

/// Why a `down` sequencer was not started (0.2.1 design D18), for
/// `lez.sequencer_reason`. A sequencer that ran in this session and is
/// down now has none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotStarted {
    /// No deployment, or not started in this session.
    NeverStarted,
    /// The chain was made by an earlier version (D17): nothing is started.
    OlderVersion,
    /// `check_binaries` refused the chain's copies of the LEZ binaries.
    BinariesChanged,
}

impl NotStarted {
    pub fn name(self) -> &'static str {
        match self {
            NotStarted::NeverStarted => "never_started",
            NotStarted::OlderVersion => "older_version",
            NotStarted::BinariesChanged => "binaries_changed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SetupPhase {
    #[default]
    NotStarted,
    Running,
    Done,
    Failed,
    /// The mode's chain was made by an earlier version of the app (0.2.1
    /// design D17): no setup runs and no sequencer starts.
    OlderVersion,
}

impl SetupPhase {
    pub fn name(self) -> &'static str {
        match self {
            SetupPhase::NotStarted => "not_started",
            SetupPhase::Running => "running",
            SetupPhase::Done => "done",
            SetupPhase::Failed => "failed",
            SetupPhase::OlderVersion => "older_version",
        }
    }
}

/// The trusted image ids of the prebuilt guests (EXPECTED_IDS, P05): the
/// admin tool's own generated file, compiled in here as well, so the two
/// can never disagree. `install-programs` checks the installed MANIFEST
/// against the same ids.
#[allow(dead_code)]
#[path = "../../xmr-lez-admin/src/expected_images.rs"]
mod expected_images;

/// The trusted image id (64 lowercase hex) of `program` (`xmr_attest` or
/// `xmr_consumer`) for the policy of `mode`'s own chain (R3-D8).
pub fn expected_image_id(mode: Mode, program: &str) -> Option<&'static str> {
    expected_images::expected(crate::layout::policy(mode), program).map(|e| e.image_id)
}

/// The operator's commands for the install's own stagenet deployment
/// (R3-D5): a command is `prefix + " " + subcommand + " " + args + " " +
/// its own options`, and runs as shown from any folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LezAdmin {
    /// The shell-quoted environment and absolute path of the installed
    /// `xmr-lez-admin`.
    pub prefix: String,
    /// The shell-quoted options that select the deployment and the app id.
    pub args: String,
}

impl LezAdmin {
    pub fn to_json(&self) -> Value {
        json!({"prefix": self.prefix, "args": self.args})
    }
}

/// `s` as one word for `sh`: as is when it holds only characters that are
/// never special, else in single quotes (a `'` becomes `'\''`).
pub fn sh_quote(s: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "_-./:=@%+,".contains(c);
    if !s.is_empty() && s.chars().all(plain) {
        s.to_owned()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// The LEZ setup steps, dev's in order (`APP` section 4, "LEZ setup").
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SetupStep {
    Init,
    InstallPrograms,
    Deploy,
    RegisterSet,
    AllowSet,
    ConsumerConfig,
    ConsumerUnpause,
    Show,
}

impl SetupStep {
    pub const ALL: [SetupStep; 8] = [
        SetupStep::Init,
        SetupStep::InstallPrograms,
        SetupStep::Deploy,
        SetupStep::RegisterSet,
        SetupStep::AllowSet,
        SetupStep::ConsumerConfig,
        SetupStep::ConsumerUnpause,
        SetupStep::Show,
    ];

    /// The admin tool's command name, which is also the name in state.
    pub fn name(self) -> &'static str {
        match self {
            SetupStep::Init => "init",
            SetupStep::InstallPrograms => "install-programs",
            SetupStep::Deploy => "deploy",
            SetupStep::RegisterSet => "register-set",
            SetupStep::AllowSet => "allow-set",
            SetupStep::ConsumerConfig => "consumer-config",
            SetupStep::ConsumerUnpause => "consumer-unpause",
            SetupStep::Show => "show",
        }
    }

    /// Also reads step 2's old name, `build-programs`, which 0.1.x data
    /// and test runs wrote (R3-D7); it is written as `install-programs`.
    pub fn parse(s: &str) -> Option<SetupStep> {
        let s = if s == OLD_INSTALL_PROGRAMS { "install-programs" } else { s };
        SetupStep::ALL.into_iter().find(|st| st.name() == s)
    }
}

/// Step 2's name before 0.2.0 (R3-D7): read, never written.
pub const OLD_INSTALL_PROGRAMS: &str = "build-programs";

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LezSetupView {
    pub phase: SetupPhase,
    pub step: Option<SetupStep>,
    /// A refusal's code name (checked by the caller to be a name).
    pub code_name: Option<String>,
    /// A sentence of the pilot's own, never the tool's text.
    pub detail: String,
}

/// The mode's observer set on LEZ.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LezSetView {
    pub observer_set_id: Option<String>,
    pub registered: bool,
    pub allowed: bool,
    pub in_consumer: bool,
    /// The admin tool's `ledger` for `register-set`: `before_send` or
    /// `already_listed`.
    pub ledger: Option<String>,
}

/// C's `CFG` for the app.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConsumerView {
    pub configured: bool,
    pub paused: bool,
    pub min_threshold: Option<u8>,
    pub max_amount_atomic: Option<u64>,
}

/// `lez` in state: the mode's deployment as last read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LezView {
    /// The mode whose deployment this is (`dev` or `stagenet`).
    pub deployment: Mode,
    pub sequencer: Sequencer,
    /// Why a `down` sequencer was not started; `None` once it ran in this
    /// session (D18). Set with [`LezView::set_sequencer`] and at a start.
    pub not_started: Option<NotStarted>,
    /// The pilot started the sequencer itself.
    pub started_here: bool,
    pub height: Option<u64>,
    /// As the deployment states it, for example "2s".
    pub block_interval: Option<String>,
    pub zone_id: Option<String>,
    pub attest_program: Option<String>,
    pub consumer_program: Option<String>,
    pub admin_account: Option<String>,
    pub relayer_account: Option<String>,
    pub relayer_balance: Option<u128>,
    pub setup: LezSetupView,
    pub set: LezSetView,
    /// `APP.paused`: publication paused.
    pub app_paused: bool,
    pub consumer: ConsumerView,
    /// Stagenet only: how to run the operator's commands (R3-D5). Dev has
    /// none: Start dev over resets dev.
    pub admin: Option<LezAdmin>,
}

impl LezView {
    /// Nothing read yet.
    pub fn new(deployment: Mode) -> LezView {
        LezView {
            deployment,
            sequencer: Sequencer::Down,
            not_started: Some(NotStarted::NeverStarted),
            started_here: false,
            height: None,
            block_interval: None,
            zone_id: None,
            attest_program: None,
            consumer_program: None,
            admin_account: None,
            relayer_account: None,
            relayer_balance: None,
            setup: LezSetupView::default(),
            set: LezSetView::default(),
            app_paused: false,
            consumer: ConsumerView::default(),
            admin: None,
        }
    }

    /// A new identity check's result: a sequencer seen `ok` has run in this
    /// session, so a later `down` has no "not started" reason.
    pub fn set_sequencer(&mut self, s: Sequencer) {
        self.sequencer = s;
        if s == Sequencer::Ok {
            self.not_started = None;
        }
    }

    /// The chain was made by an earlier version (D17): the setup phase
    /// `older_version` with the mode's message, the reason `older_version`.
    pub fn mark_older(&mut self) {
        self.setup = LezSetupView {
            phase: SetupPhase::OlderVersion,
            step: None,
            code_name: None,
            detail: crate::wording::older_chain(self.deployment).into(),
        };
        self.not_started = Some(NotStarted::OlderVersion);
    }

    /// `lez.sequencer_reason` (D18): `null` while `ok`; the identity
    /// check's kind while `unknown`; why it was not started while `down`
    /// (`null` for one that ran in this session). An older chain says
    /// `older_version` whatever was read.
    pub fn sequencer_reason(&self) -> Option<&'static str> {
        if self.setup.phase == SetupPhase::OlderVersion {
            return Some(NotStarted::OlderVersion.name());
        }
        match self.sequencer {
            Sequencer::Ok => None,
            Sequencer::Unknown(k) => Some(k.name()),
            Sequencer::Down => self.not_started.map(NotStarted::name),
        }
    }

    /// `lez.ready`: the sequencer is `ok`, setup is `done`, and the mode's
    /// set is registered, allowed and in the consumer. Computed, never
    /// stored, so it cannot drift from its parts.
    pub fn ready(&self) -> bool {
        self.sequencer == Sequencer::Ok
            && self.setup.phase == SetupPhase::Done
            && self.set.registered
            && self.set.allowed
            && self.set.in_consumer
    }

    /// The `lez` object of state, and the result of `lez_status` without an
    /// agreement id. `programs` carries the deployed programs' image ids in
    /// the fake pilot's format (R3-D8): the mode's trusted ids, once the
    /// program is deployed (the admin tool deploys no other image).
    /// `admin` is written only when set (stagenet, R3-D5).
    pub fn to_json(&self) -> Value {
        let image = |deployed: &Option<String>, program: &str| deployed.as_ref().and_then(|_| expected_image_id(self.deployment, program));
        let mut v = json!({
            "deployment": self.deployment.name(),
            "sequencer": self.sequencer.name(),
            "sequencer_reason": self.sequencer_reason(),
            "started_here": self.started_here,
            "height": dec(self.height),
            "block_interval": self.block_interval,
            "zone_id": self.zone_id,
            "programs": {
                "attest": self.attest_program,
                "consumer": self.consumer_program,
                "attest_image": image(&self.attest_program, "xmr_attest"),
                "consumer_image": image(&self.consumer_program, "xmr_consumer"),
            },
            "accounts": {"admin": self.admin_account, "relayer": self.relayer_account, "relayer_balance": dec(self.relayer_balance)},
            "setup": {
                "phase": self.setup.phase.name(),
                "step": self.setup.step.map(SetupStep::name),
                "code_name": self.setup.code_name,
                "detail": self.setup.detail,
            },
            "set": {
                "observer_set_id": self.set.observer_set_id,
                "registered": self.set.registered,
                "allowed": self.set.allowed,
                "in_consumer": self.set.in_consumer,
                "ledger": self.set.ledger,
            },
            "app_paused": self.app_paused,
            "consumer": {
                "configured": self.consumer.configured,
                "paused": self.consumer.paused,
                "min_threshold": self.consumer.min_threshold,
                "max_amount_atomic": dec(self.consumer.max_amount_atomic),
            },
            "ready": self.ready(),
        });
        if let Some(a) = &self.admin {
            v["admin"] = a.to_json();
        }
        v
    }
}

/// `pay.state` (`APP` section 4, "Payments", item 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PayState {
    #[default]
    None,
    Intent,
    Sent,
    Uncertain,
    Failed,
    /// `reveal_payment` gave the address out; someone else pays.
    External,
}

impl PayState {
    pub const ALL: [PayState; 6] =
        [PayState::None, PayState::Intent, PayState::Sent, PayState::Uncertain, PayState::Failed, PayState::External];

    pub fn name(self) -> &'static str {
        match self {
            PayState::None => "none",
            PayState::Intent => "intent",
            PayState::Sent => "sent",
            PayState::Uncertain => "uncertain",
            PayState::Failed => "failed",
            PayState::External => "external",
        }
    }

    pub fn parse(s: &str) -> Option<PayState> {
        PayState::ALL.into_iter().find(|p| p.name() == s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PayView {
    pub state: PayState,
    pub txid: Option<String>,
}

impl PayView {
    pub fn to_json(&self) -> Value {
        json!({"state": self.state.name(), "txid": self.txid})
    }
}

/// The once-only pause of the reorg and equivocation rule (`APP` section
/// 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PauseMark {
    #[default]
    None,
    Requested,
    Applied,
    Failed,
}

impl PauseMark {
    pub fn name(self) -> &'static str {
        match self {
            PauseMark::None => "none",
            PauseMark::Requested => "requested",
            PauseMark::Applied => "applied",
            PauseMark::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Marks {
    pub suspect_reorg: bool,
    pub equivocation: bool,
    pub pause: PauseMark,
}

impl Marks {
    /// A mark refuses `lez_publish` and `lez_consume` for good.
    pub fn any(&self) -> bool {
        self.suspect_reorg || self.equivocation
    }

    pub fn to_json(&self) -> Value {
        json!({"suspect_reorg": self.suspect_reorg, "equivocation": self.equivocation, "pause": self.pause.name()})
    }
}

/// The stages of `LEZ` 7.5.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LezStage {
    NotSubmitted,
    RefusedLocally,
    Blocked,
    RefusedInSimulation,
    Submitted,
    Included,
    Reverted,
    Dropped,
    Published,
    Consumed,
    AlreadyPublished,
    AlreadyConsumed,
    Applied,
    AlreadyApplied,
    Transitional,
    LezError,
    Unknown,
    Error,
}

impl LezStage {
    pub const ALL: [LezStage; 18] = [
        LezStage::NotSubmitted,
        LezStage::RefusedLocally,
        LezStage::Blocked,
        LezStage::RefusedInSimulation,
        LezStage::Submitted,
        LezStage::Included,
        LezStage::Reverted,
        LezStage::Dropped,
        LezStage::Published,
        LezStage::Consumed,
        LezStage::AlreadyPublished,
        LezStage::AlreadyConsumed,
        LezStage::Applied,
        LezStage::AlreadyApplied,
        LezStage::Transitional,
        LezStage::LezError,
        LezStage::Unknown,
        LezStage::Error,
    ];

    pub fn name(self) -> &'static str {
        match self {
            LezStage::NotSubmitted => "not_submitted",
            LezStage::RefusedLocally => "refused_locally",
            LezStage::Blocked => "blocked",
            LezStage::RefusedInSimulation => "refused_in_simulation",
            LezStage::Submitted => "submitted",
            LezStage::Included => "included",
            LezStage::Reverted => "reverted",
            LezStage::Dropped => "dropped",
            LezStage::Published => "published",
            LezStage::Consumed => "consumed",
            LezStage::AlreadyPublished => "already_published",
            LezStage::AlreadyConsumed => "already_consumed",
            LezStage::Applied => "applied",
            LezStage::AlreadyApplied => "already_applied",
            LezStage::Transitional => "transitional",
            LezStage::LezError => "lez_error",
            LezStage::Unknown => "unknown",
            LezStage::Error => "error",
        }
    }

    pub fn parse(s: &str) -> Option<LezStage> {
        LezStage::ALL.into_iter().find(|st| st.name() == s)
    }

    /// A record read back: the only LEZ success (`LEZ` 7.5).
    pub fn is_success(self) -> bool {
        matches!(
            self,
            LezStage::Published
                | LezStage::Consumed
                | LezStage::AlreadyPublished
                | LezStage::AlreadyConsumed
                | LezStage::Applied
                | LezStage::AlreadyApplied
        )
    }

    /// A transaction is on its way: `status` polls it at each new block.
    pub fn is_open(self) -> bool {
        matches!(self, LezStage::Submitted | LezStage::Included | LezStage::Dropped | LezStage::Transitional)
    }
}

/// `lez.agreement`: C's consumer agreement (`AGR`), made by
/// `xmr-lez-admin create-agreement`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LezAgreementStep {
    pub stage: LezStage,
    pub code: Option<u8>,
    pub code_name: Option<String>,
    pub block: Option<u64>,
    pub created_at_lez_height: Option<u64>,
}

impl Default for LezAgreementStep {
    fn default() -> Self {
        LezAgreementStep { stage: LezStage::NotSubmitted, code: None, code_name: None, block: None, created_at_lez_height: None }
    }
}

impl LezAgreementStep {
    pub fn to_json(&self) -> Value {
        json!({
            "stage": self.stage.name(),
            "code": self.code,
            "code_name": self.code_name,
            "block": dec(self.block),
            "created_at_lez_height": dec(self.created_at_lez_height),
        })
    }
}

/// C's `ACT` record: the valueless "workflow completed" record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActView {
    pub action_reference: String,
    pub beneficiary: String,
    pub statement_hash: String,
    pub completed_at_lez_height: u64,
}

impl ActView {
    pub fn to_json(&self) -> Value {
        json!({
            "action_reference": self.action_reference,
            "beneficiary": self.beneficiary,
            "statement_hash": self.statement_hash,
            "completed_at_lez_height": self.completed_at_lez_height.to_string(),
        })
    }
}

/// One relayer step of an agreement: `publish` or `consume`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LezStep {
    pub stage: LezStage,
    /// The pilot's own copy of the 7.5 text (`wording::lez_shown_as`).
    pub shown_as: String,
    pub code: Option<u8>,
    pub code_name: Option<String>,
    pub tx: Option<String>,
    pub block: Option<u64>,
    pub depth: Option<u64>,
    /// The tool's `fee_base`, in fee units.
    pub fee: Option<u64>,
    pub resends: u32,
    pub can_send: bool,
    pub running: bool,
    /// Consume only; `None` until `consumed` or `already_consumed`.
    pub act: Option<ActView>,
}

impl LezStep {
    /// Nothing sent yet; a request may be sent.
    pub fn not_submitted(shown_as: impl Into<String>) -> LezStep {
        LezStep {
            stage: LezStage::NotSubmitted,
            shown_as: shown_as.into(),
            code: None,
            code_name: None,
            tx: None,
            block: None,
            depth: None,
            fee: None,
            resends: 0,
            can_send: true,
            running: false,
            act: None,
        }
    }

    /// The step's JSON; `act` is written for the consume step only.
    pub fn to_json(&self, with_act: bool) -> Value {
        let mut v = json!({
            "stage": self.stage.name(),
            "shown_as": self.shown_as,
            "code": self.code,
            "code_name": self.code_name,
            "tx": self.tx,
            "block": dec(self.block),
            "depth": dec(self.depth),
            "fee": dec(self.fee),
            "resends": self.resends,
            "can_send": self.can_send,
            "running": self.running,
        });
        if with_act {
            v["act"] = self.act.as_ref().map_or(Value::Null, ActView::to_json);
        }
        v
    }
}

/// An agreement's `lez` object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgreementLez {
    /// The height of the last good read.
    pub read_at_height: Option<u64>,
    pub agreement: LezAgreementStep,
    pub publish: LezStep,
    pub consume: LezStep,
}

impl Default for AgreementLez {
    fn default() -> Self {
        AgreementLez {
            read_at_height: None,
            agreement: LezAgreementStep::default(),
            publish: LezStep::not_submitted(crate::wording::NOT_PUBLISHED),
            consume: LezStep::not_submitted(crate::wording::NOT_CONSUMED),
        }
    }
}

impl AgreementLez {
    pub fn to_json(&self) -> Value {
        json!({
            "read_at_height": dec(self.read_at_height),
            "agreement": self.agreement.to_json(),
            "publish": self.publish.to_json(false),
            "consume": self.consume.to_json(true),
        })
    }
}

/// The parts of an agreement protocol 2 adds.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AgreementExtra {
    pub pay: PayView,
    pub marks: Marks,
    pub lez: AgreementLez,
}

/// The parts of state protocol 2 adds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateExtra {
    /// What the mode needs and the alpha folder lacks, relative to it.
    pub missing: Vec<String>,
    pub port_base: u16,
    pub lez: LezView,
    /// By agreement id; an agreement without an entry gets the defaults.
    pub agreements: BTreeMap<String, AgreementExtra>,
}

impl StateExtra {
    pub fn new(mode: Mode) -> StateExtra {
        StateExtra { missing: Vec::new(), port_base: DEFAULT_PORT_BASE, lez: LezView::new(mode), agreements: BTreeMap::new() }
    }
}

impl AgreementView {
    /// The agreement with protocol 2's parts.
    pub fn to_json_with(&self, extra: &AgreementExtra) -> Value {
        let mut v = self.to_json();
        v["pay"] = extra.pay.to_json();
        v["marks"] = extra.marks.to_json();
        v["lez"] = extra.lez.to_json();
        v
    }
}

/// The observer ids of a deployment: `observer-1` to `observer-5`.
pub fn observer_ids() -> Vec<String> {
    (1..=5).map(|i| format!("observer-{i}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// `APP` section 4's state example (draft 3), copied verbatim. The test
    /// `the_copy_matches_the_spec` keeps the copy honest.
    const SPEC_STATE_EXAMPLE: &str = r#"{
  "mode": "dev",
  "alpha_dir_ok": true,
  "missing": [],
  "port_base": 18700,
  "stack": {
    "phase": "stopped|starting|running|stopping|error",
    "detail": "short sentence",
    "chain": {"network": "regtest|stagenet", "height": "123"},
    "auto_mine": true,
    "funder": {"unlocked_xmr": "0.000000000000", "ok_to_pay": false},
    "observers": [
      {"id": "observer-1", "health": "ok|retryable DaemonUnreachable|...", "friendly": "…",
       "daemon_height": "123", "cross_check": "node name or null", "open": 1, "signed": 0, "suspect": []}
    ]
  },
  "lez": {
    "deployment": "dev|stagenet",
    "sequencer": "ok|down|unknown",
    "started_here": true,
    "height": "1234",
    "block_interval": "2s",
    "zone_id": "64 hex",
    "programs": {"attest": "base58", "consumer": "base58"},
    "accounts": {"admin": "base58", "relayer": "base58", "relayer_balance": "999991394776"},
    "setup": {"phase": "not_started|running|done|failed", "step": "init|install-programs|deploy|register-set|allow-set|consumer-config|consumer-unpause|show|null",
              "code_name": "null or a name", "detail": "short sentence"},
    "set": {"observer_set_id": "64 hex", "registered": true, "allowed": true, "in_consumer": true,
            "ledger": "before_send|already_listed|null"},
    "app_paused": false,
    "consumer": {"configured": true, "paused": false, "min_threshold": 3, "max_amount_atomic": "10000000000000"},
    "ready": true
  },
  "agreements": [
    {
      "agreement_id": "64 hex", "amount_atomic": "1234567890123", "amount_xmr": "1.234567890123",
      "created_at": 1796823000, "stage": "created|bootstrapped|waiting_payment|in_pool|confirming|attesting|attested|failed|closed",
      "detail": "short sentence",
      "txid": "64 hex or null", "confirmations": 3, "k": 10,
      "pay": {"state": "sent", "txid": "64 hex or null"},
      "marks": {"suspect_reorg": false, "equivocation": false, "pause": "none|requested|applied|failed"},
      "observers": [{"id": "observer-1", "reply": "retryable Shallow", "friendly": "3 of 10 confirmations"}],
      "package": {"statement_hash": "64 hex", "approvals": 3, "verified": true, "observers": ["observer-1","..."]},
      "alerts": [{"level": "error", "text": "..."}],
      "lez": {
        "read_at_height": "67",
        "agreement": {"stage": "not_submitted|applied|already_applied|…", "code": null, "code_name": null,
                      "block": "57", "created_at_lez_height": "57"},
        "publish": {"stage": "published", "shown_as": "accepted by LEZ (one sequencer on this computer), block 61",
                    "code": null, "code_name": null, "tx": "64 hex", "block": "61", "depth": "4", "fee": "8662400",
                    "resends": 0, "can_send": false, "running": false},
        "consume": {"stage": "consumed", "shown_as": "accepted by LEZ (one sequencer on this computer), block 67",
                    "code": null, "code_name": null, "tx": "64 hex", "block": "67", "depth": "1", "fee": "1542072",
                    "resends": 0, "can_send": false, "running": false,
                    "act": {"action_reference": "64 hex", "beneficiary": "base58", "statement_hash": "64 hex",
                            "completed_at_lez_height": "67"}}
      }
    }
  ]
}"#;

    /// The key paths 0.2.0 adds to the example's (R3-D5, R3-D8), until the
    /// spec's example shows them: spec 4's prose names the image ids;
    /// `lez.admin` is stagenet's only. A spec example that already has them
    /// also matches (`the_copy_matches_the_spec`).
    const ADDED_0_2_0: [&str; 5] = ["lez.programs.attest_image", "lez.programs.consumer_image", "lez.admin", "lez.admin.prefix", "lez.admin.args"];

    /// The key paths 0.2.1 adds (shared input STATE, design D1, D2, D13),
    /// until the spec's example shows them.
    const ADDED_0_2_1: [&str; 10] = [
        "stack.nodes",
        "stack.nodes.coordinator",
        "stack.nodes.funder",
        "stack.nodes.waiting",
        "stack.observers[].waiting_for",
        "stack.observers[].busy",
        "stack.observers[].busy.what",
        "stack.observers[].busy.since",
        "stack.observers[].as_of",
        "lez.sequencer_reason",
    ];

    fn without_added(p: BTreeSet<String>) -> BTreeSet<String> {
        p.into_iter().filter(|x| !ADDED_0_2_0.contains(&x.as_str()) && !ADDED_0_2_1.contains(&x.as_str())).collect()
    }

    /// Remove the key at `path` (dots, `[]` for every element of a list).
    fn remove_path(v: &mut Value, path: &str) {
        let (head, rest) = match path.split_once('.') {
            Some((h, r)) => (h, Some(r)),
            None => (path, None),
        };
        let (key, each) = match head.strip_suffix("[]") {
            Some(k) => (k, true),
            None => (head, false),
        };
        let Some(m) = v.as_object_mut() else { return };
        match (rest, each) {
            (None, false) => {
                m.remove(key);
            }
            (Some(r), false) => {
                if let Some(x) = m.get_mut(key) {
                    remove_path(x, r);
                }
            }
            (r, true) => {
                if let Some(Value::Array(l)) = m.get_mut(key) {
                    for x in l {
                        if let Some(r) = r {
                            remove_path(x, r);
                        }
                    }
                }
            }
        }
    }

    /// Every key path of a JSON value: `a.b`, with `[]` for an array's first
    /// element.
    fn paths(v: &Value, at: &str, out: &mut BTreeSet<String>) {
        match v {
            Value::Object(m) => {
                for (k, x) in m {
                    let p = if at.is_empty() { k.clone() } else { format!("{at}.{k}") };
                    out.insert(p.clone());
                    paths(x, &p, out);
                }
            }
            Value::Array(a) => {
                if let Some(x) = a.first() {
                    paths(x, &format!("{at}[]"), out);
                }
            }
            _ => {}
        }
    }

    fn all_paths(v: &Value) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        paths(v, "", &mut out);
        out
    }

    fn keys(v: &Value) -> BTreeSet<String> {
        v.as_object().expect("object").keys().cloned().collect()
    }

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    fn hex(b: &str) -> String {
        b.repeat(32)
    }

    /// A stagenet state with every part filled in, as after a consume.
    fn full() -> (StateView, StateExtra) {
        let id = hex("ab");
        let st = StateView {
            mode: Mode::Stagenet,
            alpha_dir_ok: true,
            stack: StackView {
                phase: Phase::Running,
                detail: "Running.".into(),
                height: Some(123),
                auto_mine: false,
                funder: Some(Funder { unlocked_atomic: Some(0), address: Some("5abc".into()), ok_to_pay: false }),
                observers: vec![ObserverHealth {
                    health: "busy attest 1796823000".into(),
                    daemon_height: Some(123),
                    busy: Some(Busy { what: "attest".into(), since: 1_796_823_000 }),
                    as_of: Some(1_796_822_990),
                    ..ObserverHealth::stopped("observer-1", Some("boldsuck"))
                }],
                nodes: json!({"coordinator": "boldsuck", "funder": "monerodevs-3", "waiting": ["kernal"]}),
            },
            agreements: vec![AgreementView {
                agreement_id: id.clone(),
                amount_atomic: 1_234_567_890_123,
                created_at: 1_796_823_000,
                stage: Stage::Attested,
                detail: "attested".into(),
                txid: Some(hex("12")),
                confirmations: 10,
                k: 10,
                observers: vec![ObserverReply { id: "observer-1".into(), reply: Some("retryable Shallow".into()), friendly: "3 of 10 confirmations".into() }],
                package: Some(Package { statement_hash: hex("cd"), approvals: 3, verified: true, observers: vec!["observer-1".into()] }),
                alerts: vec![Alert::error("x")],
            }],
        };
        let mut lez = LezView::new(Mode::Stagenet);
        lez.sequencer = Sequencer::Ok;
        lez.height = Some(1234);
        lez.block_interval = Some("2s".into());
        lez.zone_id = Some(hex("ee"));
        lez.attest_program = Some("AttestProgram1111".into());
        lez.consumer_program = Some("ConsumerProgram111".into());
        lez.admin_account = Some("Admin111".into());
        lez.relayer_account = Some("Relayer111".into());
        lez.relayer_balance = Some(999_991_394_776);
        lez.setup = LezSetupView { phase: SetupPhase::Done, step: None, code_name: None, detail: "LEZ is set up.".into() };
        lez.set = LezSetView { observer_set_id: Some(hex("5e")), registered: true, allowed: true, in_consumer: true, ledger: Some("already_listed".into()) };
        lez.consumer = ConsumerView { configured: true, paused: false, min_threshold: Some(3), max_amount_atomic: Some(10_000_000_000_000) };
        let step = |stage, shown: &str, block, fee| LezStep {
            stage,
            shown_as: shown.into(),
            tx: Some(hex("6b")),
            block: Some(block),
            depth: Some(1),
            fee: Some(fee),
            can_send: false,
            ..LezStep::not_submitted("")
        };
        let mut consume = step(LezStage::Consumed, "accepted by LEZ (one sequencer on this computer), block 67", 67, 1_542_072);
        consume.act = Some(ActView { action_reference: hex("ac"), beneficiary: "Admin111".into(), statement_hash: hex("cd"), completed_at_lez_height: 67 });
        let extra = AgreementExtra {
            pay: PayView { state: PayState::Sent, txid: Some(hex("12")) },
            marks: Marks::default(),
            lez: AgreementLez {
                read_at_height: Some(67),
                agreement: LezAgreementStep { stage: LezStage::Applied, code: None, code_name: None, block: Some(57), created_at_lez_height: Some(57) },
                publish: step(LezStage::Published, "accepted by LEZ (one sequencer on this computer), block 61", 61, 8_662_400),
                consume,
            },
        };
        lez.admin = Some(LezAdmin { prefix: "env -i PATH=/usr/bin:/bin /x/xmr-lez-admin".into(), args: "--deployment stagenet --root /d/stagenet/lez --app-id xmr-attestation-pilot-alpha".into() });
        let mut x = StateExtra::new(Mode::Stagenet);
        x.lez = lez;
        x.agreements.insert(id, extra);
        (st, x)
    }

    /// Golden: the state has exactly the key paths of `APP` section 4's
    /// example, at every depth: the funder without an address, the
    /// agreements with `pay`, `marks` and `lez.read_at_height`.
    #[test]
    fn state_has_every_key_of_the_spec_example() {
        let spec: Value = serde_json::from_str(SPEC_STATE_EXAMPLE).expect("the example is JSON");
        let (st, x) = full();
        let v = st.to_json_with(&x);
        // 0.2.0's additions are all there (a full stagenet state), and
        // beside them exactly the example's paths.
        let all = all_paths(&v);
        assert!(ADDED_0_2_0.iter().chain(ADDED_0_2_1.iter()).all(|p| all.contains(*p)), "{all:?}");
        // 0.2.1 (shared input STATE): the observers' waiting, busy and as_of,
        // and stack.nodes; unix times as numbers.
        let o = &v["stack"]["observers"][0];
        assert_eq!((&o["waiting_for"], &o["busy"], &o["as_of"]), (&json!([]), &json!({"what": "attest", "since": 1_796_823_000u64}), &json!(1_796_822_990u64)));
        assert_eq!(v["stack"]["nodes"], json!({"coordinator": "boldsuck", "funder": "monerodevs-3", "waiting": ["kernal"]}));
        let (ours, theirs) = (without_added(all), without_added(all_paths(&spec)));
        let missing: Vec<_> = theirs.difference(&ours).collect();
        let extra: Vec<_> = ours.difference(&theirs).collect();
        assert!(missing.is_empty() && extra.is_empty(), "missing {missing:?}; extra {extra:?}");
        // R3-D8: the deployed programs' trusted image ids (stagenet: stage-a).
        assert_eq!(v["lez"]["programs"]["attest_image"], "43da885271bb591eda273dd1abd75412dbdd1ad9d2127382d82b39ae01b80403");
        assert_eq!(v["lez"]["programs"]["consumer_image"], "a14676a555d42e0db2e576c4390a4fdb01a686a880d0c0766e2605a6be1dd25e");
        assert_eq!(v["lez"]["admin"]["args"], "--deployment stagenet --root /d/stagenet/lez --app-id xmr-attestation-pilot-alpha");
        // The parts the acceptance names.
        assert_eq!(keys(&v["stack"]["funder"]), set(&["unlocked_xmr", "ok_to_pay"]));
        assert!(!v.to_string().contains("5abc"), "the funder's address is never in state");
        let a = &v["agreements"][0];
        assert_eq!(a["pay"], json!({"state": "sent", "txid": hex("12")}));
        assert_eq!(a["marks"], json!({"suspect_reorg": false, "equivocation": false, "pause": "none"}));
        assert_eq!(a["lez"]["read_at_height"], "67");
        assert!(a["lez"]["publish"].get("act").is_none());
        assert_eq!(a["lez"]["consume"]["act"]["completed_at_lez_height"], "67");
        // Types where the example has them: numbers as numbers, heights,
        // amounts and fees as decimal strings.
        assert_eq!(v["port_base"], 18700);
        assert_eq!(v["lez"]["height"], "1234");
        assert_eq!(v["lez"]["accounts"]["relayer_balance"], "999991394776");
        assert_eq!(v["lez"]["consumer"], json!({"configured": true, "paused": false, "min_threshold": 3, "max_amount_atomic": "10000000000000"}));
        assert_eq!(v["lez"]["ready"], true);
        assert_eq!(a["lez"]["publish"]["fee"], "8662400");
        assert_eq!(a["lez"]["publish"]["resends"], 0);
        assert_eq!(a["lez"]["agreement"]["created_at_lez_height"], "57");
        assert_eq!((a["amount_atomic"].as_str(), a["amount_xmr"].as_str()), (Some("1234567890123"), Some("1.234567890123")));
        for (path, val) in [("mode", &v["mode"]), ("lez.deployment", &v["lez"]["deployment"]), ("lez.sequencer", &v["lez"]["sequencer"])] {
            assert!(val.is_string(), "{path}");
        }
    }

    /// The default state (nothing read on LEZ, nothing sent) has the same
    /// key paths, with nulls where nothing is known.
    #[test]
    fn default_state_has_the_same_keys() {
        let (mut st, _) = full();
        let v = st.to_json();
        let spec: Value = serde_json::from_str(SPEC_STATE_EXAMPLE).unwrap();
        // act is null until consumed; every other path is there. The image
        // ids are null until deployed, and dev or an unset view has no
        // `lez.admin`.
        let theirs: BTreeSet<String> = without_added(all_paths(&spec)).into_iter().filter(|p| !p.contains(".act.")).collect();
        let ours = all_paths(&v);
        assert!(ours.contains("lez.programs.attest_image") && !ours.contains("lez.admin"), "{ours:?}");
        assert_eq!(without_added(ours), theirs);
        assert_eq!((&v["lez"]["programs"]["attest_image"], &v["lez"]["programs"]["consumer_image"]), (&Value::Null, &Value::Null));
        assert_eq!(v["missing"], json!([]));
        assert_eq!(v["lez"]["ready"], false);
        assert_eq!(v["lez"]["sequencer"], "down");
        assert_eq!(v["lez"]["setup"], json!({"phase": "not_started", "step": null, "code_name": null, "detail": ""}));
        let a = &v["agreements"][0];
        assert_eq!(a["pay"], json!({"state": "none", "txid": null}));
        assert_eq!(a["lez"]["publish"]["shown_as"], "not published yet");
        assert_eq!(a["lez"]["publish"]["can_send"], true);
        assert_eq!(a["lez"]["consume"]["shown_as"], "not consumed yet");
        assert_eq!(a["lez"]["consume"]["act"], Value::Null);
        assert_eq!(a["lez"]["read_at_height"], Value::Null);
        // Dev has no funder; an unknown height is null.
        st.mode = Mode::Dev;
        st.stack.funder = None;
        st.stack.height = None;
        let v = st.to_json();
        assert_eq!(v["stack"]["funder"], Value::Null);
        assert_eq!(v["stack"]["chain"], json!({"network": "regtest", "height": null}));
        assert_eq!(v["lez"]["deployment"], "dev");
    }

    /// R3-D8: once deployed, the programs carry the trusted image ids of
    /// the mode's policy (EXPECTED_IDS), in the fake pilot's format; R3-D5:
    /// `lez.admin` only when set, and the shell quoting it uses.
    #[test]
    fn image_ids_are_the_modes_trusted_ones_and_words_are_quoted_for_sh() {
        let mut l = LezView::new(Mode::Dev);
        let v = l.to_json();
        assert_eq!((&v["programs"]["attest_image"], &v["programs"]["consumer_image"]), (&Value::Null, &Value::Null));
        assert!(v.get("admin").is_none());
        l.attest_program = Some("A".into());
        l.consumer_program = Some("C".into());
        let v = l.to_json();
        assert_eq!(v["programs"]["attest_image"], "0c2f9544e9b84112e17aa580a1cecf6223fb641b7e9d32604afc3a1ccafe8787");
        assert_eq!(v["programs"]["consumer_image"], "5e96f320fcc54c40b5e9253eef7a6112f8bd27d92f36e14b100b156a9238ece2");
        for (mode, prog, policy) in [(Mode::Dev, "xmr_attest", "development"), (Mode::Stagenet, "xmr_consumer", "stage-a")] {
            let e = expected_images::expected(policy, prog).unwrap();
            assert_eq!(expected_image_id(mode, prog), Some(e.image_id));
            assert!(e.image_id.len() == 64 && e.image_id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        }
        assert_eq!(expected_image_id(Mode::Dev, "other"), None);
        assert_eq!(sh_quote("/a/b-c_d.e/xmr-lez-admin"), "/a/b-c_d.e/xmr-lez-admin");
        assert_eq!(sh_quote("PATH=/usr/bin:/bin"), "PATH=/usr/bin:/bin");
        assert_eq!(sh_quote("/a/Application Support/x"), "'/a/Application Support/x'");
        assert_eq!(sh_quote("it's"), "'it'\\''s'");
        assert_eq!(sh_quote("$HOME"), "'$HOME'");
        assert_eq!(sh_quote(""), "''");
    }

    #[test]
    fn ready_needs_every_part() {
        let (_, x) = full();
        assert!(x.lez.ready());
        let mut l = x.lez.clone();
        l.sequencer = Sequencer::Unknown(UnknownKind::Unreadable);
        assert!(!l.ready());
        let mut l = x.lez.clone();
        l.setup.phase = SetupPhase::Failed;
        assert!(!l.ready());
        for f in [|l: &mut LezView| l.set.registered = false, |l: &mut LezView| l.set.allowed = false, |l: &mut LezView| l.set.in_consumer = false] {
            let mut l = x.lez.clone();
            f(&mut l);
            assert!(!l.ready());
        }
    }

    /// The copy above is the spec's example (when the spec is at hand): the
    /// same key paths and the same values, apart from `ADDED_0_2_0`.
    #[test]
    fn the_copy_matches_the_spec() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/APP-v1-alpha.md");
        let Ok(spec) = std::fs::read_to_string(&path) else { return };
        let i = spec.find("**State** (no secret").expect("the State paragraph");
        let j = spec[i..].find("```json\n").expect("its example") + i + "```json\n".len();
        let k = spec[j..].find("```").expect("the example's end") + j;
        let ours: Value = serde_json::from_str(SPEC_STATE_EXAMPLE).unwrap();
        let mut theirs: Value = serde_json::from_str(&spec[j..k]).expect("the spec's example is JSON");
        assert_eq!(all_paths(&ours), without_added(all_paths(&theirs)), "spec/APP-v1-alpha.md section 4's example changed; update the copy");
        // The values too (R4-D6): a text the spec rewords, such as "this
        // computer", cannot stay behind in the copy.
        for p in ADDED_0_2_0 {
            let (parent, key) = p.rsplit_once('.').expect("a dotted path");
            if let Some(m) = theirs.pointer_mut(&format!("/{}", parent.replace('.', "/"))).and_then(Value::as_object_mut) {
                m.remove(key);
            }
        }
        for p in ADDED_0_2_1 {
            remove_path(&mut theirs, p);
        }
        assert_eq!(ours, theirs, "spec/APP-v1-alpha.md section 4's example changed; update the copy");
    }

    #[test]
    fn stages_round_trip() {
        for s in Stage::ALL {
            assert_eq!(Stage::parse(s.name()), Some(s));
        }
        assert_eq!(Stage::parse("published"), None);
        for s in LezStage::ALL {
            assert_eq!(LezStage::parse(s.name()), Some(s));
        }
        for s in SetupStep::ALL {
            assert_eq!(SetupStep::parse(s.name()), Some(s));
        }
        // R3-D7: step 2 is written `install-programs`; the old name still reads.
        assert_eq!(SetupStep::InstallPrograms.name(), "install-programs");
        assert_eq!(SetupStep::parse("build-programs"), Some(SetupStep::InstallPrograms));
        assert!(SetupStep::ALL.iter().all(|s| s.name() != OLD_INSTALL_PROGRAMS));
        for s in PayState::ALL {
            assert_eq!(PayState::parse(s.name()), Some(s));
        }
        assert!(LezStage::Submitted.is_open() && !LezStage::Published.is_open());
        let p = Package { statement_hash: "ab".repeat(32), approvals: 5, verified: true, observers: vec!["observer-2".into()] };
        assert_eq!(Package::from_json(&p.to_json()), Some(p));
        let a = Alert::warning("w");
        assert_eq!(Alert::from_json(&a.to_json()), Some(a));
    }
}
