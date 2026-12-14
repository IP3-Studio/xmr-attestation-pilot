//! Test-only flow simulator (design 9.1). A test aid, not evidence about LEZ
//! (9.2 is). It runs any programs by program id, with LEZ's public execution
//! rules as read at commit 3478211:
//!
//! - **Order.** Sync messages run in emission order, each subtree completing
//!   before the next sibling: a LIFO work stack onto which each response's
//!   messages are pushed in reverse (`lee/state_machine/core/src/execution_state.rs:429-431`,
//!   `:1531`).
//! - **State.** A delivery's `pre_state` is the actor's staged state, else
//!   its committed state (`:1429-1438`); its `post_state` is staged at once
//!   (`:1458-1463`); an empty state removes the record (`lee/state_machine/core/src/account.rs:144-145`).
//! - **All or nothing.** The first exit, panic or engine error discards every
//!   staged write (`lee/state_machine/src/validated_state_diff/mod.rs:188-200`).
//!   On success every staged state is committed and every reached account
//!   exists afterwards (`validated_state_diff/mod.rs:630-640`).
//! - **Placement and admission.** Every delivery must go to a declared actor
//!   (`UndeclaredActor`, `execution_state.rs:1558-1563`) that is admitted
//!   (`:1242-1261`): admitted earlier in this transaction, seeded by the
//!   sender's program (an attached seed `s` with
//!   `for_public_pda(sender.program, s) == to.account`), existing, or carried
//!   as evidence (`lee/state_machine/src/validated_state_diff/public_backend.rs:110-113`).
//! - **Grants.** The root holds the declared signer actors (`:1125-1157`); a
//!   seeded delivery also holds a grant over its receiver (`:1594-1597`); a
//!   sender may attach only grants it holds (`UnheldGrant`, `:1318-1337`).
//! - **Clock.** A fake clock at `clock_actor()` replies to `ReadBlockId {
//!   granularity }` with `Reply::BlockId(v - v % granularity)` to the sender,
//!   lending back the sender's grant (`lez/programs/clock/src/main.rs:38-41`,
//!   `:49-55`); `v` is settable ([`Sim::set_clock`]). It "panics" like the
//!   real one on a root call, granularity 0 or a message it does not decode.
//! - **Not simulated:** fees, gas, signatures, nonces, private execution.
//!   Validity windows are refused ([`SimError::Forbidden`]; design 4.2:
//!   neither program sets one), and so are async messages and events, which
//!   neither program sends (design 10.2: there are no events).
//!
//! # Example
//!
//! ```ignore
//! use xmr_lez_logic::sim::{Sim, Tx};
//! let mut sim = Sim::new();
//! sim.add_program(P, |input| xmr_lez_logic::attest::handle(input, &params));
//! sim.set_clock(41); // the next transaction lands in block 42
//! let seed = xmr_lez_wire::pda::vp_seed(app_id, &agreement_id);
//! let tx = Tx::root_pda(&P, &seed, AttestMsg::Publish { .. }.encode())
//!     .pda(&P, &out_seed)
//!     .pda(&P, &app_seed)
//!     .clock();
//! let receipt = sim.execute(&tx)?;            // commits on success
//! assert_eq!(receipt.deliveries.len(), 6);
//! let vp: VpRecord = sim.record(&sim::pda_actor(&P, &seed)).unwrap().unwrap();
//! ```

// Test-only code: never linked into a guest.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::result_large_err
)]

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{catch_unwind, AssertUnwindSafe};

use lee_core::account::{AccountId, Actor, ActorState};
use lee_core::program::{PdaSeed, ReceiveInput, Response, SyncMessage};
use xmr_lez_wire::clock::{ClockMessage, ClockReply};
use xmr_lez_wire::{Record, WireError};

pub use crate::common::{clock_actor, pda_actor};
use crate::common::ExitCode;

/// A program's delivery handler: what [`crate::attest::handle`] and
/// [`crate::consumer::handle`] are, with their parameters bound.
pub type Handler = Box<dyn Fn(&ReceiveInput) -> Result<Response, ExitCode>>;

/// Why a transaction failed. Every variant discards every staged write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SimError {
    /// A handler exited with a non-zero code (LEZ: `ProgramExitedWithCode`).
    Exit { code: ExitCode, delivery: usize, actor: Actor },
    /// A handler panicked (LEZ: charged the whole gas limit; never allowed).
    Panic { delivery: usize, actor: Actor, message: String },
    /// A delivery to an actor the transaction did not declare.
    UndeclaredActor { delivery: usize, actor: Actor },
    /// A delivery to a declared actor that is not admitted.
    UnadmittedPublicActor { delivery: usize, actor: Actor },
    /// A delivery to a program the simulator does not run.
    UnknownProgram { delivery: usize, actor: Actor },
    /// A sender attached a grant it does not hold.
    UnheldGrant { delivery: usize, actor: Actor, grant: Actor },
    /// A handler set a validity window, sent an async message or emitted an event.
    Forbidden { delivery: usize, actor: Actor, what: &'static str },
    /// The real clock would panic here.
    ClockPanic { delivery: usize, reason: &'static str },
    /// More than [`Sim::MAX_DELIVERIES`] deliveries.
    TooManyDeliveries,
}

impl SimError {
    /// The exit code, if the failure is a program's exit.
    pub fn exit_code(&self) -> Option<ExitCode> {
        match self {
            SimError::Exit { code, .. } => Some(*code),
            _ => None,
        }
    }
}

/// One delivery as it ran.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivery {
    /// 0-based position in the transaction.
    pub index: usize,
    pub from: Option<Actor>,
    pub to: Actor,
    pub message: Vec<u8>,
    /// The grants the receiver held.
    pub grants: BTreeSet<Actor>,
    pub pre_state: Vec<u8>,
    /// The state the delivery staged, `None` when it kept its state.
    pub post_state: Option<Vec<u8>>,
}

/// A successful transaction's deliveries, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub deliveries: Vec<Delivery>,
}

/// A transaction: one root call, its declared actors, its admission evidence
/// and its signers (the wallet's `--to`, `--actor`, `pda:` and `:sign`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tx {
    pub root: Actor,
    pub message: Vec<u8>,
    pub declared: BTreeSet<Actor>,
    pub evidence: BTreeSet<AccountId>,
    /// Declared `Signer` actors whose accounts signed: the root's grants.
    pub signers: BTreeSet<Actor>,
    /// Fault injection: after delivery `index` (0-based) has run, fail the
    /// transaction with `code`, as if that handler had exited.
    pub inject_exit: Option<(usize, ExitCode)>,
}

impl Tx {
    /// A root call to `root`, which is declared (with no evidence).
    pub fn new(root: Actor, message: Vec<u8>) -> Tx {
        Tx {
            root,
            message,
            declared: BTreeSet::from([root]),
            evidence: BTreeSet::new(),
            signers: BTreeSet::new(),
            inject_exit: None,
        }
    }

    /// A root call to `program`'s PDA of `seed`, declared with `pda:` evidence.
    pub fn root_pda(program: &[u8; 32], seed: &[u8; 32], message: Vec<u8>) -> Tx {
        let root = pda_actor(program, seed);
        let mut tx = Tx::new(root, message);
        tx.evidence.insert(root.account_id);
        tx
    }

    /// Declares `actor` (no evidence).
    pub fn declare(mut self, actor: Actor) -> Tx {
        self.declared.insert(actor);
        self
    }

    /// Declares `Actor(account(program, seed), program)` with `pda:` evidence
    /// (design 3.4: `pda:<seed>` or `pda:<P>/<seed>@<P>`).
    pub fn pda(mut self, program: &[u8; 32], seed: &[u8; 32]) -> Tx {
        let actor = pda_actor(program, seed);
        self.declared.insert(actor);
        self.evidence.insert(actor.account_id);
        self
    }

    /// Adds admission evidence for `account`.
    pub fn evidence(mut self, account: AccountId) -> Tx {
        self.evidence.insert(account);
        self
    }

    /// Declares `actor` as a `Signer` whose account signed (`<ID>@<P>:sign`).
    pub fn signer(mut self, actor: Actor) -> Tx {
        self.declared.insert(actor);
        self.signers.insert(actor);
        self
    }

    /// `signer`'s signature for `program`: `<signer>@<program>:sign`. In ABI
    /// v2 a program's admin is its own header account (A1), so an admin
    /// transaction is `.admin(&P, &P)` (or `.admin(&C, &C)`); any other pair
    /// is a signature the program refuses with `NotAdmin`.
    pub fn admin(self, signer: &[u8; 32], program: &[u8; 32]) -> Tx {
        self.signer(Actor::new(AccountId::new(*signer), AccountId::new(*program)))
    }

    /// Declares `clock_actor()`.
    pub fn clock(self) -> Tx {
        self.declare(clock_actor())
    }

    /// Fails the transaction with `code` after delivery `index` has run.
    pub fn fail_at(mut self, index: usize, code: ExitCode) -> Tx {
        self.inject_exit = Some((index, code));
        self
    }
}

/// The committed state: every non-empty actor state and every existing account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub states: BTreeMap<Actor, Vec<u8>>,
    pub accounts: BTreeSet<AccountId>,
}

struct Pending {
    from: Option<Actor>,
    to: Actor,
    message: Vec<u8>,
    grants: BTreeSet<Actor>,
    seeds: BTreeSet<PdaSeed>,
}

/// The simulator. Programs are found by `receiver.program_account_id`.
pub struct Sim {
    programs: BTreeMap<AccountId, Handler>,
    states: BTreeMap<Actor, Vec<u8>>,
    accounts: BTreeSet<AccountId>,
    clock_block_id: u64,
    clock_timestamp: u64,
}

impl Default for Sim {
    fn default() -> Self {
        Sim::new()
    }
}

impl Sim {
    pub const MAX_DELIVERIES: usize = 256;

    /// An empty chain whose clock account exists and reads block 0.
    pub fn new() -> Sim {
        Sim {
            programs: BTreeMap::new(),
            states: BTreeMap::new(),
            accounts: BTreeSet::from([clock_actor().account_id]),
            clock_block_id: 0,
            clock_timestamp: 0,
        }
    }

    /// Runs `handler` for every delivery to an actor of `program`.
    pub fn add_program(&mut self, program: [u8; 32], handler: impl Fn(&ReceiveInput) -> Result<Response, ExitCode> + 'static) {
        self.programs.insert(AccountId::new(program), Box::new(handler));
    }

    /// The block id the clock holds: the previous block's, so a transaction
    /// sees `h = block_id + 1` (`lez/programs/clock/core/src/lib.rs:15-16`).
    pub fn set_clock(&mut self, block_id: u64) {
        self.clock_block_id = block_id;
    }

    pub fn clock_block_id(&self) -> u64 {
        self.clock_block_id
    }

    pub fn set_clock_timestamp(&mut self, timestamp: u64) {
        self.clock_timestamp = timestamp;
    }

    /// Makes `account` exist without any state (e.g. credited native tokens,
    /// design NP-2).
    pub fn create_account(&mut self, account: AccountId) {
        self.accounts.insert(account);
    }

    pub fn exists(&self, account: &AccountId) -> bool {
        self.accounts.contains(account)
    }

    /// Pre-seeds `actor`'s committed state (its account then exists). An
    /// empty `state` removes it.
    pub fn seed_state(&mut self, actor: Actor, state: Vec<u8>) {
        self.accounts.insert(actor.account_id);
        if state.is_empty() {
            self.states.remove(&actor);
        } else {
            self.states.insert(actor, state);
        }
    }

    /// Pre-seeds a record.
    pub fn seed_record<R: Record>(&mut self, actor: Actor, record: &R) {
        self.seed_state(actor, record.encode());
    }

    /// `actor`'s committed state, empty when absent.
    pub fn state(&self, actor: &Actor) -> &[u8] {
        self.states.get(actor).map_or(&[], Vec::as_slice)
    }

    /// `actor`'s committed record: `None` when absent.
    pub fn record<R: Record>(&self, actor: &Actor) -> Option<Result<R, WireError>> {
        let state = self.state(actor);
        (!state.is_empty()).then(|| R::decode(state))
    }

    /// Every non-empty committed state under `program`.
    pub fn states_of(&self, program: &[u8; 32]) -> Vec<(Actor, Vec<u8>)> {
        let program = AccountId::new(*program);
        self.states
            .iter()
            .filter(|(actor, _)| actor.program_account_id == program)
            .map(|(actor, state)| (*actor, state.clone()))
            .collect()
    }

    /// The tags of every committed record under `program` (to check that a
    /// flow leaves only final tags).
    pub fn tags_of(&self, program: &[u8; 32]) -> BTreeSet<u8> {
        self.states_of(program).iter().filter_map(|(_, s)| s.first().copied()).collect()
    }

    pub fn snapshot(&self) -> Snapshot {
        Snapshot { states: self.states.clone(), accounts: self.accounts.clone() }
    }

    /// Runs `tx`. On success commits it and returns its deliveries; on any
    /// failure changes nothing.
    pub fn execute(&mut self, tx: &Tx) -> Result<Receipt, SimError> {
        let mut stack = vec![Pending {
            from: None,
            to: tx.root,
            message: tx.message.clone(),
            grants: tx.signers.clone(),
            seeds: BTreeSet::new(),
        }];
        let mut staged: BTreeMap<Actor, Vec<u8>> = BTreeMap::new();
        let mut admitted: BTreeSet<AccountId> = BTreeSet::new();
        let mut deliveries: Vec<Delivery> = Vec::new();
        while let Some(d) = stack.pop() {
            let index = deliveries.len();
            if index >= Self::MAX_DELIVERIES {
                return Err(SimError::TooManyDeliveries);
            }
            if !tx.declared.contains(&d.to) {
                return Err(SimError::UndeclaredActor { delivery: index, actor: d.to });
            }
            let seeded = d.from.is_some_and(|sender| {
                d.seeds.iter().any(|s| AccountId::for_public_pda(&sender.program_account_id, s) == d.to.account_id)
            });
            let admits = admitted.contains(&d.to.account_id)
                || seeded
                || self.accounts.contains(&d.to.account_id)
                || tx.evidence.contains(&d.to.account_id);
            if !admits {
                return Err(SimError::UnadmittedPublicActor { delivery: index, actor: d.to });
            }
            admitted.insert(d.to.account_id);
            let mut grants = d.grants.clone();
            if seeded {
                grants.insert(d.to);
            }
            let pre_state = match staged.get(&d.to) {
                Some(s) => s.clone(),
                None => self.state(&d.to).to_vec(),
            };
            let input = ReceiveInput {
                receiver: d.to,
                from: d.from,
                grants: grants.clone(),
                pre_state: ActorState::from(pre_state.clone()),
                message: d.message.clone(),
            };
            let response = if d.to == clock_actor() {
                self.clock_response(&input, index)?
            } else {
                let handler = self
                    .programs
                    .get(&d.to.program_account_id)
                    .ok_or(SimError::UnknownProgram { delivery: index, actor: d.to })?;
                match catch_unwind(AssertUnwindSafe(|| handler(&input))) {
                    Ok(Ok(response)) => response,
                    Ok(Err(code)) => return Err(SimError::Exit { code, delivery: index, actor: d.to }),
                    Err(payload) => {
                        let message = payload
                            .downcast_ref::<&str>()
                            .map(|s| s.to_string())
                            .or_else(|| payload.downcast_ref::<String>().cloned())
                            .unwrap_or_default();
                        return Err(SimError::Panic { delivery: index, actor: d.to, message });
                    }
                }
            };
            let windows = response.validity;
            if windows.blocks.start().is_some()
                || windows.blocks.end().is_some()
                || windows.timestamps.start().is_some()
                || windows.timestamps.end().is_some()
            {
                return Err(SimError::Forbidden { delivery: index, actor: d.to, what: "validity window" });
            }
            if !response.async_messages.is_empty() {
                return Err(SimError::Forbidden { delivery: index, actor: d.to, what: "async message" });
            }
            if !response.events.is_empty() {
                return Err(SimError::Forbidden { delivery: index, actor: d.to, what: "event" });
            }
            let post_state = response.post_state.map(|s| s.to_vec());
            if let Some(post) = &post_state {
                staged.insert(d.to, post.clone());
            }
            deliveries.push(Delivery {
                index,
                from: d.from,
                to: d.to,
                message: d.message,
                grants: grants.clone(),
                pre_state,
                post_state,
            });
            if let Some((at, code)) = tx.inject_exit {
                if at == index {
                    return Err(SimError::Exit { code, delivery: index, actor: d.to });
                }
            }
            let mut sent = Vec::with_capacity(response.sync_messages.len());
            for SyncMessage { to, message, pda_seeds, grants: attached } in response.sync_messages {
                if let Some(grant) = attached.iter().find(|g| !grants.contains(g)) {
                    return Err(SimError::UnheldGrant { delivery: index, actor: d.to, grant: *grant });
                }
                sent.push(Pending { from: Some(d.to), to, message, grants: attached, seeds: pda_seeds });
            }
            stack.extend(sent.into_iter().rev());
        }
        for (actor, state) in staged {
            if state.is_empty() {
                self.states.remove(&actor);
            } else {
                self.states.insert(actor, state);
            }
        }
        for d in &deliveries {
            self.accounts.insert(d.to.account_id);
        }
        Ok(Receipt { deliveries })
    }

    /// `lez/programs/clock/src/main.rs:14-60`, for the reads only.
    fn clock_response(&self, input: &ReceiveInput, delivery: usize) -> Result<Response, SimError> {
        let message = ClockMessage::decode(&input.message)
            .map_err(|_| SimError::ClockPanic { delivery, reason: "message does not decode" })?;
        let (granularity, value, timestamp) = match message {
            ClockMessage::ReadBlockId { granularity } => (granularity, self.clock_block_id, false),
            ClockMessage::ReadTimestamp { granularity } => (granularity, self.clock_timestamp, true),
            ClockMessage::Tick { .. } => return Err(SimError::ClockPanic { delivery, reason: "only the sequencer ticks" }),
        };
        let sender = input.from.ok_or(SimError::ClockPanic { delivery, reason: "a root call cannot read the clock" })?;
        if granularity == 0 {
            return Err(SimError::ClockPanic { delivery, reason: "granularity 0" });
        }
        let rounded = value - value % granularity;
        let reply = if timestamp { ClockReply::Timestamp(rounded) } else { ClockReply::BlockId(rounded) };
        let message = SyncMessage {
            to: sender,
            message: reply.encode(),
            pda_seeds: BTreeSet::new(),
            grants: BTreeSet::new(),
        };
        Ok(Response::keep_state().send(message.with_lent_grant(input)))
    }
}

/// A small seeded PRNG for tests (splitmix64), so no `rand` is needed.
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform-enough in `0..n` (`n > 0`).
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n.max(1)
    }

    pub fn bool(&mut self) -> bool {
        self.next_u64() & 1 == 1
    }

    pub fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }

    pub fn bytes32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.fill(&mut out);
        out
    }

    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        self.fill(&mut out);
        out
    }

    /// `bytes` with a few random byte changes, a cut or an extension.
    pub fn mutate(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut out = bytes.to_vec();
        match self.below(4) {
            0 if !out.is_empty() => {
                let at = self.below(out.len() as u64) as usize;
                out[at] ^= (self.below(255) + 1) as u8;
            }
            1 => out.truncate(self.below(out.len() as u64 + 1) as usize),
            2 => {
                let extra = self.below(8) as usize + 1;
                out.extend(self.bytes(extra));
            }
            _ => {
                for _ in 0..=self.below(3) {
                    if !out.is_empty() {
                        let at = self.below(out.len() as u64) as usize;
                        out[at] = self.next_u64() as u8;
                    }
                }
            }
        }
        out
    }
}

/// What the no-panic tests of design 9.1 draw from: valid messages, states
/// and actors, which [`random_input`] picks, mutates or replaces with noise.
#[derive(Clone, Debug, Default)]
pub struct Corpus {
    pub receivers: Vec<Actor>,
    /// Besides these, the root (`None`), the clock and random actors send.
    pub senders: Vec<Actor>,
    pub messages: Vec<Vec<u8>>,
    pub states: Vec<Vec<u8>>,
    /// Grants a delivery may hold (any subset).
    pub grants: Vec<Actor>,
}

fn pick_bytes(rng: &mut Rng, pool: &[Vec<u8>]) -> Vec<u8> {
    let base = if pool.is_empty() { Vec::new() } else { pool[rng.below(pool.len() as u64) as usize].clone() };
    match rng.below(8) {
        0 | 1 => base,
        2 | 3 => rng.mutate(&base),
        4 => {
            let once = rng.mutate(&base);
            rng.mutate(&once)
        }
        5 => Vec::new(),
        6 => {
            let len = rng.below(96) as usize;
            rng.bytes(len)
        }
        _ => {
            // Around the 2,048-byte limit, keeping the corpus entry's prefix.
            let len = 2_040 + rng.below(16) as usize;
            let mut out = base;
            let tail = rng.bytes(len.saturating_sub(out.len()));
            out.extend(tail);
            out.truncate(len);
            out
        }
    }
}

fn random_actor(rng: &mut Rng) -> Actor {
    Actor::new(AccountId::new(rng.bytes32()), AccountId::new(rng.bytes32()))
}

/// One random delivery drawn from `corpus`: a receiver (rarely a random
/// actor); a sender that is the root, the clock, a random actor or one of
/// `senders`; a message and a state that are each a corpus entry, a mutation
/// of one, empty, short noise, or a corpus entry padded to around 2,048
/// bytes; and a random subset of `grants`.
pub fn random_input(rng: &mut Rng, corpus: &Corpus) -> ReceiveInput {
    let receiver = if corpus.receivers.is_empty() || rng.below(8) == 0 {
        random_actor(rng)
    } else {
        corpus.receivers[rng.below(corpus.receivers.len() as u64) as usize]
    };
    let from = match rng.below(6) {
        0 => None,
        1 => Some(clock_actor()),
        2 => Some(random_actor(rng)),
        _ if corpus.senders.is_empty() => Some(random_actor(rng)),
        _ => Some(corpus.senders[rng.below(corpus.senders.len() as u64) as usize]),
    };
    let grants = corpus.grants.iter().filter(|_| rng.bool()).copied().collect();
    let message = pick_bytes(rng, &corpus.messages);
    let pre_state = pick_bytes(rng, &corpus.states);
    ReceiveInput { receiver, from, grants, pre_state: ActorState::from(pre_state), message }
}

/// Runs `handler` on `n` inputs from [`random_input`] (PRNG seed `seed`) and
/// returns the first that panicked, with the panic message: `None` is the
/// 9.1 no-panic result. Exits and responses are both fine.
pub fn find_panic(
    handler: impl Fn(&ReceiveInput) -> Result<Response, ExitCode>,
    corpus: &Corpus,
    n: usize,
    seed: u64,
) -> Option<(ReceiveInput, String)> {
    let mut rng = Rng::new(seed);
    for _ in 0..n {
        let input = random_input(&mut rng, corpus);
        if let Err(payload) = catch_unwind(AssertUnwindSafe(|| handler(&input))) {
            let message = payload
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_default();
            return Some((input, message));
        }
    }
    None
}

/// Fixtures the flow tests share: the unit tests' fixed observer secrets
/// (`[i; 32]` for observer `i`, as in the protocol crate's tests; the only
/// keys a `throwaway` deployment accepts, design 7.6), registries, statements
/// and approvals.
pub mod fixture {
    use xmr_attest_protocol::{bip340, Network, Observer, Registry, Statement, MAINNET_GENESIS, STAGENET_GENESIS};
    use xmr_lez_wire::WireApproval;

    /// The alpha's app id.
    pub const APP_ID: &str = "xmr-attestation-pilot-alpha";

    /// Observer `i`'s secret key (1-based): `[i; 32]`.
    pub fn secret(i: u8) -> [u8; 32] {
        [i; 32]
    }

    /// `observer-<i>`.
    pub fn observer_id(i: u8) -> String {
        format!("observer-{i}")
    }

    /// A `t`-of-`n` registry of observers `1..=n` with the fixed secrets.
    pub fn registry(t: u8, n: u8, set_epoch: u64) -> Registry {
        let observers = (1..=n)
            .map(|i| Observer { observer_id: observer_id(i), public_key: bip340::public_key(&secret(i)).expect("valid secret") })
            .collect();
        Registry::new(t, observers, set_epoch).expect("valid registry")
    }

    /// The approval of observer `i` over `statement_hash`.
    pub fn approval(i: u8, statement_hash: &[u8; 32]) -> WireApproval {
        WireApproval {
            observer_id: observer_id(i),
            signature: bip340::sign(&secret(i), statement_hash, &[0u8; 32]).expect("signs"),
        }
    }

    /// Approvals of the observers `ids`, in that order.
    pub fn approvals(ids: &[u8], statement_hash: &[u8; 32]) -> Vec<WireApproval> {
        ids.iter().map(|i| approval(*i, statement_hash)).collect()
    }

    /// A valid stage-a statement (`development = false`) or development one.
    pub fn statement(agreement_id: [u8; 32], observer_set_id: [u8; 32], not_after_lez_height: u64, development: bool) -> Statement {
        Statement {
            agreement_id,
            app_id: APP_ID.to_string(),
            xmr_network: if development { Network::Regtest } else { Network::Stagenet },
            xmr_chain_id: if development { MAINNET_GENESIS } else { STAGENET_GENESIS },
            recipient_commitment: [0x22; 32],
            amount_atomic: 1_000_000_000_000,
            txid: [0x33; 32],
            output_index: 1,
            deposit_height: 2_267_600,
            deposit_block_hash: [0x44; 32],
            confirmations_required: 10,
            unlock_time_required: 0,
            observer_set_id,
            not_after_lez_height,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::{self, sync, sync_to_own_pda, Outcome};
    use xmr_lez_wire::clock::decode_block_id;
    use xmr_lez_wire::records::{ATTEST_PENDING_TAGS, CONSUMER_PENDING_TAGS};

    const TOY: [u8; 32] = [0x70; 32];
    const OTHER: [u8; 32] = [0x71; 32];

    /// A toy program. Messages (first byte):
    /// 1 n: write `[n]` and send `[2, n]` to its own PDA `[n; 32]` (seeded), then
    ///      `[3]` to its PDA `[n + 1; 32]` (seeded);
    /// 2 n: write `[20 + n]`;
    /// 3:   write `[30]`;
    /// 4:   exit `BadState`;
    /// 5:   read the clock; the clock reply writes `[50, h]` (h = v + 1, low byte);
    /// 6 n: send `[2, n]` to its own PDA `[n; 32]` without a seed;
    /// 7:   send `[2, 0]` to OTHER's actor at the same account, unseeded;
    /// 8:   panic;
    /// 9:   write the empty state;
    /// 10:  send to itself with a grant it does not hold;
    /// 11:  write `[11]` and record the grants: `[11, grants.len()]`;
    /// 12 a b: send `[1, a]` to its own PDA `[a; 32]`, then `[3]` to PDA `[b; 32]` (seeded).
    fn toy(input: &ReceiveInput) -> Outcome {
        if input.from == Some(clock_actor()) {
            let h = common::next_height(common::block_id_reply(input)?)?;
            return Ok(Response::set_state(vec![50, h as u8]));
        }
        match input.message.as_slice() {
            [1, n] => Ok(Response::set_state(vec![1, *n])
                .send(sync_to_own_pda(input, [*n; 32], vec![2, *n]))
                .send(sync_to_own_pda(input, [n.wrapping_add(1); 32], vec![3]))),
            [2, n] => Ok(Response::set_state(vec![20u8.wrapping_add(*n)])),
            [3] => Ok(Response::set_state(vec![30])),
            [4] => Err(ExitCode::BadState),
            [5] => Ok(Response::keep_state().send(common::read_clock())),
            [6, n] => Ok(Response::keep_state().send(sync(common::own_pda_actor(input, &[*n; 32]), vec![2, *n]))),
            [7] => Ok(Response::keep_state().send(sync(Actor::new(input.receiver.account_id, AccountId::new(OTHER)), vec![2, 0]))),
            [8] => panic!("toy panic"),
            [9] => Ok(Response::set_state(Vec::<u8>::new())),
            [10] => {
                let m = SyncMessage { grants: BTreeSet::from([pda_actor(&TOY, &[0xEE; 32])]), ..sync(input.receiver, vec![3]) };
                Ok(Response::keep_state().send(m))
            }
            [11] => Ok(Response::set_state(vec![11, input.grants.len() as u8])),
            [12, a, b] => Ok(Response::keep_state()
                .send(sync_to_own_pda(input, [*a; 32], vec![1, *a]))
                .send(sync_to_own_pda(input, [*b; 32], vec![3]))),
            _ => Err(ExitCode::BadMessage),
        }
    }

    fn sim() -> Sim {
        let mut sim = Sim::new();
        sim.add_program(TOY, toy);
        sim.add_program(OTHER, toy);
        sim
    }

    #[test]
    fn order_staging_and_commit() {
        let mut sim = sim();
        let root_seed = [0xAA; 32];
        let tx = Tx::root_pda(&TOY, &root_seed, vec![1, 5]).pda(&TOY, &[5; 32]).pda(&TOY, &[6; 32]);
        let receipt = sim.execute(&tx).unwrap();
        let order: Vec<Actor> = receipt.deliveries.iter().map(|d| d.to).collect();
        assert_eq!(order, vec![pda_actor(&TOY, &root_seed), pda_actor(&TOY, &[5; 32]), pda_actor(&TOY, &[6; 32])]);
        assert_eq!(receipt.deliveries[0].from, None);
        assert_eq!(receipt.deliveries[1].from, Some(pda_actor(&TOY, &root_seed)));
        assert_eq!(receipt.deliveries[1].message, vec![2, 5]);
        assert_eq!(receipt.deliveries[2].message, vec![3]);
        assert_eq!(sim.state(&pda_actor(&TOY, &root_seed)), &[1, 5]);
        assert_eq!(sim.state(&pda_actor(&TOY, &[5; 32])), &[25]);
        assert_eq!(sim.state(&pda_actor(&TOY, &[6; 32])), &[30]);
        assert_eq!(sim.tags_of(&TOY), BTreeSet::from([1, 25, 30]));
    }

    #[test]
    fn subtree_first_order_and_staged_pre_state() {
        let mut sim = sim();
        // [12, a, b] at the root sends [1, a] to PDA a, then [3] to PDA b.
        // [1, a] at PDA a writes [1, a] and sends [2, a] to PDA a (itself) and
        // [3] to PDA a + 1. PDA a's whole subtree runs before PDA b.
        let tx = Tx::root_pda(&TOY, &[0xAC; 32], vec![12, 3, 9])
            .pda(&TOY, &[3; 32])
            .pda(&TOY, &[4; 32])
            .pda(&TOY, &[9; 32]);
        let r = sim.execute(&tx).unwrap();
        let got: Vec<(Actor, Vec<u8>)> = r.deliveries.iter().map(|d| (d.to, d.message.clone())).collect();
        assert_eq!(
            got,
            vec![
                (pda_actor(&TOY, &[0xAC; 32]), vec![12, 3, 9]),
                (pda_actor(&TOY, &[3; 32]), vec![1, 3]),
                (pda_actor(&TOY, &[3; 32]), vec![2, 3]),
                (pda_actor(&TOY, &[4; 32]), vec![3]),
                (pda_actor(&TOY, &[9; 32]), vec![3]),
            ]
        );
        // The second delivery to PDA 3 saw the state the first one staged.
        assert_eq!(r.deliveries[2].pre_state, vec![1, 3]);
        assert_eq!(sim.state(&pda_actor(&TOY, &[3; 32])), &[23]);
    }

    #[test]
    fn first_exit_drops_every_write() {
        let mut sim = sim();
        let before = sim.snapshot();
        // Child exits: the root's and the first child's writes are dropped.
        let tx = Tx::root_pda(&TOY, &[0xAA; 32], vec![1, 5]).pda(&TOY, &[5; 32]).pda(&TOY, &[6; 32]).fail_at(2, ExitCode::Expired);
        assert_eq!(sim.execute(&tx).unwrap_err().exit_code(), Some(ExitCode::Expired));
        assert_eq!(sim.snapshot(), before);
        for at in 0..3 {
            let tx = Tx::root_pda(&TOY, &[0xAA; 32], vec![1, 5]).pda(&TOY, &[5; 32]).pda(&TOY, &[6; 32]).fail_at(at, ExitCode::BadState);
            assert!(matches!(sim.execute(&tx), Err(SimError::Exit { code: ExitCode::BadState, delivery, .. }) if delivery == at));
            assert_eq!(sim.snapshot(), before, "failure at {at}");
        }
        let tx = Tx::root_pda(&TOY, &[0xAA; 32], vec![4]);
        assert!(matches!(sim.execute(&tx), Err(SimError::Exit { code: ExitCode::BadState, delivery: 0, .. })));
        assert_eq!(sim.snapshot(), before);
        // A panic is reported, not propagated, and also drops everything.
        let tx = Tx::root_pda(&TOY, &[0xAA; 32], vec![8]);
        assert!(matches!(sim.execute(&tx), Err(SimError::Panic { .. })));
        assert_eq!(sim.snapshot(), before);
    }

    #[test]
    fn admission_and_declaration() {
        let mut sim = sim();
        // Undeclared child.
        let tx = Tx::root_pda(&TOY, &[0xAA; 32], vec![1, 5]).pda(&TOY, &[5; 32]);
        assert!(matches!(sim.execute(&tx), Err(SimError::UndeclaredActor { delivery: 2, .. })));
        // Declared without evidence: the seed attached by its own program admits it.
        let tx = Tx::root_pda(&TOY, &[0xAA; 32], vec![1, 5]).declare(pda_actor(&TOY, &[5; 32])).declare(pda_actor(&TOY, &[6; 32]));
        let r = sim.execute(&tx).unwrap();
        // The seeded receiver holds a grant over itself.
        assert!(r.deliveries[1].grants.contains(&pda_actor(&TOY, &[5; 32])));
        // Unseeded, not existing, no evidence: unadmitted.
        let tx = Tx::root_pda(&TOY, &[0xAA; 32], vec![6, 9]).declare(pda_actor(&TOY, &[9; 32]));
        assert!(matches!(sim.execute(&tx), Err(SimError::UnadmittedPublicActor { delivery: 1, .. })));
        // Unseeded but carried as evidence: admitted.
        let tx = Tx::root_pda(&TOY, &[0xAA; 32], vec![6, 9]).pda(&TOY, &[9; 32]);
        sim.execute(&tx).unwrap();
        // Unseeded but existing (it was reached above): admitted.
        let tx = Tx::root_pda(&TOY, &[0xAA; 32], vec![6, 9]).declare(pda_actor(&TOY, &[9; 32]));
        sim.execute(&tx).unwrap();
        // A root at a PDA with no evidence that does not exist: unadmitted.
        let tx = Tx::new(pda_actor(&TOY, &[0x55; 32]), vec![3]);
        assert!(matches!(sim.execute(&tx), Err(SimError::UnadmittedPublicActor { delivery: 0, .. })));
        // A seed only admits for the sender's own program: OTHER's actor at the
        // same account as TOY's PDA is not seeded by TOY.
        let tx = Tx::root_pda(&TOY, &[0xA0; 32], vec![7]).declare(Actor::new(pda_actor(&TOY, &[0xA0; 32]).account_id, AccountId::new(OTHER)));
        // Same account as the root, which was admitted: admitted.
        sim.execute(&tx).unwrap();
        // Unknown program.
        let tx = Tx::root_pda(&[0x99; 32], &[1; 32], vec![3]);
        assert!(matches!(sim.execute(&tx), Err(SimError::UnknownProgram { .. })));
    }

    #[test]
    fn grants_signers_and_empty_state() {
        let mut sim = sim();
        // The header-signed shape of ABI v2: `<TOY>@<TOY>:sign`.
        let tx = Tx::root_pda(&TOY, &[0xAA; 32], vec![11]).admin(&TOY, &TOY);
        let r = sim.execute(&tx).unwrap();
        assert_eq!(r.deliveries[0].grants, BTreeSet::from([Actor::new(AccountId::new(TOY), AccountId::new(TOY))]));
        assert_eq!(sim.state(&pda_actor(&TOY, &[0xAA; 32])), &[11, 1]);
        // Attaching a grant not held fails.
        let tx = Tx::root_pda(&TOY, &[0xAA; 32], vec![10]);
        assert!(matches!(sim.execute(&tx), Err(SimError::UnheldGrant { .. })));
        // Writing the empty state removes the record; the account still exists.
        let tx = Tx::root_pda(&TOY, &[0xAA; 32], vec![9]);
        sim.execute(&tx).unwrap();
        assert_eq!(sim.state(&pda_actor(&TOY, &[0xAA; 32])), &[] as &[u8]);
        assert!(sim.exists(&pda_actor(&TOY, &[0xAA; 32]).account_id));
    }

    #[test]
    fn fake_clock() {
        let mut sim = sim();
        sim.set_clock(41);
        let tx = Tx::root_pda(&TOY, &[0xAA; 32], vec![5]).clock();
        let r = sim.execute(&tx).unwrap();
        assert_eq!(r.deliveries.len(), 3);
        assert_eq!(r.deliveries[1].to, clock_actor());
        assert_eq!(r.deliveries[2].from, Some(clock_actor()));
        assert_eq!(decode_block_id(&r.deliveries[2].message), Ok(41));
        assert_eq!(sim.state(&pda_actor(&TOY, &[0xAA; 32])), &[50, 42]);
        // The clock must be declared.
        let tx = Tx::root_pda(&TOY, &[0xAA; 32], vec![5]);
        assert!(matches!(sim.execute(&tx), Err(SimError::UndeclaredActor { delivery: 1, .. })));
        // A root call to the clock panics there.
        let tx = Tx::new(clock_actor(), xmr_lez_wire::clock::read_block_id());
        assert!(matches!(sim.execute(&tx), Err(SimError::ClockPanic { .. })));
        // u64::MAX: the handler's ClockOverflow drops everything.
        sim.set_clock(u64::MAX);
        let before = sim.snapshot();
        let tx = Tx::root_pda(&TOY, &[0xAA; 32], vec![5]).clock();
        assert_eq!(sim.execute(&tx).unwrap_err().exit_code(), Some(ExitCode::ClockOverflow));
        assert_eq!(sim.snapshot(), before);
    }

    #[test]
    fn seeded_records_and_rng() {
        let mut sim = sim();
        let actor = pda_actor(&TOY, &[1; 32]);
        let out = xmr_lez_wire::records::OutRecord { statement_hash: [1; 32], vp_account: [2; 32] };
        sim.seed_record(actor, &out);
        assert_eq!(sim.record::<xmr_lez_wire::records::OutRecord>(&actor), Some(Ok(out)));
        assert!(sim.exists(&actor.account_id));
        assert_eq!(sim.record::<xmr_lez_wire::records::OutRecord>(&pda_actor(&TOY, &[2; 32])), None);
        let mut a = Rng::new(7);
        let mut b = Rng::new(7);
        assert_eq!(a.bytes32(), b.bytes32());
        assert!(a.below(10) < 10);
        let m = a.mutate(&[1, 2, 3]);
        assert!(m.len() <= 3 + 8);
    }

    #[test]
    fn find_panic_finds_and_reports_a_panic() {
        let corpus = Corpus { messages: vec![vec![0x42, 1, 2]], ..Corpus::default() };
        let found = find_panic(
            |input| match input.message.first() {
                Some(0x42) => panic!("toy panic on 0x42"),
                _ => Err(ExitCode::BadMessage),
            },
            &corpus,
            1_000,
            1,
        );
        let (input, message) = found.expect("a 0x42 message is drawn");
        assert_eq!(input.message.first(), Some(&0x42));
        assert_eq!(message, "toy panic on 0x42");
        assert_eq!(find_panic(|_| Err(ExitCode::BadMessage), &corpus, 1_000, 1), None);
        // Inputs reach both sides of the size limit and every kind of sender.
        let mut rng = Rng::new(2);
        let inputs: Vec<ReceiveInput> = (0..2_000).map(|_| random_input(&mut rng, &corpus)).collect();
        assert!(inputs.iter().any(|i| i.message.len() > 2_048));
        assert!(inputs.iter().any(|i| i.message.len() == 2_048 || i.message.len() == 2_047));
        assert!(inputs.iter().any(|i| i.from.is_none()));
        assert!(inputs.iter().any(|i| i.from == Some(clock_actor())));
        assert!(inputs.iter().any(|i| i.message.is_empty()));
    }

    #[test]
    fn common_helpers_never_panic() {
        // Every common helper on 10,000 random inputs (design 9.1, no panics).
        let reg = fixture::registry(3, 5, 0);
        let stmt = fixture::statement([1; 32], reg.observer_set_id(), 100, false).encode().unwrap();
        let hash = xmr_attest_protocol::statement_hash(&stmt);
        let p = [0x50; 32];
        let corpus = Corpus {
            receivers: vec![pda_actor(&p, &[1; 32]), pda_actor(&p, &[2; 32])],
            senders: vec![pda_actor(&p, &[1; 32])],
            messages: vec![
                xmr_lez_wire::AttestMsg::Publish { statement: stmt.clone(), approvals: fixture::approvals(&[1, 2, 3], &hash) }.encode(),
                xmr_lez_wire::AttestMsg::RegisterSet { registry: reg.encode() }.encode(),
                xmr_lez_wire::clock::ClockReply::BlockId(u64::MAX).encode(),
                xmr_lez_wire::clock::StateReply { state: vec![0x11; 40] }.encode(),
                stmt.clone(),
                reg.encode(),
            ],
            states: vec![
                xmr_lez_wire::records::OutRecord { statement_hash: hash, vp_account: [3; 32] }.encode(),
                vec![0x10, 1],
                vec![0x26],
            ],
            // P's own header grant (the v2 admin) and v1's admin under P.
            grants: vec![Actor::new(AccountId::new(p), AccountId::new(p)), Actor::new(AccountId::new([0xAD; 32]), AccountId::new(p))],
        };
        let all = |input: &ReceiveInput| -> Outcome {
            let _ = common::check_size(input);
            let all_pending = [ATTEST_PENDING_TAGS.as_slice(), CONSUMER_PENDING_TAGS.as_slice()].concat();
            let _ = common::pending_tag(input, &all_pending);
            let _ = common::dispatch(input, &ATTEST_PENDING_TAGS, xmr_lez_wire::AttestMsg::decode, |_| Err(ExitCode::BadState), |_| Err(ExitCode::BadState));
            let _ = common::dispatch(input, &CONSUMER_PENDING_TAGS, xmr_lez_wire::ConsumerMsg::decode, |_| Err(ExitCode::BadState), |_| Err(ExitCode::BadState));
            let _ = common::require_receiver(input, &[1; 32]);
            let _ = common::require_root(input);
            let _ = common::require_sender(input, &pda_actor(&p, &[1; 32]));
            let _ = common::require_own_pda_sender(input, &[1; 32]);
            let _ = common::require_actor_sender(input);
            let _ = common::require_admin(input);
            let _ = common::load::<xmr_lez_wire::records::OutRecord>(input);
            let _ = common::load::<xmr_lez_wire::records::VpPending>(input);
            let _ = common::load_required::<xmr_lez_wire::records::UsedBlocked>(input, ExitCode::BadState);
            let _ = common::block_id_reply(input);
            let _ = common::clock_height(input);
            let _ = common::state_reply(input);
            let _ = common::handle_read(input);
            if let Ok(s) = common::decode_statement(&input.message) {
                let _ = common::check_policy(&s, xmr_attest_protocol::Policy::StageA);
            }
            let _ = common::check_app_id(&String::from_utf8_lossy(&input.message));
            if let Ok(r) = common::decode_registry(&input.pre_state) {
                let _ = common::verify_approvals(&r, &hash, &[]);
            }
            if let Ok(xmr_lez_wire::AttestMsg::Publish { approvals, .. }) = xmr_lez_wire::AttestMsg::decode(&input.message) {
                let _ = common::verify_approvals(&reg, &hash, &approvals);
            }
            Err(ExitCode::BadMessage)
        };
        assert_eq!(find_panic(all, &corpus, 10_000, 0x5EED_0005).map(|(_, m)| m), None);
    }

    #[test]
    fn fixtures_sign_and_verify() {
        let reg = fixture::registry(3, 5, 0);
        let stmt = fixture::statement([1; 32], reg.observer_set_id(), 100, false);
        let bytes = stmt.encode().unwrap();
        let hash = xmr_attest_protocol::statement_hash(&bytes);
        let approvals = fixture::approvals(&[1, 2, 3], &hash);
        common::reset_verifier_calls();
        assert_eq!(common::verify_approvals(&reg, &hash, &approvals), Ok(3));
        assert_eq!(common::verifier_calls(), 1);
        assert_eq!(common::verify_approvals(&reg, &hash, &approvals[..2]), Err(ExitCode::BelowThreshold));
        assert!(stmt.check_policy(xmr_attest_protocol::Policy::StageA).is_ok());
        assert!(fixture::statement([1; 32], [0; 32], 1, true).check_policy(xmr_attest_protocol::Policy::Development).is_ok());
    }
}
