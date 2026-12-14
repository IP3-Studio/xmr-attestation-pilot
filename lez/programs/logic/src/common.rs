//! What P and C share (design 2.4, 2.5, 4.1, 4.2, 4.7).
//!
//! Every function here is total: a refusal is an [`Exit`] (the wire crate's
//! [`ExitCode`]), never a panic. Nothing here unwraps, indexes, does unchecked
//! arithmetic, calls lee_core's `write_once` or clock_core's
//! `Reply::from_message`, or builds a message with `SyncMessage::new` (whose
//! serializer `expect`s): messages are built from the wire crate's bytes.

use std::collections::BTreeSet;

use lee_core::account::{AccountId, Actor, ActorState};
use lee_core::program::{ReceiveInput, Response, SyncMessage};
use xmr_attest_protocol::{verify_approvals as protocol_verify, Policy, Registry, Statement};
use xmr_lez_wire::clock::{decode_block_id, read_block_id, StateReply};
use xmr_lez_wire::limits::MAX_MESSAGE_BYTES;
use xmr_lez_wire::{ids, pda, Record, WireApproval, WireError};

pub use xmr_lez_wire::ExitCode;

/// A refusal: the exit code the guest passes to `env::exit` (design 4.1).
pub type Exit = ExitCode;

/// What every handler returns.
pub type Outcome = Result<Response, Exit>;

/// P's compiled-in parameter (ABI v2, phase G design 2.1 D6): the policy
/// only. P's admin is P's own header account ([`require_admin`], A1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttestParams {
    pub policy: Policy,
}

/// C's compiled-in parameter (ABI v2): the policy only. C's admin is C's own
/// header account (A1). P's address is not compiled in: the first
/// `SetConfig` for an app fixes it in that app's `CFG`, and `Consume` names
/// it (B1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsumerParams {
    pub policy: Policy,
}

// ------------------------------------------------------------------ dispatch

/// Design 4.2 step 1: more than 2,048 message bytes exits `MessageTooLarge`.
pub fn check_size(input: &ReceiveInput) -> Result<(), Exit> {
    if input.message.len() > MAX_MESSAGE_BYTES {
        return Err(ExitCode::MessageTooLarge);
    }
    Ok(())
}

/// The pending tag `input.pre_state` starts with, if it is one of `pending_tags`.
pub fn pending_tag(input: &ReceiveInput, pending_tags: &[u8]) -> Option<u8> {
    input.pre_state.first().copied().filter(|tag| pending_tags.contains(tag))
}

/// The dispatch skeleton of design 4.2, in order:
///
/// 1. the size check ([`check_size`]);
/// 2. if the receiver's state starts with one of `pending_tags`, the delivery
///    is a reply in that flow: `on_pending(tag)` (each continuation then
///    accepts exactly one sender per stage);
/// 3. otherwise `decode` the message strictly (`BadMessage` on any failure;
///    a clock reply that reaches a non-pending actor fails here) and
///    `on_message(msg)` dispatches on the variant.
pub fn dispatch<M>(
    input: &ReceiveInput,
    pending_tags: &[u8],
    decode: impl FnOnce(&[u8]) -> Result<M, WireError>,
    on_pending: impl FnOnce(u8) -> Outcome,
    on_message: impl FnOnce(M) -> Outcome,
) -> Outcome {
    check_size(input)?;
    if let Some(tag) = pending_tag(input, pending_tags) {
        return on_pending(tag);
    }
    let message = decode(&input.message).map_err(|_| ExitCode::BadMessage)?;
    on_message(message)
}

// ------------------------------------------------------------------ accounts

/// lee_core's `AccountId` from bytes.
pub const fn account_id(bytes: [u8; 32]) -> AccountId {
    AccountId::new(bytes)
}

/// The bytes of an `AccountId`.
pub fn bytes_of(id: &AccountId) -> [u8; 32] {
    *id.value()
}

/// The running program's address: `input.receiver.program_account_id`.
pub fn own_program(input: &ReceiveInput) -> [u8; 32] {
    bytes_of(&input.receiver.program_account_id)
}

/// `Actor(account(program, seed), program)`.
pub fn pda_actor(program: &[u8; 32], seed: &[u8; 32]) -> Actor {
    Actor::new(AccountId::new(pda::account(program, seed)), AccountId::new(*program))
}

/// The receiving program's own actor at `seed`.
pub fn own_pda_actor(input: &ReceiveInput, seed: &[u8; 32]) -> Actor {
    pda_actor(&own_program(input), seed)
}

/// clock_core's `clock_actor()`: account `CLOCK_PROGRAM_ACCOUNT_ID`, program
/// `clock_account_id()` (checked against clock_core in the cross-checks).
pub const fn clock_actor() -> Actor {
    Actor::new(AccountId::new(ids::CLOCK_ACCOUNT_ID), AccountId::new(ids::CLOCK_PROGRAM_ID))
}

// -------------------------------------------------------- receiver, senders

/// Design 2.4 item 1: the receiver must be the canonical PDA of `seed` under
/// the running program, else `BadAccount`.
pub fn require_receiver(input: &ReceiveInput, seed: &[u8; 32]) -> Result<(), Exit> {
    if bytes_of(&input.receiver.account_id) == pda::account(&own_program(input), seed) {
        Ok(())
    } else {
        Err(ExitCode::BadAccount)
    }
}

/// A root-only message: `from == None`, else `BadSender`.
pub fn require_root(input: &ReceiveInput) -> Result<(), Exit> {
    match input.from {
        None => Ok(()),
        Some(_) => Err(ExitCode::BadSender),
    }
}

/// An internal message or a reply: `from == expected`, else `BadSender`
/// (design 2.4 item 2; the root and any other actor are refused).
pub fn require_sender(input: &ReceiveInput, expected: &Actor) -> Result<(), Exit> {
    if input.from.as_ref() == Some(expected) {
        Ok(())
    } else {
        Err(ExitCode::BadSender)
    }
}

/// An internal message from the running program's own actor at `seed`.
pub fn require_own_pda_sender(input: &ReceiveInput, seed: &[u8; 32]) -> Result<(), Exit> {
    require_sender(input, &own_pda_actor(input, seed))
}

/// Any actor, never the root (`Read`): the sender, else `BadSender`.
pub fn require_actor_sender(input: &ReceiveInput) -> Result<Actor, Exit> {
    input.from.ok_or(ExitCode::BadSender)
}

/// The admin check (ABI v2, A1): `from == None` and the delivery carries the
/// grant `Actor(own, own)`, where `own = input.receiver.program_account_id`,
/// else `NotAdmin`. So each program's admin is its own header account: an
/// admin transaction declares `<own>@<own>:sign`. The root's grants are
/// exactly the declared `Signer` actors whose accounts signed
/// (`execution_state.rs:1125-1157`), so only the holder of the header's key
/// can produce this grant, and only at the root (`from == None`, kept from
/// v1: P and C never pass a grant on).
pub fn require_admin(input: &ReceiveInput) -> Result<(), Exit> {
    let own = input.receiver.program_account_id;
    let grant = Actor::new(own, own);
    if input.from.is_none() && input.grants.contains(&grant) {
        Ok(())
    } else {
        Err(ExitCode::NotAdmin)
    }
}

// ------------------------------------------------------------------- records

/// The receiver's record: `None` when the state is empty (absent), the
/// decoded record otherwise, `BadRecord` when it does not decode as `R`.
pub fn load<R: Record>(input: &ReceiveInput) -> Result<Option<R>, Exit> {
    if input.pre_state.is_empty() {
        return Ok(None);
    }
    decode_record(&input.pre_state).map(Some)
}

/// The receiver's record, `absent` when there is none.
pub fn load_required<R: Record>(input: &ReceiveInput, absent: Exit) -> Result<R, Exit> {
    load(input)?.ok_or(absent)
}

/// Decodes a stored record or the record inside a read reply: `BadRecord`
/// on any failure (design 4.1 code 5).
pub fn decode_record<R: Record>(bytes: &[u8]) -> Result<R, Exit> {
    R::decode(bytes).map_err(|_| ExitCode::BadRecord)
}

/// A response that writes `record` as the receiver's new state.
pub fn write<R: Record>(record: &R) -> Response {
    Response::set_state(ActorState::from(record.encode()))
}

// ------------------------------------------------------------ messages out

/// A sync message with no seed and no grant.
pub fn sync(to: Actor, message: Vec<u8>) -> SyncMessage {
    SyncMessage { to, message, pda_seeds: BTreeSet::new(), grants: BTreeSet::new() }
}

/// A sync message to the running program's own actor at `seed`, with `seed`
/// attached: the target is admitted even if it does not exist yet
/// (`execution_state.rs:1248-1253`) and holds a grant over itself (`:1594-1597`).
pub fn sync_to_own_pda(input: &ReceiveInput, seed: [u8; 32], message: Vec<u8>) -> SyncMessage {
    let to = own_pda_actor(input, &seed);
    SyncMessage {
        to,
        message,
        pda_seeds: BTreeSet::from([lee_core::program::PdaSeed::new(seed)]),
        grants: BTreeSet::new(),
    }
}

/// `ReadBlockId { granularity: 1 }` to `clock_actor()` (design 4.3 P8b).
pub fn read_clock() -> SyncMessage {
    sync(clock_actor(), read_block_id())
}

// ------------------------------------------------------------------ replies

/// The `v` of the clock's `Reply::BlockId(v)` in this delivery, else
/// `BadMessage` (never `Reply::from_message`, which panics).
pub fn block_id_reply(input: &ReceiveInput) -> Result<u64, Exit> {
    decode_block_id(&input.message).map_err(|_| ExitCode::BadMessage)
}

/// `h = v + 1`, the height of the block this transaction is in, else
/// `ClockOverflow` (design 4.3 V3).
pub fn next_height(v: u64) -> Result<u64, Exit> {
    v.checked_add(1).ok_or(ExitCode::ClockOverflow)
}

/// The three clock-reply steps together: sender `clock_actor()`
/// (`BadSender`), `Reply::BlockId(v)` (`BadMessage`), `v + 1`
/// (`ClockOverflow`). Use the separate helpers where a handler checks its
/// pending record between them.
pub fn clock_height(input: &ReceiveInput) -> Result<u64, Exit> {
    require_sender(input, &clock_actor())?;
    next_height(block_id_reply(input)?)
}

/// The state inside a `StateReply` in this delivery, else `BadMessage`.
pub fn state_reply(input: &ReceiveInput) -> Result<Vec<u8>, Exit> {
    StateReply::decode(&input.message).map(|r| r.state).map_err(|_| ExitCode::BadMessage)
}

// --------------------------------------------------------------------- Read

/// `Read` at any actor of either program (design 4.7): `from == None` exits
/// `BadSender`; otherwise keep the state and send `StateReply` (the
/// receiver's state, empty when absent) to `from` with the grant `from`
/// lent, if any (`SyncMessage::with_lent_grant`, `program/mod.rs:376-381`).
pub fn handle_read(input: &ReceiveInput) -> Outcome {
    let from = require_actor_sender(input)?;
    let reply = StateReply { state: input.pre_state.to_vec() }.encode();
    Ok(Response::keep_state().send(sync(from, reply).with_lent_grant(input)))
}

// ---------------------------------------------------------------- protocol

/// `Statement::decode`, else its error (codes 10-19).
pub fn decode_statement(bytes: &[u8]) -> Result<Statement, Exit> {
    Statement::decode(bytes).map_err(ExitCode::from)
}

/// `check_policy(policy)`, else `PolicyNetwork` or `PolicyChainId`.
pub fn check_policy(statement: &Statement, policy: Policy) -> Result<(), Exit> {
    statement.check_policy(policy).map_err(ExitCode::from)
}

/// The statement rules for a bare `app_id` (`BadAppIdLength`, then
/// `BadAppIdChars`), for admin instructions (design 1).
pub fn check_app_id(app_id: &str) -> Result<(), Exit> {
    xmr_attest_protocol::statement::check_app_id(app_id.as_bytes()).map_err(ExitCode::from)
}

/// `Registry::decode`, else its error (10, 11, 26-33).
pub fn decode_registry(bytes: &[u8]) -> Result<Registry, Exit> {
    Registry::decode(bytes).map_err(ExitCode::from)
}

/// `verify_approvals` (design 4.3 A7): the number of valid approvals, else
/// `TooManyApprovals`, `UnknownObserver`, `DuplicateObserver`, `BadSignature`
/// or `BelowThreshold`, first failure in supplied order. In test builds each
/// call is counted ([`verifier_calls`]), so a test can show that a refusal
/// before A7 reached no signature verification.
pub fn verify_approvals(registry: &Registry, statement_hash: &[u8; 32], approvals: &[WireApproval]) -> Result<u8, Exit> {
    #[cfg(any(test, feature = "sim"))]
    VERIFIER_CALLS.with(|c| c.set(c.get().saturating_add(1)));
    let list: Vec<xmr_attest_protocol::Approval<'_>> = approvals.iter().map(WireApproval::as_approval).collect();
    protocol_verify(registry, statement_hash, &list).map_err(ExitCode::from)
}

#[cfg(any(test, feature = "sim"))]
thread_local! {
    static VERIFIER_CALLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// How many times [`verify_approvals`] ran on this thread (tests only).
#[cfg(any(test, feature = "sim"))]
pub fn verifier_calls() -> u64 {
    VERIFIER_CALLS.with(std::cell::Cell::get)
}

/// Resets [`verifier_calls`] (tests only).
#[cfg(any(test, feature = "sim"))]
pub fn reset_verifier_calls() {
    VERIFIER_CALLS.with(|c| c.set(0));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(receiver: Actor, from: Option<Actor>, pre_state: Vec<u8>, message: Vec<u8>) -> ReceiveInput {
        ReceiveInput { receiver, from, grants: BTreeSet::new(), pre_state: ActorState::from(pre_state), message }
    }

    const P: [u8; 32] = [0x50; 32];

    #[test]
    fn size_dispatch_and_pending_routing() {
        let seed = [1u8; 32];
        let me = pda_actor(&P, &seed);
        let decode = |b: &[u8]| xmr_lez_wire::AttestMsg::decode(b);
        // Too large: first, before anything else.
        let big = input(me, None, vec![0x10], vec![0; MAX_MESSAGE_BYTES + 1]);
        assert_eq!(dispatch(&big, &[0x10], decode, |_| Ok(Response::keep_state()), |_| Ok(Response::keep_state())).err(), Some(ExitCode::MessageTooLarge));
        // Pending tag: the continuation, whatever the message.
        let pending = input(me, None, vec![0x10, 1], vec![0xFF]);
        assert_eq!(dispatch(&pending, &[0x10], decode, |t| if t == 0x10 { Err(ExitCode::BadState) } else { Ok(Response::keep_state()) }, |_| Ok(Response::keep_state())).err(), Some(ExitCode::BadState));
        // Not pending: decode, BadMessage on failure.
        let bad = input(me, None, vec![0x11], vec![0xFF]);
        assert_eq!(dispatch(&bad, &[0x10], decode, |_| Ok(Response::keep_state()), |_| Ok(Response::keep_state())).err(), Some(ExitCode::BadMessage));
        let ok = input(me, None, vec![], vec![0]);
        assert!(dispatch(&ok, &[0x10], decode, |_| Err(ExitCode::BadState), |m| if m == xmr_lez_wire::AttestMsg::Read { Ok(Response::keep_state()) } else { Err(ExitCode::BadState) }).is_ok());
    }

    #[test]
    fn receiver_sender_and_admin_checks() {
        let seed = [1u8; 32];
        let me = pda_actor(&P, &seed);
        let other = pda_actor(&P, &[2u8; 32]);
        let i = input(me, None, vec![], vec![]);
        assert_eq!(require_receiver(&i, &seed), Ok(()));
        assert_eq!(require_receiver(&i, &[2u8; 32]), Err(ExitCode::BadAccount));
        assert_eq!(require_root(&i), Ok(()));
        assert_eq!(require_actor_sender(&i), Err(ExitCode::BadSender));
        assert_eq!(require_sender(&i, &other), Err(ExitCode::BadSender));
        let j = input(me, Some(other), vec![], vec![]);
        assert_eq!(require_root(&j), Err(ExitCode::BadSender));
        assert_eq!(require_sender(&j, &other), Ok(()));
        assert_eq!(require_own_pda_sender(&j, &[2u8; 32]), Ok(()));
        assert_eq!(require_own_pda_sender(&j, &[3u8; 32]), Err(ExitCode::BadSender));
        // Same account under another program is another actor.
        let foreign = Actor::new(other.account_id, AccountId::new([0x43; 32]));
        let k = input(me, Some(foreign), vec![], vec![]);
        assert_eq!(require_sender(&k, &other), Err(ExitCode::BadSender));
        // Admin (A1): the root, holding the grant Actor(own, own) of the
        // receiving program's own header account.
        let c = [0x43; 32];
        let old_admin = [0xAD; 32];
        let mut a = input(me, None, vec![], vec![]);
        assert_eq!(require_admin(&a), Err(ExitCode::NotAdmin), "no grant");
        for (account, program, why) in [
            (old_admin, P, "v1's compiled-in admin under P"),
            (old_admin, c, "an account under another program"),
            (P, c, "P's header under another program"),
            (c, P, "another program's header under P"),
            (c, c, "another program's own header grant"),
        ] {
            a.grants = BTreeSet::from([Actor::new(AccountId::new(account), AccountId::new(program))]);
            assert_eq!(require_admin(&a), Err(ExitCode::NotAdmin), "{why}");
        }
        a.grants = BTreeSet::from([Actor::new(AccountId::new(P), AccountId::new(P))]);
        assert_eq!(require_admin(&a), Ok(()));
        // Among other grants, too.
        a.grants.insert(Actor::new(AccountId::new(old_admin), AccountId::new(P)));
        assert_eq!(require_admin(&a), Ok(()));
        a.grants = BTreeSet::from([Actor::new(AccountId::new(P), AccountId::new(P))]);
        // The same delivery at another of P's actors passes: the grant names
        // the program, not the receiving account.
        a.receiver = other;
        assert_eq!(require_admin(&a), Ok(()));
        // The same grant at C's actor is not C's admin.
        a.receiver = pda_actor(&c, &seed);
        assert_eq!(require_admin(&a), Err(ExitCode::NotAdmin), "P's header at C");
        // Not at the root (from == None is kept, review-security 4).
        a.receiver = me;
        a.from = Some(other);
        assert_eq!(require_admin(&a), Err(ExitCode::NotAdmin), "not at the root");
        a.from = Some(Actor::new(AccountId::new(P), AccountId::new(P)));
        assert_eq!(require_admin(&a), Err(ExitCode::NotAdmin), "sent by P's header actor");
    }

    #[test]
    fn clock_and_read_helpers() {
        let me = pda_actor(&P, &[1u8; 32]);
        let reply = |v: u64| xmr_lez_wire::clock::ClockReply::BlockId(v).encode();
        assert_eq!(clock_height(&input(me, Some(clock_actor()), vec![], reply(41))), Ok(42));
        assert_eq!(clock_height(&input(me, Some(clock_actor()), vec![], reply(u64::MAX - 1))), Ok(u64::MAX));
        assert_eq!(clock_height(&input(me, Some(clock_actor()), vec![], reply(u64::MAX))), Err(ExitCode::ClockOverflow));
        assert_eq!(clock_height(&input(me, None, vec![], reply(1))), Err(ExitCode::BadSender));
        assert_eq!(clock_height(&input(me, Some(clock_actor()), vec![], vec![1, 0, 0, 0, 0, 0, 0, 0, 0])), Err(ExitCode::BadMessage));
        // Read: root refused; otherwise a StateReply to the sender, state kept.
        assert_eq!(handle_read(&input(me, None, vec![7], vec![0])).err(), Some(ExitCode::BadSender));
        let reader = pda_actor(&[0x43; 32], &[9u8; 32]);
        let r = handle_read(&input(me, Some(reader), vec![7, 8], vec![0])).unwrap();
        assert!(r.post_state.is_none());
        assert_eq!(r.sync_messages.len(), 1);
        assert_eq!(r.sync_messages[0].to, reader);
        assert_eq!(StateReply::decode(&r.sync_messages[0].message).unwrap().state, vec![7, 8]);
        assert!(r.sync_messages[0].grants.is_empty() && r.sync_messages[0].pda_seeds.is_empty());
        // A lent grant goes back with the reply.
        let mut lent = input(me, Some(reader), vec![], vec![0]);
        lent.grants.insert(reader);
        assert_eq!(handle_read(&lent).unwrap().sync_messages[0].grants, BTreeSet::from([reader]));
    }

    #[test]
    fn records_and_seeded_messages() {
        use xmr_lez_wire::records::{OutRecord, VpRecord};
        let seed = [1u8; 32];
        let me = pda_actor(&P, &seed);
        let out = OutRecord { statement_hash: [1; 32], vp_account: [2; 32] };
        assert_eq!(load::<OutRecord>(&input(me, None, vec![], vec![])), Ok(None));
        assert_eq!(load::<OutRecord>(&input(me, None, out.encode(), vec![])), Ok(Some(out.clone())));
        assert_eq!(load::<VpRecord>(&input(me, None, out.encode(), vec![])), Err(ExitCode::BadRecord));
        assert_eq!(load_required::<OutRecord>(&input(me, None, vec![], vec![]), ExitCode::NotPublished), Err(ExitCode::NotPublished));
        assert_eq!(write(&out).post_state.map(|s| s.to_vec()), Some(out.encode()));
        let m = sync_to_own_pda(&input(me, None, vec![], vec![]), [3u8; 32], vec![9]);
        assert_eq!(m.to, pda_actor(&P, &[3u8; 32]));
        assert_eq!(m.pda_seeds.iter().map(|s| *s.as_bytes()).collect::<Vec<_>>(), vec![[3u8; 32]]);
        assert_eq!(read_clock().to, clock_actor());
        assert_eq!(read_clock().message, vec![1, 1, 0, 0, 0, 0, 0, 0, 0]);
    }
}
