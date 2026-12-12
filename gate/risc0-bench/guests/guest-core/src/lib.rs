//! Phase B gate guest: decode the registry, check and hash the statement, and
//! verify the approvals with the alpha's protocol crate, recording
//! `env::cycle_count()` at each step.
//!
//! Input: one frame, read the way LEZ guests read theirs
//! (`lee_core::program::read_input_frame`: a u32 LE length, then the payload,
//! both through `env::read_slice`). Payload:
//!
//! ```text
//! u8  mode            0 = protocol (one verify_approvals call), 1 = per-signature
//! u64 lez_height      LE, for the statement's expiry check
//! u32 registry_len    LE, then the registry bytes
//! u32 statement_len   LE, then the statement bytes
//! u8  n_approvals     then n times: u8 id_len, id bytes, 64 signature bytes
//! ```
//!
//! Journal (committed before exiting; exit code = status, so failures are
//! `Halted(status)` with their cycle count, as LEZ meters non-zero exits):
//!
//! ```text
//! u8 mode, u8 status, u8 count, u8 n_checkpoints, n_checkpoints x u64 LE,
//! u8 n_signatures, n_signatures x (u64 LE cycles, u8 valid)
//! ```
//!
//! Status: 0 accepted; 1..=5 the `ApprovalError` (TooManyApprovals,
//! UnknownObserver, DuplicateObserver, BadSignature, BelowThreshold);
//! 11 registry decode, 12 statement decode, 13 policy, 14 expired,
//! 15 observer_set_id mismatch, 16 malformed input.

use risc0_zkvm::guest::env;
use xmr_attest_protocol::{
    bip340, statement_hash, verify_approvals, Approval, ApprovalError, Policy, Registry, Statement,
};

pub const MODE_PROTOCOL: u8 = 0;
pub const MODE_PER_SIGNATURE: u8 = 1;

/// Checkpoint indices, in the order they are taken.
pub const CP_START: usize = 0; // first line of main
pub const CP_READ: usize = 1; // input frame read (env::read_slice)
pub const CP_PARSE: usize = 2; // frame split into registry, statement, approvals
pub const CP_REGISTRY: usize = 3; // Registry::decode
pub const CP_STMT_DECODE: usize = 4; // Statement::decode
pub const CP_POLICY: usize = 5; // check_policy(StageA) and is_live_at(lez_height)
pub const CP_SET_ID: usize = 6; // registry.observer_set_id() == statement.observer_set_id
pub const CP_HASH: usize = 7; // statement_hash(statement bytes)
pub const CP_VERIFY: usize = 8; // verify_approvals, or the per-signature loop
pub const N_CP: usize = 9;

const ST_REGISTRY: u8 = 11;
const ST_STATEMENT: u8 = 12;
const ST_POLICY: u8 = 13;
const ST_EXPIRED: u8 = 14;
const ST_SET_ID: u8 = 15;
const ST_INPUT: u8 = 16;

fn approval_status(e: ApprovalError) -> u8 {
    match e {
        ApprovalError::TooManyApprovals => 1,
        ApprovalError::UnknownObserver => 2,
        ApprovalError::DuplicateObserver => 3,
        ApprovalError::BadSignature => 4,
        ApprovalError::BelowThreshold => 5,
    }
}

struct Out {
    mode: u8,
    cp: [u64; N_CP],
    sigs: Vec<(u64, bool)>,
}

impl Out {
    fn mark(&mut self, i: usize) {
        self.cp[i] = env::cycle_count();
    }

    /// Commit the journal and halt with `status` as the exit code.
    fn finish(&self, status: u8, count: u8) -> ! {
        let mut j = Vec::with_capacity(5 + 8 * N_CP + 9 * self.sigs.len());
        j.extend_from_slice(&[self.mode, status, count, N_CP as u8]);
        for c in self.cp {
            j.extend_from_slice(&c.to_le_bytes());
        }
        j.push(self.sigs.len() as u8);
        for (c, ok) in &self.sigs {
            j.extend_from_slice(&c.to_le_bytes());
            j.push(*ok as u8);
        }
        env::commit_slice(&j);
        env::exit(status)
    }
}

/// `lee_core::program::read_input_frame`, verbatim in behaviour.
fn read_input_frame() -> Vec<u8> {
    let mut len_bytes = [0u8; 4];
    env::read_slice(&mut len_bytes);
    let len = u32::from_le_bytes(len_bytes) as usize;
    let mut payload = vec![0u8; len];
    env::read_slice(&mut payload);
    payload
}

struct Cursor<'a> {
    b: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.b.len() < n {
            return None;
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Some(h)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
}

struct Parsed<'a> {
    mode: u8,
    lez_height: u64,
    registry: &'a [u8],
    statement: &'a [u8],
    approvals: Vec<Approval<'a>>,
}

fn parse(b: &[u8]) -> Option<Parsed<'_>> {
    let mut c = Cursor { b };
    let mode = c.u8()?;
    let lez_height = c.u64()?;
    let rl = c.u32()? as usize;
    let registry = c.take(rl)?;
    let sl = c.u32()? as usize;
    let statement = c.take(sl)?;
    let n = c.u8()? as usize;
    let mut approvals = Vec::with_capacity(n);
    for _ in 0..n {
        let il = c.u8()? as usize;
        let observer_id = core::str::from_utf8(c.take(il)?).ok()?;
        let signature: [u8; 64] = c.take(64)?.try_into().ok()?;
        approvals.push(Approval { observer_id, signature });
    }
    if !c.b.is_empty() {
        return None;
    }
    Some(Parsed { mode, lez_height, registry, statement, approvals })
}

/// `xmr_attest_protocol::verify_approvals`, rule for rule and in the same
/// order, with a cycle count around each `bip340::verify` call.
fn verify_per_signature(
    registry: &Registry,
    h: &[u8; 32],
    approvals: &[Approval<'_>],
    sigs: &mut Vec<(u64, bool)>,
) -> Result<u8, ApprovalError> {
    if approvals.len() > registry.observers().len() {
        return Err(ApprovalError::TooManyApprovals);
    }
    for (i, a) in approvals.iter().enumerate() {
        let key = registry.public_key_of(a.observer_id).ok_or(ApprovalError::UnknownObserver)?;
        if approvals[..i].iter().any(|b| b.observer_id == a.observer_id) {
            return Err(ApprovalError::DuplicateObserver);
        }
        let c0 = env::cycle_count();
        let ok = bip340::verify(key, h, &a.signature);
        let c1 = env::cycle_count();
        sigs.push((c1 - c0, ok));
        if !ok {
            return Err(ApprovalError::BadSignature);
        }
    }
    let count = approvals.len() as u8;
    if count < registry.threshold() {
        return Err(ApprovalError::BelowThreshold);
    }
    Ok(count)
}

pub fn run() -> ! {
    let mut out = Out { mode: 0xff, cp: [0; N_CP], sigs: Vec::new() };
    out.mark(CP_START);

    let frame = read_input_frame();
    out.mark(CP_READ);

    let Some(p) = parse(&frame) else { out.finish(ST_INPUT, 0) };
    out.mode = p.mode;
    out.mark(CP_PARSE);

    let Ok(registry) = Registry::decode(p.registry) else { out.finish(ST_REGISTRY, 0) };
    out.mark(CP_REGISTRY);

    let Ok(statement) = Statement::decode(p.statement) else { out.finish(ST_STATEMENT, 0) };
    out.mark(CP_STMT_DECODE);

    if statement.check_policy(Policy::StageA).is_err() {
        out.finish(ST_POLICY, 0)
    }
    if !statement.is_live_at(p.lez_height) {
        out.finish(ST_EXPIRED, 0)
    }
    out.mark(CP_POLICY);

    if registry.observer_set_id() != statement.observer_set_id {
        out.finish(ST_SET_ID, 0)
    }
    out.mark(CP_SET_ID);

    let h = statement_hash(p.statement);
    out.mark(CP_HASH);

    let result = match p.mode {
        MODE_PROTOCOL => verify_approvals(&registry, &h, &p.approvals),
        MODE_PER_SIGNATURE => verify_per_signature(&registry, &h, &p.approvals, &mut out.sigs),
        _ => out.finish(ST_INPUT, 0),
    };
    out.mark(CP_VERIFY);

    match result {
        Ok(count) => out.finish(0, count),
        Err(e) => out.finish(approval_status(e), 0),
    }
}
