//! Reading the programs' records back (design 2.4 item 4).
//!
//! **Presence.** `getAccountView` is null only when the account does not
//! exist; an existing account is projected onto the selected program and its
//! state may be empty. A record is present only when the view is non-null
//! and holds a non-empty actor state for the selected program; a null view
//! or an empty state is absent, exactly as the programs see it. A non-empty
//! state that does not decode as the expected record is `BadRecord`,
//! reported as `lez_error`.
//!
//! **Consistent reads.** A decision that combines several records reads
//! `getLastBlockId` before and after the reads and uses them only when both
//! heights are equal; otherwise it reads again, at most five times. A
//! combination that cannot occur in one state is `transitional` while the
//! heights move, and `lez_error` when it is seen at a stable height.

use std::fmt;

use crate::rpc::{Rpc, RpcError, Transport};
use crate::wire::records::{self, ActRecord, AgrRecord, AppRecord, CfgRecord, OutRecord, SetRecord, UsedRecord, VpRecord};
use crate::wire::{ids, pda, Record, WireError};

/// What the presence rule makes of one view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Presence {
    Absent,
    Present(Vec<u8>),
}

impl Presence {
    /// The presence rule on a `getAccountView` reply for `program`.
    pub fn of(view: Option<&crate::rpc::AccountView>, program: &[u8; 32]) -> Presence {
        match view {
            None => Presence::Absent,
            Some(v) => {
                let state = v.state(program);
                if state.is_empty() {
                    Presence::Absent
                } else {
                    Presence::Present(state.to_vec())
                }
            }
        }
    }

    pub fn is_present(&self) -> bool {
        matches!(self, Presence::Present(_))
    }
}

/// Why a read failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadError {
    Rpc(RpcError),
    /// A present state that is not the expected record (`BadRecord`,
    /// reported as `lez_error`).
    BadRecord { record: &'static str, account: [u8; 32], tag: Option<u8>, why: WireError },
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReadError::Rpc(e) => write!(f, "{e}"),
            ReadError::BadRecord { record, account, tag, why } => write!(
                f,
                "BadRecord: the {record} account {} holds a state with tag {} that does not decode ({why})",
                ids::to_base58(account),
                tag.map(|t| format!("0x{t:02x}")).unwrap_or_else(|| "none".into())
            ),
        }
    }
}

impl std::error::Error for ReadError {}

impl From<RpcError> for ReadError {
    fn from(e: RpcError) -> ReadError {
        ReadError::Rpc(e)
    }
}

/// Decodes a present state as `R`; absent is `None`.
pub fn decode_present<R: Record>(record: &'static str, account: &[u8; 32], p: Presence) -> Result<Option<R>, ReadError> {
    match p {
        Presence::Absent => Ok(None),
        Presence::Present(bytes) => R::decode(&bytes).map(Some).map_err(|why| ReadError::BadRecord {
            record,
            account: *account,
            tag: records::tag_of(&bytes),
            why,
        }),
    }
}

/// `USED` as read back: absent, a consumption (tag `0x24`) or the admin's
/// block (tag `0x26`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UsedState {
    Absent,
    Consumed(UsedRecord),
    Blocked,
}

/// `LoaderEntry::Header(ProgramHeader { image_id, program_first_segment,
/// immutable })` (`lee/program_loader/src/lib.rs:77-81`;
/// `lee/state_machine/core/src/program/mod.rs:582-590`), the header's state
/// at the loader `[0xFE; 32]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoaderHeader {
    /// `ProgramId = [u32; 8]` (`program/mod.rs:34`).
    pub image_id: [u32; 8],
    pub program_first_segment: [u8; 32],
    pub immutable: bool,
}

impl LoaderHeader {
    /// Strict Borsh decoding: variant 0, 8 × u32 LE, 32 bytes, a bool 0 or 1,
    /// nothing after it. `None` for a segment (variant 1) or anything else.
    pub fn decode(bytes: &[u8]) -> Option<LoaderHeader> {
        if bytes.len() != 1 + 32 + 32 + 1 || bytes[0] != 0 {
            return None;
        }
        let mut image_id = [0u32; 8];
        for (i, word) in image_id.iter_mut().enumerate() {
            let at = 1 + 4 * i;
            *word = u32::from_le_bytes(bytes[at..at + 4].try_into().ok()?);
        }
        let program_first_segment: [u8; 32] = bytes[33..65].try_into().ok()?;
        let immutable = match bytes[65] {
            0 => false,
            1 => true,
            _ => return None,
        };
        Some(LoaderHeader { image_id, program_first_segment, immutable })
    }

    /// The image id as 64 hex digits of its little-endian words (the byte
    /// form RISC Zero's `Digest` prints).
    pub fn image_id_hex(&self) -> String {
        let bytes: Vec<u8> = self.image_id.iter().flat_map(|w| w.to_le_bytes()).collect();
        ids::to_hex(&bytes)
    }
}

/// The deployment's program ids (header accounts).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Programs {
    pub attest: [u8; 32],
    pub consumer: [u8; 32],
}

/// Reads one deployment's records, one function per record kind.
pub struct Reader<'a, T> {
    pub rpc: &'a Rpc<T>,
    pub programs: Programs,
}

impl<'a, T: Transport> Reader<'a, T> {
    pub fn new(rpc: &'a Rpc<T>, programs: Programs) -> Reader<'a, T> {
        Reader { rpc, programs }
    }

    /// The presence rule for `account` at `program`.
    pub fn presence(&self, account: &[u8; 32], program: &[u8; 32]) -> Result<Presence, RpcError> {
        let view = self.rpc.get_account_view(account, program)?;
        Ok(Presence::of(view.as_ref(), program))
    }

    fn read<R: Record>(&self, record: &'static str, program: [u8; 32], seed: [u8; 32]) -> Result<Option<R>, ReadError> {
        let account = pda::account(&program, &seed);
        let p = self.presence(&account, &program)?;
        decode_present::<R>(record, &account, p)
    }

    /// P's `SET` for `observer_set_id`.
    pub fn set(&self, observer_set_id: &[u8; 32]) -> Result<Option<SetRecord>, ReadError> {
        self.read("SET", self.programs.attest, pda::set_seed(observer_set_id))
    }

    /// P's `APP` for `app_id`.
    pub fn app(&self, app_id: &str) -> Result<Option<AppRecord>, ReadError> {
        self.read("APP", self.programs.attest, pda::app_seed(app_id))
    }

    /// P's `VP` (tag `0x11`) for `(app_id, agreement_id)`. A pending record
    /// (`0x10`) never persists (design 5.1), so it is `BadRecord`.
    pub fn vp(&self, app_id: &str, agreement_id: &[u8; 32]) -> Result<Option<VpRecord>, ReadError> {
        self.read("VP", self.programs.attest, pda::vp_seed(app_id, agreement_id))
    }

    /// P's `OUT` for `(xmr_network, txid, output_index)`.
    pub fn out(&self, xmr_network: u8, txid: &[u8; 32], output_index: u32) -> Result<Option<OutRecord>, ReadError> {
        self.read("OUT", self.programs.attest, pda::out_seed(xmr_network, txid, output_index))
    }

    /// C's `CFG` for `app_id`.
    pub fn cfg(&self, app_id: &str) -> Result<Option<CfgRecord>, ReadError> {
        self.read("CFG", self.programs.consumer, pda::cfg_seed(app_id))
    }

    /// C's `AGR` (tag `0x22`) for `(app_id, agreement_id)`.
    pub fn agr(&self, app_id: &str, agreement_id: &[u8; 32]) -> Result<Option<AgrRecord>, ReadError> {
        self.read("AGR", self.programs.consumer, pda::agr_seed(app_id, agreement_id))
    }

    /// C's `ACT` for `(app_id, agreement_id)`.
    pub fn act(&self, app_id: &str, agreement_id: &[u8; 32]) -> Result<Option<ActRecord>, ReadError> {
        self.read("ACT", self.programs.consumer, pda::act_seed(app_id, agreement_id))
    }

    /// C's `USED` for `(app_id, agreement_id)`: a consumption, the admin's
    /// block, or absent.
    pub fn used(&self, app_id: &str, agreement_id: &[u8; 32]) -> Result<UsedState, ReadError> {
        let program = self.programs.consumer;
        let account = pda::account(&program, &pda::used_seed(app_id, agreement_id));
        match self.presence(&account, &program)? {
            Presence::Absent => Ok(UsedState::Absent),
            Presence::Present(bytes) if records::tag_of(&bytes) == Some(records::TAG_USED_BLOCKED) => {
                decode_present::<records::UsedBlocked>("USED", &account, Presence::Present(bytes))?;
                Ok(UsedState::Blocked)
            }
            Presence::Present(bytes) => {
                let used = decode_present::<UsedRecord>("USED", &account, Presence::Present(bytes))?;
                Ok(used.map(UsedState::Consumed).unwrap_or(UsedState::Absent))
            }
        }
    }

    /// A program's header at the loader (`getAccountView{header, loader}`).
    pub fn header(&self, header_account: &[u8; 32]) -> Result<Option<LoaderHeader>, ReadError> {
        let loader = ids::PROGRAM_LOADER_ACCOUNT_ID;
        match self.presence(header_account, &loader)? {
            Presence::Absent => Ok(None),
            Presence::Present(bytes) => LoaderHeader::decode(&bytes).map(Some).ok_or(ReadError::BadRecord {
                record: "loader header",
                account: *header_account,
                tag: records::tag_of(&bytes),
                why: WireError::Malformed,
            }),
        }
    }
}

/// What a combining read made of one state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict<V> {
    /// A combination that can occur in one state.
    Ok(V),
    /// A combination that cannot (for example exactly one of `USED` and `ACT`).
    Impossible(String),
}

/// The result of a consistent read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Consistent<V> {
    /// Read at one height (`getLastBlockId` equal before and after).
    Ok { height: u64, value: V },
    /// The heights kept moving for every attempt (and the last combination,
    /// if impossible, is named).
    Transitional { attempts: u32, last: Option<String> },
    /// An impossible combination at a stable height, or a record that does
    /// not decode.
    LezError(String),
}

/// Retries after the first attempt (design 2.4 item 4: "at most five times").
pub const CONSISTENT_READ_RETRIES: u32 = 5;

/// Runs `read` between two `getLastBlockId` calls until both heights are
/// equal, at most 1 + [`CONSISTENT_READ_RETRIES`] times. An RPC failure is
/// returned as an error; a `BadRecord` is `LezError`.
pub fn consistent_read<T, V, F>(rpc: &Rpc<T>, mut read: F) -> Result<Consistent<V>, RpcError>
where
    T: Transport,
    F: FnMut() -> Result<Verdict<V>, ReadError>,
{
    let mut last = None;
    let attempts = 1 + CONSISTENT_READ_RETRIES;
    for _ in 0..attempts {
        let before = rpc.get_last_block_id()?;
        let verdict = match read() {
            Ok(v) => v,
            Err(ReadError::Rpc(e)) => return Err(e),
            Err(bad @ ReadError::BadRecord { .. }) => return Ok(Consistent::LezError(bad.to_string())),
        };
        let after = rpc.get_last_block_id()?;
        if before == after {
            return Ok(match verdict {
                Verdict::Ok(value) => Consistent::Ok { height: after, value },
                Verdict::Impossible(why) => Consistent::LezError(format!("{why} at a stable height {after}")),
            });
        }
        last = match verdict {
            Verdict::Ok(_) => None,
            Verdict::Impossible(why) => Some(why),
        };
    }
    Ok(Consistent::Transitional { attempts, last })
}

/// `USED` and `ACT` together (K3, the consume readback).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Consumption {
    NotConsumed,
    Blocked,
    Consumed { used: UsedRecord, act: ActRecord },
}

/// Classifies one read of `USED` and `ACT`: exactly one of a consumption and
/// an action cannot occur in one state (design 5.3).
pub fn classify_consumption(used: UsedState, act: Option<ActRecord>) -> Verdict<Consumption> {
    match (used, act) {
        (UsedState::Absent, None) => Verdict::Ok(Consumption::NotConsumed),
        (UsedState::Blocked, None) => Verdict::Ok(Consumption::Blocked),
        (UsedState::Consumed(used), Some(act)) => Verdict::Ok(Consumption::Consumed { used, act }),
        (UsedState::Consumed(_), None) => Verdict::Impossible("USED holds a consumption but ACT is absent".into()),
        (UsedState::Absent, Some(_)) => Verdict::Impossible("ACT is present but USED is absent".into()),
        (UsedState::Blocked, Some(_)) => Verdict::Impossible("USED holds the block but ACT is present".into()),
    }
}

impl<'a, T: Transport> Reader<'a, T> {
    /// `USED` and `ACT` as one consistent read (K3).
    pub fn consumption(&self, app_id: &str, agreement_id: &[u8; 32]) -> Result<Consistent<Consumption>, RpcError> {
        consistent_read(self.rpc, || {
            let used = self.used(app_id, agreement_id)?;
            let act = self.act(app_id, agreement_id)?;
            Ok(classify_consumption(used, act))
        })
    }

    /// Every record of one agreement as one consistent read (`status`).
    /// `out_key` is the statement's `(xmr_network, txid, output_index)` when
    /// known.
    pub fn agreement_status(
        &self,
        app_id: &str,
        agreement_id: &[u8; 32],
        out_key: Option<(u8, [u8; 32], u32)>,
    ) -> Result<Consistent<AgreementRecords>, RpcError> {
        consistent_read(self.rpc, || {
            let vp = self.vp(app_id, agreement_id)?;
            let out = match out_key {
                Some((n, txid, i)) => self.out(n, &txid, i)?,
                None => None,
            };
            let agr = self.agr(app_id, agreement_id)?;
            let used = self.used(app_id, agreement_id)?;
            let act = self.act(app_id, agreement_id)?;
            let app = self.app(app_id)?;
            let cfg = self.cfg(app_id)?;
            let consumption = match classify_consumption(used, act) {
                Verdict::Ok(c) => c,
                Verdict::Impossible(why) => return Ok(Verdict::Impossible(why)),
            };
            if let (Some(vp), Some(out)) = (&vp, &out) {
                let vp_account = pda::account(&self.programs.attest, &pda::vp_seed(app_id, agreement_id));
                if out.vp_account == vp_account && out.statement_hash != vp.statement_hash {
                    return Ok(Verdict::Impossible("OUT names this VP with another statement hash".into()));
                }
            }
            if let (Some(out), None) = (&out, &vp) {
                let vp_account = pda::account(&self.programs.attest, &pda::vp_seed(app_id, agreement_id));
                if out.vp_account == vp_account {
                    return Ok(Verdict::Impossible("OUT names this VP but VP is absent".into()));
                }
            }
            Ok(Verdict::Ok(AgreementRecords { vp, out, agr, consumption, app, cfg }))
        })
    }
}

/// One agreement's records (`status`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgreementRecords {
    pub vp: Option<VpRecord>,
    pub out: Option<OutRecord>,
    pub agr: Option<AgrRecord>,
    pub consumption: Consumption,
    pub app: Option<AppRecord>,
    pub cfg: Option<CfgRecord>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::ScriptedTransport;
    use crate::wire::records::{AgrRecord, Agreement, UsedBlocked};
    use serde_json::json;

    const P: [u8; 32] = [0xA1; 32];
    const C: [u8; 32] = [0xC1; 32];
    const APP: &str = "xmr-attestation-pilot-alpha";
    const AGR_ID: [u8; 32] = [0x42; 32];

    fn programs() -> Programs {
        Programs { attest: P, consumer: C }
    }

    fn view_json(program: &[u8; 32], state: &[u8]) -> String {
        json!({"nonce": 0, "data": {"actor_states": {ids::to_base58(program): state}}}).to_string()
    }

    fn vp_record(hash: [u8; 32]) -> VpRecord {
        VpRecord {
            protocol_version: 1,
            app_id: APP.into(),
            agreement_id: AGR_ID,
            statement_hash: hash,
            observer_set_id: [3; 32],
            threshold: 3,
            approval_count: 3,
            published_at_lez_height: 40,
            not_after_lez_height: 100_000_000,
        }
    }

    fn used_record() -> UsedRecord {
        UsedRecord { statement_hash: [5; 32], action_reference: [6; 32], consumed_at_lez_height: 50 }
    }

    fn act_record() -> ActRecord {
        ActRecord {
            app_id: APP.into(),
            agreement_id: AGR_ID,
            action_reference: [6; 32],
            beneficiary: [7; 32],
            statement_hash: [5; 32],
            completed_at_lez_height: 50,
        }
    }

    #[test]
    fn presence_rule() {
        let rpc = Rpc::new(ScriptedTransport::new());
        let r = Reader::new(&rpc, programs());
        // null view: absent.
        rpc.transport().push("getAccountView", "null");
        assert_eq!(r.vp(APP, &AGR_ID).unwrap(), None);
        // The account exists (credited native tokens) but has no state for P:
        // the projection holds P with an empty state. Absent.
        rpc.transport().push("getAccountView", &view_json(&P, &[]));
        assert_eq!(r.vp(APP, &AGR_ID).unwrap(), None);
        // A view naming only another program: absent for P.
        rpc.transport().push("getAccountView", &view_json(&ids::NATIVE_TOKEN_PROGRAM_ID, &[1, 0, 0]));
        assert_eq!(r.vp(APP, &AGR_ID).unwrap(), None);
        // A record: present.
        let vp = vp_record([5; 32]);
        rpc.transport().push("getAccountView", &view_json(&P, &vp.encode()));
        assert_eq!(r.vp(APP, &AGR_ID).unwrap(), Some(vp));
        // A non-empty state that does not decode: BadRecord.
        rpc.transport().push("getAccountView", &view_json(&P, &[0x11, 1, 2]));
        let err = r.vp(APP, &AGR_ID).unwrap_err();
        assert!(matches!(err, ReadError::BadRecord { record: "VP", tag: Some(0x11), .. }), "{err:?}");
        assert!(err.to_string().starts_with("BadRecord"));
        // A pending record never persists: BadRecord too.
        rpc.transport().set("getAccountView", &view_json(&P, &[0x10, 1]));
        assert!(matches!(r.vp(APP, &AGR_ID), Err(ReadError::BadRecord { tag: Some(0x10), .. })));
        // The view asked for is the VP PDA at P.
        let calls = rpc.transport().calls();
        let vp_account = pda::account(&P, &pda::vp_seed(APP, &AGR_ID));
        assert_eq!(
            calls[0].1,
            json!([{"account_id": ids::to_base58(&vp_account), "program_account_id": ids::to_base58(&P)}])
        );
    }

    #[test]
    fn used_states_and_header() {
        let rpc = Rpc::new(ScriptedTransport::new());
        let r = Reader::new(&rpc, programs());
        rpc.transport().push("getAccountView", "null");
        rpc.transport().push("getAccountView", &view_json(&C, &UsedBlocked.encode()));
        rpc.transport().push("getAccountView", &view_json(&C, &used_record().encode()));
        rpc.transport().push("getAccountView", &view_json(&C, &[0x26, 0]));
        assert_eq!(r.used(APP, &AGR_ID).unwrap(), UsedState::Absent);
        assert_eq!(r.used(APP, &AGR_ID).unwrap(), UsedState::Blocked);
        assert_eq!(r.used(APP, &AGR_ID).unwrap(), UsedState::Consumed(used_record()));
        assert!(matches!(r.used(APP, &AGR_ID), Err(ReadError::BadRecord { .. })));

        let mut header = vec![0u8];
        for w in 1u32..=8 {
            header.extend_from_slice(&w.to_le_bytes());
        }
        header.extend_from_slice(&[9; 32]);
        for (flag, expect) in [(1u8, Some(true)), (0, Some(false)), (2, None)] {
            let mut bytes = header.clone();
            bytes.push(flag);
            let decoded = LoaderHeader::decode(&bytes);
            assert_eq!(decoded.as_ref().map(|h| h.immutable), expect);
            if let Some(h) = decoded {
                assert_eq!(h.image_id, [1, 2, 3, 4, 5, 6, 7, 8]);
                assert_eq!(h.program_first_segment, [9; 32]);
                assert!(h.image_id_hex().starts_with("0100000002000000"));
            }
        }
        // A segment (variant 1) is not a header.
        let mut seg = header.clone();
        seg[0] = 1;
        seg.push(1);
        assert_eq!(LoaderHeader::decode(&seg), None);
        let mut bytes = header.clone();
        bytes.push(1);
        rpc.transport().push("getAccountView", &view_json(&ids::PROGRAM_LOADER_ACCOUNT_ID, &bytes));
        assert!(r.header(&P).unwrap().unwrap().immutable);
    }

    /// Scripts one `consumption()` attempt: height before, USED, ACT, height after.
    fn script_attempt(t: &ScriptedTransport, before: u64, used: &str, act: &str, after: u64) {
        t.push("getLastBlockId", &before.to_string());
        t.push("getAccountView", used);
        t.push("getAccountView", act);
        t.push("getLastBlockId", &after.to_string());
    }

    #[test]
    fn consistent_reads() {
        let used = view_json(&C, &used_record().encode());
        let act = view_json(&C, &act_record().encode());
        // A block lands between the reads (USED absent, then ACT present),
        // every time: transitional after 1 + 5 attempts.
        let rpc = Rpc::new(ScriptedTransport::new());
        for i in 0..6 {
            script_attempt(rpc.transport(), 10 + i, "null", &act, 11 + i);
        }
        let r = Reader::new(&rpc, programs());
        match r.consumption(APP, &AGR_ID).unwrap() {
            Consistent::Transitional { attempts, last } => {
                assert_eq!(attempts, 6);
                assert_eq!(last.as_deref(), Some("ACT is present but USED is absent"));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(rpc.transport().count("getLastBlockId"), 12);

        // The same pair at a stable height: lez_error, at once.
        let rpc = Rpc::new(ScriptedTransport::new());
        script_attempt(rpc.transport(), 20, "null", &act, 20);
        let r = Reader::new(&rpc, programs());
        match r.consumption(APP, &AGR_ID).unwrap() {
            Consistent::LezError(why) => assert!(why.contains("stable height 20"), "{why}"),
            other => panic!("{other:?}"),
        }

        // Moving once, then stable with both present: consumed, at that height.
        let rpc = Rpc::new(ScriptedTransport::new());
        script_attempt(rpc.transport(), 30, "null", &act, 31);
        script_attempt(rpc.transport(), 31, &used, &act, 31);
        let r = Reader::new(&rpc, programs());
        match r.consumption(APP, &AGR_ID).unwrap() {
            Consistent::Ok { height, value: Consumption::Consumed { used: u, act: a } } => {
                assert_eq!(height, 31);
                assert_eq!(u, used_record());
                assert_eq!(a, act_record());
            }
            other => panic!("{other:?}"),
        }

        // A record that does not decode is lez_error, not a retry.
        let rpc = Rpc::new(ScriptedTransport::new());
        script_attempt(rpc.transport(), 40, &view_json(&C, &[0x24]), &act, 41);
        let r = Reader::new(&rpc, programs());
        assert!(matches!(r.consumption(APP, &AGR_ID).unwrap(), Consistent::LezError(_)));
    }

    #[test]
    fn classify_every_pair() {
        use Verdict::*;
        assert_eq!(classify_consumption(UsedState::Absent, None), Ok(Consumption::NotConsumed));
        assert_eq!(classify_consumption(UsedState::Blocked, None), Ok(Consumption::Blocked));
        assert!(matches!(classify_consumption(UsedState::Consumed(used_record()), Some(act_record())), Ok(_)));
        assert!(matches!(classify_consumption(UsedState::Consumed(used_record()), None), Impossible(_)));
        assert!(matches!(classify_consumption(UsedState::Absent, Some(act_record())), Impossible(_)));
        assert!(matches!(classify_consumption(UsedState::Blocked, Some(act_record())), Impossible(_)));
    }

    #[test]
    fn agreement_status_reads_everything_once_per_attempt() {
        let rpc = Rpc::new(ScriptedTransport::new());
        let t = rpc.transport();
        let agreement = Agreement {
            app_id: APP.into(),
            agreement_id: AGR_ID,
            recipient_commitment: [1; 32],
            amount_atomic: 5,
            xmr_network: 1,
            xmr_chain_id: [2; 32],
            confirmations_required: 10,
            observer_set_id: [3; 32],
            not_after_lez_height: 100,
            action_reference: [6; 32],
            beneficiary: [7; 32],
            created_at_lez_height: 9,
        };
        t.push("getLastBlockId", "7");
        t.push("getAccountView", &view_json(&P, &vp_record([5; 32]).encode())); // VP
        t.push("getAccountView", &view_json(&C, &AgrRecord(agreement.clone()).encode())); // AGR
        t.push("getAccountView", "null"); // USED
        t.push("getAccountView", "null"); // ACT
        t.push("getAccountView", "null"); // APP
        t.push("getAccountView", "null"); // CFG
        t.push("getLastBlockId", "7");
        let r = Reader::new(&rpc, programs());
        match r.agreement_status(APP, &AGR_ID, None).unwrap() {
            Consistent::Ok { height: 7, value } => {
                assert_eq!(value.vp, Some(vp_record([5; 32])));
                assert_eq!(value.agr, Some(AgrRecord(agreement)));
                assert_eq!(value.consumption, Consumption::NotConsumed);
                assert_eq!(value.app, None);
            }
            other => panic!("{other:?}"),
        }
    }
}
