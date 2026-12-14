//! Plain words for observer replies and observer health (`APP` section 4,
//! "Friendly wording"), from the reply reasons of `OBSERVER` section 8.
//!
//! The contract's groups, and where the remaining reasons go:
//!
//! - `TxNotFound`, `TxInPool`: waiting for the payment to be mined.
//! - `Shallow`: "c of K confirmations", from the observer's own detail.
//! - daemon, wallet, cross-check and deposit-view reasons: can't check
//!   right now. So do the other retryable reasons (`OutputLocked`,
//!   `StorageError`, `SigningFailed`, `RandomnessUnavailable`): each means
//!   "not now, it will ask again".
//! - payment-mismatch reasons: the payment doesn't match the agreement.
//! - `WrongNetwork`, `WrongChain`, `UnsupportedHardFork`: misconfigured.
//! - `Equivocation`, `CandidateLocked`, `SuspectReorg` (and a SUSPECT_REORG
//!   mark): a red alert.
//! - Every other rejection (a bootstrap rule, `StatementMismatch`,
//!   `NoCandidate`, ...) is named as a refusal; `StatementMismatch` and a
//!   signature that does not verify also raise a red alert, because the
//!   observer and the coordinator disagree about what was signed.
//!
//! LEZ (protocol 2): the friendly wording for LEZ refusals (`APP` section
//! 4) and the pilot's own copy of `LEZ` 7.5's "Shown as" column. These
//! texts are built only from a stage, a block number and a code name the
//! pilot checked to be a name: a tool's free text (`detail`, `evidence`,
//! its own `shown_as`, a refusal message) can hold absolute paths and is
//! never copied (`APP` section 4, "State").

use serde_json::Value;

use crate::state::{Alert, LezStage};

pub const WAITING_MINED: &str = "waiting for the payment to be mined";
pub const CANT_CHECK: &str = "can't check right now (retrying)";
pub const MISMATCH: &str = "this payment doesn't match the agreement";
pub const MISCONFIGURED: &str = "observer misconfigured";
pub const UNREACHABLE: &str = "can't reach this observer (retrying)";

const WAITING: [&str; 2] = ["TxNotFound", "TxInPool"];

const CANT_CHECK_REASONS: [&str; 17] = [
    // daemon
    "DaemonUnreachable",
    "DaemonError",
    "DaemonUntrusted",
    "DaemonNotSynced",
    "StaleTip",
    "DaemonBehind",
    // wallet
    "WalletSyncing",
    "WalletDaemonMismatch",
    "WalletUnavailable",
    // cross-check
    "DaemonDisagreement",
    "CrossCheckUnavailable",
    // deposit view
    "DepositBlockMismatch",
    "DepositViewMismatch",
    // the other retryable reasons
    "OutputLocked",
    "StorageError",
    "SigningFailed",
    "RandomnessUnavailable",
];

const MISMATCH_REASONS: [&str; 8] = [
    "NotPaidToAgreement",
    "WrongAmount",
    "AmbiguousOutputs",
    "Coinbase",
    "NonZeroUnlockTime",
    "OutputIndexOutOfRange",
    "RestoreHeightAboveDeposit",
    "DoubleSpendSeen",
];

const MISCONFIGURED_REASONS: [&str; 3] = ["WrongNetwork", "WrongChain", "UnsupportedHardFork"];

/// What a reason means for the person watching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Waiting,
    Shallow,
    CantCheck,
    Mismatch,
    Misconfigured,
    /// A red alert.
    Conflict,
    /// Any other refusal.
    Refused,
}

pub fn kind(reason: &str) -> Kind {
    if WAITING.contains(&reason) {
        Kind::Waiting
    } else if reason == "Shallow" {
        Kind::Shallow
    } else if CANT_CHECK_REASONS.contains(&reason) {
        Kind::CantCheck
    } else if MISMATCH_REASONS.contains(&reason) {
        Kind::Mismatch
    } else if MISCONFIGURED_REASONS.contains(&reason) {
        Kind::Misconfigured
    } else if matches!(reason, "Equivocation" | "CandidateLocked" | "SuspectReorg") {
        Kind::Conflict
    } else {
        Kind::Refused
    }
}

/// `"c of K confirmations"` from an observer's `Shallow` detail, which the
/// observer writes exactly so (`service.rs`); `None` for anything else.
pub fn shallow_counts(detail: &str) -> Option<(u64, u64)> {
    let (c, rest) = detail.split_once(" of ")?;
    let k = rest.strip_suffix(" confirmations")?;
    let digits = |s: &str| !s.is_empty() && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(c) || !digits(k) {
        return None;
    }
    Some((c.parse().ok()?, k.parse().ok()?))
}

/// The words for one observer's reply, and a red alert when the reply
/// needs one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Words {
    pub friendly: String,
    pub alert: Option<Alert>,
}

fn plain(s: impl Into<String>) -> Words {
    Words { friendly: s.into(), alert: None }
}

/// Words for `reply` (as the coordinator writes replies: "signed",
/// "retryable Shallow", "rejected WrongAmount", "unreachable ..."), from
/// `observer`. `detail` is the observer's own detail, when known; for
/// `Shallow` without one, the pilot's own count (`confirmations` of `k`) is
/// used.
pub fn reply_words(observer: &str, reply: &str, detail: Option<&str>, confirmations: u64, k: u32) -> Words {
    if reply == "signed" {
        return plain("signed");
    }
    if reply.starts_with("signed,") {
        return Words {
            friendly: "its signature does not verify".into(),
            alert: Some(Alert::error(format!("{observer} returned a signature that does not verify; it was not counted"))),
        };
    }
    if reply.starts_with("unreachable") {
        return plain(UNREACHABLE);
    }
    let Some((status, reason)) = reply.split_once(' ') else {
        return plain("gave an unexpected reply (retrying)");
    };
    if status != "retryable" && status != "rejected" {
        return plain("gave an unexpected reply (retrying)");
    }
    match kind(reason) {
        Kind::Waiting => plain(WAITING_MINED),
        Kind::Shallow => {
            let (c, k) = detail.and_then(shallow_counts).unwrap_or((confirmations, u64::from(k)));
            plain(format!("{c} of {k} confirmations"))
        }
        Kind::CantCheck => plain(CANT_CHECK),
        Kind::Mismatch => plain(MISMATCH),
        Kind::Misconfigured => plain(MISCONFIGURED),
        Kind::Conflict => conflict(observer, reason),
        Kind::Refused => match reason {
            "NoCandidate" => plain("doesn't have the payment yet (retrying)"),
            "AgreementClosed" => plain("closed this agreement"),
            "UnknownAgreement" => plain("doesn't know this agreement"),
            "StatementMismatch" => Words {
                friendly: "computed a different statement".into(),
                alert: Some(Alert::error(format!(
                    "{observer} computed a different statement than the coordinator (StatementMismatch); an operator must look"
                ))),
            },
            other => plain(format!("refused ({other})")),
        },
    }
}

fn conflict(observer: &str, reason: &str) -> Words {
    let (friendly, alert) = match reason {
        "Equivocation" => (
            "refused: it already signed a different statement",
            format!("{observer} reports Equivocation: it already signed a different statement for this agreement or output"),
        ),
        "CandidateLocked" => (
            "refused: its payment is already decided",
            format!("{observer} reports CandidateLocked: it already decided on another payment for this agreement"),
        ),
        _ => (
            "suspects a reorg (needs an operator)",
            format!("{observer} marks this agreement SUSPECT_REORG: the block it signed is no longer on its chain"),
        ),
    };
    Words { friendly: friendly.into(), alert: Some(Alert::error(alert)) }
}

/// The red alert for an observer's SUSPECT_REORG mark (from its health or
/// its view of the agreement).
pub fn suspect_alert(observer: &str) -> Alert {
    conflict(observer, "SuspectReorg").alert.expect("SuspectReorg has an alert")
}

/// Words for an observer's health ("ok", "retryable StaleTip",
/// "rejected WrongNetwork", "unreachable", "starting", "stopped").
pub fn health_words(health: &str) -> String {
    match health {
        "ok" => "ok".into(),
        "stopped" => "not running".into(),
        "starting" => "starting".into(),
        h if h.starts_with("unreachable") => "not answering".into(),
        h => match h.split_once(' ') {
            Some(("retryable" | "rejected", reason)) => match kind(reason) {
                Kind::Misconfigured => MISCONFIGURED.into(),
                Kind::Refused => format!("refused ({reason})"),
                _ => CANT_CHECK.into(),
            },
            _ => "gave an unexpected reply".into(),
        },
    }
}

// ----- LEZ -------------------------------------------------------------------

pub const NOT_PUBLISHED: &str = "not published yet";
pub const NOT_CONSUMED: &str = "not consumed yet";
/// The agreement side (`create-agreement`) before anything is sent; `LEZ`
/// 7.5 words only publish and consume.
pub const NOT_CREATED: &str = "not created on LEZ yet";
/// "accepted by LEZ" is only ever said with this qualifier (`APP` 1, 7).
pub const ACCEPTED: &str = "accepted by LEZ (one sequencer on this computer)";
pub const ALREADY_ACCEPTED: &str = "already accepted by LEZ (one sequencer on this computer)";
pub const BLOCKED: &str = "blocked by the operator after review; will not be consumed";
/// The create order's step 2 failure (`APP` section 4).
pub const ADDRESS_NOT_WITHHELD_BY_COORDINATOR: &str = "the coordinator did not withhold the address";

/// Which LEZ step a text is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LezSide {
    /// `xmr-lez-admin create-agreement`.
    Agreement,
    Publish,
    Consume,
}

/// The table "Friendly wording for LEZ refusals" (`APP` section 4), every
/// row but "any other", which is the code name itself.
pub const LEZ_REFUSALS: [(&str, &str); 12] = [
    ("SetNotAllowed", "this observer set is not allowed for the app on LEZ"),
    ("Paused", "paused on LEZ"),
    ("NotConfigured", "the consumer is not configured on LEZ"),
    ("NoAgreement", "LEZ has no consumer agreement for this payment"),
    ("AgreementMismatch", "the statement differs from the consumer agreement"),
    ("AlreadyPublished", "another statement was published for this agreement; the evidence is kept"),
    ("OutputAlreadyAttested", "this Monero output was already attested for another agreement"),
    ("AlreadyConsumed", "another statement was consumed for this agreement"),
    ("Expired", "expired on LEZ"),
    ("PayerUnderfunded", "the relayer's account cannot pay the fee"),
    ("AgreementBlocked", BLOCKED),
    ("AddressNotWithheld", "this coordinator handed out the address before LEZ"),
];

/// A code name as the tools print it: 1 to 40 ASCII letters and digits,
/// starting with a capital (`BadPackage`, `SetNotAllowed`). Anything else
/// is not shown.
pub fn is_code_name(s: &str) -> bool {
    (1..=40).contains(&s.len()) && s.starts_with(|c: char| c.is_ascii_uppercase()) && s.chars().all(|c| c.is_ascii_alphanumeric())
}

/// A statement field as the relayer names it for `AgreementMismatch`
/// (`field`): 1 to 40 lowercase ASCII letters, digits and underscores.
pub fn is_field_name(s: &str) -> bool {
    (1..=40).contains(&s.len()) && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// The plain words for a refusal, from the table; `None` for "any other"
/// (shown as its code name). `field` fills `AgreementMismatch`'s
/// "<field>" when it is a field name.
pub fn lez_refusal_plain(code_name: &str, field: Option<&str>) -> Option<String> {
    let (_, words) = LEZ_REFUSALS.iter().find(|(c, _)| *c == code_name)?;
    Some(match (code_name, field.filter(|f| is_field_name(f))) {
        ("AgreementMismatch", Some(f)) => format!("{words}: {f}"),
        _ => words.to_string(),
    })
}

/// A refusal in plain words with its code name: "paused on LEZ (Paused)";
/// "any other" is the code name alone; a value that is not a code name is
/// never echoed.
pub fn lez_refusal_words(code_name: Option<&str>, field: Option<&str>) -> String {
    match code_name.filter(|c| is_code_name(c)) {
        Some(c) => match lez_refusal_plain(c, field) {
            Some(w) => format!("{w} ({c})"),
            None => c.to_string(),
        },
        None => "an unnamed refusal".into(),
    }
}

/// The codes after which another request cannot help (`APP` section 4,
/// "Publish and consume": `can_send` false). `blocked` is a stage, also
/// permanent.
pub const LEZ_PERMANENT: [&str; 9] = [
    "AlreadyPublished",
    "OutputAlreadyAttested",
    "AlreadyConsumed",
    "NoAgreement",
    "AgreementMismatch",
    "ActionMismatch",
    "Expired",
    "BadPackage",
    "BelowThreshold",
];

/// Whether another request may help after an exit-2 refusal with this code
/// name (`can_send`): false for the permanent codes, true for the rest
/// (`Paused`, `SetNotAllowed`, `NotConfigured`, `PayerUnderfunded`,
/// `GasAboveCeiling`, other simulation codes).
pub fn lez_refusal_can_send(code_name: &str) -> bool {
    !LEZ_PERMANENT.contains(&code_name)
}

fn in_block(text: &str, block: Option<u64>) -> String {
    match block {
        Some(b) => format!("{text}, block {b}"),
        None => text.to_string(),
    }
}

/// The pilot's copy of `LEZ` 7.5's "Shown as", filled in with the block
/// and the code name.
pub fn lez_shown_as(side: LezSide, stage: LezStage, block: Option<u64>, code_name: Option<&str>, field: Option<&str>) -> String {
    let block_n = |s: &str| match block {
        Some(b) => s.replace("block N", &format!("block {b}")),
        None => s.replace("in block N", "in a block"),
    };
    match stage {
        LezStage::NotSubmitted => match side {
            LezSide::Agreement => NOT_CREATED.into(),
            LezSide::Publish => NOT_PUBLISHED.into(),
            LezSide::Consume => NOT_CONSUMED.into(),
        },
        LezStage::RefusedLocally => format!("refused before sending: {}", lez_refusal_words(code_name, field)),
        LezStage::Blocked => BLOCKED.into(),
        LezStage::RefusedInSimulation => format!("LEZ would refuse: {}", lez_refusal_words(code_name, field)),
        LezStage::Submitted => "sent, not confirmed".into(),
        LezStage::Included => block_n("in block N, checking"),
        LezStage::Reverted => {
            let base = block_n("LEZ refused it in block N; fee paid");
            match code_name.filter(|c| is_code_name(c)) {
                Some(_) => format!("{base}; probably {}", lez_refusal_words(code_name, field)),
                None => base,
            }
        }
        LezStage::Dropped => "not picked up; will retry".into(),
        LezStage::Published | LezStage::Consumed | LezStage::Applied => in_block(ACCEPTED, block),
        LezStage::AlreadyPublished | LezStage::AlreadyConsumed | LezStage::AlreadyApplied => ALREADY_ACCEPTED.into(),
        LezStage::Transitional => "blocks are landing; reading again".into(),
        LezStage::LezError => "LEZ answered something impossible".into(),
        LezStage::Unknown => "sequencer: unknown".into(),
        LezStage::Error => "error".into(),
    }
}

/// `shown_as` for one line a tool printed (or one step of `status`):
/// reads only `stage`, `block`, `code_name` and `field`, never the tool's
/// `shown_as`, `detail` or `evidence`. A stage the table lacks is `error`.
pub fn lez_shown_as_from_tool(side: LezSide, tool: &Value) -> (LezStage, String) {
    let stage = tool["stage"].as_str().and_then(LezStage::parse).unwrap_or(LezStage::Error);
    let block = tool["block"].as_str().and_then(xmr_pilot_json::strict_json::dec_u64);
    let text = lez_shown_as(side, stage, block, tool["code_name"].as_str(), tool["field"].as_str());
    (stage, text)
}

/// The words, and the red alert if any, for a `create-agreement` that
/// exits 2 (`APP` section 4, the create order, step 3).
pub fn create_refusal(code_name: &str) -> Words {
    let red = |friendly: &str, alert: String| Words { friendly: friendly.into(), alert: Some(Alert::error(alert)) };
    match code_name {
        "AddressNotWithheld" => red(
            "this coordinator handed out the address before LEZ; the app will not use this agreement",
            "the coordinator handed out the address before LEZ (AddressNotWithheld): it ran without lez_agreement_required".into(),
        ),
        "NotConfigured" | "SetNotAllowed" => plain(format!("LEZ is not set up for this observer set ({code_name})")),
        "AgreementBootstrapped" | "CandidateExists" | "AgreementExists" => red(
            "refused by LEZ in a way the create order rules out",
            format!("create-agreement refused {code_name}, which the create order makes impossible; an operator must look"),
        ),
        c => plain(format!("refused by LEZ: {}", lez_refusal_words(Some(c), None))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(reply: &str) -> String {
        reply_words("observer-1", reply, None, 3, 10).friendly
    }

    #[test]
    fn every_reason_of_the_observer_spec() {
        for r in ["TxNotFound", "TxInPool"] {
            assert_eq!(words(&format!("retryable {r}")), WAITING_MINED);
        }
        for r in [
            "DaemonUnreachable", "DaemonError", "DaemonUntrusted", "DaemonNotSynced", "StaleTip", "DaemonBehind", "WalletSyncing",
            "WalletDaemonMismatch", "WalletUnavailable", "DaemonDisagreement", "CrossCheckUnavailable", "DepositBlockMismatch",
            "DepositViewMismatch", "OutputLocked", "StorageError", "SigningFailed", "RandomnessUnavailable",
        ] {
            assert_eq!(words(&format!("retryable {r}")), CANT_CHECK, "{r}");
        }
        for r in [
            "NotPaidToAgreement", "WrongAmount", "AmbiguousOutputs", "Coinbase", "NonZeroUnlockTime", "OutputIndexOutOfRange",
            "RestoreHeightAboveDeposit", "DoubleSpendSeen",
        ] {
            let w = reply_words("observer-1", &format!("rejected {r}"), None, 3, 10);
            assert_eq!((w.friendly.as_str(), w.alert), (MISMATCH, None), "{r}");
        }
        for r in ["WrongNetwork", "WrongChain", "UnsupportedHardFork"] {
            assert_eq!(words(&format!("rejected {r}")), MISCONFIGURED, "{r}");
            assert_eq!(health_words(&format!("rejected {r}")), MISCONFIGURED, "{r}");
        }
        for r in ["Equivocation", "CandidateLocked", "SuspectReorg"] {
            let w = reply_words("observer-4", &format!("rejected {r}"), None, 3, 10);
            let alert = w.alert.expect("a red alert");
            assert_eq!(alert.level, crate::protocol::Level::Error, "{r}");
            assert!(alert.text.starts_with("observer-4 "), "{}", alert.text);
        }
        assert!(reply_words("observer-2", "rejected StatementMismatch", None, 3, 10).alert.is_some());
        assert_eq!(words("rejected NoCandidate"), "doesn't have the payment yet (retrying)");
        assert_eq!(words("rejected TooManyAgreements"), "refused (TooManyAgreements)");
        assert_eq!(words("rejected UnknownAgreement"), "doesn't know this agreement");
    }

    #[test]
    fn shallow_uses_the_observers_count() {
        let w = reply_words("observer-1", "retryable Shallow", Some("7 of 10 confirmations"), 3, 10);
        assert_eq!(w.friendly, "7 of 10 confirmations");
        // Without the observer's detail, the pilot's own count.
        assert_eq!(words("retryable Shallow"), "3 of 10 confirmations");
        // A detail of another shape is not trusted.
        assert_eq!(reply_words("observer-1", "retryable Shallow", Some("the tip moved back below K while checking"), 4, 10).friendly, "4 of 10 confirmations");
        assert_eq!(shallow_counts("12 of 10 confirmations"), Some((12, 10)));
        assert_eq!(shallow_counts("-1 of 10 confirmations"), None);
        assert_eq!(shallow_counts("1 of 10 confirmation"), None);
    }

    #[test]
    fn the_lez_refusal_table_is_complete() {
        // Every row of APP section 4's table, word for word.
        let table = [
            ("SetNotAllowed", "this observer set is not allowed for the app on LEZ"),
            ("Paused", "paused on LEZ"),
            ("NotConfigured", "the consumer is not configured on LEZ"),
            ("NoAgreement", "LEZ has no consumer agreement for this payment"),
            ("AgreementMismatch", "the statement differs from the consumer agreement: amount_atomic"),
            ("AlreadyPublished", "another statement was published for this agreement; the evidence is kept"),
            ("OutputAlreadyAttested", "this Monero output was already attested for another agreement"),
            ("AlreadyConsumed", "another statement was consumed for this agreement"),
            ("Expired", "expired on LEZ"),
            ("PayerUnderfunded", "the relayer's account cannot pay the fee"),
            ("AgreementBlocked", "blocked by the operator after review; will not be consumed"),
            ("AddressNotWithheld", "this coordinator handed out the address before LEZ"),
        ];
        assert_eq!(table.len(), LEZ_REFUSALS.len());
        for (code, words) in table {
            assert_eq!(lez_refusal_plain(code, Some("amount_atomic")).as_deref(), Some(words), "{code}");
            assert_eq!(lez_refusal_words(Some(code), Some("amount_atomic")), format!("{words} ({code})"));
        }
        // "any other": the code name.
        for code in ["BadPackage", "BelowThreshold", "GasAboveCeiling", "ActionMismatch", "InitIncomplete"] {
            assert_eq!(lez_refusal_plain(code, None), None);
            assert_eq!(lez_refusal_words(Some(code), None), code);
        }
        // A field that is not a field name is dropped; no code name, no echo.
        assert_eq!(lez_refusal_plain("AgreementMismatch", Some("/Users/x")).unwrap(), "the statement differs from the consumer agreement");
        assert_eq!(lez_refusal_words(Some("bad text /Users/x"), None), "an unnamed refusal");
        assert_eq!(lez_refusal_words(None, None), "an unnamed refusal");
        // can_send after exit 2.
        for c in LEZ_PERMANENT {
            assert!(!lez_refusal_can_send(c), "{c}");
        }
        for c in ["Paused", "SetNotAllowed", "NotConfigured", "PayerUnderfunded", "GasAboveCeiling", "BadSender"] {
            assert!(lez_refusal_can_send(c), "{c}");
        }
    }

    #[test]
    fn every_stage_of_lez_7_5_has_its_text() {
        use LezSide::*;
        use LezStage::*;
        let t = |side, stage, block, code: Option<&str>| lez_shown_as(side, stage, block, code, None);
        assert_eq!(t(Publish, NotSubmitted, None, None), "not published yet");
        assert_eq!(t(Consume, NotSubmitted, None, None), "not consumed yet");
        assert_eq!(t(Agreement, NotSubmitted, None, None), NOT_CREATED);
        assert_eq!(t(Publish, RefusedLocally, None, Some("SetNotAllowed")), "refused before sending: this observer set is not allowed for the app on LEZ (SetNotAllowed)");
        assert_eq!(t(Publish, RefusedLocally, None, Some("BadPackage")), "refused before sending: BadPackage");
        assert_eq!(t(Consume, Blocked, None, Some("AgreementBlocked")), "blocked by the operator after review; will not be consumed");
        assert_eq!(t(Consume, RefusedInSimulation, None, Some("Paused")), "LEZ would refuse: paused on LEZ (Paused)");
        assert_eq!(t(Publish, Submitted, None, None), "sent, not confirmed");
        assert_eq!(t(Publish, Included, Some(61), None), "in block 61, checking");
        assert_eq!(t(Publish, Included, None, None), "in a block, checking");
        assert_eq!(t(Publish, Reverted, Some(62), None), "LEZ refused it in block 62; fee paid");
        assert_eq!(t(Publish, Reverted, Some(62), Some("Expired")), "LEZ refused it in block 62; fee paid; probably expired on LEZ (Expired)");
        assert_eq!(t(Publish, Dropped, None, None), "not picked up; will retry");
        assert_eq!(t(Publish, Published, Some(61), None), "accepted by LEZ (one sequencer on this computer), block 61");
        assert_eq!(t(Consume, Consumed, Some(67), None), "accepted by LEZ (one sequencer on this computer), block 67");
        assert_eq!(t(Agreement, Applied, Some(57), None), "accepted by LEZ (one sequencer on this computer), block 57");
        for s in [AlreadyPublished, AlreadyConsumed, AlreadyApplied] {
            assert_eq!(t(Publish, s, Some(1), None), "already accepted by LEZ (one sequencer on this computer)");
        }
        assert_eq!(t(Publish, Transitional, None, None), "blocks are landing; reading again");
        assert_eq!(t(Publish, LezError, None, None), "LEZ answered something impossible");
        assert_eq!(t(Publish, Unknown, None, None), "sequencer: unknown");
        assert_eq!(t(Publish, Error, None, None), "error");
        // Every stage has a non-empty text on every side, and success is
        // only a readback.
        for s in LezStage::ALL {
            for side in [Agreement, Publish, Consume] {
                assert!(!lez_shown_as(side, s, Some(3), Some("Paused"), None).is_empty());
            }
            assert_eq!(s.is_success(), lez_shown_as(Publish, s, None, None, None).contains("accepted by LEZ"), "{s:?}");
        }
    }

    /// No tool text: the relayer's own `shown_as`, `detail` and `evidence`
    /// (which hold paths) never reach the words.
    #[test]
    fn tool_text_is_never_copied() {
        let tool: Value = serde_json::from_str(
            r#"{"code":53,"code_name":"SetNotAllowed","command":"publish","deployment":"relayer-smoke",
                "detail":"APP is absent at /Users/someone/alpha/run/lez/dev for 4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge",
                "evidence":"/Users/someone/data/dev/lez/dev/evidence/conflict-ab.json","op":"Publish","sequencer":"ok",
                "shown_as":"refused before sending: SetNotAllowed (as the tool says it)","stage":"refused_locally"}"#,
        )
        .unwrap();
        let (stage, text) = lez_shown_as_from_tool(LezSide::Publish, &tool);
        assert_eq!(stage, LezStage::RefusedLocally);
        assert_eq!(text, "refused before sending: this observer set is not allowed for the app on LEZ (SetNotAllowed)");
        for bad in ["APP is absent", "/Users/", "someone", "4AdUnd", "evidence", "as the tool says"] {
            assert!(!text.contains(bad), "{bad} in {text}");
        }
        // A code name or field that is really free text is not echoed.
        let odd = serde_json::json!({"stage": "refused_in_simulation", "code_name": "Paused at /Users/someone", "field": "x y"});
        assert_eq!(lez_shown_as_from_tool(LezSide::Consume, &odd).1, "LEZ would refuse: an unnamed refusal");
        let mism = serde_json::json!({"stage": "refused_locally", "code_name": "AgreementMismatch", "field": "amount_atomic", "detail": "/tmp/x"});
        assert_eq!(
            lez_shown_as_from_tool(LezSide::Consume, &mism).1,
            "refused before sending: the statement differs from the consumer agreement: amount_atomic (AgreementMismatch)"
        );
        let published = serde_json::json!({"stage": "published", "block": "61", "shown_as": "anything"});
        assert_eq!(lez_shown_as_from_tool(LezSide::Publish, &published), (LezStage::Published, format!("{ACCEPTED}, block 61")));
        let odd_stage = serde_json::json!({"stage": "/Users/someone"});
        assert_eq!(lez_shown_as_from_tool(LezSide::Publish, &odd_stage), (LezStage::Error, "error".into()));
    }

    #[test]
    fn create_agreement_refusals() {
        let w = create_refusal("AddressNotWithheld");
        assert_eq!(w.friendly, "this coordinator handed out the address before LEZ; the app will not use this agreement");
        assert_eq!(w.alert.expect("red").level, crate::protocol::Level::Error);
        for c in ["NotConfigured", "SetNotAllowed"] {
            let w = create_refusal(c);
            assert!(w.friendly.starts_with("LEZ is not set up for this observer set"), "{}", w.friendly);
            assert!(w.alert.is_none());
        }
        for c in ["AgreementBootstrapped", "CandidateExists", "AgreementExists"] {
            assert_eq!(create_refusal(c).alert.expect("red").level, crate::protocol::Level::Error, "{c}");
        }
        assert_eq!(create_refusal("Expired").friendly, "refused by LEZ: expired on LEZ (Expired)");
        assert_eq!(create_refusal("AmountAboveCap").friendly, "refused by LEZ: AmountAboveCap");
        assert_eq!(create_refusal("x y").friendly, "refused by LEZ: an unnamed refusal");
    }

    #[test]
    fn other_replies() {
        assert_eq!(words("signed"), "signed");
        let bad = reply_words("observer-3", "signed, but the signature does not verify", None, 0, 10);
        assert!(bad.alert.expect("alert").text.contains("observer-3"));
        assert_eq!(words("unreachable connection refused"), UNREACHABLE);
        assert_eq!(words("unexpected reply"), "gave an unexpected reply (retrying)");
        assert_eq!(words("approved Something"), "gave an unexpected reply (retrying)");
        assert_eq!(health_words("ok"), "ok");
        assert_eq!(health_words("retryable StaleTip"), CANT_CHECK);
        assert_eq!(health_words("retryable CrossCheckUnavailable"), CANT_CHECK);
        assert_eq!(health_words("unreachable"), "not answering");
        assert_eq!(health_words("stopped"), "not running");
        assert!(suspect_alert("observer-5").text.contains("SUSPECT_REORG"));
    }
}
