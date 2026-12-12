//! R5 (design 7.3, 7.4): check each approval alone (its observer is in the
//! registry P will use, its signature verifies over the statement hash),
//! sort the valid ones by `observer_id` bytes, keep the first t, and run
//! `verify_approvals` on that selection, which must return t. Fewer than t
//! valid: `BelowThreshold`. Invalid envelopes are listed in the output and
//! never submitted (`docs/02` 8.2: "submit exactly three valid approvals").
//!
//! A second valid envelope for an observer already seen is listed as
//! `DuplicateObserver` and not used (P would refuse the pair, A7).

use serde_json::{json, Value};
use xmr_attest_protocol::{bip340, verify_approvals, Approval, Registry};
use xmr_lez_client::wire::{limits, ExitCode, WireApproval};

use crate::package::Envelope;

/// An envelope R5 did not use, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invalid {
    /// Its position in the package's `approvals`.
    pub index: usize,
    pub observer_id: String,
    /// `UnknownObserver`, `BadSignature` or `DuplicateObserver`.
    pub reason: &'static str,
}

/// R5's result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selection {
    pub threshold: u8,
    /// The t approvals to submit, ascending `observer_id` (7.4).
    pub selected: Vec<WireApproval>,
    /// Valid approvals beyond the first t.
    pub unused: Vec<String>,
    pub invalid: Vec<Invalid>,
    /// `Ok` when `selected` holds exactly t approvals that `verify_approvals`
    /// accepts; otherwise the refusal (`BelowThreshold`, …).
    pub verdict: Result<(), ExitCode>,
}

impl Selection {
    pub fn to_json(&self) -> Value {
        json!({
            "threshold": self.threshold,
            "submitted": self.selected.iter().map(|a| a.observer_id.clone()).collect::<Vec<_>>(),
            "unused": self.unused,
            "invalid": self.invalid.iter().map(|i| json!({"index": i.index, "observer_id": i.observer_id, "reason": i.reason}))
                .collect::<Vec<_>>(),
        })
    }
}

/// R5 against `registry` (from `APP`, never a local file) over `hash`.
pub fn select(registry: &Registry, hash: &[u8; 32], envelopes: &[Envelope]) -> Selection {
    let threshold = registry.threshold();
    let mut valid: Vec<WireApproval> = Vec::new();
    let mut invalid = Vec::new();
    for (index, e) in envelopes.iter().enumerate() {
        let reason = match registry.public_key_of(&e.observer_id) {
            None => Some("UnknownObserver"),
            Some(key) if !bip340::verify(key, hash, &e.signature) => Some("BadSignature"),
            Some(_) if valid.iter().any(|v| v.observer_id == e.observer_id) => Some("DuplicateObserver"),
            Some(_) => None,
        };
        match reason {
            Some(reason) => invalid.push(Invalid { index, observer_id: e.observer_id.clone(), reason }),
            None => valid.push(WireApproval { observer_id: e.observer_id.clone(), signature: e.signature }),
        }
    }
    valid.sort_by(|a, b| a.observer_id.as_bytes().cmp(b.observer_id.as_bytes()));
    let t = usize::from(threshold);
    let unused = valid.iter().skip(t).map(|a| a.observer_id.clone()).collect();
    let selected: Vec<WireApproval> = valid.into_iter().take(t).collect();
    let verdict = if t > limits::MAX_APPROVALS {
        // Unreachable for a registered set (ThresholdAboveCap, 4.4).
        Err(ExitCode::ApprovalCapExceeded)
    } else if selected.len() < t {
        Err(ExitCode::BelowThreshold)
    } else {
        let approvals: Vec<Approval<'_>> = selected.iter().map(WireApproval::as_approval).collect();
        match verify_approvals(registry, hash, &approvals) {
            Ok(n) if n == threshold => Ok(()),
            Ok(_) => Err(ExitCode::BelowThreshold),
            Err(e) => Err(ExitCode::from(e)),
        }
    };
    Selection { threshold, selected, unused, invalid, verdict }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{self, envelope, registry, HASH_INPUT};

    fn ids(s: &Selection) -> Vec<&str> {
        s.selected.iter().map(|a| a.observer_id.as_str()).collect()
    }

    #[test]
    fn five_approvals_reduced_to_three_in_observer_id_order() {
        let reg = registry(3, 5);
        let hash = xmr_attest_protocol::statement_hash(HASH_INPUT);
        // Package order 5, 3, 1, 4, 2: the selection is 1, 2, 3.
        let envs: Vec<Envelope> = [5, 3, 1, 4, 2].iter().map(|i| envelope(*i, &hash, &reg)).collect();
        let s = select(&reg, &hash, &envs);
        assert_eq!(s.verdict, Ok(()));
        assert_eq!(ids(&s), ["observer-1", "observer-2", "observer-3"]);
        assert_eq!(s.unused, ["observer-4", "observer-5"]);
        assert!(s.invalid.is_empty());
        // The selection passes verify_approvals with exactly t.
        let a: Vec<Approval<'_>> = s.selected.iter().map(WireApproval::as_approval).collect();
        assert_eq!(verify_approvals(&reg, &hash, &a), Ok(3));
    }

    #[test]
    fn an_invalid_fourth_envelope_is_skipped_and_listed() {
        let reg = registry(3, 5);
        let hash = xmr_attest_protocol::statement_hash(HASH_INPUT);
        let mut envs: Vec<Envelope> = (1..=4).map(|i| envelope(i, &hash, &reg)).collect();
        envs[3].signature[10] ^= 1;
        let s = select(&reg, &hash, &envs);
        assert_eq!(s.verdict, Ok(()));
        assert_eq!(ids(&s), ["observer-1", "observer-2", "observer-3"]);
        assert_eq!(s.invalid, [Invalid { index: 3, observer_id: "observer-4".into(), reason: "BadSignature" }]);
        // An invalid envelope that sorts first does not take a slot.
        let mut envs: Vec<Envelope> = (1..=4).map(|i| envelope(i, &hash, &reg)).collect();
        envs[0].signature[0] ^= 0x80;
        let s = select(&reg, &hash, &envs);
        assert_eq!(ids(&s), ["observer-2", "observer-3", "observer-4"]);
        assert_eq!(s.invalid[0].observer_id, "observer-1");
    }

    #[test]
    fn unknown_duplicate_and_below_threshold() {
        let reg = registry(3, 5);
        let hash = xmr_attest_protocol::statement_hash(HASH_INPUT);
        let mut stranger = envelope(1, &hash, &reg);
        stranger.observer_id = "observer-9".into();
        let envs = vec![envelope(1, &hash, &reg), envelope(1, &hash, &testkit::registry(3, 5)), stranger, envelope(2, &hash, &reg)];
        let s = select(&reg, &hash, &envs);
        assert_eq!(s.verdict, Err(ExitCode::BelowThreshold));
        let reasons: Vec<&str> = s.invalid.iter().map(|i| i.reason).collect();
        assert_eq!(reasons, ["DuplicateObserver", "UnknownObserver"]);
        assert_eq!(ids(&s), ["observer-1", "observer-2"]);
        // A signature over another hash is BadSignature.
        let other = xmr_attest_protocol::statement_hash(b"other");
        let s = select(&reg, &hash, &(1..=3).map(|i| envelope(i, &other, &reg)).collect::<Vec<_>>());
        assert_eq!(s.verdict, Err(ExitCode::BelowThreshold));
        assert!(s.invalid.iter().all(|i| i.reason == "BadSignature"));
        assert_eq!(s.to_json()["invalid"][0]["reason"], "BadSignature");
    }
}
