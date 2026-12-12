//! Threshold counting of observer approvals (addendum section 5.3, following
//! `docs/02` section 8.2). Every supplied approval must be valid; the count
//! must reach the registry's threshold.

use crate::bip340;
use crate::registry::Registry;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approval<'a> {
    pub observer_id: &'a str,
    pub signature: [u8; 64],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalError {
    /// More approvals than registered observers.
    TooManyApprovals,
    /// An approval names an observer the registry does not contain.
    UnknownObserver,
    /// The same observer appears twice.
    DuplicateObserver,
    /// A signature does not verify under the named observer's key.
    BadSignature,
    /// Fewer valid approvals than the threshold.
    BelowThreshold,
}

impl ApprovalError {
    pub const fn name(self) -> &'static str {
        match self {
            ApprovalError::TooManyApprovals => "TooManyApprovals",
            ApprovalError::UnknownObserver => "UnknownObserver",
            ApprovalError::DuplicateObserver => "DuplicateObserver",
            ApprovalError::BadSignature => "BadSignature",
            ApprovalError::BelowThreshold => "BelowThreshold",
        }
    }
}

/// Check every approval against `registry` over `statement_hash` and return
/// the number of valid distinct approvals. Registry keys are unique (the
/// registry rejects duplicates), so distinct observers are distinct keys.
pub fn verify_approvals(
    registry: &Registry,
    statement_hash: &[u8; 32],
    approvals: &[Approval<'_>],
) -> Result<u8, ApprovalError> {
    if approvals.len() > registry.observers().len() {
        return Err(ApprovalError::TooManyApprovals);
    }
    for (i, a) in approvals.iter().enumerate() {
        let key = registry.public_key_of(a.observer_id).ok_or(ApprovalError::UnknownObserver)?;
        if approvals[..i].iter().any(|b| b.observer_id == a.observer_id) {
            return Err(ApprovalError::DuplicateObserver);
        }
        if !bip340::verify(key, statement_hash, &a.signature) {
            return Err(ApprovalError::BadSignature);
        }
    }
    let count = approvals.len() as u8;
    if count < registry.threshold() {
        return Err(ApprovalError::BelowThreshold);
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::Observer;
    use alloc::format;
    use alloc::string::String;
    use alloc::vec::Vec;

    fn setup() -> (Registry, Vec<[u8; 32]>) {
        let secrets: Vec<[u8; 32]> = (1..=5u8).map(|i| [i; 32]).collect();
        let observers = secrets
            .iter()
            .enumerate()
            .map(|(i, s)| Observer { observer_id: format!("observer-{}", i + 1), public_key: bip340::public_key(s).unwrap() })
            .collect();
        (Registry::new(3, observers, 0).unwrap(), secrets)
    }

    #[test]
    fn threshold_and_rejections() {
        let (reg, secrets) = setup();
        let h = [0xab; 32];
        let ids: Vec<String> = (1..=5).map(|i| format!("observer-{i}")).collect();
        let sig = |i: usize| bip340::sign(&secrets[i], &h, &[0u8; 32]).unwrap();
        let a = |i: usize| Approval { observer_id: &ids[i], signature: sig(i) };

        assert_eq!(verify_approvals(&reg, &h, &[a(0), a(2), a(4)]), Ok(3));
        assert_eq!(verify_approvals(&reg, &h, &[a(0), a(1)]), Err(ApprovalError::BelowThreshold));
        assert_eq!(verify_approvals(&reg, &h, &[a(0), a(1), a(1)]), Err(ApprovalError::DuplicateObserver));
        let wrong = Approval { observer_id: &ids[1], signature: sig(0) };
        assert_eq!(verify_approvals(&reg, &h, &[a(0), wrong, a(2)]), Err(ApprovalError::BadSignature));
        let unknown = Approval { observer_id: "observer-9", signature: sig(0) };
        assert_eq!(verify_approvals(&reg, &h, &[a(0), unknown, a(2)]), Err(ApprovalError::UnknownObserver));
        assert_eq!(verify_approvals(&reg, &h, &[a(0), a(1), a(2), a(3), a(4), a(0)]), Err(ApprovalError::TooManyApprovals));
    }
}
