//! R7's search (design 7.3): find the `Publish` whose statement hashes to
//! `VP.statement_hash` inside a transaction's Borsh bytes (from
//! `getTransaction`, or each transaction of `getBlock`), by trying every
//! offset. The hash rules out a false match, so no parser for LEZ's
//! transaction layout is needed.

use crate::wire::{AttestMsg, WireApproval};

/// The statement and approvals of a `Publish` found in `bytes`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoundPublish {
    pub offset: usize,
    pub statement: Vec<u8>,
    pub approvals: Vec<WireApproval>,
}

fn u32_at(bytes: &[u8], at: usize) -> Option<usize> {
    let b = bytes.get(at..at.checked_add(4)?)?;
    usize::try_from(u32::from_le_bytes([b[0], b[1], b[2], b[3]])).ok()
}

/// The length of a Borsh `AttestMsg::Publish` starting at `at`, if the
/// bytes there have its shape (variant 1, a `Vec<u8>`, then a `Vec` of
/// `{String, [u8; 64]}`), within the message limit.
fn publish_len(bytes: &[u8], at: usize) -> Option<usize> {
    const MAX: usize = crate::wire::limits::MAX_MESSAGE_BYTES;
    if *bytes.get(at)? != AttestMsg::PUBLISH {
        return None;
    }
    let mut p = at.checked_add(1)?;
    let statement_len = u32_at(bytes, p)?;
    if statement_len > MAX {
        return None;
    }
    p = p.checked_add(4)?.checked_add(statement_len)?;
    let count = u32_at(bytes, p)?;
    if count > MAX / 68 {
        return None;
    }
    p = p.checked_add(4)?;
    for _ in 0..count {
        let id_len = u32_at(bytes, p)?;
        if id_len > MAX {
            return None;
        }
        p = p.checked_add(4)?.checked_add(id_len)?.checked_add(64)?;
    }
    let len = p.checked_sub(at)?;
    (p <= bytes.len() && len <= MAX).then_some(len)
}

/// Every offset where a `Publish` decodes strictly and its statement hashes
/// to `statement_hash`; the first is returned.
pub fn find_publish(bytes: &[u8], statement_hash: &[u8; 32]) -> Option<FoundPublish> {
    (0..bytes.len()).find_map(|at| {
        let len = publish_len(bytes, at)?;
        let slice = bytes.get(at..at + len)?;
        match AttestMsg::decode(slice).ok()? {
            AttestMsg::Publish { statement, approvals }
                if xmr_attest_protocol::statement_hash(&statement) == *statement_hash =>
            {
                Some(FoundPublish { offset: at, statement, approvals })
            }
            _ => None,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn publish(fill: u8, approvals: usize) -> (Vec<u8>, [u8; 32], AttestMsg) {
        let statement = vec![fill; 264];
        let hash = xmr_attest_protocol::statement_hash(&statement);
        let approvals =
            (0..approvals).map(|i| WireApproval { observer_id: format!("observer-{i}"), signature: [i as u8; 64] }).collect();
        let msg = AttestMsg::Publish { statement, approvals };
        (msg.encode(), hash, msg)
    }

    #[test]
    fn finds_the_embedded_publish_among_random_bytes_and_a_decoy() {
        let mut seed = 0x9e3779b97f4a7c15u64;
        let mut rand = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed & 0xff) as u8
        };
        let (decoy, _, _) = publish(0xd0, 3);
        let (real, hash, msg) = publish(0x5e, 3);
        for round in 0..20 {
            let mut bytes: Vec<u8> = (0..(200 + round * 37)).map(|_| rand()).collect();
            bytes.extend_from_slice(&(decoy.len() as u32).to_le_bytes());
            bytes.extend_from_slice(&decoy);
            let at_real = bytes.len() + 4;
            bytes.extend_from_slice(&(real.len() as u32).to_le_bytes());
            bytes.extend_from_slice(&real);
            bytes.extend((0..100).map(|_| rand()));
            let found = find_publish(&bytes, &hash).unwrap();
            assert_eq!(found.offset, at_real);
            assert_eq!(AttestMsg::Publish { statement: found.statement, approvals: found.approvals }, msg);
        }
        // Not there: none. Truncated: none.
        assert_eq!(find_publish(&decoy, &hash), None);
        assert_eq!(find_publish(&real[..real.len() - 1], &hash), None);
        assert_eq!(find_publish(&[], &hash), None);
    }
}
