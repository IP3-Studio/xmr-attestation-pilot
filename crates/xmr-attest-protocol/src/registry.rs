//! Observer-set registry and its identifier (addendum section 5).

use alloc::string::String;
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

use crate::bip340;
use crate::error::Error;
use crate::idstr::is_id_string;
use crate::reader::Reader;

pub const REGISTRY_VERSION: u16 = 1;
pub const SET_DOMAIN: &[u8; 26] = b"LOGOS/XMR-OBSERVER-SET/V1\0";
pub const MAX_OBSERVERS: usize = 16;
pub const OBSERVER_ID_MAX_LEN: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observer {
    pub observer_id: String,
    pub public_key: [u8; 32],
}

/// A validated registry. Observers are held in canonical (sorted) order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registry {
    threshold: u8,
    observers: Vec<Observer>,
    set_epoch: u64,
}

fn check_threshold_nonzero(t: u8) -> Result<(), Error> {
    if t >= 1 {
        Ok(())
    } else {
        Err(Error::BadThreshold)
    }
}

/// n in range, then t ≤ n and 2·t > n, so any two quorums share an observer
/// and conflicting threshold signatures always implicate a key.
fn check_count(t: u8, n: usize) -> Result<(), Error> {
    if !(1..=MAX_OBSERVERS).contains(&n) {
        return Err(Error::BadObserverCount);
    }
    let t = t as usize;
    if t > n || 2 * t <= n {
        return Err(Error::BadThreshold);
    }
    Ok(())
}

fn check_id_len(len: usize) -> Result<(), Error> {
    if (1..=OBSERVER_ID_MAX_LEN).contains(&len) {
        Ok(())
    } else {
        Err(Error::BadObserverIdLength)
    }
}

/// Per-record checks after the length, in the addendum's order.
fn check_record(id: &[u8], key: Option<&[u8; 32]>, seen: &[Observer]) -> Result<(), Error> {
    if !is_id_string(id) {
        return Err(Error::BadObserverIdChars);
    }
    if let Some(prev) = seen.last() {
        if id <= prev.observer_id.as_bytes() {
            return Err(Error::ObserverIdsNotStrictlyIncreasing);
        }
    }
    if let Some(key) = key {
        check_key(key, seen)?;
    }
    Ok(())
}

fn check_key(key: &[u8; 32], seen: &[Observer]) -> Result<(), Error> {
    if !bip340::public_key_is_valid(key) {
        return Err(Error::InvalidPublicKey);
    }
    if seen.iter().any(|o| &o.public_key == key) {
        return Err(Error::DuplicatePublicKey);
    }
    Ok(())
}

impl Registry {
    /// Build a registry from observers in any order. They are sorted by
    /// `observer_id` bytes, ties broken by public key bytes, so the result
    /// (and any error) does not depend on input order; then they are checked
    /// with the decoder's rules and order.
    pub fn new(threshold: u8, mut observers: Vec<Observer>, set_epoch: u64) -> Result<Registry, Error> {
        check_threshold_nonzero(threshold)?;
        check_count(threshold, observers.len())?;
        observers.sort_by(|a, b| {
            a.observer_id
                .as_bytes()
                .cmp(b.observer_id.as_bytes())
                .then_with(|| a.public_key.cmp(&b.public_key))
        });
        let mut checked: Vec<Observer> = Vec::with_capacity(observers.len());
        for o in observers {
            check_id_len(o.observer_id.len())?;
            check_record(o.observer_id.as_bytes(), Some(&o.public_key), &checked)?;
            checked.push(o);
        }
        Ok(Registry { threshold, observers: checked, set_epoch })
    }

    /// Single-pass decode with the same rules as the statement decoder.
    pub fn decode(bytes: &[u8]) -> Result<Registry, Error> {
        let mut r = Reader::new(bytes);
        if r.u16()? != REGISTRY_VERSION {
            return Err(Error::BadRegistryVersion);
        }
        let threshold = r.u8()?;
        check_threshold_nonzero(threshold)?;
        let count = r.u8()? as usize;
        check_count(threshold, count)?;
        let mut observers: Vec<Observer> = Vec::with_capacity(count);
        for _ in 0..count {
            let id_len = r.u8()? as usize;
            check_id_len(id_len)?;
            let id = r.take(id_len)?;
            check_record(id, None, &observers)?;
            let public_key = r.arr32()?;
            check_key(&public_key, &observers)?;
            let observer_id = String::from(core::str::from_utf8(id).map_err(|_| Error::BadObserverIdChars)?);
            observers.push(Observer { observer_id, public_key });
        }
        let set_epoch = r.u64()?;
        r.finish()?;
        Ok(Registry { threshold, observers, set_epoch })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&REGISTRY_VERSION.to_le_bytes());
        out.push(self.threshold);
        out.push(self.observers.len() as u8);
        for o in &self.observers {
            out.push(o.observer_id.len() as u8);
            out.extend_from_slice(o.observer_id.as_bytes());
            out.extend_from_slice(&o.public_key);
        }
        out.extend_from_slice(&self.set_epoch.to_le_bytes());
        out
    }

    /// `SHA256(SET_DOMAIN || registry_bytes)`.
    pub fn observer_set_id(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(SET_DOMAIN);
        h.update(self.encode());
        h.finalize().into()
    }

    pub fn threshold(&self) -> u8 {
        self.threshold
    }

    pub fn observers(&self) -> &[Observer] {
        &self.observers
    }

    pub fn set_epoch(&self) -> u64 {
        self.set_epoch
    }

    pub fn public_key_of(&self, observer_id: &str) -> Option<&[u8; 32]> {
        self.observers
            .iter()
            .find(|o| o.observer_id == observer_id)
            .map(|o| &o.public_key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(i: u8) -> [u8; 32] {
        bip340::public_key(&[i; 32]).unwrap()
    }

    fn obs(id: &str, i: u8) -> Observer {
        Observer { observer_id: String::from(id), public_key: key(i) }
    }

    #[test]
    fn sorts_and_round_trips() {
        let r = Registry::new(3, alloc::vec![obs("observer-5", 5), obs("observer-1", 1), obs("observer-3", 3), obs("observer-2", 2), obs("observer-4", 4)], 0).unwrap();
        assert_eq!(r.observers()[0].observer_id, "observer-1");
        let bytes = r.encode();
        assert_eq!(Registry::decode(&bytes).unwrap(), r);
        assert_eq!(Registry::decode(&bytes).unwrap().observer_set_id(), r.observer_set_id());
    }

    #[test]
    fn rejections() {
        assert_eq!(Registry::new(0, alloc::vec![obs("a", 1)], 0), Err(Error::BadThreshold));
        assert_eq!(Registry::new(2, alloc::vec![obs("a", 1)], 0), Err(Error::BadThreshold));
        assert_eq!(Registry::new(1, alloc::vec![], 0), Err(Error::BadObserverCount));
        // 2·t > n: 1-of-2 and 2-of-4 allow two disjoint quorums.
        assert_eq!(Registry::new(1, alloc::vec![obs("a", 1), obs("b", 2)], 0), Err(Error::BadThreshold));
        let four = || alloc::vec![obs("a", 1), obs("b", 2), obs("c", 3), obs("d", 4)];
        assert_eq!(Registry::new(2, four(), 0), Err(Error::BadThreshold));
        assert!(Registry::new(3, four(), 0).is_ok());
        assert_eq!(Registry::new(2, alloc::vec![obs("a", 1), obs("a", 2)], 0), Err(Error::ObserverIdsNotStrictlyIncreasing));
        assert_eq!(Registry::new(2, alloc::vec![obs("a", 1), obs("b", 1)], 0), Err(Error::DuplicatePublicKey));
        assert_eq!(Registry::new(1, alloc::vec![obs("A", 1)], 0), Err(Error::BadObserverIdChars));
        assert_eq!(Registry::new(1, alloc::vec![obs("abc\n", 1)], 0), Err(Error::BadObserverIdChars));
        // A proper prefix sorts first.
        let r = Registry::new(2, alloc::vec![obs("ab", 1), obs("a", 2)], 0).unwrap();
        assert_eq!(r.observers()[0].observer_id, "a");
    }

    #[test]
    fn duplicate_ids_report_the_same_error_in_any_order() {
        let invalid = Observer { observer_id: String::from("a"), public_key: [0u8; 32] };
        let one = alloc::vec![obs("a", 1), invalid.clone()];
        let two = alloc::vec![invalid, obs("a", 1)];
        assert_eq!(Registry::new(2, one, 0), Registry::new(2, two, 0));
    }
}
