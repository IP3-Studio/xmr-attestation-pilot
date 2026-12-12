//! Canonical statement v1 (addendum section 1) and its hash (section 1.3).

use alloc::string::String;
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

use crate::error::Error;
use crate::idstr::is_id_string;
use crate::network::{Network, MAINNET_GENESIS, STAGENET_GENESIS};
use crate::reader::Reader;

pub const STATEMENT_VERSION: u16 = 1;
pub const STATEMENT_DOMAIN: &[u8; 33] = b"LOGOS/XMR-PAYMENT-ATTESTATION/V1\0";
pub const APP_ID_MAX_LEN: usize = 128;
pub const CONFIRMATIONS_MAX: u32 = 1000;
/// Fixed bytes in a statement; the total length is this plus `app_id`'s length.
pub const STATEMENT_FIXED_LEN: usize = 237;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    pub agreement_id: [u8; 32],
    pub app_id: String,
    pub xmr_network: Network,
    pub xmr_chain_id: [u8; 32],
    pub recipient_commitment: [u8; 32],
    pub amount_atomic: u64,
    pub txid: [u8; 32],
    /// The output's 0-based position in the transaction's `vout` list.
    pub output_index: u32,
    pub deposit_height: u64,
    pub deposit_block_hash: [u8; 32],
    pub confirmations_required: u32,
    pub unlock_time_required: u64,
    pub observer_set_id: [u8; 32],
    pub not_after_lez_height: u64,
}

/// Statement fields before typing: `version` and `xmr_network` as raw codes,
/// so input that the typed [`Statement`] cannot represent can still be
/// checked in the addendum's field order (section 1.3). The JSON layer hands
/// its parsed values to this.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawStatement {
    pub version: u16,
    pub agreement_id: [u8; 32],
    pub app_id: String,
    pub xmr_network: u8,
    pub xmr_chain_id: [u8; 32],
    pub recipient_commitment: [u8; 32],
    pub amount_atomic: u64,
    pub txid: [u8; 32],
    pub output_index: u32,
    pub deposit_height: u64,
    pub deposit_block_hash: [u8; 32],
    pub confirmations_required: u32,
    pub unlock_time_required: u64,
    pub observer_set_id: [u8; 32],
    pub not_after_lez_height: u64,
}

impl RawStatement {
    /// Check every field in table order and return the typed statement, or
    /// the first failing rule's error (the decoder's error for that field).
    pub fn into_statement(self) -> Result<Statement, Error> {
        if self.version != STATEMENT_VERSION {
            return Err(Error::BadVersion);
        }
        check_app_id_len(self.app_id.len())?;
        check_app_id_chars(self.app_id.as_bytes())?;
        let xmr_network = Network::from_code(self.xmr_network).ok_or(Error::UnknownNetwork)?;
        check_amount(self.amount_atomic)?;
        check_deposit_height(self.deposit_height)?;
        check_confirmations(self.confirmations_required)?;
        check_unlock_time(self.unlock_time_required)?;
        Ok(Statement {
            agreement_id: self.agreement_id,
            app_id: self.app_id,
            xmr_network,
            xmr_chain_id: self.xmr_chain_id,
            recipient_commitment: self.recipient_commitment,
            amount_atomic: self.amount_atomic,
            txid: self.txid,
            output_index: self.output_index,
            deposit_height: self.deposit_height,
            deposit_block_hash: self.deposit_block_hash,
            confirmations_required: self.confirmations_required,
            unlock_time_required: self.unlock_time_required,
            observer_set_id: self.observer_set_id,
            not_after_lez_height: self.not_after_lez_height,
        })
    }
}

/// Which deployment rules apply after decoding (addendum section 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    /// Every alpha deployment on stagenet.
    StageA,
    /// Regtest test runs only.
    Development,
}

/// `SHA256(STATEMENT_DOMAIN || bytes)`. Hashes the bytes as given; callers that
/// accept outside input decode them first.
pub fn statement_hash(statement_bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(STATEMENT_DOMAIN);
    h.update(statement_bytes);
    h.finalize().into()
}

/// The statement's `app_id` rules (addendum section 1.3) for a bare `app_id`,
/// in the decoder's order: length 1 to 128 bytes (`BadAppIdLength`), then the
/// ID-string characters (`BadAppIdChars`). Admin instructions that carry an
/// `app_id` without a statement apply exactly these rules.
pub fn check_app_id(bytes: &[u8]) -> Result<(), Error> {
    check_app_id_len(bytes.len())?;
    check_app_id_chars(bytes)
}

fn check_app_id_len(len: usize) -> Result<(), Error> {
    if (1..=APP_ID_MAX_LEN).contains(&len) {
        Ok(())
    } else {
        Err(Error::BadAppIdLength)
    }
}

fn check_app_id_chars(bytes: &[u8]) -> Result<(), Error> {
    if is_id_string(bytes) {
        Ok(())
    } else {
        Err(Error::BadAppIdChars)
    }
}

fn check_amount(v: u64) -> Result<(), Error> {
    if v >= 1 {
        Ok(())
    } else {
        Err(Error::ZeroAmount)
    }
}

fn check_deposit_height(v: u64) -> Result<(), Error> {
    if v >= 1 {
        Ok(())
    } else {
        Err(Error::ZeroDepositHeight)
    }
}

fn check_confirmations(v: u32) -> Result<(), Error> {
    if (1..=CONFIRMATIONS_MAX).contains(&v) {
        Ok(())
    } else {
        Err(Error::BadConfirmations)
    }
}

fn check_unlock_time(v: u64) -> Result<(), Error> {
    if v == 0 {
        Ok(())
    } else {
        Err(Error::NonZeroUnlockTime)
    }
}

impl Statement {
    /// The field rules, in the same order as the decoder applies them.
    pub fn validate(&self) -> Result<(), Error> {
        check_app_id_len(self.app_id.len())?;
        check_app_id_chars(self.app_id.as_bytes())?;
        check_amount(self.amount_atomic)?;
        check_deposit_height(self.deposit_height)?;
        check_confirmations(self.confirmations_required)?;
        check_unlock_time(self.unlock_time_required)
    }

    /// Canonical bytes. Refuses, with the decoder's error, any value the
    /// decoder would reject.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let mut out = Vec::with_capacity(STATEMENT_FIXED_LEN + self.app_id.len());
        out.extend_from_slice(&STATEMENT_VERSION.to_le_bytes());
        out.extend_from_slice(&self.agreement_id);
        out.extend_from_slice(&(self.app_id.len() as u16).to_le_bytes());
        out.extend_from_slice(self.app_id.as_bytes());
        out.push(self.xmr_network.code());
        out.extend_from_slice(&self.xmr_chain_id);
        out.extend_from_slice(&self.recipient_commitment);
        out.extend_from_slice(&self.amount_atomic.to_le_bytes());
        out.extend_from_slice(&self.txid);
        out.extend_from_slice(&self.output_index.to_le_bytes());
        out.extend_from_slice(&self.deposit_height.to_le_bytes());
        out.extend_from_slice(&self.deposit_block_hash);
        out.extend_from_slice(&self.confirmations_required.to_le_bytes());
        out.extend_from_slice(&self.unlock_time_required.to_le_bytes());
        out.extend_from_slice(&self.observer_set_id);
        out.extend_from_slice(&self.not_after_lez_height.to_le_bytes());
        debug_assert_eq!(out.len(), STATEMENT_FIXED_LEN + self.app_id.len());
        Ok(out)
    }

    /// Single-pass decode (addendum section 1.2): `Truncated` when bytes run
    /// out, each field's rule checked as it is read, `TrailingBytes` at the end.
    pub fn decode(bytes: &[u8]) -> Result<Statement, Error> {
        let mut r = Reader::new(bytes);
        if r.u16()? != STATEMENT_VERSION {
            return Err(Error::BadVersion);
        }
        let agreement_id = r.arr32()?;
        let app_id_len = r.u16()? as usize;
        check_app_id_len(app_id_len)?;
        let app_id_bytes = r.take(app_id_len)?;
        check_app_id_chars(app_id_bytes)?;
        let xmr_network = Network::from_code(r.u8()?).ok_or(Error::UnknownNetwork)?;
        let xmr_chain_id = r.arr32()?;
        let recipient_commitment = r.arr32()?;
        let amount_atomic = r.u64()?;
        check_amount(amount_atomic)?;
        let txid = r.arr32()?;
        let output_index = r.u32()?;
        let deposit_height = r.u64()?;
        check_deposit_height(deposit_height)?;
        let deposit_block_hash = r.arr32()?;
        let confirmations_required = r.u32()?;
        check_confirmations(confirmations_required)?;
        let unlock_time_required = r.u64()?;
        check_unlock_time(unlock_time_required)?;
        let observer_set_id = r.arr32()?;
        let not_after_lez_height = r.u64()?;
        r.finish()?;
        // The character check above guarantees ASCII, so this cannot fail.
        let app_id = String::from(core::str::from_utf8(app_id_bytes).map_err(|_| Error::BadAppIdChars)?);
        Ok(Statement {
            agreement_id,
            app_id,
            xmr_network,
            xmr_chain_id,
            recipient_commitment,
            amount_atomic,
            txid,
            output_index,
            deposit_height,
            deposit_block_hash,
            confirmations_required,
            unlock_time_required,
            observer_set_id,
            not_after_lez_height,
        })
    }

    /// Hash of the canonical encoding.
    pub fn hash(&self) -> Result<[u8; 32], Error> {
        Ok(statement_hash(&self.encode()?))
    }

    /// Deployment rules applied after decoding (addendum section 3): the
    /// network first, then the chain id, first failure reported.
    pub fn check_policy(&self, policy: Policy) -> Result<(), Error> {
        let (network, chain_id) = match policy {
            Policy::StageA => (Network::Stagenet, STAGENET_GENESIS),
            Policy::Development => (Network::Regtest, MAINNET_GENESIS),
        };
        if self.xmr_network != network {
            return Err(Error::PolicyNetwork);
        }
        if self.xmr_chain_id != chain_id {
            return Err(Error::PolicyChainId);
        }
        Ok(())
    }

    /// Whether publication and consumption are valid in a LEZ block of
    /// `lez_height` (addendum section 6: inclusive, compared directly).
    pub fn is_live_at(&self, lez_height: u64) -> bool {
        lez_height <= self.not_after_lez_height
    }

    /// Exclusive validity-window end for LEZ APIs that need one, or `None`
    /// (no end) when `not_after_lez_height` is `u64::MAX`. Never wraps.
    pub fn exclusive_window_end(&self) -> Option<u64> {
        self.not_after_lez_height.checked_add(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Statement {
        Statement {
            agreement_id: [0x11; 32],
            app_id: String::from("logos.xmr_attestation.pilot"),
            xmr_network: Network::Stagenet,
            xmr_chain_id: STAGENET_GENESIS,
            recipient_commitment: [0x22; 32],
            amount_atomic: 420_000_000_000,
            txid: [0x33; 32],
            output_index: 1,
            deposit_height: 2_267_600,
            deposit_block_hash: [0x44; 32],
            confirmations_required: 10,
            unlock_time_required: 0,
            observer_set_id: [0x55; 32],
            not_after_lez_height: 920_000,
        }
    }

    #[test]
    fn round_trip_and_length() {
        let s = sample();
        let bytes = s.encode().unwrap();
        assert_eq!(bytes.len(), STATEMENT_FIXED_LEN + s.app_id.len());
        assert_eq!(Statement::decode(&bytes).unwrap(), s);
        assert!(s.check_policy(Policy::StageA).is_ok());
        assert_eq!(s.check_policy(Policy::Development), Err(Error::PolicyNetwork));
    }

    #[test]
    fn single_pass_first_error_wins() {
        let bytes = sample().encode().unwrap();
        assert_eq!(Statement::decode(&[]), Err(Error::Truncated));
        let mut extra = bytes.clone();
        extra.push(0);
        assert_eq!(Statement::decode(&extra), Err(Error::TrailingBytes));
        // A bad version wins over trailing bytes.
        extra[0] = 2;
        assert_eq!(Statement::decode(&extra), Err(Error::BadVersion));
        for cut in 0..bytes.len() {
            assert_eq!(Statement::decode(&bytes[..cut]).unwrap_err(), Error::Truncated, "cut at {cut}");
        }
    }

    #[test]
    fn policies_and_expiry() {
        let mut s = sample();
        s.xmr_network = Network::Regtest;
        assert_eq!(s.check_policy(Policy::Development), Err(Error::PolicyChainId));
        s.xmr_chain_id = MAINNET_GENESIS;
        assert!(s.check_policy(Policy::Development).is_ok());
        // Wrong network and wrong chain: the network is reported.
        assert_eq!(s.check_policy(Policy::StageA), Err(Error::PolicyNetwork));

        s.not_after_lez_height = 0;
        assert!(s.is_live_at(0) && !s.is_live_at(1));
        assert_eq!(s.exclusive_window_end(), Some(1));
        s.not_after_lez_height = u64::MAX;
        assert!(s.is_live_at(u64::MAX - 1) && s.is_live_at(u64::MAX));
        assert_eq!(s.exclusive_window_end(), None);
    }

    #[test]
    fn raw_statement_field_order() {
        let ok = sample();
        let raw = |f: &dyn Fn(&mut RawStatement)| {
            let mut r = RawStatement {
                version: 1,
                agreement_id: ok.agreement_id,
                app_id: ok.app_id.clone(),
                xmr_network: 1,
                xmr_chain_id: ok.xmr_chain_id,
                recipient_commitment: ok.recipient_commitment,
                amount_atomic: ok.amount_atomic,
                txid: ok.txid,
                output_index: ok.output_index,
                deposit_height: ok.deposit_height,
                deposit_block_hash: ok.deposit_block_hash,
                confirmations_required: ok.confirmations_required,
                unlock_time_required: 0,
                observer_set_id: ok.observer_set_id,
                not_after_lez_height: ok.not_after_lez_height,
            };
            f(&mut r);
            r.into_statement()
        };
        assert_eq!(raw(&|_| {}).unwrap(), ok);
        assert_eq!(raw(&|r| { r.version = 2; r.amount_atomic = 0 }), Err(Error::BadVersion));
        assert_eq!(raw(&|r| { r.xmr_network = 4; r.app_id = String::from("A") }), Err(Error::BadAppIdChars));
        assert_eq!(raw(&|r| r.app_id = "é".repeat(100)), Err(Error::BadAppIdLength));
        assert_eq!(raw(&|r| r.app_id = String::from("é")), Err(Error::BadAppIdChars));
        assert_eq!(raw(&|r| r.app_id = String::from("abc\n")), Err(Error::BadAppIdChars));
        assert_eq!(raw(&|r| r.xmr_network = 4), Err(Error::UnknownNetwork));
    }

    #[test]
    fn check_app_id_rules_and_order() {
        assert_eq!(check_app_id(b"xmr-attestation-pilot-alpha"), Ok(()));
        assert_eq!(check_app_id(b"0"), Ok(()));
        assert_eq!(check_app_id(&[b'a'; 128]), Ok(()));
        // Length first: empty and 129 bytes, even when the characters are also bad.
        assert_eq!(check_app_id(b""), Err(Error::BadAppIdLength));
        assert_eq!(check_app_id(&[b'a'; 129]), Err(Error::BadAppIdLength));
        assert_eq!(check_app_id(&[b'A'; 129]), Err(Error::BadAppIdLength));
        // Then the characters.
        for bad in [&b"A"[..], b".a", b"-a", b"a b", b"a/b", b"a\x80", b"\x00", "é".as_bytes()] {
            assert_eq!(check_app_id(bad), Err(Error::BadAppIdChars), "{bad:?}");
        }
        assert_eq!(check_app_id(&[b'A'; 128]), Err(Error::BadAppIdChars));
    }

    #[test]
    fn check_app_id_agrees_with_the_decoder() {
        // Every app_id the decoder accepts passes check_app_id, and every
        // app_id it rejects for an app_id rule fails with the same error.
        let cases: [&[u8]; 8] = [b"logos.xmr_attestation.pilot", b"a", b"A", b"a b", b"", b"z9._-", "é".as_bytes(), &[b'b'; 129]];
        for case in cases {
            let mut s = sample();
            s.app_id = String::from("a");
            let mut bytes = s.encode().unwrap();
            // Replace the app_id field (u16 length at offset 34, bytes from 36).
            let tail = bytes.split_off(37);
            bytes.truncate(34);
            bytes.extend_from_slice(&(case.len() as u16).to_le_bytes());
            bytes.extend_from_slice(case);
            bytes.extend_from_slice(&tail);
            let decoded = Statement::decode(&bytes).map(|_| ());
            assert_eq!(check_app_id(case), decoded, "{case:?}");
        }
    }

    #[test]
    fn app_id_length_checked_before_truncation() {
        let mut bytes = sample().encode().unwrap();
        bytes[34] = 129;
        bytes[35] = 0;
        assert_eq!(Statement::decode(&bytes), Err(Error::BadAppIdLength));
        bytes[34] = 0xff;
        bytes[35] = 0xff;
        bytes.truncate(36);
        assert_eq!(Statement::decode(&bytes), Err(Error::BadAppIdLength));
    }
}
