//! Fresh per-agreement Monero wallets (spec section 2) and the view-key check
//! (section 4.2 step 3).
//!
//! Monero derives a deterministic wallet's view secret from its spend secret
//! as `a = Keccak256(b) mod l`; public keys are `b·G` and `a·G`. The test
//! `scripts/check_key_derivation.py` checks this module against the official
//! `monero-wallet-rpc`.

use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;
use sha3::{Digest, Keccak256};
use xmr_attest_protocol::{Address, Network};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyError {
    /// The operating system's random source failed.
    Rng,
    /// Not a canonical (fully reduced) scalar.
    NonCanonical,
    /// The scalar is zero.
    Zero,
}

/// A fresh agreement wallet. The secrets are wiped from memory on drop.
pub struct AgreementKeys {
    pub spend_secret: Zeroizing<[u8; 32]>,
    pub view_secret: Zeroizing<[u8; 32]>,
    pub address: Address,
}

fn canonical_nonzero(secret: &[u8; 32]) -> Result<Scalar, KeyError> {
    let s: Option<Scalar> = Scalar::from_canonical_bytes(*secret).into();
    let s = s.ok_or(KeyError::NonCanonical)?;
    if s == Scalar::ZERO {
        return Err(KeyError::Zero);
    }
    Ok(s)
}

/// Monero's deterministic view secret: `Keccak256(spend_secret) mod l`.
pub fn view_secret_from_spend(spend_secret: &[u8; 32]) -> [u8; 32] {
    let h: [u8; 32] = Keccak256::digest(spend_secret).into();
    Scalar::from_bytes_mod_order(h).to_bytes()
}

/// `secret·G`, compressed. The secret must be a canonical non-zero scalar.
pub fn public_key(secret: &[u8; 32]) -> Result<[u8; 32], KeyError> {
    let s = canonical_nonzero(secret)?;
    Ok(EdwardsPoint::mul_base(&s).compress().to_bytes())
}

/// Keys and address for a given spend secret (deterministic).
pub fn keys_from_spend(network: Network, spend_secret: [u8; 32]) -> Result<AgreementKeys, KeyError> {
    let spend_public_key = public_key(&spend_secret)?;
    let view_secret = view_secret_from_spend(&spend_secret);
    let view_public_key = public_key(&view_secret)?;
    Ok(AgreementKeys {
        spend_secret: Zeroizing::new(spend_secret),
        view_secret: Zeroizing::new(view_secret),
        address: Address { network, spend_public_key, view_public_key },
    })
}

/// A fresh wallet with a uniformly random spend secret.
pub fn new_agreement_keys(network: Network) -> Result<AgreementKeys, KeyError> {
    let mut wide = Zeroizing::new([0u8; 64]);
    getrandom::getrandom(&mut wide[..]).map_err(|_| KeyError::Rng)?;
    let spend = Scalar::from_bytes_mod_order_wide(&wide);
    keys_from_spend(network, spend.to_bytes())
}

/// True if `view_secret` is a canonical non-zero scalar `a` and `a·G` is the
/// address's view public key. `monero-wallet-rpc` accepts a mismatched view
/// key silently and then scans for the wrong outputs, so observers check this
/// before creating a wallet.
pub fn view_key_matches(address: &Address, view_secret: &[u8; 32]) -> bool {
    matches!(public_key(view_secret), Ok(a) if a == address.view_public_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_and_self_consistent() {
        let k = keys_from_spend(Network::Stagenet, Scalar::from(7u64).to_bytes()).unwrap();
        assert!(view_key_matches(&k.address, &k.view_secret));
        let again = keys_from_spend(Network::Stagenet, Scalar::from(7u64).to_bytes()).unwrap();
        assert_eq!(k.address, again.address);
        let parsed = Address::parse(&k.address.to_base58(), Network::Stagenet).unwrap();
        assert_eq!(parsed, k.address);
    }

    #[test]
    fn rejects_bad_view_keys() {
        let k = new_agreement_keys(Network::Stagenet).unwrap();
        let mut wrong = *k.view_secret;
        wrong[0] ^= 1;
        assert!(!view_key_matches(&k.address, &wrong));
        assert!(!view_key_matches(&k.address, &[0u8; 32]));
        assert_eq!(public_key(&[0u8; 32]), Err(KeyError::Zero));
        // 2^256 - 1 is far above the group order l, so it is not canonical,
        // and neither is a canonical key with l added (same scalar mod l).
        assert_eq!(public_key(&[0xff; 32]), Err(KeyError::NonCanonical));
        assert!(!view_key_matches(&k.address, &[0xff; 32]));
        assert!(view_key_matches(&k.address, &k.view_secret));
    }
}
