//! BIP-340 Schnorr over secp256k1 (addendum section 2), via `k256`.
//!
//! The protocol signs and verifies exactly 32-byte messages (the statement
//! hash). [`verify_general`] accepts messages of any length and exists only so
//! test runners can check the official BIP-340 vectors; protocol code, the
//! LEZ programs included, uses [`verify`].

use k256::schnorr::{Signature, SigningKey, VerifyingKey};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignError {
    /// Zero, or not below the group order n.
    InvalidSecretKey,
    /// k256 could not produce a signature (derived nonce of zero or at least
    /// n, or s of zero; all negligible), or the signature failed the
    /// self-verification BIP-340 requires as its final signing step.
    SigningFailed,
}

/// True if `x` passes BIP-340 `lift_x`: x < p and x³ + 7 is a square mod p.
pub fn public_key_is_valid(x: &[u8; 32]) -> bool {
    VerifyingKey::from_bytes(x).is_ok()
}

fn verify_bytes(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    // k256 rejects r = 0 and s = 0 here. r = 0 cannot verify (no curve point
    // has x = 0), and s = 0 would need R = -e·P, which no one can arrange, so
    // the result matches BIP-340 for every reachable input.
    let Ok(sig) = Signature::try_from(&signature[..]) else {
        return false;
    };
    key.verify_raw(message, &sig).is_ok()
}

/// BIP-340 verification over a 32-byte message. Malformed keys and
/// signatures (r ≥ p, s ≥ n) verify as false.
pub fn verify(public_key: &[u8; 32], message: &[u8; 32], signature: &[u8; 64]) -> bool {
    verify_bytes(public_key, message, signature)
}

/// BIP-340 verification over a message of any length. For test runners only
/// (the official vectors include 0-, 1-, 17- and 100-byte messages); the
/// protocol never verifies anything but a 32-byte statement hash.
#[doc(hidden)]
pub fn verify_general(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    verify_bytes(public_key, message, signature)
}

/// The x-only public key of `secret_key`.
pub fn public_key(secret_key: &[u8; 32]) -> Result<[u8; 32], SignError> {
    let sk = SigningKey::from_bytes(secret_key).map_err(|_| SignError::InvalidSecretKey)?;
    Ok(sk.verifying_key().to_bytes().into())
}

/// BIP-340 signature over a 32-byte message with the given `aux_rand`.
/// Production callers pass fresh randomness; vectors pass a fixed value.
/// Runs BIP-340's final step, verifying the result, in every build (k256
/// does so only with debug assertions on).
pub fn sign(secret_key: &[u8; 32], message: &[u8; 32], aux_rand: &[u8; 32]) -> Result<[u8; 64], SignError> {
    let sk = SigningKey::from_bytes(secret_key).map_err(|_| SignError::InvalidSecretKey)?;
    let sig = sk.sign_raw(message, aux_rand).map_err(|_| SignError::SigningFailed)?;
    sk.verifying_key()
        .verify_raw(message, &sig)
        .map_err(|_| SignError::SigningFailed)?;
    Ok(sig.to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_and_reject() {
        let sk = [7u8; 32];
        let pk = public_key(&sk).unwrap();
        let msg = [9u8; 32];
        let sig = sign(&sk, &msg, &[0u8; 32]).unwrap();
        assert!(verify(&pk, &msg, &sig));
        let mut bad = sig;
        bad[63] ^= 1;
        assert!(!verify(&pk, &msg, &bad));
        assert!(!verify(&pk, &[8u8; 32], &sig));
        assert!(public_key_is_valid(&pk));
        // x = p is not a field element.
        let p = crate::hex::const32("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
        assert!(!public_key_is_valid(&p));
        assert_eq!(public_key(&[0u8; 32]), Err(SignError::InvalidSecretKey));
        // n itself is not a valid secret key.
        let n = crate::hex::const32("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
        assert_eq!(public_key(&n), Err(SignError::InvalidSecretKey));
    }
}
