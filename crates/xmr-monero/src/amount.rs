//! The observer's own reading of a payment's amount (design 7.1 D25,
//! `spec/OBSERVER-v1-alpha.md` section 4.4 step 12).
//!
//! `monero-wallet-rpc` takes each transaction's id from the block and its
//! content from a pruned blob that it never hashes (v0.18.5.5
//! `wallet2.cpp:3571, 3063`; monerod sends no prunable hash,
//! `core_rpc_server.cpp:754`), so the amount the wallet reports comes only
//! from the node it scans. The observer therefore decodes the candidate
//! output's amount itself, from a second copy of the transaction, with the
//! agreement's view key `a`, as wallet2 does (`scan_output`, `decodeRct`):
//!
//! - the derivation `D = 8·a·R` (`generate_key_derivation`, `crypto.cpp:207`)
//!   for each transaction public key `R` in `extra` (tag 0x01) and the
//!   output's additional public key (tag 0x04), as wallet2 tries them;
//! - `s = Hs(D ‖ varint(i))` (`derivation_to_scalar`, `crypto.cpp:222`);
//! - the amount: `ecdhInfo[i].amount` (8 bytes) XOR the first 8 bytes of
//!   `Keccak256("amount" ‖ s)` (`ecdhDecode` v2, `rctOps.cpp:713`);
//! - the mask: `Hs("commitment_mask" ‖ s)` (`genCommitmentMask`,
//!   `rctOps.cpp:688`);
//! - `mask·G + amount·H` must equal the commitment `outPk[i]`
//!   (`decodeRctSimple`, `rctSigs.cpp:1638-1642`; H is `rctTypes.h:645`).
//!
//! The commitment check decides which `R` belongs to the output: a wrong
//! derivation gives a mask and an amount that do not open it. Only RingCT
//! types 4 to 6 (8-byte amounts; every transaction since hard fork 10) are
//! decoded; any other type is refused, not guessed.
//!
//! [`AmountReader`] reads a transaction's amount data from a daemon. It is
//! a separate `get_transactions` client because [`DaemonClient`]'s
//! `transaction` keeps only the deposit facts; it takes the same URL and
//! TLS settings and refuses what [`DaemonClient::with_tls`] refuses.

use std::time::Duration;

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};

use crate::daemon::{DaemonClient, DaemonError};
use crate::hex32;
use crate::tls::DaemonTls;

/// Monero's second Pedersen generator H (`rctTypes.h:645`).
pub const H: [u8; 32] = [
    0x8b, 0x65, 0x59, 0x70, 0x15, 0x37, 0x99, 0xaf, 0x2a, 0xea, 0xdc, 0x9f, 0xf1, 0xad, 0xd0, 0xea, 0x6c, 0x72, 0x51, 0xd5,
    0x41, 0x54, 0xcf, 0xa9, 0x2c, 0x17, 0x3a, 0x0d, 0xd3, 0x9c, 0x1f, 0x94,
];

/// A transaction's data for decoding its output amounts, from the
/// daemon's `as_json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxAmounts {
    /// `rct_signatures.type`.
    pub rct_type: u64,
    /// One-time output keys in `vout` order.
    pub output_keys: Vec<[u8; 32]>,
    /// Every transaction public key in `extra` (tag 0x01), in order.
    pub tx_public_keys: Vec<[u8; 32]>,
    /// The additional public keys in `extra` (tag 0x04), one per output,
    /// or none.
    pub additional_keys: Vec<[u8; 32]>,
    /// `rct_signatures.ecdhInfo[i].amount`, for types 4 to 6 only.
    pub encrypted_amounts: Vec<[u8; 8]>,
    /// `rct_signatures.outPk[i]`, for types 4 to 6 only.
    pub commitments: Vec<[u8; 32]>,
}

/// Why an output's amount could not be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmountError {
    /// A RingCT type without 8-byte amounts (only 4, 5 and 6 are decoded).
    UnsupportedType(u64),
    /// The transaction has no output with this index.
    NoSuchOutput,
    /// The view key is not a canonical scalar.
    BadViewKey,
    /// No transaction public key of the transaction, with this view key,
    /// gives an amount and a mask that open the output's commitment.
    NoOpening,
}

impl std::fmt::Display for AmountError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AmountError::UnsupportedType(t) => write!(f, "RingCT type {t} has no 8-byte amounts and is not decoded"),
            AmountError::NoSuchOutput => write!(f, "the transaction has no such output"),
            AmountError::BadViewKey => write!(f, "the view key is not a canonical scalar"),
            AmountError::NoOpening => write!(f, "no transaction public key opens the output's commitment with the agreement's view key"),
        }
    }
}

fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// `Hs(x) = Keccak256(x) mod l` (`hash_to_scalar`).
fn hash_to_scalar(parts: &[&[u8]]) -> Scalar {
    Scalar::from_bytes_mod_order(keccak(parts))
}

/// Monero's varint (`tools::write_varint`): 7 bits a byte, low bits first.
fn varint(mut n: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(10);
    while n >= 0x80 {
        out.push((n as u8 & 0x7f) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
    out
}

/// `generate_key_derivation`: `8·(a·R)`, or `None` if `R` is not a point.
fn key_derivation(a: &Scalar, tx_public_key: &[u8; 32]) -> Option<[u8; 32]> {
    let r = CompressedEdwardsY(*tx_public_key).decompress()?;
    Some((a * r).mul_by_cofactor().compress().to_bytes())
}

/// `derivation_to_scalar`: `Hs(D ‖ varint(i))`.
fn derivation_scalar(derivation: &[u8; 32], index: u64) -> Scalar {
    hash_to_scalar(&[derivation, &varint(index)])
}

/// The 8-byte pad of `ecdhHash`: `Keccak256("amount" ‖ s)`.
fn amount_pad(s: &Scalar) -> [u8; 8] {
    let h = keccak(&[b"amount", s.as_bytes()]);
    h[..8].try_into().expect("8 bytes")
}

/// `genCommitmentMask`: `Hs("commitment_mask" ‖ s)`.
fn commitment_mask(s: &Scalar) -> Scalar {
    hash_to_scalar(&[b"commitment_mask", s.as_bytes()])
}

fn h_point() -> EdwardsPoint {
    CompressedEdwardsY(H).decompress().expect("H is a point")
}

/// `mask·G + amount·H`, compressed.
fn commitment(mask: &Scalar, amount: u64) -> [u8; 32] {
    (EdwardsPoint::mul_base(mask) + h_point() * Scalar::from(amount)).compress().to_bytes()
}

/// The amount of output `index`, decoded with `view_secret` and checked
/// against the output's commitment.
pub fn decode_amount(view_secret: &[u8; 32], tx: &TxAmounts, index: usize) -> Result<u64, AmountError> {
    if !matches!(tx.rct_type, 4..=6) {
        return Err(AmountError::UnsupportedType(tx.rct_type));
    }
    let (Some(encrypted), Some(want)) = (tx.encrypted_amounts.get(index), tx.commitments.get(index)) else {
        return Err(AmountError::NoSuchOutput);
    };
    let a: Option<Scalar> = Scalar::from_canonical_bytes(*view_secret).into();
    let a = a.ok_or(AmountError::BadViewKey)?;
    for r in tx.tx_public_keys.iter().chain(tx.additional_keys.get(index)) {
        let Some(d) = key_derivation(&a, r) else { continue };
        let s = derivation_scalar(&d, index as u64);
        let pad = amount_pad(&s);
        let mut bytes = *encrypted;
        for (b, p) in bytes.iter_mut().zip(pad) {
            *b ^= p;
        }
        let amount = u64::from_le_bytes(bytes);
        if commitment(&commitment_mask(&s), amount) == *want {
            return Ok(amount);
        }
    }
    Err(AmountError::NoOpening)
}

/// The fields of `extra` the decoding needs: every transaction public key
/// (0x01) and the additional public keys (0x04). Parsing stops at padding
/// (0x00), an unknown tag or a truncated field, keeping what came before,
/// as wallet2's partial parse does.
fn parse_extra(extra: &[u8]) -> (Vec<[u8; 32]>, Vec<[u8; 32]>) {
    fn read_varint(b: &[u8], at: &mut usize) -> Option<u64> {
        let mut n: u64 = 0;
        for shift in (0..64).step_by(7) {
            let byte = *b.get(*at)?;
            *at += 1;
            n |= u64::from(byte & 0x7f).checked_shl(shift)?;
            if byte & 0x80 == 0 {
                return Some(n);
            }
        }
        None
    }
    fn key(b: &[u8], at: &mut usize) -> Option<[u8; 32]> {
        let k: [u8; 32] = b.get(*at..*at + 32)?.try_into().ok()?;
        *at += 32;
        Some(k)
    }
    let (mut keys, mut additional) = (Vec::new(), Vec::new());
    let mut at = 0;
    while let Some(&tag) = extra.get(at) {
        at += 1;
        match tag {
            0x01 => match key(extra, &mut at) {
                Some(k) => keys.push(k),
                None => break,
            },
            0x04 => {
                let Some(n) = read_varint(extra, &mut at) else { break };
                let mut found = Vec::new();
                for _ in 0..n {
                    match key(extra, &mut at) {
                        Some(k) => found.push(k),
                        None => break,
                    }
                }
                if found.len() as u64 != n {
                    break;
                }
                additional.extend(found);
            }
            // A nonce, a merge-mining tag or the minergate field: a varint
            // length and that many bytes.
            0x02 | 0x03 | 0xde => {
                let Some(n) = read_varint(extra, &mut at) else { break };
                match usize::try_from(n).ok().and_then(|n| at.checked_add(n)).filter(|end| *end <= extra.len()) {
                    Some(end) => at = end,
                    None => break,
                }
            }
            _ => break,
        }
    }
    (keys, additional)
}

impl TxAmounts {
    /// From a daemon's decoded transaction (`get_transactions` with
    /// `decode_as_json`, the parsed `as_json`).
    pub fn from_tx_json(body: &Value) -> Result<TxAmounts, String> {
        let rct = &body["rct_signatures"];
        let rct_type = rct["type"].as_u64().ok_or("rct_signatures.type")?;
        let output_keys = body["vout"]
            .as_array()
            .ok_or("vout")?
            .iter()
            .map(|o| {
                let t = &o["target"];
                t["tagged_key"]["key"].as_str().or_else(|| t["key"].as_str()).and_then(hex32).ok_or("vout[].target key")
            })
            .collect::<Result<Vec<_>, _>>()?;
        let extra = body["extra"]
            .as_array()
            .ok_or("extra")?
            .iter()
            .map(|b| b.as_u64().and_then(|b| u8::try_from(b).ok()).ok_or("extra[]"))
            .collect::<Result<Vec<u8>, _>>()?;
        let (tx_public_keys, additional_keys) = parse_extra(&extra);
        let (mut encrypted_amounts, mut commitments) = (Vec::new(), Vec::new());
        if matches!(rct_type, 4..=6) {
            for e in rct["ecdhInfo"].as_array().ok_or("rct_signatures.ecdhInfo")? {
                let b = e["amount"]
                    .as_str()
                    .and_then(|s| xmr_attest_protocol::hex::decode(s).ok())
                    .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
                    .ok_or("rct_signatures.ecdhInfo[].amount")?;
                encrypted_amounts.push(b);
            }
            for c in rct["outPk"].as_array().ok_or("rct_signatures.outPk")? {
                commitments.push(c.as_str().and_then(hex32).ok_or("rct_signatures.outPk[]")?);
            }
            if encrypted_amounts.len() != output_keys.len() || commitments.len() != output_keys.len() {
                return Err("rct_signatures: ecdhInfo or outPk does not match vout".into());
            }
        }
        Ok(TxAmounts { rct_type, output_keys, tx_public_keys, additional_keys, encrypted_amounts, commitments })
    }
}

/// Reads transactions' amount data from one daemon (`get_transactions`).
pub struct AmountReader {
    base: String,
    agent: ureq::Agent,
}

impl AmountReader {
    /// The daemon at `base` with `tls`, under [`DaemonClient::with_tls`]'s
    /// rules (checked by building one); like it, no connection is kept
    /// open between calls and no redirect is followed.
    pub fn new(base: &str, timeout: Duration, tls: Option<&DaemonTls>) -> Result<Self, String> {
        DaemonClient::with_tls(base, timeout, tls)?;
        let base = base.trim_end_matches('/').to_string();
        let mut builder = ureq::AgentBuilder::new()
            .timeout(timeout)
            .redirects(0)
            .max_idle_connections(0)
            .max_idle_connections_per_host(0);
        if let (true, Some(tls)) = (base.starts_with("https://"), tls) {
            builder = builder.tls_config(tls.client_config()?);
        }
        Ok(AmountReader { base, agent: builder.build() })
    }

    /// The transaction's amount data, or `None` if the daemon does not know
    /// it. A relayed (`untrusted`) reply or a status other than OK is an
    /// error, as for every [`DaemonClient`] call.
    pub fn tx_amounts(&self, txid: &[u8; 32]) -> Result<Option<TxAmounts>, DaemonError> {
        let id = xmr_attest_protocol::hex::encode(txid);
        let url = format!("{}/get_transactions", self.base);
        let r: Value = self
            .agent
            .post(&url)
            .send_json(json!({"txs_hashes": [id], "decode_as_json": true}))
            .map_err(|e| DaemonError::Unreachable(e.to_string()))?
            .into_json()
            .map_err(|e| DaemonError::Unreachable(e.to_string()))?;
        tx_amounts_from_reply(&r, &id)
    }
}

fn tx_amounts_from_reply(r: &Value, id: &str) -> Result<Option<TxAmounts>, DaemonError> {
    let malformed = |what: &str| DaemonError::Malformed(format!("get_transactions: {what}"));
    if r.get("untrusted").and_then(Value::as_bool) == Some(true) {
        return Err(DaemonError::Untrusted("get_transactions: reply relayed from a bootstrap daemon".into()));
    }
    match r.get("status").and_then(Value::as_str) {
        Some("OK") => {}
        Some(other) => return Err(DaemonError::Rpc(format!("get_transactions: status {other:?}"))),
        None => return Err(malformed("status")),
    }
    let Some(tx) = r["txs"].as_array().and_then(|a| a.first()) else {
        return Ok(None);
    };
    if tx["tx_hash"].as_str() != Some(id) {
        return Err(malformed("tx_hash"));
    }
    let as_json = tx["as_json"].as_str().filter(|s| !s.is_empty()).ok_or_else(|| malformed("as_json"))?;
    let body: Value = serde_json::from_str(as_json).map_err(|_| malformed("as_json body"))?;
    TxAmounts::from_tx_json(&body).map(Some).map_err(|e| malformed(&e))
}

/// The sender's side of an output's amount, for tests only (the observer
/// never encodes): what `genRctSimple` and `ecdhEncode` v2 put in a
/// transaction paying `amount` to the address with view public key
/// `view_public`, as output `index` of a transaction with secret key `r`.
pub mod testing {
    use super::*;

    /// `(R, ecdhInfo[index].amount, outPk[index])` for a payment of
    /// `amount` with transaction secret key `r`: the shared secret is
    /// `8·r·A`, which equals the receiver's `8·a·R`.
    pub fn encode_output(view_public: &[u8; 32], r: &Scalar, index: u64, amount: u64) -> ([u8; 32], [u8; 8], [u8; 32]) {
        let view = CompressedEdwardsY(*view_public).decompress().expect("a view public key");
        let tx_public_key = EdwardsPoint::mul_base(r).compress().to_bytes();
        let d = (r * view).mul_by_cofactor().compress().to_bytes();
        let s = derivation_scalar(&d, index);
        let mut encrypted = amount.to_le_bytes();
        for (b, p) in encrypted.iter_mut().zip(amount_pad(&s)) {
            *b ^= p;
        }
        (tx_public_key, encrypted, commitment(&commitment_mask(&s), amount))
    }
}

#[cfg(test)]
mod tests {
    use super::testing::encode_output;
    use super::*;
    use crate::keys::{keys_from_spend, public_key};
    use xmr_attest_protocol::hex;
    use xmr_attest_protocol::Network;

    fn h32(s: &str) -> [u8; 32] {
        hex32(s).unwrap()
    }

    #[test]
    fn h_is_monero_h() {
        // rctTypes.h:645, and how Monero made it: H = 8·toPoint(Keccak256(G)).
        let g = EdwardsPoint::mul_base(&Scalar::ONE).compress().to_bytes();
        let p = CompressedEdwardsY(keccak(&[&g])).decompress().expect("a point");
        assert_eq!(p.mul_by_cofactor().compress().to_bytes(), H);
        assert_eq!(hex::encode(&H), "8b655970153799af2aeadc9ff1add0ea6c7251d54154cfa92c173a0dd39c1f94");
    }

    #[test]
    fn varints() {
        assert_eq!(varint(0), [0]);
        assert_eq!(varint(1), [1]);
        assert_eq!(varint(127), [0x7f]);
        assert_eq!(varint(128), [0x80, 0x01]);
        assert_eq!(varint(300), [0xac, 0x02]);
        assert_eq!(varint(u64::MAX).len(), 10);
    }

    // Vectors from Monero v0.18.5.5 `tests/crypto/tests.txt` (sha256
    // 48e04476…8382b): `generate_key_derivation R a true D`,
    // `derive_public_key D i B true P` (P = Hs(D ‖ varint(i))·G + B, so it
    // checks the derivation scalar and the varint), `hash_to_scalar x s`.

    #[test]
    fn monero_key_derivation_vectors() {
        for (r, a, d) in [
            (
                "fdfd97d2ea9f1c25df773ff2c973d885653a3ee643157eb0ae2b6dd98f0b6984",
                "eb2bd1cf0c5e074f9dbf38ebbc99c316f54e21803048c687a3bb359f7a713b02",
                "4e0bd2c41325a1b89a9f7413d4d05e0a5a4936f241dccc3c7d0c539ffe00ef67",
            ),
            (
                "1ebf8c3c296bb91708b09d9a8e0639ccfd72556976419c7dc7e6dfd7599218b9",
                "e49f363fd5c8fc1f8645983647ca33d7ec9db2d255d94cd538a3cc83153c5f04",
                "72903ec8f9919dfcec6efb5535490527b573b3d77f9890386d373c02bf368934",
            ),
            (
                "3e3047a633b1f84250ae11b5c8e8825a3df4729f6cbe4713b887db62f268187d",
                "6df324e24178d91c640b75ab1c6905f8e6bb275bc2c2a5d9b9ecf446765a5a05",
                "9dcac9c9e87dd96a4115d84d587218d8bf165a0527153b1c306e562fe39a46ab",
            ),
        ] {
            let a: Scalar = Option::from(Scalar::from_canonical_bytes(h32(a))).unwrap();
            assert_eq!(key_derivation(&a, &h32(r)), Some(h32(d)));
        }
        // `false` in tests.txt: R is not a point.
        let a: Scalar =
            Option::from(Scalar::from_canonical_bytes(h32("869be2bc50c3f12a5c83f0d581e6d5585391daed3c651e81f69868d55e6d280d")))
                .unwrap();
        assert_eq!(key_derivation(&a, &h32("d875a37d7ffe687d74dcbcfb1d7b48812c49505e322a43568605b2219a8047b2")), None);
    }

    #[test]
    fn monero_derivation_scalar_vectors() {
        for (d, i, b, p) in [
            (
                "13bb0039172efee53059c7a973dc5f6f3c0a07611ebb0f5609cd833d5d25846c",
                1u64,
                "5ca5429e836cd4172b7427ca8dc639f39c299f1b8e0d00f9d3f9a5bb2e49251a",
                "52e0a76a5785d12737dba717fd6c90e0e7d7a1a6c758543758abe578793c7a52",
            ),
            (
                "b7884ba954056a2c33f2da970e4b14de9a9fee254d569e34c68c43a1835234c1",
                771,
                "fd90bc87b73dfcc94ddd5e1b5090ee6537b4ccbe1fade2b542d9073f980a1db4",
                "dc9700bfa55175403c5c2db22d2685252504e4379e4fc169fe52e1bb8b65e869",
            ),
            (
                "ca780b065e48091d910de90bcab2411db3d1a845e6d95cfd556af4138504c737",
                217407,
                "6d9dd2068b9d6d643b407e360dfc5eb7a1f628fe2de8112a9e5731e8b3680c39",
                "d48008aff5f27d8fcdc2a3bf814ed3505530f598075f3bf7e868fea696b109f6",
            ),
            (
                "fc9f87293569070b7e2e1be48e6ffcdfef370a728d4c01159b5b7b9783e0fa0f",
                1499890121,
                "2c887eb3a891f60d9382b9a368f7d8bbd91fc8742dfe1054d1999e9f928e399b",
                "678c62af985543c426e90db94de447219ac24d8f3f44652003fe2b70bef54092",
            ),
        ] {
            let base = CompressedEdwardsY(h32(b)).decompress().unwrap();
            let s = derivation_scalar(&h32(d), i);
            assert_eq!((EdwardsPoint::mul_base(&s) + base).compress().to_bytes(), h32(p), "index {i}");
        }
    }

    #[test]
    fn monero_hash_to_scalar_vectors() {
        for (x, s) in [
            ("59d28aeade98016722948bf596af0b7deb5dd641f1aa2a906bd4e1", "7d0b25809fc4032a81dd5b0f721a2b21f7f68157c834374f580876f5d91f7409"),
            ("60d9a4b96951481ab458", "b0955682b297dbcae4a5c1b6f21addb211d6180632b538472045b5d592c38109"),
        ] {
            assert_eq!(hash_to_scalar(&[&hex::decode(x).unwrap()]).to_bytes(), h32(s));
        }
    }

    /// A type-6 transaction with three outputs, output 1 paying `amount`
    /// to `keys` (transaction secret key 5), the others to someone else.
    fn tx_paying(view_public: &[u8; 32], amount: u64) -> TxAmounts {
        let r = Scalar::from(5u64);
        let other = public_key(&Scalar::from(99u64).to_bytes()).unwrap();
        let outs: Vec<_> = (0..3u64)
            .map(|i| encode_output(if i == 1 { view_public } else { &other }, &r, i, if i == 1 { amount } else { 42 + i }))
            .collect();
        TxAmounts {
            rct_type: 6,
            output_keys: vec![[1; 32], [2; 32], [3; 32]],
            tx_public_keys: vec![outs[0].0],
            additional_keys: Vec::new(),
            encrypted_amounts: outs.iter().map(|o| o.1).collect(),
            commitments: outs.iter().map(|o| o.2).collect(),
        }
    }

    #[test]
    fn decodes_and_opens_the_commitment() {
        let k = keys_from_spend(Network::Stagenet, Scalar::from(7u64).to_bytes()).unwrap();
        let tx = tx_paying(&k.address.view_public_key, 1_234_567_890_123);
        assert_eq!(decode_amount(&k.view_secret, &tx, 1), Ok(1_234_567_890_123));
        // Another address's output, and another view key: no opening.
        assert_eq!(decode_amount(&k.view_secret, &tx, 0), Err(AmountError::NoOpening));
        let other = keys_from_spend(Network::Stagenet, Scalar::from(8u64).to_bytes()).unwrap();
        assert_eq!(decode_amount(&other.view_secret, &tx, 1), Err(AmountError::NoOpening));
        assert_eq!(decode_amount(&k.view_secret, &tx, 3), Err(AmountError::NoSuchOutput));
        assert_eq!(decode_amount(&[0xff; 32], &tx, 1), Err(AmountError::BadViewKey));
    }

    #[test]
    fn a_changed_amount_or_commitment_does_not_open() {
        let k = keys_from_spend(Network::Stagenet, Scalar::from(7u64).to_bytes()).unwrap();
        let tx = tx_paying(&k.address.view_public_key, 1_000_000);
        let mut t = tx.clone();
        t.encrypted_amounts[1][0] ^= 1;
        assert_eq!(decode_amount(&k.view_secret, &t, 1), Err(AmountError::NoOpening));
        let mut t = tx.clone();
        t.commitments[1] = tx.commitments[0];
        assert_eq!(decode_amount(&k.view_secret, &t, 1), Err(AmountError::NoOpening));
        // QA1's attack: a node re-encrypts another amount and makes a
        // matching commitment. The decoder reads that node's amount, so the
        // observer must decode a copy from another node (step 12).
        let forged = tx_paying(&k.address.view_public_key, 1);
        assert_eq!(decode_amount(&k.view_secret, &forged, 1), Ok(1));
    }

    #[test]
    fn tries_every_public_key_and_the_additional_one() {
        let k = keys_from_spend(Network::Stagenet, Scalar::from(7u64).to_bytes()).unwrap();
        let mut tx = tx_paying(&k.address.view_public_key, 500);
        let real = tx.tx_public_keys[0];
        // An invalid key and an unrelated one before the real one.
        let unrelated = public_key(&Scalar::from(3u64).to_bytes()).unwrap();
        tx.tx_public_keys = vec![h32("d875a37d7ffe687d74dcbcfb1d7b48812c49505e322a43568605b2219a8047b2"), unrelated, real];
        assert_eq!(decode_amount(&k.view_secret, &tx, 1), Ok(500));
        // Additional keys: output 1 made with its own key r_1·G.
        let (r1, e1, c1) = encode_output(&k.address.view_public_key, &Scalar::from(11u64), 1, 777);
        tx.tx_public_keys = vec![unrelated];
        tx.additional_keys = vec![[0; 32], r1, [0; 32]];
        tx.encrypted_amounts[1] = e1;
        tx.commitments[1] = c1;
        assert_eq!(decode_amount(&k.view_secret, &tx, 1), Ok(777));
        tx.additional_keys.clear();
        assert_eq!(decode_amount(&k.view_secret, &tx, 1), Err(AmountError::NoOpening));
    }

    #[test]
    fn other_ringct_types_are_refused() {
        let k = keys_from_spend(Network::Stagenet, Scalar::from(7u64).to_bytes()).unwrap();
        let mut tx = tx_paying(&k.address.view_public_key, 500);
        for t in [0, 1, 2, 3, 7] {
            tx.rct_type = t;
            assert_eq!(decode_amount(&k.view_secret, &tx, 1), Err(AmountError::UnsupportedType(t)));
        }
    }

    #[test]
    fn extra_fields() {
        let (k1, k2, k3) = ([0x11u8; 32], [0x22u8; 32], [0x33u8; 32]);
        let mut e = vec![0x01];
        e.extend(k1);
        e.extend([0x02, 0x09, 0x01, 1, 2, 3, 4, 5, 6, 7, 8]);
        e.extend([0x04, 0x02]);
        e.extend(k2);
        e.extend(k3);
        e.push(0x01);
        e.extend(k3);
        assert_eq!(parse_extra(&e), (vec![k1, k3], vec![k2, k3]));
        // Padding, an unknown tag or a truncated field end the parse.
        let mut p = e.clone();
        p.splice(33..33, [0x00, 0x00]);
        assert_eq!(parse_extra(&p), (vec![k1], vec![]));
        let mut u = vec![0x01];
        u.extend(k1);
        u.extend([0x7f, 0x01]);
        u.extend(k2);
        assert_eq!(parse_extra(&u), (vec![k1], vec![]));
        assert_eq!(parse_extra(&e[..40]), (vec![k1], vec![]));
        assert_eq!(parse_extra(&[0x04, 0x02, 1, 2]), (vec![], vec![]));
        assert_eq!(parse_extra(&[0x02, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]), (vec![], vec![]));
        assert_eq!(parse_extra(&[]), (vec![], vec![]));
    }

    /// The deposit `db7c29d6…ee90` of the v0.18.5.5 regtest grounding
    /// (`spec/grounding/regtest-v0.18.5.5.json`), as monerod decodes it
    /// (`rctsig_prunable` left out); its output 1 pays 1234567890123.
    const REGTEST_TX: &str = r#"{"extra": [1, 185, 144, 180, 24, 236, 206, 139, 250, 90, 30, 116, 78, 216, 219, 164, 84, 106, 163, 78, 154, 10, 90, 5, 186, 213, 155, 231, 245, 2, 134, 4, 80, 2, 9, 1, 91, 255, 37, 94, 36, 165, 177, 173], "rct_signatures": {"ecdhInfo": [{"amount": "cd1ab300d2f95365"}, {"amount": "ada0dc6166ae9a9e"}], "outPk": ["31dc3ac5e7d44f35b6ffc07cef3e372a3229286e33cf788370a904d4f5c4a6e3", "a2195943bc319b0c143ba25fef2beefc5bdab66a95fe233f0676bde158034c4b"], "txnFee": 2599200000, "type": 6}, "unlock_time": 0, "version": 2, "vin": [{"key": {"amount": 0, "k_image": "ef6c67aa27d3844adcd61fee03f6f2ad70925e432618a439d8afa321f9cac6d2", "key_offsets": [5, 2, 3, 2, 3, 1, 2, 5, 1, 3, 1, 5, 2, 3, 1, 1]}}], "vout": [{"amount": 0, "target": {"tagged_key": {"key": "125221037d2601dc6a85e1a365f7abb014de5234aa1f233e006539da593037ad", "view_tag": "ae"}}}, {"amount": 0, "target": {"tagged_key": {"key": "773e5e75cfbb09ad133f224f8d57dff1a8c234630e09d51816fbd526598564cf", "view_tag": "56"}}}]}"#;

    #[test]
    fn reads_a_regtest_transaction() {
        let tx = TxAmounts::from_tx_json(&serde_json::from_str(REGTEST_TX).unwrap()).unwrap();
        assert_eq!(tx.rct_type, 6);
        assert_eq!(tx.output_keys[1], h32("773e5e75cfbb09ad133f224f8d57dff1a8c234630e09d51816fbd526598564cf"));
        assert_eq!(tx.tx_public_keys, vec![h32("b990b418ecce8bfa5a1e744ed8dba4546aa34e9a0a5a05bad59be7f502860450")]);
        assert!(tx.additional_keys.is_empty());
        assert_eq!(tx.encrypted_amounts, vec![[0xcd, 0x1a, 0xb3, 0x00, 0xd2, 0xf9, 0x53, 0x65], [0xad, 0xa0, 0xdc, 0x61, 0x66, 0xae, 0x9a, 0x9e]]);
        assert_eq!(tx.commitments[1], h32("a2195943bc319b0c143ba25fef2beefc5bdab66a95fe233f0676bde158034c4b"));
        // Its view key is not in the grounding: any other key finds no opening.
        let k = keys_from_spend(Network::Regtest, Scalar::from(7u64).to_bytes()).unwrap();
        assert_eq!(decode_amount(&k.view_secret, &tx, 1), Err(AmountError::NoOpening));
        // A reply around it, as monerod sends it.
        let id = "db7c29d6c485f5964627016878ba8e153493e3811ffbf54ea9be185bb04aee90";
        let reply = |extra: Value| {
            let mut r = json!({"status": "OK", "untrusted": false,
                               "txs": [{"tx_hash": id, "as_json": REGTEST_TX, "in_pool": false, "block_height": 101}]});
            for (k, v) in extra.as_object().unwrap() {
                r[k] = v.clone();
            }
            r
        };
        assert_eq!(tx_amounts_from_reply(&reply(json!({})), id), Ok(Some(tx)));
        assert_eq!(tx_amounts_from_reply(&json!({"status": "OK", "untrusted": false, "missed_tx": [id]}), id), Ok(None));
        assert!(matches!(tx_amounts_from_reply(&reply(json!({"untrusted": true})), id), Err(DaemonError::Untrusted(_))));
        assert!(matches!(tx_amounts_from_reply(&reply(json!({"status": "BUSY"})), id), Err(DaemonError::Rpc(_))));
        assert!(matches!(tx_amounts_from_reply(&reply(json!({})), &"00".repeat(32)), Err(DaemonError::Malformed(_))));
    }

    #[test]
    fn malformed_amount_data() {
        let mut v: Value = serde_json::from_str(REGTEST_TX).unwrap();
        v["rct_signatures"]["outPk"] = json!(["31dc3ac5e7d44f35b6ffc07cef3e372a3229286e33cf788370a904d4f5c4a6e3"]);
        assert!(TxAmounts::from_tx_json(&v).is_err());
        let mut v: Value = serde_json::from_str(REGTEST_TX).unwrap();
        v["rct_signatures"]["ecdhInfo"][0]["amount"] = json!("cd1ab300d2f953");
        assert!(TxAmounts::from_tx_json(&v).is_err());
        let mut v: Value = serde_json::from_str(REGTEST_TX).unwrap();
        v["extra"][3] = json!(256);
        assert!(TxAmounts::from_tx_json(&v).is_err());
        // An older type is read, then refused when decoded.
        let mut v: Value = serde_json::from_str(REGTEST_TX).unwrap();
        v["rct_signatures"]["type"] = json!(3);
        v["rct_signatures"]["ecdhInfo"] = json!([{"mask": "00".repeat(32), "amount": "00".repeat(32)}]);
        let t = TxAmounts::from_tx_json(&v).unwrap();
        assert!(t.encrypted_amounts.is_empty());
        assert_eq!(decode_amount(&[1; 32], &t, 0), Err(AmountError::UnsupportedType(3)));
    }

    #[test]
    fn reader_takes_the_daemon_clients_rules() {
        let t = Duration::from_secs(1);
        assert!(AmountReader::new("http://127.0.0.1:18081", t, None).is_ok());
        assert!(AmountReader::new("https://node.example:38089", t, Some(&DaemonTls::Pin([7; 32]))).is_ok());
        assert!(AmountReader::new("https://node.example:38089", t, None).is_err());
        assert!(AmountReader::new("http://127.0.0.1:18081", t, Some(&DaemonTls::Pin([7; 32]))).is_err());
        assert!(AmountReader::new("ftp://node.example:1", t, None).is_err());
    }
}
