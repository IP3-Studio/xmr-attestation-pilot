//! Standard Monero addresses and the recipient commitment (addendum section 4).

use alloc::string::String;
use sha2::{Digest, Sha256};
use sha3::Keccak256;

use crate::base58;
use crate::error::Error;
use crate::network::Network;

pub const RECIPIENT_DOMAIN: &[u8; 23] = b"LOGOS/XMR-RECIPIENT/V1\0";
const ADDRESS_LEN: usize = 69;
const PAYLOAD_LEN: usize = 65;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub network: Network,
    pub spend_public_key: [u8; 32],
    pub view_public_key: [u8; 32],
}

fn checksum(payload: &[u8]) -> [u8; 4] {
    let h = Keccak256::digest(payload);
    [h[0], h[1], h[2], h[3]]
}

impl Address {
    /// Decode a standard address and require it to belong to `network`.
    /// Checks run in the addendum's order: Base58, length, checksum, prefix.
    pub fn parse(s: &str, network: Network) -> Result<Address, Error> {
        let data = base58::decode(s).map_err(|_| Error::BadBase58)?;
        if data.len() != ADDRESS_LEN {
            return Err(Error::BadAddressLength);
        }
        if data[PAYLOAD_LEN..] != checksum(&data[..PAYLOAD_LEN]) {
            return Err(Error::BadChecksum);
        }
        if data[0] != network.standard_address_prefix() {
            return Err(Error::WrongAddressPrefix);
        }
        let mut spend_public_key = [0u8; 32];
        let mut view_public_key = [0u8; 32];
        spend_public_key.copy_from_slice(&data[1..33]);
        view_public_key.copy_from_slice(&data[33..65]);
        Ok(Address { network, spend_public_key, view_public_key })
    }

    pub fn prefix(&self) -> u8 {
        self.network.standard_address_prefix()
    }

    /// `prefix || spend_public_key || view_public_key`, checksum excluded.
    pub fn payload(&self) -> [u8; PAYLOAD_LEN] {
        let mut p = [0u8; PAYLOAD_LEN];
        p[0] = self.prefix();
        p[1..33].copy_from_slice(&self.spend_public_key);
        p[33..].copy_from_slice(&self.view_public_key);
        p
    }

    /// The Base58 address string.
    pub fn to_base58(&self) -> String {
        let payload = self.payload();
        let mut data = [0u8; ADDRESS_LEN];
        data[..PAYLOAD_LEN].copy_from_slice(&payload);
        data[PAYLOAD_LEN..].copy_from_slice(&checksum(&payload));
        base58::encode(&data)
    }
}

/// `SHA256(RECIPIENT_DOMAIN || agreement_id || payload)` (addendum section 4.2).
pub fn recipient_commitment(agreement_id: &[u8; 32], address: &Address) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(RECIPIENT_DOMAIN);
    h.update(agreement_id);
    h.update(address.payload());
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    // A synthetic stagenet address from public test keys (reference/python
    // gen_vectors.py, monero_public_keys("placeholder/stagenet-funder")); it
    // stands in for the alpha's funder address, left out of the repository.
    const FUNDER: &str = "5AzcQbQ2PnceVArcbKZCXeLM3NUdndCcM8fA2HLXWHumHhhzSDGMXMi7fTraRku2HBBVegC7ZV1UzGpbGfvCTy1TC4r7vuy";
    const DONATION: &str = "4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge";

    #[test]
    fn real_addresses() {
        let a = Address::parse(FUNDER, Network::Stagenet).unwrap();
        assert_eq!(a.to_base58(), FUNDER);
        assert_eq!(Address::parse(FUNDER, Network::Mainnet), Err(Error::WrongAddressPrefix));
        let d = Address::parse(DONATION, Network::Mainnet).unwrap();
        assert_eq!(d.to_base58(), DONATION);
        assert_eq!(Address::parse(DONATION, Network::Stagenet), Err(Error::WrongAddressPrefix));
    }

    #[test]
    fn rejections_in_order() {
        assert_eq!(Address::parse("0", Network::Stagenet), Err(Error::BadBase58));
        // 89 characters leaves a 1-character block, which no block size encodes.
        assert_eq!(Address::parse(&FUNDER[..89], Network::Stagenet), Err(Error::BadBase58));
        // 88 characters are eight full blocks: valid Base58, but 64 bytes.
        assert_eq!(Address::parse(&FUNDER[..88], Network::Stagenet), Err(Error::BadAddressLength));
        let mut flipped = String::from(&FUNDER[..94]);
        flipped.push(if FUNDER.ends_with('N') { 'M' } else { 'N' });
        assert_eq!(Address::parse(&flipped, Network::Stagenet), Err(Error::BadChecksum));
    }
}
