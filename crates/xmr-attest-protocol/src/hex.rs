//! Lowercase hex, the only form the addendum allows for byte strings in JSON.

use alloc::string::String;
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HexError;

fn nibble(c: u8) -> Result<u8, HexError> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err(HexError),
    }
}

/// Decode lowercase hex. Uppercase, odd length and any other character fail.
pub fn decode(s: &str) -> Result<Vec<u8>, HexError> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return Err(HexError);
    }
    b.chunks_exact(2)
        .map(|p| Ok(nibble(p[0])? << 4 | nibble(p[1])?))
        .collect()
}

/// Decode exactly 32 bytes of lowercase hex.
pub fn decode32(s: &str) -> Result<[u8; 32], HexError> {
    let v = decode(s)?;
    v.try_into().map_err(|_| HexError)
}

/// Decode exactly 64 bytes of lowercase hex.
pub fn decode64(s: &str) -> Result<[u8; 64], HexError> {
    let v = decode(s)?;
    v.try_into().map_err(|_| HexError)
}

pub fn encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 15) as usize] as char);
    }
    s
}

/// Compile-time 32-byte constant from 64 lowercase hex characters.
pub(crate) const fn const32(s: &str) -> [u8; 32] {
    const fn n(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("bad hex constant"),
        }
    }
    let b = s.as_bytes();
    assert!(b.len() == 64, "hex constant must be 64 characters");
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = n(b[2 * i]) << 4 | n(b[2 * i + 1]);
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_rejections() {
        assert_eq!(decode("00ff10").unwrap(), [0x00, 0xff, 0x10]);
        assert_eq!(encode(&[0x00, 0xff, 0x10]), "00ff10");
        assert!(decode("0").is_err());
        assert!(decode("FF").is_err());
        assert!(decode("0g").is_err());
        assert!(decode32(&"00".repeat(31)).is_err());
    }
}
