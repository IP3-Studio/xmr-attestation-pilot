//! Monero block Base58 (addendum section 4.1): 8-byte blocks, 11 characters
//! per full block, partial blocks by `ENCODED_BLOCK_SIZES`.

use alloc::string::String;
use alloc::vec::Vec;

const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const FULL_BLOCK: usize = 8;
const FULL_ENCODED: usize = 11;
/// Encoded size of a block of `k` bytes, for k = 0..=8.
const ENCODED_BLOCK_SIZES: [usize; 9] = [0, 2, 3, 5, 6, 7, 9, 10, 11];

fn digit(c: u8) -> Option<u64> {
    ALPHABET.iter().position(|&a| a == c).map(|p| p as u64)
}

fn decoded_size(encoded: usize) -> Option<usize> {
    ENCODED_BLOCK_SIZES.iter().position(|&e| e == encoded)
}

fn decode_block(chars: &[u8], size: usize, out: &mut Vec<u8>) -> Result<(), ()> {
    // 58^11 exceeds u64, so accumulate in u128 and check the bound after.
    let mut num: u128 = 0;
    for &c in chars {
        num = num * 58 + digit(c).ok_or(())? as u128;
    }
    if num >> (8 * size) != 0 {
        return Err(());
    }
    let be = (num as u64).to_be_bytes();
    out.extend_from_slice(&be[FULL_BLOCK - size..]);
    Ok(())
}

pub(crate) fn decode(s: &str) -> Result<Vec<u8>, ()> {
    let b = s.as_bytes();
    let full = b.len() / FULL_ENCODED;
    let rest = b.len() % FULL_ENCODED;
    let last_size = decoded_size(rest).ok_or(())?;
    let mut out = Vec::with_capacity(full * FULL_BLOCK + last_size);
    for i in 0..full {
        decode_block(&b[i * FULL_ENCODED..(i + 1) * FULL_ENCODED], FULL_BLOCK, &mut out)?;
    }
    if rest > 0 {
        decode_block(&b[full * FULL_ENCODED..], last_size, &mut out)?;
    }
    Ok(out)
}

fn encode_block(block: &[u8], out: &mut String) {
    let mut be = [0u8; 8];
    be[FULL_BLOCK - block.len()..].copy_from_slice(block);
    let mut num = u64::from_be_bytes(be);
    let width = ENCODED_BLOCK_SIZES[block.len()];
    let mut chars = [b'1'; FULL_ENCODED];
    let mut i = width;
    while num > 0 {
        i -= 1;
        chars[i] = ALPHABET[(num % 58) as usize];
        num /= 58;
    }
    for &c in &chars[..width] {
        out.push(c as char);
    }
}

pub(crate) fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() / FULL_BLOCK * FULL_ENCODED + FULL_ENCODED);
    for block in data.chunks(FULL_BLOCK) {
        encode_block(block, &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_every_length() {
        for len in 0..40usize {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            assert_eq!(decode(&encode(&data)).unwrap(), data);
            let max = alloc::vec![0xffu8; len];
            assert_eq!(decode(&encode(&max)).unwrap(), max);
        }
    }

    #[test]
    fn rejects_bad_input() {
        assert!(decode("0").is_err()); // impossible length
        assert!(decode("11111111111O").is_err()); // 'O' is not in the alphabet
        assert!(decode("zzzzzzzzzzz").is_err()); // full block above 2^64-1
        assert!(decode("zz").is_err()); // 1-byte block above 255
        assert_eq!(decode("").unwrap(), Vec::<u8>::new());
    }
}
