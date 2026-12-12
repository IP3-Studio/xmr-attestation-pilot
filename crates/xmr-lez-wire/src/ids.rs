//! LEZ's fixed account ids that the programs and tools use, and base58 (the
//! form `wallet` prints and parses: lee_core's `AccountId` `Display` and
//! `FromStr`, `lee/state_machine/core/src/account.rs:233-237`, `:295-307`,
//! with the `base58` crate's Bitcoin alphabet).

use alloc::string::String;
use alloc::vec::Vec;

/// The clock actor's **account**: clock_core's `CLOCK_PROGRAM_ACCOUNT_ID`
/// (`lez/programs/clock/core/src/lib.rs:9-10`), the account the clock program
/// runs on. It is the `account_id` of `clock_actor()` (`:100-104`).
pub const CLOCK_ACCOUNT_ID: [u8; 32] = *b"/LEZ/ClockProgramAccount/0000000";
pub const CLOCK_ACCOUNT_ID_B58: &str = "4BdcjoXkq786TMWcBGGHqcxeLYMZmn17rL4eM9ZyRWNT";

/// The clock actor's **program**: clock_core's `clock_account_id()`
/// (`lib.rs:95-98`), the `program_account_id` of `clock_actor()`.
///
/// Computed the way lee_core's `AccountId::from_system_program_name(&CLOCK_NAME)`
/// does (`lee/state_machine/core/src/program/mod.rs:48-56`, `:124-140`, `:196-214`):
/// `seed = SHA256("/LEE/SystemUpgrader/v1/Name" || 0x00 * 5 || "clock" || 0x00 * 27)`,
/// then `SHA256("/LEE/v0.2/AccountId/PDA/" || 0x00 * 8 || [0xFD; 32] || seed)`,
/// with `[0xFD; 32]` = `SYSTEM_UPGRADER_ACCOUNT_ID` (`:31-32`). Python:
/// `H=lambda b: hashlib.sha256(b).digest(); s=H(b"/LEE/SystemUpgrader/v1/Name"+b"\0"*5+b"clock"+b"\0"*27);
/// H(b"/LEE/v0.2/AccountId/PDA/"+b"\0"*8+b"\xfd"*32+s).hex()`. Checked against
/// `pda::system_program_account(b"clock")` here and against clock_core in the
/// program workspace.
pub const CLOCK_PROGRAM_ID: [u8; 32] = [
    0x66, 0x65, 0xf6, 0xce, 0x0a, 0x53, 0x69, 0xcc, 0xe2, 0xcc, 0x5a, 0x6f, 0xd7, 0x1f, 0xb0, 0x8e, 0x4a, 0x44, 0x04,
    0xd5, 0x84, 0x20, 0xb1, 0xf8, 0x2d, 0x69, 0x0f, 0xd3, 0x43, 0xf6, 0x61, 0x47,
];
pub const CLOCK_PROGRAM_ID_B58: &str = "7timEoFDdtDAjQdKWNB5GFAHBAtZy6j1hfu6UKvjoki2";

/// The program loader's dispatch address, `PROGRAM_LOADER_ACCOUNT_ID`
/// (`program/mod.rs:27-29`): headers are read at `getAccountView{header, loader}`.
pub const PROGRAM_LOADER_ACCOUNT_ID: [u8; 32] = [0xFE; 32];
pub const PROGRAM_LOADER_ACCOUNT_ID_B58: &str = "JAQ5MVHbCkSYRzXunsrNuM2m1LS859PGveHfoYPAmcvZ";

/// `SYSTEM_UPGRADER_ACCOUNT_ID` (`program/mod.rs:31-32`).
pub const SYSTEM_UPGRADER_ACCOUNT_ID: [u8; 32] = [0xFD; 32];
pub const SYSTEM_UPGRADER_ACCOUNT_ID_B58: &str = "J6UnDBpacT9KHuHQMaXTcUFzmBDvQ5hTNEd1kALa2Hbr";

/// `NATIVE_TOKEN_PROGRAM_ID` (`lee/state_machine/core/src/native_token.rs:9`):
/// the program of native balances (test NP-2 credits a PDA through it).
pub const NATIVE_TOKEN_PROGRAM_ID: [u8; 32] = [0; 32];
pub const NATIVE_TOKEN_PROGRAM_ID_B58: &str = "11111111111111111111111111111111";

const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Base58 (Bitcoin alphabet) of `bytes`, as the `base58` crate's `to_base58`
/// writes it: one `1` per leading zero byte, then the number's digits.
pub fn to_base58(bytes: &[u8]) -> String {
    // Little-endian base-58 digits of the big-endian number in `bytes`.
    let mut digits: Vec<u8> = Vec::new();
    for byte in bytes {
        let mut carry = u32::from(*byte);
        for digit in digits.iter_mut() {
            // digit < 58 and carry < 256 here, so this is below 58 * 256 + 256.
            carry = carry.wrapping_add(u32::from(*digit).wrapping_shl(8));
            *digit = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let zeros = bytes.iter().take_while(|b| **b == 0).count();
    let mut out = String::with_capacity(zeros.saturating_add(digits.len()));
    for _ in 0..zeros {
        out.push('1');
    }
    for digit in digits.iter().rev() {
        let c = ALPHABET.get(usize::from(*digit)).copied().unwrap_or(b'?');
        out.push(char::from(c));
    }
    out
}

fn digit_of(c: u8) -> Option<u32> {
    ALPHABET.iter().position(|a| *a == c).and_then(|p| u32::try_from(p).ok())
}

/// Decodes base58 (Bitcoin alphabet); `None` for any other character.
pub fn from_base58(text: &str) -> Option<Vec<u8>> {
    // Little-endian base-256 bytes of the number.
    let mut bytes: Vec<u8> = Vec::new();
    for c in text.bytes() {
        let mut carry = digit_of(c)?;
        for byte in bytes.iter_mut() {
            // byte < 256 and carry < 58 * 256 here, so this stays far below u32::MAX.
            carry = carry.wrapping_add(u32::from(*byte).wrapping_mul(58));
            *byte = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let ones = text.bytes().take_while(|c| *c == b'1').count();
    let mut out = alloc::vec![0u8; ones];
    out.extend(bytes.iter().rev());
    Some(out)
}

/// A 32-byte account id from base58, refusing any other length (lee_core's
/// `AccountId::from_str`).
pub fn account_id_from_base58(text: &str) -> Option<[u8; 32]> {
    let bytes = from_base58(text)?;
    <[u8; 32]>::try_from(bytes.as_slice()).ok()
}

/// Lowercase hex of `bytes`.
pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        out.push(char::from(HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0')));
        out.push(char::from(HEX.get(usize::from(b & 0x0f)).copied().unwrap_or(b'0')));
    }
    out
}

/// 32 bytes from exactly 64 hex digits, with or without a `0x` prefix (the
/// wallet's seed form, `0x` and 64 hex digits, design 3.4).
pub fn bytes32_from_hex(text: &str) -> Option<[u8; 32]> {
    let digits = text.strip_prefix("0x").unwrap_or(text).as_bytes();
    if digits.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(digits.chunks_exact(2)) {
        let (hi, lo) = match pair {
            [hi, lo] => (hex_digit(*hi)?, hex_digit(*lo)?),
            _ => return None,
        };
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(c.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Some(c.wrapping_sub(b'A').wrapping_add(10)),
        _ => None,
    }
}

/// The wallet's seed argument: `0x` and 64 lowercase hex digits
/// (`lez/wallet/src/cli/programs/program.rs:248-260`).
pub fn seed_arg(seed: &[u8; 32]) -> String {
    let mut out = String::from("0x");
    out.push_str(&to_hex(seed));
    out
}
