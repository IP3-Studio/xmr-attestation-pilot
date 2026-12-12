//! Borsh encoding helpers and the decoding error.
//!
//! Encoding never fails for values this crate builds: Borsh's serializer
//! fails only for a `Vec` or `String` longer than `u32::MAX`, and writing
//! into a `Vec` cannot fail. Should it ever fail, [`to_bytes`] returns
//! [`INVALID`], a single byte that no record and no message of this crate
//! decodes, so a record written from it is refused later (`BadRecord`) and
//! never empty (an empty actor state would delete the record, design 2.2).

use alloc::vec::Vec;
use borsh::{BorshDeserialize, BorshSerialize};

use crate::limits::MAX_MESSAGE_BYTES;

/// A tag byte that is no record's and a variant index that is no message's.
pub const INVALID: u8 = 0xFF;

/// Why bytes did not decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WireError {
    /// A message longer than [`MAX_MESSAGE_BYTES`].
    TooLarge,
    /// No bytes where a tagged record was expected (an absent record).
    Empty,
    /// The record's tag byte is not the expected one.
    BadTag,
    /// Borsh refused the bytes: short input, trailing bytes, an unknown
    /// variant, a `bool` other than 0 or 1, or invalid UTF-8.
    Malformed,
    /// The value decoded but breaks a limit of design 3.3 or a record
    /// invariant (stage, version, set count, `app_id` rules).
    Limit,
}

impl WireError {
    pub const fn name(self) -> &'static str {
        match self {
            WireError::TooLarge => "TooLarge",
            WireError::Empty => "Empty",
            WireError::BadTag => "BadTag",
            WireError::Malformed => "Malformed",
            WireError::Limit => "Limit",
        }
    }
}

impl core::fmt::Display for WireError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}

/// Borsh bytes of `value` (see the module note for the impossible failure).
pub fn to_bytes<T: BorshSerialize + ?Sized>(value: &T) -> Vec<u8> {
    let mut out = Vec::new();
    match value.serialize(&mut out) {
        Ok(()) => out,
        Err(_) => alloc::vec![INVALID],
    }
}

/// `prefix` followed by the Borsh bytes of `value`.
pub fn to_bytes_with_prefix<T: BorshSerialize + ?Sized>(prefix: u8, value: &T) -> Vec<u8> {
    let mut out = alloc::vec![prefix];
    match value.serialize(&mut out) {
        Ok(()) => out,
        Err(_) => alloc::vec![INVALID],
    }
}

/// Strict Borsh decoding: every byte used (`borsh::from_slice` rejects
/// trailing bytes), `bool` only 0 or 1, `String` valid UTF-8, known variants.
pub fn from_bytes<T: BorshDeserialize>(bytes: &[u8]) -> Result<T, WireError> {
    borsh::from_slice(bytes).map_err(|_| WireError::Malformed)
}

/// [`from_bytes`] for a message: at most [`MAX_MESSAGE_BYTES`] first.
pub fn message_from_bytes<T: BorshDeserialize>(bytes: &[u8]) -> Result<T, WireError> {
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(WireError::TooLarge);
    }
    from_bytes(bytes)
}
