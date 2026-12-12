//! The clock's messages and lee_core's `StateReply`, byte for byte.
//!
//! - [`ClockMessage`] mirrors `clock_core::Message`
//!   (`lez/programs/clock/core/src/lib.rs:17-49`): `Tick` 0, `ReadBlockId` 1,
//!   `ReadTimestamp` 2; `Timestamp` is `u64` (`lee/state_machine/core/src/lib.rs:46`).
//! - [`ClockReply`] mirrors `clock_core::Reply` (`:53-61`): `BlockId` 0,
//!   `Timestamp` 1. The clock replies to its sender
//!   (`lez/programs/clock/src/main.rs:38-41`, `:49-55`) from `clock_actor()`.
//! - [`StateReply`] mirrors lee_core's `StateReply { state: ActorState }`
//!   (`lee/state_machine/core/src/program/mod.rs:462-473`); `ActorState` is a
//!   Borsh `Vec<u8>` (`account/actor_state.rs:24`), so the reply is a `u32`
//!   length and the state's bytes.
//!
//! The program workspace decodes these bytes with clock_core's and lee_core's
//! own types and back (design 9.1).

use alloc::vec::Vec;
use borsh::{BorshDeserialize, BorshSerialize};

use crate::codec::{from_bytes, to_bytes, WireError};
use crate::limits::CLOCK_GRANULARITY;

/// `clock_core::Message`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum ClockMessage {
    Tick { timestamp: u64, block_id: u64 },
    ReadBlockId { granularity: u64 },
    ReadTimestamp { granularity: u64 },
}

impl ClockMessage {
    pub fn encode(&self) -> Vec<u8> {
        to_bytes(self)
    }

    pub fn decode(bytes: &[u8]) -> Result<ClockMessage, WireError> {
        from_bytes(bytes)
    }
}

/// The bytes of `ReadBlockId { granularity: 1 }`, the read both programs send.
pub fn read_block_id() -> Vec<u8> {
    ClockMessage::ReadBlockId { granularity: CLOCK_GRANULARITY }.encode()
}

/// `clock_core::Reply`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum ClockReply {
    BlockId(u64),
    Timestamp(u64),
}

impl ClockReply {
    pub fn encode(&self) -> Vec<u8> {
        to_bytes(self)
    }

    /// Strict decoding; never panics (unlike `Reply::from_message`,
    /// `lez/programs/clock/core/src/lib.rs:71-73`).
    pub fn decode(bytes: &[u8]) -> Result<ClockReply, WireError> {
        from_bytes(bytes)
    }
}

/// The `v` of `Reply::BlockId(v)`; any other bytes, a `Timestamp` reply
/// included, are [`WireError::Malformed`].
pub fn decode_block_id(bytes: &[u8]) -> Result<u64, WireError> {
    match ClockReply::decode(bytes)? {
        ClockReply::BlockId(v) => Ok(v),
        ClockReply::Timestamp(_) => Err(WireError::Malformed),
    }
}

/// lee_core's `StateReply`: the replying actor's state, empty when absent.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct StateReply {
    pub state: Vec<u8>,
}

impl StateReply {
    pub fn encode(&self) -> Vec<u8> {
        to_bytes(self)
    }

    pub fn decode(bytes: &[u8]) -> Result<StateReply, WireError> {
        from_bytes(bytes)
    }
}
