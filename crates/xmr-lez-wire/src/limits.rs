//! The limits of design 3.3 and the fixed values the programs compare with.

/// Largest message either program accepts; checked first in every delivery
/// (`MessageTooLarge`).
pub const MAX_MESSAGE_BYTES: usize = 2048;
/// Approvals in one `Publish`, checked before the statement is decoded
/// (`ApprovalCapExceeded`, gate rule 5).
pub const MAX_APPROVALS: usize = 5;
/// The largest threshold `RegisterSet` accepts (`ThresholdAboveCap`).
pub const MAX_REGISTERED_THRESHOLD: u8 = 5;
/// Allowed sets per app, in P (`APP`, `AllowListFull`) and in C (`CFG`,
/// `BadConfig`).
pub const MAX_ALLOWED_SETS: usize = 4;
/// `SetConfig`'s range for `min_threshold` (design 4.6).
pub const MIN_CONSUMER_THRESHOLD: u8 = 1;
pub const MAX_CONSUMER_THRESHOLD: u8 = MAX_REGISTERED_THRESHOLD;
/// `SetConfig`'s lower bound for `max_amount_atomic` (design 4.6).
pub const MIN_MAX_AMOUNT_ATOMIC: u64 = 1;

/// Protocol rules (ADDENDUM 1, 5), repeated here for sizes and tools.
pub const APP_ID_MIN_LEN: usize = 1;
pub const APP_ID_MAX_LEN: usize = xmr_attest_protocol::statement::APP_ID_MAX_LEN;
pub const OBSERVER_ID_MIN_LEN: usize = 1;
pub const OBSERVER_ID_MAX_LEN: usize = xmr_attest_protocol::registry::OBSERVER_ID_MAX_LEN;
pub const MIN_OBSERVERS: usize = 1;
pub const MAX_OBSERVERS: usize = xmr_attest_protocol::registry::MAX_OBSERVERS;
/// Statement bytes: 237 fixed bytes plus a 1- to 128-byte `app_id`.
pub const STATEMENT_MIN_LEN: usize = xmr_attest_protocol::statement::STATEMENT_FIXED_LEN + APP_ID_MIN_LEN;
pub const STATEMENT_MAX_LEN: usize = xmr_attest_protocol::statement::STATEMENT_FIXED_LEN + APP_ID_MAX_LEN;

/// `VP.protocol_version`: code 1 is `"xmr-lez-attestation-pilot/0.1"` (design 2.3).
pub const VP_PROTOCOL_VERSION: u8 = 1;
pub const VP_PROTOCOL_VERSION_NAME: &str = "xmr-lez-attestation-pilot/0.1";

/// The clock read both programs send: `ReadBlockId { granularity: 1 }`
/// (granularity 0 panics in the clock, `lez/programs/clock/src/main.rs:57-60`).
pub const CLOCK_GRANULARITY: u64 = 1;
