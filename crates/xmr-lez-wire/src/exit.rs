//! The exit-code table of design 4.1: one table for both programs, the tools
//! and the tests. A code means the same condition in either program. 0 is
//! success and never a rejection; 255 is reserved.
//!
//! [`ExitCode`] is the typed form; [`code`] holds the same values as named
//! `u8` constants. `From<xmr_attest_protocol::Error>` and
//! `From<ApprovalError>` are total (exhaustive matches) and injective
//! (tested).

use xmr_attest_protocol::{ApprovalError, Error};

macro_rules! exit_codes {
    ($( $(#[$doc:meta])* $name:ident = $value:literal, $konst:ident; )*) => {
        /// A rejection's exit code (design 4.1).
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        #[repr(u8)]
        pub enum ExitCode {
            $( $(#[$doc])* $name = $value, )*
        }

        /// The table as named `u8` constants.
        pub mod code {
            $( pub const $konst: u8 = $value; )*
        }

        impl ExitCode {
            /// Every code, in table order.
            pub const ALL: &'static [ExitCode] = &[ $( ExitCode::$name, )* ];

            /// The `u8` passed to `risc0_zkvm::guest::env::exit`.
            pub const fn code(self) -> u8 {
                self as u8
            }

            /// The table's name, e.g. `"BadMessage"`.
            pub const fn name(self) -> &'static str {
                match self {
                    $( ExitCode::$name => stringify!($name), )*
                }
            }

            /// The code's entry, `None` for 0, 255 and unassigned values.
            pub const fn from_code(value: u8) -> Option<ExitCode> {
                match value {
                    $( $value => Some(ExitCode::$name), )*
                    _ => None,
                }
            }

            /// The entry for a name.
            pub fn from_name(name: &str) -> Option<ExitCode> {
                match name {
                    $( stringify!($name) => Some(ExitCode::$name), )*
                    _ => None,
                }
            }
        }
    };
}

exit_codes! {
    /// The message does not decode as this program's message type, or a
    /// reply does not decode as the expected reply.
    BadMessage = 1, BAD_MESSAGE;
    /// More than 2,048 message bytes.
    MessageTooLarge = 2, MESSAGE_TOO_LARGE;
    /// `from` is not the actor this message must come from.
    BadSender = 3, BAD_SENDER;
    /// The receiver is not the canonical PDA for the message's key.
    BadAccount = 4, BAD_ACCOUNT;
    /// A stored record, or the record inside a read reply, has an unexpected
    /// tag or does not decode.
    BadRecord = 5, BAD_RECORD;
    /// A reply arrived in the wrong stage of a pending record, or its hash or
    /// set differs from the pending record's.
    BadState = 6, BAD_STATE;
    /// Clock value + 1 overflows `u64`.
    ClockOverflow = 7, CLOCK_OVERFLOW;
    /// An admin instruction without the admin's grant at the root.
    NotAdmin = 8, NOT_ADMIN;
    /// An admin instruction that would change nothing.
    NoChange = 9, NO_CHANGE;
    Truncated = 10, TRUNCATED;
    TrailingBytes = 11, TRAILING_BYTES;
    BadVersion = 12, BAD_VERSION;
    BadAppIdLength = 13, BAD_APP_ID_LENGTH;
    BadAppIdChars = 14, BAD_APP_ID_CHARS;
    UnknownNetwork = 15, UNKNOWN_NETWORK;
    ZeroAmount = 16, ZERO_AMOUNT;
    ZeroDepositHeight = 17, ZERO_DEPOSIT_HEIGHT;
    BadConfirmations = 18, BAD_CONFIRMATIONS;
    NonZeroUnlockTime = 19, NON_ZERO_UNLOCK_TIME;
    PolicyNetwork = 20, POLICY_NETWORK;
    PolicyChainId = 21, POLICY_CHAIN_ID;
    /// 22-25: reserved so that the mapping from the protocol's error enum is
    /// total; the programs never decode addresses.
    BadBase58 = 22, BAD_BASE58;
    BadAddressLength = 23, BAD_ADDRESS_LENGTH;
    BadChecksum = 24, BAD_CHECKSUM;
    WrongAddressPrefix = 25, WRONG_ADDRESS_PREFIX;
    BadRegistryVersion = 26, BAD_REGISTRY_VERSION;
    BadThreshold = 27, BAD_THRESHOLD;
    BadObserverCount = 28, BAD_OBSERVER_COUNT;
    BadObserverIdLength = 29, BAD_OBSERVER_ID_LENGTH;
    BadObserverIdChars = 30, BAD_OBSERVER_ID_CHARS;
    ObserverIdsNotStrictlyIncreasing = 31, OBSERVER_IDS_NOT_STRICTLY_INCREASING;
    InvalidPublicKey = 32, INVALID_PUBLIC_KEY;
    DuplicatePublicKey = 33, DUPLICATE_PUBLIC_KEY;
    TooManyApprovals = 40, TOO_MANY_APPROVALS;
    UnknownObserver = 41, UNKNOWN_OBSERVER;
    DuplicateObserver = 42, DUPLICATE_OBSERVER;
    BadSignature = 43, BAD_SIGNATURE;
    BelowThreshold = 44, BELOW_THRESHOLD;
    /// A `VP` record exists for `(app_id, agreement_id)`.
    AlreadyPublished = 50, ALREADY_PUBLISHED;
    /// An `OUT` marker exists for `(xmr_network, txid, output_index)`.
    OutputAlreadyAttested = 51, OUTPUT_ALREADY_ATTESTED;
    /// h > `not_after_lez_height`.
    Expired = 52, EXPIRED;
    /// The set is not in the app's allowed list (P) or the consumer's (C).
    SetNotAllowed = 53, SET_NOT_ALLOWED;
    /// Publication (P, `APP.paused`) or consumption (C, `CFG.paused`) paused.
    Paused = 54, PAUSED;
    /// More than 5 approvals.
    ApprovalCapExceeded = 55, APPROVAL_CAP_EXCEEDED;
    SetAlreadyRegistered = 60, SET_ALREADY_REGISTERED;
    UnknownObserverSet = 61, UNKNOWN_OBSERVER_SET;
    ThresholdAboveCap = 62, THRESHOLD_ABOVE_CAP;
    AllowListFull = 63, ALLOW_LIST_FULL;
    UnknownApp = 64, UNKNOWN_APP;
    /// A consumption `USED` (tag 0x24) or an `ACT` record exists.
    AlreadyConsumed = 70, ALREADY_CONSUMED;
    NotConfigured = 71, NOT_CONFIGURED;
    NoAgreement = 72, NO_AGREEMENT;
    ActionMismatch = 73, ACTION_MISMATCH;
    AgreementMismatch = 74, AGREEMENT_MISMATCH;
    NotPublished = 75, NOT_PUBLISHED;
    StatementHashMismatch = 76, STATEMENT_HASH_MISMATCH;
    BelowConsumerMinimum = 77, BELOW_CONSUMER_MINIMUM;
    AgreementTooLate = 78, AGREEMENT_TOO_LATE;
    AmountAboveCap = 79, AMOUNT_ABOVE_CAP;
    AgreementExists = 80, AGREEMENT_EXISTS;
    BadConfig = 81, BAD_CONFIG;
    /// `USED` holds the admin's block (tag 0x26).
    AgreementBlocked = 82, AGREEMENT_BLOCKED;
    /// `Consume` names a P other than `CFG.attest_program` (B1, stage 1).
    AttestProgramMismatch = 83, ATTEST_PROGRAM_MISMATCH;
}

impl core::fmt::Display for ExitCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}

/// The protocol's statement, policy, address and registry errors: codes
/// 10-33, in `Error` order.
impl From<Error> for ExitCode {
    fn from(e: Error) -> ExitCode {
        match e {
            Error::Truncated => ExitCode::Truncated,
            Error::TrailingBytes => ExitCode::TrailingBytes,
            Error::BadVersion => ExitCode::BadVersion,
            Error::BadAppIdLength => ExitCode::BadAppIdLength,
            Error::BadAppIdChars => ExitCode::BadAppIdChars,
            Error::UnknownNetwork => ExitCode::UnknownNetwork,
            Error::ZeroAmount => ExitCode::ZeroAmount,
            Error::ZeroDepositHeight => ExitCode::ZeroDepositHeight,
            Error::BadConfirmations => ExitCode::BadConfirmations,
            Error::NonZeroUnlockTime => ExitCode::NonZeroUnlockTime,
            Error::PolicyNetwork => ExitCode::PolicyNetwork,
            Error::PolicyChainId => ExitCode::PolicyChainId,
            Error::BadBase58 => ExitCode::BadBase58,
            Error::BadAddressLength => ExitCode::BadAddressLength,
            Error::BadChecksum => ExitCode::BadChecksum,
            Error::WrongAddressPrefix => ExitCode::WrongAddressPrefix,
            Error::BadRegistryVersion => ExitCode::BadRegistryVersion,
            Error::BadThreshold => ExitCode::BadThreshold,
            Error::BadObserverCount => ExitCode::BadObserverCount,
            Error::BadObserverIdLength => ExitCode::BadObserverIdLength,
            Error::BadObserverIdChars => ExitCode::BadObserverIdChars,
            Error::ObserverIdsNotStrictlyIncreasing => ExitCode::ObserverIdsNotStrictlyIncreasing,
            Error::InvalidPublicKey => ExitCode::InvalidPublicKey,
            Error::DuplicatePublicKey => ExitCode::DuplicatePublicKey,
        }
    }
}

/// The approval errors: codes 40-44, in `ApprovalError` order.
impl From<ApprovalError> for ExitCode {
    fn from(e: ApprovalError) -> ExitCode {
        match e {
            ApprovalError::TooManyApprovals => ExitCode::TooManyApprovals,
            ApprovalError::UnknownObserver => ExitCode::UnknownObserver,
            ApprovalError::DuplicateObserver => ExitCode::DuplicateObserver,
            ApprovalError::BadSignature => ExitCode::BadSignature,
            ApprovalError::BelowThreshold => ExitCode::BelowThreshold,
        }
    }
}

/// Every protocol `Error`, in declaration order (for tests and tools).
pub const PROTOCOL_ERRORS: [Error; 24] = [
    Error::Truncated,
    Error::TrailingBytes,
    Error::BadVersion,
    Error::BadAppIdLength,
    Error::BadAppIdChars,
    Error::UnknownNetwork,
    Error::ZeroAmount,
    Error::ZeroDepositHeight,
    Error::BadConfirmations,
    Error::NonZeroUnlockTime,
    Error::PolicyNetwork,
    Error::PolicyChainId,
    Error::BadBase58,
    Error::BadAddressLength,
    Error::BadChecksum,
    Error::WrongAddressPrefix,
    Error::BadRegistryVersion,
    Error::BadThreshold,
    Error::BadObserverCount,
    Error::BadObserverIdLength,
    Error::BadObserverIdChars,
    Error::ObserverIdsNotStrictlyIncreasing,
    Error::InvalidPublicKey,
    Error::DuplicatePublicKey,
];

/// Every `ApprovalError`, in declaration order.
pub const APPROVAL_ERRORS: [ApprovalError; 5] = [
    ApprovalError::TooManyApprovals,
    ApprovalError::UnknownObserver,
    ApprovalError::DuplicateObserver,
    ApprovalError::BadSignature,
    ApprovalError::BelowThreshold,
];

/// Names a code read from a revert reason (`non-zero code (\d+)`, design
/// 7.2): the table's name, or `None` for a code outside it.
pub fn name_of(value: u8) -> Option<&'static str> {
    ExitCode::from_code(value).map(ExitCode::name)
}
