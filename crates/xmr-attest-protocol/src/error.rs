//! The addendum's error names (section 8). Each rejected input reports
//! exactly one of these, chosen by the single-pass, first-error-wins rules.

use core::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Error {
    // Shared by every decoder.
    Truncated,
    TrailingBytes,
    // Statement fields.
    BadVersion,
    BadAppIdLength,
    BadAppIdChars,
    UnknownNetwork,
    ZeroAmount,
    ZeroDepositHeight,
    BadConfirmations,
    NonZeroUnlockTime,
    // Policies.
    PolicyNetwork,
    PolicyChainId,
    // Addresses.
    BadBase58,
    BadAddressLength,
    BadChecksum,
    WrongAddressPrefix,
    // Registry.
    BadRegistryVersion,
    BadThreshold,
    BadObserverCount,
    BadObserverIdLength,
    BadObserverIdChars,
    ObserverIdsNotStrictlyIncreasing,
    InvalidPublicKey,
    DuplicatePublicKey,
}

impl Error {
    /// The exact name used in the addendum and in the test vectors.
    pub const fn name(self) -> &'static str {
        match self {
            Error::Truncated => "Truncated",
            Error::TrailingBytes => "TrailingBytes",
            Error::BadVersion => "BadVersion",
            Error::BadAppIdLength => "BadAppIdLength",
            Error::BadAppIdChars => "BadAppIdChars",
            Error::UnknownNetwork => "UnknownNetwork",
            Error::ZeroAmount => "ZeroAmount",
            Error::ZeroDepositHeight => "ZeroDepositHeight",
            Error::BadConfirmations => "BadConfirmations",
            Error::NonZeroUnlockTime => "NonZeroUnlockTime",
            Error::PolicyNetwork => "PolicyNetwork",
            Error::PolicyChainId => "PolicyChainId",
            Error::BadBase58 => "BadBase58",
            Error::BadAddressLength => "BadAddressLength",
            Error::BadChecksum => "BadChecksum",
            Error::WrongAddressPrefix => "WrongAddressPrefix",
            Error::BadRegistryVersion => "BadRegistryVersion",
            Error::BadThreshold => "BadThreshold",
            Error::BadObserverCount => "BadObserverCount",
            Error::BadObserverIdLength => "BadObserverIdLength",
            Error::BadObserverIdChars => "BadObserverIdChars",
            Error::ObserverIdsNotStrictlyIncreasing => "ObserverIdsNotStrictlyIncreasing",
            Error::InvalidPublicKey => "InvalidPublicKey",
            Error::DuplicatePublicKey => "DuplicatePublicKey",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}
