//! The protocol's own network codes (addendum section 3). These are not
//! Monero's internal enum, in which testnet is 1 and stagenet is 2.

use crate::hex::const32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Network {
    Mainnet = 0,
    Stagenet = 1,
    Testnet = 2,
    /// Development only: a private regtest chain. Uses mainnet's genesis and
    /// address prefixes, which is why it needs its own code.
    Regtest = 3,
}

/// Monero mainnet genesis block hash (also the regtest genesis).
pub const MAINNET_GENESIS: [u8; 32] =
    const32("418015bb9ae982a1975da7d79277c2705727a56894ba0fb246adaabb1f4632e3");

/// Monero stagenet genesis block hash, read from five public stagenet nodes
/// (four operators) on 2026-12-08.
pub const STAGENET_GENESIS: [u8; 32] =
    const32("76ee3cc98646292206cd3e86f74d88b4dcc1d937088645e9b0cbca84b7ce74eb");

impl Network {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<Network> {
        match code {
            0 => Some(Network::Mainnet),
            1 => Some(Network::Stagenet),
            2 => Some(Network::Testnet),
            3 => Some(Network::Regtest),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Network::Mainnet => "mainnet",
            Network::Stagenet => "stagenet",
            Network::Testnet => "testnet",
            Network::Regtest => "regtest",
        }
    }

    pub fn from_name(name: &str) -> Option<Network> {
        match name {
            "mainnet" => Some(Network::Mainnet),
            "stagenet" => Some(Network::Stagenet),
            "testnet" => Some(Network::Testnet),
            "regtest" => Some(Network::Regtest),
            _ => None,
        }
    }

    /// Prefix byte of a standard (primary) address on this network.
    pub const fn standard_address_prefix(self) -> u8 {
        match self {
            Network::Mainnet | Network::Regtest => 18,
            Network::Stagenet => 24,
            Network::Testnet => 53,
        }
    }
}
