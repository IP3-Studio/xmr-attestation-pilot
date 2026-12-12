//! The observer's non-secret configuration, `<data>/observer.json`.
//!
//! It embeds the deployment's observer set (threshold, members, `set_epoch`
//! and the configured `observer_set_id`). The loader recomputes the set id and
//! refuses to start if it differs, or if this observer is not a member
//! (`ADDENDUM` section 7).
//!
//! Daemons are `{"url", "tls_fingerprint"}` (`xmr_pilot_json::DaemonEndpoint`):
//! plain HTTP only on 127.0.0.1, otherwise TLS pinned to one certificate.

use std::path::PathBuf;

use serde_json::Value;
use xmr_attest_protocol::{Network, Policy, Registry, MAINNET_GENESIS, STAGENET_GENESIS};
use xmr_pilot_json::{parse_daemon, parse_registry};
pub use xmr_pilot_json::DaemonEndpoint;
use xmr_pilot_json::strict_json::{self, object};

/// Monero's spendable age (`CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE`): an output
/// cannot be spent before it is this many blocks deep, so K is never lower.
pub const MIN_CONFIRMATIONS_FLOOR: u32 = 10;

#[derive(Debug, Clone)]
pub struct Config {
    pub observer_id: String,
    /// The Monero network this observer signs for: stagenet or regtest.
    pub network: Network,
    /// The daemon every check reads, and the wallet scans.
    pub daemon: DaemonEndpoint,
    /// A second daemon, run by another operator, that must agree about the
    /// deposit before the observer signs. Required on stagenet.
    pub cross_check_daemon: Option<DaemonEndpoint>,
    pub wallet_rpc_binary: PathBuf,
    pub wallet_rpc_port: u16,
    pub api_port: u16,
    /// The only `app_id` this observer signs for.
    pub app_id: String,
    /// Lowest `confirmations_required` this observer accepts (at least 10).
    pub min_confirmations: u32,
    /// Highest `amount_atomic` this observer accepts.
    pub max_amount_atomic: u64,
    /// Highest `not_after_lez_height` this observer accepts.
    pub max_not_after_lez_height: u64,
    /// Oldest acceptable tip, in seconds; 0 turns the check off (regtest only).
    pub max_tip_age_seconds: u64,
    /// How far below the daemon's height a bootstrap's restore height may be.
    pub restore_span_blocks: u64,
    /// How often signed agreements are re-checked for a reorg, in seconds.
    pub recheck_seconds: u64,
    pub registry: Registry,
}

const KEYS: [&str; 16] = [
    "observer_id",
    "network",
    "daemon",
    "cross_check_daemon",
    "wallet_rpc_binary",
    "wallet_rpc_port",
    "api_port",
    "app_id",
    "min_confirmations",
    "max_amount_atomic",
    "max_not_after_lez_height",
    "max_tip_age_seconds",
    "restore_span_blocks",
    "recheck_seconds",
    "deployment",
    "notes",
];

impl Config {
    pub fn parse(bytes: &[u8]) -> Result<Config, String> {
        let v = strict_json::parse(bytes)?;
        let o = object(&v, &KEYS, "config")?;
        let network = match o.str("network")? {
            "stagenet" => Network::Stagenet,
            "regtest" => Network::Regtest,
            other => return Err(format!("config.network: {other:?} is not supported by the alpha (stagenet or regtest)")),
        };
        let daemon = parse_daemon(o.value("daemon"), "config.daemon")?;
        let cross_check_daemon = match o.value("cross_check_daemon") {
            Value::Null => None,
            v => Some(parse_daemon(v, "config.cross_check_daemon")?),
        };
        if let Some(c) = &cross_check_daemon {
            if c.url == daemon.url {
                return Err("config.cross_check_daemon must be a different daemon".into());
            }
        }
        if network == Network::Stagenet && cross_check_daemon.is_none() {
            return Err("config.cross_check_daemon: required on stagenet (a second operator's node must agree)".into());
        }
        let min_confirmations = o.dec_u32("min_confirmations")?;
        if !(MIN_CONFIRMATIONS_FLOOR..=1000).contains(&min_confirmations) {
            return Err(format!("config.min_confirmations: expected {MIN_CONFIRMATIONS_FLOOR} to 1000"));
        }
        let max_amount_atomic = o.dec_u64("max_amount_atomic")?;
        if max_amount_atomic == 0 {
            return Err("config.max_amount_atomic: expected at least 1".into());
        }
        let restore_span_blocks = o.dec_u64("restore_span_blocks")?;
        let max_tip_age_seconds = o.dec_u64("max_tip_age_seconds")?;
        if network == Network::Stagenet && max_tip_age_seconds == 0 {
            return Err("config.max_tip_age_seconds: the stale-tip check may be off only for regtest".into());
        }
        let recheck_seconds = o.dec_u64("recheck_seconds")?;
        if !(1..=86_400).contains(&recheck_seconds) {
            return Err("config.recheck_seconds: expected 1 to 86400".into());
        }
        let registry = parse_registry(o.value("deployment"), "config.deployment")?;
        let observer_id = o.str("observer_id")?.to_string();
        if registry.public_key_of(&observer_id).is_none() {
            return Err(format!("config.observer_id {observer_id:?} is not in the deployment's observer set"));
        }
        let wallet_rpc_port = o.int_u16("wallet_rpc_port")?;
        let api_port = o.int_u16("api_port")?;
        if wallet_rpc_port == 0 || api_port == 0 || wallet_rpc_port == api_port {
            return Err("config: wallet_rpc_port and api_port must be distinct and non-zero".into());
        }
        o.str("notes")?;
        Ok(Config {
            observer_id,
            network,
            daemon,
            cross_check_daemon,
            wallet_rpc_binary: PathBuf::from(o.str("wallet_rpc_binary")?),
            wallet_rpc_port,
            api_port,
            app_id: o.str("app_id")?.to_string(),
            min_confirmations,
            max_amount_atomic,
            max_not_after_lez_height: o.dec_u64("max_not_after_lez_height")?,
            max_tip_age_seconds,
            restore_span_blocks,
            recheck_seconds,
            registry,
        })
    }

    pub fn policy(&self) -> Policy {
        match self.network {
            Network::Stagenet => Policy::StageA,
            _ => Policy::Development,
        }
    }

    /// The genesis hash the policy requires (`ADDENDUM` section 3).
    pub fn chain_id(&self) -> [u8; 32] {
        match self.network {
            Network::Stagenet => STAGENET_GENESIS,
            _ => MAINNET_GENESIS,
        }
    }

    pub fn observer_set_id(&self) -> [u8; 32] {
        self.registry.observer_set_id()
    }
}

/// `get_info.nettype` of a daemon on `network` (`ADDENDUM` section 3).
pub fn nettype_name(network: Network) -> &'static str {
    match network {
        Network::Mainnet => "mainnet",
        Network::Stagenet => "stagenet",
        Network::Testnet => "testnet",
        Network::Regtest => "fakechain",
    }
}
