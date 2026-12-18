//! The observer's non-secret configuration, `<data>/observer.json`.
//!
//! It embeds the deployment's observer set (threshold, members, `set_epoch`
//! and the configured `observer_set_id`). The loader recomputes the set id and
//! refuses to start if it differs, or if this observer is not a member
//! (`ADDENDUM` section 7).
//!
//! Daemons are `{"url", "tls_fingerprint"}`, plus `"tls_roots"` for a node
//! checked by its certificate authority (0.2.1, design 2.3 D6;
//! `xmr_pilot_json::parse_daemon_tls`): plain HTTP only on 127.0.0.1,
//! otherwise TLS pinned to one certificate, or (CA mode) a chain to a root
//! set compiled into xmr-monero that names the URL's host.

use std::path::PathBuf;

use serde_json::Value;
use xmr_attest_protocol::{Network, Policy, Registry, MAINNET_GENESIS, STAGENET_GENESIS};
use xmr_monero::tls::{DaemonTls, Roots};
use xmr_pilot_json::strict_json::{self, object};
use xmr_pilot_json::{https_host_port, loopback_http_port, parse_daemon_tls, parse_registry, EndpointTls};

/// A daemon of `observer.json`, its TLS check ready for
/// `DaemonClient::with_tls`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonEndpoint {
    pub url: String,
    /// The TLS check: `None` exactly for `http://127.0.0.1:PORT`; a pin; or
    /// (0.2.1, CA mode) a compiled-in root set and the URL's host. The field
    /// keeps its 0.2.0 name because `service_tests.rs` builds this struct
    /// (`tls_pin: None`); it is not only a pin any more.
    pub tls_pin: Option<DaemonTls>,
}

impl DaemonEndpoint {
    /// A daemon the operator runs on this machine, `http://127.0.0.1:PORT`:
    /// read from the URL, never from the absence of a pin (0.2.1 security
    /// fix), so a CA-mode node keeps the wallet RPC's TLS and is never a
    /// trusted daemon.
    pub fn is_loopback(&self) -> bool {
        loopback_http_port(&self.url).is_some()
    }

    /// `host:port`, as `monero-wallet-rpc --daemon-address` wants it.
    pub fn host_port(&self) -> &str {
        self.url.split_once("://").map(|(_, hp)| hp).unwrap_or(&self.url)
    }

    /// The configured pin, in pin mode only.
    pub fn pin(&self) -> Option<[u8; 32]> {
        match self.tls_pin {
            Some(DaemonTls::Pin(pin)) => Some(pin),
            _ => None,
        }
    }

    /// In CA mode: the root set, and the host and port to verify.
    pub fn ca(&self) -> Option<(Roots, &str, u16)> {
        match &self.tls_pin {
            Some(DaemonTls::Ca { roots, host }) => {
                let (url_host, port) = https_host_port(&self.url)?;
                (url_host == host).then_some((*roots, host.as_str(), port))
            }
            _ => None,
        }
    }
}

/// A daemon endpoint (`xmr_pilot_json::parse_daemon_tls`: all three forms,
/// strict), with a `tls_roots` name turned into the compiled-in root set and
/// the URL's host.
pub fn parse_endpoint(v: &Value, path: &str) -> Result<DaemonEndpoint, String> {
    let d = parse_daemon_tls(v, path)?;
    let tls = match d.tls {
        None => None,
        Some(EndpointTls::Pin(pin)) => Some(DaemonTls::Pin(pin)),
        Some(EndpointTls::Roots(r)) => {
            let roots = Roots::from_name(r.name()).ok_or_else(|| format!("{path}.tls_roots: {:?} is not compiled into this observer", r.name()))?;
            Some(DaemonTls::Ca { roots, host: d.host().to_string() })
        }
    };
    Ok(DaemonEndpoint { url: d.url, tls_pin: tls })
}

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
        let daemon = parse_endpoint(o.value("daemon"), "config.daemon")?;
        let cross_check_daemon = match o.value("cross_check_daemon") {
            Value::Null => None,
            v => Some(parse_endpoint(v, "config.cross_check_daemon")?),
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use xmr_pilot_json::TlsRoots;

    #[test]
    fn every_tls_roots_name_is_a_compiled_in_root_set_and_back() {
        for r in TlsRoots::ALL {
            assert_eq!(Roots::from_name(r.name()).map(Roots::name), Some(r.name()));
        }
        for r in Roots::ALL {
            assert_eq!(TlsRoots::from_name(r.name()).map(TlsRoots::name), Some(r.name()));
        }
    }

    #[test]
    fn the_three_daemon_forms() {
        let local = parse_endpoint(&json!({"url": "http://127.0.0.1:18081", "tls_fingerprint": ""}), "d").unwrap();
        assert_eq!(local, DaemonEndpoint { url: "http://127.0.0.1:18081".into(), tls_pin: None });
        assert!(local.is_loopback());
        assert_eq!((local.pin(), local.ca(), local.host_port()), (None, None, "127.0.0.1:18081"));

        let fp = "ab".repeat(32);
        let pinned = parse_endpoint(&json!({"url": "https://node.example:38081", "tls_fingerprint": fp}), "d").unwrap();
        assert_eq!(pinned.tls_pin, Some(DaemonTls::Pin([0xab; 32])));
        assert!(!pinned.is_loopback());
        assert_eq!((pinned.pin(), pinned.ca(), pinned.host_port()), (Some([0xab; 32]), None, "node.example:38081"));

        let ca = json!({"url": "https://stagenet.xmr.kernal.eu:38089", "tls_fingerprint": "", "tls_roots": "kernal"});
        let ca = parse_endpoint(&ca, "d").unwrap();
        assert_eq!(ca.tls_pin, Some(DaemonTls::Ca { roots: Roots::Kernal, host: "stagenet.xmr.kernal.eu".into() }));
        // Not loopback: the wallet RPC keeps TLS and never trusts it.
        assert!(!ca.is_loopback());
        assert_eq!(ca.pin(), None);
        assert_eq!(ca.ca(), Some((Roots::Kernal, "stagenet.xmr.kernal.eu", 38089)));
        let b = json!({"url": "https://xmr-lux.boldsuck.org:38081", "tls_fingerprint": "", "tls_roots": "boldsuck"});
        assert_eq!(parse_endpoint(&b, "d").unwrap().ca(), Some((Roots::Boldsuck, "xmr-lux.boldsuck.org", 38081)));
    }

    #[test]
    fn daemon_forms_that_are_refused() {
        let fp = "ab".repeat(32);
        for (bad, why) in [
            (json!({"url": "http://127.0.0.1:18081", "tls_fingerprint": "", "tls_roots": "kernal"}), "plain http"),
            (json!({"url": "https://node.example:38081", "tls_fingerprint": fp, "tls_roots": "kernal"}), "exclude each other"),
            (json!({"url": "https://node.example:38081", "tls_fingerprint": "", "tls_roots": "mozilla"}), "tls_roots"),
            (json!({"url": "https://node.example:38081", "tls_fingerprint": ""}), "tls_fingerprint"),
            (json!({"url": "https://node.example:38081", "tls_roots": "kernal"}), "tls_fingerprint"),
            (json!({"url": "https://node.example:38081", "tls_fingerprint": "", "tls_roots": "kernal", "tls_ca_file": "/x"}), "tls_ca_file"),
            (json!({"url": "http://node.example:18081", "tls_fingerprint": ""}), "plain http"),
        ] {
            let e = parse_endpoint(&bad, "config.daemon").expect_err(why);
            assert!(e.contains(why), "{bad}: {e}");
        }
    }
}
