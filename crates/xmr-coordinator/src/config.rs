//! `<data>/coordinator.json`: the coordinator's daemon and wallet, the
//! deployment's agreement defaults and observer set, where to reach each
//! observer, and how long one request to one observer may take.

use std::path::PathBuf;
use std::time::Duration;

use xmr_attest_protocol::{Network, Registry, MAINNET_GENESIS, STAGENET_GENESIS};
use xmr_monero::tls::{DaemonTls, Roots};
use xmr_pilot_json::{https_host_port, parse_daemon_tls, parse_registry, Daemon, EndpointTls};
use xmr_pilot_json::strict_json::{self, object};

#[derive(Debug, Clone)]
pub struct Endpoint {
    pub observer_id: String,
    /// `https://127.0.0.1:port`
    pub api_url: String,
    /// SHA-256 of the DER encoding of the observer API's certificate
    /// (`xmr-observer api-fingerprint`), the only certificate accepted there.
    pub tls_pin: [u8; 32],
    pub token_file: PathBuf,
}

/// The port of exactly `https://127.0.0.1:PORT`, the only form of observer
/// API URL: the API listens on loopback only, and a process that takes its
/// port while the observer is down must not receive the token or a
/// bootstrap's view key, so it is reached over TLS pinned to the observer's
/// certificate.
pub fn api_port(url: &str) -> Option<u16> {
    match https_host_port(url) {
        Some(("127.0.0.1", port)) => Some(port),
        _ => None,
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub network: Network,
    /// Loopback, pin mode, or (0.2.1, design 2.3 D6) CA mode with
    /// `"tls_roots"`.
    pub daemon: Daemon,
    pub wallet_rpc_binary: PathBuf,
    pub wallet_rpc_port: u16,
    pub app_id: String,
    pub confirmations_required: u32,
    pub not_after_lez_height: u64,
    pub registry: Registry,
    pub observers: Vec<Endpoint>,
    /// Phase D (`spec/LEZ-PROGRAMS-v1-alpha.md` sections 1 and 7.6): `create`
    /// does not return the recipient address, and `address` and `bootstrap`
    /// refuse until `agreements/<id>/lez-agreement.json` exists, which only
    /// `xmr-lez-admin create-agreement` writes. Optional key, default false:
    /// phase C's configurations leave it out and behave as before.
    pub lez_agreement_required: bool,
    /// How long one request to one observer may take (0.2.1, design 3.3
    /// D12): `"observer_timeout_seconds"`, optional, a u64 decimal string
    /// of 1 to [`MAX_OBSERVER_TIMEOUT_SECONDS`]; [`DEFAULT_OBSERVER_TIMEOUT_SECONDS`]
    /// when absent. The pilot writes 120 on stagenet and 60 in dev.
    pub observer_timeout: Duration,
}

/// The optional keys of `coordinator.json`.
const LEZ_AGREEMENT_REQUIRED: &str = "lez_agreement_required";
const OBSERVER_TIMEOUT_SECONDS: &str = "observer_timeout_seconds";
const OPTIONAL: [&str; 2] = [LEZ_AGREEMENT_REQUIRED, OBSERVER_TIMEOUT_SECONDS];

/// 0.2.0's agent waited up to 900 s; 0.2.1 asks in parallel (D11), so a
/// shorter limit costs nothing once t observers have answered (D12).
pub const DEFAULT_OBSERVER_TIMEOUT_SECONDS: u64 = 120;
pub const MAX_OBSERVER_TIMEOUT_SECONDS: u64 = 3600;

const KEYS: [&str; 9] = [
    "network",
    "daemon",
    "wallet_rpc_binary",
    "wallet_rpc_port",
    "app_id",
    "confirmations_required",
    "not_after_lez_height",
    "deployment",
    "observers",
];

impl Config {
    pub fn parse(bytes: &[u8]) -> Result<Config, String> {
        let v = strict_json::parse(bytes)?;
        // Exactly KEYS, plus each optional key that is present.
        let has = |k: &str| v.get(k).is_some();
        let mut keys = KEYS.to_vec();
        keys.extend(OPTIONAL.into_iter().filter(|k| has(k)));
        let o = object(&v, &keys, "config")?;
        let lez_agreement_required = if has(LEZ_AGREEMENT_REQUIRED) { o.bool(LEZ_AGREEMENT_REQUIRED)? } else { false };
        let observer_timeout_seconds = if has(OBSERVER_TIMEOUT_SECONDS) {
            let s = o.dec_u64(OBSERVER_TIMEOUT_SECONDS)?;
            if !(1..=MAX_OBSERVER_TIMEOUT_SECONDS).contains(&s) {
                return Err(format!("config.{OBSERVER_TIMEOUT_SECONDS}: expected 1 to {MAX_OBSERVER_TIMEOUT_SECONDS} seconds"));
            }
            s
        } else {
            DEFAULT_OBSERVER_TIMEOUT_SECONDS
        };
        let network = match o.str("network")? {
            "stagenet" => Network::Stagenet,
            "regtest" => Network::Regtest,
            other => return Err(format!("config.network: {other:?} is not supported by the alpha")),
        };
        let daemon = parse_daemon_tls(o.value("daemon"), "config.daemon")?;
        let registry = parse_registry(o.value("deployment"), "config.deployment")?;
        let mut observers: Vec<Endpoint> = Vec::new();
        for item in o.array("observers")? {
            let e = object(item, &["observer_id", "api_url", "tls_fingerprint", "token_file"], "config.observers[]")?;
            let observer_id = e.str("observer_id")?.to_string();
            if registry.public_key_of(&observer_id).is_none() {
                return Err(format!("config.observers: {observer_id:?} is not in the deployment's observer set"));
            }
            let api_url = e.str("api_url")?.to_string();
            if api_port(&api_url).is_none() {
                return Err(
                    "config.observers[].api_url: expected exactly https://127.0.0.1:PORT (observer APIs are loopback only and reached over pinned TLS)"
                        .into(),
                );
            }
            let tls_pin = e.hex32("tls_fingerprint")?;
            let token_file = PathBuf::from(e.str("token_file")?);
            // One entry per observer: the attest loop counts entries as
            // distinct observers, so two entries reaching one observer (an id,
            // URL, certificate or token copied with the entry) would count it
            // twice and report a bootstrap to an observer that never got it.
            for (what, twice) in [
                ("observer_id", observers.iter().any(|o| o.observer_id == observer_id)),
                ("api_url", observers.iter().any(|o| o.api_url == api_url)),
                ("tls_fingerprint", observers.iter().any(|o| o.tls_pin == tls_pin)),
                ("token_file", observers.iter().any(|o| o.token_file == token_file)),
            ] {
                if twice {
                    return Err(format!("config.observers: the {what} of {observer_id:?} appears twice"));
                }
            }
            observers.push(Endpoint { observer_id, api_url, tls_pin, token_file });
        }
        let confirmations_required = o.dec_u32("confirmations_required")?;
        Ok(Config {
            network,
            daemon,
            wallet_rpc_binary: PathBuf::from(o.str("wallet_rpc_binary")?),
            wallet_rpc_port: o.int_u16("wallet_rpc_port")?,
            app_id: o.str("app_id")?.to_string(),
            confirmations_required,
            not_after_lez_height: o.dec_u64("not_after_lez_height")?,
            registry,
            observers,
            lez_agreement_required,
            observer_timeout: Duration::from_secs(observer_timeout_seconds),
        })
    }

    /// The daemon's TLS check for xmr-monero: `None` for loopback, the pin,
    /// or the compiled-in root set and the URL's host (CA mode).
    pub fn daemon_tls(&self) -> Result<Option<DaemonTls>, String> {
        daemon_tls(&self.daemon)
    }

    pub fn chain_id(&self) -> [u8; 32] {
        match self.network {
            Network::Stagenet => STAGENET_GENESIS,
            _ => MAINNET_GENESIS,
        }
    }

    pub fn nettype(&self) -> &'static str {
        match self.network {
            Network::Stagenet => "stagenet",
            _ => "fakechain",
        }
    }
}

/// [`Config::daemon_tls`] (C2a's conversion: no shared crate can hold it).
pub fn daemon_tls(d: &Daemon) -> Result<Option<DaemonTls>, String> {
    Ok(match d.tls {
        None => None,
        Some(EndpointTls::Pin(pin)) => Some(DaemonTls::Pin(pin)),
        Some(EndpointTls::Roots(r)) => Some(DaemonTls::Ca {
            roots: Roots::from_name(r.name()).ok_or_else(|| format!("config.daemon.tls_roots: {:?} is not compiled into this program", r.name()))?,
            host: d.host().to_string(),
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use xmr_attest_protocol::{bip340, hex, Observer};

    fn config_json(observers: serde_json::Value) -> serde_json::Value {
        let reg = Registry::new(
            3,
            (1..=5u8).map(|i| Observer { observer_id: format!("observer-{i}"), public_key: bip340::public_key(&[i; 32]).unwrap() }).collect(),
            1,
        )
        .unwrap();
        json!({
            "network": "regtest",
            "daemon": {"url": "http://127.0.0.1:18081", "tls_fingerprint": ""},
            "wallet_rpc_binary": "/x", "wallet_rpc_port": 18300, "app_id": "a",
            "confirmations_required": "10", "not_after_lez_height": "100",
            "deployment": xmr_pilot_json::registry_json(&reg),
            "observers": observers,
        })
    }

    fn config(observers: serde_json::Value) -> Result<Config, String> {
        Config::parse(config_json(observers).to_string().as_bytes())
    }

    #[test]
    fn lez_agreement_required_option() {
        // Absent, as in every phase C configuration: false.
        assert!(!config(json!([ep(1)])).expect("option absent").lez_agreement_required);
        for (value, expected) in [(json!(true), true), (json!(false), false)] {
            let mut v = config_json(json!([ep(1)]));
            v["lez_agreement_required"] = value;
            assert_eq!(Config::parse(v.to_string().as_bytes()).expect("a boolean").lez_agreement_required, expected);
        }
        // A JSON boolean only.
        for bad in [json!("true"), json!(1), json!(null)] {
            let mut v = config_json(json!([ep(1)]));
            v["lez_agreement_required"] = bad.clone();
            let err = Config::parse(v.to_string().as_bytes()).unwrap_err();
            assert!(err.contains("config.lez_agreement_required: expected true or false"), "{bad}: {err}");
        }
        // Every other key is still exact, and a duplicate is refused.
        let mut v = config_json(json!([ep(1)]));
        v["lez_agreement_requird"] = json!(true);
        let err = Config::parse(v.to_string().as_bytes()).unwrap_err();
        assert!(err.contains("unknown key \"lez_agreement_requird\""), "{err}");
        let dup = config_json(json!([ep(1)]))
            .to_string()
            .replacen('{', r#"{"lez_agreement_required":true,"lez_agreement_required":false,"#, 1);
        assert!(Config::parse(dup.as_bytes()).unwrap_err().contains("duplicate key"));
    }

    /// An entry for observer `i` with its own URL, certificate and token.
    fn ep(i: u8) -> serde_json::Value {
        json!({
            "observer_id": format!("observer-{i}"),
            "api_url": format!("https://127.0.0.1:{}", 18570 + u16::from(i)),
            "tls_fingerprint": hex::encode(&[i; 32]),
            "token_file": format!("/data/observer-{i}/secrets/api.token"),
        })
    }

    fn with(mut entry: serde_json::Value, key: &str, value: &str) -> serde_json::Value {
        entry[key] = json!(value);
        entry
    }

    #[test]
    fn observer_endpoints() {
        let c = config(json!([ep(1), ep(2)])).expect("two observers");
        assert_eq!((c.observers[1].api_url.as_str(), c.observers[1].tls_pin), ("https://127.0.0.1:18572", [2; 32]));
        assert!(config(json!([ep(9)])).unwrap_err().contains("not in the deployment's observer set"));
        // Plain HTTP (what a configuration written before the API moved to
        // TLS holds), another host, userinfo, a path, a padded port.
        for bad in [
            "http://127.0.0.1:18571",
            "https://localhost:18571",
            "https://127.0.0.2:18571",
            "https://127.0.0.1:1@observer.example:8080",
            "https://127.0.0.1:18571/",
            "https://127.0.0.1:018571",
        ] {
            let err = config(json!([with(ep(1), "api_url", bad)])).unwrap_err();
            assert!(err.contains("expected exactly https://127.0.0.1:PORT"), "{bad}: {err}");
        }
        // The pin is required: 64 lowercase hex characters.
        for bad in [String::new(), "AB".repeat(32), "ab".repeat(31)] {
            let err = config(json!([with(ep(1), "tls_fingerprint", &bad)])).unwrap_err();
            assert!(err.contains("tls_fingerprint: expected 64 lowercase hex characters"), "{bad}: {err}");
        }
        let mut unpinned = ep(1);
        unpinned.as_object_mut().unwrap().remove("tls_fingerprint");
        assert!(config(json!([unpinned])).unwrap_err().contains("missing key \"tls_fingerprint\""));
    }

    #[test]
    fn observer_timeout_seconds_option() {
        // Absent (every 0.2.0 configuration): 120 s.
        assert_eq!(config(json!([ep(1)])).expect("absent").observer_timeout, Duration::from_secs(120));
        for (value, secs) in [("60", 60), ("120", 120), ("1", 1), ("3600", 3600)] {
            let mut v = config_json(json!([ep(1)]));
            v["observer_timeout_seconds"] = json!(value);
            assert_eq!(Config::parse(v.to_string().as_bytes()).expect(value).observer_timeout, Duration::from_secs(secs));
        }
        // A u64 decimal string only, as every seconds value in the configs.
        for bad in [json!(60), json!("060"), json!("-1"), json!(""), json!("1e2"), json!(null), json!(true)] {
            let mut v = config_json(json!([ep(1)]));
            v["observer_timeout_seconds"] = bad.clone();
            let err = Config::parse(v.to_string().as_bytes()).unwrap_err();
            assert!(err.contains("config.observer_timeout_seconds: expected"), "{bad}: {err}");
        }
        for bad in ["0", "3601", "18446744073709551615"] {
            let mut v = config_json(json!([ep(1)]));
            v["observer_timeout_seconds"] = json!(bad);
            let err = Config::parse(v.to_string().as_bytes()).unwrap_err();
            assert!(err.contains("expected 1 to 3600 seconds"), "{bad}: {err}");
        }
        // With the other option too; a misspelling and a duplicate are refused.
        let mut v = config_json(json!([ep(1)]));
        v["observer_timeout_seconds"] = json!("60");
        v["lez_agreement_required"] = json!(true);
        let c = Config::parse(v.to_string().as_bytes()).expect("both options");
        assert!(c.lez_agreement_required && c.observer_timeout == Duration::from_secs(60));
        let mut v = config_json(json!([ep(1)]));
        v["observer_timeout_second"] = json!("60");
        assert!(Config::parse(v.to_string().as_bytes()).unwrap_err().contains("unknown key \"observer_timeout_second\""));
        let dup = config_json(json!([ep(1)]))
            .to_string()
            .replacen('{', r#"{"observer_timeout_seconds":"60","observer_timeout_seconds":"120","#, 1);
        assert!(Config::parse(dup.as_bytes()).unwrap_err().contains("duplicate key"));
    }

    #[test]
    fn daemon_in_each_mode() {
        let parse = |daemon: serde_json::Value| {
            let mut v = config_json(json!([ep(1)]));
            v["daemon"] = daemon;
            Config::parse(v.to_string().as_bytes())
        };
        let c = parse(json!({"url": "http://127.0.0.1:18081", "tls_fingerprint": ""})).expect("loopback");
        assert!(c.daemon.is_loopback());
        assert_eq!(c.daemon_tls(), Ok(None));
        let c = parse(json!({"url": "https://node.example:38081", "tls_fingerprint": "ab".repeat(32)})).expect("pin");
        assert!(!c.daemon.is_loopback());
        assert_eq!(c.daemon_tls(), Ok(Some(DaemonTls::Pin([0xab; 32]))));
        for (name, roots) in [("kernal", Roots::Kernal), ("boldsuck", Roots::Boldsuck)] {
            let c = parse(json!({"url": "https://stagenet.xmr.kernal.eu:38089", "tls_fingerprint": "", "tls_roots": name})).expect(name);
            // CA mode has no pin, and is still not loopback (the wallet RPC
            // must use TLS and not trust the node).
            assert!(!c.daemon.is_loopback() && c.daemon.tls_pin().is_none());
            assert_eq!(c.daemon_tls(), Ok(Some(DaemonTls::Ca { roots, host: "stagenet.xmr.kernal.eu".into() })));
            assert_eq!(c.daemon.host_port(), "stagenet.xmr.kernal.eu:38089");
        }
        for bad in [
            json!({"url": "https://a.example:1", "tls_fingerprint": "ab".repeat(32), "tls_roots": "kernal"}),
            json!({"url": "http://127.0.0.1:1", "tls_fingerprint": "", "tls_roots": "kernal"}),
            json!({"url": "https://a.example:1", "tls_fingerprint": "", "tls_roots": "mozilla"}),
            json!({"url": "https://a.example:1", "tls_fingerprint": ""}),
            json!({"url": "http://node.example:1", "tls_fingerprint": ""}),
        ] {
            assert!(parse(bad.clone()).is_err(), "{bad}");
        }
    }

    /// Every root set the endpoint JSON can name is compiled into
    /// xmr-monero under the same name (C2a's suggestion).
    #[test]
    fn every_tls_roots_name_maps_to_a_compiled_in_set() {
        for r in xmr_pilot_json::TlsRoots::ALL {
            let d = Daemon { url: "https://h.example:1".into(), tls: Some(EndpointTls::Roots(r)) };
            match daemon_tls(&d) {
                Ok(Some(DaemonTls::Ca { roots, host })) => assert_eq!((roots.name(), host.as_str()), (r.name(), "h.example")),
                other => panic!("{}: {other:?}", r.name()),
            }
        }
        assert_eq!(Roots::ALL.len(), xmr_pilot_json::TlsRoots::ALL.len());
    }

    #[test]
    fn one_entry_per_observer() {
        // A copied entry that keeps observer 1's id, URL, certificate or
        // token: the attest loop would count observer 1 twice.
        for key in ["observer_id", "api_url", "tls_fingerprint", "token_file"] {
            let copied = with(ep(2), key, ep(1)[key].as_str().unwrap());
            let err = config(json!([ep(1), copied])).unwrap_err();
            assert!(err.contains(&format!("the {key} of")) && err.contains("appears twice"), "{key}: {err}");
        }
    }
}
