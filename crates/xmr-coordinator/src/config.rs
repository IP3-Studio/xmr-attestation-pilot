//! `<data>/coordinator.json`: the coordinator's daemon and wallet, the
//! deployment's agreement defaults and observer set, and where to reach
//! each observer.

use std::path::PathBuf;

use xmr_attest_protocol::{Network, Registry, MAINNET_GENESIS, STAGENET_GENESIS};
use xmr_pilot_json::{https_host_port, parse_daemon, parse_registry, DaemonEndpoint};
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
    pub daemon: DaemonEndpoint,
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
}

/// The one optional key of `coordinator.json`.
const LEZ_AGREEMENT_REQUIRED: &str = "lez_agreement_required";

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
        // Exactly KEYS, plus the optional key when it is present.
        let has_lez_option = v.get(LEZ_AGREEMENT_REQUIRED).is_some();
        let mut keys = KEYS.to_vec();
        if has_lez_option {
            keys.push(LEZ_AGREEMENT_REQUIRED);
        }
        let o = object(&v, &keys, "config")?;
        let lez_agreement_required = if has_lez_option { o.bool(LEZ_AGREEMENT_REQUIRED)? } else { false };
        let network = match o.str("network")? {
            "stagenet" => Network::Stagenet,
            "regtest" => Network::Regtest,
            other => return Err(format!("config.network: {other:?} is not supported by the alpha")),
        };
        let daemon = parse_daemon(o.value("daemon"), "config.daemon")?;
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
        })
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
