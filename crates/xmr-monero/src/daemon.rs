//! Typed calls to a `monerod` RPC endpoint. Every call used here is allowed
//! by a restricted RPC (checked against public stagenet operators on
//! 2026-12-09), so observers can use public nodes.
//!
//! Every reply is checked for `status` "OK" and `untrusted` false. A monerod
//! started with `--bootstrap-daemon-address` answers from another node while
//! it is more than 10 blocks behind, marks those replies `untrusted: true`,
//! and reports that node's `synchronized` (`core_rpc_server.cpp`,
//! `use_bootstrap_daemon_if_necessary`); such replies are refused.
//!
//! A non-loopback daemon is reached over TLS, pinned to one certificate or
//! checked by a compiled-in root set and its host name
//! ([`crate::tls::DaemonTls`]).
//!
//! No connection is kept open between calls. monerod accepts at most three
//! RPC connections per public IPv4 address by default
//! (`DEFAULT_RPC_MAX_CONNECTIONS_PER_PUBLIC_IP`, `cryptonote_config.h`), and
//! every observer and the coordinator on one machine share its public
//! address. Idle keep-alive connections from the observers' own clients
//! filled a public node's three slots in the stagenet dry run, and the
//! observer whose wallet scans from that node was refused ("no connection to
//! daemon") until they timed out.

use std::time::Duration;

use serde_json::{json, Value};

use crate::hex32;
use crate::tls::DaemonTls;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonError {
    /// No answer: connection, TLS, timeout or HTTP failure. Retryable.
    Unreachable(String),
    /// The daemon answered with an RPC error or a status other than OK.
    Rpc(String),
    /// The reply came from another node (`untrusted: true`).
    Untrusted(String),
    /// The answer did not have the expected shape.
    Malformed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonInfo {
    pub nettype: String,
    pub height: u64,
    pub target_height: u64,
    pub synchronized: bool,
    pub busy_syncing: bool,
}

/// A main-chain block header: its hash and its depth below the tip, both
/// computed by the daemon in the same call (`depth` + 1 = confirmations).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockHeader {
    pub hash: [u8; 32],
    pub depth: u64,
}

/// A transaction as the daemon decodes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxInfo {
    pub in_pool: bool,
    pub double_spend_seen: bool,
    /// `None` while the transaction is in the pool.
    pub block_height: Option<u64>,
    /// Global output indices, one per output, once mined.
    pub output_indices: Vec<u64>,
    pub unlock_time: u64,
    /// `vin[0]` is a `gen` input.
    pub is_coinbase: bool,
    /// One-time output keys in `vout` order.
    pub output_keys: Vec<[u8; 32]>,
}

pub struct DaemonClient {
    base: String,
    agent: ureq::Agent,
}

/// The host of `scheme://host[:port][/...]`, without brackets.
fn url_host(url: &str) -> &str {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let authority = rest.split('/').next().unwrap_or(rest);
    match authority.rsplit_once(':') {
        Some((h, port)) if port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => authority,
    }
    .trim_start_matches('[')
    .trim_end_matches(']')
}

fn malformed(what: &str) -> DaemonError {
    DaemonError::Malformed(what.to_string())
}

fn u64_at(v: &Value, k: &str) -> Result<u64, DaemonError> {
    v[k].as_u64().ok_or_else(|| malformed(k))
}

fn bool_at(v: &Value, k: &str) -> Result<bool, DaemonError> {
    v[k].as_bool().ok_or_else(|| malformed(k))
}

/// `status` must be "OK" and `untrusted` must not be true.
fn check_reply(what: &str, v: &Value) -> Result<(), DaemonError> {
    if v.get("untrusted").and_then(Value::as_bool) == Some(true) {
        return Err(DaemonError::Untrusted(format!("{what}: reply relayed from a bootstrap daemon")));
    }
    match v.get("status").and_then(Value::as_str) {
        Some("OK") => Ok(()),
        Some(other) => Err(DaemonError::Rpc(format!("{what}: status {other:?}"))),
        None => Err(malformed("status")),
    }
}

impl DaemonClient {
    /// `base` is `http://host:port` (loopback daemons) or `https://host:port`
    /// with `tls_pin`, the SHA-256 of the daemon's certificate (pin mode).
    /// [`DaemonClient::with_tls`] also takes CA mode.
    pub fn new(base: &str, timeout: Duration, tls_pin: Option<[u8; 32]>) -> Result<Self, String> {
        Self::with_tls(base, timeout, tls_pin.map(DaemonTls::Pin).as_ref())
    }

    /// `base` is `http://host:port` (loopback daemons; `tls` is `None`) or
    /// `https://host:port` with `tls`: the SHA-256 of the daemon's
    /// certificate, or a root set and the URL's host (CA mode).
    pub fn with_tls(base: &str, timeout: Duration, tls: Option<&DaemonTls>) -> Result<Self, String> {
        let base = base.trim_end_matches('/').to_string();
        let config = if base.starts_with("https://") {
            let tls = tls.ok_or("an https daemon needs a pinned certificate fingerprint or a CA root set")?;
            if let DaemonTls::Ca { host, .. } = tls {
                let url_host = url_host(&base);
                if !url_host.eq_ignore_ascii_case(host) {
                    return Err(format!("the CA check is for {host}, but the daemon URL's host is {url_host}"));
                }
            }
            Some(tls.client_config()?)
        } else if base.starts_with("http://") {
            if tls.is_some() {
                return Err(format!("a plain http daemon takes no TLS setting: {base}"));
            }
            None
        } else {
            return Err(format!("daemon URL must start with http:// or https://: {base}"));
        };
        Ok(Self::with_tls_config(base, timeout, config))
    }

    /// The client for `base` (no trailing slash), with `config` for https.
    fn with_tls_config(base: String, timeout: Duration, config: Option<std::sync::Arc<rustls::ClientConfig>>) -> Self {
        let mut builder = ureq::AgentBuilder::new()
            .timeout(timeout)
            .redirects(0)
            .max_idle_connections(0)
            .max_idle_connections_per_host(0);
        if let Some(config) = config {
            builder = builder.tls_config(config);
        }
        DaemonClient { base, agent: builder.build() }
    }

    fn post(&self, path: &str, body: Value) -> Result<Value, DaemonError> {
        let url = format!("{}/{path}", self.base);
        let resp = self.agent.post(&url).send_json(body).map_err(|e| DaemonError::Unreachable(e.to_string()))?;
        resp.into_json::<Value>().map_err(|e| DaemonError::Unreachable(e.to_string()))
    }

    fn json_rpc(&self, method: &str, params: Value) -> Result<Value, DaemonError> {
        let reply = self.post("json_rpc", json!({"jsonrpc": "2.0", "id": "0", "method": method, "params": params}))?;
        if let Some(e) = reply.get("error") {
            return Err(DaemonError::Rpc(format!("{method}: {e}")));
        }
        let result = reply.get("result").cloned().ok_or_else(|| malformed("result"))?;
        check_reply(method, &result)?;
        Ok(result)
    }

    pub fn info(&self) -> Result<DaemonInfo, DaemonError> {
        let r = self.json_rpc("get_info", json!({}))?;
        Ok(DaemonInfo {
            nettype: r["nettype"].as_str().ok_or_else(|| malformed("nettype"))?.to_string(),
            height: u64_at(&r, "height")?,
            target_height: u64_at(&r, "target_height")?,
            synchronized: bool_at(&r, "synchronized")?,
            busy_syncing: r["busy_syncing"].as_bool().unwrap_or(false),
        })
    }

    pub fn hard_fork_version(&self) -> Result<u64, DaemonError> {
        u64_at(&self.json_rpc("hard_fork_info", json!({}))?, "version")
    }

    pub fn last_block_timestamp(&self) -> Result<u64, DaemonError> {
        u64_at(&self.json_rpc("get_last_block_header", json!({}))?["block_header"], "timestamp")
    }

    pub fn block_header_at(&self, height: u64) -> Result<BlockHeader, DaemonError> {
        let r = self.json_rpc("get_block_header_by_height", json!({"height": height}))?;
        let h = &r["block_header"];
        if h["height"].as_u64() != Some(height) {
            return Err(malformed("block_header.height"));
        }
        Ok(BlockHeader {
            hash: h["hash"].as_str().and_then(hex32).ok_or_else(|| malformed("block_header.hash"))?,
            depth: u64_at(h, "depth")?,
        })
    }

    pub fn block_hash_at(&self, height: u64) -> Result<[u8; 32], DaemonError> {
        Ok(self.block_header_at(height)?.hash)
    }

    pub fn block_tx_hashes(&self, block_hash: &[u8; 32]) -> Result<Vec<[u8; 32]>, DaemonError> {
        let r = self.json_rpc("get_block", json!({"hash": xmr_attest_protocol::hex::encode(block_hash)}))?;
        match r.get("tx_hashes") {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(list) => list
                .as_array()
                .ok_or_else(|| malformed("tx_hashes"))?
                .iter()
                .map(|h| h.as_str().and_then(hex32).ok_or_else(|| malformed("tx_hashes[]")))
                .collect(),
        }
    }

    /// The decoded transaction, or `None` if the daemon does not know it.
    pub fn transaction(&self, txid: &[u8; 32]) -> Result<Option<TxInfo>, DaemonError> {
        let id = xmr_attest_protocol::hex::encode(txid);
        let r = self.post("get_transactions", json!({"txs_hashes": [id], "decode_as_json": true}))?;
        check_reply("get_transactions", &r)?;
        let Some(tx) = r["txs"].as_array().and_then(|a| a.first()) else {
            return Ok(None);
        };
        if tx["tx_hash"].as_str() != Some(id.as_str()) {
            return Err(malformed("tx_hash"));
        }
        let as_json = tx["as_json"].as_str().filter(|s| !s.is_empty()).ok_or_else(|| malformed("as_json"))?;
        let body: Value = serde_json::from_str(as_json).map_err(|_| malformed("as_json body"))?;
        let in_pool = bool_at(tx, "in_pool")?;
        let block_height = if in_pool { None } else { Some(u64_at(tx, "block_height")?) };
        let output_indices = match tx.get("output_indices") {
            None | Some(Value::Null) => Vec::new(),
            Some(v) => v
                .as_array()
                .ok_or_else(|| malformed("output_indices"))?
                .iter()
                .map(|i| i.as_u64().ok_or_else(|| malformed("output_indices[]")))
                .collect::<Result<_, _>>()?,
        };
        let vin = body["vin"].as_array().ok_or_else(|| malformed("vin"))?;
        let is_coinbase = vin.first().map_or(false, |i| i.get("gen").is_some());
        let output_keys = body["vout"]
            .as_array()
            .ok_or_else(|| malformed("vout"))?
            .iter()
            .map(|o| {
                let t = &o["target"];
                t["tagged_key"]["key"].as_str().or_else(|| t["key"].as_str()).and_then(hex32).ok_or_else(|| malformed("vout[].target key"))
            })
            .collect::<Result<_, _>>()?;
        Ok(Some(TxInfo {
            in_pool,
            double_spend_seen: tx["double_spend_seen"].as_bool().unwrap_or(false),
            block_height,
            output_indices,
            unlock_time: u64_at(&body, "unlock_time")?,
            is_coinbase,
            output_keys,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::Roots;

    #[test]
    fn reply_checks() {
        assert_eq!(check_reply("x", &json!({"status": "OK", "untrusted": false})), Ok(()));
        assert!(matches!(check_reply("x", &json!({"status": "OK", "untrusted": true})), Err(DaemonError::Untrusted(_))));
        assert!(matches!(check_reply("x", &json!({"status": "BUSY", "untrusted": false})), Err(DaemonError::Rpc(_))));
        assert!(matches!(check_reply("x", &json!({"untrusted": false})), Err(DaemonError::Malformed(_))));
        assert!(DaemonClient::new("https://example.invalid:1", Duration::from_secs(1), None).is_err());
        assert!(DaemonClient::new("ftp://example.invalid:1", Duration::from_secs(1), None).is_err());
    }

    #[test]
    fn tls_settings_by_url() {
        let t = Duration::from_secs(1);
        let pin = DaemonTls::Pin([7; 32]);
        let ca = |host: &str| DaemonTls::Ca { roots: Roots::Kernal, host: host.into() };
        assert!(DaemonClient::with_tls("http://127.0.0.1:18081", t, None).is_ok());
        assert!(DaemonClient::with_tls("https://node.example:38089", t, Some(&pin)).is_ok());
        assert!(DaemonClient::with_tls("https://node.example:38089", t, None).is_err());
        assert!(DaemonClient::with_tls("https://stagenet.xmr.kernal.eu:38089", t, Some(&ca("stagenet.xmr.kernal.eu"))).is_ok());
        assert!(DaemonClient::with_tls("https://stagenet.xmr.kernal.eu:38089/", t, Some(&ca("stagenet.xmr.kernal.eu"))).is_ok());
        assert!(DaemonClient::with_tls("https://xmr-lux.boldsuck.org:38081", t, Some(&DaemonTls::Ca { roots: Roots::Boldsuck, host: "xmr-lux.boldsuck.org".into() })).is_ok());
        // The CA check is for the URL's own host only.
        let e = DaemonClient::with_tls("https://evil.example:38089", t, Some(&ca("stagenet.xmr.kernal.eu"))).err().unwrap();
        assert!(e.contains("evil.example"), "{e}");
        assert!(DaemonClient::with_tls("https://stagenet.xmr.kernal.eu.evil.example:38089", t, Some(&ca("stagenet.xmr.kernal.eu"))).is_err());
        // Plain http takes no TLS setting.
        assert!(DaemonClient::with_tls("http://127.0.0.1:18081", t, Some(&pin)).is_err());
        assert!(DaemonClient::with_tls("http://127.0.0.1:18081", t, Some(&ca("127.0.0.1"))).is_err());
        // `new` is pin mode, as in 0.2.0.
        assert!(DaemonClient::new("https://node.example:38089", t, Some([7; 32])).is_ok());
        assert!(DaemonClient::new("http://127.0.0.1:18081", t, None).is_ok());
        assert_eq!(url_host("https://a.example:1/x"), "a.example");
        assert_eq!(url_host("https://a.example"), "a.example");
        assert_eq!(url_host("https://[::1]:1"), "::1");
    }

    /// A daemon client in CA mode against a local TLS daemon stand-in
    /// (127.0.0.1:19301-19302, this task's port block): ureq makes the
    /// connection for the URL's host, which the check accepts; a wrong-host
    /// certificate is refused before any request is sent. Ignored by
    /// default (it binds ports); run it outside the sandbox with
    /// `cargo test -p xmr-monero daemon::tests -- --ignored`.
    #[test]
    #[ignore = "binds 127.0.0.1:19301-19302"]
    fn e2e_ca_mode_daemon_client() {
        use std::net::{Ipv4Addr, TcpListener};

        use crate::tls::testing::{serve, TestPki};

        let info = r#"{"jsonrpc":"2.0","id":"0","result":{"status":"OK","untrusted":false,"nettype":"stagenet","height":5,"target_height":0,"synchronized":true}}"#;
        let pki = TestPki::new("C2a Daemon");
        let t = Duration::from_secs(5);

        let server = serve(TcpListener::bind((Ipv4Addr::LOCALHOST, 19301)).expect("bind 19301"), pki.leaf(&["localhost"], false), 1, info);
        let config = crate::tls::webpki_config_with(pki.anchors(), "localhost").unwrap();
        let c = DaemonClient::with_tls_config("https://localhost:19301".into(), t, Some(config));
        assert_eq!(c.info().expect("info").height, 5);
        assert_eq!(server.join().unwrap(), 1);

        let server = serve(TcpListener::bind((Ipv4Addr::LOCALHOST, 19302)).expect("bind 19302"), pki.leaf(&["wrong.example.test"], false), 1, info);
        let config = crate::tls::webpki_config_with(pki.anchors(), "localhost").unwrap();
        let c = DaemonClient::with_tls_config("https://localhost:19302".into(), t, Some(config));
        let e = c.info().err().expect("refused");
        assert!(matches!(&e, DaemonError::Unreachable(m) if m.contains("not valid for name") || m.contains("NotValidForName")), "{e:?}");
        assert_eq!(server.join().unwrap(), 0, "no request reached the server");
    }
}
