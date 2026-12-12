//! A daemon endpoint in configuration: `{"url", "tls_fingerprint"}`.
//!
//! Either `http://127.0.0.1:port` (a daemon the operator runs; empty
//! fingerprint) or `https://host:port` with the SHA-256 of its TLS
//! certificate. Plain HTTP to any other host is refused: every chain fact an
//! observer signs, and every statement the coordinator builds, comes from
//! these replies.

use serde_json::Value;
use xmr_attest_protocol::hex;

use crate::strict_json::object;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonEndpoint {
    pub url: String,
    pub tls_pin: Option<[u8; 32]>,
}

impl DaemonEndpoint {
    pub fn is_loopback(&self) -> bool {
        self.tls_pin.is_none()
    }

    /// `host:port`, as `monero-wallet-rpc --daemon-address` wants it.
    pub fn host_port(&self) -> &str {
        self.url.split_once("://").map(|(_, hp)| hp).unwrap_or(&self.url)
    }
}

/// The port of `host:port` if it is all ASCII digits (no sign, no leading
/// zero) and a non-zero u16.
fn port_of(p: &str) -> Option<u16> {
    let ok = !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()) && !p.starts_with('0');
    ok.then(|| p.parse::<u16>().ok()).flatten()
}

/// A DNS name or IPv4 address in lowercase: labels of `[a-z0-9-]`, separated
/// by dots. Nothing that a URL parser could read as userinfo, a path, a
/// query, a fragment, a port or an IPv6 literal gets through.
fn host_ok(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|l| {
            !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// `http://127.0.0.1:PORT` exactly: the only plain-HTTP URL the alpha
/// accepts, for daemons the operator runs (observer APIs use pinned TLS).
pub fn loopback_http_port(url: &str) -> Option<u16> {
    port_of(url.strip_prefix("http://127.0.0.1:")?)
}

/// `https://HOST:PORT` exactly, with a lowercase host name or IPv4 address.
pub fn https_host_port(url: &str) -> Option<(&str, u16)> {
    let (host, port) = url.strip_prefix("https://")?.rsplit_once(':')?;
    host_ok(host).then_some(())?;
    Some((host, port_of(port)?))
}

pub fn parse_daemon(v: &Value, path: &str) -> Result<DaemonEndpoint, String> {
    let o = object(v, &["url", "tls_fingerprint"], path)?;
    let url = o.str("url")?.to_string();
    let fp = o.str("tls_fingerprint")?;
    if url.starts_with("http://") {
        if loopback_http_port(&url).is_none() || !fp.is_empty() {
            return Err(format!(
                "{path}: plain http is allowed only as http://127.0.0.1:PORT (with an empty tls_fingerprint); use https://host:port with the certificate's SHA-256"
            ));
        }
        Ok(DaemonEndpoint { url, tls_pin: None })
    } else if url.starts_with("https://") {
        if https_host_port(&url).is_none() {
            return Err(format!("{path}.url: expected https://host:port, with a lowercase host name or IPv4 address and nothing else"));
        }
        let pin = hex::decode32(fp).map_err(|_| format!("{path}.tls_fingerprint: expected 64 lowercase hex characters"))?;
        Ok(DaemonEndpoint { url, tls_pin: Some(pin) })
    } else {
        Err(format!("{path}.url: expected http://127.0.0.1:PORT or https://host:port"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn daemon_endpoints() {
        let fp = "ab".repeat(32);
        assert!(parse_daemon(&json!({"url": "http://127.0.0.1:18081", "tls_fingerprint": ""}), "d").unwrap().is_loopback());
        let d = parse_daemon(&json!({"url": "https://node.example:38089", "tls_fingerprint": fp}), "d").unwrap();
        assert_eq!(d.host_port(), "node.example:38089");
        assert!(d.tls_pin.is_some());
        assert!(parse_daemon(&json!({"url": "https://203.0.113.7:38089", "tls_fingerprint": fp}), "d").is_ok());
        assert_eq!(loopback_http_port("http://127.0.0.1:18571"), Some(18571));
        assert_eq!(loopback_http_port("http://127.0.0.1:18571@evil.example:80"), None);
        for bad in [
            json!({"url": "http://node.example:38089", "tls_fingerprint": ""}),
            json!({"url": "http://127.0.0.1:18081", "tls_fingerprint": fp}),
            json!({"url": "https://node.example:38089", "tls_fingerprint": ""}),
            json!({"url": "https://node.example", "tls_fingerprint": fp}),
            json!({"url": "ftp://node.example:1", "tls_fingerprint": fp}),
            // Userinfo would make the real host node.example.
            json!({"url": "http://127.0.0.1:1@node.example:18081", "tls_fingerprint": ""}),
            json!({"url": "https://127.0.0.1:1@node.example:18081", "tls_fingerprint": fp}),
            json!({"url": "http://127.0.0.1:18081/", "tls_fingerprint": ""}),
            json!({"url": "http://127.0.0.1:18081/json_rpc", "tls_fingerprint": ""}),
            json!({"url": "http://127.0.0.1:18081?x", "tls_fingerprint": ""}),
            json!({"url": "http://127.0.0.1:18081#x", "tls_fingerprint": ""}),
            json!({"url": "http://127.0.0.1:018081", "tls_fingerprint": ""}),
            json!({"url": "http://127.0.0.1:+1", "tls_fingerprint": ""}),
            json!({"url": "http://127.0.0.1:0", "tls_fingerprint": ""}),
            json!({"url": "http://127.0.0.10:18081", "tls_fingerprint": ""}),
            json!({"url": "http://localhost:18081", "tls_fingerprint": ""}),
            json!({"url": "https://Node.Example:38089", "tls_fingerprint": fp}),
            json!({"url": "https://node.example:38089/", "tls_fingerprint": fp}),
            json!({"url": "https://[::1]:38089", "tls_fingerprint": fp}),
            json!({"url": "https://node..example:38089", "tls_fingerprint": fp}),
            json!({"url": "https://-node.example:38089", "tls_fingerprint": fp}),
            json!({"url": "https://node.example:99999", "tls_fingerprint": fp}),
        ] {
            assert!(parse_daemon(&bad, "d").is_err(), "{bad}");
        }
    }
}
