//! A daemon endpoint in configuration: `{"url", "tls_fingerprint"}`, plus
//! `"tls_roots"` for a node checked by its certificate authority (0.2.1).
//!
//! One of:
//! - `http://127.0.0.1:port` with an empty fingerprint: a daemon the
//!   operator runs;
//! - `https://host:port` with the SHA-256 of its TLS certificate (pin mode);
//! - `https://host:port` with an empty fingerprint and `"tls_roots"`
//!   `"kernal"` or `"boldsuck"`, a root set compiled into xmr-monero
//!   (`xmr_monero::tls::Roots`): the certificate must chain to it and name
//!   the host (CA mode).
//!
//! Plain HTTP to any other host is refused: every chain fact an observer
//! signs, and every statement the coordinator builds, comes from these
//! replies. Whether a daemon is on loopback is read from its URL, never
//! from the absence of a pin: a CA-mode endpoint has none, and its wallet
//! RPC must still use TLS.
//!
//! Two parsers (0.2.1):
//! - [`parse_daemon_tls`] reads all three forms into a [`Daemon`] (design
//!   2.3 D6). This crate does not depend on xmr-monero, so the TLS setting
//!   is its own type, [`EndpointTls`]; a caller turns `Roots(r)` into
//!   `xmr_monero::tls::DaemonTls::Ca { roots: Roots::from_name(r.name()), host: daemon.host() }`.
//! - [`parse_daemon`] reads the 0.2.0 forms into a [`DaemonEndpoint`]
//!   (`{url, tls_pin}`, unchanged) and refuses `tls_roots` as an unknown
//!   key, so a program that has not moved to [`Daemon`] fails closed on a
//!   CA-mode endpoint. It stays until its callers have moved.

use serde_json::Value;
use xmr_attest_protocol::hex;

use crate::strict_json::object;

/// A root set compiled into xmr-monero, by its configuration name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TlsRoots {
    Kernal,
    Boldsuck,
}

impl TlsRoots {
    pub const ALL: [TlsRoots; 2] = [TlsRoots::Kernal, TlsRoots::Boldsuck];

    /// `"kernal"` or `"boldsuck"`, as in `"tls_roots"` (and
    /// `xmr_monero::tls::Roots::name`).
    pub fn name(self) -> &'static str {
        match self {
            TlsRoots::Kernal => "kernal",
            TlsRoots::Boldsuck => "boldsuck",
        }
    }

    pub fn from_name(name: &str) -> Option<TlsRoots> {
        TlsRoots::ALL.into_iter().find(|r| r.name() == name)
    }
}

/// How an https endpoint's certificate is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointTls {
    /// Exactly the certificate with this SHA-256.
    Pin([u8; 32]),
    /// A certificate that chains to this root set and names the URL's host.
    Roots(TlsRoots),
}

/// A daemon endpoint with its TLS check (0.2.1; [`parse_daemon_tls`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Daemon {
    pub url: String,
    /// `None` exactly for `http://127.0.0.1:PORT`.
    pub tls: Option<EndpointTls>,
}

/// A daemon endpoint in the 0.2.0 shape: pin mode or loopback only
/// ([`parse_daemon`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonEndpoint {
    pub url: String,
    pub tls_pin: Option<[u8; 32]>,
}

/// `host:port` of `scheme://host:port`.
fn host_port_of(url: &str) -> &str {
    url.split_once("://").map(|(_, hp)| hp).unwrap_or(url)
}

/// `host` of `scheme://host:port`.
fn host_of(url: &str) -> &str {
    let hp = host_port_of(url);
    hp.rsplit_once(':').map(|(h, _)| h).unwrap_or(hp)
}

impl DaemonEndpoint {
    /// A daemon the operator runs on this machine: `http://127.0.0.1:PORT`.
    /// Read from the URL (0.2.1 security fix; it was "has no pin").
    pub fn is_loopback(&self) -> bool {
        loopback_http_port(&self.url).is_some()
    }

    /// `host:port`, as `monero-wallet-rpc --daemon-address` wants it.
    pub fn host_port(&self) -> &str {
        host_port_of(&self.url)
    }

    /// The URL's host (`127.0.0.1` for a loopback daemon).
    pub fn host(&self) -> &str {
        host_of(&self.url)
    }
}

impl From<DaemonEndpoint> for Daemon {
    fn from(d: DaemonEndpoint) -> Daemon {
        Daemon { url: d.url, tls: d.tls_pin.map(EndpointTls::Pin) }
    }
}

impl Daemon {
    /// A daemon the operator runs on this machine: `http://127.0.0.1:PORT`.
    /// Read from the URL (0.2.1 security fix): an endpoint in CA mode has no
    /// pin and is not on loopback.
    pub fn is_loopback(&self) -> bool {
        loopback_http_port(&self.url).is_some()
    }

    /// `host:port`, as `monero-wallet-rpc --daemon-address` wants it.
    pub fn host_port(&self) -> &str {
        host_port_of(&self.url)
    }

    /// The URL's host (`127.0.0.1` for a loopback daemon), the name a CA
    /// check is for.
    pub fn host(&self) -> &str {
        host_of(&self.url)
    }

    /// The pinned fingerprint, in pin mode only.
    pub fn tls_pin(&self) -> Option<[u8; 32]> {
        match self.tls {
            Some(EndpointTls::Pin(pin)) => Some(pin),
            _ => None,
        }
    }

    /// The root set, in CA mode only.
    pub fn tls_roots(&self) -> Option<TlsRoots> {
        match self.tls {
            Some(EndpointTls::Roots(roots)) => Some(roots),
            _ => None,
        }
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

/// The 0.2.0 forms, `{"url", "tls_fingerprint"}` and no other key
/// (`tls_roots` included): loopback or pin mode.
pub fn parse_daemon(v: &Value, path: &str) -> Result<DaemonEndpoint, String> {
    object(v, &["url", "tls_fingerprint"], path)?;
    let d = parse_daemon_tls(v, path)?;
    let tls_pin = match d.tls {
        None => None,
        Some(EndpointTls::Pin(pin)) => Some(pin),
        // Not reached: the key check above refuses tls_roots.
        Some(EndpointTls::Roots(_)) => return Err(format!("{path}: unknown key \"tls_roots\"")),
    };
    Ok(DaemonEndpoint { url: d.url, tls_pin })
}

/// `{"url", "tls_fingerprint"}` with an optional `"tls_roots"`; no other
/// key. `tls_roots` needs an https URL and an empty `tls_fingerprint`.
pub fn parse_daemon_tls(v: &Value, path: &str) -> Result<Daemon, String> {
    let with_roots = v.as_object().is_some_and(|m| m.contains_key("tls_roots"));
    let keys: &[&str] = if with_roots { &["url", "tls_fingerprint", "tls_roots"] } else { &["url", "tls_fingerprint"] };
    let o = object(v, keys, path)?;
    let url = o.str("url")?.to_string();
    let fp = o.str("tls_fingerprint")?;
    let roots = if with_roots {
        let name = o.str("tls_roots")?;
        let names = TlsRoots::ALL.map(TlsRoots::name).join(" or ");
        Some(TlsRoots::from_name(name).ok_or_else(|| format!("{path}.tls_roots: expected {names}"))?)
    } else {
        None
    };
    if url.starts_with("http://") {
        if loopback_http_port(&url).is_none() || !fp.is_empty() || roots.is_some() {
            return Err(format!(
                "{path}: plain http is allowed only as http://127.0.0.1:PORT (with an empty tls_fingerprint and no tls_roots); use https://host:port with the certificate's SHA-256 or tls_roots"
            ));
        }
        Ok(Daemon { url, tls: None })
    } else if url.starts_with("https://") {
        if https_host_port(&url).is_none() {
            return Err(format!("{path}.url: expected https://host:port, with a lowercase host name or IPv4 address and nothing else"));
        }
        let tls = match roots {
            Some(_) if !fp.is_empty() => {
                return Err(format!("{path}: tls_roots and a tls_fingerprint exclude each other; leave tls_fingerprint empty"))
            }
            Some(roots) => EndpointTls::Roots(roots),
            None => EndpointTls::Pin(
                hex::decode32(fp).map_err(|_| format!("{path}.tls_fingerprint: expected 64 lowercase hex characters (or an empty one with tls_roots)"))?,
            ),
        };
        Ok(Daemon { url, tls: Some(tls) })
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
        let local = parse_daemon(&json!({"url": "http://127.0.0.1:18081", "tls_fingerprint": ""}), "d").unwrap();
        assert!(local.is_loopback());
        assert_eq!((local.tls_pin, local.host()), (None, "127.0.0.1"));
        let d = parse_daemon(&json!({"url": "https://node.example:38089", "tls_fingerprint": fp}), "d").unwrap();
        assert_eq!(d.host_port(), "node.example:38089");
        assert_eq!(d.host(), "node.example");
        assert_eq!(d.tls_pin, Some([0xab; 32]));
        assert!(!d.is_loopback());
        // The new parser reads the 0.2.0 forms the same way.
        for v in [json!({"url": "http://127.0.0.1:18081", "tls_fingerprint": ""}), json!({"url": "https://node.example:38089", "tls_fingerprint": fp})] {
            let old = parse_daemon(&v, "d").unwrap();
            let new = parse_daemon_tls(&v, "d").unwrap();
            assert_eq!(Daemon::from(old.clone()), new);
            assert_eq!((new.is_loopback(), new.host_port(), new.host(), new.tls_pin()), (old.is_loopback(), old.host_port(), old.host(), old.tls_pin));
        }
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
            assert!(parse_daemon_tls(&bad, "d").is_err(), "{bad}");
        }
    }

    /// 0.2.1, design 2.3 D6: `tls_roots` names a compiled-in root set, only
    /// for https and only with an empty fingerprint.
    #[test]
    fn tls_roots_endpoints() {
        let fp = "ab".repeat(32);
        for (name, roots) in [("kernal", TlsRoots::Kernal), ("boldsuck", TlsRoots::Boldsuck)] {
            let v = json!({"url": "https://stagenet.xmr.kernal.eu:38089", "tls_fingerprint": "", "tls_roots": name});
            // The 0.2.0 parser refuses it: a program not yet moved fails closed.
            assert!(parse_daemon(&v, "d").unwrap_err().contains("tls_roots"));
            let d = parse_daemon_tls(&v, "d").unwrap();
            assert_eq!(d.tls, Some(EndpointTls::Roots(roots)));
            assert_eq!((d.tls_pin(), d.tls_roots()), (None, Some(roots)));
            assert_eq!((d.host(), d.host_port()), ("stagenet.xmr.kernal.eu", "stagenet.xmr.kernal.eu:38089"));
            assert_eq!(TlsRoots::from_name(roots.name()), Some(roots));
        }
        for bad in [
            // exclusive with a fingerprint
            json!({"url": "https://node.example:38089", "tls_fingerprint": fp, "tls_roots": "kernal"}),
            // never for plain http, loopback included
            json!({"url": "http://127.0.0.1:18081", "tls_fingerprint": "", "tls_roots": "kernal"}),
            json!({"url": "http://node.example:38089", "tls_fingerprint": "", "tls_roots": "kernal"}),
            // only the compiled-in names, exactly
            json!({"url": "https://node.example:38089", "tls_fingerprint": "", "tls_roots": "Kernal"}),
            json!({"url": "https://node.example:38089", "tls_fingerprint": "", "tls_roots": "mozilla"}),
            json!({"url": "https://node.example:38089", "tls_fingerprint": "", "tls_roots": ""}),
            json!({"url": "https://node.example:38089", "tls_fingerprint": "", "tls_roots": null}),
            json!({"url": "https://node.example:38089", "tls_fingerprint": "", "tls_roots": ["kernal"]}),
            // the fingerprint key stays required
            json!({"url": "https://node.example:38089", "tls_roots": "kernal"}),
            // draft 1's file key and any other key are refused
            json!({"url": "https://node.example:38089", "tls_fingerprint": "", "tls_ca_file": "/x.pem"}),
            json!({"url": "https://node.example:38089", "tls_fingerprint": "", "tls_roots": "kernal", "tls_ca_file": "/x.pem"}),
            // the URL rules still apply
            json!({"url": "https://node.example:38089/", "tls_fingerprint": "", "tls_roots": "kernal"}),
            json!({"url": "https://Node.Example:38089", "tls_fingerprint": "", "tls_roots": "kernal"}),
        ] {
            assert!(parse_daemon_tls(&bad, "d").is_err(), "{bad}");
            assert!(parse_daemon(&bad, "d").is_err(), "{bad}");
        }
    }

    /// Regression test for the 0.2.1 security fix: `is_loopback` used to be
    /// "has no pin", which would have made a CA-mode endpoint (no pin) look
    /// like a loopback daemon, turning wallet TLS off and `trusted_daemon` on
    /// in its callers. It is read from the URL.
    #[test]
    fn an_https_endpoint_with_tls_roots_is_not_loopback() {
        let d = parse_daemon_tls(&json!({"url": "https://xmr-lux.boldsuck.org:38081", "tls_fingerprint": "", "tls_roots": "boldsuck"}), "d").unwrap();
        assert_eq!(d.tls_pin(), None);
        assert!(!d.is_loopback(), "a CA-mode endpoint gets wallet TLS and is never trusted");
        assert!(d.tls.is_some());
        // An https daemon on loopback is not "loopback" either: only the
        // plain http URL the operator's own daemon uses is.
        let d = parse_daemon_tls(&json!({"url": "https://127.0.0.1:18081", "tls_fingerprint": "ab".repeat(32)}), "d").unwrap();
        assert!(!d.is_loopback());
        // A hand-built endpoint is judged by its URL too, in both shapes.
        assert!(!Daemon { url: "https://node.example:1".into(), tls: None }.is_loopback());
        assert!(Daemon { url: "http://127.0.0.1:18081".into(), tls: None }.is_loopback());
        assert!(!DaemonEndpoint { url: "https://node.example:1".into(), tls_pin: None }.is_loopback());
        assert!(DaemonEndpoint { url: "http://127.0.0.1:18081".into(), tls_pin: None }.is_loopback());
    }
}
