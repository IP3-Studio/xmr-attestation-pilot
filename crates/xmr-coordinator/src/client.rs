//! The coordinator's client for the observer API (`OBSERVER` spec section
//! 3): `https://127.0.0.1:PORT` only, over TLS 1.3 pinned to each observer's
//! API certificate.
//!
//! Every request carries the observer's bearer token, and a bootstrap
//! carries the agreement's private view key. Plain loopback HTTP proves
//! nothing about who listens on the port: any local process, another user's
//! included, that binds an observer's API port while the observer is down (a
//! crash, a restart, or the rounds in which `attest --wait` keeps asking an
//! unreachable observer) would receive both. The client therefore accepts
//! only the certificate pinned in `coordinator.json`, and the TLS handshake,
//! in which the server proves it holds that certificate's key, completes
//! before any request byte is written: ureq's rustls connector finishes the
//! handshake before it hands the stream back, and rustls sends no early
//! data.

use std::fs;
use std::time::Duration;

use serde_json::Value;

use crate::config::{api_port, Endpoint};

/// An agent for one observer: TLS 1.3 accepting only the certificate with
/// SHA-256 `pin` ([`xmr_monero::tls::pinned_config`]); no idle connections,
/// as the API serves one request per connection; and no redirects, so
/// nothing but the configured endpoint is ever asked. `timeout` bounds the
/// whole request, connection and reply included: `observer_timeout_seconds`
/// of `coordinator.json` (0.2.1, design D12; 0.2.0 waited up to 900 s).
pub fn observer_agent(pin: [u8; 32], timeout: Duration) -> Result<ureq::Agent, String> {
    Ok(ureq::AgentBuilder::new()
        .tls_config(xmr_monero::tls::pinned_config(pin)?)
        .timeout(timeout)
        .redirects(0)
        .max_idle_connections(0)
        .max_idle_connections_per_host(0)
        .build())
}

/// One request to an observer's API. Replies with an HTTP error status
/// carry the observer's JSON reason too, so their body is returned as well.
pub fn call_observer(e: &Endpoint, timeout: Duration, method: &str, path: &str, body: Option<&Value>) -> Result<Value, String> {
    if api_port(&e.api_url).is_none() {
        return Err(format!("{}: observer APIs are called only as https://127.0.0.1:PORT, over pinned TLS", e.api_url));
    }
    let agent = observer_agent(e.tls_pin, timeout)?;
    let token = fs::read_to_string(&e.token_file).map_err(|err| format!("{}: {err}", e.token_file.display()))?;
    let req = agent.request(method, &format!("{}{path}", e.api_url)).set("Authorization", &format!("Bearer {}", token.trim()));
    let resp = match body {
        Some(b) => req.send_json(b.clone()),
        None => req.call(),
    };
    match resp {
        Ok(r) => r.into_json::<Value>().map_err(|err| err.to_string()),
        Err(ureq::Error::Status(_, r)) => r.into_json::<Value>().map_err(|err| err.to_string()),
        Err(err) => Err(err.to_string()),
    }
}

#[cfg(test)]
mod tests {
    //! The servers here stand in for an observer (a TLS 1.3 server with an
    //! rcgen ECDSA P-256 certificate, as `xmr-observer` makes) and for a
    //! process that took its port. The ignored tests bind ports of
    //! 127.0.0.1:47960-47969 (or ten from `XMR_COORDINATOR_TEST_PORT_BASE`),
    //! which sandboxes may forbid; run them with
    //! `cargo test -p xmr-coordinator -- --ignored`.

    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{Ipv4Addr, TcpListener, TcpStream};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::Instant;

    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::server::{ClientHello, ResolvesServerCert};
    use rustls::sign::CertifiedKey;
    use rustls::{ServerConfig, ServerConnection, StreamOwned};
    use serde_json::json;
    use xmr_monero::tls::fingerprint;

    const T: Duration = Duration::from_secs(30);
    const TOKEN: &str = "70ce2b1f0d4c3a5e6b7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5";
    const VIEW_KEY: &str = "VIEW-KEY-SECRET";

    /// A reply as the observer's server writes it: one request per connection.
    fn http_reply(status: &str, body: &str) -> String {
        format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
    }

    fn ok() -> String {
        http_reply("200 OK", r#"{"status":"ok"}"#)
    }

    fn token_file(test: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("xmr-coordinator-{}-{test}.token", std::process::id()));
        fs::write(&path, format!("{TOKEN}\n")).expect("token file");
        path
    }

    fn endpoint(port: u16, pin: [u8; 32], token_file: PathBuf) -> Endpoint {
        Endpoint { observer_id: "observer-1".into(), api_url: format!("https://127.0.0.1:{port}"), tls_pin: pin, token_file }
    }

    fn bootstrap_body() -> Value {
        json!({"agreement": {}, "private_view_key": VIEW_KEY})
    }

    fn identity() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let key = rcgen::KeyPair::generate().expect("key");
        let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).expect("params").self_signed(&key).expect("cert");
        (cert.der().clone(), PrivatePkcs8KeyDer::from(key.serialize_der()).into())
    }

    #[allow(deprecated)]
    fn server_config(cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> Arc<ServerConfig> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let key = provider.key_provider.load_private_key(key).expect("key");
        Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .with_no_client_auth()
                // Not with_single_cert, which refuses a key that does not
                // match the certificate: an impostor may present the
                // observer's certificate, which is public, with its own key.
                .with_cert_resolver(Arc::new(Presents(Arc::new(CertifiedKey::new(vec![cert], key))))),
        )
    }

    #[derive(Debug)]
    struct Presents(Arc<CertifiedKey>);

    impl ResolvesServerCert for Presents {
        fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    /// A free port of this suite's range: 127.0.0.1:47960-47969, or the ten
    /// ports from `XMR_COORDINATOR_TEST_PORT_BASE` (a build task's block).
    fn listener() -> (TcpListener, u16) {
        let base: u16 = std::env::var("XMR_COORDINATOR_TEST_PORT_BASE").ok().and_then(|b| b.parse().ok()).unwrap_or(47960);
        for port in base..=base + 9 {
            if let Ok(l) = TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
                return (l, port);
            }
        }
        panic!("no free port in 127.0.0.1:{base}-{}", base + 9);
    }

    fn accept(l: &TcpListener) -> TcpStream {
        let (s, _) = l.accept().expect("accept");
        s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
        s
    }

    /// One request (head and Content-Length body); `Ok(None)` at the end of
    /// the stream.
    fn read_request<R: BufRead>(r: &mut R) -> Result<Option<Vec<u8>>, String> {
        let mut request = Vec::new();
        let mut length = 0;
        loop {
            let mut line = String::new();
            if r.read_line(&mut line).map_err(|e| e.to_string())? == 0 {
                return Ok(None);
            }
            if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                length = v.trim().parse().map_err(|_| "bad Content-Length".to_string())?;
            }
            request.extend_from_slice(line.as_bytes());
            if line == "\r\n" {
                break;
            }
        }
        let mut body = vec![0u8; length];
        r.read_exact(&mut body).map_err(|e| e.to_string())?;
        request.extend_from_slice(&body);
        Ok(Some(request))
    }

    /// What a server saw on its connection.
    struct Seen {
        plaintext: Vec<u8>,
        version: Option<rustls::ProtocolVersion>,
        /// How reading ended: "eof" or the error.
        end: String,
    }

    /// An observer's API on one connection: answers one request with
    /// `reply`, then reads until the client closes.
    fn tls_server(l: TcpListener, cfg: Arc<ServerConfig>, reply: String) -> thread::JoinHandle<Seen> {
        thread::spawn(move || {
            let mut r = BufReader::new(StreamOwned::new(ServerConnection::new(cfg).expect("server"), accept(&l)));
            let mut plaintext = Vec::new();
            let end = match read_request(&mut r) {
                Ok(Some(request)) => {
                    plaintext = request;
                    let _ = r.get_mut().write_all(reply.as_bytes());
                    let _ = r.get_mut().flush();
                    r.read_to_end(&mut plaintext).map_or_else(|e| e.to_string(), |_| "eof".into())
                }
                Ok(None) => "eof".into(),
                Err(e) => e,
            };
            Seen { plaintext, version: r.get_ref().conn.protocol_version(), end }
        })
    }

    fn contains(haystack: &[u8], needle: &str) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle.as_bytes())
    }

    #[test]
    fn only_https_loopback_urls_are_called() {
        let token = token_file("only-https");
        for url in ["http://127.0.0.1:1", "https://localhost:1", "https://127.0.0.1:1/", "https://127.0.0.1:1@observer.example:1"] {
            let e = Endpoint { api_url: url.into(), ..endpoint(1, [1; 32], token.clone()) };
            let err = call_observer(&e, T, "POST", "/v1/agreements", Some(&bootstrap_body())).unwrap_err();
            assert!(err.contains("called only as https://127.0.0.1:PORT"), "{url}: {err}");
        }
        let _ = fs::remove_file(token);
    }

    #[test]
    #[ignore = "binds a port of 127.0.0.1:47960-47969"]
    fn the_pinned_observer_gets_the_request_over_tls_1_3() {
        let (cert, key) = identity();
        let pin = fingerprint(&cert);
        let cfg = server_config(cert, key);
        let token = token_file("pinned");
        let (l, port) = listener();
        let server = tls_server(l, cfg.clone(), ok());
        let reply = call_observer(&endpoint(port, pin, token.clone()), T, "POST", "/v1/agreements", Some(&bootstrap_body()));
        assert_eq!(reply, Ok(json!({"status": "ok"})));
        let seen = server.join().expect("server");
        assert_eq!(seen.version, Some(rustls::ProtocolVersion::TLSv1_3));
        assert!(contains(&seen.plaintext, &format!("Authorization: Bearer {TOKEN}\r\n")) && contains(&seen.plaintext, VIEW_KEY));
        // An HTTP error status still returns the observer's JSON reason.
        let (l, port) = listener();
        let server = tls_server(l, cfg, http_reply("401 Unauthorized", r#"{"status":"rejected","reason":"Unauthorized"}"#));
        let reply = call_observer(&endpoint(port, pin, token.clone()), T, "GET", "/v1/health", None);
        assert_eq!(reply, Ok(json!({"status": "rejected", "reason": "Unauthorized"})));
        server.join().expect("server");
        let _ = fs::remove_file(token);
    }

    #[test]
    #[ignore = "binds a port of 127.0.0.1:47960-47969"]
    fn an_impostor_on_the_port_gets_nothing() {
        // A process that took the port serves TLS with its own certificate,
        // or with the observer's certificate (public, 0644) and its own key;
        // the client is pinned to the observer's certificate.
        let (observer_cert, _) = identity();
        let (cert, key) = identity();
        let (_, other_key) = identity();
        let token = token_file("impostor");
        for (cfg, refusal) in [
            (server_config(cert, key), "pinned fingerprint"),
            (server_config(observer_cert.clone(), other_key), "BadSignature"),
        ] {
            let (l, port) = listener();
            let server = tls_server(l, cfg, ok());
            let err = call_observer(&endpoint(port, fingerprint(&observer_cert), token.clone()), T, "POST", "/v1/agreements", Some(&bootstrap_body()))
                .unwrap_err();
            assert!(err.contains(refusal), "{err}");
            let seen = server.join().expect("server");
            assert!(seen.plaintext.is_empty(), "the impostor received {:?}", String::from_utf8_lossy(&seen.plaintext));
            assert!(seen.end.contains("received fatal alert"), "{}", seen.end);
        }
        let _ = fs::remove_file(token);
    }

    #[test]
    #[ignore = "binds a port of 127.0.0.1:47960-47969"]
    fn a_plain_http_listener_gets_only_a_client_hello() {
        let (cert, _) = identity();
        let token = token_file("plain");
        let (l, port) = listener();
        let impostor = thread::spawn(move || {
            let mut s = accept(&l);
            let mut got = vec![0u8; 4096];
            let n = s.read(&mut got).unwrap_or(0);
            got.truncate(n);
            let forged = "{\"status\":\"ok\"}";
            let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{forged}", forged.len());
            let _ = s.read_to_end(&mut got);
            got
        });
        let reply = call_observer(&endpoint(port, fingerprint(&cert), token.clone()), T, "POST", "/v1/agreements", Some(&bootstrap_body()));
        assert!(reply.is_err(), "a plain HTTP answer was accepted: {reply:?}");
        let got = impostor.join().expect("impostor");
        assert_eq!(got.first(), Some(&0x16), "only a TLS handshake record may arrive");
        for secret in [TOKEN, VIEW_KEY, "Bearer", "/v1/agreements"] {
            assert!(!contains(&got, secret), "the impostor received {secret:?}");
        }
        let _ = fs::remove_file(token);
    }

    #[test]
    #[ignore = "binds a port of 127.0.0.1:47960-47969"]
    fn no_connection_is_kept_for_a_second_request() {
        // A server that would keep the connection open: the agent must still
        // open a new one per request.
        let (cert, key) = identity();
        let pin = fingerprint(&cert);
        let cfg = server_config(cert, key);
        let (l, port) = listener();
        let server = thread::spawn(move || {
            let reply = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
            let (mut connections, mut requests) = (0, 0);
            while requests < 2 {
                connections += 1;
                let mut r = BufReader::new(StreamOwned::new(ServerConnection::new(cfg.clone()).expect("server"), accept(&l)));
                while requests < 2 && matches!(read_request(&mut r), Ok(Some(_))) {
                    requests += 1;
                    let _ = r.get_mut().write_all(reply.as_bytes());
                    let _ = r.get_mut().flush();
                }
            }
            connections
        });
        let agent = observer_agent(pin, T).expect("agent");
        for _ in 0..2 {
            let v: Value = agent.get(&format!("https://127.0.0.1:{port}/v1/health")).call().expect("call").into_json().expect("json");
            assert_eq!(v, json!({}));
        }
        assert_eq!(server.join().expect("server"), 2, "one connection per request");
    }

    #[test]
    #[ignore = "binds a port of 127.0.0.1:47960-47969"]
    fn a_silent_observer_times_out() {
        // An observer that takes the request and never answers (busy, in
        // 0.2.0 for up to 900 s): the request ends at the timeout given
        // (`observer_timeout_seconds`, design D12).
        let (cert, key) = identity();
        let pin = fingerprint(&cert);
        let cfg = server_config(cert, key);
        let token = token_file("silent");
        let (l, port) = listener();
        let server = thread::spawn(move || {
            let mut r = BufReader::new(StreamOwned::new(ServerConnection::new(cfg).expect("server"), accept(&l)));
            let got = read_request(&mut r);
            thread::sleep(Duration::from_secs(4));
            got.map(|g| g.is_some())
        });
        let started = Instant::now();
        let reply = call_observer(&endpoint(port, pin, token.clone()), Duration::from_secs(1), "POST", "/v1/agreements/ab/attest", Some(&json!({"statement": "00"})));
        let took = started.elapsed();
        assert!(reply.is_err(), "{reply:?}");
        assert!(took >= Duration::from_millis(900) && took < Duration::from_secs(3), "{took:?}");
        assert_eq!(server.join().expect("server"), Ok(true), "the request was sent before the wait");
        let _ = fs::remove_file(token);
    }

    #[test]
    #[ignore = "binds two ports of 127.0.0.1:47960-47969"]
    fn a_redirect_is_not_followed() {
        let (cert, key) = identity();
        let pin = fingerprint(&cert);
        let token = token_file("redirect");
        let (elsewhere, other_port) = listener();
        elsewhere.set_nonblocking(true).expect("nonblocking");
        let stop = Arc::new(AtomicBool::new(false));
        let watcher = {
            let stop = stop.clone();
            thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(30);
                while !stop.load(Ordering::SeqCst) && Instant::now() < deadline {
                    if let Ok((mut s, _)) = elsewhere.accept() {
                        let _ = s.set_nonblocking(false);
                        let _ = s.write_all(ok().as_bytes());
                        return true;
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                false
            })
        };
        let (l, port) = listener();
        let redirect = format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{other_port}/v1/health\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let server = tls_server(l, server_config(cert, key), redirect);
        let reply = call_observer(&endpoint(port, pin, token.clone()), T, "GET", "/v1/health", None);
        server.join().expect("server");
        stop.store(true, Ordering::SeqCst);
        assert!(!watcher.join().expect("watcher"), "the client followed the redirect");
        assert!(reply.is_err(), "{reply:?}");
        let _ = fs::remove_file(token);
    }
}
