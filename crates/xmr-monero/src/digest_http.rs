//! Minimal HTTP/1.1 POST client for the observer's own `monero-wallet-rpc`,
//! over TLS 1.3 pinned to the certificate made for that child.
//!
//! Any local process, another user's included, can listen on the wallet
//! port before the child does or after it dies, and would then receive
//! every view key and wallet password and could answer in the wallet's name.
//! Digest authentication cannot tell it from the wallet: the epee server
//! never authenticates itself (`contrib/epee/src/http_auth.cpp`, v0.18.5.5,
//! sends no `rspauth`), and such a listener may simply answer 200 without a
//! challenge. The client therefore accepts only the pinned certificate
//! ([`crate::tls::pinned_config`]) and completes the handshake, in which the
//! server proves it holds that certificate's key, before it writes any
//! request byte.
//!
//! The wallet RPC offers two digest challenges (MD5-sess and MD5) and binds
//! its nonce to the connection, so the authenticated retry must go out on
//! the same connection. General clients do neither reliably; this one sends
//! the request, answers the plain MD5 challenge (RFC 7616, qop=auth) and
//! resends on the same TLS stream. No redirects.
//!
//! Each exchange has one deadline for all of it ([`Deadline`]), not a
//! timeout per socket call: a listener that sends one byte every few
//! seconds would otherwise keep it going for ever (review finding
//! WALLET-V1).

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use md5::{Digest, Md5};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};

#[derive(Debug)]
pub(crate) enum HttpError {
    Io(std::io::Error),
    Protocol(String),
    Status(u16),
}

impl From<std::io::Error> for HttpError {
    fn from(e: std::io::Error) -> Self {
        HttpError::Io(e)
    }
}

/// How often [`Deadline`] asks whether the exchange should end early.
const POLL: Duration = Duration::from_millis(100);

/// The socket timeouts [`Deadline`] sets: a TCP stream's, or in the tests a
/// socketpair's.
pub(crate) trait SocketTimeouts {
    fn set_read_timeout(&self, t: Option<Duration>) -> io::Result<()>;
    fn set_write_timeout(&self, t: Option<Duration>) -> io::Result<()>;
}

impl SocketTimeouts for TcpStream {
    fn set_read_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, t)
    }
    fn set_write_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        TcpStream::set_write_timeout(self, t)
    }
}

/// A socket on which every read and write waits at most until one deadline
/// for the whole exchange: before each call the socket timeout is set to
/// the time left, and at zero the call fails with `TimedOut`. Every
/// [`POLL`], whether data flows or not, `stop` is asked whether the
/// exchange should end, and a reason it gives ends it (the wallet RPC child
/// has exited, so whatever still talks on its port is not the child).
pub(crate) struct Deadline<'a, S> {
    sock: S,
    deadline: Instant,
    stop: &'a mut dyn FnMut() -> Option<String>,
    /// When `stop` is next asked.
    next_check: Instant,
}

/// The time left until `deadline`; `TimedOut` once there is none.
fn time_left(deadline: Instant) -> io::Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "no time left for this wallet RPC exchange"));
    }
    Ok(left)
}

impl<'a, S: SocketTimeouts> Deadline<'a, S> {
    pub(crate) fn new(sock: S, deadline: Instant, stop: &'a mut dyn FnMut() -> Option<String>) -> Self {
        Deadline { sock, deadline, stop, next_check: Instant::now() + POLL }
    }

    /// How long the next socket call may wait: never past the deadline, nor
    /// past the next time `stop` is due, which is asked first if it is due
    /// now. Always more than zero.
    fn next_wait(&mut self) -> io::Result<Duration> {
        let now = Instant::now();
        if now >= self.next_check {
            if let Some(why) = (self.stop)() {
                return Err(io::Error::new(io::ErrorKind::ConnectionAborted, why));
            }
            self.next_check = now + POLL;
        }
        Ok(time_left(self.deadline)?.min(self.next_check.saturating_duration_since(now)))
    }
}

/// A socket wait that ended without data (`SO_RCVTIMEO`/`SO_SNDTIMEO`
/// report `EAGAIN`).
fn waited(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
}

impl<S: Read + SocketTimeouts> Read for Deadline<'_, S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let wait = self.next_wait()?;
            self.sock.set_read_timeout(Some(wait))?;
            match self.sock.read(buf) {
                Err(e) if waited(&e) => continue,
                r => return r,
            }
        }
    }
}

impl<S: Write + SocketTimeouts> Write for Deadline<'_, S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            let wait = self.next_wait()?;
            self.sock.set_write_timeout(Some(wait))?;
            match self.sock.write(buf) {
                Err(e) if waited(&e) => continue,
                r => return r,
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.sock.flush()
    }
}

pub(crate) struct DigestClient {
    port: u16,
    user: String,
    password: String,
    nc: u32,
    /// TLS 1.3 accepting only the wallet RPC's own certificate.
    tls: Arc<ClientConfig>,
}

struct Response {
    status: u16,
    challenges: Vec<String>,
    body: Vec<u8>,
}

fn md5_hex(s: &str) -> String {
    let d = Md5::digest(s.as_bytes());
    xmr_attest_protocol::hex::encode(&d)
}

fn field<'a>(challenge: &'a str, name: &str) -> Option<&'a str> {
    let key = format!("{name}=");
    let start = challenge.find(&key)? + key.len();
    let rest = &challenge[start..];
    if let Some(stripped) = rest.strip_prefix('"') {
        stripped.split('"').next()
    } else {
        rest.split(',').next().map(str::trim)
    }
}

fn read_response<R: BufRead>(stream: &mut R) -> Result<Response, HttpError> {
    let mut line = String::new();
    stream.read_line(&mut line)?;
    let status: u16 = line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| HttpError::Protocol(format!("bad status line {line:?}")))?;
    let mut length: Option<usize> = None;
    let mut challenges = Vec::new();
    loop {
        line.clear();
        stream.read_line(&mut line)?;
        let l = line.trim_end();
        if l.is_empty() {
            break;
        }
        if let Some((k, v)) = l.split_once(':') {
            let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
            if k == "content-length" {
                length = v.parse().ok();
            } else if k == "www-authenticate" {
                challenges.push(v.to_string());
            }
        }
    }
    let length = length.ok_or_else(|| HttpError::Protocol("no Content-Length".into()))?;
    if length > 64 * 1024 * 1024 {
        return Err(HttpError::Protocol("response too large".into()));
    }
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body)?;
    Ok(Response { status, challenges, body })
}

impl DigestClient {
    /// A client for `127.0.0.1:port` that accepts only the server
    /// certificate whose DER encoding has SHA-256 `cert_pin`.
    pub(crate) fn new(port: u16, user: String, password: String, cert_pin: [u8; 32]) -> Result<Self, String> {
        Ok(DigestClient { port, user, password, nc: 0, tls: crate::tls::pinned_config(cert_pin)? })
    }

    fn authorization(&mut self, challenges: &[String], path: &str) -> Result<String, HttpError> {
        let chosen = challenges
            .iter()
            .find(|c| field(c, "algorithm").map_or(true, |a| a.eq_ignore_ascii_case("MD5")))
            .ok_or_else(|| HttpError::Protocol(format!("no MD5 digest challenge in {challenges:?}")))?;
        let realm = field(chosen, "realm").ok_or_else(|| HttpError::Protocol("no realm".into()))?;
        let nonce = field(chosen, "nonce").ok_or_else(|| HttpError::Protocol("no nonce".into()))?;
        self.nc += 1;
        let nc = format!("{:08x}", self.nc);
        let mut cnonce_bytes = [0u8; 8];
        getrandom::getrandom(&mut cnonce_bytes).map_err(|_| HttpError::Protocol("rng".into()))?;
        let cnonce = xmr_attest_protocol::hex::encode(&cnonce_bytes);
        let ha1 = md5_hex(&format!("{}:{realm}:{}", self.user, self.password));
        let ha2 = md5_hex(&format!("POST:{path}"));
        let response = md5_hex(&format!("{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}"));
        Ok(format!(
            "Digest username=\"{}\", realm=\"{realm}\", nonce=\"{nonce}\", uri=\"{path}\", algorithm=MD5, response=\"{response}\", qop=auth, nc={nc}, cnonce=\"{cnonce}\"",
            self.user
        ))
    }

    fn send<W: Write>(stream: &mut W, port: u16, path: &str, body: &[u8], auth: Option<&str>) -> Result<(), HttpError> {
        let mut head = format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n",
            body.len()
        );
        if let Some(a) = auth {
            head.push_str("Authorization: ");
            head.push_str(a);
            head.push_str("\r\n");
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes())?;
        stream.write_all(body)?;
        stream.flush()?;
        Ok(())
    }

    /// POST `body` to `path`; returns the 200 response body. The whole
    /// exchange (connect, handshake, request and digest retry) takes at
    /// most `timeout`, and ends at once when `stop` gives a reason.
    pub(crate) fn post(
        &mut self,
        path: &str,
        body: &[u8],
        timeout: Duration,
        stop: &mut dyn FnMut() -> Option<String>,
    ) -> Result<Vec<u8>, HttpError> {
        let deadline = Instant::now() + timeout;
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, self.port));
        let sock = TcpStream::connect_timeout(&addr, time_left(deadline)?)?;
        self.exchange(Deadline::new(sock, deadline, stop), path, body)
    }

    /// The TLS handshake, then the request and, if challenged, its
    /// authenticated retry, all on the one connection `sock`.
    fn exchange<S: Read + Write>(&mut self, sock: S, path: &str, body: &[u8]) -> Result<Vec<u8>, HttpError> {
        let name = ServerName::from(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let conn = ClientConnection::new(self.tls.clone(), name).map_err(|e| HttpError::Protocol(format!("TLS: {e}")))?;
        let mut tls = StreamOwned::new(conn, sock);
        // Until the handshake is done the server has not shown that it holds
        // the pinned certificate's key, so nothing of the request is queued
        // before it (rustls sends no early data unless configured to).
        tls.conn.complete_io(&mut tls.sock).map_err(|e| HttpError::Protocol(format!("TLS handshake: {e}")))?;
        if tls.conn.is_handshaking() {
            return Err(HttpError::Protocol("TLS handshake did not complete".into()));
        }
        let mut stream = BufReader::new(tls);
        Self::send(stream.get_mut(), self.port, path, body, None)?;
        let mut resp = read_response(&mut stream)?;
        if resp.status == 401 {
            let auth = self.authorization(&resp.challenges, path)?;
            Self::send(stream.get_mut(), self.port, path, body, Some(&auth))?;
            resp = read_response(&mut stream)?;
        }
        if resp.status != 200 {
            return Err(HttpError::Status(resp.status));
        }
        Ok(resp.body)
    }
}

#[cfg(test)]
mod tests {
    //! The far end of each connection is a socketpair, so these tests bind
    //! no port (the Bash sandbox forbids it); `wallet_tests.rs` has the
    //! end-to-end checks against the real `monero-wallet-rpc`.

    use super::*;
    use std::os::unix::net::UnixStream;
    use std::thread;

    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{ServerConfig, ServerConnection};

    const BODY: &[u8] = br#"{"jsonrpc":"2.0","id":"0","method":"generate_from_keys","params":{"viewkey":"VIEWKEY-SECRET","password":"WALLET-SECRET"}}"#;

    fn identity() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let key = rcgen::KeyPair::generate().expect("key");
        let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).expect("params").self_signed(&key).expect("cert");
        (cert.der().clone(), PrivatePkcs8KeyDer::from(key.serialize_der()).into())
    }

    #[allow(deprecated)]
    fn server_config(cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> Arc<ServerConfig> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .expect("server config"),
        )
    }

    fn pair() -> (UnixStream, UnixStream) {
        let (a, b) = UnixStream::pair().expect("socketpair");
        for s in [&a, &b] {
            s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
        }
        (a, b)
    }

    impl SocketTimeouts for UnixStream {
        fn set_read_timeout(&self, t: Option<Duration>) -> io::Result<()> {
            UnixStream::set_read_timeout(self, t)
        }
        fn set_write_timeout(&self, t: Option<Duration>) -> io::Result<()> {
            UnixStream::set_write_timeout(self, t)
        }
    }

    /// The listener of review finding WALLET-V1: it announces a 16 KiB TLS
    /// handshake record and sends one byte of it every `every`, so no single
    /// read ever waits long, until `for_at_most` has passed or the client
    /// has gone. Returns how long it kept going.
    fn dripping_server(mut sock: UnixStream, every: Duration, for_at_most: Duration) -> thread::JoinHandle<Duration> {
        thread::spawn(move || {
            let started = Instant::now();
            let _ = sock.set_read_timeout(Some(Duration::from_millis(10)));
            let mut sink = [0u8; 4096];
            let mut out: &[u8] = &[0x16, 0x03, 0x03, 0x40, 0x00];
            while started.elapsed() < for_at_most && sock.write_all(out).is_ok() {
                // The ClientHello, and nothing once the client has closed.
                if matches!(sock.read(&mut sink), Ok(0)) {
                    break;
                }
                thread::sleep(every);
                out = &[0];
            }
            started.elapsed()
        })
    }

    #[test]
    fn a_dripping_server_cannot_stretch_an_exchange_past_its_deadline() {
        let (cert, _) = identity();
        let mut client = DigestClient::new(1, "observer".into(), "pw".into(), crate::tls::fingerprint(&cert)).expect("client");
        let (c, s) = pair();
        let server = dripping_server(s, Duration::from_millis(200), Duration::from_secs(8));
        let started = Instant::now();
        let mut child_running = || None;
        let sock = Deadline::new(c, started + Duration::from_secs(1), &mut child_running);
        let err = client.exchange(sock, "/json_rpc", BODY).expect_err("the handshake never completes");
        let took = started.elapsed();
        assert!(took < Duration::from_secs(3), "a 1 s exchange took {took:?}: {err:?}");
        assert!(format!("{err:?}").contains("no time left"), "{err:?}");
        let served = server.join().expect("server thread");
        assert!(served < Duration::from_secs(4), "the server kept the connection for {served:?}");
    }

    #[test]
    fn an_exchange_ends_as_soon_as_it_is_told_to_stop() {
        let (cert, _) = identity();
        let mut client = DigestClient::new(1, "observer".into(), "pw".into(), crate::tls::fingerprint(&cert)).expect("client");
        let (c, s) = pair();
        // Bytes come faster than the client's checks, so no wait ever ends
        // empty-handed: the check must not depend on one.
        let server = dripping_server(s, Duration::from_millis(20), Duration::from_secs(8));
        let started = Instant::now();
        // The readiness probe's question: has the child exited?
        let mut child_exited = || (started.elapsed() > Duration::from_millis(300)).then(|| "the child exited".to_string());
        let sock = Deadline::new(c, started + Duration::from_secs(30), &mut child_exited);
        let err = client.exchange(sock, "/json_rpc", BODY).expect_err("told to stop");
        let took = started.elapsed();
        assert!(took < Duration::from_secs(2), "the exchange went on for {took:?} after it was told to stop: {err:?}");
        assert!(format!("{err:?}").contains("the child exited"), "{err:?}");
        server.join().expect("server thread");
    }

    /// Read one request (head and Content-Length body) from `r`.
    fn read_request<R: BufRead>(r: &mut R) -> Result<(String, Vec<u8>), std::io::Error> {
        let mut head = String::new();
        loop {
            let mut line = String::new();
            if r.read_line(&mut line)? == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            head.push_str(&line);
            if line == "\r\n" {
                break;
            }
        }
        let length = head
            .lines()
            .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().to_string()))
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let mut body = vec![0u8; length];
        r.read_exact(&mut body)?;
        Ok((head, body))
    }

    /// A TLS server with `cfg` on `sock` that never answers: returns every
    /// plaintext byte it received and how its side ended.
    fn silent_tls_server(sock: UnixStream, cfg: Arc<ServerConfig>) -> thread::JoinHandle<(Vec<u8>, String)> {
        thread::spawn(move || {
            let mut tls = StreamOwned::new(ServerConnection::new(cfg).expect("server"), sock);
            let mut plaintext = Vec::new();
            let end = match tls.read_to_end(&mut plaintext) {
                Ok(_) => "eof".to_string(),
                Err(e) => e.to_string(),
            };
            (plaintext, end)
        })
    }

    #[test]
    fn client_pinned_to_one_certificate_refuses_a_server_with_another() {
        let (cert_a, _) = identity();
        let (cert_b, key_b) = identity();
        let mut client = DigestClient::new(1, "observer".into(), "pw".into(), crate::tls::fingerprint(&cert_a)).expect("client");
        let (c, s) = pair();
        let server = silent_tls_server(s, server_config(cert_b, key_b));
        let err = client.exchange(c, "/json_rpc", BODY).expect_err("certificate B must be refused");
        assert!(format!("{err:?}").contains("pinned fingerprint"), "{err:?}");
        let (plaintext, end) = server.join().expect("server thread");
        assert!(plaintext.is_empty(), "the impostor received request bytes: {plaintext:?}");
        assert!(end.contains("received fatal alert: HandshakeFailure"), "{end}");
    }

    #[test]
    fn plain_http_listener_answering_200_gets_no_request() {
        let (cert_a, _) = identity();
        let mut client = DigestClient::new(1, "observer".into(), "pw".into(), crate::tls::fingerprint(&cert_a)).expect("client");
        let (c, mut s) = pair();
        // The attack of review finding C-PLENS-1: a listener that never asks
        // for authentication and answers whatever arrives with a forged 200.
        let server = thread::spawn(move || {
            let mut got = vec![0u8; 4096];
            let n = s.read(&mut got).unwrap_or(0);
            got.truncate(n);
            let forged = br#"{"jsonrpc":"2.0","id":"0","result":{"version":65562}}"#;
            let reply = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", forged.len());
            let _ = s.write_all(reply.as_bytes());
            let _ = s.write_all(forged);
            let mut rest = Vec::new();
            let _ = s.read_to_end(&mut rest);
            got.extend_from_slice(&rest);
            got
        });
        assert!(client.exchange(c, "/json_rpc", BODY).is_err(), "a plain HTTP answer must be refused");
        let got = server.join().expect("server thread");
        assert_eq!(got.first(), Some(&0x16), "only a TLS handshake record may arrive");
        for secret in [&b"VIEWKEY-SECRET"[..], b"WALLET-SECRET", b"json_rpc", b"POST"] {
            assert!(!got.windows(secret.len()).any(|w| w == secret), "leaked {:?}", String::from_utf8_lossy(secret));
        }
    }

    #[test]
    fn digest_retry_goes_out_on_the_same_tls_connection() {
        let (cert, key) = identity();
        let mut client = DigestClient::new(4242, "observer".into(), "pw".into(), crate::tls::fingerprint(&cert)).expect("client");
        let (c, s) = pair();
        let cfg = server_config(cert, key);
        let server = thread::spawn(move || -> Result<(), String> {
            let tls = StreamOwned::new(ServerConnection::new(cfg).map_err(|e| e.to_string())?, s);
            let mut r = BufReader::new(tls);
            let (head, body) = read_request(&mut r).map_err(|e| e.to_string())?;
            if body != BODY || head.contains("Authorization") {
                return Err(format!("first request: {head}"));
            }
            let challenge = "HTTP/1.1 401 Unauthorized\r\n\
                WWW-authenticate: Digest qop=\"auth\",algorithm=MD5-sess,realm=\"monero-rpc\",nonce=\"n1\",stale=false\r\n\
                WWW-authenticate: Digest qop=\"auth\",algorithm=MD5,realm=\"monero-rpc\",nonce=\"n1\",stale=false\r\n\
                Content-Length: 0\r\n\r\n";
            r.get_mut().write_all(challenge.as_bytes()).map_err(|e| e.to_string())?;
            let (head, body) = read_request(&mut r).map_err(|e| e.to_string())?;
            let auth = head.lines().find_map(|l| l.strip_prefix("Authorization: ")).ok_or("no Authorization")?;
            let (nc, cnonce) = (field(auth, "nc").ok_or("nc")?, field(auth, "cnonce").ok_or("cnonce")?);
            let ha1 = md5_hex("observer:monero-rpc:pw");
            let ha2 = md5_hex("POST:/json_rpc");
            let expected = md5_hex(&format!("{ha1}:n1:{nc}:{cnonce}:auth:{ha2}"));
            if body != BODY || field(auth, "response") != Some(expected.as_str()) {
                return Err(format!("second request: {head}"));
            }
            let ok = b"{\"result\":{}}";
            let reply = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", ok.len());
            r.get_mut().write_all(reply.as_bytes()).map_err(|e| e.to_string())?;
            r.get_mut().write_all(ok).map_err(|e| e.to_string())?;
            r.get_mut().flush().map_err(|e| e.to_string())
        });
        assert_eq!(client.exchange(c, "/json_rpc", BODY).expect("authenticated call"), b"{\"result\":{}}");
        server.join().expect("server thread").expect("server saw the expected requests");
    }
}
