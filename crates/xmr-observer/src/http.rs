//! The observer's HTTP API (`OBSERVER` spec section 3): loopback only, over
//! TLS 1.3 with the observer's API identity (`api_tls`), a bearer token
//! checked in constant time before any body byte is read, bodies of at most
//! 16 KiB, one request at a time. Between requests it re-checks signed
//! deposits every `recheck_seconds`, pre-scans the wallets of agreements
//! waiting for their payment (design 3.4 D14) and re-verifies a CA node
//! (design 2.5).
//!
//! `GET /v1/health` is answered from the last health result while the
//! observer's thread is busy (design 3.4 D13): with what it is doing and
//! since when, and the time of that result (`as_of`). When it is idle, a
//! health is computed as before, but waited for at most `health_wait`.
//! A queued request whose client has left is skipped, not run.
//!
//! A small std-only HTTP/1.1 server with rustls for TLS, because those
//! guarantees rest on details a general-purpose server decides for itself:
//! tiny_http 0.12 drained an unread body on the observer's own thread, so
//! one request without a token but with a huge `Content-Length` crashed the
//! observer and a stalled one froze it, and its accept thread stopped for
//! good after one accept error such as EMFILE. Here three kinds of thread
//! share the work:
//!
//! - one accept thread, which never stops on an accept error (it logs it,
//!   rate-limited, pauses and goes on) and keeps at most `MAX_CONNECTIONS`
//!   connections open, closing any beyond that at once;
//! - one short-lived thread per connection, which completes the TLS
//!   handshake and reads one request by `READ_DEADLINE`, itself answers bad
//!   framing (400), a missing or wrong token (401) and a body over
//!   `MAX_BODY` (413) without reading a body byte, hands complete authorized
//!   requests to the observer's thread, writes the reply and closes (after
//!   at most `LINGER`, see `linger`). While it waits for the reply it
//!   looks at its socket every `CLIENT_CHECK`, and gives up when the client
//!   has left. It answers `GET /v1/health` from `Shared` when the observer
//!   is busy, and never calls the observer, a wallet or a daemon;
//! - the thread that called [`serve`], which owns the observer and handles
//!   those requests one at a time. It never touches a socket, so no client
//!   can make it wait.
//!
//! What clients without the token cause is counted and reported at most
//! once per `LOG_EVERY`, never logged request by request, and no log write
//! can panic (review finding HTTP-1).

use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, TryRecvError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use rustls::{ServerConfig, ServerConnection};
use serde_json::{json, Value};
use xmr_attest_protocol::{hex, Network};
use zeroize::Zeroizing;

use crate::backend::{Chain, Wallets};
use crate::service::{unix_now, Observer};

pub const MAX_BODY: usize = 16 * 1024;
/// Request line and headers, up to and including the blank line.
const MAX_HEAD: usize = 8 * 1024;
/// Connections open at once, each with its own thread; more are closed at once.
const MAX_CONNECTIONS: usize = 32;
/// The time a client has, from accept, to complete the TLS handshake and
/// send its whole request.
const READ_DEADLINE: Duration = Duration::from_secs(5);
/// The time a client has to take its reply.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// After its reply, the time a connection stays open for the client to close
/// it first (see `linger`).
const LINGER: Duration = Duration::from_secs(1);
/// The accept thread's pause after an error: EMFILE lasts until a
/// descriptor is freed, and retrying at once would only spin.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);
/// A recurring condition is logged at most this often.
const LOG_EVERY: Duration = Duration::from_secs(10);
/// The most a log line takes from a request's method and path.
const LOG_METHOD: usize = 16;
const LOG_PATH: usize = 96;
/// A TLS record header: content type, version, payload length.
const RECORD_HEADER: usize = 5;
/// How often a connection waiting for its reply checks that its client is
/// still there.
const CLIENT_CHECK: Duration = Duration::from_secs(1);
/// How often a connection waiting for a health checks whether the
/// observer's thread became busy meanwhile.
const HEALTH_CHECK: Duration = Duration::from_millis(200);

/// The busy label of the idle tick (a health computed into the cache, with
/// its recheck) and of the re-verify of a CA node.
const RECHECK: &str = "recheck";

/// The most an idle observer's health is waited for before the last one is
/// answered: below the pilot's health timeout, 20 s on stagenet and 10 s in
/// dev (design 3.5), as a health on a slow node makes several daemon calls.
fn health_wait(network: Network) -> Duration {
    Duration::from_secs(if network == Network::Stagenet { 15 } else { 5 })
}

/// How long a computed health is answered as it is, without the observer's
/// thread (K2 of 0.2.1): the recheck tick, at most 60 s. On a slow node a
/// health takes several daemon calls (13 s at 3.3 s a call), and the
/// pilot asks every 10 s in dev and 60 s on stagenet; computing each of
/// them kept a slow observer's thread from its requests.
fn health_fresh(recheck_seconds: u64) -> Duration {
    Duration::from_secs(recheck_seconds.min(60))
}

/// Constant-time byte comparison (length is not secret).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn valid_id(s: &str) -> bool {
    hex::decode32(s).is_ok()
}

fn bad_request(detail: &str) -> (u16, Value) {
    (400, json!({"status": "rejected", "reason": "BadRequest", "detail": detail}))
}

fn timed_out() -> (u16, Value) {
    let detail = format!("the request was not complete within {} s", READ_DEADLINE.as_secs());
    (408, json!({"status": "rejected", "reason": "RequestTimeout", "detail": detail}))
}

// ----- one request, read by the connection's thread ------------------------------

/// A request head that parsed; borrows the bytes it was read from.
struct Head<'a> {
    method: &'a str,
    target: &'a str,
    http11: bool,
    headers: Vec<(&'a str, &'a str)>,
}

impl<'a> Head<'a> {
    /// The values of the header lines called `name`, in any case.
    fn values(&self, name: &'static str) -> impl Iterator<Item = &'a str> + '_ {
        self.headers.iter().filter(move |(n, _)| n.eq_ignore_ascii_case(name)).map(|&(_, v)| v)
    }
}

/// RFC 9110 `tchar`, what methods and header names are made of.
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Parses a head strictly: `METHOD SP target SP HTTP/1.x`, then `name:
/// value` lines of visible ASCII, spaces and tabs. That refuses bare CR and
/// LF, obsolete line folding and space before a colon, and keeps the
/// logged method and path ASCII and on one line.
fn parse_head(head: &[u8]) -> Result<Head<'_>, (u16, Value)> {
    let text = std::str::from_utf8(head).map_err(|_| bad_request("the request head is not ASCII"))?;
    let mut lines = text.split("\r\n");
    let mut words = lines.next().unwrap_or_default().split(' ');
    let (Some(method), Some(target), Some(version), None) = (words.next(), words.next(), words.next(), words.next()) else {
        return Err(bad_request("malformed request line"));
    };
    if method.is_empty() || !method.bytes().all(is_tchar) || target.is_empty() || !target.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(bad_request("malformed request line"));
    }
    let http11 = match version {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        _ => return Err(bad_request("only HTTP/1.0 and HTTP/1.1 are served")),
    };
    let mut headers = Vec::new();
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err(bad_request("malformed header line"));
        };
        if name.is_empty() || !name.bytes().all(is_tchar) || !value.bytes().all(|b| b == b' ' || b == b'\t' || b.is_ascii_graphic()) {
            return Err(bad_request("malformed header line"));
        }
        headers.push((name, value.trim_matches([' ', '\t'])));
    }
    Ok(Head { method, target, http11, headers })
}

/// A `Content-Length` value: ASCII digits only (`str::parse` would also
/// take a leading `+`), saturating at `u64::MAX`, which is over `MAX_BODY`
/// anyway.
fn decimal(v: &str) -> Option<u64> {
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(v.bytes().fold(0u64, |n, d| n.saturating_mul(10).saturating_add(u64::from(d - b'0'))))
}

/// Decides what can be decided from the head alone, before any body byte is
/// read: framing (400), then the token (401), then the size (413). Returns
/// the body's length.
fn admit(head: &Head, expected: &[u8]) -> Result<usize, (u16, Value)> {
    if head.values("Transfer-Encoding").next().is_some() {
        return Err(bad_request("Transfer-Encoding is not accepted; send Content-Length"));
    }
    let mut lengths = head.values("Content-Length");
    let length = match (lengths.next(), lengths.next()) {
        (Some(v), None) => decimal(v).ok_or_else(|| bad_request("Content-Length must be a decimal number"))?,
        (Some(_), Some(_)) => return Err(bad_request("more than one Content-Length")),
        (None, _) if head.method == "POST" => return Err(bad_request("a POST needs a Content-Length")),
        (None, _) => 0,
    };
    let mut tokens = head.values("Authorization");
    let authorized = match (tokens.next(), tokens.next()) {
        (Some(v), None) => ct_eq(v.as_bytes(), expected),
        _ => false,
    };
    if !authorized {
        return Err((401, json!({"status": "rejected", "reason": "Unauthorized"})));
    }
    match usize::try_from(length) {
        Ok(n) if n <= MAX_BODY => Ok(n),
        _ => Err((413, json!({"status": "rejected", "reason": "BodyTooLarge"}))),
    }
}

/// What a connection needs of its socket: TCP in service. The tests also
/// run connections over socketpairs, which bind no port.
trait Socket: Read + Write {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
    fn shutdown(&self, how: Shutdown) -> io::Result<()>;
    /// Whether the client has left, read without waiting and without
    /// taking a byte: its end of stream, a reset, or any byte after its one
    /// request (a close_notify; it sends nothing else before its reply).
    /// Socketpairs never tell.
    fn client_left(&self) -> bool {
        false
    }
}

impl Socket for TcpStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, timeout)
    }
    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_write_timeout(self, timeout)
    }
    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        TcpStream::shutdown(self, how)
    }
    fn client_left(&self) -> bool {
        if self.set_nonblocking(true).is_err() {
            return true;
        }
        let left = match self.peek(&mut [0u8; 1]) {
            // 0: end of stream; 1: a byte after the request.
            Ok(_) => true,
            Err(e) => !matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted),
        };
        left || self.set_nonblocking(false).is_err()
    }
}

/// One read that returns by `deadline` however slowly the client sends: it
/// may wait only for the time left.
fn read_by<S: Socket>(sock: &mut S, buf: &mut [u8], deadline: Instant) -> io::Result<usize> {
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        sock.set_read_timeout(Some(left))?;
        match sock.read(buf) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            // Unix reports an expired read timeout as WouldBlock.
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Err(io::ErrorKind::TimedOut.into()),
            other => return other,
        }
    }
}

/// The socket as rustls sees it. Reads wait only until `deadline` and never
/// go past the end of the client's current TLS record, so rustls never holds
/// a byte of the next record and a record is read only when the connection
/// asks for one (`Tls::next_record`). Writes wait at most `WRITE_TIMEOUT`
/// each (set on the socket).
struct Wire<S> {
    sock: S,
    deadline: Instant,
    /// The current record's header bytes received so far (0 to 5) and,
    /// once all five are in, its payload bytes still to come.
    header: [u8; RECORD_HEADER],
    have: usize,
    left: usize,
}

impl<S> Wire<S> {
    fn new(sock: S, deadline: Instant) -> Self {
        Wire { sock, deadline, header: [0; RECORD_HEADER], have: 0, left: 0 }
    }

    /// Whether the last record read is complete.
    fn at_boundary(&self) -> bool {
        self.have == 0
    }
}

impl<S: Socket> Read for Wire<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let want = if self.have < RECORD_HEADER { RECORD_HEADER - self.have } else { self.left };
        let n = want.min(buf.len());
        let n = read_by(&mut self.sock, &mut buf[..n], self.deadline)?;
        if self.have < RECORD_HEADER {
            self.header[self.have..self.have + n].copy_from_slice(&buf[..n]);
            self.have += n;
            if self.have == RECORD_HEADER {
                self.left = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
            }
        } else {
            self.left -= n;
        }
        if self.have == RECORD_HEADER && self.left == 0 {
            self.have = 0;
        }
        Ok(n)
    }
}

impl<S: Socket> Write for Wire<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.sock.write(buf).map_err(|e| match e.kind() {
            // Unix reports an expired write timeout as WouldBlock.
            io::ErrorKind::WouldBlock => io::ErrorKind::TimedOut.into(),
            _ => e,
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        self.sock.flush()
    }
}

/// One connection's TLS session, server side.
struct Tls<S> {
    conn: ServerConnection,
    wire: Wire<S>,
}

impl<S: Socket> Tls<S> {
    /// Completes the handshake by the deadline. A client that does not
    /// accept the observer's certificate, or does not speak TLS 1.3, ends
    /// here, before anything it sends is read as a request.
    fn handshake(&mut self) -> io::Result<()> {
        self.conn.complete_io(&mut self.wire)?;
        if self.conn.is_handshaking() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(())
    }

    /// Reads and decrypts the client's next record, and appends its
    /// plaintext (at most 16 KiB) to `into`.
    fn next_record(&mut self, into: &mut Vec<u8>) -> io::Result<()> {
        loop {
            if self.conn.read_tls(&mut self.wire)? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            // After every read, as rustls asks: a record header that is not
            // TLS then ends the connection at once, not at the deadline.
            let state = match self.conn.process_new_packets() {
                Ok(state) => state,
                Err(e) => {
                    // rustls queued an alert telling the client why.
                    let _ = self.flush();
                    return Err(io::Error::new(io::ErrorKind::InvalidData, e));
                }
            };
            if self.wire.at_boundary() {
                let start = into.len();
                into.resize(start + state.plaintext_bytes_to_read(), 0);
                return self.conn.reader().read_exact(&mut into[start..]);
            }
        }
    }

    /// Writes out what rustls has queued.
    fn flush(&mut self) -> io::Result<()> {
        while self.conn.wants_write() {
            if self.conn.write_tls(&mut self.wire)? == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
        }
        self.wire.flush()
    }

    fn send(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            self.flush()?;
            match self.conn.writer().write(bytes)? {
                0 => return Err(io::ErrorKind::WriteZero.into()),
                n => bytes = &bytes[n..],
            }
        }
        self.flush()
    }
}

/// Reads the client's records until their plaintext holds the blank line
/// that ends the head, and not one record further: what of the body shares
/// the head's last record is held, the rest stays unread until the head has
/// been checked. So at most `MAX_HEAD` plus one record (16 KiB) of
/// plaintext is read before the token check, and nothing is allocated from
/// `Content-Length` before it. Returns the head without the blank line and
/// the plaintext after it. `Err(None)`: the client left or broke TLS; there
/// is nobody to reply to.
fn read_head<S: Socket>(tls: &mut Tls<S>) -> Result<(Vec<u8>, Vec<u8>), Option<(u16, Value)>> {
    let mut buf = Vec::new();
    loop {
        let from = buf.len().saturating_sub(3);
        match tls.next_record(&mut buf) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::TimedOut => return Err(Some(timed_out())),
            Err(_) => return Err(None),
        }
        if let Some(end) = buf[from..].windows(4).position(|w| w == b"\r\n\r\n").map(|i| from + i + 4) {
            if end > MAX_HEAD {
                break;
            }
            let rest = buf.split_off(end);
            buf.truncate(end - 4);
            return Ok((buf, rest));
        }
        if buf.len() >= MAX_HEAD {
            break;
        }
    }
    Err(Some(bad_request("the request line and headers exceed 8 KiB")))
}

/// Reads the rest of a `length`-byte body by the deadline; `body` holds what
/// came with the head. Anything after it is dropped: one request per
/// connection.
fn read_body<S: Socket>(tls: &mut Tls<S>, mut body: Vec<u8>, length: usize) -> Result<Vec<u8>, (u16, Value)> {
    let unreadable = || (400, json!({"status": "rejected", "reason": "BadJson", "detail": "could not read the body"}));
    while body.len() < length {
        match tls.next_record(&mut body) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::TimedOut => return Err(timed_out()),
            Err(_) => return Err(unreadable()),
        }
    }
    body.truncate(length);
    Ok(body)
}

fn status_text(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        408 => "Request Timeout",
        413 => "Content Too Large",
        _ => "",
    }
}

/// Writes one reply and ends the TLS session (close_notify). Every
/// connection carries one request, so it is closed next.
fn write_reply<S: Socket>(tls: &mut Tls<S>, code: u16, value: &Value) -> io::Result<()> {
    let body = value.to_string();
    let mut out = format!(
        "HTTP/1.1 {code} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status_text(code),
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body.as_bytes());
    tls.send(&out)?;
    tls.conn.send_close_notify();
    tls.flush()
}

// ----- logging ---------------------------------------------------------------------

/// Writes one line to stderr. A failed write is dropped: `eprintln!` panics
/// when stderr fails (a full disk, a closed pipe), which in the worker ended
/// the observer and in the accept thread ended accepting (review finding
/// HTTP-1).
fn log_line(line: fmt::Arguments<'_>) {
    let _ = writeln!(io::stderr().lock(), "{line}");
}

fn short_path(url: &str) -> String {
    // Agreement ids are not secret, but logs stay short.
    url.split('/')
        .map(|s| match s.get(..8) {
            Some(prefix) if s.len() == 64 => format!("{prefix}…"),
            _ => s.to_string(),
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// At most `max` bytes of `s`, cut at a character boundary, with an
/// ellipsis if anything was cut.
fn capped(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

/// A request as a log line shows it: the method and the path each capped,
/// so a request decides at most that much of a line.
fn request_line(method: &str, target: &str) -> String {
    format!("{} {}", capped(method, LOG_METHOD), capped(&short_path(target), LOG_PATH))
}

/// Days since 1970-01-01 as a proleptic Gregorian (year, month, day), by
/// Howard Hinnant's `civil_from_days`.
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + u64::from(month <= 2), month, day)
}

/// A unix time as an ISO 8601 UTC time to the second.
fn utc(unix: u64) -> String {
    let (y, m, d) = civil_from_days(unix / 86_400);
    let s = unix % 86_400;
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", s / 3600, s / 60 % 60, s % 60)
}

/// A reply's status and reason, as a log line shows them.
fn summary(value: &Value) -> String {
    match value.get("status").and_then(Value::as_str) {
        Some(s) => match value.get("reason").and_then(Value::as_str) {
            Some(r) => format!("{s} {r}"),
            None => s.to_string(),
        },
        None => String::new(),
    }
}

/// The worker's line for work it did: when it started (UTC), what, the
/// outcome and how long it took. The durations are the evidence for the
/// per-request timeouts (design 3.4 D13).
fn work_line(observer_id: &str, started: u64, what: &str, outcome: &str, took: Duration) -> String {
    format!("[{observer_id}] {} {what} -> {outcome} ({:.1} s)", utc(started), took.as_secs_f64())
}

/// The worker's line for a request it handled.
fn log_reply(observer_id: &str, started: u64, line: &str, code: u16, value: &Value, took: Duration) {
    log_line(format_args!("{}", work_line(observer_id, started, line, &format!("{code} {}", summary(value)), took)));
}

/// Logs a recurring condition at most once per `LOG_EVERY`, with how often
/// it happened in between, so a flood of connections cannot flood the log.
#[derive(Default)]
struct Throttle {
    last: Option<Instant>,
    skipped: u64,
}

impl Throttle {
    /// Whether a report is due now: the first, or one `LOG_EVERY` after the
    /// last. Taking it starts the next wait.
    fn due(&mut self) -> bool {
        if self.last.is_some_and(|t| t.elapsed() < LOG_EVERY) {
            return false;
        }
        self.last = Some(Instant::now());
        true
    }

    fn log(&mut self, observer_id: &str, what: fmt::Arguments<'_>) {
        if !self.due() {
            self.skipped += 1;
            return;
        }
        match std::mem::take(&mut self.skipped) {
            0 => log_line(format_args!("[{observer_id}] API: {what}")),
            n => log_line(format_args!("[{observer_id}] API: {what} ({n} more since the last report)")),
        }
    }
}

/// Connections the observer did not serve, counted and reported through a
/// `Throttle` rather than logged one by one: otherwise a client without the
/// token decides how often the observer writes to its log, and how much (up
/// to the 8 KiB head per line). Review finding HTTP-1.
#[derive(Default)]
struct Unserved {
    throttle: Throttle,
    /// Requests the connection threads refused (400, 401, 408, 413), by
    /// status.
    refused: BTreeMap<u16, u64>,
    /// Connections that ended before their TLS handshake completed: no TLS,
    /// a client that refused the certificate, or one too slow.
    no_handshake: u64,
}

impl Unserved {
    /// The report, if anything was counted and a report is due; the counts
    /// then start again.
    fn report(&mut self) -> Option<String> {
        if (self.refused.is_empty() && self.no_handshake == 0) || !self.throttle.due() {
            return None;
        }
        let mut parts = Vec::new();
        if !self.refused.is_empty() {
            let total: u64 = self.refused.values().sum();
            let by_status: Vec<String> = self.refused.iter().map(|(code, n)| format!("{code}: {n}")).collect();
            parts.push(format!("requests refused: {total} ({})", by_status.join(", ")));
        }
        if self.no_handshake > 0 {
            parts.push(format!("connections closed before a TLS handshake completed: {}", self.no_handshake));
        }
        self.refused.clear();
        self.no_handshake = 0;
        Some(format!("since the last report, {}", parts.join("; ")))
    }
}

// ----- threads ---------------------------------------------------------------------

/// What the accept and connection threads share; never the observer.
struct Shared {
    observer_id: String,
    /// `Bearer <token>`.
    expected: Zeroizing<Vec<u8>>,
    /// The API identity's server configuration (`api_tls`).
    tls: Arc<ServerConfig>,
    /// Connections open now.
    open: AtomicUsize,
    /// Set when `serve` returns; the accept thread then stops.
    closing: AtomicBool,
    unserved: Mutex<Unserved>,
    /// What the observer's thread is doing, and since when (unix seconds):
    /// a request (as its log line shows it; never `GET /v1/health`),
    /// "recheck" or "prescan <8 hex>". Set by that thread only.
    busy: Mutex<Option<(String, u64)>>,
    /// The last health body the observer's thread computed, with its
    /// `as_of`; none before the first.
    health: Mutex<Option<Value>>,
    /// When the observer's thread last computed it.
    health_at: Mutex<Option<Instant>>,
    /// How long a connection waits for an idle observer's health.
    health_wait: Duration,
    /// How long a computed health is answered from the cache, without the
    /// observer's thread (zero: never).
    health_fresh: Duration,
}

/// A mutex's value even if a thread panicked while holding it: each value
/// here is replaced whole, so it is never half-written.
fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    fn new(observer_id: String, token: &str, tls: Arc<ServerConfig>, health_wait: Duration) -> Shared {
        Shared {
            observer_id,
            expected: Zeroizing::new(format!("Bearer {token}").into_bytes()),
            tls,
            open: AtomicUsize::new(0),
            closing: AtomicBool::new(false),
            unserved: Mutex::default(),
            busy: Mutex::default(),
            health: Mutex::default(),
            health_at: Mutex::default(),
            health_wait,
            health_fresh: Duration::ZERO,
        }
    }

    /// The last health is younger than `health_fresh`: a health is
    /// answered from it at once, and the observer's thread is not asked.
    fn health_is_fresh(&self) -> bool {
        locked(&self.health_at).is_some_and(|at| at.elapsed() < self.health_fresh)
    }

    /// When the observer's thread last computed a health.
    fn health_at(&self) -> Option<Instant> {
        *locked(&self.health_at)
    }

    fn unserved(&self) -> MutexGuard<'_, Unserved> {
        // Poisoned only if a thread panicked while counting; the counts hold.
        locked(&self.unserved)
    }

    fn set_busy(&self, what: Option<(String, u64)>) {
        *locked(&self.busy) = what;
    }

    /// Busy with a request or a pre-scan, which may take minutes: a health
    /// is then answered from the cache at once. The idle tick and the
    /// re-verify ("recheck") take seconds and end with a health computed,
    /// so a health waits them out (up to `health_wait`) rather than get an
    /// older answer.
    fn busy_with_work(&self) -> bool {
        locked(&self.busy).as_ref().is_some_and(|(what, _)| what != RECHECK)
    }

    /// The health a connection answers without the observer's thread: the
    /// last one it computed (`{"status":"starting","as_of":null}` before
    /// the first), with `busy` while that thread is busy.
    fn cached_health(&self) -> Value {
        let mut body = locked(&self.health).clone().unwrap_or_else(|| json!({"status": "starting", "as_of": null}));
        if let Some((request, since)) = locked(&self.busy).clone() {
            body["busy"] = json!({"request": request, "since": since.to_string()});
        }
        body
    }

    /// Keeps a health the observer's thread computed, stamped `as_of` now.
    fn store_health(&self, mut body: Value) -> Value {
        body["as_of"] = json!(unix_now().to_string());
        *locked(&self.health) = Some(body.clone());
        *locked(&self.health_at) = Some(Instant::now());
        body
    }

    /// Logs the unserved counts if a report is due. Each connection calls it
    /// as it ends, so a flood is reported every `LOG_EVERY` while it lasts,
    /// and its tail by the next connection after it.
    fn report_unserved(&self) {
        // Format under the lock, write after it.
        let report = self.unserved().report();
        if let Some(report) = report {
            log_line(format_args!("[{}] API: {report}", self.observer_id));
        }
    }
}

/// A complete, authorized request, for the observer's thread.
struct Job {
    method: String,
    target: String,
    body: Vec<u8>,
    /// The reply, which the connection's thread writes.
    reply: mpsc::Sender<(u16, Value)>,
    /// Disconnects once the connection's thread has written the reply and
    /// closed the connection, or has given up on it: its client left, or
    /// it answered a health from the cache. The observer's thread then
    /// skips a job it has not started.
    done: mpsc::Receiver<()>,
    queued: Instant,
}

impl Job {
    /// Whether nobody waits for this job's reply any more.
    fn abandoned(&self) -> bool {
        matches!(self.done.try_recv(), Err(TryRecvError::Disconnected))
    }
}

/// One of the `MAX_CONNECTIONS`, given back when its thread ends however it
/// ends (or when the thread cannot be started).
struct Slot(Arc<Shared>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Accepts with `accept` (the listener's own accept, except in tests that
/// make it fail) until `serve` returns.
fn accept_loop<A>(listener: TcpListener, mut accept: A, shared: Arc<Shared>, jobs: mpsc::Sender<Job>)
where
    A: FnMut(&TcpListener) -> io::Result<TcpStream>,
{
    let (mut errors, mut full) = (Throttle::default(), Throttle::default());
    loop {
        let accepted = accept(&listener);
        if shared.closing.load(Ordering::SeqCst) {
            return;
        }
        let stream = match accepted {
            Ok(stream) => stream,
            Err(e) => {
                // EMFILE, ECONNABORTED and the like pass; none is a reason
                // to stop accepting.
                errors.log(&shared.observer_id, format_args!("accept failed: {e}"));
                thread::sleep(ACCEPT_PAUSE);
                continue;
            }
        };
        // Only this thread adds to `open`, so the check cannot race.
        if shared.open.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
            full.log(&shared.observer_id, format_args!("{MAX_CONNECTIONS} connections open; closing new ones"));
            continue;
        }
        shared.open.fetch_add(1, Ordering::SeqCst);
        let slot = Slot(Arc::clone(&shared));
        let jobs = jobs.clone();
        let spawned = thread::Builder::new().name("api-connection".into()).spawn(move || {
            let slot = slot;
            connection(stream, &slot.0, &jobs);
        });
        if let Err(e) = spawned {
            errors.log(&shared.observer_id, format_args!("cannot start a connection thread: {e}"));
            thread::sleep(ACCEPT_PAUSE);
        }
    }
}

/// One connection: the TLS handshake, one request, one reply, then close.
fn connection<S: Socket>(sock: S, shared: &Shared, jobs: &mpsc::Sender<Job>) {
    // Fails only for a connection the client already reset (macOS: EINVAL).
    if sock.set_write_timeout(Some(WRITE_TIMEOUT)).is_err() {
        return;
    }
    let Ok(conn) = ServerConnection::new(Arc::clone(&shared.tls)) else {
        return;
    };
    // One deadline, from accept, for the handshake and the whole request.
    let mut tls = Tls { conn, wire: Wire::new(sock, Instant::now() + READ_DEADLINE) };
    let (done, done_rx) = mpsc::channel();
    if let Some((code, value)) = answer(&mut tls, shared, jobs, done_rx) {
        // A lingering connection keeps its slot, so lingering may fill at
        // most half of them; in a burst of refusals the rest close at once.
        if write_reply(&mut tls, code, &value).is_ok() && shared.open.load(Ordering::SeqCst) <= MAX_CONNECTIONS / 2 {
            linger(&mut tls);
        }
    }
    // Close first: `done` disconnecting tells a shutdown its reply is out.
    drop(tls);
    drop(done);
    shared.report_unserved();
}

/// Completes the handshake and reads one request by the deadline, then gets
/// its reply: here for what the head alone decides, else from the
/// observer's thread. `None`: there is nobody to reply to.
fn answer<S: Socket>(tls: &mut Tls<S>, shared: &Shared, jobs: &mpsc::Sender<Job>, done: mpsc::Receiver<()>) -> Option<(u16, Value)> {
    if tls.handshake().is_err() {
        shared.unserved().no_handshake += 1;
        return None;
    }
    let refuse = |(code, value): (u16, Value)| {
        *shared.unserved().refused.entry(code).or_default() += 1;
        Some((code, value))
    };
    let (raw, rest) = match read_head(tls) {
        Ok(read) => read,
        Err(None) => return None,
        Err(Some(refusal)) => return refuse(refusal),
    };
    let head = match parse_head(&raw) {
        Ok(head) => head,
        Err(refusal) => return refuse(refusal),
    };
    let length = match admit(&head, &shared.expected) {
        Ok(length) => length,
        Err(refusal) => return refuse(refusal),
    };
    if length > 0 && head.http11 && head.values("Expect").any(|v| v.eq_ignore_ascii_case("100-continue")) {
        let _ = tls.send(b"HTTP/1.1 100 Continue\r\n\r\n");
    }
    let body = match read_body(tls, rest, length) {
        Ok(body) => body,
        Err(refusal) => return refuse(refusal),
    };
    let health = is_health(head.method, head.target);
    if health && (shared.busy_with_work() || shared.health_is_fresh()) {
        return Some((200, shared.cached_health()));
    }
    let (reply, replies) = mpsc::channel();
    let job = Job { method: head.method.to_string(), target: head.target.to_string(), body, reply, done, queued: Instant::now() };
    jobs.send(job).ok()?;
    if health {
        wait_for_health(shared, &replies)
    } else {
        wait_for_reply(tls, &replies)
    }
}

/// Waits for the observer's reply while the client is there. `None`: the
/// client left, or the observer stopped first; returning drops the job's
/// `done`, so a job not yet started is skipped (design 3.4 D13, R1-M1).
fn wait_for_reply<S: Socket>(tls: &Tls<S>, replies: &mpsc::Receiver<(u16, Value)>) -> Option<(u16, Value)> {
    loop {
        match replies.recv_timeout(CLIENT_CHECK) {
            Ok(reply) => return Some(reply),
            Err(RecvTimeoutError::Disconnected) => return None,
            Err(RecvTimeoutError::Timeout) if tls.wire.sock.client_left() => return None,
            Err(RecvTimeoutError::Timeout) => {}
        }
    }
}

/// Waits at most `health_wait` for an idle observer's health, then answers
/// the last one (with `busy` if set); at once if the observer's thread took
/// up a request or a pre-scan meanwhile.
fn wait_for_health(shared: &Shared, replies: &mpsc::Receiver<(u16, Value)>) -> Option<(u16, Value)> {
    let deadline = Instant::now() + shared.health_wait;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || shared.busy_with_work() {
            return Some((200, shared.cached_health()));
        }
        match replies.recv_timeout(left.min(HEALTH_CHECK)) {
            Ok(reply) => return Some(reply),
            Err(RecvTimeoutError::Disconnected) => return None,
            Err(RecvTimeoutError::Timeout) => {}
        }
    }
}

/// Half-closes after the reply and its close_notify, and gives the client up
/// to `LINGER` to close first. Closing over unread request bytes (the
/// records of a refused body) resets the connection at once, and a client
/// that sets a socket option before reading its reply never sees it (ureq
/// does; macOS refuses options on a reset socket). At most one byte is
/// read: behind unread bytes the client's close cannot be seen, so then the
/// whole `LINGER` passes.
fn linger<S: Socket>(tls: &mut Tls<S>) {
    let sock = &mut tls.wire.sock;
    if sock.shutdown(Shutdown::Write).is_err() {
        return;
    }
    let deadline = Instant::now() + LINGER;
    if let Ok(1) = read_by(sock, &mut [0u8; 1], deadline) {
        thread::sleep(deadline.saturating_duration_since(Instant::now()));
    }
}

/// Stops the accept thread when `serve` returns or unwinds, so the port
/// closes with it: the thread checks `closing` after every accept, and one
/// connection wakes it.
struct StopAccepting {
    shared: Arc<Shared>,
    addr: SocketAddr,
}

impl Drop for StopAccepting {
    fn drop(&mut self) {
        self.shared.closing.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_secs(1));
    }
}

// ----- the observer's thread -----------------------------------------------------

enum Outcome {
    Reply(u16, Value),
    Shutdown,
}

/// A target's path segments, as `route` reads them; `None` for a query.
fn segments(target: &str) -> Option<Vec<&str>> {
    (!target.contains('?')).then(|| target.trim_start_matches('/').split('/').collect())
}

/// Whether `route` would answer this request with the health.
fn is_health(method: &str, target: &str) -> bool {
    method == "GET" && segments(target).is_some_and(|s| s == ["v1", "health"])
}

fn route<C: Chain, W: Wallets>(obs: &mut Observer<C, W>, method: &str, target: &str, body: &[u8]) -> Outcome {
    let Some(segs) = segments(target) else {
        return Outcome::Reply(404, json!({"status": "rejected", "reason": "NoSuchRoute"}));
    };
    let reply = match (method, segs.as_slice()) {
        ("GET", ["v1", "health"]) => obs.health(),
        ("POST", ["v1", "agreements"]) => obs.bootstrap(body),
        ("GET", ["v1", "agreements", id]) if valid_id(id) => obs.get(id),
        ("POST", ["v1", "agreements", id, "candidate"]) if valid_id(id) => obs.candidate(id, body),
        ("POST", ["v1", "agreements", id, "attest"]) if valid_id(id) => obs.attest(id, body),
        ("POST", ["v1", "agreements", id, "close"]) if valid_id(id) => obs.close(id),
        ("POST", ["v1", "shutdown"]) => return Outcome::Shutdown,
        _ => return Outcome::Reply(404, json!({"status": "rejected", "reason": "NoSuchRoute"})),
    };
    let (code, value) = reply.to_http(&obs.cfg.observer_id);
    Outcome::Reply(code, value)
}

/// Serve until `POST /v1/shutdown`, over TLS 1.3 with `tls` (the observer's
/// API identity, `api_tls`) on 127.0.0.1:`port`. Prints one JSON line
/// `{"event":"ready",...}` on stdout once listening.
pub fn serve<C: Chain, W: Wallets>(obs: &mut Observer<C, W>, port: u16, token: &str, tls: Arc<ServerConfig>) -> Result<(), String> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let listener = TcpListener::bind(addr).map_err(|e| format!("cannot listen on 127.0.0.1:{port}: {e}"))?;
    serve_on(obs, listener, token, tls, |l: &TcpListener| l.accept().map(|(stream, _)| stream))
}

/// [`serve`] on a bound listener, accepting with `accept`: a parameter so
/// that a test can make accepting fail (review finding HTTP-2).
fn serve_on<C, W, A>(obs: &mut Observer<C, W>, listener: TcpListener, token: &str, tls: Arc<ServerConfig>, accept: A) -> Result<(), String>
where
    C: Chain,
    W: Wallets,
    A: FnMut(&TcpListener) -> io::Result<TcpStream> + Send + 'static,
{
    let addr = listener.local_addr().map_err(|e| format!("API listener: {e}"))?;
    let shared = Arc::new(Shared {
        health_fresh: health_fresh(obs.cfg.recheck_seconds),
        ..Shared::new(obs.cfg.observer_id.clone(), token, tls, health_wait(obs.cfg.network))
    });
    let (jobs, queue) = mpsc::channel();
    let accept_shared = Arc::clone(&shared);
    thread::Builder::new()
        .name("api-accept".into())
        .spawn(move || accept_loop(listener, accept, accept_shared, jobs))
        .map_err(|e| format!("cannot start the API accept thread: {e}"))?;
    let _stop = StopAccepting { shared: Arc::clone(&shared), addr };
    let ready = json!({"event": "ready", "observer_id": obs.cfg.observer_id, "api": format!("https://{addr}"),
                       "public_key": hex::encode(&obs.public_key)});
    writeln!(io::stdout().lock(), "{ready}").map_err(|e| format!("cannot print the ready line: {e}"))?;
    let tick = Duration::from_secs(obs.cfg.recheck_seconds);
    let mut next_recheck = Instant::now() + tick;
    let mut next_prescan = Instant::now() + obs.prescan_every;
    loop {
        // A request that waits goes before the health tick, which on a slow
        // node costs several daemon calls (K2 of 0.2.1); the tick waits at
        // most one more tick for it, so the cache never goes stale for long.
        let waiting = match queue.try_recv() {
            Ok(job) => Some(job),
            // The accept thread never returns while serving, so it died.
            Err(TryRecvError::Disconnected) => return Err("the API accept thread stopped".into()),
            Err(TryRecvError::Empty) => None,
        };
        let now = Instant::now();
        if now >= next_recheck && (waiting.is_none() || now >= next_recheck + tick) {
            // A health computed for a request since (it ran the same
            // recheck) moves the tick instead.
            match shared.health_at().filter(|at| at.elapsed() < tick) {
                Some(at) => next_recheck = at + tick,
                None => {
                    refresh_health(obs, &shared);
                    next_recheck = Instant::now() + tick;
                }
            }
        }
        if obs.reverify.as_ref().is_some_and(|r| Instant::now() >= r.due) {
            run_reverify(obs, &shared);
        }
        let job = match waiting {
            Some(job) => job,
            None => match queue.try_recv() {
                Ok(job) => job,
                Err(TryRecvError::Disconnected) => return Err("the API accept thread stopped".into()),
                // The pre-scan, only while no request waits.
                Err(TryRecvError::Empty) if Instant::now() >= next_prescan => {
                    prescan_one(obs, &shared);
                    next_prescan = Instant::now() + obs.prescan_every;
                    continue;
                }
                Err(TryRecvError::Empty) => {
                    let due = [Some(next_recheck), Some(next_prescan), obs.reverify.as_ref().map(|r| r.due)];
                    let next = due.into_iter().flatten().min().unwrap_or(next_recheck);
                    match queue.recv_timeout(next.saturating_duration_since(Instant::now())) {
                        Ok(job) => job,
                        Err(RecvTimeoutError::Timeout) => continue,
                        Err(RecvTimeoutError::Disconnected) => return Err("the API accept thread stopped".into()),
                    }
                }
            },
        };
        if handle(obs, &shared, job) {
            return Ok(());
        }
        if obs.prescan_soon() {
            next_prescan = Instant::now();
        }
    }
}

/// One job on the observer's thread. Returns whether to stop serving.
fn handle<C: Chain, W: Wallets>(obs: &mut Observer<C, W>, shared: &Shared, job: Job) -> bool {
    let id = obs.cfg.observer_id.clone();
    let line = request_line(&job.method, &job.target);
    let (started, start) = (unix_now(), Instant::now());
    let shutdown = job.method == "POST" && segments(&job.target).is_some_and(|s| s == ["v1", "shutdown"]);
    // A shutdown runs even when its caller stopped waiting.
    if job.abandoned() && !shutdown {
        let outcome = format!("not run: its client left after {:.1} s in the queue", job.queued.elapsed().as_secs_f64());
        log_line(format_args!("{}", work_line(&id, started, &line, &outcome, start.elapsed())));
        return false;
    }
    let health = is_health(&job.method, &job.target);
    // A health queued while one was being computed (the idle tick) gets
    // that one (K2 of 0.2.1): on a slow node each costs several daemon
    // calls, which the requests behind it would wait out.
    if health && shared.health_is_fresh() {
        let value = shared.cached_health();
        log_reply(&id, started, &line, 200, &value, start.elapsed());
        let _ = job.reply.send((200, value));
        return false;
    }
    // Computing health is not "busy" for the user.
    if !health {
        shared.set_busy(Some((line.clone(), started)));
    }
    let outcome = route(obs, &job.method, &job.target, &job.body);
    shared.set_busy(None);
    match outcome {
        Outcome::Reply(code, value) => {
            let value = if health { shared.store_health(value) } else { value };
            log_reply(&id, started, &line, code, &value, start.elapsed());
            let _ = job.reply.send((code, value));
            false
        }
        Outcome::Shutdown => {
            log_line(format_args!("{}", work_line(&id, started, &line, "shutting down", start.elapsed())));
            let _ = job.reply.send((200, json!({"status": "ok", "detail": "shutting down"})));
            // Let the connection's thread send this reply before the
            // caller stops the wallet RPC and the process exits.
            let _ = job.done.recv_timeout(WRITE_TIMEOUT);
            true
        }
    }
}

/// The idle tick: a health computed into the cache, which also re-checks
/// signed deposits (`Observer::health` runs `recheck`), shown as busy with
/// "recheck" (design 3.4 D13, R1-L2).
fn refresh_health<C: Chain, W: Wallets>(obs: &mut Observer<C, W>, shared: &Shared) {
    shared.set_busy(Some((RECHECK.into(), unix_now())));
    let (_, value) = obs.health().to_http(&obs.cfg.observer_id);
    shared.set_busy(None);
    shared.store_health(value);
}

/// The re-verify of a CA node (design 2.5), shown as busy with "recheck".
fn run_reverify<C: Chain, W: Wallets>(obs: &mut Observer<C, W>, shared: &Shared) {
    let Some(mut reverify) = obs.reverify.take() else { return };
    shared.set_busy(Some((RECHECK.into(), unix_now())));
    let next = (reverify.run)(&mut obs.wallets);
    shared.set_busy(None);
    // At most once a second, whatever it asks.
    reverify.due = Instant::now() + next.max(Duration::from_secs(1));
    obs.reverify = Some(reverify);
}

/// One agreement's pre-scan (design 3.4 D14), shown as busy with
/// "prescan <8 hex>", with a log line like a request's.
fn prescan_one<C: Chain, W: Wallets>(obs: &mut Observer<C, W>, shared: &Shared) {
    let Some(agreement) = obs.next_prescan() else { return };
    let what = format!("prescan {}", &agreement[..8.min(agreement.len())]);
    let (started, start) = (unix_now(), Instant::now());
    shared.set_busy(Some((what.clone(), started)));
    let result = obs.prescan(&agreement);
    shared.set_busy(None);
    let outcome = match result {
        Ok(height) => format!("scanned to {height}"),
        Err(reply) => summary(&reply.to_http(&obs.cfg.observer_id).1),
    };
    log_line(format_args!("{}", work_line(&obs.cfg.observer_id, started, &what, &outcome, start.elapsed())));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use std::ops::RangeInclusive;
    use std::os::unix::net::UnixStream;
    use std::process::{Command, Output, Stdio};
    use std::sync::atomic::AtomicU32;
    use std::sync::OnceLock;

    use rustls::pki_types::ServerName;
    use rustls::{ClientConnection, StreamOwned};

    use crate::api_tls::{self, ApiIdentity};

    #[test]
    fn constant_time_compare() {
        assert!(ct_eq(b"Bearer abc", b"Bearer abc"));
        assert!(!ct_eq(b"Bearer abd", b"Bearer abc"));
        assert!(!ct_eq(b"Bearer ab", b"Bearer abc"));
    }

    #[test]
    fn log_lines_take_little_from_a_request() {
        let id = "ab".repeat(32);
        assert_eq!(short_path(&format!("/v1/agreements/{id}/attest")), "/v1/agreements/abababab…/attest");
        assert_eq!(request_line("POST", &format!("/v1/agreements/{id}/attest")), "POST /v1/agreements/abababab…/attest");
        // At most 16 bytes of the method and 96 of the path, however long.
        let line = request_line(&"M".repeat(100), &format!("/{}", "a".repeat(8100)));
        assert_eq!(line, format!("{}… /{}…", "M".repeat(LOG_METHOD), "a".repeat(LOG_PATH - 1)));
        // Never half a character.
        assert_eq!(capped("aé", 2), "a…");
        assert_eq!(capped("abc", 3), "abc");
    }

    #[test]
    fn log_lines_carry_the_utc_start_and_the_duration() {
        assert_eq!(utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc(1_797_447_484), "2026-12-16T18:58:04Z");
        assert_eq!(utc(1_709_208_000), "2024-02-29T12:00:00Z");
        assert_eq!(utc(951_868_800), "2000-03-01T00:00:00Z");
        assert_eq!(utc(4_133_980_799), "2100-12-31T23:59:59Z");
        let line = request_line("POST", &format!("/v1/agreements/66b1bdb1{}/attest", "0".repeat(56)));
        let signed = json!({"status": "signed", "signature": "00"});
        assert_eq!(
            work_line("observer-4", 1_797_447_484, &line, &format!("200 {}", summary(&signed)), Duration::from_millis(742_349)),
            "[observer-4] 2026-12-16T18:58:04Z POST /v1/agreements/66b1bdb1…/attest -> 200 signed (742.3 s)"
        );
        let refused = json!({"status": "retryable", "reason": "WalletUnavailable", "detail": "x"});
        assert_eq!(summary(&refused), "retryable WalletUnavailable");
    }

    #[test]
    fn health_routes_as_route_reads_them() {
        assert!(is_health("GET", "/v1/health") && is_health("GET", "//v1/health"));
        for (method, target) in [("POST", "/v1/health"), ("GET", "/v1/health/"), ("GET", "/v1/health?x"), ("GET", "/v1/healthz")] {
            assert!(!is_health(method, target), "{method} {target}");
        }
    }

    #[test]
    fn the_cached_health_says_starting_busy_and_as_of() {
        let shared = test_shared();
        assert_eq!(shared.cached_health(), json!({"status": "starting", "as_of": null}));
        shared.set_busy(Some(("POST /v1/agreements/66b1bdb1…/attest".into(), 1_797_447_484)));
        assert_eq!(
            shared.cached_health(),
            json!({"status": "starting", "as_of": null,
                   "busy": {"request": "POST /v1/agreements/66b1bdb1…/attest", "since": "1797447484"}})
        );
        shared.set_busy(None);
        let stored = shared.store_health(json!({"status": "ok", "observer_id": "observer-1"}));
        let as_of: u64 = stored["as_of"].as_str().and_then(|t| t.parse().ok()).expect("as_of, unix seconds as text");
        assert!(as_of.abs_diff(unix_now()) <= 1);
        assert_eq!(shared.cached_health(), stored, "idle: the last health as it was");
        shared.set_busy(Some(("recheck".into(), 5)));
        assert_eq!(shared.cached_health()["busy"], json!({"request": "recheck", "since": "5"}));
        assert_eq!(shared.cached_health()["status"], "ok");
    }

    #[test]
    fn request_heads_are_parsed_strictly() {
        let h = parse_head(b"POST /v1/agreements HTTP/1.1\r\nHost: 127.0.0.1\r\ncontent-length: \t12 \r\nX-Empty:").unwrap();
        assert_eq!((h.method, h.target, h.http11), ("POST", "/v1/agreements", true));
        assert_eq!(h.values("Content-Length").collect::<Vec<_>>(), ["12"]);
        assert_eq!(h.values("x-empty").collect::<Vec<_>>(), [""]);
        assert!(!parse_head(b"GET /v1/health HTTP/1.0").unwrap().http11);
        let bad: &[&[u8]] = &[
            b"",
            b"GET /v1/health",
            b"GET  /v1/health HTTP/1.1",
            b"GET /v1/health HTTP/1.1 ",
            b"G(T /v1/health HTTP/1.1",
            b"GET /v1/h\xc3\xa9alth HTTP/1.1",
            b"GET /v1/h\x1balth HTTP/1.1",
            b"GET /v1/health HTTP/2.0",
            b"GET /v1/health http/1.1",
            b"GET /v1/health HTTP/1.1\r\nHost 127.0.0.1",
            b"GET /v1/health HTTP/1.1\r\nHost : 127.0.0.1",
            b"GET /v1/health HTTP/1.1\r\n: no name",
            b"GET /v1/health HTTP/1.1\r\nHost: a\r\n b",
            b"GET /v1/health HTTP/1.1\r\nX: a\rb",
            b"GET /v1/health HTTP/1.1\r\nX: a\nY: b",
            b"GET /v1/health HTTP/1.1\r\nX: \x00",
            b"GET /v1/health HTTP/1.1\r\nX: \xff",
        ];
        for raw in bad {
            assert!(matches!(parse_head(raw), Err((400, _))), "{}", String::from_utf8_lossy(raw));
        }
    }

    /// `admit` on a POST with these header lines: the body length, or the
    /// status and reason of the refusal.
    fn admit_post(lines: &str) -> Result<usize, (u16, String)> {
        let raw = format!("POST /v1/agreements HTTP/1.1\r\nHost: 127.0.0.1{lines}");
        let head = parse_head(raw.as_bytes()).expect("a valid head");
        admit(&head, b"Bearer t0ken").map_err(|(code, v)| (code, v["reason"].as_str().unwrap_or_default().to_string()))
    }

    #[test]
    fn requests_are_admitted_from_the_head_alone() {
        let refused = |code: u16, reason: &str| Err((code, reason.to_string()));
        let auth = "\r\nAuthorization: Bearer t0ken";
        assert_eq!(admit_post(&format!("{auth}\r\nContent-Length: 12")), Ok(12));
        assert_eq!(admit_post(&format!("{auth}\r\nContent-Length: 0")), Ok(0));
        assert_eq!(admit_post(&format!("{auth}\r\nContent-Length: {MAX_BODY}")), Ok(MAX_BODY));
        // Framing, checked first.
        assert_eq!(admit_post(auth), refused(400, "BadRequest"));
        assert_eq!(admit_post(&format!("{auth}\r\nTransfer-Encoding: chunked")), refused(400, "BadRequest"));
        assert_eq!(admit_post(&format!("{auth}\r\nContent-Length: 2\r\nTransfer-Encoding: identity")), refused(400, "BadRequest"));
        assert_eq!(admit_post(&format!("{auth}\r\nContent-Length: 2\r\ncontent-length: 2")), refused(400, "BadRequest"));
        for v in ["+2", "-2", "2,2", "0x2", "2e0", "", "2 2"] {
            assert_eq!(admit_post(&format!("{auth}\r\nContent-Length: {v}")), refused(400, "BadRequest"), "{v:?}");
        }
        assert_eq!(admit_post("\r\nTransfer-Encoding: chunked"), refused(400, "BadRequest"));
        // Then the token: exactly one Authorization line, exactly `Bearer <token>`.
        for lines in ["", "\r\nAuthorization: Bearer t0kem", "\r\nAuthorization: bearer t0ken", "\r\nAuthorization: Bearer t0ken2"] {
            assert_eq!(admit_post(&format!("{lines}\r\nContent-Length: 2")), refused(401, "Unauthorized"), "{lines:?}");
        }
        assert_eq!(admit_post(&format!("{auth}{auth}\r\nContent-Length: 2")), refused(401, "Unauthorized"));
        // The size only after the token, and without reading the body.
        assert_eq!(admit_post("\r\nContent-Length: 18446744073709551615"), refused(401, "Unauthorized"));
        assert_eq!(admit_post(&format!("{auth}\r\nContent-Length: 18446744073709551615")), refused(413, "BodyTooLarge"));
        assert_eq!(admit_post(&format!("{auth}\r\nContent-Length: 99999999999999999999999")), refused(413, "BodyTooLarge"));
        assert_eq!(admit_post(&format!("{auth}\r\nContent-Length: {}", MAX_BODY + 1)), refused(413, "BodyTooLarge"));
        // A GET needs no Content-Length.
        let get = parse_head(b"GET /v1/health HTTP/1.1\r\nAuthorization: Bearer t0ken").unwrap();
        assert_eq!(admit(&get, b"Bearer t0ken").ok(), Some(0));
    }

    #[test]
    fn unserved_connections_are_reported_at_most_every_log_every() {
        let mut u = Unserved::default();
        assert_eq!(u.report(), None, "nothing to report");
        *u.refused.entry(401).or_default() += 1;
        assert_eq!(u.report().as_deref(), Some("since the last report, requests refused: 1 (401: 1)"));
        for code in [401, 401, 400, 413, 408] {
            *u.refused.entry(code).or_default() += 1;
        }
        u.no_handshake += 2;
        assert_eq!(u.report(), None, "not again within LOG_EVERY");
        // LOG_EVERY later, one line for everything since.
        u.throttle.last = Instant::now().checked_sub(LOG_EVERY);
        assert_eq!(
            u.report().as_deref(),
            Some(
                "since the last report, requests refused: 5 (400: 1, 401: 2, 408: 1, 413: 1); \
                 connections closed before a TLS handshake completed: 2"
            )
        );
        u.throttle.last = Instant::now().checked_sub(LOG_EVERY);
        assert_eq!(u.report(), None, "the counts start again");
    }

    // ----- one connection over a socketpair (no port) -------------------------------

    const TOKEN: &str = "test-token";

    /// A fresh API identity in a data directory of its own.
    fn new_identity() -> ApiIdentity {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!("xmr-observer-http-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("secrets")).expect("data dir");
        api_tls::open_or_create(&dir).expect("API identity")
    }

    /// The identity every test server uses.
    fn identity() -> &'static ApiIdentity {
        static ID: OnceLock<ApiIdentity> = OnceLock::new();
        ID.get_or_init(new_identity)
    }

    impl Socket for UnixStream {
        fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
            UnixStream::set_read_timeout(self, timeout)
        }
        fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
            UnixStream::set_write_timeout(self, timeout)
        }
        fn shutdown(&self, how: Shutdown) -> io::Result<()> {
            UnixStream::shutdown(self, how)
        }
    }

    /// A socketpair end that counts the bytes read from it and written to it.
    struct Counted {
        sock: UnixStream,
        read: Arc<AtomicUsize>,
        written: Arc<AtomicUsize>,
    }

    impl Read for Counted {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.sock.read(buf)?;
            self.read.fetch_add(n, Ordering::SeqCst);
            Ok(n)
        }
    }

    impl Write for Counted {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let n = self.sock.write(buf)?;
            self.written.fetch_add(n, Ordering::SeqCst);
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.sock.flush()
        }
    }

    impl Socket for Counted {
        fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
            self.sock.set_read_timeout(timeout)
        }
        fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
            self.sock.set_write_timeout(timeout)
        }
        fn shutdown(&self, how: Shutdown) -> io::Result<()> {
            self.sock.shutdown(how)
        }
    }

    fn test_shared() -> Shared {
        Shared::new("observer-1".into(), TOKEN, Arc::clone(&identity().server), Duration::from_secs(5))
    }

    /// `test_shared` with a report just made, so that none is due while the
    /// test runs and the counts stay for it to check.
    fn counting_shared() -> Arc<Shared> {
        let shared = test_shared();
        shared.unserved().throttle.last = Some(Instant::now());
        Arc::new(shared)
    }

    /// The client's end (with a read timeout) and the server's.
    fn pair() -> (UnixStream, UnixStream) {
        let (client, server) = UnixStream::pair().expect("socketpair");
        client.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
        (client, server)
    }

    /// `connection` on a thread of its own, as the accept thread starts it;
    /// the requests it hands to the observer's thread arrive on the receiver.
    fn spawn_connection<S: Socket + Send + 'static>(shared: &Arc<Shared>, sock: S) -> (thread::JoinHandle<()>, mpsc::Receiver<Job>) {
        let (jobs, queue) = mpsc::channel();
        let shared = Arc::clone(shared);
        (thread::spawn(move || connection(sock, &shared, &jobs)), queue)
    }

    /// A client as the coordinator and the scripts are: TLS 1.3 pinned to
    /// `pin` (`xmr_monero::tls::pinned_config`), the handshake complete
    /// before any request byte is written.
    fn connect_tls<S: Read + Write>(sock: S, pin: [u8; 32]) -> io::Result<StreamOwned<ClientConnection, S>> {
        let cfg = xmr_monero::tls::pinned_config(pin).map_err(io::Error::other)?;
        let name = ServerName::from(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let mut tls = StreamOwned::new(ClientConnection::new(cfg, name).map_err(io::Error::other)?, sock);
        tls.conn.complete_io(&mut tls.sock)?;
        if tls.conn.is_handshaking() {
            return Err(io::Error::other("the TLS handshake did not complete"));
        }
        Ok(tls)
    }

    fn request(method: &str, path: &str, token: Option<&str>, body: &[u8]) -> Vec<u8> {
        let auth = token.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
        let mut raw = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth}Content-Length: {}\r\n\r\n", body.len()).into_bytes();
        raw.extend_from_slice(body);
        raw
    }

    fn parse_reply(raw: &[u8]) -> Option<(u16, Value)> {
        let text = std::str::from_utf8(raw).ok()?;
        let (head, body) = text.split_once("\r\n\r\n")?;
        assert!(head.split("\r\n").any(|l| l == "Connection: close"), "{head}");
        let code = head.split(' ').nth(1)?.parse().ok()?;
        Some((code, serde_json::from_str(body).ok()?))
    }

    /// Reads to the server's close; the status and JSON body of the reply,
    /// or `None` if it closed without one. A reset after the reply still
    /// leaves the reply.
    fn reply_of(r: &mut impl Read) -> Option<(u16, Value)> {
        let mut raw = Vec::new();
        let _ = r.read_to_end(&mut raw);
        parse_reply(&raw)
    }

    #[test]
    fn a_request_over_tls_reaches_the_worker_and_its_reply_the_client() {
        let shared = counting_shared();
        let (c, s) = pair();
        let (conn, jobs) = spawn_connection(&shared, s);
        let mut tls = connect_tls(c, identity().fingerprint).expect("handshake");
        let path = format!("/v1/agreements/{}/candidate", "ab".repeat(32));
        tls.write_all(&request("POST", &path, Some(TOKEN), b"{\"x\":1}")).unwrap();
        let job = jobs.recv_timeout(Duration::from_secs(10)).expect("a request for the observer's thread");
        assert_eq!((job.method.as_str(), job.target.as_str(), job.body.as_slice()), ("POST", path.as_str(), &b"{\"x\":1}"[..]));
        job.reply.send((200, json!({"status": "ok"}))).unwrap();
        // The reply, then close_notify: the client sees a clean end.
        let mut raw = Vec::new();
        tls.read_to_end(&mut raw).expect("the reply ends with close_notify");
        assert_eq!(parse_reply(&raw), Some((200, json!({"status": "ok"}))));
        drop(tls);
        conn.join().expect("connection thread");
        assert!(job.done.recv().is_err(), "`done` disconnects once the connection is closed");
        assert!(shared.unserved().refused.is_empty());
    }

    /// A health over a socketpair: its reply, and whether it reached the
    /// observer's thread (here: the test, which then answers `fresh`).
    fn health_over_pair(shared: &Arc<Shared>, fresh: Value) -> ((u16, Value), bool) {
        let (c, s) = pair();
        let (conn, jobs) = spawn_connection(shared, s);
        let mut tls = connect_tls(c, identity().fingerprint).expect("handshake");
        tls.write_all(&request("GET", "/v1/health", Some(TOKEN), b"")).unwrap();
        let queued = match jobs.recv_timeout(Duration::from_millis(500)) {
            Ok(job) => {
                job.reply.send((200, fresh)).unwrap();
                true
            }
            Err(_) => false,
        };
        let reply = reply_of(&mut tls).expect("a reply");
        drop(tls);
        conn.join().expect("connection thread");
        (reply, queued)
    }

    #[test]
    fn health_waits_out_a_recheck_but_not_a_request() {
        let shared = counting_shared();
        let fresh = json!({"status": "ok", "observer_id": "observer-1", "as_of": "2"});
        shared.store_health(json!({"status": "retryable", "reason": "DaemonUnreachable"}));
        // The idle tick runs: the health is queued and its fresh answer returned.
        shared.set_busy(Some((RECHECK.into(), 1)));
        assert_eq!(health_over_pair(&shared, fresh.clone()), ((200, fresh.clone()), true));
        // A request runs: the last health at once, with what is running.
        shared.set_busy(Some(("POST /v1/agreements/66b1bdb1…/attest".into(), 1)));
        let ((code, cached), queued) = health_over_pair(&shared, fresh.clone());
        assert!(!queued, "a health reached the observer's thread while it was busy");
        assert_eq!((code, cached["reason"].as_str()), (200, Some("DaemonUnreachable")));
        assert_eq!(cached["busy"], json!({"request": "POST /v1/agreements/66b1bdb1…/attest", "since": "1"}));
    }

    /// K2 (0.2.1): a health queued while one was computed gets that one;
    /// the observer's thread does not compute it again.
    #[test]
    fn a_queued_health_gets_a_fresh_one_without_computing_again() {
        use crate::service_tests::{probed_observer, Probe};
        let probe = Arc::new(Probe::default());
        probe.info_ms.store(300, std::sync::atomic::Ordering::SeqCst);
        let mut obs = probed_observer(Arc::clone(&probe), 60);
        let mut shared = test_shared();
        shared.health_fresh = Duration::from_secs(60);
        let (j, replies, _done) = job("GET", "/v1/health", b"");
        let t = Instant::now();
        assert!(!handle(&mut obs, &shared, j));
        let (_, first) = replies.recv().expect("a reply");
        assert!(t.elapsed() >= Duration::from_millis(300), "computed: {:?}", t.elapsed());
        let (j, replies, _done) = job("GET", "/v1/health", b"");
        let t = Instant::now();
        assert!(!handle(&mut obs, &shared, j));
        let (code, again) = replies.recv().expect("a reply");
        assert!(t.elapsed() < Duration::from_millis(250), "computed again: {:?}", t.elapsed());
        assert_eq!((code, again), (200, first));
    }

    /// K2 (0.2.1): a health younger than `health_fresh` is answered from
    /// the cache at once, without the observer's thread; an older one is
    /// computed as before. The freshness is the recheck tick, at most 60 s.
    #[test]
    fn a_fresh_health_is_answered_without_the_observers_thread() {
        let mut s = test_shared();
        s.health_fresh = Duration::from_millis(600);
        s.unserved().throttle.last = Some(Instant::now());
        let shared = Arc::new(s);
        let fresh = json!({"status": "ok", "observer_id": "observer-1", "as_of": "9"});
        // Nothing computed yet: queued.
        assert!(health_over_pair(&shared, fresh.clone()).1, "the first health is computed");
        let kept = shared.store_health(json!({"status": "ok", "observer_id": "observer-1"}));
        let ((code, cached), queued) = health_over_pair(&shared, fresh.clone());
        assert!(!queued, "a fresh health reached the observer's thread");
        assert_eq!((code, cached), (200, kept));
        // Older than health_fresh: computed again.
        std::thread::sleep(Duration::from_millis(700));
        assert_eq!(health_over_pair(&shared, fresh.clone()), ((200, fresh), true));
        assert_eq!(health_fresh(30), Duration::from_secs(30));
        assert_eq!(health_fresh(600), Duration::from_secs(60));
        assert!(!counting_shared().health_is_fresh(), "zero by default: never fresh");
    }

    #[test]
    fn a_client_pinned_to_another_certificate_sends_nothing() {
        let shared = counting_shared();
        let (c, s) = pair();
        let (conn, jobs) = spawn_connection(&shared, s);
        let err = connect_tls(c, new_identity().fingerprint).err().expect("another certificate is refused");
        assert!(err.to_string().contains("pinned fingerprint"), "{err}");
        conn.join().expect("connection thread");
        assert!(jobs.try_recv().is_err(), "a request reached the observer's thread");
        assert_eq!(shared.unserved().no_handshake, 1);
    }

    #[test]
    fn plain_http_gets_nothing_usable() {
        let shared = counting_shared();
        let (mut c, s) = pair();
        let (conn, jobs) = spawn_connection(&shared, s);
        let t = Instant::now();
        c.write_all(&request("POST", "/v1/shutdown", Some(TOKEN), b"")).unwrap();
        let mut got = Vec::new();
        let _ = c.read_to_end(&mut got);
        assert!(t.elapsed() < Duration::from_secs(2), "closed at once, not at the deadline: {:?}", t.elapsed());
        // At most a TLS alert record, never an HTTP reply.
        assert!(got.is_empty() || got[0] == 0x15, "{got:?}");
        assert!(!got.windows(5).any(|w| w == b"HTTP/"), "{got:?}");
        conn.join().expect("connection thread");
        assert!(jobs.try_recv().is_err(), "a request reached the observer's thread");
        assert_eq!(shared.unserved().no_handshake, 1);
    }

    #[test]
    fn bytes_that_are_not_tls_after_the_handshake_end_the_connection_at_once() {
        let shared = counting_shared();
        let (c, s) = pair();
        let (conn, jobs) = spawn_connection(&shared, s);
        let mut tls = connect_tls(c, identity().fingerprint).expect("handshake");
        let t = Instant::now();
        tls.sock.write_all(&request("GET", "/v1/health", Some(TOKEN), b"")).unwrap();
        let _ = tls.sock.read_to_end(&mut Vec::new());
        assert!(t.elapsed() < Duration::from_secs(2), "closed at once, not at the deadline: {:?}", t.elapsed());
        conn.join().expect("connection thread");
        assert!(jobs.try_recv().is_err(), "a request reached the observer's thread");
        assert!(shared.unserved().refused.is_empty());
    }

    #[test]
    fn nothing_after_the_head_record_is_read_before_the_token_check() {
        let shared = counting_shared();
        let (c, s) = pair();
        let (server_read, client_sent) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let server_end = Counted { sock: s, read: Arc::clone(&server_read), written: Arc::default() };
        let (conn, jobs) = spawn_connection(&shared, server_end);
        let client_end = Counted { sock: c, read: Arc::default(), written: Arc::clone(&client_sent) };
        let mut tls = connect_tls(client_end, identity().fingerprint).expect("handshake");
        // Without the token: the head in one record and a body in two more,
        // sent in one write, so that all of it waits when the server reads.
        let mut wire = Vec::new();
        tls.conn.writer().write_all(b"POST /v1/agreements HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2000\r\n\r\n").unwrap();
        tls.conn.write_tls(&mut wire).unwrap();
        let through_head = client_sent.load(Ordering::SeqCst) + wire.len();
        for _ in 0..2 {
            tls.conn.writer().write_all(&[b' '; 1000]).unwrap();
        }
        while tls.conn.wants_write() {
            tls.conn.write_tls(&mut wire).unwrap();
        }
        tls.sock.write_all(&wire).unwrap();
        assert_eq!(reply_of(&mut tls).map(|r| r.0), Some(401));
        drop(tls);
        conn.join().expect("connection thread");
        // Up to the end of the head's record, and the one byte by which
        // `linger` sees that the client did not close behind it.
        assert_eq!(server_read.load(Ordering::SeqCst), through_head + 1);
        assert!(jobs.try_recv().is_err());
        assert_eq!(shared.unserved().refused.get(&401), Some(&1));
    }

    // ----- the log, in a child process (its stderr is the test's) -------------------

    /// Runs the ignored test `name` of this test binary in a child process
    /// with `stderr`.
    fn run_child(name: &str, stderr: Stdio) -> Output {
        let exe = std::env::current_exe().expect("test binary");
        Command::new(exe)
            .args(["--exact", name, "--ignored", "--nocapture", "--test-threads", "1"])
            .stderr(stderr)
            .output()
            .expect("child test")
    }

    const REFUSALS: usize = 50;

    #[test]
    #[ignore = "run in a child process by refusals_are_counted_not_logged_one_by_one"]
    fn child_refusal_flood() {
        let shared = Arc::new(test_shared());
        let raw = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(8100));
        for _ in 0..REFUSALS {
            let (c, s) = pair();
            let (conn, _jobs) = spawn_connection(&shared, s);
            let mut tls = connect_tls(c, identity().fingerprint).expect("handshake");
            tls.write_all(raw.as_bytes()).unwrap();
            assert_eq!(reply_of(&mut tls).map(|r| r.0), Some(401));
            drop(tls);
            conn.join().expect("connection thread");
        }
        // The first was reported at once; the rest wait for the next report.
        assert_eq!(shared.unserved().refused.get(&401).copied(), Some(REFUSALS as u64 - 1));
    }

    #[test]
    fn refusals_are_counted_not_logged_one_by_one() {
        let out = run_child("http::tests::child_refusal_flood", Stdio::piped());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success() && stdout.contains("1 passed"), "{stdout}");
        // One line for REFUSALS requests with 8 KiB targets, and nothing of them in it.
        let log = String::from_utf8_lossy(&out.stderr);
        assert_eq!(log.lines().collect::<Vec<_>>(), ["[observer-1] API: since the last report, requests refused: 1 (401: 1)"], "{log}");
    }

    #[test]
    #[ignore = "run in a child process by log_writes_survive_a_broken_stderr"]
    fn child_logs_to_stderr() {
        // The worker's lines, the accept thread's and a connection thread's report.
        log_reply("observer-1", 0, &request_line("GET", "/v1/health"), 200, &json!({"status": "ok"}), Duration::ZERO);
        log_line(format_args!("[observer-1] POST /v1/shutdown -> shutting down"));
        Throttle::default().log("observer-1", format_args!("accept failed: test"));
        let shared = test_shared();
        shared.unserved().no_handshake += 1;
        shared.report_unserved();
    }

    #[test]
    fn log_writes_survive_a_broken_stderr() {
        // A pipe nobody reads: every write to it fails (EPIPE), as writes to a
        // full disk do (ENOSPC).
        let (reader, writer) = io::pipe().expect("pipe");
        drop(reader);
        let out = run_child("http::tests::child_logs_to_stderr", writer.into());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success() && stdout.contains("1 passed"), "{stdout}");
    }

    /// A job as a connection hands it over, and what the connection keeps:
    /// the reply's receiver and `done`'s sender.
    fn job(method: &str, target: &str, body: &[u8]) -> (Job, mpsc::Receiver<(u16, Value)>, mpsc::Sender<()>) {
        let (reply, replies) = mpsc::channel();
        let (done_tx, done) = mpsc::channel();
        let job = Job { method: method.into(), target: target.into(), body: body.to_vec(), reply, done, queued: Instant::now() };
        (job, replies, done_tx)
    }

    #[test]
    #[ignore = "run in a child process by the_observers_thread_skips_abandoned_jobs_and_logs_times"]
    fn child_handles_jobs() {
        use crate::service_tests::{probed_attests, probed_observer, Probe};
        let probe = Arc::new(Probe::default());
        let mut obs = probed_observer(Arc::clone(&probe), 60);
        let shared = test_shared();
        let [(a, a_body), (b, b_body)] = probed_attests();
        // A health: computed, kept, not busy.
        let (j, replies, _done) = job("GET", "/v1/health", b"");
        assert!(!handle(&mut obs, &shared, j));
        let (code, health) = replies.recv().expect("a reply");
        assert_eq!((code, health["status"].as_str()), (200, Some("ok")));
        assert_eq!(shared.cached_health(), health);
        // An attest whose client left (its connection dropped `done`): no work.
        let (j, replies, done) = job("POST", &format!("/v1/agreements/{b}/attest"), &b_body);
        drop(done);
        assert!(!handle(&mut obs, &shared, j));
        assert!(replies.recv().is_err(), "a skipped job sends no reply");
        assert!(probe.synced_agreements().is_empty(), "{:?}", probe.synced_agreements());
        // An attest whose client waits: it runs.
        let (j, replies, _done) = job("POST", &format!("/v1/agreements/{a}/attest"), &a_body);
        assert!(!handle(&mut obs, &shared, j));
        assert_eq!(replies.recv().expect("a reply").1["status"], "signed");
        assert_eq!(probe.synced_agreements(), ["11111111"]);
        assert!(locked(&shared.busy).is_none());
        // A shutdown runs even when its caller stopped waiting.
        let (j, _replies, done) = job("POST", "/v1/shutdown", b"");
        drop(done);
        assert!(handle(&mut obs, &shared, j));
    }

    /// One line as `work_line` writes it: the observer, a UTC time, the
    /// work and its outcome, and a duration in seconds with one decimal.
    fn parse_work_line(line: &str) -> Option<(&str, &str)> {
        let rest = line.strip_prefix("[observer-1] ")?;
        let (time, rest) = rest.split_at_checked(20)?;
        let t = time.as_bytes();
        let shape = t.iter().enumerate().all(|(i, &c)| match i {
            4 | 7 => c == b'-',
            10 => c == b'T',
            13 | 16 => c == b':',
            19 => c == b'Z',
            _ => c.is_ascii_digit(),
        });
        let (work, took) = rest.strip_prefix(' ')?.rsplit_once(" (")?;
        let secs = took.strip_suffix(" s)")?;
        let (whole, tenth) = secs.split_once('.')?;
        let number = !whole.is_empty() && whole.bytes().all(|c| c.is_ascii_digit()) && tenth.len() == 1;
        (shape && number).then(|| work.split_once(" -> ")).flatten()
    }

    #[test]
    fn the_observers_thread_skips_abandoned_jobs_and_logs_times() {
        let out = run_child("http::tests::child_handles_jobs", Stdio::piped());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success() && stdout.contains("1 passed"), "{stdout}{}", String::from_utf8_lossy(&out.stderr));
        let log = String::from_utf8_lossy(&out.stderr);
        let lines: Vec<(&str, &str)> = log.lines().map(|l| parse_work_line(l).unwrap_or_else(|| panic!("{l:?}"))).collect();
        assert_eq!(lines.len(), 4, "{log}");
        assert_eq!(lines[0], ("GET /v1/health", "200 ok"));
        assert_eq!(lines[1].0, "POST /v1/agreements/22222222…/attest");
        assert!(lines[1].1.starts_with("not run: its client left after "), "{log}");
        assert_eq!(lines[2], ("POST /v1/agreements/11111111…/attest", "200 signed"));
        assert_eq!(lines[3], ("POST /v1/shutdown", "shutting down"));
    }

    // ----- the whole server, over real sockets ---------------------------------------

    /// The ports the socket tests may listen on: 127.0.0.1:47900-47999, or
    /// FIRST-LAST from `XMR_TEST_PORTS` when other processes use part of it.
    fn test_ports() -> RangeInclusive<u16> {
        let Ok(range) = std::env::var("XMR_TEST_PORTS") else {
            return 47900..=47999;
        };
        let parsed = range.split_once('-').and_then(|(a, b)| Some(a.parse().ok()?..=b.parse().ok()?));
        parsed.unwrap_or_else(|| panic!("XMR_TEST_PORTS={range:?}: expected FIRST-LAST"))
    }

    struct Server {
        port: u16,
        handle: thread::JoinHandle<Result<(), String>>,
    }

    /// `serve_on` with the observer `build` makes (on its serving thread: it
    /// is not `Send`) on the first free test port, accepting with `accept`.
    /// The port is bound here, so no client can reach another test's server.
    fn start_full<A, F, C, W>(accept: A, build: F) -> Server
    where
        A: FnMut(&TcpListener) -> io::Result<TcpStream> + Send + 'static,
        F: FnOnce() -> Observer<C, W> + Send + 'static,
        C: Chain + 'static,
        W: Wallets + 'static,
    {
        for port in test_ports() {
            let Ok(listener) = TcpListener::bind((Ipv4Addr::LOCALHOST, port)) else {
                continue;
            };
            let tls = Arc::clone(&identity().server);
            let handle = thread::spawn(move || serve_on(&mut build(), listener, TOKEN, tls, accept));
            return Server { port, handle };
        }
        panic!("no free port in {:?}", test_ports());
    }

    /// `serve_on` with a scripted observer.
    fn start_with<A>(accept: A) -> Server
    where
        A: FnMut(&TcpListener) -> io::Result<TcpStream> + Send + 'static,
    {
        start_full(accept, crate::service_tests::scripted_observer)
    }

    fn start() -> Server {
        start_with(|l: &TcpListener| l.accept().map(|(stream, _)| stream))
    }

    fn tcp(port: u16) -> TcpStream {
        let s = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
        s
    }

    fn exchange(port: u16, raw: &[u8]) -> (u16, Value) {
        let mut tls = connect_tls(tcp(port), identity().fingerprint).expect("TLS handshake");
        tls.write_all(raw).expect("send");
        reply_of(&mut tls).expect("a reply")
    }

    fn health(port: u16) -> (u16, Value) {
        exchange(port, &request("GET", "/v1/health", Some(TOKEN), b""))
    }

    fn shut_down(server: Server) {
        let (code, value) = exchange(server.port, &request("POST", "/v1/shutdown", Some(TOKEN), b""));
        assert_eq!((code, value), (200, json!({"status": "ok", "detail": "shutting down"})));
        assert_eq!(server.handle.join().expect("serve did not panic"), Ok(()));
    }

    /// Whether the server still holds `s` open: nothing to read, no end and
    /// no reset.
    fn still_open(s: &TcpStream) -> bool {
        if s.set_nonblocking(true).is_err() {
            return false;
        }
        let open = matches!(s.peek(&mut [0u8; 1]), Err(e) if e.kind() == io::ErrorKind::WouldBlock);
        let _ = s.set_nonblocking(false);
        open
    }

    #[test]
    #[ignore = "binds a port of 127.0.0.1:47900-47999 (or XMR_TEST_PORTS; sandboxes may forbid it); run with --ignored"]
    fn health_over_tls() {
        let server = start();
        let port = server.port;
        let (code, value) = health(port);
        assert_eq!((code, value["status"].as_str(), value["observer_id"].as_str()), (200, Some("ok"), Some("observer-1")));
        let (code, value) = exchange(port, &request("GET", "/v1/nope", Some(TOKEN), b""));
        assert_eq!((code, value["reason"].as_str()), (404, Some("NoSuchRoute")));
        // A request that trickles in byte by byte, a TLS record each, within
        // the deadline.
        let mut tls = connect_tls(tcp(port), identity().fingerprint).unwrap();
        tls.sock.set_nodelay(true).unwrap();
        for b in request("POST", "/v1/agreements", Some(TOKEN), b"{}") {
            tls.write_all(&[b]).unwrap();
            thread::sleep(Duration::from_millis(2));
        }
        let (code, value) = reply_of(&mut tls).expect("a reply");
        assert_eq!((code, value["reason"].as_str()), (400, Some("BadJson")));
        assert_ne!(value["detail"], "could not read the body");
        shut_down(server);
        // The port closes with `serve`.
        let deadline = Instant::now() + Duration::from_secs(5);
        while TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_ok() {
            assert!(Instant::now() < deadline, "port {port} still accepts after shutdown");
            thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    #[ignore = "binds a port of 127.0.0.1:47900-47999 (or XMR_TEST_PORTS; sandboxes may forbid it); run with --ignored"]
    fn huge_content_length_without_token_is_refused() {
        let server = start();
        let port = server.port;
        for auth in ["", "Authorization: Bearer wrong\r\n"] {
            let raw = format!("POST /v1/agreements HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth}Content-Length: 18446744073709551615\r\n\r\n");
            let (code, value) = exchange(port, raw.as_bytes());
            assert_eq!((code, value), (401, json!({"status": "rejected", "reason": "Unauthorized"})));
        }
        assert_eq!(health(port).0, 200);
        shut_down(server);
    }

    #[test]
    #[ignore = "binds a port of 127.0.0.1:47900-47999 (or XMR_TEST_PORTS; sandboxes may forbid it); run with --ignored"]
    fn stalled_body_does_not_delay_other_requests() {
        let server = start();
        let port = server.port;
        // Without a token: refused at once; the body is never waited for.
        let mut stalled = connect_tls(tcp(port), identity().fingerprint).unwrap();
        stalled.write_all(b"POST /v1/agreements HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2000\r\n\r\n{\"agreement\"").unwrap();
        let t = Instant::now();
        assert_eq!(reply_of(&mut stalled).map(|r| r.0), Some(401));
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        // With a token: its own thread waits for the body, and the observer
        // answers others meanwhile.
        let mut slow = connect_tls(tcp(port), identity().fingerprint).unwrap();
        let raw = format!("POST /v1/agreements HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {TOKEN}\r\nContent-Length: 2000\r\n\r\n{{");
        slow.write_all(raw.as_bytes()).unwrap();
        thread::sleep(Duration::from_millis(200));
        let t = Instant::now();
        assert_eq!(health(port).0, 200);
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        let t = Instant::now();
        assert_eq!(reply_of(&mut slow).map(|r| r.0), Some(408));
        assert!(t.elapsed() < READ_DEADLINE, "{:?}", t.elapsed());
        shut_down(server);
    }

    #[test]
    #[ignore = "binds a port of 127.0.0.1:47900-47999 (or XMR_TEST_PORTS; sandboxes may forbid it); run with --ignored"]
    fn idle_connections_beyond_the_cap_are_closed_at_once() {
        let server = start();
        let port = server.port;
        // Connections that never start a TLS handshake.
        let idle: Vec<TcpStream> = (0..100).map(|_| TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect")).collect();
        thread::sleep(Duration::from_millis(500));
        // Exactly MAX_CONNECTIONS are held, each until its deadline; the
        // server closed every one beyond them at once.
        let open: Vec<bool> = idle.iter().map(still_open).collect();
        assert_eq!(open.iter().filter(|&&o| o).count(), MAX_CONNECTIONS, "{open:?}");
        assert!(open[..MAX_CONNECTIONS].iter().all(|&o| o), "{open:?}");
        // After the deadline they are closed too, and requests are served again.
        let t = Instant::now();
        let (code, _) = loop {
            if let Ok(mut tls) = connect_tls(tcp(port), identity().fingerprint) {
                if tls.write_all(&request("GET", "/v1/health", Some(TOKEN), b"")).is_ok() {
                    if let Some(reply) = reply_of(&mut tls) {
                        break reply;
                    }
                }
            }
            assert!(t.elapsed() < READ_DEADLINE + Duration::from_secs(10), "no reply after the idle connections expired");
            thread::sleep(Duration::from_millis(100));
        };
        assert_eq!(code, 200);
        let deadline = Instant::now() + Duration::from_secs(2);
        while idle.iter().any(still_open) {
            assert!(Instant::now() < deadline, "an idle connection outlived its deadline");
            thread::sleep(Duration::from_millis(50));
        }
        shut_down(server);
    }

    #[test]
    #[ignore = "binds a port of 127.0.0.1:47900-47999 (or XMR_TEST_PORTS; sandboxes may forbid it); run with --ignored"]
    fn accept_errors_do_not_stop_accepting() {
        // EMFILE three times before the first connection, ECONNABORTED
        // between two.
        let mut calls = 0;
        let server = start_with(move |l: &TcpListener| {
            calls += 1;
            match calls {
                1..=3 => Err(io::Error::from_raw_os_error(24)),
                5 => Err(io::ErrorKind::ConnectionAborted.into()),
                _ => l.accept().map(|(stream, _)| stream),
            }
        });
        assert_eq!(health(server.port).0, 200);
        assert_eq!(health(server.port).0, 200);
        shut_down(server);
    }

    #[test]
    #[ignore = "binds a port of 127.0.0.1:47900-47999 (or XMR_TEST_PORTS; sandboxes may forbid it); run with --ignored"]
    fn oversized_body_is_refused_unread() {
        let server = start();
        let port = server.port;
        // No body follows: the 413 must not wait for one.
        let raw = format!(
            "POST /v1/agreements HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {TOKEN}\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY + 1
        );
        let t = Instant::now();
        let (code, value) = exchange(port, raw.as_bytes());
        assert_eq!((code, value), (413, json!({"status": "rejected", "reason": "BodyTooLarge"})));
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        // A body of exactly MAX_BODY bytes is read and reaches the observer,
        // whose JSON rules refuse it.
        let mut body = vec![b' '; MAX_BODY];
        body[0] = b'{';
        body[MAX_BODY - 1] = b'}';
        let (code, value) = exchange(port, &request("POST", "/v1/agreements", Some(TOKEN), &body));
        assert_eq!((code, value["reason"].as_str()), (400, Some("BadJson")));
        assert_ne!(value["detail"], "could not read the body");
        shut_down(server);
    }

    #[test]
    #[ignore = "binds a port of 127.0.0.1:47900-47999 (or XMR_TEST_PORTS; sandboxes may forbid it); run with --ignored"]
    fn refusals_reach_clients_that_sent_a_body() {
        let server = start();
        // As ureq does: send the head, then the body (records of their own),
        // set a socket option, then read. Closing over the unread body's
        // records would reset the connection, and macOS refuses options on a
        // reset socket.
        for (token, length, code) in [("wrong", 100, 401), (TOKEN, MAX_BODY + 1, 413)] {
            let mut tls = connect_tls(tcp(server.port), identity().fingerprint).unwrap();
            let raw = request("POST", "/v1/agreements", Some(token), &vec![b' '; length]);
            let (head, body) = raw.split_at(raw.len() - length);
            tls.write_all(head).unwrap();
            tls.write_all(body).unwrap();
            thread::sleep(Duration::from_millis(200));
            tls.sock.set_read_timeout(Some(Duration::from_secs(10))).expect("the connection was not reset");
            assert_eq!(reply_of(&mut tls).map(|r| r.0), Some(code));
        }
        shut_down(server);
    }

    #[test]
    #[ignore = "binds a port of 127.0.0.1:47900-47999 (or XMR_TEST_PORTS; sandboxes may forbid it); run with --ignored"]
    fn ureq_gets_every_reply() {
        let server = start();
        let base = format!("https://127.0.0.1:{}", server.port);
        let agent = |pin| {
            ureq::AgentBuilder::new().tls_config(xmr_monero::tls::pinned_config(pin).unwrap()).timeout(Duration::from_secs(30)).build()
        };
        let call = |agent: &ureq::Agent, method: &str, url: &str, token: &str, body: &[u8]| -> Result<(u16, Value), String> {
            let req = agent.request(method, url).set("Authorization", &format!("Bearer {token}"));
            let resp = match if method == "GET" { req.call() } else { req.send_bytes(body) } {
                Ok(r) | Err(ureq::Error::Status(_, r)) => r,
                Err(e) => return Err(e.to_string()),
            };
            let code = resp.status();
            let text = resp.into_string().map_err(|e| e.to_string())?;
            Ok((code, serde_json::from_str(&text).map_err(|e| e.to_string())?))
        };
        let pinned = agent(identity().fingerprint);
        let agreements = format!("{base}/v1/agreements");
        assert_eq!(call(&pinned, "GET", &format!("{base}/v1/health"), TOKEN, b"").map(|r| r.0), Ok(200));
        // Refusals with the body unread still reach ureq.
        assert_eq!(call(&pinned, "POST", &agreements, "wrong", &[b' '; 100]).map(|r| r.0), Ok(401));
        assert_eq!(call(&pinned, "POST", &agreements, TOKEN, &vec![b' '; MAX_BODY + 1]).map(|r| r.0), Ok(413));
        assert_eq!(call(&pinned, "POST", &agreements, TOKEN, b"{}").map(|r| r.1["reason"].clone()), Ok(json!("BadJson")));
        // Pinned to another certificate, or over plain HTTP: no reply, and
        // the shutdown never reaches the observer's thread.
        let other = call(&agent(new_identity().fingerprint), "POST", &format!("{base}/v1/shutdown"), TOKEN, b"");
        assert!(other.as_ref().is_err_and(|e| e.contains("pinned fingerprint")), "{other:?}");
        let plain_url = format!("http://127.0.0.1:{}/v1/shutdown", server.port);
        let plain = call(&ureq::AgentBuilder::new().timeout(Duration::from_secs(30)).build(), "POST", &plain_url, TOKEN, b"");
        assert!(plain.is_err(), "{plain:?}");
        assert_eq!(health(server.port).0, 200);
        shut_down(server);
    }

    // ----- busy, the health cache and clients that leave (design 3.4 D13) -------------

    use crate::service_tests::{probed_attests, probed_observer, Probe};

    /// A server whose observer `probe` counts and slows (`probed_observer`).
    fn start_probed(probe: &Arc<Probe>, recheck_seconds: u64) -> Server {
        let probe = Arc::clone(probe);
        start_full(|l: &TcpListener| l.accept().map(|(stream, _)| stream), move || probed_observer(probe, recheck_seconds))
    }

    fn attest_request(id: &str, body: &[u8]) -> Vec<u8> {
        request("POST", &format!("/v1/agreements/{id}/attest"), Some(TOKEN), body)
    }

    /// An exchange on a thread of its own.
    fn exchange_later(port: u16, raw: Vec<u8>) -> thread::JoinHandle<(u16, Value)> {
        thread::spawn(move || exchange(port, &raw))
    }

    /// A health, and how long it took.
    fn timed_health(port: u16) -> (Value, Duration) {
        let t = Instant::now();
        let (code, value) = health(port);
        assert_eq!(code, 200);
        (value, t.elapsed())
    }

    fn busy_with(value: &Value) -> Option<&str> {
        value.get("busy")?.get("request")?.as_str()
    }

    #[test]
    #[ignore = "binds a port of 127.0.0.1:47900-47999 (or XMR_TEST_PORTS; sandboxes may forbid it); run with --ignored"]
    fn health_while_busy_is_answered_from_the_cache_at_once() {
        let probe = Arc::new(Probe::default());
        probe.sync_ms.store(3000, Ordering::SeqCst);
        let server = start_probed(&probe, 3600);
        let port = server.port;
        let [(a, a_body), (b, b_body)] = probed_attests();
        // Busy before any health was computed: "starting".
        let slow = exchange_later(port, attest_request(&a, &a_body));
        thread::sleep(Duration::from_millis(300));
        let (value, took) = timed_health(port);
        assert!(took < Duration::from_secs(1), "{took:?}");
        assert_eq!((value["status"].as_str(), &value["as_of"]), (Some("starting"), &Value::Null), "{value}");
        assert_eq!(busy_with(&value), Some("POST /v1/agreements/11111111…/attest"));
        let since: u64 = value["busy"]["since"].as_str().and_then(|t| t.parse().ok()).expect("since");
        assert!(since.abs_diff(unix_now()) <= 2);
        assert_eq!(slow.join().unwrap().1["status"], "signed");
        // Idle: computed now, with its time, and not busy.
        let (fresh, _) = timed_health(port);
        assert_eq!(fresh["status"], "ok");
        assert!(busy_with(&fresh).is_none() && fresh["as_of"].is_string(), "{fresh}");
        // Busy again: that health, with what the observer is doing.
        let slow = exchange_later(port, attest_request(&b, &b_body));
        thread::sleep(Duration::from_millis(300));
        let (cached, took) = timed_health(port);
        assert!(took < Duration::from_secs(1), "{took:?}");
        assert_eq!(busy_with(&cached), Some("POST /v1/agreements/22222222…/attest"));
        assert_eq!((&cached["as_of"], &cached["observer_id"], &cached["status"]), (&fresh["as_of"], &fresh["observer_id"], &fresh["status"]));
        // A second request meanwhile waits its turn; nothing ran at once.
        let queued = exchange_later(port, attest_request(&a, &a_body));
        assert_eq!(slow.join().unwrap().1["reason"], "NotPaidToAgreement");
        assert_eq!(queued.join().unwrap().1["status"], "signed");
        assert_eq!(probe.overlaps.load(Ordering::SeqCst), 0);
        assert_eq!(probe.synced_agreements(), ["11111111", "22222222"], "the signed agreement is answered from its record");
        shut_down(server);
    }

    #[test]
    #[ignore = "binds a port of 127.0.0.1:47900-47999 (or XMR_TEST_PORTS; sandboxes may forbid it); run with --ignored"]
    fn a_health_computation_is_never_shown_as_busy() {
        let probe = Arc::new(Probe::default());
        // A health reads the daemon's info twice: 3 s on this slow node.
        probe.info_ms.store(1500, Ordering::SeqCst);
        let server = start_probed(&probe, 3600);
        let port = server.port;
        let first = thread::spawn(move || timed_health(port));
        thread::sleep(Duration::from_millis(300));
        // Not busy: queued behind the first, and answered with the first
        // one's result as soon as it is computed (K2 of 0.2.1: not computed
        // again), within the 5 s (dev) a health is waited for.
        let (second, took) = timed_health(port);
        let (first, _) = first.join().unwrap();
        assert_eq!(first["status"], "ok");
        assert!(busy_with(&second).is_none(), "{second}");
        assert!(took >= Duration::from_millis(2400) && took < Duration::from_millis(5500), "{took:?}");
        assert_eq!((&second["status"], &second["as_of"]), (&first["status"], &first["as_of"]));
        probe.info_ms.store(0, Ordering::SeqCst);
        shut_down(server);
    }

    #[test]
    #[ignore = "binds a port of 127.0.0.1:47900-47999 (or XMR_TEST_PORTS; sandboxes may forbid it); run with --ignored"]
    fn a_queued_request_whose_client_left_is_not_run() {
        let probe = Arc::new(Probe::default());
        probe.sync_ms.store(3000, Ordering::SeqCst);
        let server = start_probed(&probe, 3600);
        let port = server.port;
        let [(a, a_body), (b, b_body)] = probed_attests();
        let slow = exchange_later(port, attest_request(&a, &a_body));
        thread::sleep(Duration::from_millis(300));
        // Sent while the observer is busy, then the client goes.
        let mut gone = connect_tls(tcp(port), identity().fingerprint).unwrap();
        gone.write_all(&attest_request(&b, &b_body)).unwrap();
        thread::sleep(Duration::from_millis(100));
        drop(gone);
        assert_eq!(slow.join().unwrap().1["status"], "signed");
        // The same request from a client that waits does run.
        probe.sync_ms.store(0, Ordering::SeqCst);
        assert_eq!(exchange(port, &attest_request(&b, &b_body)).1["reason"], "NotPaidToAgreement");
        assert_eq!(probe.synced_agreements(), ["11111111", "22222222"], "the abandoned attest did wallet work");
        shut_down(server);
    }

    #[test]
    #[ignore = "binds a port of 127.0.0.1:47900-47999 (or XMR_TEST_PORTS; sandboxes may forbid it); run with --ignored"]
    fn the_idle_tick_refreshes_the_cached_health() {
        let probe = Arc::new(Probe::default());
        let server = start_probed(&probe, 1);
        let port = server.port;
        let [(a, a_body), _] = probed_attests();
        // No health is asked for; the tick computes one.
        thread::sleep(Duration::from_millis(1500));
        probe.sync_ms.store(2000, Ordering::SeqCst);
        let slow = exchange_later(port, attest_request(&a, &a_body));
        thread::sleep(Duration::from_millis(300));
        let (cached, took) = timed_health(port);
        assert!(took < Duration::from_secs(1), "{took:?}");
        assert_eq!((cached["status"].as_str(), busy_with(&cached)), (Some("ok"), Some("POST /v1/agreements/11111111…/attest")), "{cached}");
        assert!(cached["as_of"].is_string(), "{cached}");
        assert_eq!(slow.join().unwrap().1["status"], "signed");
        shut_down(server);
    }

    #[test]
    #[ignore = "binds a port of 127.0.0.1:47900-47999 (or XMR_TEST_PORTS; sandboxes may forbid it); run with --ignored"]
    fn a_new_candidate_is_prescanned_at_the_next_idle_moment() {
        let probe = Arc::new(Probe::default());
        let server = start_probed(&probe, 3600);
        let port = server.port;
        let [_, (b, _)] = probed_attests();
        probe.sync_ms.store(2000, Ordering::SeqCst);
        let body = json!({"txid": "7a".repeat(32), "output_index": "1"}).to_string();
        let (code, value) = exchange(port, &request("POST", &format!("/v1/agreements/{b}/candidate"), Some(TOKEN), body.as_bytes()));
        assert_eq!((code, value["status"].as_str()), (200, Some("ok")));
        thread::sleep(Duration::from_millis(300));
        let (during, took) = timed_health(port);
        assert!(took < Duration::from_secs(1), "{took:?}");
        assert_eq!(busy_with(&during), Some("prescan 22222222"), "{during}");
        thread::sleep(Duration::from_millis(2000));
        assert_eq!(probe.synced_agreements(), ["22222222"]);
        // Its first long scan done, the agreement waits for the next tick (an hour here).
        let (after, _) = timed_health(port);
        assert!(busy_with(&after).is_none(), "{after}");
        assert_eq!(probe.synced_agreements(), ["22222222"]);
        shut_down(server);
    }
}
