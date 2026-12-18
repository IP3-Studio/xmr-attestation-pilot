//! The pilot's own client for an observer's API (`OBSERVER` section 3), for
//! what the coordinator CLI does not do: health, an agreement's public
//! state (the gate at execution, `APP` section 2), closing an agreement and
//! shutting the observer down.
//!
//! Exactly as the coordinator reaches observers (`xmr-coordinator`,
//! `client.rs`): `https://127.0.0.1:PORT` only, TLS 1.3 accepting only the
//! observer's pinned API certificate, the handshake completed before any
//! request byte (so a process that took the port while the observer was
//! down gets neither the token nor anything else), no redirects and no idle
//! connections. The token is read from the observer's own 0600 file for
//! each call and never kept.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::Duration;

use serde_json::Value;
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
pub struct ObserverApi {
    pub id: String,
    pub port: u16,
    /// SHA-256 of the API certificate (`xmr-observer api-fingerprint`).
    pub pin: [u8; 32],
    pub token_file: PathBuf,
}

/// An observer's answer: the HTTP status and its JSON body.
#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    pub status: u16,
    pub body: Value,
}

impl ObserverApi {
    fn token(&self) -> Result<Zeroizing<String>, String> {
        let meta = fs::metadata(&self.token_file).map_err(|e| format!("{} token: {e}", self.id))?;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(format!("{} token: mode must be 0600", self.id));
        }
        let t = Zeroizing::new(fs::read_to_string(&self.token_file).map_err(|e| format!("{} token: {e}", self.id))?);
        Ok(Zeroizing::new(t.trim().to_string()))
    }

    /// One request; `Err` when there is no answer at all.
    pub fn call(&self, method: &str, path: &str, body: Option<&Value>, timeout: Duration) -> Result<Answer, String> {
        let token = self.token()?;
        let agent = ureq::AgentBuilder::new()
            .tls_config(xmr_monero::tls::pinned_config(self.pin)?)
            .timeout(timeout)
            .redirects(0)
            .max_idle_connections(0)
            .max_idle_connections_per_host(0)
            .build();
        let url = format!("https://127.0.0.1:{}{path}", self.port);
        let auth = Zeroizing::new(format!("Bearer {}", token.as_str()));
        let req = agent.request(method, &url).set("Authorization", &auth);
        let resp = match body {
            Some(b) => req.send_json(b.clone()),
            None if method == "POST" => req.send_bytes(b""),
            None => req.call(),
        };
        let (status, r) = match resp {
            Ok(r) => (r.status(), r),
            Err(ureq::Error::Status(code, r)) => (code, r),
            Err(e) => return Err(format!("{}: {}", self.id, short_error(&e))),
        };
        let body = r.into_json::<Value>().map_err(|e| format!("{}: unreadable answer ({e})", self.id))?;
        Ok(Answer { status, body })
    }

    pub fn health(&self, timeout: Duration) -> Result<Answer, String> {
        self.call("GET", "/v1/health", None, timeout)
    }

    pub fn shutdown(&self, timeout: Duration) -> Result<Answer, String> {
        self.call("POST", "/v1/shutdown", None, timeout)
    }

    /// `GET /v1/agreements/{id}`: the agreement's public state. The observer
    /// runs its recheck (`OBSERVER` 4.5) for the agreement first, so a
    /// SUSPECT_REORG found now is in this answer.
    pub fn agreement(&self, agreement_id: &str, timeout: Duration) -> Result<Answer, String> {
        if !is_hex64(agreement_id) {
            return Err(format!("{}: not an agreement id", self.id));
        }
        self.call("GET", &format!("/v1/agreements/{agreement_id}"), None, timeout)
    }

    pub fn close(&self, agreement_id: &str, timeout: Duration) -> Result<Answer, String> {
        self.call("POST", &format!("/v1/agreements/{agreement_id}/close"), None, timeout)
    }
}

/// ureq's error without the URL it carries.
fn short_error(e: &ureq::Error) -> String {
    match e {
        ureq::Error::Transport(t) => match t.message() {
            Some(m) => format!("{:?}: {m}", t.kind()),
            None => format!("{:?}", t.kind()),
        },
        ureq::Error::Status(code, _) => format!("HTTP {code}"),
    }
}

/// An observer's health, as the state shows it: "ok", "status reason",
/// "starting" (no health computed yet, shared input HEALTH_BUSY), or
/// "busy <what> <since>" while its thread works on a request it names
/// (design 3.5).
pub fn health_line(answer: &Answer) -> String {
    if let Some(b) = health_busy(answer) {
        return format!("busy {} {}", b.what, b.since);
    }
    match (answer.body["status"].as_str(), answer.body["reason"].as_str()) {
        (Some("ok"), _) => "ok".into(),
        (Some("starting"), None) => "starting".into(),
        (Some(s), Some(r)) => format!("{s} {r}"),
        _ => "unexpected reply".into(),
    }
}

/// A unix time as the observer writes it: a decimal string (or a number).
fn unix_of(v: &Value) -> Option<u64> {
    match v {
        Value::String(s) => xmr_pilot_json::strict_json::dec_u64(s),
        Value::Number(n) => n.as_u64(),
        _ => None,
    }
}

/// What the observer's thread is busy with, from a health answered from its
/// cache (`"busy": {"request", "since"}`): only the requests the state
/// names (`attest`, `candidate`, `bootstrap`, `close`, `prescan`); the
/// recheck tick and the gate's read are not shown as busy.
pub fn health_busy(answer: &Answer) -> Option<crate::state::Busy> {
    let b = answer.body.get("busy")?;
    let what = crate::wording::busy_what(b["request"].as_str()?)?;
    Some(crate::state::Busy { what: what.to_string(), since: unix_of(&b["since"])? })
}

/// When the observer computed the health it answered (`as_of`); `None`
/// before its first health, or from an observer older than 0.2.1.
pub fn health_as_of(answer: &Answer) -> Option<u64> {
    unix_of(answer.body.get("as_of")?)
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The phases `GET /v1/agreements/{id}` reports (`OBSERVER` section 3).
pub const AGREEMENT_PHASES: [&str; 5] = ["bootstrapped", "candidate", "signed", "suspect_reorg", "closed"];

/// What the gate at execution reads from one observer's
/// `GET /v1/agreements/{id}`. Only the phase, the two marks and the signed
/// statement hash are kept; the observer's `detail` texts never are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgreementView {
    pub phase: String,
    /// The agreement is SUSPECT_REORG (`OBSERVER` 4.5): phase
    /// `suspect_reorg`, or a closed agreement whose `suspect_reorg` record
    /// is set.
    pub suspect_reorg: bool,
    /// The observer's last result for the agreement was `Equivocation`.
    pub equivocation: bool,
    pub signed_hash: Option<String>,
}

/// Why an observer's answer does not count as an answer for the gate. Each
/// is shown with the pilot's own words ([`ObserverMiss::words`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObserverMiss {
    /// No answer at all: refused, timed out, the pin did not match, no
    /// token.
    NoAnswer,
    /// HTTP 404 `UnknownAgreement`.
    UnknownAgreement,
    /// An answer the pilot cannot read: another status, another observer or
    /// agreement id, an unknown phase.
    Unexpected,
}

impl ObserverMiss {
    pub fn words(self) -> &'static str {
        match self {
            ObserverMiss::NoAnswer => "did not answer",
            ObserverMiss::UnknownAgreement => "does not know this agreement",
            ObserverMiss::Unexpected => "gave an answer the app cannot read",
        }
    }
}

/// Reads one observer's `GET /v1/agreements/{id}` answer. The answer must
/// name this observer and this agreement.
pub fn agreement_view(answer: &Answer, observer_id: &str, agreement_id: &str) -> Result<AgreementView, ObserverMiss> {
    let b = &answer.body;
    if answer.status == 404 {
        return Err(if b["reason"] == "UnknownAgreement" { ObserverMiss::UnknownAgreement } else { ObserverMiss::Unexpected });
    }
    if answer.status != 200 || b["status"] != "ok" || b["observer_id"] != observer_id || b["agreement_id"] != agreement_id {
        return Err(ObserverMiss::Unexpected);
    }
    let phase = b["phase"].as_str().filter(|p| AGREEMENT_PHASES.contains(p)).ok_or(ObserverMiss::Unexpected)?;
    let suspect_reorg = phase == "suspect_reorg" || !b["suspect_reorg"].is_null();
    let equivocation = b["last_result"]["reason"] == "Equivocation";
    let signed_hash = b["signed"]["statement_hash"].as_str().filter(|h| is_hex64(h)).map(str::to_owned);
    Ok(AgreementView { phase: phase.to_string(), suspect_reorg, equivocation, signed_hash })
}

/// Asks every observer for the agreement at once, one thread each, and
/// returns their views in the order of `apis`.
pub fn ask_all(apis: &[ObserverApi], agreement_id: &str, timeout: Duration) -> Vec<(String, Result<AgreementView, ObserverMiss>)> {
    std::thread::scope(|s| {
        let handles: Vec<_> = apis
            .iter()
            .map(|api| {
                s.spawn(move || {
                    let r = match api.agreement(agreement_id, timeout) {
                        Ok(a) => agreement_view(&a, &api.id, agreement_id),
                        Err(_) => Err(ObserverMiss::NoAnswer),
                    };
                    (api.id.clone(), r)
                })
            })
            .collect();
        handles.into_iter().zip(apis).map(|(h, api)| h.join().unwrap_or_else(|_| (api.id.clone(), Err(ObserverMiss::NoAnswer)))).collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::Arc;

    const AGR: &str = "1d8e3fa0b6c2d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d";
    const HASH: &str = "77aa00bb11cc22dd33ee44ff5566778899aabbccddeeff00112233445566778a";
    const TOKEN: &str = "p04-stub-token-not-a-secret";

    /// An answer shaped as `xmr-observer`'s `public_view` (service.rs):
    /// status, observer_id, agreement_id, phase, agreement, restore_height,
    /// candidate, signed, suspect_reorg, last_result.
    fn recorded(observer: &str, phase: &str, suspect: bool, last_reason: Option<&str>) -> Value {
        json!({
            "status": "ok",
            "observer_id": observer,
            "agreement_id": AGR,
            "phase": phase,
            "agreement": {"agreement_id": AGR, "network": "stagenet", "amount_atomic": "10000000000"},
            "restore_height": "2000000",
            "candidate": {"txid": "ab".repeat(32), "output_index": "0"},
            "signed": {"statement_hash": HASH, "signature": if suspect { Value::Null } else { json!("cd".repeat(64)) }},
            "suspect_reorg": if suspect { json!({"detected_at": 1796823000u64, "detail": "the block at the deposit height changed /Users/x"}) } else { Value::Null },
            "last_result": last_reason.map(|r| json!({"status": "rejected", "reason": r, "detail": "free text", "at": 1796823000u64})),
        })
    }

    #[test]
    fn recorded_replies_map_to_the_gates_view() {
        let ok = Answer { status: 200, body: recorded("observer-1", "signed", false, None) };
        let v = agreement_view(&ok, "observer-1", AGR).unwrap();
        assert_eq!(v, AgreementView { phase: "signed".into(), suspect_reorg: false, equivocation: false, signed_hash: Some(HASH.into()) });

        let sus = Answer { status: 200, body: recorded("observer-2", "suspect_reorg", true, None) };
        let v = agreement_view(&sus, "observer-2", AGR).unwrap();
        assert!(v.suspect_reorg && !v.equivocation);
        assert!(!format!("{v:?}").contains("/Users"), "the observer's detail is not kept");

        // A closed agreement keeps its SUSPECT_REORG record.
        let closed = Answer { status: 200, body: recorded("observer-3", "closed", true, None) };
        assert!(agreement_view(&closed, "observer-3", AGR).unwrap().suspect_reorg);

        let eq = Answer { status: 200, body: recorded("observer-4", "signed", false, Some("Equivocation")) };
        let v = agreement_view(&eq, "observer-4", AGR).unwrap();
        assert!(v.equivocation && !v.suspect_reorg);
        let other = Answer { status: 200, body: recorded("observer-4", "candidate", false, Some("Shallow")) };
        assert!(!agreement_view(&other, "observer-4", AGR).unwrap().equivocation);

        let unknown = Answer { status: 404, body: json!({"status": "rejected", "reason": "UnknownAgreement", "detail": "x"}) };
        assert_eq!(agreement_view(&unknown, "observer-1", AGR), Err(ObserverMiss::UnknownAgreement));
        // Another observer, another agreement, another status or phase.
        assert_eq!(agreement_view(&ok, "observer-5", AGR), Err(ObserverMiss::Unexpected));
        assert_eq!(agreement_view(&ok, "observer-1", &"00".repeat(32)), Err(ObserverMiss::Unexpected));
        let mut b = recorded("observer-1", "signed", false, None);
        b["phase"] = json!("attested");
        assert_eq!(agreement_view(&Answer { status: 200, body: b }, "observer-1", AGR), Err(ObserverMiss::Unexpected));
        assert_eq!(agreement_view(&Answer { status: 401, body: json!({}) }, "observer-1", AGR), Err(ObserverMiss::Unexpected));
    }

    /// 0.2.1 (shared input HEALTH_BUSY, design 3.5): a health answered from
    /// the observer's cache while it is busy, and before its first health.
    #[test]
    fn busy_and_starting_health() {
        let ans = |body: Value| Answer { status: 200, body };
        let busy = ans(json!({"status": "ok", "observer_id": "observer-4", "as_of": "1796822990",
            "busy": {"request": "POST /v1/agreements/66b1bdb1…/attest", "since": "1796823000"}}));
        assert_eq!(health_line(&busy), "busy attest 1796823000");
        assert_eq!(health_busy(&busy), Some(crate::state::Busy { what: "attest".into(), since: 1_796_823_000 }));
        assert_eq!(health_as_of(&busy), Some(1_796_822_990));
        // The recheck tick is not shown as busy: the cached health stands.
        let tick = ans(json!({"status": "retryable", "reason": "StaleTip", "as_of": "5", "busy": {"request": "recheck", "since": "6"}}));
        assert_eq!((health_line(&tick), health_busy(&tick), health_as_of(&tick)), ("retryable StaleTip".to_string(), None, Some(5)));
        let starting = ans(json!({"status": "starting", "as_of": null}));
        assert_eq!((health_line(&starting), health_as_of(&starting)), ("starting".to_string(), None));
        // A 0.2.0 observer: no as_of, no busy.
        let old = ans(json!({"status": "ok"}));
        assert_eq!((health_line(&old), health_busy(&old), health_as_of(&old)), ("ok".to_string(), None, None));
        // A busy without a readable time is not shown as busy.
        let bad = ans(json!({"status": "ok", "busy": {"request": "POST /v1/agreements", "since": "soon"}}));
        assert_eq!(health_line(&bad), "ok");
    }

    // ----- a pinned-TLS stub on the task's port block (19300-19399) -----

    struct Stub {
        port: u16,
        pin: [u8; 32],
        seen: std::sync::mpsc::Receiver<String>,
        thread: std::thread::JoinHandle<()>,
    }

    /// Serves `replies` in order, one per connection, over TLS 1.3 with a
    /// fresh self-signed certificate; records each request head.
    fn stub(replies: Vec<(u16, Value)>) -> Stub {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap().self_signed(&key).unwrap();
        let der = cert.der().clone();
        let pin = xmr_monero::tls::fingerprint(der.as_ref());
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![der], key_der)
                .unwrap(),
        );
        // An ephemeral port: no test block of any agent is taken.
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a free ephemeral port");
        let port = listener.local_addr().unwrap().port();
        let (tx, seen) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            for (status, body) in replies {
                let Ok((sock, _)) = listener.accept() else { return };
                sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let conn = rustls::ServerConnection::new(cfg.clone()).unwrap();
                let mut tls = rustls::StreamOwned::new(conn, sock);
                let mut head = Vec::new();
                let mut buf = [0u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match tls.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = tx.send(String::from_utf8_lossy(&head).into_owned());
                let text = body.to_string();
                let reason = if status == 200 { "OK" } else { "Not Found" };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                    text.len()
                );
                let _ = tls.write_all(resp.as_bytes());
                tls.conn.send_close_notify();
                let _ = tls.flush();
            }
        });
        Stub { port, pin, seen, thread }
    }

    fn token_file(dir: &std::path::Path) -> PathBuf {
        let p = dir.join("api-token");
        let mut f = fs::OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(&p).unwrap();
        writeln!(f, "{TOKEN}").unwrap();
        p
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xmr-p04-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// Needs loopback binding (sandbox off). The stub listens only on an
    /// ephemeral port and stops after its replies.
    #[test]
    fn get_agreement_against_a_pinned_tls_stub() {
        let dir = scratch("stub");
        let s = stub(vec![
            (200, recorded("observer-1", "signed", false, None)),
            (200, recorded("observer-1", "suspect_reorg", true, None)),
            (404, json!({"status": "rejected", "reason": "UnknownAgreement", "detail": "no bootstrap for this agreement_id"})),
        ]);
        let api = ObserverApi { id: "observer-1".into(), port: s.port, pin: s.pin, token_file: token_file(&dir) };
        let t = Duration::from_secs(5);

        let a = api.agreement(AGR, t).unwrap();
        assert_eq!(a.status, 200);
        assert_eq!(agreement_view(&a, "observer-1", AGR).unwrap().phase, "signed");
        let head = s.seen.recv_timeout(t).unwrap();
        assert!(head.starts_with(&format!("GET /v1/agreements/{AGR} HTTP/1.1\r\n")), "{head}");
        assert!(head.contains(&format!("Authorization: Bearer {TOKEN}\r\n")));

        let a = api.agreement(AGR, t).unwrap();
        assert!(agreement_view(&a, "observer-1", AGR).unwrap().suspect_reorg);
        let a = api.agreement(AGR, t).unwrap();
        assert_eq!(a.status, 404);
        assert_eq!(agreement_view(&a, "observer-1", AGR), Err(ObserverMiss::UnknownAgreement));
        s.thread.join().unwrap();

        // The listener is gone: no answer at all.
        assert!(api.agreement(AGR, Duration::from_secs(1)).is_err());
        // Not an agreement id: nothing is sent.
        assert!(api.agreement("../health", t).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A certificate other than the pinned one gets no request: the client
    /// fails the handshake and `ask_all` reports `NoAnswer`.
    #[test]
    fn a_wrong_pin_is_no_answer() {
        let dir = scratch("pin");
        let s = stub(vec![(200, recorded("observer-2", "signed", false, None))]);
        let mut pin = s.pin;
        pin[0] ^= 1;
        let api = ObserverApi { id: "observer-2".into(), port: s.port, pin, token_file: token_file(&dir) };
        let got = ask_all(std::slice::from_ref(&api), AGR, Duration::from_secs(5));
        assert_eq!(got, vec![("observer-2".to_string(), Err(ObserverMiss::NoAnswer))]);
        // The stub saw no request head (the handshake failed first).
        let head = s.seen.recv_timeout(Duration::from_secs(5)).unwrap_or_default();
        assert!(!head.contains("Authorization"), "no token before the pin matched");
        s.thread.join().unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }
}
