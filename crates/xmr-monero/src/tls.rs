//! TLS to a daemon: pinned to one certificate ([`DaemonTls::Pin`]), or
//! checked by a compiled-in root set and the host name ([`DaemonTls::Ca`]).
//! The observer's own wallet RPC child is reached pinned, to the
//! certificate made for that start (`wallet.rs`).
//!
//! **Pin mode.** monerod serves TLS on its RPC port by default
//! (`--rpc-ssl autodetect`), usually with a self-signed certificate it
//! generated itself. The alpha therefore pins the SHA-256 of the server
//! certificate's DER encoding, the same fingerprint
//! `monero-wallet-rpc --daemon-ssl-allowed-fingerprints` checks
//! (`epee/src/net_ssl.cpp`, `X509_digest` with SHA-256). No CA store and no
//! host name check are used: the pin is the whole trust decision.
//!
//! monerod's self-signed certificates are X.509 version 1, which webpki
//! refuses to parse. The handshake signature is therefore checked against
//! the public key taken from the pinned certificate itself, with rustls'
//! raw-public-key verifier, and only TLS 1.3 is offered (TLS 1.2 has no such
//! verifier; monerod's OpenSSL speaks 1.3).
//!
//! **CA mode** (0.2.1, design D5-B, D6). A node whose operator uses a
//! certificate authority (kernal, boldsuck) is checked by rustls' WebPKI
//! verifier: the chain to one of a compiled-in root set ([`Roots`]; the
//! sets and their provenance are in `src/roots/README.md`), the dates, the
//! server-auth purpose and the host name in the SAN. TLS 1.2 and 1.3 are
//! offered. `monero-wallet-rpc` checks no host name with a CA file
//! (v0.18.5.5, `net_ssl.cpp:534-535`; spike S-CA), so a wallet RPC never
//! gets one: its caller checks the node here with [`verified_fingerprint`]
//! and gives the wallet RPC that certificate's fingerprint as its pin
//! (design D8, "verify, then pin").

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{ring, verify_tls13_signature_with_raw_key, CryptoProvider};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::{
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme, StreamOwned,
};
use sha2::{Digest, Sha256};

pub fn fingerprint(cert_der: &[u8]) -> [u8; 32] {
    Sha256::digest(cert_der).into()
}

/// One DER element at the start of `input`: (tag, whole element, contents, rest).
fn der_next(input: &[u8]) -> Option<(u8, &[u8], &[u8], &[u8])> {
    let tag = *input.first()?;
    let first = *input.get(1)?;
    let (len, header) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | usize::from(*input.get(2 + i)?);
        }
        (len, 2 + n)
    };
    let end = header.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[..end], &input[header..end], &input[end..]))
}

/// The SubjectPublicKeyInfo of an X.509 certificate of any version
/// (RFC 5280 4.1: Certificate, TBSCertificate, [0] version if present,
/// serial, signature algorithm, issuer, validity, subject, then the key).
pub fn spki_of(cert: &[u8]) -> Option<&[u8]> {
    let (tag, _, cert_body, _) = der_next(cert)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, _, tbs, _) = der_next(cert_body)?;
    if tag != 0x30 {
        return None;
    }
    let mut rest = tbs;
    if let Some((0xa0, _, _, r)) = der_next(rest) {
        rest = r;
    }
    for want in [0x02u8, 0x30, 0x30, 0x30, 0x30] {
        let (tag, _, _, r) = der_next(rest)?;
        if tag != want {
            return None;
        }
        rest = r;
    }
    let (tag, whole, _, _) = der_next(rest)?;
    (tag == 0x30).then_some(whole)
}

#[derive(Debug)]
struct Pinned {
    /// `None` records the certificate instead of checking it (setup only).
    pin: Option<[u8; 32]>,
    seen: Mutex<Option<[u8; 32]>>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let got = fingerprint(end_entity.as_ref());
        *self.seen.lock().expect("lock") = Some(got);
        match self.pin {
            Some(pin) if pin != got => Err(rustls::Error::General("server certificate does not match the pinned fingerprint".into())),
            _ => Ok(ServerCertVerified::assertion()),
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("only TLS 1.3 is offered".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let spki = spki_of(cert.as_ref()).ok_or_else(|| rustls::Error::General("certificate without a parsable public key".into()))?;
        verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(spki),
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

fn config(verifier: Arc<Pinned>) -> Result<ClientConfig, String> {
    let provider = verifier.provider.clone();
    Ok(ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth())
}

/// rustls' ring provider. Deprecated upstream only because it lacks
/// post-quantum key exchange, which monerod does not offer either; the
/// alternative (aws-lc-rs) needs CMake to build.
#[allow(deprecated)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(ring::default_provider())
}

/// A client configuration that accepts only the certificate with `pin`.
pub fn pinned_config(pin: [u8; 32]) -> Result<Arc<ClientConfig>, String> {
    let v = Arc::new(Pinned { pin: Some(pin), seen: Mutex::new(None), provider: provider() });
    Ok(Arc::new(config(v)?))
}

/// Connect once and return the server certificate's fingerprint, for an
/// operator to record at setup (trust on first use, checked out of band).
pub fn fetch_fingerprint(host: &str, port: u16, timeout: Duration) -> Result<[u8; 32], String> {
    let v = Arc::new(Pinned { pin: None, seen: Mutex::new(None), provider: provider() });
    let cfg = Arc::new(config(v.clone())?);
    let name = ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
    let conn = ClientConnection::new(cfg, name).map_err(|e| e.to_string())?;
    let sock = TcpStream::connect((host, port)).map_err(|e| format!("{host}:{port}: {e}"))?;
    sock.set_read_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    sock.set_write_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    let mut tls = StreamOwned::new(conn, sock);
    let request = format!("POST /json_rpc HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/json\r\nContent-Length: 47\r\nConnection: close\r\n\r\n{{\"jsonrpc\":\"2.0\",\"id\":\"0\",\"method\":\"get_info\"}}");
    tls.write_all(request.as_bytes()).map_err(|e| format!("TLS handshake or write: {e}"))?;
    let mut buf = [0u8; 64];
    let _ = tls.read(&mut buf);
    let seen = *v.seen.lock().expect("lock");
    seen.ok_or_else(|| "the server presented no certificate".to_string())
}

/// A compiled-in set of trust anchors for the CA check (design D5-B). The
/// endpoint JSON names it as `"tls_roots"`; see `src/roots/README.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Roots {
    /// Mozilla's root set (`webpki_roots::TLS_SERVER_ROOTS`), for kernal
    /// (ZeroSSL under Sectigo/USERTrust on 17 Dec 2026).
    Kernal,
    /// CAcert's class 3 and class 1 roots (`src/roots/cacert.crt`), for
    /// boldsuck, whose server sends only its leaf.
    Boldsuck,
}

/// `src/roots/cacert.crt`: PEM blocks only.
const CACERT_PEM: &[u8] = include_bytes!("roots/cacert.crt");

impl Roots {
    pub const ALL: [Roots; 2] = [Roots::Kernal, Roots::Boldsuck];

    /// The name used in configuration (`"tls_roots"`) and on the command line.
    pub fn name(self) -> &'static str {
        match self {
            Roots::Kernal => "kernal",
            Roots::Boldsuck => "boldsuck",
        }
    }

    pub fn from_name(name: &str) -> Option<Roots> {
        Roots::ALL.into_iter().find(|r| r.name() == name)
    }

    /// The set's trust anchors.
    pub fn store(self) -> Result<Arc<RootCertStore>, String> {
        Ok(Arc::new(match self {
            Roots::Kernal => RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() },
            Roots::Boldsuck => anchors_from_pem(CACERT_PEM)?,
        }))
    }
}

/// Every certificate in `pem` as a trust anchor; at least one.
pub fn anchors_from_pem(pem: &[u8]) -> Result<RootCertStore, String> {
    let mut store = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(pem) {
        store.add(cert.map_err(|e| format!("trust anchor PEM: {e}"))?).map_err(|e| format!("trust anchor: {e}"))?;
    }
    if store.is_empty() {
        return Err("no trust anchor in the PEM data".into());
    }
    Ok(store)
}

/// How a daemon's TLS certificate is checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonTls {
    /// Exactly the certificate with this SHA-256 (pin mode).
    Pin([u8; 32]),
    /// A certificate that chains to `roots` and is valid now for `host`
    /// (CA mode). `host` is the daemon URL's host.
    Ca { roots: Roots, host: String },
}

impl DaemonTls {
    /// The client configuration for this check: [`pinned_config`] or
    /// [`webpki_config`].
    pub fn client_config(&self) -> Result<Arc<ClientConfig>, String> {
        match self {
            DaemonTls::Pin(pin) => pinned_config(*pin),
            DaemonTls::Ca { roots, host } => webpki_config(*roots, host),
        }
    }
}

/// rustls' WebPKI verifier for one host: it refuses a connection made for
/// any other name, and records the fingerprint of the leaf it was shown
/// (whether or not it passed), which [`verified_fingerprint`] returns.
#[derive(Debug)]
struct CaChecked {
    inner: Arc<WebPkiServerVerifier>,
    host: ServerName<'static>,
    seen: Mutex<Option<[u8; 32]>>,
}

impl ServerCertVerifier for CaChecked {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        *self.seen.lock().expect("lock") = Some(fingerprint(end_entity.as_ref()));
        if *server_name != self.host {
            return Err(rustls::Error::InvalidCertificate(CertificateError::NotValidForName));
        }
        self.inner.verify_server_cert(end_entity, intermediates, &self.host, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

fn ca_verifier(anchors: Arc<RootCertStore>, host: &str) -> Result<Arc<CaChecked>, String> {
    let host = ServerName::try_from(host.to_string()).map_err(|e| format!("{host}: {e}"))?;
    let inner = WebPkiServerVerifier::builder_with_provider(anchors, provider()).build().map_err(|e| e.to_string())?;
    Ok(Arc::new(CaChecked { inner, host, seen: Mutex::new(None) }))
}

fn ca_config(verifier: Arc<CaChecked>) -> Result<ClientConfig, String> {
    Ok(ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth())
}

/// A client configuration that accepts a certificate only if it chains to
/// `roots`, is within its dates, has the server-auth purpose and is valid
/// for `host`, and only on a connection made for `host` (TLS 1.2 and 1.3).
pub fn webpki_config(roots: Roots, host: &str) -> Result<Arc<ClientConfig>, String> {
    webpki_config_with(roots.store()?, host)
}

/// [`webpki_config`] with any anchors (tests and test stand-ins).
pub fn webpki_config_with(anchors: Arc<RootCertStore>, host: &str) -> Result<Arc<ClientConfig>, String> {
    Ok(Arc::new(ca_config(ca_verifier(anchors, host)?)?))
}

/// Why a CA check refused a node. Each kind but `Other` carries the
/// SHA-256 of the leaf the node showed (for the question to the user).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaRefusal {
    /// The chain does not lead to the set's anchors.
    UnknownIssuer { seen: [u8; 32] },
    /// The certificate does not name the host (or the connection was made
    /// for another name).
    NotValidForName { seen: [u8; 32] },
    /// The leaf or a certificate in its chain has expired.
    Expired { seen: [u8; 32] },
    /// No certificate was seen (connection, timeout), or another refusal.
    Other { seen: Option<[u8; 32]>, why: String },
}

impl CaRefusal {
    /// The fingerprint of the leaf the node showed, if it showed one.
    pub fn seen(&self) -> Option<[u8; 32]> {
        match self {
            CaRefusal::UnknownIssuer { seen } | CaRefusal::NotValidForName { seen } | CaRefusal::Expired { seen } => Some(*seen),
            CaRefusal::Other { seen, .. } => *seen,
        }
    }

    /// `unknown_issuer`, `not_valid_for_name`, `expired`, or the text of
    /// another refusal (the `reason` of `xmr-observer tls-verify`).
    pub fn reason(&self) -> String {
        match self {
            CaRefusal::UnknownIssuer { .. } => "unknown_issuer".into(),
            CaRefusal::NotValidForName { .. } => "not_valid_for_name".into(),
            CaRefusal::Expired { .. } => "expired".into(),
            CaRefusal::Other { why, .. } => why.clone(),
        }
    }

    fn other(why: impl Into<String>) -> Self {
        CaRefusal::Other { seen: None, why: why.into() }
    }

    /// The refusal for a failed handshake: the TLS error inside `e`, if any.
    fn from_io(e: &std::io::Error, seen: Option<[u8; 32]>) -> Self {
        let tls = e.get_ref().and_then(|inner| inner.downcast_ref::<rustls::Error>());
        let cert = match tls {
            Some(rustls::Error::InvalidCertificate(c)) => Some(c),
            _ => None,
        };
        match (cert, seen) {
            (Some(CertificateError::UnknownIssuer), Some(seen)) => CaRefusal::UnknownIssuer { seen },
            (Some(CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. }), Some(seen)) => {
                CaRefusal::NotValidForName { seen }
            }
            (Some(CertificateError::Expired | CertificateError::ExpiredContext { .. }), Some(seen)) => CaRefusal::Expired { seen },
            _ => CaRefusal::Other { seen, why: format!("TLS handshake: {e}") },
        }
    }
}

impl std::fmt::Display for CaRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason())
    }
}

/// Connect once to `host:port`, complete a handshake that passes the CA
/// check for `host` under `roots`, and return the leaf's SHA-256: the pin a
/// wallet RPC then gets for this node (design D8, outcome B). Nothing is
/// sent but the handshake, and the connection is closed at once.
pub fn verified_fingerprint(host: &str, port: u16, roots: Roots, timeout: Duration) -> Result<[u8; 32], CaRefusal> {
    verified_fingerprint_with(host, port, roots.store().map_err(CaRefusal::other)?, timeout)
}

/// [`verified_fingerprint`] with any anchors (tests and test stand-ins).
pub fn verified_fingerprint_with(
    host: &str,
    port: u16,
    anchors: Arc<RootCertStore>,
    timeout: Duration,
) -> Result<[u8; 32], CaRefusal> {
    let sock = connect(host, port, timeout).map_err(CaRefusal::other)?;
    verify_over(sock, host, anchors)
}

/// A TCP connection to the first address of `host:port` that answers within
/// `timeout`, with that timeout on reads and writes.
fn connect(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, String> {
    let mut last = format!("{host}:{port}: no address");
    for addr in (host, port).to_socket_addrs().map_err(|e| format!("{host}:{port}: {e}"))? {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(sock) => {
                sock.set_read_timeout(Some(timeout)).map_err(|e| e.to_string())?;
                sock.set_write_timeout(Some(timeout)).map_err(|e| e.to_string())?;
                return Ok(sock);
            }
            Err(e) => last = format!("{host}:{port}: {e}"),
        }
    }
    Err(last)
}

/// The CA-checked handshake for `host` over `sock`.
fn verify_over<S: Read + Write>(mut sock: S, host: &str, anchors: Arc<RootCertStore>) -> Result<[u8; 32], CaRefusal> {
    let v = ca_verifier(anchors, host).map_err(CaRefusal::other)?;
    let cfg = Arc::new(ca_config(v.clone()).map_err(CaRefusal::other)?);
    let mut conn = ClientConnection::new(cfg, v.host.clone()).map_err(|e| CaRefusal::other(e.to_string()))?;
    let seen = || *v.seen.lock().expect("lock");
    while conn.is_handshaking() {
        match conn.complete_io(&mut sock) {
            Ok((0, 0)) => return Err(CaRefusal::Other { seen: seen(), why: "the server closed the connection during the handshake".into() }),
            Ok(_) => {}
            Err(e) => return Err(CaRefusal::from_io(&e, seen())),
        }
    }
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);
    seen().ok_or_else(|| CaRefusal::other("the server presented no certificate"))
}

/// Test stand-ins for CA mode: a root, an intermediate and leaves made with
/// rcgen, and a local TLS server that sends the leaf with its intermediate
/// (as kernal does). Public so that other crates' tests (the observer's
/// `tls-verify`) can use them; nothing in the programs calls them.
#[doc(hidden)]
pub mod testing {
    use std::io::Write as _;
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::thread;

    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};

    /// A test CA: a self-signed root and an intermediate under it.
    pub struct TestPki {
        root: CertificateDer<'static>,
        inter: rcgen::Certificate,
        inter_key: KeyPair,
    }

    /// A leaf with its chain (leaf, intermediate) and key.
    pub struct Identity {
        pub chain: Vec<CertificateDer<'static>>,
        pub key_der: Vec<u8>,
        /// SHA-256 of the leaf ([`super::fingerprint`]).
        pub fingerprint: [u8; 32],
    }

    fn dn(cn: &str) -> DistinguishedName {
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        dn
    }

    fn ca_params(cn: &str) -> CertificateParams {
        let mut p = CertificateParams::new(Vec::<String>::new()).expect("params");
        p.distinguished_name = dn(cn);
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
        p
    }

    impl TestPki {
        /// A fresh root `<name> Root` and intermediate `<name> Intermediate`.
        pub fn new(name: &str) -> TestPki {
            let root_key = KeyPair::generate().expect("key");
            let root = ca_params(&format!("{name} Root")).self_signed(&root_key).expect("root");
            let inter_key = KeyPair::generate().expect("key");
            let inter = ca_params(&format!("{name} Intermediate")).signed_by(&inter_key, &root, &root_key).expect("intermediate");
            TestPki { root: root.der().clone(), inter, inter_key }
        }

        /// The root alone, as trust anchors.
        pub fn anchors(&self) -> Arc<RootCertStore> {
            let mut store = RootCertStore::empty();
            store.add(self.root.clone()).expect("anchor");
            Arc::new(store)
        }

        /// A server-auth leaf under the intermediate for `names` (DNS
        /// names or IP addresses), valid from 2020 to 2099, or to 1 Jan
        /// 2021 if `expired`.
        pub fn leaf(&self, names: &[&str], expired: bool) -> Identity {
            let key = KeyPair::generate().expect("key");
            let mut p = CertificateParams::new(names.iter().map(|n| n.to_string()).collect::<Vec<_>>()).expect("params");
            p.distinguished_name = dn(names.first().copied().unwrap_or("leaf"));
            p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            p.not_before = rcgen::date_time_ymd(2020, 1, 1);
            p.not_after = if expired { rcgen::date_time_ymd(2021, 1, 1) } else { rcgen::date_time_ymd(2099, 1, 1) };
            let leaf = p.signed_by(&key, &self.inter, &self.inter_key).expect("leaf");
            Identity {
                fingerprint: super::fingerprint(leaf.der()),
                chain: vec![leaf.der().clone(), self.inter.der().clone()],
                key_der: key.serialize_der(),
            }
        }
    }

    /// A server configuration that sends `id`'s chain, offering `versions`.
    #[allow(deprecated)]
    pub fn server_config(id: &Identity, versions: &[&'static rustls::SupportedProtocolVersion]) -> Arc<ServerConfig> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(id.key_der.clone()));
        Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(versions)
                .expect("versions")
                .with_no_client_auth()
                .with_single_cert(id.chain.clone(), key)
                .expect("server config"),
        )
    }

    /// Serve `connections` TLS connections on `listener` with `id`, one at
    /// a time. After each handshake the server reads one request and answers
    /// it with `reply` as an HTTP 200 JSON body (a daemon stand-in), then
    /// closes. Handshakes the client refuses are counted, not fatal.
    pub fn serve(listener: TcpListener, id: Identity, connections: usize, reply: &'static str) -> thread::JoinHandle<usize> {
        let cfg = server_config(&id, &[&rustls::version::TLS13, &rustls::version::TLS12]);
        thread::spawn(move || {
            let mut completed = 0;
            for _ in 0..connections {
                let Ok((sock, _)) = listener.accept() else { break };
                let _ = sock.set_read_timeout(Some(std::time::Duration::from_secs(10)));
                let conn = ServerConnection::new(cfg.clone()).expect("server connection");
                let mut tls = StreamOwned::new(conn, sock);
                let mut buf = [0u8; 4096];
                let Ok(n) = std::io::Read::read(&mut tls, &mut buf) else { continue };
                if n == 0 {
                    // A handshake only (verified_fingerprint): the client
                    // closed after it.
                    completed += 1;
                    continue;
                }
                completed += 1;
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    reply.len()
                );
                let _ = tls.write_all(head.as_bytes());
                let _ = tls.write_all(reply.as_bytes());
                tls.conn.send_close_notify();
                let _ = tls.flush();
            }
            completed
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A certificate monerod v0.18.5.5 generated for itself on a throwaway
    /// regtest daemon: X.509 version 1, RSA, self-signed (public data).
    const MONEROD_CERT: &[u8] = include_bytes!("../tests/data/monerod-selfsigned.der");

    #[test]
    fn public_key_of_a_version_1_certificate() {
        let spki = spki_of(MONEROD_CERT).expect("parses");
        assert_eq!(spki[0], 0x30);
        // rsaEncryption OID 1.2.840.113549.1.1.1
        let rsa_oid = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
        assert!(spki.windows(rsa_oid.len()).any(|w| w == rsa_oid));
        assert!(spki_of(&MONEROD_CERT[..MONEROD_CERT.len() / 2]).is_none());
        assert!(spki_of(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]).is_none());
        assert!(spki_of(&[]).is_none());
    }

    // ---- CA mode (0.2.1, design 2.3 D6, 2.8) ----

    use std::net::{Ipv4Addr, TcpListener};
    use std::os::unix::net::UnixStream;
    use std::thread;

    use rustls::ServerConnection;

    use super::testing::{server_config, Identity, TestPki};

    const TLS13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
    const TLS12: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];

    /// The live chains read on 17 Dec 2026 with `openssl s_client -showcerts`
    /// (public data; build report C2a): kernal sends its leaf, ZeroSSL's
    /// intermediate and Sectigo E46 cross-signed by USERTrust; boldsuck
    /// sends only its leaf.
    const LIVE_KERNAL: &[u8] = include_bytes!("../tests/data/live-kernal-2026-12-17.crt");
    const LIVE_BOLDSUCK: &[u8] = include_bytes!("../tests/data/live-boldsuck-2026-12-17.crt");
    /// The shipped pins of both nodes (`crates/xmr-pilot/src/pins.rs`).
    const KERNAL_PIN: &str = "4e2e2b4dca36a1839788bb9efaf7c9816439be8cc4781541f30862cb48224e63";
    const BOLDSUCK_PIN: &str = "9d830cdf56a0df0cbbe8c9676cc5512a7c59544941ce3e63391c6ff936fe320a";
    /// 17 Dec 2026 12:00 GMT.
    const DEC_17: u64 = 1_797_508_800;

    fn certs(pem: &[u8]) -> Vec<CertificateDer<'static>> {
        CertificateDer::pem_slice_iter(pem).collect::<Result<_, _>>().expect("PEM")
    }

    fn at(secs: u64) -> UnixTime {
        UnixTime::since_unix_epoch(Duration::from_secs(secs))
    }

    /// `chain` (leaf first) checked offline for `host` under `roots` at `now`.
    fn offline(chain: &[CertificateDer<'static>], roots: Roots, host: &str, now: UnixTime) -> Result<[u8; 32], rustls::Error> {
        let v = ca_verifier(roots.store().expect("roots"), host).expect("verifier");
        let name = ServerName::try_from(host.to_string()).expect("name");
        v.verify_server_cert(&chain[0], &chain[1..], &name, &[], now)?;
        let seen = v.seen.lock().expect("lock").expect("seen");
        Ok(seen)
    }

    fn cert_error(r: Result<[u8; 32], rustls::Error>) -> CertificateError {
        match r {
            Err(rustls::Error::InvalidCertificate(e)) => e,
            other => panic!("expected a certificate error, got {other:?}"),
        }
    }

    #[test]
    fn compiled_in_root_sets_load_and_their_names_round_trip() {
        assert!(Roots::Kernal.store().unwrap().len() >= 100, "Mozilla set");
        assert_eq!(Roots::Boldsuck.store().unwrap().len(), 2, "CAcert class 3 and class 1");
        for r in Roots::ALL {
            assert_eq!(Roots::from_name(r.name()), Some(r));
        }
        for bad in ["", "Kernal", "BOLDSUCK", "mozilla", "kernal "] {
            assert_eq!(Roots::from_name(bad), None, "{bad:?}");
        }
        assert!(anchors_from_pem(b"").is_err());
        assert!(anchors_from_pem(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n").is_err());
    }

    /// Design 2.7's rule, applied to the chains read on 17 Dec 2026: kernal
    /// passes under the Mozilla set and boldsuck under the CAcert anchors,
    /// each for its own host, and the verified leaves are the shipped pins.
    #[test]
    fn the_live_chains_of_17_dec_2026_pass_their_root_sets() {
        let kernal = certs(LIVE_KERNAL);
        let boldsuck = certs(LIVE_BOLDSUCK);
        assert_eq!((kernal.len(), boldsuck.len()), (3, 1));
        let fp = offline(&kernal, Roots::Kernal, "stagenet.xmr.kernal.eu", at(DEC_17)).expect("kernal passes");
        assert_eq!(xmr_attest_protocol::hex::encode(&fp), KERNAL_PIN);
        // Without the cross-signed E46 the chain ends at E46 itself, which is
        // in the set too.
        offline(&kernal[..2], Roots::Kernal, "stagenet.xmr.kernal.eu", at(DEC_17)).expect("kernal passes without the cross");
        let fp = offline(&boldsuck, Roots::Boldsuck, "xmr-lux.boldsuck.org", at(DEC_17)).expect("boldsuck passes");
        assert_eq!(xmr_attest_protocol::hex::encode(&fp), BOLDSUCK_PIN);

        // Each node only under its own set, for its own name, within its dates.
        assert_eq!(cert_error(offline(&kernal, Roots::Boldsuck, "stagenet.xmr.kernal.eu", at(DEC_17))), CertificateError::UnknownIssuer);
        assert_eq!(cert_error(offline(&boldsuck, Roots::Kernal, "xmr-lux.boldsuck.org", at(DEC_17))), CertificateError::UnknownIssuer);
        assert!(matches!(
            cert_error(offline(&kernal, Roots::Kernal, "xmr-lux.boldsuck.org", at(DEC_17))),
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. }
        ));
        assert!(matches!(
            cert_error(offline(&kernal, Roots::Kernal, "xmr.kernal.eu.evil.example", at(DEC_17))),
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. }
        ));
        assert!(matches!(
            cert_error(offline(&kernal, Roots::Kernal, "stagenet.xmr.kernal.eu", at(1_800_576_000))),
            CertificateError::Expired | CertificateError::ExpiredContext { .. }
        ));
    }

    /// One CA-checked handshake for `host` against an in-memory server that
    /// sends `id`'s chain, offering `versions` (no port is bound).
    fn handshake(id: &Identity, versions: &'static [&'static rustls::SupportedProtocolVersion], host: &str, anchors: Arc<RootCertStore>) -> Result<[u8; 32], CaRefusal> {
        let (client, server) = UnixStream::pair().expect("pair");
        for s in [&client, &server] {
            s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
        }
        let cfg = server_config(id, versions);
        let t = thread::spawn(move || {
            let mut s = server;
            let mut conn = ServerConnection::new(cfg).expect("server connection");
            while conn.is_handshaking() {
                match conn.complete_io(&mut s) {
                    Ok((0, 0)) | Err(_) => return,
                    Ok(_) => {}
                }
            }
            let _ = conn.complete_io(&mut s);
        });
        let r = verify_over(client, host, anchors);
        t.join().expect("server thread");
        r
    }

    #[test]
    fn ca_check_against_a_test_ca_with_an_intermediate() {
        let pki = TestPki::new("C2a Test");
        let other = TestPki::new("C2a Other");
        let valid = pki.leaf(&["localhost"], false);

        // valid, over TLS 1.3 and over TLS 1.2; the verified fingerprint is the leaf's
        assert_eq!(handshake(&valid, TLS13, "localhost", pki.anchors()), Ok(valid.fingerprint));
        assert_eq!(handshake(&valid, TLS12, "localhost", pki.anchors()), Ok(valid.fingerprint));

        // wrong host
        let wrong = pki.leaf(&["wrong.example.test"], false);
        assert_eq!(handshake(&wrong, TLS13, "localhost", pki.anchors()), Err(CaRefusal::NotValidForName { seen: wrong.fingerprint }));

        // expired
        let expired = pki.leaf(&["localhost"], true);
        assert_eq!(handshake(&expired, TLS13, "localhost", pki.anchors()), Err(CaRefusal::Expired { seen: expired.fingerprint }));

        // unknown root: a leaf from another CA, and the right leaf under the other CA's root
        let stranger = other.leaf(&["localhost"], false);
        assert_eq!(handshake(&stranger, TLS13, "localhost", pki.anchors()), Err(CaRefusal::UnknownIssuer { seen: stranger.fingerprint }));
        assert_eq!(handshake(&valid, TLS13, "localhost", other.anchors()), Err(CaRefusal::UnknownIssuer { seen: valid.fingerprint }));
        // ... and under the compiled-in sets
        assert_eq!(handshake(&valid, TLS13, "localhost", Roots::Kernal.store().unwrap()), Err(CaRefusal::UnknownIssuer { seen: valid.fingerprint }));
        assert_eq!(handshake(&valid, TLS13, "localhost", Roots::Boldsuck.store().unwrap()), Err(CaRefusal::UnknownIssuer { seen: valid.fingerprint }));

        // reached by IP: a certificate for a name does not pass for the address
        assert_eq!(handshake(&valid, TLS13, "127.0.0.1", pki.anchors()), Err(CaRefusal::NotValidForName { seen: valid.fingerprint }));
        // (a certificate that names the address does)
        let by_ip = pki.leaf(&["127.0.0.1"], false);
        assert_eq!(handshake(&by_ip, TLS13, "127.0.0.1", pki.anchors()), Ok(by_ip.fingerprint));

        // the reason codes `tls-verify` prints
        let codes: Vec<String> = [
            CaRefusal::UnknownIssuer { seen: [1; 32] },
            CaRefusal::NotValidForName { seen: [1; 32] },
            CaRefusal::Expired { seen: [1; 32] },
            CaRefusal::Other { seen: None, why: "x".into() },
        ]
        .iter()
        .map(CaRefusal::reason)
        .collect();
        assert_eq!(codes, ["unknown_issuer", "not_valid_for_name", "expired", "x"]);
        assert_eq!(CaRefusal::Expired { seen: [1; 32] }.seen(), Some([1; 32]));
        assert_eq!(CaRefusal::Other { seen: None, why: String::new() }.seen(), None);
    }

    #[test]
    fn a_ca_config_refuses_a_connection_made_for_another_name() {
        let pki = TestPki::new("C2a Name");
        let id = pki.leaf(&["node.example.test", "other.example.test"], false);
        let v = ca_verifier(pki.anchors(), "node.example.test").unwrap();
        let other = ServerName::try_from("other.example.test").unwrap();
        let now = UnixTime::now();
        // The certificate is valid for both names, but the configuration is for one.
        assert_eq!(
            v.verify_server_cert(&id.chain[0], &id.chain[1..], &other, &[], now).err(),
            Some(rustls::Error::InvalidCertificate(CertificateError::NotValidForName))
        );
        assert_eq!(v.seen.lock().unwrap().as_ref(), Some(&id.fingerprint));
        let own = ServerName::try_from("node.example.test").unwrap();
        assert!(v.verify_server_cert(&id.chain[0], &id.chain[1..], &own, &[], now).is_ok());
        assert!(ca_verifier(pki.anchors(), "not a host name").is_err());
    }

    /// Pin mode is unchanged: a CA-issued leaf passes by its pin over TLS
    /// 1.3 whatever its name or dates, and no other leaf does.
    #[test]
    fn pin_mode_is_unchanged() {
        let pki = TestPki::new("C2a Pin");
        let expired_elsewhere = pki.leaf(&["wrong.example.test"], true);
        let pinned = |id: &Identity, pin: [u8; 32], versions: &'static [&'static rustls::SupportedProtocolVersion]| -> Result<(), String> {
            let (client, server) = UnixStream::pair().expect("pair");
            for s in [&client, &server] {
                s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
            }
            let cfg = server_config(id, versions);
            let t = thread::spawn(move || {
                let mut s = server;
                let mut conn = ServerConnection::new(cfg).expect("server connection");
                while conn.is_handshaking() {
                    match conn.complete_io(&mut s) {
                        Ok((0, 0)) | Err(_) => return,
                        Ok(_) => {}
                    }
                }
            });
            let mut c = client;
            let mut conn = ClientConnection::new(pinned_config(pin)?, ServerName::try_from("localhost").unwrap()).map_err(|e| e.to_string())?;
            let r = loop {
                if !conn.is_handshaking() {
                    break Ok(());
                }
                match conn.complete_io(&mut c) {
                    Ok((0, 0)) => break Err("closed".to_string()),
                    Ok(_) => {}
                    Err(e) => break Err(e.to_string()),
                }
            };
            drop(c);
            t.join().expect("server thread");
            r
        };
        pinned(&expired_elsewhere, expired_elsewhere.fingerprint, TLS13).expect("the pinned leaf passes");
        assert!(pinned(&expired_elsewhere, [7; 32], TLS13).is_err(), "another pin refuses");
        assert!(pinned(&expired_elsewhere, expired_elsewhere.fingerprint, TLS12).is_err(), "pin mode offers TLS 1.3 only");
    }

    /// `verified_fingerprint` over TCP, against a local TLS server in this
    /// task's port block (127.0.0.1:19300). Ignored by default, as every
    /// test in this crate that binds a port; run it outside the sandbox
    /// with `cargo test -p xmr-monero tls::tests -- --ignored`.
    #[test]
    #[ignore = "binds 127.0.0.1:19300"]
    fn e2e_verified_fingerprint_over_tcp() {
        let pki = TestPki::new("C2a TCP");
        let valid = pki.leaf(&["localhost"], false);
        let fp = valid.fingerprint;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 19300)).expect("bind 19300");
        let server = testing::serve(listener, valid, 2, "{}");
        let t = Duration::from_secs(5);
        assert_eq!(verified_fingerprint_with("localhost", 19300, pki.anchors(), t), Ok(fp));
        assert_eq!(verified_fingerprint_with("127.0.0.1", 19300, pki.anchors(), t), Err(CaRefusal::NotValidForName { seen: fp }));
        assert_eq!(server.join().expect("server"), 1, "one handshake completed, one refused");
        // Nothing listens any more: no certificate seen.
        let r = verified_fingerprint_with("127.0.0.1", 19300, pki.anchors(), t);
        assert!(matches!(r, Err(CaRefusal::Other { seen: None, .. })), "{r:?}");
    }
}
