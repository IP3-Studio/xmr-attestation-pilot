//! TLS to a daemon pinned to one certificate. The observer's own wallet RPC
//! child is reached the same way, pinned to the certificate made for that
//! start (`wallet.rs`).
//!
//! monerod serves TLS on its RPC port by default (`--rpc-ssl autodetect`),
//! usually with a self-signed certificate it generated itself. The alpha
//! therefore pins the SHA-256 of the server certificate's DER encoding, the
//! same fingerprint `monero-wallet-rpc --daemon-ssl-allowed-fingerprints`
//! checks (`epee/src/net_ssl.cpp`, `X509_digest` with SHA-256). No CA store
//! and no host name check are used: the pin is the whole trust decision.
//!
//! monerod's self-signed certificates are X.509 version 1, which webpki
//! refuses to parse. The handshake signature is therefore checked against
//! the public key taken from the pinned certificate itself, with rustls'
//! raw-public-key verifier, and only TLS 1.3 is offered (TLS 1.2 has no such
//! verifier; monerod's OpenSSL speaks 1.3).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ring, verify_tls13_signature_with_raw_key, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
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
}
