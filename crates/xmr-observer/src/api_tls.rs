//! The observer API's TLS identity (review finding HTTP-3).
//!
//! Every API client sends the bearer token, and the coordinator's bootstrap
//! carries an agreement's private view key. Over plain loopback HTTP, any
//! local process, another user's included, that took the API port while the
//! observer was down would receive both and could answer in the observer's
//! name. The API is therefore served only over TLS 1.3 with a key and a
//! self-signed certificate that the observer keeps for its lifetime, and its
//! clients pin the SHA-256 of that certificate's DER encoding (`xmr-observer
//! api-fingerprint`). They complete the handshake, in which the server proves
//! that it holds the key, before they write a request byte.
//!
//! - `<data>/secrets/api-tls.key.pem`, mode 0600: an ECDSA P-256 key (PKCS#8).
//! - `<data>/api-tls.cert.pem`, mode 0644: the self-signed certificate (public).
//!
//! `init` creates the pair; `serve` and `api-fingerprint` create it when both
//! files are absent (an observer initialised before the API had TLS). Nothing
//! ever replaces a file of the pair, because clients pin the certificate:
//! with only one of the two present the observer refuses to start, and an
//! operator restores the missing file, or removes the other to make a new
//! identity that every client must pin again. The key is written first and
//! the certificate last, each with `O_EXCL`, so two processes creating at
//! once cannot mix two pairs; the slower one stops at the key.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::NoServerSessionStorage;
use rustls::ServerConfig;
use zeroize::Zeroizing;

use crate::store::read_secret;

const KEY_FILE: &str = "api-tls.key.pem";
const CERT_FILE: &str = "api-tls.cert.pem";

/// The API's identity, ready to serve.
pub struct ApiIdentity {
    /// SHA-256 of the certificate's DER encoding: what clients pin.
    pub fingerprint: [u8; 32],
    /// TLS 1.3 only, with this certificate, no client certificates and no
    /// session resumption.
    pub server: Arc<ServerConfig>,
}

fn key_path(dir: &Path) -> PathBuf {
    dir.join("secrets").join(KEY_FILE)
}

fn cert_path(dir: &Path) -> PathBuf {
    dir.join(CERT_FILE)
}

/// Whether `path` exists; an error other than "not found" is not an answer.
fn present(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// The observer's API identity in `dir`, created if neither file exists.
/// `dir` and `dir/secrets` must exist (`init` makes them).
pub fn open_or_create(dir: &Path) -> Result<ApiIdentity, String> {
    let (key, cert) = (key_path(dir), cert_path(dir));
    match (present(&key)?, present(&cert)?) {
        (true, true) => {}
        (false, false) => create(&key, &cert)?,
        (true, false) => {
            return Err(format!(
                "{} exists but {} does not: restore the certificate, or remove the key to make a new API identity, \
                 which every client must then pin again (xmr-observer api-fingerprint)",
                key.display(),
                cert.display()
            ))
        }
        (false, true) => {
            return Err(format!(
                "{} exists but {} does not: restore the key, or remove the certificate to make a new API identity, \
                 which every client must then pin again (xmr-observer api-fingerprint)",
                cert.display(),
                key.display()
            ))
        }
    }
    open(&key, &cert)
}

fn create(key_path: &Path, cert_path: &Path) -> Result<(), String> {
    let err = |e: rcgen::Error| format!("API TLS certificate: {e}");
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(err)?;
    let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).map_err(err)?.self_signed(&key).map_err(err)?;
    // The key first: a certificate on disk means that its key is complete.
    write_new(key_path, Zeroizing::new(key.serialize_pem()).as_bytes(), 0o600)?;
    write_new(cert_path, cert.pem().as_bytes(), 0o644).inspect_err(|_| {
        // No client can have pinned a certificate that was never written,
        // so a failed creation leaves nothing behind to refuse the next one.
        let _ = fs::remove_file(key_path);
    })
}

/// Writes a file that must not exist yet (`O_EXCL`, which also refuses to
/// follow a link planted at `path`) with `mode`, and makes it and its
/// directory entry durable before returning: a certificate that clients
/// pinned must survive a power loss.
fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    let at = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut f = OpenOptions::new().write(true).create_new(true).mode(mode).open(path).map_err(|e| match e.kind() {
        ErrorKind::AlreadyExists => format!("{}: another process is creating the API identity; try again", path.display()),
        _ => at(e),
    })?;
    let parent = path.parent().ok_or_else(|| format!("{}: no parent directory", path.display()))?;
    // The umask may have taken bits off `mode`; the certificate is public.
    let written = f
        .set_permissions(fs::Permissions::from_mode(mode))
        .and_then(|_| f.write_all(bytes))
        .and_then(|_| f.sync_all())
        .and_then(|_| File::open(parent)?.sync_all());
    written.map_err(|e| {
        // A file cut short is not left for a later start to trip over.
        let _ = fs::remove_file(path);
        at(e)
    })
}

fn open(key_path: &Path, cert_path: &Path) -> Result<ApiIdentity, String> {
    // read_secret refuses a key that group or others can read.
    let key_pem = read_secret(key_path)?;
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(|e| format!("{}: {e}", key_path.display()))?;
    let cert_pem = fs::read(cert_path).map_err(|e| format!("{}: {e}", cert_path.display()))?;
    let cert = CertificateDer::from_pem_slice(&cert_pem).map_err(|e| format!("{}: {e}", cert_path.display()))?;
    let fingerprint = xmr_monero::tls::fingerprint(cert.as_ref());
    // rustls refuses a key that is not the certificate's.
    let server = server_config(cert, key).map_err(|e| format!("{} with {}: {e}", cert_path.display(), key_path.display()))?;
    Ok(ApiIdentity { fingerprint, server })
}

/// rustls' ring provider, as in `xmr_monero::tls`: deprecated upstream only
/// because it lacks post-quantum key exchange; the alternative (aws-lc-rs)
/// needs CMake to build.
#[allow(deprecated)]
fn server_config(cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> Result<Arc<ServerConfig>, rustls::Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)?;
    // One request per connection leaves nothing to resume, and a resumed
    // session would show the client no certificate to check against its pin.
    cfg.session_storage = Arc::new(NoServerSessionStorage {});
    cfg.send_tls13_tickets = 0;
    Ok(Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    //! Handshakes run over socketpairs, so these tests bind no port (the
    //! Bash sandbox forbids it).

    use super::*;
    use std::io::Read;
    use std::net::Ipv4Addr;
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::thread;
    use std::time::Duration;

    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, ClientConnection, ServerConnection, StreamOwned};

    fn temp_data_dir() -> PathBuf {
        static N: AtomicU32 = AtomicU32::new(0);
        let d = std::env::temp_dir().join(format!("xmr-observer-api-tls-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("secrets")).expect("data dir");
        d
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).expect("metadata").permissions().mode() & 0o777
    }

    /// A handshake between `client` and a server with `server`, over a
    /// socketpair; the client's error, if any.
    fn handshake(client: Arc<ClientConfig>, server: Arc<ServerConfig>) -> Result<(), String> {
        let (c, s) = UnixStream::pair().expect("socketpair");
        for sock in [&c, &s] {
            sock.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
        }
        let srv = thread::spawn(move || {
            let mut tls = StreamOwned::new(ServerConnection::new(server).expect("server"), s);
            let _ = tls.conn.complete_io(&mut tls.sock);
            let _ = tls.read(&mut [0u8; 1]);
        });
        let name = ServerName::from(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST));
        let mut tls = StreamOwned::new(ClientConnection::new(client, name).map_err(|e| e.to_string())?, c);
        let result = tls.conn.complete_io(&mut tls.sock).map(drop).map_err(|e| e.to_string());
        drop(tls);
        srv.join().expect("server thread");
        result
    }

    #[test]
    fn the_identity_is_created_once_and_then_kept() {
        let dir = temp_data_dir();
        let first = open_or_create(&dir).expect("created");
        assert_eq!(mode(&key_path(&dir)), 0o600);
        assert_eq!(mode(&cert_path(&dir)), 0o644);
        // The certificate on disk is the one pinned, and it is what serves.
        let pem = fs::read(cert_path(&dir)).unwrap();
        let der = CertificateDer::from_pem_slice(&pem).unwrap();
        assert_eq!(xmr_monero::tls::fingerprint(der.as_ref()), first.fingerprint);
        let again = open_or_create(&dir).expect("opened");
        assert_eq!(again.fingerprint, first.fingerprint);
        let pinned = xmr_monero::tls::pinned_config(first.fingerprint).unwrap();
        assert_eq!(handshake(pinned.clone(), again.server.clone()), Ok(()));
        // Another observer's identity does not pass this pin.
        let other = open_or_create(&temp_data_dir()).expect("another");
        assert_ne!(other.fingerprint, first.fingerprint);
        let refused = handshake(pinned, other.server).expect_err("another certificate");
        assert!(refused.contains("pinned fingerprint"), "{refused}");
    }

    #[test]
    fn half_an_identity_is_never_replaced() {
        for missing in [cert_path as fn(&Path) -> PathBuf, key_path] {
            let dir = temp_data_dir();
            let pinned = open_or_create(&dir).expect("created").fingerprint;
            let gone = missing(&dir);
            let saved = fs::read(&gone).unwrap();
            fs::remove_file(&gone).unwrap();
            for _ in 0..2 {
                let err = open_or_create(&dir).err().expect("half an identity is refused");
                assert!(err.contains("does not") && err.contains("pin again"), "{err}");
            }
            // Nothing was written in its place, and restoring it is enough.
            assert!(!gone.exists());
            fs::write(&gone, saved).unwrap();
            fs::set_permissions(&gone, fs::Permissions::from_mode(if gone == key_path(&dir) { 0o600 } else { 0o644 })).unwrap();
            assert_eq!(open_or_create(&dir).expect("restored").fingerprint, pinned);
        }
    }

    #[test]
    fn a_failed_creation_leaves_nothing_behind() {
        let dir = temp_data_dir();
        // The certificate cannot be written: the key written before it goes.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
        let err = open_or_create(&dir).err().expect("no certificate can be written");
        assert!(err.contains(CERT_FILE), "{err}");
        assert!(!key_path(&dir).exists(), "a key without its certificate was left");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        open_or_create(&dir).expect("created once writing works");
    }

    #[test]
    fn a_readable_or_foreign_key_is_refused() {
        let dir = temp_data_dir();
        open_or_create(&dir).expect("created");
        fs::set_permissions(key_path(&dir), fs::Permissions::from_mode(0o644)).unwrap();
        let err = open_or_create(&dir).err().expect("a key others can read");
        assert!(err.contains("mode must be 0600"), "{err}");
        fs::set_permissions(key_path(&dir), fs::Permissions::from_mode(0o600)).unwrap();
        // A key that is not the certificate's: rustls refuses the pair.
        let other = temp_data_dir();
        open_or_create(&other).expect("another");
        fs::copy(key_path(&other), key_path(&dir)).unwrap();
        let err = open_or_create(&dir).err().expect("a key that does not match");
        assert!(err.contains("api-tls.cert.pem with"), "{err}");
    }

    #[test]
    fn only_tls_1_3_is_served() {
        let identity = open_or_create(&temp_data_dir()).expect("created");
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        // A TLS 1.2-only client that trusts anything still gets no session.
        #[derive(Debug)]
        struct AnyCert(Arc<rustls::crypto::CryptoProvider>);
        impl rustls::client::danger::ServerCertVerifier for AnyCert {
            fn verify_server_cert(
                &self,
                _: &CertificateDer<'_>,
                _: &[CertificateDer<'_>],
                _: &ServerName<'_>,
                _: &[u8],
                _: rustls::pki_types::UnixTime,
            ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _: &[u8],
                _: &CertificateDer<'_>,
                _: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(
                &self,
                _: &[u8],
                _: &CertificateDer<'_>,
                _: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                self.0.signature_verification_algorithms.supported_schemes()
            }
        }
        let tls12 = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCert(provider)))
            .with_no_client_auth();
        let err = handshake(Arc::new(tls12), identity.server).expect_err("TLS 1.2 is refused");
        assert!(err.contains("ProtocolVersion"), "{err}");
    }
}
