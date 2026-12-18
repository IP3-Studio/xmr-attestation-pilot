# Compiled-in trust anchors (`crate::tls::Roots`)

The CA check of a daemon's certificate (`tls.rs`, design 0.2.1 D5-B and D6)
uses one root set per CA-checked node. The roots are compiled into the
programs; no file is shipped and no system store is read.

| `Roots` | Endpoint `tls_roots` | Anchors | Node it is for |
|---|---|---|---|
| `Kernal` | `"kernal"` | `webpki_roots::TLS_SERVER_ROOTS` (Mozilla's set, webpki-roots 1.0.12 in Cargo.lock) | `stagenet.xmr.kernal.eu` |
| `Boldsuck` | `"boldsuck"` | `cacert.crt` in this folder | `xmr-lux.boldsuck.org` |

Either set is only ever used together with the host name check: a
certificate passes when it chains to one of the set's anchors, is within its
dates, has the server-auth purpose, and names the host in its SAN.

## `cacert.crt`

Two certificates, both used as trust anchors:

1. **CAcert Class 3 Root** (an intermediate under the class 1 root; serial
   `14E228`, 19 Apr 2021 to 17 Apr 2031, RSA 4096, signed sha512WithRSA).
   SHA-256 of the DER: `1bc5a61a2c0c0132c52b284f3da0d8dacf717a0f6c1ddf81d80b36eee4442869`;
   SHA-1 `D8:A8:3A:64:11:7F:FD:21:94:FE:E1:98:3D:D2:5C:7B:32:A8:FF:C8`.
2. **CA Cert Signing Authority** (CAcert's class 1 root, self-signed;
   serial `0F`, 30 Mar 2003 to 29 Mar 2033, RSA 4096, sha256WithRSA).
   SHA-256 of the DER: `07edbd824a4988cfef4215da20d48c2b41d71529d7c900f570926f277cc230c5`;
   SHA-1 `DD:FC:DA:54:1E:75:77:AD:DC:A8:7E:88:27:A9:8A:50:60:32:52:A5`.

The class 3 certificate is an anchor in its own right because boldsuck's
server sends only its leaf (read on 17 Dec 2026), and webpki builds a chain
only from the certificates the server sends and the anchors.

**Provenance (17 Dec 2026, task C2a).** www.cacert.org could not be reached
from this machine that day (connection refused). The two certificates were
taken from, and checked against:
- openSUSE's package `ca-certificates-cacert-1-23.10.noarch.rpm`
  (download.opensuse.org, Tumbleweed `oss/noarch`), files
  `/usr/share/pki/trust/anchors/CAcert_class3.pem` and `CAcert_class1.pem`;
- Arch Linux's AUR package `ca-certificates-cacert` (pkgver 20250125), whose
  PKGBUILD downloads `http://www.cacert.org/certs/CAcert_Class3Root_x14E228.crt`
  and `root_X0F.crt` and pins their SHA-512. The same certificates, written
  as 64-column PEM with cacert.org's trailing newlines, give exactly those
  SHA-512s (`c888b58d…27dc5e` and `f04eb3ff…3fe9c7`).

OpenSSL 3.6.2 verifies the class 3 certificate under the class 1 root, and
boldsuck's live leaf (`CN=xmr-lux.boldsuck.org`, to 17 Aug 2028, SHA-256
`9d830cdf…fe320a`, the shipped pin) under the class 3 certificate with the
host name `xmr-lux.boldsuck.org` and the sslserver purpose.

The file holds only PEM blocks: comments live here, not in it. It is named
`.crt`, not `.pem`, because the repository ignores `*.pem` (private keys).
