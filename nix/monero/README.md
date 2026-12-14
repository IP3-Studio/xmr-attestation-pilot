# Official Monero binaries: trust anchor

`nix/monero.nix` packages the official Monero v0.18.5.5 `monerod` and
`monero-wallet-rpc` for aarch64-darwin, x86_64-linux and aarch64-linux
(design D13, review-security L3).

| File | What |
|---|---|
| `hashes.txt` | binaryFate's clearsigned SHA256 list for v0.18.5.5, byte-identical to https://www.getmonero.org/downloads/hashes.txt on 12 Dec 2026 (sha256 `2e3c70c2…2512`). Signed 7 Dec 2026. |
| `binaryfate.asc` | binaryFate's public key, byte-identical to `utils/gpg_keys/binaryfate.asc` in monero-project/monero (master, 12 Dec 2026; sha256 `7dcb19c8…904c`). |
| `sources.nix` | version, pinned fingerprint, mirrors, and per-target archive name, folder and sha256. |
| `verify.sh` | the check `nix/monero.nix` runs as `signatureCheck`. |

## Pinned fingerprint

`81AC 591F E9C4 B65C 5806  AFC3 F0AF 4D46 2A0B DF92` (binaryFate <binaryfate@getmonero.org>, RSA 4096, created 12 Dec 2019).

Checked on 12 Dec 2026 against two independent sources, beyond the key file itself:

1. **getmonero.org verification guide**
   (https://www.getmonero.org/resources/user-guides/verification-allos-advanced.html):
   "Key fingerprint = 81AC 591F E9C4 B65C 5806  AFC3 F0AF 4D46 2A0B DF92".
2. **keys.openpgp.org** (`/vks/v1/by-fingerprint/81AC591F…DF92`): the key it
   serves has the same primary-key packet; its v4 fingerprint, computed
   from the packet, is `81AC591FE9C4B65C5806AFC3F0AF4D462A0BDF92`.

The key file from GitHub (above) gives the same fingerprint (`gpg --with-colons --fingerprint`).

## The check

`signatureCheck` (`nix build .#monero.signatureCheck`, or any build of `.#monero`):

1. `hashes.txt` must be one clearsigned block and nothing else.
2. `gpg --verify` must report exactly one good signature whose primary-key
   fingerprint (last `VALIDSIG` field) is the pinned one; no bad, expired or
   revoked signature.
3. For every target, the sha256 the `fetchurl` derivation really uses
   (read back from its `outputHash`, not from `sources.nix`) must be a line,
   byte for byte, of the text gpg verified.

So a PR that changes a sha256 or URL cannot pass without a new hashes.txt
signed by this key. Changing the fingerprint or key is a visible change to this
folder and must be re-checked against two sources as above.

## Updating Monero

1. Download the new `hashes.txt`; verify it with this key.
2. Change `version`, the archive names, folders and sha256s in `sources.nix`.
3. Replace `hashes.txt`; build `.#monero.signatureCheck` and `.#monero`.
4. Rerun the regtest suite: the TLS pinning behaviour was tested on 0.18.5.5 (design D13).
