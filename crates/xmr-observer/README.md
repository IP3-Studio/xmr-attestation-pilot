# xmr-observer and xmr-coordinator (phase C)

The observer service and the coordinator of the XMR attestation pilot alpha. The design is `../../spec/OBSERVER-v1-alpha.md` (revision 3, with revision 4's changes for the app's 0.2.1); read its section 1 for what an observer trusts and section 2 for the alpha's security gaps. In the alpha, every observer and the coordinator run on one Mac as one user. That is not independent observation, and the 3-of-5 threshold does not protect against a compromise of that account.

## Build and test

From `alpha/`:

```bash
CARGO_HOME=$PWD/.cargo-home cargo test --offline --workspace
```

Further tests are marked `#[ignore]`: the HTTP server over real sockets, the real `monero-wallet-rpc` behind its pinned TLS, and the coordinator's observer client against TLS test servers and impostors. They bind ports 47900 to 47999 on 127.0.0.1, so run them outside the sandbox:

```bash
CARGO_HOME=$PWD/.cargo-home cargo test --offline --workspace -- --ignored --test-threads 1
```

```bash
CARGO_HOME=$PWD/.cargo-home cargo build --offline --workspace
```

```bash
python3 -I scripts/phase_c_regtest.py
```

The last command runs every phase C scenario on a private regtest network. It uses seven official monerod processes, five observers, the coordinator and a payer wallet, all on 127.0.0.1, and takes about seven minutes. It prints one PASS or FAIL line per check, writes `run/phase-c/report.json`, and stops every process it started. Its ports are 18510 to 18575. Run it outside the sandbox, because it binds local ports.

## One observer

```bash
target/debug/xmr-observer init --data /path/to/observer-1
```

This creates the data directory with mode 0700, a BIP-340 signing key and an API token (both 0600), and the API's TLS identity: an ECDSA P-256 key (`secrets/api-tls.key.pem`, 0600) and a self-signed certificate (`api-tls.cert.pem`, 0644; it is public). It prints the public key. Put the public key into the deployment's observer set with `xmr-coordinator deployment`. The coordinator pins the API certificate:

```bash
target/debug/xmr-observer api-fingerprint --data /path/to/observer-1
```

This prints one line, the SHA-256 of the certificate's DER encoding in lowercase hex. If the data directory has no API identity yet, it creates one first, as `serve` does. An identity is never replaced once it exists, because clients pin it.

Then write `observer.json` in the data directory:

```json
{
  "observer_id": "observer-1",
  "network": "stagenet",
  "daemon": {"url": "https://node.example:38089", "tls_fingerprint": "<sha256 of the node's certificate>"},
  "cross_check_daemon": {"url": "https://other-operator.example:38081", "tls_fingerprint": "<...>"},
  "wallet_rpc_binary": "/abs/path/alpha/tools/monero-aarch64-apple-darwin11-v0.18.5.5/monero-wallet-rpc",
  "wallet_rpc_port": 18561,
  "api_port": 18571,
  "app_id": "xmr-attestation-pilot-alpha",
  "min_confirmations": "10",
  "max_amount_atomic": "100000000000000",
  "max_not_after_lez_height": "1000000",
  "max_tip_age_seconds": "1800",
  "restore_span_blocks": "21600",
  "recheck_seconds": "600",
  "deployment": {"threshold": 3, "set_epoch": "1", "observers": [], "observer_set_id": "<...>"},
  "notes": "free text"
}
```

Rules the loader enforces:

- A daemon on any host other than 127.0.0.1 must use `https://` with a pinned certificate fingerprint. Record the fingerprint at setup with `xmr-observer tls-fingerprint HOST:PORT`, and check it out of band where you can. If a node restarts with a new self-signed certificate, its observers answer `DaemonUnreachable` until the fingerprint is updated.
- Since 0.2.1, a daemon may instead be checked by its certificate authority: `{"url": "https://HOST:PORT", "tls_fingerprint": "", "tls_roots": "kernal"}` (or `"boldsuck"`), a root set compiled into `xmr-monero` (`crates/xmr-monero/src/roots/`). The client then checks the chain, the dates and the host name at every connection, and the observer pins its `monero-wallet-rpc` to the certificate it verified, re-pinning it when the node renews its certificate. `xmr-observer tls-verify HOST:PORT --roots kernal|boldsuck` prints one line, `{"valid":…,"fingerprint":…,"reason":…}`.
- Stagenet needs a `cross_check_daemon` from a different operator than the main daemon.
- `min_confirmations` is at least 10.
- The tip-age check may be off (`"0"`) only on regtest.
- `deployment.observer_set_id` must match the set it describes, and this observer's key must be in it.

Then start the observer:

```bash
target/debug/xmr-observer serve --data /path/to/observer-1
```

It prints `{"event":"ready",...}` once it listens on 127.0.0.1. `POST /v1/shutdown` stops it cleanly. Only one `serve` may run per data directory; it holds `observer.lock`. After a crash it stops the orphaned `monero-wallet-rpc` on its next start, but only if that process serves this observer's wallet port and directory.

The observer talks to its own `monero-wallet-rpc` only over TLS 1.3. The certificate is generated at each start and pinned, so another process that grabs the wallet port receives nothing.

The API (spec section 3) is served only over TLS 1.3, on 127.0.0.1 at `api_port`, with that certificate. Clients accept only the pinned certificate, and they complete the handshake, in which the observer proves it holds the certificate's key, before they send the token or any other request byte. So a process that takes the API port while the observer is down receives nothing: not the token, and not a bootstrap's view key. Inside TLS the API serves one request per connection. A POST needs a `Content-Length`; chunked bodies are refused. The whole request must arrive within 5 seconds, bodies are limited to 16 KiB, and at most 32 connections are open at once.

Requests run one at a time. Since 0.2.1, `GET /v1/health` is answered at once from the last computed health while a request or a pre-scan runs, with `"busy": {"request", "since"}` and `"as_of"`, and also while that health is younger than `recheck_seconds` (at most 60 s); otherwise it is computed, and waited for at most 15 s on stagenet (5 s in dev). A health queued while another was computed gets that one, and a request that waits goes before the idle health tick. A queued request whose client has gone is skipped. Each request line in the log carries its time and duration (spec section 3).

## The coordinator

`coordinator.json` holds:

- the network;
- the coordinator's own daemon (the same endpoint rules);
- `wallet_rpc_binary` and `wallet_rpc_port`;
- `app_id`, `confirmations_required` and `not_after_lez_height`;
- the same `deployment` block;
- for each observer, `{observer_id, api_url, tls_fingerprint, token_file}`;
- since 0.2.1, optionally `observer_timeout_seconds` (default 120): how long one request to one observer may take.

```json
"observers": [
  {"observer_id": "observer-1", "api_url": "https://127.0.0.1:18571",
   "tls_fingerprint": "<what api-fingerprint prints for observer-1>",
   "token_file": "/path/to/observer-1/secrets/api.token"}
]
```

`api_url` is exactly `https://127.0.0.1:PORT`, with the observer's `api_port`. The coordinator reaches each observer over TLS 1.3 and accepts only the certificate with that `tls_fingerprint`. A wrong certificate shows up as an `unreachable` reply, and nothing is sent. The configuration refuses `http://` URLs, and it refuses an observer id, URL, fingerprint or token file that appears twice: each entry must be a different observer. A `coordinator.json` written before the API moved to TLS lacks the fingerprints, so the coordinator refuses it. `python3 -I scripts/phase_c_stagenet.py setup` adds them to the stagenet setup. It creates an observer's API identity if that observer has none, and deletes nothing.

```bash
target/debug/xmr-coordinator deployment --threshold 3 --set-epoch 1 --observer observer-1=<pubkey> ...
```

```bash
target/debug/xmr-coordinator create --data DIR --amount 1234567890123
```

```bash
target/debug/xmr-coordinator bootstrap --data DIR --agreement ID
```

The funder pays the exact amount to the printed address. Then:

```bash
target/debug/xmr-coordinator candidate --data DIR --agreement ID
```

```bash
target/debug/xmr-coordinator attest --data DIR --agreement ID --wait 3600
```

```bash
target/debug/xmr-coordinator show --data DIR --agreement ID
```

`attest` writes `DIR/agreements/ID/attestation.json` once three observers have signed. Since 0.2.1, `bootstrap`, `candidate` and `attest` ask the observers in parallel, `candidate` and `attest` ask only the observers that accepted the bootstrap, and `attest` returns as soon as three have signed, without waiting for the rest. `bootstrap --skip observer-N` and `show --skip observer-N` (repeatable) leave that observer out: the app skips, at bootstrap, an observer that refused a later pass, and at `show`, one whose last health said busy (`show` then reports it as `{"skipped": "busy"}`). That file is the input phase D's relayer will publish on LEZ. Its `observer_replies`, like the replies `attest` prints, are the observers' answers about that statement hash. After a reorg flips the deposit view back, an observer's answer about the other block is not listed.

## Files with secrets

| Where | What |
|---|---|
| `<observer>/secrets/observer.key`, `api.token` | the signing key and the API token |
| `<observer>/secrets/api-tls.key.pem` | the API's TLS key (its certificate, `api-tls.cert.pem`, is public) |
| `<observer>/secrets/agreements/<id>.json` | the agreement's view key and wallet password; deleted by `POST /v1/agreements/<id>/close` |
| `<observer>/secrets/wallet-rpc.log` | `monero-wallet-rpc`'s log, which names addresses, amounts and txids |
| `<observer>/wallets/` | view-only wallet files |
| `<coordinator>/secrets/agreements/<id>.json` | the agreement's spend key, view key and wallet password |

Never share these. Before sharing any log or state file from `alpha/run/`, sanitize it: remove identities and addresses, and check it for secrets.
