# xmr-pilot

`xmr-pilot` is the supervisor behind the alpha's Basecamp app, `xmr_attestation_alpha`. The app's C++ backend starts it and talks to it over stdin and stdout. It runs the Monero side and calls LEZ:

- **Dev:** a regtest monerod, the payer's wallet RPC, five observers and the dev LEZ sequencer.
- **Stagenet:** the funder's wallet RPC, five observers on pinned public nodes, and the stagenet LEZ sequencer, started only when it is not running already.
- **The CLIs:** `xmr-coordinator`, `xmr-lez-admin` and `xmr-lez-relayer`, one process per command.

The design is `../../spec/APP-v1-alpha.md` (draft 3, with draft 4's 0.2.0 and draft 5's 0.2.1 changes), which binds:
- section 2 covers the process model, lifetime and the 6 s stop;
- section 3, the data layout and ports;
- section 4, the protocol;
- section 8, the tests.

This README only shows how to run the pilot. Where it and the spec differ, the spec wins.

## Running it

```bash
xmr-pilot serve --data <dir> --alpha <alpha dir>
```

- `--data`: the pilot's data folder. It is created with mode 0700 if it is missing. It holds `pilot.lock`, `dev/` and `stagenet/` (spec section 3).
- `--alpha`: the alpha folder. The programs come from `<alpha>/target/release`, the Monero binaries from the alpha's Monero folder, and stagenet's LEZ deployment from `<alpha>/run/lez`.
- Both options are required, each once, in any order. Any other argument exits with code 2 and prints a usage line on stderr.

These environment variables are read (spec section 3):
- `XMR_PILOT_PORT_BASE`: the port base B, default 18700, read at `start`. Test bases 19000-19999 work only with a `--data` under a temporary folder.
- `XMR_PILOT_PROGRAMS`: replaces `<alpha>/target/release` for all five release programs.
- `XMR_LEZ_BIN_DIR`: replaces dev's LEZ bin folder.

Normally the backend starts the pilot; you do not run it by hand. To try it by hand, use a scratch data folder under `$TMPDIR`, and never the app's real profile:

```bash
printf '%s\n' '{"id":"1","cmd":"status"}' | \
  xmr-pilot serve --data "$TMPDIR/pilot-try" --alpha "$PWD"
```

This prints the hello line and the reply to `status`. The pilot then reads the end of stdin, stops and exits 0.

## The protocol, in short

The protocol is spec section 4. That section lists every command, its fields and preconditions, the state object, the notices and the `children` event. In short:

- **Lines:** every line, in either direction, is one JSON object.
- **The first stdout line** is always the hello line:
  `{"event":"hello","protocol":2,"version":"0.2.1","fake":false,"package_version":"0.2.1","platform":"darwin-arm64","resources":"bundled"}`
- **Commands** come on stdin as `{"id":"<string>","cmd":"<name>",...}`. Each one gets exactly one reply on stdout, either `{"id":"<same>","ok":true,"result":{...}}` or `{"id":"<same>","ok":false,"error":"<short sentence>"}`. A command that starts long work replies once the work is accepted. Its progress shows in the `state` events, at most four a second.
- **A line that is not a valid command** still gets one error reply:
  - The id is the line's own `id` when that could be read: an unknown command, a missing or wrong field, a bad agreement id.
  - Otherwise the id is `null`, as in `{"id":null,"ok":false,"error":"not a JSON command (…)"}`. This covers a line that is not JSON, not an object, or not UTF-8; a line longer than 16384 bytes; and a missing or invalid `id`.
  - A backend should log an `id: null` reply as a protocol error. No command waits for it.
- **Blank lines** are ignored. A trailing `\r` is removed.
- **Errors and stderr:** error sentences, notices and the diagnostics on stderr are scrubbed. `<data>`, `<alpha>` and `~` replace those folders. Any other absolute path becomes `<path>`, and an address becomes `<address>`. No tool's text is passed on.

## 0.2.1 in short

Spec draft 5 has the details; in short:
- **Stagenet nodes, one by one.** At each stagenet start every node's certificate is checked on its own (`pins.rs`): kernal and boldsuck by their certificate authority with `xmr-observer tls-verify`, the monerodevs nodes by their pins with `tls-fingerprint`. An observer runs when both its nodes pass, and the stack starts when at least 3 can. The coordinator's and the funder's nodes fall back to other passing nodes. Each prefers a node reached at this start. `accept_node_pin` while the stack runs starts the observers that waited only for that node.
- **Agreements** remember the observers that took their bootstrap (`observers_in`) and are set up, gated on LEZ and closed with them. A refusal in the first bootstrap pass (every pass before the agreement is `bootstrapped`) fails the agreement; one in a later pass (from `bootstrapped` until the candidate is posted) leaves that observer out (`refused_later`) with a red alert.
- **Busy observers** show `busy` with what they are doing and since when; the health timeout is 20 s on stagenet and 10 s in dev. "Attested" comes before the observers' view is read, and that read skips busy observers. The LEZ gate waits up to 95 s in dev and 155 s on stagenet.
- **Older chains.** A LEZ chain made by a pre-release version is recognised before anything starts on the LEZ side (`lez_setup::chain_compat`), and `lez.sequencer_reason` says why a sequencer is not running.

## Lifetime and exit

- **`shutdown`:** the pilot replies `{}`, stops everything it started and exits 0.
- **End of stdin** (the backend died) and **a stdout nobody reads** do the same, without a reply.
- **The stop:** the stop itself is the engine's 6 s stop (spec section 2). Running LEZ CLIs are killed first. Then everything else is stopped in parallel, and SIGKILL goes to every child group still alive at 6.5 s.
- **Exit codes:**
  - 0 after `shutdown`, the end of stdin or a closed stdout;
  - 1 when the data or alpha folder cannot be used;
  - 2 for wrong arguments.

### One pilot per data folder

`<data>/pilot.lock` is held by the running pilot. A second `serve` on the same folder still prints its hello. It waits up to 10 s for a pilot that is still stopping, then refuses every command except `status`, `shutdown` and the end of stdin with "another xmr-pilot is using this data folder". Its state shows `stack.phase: "error"` with that reason, and it starts nothing.

## Building and testing

From `alpha/`, with `CARGO_HOME` set to `alpha/.cargo-home` and `--offline`, as every phase E task does:

```bash
cargo build --offline -p xmr-pilot
cargo test --offline -p xmr-pilot
```

There are two test binaries:
- **The crate's unit tests** (`src/*.rs`), run in the main binary.
- **`tests/supervision.rs`:** it compiles the same sources again and adds the process-supervision tests. Those use the fake children of `examples/fake_child.rs` and the ports 19400-19499. They need the Bash sandbox off: loopback listeners, `ps`, and signals to reparented processes.

`main.rs` puts `#[allow(dead_code)]` on ten modules. Their files still hold items that only tests use, or that nothing uses (P09's report lists them). Remove a module's line once its owner has cleaned them up.

## Source map

| File | What it holds |
|---|---|
| `main.rs` | `serve`: arguments, the stdin loop, `id: null` replies, `shutdown` and end of input |
| `protocol.rs` | Command parsing, the hello line, replies, notices and events |
| `outbox.rs` | The only writer of stdout. The state is throttled to four a second, and `children` is written only when it changes |
| `engine.rs` | The model, the command handlers, the stack worker, a running stack's threads and the LEZ controller |
| `stack.rs` | First-use setup, start, the 6 s stop, the stale sweep, `reset_dev` and the data lock |
| `layout.rs` | The data layout, the programs, the port base and blocks, and the stagenet nodes |
| `pins.rs` | The stagenet nodes' shipped and accepted certificates, and the per-node check before each stagenet start |
| `agreement.rs` | One agreement as tracked, and `pilot-state.json` |
| `state.rs` | The state's values and their JSON |
| `coordinator.rs` | Running `xmr-coordinator` |
| `lez.rs`, `lanes.rs`, `lez_setup.rs` | Running the LEZ tools, the two lanes and the gate, and dev or stagenet LEZ setup and the pause |
| `payment.rs`, `qr.rs` | Pay once, payment uncertain, and `reveal_payment` |
| `observer_api.rs` | The pinned-TLS client for the observers' API |
| `chain.rs`, `package.rs`, `procs.rs`, `util.rs`, `wording.rs` | Daemon reads, the package pre-check, child processes, scrubbing, and plain wording |
