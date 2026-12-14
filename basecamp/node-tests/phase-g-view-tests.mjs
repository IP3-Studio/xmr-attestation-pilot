import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { alpha, plain } from "./load-alpha.mjs";

// The 0.2.0 view (spec/APP-v1-alpha.md draft 4, section 6; phase G task B02):
// THIS COMPUTER, the developer override badge, the deployed image ids, the
// stagenet funder card (RS L4) and the stagenet first start's "about 4-5
// minutes". The last test runs the fake pilot and feeds its replies through
// the view's own parsers.

const HASH = "e".repeat(64);
const ACCOUNT = "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU";
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const STAGENET_ADDRESS = "5" + Array.from({ length: 94 }, (_, i) => B58[(i * 7) % 58]).join("");
const MAINNET_FORMAT = "4" + STAGENET_ADDRESS.slice(1);
const read = (rel) => readFileSync(new URL(rel, import.meta.url), "utf8");

function lez(fields = {}) {
  return {
    deployment: "stagenet", sequencer: "ok", started_here: true, height: "70", block_interval: "15s",
    zone_id: HASH, programs: { attest: ACCOUNT, consumer: ACCOUNT }, accounts: { admin: ACCOUNT, relayer: ACCOUNT },
    setup: { phase: "done", step: null, code_name: null, detail: "" },
    set: { observer_set_id: HASH, registered: true, allowed: true, in_consumer: true, ledger: null },
    app_paused: false, consumer: { configured: true, paused: false, min_threshold: 3, max_amount_atomic: "1" },
    ready: true, ...fields,
  };
}
function state(top = {}, lezFields = {}) {
  return alpha.parseState(JSON.stringify({
    mode: "stagenet", fake: false, alpha_dir_ok: true, port_base: 18700,
    stack: { phase: "running", detail: "", chain: null, auto_mine: false, funder: null, observers: [] },
    lez: lez(lezFields), agreements: [], ...top,
  }));
}
function qr(size = 21) {
  return { size, rows: Array.from({ length: size }, (_, r) => (r % 2 ? "10" : "01").repeat(size).slice(0, size)) };
}
function funderReply(fields = {}) {
  return JSON.stringify({ address: STAGENET_ADDRESS, uri: "monero:" + STAGENET_ADDRESS, qr: qr(), network: "stagenet",
                          balance: "1.500000000000", balance_atomic: "1500000000000",
                          note: "stagenet coins only; they have no value", ...fields });
}

test("THIS COMPUTER and the developer override badge", () => {
  assert.equal(alpha.LEZ_BADGE, "LEZ: STANDALONE · ONE SEQUENCER · THIS COMPUTER");
  assert.deepEqual(plain(alpha.overrideBadge(state())), { visible: false, text: "DEVELOPER OVERRIDE", tone: "warn" });
  const o = state({ override: true, overrides: ["XMR_PILOT_BIN", "XMR_FAKE_MODE", "/Users/x/alpha", "xmr_lower", 7] });
  assert.equal(alpha.overrideBadge(o).visible, true);
  // Names only, and only XMR_* names: never a value or a path.
  assert.deepEqual(plain(o.overrides), ["XMR_PILOT_BIN", "XMR_FAKE_MODE"]);
  assert.equal(alpha.overrideBadge(state({ override: "true" })).visible, false, "only true");
  assert.equal(state().override, false);
});

test("the error card's missing list never carries a path", () => {
  const s = state({ alpha_dir_ok: false, missing: ["monerod (writable by group or others)", "/Users/someone/x/monerod", 3] });
  assert.deepEqual(plain(s.missing), ["monerod (writable by group or others)", "[path]"]);
  assert.equal(s.alpha_dir_ok, false);
});

test("the LEZ panel's deployed image ids: 64 hex only", () => {
  const ids = { attest: ACCOUNT, consumer: ACCOUNT, attest_image: "AB".repeat(32), consumer_image: "cd".repeat(32) };
  const p = state({}, { programs: ids }).lez.programs;
  assert.equal(p.attest_image, "ab".repeat(32));
  assert.equal(p.consumer_image, "cd".repeat(32));
  for (const bad of ["ab".repeat(31), "zz".repeat(32), "/Users/x", ACCOUNT, 5, null])
    assert.equal(state({}, { programs: { ...ids, attest_image: bad } }).lez.programs.attest_image, "", String(bad));
  assert.equal(state().lez.programs.attest_image, "", "a pilot without image ids shows none");
  const env = read("../src/qml/EnvironmentCard.qml");
  assert.match(env, /key: "attestImage", label: qsTr\("P's image id"\), value: lez\.programs\.attest_image/);
  assert.match(env, /key: "consumerImage", label: qsTr\("C's image id"\), value: lez\.programs\.consumer_image/);
});

test("funder card: stagenet only, a stagenet address, monero:<address> with no amount", () => {
  assert.equal(alpha.FUNDER_NO_VALUE, "stagenet coins only; they have no value");
  const f = alpha.parseFunder(funderReply(), "stagenet");
  assert.equal(f.ok, true);
  assert.equal(f.address, STAGENET_ADDRESS);
  assert.equal(f.uri, "monero:" + STAGENET_ADDRESS);
  assert.equal(f.qr.size, 21);
  assert.equal(f.balance_xmr, "1.500000000000");
  // Never in dev, whatever the pilot answers (RS L4).
  assert.equal(alpha.parseFunder(funderReply(), "dev").ok, false);
  assert.equal(alpha.parseFunder(funderReply(), "").ok, false);
  // A mainnet-format address (regtest uses mainnet prefixes) is never shown.
  const main = alpha.parseFunder(funderReply({ address: MAINNET_FORMAT, uri: "monero:" + MAINNET_FORMAT }), "stagenet");
  assert.equal(main.ok, false);
  assert.equal(JSON.stringify(main).includes(MAINNET_FORMAT), false);
  assert.equal(alpha.parseFunder(funderReply({ network: "mainnet" }), "stagenet").ok, false);
  // A link with an amount, or for another address, loses its link and QR.
  const amount = alpha.parseFunder(funderReply({ uri: "monero:" + STAGENET_ADDRESS + "?tx_amount=1" }), "stagenet");
  assert.equal(amount.ok, true);
  assert.equal(amount.uri, "");
  assert.equal(amount.qr, null);
  // The draft 3 reply ({address} only) still shows the address, without a QR.
  const old = alpha.parseFunder(JSON.stringify({ address: STAGENET_ADDRESS }), "stagenet");
  assert.equal(old.ok, true);
  assert.equal(old.qr, null);
  // Errors pass noPath; garbage is an error.
  const err = alpha.parseFunder(JSON.stringify({ error: "no funder in /Users/someone/data" }), "stagenet");
  assert.deepEqual(plain(err), { ok: false, error: "no funder in [path]" });
  assert.equal(alpha.parseFunder("not json", "stagenet").ok, false);
  const env = read("../src/qml/EnvironmentCard.qml");
  assert.match(env, /objectName: "xmrAlpha\.funderCard"\n\s+Layout\.fillWidth: true\n\s+visible: card\.stagenet/);
  assert.match(env, /objectName: "xmrAlpha\.funderNoValue"[\s\S]{0,80}text: Alpha\.FUNDER_NO_VALUE/);
  assert.match(env, /objectName: "xmrAlpha\.funderQr"/);
  assert.match(read("../src/qml/Main.qml"), /var f = Alpha\.parseFunder\(json, root\.st\.mode\)/);
});

test("stagenet's own setup: about 4-5 minutes, the setup steps, Try again, no Register", () => {
  const notStarted = state({}, { setup: { phase: "not_started" }, set: { registered: false }, ready: false });
  assert.match(alpha.stagenetSetupLine(notStarted), /about 4-5 minutes/);
  assert.equal(alpha.lezStateBadge(notStarted).text, "LEZ SETTING UP");
  assert.equal(alpha.createGate(notStarted).reason, "LEZ is setting up");
  const running = state({}, { setup: { phase: "running", step: "deploy" }, ready: false });
  assert.match(alpha.stagenetSetupLine(running), /about 4-5 minutes/);
  assert.equal(alpha.stagenetSetupLine(state()), "", "done");
  assert.equal(alpha.stagenetSetupLine(state({ mode: "dev" }, { deployment: "dev", setup: { phase: "running" } })), "");
  const failed = state({}, { setup: { phase: "failed", step: "allow-set", code_name: "AllowListFull" }, ready: false });
  assert.equal(alpha.canRetrySetup(failed), true);
  assert.equal(alpha.lezStateBadge(failed).text, "LEZ SETUP FAILED");
  assert.equal(alpha.canResetDev(state({ stack: { phase: "stopped" } })), false, "no reset for stagenet");
  // install-programs; a draft 3 pilot's build-programs takes the same place.
  assert.equal(alpha.LEZ_SETUP_STEPS[1], "install-programs");
  const old = state({ mode: "dev" }, { deployment: "dev", setup: { phase: "running", step: "build-programs" }, ready: false });
  assert.equal(old.lez.setup.step, "install-programs");
  assert.deepEqual(plain(alpha.lezSetupSteps(old).map((x) => x.status)).slice(0, 3), ["done", "busy", "pending"]);
  const env = read("../src/qml/EnvironmentCard.qml");
  assert.equal(env.includes("xmrAlpha.lez.register"), false, "Register on LEZ is gone in 0.2.0");
  assert.match(env, /visible: \(card\.dev \|\| card\.stagenet\) && card\.hasLez/);
  assert.match(env, /text: Alpha\.stagenetSetupLine\(card\.st\)/);
  assert.match(env, /visible: card\.dev && !card\.confirmingReset/);
});

test("Main.qml: the override badge and the package's error card", () => {
  const qml = read("../src/qml/Main.qml");
  assert.match(qml, /objectName: "xmrAlpha\.overrideBadge"\n\s+readonly property var badge: Alpha\.overrideBadge\(root\.st\)/);
  assert.equal(qml.includes("cargo build --release"), false);
  assert.match(qml, /Reinstall XMR Attestation \(Alpha\) from the catalogue in Basecamp/);
});

// The fake pilot, run as the UI tests run it: its 0.2.0 hello, its
// funder_details and its state's image ids, through the view's parsers.
test("the fake pilot's 0.2.0 hello, funder_details and image ids parse in the view", { timeout: 30000 }, async () => {
  const root = mkdtempSync(join(process.env.TMPDIR || tmpdir(), "xmr-b02-node-"));
  const data = join(root, "data");
  const plugin = join(root, "plugin");
  mkdirSync(data);
  mkdirSync(plugin);
  const fake = new URL("../fake-pilot/xmr-pilot-fake", import.meta.url).pathname;
  const child = spawn("/usr/bin/python3", ["-I", fake, "serve", "--data", data, "--resources", plugin, "--port-base", "19060"], {
    env: { PATH: "/usr/bin:/bin", HOME: root, TMPDIR: root, XMR_FAKE_MODE: "stagenet", XMR_FAKE_TICK: "0.05" },
    stdio: ["pipe", "pipe", "inherit"],
  });
  const lines = [];
  let wake = null;
  createInterface({ input: child.stdout }).on("line", (l) => { lines.push(JSON.parse(l)); if (wake) wake(); });
  const until = async (pred, what) => {
    const end = Date.now() + 15000;
    for (;;) {
      const hit = lines.find(pred);
      if (hit) return hit;
      if (Date.now() > end) throw new Error("fake pilot: no " + what);
      await new Promise((r) => { wake = r; setTimeout(r, 200); });
    }
  };
  const send = (id, cmd) => child.stdin.write(JSON.stringify({ id, cmd }) + "\n");
  try {
    const hello = await until((l) => l.event === "hello", "hello");
    assert.equal(hello.package_version, "0.2.0");
    assert.equal(hello.resources, "bundled");
    assert.match(hello.platform, /^(darwin|linux)-(arm64|aarch64|x86_64)$/);
    send("f1", "funder_details");
    const reply = await until((l) => l.id === "f1", "funder_details reply");
    const f = alpha.parseFunder(JSON.stringify(reply.result), "stagenet");
    assert.equal(f.ok, true, JSON.stringify(f));
    assert.equal(f.uri, "monero:" + f.address);
    assert.ok(f.qr && f.qr.runs.length > 0, "QR runs");
    assert.equal(reply.result.note, alpha.FUNDER_NO_VALUE);
    const first = alpha.parseState(JSON.stringify((await until((l) => l.event === "state", "state")).state));
    assert.match(alpha.stagenetSetupLine(first), /about 4-5 minutes/);
    send("s1", "start");
    const ready = await until((l) => l.event === "state" && l.state.lez && l.state.lez.ready, "LEZ ready");
    const s = alpha.parseState(JSON.stringify(ready.state));
    assert.match(s.lez.programs.attest_image, /^[0-9a-f]{64}$/);
    assert.match(s.lez.programs.consumer_image, /^[0-9a-f]{64}$/);
    assert.equal(s.port_base, 19060);
    send("d1", "shutdown");
    await until((l) => l.id === "d1", "shutdown reply");
  } finally {
    child.kill("SIGKILL");
    rmSync(root, { recursive: true, force: true });
  }
});
