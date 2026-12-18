import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { alpha, plain } from "./load-alpha.mjs";

// Round 3 of phase G (task U02): the view's side of
// - R3-D3, a node certificate that changed: the question, its texts, and an
//   answer only after a confirmation (state's node_pins from the backend);
// - R3-D4, "this computer" in the view's strings and the alpha badge;
// - R3-D5, the operator commands composed from the pilot's lez.admin, each
//   run here verbatim by sh, zsh and bash (each one installed) against a
//   stand-in xmr-lez-admin;
// - R3-D7, the step labels for install-programs and the old build-programs;
// - the fake pilot's lez.admin, image ids and certificate question, live.

const HASH = "e".repeat(64);
const SET = "5e".repeat(32);
const AID = "c".repeat(64);
const ACCOUNT = "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU";
const FP_OLD = "1490714500eb04ffc91fd7b7e6844f85c2771583868cddfbafebca469522d65b";
const FP_NEW = "0123456789abcdef".repeat(4);
const read = (rel) => readFileSync(new URL(rel, import.meta.url), "utf8");

function lez(fields = {}) {
  return {
    deployment: "stagenet", sequencer: "ok", started_here: true, height: "70", block_interval: "15s",
    zone_id: HASH, programs: { attest: ACCOUNT, consumer: ACCOUNT }, accounts: { admin: ACCOUNT, relayer: ACCOUNT },
    setup: { phase: "done", step: null, code_name: null, detail: "" },
    set: { observer_set_id: SET, registered: true, allowed: true, in_consumer: true, ledger: null },
    app_paused: false, consumer: { configured: true, paused: true, min_threshold: 3, max_amount_atomic: "10000000000000" },
    ready: true, ...fields,
  };
}
function marked(kind) {
  return {
    agreement_id: AID, amount_atomic: "880000000000", created_at: 1, stage: "attested", detail: "", txid: "f".repeat(64),
    confirmations: 10, k: 10, pay: { state: "sent", txid: "f".repeat(64) },
    marks: { suspect_reorg: kind === "reorg", equivocation: kind === "equivocation", pause: "applied" },
    observers: [], package: { statement_hash: HASH, approvals: 3, verified: true, observers: [] }, alerts: [], lez: null,
  };
}
function state(top = {}, lezFields = {}) {
  return alpha.parseState(JSON.stringify({
    mode: "stagenet", fake: false, alpha_dir_ok: true, port_base: 18700,
    stack: { phase: "running", detail: "", chain: null, auto_mine: false, funder: null, observers: [] },
    lez: lez(lezFields), agreements: [], ...top,
  }));
}
function pin(fields = {}) {
  return { mode: "stagenet", node: "monerodevs-1", host: "node.monerodevs.org:38089", expected: FP_OLD, got: FP_NEW, ...fields };
}
// A pin as the view parses it: 0.2.1 adds reason ("" for a pinned node).
function parsed(fields = {}) {
  return { ...pin(fields), reason: "" };
}

// A folder with a space and a quote, as an install's paths may have.
function scratch(tag) {
  return mkdtempSync(join(tmpdir(), `xmr-u02-${tag} it's-`));
}
const shq = (s) => "'" + s.replace(/'/g, "'\\''") + "'";
// A stand-in xmr-lez-admin: writes each argument on its own line to the file
// $XMR_U02_ARGV names, so a test sees exactly the words the shell passed.
function standIn(dir) {
  mkdirSync(dir, { recursive: true });
  const path = join(dir, "xmr-lez-admin");
  writeFileSync(path, "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$XMR_U02_ARGV\"\n");
  chmodSync(path, 0o755);
  return path;
}
// Runs one command line as a user would paste it, from another folder, and
// returns the stand-in's argument list.
function runAs(shell, line, cwd, argvFile) {
  rmSync(argvFile, { force: true });
  execFileSync(shell, ["-c", line], { cwd, env: { PATH: "/usr/bin:/bin", XMR_U02_ARGV: argvFile }, stdio: "pipe" });
  return readFileSync(argvFile, "utf8").split("\n").slice(0, -1);
}
// The shells a user may paste into: sh, zsh (macOS's default) and bash, each
// one that is installed. sh must be there; a missing zsh or bash is skipped
// with a printed reason (R4-D2: the ubuntu-24.04 CI runner has no zsh).
const SHELLS = ["/bin/sh", "/bin/zsh", "/bin/bash"];
function shellsHere(t) {
  const here = SHELLS.filter((s) => existsSync(s));
  assert.ok(here.includes("/bin/sh"), "no /bin/sh here");
  for (const s of SHELLS.filter((s) => !here.includes(s)))
    t.diagnostic(`skipped in ${s}: it is not installed here`);
  return here;
}

// ------------------------------------------------------------- R3-D4

test("R3-D4: this computer in the badge, the 7.5 fallbacks and the pre-checked line; no Mac in any view string", () => {
  assert.equal(alpha.ALPHA_BADGE, "ALPHA · ONE OPERATOR · ONE COMPUTER");
  assert.equal(alpha.LEZ_BADGE, "LEZ: STANDALONE · ONE SEQUENCER · THIS COMPUTER");
  assert.equal(alpha.lezShownAs("publish", { stage: "published", block: "61", code_name: "" }),
               "accepted by LEZ (one sequencer on this computer), block 61");
  assert.equal(alpha.lezShownAs("consume", { stage: "already_consumed", block: "", code_name: "" }),
               "already accepted by LEZ (one sequencer on this computer)");
  assert.equal(alpha.precheckedLine({ package: { approvals: 3, verified: true } }),
               "Pre-checked here: 3 observer approvals verified on this computer");
  // Every string literal of the view's files: no "Mac" (comments may name it).
  const files = ["Main.qml", "EnvironmentCard.qml", "AgreementCard.qml", "NewAgreementCard.qml", "ObserverRow.qml",
                 "PaymentPanel.qml", "QrCode.qml", "alpha.js"];
  for (const f of files) {
    // Whole-line comments left out (they may quote the old wording).
    const src = read(`../src/qml/${f}`).split("\n").filter((l) => !/^\s*\/\//.test(l)).join("\n");
    const literals = src.match(/"(?:[^"\\\n]|\\.)*"/g) || [];
    const bad = literals.filter((l) => /\bMac\b|\bMAC\b/.test(l));
    assert.deepEqual(bad, [], `${f}: ${bad.join(" | ")}`);
  }
  // The limits texts, word for word but for "this computer".
  const main = read("../src/qml/Main.qml");
  for (const t of ["LEZ here is one standalone sequencer on this computer. It runs the programs for real,",
                   "Nothing on this computer is private or proven.",
                   "All five observers and the coordinator run on this computer as one user: this shows the 3-of-5 mechanics, not independent observation.",
                   "Not an official Logos app. Demo and research only, test coins only, no guarantees: use at your own risk."])
    assert.ok(main.includes(t), t);
  assert.ok(read("../src/qml/AgreementCard.qml").includes("This computer's re-check of the package did not pass: do not use it."));
});

// ------------------------------------------------------------- R3-D7

test("R3-D7: step 2 is install-programs; build-programs is read as it and gets the same label", () => {
  assert.equal(alpha.LEZ_SETUP_STEPS[1], "install-programs");
  const s = state({}, { setup: { phase: "failed", step: "build-programs", code_name: "X", detail: "" } });
  assert.equal(s.lez.setup.step, "install-programs");
  assert.deepEqual(plain(alpha.lezSetupSteps(s)).map((x) => x.status),
                   ["done", "failed", "pending", "pending", "pending", "pending", "pending", "pending"]);
  const card = read("../src/qml/EnvironmentCard.qml");
  assert.match(card, /case "install-programs":\s*\n\s*case "build-programs": return qsTr\("install the prebuilt P and C, checked against the image ids built into the app"\)/);
});

// ------------------------------------------------------------- R3-D5

const ADMIN = { prefix: "PATH=/usr/bin:/bin '/opt/x y/xmr-lez-admin'",
                args: "--deployment stagenet --root '/d/x y/stagenet/lez' --app-id xmr-attestation-pilot-alpha" };

test("R3-D5: lez.admin is taken only as two printable lines, the prefix ending in the tool", () => {
  assert.deepEqual(plain(state({}, { admin: ADMIN }).lez.admin), ADMIN);
  for (const bad of [
    null, "x", [], { prefix: ADMIN.prefix }, { args: ADMIN.args },
    { ...ADMIN, prefix: ADMIN.prefix + "\nrm -rf ~" }, { ...ADMIN, args: ADMIN.args + "\r" },
    { ...ADMIN, args: "--app-id x y" }, { ...ADMIN, prefix: "PATH=/usr/bin '/opt/other-tool'" },
    { ...ADMIN, args: "; rm -rf ~" }, { ...ADMIN, args: "x --deployment stagenet" },
    { ...ADMIN, prefix: 7 }, { ...ADMIN, prefix: "'" + "a".repeat(5000) + "/xmr-lez-admin'" },
    { ...ADMIN, args: "--root '/" + "5".repeat(95) + "'" },
  ])
    assert.equal(state({}, { admin: bad }).lez.admin, null, JSON.stringify(bad).slice(0, 80));
  assert.equal(alpha.emptyState().lez, null);
});

test("R3-D5: the commands are prefix, subcommand, args, own options; none without lez.admin or in dev", () => {
  const s = state({ agreements: [marked("reorg")] }, { admin: ADMIN });
  assert.equal(alpha.adminCommand(s, "consumer-unpause", '--reason "false alarm"'),
               "PATH=/usr/bin:/bin '/opt/x y/xmr-lez-admin' consumer-unpause --deployment stagenet --root '/d/x y/stagenet/lez' "
               + '--app-id xmr-attestation-pilot-alpha --reason "false alarm"');
  const groups = plain(alpha.operatorCommandGroups(s, s.agreements[0]));
  assert.deepEqual(groups.map((g) => g.key), ["falseAlarm", "confirmed"]);
  assert.equal(groups[1].commands.length, 2);
  assert.ok(groups[1].commands[0].includes(` block-agreement --deployment stagenet `) && groups[1].commands[0].includes(`--agreement ${AID} --reason "confirmed reorg"`));
  for (const g of groups)
    for (const c of g.commands) {
      assert.ok(c.startsWith(ADMIN.prefix + " "), c);
      assert.ok(!/[<>#\n]/.test(c), `a placeholder or comment: ${c}`);
    }
  // Paused by someone else: resume only, no agreement to block.
  assert.deepEqual(plain(alpha.operatorCommandGroups(s, null)).map((g) => g.key), ["resume"]);
  // Equivocation: the install's only set; disallow it, consumption stays paused.
  const e = state({ agreements: [marked("equivocation")] }, { admin: ADMIN });
  const eg = plain(alpha.operatorCommandGroups(e, e.agreements[0]));
  assert.deepEqual(eg.map((g) => g.key), ["disallow"]);
  assert.deepEqual(eg[0].commands, [`${ADMIN.prefix} disallow-set ${ADMIN.args} --set-id ${SET} --emergency`]);
  assert.match(eg[0].title, /Consumption stays paused/);
  // Without lez.admin, or outside stagenet: no command at all.
  assert.deepEqual(plain(alpha.operatorCommandGroups(state({ agreements: [marked("reorg")] }), null)), []);
  const dev = state({ mode: "dev", agreements: [marked("reorg")] }, { deployment: "dev", admin: ADMIN });
  assert.deepEqual(plain(alpha.operatorCommandGroups(dev, dev.agreements[0])), []);
  assert.equal(alpha.pauseCommand(dev.agreements[0], dev), "");
  // The card says "run ... in a terminal", and nothing about an alpha folder.
  const card = read("../src/qml/EnvironmentCard.qml");
  assert.ok(card.includes('qsTr("After review, run one of these in a terminal:")'));
  assert.ok(card.includes('qsTr("Run this in a terminal:")'));
  assert.ok(!/alpha folder/.test(card), "the card still names the alpha folder");
});

test("R3-D5: every composed command runs verbatim in sh, zsh and bash (each one installed), from any folder", (t) => {
  const shells = shellsHere(t);
  const root = scratch("admin");
  try {
    const tool = standIn(join(root, "plugin dir"));
    const data = join(root, "data dir");
    const admin = { prefix: "PATH=/usr/bin:/bin " + shq(tool),
                    args: "--deployment stagenet --root " + shq(join(data, "stagenet", "lez")) + " --app-id xmr-attestation-pilot-alpha" };
    const head = ["--deployment", "stagenet", "--root", join(data, "stagenet", "lez"), "--app-id", "xmr-attestation-pilot-alpha"];
    const reorg = state({ agreements: [marked("reorg")] }, { admin });
    const eq = state({ agreements: [marked("equivocation")] }, { admin });
    const want = new Map([
      [alpha.pauseCommand(reorg.agreements[0], reorg), ["consumer-pause", ...head, "--reason", "SUSPECT_REORG cccccccccccccccc"]],
    ]);
    const [falseAlarm, confirmed] = alpha.operatorCommandGroups(reorg, reorg.agreements[0]);
    want.set(falseAlarm.commands[0], ["consumer-unpause", ...head, "--reason", "false alarm"]);
    want.set(confirmed.commands[0], ["block-agreement", ...head, "--agreement", AID, "--reason", "confirmed reorg"]);
    want.set(confirmed.commands[1], ["consumer-unpause", ...head, "--reason", "agreement blocked"]);
    want.set(alpha.operatorCommandGroups(eq, eq.agreements[0])[0].commands[0], ["disallow-set", ...head, "--set-id", SET, "--emergency"]);
    want.set(alpha.operatorCommandGroups(reorg, null)[0].commands[0], ["consumer-unpause", ...head, "--reason", "after review"]);
    const elsewhere = join(root, "elsewhere");
    mkdirSync(elsewhere);
    for (const [line, argv] of want)
      for (const sh of shells)
        assert.deepEqual(runAs(sh, line, elsewhere, join(root, "argv")), argv, `${sh}: ${line}`);
    // A whole group as copied (its lines joined) runs too.
    const text = confirmed.commands.join("\n");
    assert.deepEqual(runAs("/bin/sh", text, elsewhere, join(root, "argv")), want.get(confirmed.commands[1]));
    // The real pilot's form (F02, engine.rs operator_admin): `env -i` and the
    // admin tool's variables, each word quoted only when it must be.
    const f02 = { prefix: "env -i PATH=/usr/bin:/bin XMR_U02_ARGV=" + shq(join(root, "argv")) + " " + shq(tool),
                  args: "--deployment stagenet --root " + shq(join(data, "stagenet", "lez")) + " --app-id xmr-attestation-pilot-alpha" };
    const real = state({ agreements: [marked("reorg")] }, { admin: f02 });
    assert.deepEqual(plain(real.lez.admin), f02);
    for (const sh of shells)
      assert.deepEqual(runAs(sh, alpha.pauseCommand(real.agreements[0], real), elsewhere, join(root, "argv")),
                       ["consumer-pause", ...head, "--reason", "SUSPECT_REORG cccccccccccccccc"], sh);
    // An unquoted tool path (no special character) is taken too.
    assert.ok(state({}, { admin: { prefix: "env -i PATH=/usr/bin:/bin /opt/app/xmr-lez-admin", args: f02.args } }).lez.admin);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ------------------------------------------------------------- R3-D3

test("R3-D3: node_pins are parsed strictly; the questions are the current mode's", () => {
  const s = state({ node_pins: [pin(), pin({ mode: "dev", node: "kernal" })] });
  assert.deepEqual(plain(s.node_pins), [parsed(), parsed({ mode: "dev", node: "kernal" })]);
  assert.deepEqual(plain(alpha.nodePinQuestions(s)), [parsed()]);
  assert.deepEqual(plain(alpha.nodePinQuestions(state({ mode: "dev", node_pins: [pin()] }))), [], "dev shows no stagenet question");
  assert.deepEqual(plain(alpha.nodePinQuestions(state())), []);
  assert.deepEqual(plain(state({ node_pins: [pin({ expected: null })] }).node_pins[0]).expected, "");
  for (const bad of [{ node: "Monerodevs-1" }, { node: "a b" }, { host: "node.monerodevs.org" }, { host: "/Users/x:1" },
                     { got: FP_NEW.toUpperCase() }, { got: "ab" }, { expected: "zz" }, { mode: "mainnet" }, { got: null }])
    assert.deepEqual(plain(state({ node_pins: [pin(bad)] }).node_pins), [], JSON.stringify(bad));
  assert.deepEqual(plain(state({ node_pins: "x" }).node_pins), []);
  assert.deepEqual(plain(alpha.emptyState().node_pins), []);
});

test("0.2.1 (design 1.7, replaces VR2-1): every question of the mode is asked, one card per node, in the pilot's node order", () => {
  // kernal asked first, boldsuck later: both are asked, boldsuck (NODES order) first.
  const kernal = pin({ node: "kernal", host: "stagenet.xmr.kernal.eu:38089" });
  const boldsuck = pin({ node: "boldsuck", host: "xmr-lux.boldsuck.org:38081" });
  const s = state({ node_pins: [kernal, boldsuck] });
  assert.equal(s.node_pins.length, 2);
  assert.deepEqual(plain(alpha.nodePinQuestions(s)).map((q) => q.node), ["boldsuck", "kernal"]);
  assert.match(alpha.nodePinText(alpha.nodePinQuestions(s)[0], s), /^The stagenet node boldsuck \(xmr-lux\.boldsuck\.org:38081\)/);
  // Another mode's question is not shown; two of the same node: the later one.
  const mixed = state({ node_pins: [boldsuck, pin({ mode: "dev", node: "kernal" }), { ...boldsuck, got: "ab".repeat(32) }] });
  assert.deepEqual(plain(alpha.nodePinQuestions(mixed)), [parsed({ node: "boldsuck", host: "xmr-lux.boldsuck.org:38081", got: "ab".repeat(32) })]);
});

test("R3-D3: the question names the node, its host, both fingerprints, renewal or attack; the confirmation says what trusting does", () => {
  const t = alpha.nodePinText(alpha.nodePinQuestions(state({ node_pins: [pin()] }))[0], state({ node_pins: [pin()] }));
  for (const w of ["monerodevs-1", "node.monerodevs.org:38089", "Nothing was pinned", "routine renewal", "an attack"])
    assert.ok(t.includes(w), w);
  const c = alpha.nodePinConfirmText(parsed());
  for (const w of ["monerodevs-1", "node.monerodevs.org:38089", "start with it now (or at the next start)", "attacker", "until you confirm"])
    assert.ok(c.includes(w), w);
  assert.equal(alpha.fingerprintGroups(FP_OLD), "1490 7145 00eb 04ff c91f d7b7 e684 4f85 c277 1583 868c ddfb afeb ca46 9522 d65b");
  assert.equal(alpha.fingerprintGroups("x"), "");
});

test("R3-D3: the view sends acceptNodePin only from a node's confirmation, for exactly the certificate shown", () => {
  const main = read("../src/qml/Main.qml");
  assert.ok(main.includes('objectName: "xmrAlpha.nodePins"'));
  assert.ok(main.includes('objectName: "xmrAlpha.nodePin." + node'));
  for (const part of ["question", "node", "pinnedLabel", "pinned", "got", "trust", "confirmation", "confirm", "cancel", "waiting"])
    assert.ok(main.includes(`objectName: "xmrAlpha.nodePin." + pinCard.node + ".${part}"`), part);
  // One call site, inside trustNodePin, with the question's own node and got,
  // sent only while that node's confirmation is open for that certificate.
  assert.equal((main.match(/acceptNodePin\(/g) || []).length, 1);
  assert.match(main, /function trustNodePin\(node\) \{[\s\S]*?if \(root\.nodePinConfirming\[node\] !== key\)\s*return[\s\S]*?b\.acceptNodePin\(pin\.node, pin\.got\)[\s\S]*?\n {4}\}/);
  // The first button only opens the node's confirmation; the confirmation's button answers.
  assert.match(main, /objectName: "xmrAlpha\.nodePin\." \+ pinCard\.node \+ "\.trust"[\s\S]{0,300}onClicked: root\.confirmNodePin\(pinCard\.pin, true\)/);
  assert.match(main, /objectName: "xmrAlpha\.nodePin\." \+ pinCard\.node \+ "\.confirm"[\s\S]{0,300}onClicked: root\.trustNodePin\(pinCard\.node\)/);
  assert.match(main, /objectName: "xmrAlpha\.nodePin\." \+ pinCard\.node \+ "\.cancel"[\s\S]{0,200}onClicked: root\.confirmNodePin\(pinCard\.pin, false\)/);
  // The backend's slot.
  assert.match(read("../src/xmr_attestation_alpha.rep"), /SLOT\(void acceptNodePin\(QString node, QString fingerprint\)\);/);
  // I03 B1: the pinned value may be a certificate the user accepted earlier
  // (pins.rs recheck), so its label does not say it was shipped.
  assert.match(main, /objectName: "xmrAlpha\.nodePin\." \+ pinCard\.node \+ "\.pinnedLabel"[\s\S]{0,120}text: qsTr\("Pinned, SHA-256:"\)/);
  assert.ok(!main.includes("shipped with the app"), "a label still says shipped with the app");
});

// ------------------------------------------------------------- the fake, live

test("the fake pilot, live: lez.admin in stagenet runs verbatim; the real image ids; the certificate question and its answer", async (t) => {
  const shells = shellsHere(t);
  const root = scratch("fake");
  const data = join(root, "data");
  const plugin = join(root, "plugin");
  mkdirSync(data);
  standIn(plugin);
  const fake = new URL("../fake-pilot/xmr-pilot-fake", import.meta.url).pathname;
  const child = spawn("/usr/bin/python3", ["-I", fake, "serve", "--data", data, "--resources", plugin, "--port-base", "19060"], {
    env: { PATH: "/usr/bin:/bin", HOME: root, TMPDIR: root, XMR_FAKE_MODE: "stagenet", XMR_FAKE_TICK: "0.05",
           XMR_FAKE_NODE_PIN: "boldsuck" },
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
  const send = (cmd) => child.stdin.write(JSON.stringify(cmd) + "\n");
  try {
    await until((l) => l.event === "hello", "hello");
    send({ id: "s1", cmd: "start" });
    const ev = await until((l) => l.event === "node_pin_mismatch", "node_pin_mismatch");
    // The backend adds it to state as node_pins: parse it as the view does.
    const failed = await until((l) => l.event === "state" && l.state.stack.phase === "error", "the failed start");
    const st = alpha.parseState(JSON.stringify({ ...failed.state,
      node_pins: [{ mode: ev.mode, node: ev.node, host: ev.host, expected: ev.expected, got: ev.got }] }));
    const q = alpha.nodePinQuestions(st)[0];
    assert.equal(q.node, "boldsuck");
    assert.equal(q.host, "xmr-lux.boldsuck.org:38081");
    assert.equal(q.expected, "9d830cdf56a0df0cbbe8c9676cc5512a7c59544941ce3e63391c6ff936fe320a");
    send({ id: "a1", cmd: "accept_node_pin", node: q.node, fingerprint: q.got });
    assert.deepEqual((await until((l) => l.id === "a1", "accept reply")).result, { node: q.node, fingerprint: q.got });
    send({ id: "s2", cmd: "start" });
    const up = await until((l) => l.event === "state" && l.state.stack.phase === "running" && l.state.lez.ready, "running");
    const s = alpha.parseState(JSON.stringify(up.state));
    assert.equal(s.lez.programs.attest_image, "43da885271bb591eda273dd1abd75412dbdd1ad9d2127382d82b39ae01b80403");
    assert.equal(s.lez.programs.consumer_image, "a14676a555d42e0db2e576c4390a4fdb01a686a880d0c0766e2605a6be1dd25e");
    assert.ok(s.lez.admin, "no lez.admin from the fake in stagenet");
    // Its commands, as the view composes them, reach the stand-in in plugin/.
    const paused = alpha.parseState(JSON.stringify({ ...up.state, agreements: [marked("reorg")] }));
    const line = alpha.operatorCommandGroups(paused, paused.agreements[0])[0].commands[0];
    for (const sh of shells)
      assert.deepEqual(runAs(sh, line, root, join(root, "argv")),
                       ["consumer-unpause", "--deployment", "stagenet", "--root", join(data, "stagenet", "lez"),
                        "--app-id", "xmr-attestation-pilot-alpha", "--reason", "false alarm"], sh);
  } finally {
    child.stdin.end();
    await new Promise((r) => { child.on("exit", r); setTimeout(r, 3000); });
    if (child.exitCode === null) child.kill("SIGKILL");
    rmSync(root, { recursive: true, force: true });
  }
});
