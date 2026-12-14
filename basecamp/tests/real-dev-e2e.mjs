// UI test against the REAL pilot (spec/APP-v1-alpha.md draft 3, section 8):
// "one run against the real pilot in dev mode through consume", LEZ included,
// and "the tab close under nix run .#ui-tests: the pilot and every child gone
// within 10 s, nothing listening on the test block".
//
// The pilot is chosen in the environment of `nix run` itself (a test file
// cannot choose it). 0.2.0: the backend starts the pilot as `serve --data D
// --resources <folder>`. Under `nix run .#ui-tests` the plugin folder is the
// test build's module, which holds no Monero, LEZ or prebuilt guests, so the
// run names the built package's variant folder with XMR_PILOT_RESOURCES
// (round 3, U02): the backend then runs that folder's own xmr-pilot with that
// folder as --resources, exactly as an installed package runs (no shim, no
// other override). Run it with the sandbox off:
//
//   V=<the .lgx of the build, extracted>/variants/darwin-arm64
//   export LOGOS_BASECAMP=github:logos-co/logos-basecamp/0.4.0 \
//     LOGOS_TEST_TIMEOUT=900 \
//     XMR_PILOT_RESOURCES=$V \
//     XMR_PILOT_PORT_BASE=<a free block's base> \
//     QML_INSPECTOR_PORT=<base + 99> \
//     XMR_UI_TEST_USER_DIR="<scratch>/user dir" \
//     TMPDIR=<scratch>/tmp
//   unset XMR_FAKE_CONTROL XMR_ALPHA_DIR XMR_PILOT_BIN XMR_PILOT_PROGRAMS XMR_LEZ_BIN_DIR CARGO
//   nix run .#ui-tests -- --user-dir "<scratch>/user dir" --width 1600 --height 900
//
// - 0.2.0's dev setup installs the prebuilt guests (install-programs): no
//   cargo, rzup or build.sh, so phase E's CARGO work-around is gone.
// - LOGOS_TEST_TIMEOUT: logos-basecamp-dev gives each test file 120 s by
//   default (`timeout`, which kills only node and would orphan Basecamp and the
//   stack). This file needs about 4 minutes: dev LEZ setup alone takes ~75 s.
// - XMR_PILOT_PORT_BASE must be a block base from 19000 to 21900, in steps of
//   100: the range of the supervision suite's XMR_PILOT_TEST_BASE
//   (crates/xmr-pilot/tests/supervision.rs); the block B to B+99 must be free, but for
//   the inspector's port when QML_INSPECTOR_PORT lies in it. The harness gives the file a fresh profile, so dev starts
//   from nothing (LEZ setup runs in full).
// - The file skips itself (every test logs a skip and passes) when state says
//   "fake": true. The fake-pilot files skip themselves against this pilot.
// - It ends by closing the app's tab (the x of its tab, as a user would), which
//   must stop the pilot and every child within 10 s.
//
// Nothing here pays on stagenet or touches run/: dev mode only, a regtest chain
// and the app's own dev LEZ deployment inside the profile.
import { resolve } from "node:path";
import { execFileSync } from "node:child_process";
import {
  run, ev, shown, text, enabled, click, until, expect, state, stackPhase, setText,
  guard, isFake, pathsOnPage, idOf, prop,
} from "./lib/xmr-ui.mjs";

// The same module URL as the helper's import, so `test` fills the same registry.
const fw = await import(resolve(process.env.LOGOS_QT_MCP, "test-framework/framework.mjs"));

const PORT_BASE = parseInt(process.env.XMR_PILOT_PORT_BASE || "", 10);
// The built package's variant folder (XMR_PILOT_RESOURCES), cleaned of a
// trailing slash; "" when the run names none.
const RESOURCES = (process.env.XMR_PILOT_RESOURCES || "").replace(/\/+$/, "");
const MY_USER_DIR = process.env.XMR_UI_TEST_USER_DIR || "/tmp/xmr-e-E2/user dir";
const INSPECTOR_PORT = parseInt(process.env.QML_INSPECTOR_PORT || "3768", 10);
const PUB_READBACK = ["published", "already_published"];
const CON_READBACK = ["consumed", "already_consumed"];
const AGR_READBACK = ["applied", "already_applied"];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const card = (id) => `xmrAlpha.agreement.${id}`;
const t0 = Date.now();
const secs = (from) => ((Date.now() - from) / 1000).toFixed(1);
function step(what, from) {
  console.log(`    [${secs(t0)} s] ${what}${from !== undefined ? ` (${secs(from)} s)` : ""}`);
}

// ------------------------------------------------------------------ the skip

// A test that needs the real pilot: skipped (logged, passes) when state says
// "fake": true (section 8).
let skipNoted = false;
let aborted = "";
function realTest(name, fn) {
  fw.test(name, async (app) => {
    await guard(app);
    if (await isFake(app)) {
      if (!skipNoted) console.log("  SKIP: state has \"fake\": true; this file runs only against the real pilot");
      skipNoted = true;
      console.log(`  (skipped: ${name})`);
      return;
    }
    // Each step needs the one before: after a failure, the rest fail at once
    // (the tab close still runs, so nothing is left running).
    if (aborted && !name.startsWith("tab close")) throw new Error(`not run: an earlier step failed (${aborted})`);
    try {
      await fn(app);
    } catch (e) {
      if (!aborted) aborted = name;
      throw e;
    }
  });
}

// ------------------------------------------------------------------ helpers

async function palette(app, key) {
  return await ev(app, "xmrAlpha.root", `Theme.palette.${key}.toString()`);
}
async function colorOf(app, name) {
  return await ev(app, name, "color.toString()");
}
async function badge(app) {
  if (!(await shown(app, "xmrAlpha.lezStateBadge"))) return "";
  return await text(app, "xmrAlpha.lezStateBadge");
}
async function agr(app, id) {
  return JSON.parse(await ev(app, card(id), "JSON.stringify(a)"));
}
async function laneItem(app, id) {
  return JSON.parse(await ev(app, `${card(id)}.lane`, "JSON.stringify({ i: currentIndex, b: busy, f: failed })"));
}
function chainHeight(st) {
  return parseInt((st.stack && st.stack.chain && st.stack.chain.height) || "0", 10);
}
async function ids(app) {
  return (await state(app)).agreements.map((a) => a.agreement_id);
}
// The view draws the lane from the card's last update: give it a tick.
async function settled() {
  await sleep(400);
}

// Every item on a LEZ surface (header LEZ badges, the environment card's LEZ
// part, each card's lane, LEZ steps, "Accepted by LEZ", consumed panel, marks)
// checked for a Monero address (95 or 106 base58 characters). Logs counts only.
async function addressScan(app) {
  return JSON.parse(await ev(app, "xmrAlpha.root", `(function () {
    var RE = /(?:^|[^1-9A-HJ-NP-Za-km-z])([1-9A-HJ-NP-Za-km-z]{95}|[1-9A-HJ-NP-Za-km-z]{106})(?![1-9A-HJ-NP-Za-km-z])/;
    var out = { lez: [], other: [], lezItems: 0, items: 0 };
    var seen = [];
    function isLez(name) {
      return /^xmrAlpha\\.lez/.test(name)
          || /^xmrAlpha\\.agreement\\.[0-9a-f]+\\.(lez|lane|accepted|consumed|marks)(\\.|$)/.test(name);
    }
    function walk(item, depth, inLez, label) {
      if (!item || depth > 80 || seen.indexOf(item) >= 0) return;
      seen.push(item);
      var name = item.objectName || "";
      if (isLez(name)) { inLez = true; label = name; }
      if (inLez) out.lezItems++;
      var keys = ["text", "message", "title", "value", "placeholderText", "label", "busyLabel"];
      for (var k = 0; k < keys.length; ++k) {
        var v = item[keys[k]];
        if (typeof v === "string" && RE.test(v)) (inLez ? out.lez : out.other).push((name || label || "?") + "." + keys[k]);
      }
      var kids = item.children || [];
      for (var i = 0; i < kids.length; ++i) walk(kids[i], depth + 1, inLez, label);
      if (item.contentItem) walk(item.contentItem, depth + 1, inLez, label);
    }
    walk(root, 0, false, "");
    out.items = seen.length;
    return JSON.stringify(out);
  })()`));
}

// ------------------------------------------------------------------ processes

// The whole process table (sandbox off: every process of this user is seen).
function psTable() {
  const out = execFileSync("/bin/ps", ["-axww", "-o", "pid=,pgid=,ppid=,stat=,command="], { encoding: "utf8", maxBuffer: 64 << 20 });
  const rows = [];
  for (const line of out.split("\n")) {
    const m = line.match(/^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(.*)$/);
    if (m) rows.push({ pid: +m[1], pgid: +m[2], ppid: +m[3], stat: m[4], cmd: m[5] });
  }
  return rows;
}
const live = (p) => !p.stat.includes("Z");

// The pilot of this file's app: `xmr-pilot serve --data <data> --resources <dir>`
// (0.2.0; `--alpha <alpha>` before)
// with <data> under this file's profile (the harness's user dir, or ours if the
// framework honoured it).
function findPilot() {
  const roots = [process.env.BASECAMP_TEST_USER_DIR || "", MY_USER_DIR].filter((r) => r.length > 0);
  const out = [];
  for (const p of psTable().filter(live)) {
    const m = p.cmd.match(/\/xmr-pilot serve --data (.+?) --(?:resources|alpha) (.+)$/);
    if (!m) continue;
    const data = m[1];
    if (roots.some((r) => data.startsWith(r) || data.startsWith("/private" + r))) out.push({ ...p, data });
  }
  return out;
}

// Short names only (the program's file name and the role), never arguments.
function role(p, data) {
  const prog = (p.cmd.split(" ")[0] || "").split("/").pop();
  if (/sequencer_service/.test(p.cmd)) return "sequencer_service";
  if (/lez_standalone\.py/.test(p.cmd)) return "lez_standalone.py";
  const obs = p.cmd.match(/observers\/(observer-\d)/);
  if (obs) return `${prog} (${obs[1]})`;
  return prog;
}

// Everything of the run: the pilot, every process whose command line names the
// pilot's data folder, every process in the group of one of those, and every
// descendant of the pilot. Never the pilot's ancestors (the backend's host,
// Basecamp, the launcher, node) or their groups.
function ancestorsOf(rows, pid) {
  const byPid = new Map(rows.map((p) => [p.pid, p]));
  const out = new Set();
  let p = byPid.get(pid);
  while (p && p.ppid > 1 && !out.has(p.ppid)) { out.add(p.ppid); p = byPid.get(p.ppid); }
  return out;
}
function runProcesses(pilot) {
  const rows = psTable().filter(live);
  const anc = ancestorsOf(rows, pilot.pid);
  const ancGroups = new Set(rows.filter((p) => anc.has(p.pid)).map((p) => p.pgid));
  const set = new Map();
  for (const p of rows) if (!anc.has(p.pid) && (p.pid === pilot.pid || p.cmd.includes(pilot.data))) set.set(p.pid, p);
  const groups = new Set([pilot.pid, ...[...set.values()].map((p) => p.pgid)].filter((g) => !ancGroups.has(g)));
  for (const p of rows) if (!anc.has(p.pid) && groups.has(p.pgid)) set.set(p.pid, p);
  let grew = true;
  while (grew) {
    grew = false;
    for (const p of rows) if (!set.has(p.pid) && set.has(p.ppid)) { set.set(p.pid, p); grew = true; }
  }
  return { procs: [...set.values()], groups, anc, ancGroups };
}

function listeners() {
  try {
    const out = execFileSync("/usr/sbin/lsof", ["-nP", `-iTCP:${PORT_BASE}-${PORT_BASE + 99}`, "-sTCP:LISTEN"], { encoding: "utf8" });
    // The harness's inspector may sit in the block (QML_INSPECTOR_PORT): not the stack's.
    return out.split("\n").filter((l) => l.trim().length > 0 && !l.startsWith("COMMAND")
      && !l.includes(`:${INSPECTOR_PORT} (LISTEN)`));
  } catch (e) {
    if (e.status === 1 && !(e.stdout || "").trim()) return [];
    throw new Error(`lsof failed: ${e.message}`);
  }
}

// ======================================================================= tests

realTest("real pilot: hello protocol 2 without fake, the programs found, override badge, dev mode", async (app) => {
  // R4-D5: the supervision suite's range (XMR_PILOT_TEST_BASE, supervision.rs).
  expect(PORT_BASE >= 19000 && PORT_BASE <= 21900 && PORT_BASE % 100 === 0, `XMR_PILOT_PORT_BASE is not a test block's base (19000 to 21900, in steps of 100): ${process.env.XMR_PILOT_PORT_BASE}`);
  const st = await state(app);
  expect(st.fake !== true, "state says fake");
  expect(!(await shown(app, "xmrAlpha.fakeBadge")), "the fake badge is shown against the real pilot");
  expect(st.alpha_dir_ok === true, `alpha_dir_ok ${st.alpha_dir_ok}, missing ${JSON.stringify(st.missing)}`);
  // Round 3 (U02): the built package's variant folder through
  // XMR_PILOT_RESOURCES, a developer override like the others; no pilot shim.
  expect(RESOURCES.length > 0, "XMR_PILOT_RESOURCES is not set in the environment of nix run");
  expect(st.override === true && st.overrides.includes("XMR_PILOT_RESOURCES"), `override ${st.override}, ${JSON.stringify(st.overrides)}`);
  for (const name of ["XMR_PILOT_BIN", "XMR_PILOT_PROGRAMS", "XMR_LEZ_BIN_DIR", "XMR_ALPHA_DIR"])
    expect(!st.overrides.includes(name), `${name} is set: the run must use only the package's variant folder`);
  await until(app, async () => await shown(app, "xmrAlpha.overrideBadge"), "override badge");
  expect((await text(app, "xmrAlpha.lezBadge")) === "LEZ: STANDALONE · ONE SEQUENCER · THIS COMPUTER", "LEZ badge");
  console.log(`    overrides: ${st.overrides.join(", ")}`);
  // Which --user-dir Basecamp took: the harness appends its own after ours.
  const args = JSON.parse(await ev(app, "xmrAlpha.root", "JSON.stringify(Qt.application.arguments)"));
  const dirs = [];
  for (let i = 0; i + 1 < args.length; ++i) if (args[i] === "--user-dir") dirs.push(args[i + 1]);
  console.log(`    --user-dir given ${dirs.length} times; ours ${dirs.includes(MY_USER_DIR) ? "present" : "absent"}; the last (the one Basecamp uses) is ${dirs[dirs.length - 1] === MY_USER_DIR ? "ours" : "the harness's"}`);
  console.log(`    mode ${st.mode}; port_base in state ${st.port_base}`);
  if (st.mode !== "dev") {
    await click(app, "xmrAlpha.modeDev");
    await until(app, async () => (await text(app, "xmrAlpha.modeBadge")) === "DEV · REGTEST", "dev mode");
  }
  expect((await text(app, "xmrAlpha.modeBadge")) === "DEV · REGTEST", "mode badge");
  expect((await stackPhase(app)) === "stopped", `stack ${await stackPhase(app)} at the start`);
  const pilots = findPilot();
  expect(pilots.length === 1, `${pilots.length} pilots of this profile in the process table`);
  // The variant's own pilot, with the variant folder as --resources: the
  // process itself, not a shim in front of it.
  const real = (p) => { try { return execFileSync("/bin/realpath", [p], { encoding: "utf8" }).trim(); } catch (e) { return p; } };
  const cmd = pilots[0].cmd;
  const prog = cmd.slice(0, cmd.indexOf(" serve --data "));
  const res = (cmd.match(/ --resources (.+?)(?: --port-base \d+)?$/) || [])[1] || "";
  expect(real(prog) === real(RESOURCES + "/xmr-pilot"), `the pilot is not the variant's own xmr-pilot`);
  expect(real(res) === real(RESOURCES), "--resources is not the variant folder");
  console.log(`    the pilot is the variant's own xmr-pilot, with --resources the variant folder (XMR_PILOT_RESOURCES); no shim`);
  console.log(`    the pilot runs (pid ${pilots[0].pid}, its own group: ${pilots[0].pgid === pilots[0].pid}); no listener on ${PORT_BASE}-${PORT_BASE + 99}: ${listeners().length === 0}`);
  expect(listeners().length === 0, `the test block is not free: ${listeners().join(" | ")}`);
});

realTest("Start: LEZ SETTING UP, then SEQUENCER OK (dev LEZ setup, all steps)", async (app) => {
  const from = Date.now();
  await click(app, "xmrAlpha.start");
  const seen = [];
  const stepsSeen = [];
  let last = null;
  let lastStep = null;
  let failure = "";
  // (A throw inside `until` is retried until its timeout: failures are noted
  // and end the wait at once instead.)
  await until(app, async () => {
    const b = await badge(app);
    if (b !== last) { seen.push(`${b || "(none)"} @${secs(from)}s`); last = b; }
    const st = await state(app);
    const sp = st.lez && st.lez.setup ? `${st.lez.setup.phase}/${st.lez.setup.step}` : "none";
    if (sp !== lastStep) { stepsSeen.push(`${sp} @${secs(from)}s`); lastStep = sp; }
    if (b === "LEZ SETUP FAILED" || (st.lez && st.lez.setup && st.lez.setup.phase === "failed")) {
      failure = `LEZ setup failed: ${JSON.stringify(st.lez.setup)}`;
      return true;
    }
    if (st.stack.phase === "error") { failure = `stack error: ${st.stack.detail}`; return true; }
    return b === "SEQUENCER OK" && st.stack.phase === "running";
  }, "SEQUENCER OK with the stack running", 300000);
  step(`badges: ${seen.join(" → ")}`, from);
  step(`setup: ${stepsSeen.join(" → ")}`);
  expect(!failure, failure);
  const settingUp = seen.findIndex((s) => s.startsWith("LEZ SETTING UP"));
  const ok = seen.findIndex((s) => s.startsWith("SEQUENCER OK"));
  expect(settingUp >= 0, "LEZ SETTING UP never shown");
  expect(ok > settingUp, "SEQUENCER OK not after LEZ SETTING UP");
  const st = await state(app);
  expect(st.lez.deployment === "dev", `deployment ${st.lez.deployment}`);
  expect(st.lez.setup.phase === "done", `setup ${JSON.stringify(st.lez.setup)}`);
  expect(st.lez.ready === true && st.lez.sequencer === "ok", "LEZ not ready");
  expect(st.lez.set.registered && st.lez.set.allowed && st.lez.set.in_consumer, `set ${JSON.stringify(st.lez.set)}`);
  expect(st.lez.consumer.configured === true && st.lez.consumer.paused === false, `consumer ${JSON.stringify(st.lez.consumer)}`);
  // 0.2.0: step 2 installs the prebuilt guests (the pilot may still call it
  // build-programs; the view shows it as install-programs).
  const steps = ["init", "install-programs", "deploy", "register-set", "allow-set", "consumer-config", "consumer-unpause", "show"];
  const statuses = [];
  for (const s of steps) {
    const name = `xmrAlpha.lez.step.${s}.status`;
    statuses.push(`${s} ${(await text(app, name)).trim()}`);
  }
  console.log(`    setup steps: ${statuses.join(", ")}`);
  expect(statuses.every((s) => / DONE$/i.test(s)), `not every step DONE: ${statuses.join(", ")}`);
  expect((await ev(app, "xmrAlpha.autoMine", "checked")) === true, "auto-mine is off");
  const img = st.lez.programs || {};
  console.log(`    image ids in state: P ${img.attest_image ? img.attest_image.length + " hex" : "none"}, C ${img.consumer_image ? img.consumer_image.length + " hex" : "none"}; rows shown: ${await shown(app, "xmrAlpha.lez.attestImage")}, ${await shown(app, "xmrAlpha.lez.consumerImage")}`);
  // R3-D8: when the pilot sends them, they are the development pair of
  // expected_images.rs. R3-D5: dev sends no lez.admin.
  if (img.attest_image || img.consumer_image) {
    expect(img.attest_image === "0c2f9544e9b84112e17aa580a1cecf6223fb641b7e9d32604afc3a1ccafe8787", `P's image id ${img.attest_image}`);
    expect(img.consumer_image === "5e96f320fcc54c40b5e9253eef7a6112f8bd27d92f36e14b100b156a9238ece2", `C's image id ${img.consumer_image}`);
  }
  expect(st.lez.admin === null, "dev state carries lez.admin");
  console.log(`    LEZ height ${st.lez.height}, block interval ${st.lez.block_interval}, relayer balance ${st.lez.accounts.relayer_balance}; auto-mine on; ${st.stack.observers.length} observers`);
});

let id = "";

realTest("create 0.25 XMR: on LEZ first (Creating on LEZ…), then bootstrapped", async (app) => {
  const from = Date.now();
  const before = await ids(app);
  await setText(app, "xmrAlpha.amount", "0.25");
  await until(app, async () => await enabled(app, "xmrAlpha.create"), "Create enabled");
  await click(app, "xmrAlpha.create");
  await until(app, async () => {
    id = (await ids(app)).find((x) => !before.includes(x)) || "";
    return id.length > 0;
  }, "the new agreement", 60000);
  await until(app, async () => {
    try { await idOf(app, `${card(id)}.lane`); return true; } catch (e) { return false; }
  }, "its card");
  step(`created ${id.slice(0, 8)}…`, from);
  const labels = new Set();
  let failure = "";
  await until(app, async () => {
    const lane = await laneItem(app, id);
    if (lane.b) labels.add(await ev(app, card(id), "lane.busyLabel"));
    const a = await agr(app, id);
    if (a.stage === "failed") { failure = `failed: ${a.detail}`; return true; }
    return AGR_READBACK.includes(a.lez && a.lez.agreement ? a.lez.agreement.stage : "") && a.stage === "bootstrapped";
  }, "AGR read back and bootstrapped", 120000);
  expect(!failure, failure);
  step(`busy labels seen: ${[...labels].join(" | ") || "(none)"}`, from);
  const a = await agr(app, id);
  const agrText = await text(app, `${card(id)}.lez.agreement.text`);
  expect(/^on LEZ since block \d+/.test(agrText), `agreement line: ${agrText}`);
  expect(a.lez.agreement.created_at_lez_height === a.lez.agreement.block || !!a.lez.agreement.created_at_lez_height, "no LEZ height");
  console.log(`    agreement: ${agrText}`);
});

realTest("Pay from the dev payer; auto-mine (no Mine pressed); attested; Pre-checked here", async (app) => {
  const from = Date.now();
  const A = card(id);
  await until(app, async () => (await shown(app, `${A}.pay`)) && (await enabled(app, `${A}.pay`)), "Pay offered", 30000);
  expect((await text(app, `${A}.pay`)) === "Pay from the dev payer", "dev Pay label");
  const h0 = chainHeight(await state(app));
  await click(app, `${A}.pay`);
  await until(app, async () => ["intent", "sent"].includes((await agr(app, id)).pay.state), "paid", 60000);
  await until(app, async () => (await agr(app, id)).pay.state === "sent", "pay sent", 60000);
  step("pay sent", from);
  await until(app, async () => !(await shown(app, `${A}.pay`)), "Pay gone once paid");
  let failure = "";
  await until(app, async () => {
    const a = await agr(app, id);
    if (a.stage === "failed") { failure = `failed: ${a.detail}`; return true; }
    return a.stage === "attested" && a.package && a.package.verified === true;
  }, "attested and pre-checked here", 180000);
  expect(!failure, failure);
  const a = await agr(app, id);
  const h1 = chainHeight(await state(app));
  step(`attested: ${a.confirmations} of ${a.k} confirmations, ${a.package.approvals} approvals; chain ${h0} → ${h1}`, from);
  expect(a.confirmations >= a.k, "fewer confirmations than k");
  expect(h1 > h0, "the chain did not grow (auto-mine)");
  expect(a.package.approvals >= 3, "fewer than 3 approvals");
  await settled();
  const lane = await laneItem(app, id);
  expect(lane.i === 3 && !lane.b && !lane.f, `the verified package is not the green current stage: ${JSON.stringify(lane)}`);
  await until(app, async () => await shown(app, `${A}.prechecked`), "Pre-checked here line");
  const pre = await text(app, `${A}.prechecked`);
  expect(pre.startsWith("Pre-checked here"), `pre-checked line: ${pre}`);
  expect(!(await shown(app, `${A}.accepted`)), "Accepted by LEZ before publishing");
  console.log(`    line 1: ${pre}`);
});

realTest("Publish on LEZ: green, 'accepted by LEZ'", async (app) => {
  const from = Date.now();
  const A = card(id);
  await until(app, async () => (await shown(app, `${A}.publish`)) && (await enabled(app, `${A}.publish`)), "Publish on LEZ offered", 30000);
  await click(app, `${A}.publish`);
  let failure = "";
  await until(app, async () => {
    const p = (await agr(app, id)).lez.publish;
    if (p && p.stage === "lez_error") { failure = `publish lez_error ${p.code_name}`; return true; }
    if (p && p.can_send === false && p.code_name && !PUB_READBACK.includes(p.stage)) { failure = `publish refused ${p.stage} ${p.code_name}`; return true; }
    return p && PUB_READBACK.includes(p.stage);
  }, "published", 120000);
  expect(!failure, failure);
  await settled();
  const p = (await agr(app, id)).lez.publish;
  step(`publish ${p.stage}: block ${p.block}, fee ${p.fee}, ${p.resends} resends`, from);
  const lane = await laneItem(app, id);
  expect(lane.i === 4 && !lane.b && !lane.f, `Publish not green once published: ${JSON.stringify(lane)}`);
  const t = await text(app, `${A}.lez.publish.text`);
  expect(t.startsWith("accepted by LEZ"), `publish step text: ${t}`);
  expect((await colorOf(app, `${A}.lez.publish.text`)) === (await palette(app, "success")), "the publish step is not in the success colour");
  await until(app, async () => await shown(app, `${A}.accepted`), "Accepted by LEZ line");
  const acc = await text(app, `${A}.accepted`);
  expect(/^Accepted by LEZ in block \d+/.test(acc), `accepted line: ${acc}`);
  expect((await idOf(app, `${A}.prechecked`)) !== (await idOf(app, `${A}.accepted`)), "one item for both lines");
  expect(!(await shown(app, `${A}.publish`)) || !(await enabled(app, `${A}.publish`)), "Publish still offered after published");
  console.log(`    publish step: ${t} (success colour)`);
  console.log(`    line 2: ${acc}`);
});

realTest("Consume: green; the Workflow completed on LEZ panel", async (app) => {
  const from = Date.now();
  const A = card(id);
  await until(app, async () => (await shown(app, `${A}.consume`)) && (await enabled(app, `${A}.consume`)), "Consume offered", 30000);
  await click(app, `${A}.consume`);
  let failure = "";
  await until(app, async () => {
    const c = (await agr(app, id)).lez.consume;
    if (c && (c.stage === "lez_error" || c.stage === "blocked")) { failure = `consume ${c.stage} ${c.code_name}`; return true; }
    if (c && c.can_send === false && c.code_name && !CON_READBACK.includes(c.stage)) { failure = `consume refused ${c.stage} ${c.code_name}`; return true; }
    return c && CON_READBACK.includes(c.stage) && !!c.act;
  }, "consumed with act", 120000);
  expect(!failure, failure);
  await settled();
  const c = (await agr(app, id)).lez.consume;
  step(`consume ${c.stage}: block ${c.block}, fee ${c.fee}; act completed at LEZ height ${c.act.completed_at_lez_height}`, from);
  const lane = await laneItem(app, id);
  expect(lane.i === 5 && !lane.b && !lane.f, `Consume not green once consumed: ${JSON.stringify(lane)}`);
  const t = await text(app, `${A}.lez.consume.text`);
  expect((await colorOf(app, `${A}.lez.consume.text`)) === (await palette(app, "success")), "the consume step is not in the success colour");
  expect(!(await shown(app, `${A}.consume`)) || !(await enabled(app, `${A}.consume`)), "Consume still offered");
  await until(app, async () => await shown(app, `${A}.consumed`), "the consumed panel");
  expect((await text(app, `${A}.consumed.title`)) === "Workflow completed on LEZ", "consumed title");
  const body = await text(app, `${A}.consumed.text`);
  expect(/^C wrote its valueless 'workflow completed' record for this agreement in block \d+\. No token was minted, and nothing can be redeemed\.$/.test(body), `consumed text: ${body}`);
  expect(/^Action reference \S{4}…\S{4}$/.test(await text(app, `${A}.consumed.actionReference`)), "action reference not short");
  expect((await prop(app, `${A}.consumed.copyActionReference`, "value")).length === 64, "action reference copy value");
  const ben = await text(app, `${A}.consumed.beneficiary`);
  expect(/^Beneficiary: the admin account \(\S{4}…\S{4}\)$/.test(ben), `beneficiary: ${ben}`);
  expect(/^Statement hash \S{4}…\S{4}$/.test(await text(app, `${A}.consumed.statementHash`)), "statement hash not short");
  // The depth comes only from the relayer's `status` reads (the consume result
  // carries none), which the pilot runs for landed agreements at most every
  // 60 s: wait for it; if still missing at 75 s, press "Read LEZ again".
  const dFrom = Date.now();
  let depth = "";
  await until(app, async () => { depth = await text(app, `${A}.consumed.depth`); return depth.length > 0; }, "the consumed depth", 75000).catch(() => {});
  let how = `${secs(dFrom)} s after the consumed panel, with no action`;
  if (!depth) {
    await click(app, `${A}.readLez`);
    await until(app, async () => { depth = await text(app, `${A}.consumed.depth`); return depth.length > 0; }, "the consumed depth after Read LEZ again", 30000);
    how = `only after Read LEZ again (${secs(dFrom)} s)`;
  }
  expect(/^\d+ blocks? deep$/.test(depth), `consumed depth: ${depth}`);
  console.log(`    depth "${depth}" shown ${how}`);
  console.log(`    consume step: ${t}`);
  console.log(`    panel: Workflow completed on LEZ | ${body} | ${ben} | ${depth}`);
  // Section 6 and 8: no path on the page, no Monero address on a LEZ surface.
  const paths = await pathsOnPage(app);
  expect(paths.found.length === 0, `a path on the page: ${paths.found.join(", ")}`);
  const scan = await addressScan(app);
  expect(scan.lez.length === 0, `a Monero address on a LEZ surface: ${scan.lez.join(", ")}`);
  console.log(`    no /Users/ or /private/ in ${paths.items} items; no Monero address on ${scan.lezItems} LEZ items (elsewhere: ${scan.other.length})`);
});

realTest("tab close: the pilot and every child stopped within 10 s; nothing listens on the test block", async (app) => {
  const pilots = findPilot();
  expect(pilots.length === 1, `${pilots.length} pilots of this profile before the close`);
  const pilot = pilots[0];
  const { procs, groups, anc } = runProcesses(pilot);
  const host = psTable().find((p) => p.pid === pilot.ppid);
  const roles = procs.map((p) => role(p, pilot.data));
  console.log(`    before the close: ${procs.length} processes of the run in ${groups.size} groups: ${roles.join(", ")}`);
  console.log(`    the backend's host process: ${host ? (host.cmd.split(" ")[0] || "").split("/").pop() : "?"} (pid ${pilot.ppid})`);
  console.log(`    listening on ${PORT_BASE}-${PORT_BASE + 99}: ${listeners().length} sockets`);
  if (!aborted) {
    expect(procs.some((p) => /sequencer_service/.test(p.cmd)), "no dev sequencer running before the close");
    expect(procs.filter((p) => /xmr-observer/.test(p.cmd)).length === 5, "not five observers before the close");
    expect(procs.some((p) => /monerod/.test(p.cmd)), "no monerod before the close");
  }

  // The app's tab: Basecamp's WorkspaceArea gives each app tab a close button
  // (a QToolButton on the tab bar, shown while the pointer is over it). Its
  // click emits tabCloseRequested -> pluginClosed -> unloadUiModule, which
  // unloads the view and the module backend (aboutToUnload).
  const bars = await app.inspector.send("findByType", { typeName: "TabBar" });
  const buttons = [];
  for (const b of bars.matches || []) {
    const t = await app.inspector.send("getTree", { objectId: b.id, depth: 1 });
    // QTabBar's own scroll arrows are QToolButtons too (ScrollLeftButton,
    // ScrollRightButton); the close buttons have no object name.
    for (const c of (t.tree && t.tree.children) || [])
      if (c.type === "QToolButton" && !/^Scroll(Left|Right)Button$/.test(c.objectName || "")) buttons.push({ bar: b, btn: c });
  }
  console.log(`    tab bars: ${(bars.matches || []).map((b) => `${b.type}${b.visible ? "" : " (hidden)"}`).join(", ")}; close buttons: ${buttons.length}`);
  expect(buttons.length === 1, `expected one tab close button (the app's), found ${buttons.length}`);
  const btn = buttons[0].btn;
  const hover = await app.inspector.send("setProperty", { objectId: btn.id, property: "visible", value: true });
  expect(!hover.error, `show the close button: ${hover.error}`);
  const from = Date.now();
  const r = await app.inspector.send("click", { objectId: btn.id });
  expect(!r.error, `click the close button: ${r.error}`);
  step(`clicked the tab's close button (${r.widget})`, from);

  // Gone: no process of the run alive (zombies count as gone), none in the
  // run's groups, none naming the data folder, and the view unloaded.
  let left = [];
  let gone = -1;
  let viewGone = -1;
  let hostGone = -1;
  while (Date.now() - from < 20000) {
    const rows = psTable().filter(live);
    const alive = new Set(rows.map((p) => p.pid));
    left = rows.filter((p) => !anc.has(p.pid) && (procs.some((q) => q.pid === p.pid) || groups.has(p.pgid) || p.cmd.includes(pilot.data)));
    if (hostGone < 0 && !alive.has(pilot.ppid)) hostGone = Date.now() - from;
    if (viewGone < 0) {
      const v = await app.findByProperty("objectName", "xmrAlpha.root");
      if (v.error || !v.matches || v.matches.length === 0) viewGone = Date.now() - from;
    }
    if (left.length === 0 && gone < 0) gone = Date.now() - from;
    if (gone >= 0 && viewGone >= 0 && (hostGone >= 0 || Date.now() - from > 12000)) break;
    await sleep(200);
  }
  const socks = listeners();
  step(`after the close: the run's processes gone at ${gone < 0 ? "never (20 s)" : (gone / 1000).toFixed(1) + " s"}; view unloaded at ${viewGone < 0 ? "never" : (viewGone / 1000).toFixed(1) + " s"}; backend host ${hostGone < 0 ? "still running" : "gone at " + (hostGone / 1000).toFixed(1) + " s"}; ${socks.length} listeners on the block`, from);
  expect(gone >= 0, `still running 20 s after the close: ${left.map((p) => role(p, pilot.data)).join(", ")}`);
  expect(gone <= 10000, `the run took ${(gone / 1000).toFixed(1)} s to stop (more than 10 s)`);
  expect(viewGone >= 0, "the view is still loaded after the close");
  expect(socks.length === 0, `still listening on ${PORT_BASE}-${PORT_BASE + 99}: ${socks.join(" | ")}`);
});

run();
