// UI tests against the fake pilot, file 2 (spec/APP-v1-alpha.md draft 3,
// sections 6 and 8): the stage lane for every scripted amount, green only for
// readback stages and never under `unknown`, `blocked` red, "Pre-checked here"
// and "Accepted by LEZ" as two lines, the consumed panel, the SUSPECT_REORG and
// equivocation alerts, the Pay rules (gone after "Pay from another wallet", the
// stagenet confirmation, "payment uncertain"), and no Monero address on any
// LEZ surface.
//
// Run it like file 1, with the sandbox off and the fake chosen in the
// environment of nix run itself:
//
//   export LOGOS_BASECAMP=github:logos-co/logos-basecamp/0.4.0 \
//     XMR_PILOT_BIN=<repo>/basecamp/fake-pilot/xmr-pilot-fake \
//     XMR_FAKE_CONTROL=<scratch>/control.json \
//     QML_INSPECTOR_PORT=<a free port of your block>
//   unset XMR_ALPHA_DIR XMR_PILOT_PROGRAMS XMR_LEZ_BIN_DIR
//   nix run .#ui-tests -- --user-dir <scratch>/ud --width 1600 --height 900
//
// 0.2.0 (phase G, U01): stagenet's first Start sets up the install's own
// chain (the fake walks the 8 steps), then SEQUENCER OK as before.
//
// The file skips itself unless state says "fake": true. It needs a fresh
// profile (the harness gives each file one) and a control file that is absent
// or {} at the start; it leaves the fake stopped, in dev mode, without knobs.
//
// Every lane is watched by a probe: a hidden Item added to the agreement's
// card that samples, every 30 ms, what the lane item and the card show. The
// readback-only and never-green-under-unknown rules are checked on every
// sample, not only at the end (a scripted step lasts about 0.6 s).
import {
  run, control, hasControl, prop, ev, shown, text, enabled, click, until, expect, exists,
  state, stackPhase, setText, fakeTest, pathsOnPage, idOf,
} from "./lib/xmr-ui.mjs";

const PUB_READBACK = ["published", "already_published"];
const CON_READBACK = ["consumed", "already_consumed"];
const AGR_READBACK = ["applied", "already_applied"];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const card = (id) => `xmrAlpha.agreement.${id}`;


async function palette(app, key) {
  return await ev(app, "xmrAlpha.root", `Theme.palette.${key}.toString()`);
}
async function colorOf(app, name) {
  return await ev(app, name, "color.toString()");
}
async function untilStack(app, phase) {
  await until(app, async () => (await stackPhase(app)) === phase, `stack ${phase}`, 30000);
}
async function lezBadge(app) {
  return await text(app, "xmrAlpha.lezStateBadge");
}
async function untilBadge(app, want) {
  await until(app, async () => (await shown(app, "xmrAlpha.lezStateBadge")) && (await lezBadge(app)) === want,
    `lezStateBadge "${want}"`, 30000);
}
async function agr(app, id) {
  return JSON.parse(await ev(app, card(id), "JSON.stringify(a)"));
}
async function laneItem(app, id) {
  return JSON.parse(await ev(app, `${card(id)}.lane`,
    "JSON.stringify({ i: currentIndex, b: busy, f: failed })"));
}
async function laneLabel(app, id) {
  return await ev(app, card(id), "lane.busyLabel");
}

// ------------------------------------------------------------------ the probe

const PROBE_QML = `
import QtQuick
Item {
    id: probe
    visible: false
    width: 0
    height: 0
    property var card: null
    property var laneItem: null
    property var payItem: null
    property var uncItem: null
    property var log: []
    property string last: ""
    function sample() {
        var c = probe.card
        if (!c || !c.a)
            return
        var st = c.st
        var s = {
            seq: st && st.lez ? st.lez.sequencer : "none",
            stage: c.a.stage,
            ps: c.a.pay ? c.a.pay.state : "",
            i: probe.laneItem ? probe.laneItem.currentIndex : -1,
            b: probe.laneItem ? probe.laneItem.busy : null,
            f: probe.laneItem ? probe.laneItem.failed : null,
            bl: c.lane.busyLabel,
            agr: c.agreementStep.stage, agrT: c.agreementStep.tone,
            pub: c.publishStep.stage, pubT: c.publishStep.tone,
            con: c.consumeStep.stage, conT: c.consumeStep.tone,
            pay: probe.payItem ? probe.payItem.visible === true : null,
            unc: probe.uncItem ? probe.uncItem.shown === true : null,
            uncSev: probe.uncItem ? probe.uncItem.severity : null,
            paused: !!(st && st.lez && st.lez.consumer && st.lez.consumer.paused)
        }
        var k = JSON.stringify(s)
        if (k !== probe.last) {
            probe.last = k
            var g = probe.log
            g.push(s)
            probe.log = g
        }
    }
    Timer { interval: 30; repeat: true; running: true; onTriggered: probe.sample() }
}`;

async function installProbe(app, id) {
  const name = card(id);
  const r = await ev(app, "xmrAlpha.root", `(function () {
    function find(item, name, depth) {
      if (!item || depth > 80) return null;
      if (item.objectName === name) return item;
      var kids = item.children || [];
      for (var i = 0; i < kids.length; ++i) { var r = find(kids[i], name, depth + 1); if (r) return r; }
      if (item.contentItem && item.contentItem !== item) return find(item.contentItem, name, depth + 1);
      return null;
    }
    var c = find(root, ${JSON.stringify(name)}, 0);
    if (!c) return "no card";
    if (find(c, ${JSON.stringify(name + ".probe")}, 0)) return "exists";
    var p = Qt.createQmlObject(${JSON.stringify(PROBE_QML)}, c, "xmrProbe");
    p.objectName = ${JSON.stringify(name + ".probe")};
    p.laneItem = find(c, ${JSON.stringify(name + ".lane")}, 0);
    p.payItem = find(c, ${JSON.stringify(name + ".pay")}, 0);
    p.uncItem = find(c, ${JSON.stringify(name + ".payUncertain")}, 0);
    p.card = c;
    p.sample();
    return p.laneItem && p.payItem && p.uncItem ? "installed" : "installed, items missing";
  })()`);
  expect(r === "installed" || r === "exists", `probe for ${id.slice(0, 8)}: ${r}`);
}

async function probeLog(app, id) {
  return JSON.parse(await ev(app, `${card(id)}.probe`, "JSON.stringify(log)"));
}

// Section 6: green on a LEZ step only for a readback stage with the sequencer
// ok; no LEZ step green under `unknown` (or `down`). Answers the samples that
// break it.
function greenViolations(log) {
  const bad = [];
  for (const s of log) {
    const green = s.b === false && s.f === false;
    const why = [];
    if (green && s.i === 4 && !PUB_READBACK.includes(s.pub)) why.push(`Publish green at ${s.pub}`);
    if (green && s.i === 5 && !CON_READBACK.includes(s.con)) why.push(`Consume green at ${s.con}`);
    if (green && (s.i === 4 || s.i === 5) && s.seq !== "ok") why.push(`LEZ stage ${s.i} green under ${s.seq}`);
    if (s.pubT === "ok" && (!PUB_READBACK.includes(s.pub) || s.seq !== "ok")) why.push(`publish text green at ${s.pub}/${s.seq}`);
    if (s.conT === "ok" && (!CON_READBACK.includes(s.con) || s.seq !== "ok")) why.push(`consume text green at ${s.con}/${s.seq}`);
    if (s.agrT === "ok" && (!AGR_READBACK.includes(s.agr) || s.seq !== "ok")) why.push(`agreement text green at ${s.agr}/${s.seq}`);
    if (s.seq === "unknown" && (s.i === 4 || s.i === 5) && !(s.b === true && s.bl === "sequencer: unknown"))
      why.push(`under unknown the lane is not busy "sequencer: unknown" (i ${s.i}, busy ${s.b}, "${s.bl}")`);
    if (why.length) bad.push(why.join("; ") + " :: " + JSON.stringify(s));
  }
  return bad;
}

async function checkGreen(app, id, label) {
  const log = await probeLog(app, id);
  const bad = greenViolations(log);
  expect(bad.length === 0, `${label}: ${bad.length} samples break readback-only green; first: ${bad[0]}`);
  return log;
}

// ------------------------------------------------------------------ actions

async function ids(app) {
  return (await state(app)).agreements.map((a) => a.agreement_id);
}

// Creates an agreement through the amount field and Create; answers its id,
// with the probe installed.
async function create(app, xmr) {
  const before = await ids(app);
  await setText(app, "xmrAlpha.amount", xmr);
  await until(app, async () => await enabled(app, "xmrAlpha.create"), `Create enabled for ${xmr}`);
  await click(app, "xmrAlpha.create");
  let id = "";
  await until(app, async () => {
    const now = await ids(app);
    id = now.find((x) => !before.includes(x)) || "";
    return id.length > 0;
  }, `agreement for ${xmr}`);
  await until(app, async () => {
    try { await idOf(app, `${card(id)}.lane`); return true; } catch (e) { return false; }
  }, "its card");
  await installProbe(app, id);
  console.log(`    created ${xmr} XMR: ${id.slice(0, 8)}…`);
  return id;
}

async function untilStage(app, id, stages, what, timeout = 40000) {
  const want = Array.isArray(stages) ? stages : [stages];
  await until(app, async () => want.includes((await agr(app, id)).stage), what || `stage ${want.join("|")}`, timeout);
}

// Dev Pay, through the card's Pay button only. The fake holds `bootstrapped`
// until a pay or a reveal, as the real pilot does (APP 4: Pay only there), so
// the button is offered until it is pressed.
async function payDev(app, id) {
  const A = card(id);
  await until(app, async () => {
    const a = await agr(app, id);
    return AGR_READBACK.includes(a.lez && a.lez.agreement ? a.lez.agreement.stage : "") && a.stage === "bootstrapped";
  }, "bootstrapped", 30000);
  await until(app, async () => (await shown(app, `${A}.pay`)) && (await enabled(app, `${A}.pay`)), "Pay offered", 15000);
  expect((await text(app, `${A}.pay`)) === "Pay from the dev payer", "dev Pay label");
  await click(app, `${A}.pay`);
  await until(app, async () => ["intent", "sent", "uncertain"].includes((await agr(app, id)).pay.state), "paid");
}

async function untilVerified(app, id) {
  await until(app, async () => {
    const a = await agr(app, id);
    return a.stage === "attested" && a.package && a.package.verified;
  }, "attested and pre-checked here", 60000);
}

async function publish(app, id) {
  const A = card(id);
  await until(app, async () => (await shown(app, `${A}.publish`)) && (await enabled(app, `${A}.publish`)), "Publish on LEZ offered");
  await click(app, `${A}.publish`);
}

async function consume(app, id) {
  const A = card(id);
  await until(app, async () => (await shown(app, `${A}.consume`)) && (await enabled(app, `${A}.consume`)), "Consume offered");
  await click(app, `${A}.consume`);
}

async function untilLez(app, id, side, stages, timeout = 30000) {
  const want = Array.isArray(stages) ? stages : [stages];
  await until(app, async () => {
    const a = await agr(app, id);
    return want.includes(a.lez && a.lez[side] ? a.lez[side].stage : "");
  }, `${side} ${want.join("|")}`, timeout);
}

// The view draws the lane from the card's last update: give it one tick.
async function settled() {
  await sleep(400);
}

// To the point where Publish is offered: create, pay, ten confirmations,
// three approvals, the package pre-checked here.
async function toPackage(app, xmr) {
  const id = await create(app, xmr);
  await payDev(app, id);
  await untilVerified(app, id);
  return id;
}

async function unpause(app) {
  // A knob acts when its value changes: "1" first, then "0".
  control({ XMR_FAKE_LEZ_PAUSED: "1" });
  await sleep(800);
  control({ XMR_FAKE_LEZ_PAUSED: "0" });
  await until(app, async () => !(await shown(app, "xmrAlpha.lezPausedBadge")), "consumption unpaused");
}

// Every item on a LEZ surface (the header's LEZ badges, the environment card's
// LEZ part, and each card's lane, LEZ steps, "Accepted by LEZ", consumed panel
// and marks) and every other item, checked for a Monero address (95 or 106
// base58 characters). Items under a card's payment panel are counted apart.
async function addressScan(app) {
  return JSON.parse(await ev(app, "xmrAlpha.root", `(function () {
    var RE = /(?:^|[^1-9A-HJ-NP-Za-km-z])([1-9A-HJ-NP-Za-km-z]{95}|[1-9A-HJ-NP-Za-km-z]{106})(?![1-9A-HJ-NP-Za-km-z])/;
    var out = { lez: [], payment: [], other: [], lezItems: 0, items: 0 };
    var seen = [];
    function isLez(name) {
      return /^xmrAlpha\\.lez/.test(name)
          || /^xmrAlpha\\.agreement\\.[0-9a-f]+\\.(lez|lane|accepted|consumed|marks)(\\.|$)/.test(name);
    }
    function walk(item, depth, inLez, inPay, label) {
      if (!item || depth > 80 || seen.indexOf(item) >= 0) return;
      seen.push(item);
      var name = item.objectName || "";
      if (isLez(name)) { inLez = true; label = name; }
      if (/\\.payment$/.test(name)) { inPay = true; label = name; }
      if (inLez) out.lezItems++;
      var keys = ["text", "message", "title", "value", "placeholderText", "label", "busyLabel"];
      for (var k = 0; k < keys.length; ++k) {
        var v = item[keys[k]];
        if (typeof v === "string" && RE.test(v))
          (inLez ? out.lez : inPay ? out.payment : out.other).push((name || label || "?") + "." + keys[k]);
      }
      var kids = item.children || [];
      for (var i = 0; i < kids.length; ++i) walk(kids[i], depth + 1, inLez, inPay, label);
      if (item.contentItem) walk(item.contentItem, depth + 1, inLez, inPay, label);
    }
    walk(root, 0, false, false, "");
    out.items = seen.length;
    return JSON.stringify(out);
  })()`));
}

async function noAddressOnLez(app, when) {
  const r = await addressScan(app);
  expect(r.lez.length === 0, `a Monero address on a LEZ surface (${when}): ${r.lez.join(", ")}`);
  expect(r.lezItems > 20, `only ${r.lezItems} LEZ items walked (${when})`);
  console.log(`    no Monero address on ${r.lezItems} LEZ items of ${r.items} (${when}); payment panel: ${r.payment.length}, elsewhere: ${r.other.length}`);
  return r;
}

async function noPaths(app, when) {
  const r = await pathsOnPage(app);
  expect(r.found.length === 0, `path on the page (${when}): ${r.found.join(", ")}`);
  console.log(`    no /Users/ or /private/ in ${r.items} items (${when})`);
}

// ======================================================================= dev

fakeTest("dev: Start, LEZ set up, Create on", async (app) => {
  expect(hasControl(), "XMR_FAKE_CONTROL is not exported in the environment of nix run");
  control({});
  if ((await state(app)).mode !== "dev") {
    await click(app, "xmrAlpha.modeDev");
    await until(app, async () => (await text(app, "xmrAlpha.modeBadge")) === "DEV · REGTEST", "dev mode");
  }
  await click(app, "xmrAlpha.start");
  await untilStack(app, "running");
  await untilBadge(app, "SEQUENCER OK");
  await setText(app, "xmrAlpha.amount", "0.25");
  await until(app, async () => await enabled(app, "xmrAlpha.create"), "Create on");
});

let doneId = "";

fakeTest("0.25 (default): the lane through Consume, green only on readback; two lines; consumed panel", async (app) => {
  const id = await create(app, "0.25");
  doneId = id;
  const A = card(id);
  await payDev(app, id);
  await untilVerified(app, id);
  await settled();
  let lane = await laneItem(app, id);
  expect(lane.i === 3 && !lane.b && !lane.f, `the verified package is not the green current stage: ${JSON.stringify(lane)}`);
  expect(await shown(app, `${A}.prechecked`), "no Pre-checked here line");
  expect(!(await shown(app, `${A}.accepted`)), "Accepted by LEZ before publishing");
  const agrText = await text(app, `${A}.lez.agreement.text`);
  expect(/^on LEZ since block \d+ · /.test(agrText), `agreement line: ${agrText}`);
  console.log("    agreement:", agrText);

  await publish(app, id);
  await untilLez(app, id, "publish", "published");
  await settled();
  lane = await laneItem(app, id);
  expect(lane.i === 4 && !lane.b && !lane.f, `Publish not green once published: ${JSON.stringify(lane)}`);
  const success = await palette(app, "success");
  expect((await colorOf(app, `${A}.lez.publish.text`)) === success, "published text not in the success colour");

  // "Pre-checked here" and "Accepted by LEZ": two separate lines.
  const pre = await text(app, `${A}.prechecked`);
  const acc = await text(app, `${A}.accepted`);
  expect(await shown(app, `${A}.prechecked`) && await shown(app, `${A}.accepted`), "both lines shown");
  expect((await idOf(app, `${A}.prechecked`)) !== (await idOf(app, `${A}.accepted`)), "one item for both lines");
  expect(pre.startsWith("Pre-checked here: 3 observer approvals verified on this computer"), `pre-checked line: ${pre}`);
  expect(/^Accepted by LEZ in block \d+/.test(acc), `accepted line: ${acc}`);
  expect(!pre.includes("Accepted by LEZ") && !acc.includes("Pre-checked"), "the lines are mixed");
  console.log("    line 1:", pre);
  console.log("    line 2:", acc);

  await consume(app, id);
  await untilLez(app, id, "consume", "consumed");
  await settled();
  lane = await laneItem(app, id);
  expect(lane.i === 5 && !lane.b && !lane.f, `Consume not green once consumed: ${JSON.stringify(lane)}`);
  expect((await colorOf(app, `${A}.lez.consume.text`)) === success, "consumed text not in the success colour");
  expect(!(await shown(app, `${A}.publish`)) && !(await shown(app, `${A}.consume`)), "Publish or Consume offered after Consume");

  // The consumed panel (section 6).
  await until(app, async () => await shown(app, `${A}.consumed`), "consumed panel");
  expect((await text(app, `${A}.consumed.title`)) === "Workflow completed on LEZ", "consumed title");
  const body = await text(app, `${A}.consumed.text`);
  expect(/^C wrote its valueless 'workflow completed' record for this agreement in block \d+\. No token was minted, and nothing can be redeemed\.$/.test(body),
    `consumed text: ${body}`);
  expect(/^Action reference \S{4}…\S{4}$/.test(await text(app, `${A}.consumed.actionReference`)), "action reference not short");
  expect((await prop(app, `${A}.consumed.copyActionReference`, "value")).length === 64, "action reference copy value");
  const ben = await text(app, `${A}.consumed.beneficiary`);
  expect(/^Beneficiary: the admin account \(\S{4}…\S{4}\)$/.test(ben), `beneficiary: ${ben}`);
  expect(/^Statement hash \S{4}…\S{4}$/.test(await text(app, `${A}.consumed.statementHash`)), "statement hash not short");
  expect(/^\d+ blocks? deep$/.test(await text(app, `${A}.consumed.depth`)), "consumed depth");
  console.log("    consumed:", body, "|", ben, "|", await text(app, `${A}.consumed.depth`));

  const log = await checkGreen(app, id, "0.25");
  const sawCreating = log.some((s) => s.i === 0 && s.b === true && s.bl === "Creating on LEZ…");
  const pubBusy = log.filter((s) => s.i === 4 && s.b === true && ["submitted", "included"].includes(s.pub)).map((s) => s.pub);
  const conBusy = log.filter((s) => s.i === 5 && s.b === true && ["submitted", "included"].includes(s.con)).map((s) => s.con);
  expect(sawCreating, "the lane never showed \"Creating on LEZ…\"");
  expect(pubBusy.includes("submitted") && pubBusy.includes("included"), `publish not busy through submitted and included: ${pubBusy}`);
  expect(conBusy.includes("submitted") && conBusy.includes("included"), `consume not busy through submitted and included: ${conBusy}`);
  console.log(`    ${log.length} lane samples, none green before readback; busy: publish ${[...new Set(pubBusy)]}, consume ${[...new Set(conBusy)]}`);
});

fakeTest("sequencer unknown, then down: the consumed agreement is never green; then ok again", async (app) => {
  const A = card(doneId);
  const success = await palette(app, "success");
  const warning = await palette(app, "warning");
  control({ XMR_FAKE_LEZ: "unknown" });
  await untilBadge(app, "SEQUENCER UNKNOWN");
  await settled();
  let lane = await laneItem(app, doneId);
  expect(lane.i === 4 && lane.b && !lane.f, `lane under unknown: ${JSON.stringify(lane)}`);
  expect((await laneLabel(app, doneId)) === "sequencer: unknown", "lane label under unknown");
  for (const side of ["agreement", "publish", "consume"]) {
    expect((await text(app, `${A}.lez.${side}.text`)) === "sequencer: unknown", `${side} text under unknown`);
    expect((await colorOf(app, `${A}.lez.${side}.text`)) === warning, `${side} not in the warning colour under unknown`);
  }
  expect((await colorOf(app, `${A}.accepted`)) !== success, "Accepted by LEZ green under unknown");
  // No success claimed under unknown (APP 4; review-app M4).
  const accU = await text(app, `${A}.accepted`);
  expect(/^Last read: the publish record at block \d+; sequencer: unknown \(not confirmed\)$/.test(accU), `accepted line under unknown: ${accU}`);
  expect((await text(app, `${A}.consumed.title`)) === "Not confirmed: sequencer unknown", "consumed title under unknown");
  const panU = await text(app, `${A}.consumed.text`);
  expect(/^Last read: C's record at block \d+; sequencer: unknown \(not confirmed\)\.$/.test(panU), `consumed text under unknown: ${panU}`);
  expect((await colorOf(app, `${A}.consumed.title`)) !== success, "consumed title green under unknown");
  console.log("    unknown: lane busy at Publish, \"sequencer: unknown\", every LEZ step in the warning colour;", accU, "|", panU);

  control({ XMR_FAKE_LEZ: "down" });
  await untilBadge(app, "SEQUENCER STOPPED");
  await settled();
  lane = await laneItem(app, doneId);
  expect(lane.i === 6 && !lane.b && !lane.f, `lane under down: ${JSON.stringify(lane)}`);
  for (const side of ["publish", "consume"]) {
    const t = await text(app, `${A}.lez.${side}.text`);
    expect(/^accepted by LEZ at block \d+; last read at height \d+; sequencer stopped$/.test(t), `${side} under down: ${t}`);
    expect((await colorOf(app, `${A}.lez.${side}.text`)) !== success, `${side} green under down`);
  }
  const accD = await text(app, `${A}.accepted`);
  expect(/^Last read: published at block \d+; last read at height \d+; sequencer stopped$/.test(accD), `accepted line under down: ${accD}`);
  expect((await text(app, `${A}.consumed.title`)) === "Workflow completed on LEZ, as last read", "consumed title under down");
  expect((await colorOf(app, `${A}.consumed.title`)) !== success, "consumed title green under down");
  console.log("    down:", await text(app, `${A}.lez.publish.text`), "|", accD);

  control({ XMR_FAKE_LEZ: "ok" });
  await untilBadge(app, "SEQUENCER OK");
  await settled();
  lane = await laneItem(app, doneId);
  expect(lane.i === 5 && !lane.b && !lane.f, `lane back to green Consume: ${JSON.stringify(lane)}`);
  expect((await text(app, `${A}.consumed.title`)) === "Workflow completed on LEZ", "consumed title back");
  await checkGreen(app, doneId, "0.25 under unknown and down");
});

fakeTest("0.404: create-agreement refused AddressNotWithheld; red at Agreement; no Pay", async (app) => {
  const id = await create(app, "0.404");
  const A = card(id);
  await untilStage(app, id, "failed");
  await settled();
  const lane = await laneItem(app, id);
  expect(lane.i === 0 && lane.f && !lane.b, `lane: ${JSON.stringify(lane)}`);
  const t = await text(app, `${A}.lez.agreement.text`);
  expect(t.includes("AddressNotWithheld"), `agreement step: ${t}`);
  expect((await colorOf(app, `${A}.lez.agreement.text`)) === (await palette(app, "error")), "refusal not red");
  expect((await prop(app, `${A}.alert.0`, "message")).includes("handed out the address before LEZ"), "alert");
  expect(!(await shown(app, `${A}.pay`)) && !(await shown(app, `${A}.reveal`)) && !(await shown(app, `${A}.publish`)), "an action offered");
  await checkGreen(app, id, "0.404");
  console.log("    agreement:", t);
});

fakeTest("0.666: the payment does not match; red at Observers", async (app) => {
  const id = await create(app, "0.666");
  await payDev(app, id);
  await untilStage(app, id, "failed");
  await settled();
  const lane = await laneItem(app, id);
  expect(lane.i === 2 && lane.f && !lane.b, `lane: ${JSON.stringify(lane)}`);
  expect((await prop(app, `${card(id)}.alert.0`, "message")).includes("refused the payment"), "alert");
  expect(!(await shown(app, `${card(id)}.publish`)), "Publish offered");
  await checkGreen(app, id, "0.666");
});

fakeTest("0.503: publish refused_locally SetNotAllowed, can_send: warning, not busy, Publish still offered", async (app) => {
  const id = await toPackage(app, "0.503");
  const A = card(id);
  await publish(app, id);
  await untilLez(app, id, "publish", "refused_locally");
  await settled();
  // Nothing runs after a refusal that ended the request: not busy, the
  // package stays the current stage (review-app M5).
  const lane = await laneItem(app, id);
  expect(lane.i === 3 && !lane.b && !lane.f, `lane: ${JSON.stringify(lane)}`);
  const t = await text(app, `${A}.lez.publish.text`);
  expect(t === "refused before sending: SetNotAllowed", `publish text: ${t}`);
  expect((await colorOf(app, `${A}.lez.publish.text`)) === (await palette(app, "warning")), "not in the warning colour");
  await until(app, async () => (await shown(app, `${A}.publish`)) && (await enabled(app, `${A}.publish`)), "Publish offered again");
  expect(!(await shown(app, `${A}.accepted`)), "Accepted by LEZ after a refusal");
  await checkGreen(app, id, "0.503");
  console.log("    publish:", t);
});

fakeTest("0.555: publish dropped, sent again, then published; busy, never green, until the readback", async (app) => {
  const id = await toPackage(app, "0.555");
  await publish(app, id);
  await untilLez(app, id, "publish", "published");
  await settled();
  const log = await checkGreen(app, id, "0.555");
  expect(log.some((s) => s.pub === "dropped" && s.pubT === "busy" && s.i === 4 && s.b === true), "dropped never shown as busy");
  expect((await agr(app, id)).lez.publish.resends >= 1, "not sent again");
  const lane = await laneItem(app, id);
  expect(lane.i === 4 && !lane.b && !lane.f, `Publish not green once published: ${JSON.stringify(lane)}`);
  console.log("    stages seen:", [...new Set(log.map((s) => s.pub))].join(" → "));
});

fakeTest("0.777: the sequencer turns unknown during publish: busy \"sequencer: unknown\", no green; then published", async (app) => {
  const id = await toPackage(app, "0.777");
  await publish(app, id);
  await untilLez(app, id, "publish", "published", 40000);
  await settled();
  const log = await checkGreen(app, id, "0.777");
  const unknown = log.filter((s) => s.seq === "unknown");
  expect(unknown.length > 0, "the probe never saw the sequencer unknown");
  expect(unknown.every((s) => s.i === 4 && s.b === true && s.bl === "sequencer: unknown" && s.pubT === "warn"),
    `under unknown: ${JSON.stringify(unknown[0])}`);
  const lane = await laneItem(app, id);
  expect(lane.i === 4 && !lane.b && !lane.f, `Publish not green once published: ${JSON.stringify(lane)}`);
  console.log(`    ${unknown.length} samples under unknown, all busy "sequencer: unknown"; then published`);
});

fakeTest("0.82: consume blocked: red at Consume, Consume off", async (app) => {
  const id = await toPackage(app, "0.82");
  const A = card(id);
  await publish(app, id);
  await untilLez(app, id, "publish", "published");
  await consume(app, id);
  await untilLez(app, id, "consume", "blocked");
  await settled();
  const lane = await laneItem(app, id);
  expect(lane.i === 5 && lane.f && !lane.b, `lane: ${JSON.stringify(lane)}`);
  const t = await text(app, `${A}.lez.consume.text`);
  expect(t === "blocked by the operator after review; will not be consumed", `consume text: ${t}`);
  expect((await colorOf(app, `${A}.lez.consume.text`)) === (await palette(app, "error")), "blocked not red");
  expect((await text(app, `${A}.lez.consume.refusal`)).includes("AgreementBlocked"), "no code name");
  expect(!(await shown(app, `${A}.consume`)) || !(await enabled(app, `${A}.consume`)), "Consume offered after blocked");
  expect(!(await shown(app, `${A}.consumed`)), "consumed panel for a blocked agreement");
  await checkGreen(app, id, "0.82");
});

fakeTest("0.88: SUSPECT_REORG after the package: red alert, Publish and Consume off, consumption paused", async (app) => {
  const id = await toPackage(app, "0.88");
  const A = card(id);
  await until(app, async () => await shown(app, `${A}.marks`), "the SUSPECT_REORG notice");
  expect((await prop(app, `${A}.marks`, "title")) === "SUSPECT_REORG", "marks title");
  expect((await ev(app, `${A}.marks`, "severity === LogosNotice.Error")) === true, "marks notice not red");
  await until(app, async () => (await prop(app, `${A}.marks`, "message")).includes("consumption is paused for the app"), "paused line");
  const msg = await prop(app, `${A}.marks`, "message");
  expect(msg.includes("Publish and Consume are off for this agreement"), `marks: ${msg}`);
  const alerts = await ev(app, A, "JSON.stringify(a.alerts.map(function (x) { return x.text }))");
  expect(/observer-2 \(node [^)]+\) marked this payment SUSPECT_REORG/.test(alerts), `alert does not name the observer and its node: ${alerts}`);
  expect((await ev(app, `${A}.alert.0`, "severity === LogosNotice.Error")) === true, "alert not red");
  expect(!(await shown(app, `${A}.publish`)) || !(await enabled(app, `${A}.publish`)), "Publish on offer after the mark");
  await until(app, async () => await shown(app, "xmrAlpha.lezPausedBadge"), "CONSUMPTION PAUSED");
  await checkGreen(app, id, "0.88");
  console.log("    marks:", msg);
  console.log("    alert:", JSON.parse(alerts)[0]);
  await unpause(app);
});

fakeTest("0.89: publish AlreadyPublished (equivocation): red at Publish, alert, consumption paused", async (app) => {
  const id = await toPackage(app, "0.89");
  const A = card(id);
  await publish(app, id);
  await untilLez(app, id, "publish", "refused_locally");
  await until(app, async () => await shown(app, `${A}.marks`), "the equivocation notice");
  await settled();
  const lane = await laneItem(app, id);
  expect(lane.i === 4 && lane.f && !lane.b, `lane: ${JSON.stringify(lane)}`);
  expect((await text(app, `${A}.lez.publish.text`)).includes("AlreadyPublished"), "publish step does not name AlreadyPublished");
  expect((await colorOf(app, `${A}.lez.publish.text`)) === (await palette(app, "error")), "not red");
  expect((await prop(app, `${A}.marks`, "title")) === "Equivocation", "marks title");
  await until(app, async () => (await prop(app, `${A}.marks`, "message")).includes("consumption is paused for the app"), "paused line");
  const msg = await prop(app, `${A}.marks`, "message");
  expect(msg.includes("Publish and Consume are off for this agreement"), `marks: ${msg}`);
  expect((await prop(app, `${A}.alert.0`, "message")).includes("another statement was published for this agreement"), "alert");
  expect(!(await shown(app, `${A}.publish`)) || !(await enabled(app, `${A}.publish`)), "Publish on offer after equivocation");
  await until(app, async () => await shown(app, "xmrAlpha.lezPausedBadge"), "CONSUMPTION PAUSED");
  await checkGreen(app, id, "0.89");
  console.log("    marks:", msg);
  await unpause(app);
});

fakeTest("0.88 with the pause failing: NOT paused, said in the card and the environment; Consume held", async (app) => {
  control({ XMR_FAKE_PAUSE_FAIL: "1" });
  const id = await toPackage(app, "0.88");
  const A = card(id);
  await until(app, async () => (await agr(app, id)).marks.pause === "failed", "marks.pause failed", 30000);
  await until(app, async () => await shown(app, "xmrAlpha.lez.pauseFailed"), "the pause-failed notice");
  const msg = await prop(app, `${A}.marks`, "message");
  expect(msg.includes("the pause failed: run it from a terminal; consumption is NOT paused"), `marks: ${msg}`);
  expect((await prop(app, "xmrAlpha.lez.pauseFailed", "title")) === "A mark is open and consumption is NOT paused", "notice title");
  expect((await ev(app, "xmrAlpha.lez.pauseFailed", "severity === LogosNotice.Error")) === true, "notice not red");
  expect(!(await shown(app, "xmrAlpha.lezPausedBadge")), "CONSUMPTION PAUSED shown although the pause failed");
  // Consume is held for every agreement while the pause failed.
  expect((await ev(app, "xmrAlpha.root", "Alpha.pauseOpen(root.st).length")) >= 1, "no open pause");
  await checkGreen(app, id, "0.88 pause failed");
  console.log("    marks:", msg);
  console.log("    environment:", await prop(app, "xmrAlpha.lez.pauseFailed", "message"));
  control({ XMR_FAKE_PAUSE_FAIL: null });
  await click(app, `${A}.close`);
  if (await exists(app, `${A}.closeConfirm`)) {
    await until(app, async () => await shown(app, `${A}.closeConfirm`), "close confirmation");
    await click(app, `${A}.closeConfirm`);
  }
  await until(app, async () => (await agr(app, id)).stage === "closed", "closed");
  await settled();
  // M2: closing keeps the SUSPECT_REORG agreement's failure red, never green.
  const lane = await laneItem(app, id);
  expect(lane.f && !lane.b, `closed lane: ${JSON.stringify(lane)}`);
  // Closing the marked agreement releases the app-wide hold (alpha.js pauseOpen).
  await until(app, async () => !(await shown(app, "xmrAlpha.lez.pauseFailed")), "notice gone once closed", 10000);
  console.log("    closed: lane", JSON.stringify(lane), "; the pause-failed notice is gone");
});

fakeTest("0.999999999999: the first create crashes the fake; it restarts; the second create runs", async (app) => {
  const before = await ids(app);
  await setText(app, "xmrAlpha.amount", "0.999999999999");
  await until(app, async () => await enabled(app, "xmrAlpha.create"), "Create enabled");
  await click(app, "xmrAlpha.create");
  await until(app, async () => (await ev(app, "xmrAlpha.root",
    "root.notices.some(function (n) { return n.text.indexOf('xmr-pilot restarted') >= 0 })")) === true,
  "the pilot restarted", 60000);
  await until(app, async () => (await ev(app, "xmrAlpha.root", "live")) === true, "live again", 30000);
  const after = await ids(app);
  expect(after.length === before.length, "the crashed create left an agreement");
  if ((await stackPhase(app)) !== "running") {
    await click(app, "xmrAlpha.start");
    await untilStack(app, "running");
  }
  await untilBadge(app, "SEQUENCER OK");
  const id = await create(app, "0.999999999999");
  await untilStage(app, id, ["bootstrapped", "waiting_payment"]);
  await checkGreen(app, id, "0.999999999999");
  console.log("    restarted; the second create reached", (await agr(app, id)).stage);
});

fakeTest("dev: no Monero address on any LEZ surface, no path", async (app) => {
  const r = await noAddressOnLez(app, "dev, end");
  expect(r.other.length === 0 && r.payment.length === 0, "an address in dev mode");
  await noPaths(app, "dev, end");
});

// ================================================================== stagenet

async function untilPayShown(app, id) {
  try {
    await until(app, async () => (await shown(app, `${card(id)}.pay`)) && (await enabled(app, `${card(id)}.pay`)), "Pay offered", 15000);
  } catch (e) {
    const a = await agr(app, id);
    throw new Error(`Pay was never offered (stage ${a.stage}, pay ${a.pay.state}). Section 4 allows Pay only at bootstrapped; `
      + "a fake that leaves bootstrapped by itself (B06 finding 1) never lets the view offer it");
  }
}

async function payConfirmed(app, id) {
  const A = card(id);
  await untilPayShown(app, id);
  await click(app, `${A}.pay`);
  await until(app, async () => await shown(app, `${A}.payConfirmation`), "Pay confirmation");
  await click(app, `${A}.payConfirm`);
}

fakeTest("stagenet: Start; SEQUENCER OK", async (app) => {
  await click(app, "xmrAlpha.stop");
  await untilStack(app, "stopped");
  await click(app, "xmrAlpha.modeStagenet");
  await until(app, async () => (await text(app, "xmrAlpha.modeBadge")) === "STAGENET", "stagenet mode");
  await click(app, "xmrAlpha.start");
  await untilStack(app, "running");
  await untilBadge(app, "SEQUENCER OK");
});

fakeTest("stagenet Pay: a confirmation with the amount, fee reserve, balance afterwards, cannot be undone", async (app) => {
  const id = await create(app, "0.3");
  const A = card(id);
  await untilPayShown(app, id);
  expect((await text(app, `${A}.pay`)) === "Pay from the funder", "stagenet Pay label");
  await click(app, `${A}.pay`);
  await until(app, async () => await shown(app, `${A}.payConfirmation`), "confirmation shown");
  expect(!(await shown(app, `${A}.pay`)), "Pay stays while confirming");
  const title = await prop(app, `${A}.payConfirmation`, "title");
  const msg = await prop(app, `${A}.payConfirmation`, "message");
  expect(title === "Pay 0.3 XMR from the funder?", `title: ${title}`);
  for (const w of ["exactly 0.3 XMR", "Fee reserve: 0.01 XMR", "balance afterwards", "from 2.5 XMR now", "cannot be undone"]) {
    expect(msg.includes(w), `the confirmation does not say "${w}": ${msg}`);
  }
  console.log("    confirmation:", title, "|", msg);
  await click(app, `${A}.payCancel`);
  await until(app, async () => !(await shown(app, `${A}.payConfirmation`)), "confirmation gone");
  expect((await agr(app, id)).pay.state === "none", "Don't pay paid");
  await click(app, `${A}.pay`);
  await until(app, async () => await shown(app, `${A}.payConfirmation`), "confirmation again");
  await click(app, `${A}.payConfirm`);
  await until(app, async () => (await agr(app, id)).pay.state === "sent", "paid");
  await until(app, async () => !(await shown(app, `${A}.pay`)), "Pay gone once paid");
  await checkGreen(app, id, "stagenet 0.3");
});

fakeTest("stagenet: Pay from another wallet: Pay gone at once and after; the address only in the panel", async (app) => {
  const id = await create(app, "0.31");
  const A = card(id);
  await untilPayShown(app, id);
  await until(app, async () => (await shown(app, `${A}.reveal`)) && (await enabled(app, `${A}.reveal`)), "Pay from another wallet offered");
  await click(app, `${A}.reveal`);
  expect(!(await shown(app, `${A}.pay`)), "Pay shown while the payment panel opens");
  await until(app, async () => (await ev(app, `${A}.payment.address`, "text.length")) === 95, "the address", 15000);
  expect(!(await shown(app, `${A}.pay`)), "Pay shown with the payment panel open");
  const r = await noAddressOnLez(app, "payment panel open");
  expect(r.payment.length >= 2, `the scan does not see the panel's address (${r.payment.join(", ")})`);
  expect(r.other.length === 0, `an address outside the payment panel: ${r.other.join(", ")}`);
  await click(app, `${A}.payment.hide`);
  await until(app, async () => (await ev(app, A, "paymentOpen")) === false, "panel closed");
  await until(app, async () => (await agr(app, id)).pay.state === "external", "pay state external");
  await settled();
  expect(!(await shown(app, `${A}.pay`)), "Pay offered after Pay from another wallet");
  expect(await shown(app, `${A}.reveal`), "Pay from another wallet not offered again");
  const log = await checkGreen(app, id, "stagenet 0.31");
  expect(!log.some((s) => s.ps === "external" && s.pay), "the probe saw Pay with the payment external");
  console.log("    Pay gone after the reveal; the address shown only in the panel (length 95)");
});

fakeTest("stagenet 0.606: payment uncertain in the warning colour, no Pay; then found", async (app) => {
  const id = await create(app, "0.606");
  const A = card(id);
  await payConfirmed(app, id);
  await until(app, async () => (await agr(app, id)).pay.state === "sent", "found and sent", 30000);
  await settled();
  const log = await checkGreen(app, id, "stagenet 0.606");
  const unc = log.filter((s) => s.ps === "uncertain");
  const warning = await ev(app, "xmrAlpha.root", "LogosNotice.Warning");
  expect(unc.length > 0, "the probe never saw the payment uncertain");
  expect(unc.every((s) => s.unc === true && s.pay === false && s.uncSev === warning),
    `while uncertain: ${JSON.stringify(unc.find((s) => !(s.unc === true && s.pay === false && s.uncSev === warning)))}`);
  expect((await prop(app, `${A}.payUncertain`, "title")) === "Payment uncertain", "title");
  expect((await prop(app, `${A}.payUncertain`, "message")) === "checking the funder's wallet for this payment", "message");
  expect(!(await ev(app, `${A}.payUncertain`, "shown")), "still uncertain after found");
  expect(!(await shown(app, `${A}.pay`)), "Pay after found");
  console.log(`    ${unc.length} samples uncertain: notice shown (warning), no Pay; then sent`);
});

fakeTest("stagenet: no Monero address on any LEZ surface, no path; stop, back to dev", async (app) => {
  await noAddressOnLez(app, "stagenet, end");
  await noPaths(app, "stagenet, end");
  await click(app, "xmrAlpha.stop");
  await untilStack(app, "stopped");
  await click(app, "xmrAlpha.modeDev");
  await until(app, async () => (await text(app, "xmrAlpha.modeBadge")) === "DEV · REGTEST", "dev mode badge");
  control({ XMR_FAKE_LEZ: null, XMR_FAKE_LEZ_LEDGER: null, XMR_FAKE_LEZ_PAUSED: null });
});

run();
