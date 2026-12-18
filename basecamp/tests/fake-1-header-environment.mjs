// UI tests against the fake pilot, file 1 (spec/APP-v1-alpha.md draft 4,
// sections 6 and 8): the header badges (0.2.0: THIS COMPUTER and the developer
// override badge), the environment card's LEZ part with the deployed image
// ids, dev setup and "Start dev over", Create's reasons, stagenet's own setup
// at the first start ("about 4-5 minutes", Try again, no Register on LEZ), the
// paused notice, the funder card (QR, "no value" line), and no path on the page.
//
// Round 3 (U02): ONE COMPUTER in the alpha badge (R3-D4); the stagenet
// operator commands come from the pilot's lez.admin and say "run ... in a
// terminal" (R3-D5); a stagenet node's changed certificate: the question,
// a required confirmation, accept_node_pin, then Start again (R3-D3).
//
// 0.2.1 (U3; design 1.2-1.9, 3.6, 5.2, 5.3): a changed certificate no longer
// stops the stack. Two nodes at once (monerodevs-2, kernal): the stack runs
// with observers 1, 3 and 4, rows 2 and 5 WAITING (neutral), two question
// cards (xmrAlpha.nodePin.<node>.*) in the running form, the summary and the
// coordinator/funder lines; each card's own confirmation; both trusted while
// it runs, then 5 of 5 with the coordinator kept (D4). The accepted
// certificate changing again; boldsuck alone stops the start (stopped form,
// "the next start uses it"). Busy rows (BUSY, info colour, since and "as of").
// The older-chain card (stagenet: no button; dev: Start dev over, then a
// fresh chain). Each sequencer reason's line and colour (D18).
//
// Run with the sandbox off, the fake pilot chosen in the environment of nix
// run itself (a test file cannot choose it):
//
//   export LOGOS_BASECAMP=github:logos-co/logos-basecamp/0.4.0 \
//     XMR_PILOT_BIN=<repo>/basecamp/fake-pilot/xmr-pilot-fake \
//     XMR_FAKE_CONTROL=<scratch>/control.json \
//     QML_INSPECTOR_PORT=<a free port of your block>
//   unset XMR_ALPHA_DIR XMR_PILOT_PROGRAMS XMR_LEZ_BIN_DIR
//   nix run .#ui-tests -- --user-dir <scratch>/ud --width 1600 --height 900
//
// 0.2.0 (phase G, U01): the backend starts the fake as
// `serve --data D --resources <module folder>`; XMR_ALPHA_DIR is not needed.
//
// The file skips itself unless state says "fake": true. It needs a fresh
// --user-dir (the fake's dev setup must not have run yet) and a control file
// that is absent or {} at the start; it leaves the fake stopped, in dev mode.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import {
  run, control, hasControl, prop, ev, shown, text, enabled, click, until, expect,
  state, stackPhase, setText, fakeTest, pathsOnPage, BASE58_ADDRESS, exists,
} from "./lib/xmr-ui.mjs";

// spec/APP-v1-alpha.md section 7: the approved app disclaimer, word for word.
const DISCLAIMER = "Not an official Logos app. Demo and research only, test coins only, no guarantees: use at your own risk.";

const SETUP_STEPS = ["init", "install-programs", "deploy", "register-set", "allow-set",
  "consumer-config", "consumer-unpause", "show"];

// The lez_setup commands in the fake's command log (XMR_FAKE_COMMAND_LOG, one
// JSON line per command), or -1 when the run keeps no log.
function setupCommandsLogged() {
  const log = process.env.XMR_FAKE_COMMAND_LOG || "";
  if (!log) return -1;
  let lines = [];
  try { lines = readFileSync(log, "utf8").split("\n"); } catch (e) { return 0; }
  let n = 0;
  for (const l of lines) {
    try { if (JSON.parse(l).cmd === "lez_setup") n += 1; } catch (e) { /* a partial or empty line */ }
  }
  return n;
}

async function badge(app) {
  return await text(app, "xmrAlpha.lezStateBadge");
}
// 30 s, as fake-2 waits. VB2-4 and I03 B3 (the badge never came after the
// second Try again) had two candidate causes outside the view: the fake read
// a knob written just before a command only at its next 250 ms poll (it now
// reads the control file before each command), and the refusal's toast could
// cover the button, so the synthesized click was lost (click() now closes a
// toast that covers its item; lib/xmr-ui.mjs uncover). Round 4 (VB3-1): the
// fake's Start now resumes a failed setup, as the real pilot's does, so one
// lost retry no longer fails the certificate case's starts as well.
async function untilBadge(app, want) {
  await until(app, async () => (await shown(app, "xmrAlpha.lezStateBadge")) && (await badge(app)) === want,
    `lezStateBadge "${want}"`, 30000);
  console.log("    lezStateBadge:", want);
}
async function badgeColor(app, name) {
  return await ev(app, name, "color.toString()");
}
async function errorColor(app) {
  return await ev(app, "xmrAlpha.root", "Theme.palette.error.toString()");
}
// Create is off, with this reason, while an amount that would be valid is typed.
async function createOff(app, reason) {
  await until(app, async () => (await shown(app, "xmrAlpha.createReason"))
    && (await text(app, "xmrAlpha.createReason")) === reason, `create reason "${reason}"`);
  expect(!(await enabled(app, "xmrAlpha.create")), `Create enabled with "${reason}"`);
  console.log("    Create off:", reason);
}
async function createOn(app) {
  await until(app, async () => (await enabled(app, "xmrAlpha.create"))
    && !(await shown(app, "xmrAlpha.createReason")), "Create enabled, no reason");
}
async function untilStack(app, phase) {
  await until(app, async () => (await stackPhase(app)) === phase, `stack ${phase}`, 30000);
}
// An id row of the LEZ part: shown, shortened, with a copy value of at least
// `min` characters.
async function idRow(app, k, min) {
  expect(await shown(app, `xmrAlpha.lez.${k}`), `id ${k} hidden`);
  const t = await ev(app, `xmrAlpha.lez.${k}`, "children[0].text");
  expect(/: \S{4}…\S{4}$/.test(t), `id ${k} not shortened: ${t}`);
  const v = await prop(app, `xmrAlpha.lez.${k}.copy`, "value");
  expect(v.length >= min, `copy value of ${k} short (${v.length})`);
  return v;
}
// The deployed image ids (0.2.0, RS H1): 64 hex each, shortened with copy.
async function imageIds(app, when) {
  for (const k of ["attestImage", "consumerImage"]) {
    const v = await idRow(app, k, 64);
    expect(/^[0-9a-f]{64}$/.test(v), `${k} is not 64 hex`);
  }
  console.log(`    P's and C's image ids shown shortened, 64 hex to copy (${when})`);
}
async function noPaths(app, when) {
  const r = await pathsOnPage(app);
  expect(r.found.length === 0, `path on the page (${when}): ${r.found.join(", ")}`);
  expect(r.items > 100, `walked only ${r.items} items`);
  console.log(`    no /Users/ or /private/ in ${r.items} items (${when}); operator command items left out: ${r.commands}`);
}

fakeTest("fake pilot live; header: mode, alpha, LEZ and fake badges; limits notices", async (app) => {
  expect(hasControl(), "XMR_FAKE_CONTROL is not exported in the environment of nix run");
  control({});
  expect((await stackPhase(app)) === "stopped", "the stack is not stopped at the start");
  expect((await state(app)).mode === "dev", "the fake does not start in dev mode");
  expect((await text(app, "xmrAlpha.modeBadge")) === "DEV · REGTEST", "mode badge");
  expect((await text(app, "xmrAlpha.alphaBadge")) === "ALPHA · ONE OPERATOR · ONE COMPUTER", "alpha badge");
  expect((await text(app, "xmrAlpha.lezBadge")) === "LEZ: STANDALONE · ONE SEQUENCER · THIS COMPUTER", "LEZ badge");
  // XMR_PILOT_BIN chose the (fake) pilot: a developer override (B01, B02).
  await until(app, async () => await shown(app, "xmrAlpha.overrideBadge"), "override badge");
  expect((await text(app, "xmrAlpha.overrideBadge")) === "DEVELOPER OVERRIDE", "override badge text");
  const over = await ev(app, "xmrAlpha.overrideBadge", "Accessible.name");
  expect(over.includes("XMR_PILOT_BIN") && !over.includes("/"), `override badge's name: ${over}`);
  expect(!(await shown(app, "xmrAlpha.funderCard")), "funder card shown in dev");
  expect(!(await shown(app, "xmrAlpha.lez.setupTime")), "stagenet's setup time shown in dev");
  await until(app, async () => await shown(app, "xmrAlpha.fakeBadge"), "fake badge");
  expect((await text(app, "xmrAlpha.fakeBadge")) === "FAKE PILOT · NOTHING IS ON LEZ", "fake badge text");
  expect((await badgeColor(app, "xmrAlpha.fakeBadge")) === (await errorColor(app)), "fake badge not in the error colour");
  expect(!(await shown(app, "xmrAlpha.lezPausedBadge")), "paused badge before any pause");
  expect(await shown(app, "xmrAlpha.limits"), "limits notice hidden");
  expect(await shown(app, "xmrAlpha.lezLimits"), "LEZ limits notice hidden");
  expect((await ev(app, "xmrAlpha.limits", "closable")) === false, "limits notice can be closed");
  expect((await ev(app, "xmrAlpha.lezLimits", "closable")) === false, "LEZ limits notice can be closed");
  expect((await prop(app, "xmrAlpha.lezLimits", "message")).split("\n").length === 9, "LEZ limits: not nine lines");
  // The approved disclaimer (spec section 7) heads the limits notice on its own
  // line, and is shown whole: the message's text item clips, so it must not be
  // narrower or shorter than its text, and the line must lie inside the notice,
  // the view and the scroll area's width.
  expect((await prop(app, "xmrAlpha.limits", "message")).split("\n")[0] === DISCLAIMER, "limits notice does not open with the disclaimer");
  const fit = JSON.parse(await ev(app, "xmrAlpha.limits", `(function () {
    var m = messageItem, end = m.positionToRectangle(${DISCLAIMER.length - 1});
    var p = m.mapToItem(scroll, 0, 0);
    return JSON.stringify({ visible: m.visible && visible, w: m.width, h: m.height, cw: m.contentWidth, ch: m.contentHeight,
      endX: end.x + end.width, endY: end.y + end.height, x: p.x, sw: scroll.width,
      firstLine: m.text.split("\\n")[0] });
  })()`));
  fit.rootW = await ev(app, "xmrAlpha.root", "width");
  fit.cls = await ev(app, "xmrAlpha.root", "widthClass");
  expect(fit.visible, "disclaimer: message item hidden");
  expect(fit.firstLine === DISCLAIMER, "disclaimer: the message item's first line differs");
  expect(fit.cw <= fit.w + 0.5 && fit.ch <= fit.h + 0.5, `disclaimer: message clipped (${fit.cw}x${fit.ch} in ${fit.w}x${fit.h})`);
  expect(fit.endX <= fit.w + 0.5 && fit.endY <= fit.h + 0.5, `disclaimer: its last letter lies outside the message (${fit.endX}, ${fit.endY})`);
  expect(fit.x >= 0 && fit.x + fit.w <= fit.sw + 0.5 && fit.sw <= fit.rootW + 0.5, `disclaimer: outside the view (x ${fit.x}, w ${fit.w}, scroll ${fit.sw}, view ${fit.rootW})`);
  console.log(`    disclaimer shown whole: view ${fit.rootW} px (${fit.cls}), message ${fit.w}x${fit.h}, text ${fit.cw}x${fit.ch}, line ends at y ${fit.endY}`);
  console.log("    badges: DEV · REGTEST | ALPHA · ONE OPERATOR · ONE COMPUTER | LEZ: STANDALONE · ONE SEQUENCER · THIS COMPUTER | FAKE PILOT · NOTHING IS ON LEZ (error colour) | " + over);
});

fakeTest("stopped: Create off with its reason", async (app) => {
  await setText(app, "xmrAlpha.amount", "0.25");
  await until(app, async () => (await text(app, "xmrAlpha.amountHint")).startsWith("= 250000000000 atomic units"), "amount parsed");
  await createOff(app, "Start the stack to create an agreement.");
});

fakeTest("dev Start: LEZ SETTING UP with Create off, the 8 steps, then SEQUENCER OK", async (app) => {
  await click(app, "xmrAlpha.start");
  // The first dev start walks the setup steps (about 1.8 s). Seeing them run
  // is timing-bound, so it is only logged here; the setting_up knob below
  // checks LEZ SETTING UP and Create's reason for sure.
  let seen = false;
  try {
    await until(app, async () => (await badge(app)) === "LEZ SETTING UP"
      && (await text(app, "xmrAlpha.createReason")) === "Create is off: LEZ is setting up.", "setting up", 3000);
    seen = true;
  } catch (e) { /* too quick to catch */ }
  console.log("    setup seen running with Create off:", seen);
  await untilBadge(app, "SEQUENCER OK");
  await untilStack(app, "running");
  for (const s of SETUP_STEPS) {
    const t = await text(app, `xmrAlpha.lez.step.${s}.status`);
    expect(t === "DONE", `step ${s}: ${t}`);
  }
  expect((await text(app, "xmrAlpha.lez.deployment")).includes("dev"), "deployment not dev");
  for (const k of ["zone", "attest", "consumer", "admin", "relayer"]) await idRow(app, k, 32);
  await imageIds(app, "dev");
  expect(await shown(app, "xmrAlpha.lez.relayerBalance"), "relayer balance hidden");
  await createOn(app);
  console.log("    8 steps DONE (install-programs included), 7 ids shortened with copy values, Create on");
});

fakeTest("every LEZ state badge through the control file, with Create's reasons", async (app) => {
  const err = await errorColor(app);
  control({ XMR_FAKE_LEZ: "unknown" });
  await untilBadge(app, "SEQUENCER UNKNOWN");
  expect((await badgeColor(app, "xmrAlpha.lezStateBadge")) === err, "SEQUENCER UNKNOWN not in the error colour");
  await createOff(app, "Create is off: sequencer: unknown.");

  control({ XMR_FAKE_LEZ: "down" });
  await untilBadge(app, "SEQUENCER STOPPED");
  await createOff(app, "Create is off: the sequencer is stopped.");

  control({ XMR_FAKE_LEZ: "setup_failed" });
  await untilBadge(app, "LEZ SETUP FAILED");
  await createOff(app, "Create is off: LEZ setup failed: try it again.");
  expect((await text(app, "xmrAlpha.lez.step.deploy.status")) !== "DONE", "the failed step reads DONE");
  const failed = await ev(app, "xmrAlpha.lez.step.deploy", "children[1].text");
  expect(failed.includes("CountMismatch"), "the failed step does not name its code name");
  console.log("    failed step:", failed);
  await until(app, async () => (await shown(app, "xmrAlpha.lez.retrySetup")) && (await enabled(app, "xmrAlpha.lez.retrySetup")), "Try again");
  await click(app, "xmrAlpha.lez.retrySetup");
  await untilBadge(app, "SEQUENCER OK");
  await createOn(app);

  control({ XMR_FAKE_LEZ: "setting_up" });
  await untilBadge(app, "LEZ SETTING UP");
  await createOff(app, "Create is off: LEZ is setting up.");

  control({ XMR_FAKE_LEZ: "ok" });
  await untilBadge(app, "SEQUENCER OK");
  await createOn(app);
  // SET NOT REGISTERED is stagenet's: see the stagenet tests below.
});

fakeTest("dev paused: CONSUMPTION PAUSED badge and the red notice, then unpaused", async (app) => {
  control({ XMR_FAKE_LEZ_PAUSED: "1" });
  await until(app, async () => await shown(app, "xmrAlpha.lezPausedBadge"), "paused badge");
  expect((await text(app, "xmrAlpha.lezPausedBadge")) === "CONSUMPTION PAUSED", "paused badge text");
  expect((await badgeColor(app, "xmrAlpha.lezPausedBadge")) === (await errorColor(app)), "paused badge not in the error colour");
  await until(app, async () => await shown(app, "xmrAlpha.lez.paused"), "paused notice");
  expect((await ev(app, "xmrAlpha.lez.paused", "severity === LogosNotice.Error")) === true, "paused notice not red");
  const msg = await prop(app, "xmrAlpha.lez.paused", "message");
  expect(msg.includes("an operator paused it"), "paused notice gives no reason");
  expect(msg.includes("Start dev over clears it"), "dev notice does not say Start dev over clears it");
  expect(!(await shown(app, "xmrAlpha.lez.pauseCommands")), "dev shows stagenet commands");
  console.log("    dev paused notice:", msg);
  await noPaths(app, "dev, paused");
  control({ XMR_FAKE_LEZ_PAUSED: "0" });
  await until(app, async () => !(await shown(app, "xmrAlpha.lezPausedBadge")), "paused badge gone");
  await until(app, async () => !(await shown(app, "xmrAlpha.lez.paused")), "paused notice gone");
});

fakeTest("Stop, then Start dev over: confirmation lists what is deleted; Cancel; Confirm", async (app) => {
  expect(!(await enabled(app, "xmrAlpha.lez.resetDev")) || !(await shown(app, "xmrAlpha.lez.resetDev")),
    "Start dev over offered while the stack runs");
  await click(app, "xmrAlpha.stop");
  await untilStack(app, "stopped");
  await createOff(app, "Start the stack to create an agreement.");
  await until(app, async () => (await shown(app, "xmrAlpha.lez.resetDev")) && (await enabled(app, "xmrAlpha.lez.resetDev")), "Start dev over enabled");
  await click(app, "xmrAlpha.lez.resetDev");
  expect(await shown(app, "xmrAlpha.lez.resetConfirmation"), "no confirmation");
  const msg = await prop(app, "xmrAlpha.lez.resetConfirmation", "message");
  for (const w of ["regtest chain", "dev payer's wallet", "five dev observers", "coordinator", "dev LEZ deployment",
    "sequencer", "set ledger", "Stagenet is not touched", "cannot be undone"]) {
    expect(msg.includes(w), `the confirmation does not list "${w}"`);
  }
  await click(app, "xmrAlpha.lez.resetCancel");
  expect(!(await shown(app, "xmrAlpha.lez.resetConfirmation")), "the confirmation stays after Cancel");
  expect((await ev(app, "xmrAlpha.root", "st.lez.setup.phase")) === "done", "Cancel reset the deployment");
  await click(app, "xmrAlpha.lez.resetDev");
  await click(app, "xmrAlpha.lez.resetConfirm");
  await until(app, async () => (await ev(app, "xmrAlpha.root", "st.lez ? st.lez.setup.phase : ''")) === "not_started", "dev set up again from the start");
  expect(!(await shown(app, "xmrAlpha.lez.resetConfirmation")), "the confirmation stays after Confirm");
  console.log("    after Confirm: setup not_started");
});

fakeTest("stagenet: before the first start \"about 4-5 minutes\"; Start sets up its own chain; image ids; no Start dev over", async (app) => {
  await click(app, "xmrAlpha.modeStagenet");
  await until(app, async () => (await text(app, "xmrAlpha.modeBadge")) === "STAGENET", "stagenet mode badge");
  await until(app, async () => await shown(app, "xmrAlpha.lez.setupTime"), "the stagenet setup time");
  const line = await text(app, "xmrAlpha.lez.setupTime");
  expect(line.includes("about 4-5 minutes"), `setup time line: ${line}`);
  console.log("    before the first start:", line);
  expect(!(await shown(app, "xmrAlpha.lez.resetDev")), "Start dev over offered on stagenet");
  expect(!(await exists(app, "xmrAlpha.lez.register")), "Register on LEZ still in the view");
  await click(app, "xmrAlpha.start");
  let seen = false;
  try {
    await until(app, async () => (await badge(app)) === "LEZ SETTING UP", "setting up", 3000);
    seen = true;
  } catch (e) { /* too quick to catch */ }
  console.log("    stagenet setup seen running:", seen);
  await untilStack(app, "running");
  await untilBadge(app, "SEQUENCER OK");
  for (const s of SETUP_STEPS) {
    const t = await text(app, `xmrAlpha.lez.step.${s}.status`);
    expect(t === "DONE", `stagenet step ${s}: ${t}`);
  }
  expect(!(await shown(app, "xmrAlpha.lez.setupTime")), "the setup time line stays once set up");
  expect((await text(app, "xmrAlpha.lez.deployment")).includes("stagenet"), "deployment not stagenet");
  await imageIds(app, "stagenet");
  const set = await text(app, "xmrAlpha.lez.setStatus");
  expect(set.includes(": registered · allowed for the app · in the consumer"), `set status: ${set}`);
  expect(!(await shown(app, "xmrAlpha.lez.resetDev")), "Start dev over offered on stagenet");
  await createOn(app);
  console.log("    set:", set);
});

fakeTest("stagenet: setup stopped before register-set: LEZ SETUP FAILED, Create off, Try again; SetRegisteredElsewhere; then set up", async (app) => {
  control({ XMR_FAKE_LEZ: "not_registered", XMR_FAKE_LEZ_LEDGER: "elsewhere" });
  await untilBadge(app, "LEZ SETUP FAILED");
  await createOff(app, "Create is off: LEZ setup failed: try it again.");
  const set = await text(app, "xmrAlpha.lez.setStatus");
  expect(set.includes("not registered"), `set status: ${set}`);
  await until(app, async () => await shown(app, "xmrAlpha.lez.setFailed"), "where setup stopped");
  expect((await text(app, "xmrAlpha.lez.setFailed")).startsWith("Setup stopped at register-set"), "setFailed does not name register-set");
  expect(!(await exists(app, "xmrAlpha.lez.register")), "Register on LEZ still in the view");
  expect(!(await shown(app, "xmrAlpha.lez.resetDev")), "Start dev over offered on stagenet");
  await until(app, async () => (await shown(app, "xmrAlpha.lez.retrySetup")) && (await enabled(app, "xmrAlpha.lez.retrySetup")), "Try again");
  await click(app, "xmrAlpha.lez.retrySetup");
  await until(app, async () => (await shown(app, "xmrAlpha.lez.setFailed"))
    && (await text(app, "xmrAlpha.lez.setFailed")).includes("SetRegisteredElsewhere"), "the ledger refusal");
  console.log("    refused:", await text(app, "xmrAlpha.lez.setFailed"), "| badge:", await badge(app));
  expect(!(await enabled(app, "xmrAlpha.create")), "Create enabled after the refusal");

  control({ XMR_FAKE_LEZ_LEDGER: "none" });
  await until(app, async () => (await shown(app, "xmrAlpha.lez.retrySetup")) && (await enabled(app, "xmrAlpha.lez.retrySetup")), "Try again, again");
  const logged = setupCommandsLogged();
  await click(app, "xmrAlpha.lez.retrySetup");
  try {
    await until(app, async () => (await ev(app, "xmrAlpha.root", "st.lez.setup.phase")) !== "failed",
      "the second Try again: setup running or done", 10000);
  } catch (e) {
    // VB3-2: a retry the pilot refuses within one tick sends no "running"
    // state (states are sent at most 4 a second), so the view alone cannot
    // tell a lost click from a refusal; the fake's command log can.
    const now = setupCommandsLogged();
    const why = logged < 0 ? "the click was lost, or the pilot refused it again (XMR_FAKE_COMMAND_LOG would tell which)"
      : now > logged ? "the pilot got it and refused it again (lez_setup is in the fake's command log)"
        : "the click never reached the pilot (no new lez_setup in the fake's command log)";
    const where = await text(app, "xmrAlpha.lez.setFailed").catch(() => "?");
    throw new Error(`the second Try again left the setup failed for 10 s: ${why}; ${where}`);
  }
  await untilBadge(app, "SEQUENCER OK");
  await until(app, async () => !(await shown(app, "xmrAlpha.lez.retrySetup")), "Try again hidden once set up");
  const after = await text(app, "xmrAlpha.lez.setStatus");
  expect(after.includes(": registered · allowed for the app · in the consumer"), `set status after Try again: ${after}`);
  console.log("    set:", after);
  await createOn(app);
});

fakeTest("stagenet paused: red notice with the operator's commands from lez.admin, to run in a terminal", async (app) => {
  control({ XMR_FAKE_LEZ_PAUSED: "1" });
  await until(app, async () => await shown(app, "xmrAlpha.lezPausedBadge"), "paused badge");
  await until(app, async () => await shown(app, "xmrAlpha.lez.pauseCommands"), "commands");
  const msg = await prop(app, "xmrAlpha.lez.paused", "message");
  expect(msg.includes("After review, run one of these in a terminal:"), `stagenet notice does not point at the commands: ${msg}`);
  expect(!msg.includes("alpha folder"), "the notice still names the alpha folder");
  // R3-D5: P + " " + subcommand + " " + A + " " + its own options, from the
  // pilot's lez.admin as the backend passed it (state, raw).
  const raw = JSON.parse(await ev(app, "xmrAlpha.root", "stateJson"));
  const admin = raw.lez && raw.lez.admin;
  expect(admin && typeof admin.prefix === "string" && typeof admin.args === "string", `no lez.admin in state: ${JSON.stringify(admin)}`);
  // Paused by the operator (no mark in this app): one group, resume after review.
  expect(await shown(app, "xmrAlpha.lez.pauseCommands.resume"), "the resume group is hidden");
  const cmds = await text(app, "xmrAlpha.lez.pauseCommands.resume.text");
  expect(cmds === `${admin.prefix} consumer-unpause ${admin.args} --reason "after review"`, `command: ${cmds}`);
  expect(!/[<>#]/.test(cmds) && !cmds.includes("\n"), "a placeholder, comment or second line in the command");
  expect(!(await exists(app, "xmrAlpha.lez.pauseCommands.confirmed")), "a block-agreement group without a marked agreement");
  expect((await prop(app, "xmrAlpha.lez.pauseCommands.resume.copy", "value")) === cmds, "copy button does not copy the command");
  console.log("    " + (await text(app, "xmrAlpha.lez.pauseCommands.resume.title")));
  console.log("    command: <lez.admin prefix> consumer-unpause <lez.admin args> --reason \"after review\" (" + cmds.length + " characters)");
  await noPaths(app, "stagenet, paused");
  control({ XMR_FAKE_LEZ_PAUSED: "0" });
  await until(app, async () => !(await shown(app, "xmrAlpha.lezPausedBadge")), "unpaused");
});

fakeTest("stagenet funder card: \"no value\" line, balance; Show address with its QR, then hidden again", async (app) => {
  expect(await shown(app, "xmrAlpha.funderCard"), "funder card hidden on stagenet");
  expect((await text(app, "xmrAlpha.funderNoValue")) === "stagenet coins only; they have no value", "funder's no-value line");
  expect(await shown(app, "xmrAlpha.funderNoValue"), "no-value line hidden");
  expect(await shown(app, "xmrAlpha.funderBalance"), "funder balance hidden");
  expect(!(await shown(app, "xmrAlpha.funderQr")), "QR shown before asking");
  expect(!(await shown(app, "xmrAlpha.funderAddress")), "address shown before asking");
  await click(app, "xmrAlpha.showFunder");
  await until(app, async () => (await ev(app, "xmrAlpha.funderAddress", "text.length")) >= 95, "address shown");
  expect(await shown(app, "xmrAlpha.funderAddress"), "address item hidden");
  expect(await shown(app, "xmrAlpha.copyFunderAddress"), "no copy button");
  expect(await shown(app, "xmrAlpha.hideFunder"), "no Hide button");
  await until(app, async () => await shown(app, "xmrAlpha.funderQr"), "the funder's QR");
  const qr = JSON.parse(await ev(app, "xmrAlpha.funderQr", "JSON.stringify({ w: width, h: height, size: size, name: Accessible.name })"));
  expect(qr.w > 0 && qr.h > 0 && qr.size > 0, `QR not drawn: ${JSON.stringify(qr)}`);
  console.log(`    QR shown: ${Math.round(qr.w)}x${Math.round(qr.h)} px, ${qr.size} modules, "${qr.name}"`);
  expect(!BASE58_ADDRESS.test(await ev(app, "xmrAlpha.root", "stateJson")), "an address in state");
  console.log("    address shown, length", await ev(app, "xmrAlpha.funderAddress", "text.length"));
  await click(app, "xmrAlpha.hideFunder");
  await until(app, async () => (await ev(app, "xmrAlpha.funderAddress", "text.length")) === 0, "address gone");
  expect(!(await shown(app, "xmrAlpha.funderAddress")), "address item still shown");
  expect(await shown(app, "xmrAlpha.showFunder"), "Show button not back");
  expect(!(await shown(app, "xmrAlpha.funderQr")), "QR still shown");
  expect((await ev(app, "xmrAlpha.root", "funderAddress.length")) === 0, "the view still holds the address");
  console.log("    address hidden; the view holds none");
});

// R3-D3 and 0.2.1 (design 1.2-1.9, D1-D4): the fake's new certificate for a
// node (xmr-pilot-fake new_certificate). One card per node, in the pilot's
// node order: xmrAlpha.nodePin.<node> and its .question .node .pinnedLabel
// .pinned .got .trust .confirmation .confirm .cancel (Main.qml, U2).
const renewed = (node) => createHash("sha256").update("fake renewed certificate " + node).digest("hex");
const groups = (hex) => hex.match(/.{4}/g).join(" ");
// pins.rs EXPECTED (the fake's SHIPPED_PINS) and layout.rs NODES.
const SHIPPED = {
  "monerodevs-2": "f7dfea72ead737fb295563b5ad268152528cc7f73ab3a0d0151948c3d9730817",
  "kernal": "4e2e2b4dca36a1839788bb9efaf7c9816439be8cc4781541f30862cb48224e63",
  "boldsuck": "9d830cdf56a0df0cbbe8c9676cc5512a7c59544941ce3e63391c6ff936fe320a",
};
const HOST = { "monerodevs-2": "node2.monerodevs.org:38089", "kernal": "stagenet.xmr.kernal.eu:38089",
  "boldsuck": "xmr-lux.boldsuck.org:38081" };
// Design 1.9, word for word: the question while the stack runs, and when
// fewer than three observers could run.
const RUNS_WITH_THREE = "The stack runs with the other three, which is enough to attest.";
const COULD_NOT_START = "Fewer than three observers could run, so the stack did not start.";
function pinQuestion(node, users, third) {
  return `The stagenet node ${node} (${HOST[node]}) showed a certificate that is not the one pinned for it. `
    + `Nothing was pinned, and the observers that use this node (${users}) wait. ${third} `
    + "This may be a routine renewal of the node's certificate, or an attack: someone between this computer and "
    + "the node showing their own certificate. Trust the new one only if you are sure of the network you are on.";
}
// U1's notices on an ok accept_node_pin: by the stack's phase (RP V8:
// "waited only for it", pilot_bridge.cpp).
const trustedRunning = (node) => `The new certificate of the stagenet node ${node} is trusted. The observers that waited only for it start now.`;
const trustedStopped = (node) => `The new certificate of the stagenet node ${node} is trusted. The next start uses it.`;
const pinItem = (node, part) => `xmrAlpha.nodePin.${node}` + (part ? `.${part}` : "");
async function cardShown(app, node) {
  return (await exists(app, pinItem(node, "question"))) && (await shown(app, pinItem(node, "question")));
}
// The questions the view shows (Main.qml root.nodePins), by node.
async function pinNodes(app) {
  return JSON.parse(await ev(app, "xmrAlpha.root", "JSON.stringify(root.nodePins.map(function (p) { return p.node }))"));
}
async function noticeCount(app, txt) {
  return await ev(app, "xmrAlpha.root",
    `root.notices.filter(function (n) { return n.text === ${JSON.stringify(txt)} }).length`);
}
async function summary(app) {
  return (await shown(app, "xmrAlpha.observerSummary")) ? await text(app, "xmrAlpha.observerSummary") : "";
}
async function untilSummary(app, want) {
  await until(app, async () => (await summary(app)) === want, `observer summary "${want}"`, 20000);
  console.log("    summary:", want);
}
async function rowBadge(app, i) {
  return await text(app, `xmrAlpha.observer.${i}.health`);
}
// Trust, then Trust it, on one node's card.
async function trust(app, node) {
  await click(app, pinItem(node, "trust"));
  await until(app, async () => await shown(app, pinItem(node, "confirmation")), `${node}'s confirmation`);
  await click(app, pinItem(node, "confirm"));
}

fakeTest("stagenet: two nodes' certificates changed: the stack runs with three, observers 2 and 5 WAITING, two question cards", async (app) => {
  await click(app, "xmrAlpha.stop");
  await untilStack(app, "stopped");
  control({ XMR_FAKE_NODE_PIN: "monerodevs-2,kernal" });
  await new Promise((r) => setTimeout(r, 600));
  expect(!(await shown(app, "xmrAlpha.nodePins")), "a question before any start");
  await click(app, "xmrAlpha.start");
  await until(app, async () => (await cardShown(app, "monerodevs-2")) && (await cardShown(app, "kernal")), "two question cards");
  // D1: observers 2 and 5 use monerodevs-2 and kernal; 1, 3 and 4 run.
  await untilStack(app, "running");
  expect(JSON.stringify(await pinNodes(app)) === JSON.stringify(["monerodevs-2", "kernal"]), `questions: ${JSON.stringify(await pinNodes(app))}`);
  const top = async (n) => await ev(app, pinItem(n), "mapToItem(null, 0, 0).y");
  expect((await top("monerodevs-2")) < (await top("kernal")), "the cards are not in the pilot's node order");
  for (const node of ["monerodevs-2", "kernal"]) {
    const q = pinItem(node, "question");
    expect((await prop(app, q, "title")) === "A stagenet node's certificate changed", `${node}: title`);
    expect((await ev(app, q, "severity === LogosNotice.Warning")) === true, `${node}: not a warning`);
    const msg = await prop(app, q, "message");
    const want = pinQuestion(node, "observer-2 and observer-5", RUNS_WITH_THREE);
    expect(msg === want, `${node}: the question is not design 1.9's running form:\n  got  ${msg}\n  want ${want}`);
    expect((await text(app, pinItem(node, "node"))) === `Node: ${node} · ${HOST[node]}`, `${node}: node line`);
    expect((await text(app, pinItem(node, "pinnedLabel"))) === "Pinned, SHA-256:", `${node}: pinned label`);
    expect((await text(app, pinItem(node, "pinned"))) === groups(SHIPPED[node]), `${node}: pinned fingerprint`);
    expect((await text(app, pinItem(node, "got"))) === groups(renewed(node)), `${node}: new fingerprint`);
    expect(await shown(app, pinItem(node, "trust")), `${node}: no Trust button`);
    expect(!(await shown(app, pinItem(node, "confirmation"))), `${node}: the confirmation before asking`);
  }
  console.log("    two cards (monerodevs-2, kernal), each design 1.9's running form");
  // Waiting rows: neutral WAITING badge, the pilot's words; the others not waiting.
  const neutral = await ev(app, "xmrAlpha.root", "Theme.palette.textSecondary.toString()");
  const err = await errorColor(app);
  for (const i of [2, 5]) {
    await until(app, async () => (await rowBadge(app, i)) === "WAITING", `observer-${i} WAITING`);
    const c = await badgeColor(app, `xmrAlpha.observer.${i}.health`);
    expect(c === neutral && c !== err, `observer-${i}'s WAITING is not neutral (${c})`);
    const words = await text(app, `xmrAlpha.observer.${i}.friendly`);
    expect(/^waiting: the certificates? of /.test(words) && words.includes("kernal") && words.includes("monerodevs-2"),
      `observer-${i}'s words: ${words}`);
    console.log(`    observer-${i}: WAITING, "${words}"`);
  }
  for (const i of [1, 3, 4]) {
    await until(app, async () => (await rowBadge(app, i)) === "READY", `observer-${i} READY`);
  }
  await untilSummary(app, "Observers: 3 of 5 running · 2 waiting for an answer about monerodevs-2's and kernal's certificates");
  // D2: kernal is first in the coordinator's order but waits.
  expect((await text(app, "xmrAlpha.nodesLine")) === "Coordinator on boldsuck (kernal is waiting) · funder on monerodevs-3",
    `nodes line: ${await text(app, "xmrAlpha.nodesLine")}`);
  console.log("    nodes:", await text(app, "xmrAlpha.nodesLine"));
  // Nothing is accepted by itself.
  await new Promise((r) => setTimeout(r, 1500));
  expect((await pinNodes(app)).length === 2, "a question went by itself");
  expect((await ev(app, "xmrAlpha.root", "root.notices.filter(function (n) { return n.text.indexOf('is trusted') >= 0 }).length")) === 0,
    "accepted without asking");
});

fakeTest("stagenet: accept while running: each card its own confirmation; monerodevs-2, then kernal; 5 of 5", async (app) => {
  // Trust on kernal opens only kernal's confirmation; Keep it refused closes it.
  await click(app, pinItem("kernal", "trust"));
  await until(app, async () => await shown(app, pinItem("kernal", "confirmation")), "kernal's confirmation");
  expect(!(await shown(app, pinItem("monerodevs-2", "confirmation"))), "monerodevs-2's confirmation opened too");
  expect(await shown(app, pinItem("monerodevs-2", "trust")), "monerodevs-2's Trust went");
  expect(!(await shown(app, pinItem("kernal", "trust"))), "kernal's Trust still offered while confirming");
  const conf = await prop(app, pinItem("kernal", "confirmation"), "message");
  for (const w of ["kernal", "start with it now (or at the next start)", "attacker", "until you confirm"])
    expect(conf.includes(w), `kernal's confirmation does not say "${w}": ${conf}`);
  await click(app, pinItem("kernal", "cancel"));
  await until(app, async () => !(await shown(app, pinItem("kernal", "confirmation"))), "kernal's confirmation closed");
  expect((await pinNodes(app)).length === 2, "Keep it refused dropped a question");
  // monerodevs-2 first, while the stack runs: kernal's question stays.
  await trust(app, "monerodevs-2");
  await until(app, async () => JSON.stringify(await pinNodes(app)) === JSON.stringify(["kernal"]), "monerodevs-2 answered, kernal kept", 10000);
  await until(app, async () => !(await cardShown(app, "monerodevs-2")) && (await cardShown(app, "kernal")), "monerodevs-2's card gone, kernal's stays");
  await until(app, async () => (await noticeCount(app, trustedRunning("monerodevs-2"))) === 1, "the backend's notice for monerodevs-2", 10000);
  console.log("    answered:", trustedRunning("monerodevs-2"));
  expect((await stackPhase(app)) === "running", "the stack stopped on the answer");
  await untilSummary(app, "Observers: 3 of 5 running · 2 waiting for an answer about kernal's certificate");
  expect((await prop(app, pinItem("kernal", "question"), "message")) === pinQuestion("kernal", "observer-2 and observer-5", RUNS_WITH_THREE),
    "kernal's question changed");
  // Then kernal: the waiting observers join (D4).
  await trust(app, "kernal");
  await until(app, async () => (await pinNodes(app)).length === 0, "kernal answered", 10000);
  await until(app, async () => !(await shown(app, "xmrAlpha.nodePins")), "no question card");
  await until(app, async () => (await noticeCount(app, trustedRunning("kernal"))) === 1, "the backend's notice for kernal", 10000);
  await untilSummary(app, "Observers: 5 of 5 running");
  for (const i of [1, 2, 3, 4, 5])
    await until(app, async () => (await rowBadge(app, i)) === "READY", `observer-${i} READY after the join`);
  await until(app, async () => (await text(app, "xmrAlpha.observerCount")) === "5 OF 5 READY", "5 OF 5 READY");
  // D4: the coordinator and funder stay as chosen at the start.
  expect((await text(app, "xmrAlpha.nodesLine")) === "Coordinator on boldsuck · funder on monerodevs-3",
    `nodes line after the join: ${await text(app, "xmrAlpha.nodesLine")}`);
  expect((await stackPhase(app)) === "running", "the stack is not running");
  console.log("    joined: 5 of 5, coordinator stays on boldsuck");
});

fakeTest("stagenet: the accepted certificate changes again: pinned is the accepted one; trusted while running", async (app) => {
  // I03 B1: the pinned value is now the certificate the user accepted (pins.rs recheck).
  await click(app, "xmrAlpha.stop");
  await untilStack(app, "stopped");
  control({ XMR_FAKE_NODE_PIN: "monerodevs-2:2" });
  await click(app, "xmrAlpha.start");
  await until(app, async () => await cardShown(app, "monerodevs-2"), "the second certificate question");
  await untilStack(app, "running");
  expect((await text(app, pinItem("monerodevs-2", "pinnedLabel"))) === "Pinned, SHA-256:", "pinned label, second question");
  expect((await text(app, pinItem("monerodevs-2", "pinned"))) === groups(renewed("monerodevs-2")), "pinned is not the accepted certificate");
  expect((await text(app, pinItem("monerodevs-2", "got"))) === groups(renewed("monerodevs-2 2")), "second new fingerprint");
  await untilSummary(app, "Observers: 3 of 5 running · 2 waiting for an answer about monerodevs-2's certificate");
  await trust(app, "monerodevs-2");
  await until(app, async () => (await pinNodes(app)).length === 0, "the second question answered", 10000);
  await untilSummary(app, "Observers: 5 of 5 running");
  console.log("    second change: pinned = the accepted certificate; joined");
});

fakeTest("stagenet: boldsuck alone stops the start: the stopped form; trusted, the next start uses it", async (app) => {
  await click(app, "xmrAlpha.stop");
  await untilStack(app, "stopped");
  control({ XMR_FAKE_NODE_PIN: "boldsuck" });
  await click(app, "xmrAlpha.start");
  await until(app, async () => await cardShown(app, "boldsuck"), "boldsuck's question");
  await untilStack(app, "error");
  const msg = await prop(app, pinItem("boldsuck", "question"), "message");
  const want = pinQuestion("boldsuck", "observer-1, observer-3 and observer-4", COULD_NOT_START);
  expect(msg === want, `boldsuck: not design 1.9's stopped form:\n  got  ${msg}\n  want ${want}`);
  expect((await text(app, pinItem("boldsuck", "pinned"))) === groups(SHIPPED.boldsuck), "boldsuck: pinned fingerprint");
  expect((await summary(app)) === "", `a summary while not running: ${await summary(app)}`);
  console.log("    stopped form shown; no summary");
  await trust(app, "boldsuck");
  await until(app, async () => (await pinNodes(app)).length === 0, "boldsuck answered", 10000);
  await until(app, async () => (await noticeCount(app, trustedStopped("boldsuck"))) === 1, "the backend's notice (stopped form)", 10000);
  console.log("    answered:", trustedStopped("boldsuck"));
  await until(app, async () => await enabled(app, "xmrAlpha.start"), "Start enabled");
  await click(app, "xmrAlpha.start");
  await untilStack(app, "running");
  await untilBadge(app, "SEQUENCER OK");
  expect(!(await shown(app, "xmrAlpha.nodePins")), "asked again after the answer");
  await untilSummary(app, "Observers: 5 of 5 running");
  control({ XMR_FAKE_NODE_PIN: null });
});

// Design 3.6: "busy <what> (since HH:MM)", "(as of HH:MM)" for a cache
// older than 2 minutes; the view's words, in this computer's local time.
const two = (n) => String(n).padStart(2, "0");
const hhmm = (s) => { const d = new Date(Number(s) * 1000); return `${two(d.getHours())}:${two(d.getMinutes())}`; };

fakeTest("stagenet: busy observers: BUSY in the info colour, what and since when, \"(as of …)\" for an old cache", async (app) => {
  control({ XMR_FAKE_OBSERVER_BUSY: "4:attest:300,2:close" });
  await until(app, async () => (await rowBadge(app, 4)) === "BUSY" && (await rowBadge(app, 2)) === "BUSY", "observers 2 and 4 BUSY");
  const info = await ev(app, "xmrAlpha.root", "Theme.palette.info.toString()");
  for (const i of [2, 4])
    expect((await badgeColor(app, `xmrAlpha.observer.${i}.health`)) === info, `observer-${i}'s BUSY is not the info colour`);
  const o = (await state(app)).stack.observers;
  const now = Date.now() / 1000;
  const want4 = `busy checking the payment (since ${hhmm(o[3].busy.since)})`
    + (o[3].as_of && now - Number(o[3].as_of) > 120 ? ` (as of ${hhmm(o[3].as_of)})` : "");
  const want2 = `busy closing an agreement (since ${hhmm(o[1].busy.since)})`
    + (o[1].as_of && now - Number(o[1].as_of) > 120 ? ` (as of ${hhmm(o[1].as_of)})` : "");
  await until(app, async () => (await text(app, "xmrAlpha.observer.4.friendly")) === want4, `observer-4: "${want4}"`);
  await until(app, async () => (await text(app, "xmrAlpha.observer.2.friendly")) === want2, `observer-2: "${want2}"`);
  for (const i of [2, 4])
    expect(!(await text(app, `xmrAlpha.observer.${i}.friendly`)).includes("not answering"), `observer-${i} "not answering"`);
  for (const i of [1, 3, 5]) expect((await rowBadge(app, i)) === "READY", `observer-${i} not READY`);
  console.log(`    observer-4: "${want4}"; observer-2: "${want2}"`);
  control({ XMR_FAKE_OBSERVER_BUSY: null });
  for (const i of [2, 4]) await until(app, async () => (await rowBadge(app, i)) === "READY", `observer-${i} READY again`);
});

// Design 5.2 D17: the older-chain card. Stagenet: no button.
const OLDER = {
  dev: "This Dev chain was made by an earlier version of the app. Press Start dev over to make a new one (Dev holds test data only).",
  stagenet: "This stagenet chain was made by an earlier version of the app. The app does not delete stagenet chains, "
    + "which hold keys and may hold coins; see the README, 'A stagenet chain from an earlier version'.",
};
const SEQ_OLDER = "Sequencer: not started: this chain was made by an earlier version of the app";
async function seqLine(app) {
  return (await text(app, "xmrAlpha.lez.sequencer")).split(" · ")[0];
}

fakeTest("stagenet: a chain from an earlier version: the card says it is not deleted; no Start dev over", async (app) => {
  await click(app, "xmrAlpha.stop");
  await untilStack(app, "stopped");
  control({ XMR_FAKE_LEZ_OLD_CHAIN: "1" });
  await click(app, "xmrAlpha.start");
  await until(app, async () => await shown(app, "xmrAlpha.lez.olderChain"), "the older-chain card");
  await untilStack(app, "running");
  expect((await prop(app, "xmrAlpha.lez.olderChain", "title")) === "A stagenet chain from an earlier version", "card title");
  expect((await prop(app, "xmrAlpha.lez.olderChain", "message")) === OLDER.stagenet, "card text");
  expect((await ev(app, "xmrAlpha.lez.olderChain", "severity === LogosNotice.Warning")) === true, "card not a warning");
  expect(!(await shown(app, "xmrAlpha.lez.olderChain.resetDev")), "Start dev over offered on stagenet");
  expect(!(await shown(app, "xmrAlpha.lez.resetDev")), "the other Start dev over on stagenet");
  await until(app, async () => (await seqLine(app)) === SEQ_OLDER, "the older-chain sequencer line");
  expect(!(await exists(app, "xmrAlpha.lez.step.init")) || !(await shown(app, "xmrAlpha.lez.step.init")), "setup steps shown on an older chain");
  console.log("    stagenet card, no button; badge", await badge(app));
  await click(app, "xmrAlpha.stop");
  await untilStack(app, "stopped");
  control({ XMR_FAKE_LEZ_OLD_CHAIN: "0" });
  await until(app, async () => !(await shown(app, "xmrAlpha.lez.olderChain")), "the card gone with the knob");
  control({ XMR_FAKE_LEZ_OLD_CHAIN: null });
  await click(app, "xmrAlpha.start");
  await untilStack(app, "running");
  await untilBadge(app, "SEQUENCER OK");
});

fakeTest("no text item on the page holds /Users/ or /private/", async (app) => {
  await noPaths(app, "stagenet, end");
});

fakeTest("stop, back to dev", async (app) => {
  await click(app, "xmrAlpha.stop");
  await untilStack(app, "stopped");
  await click(app, "xmrAlpha.modeDev");
  await until(app, async () => (await text(app, "xmrAlpha.modeBadge")) === "DEV · REGTEST", "dev mode badge");
  await until(app, async () => !(await shown(app, "xmrAlpha.funderCard")), "funder card gone in dev");
  control({ XMR_FAKE_LEZ: null, XMR_FAKE_LEZ_LEDGER: null, XMR_FAKE_LEZ_PAUSED: null, XMR_FAKE_NODE_PIN: null });
});

// Design 5.3 D18: each sequencer reason in words; "failed its identity
// check" only for the identity reasons (sequencer unknown).
const SEQ_LINES = [
  ["port_held", "Sequencer: failed its identity check: another program holds its port", "bad"],
  ["not_ours", "Sequencer: failed its identity check: the process is not this app's sequencer", "bad"],
  ["other_chain", "Sequencer: failed its identity check: it serves a different chain", "bad"],
  ["unreadable", "Sequencer: failed its identity check: it could not be checked", "bad"],
  ["never_started", "Sequencer: not started yet", "neutral"],
  ["older_version", SEQ_OLDER, "warn"],
  ["binaries_changed", "Sequencer: not started: its programs are not the ones this chain was set up with", "warn"],
];

fakeTest("dev: each sequencer reason in words, in its colour; \"failed its identity check\" only for the four", async (app) => {
  await click(app, "xmrAlpha.start");
  await untilStack(app, "running");
  await untilBadge(app, "SEQUENCER OK");
  const colour = {
    bad: await errorColor(app),
    warn: await ev(app, "xmrAlpha.root", "Theme.palette.warning.toString()"),
    neutral: await ev(app, "xmrAlpha.root", "Theme.palette.textSecondary.toString()"),
  };
  for (const [reason, want, tone] of SEQ_LINES) {
    control({ XMR_FAKE_SEQUENCER_REASON: reason });
    await until(app, async () => (await seqLine(app)) === want, `sequencer line for ${reason}`);
    expect((await badgeColor(app, "xmrAlpha.lez.sequencer")) === colour[tone], `${reason}: not the ${tone} colour`);
    expect(want.includes("identity check") === (tone === "bad"), `${reason}: identity-check wording`);
    console.log(`    ${reason}: "${want}" (${tone}), badge ${await badge(app)}`);
  }
  control({ XMR_FAKE_SEQUENCER_REASON: null });
  await untilBadge(app, "SEQUENCER OK");
});

fakeTest("dev: a chain from an earlier version: the card, no setup steps; Start dev over after Stop; then a fresh chain", async (app) => {
  await click(app, "xmrAlpha.stop");
  await untilStack(app, "stopped");
  control({ XMR_FAKE_LEZ_OLD_CHAIN: "1" });
  await click(app, "xmrAlpha.start");
  await until(app, async () => await shown(app, "xmrAlpha.lez.olderChain"), "the older-chain card");
  await untilStack(app, "running");
  expect((await prop(app, "xmrAlpha.lez.olderChain", "title")) === "A Dev chain from an earlier version", "card title");
  expect((await prop(app, "xmrAlpha.lez.olderChain", "message")) === OLDER.dev, "card text");
  await until(app, async () => (await seqLine(app)) === SEQ_OLDER, "the older-chain sequencer line");
  expect(!(await exists(app, "xmrAlpha.lez.step.init")) || !(await shown(app, "xmrAlpha.lez.step.init")), "setup steps shown on an older chain");
  // The card's own Start dev over: shown, off while the stack runs; the other one hidden.
  expect(await shown(app, "xmrAlpha.lez.olderChain.resetDev"), "no Start dev over on the card");
  expect(!(await enabled(app, "xmrAlpha.lez.olderChain.resetDev")), "Start dev over on while running");
  expect(!(await shown(app, "xmrAlpha.lez.resetDev")), "a second Start dev over");
  console.log("    dev card with Start dev over (off while running); badge", await badge(app),
    "; create:", (await shown(app, "xmrAlpha.createReason")) ? await text(app, "xmrAlpha.createReason") : "(no reason)");
  await click(app, "xmrAlpha.stop");
  await untilStack(app, "stopped");
  await until(app, async () => await enabled(app, "xmrAlpha.lez.olderChain.resetDev"), "Start dev over on once stopped");
  await click(app, "xmrAlpha.lez.olderChain.resetDev");
  await until(app, async () => await shown(app, "xmrAlpha.lez.resetConfirmation"), "the Start dev over confirmation");
  await click(app, "xmrAlpha.lez.resetConfirm");
  await until(app, async () => !(await shown(app, "xmrAlpha.lez.olderChain")), "the card gone after Start dev over");
  await click(app, "xmrAlpha.start");
  await untilBadge(app, "SEQUENCER OK");
  await untilStack(app, "running");
  for (const s of SETUP_STEPS) {
    const t = await text(app, `xmrAlpha.lez.step.${s}.status`);
    expect(t === "DONE", `fresh chain, step ${s}: ${t}`);
  }
  expect(!(await shown(app, "xmrAlpha.lez.olderChain")), "the card is back on the fresh chain");
  console.log("    Start dev over made a fresh chain: 8 steps DONE, SEQUENCER OK");
  control({ XMR_FAKE_LEZ_OLD_CHAIN: "0" });
  await click(app, "xmrAlpha.stop");
  await untilStack(app, "stopped");
  control({ XMR_FAKE_LEZ_OLD_CHAIN: null, XMR_FAKE_OBSERVER_BUSY: null, XMR_FAKE_SEQUENCER_REASON: null });
});

run();
