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

// R3-D3: the fake's new certificate for a node (xmr-pilot-fake new_certificate).
const renewed = (node) => createHash("sha256").update("fake renewed certificate " + node).digest("hex");
const groups = (hex) => hex.match(/.{4}/g).join(" ");

fakeTest("stagenet: a node's certificate changed: shown, confirmation required, accept sent, start again", async (app) => {
  await click(app, "xmrAlpha.stop");
  await untilStack(app, "stopped");
  control({ XMR_FAKE_NODE_PIN: "monerodevs-2" });
  await new Promise((r) => setTimeout(r, 600));
  expect(!(await shown(app, "xmrAlpha.nodePin")), "the question before any start");
  await click(app, "xmrAlpha.start");
  // Shown: the node, its host, the pinned and the new fingerprint, renewal or attack.
  await until(app, async () => await shown(app, "xmrAlpha.nodePin"), "the certificate question");
  await untilStack(app, "error");
  expect((await prop(app, "xmrAlpha.nodePin", "title")) === "A stagenet node's certificate changed", "title");
  expect((await ev(app, "xmrAlpha.nodePin", "severity === LogosNotice.Warning")) === true, "not a warning");
  const msg = await prop(app, "xmrAlpha.nodePin", "message");
  for (const w of ["monerodevs-2", "node2.monerodevs.org:38089", "nothing was pinned", "routine renewal", "an attack"])
    expect(msg.includes(w), `the question does not say "${w}": ${msg}`);
  expect((await text(app, "xmrAlpha.nodePin.node")) === "Node: monerodevs-2 · node2.monerodevs.org:38089", "node line");
  expect((await text(app, "xmrAlpha.nodePin.pinnedLabel")) === "Pinned, SHA-256:", "pinned label");
  expect((await text(app, "xmrAlpha.nodePin.pinned")) === groups("bfd0fc640504e03be049cb1be63d27fda6cb1d09d81e191ef8913f80aed402f5"), "pinned fingerprint");
  expect((await text(app, "xmrAlpha.nodePin.got")) === groups(renewed("monerodevs-2")), "new fingerprint");
  expect(await shown(app, "xmrAlpha.nodePin.trust"), "no Trust button");
  expect(!(await shown(app, "xmrAlpha.nodePin.confirmation")), "the confirmation before asking");
  console.log("    shown:", msg.slice(0, 120) + "…");
  // Nothing is accepted by itself: the question stays, no answer is recorded.
  await new Promise((r) => setTimeout(r, 1500));
  expect(await shown(app, "xmrAlpha.nodePin"), "the question went by itself");
  expect((await ev(app, "xmrAlpha.root", "root.notices.filter(function (n) { return n.text.indexOf('is trusted now') >= 0 }).length")) === 0, "accepted without asking");
  // Confirmation required: Trust opens it; Keep it refused closes it; nothing sent.
  await click(app, "xmrAlpha.nodePin.trust");
  await until(app, async () => await shown(app, "xmrAlpha.nodePin.confirmation"), "the confirmation");
  const conf = await prop(app, "xmrAlpha.nodePin.confirmation", "message");
  expect(conf.includes("monerodevs-2") && conf.includes("attacker") && conf.includes("until you confirm"), `confirmation: ${conf}`);
  expect(!(await shown(app, "xmrAlpha.nodePin.trust")), "Trust still offered while confirming");
  await click(app, "xmrAlpha.nodePin.cancel");
  await until(app, async () => !(await shown(app, "xmrAlpha.nodePin.confirmation")), "confirmation closed");
  expect(await shown(app, "xmrAlpha.nodePin"), "Keep it refused dropped the question");
  expect((await ev(app, "xmrAlpha.root", "st.node_pins.length")) === 1, "the question left state");
  // Accept sent: Trust, then Trust it.
  await click(app, "xmrAlpha.nodePin.trust");
  await until(app, async () => await shown(app, "xmrAlpha.nodePin.confirmation"), "the confirmation again");
  await click(app, "xmrAlpha.nodePin.confirm");
  // The fake recorded it (accept_node_pin's reply): the question goes, the
  // backend says to start again.
  await until(app, async () => (await ev(app, "xmrAlpha.root", "st.node_pins.length")) === 0, "the question answered", 10000);
  await until(app, async () => !(await shown(app, "xmrAlpha.nodePin")), "the question gone");
  const TRUSTED = "The new certificate of the stagenet node monerodevs-2 is trusted now. Start the stack again: the next start pins it.";
  await until(app, async () => (await ev(app, "xmrAlpha.root",
    `root.notices.filter(function (n) { return n.text === ${JSON.stringify(TRUSTED)} }).length`)) === 1, "the backend's notice", 10000);
  const note = TRUSTED;
  console.log("    answered:", note);
  // Start again: pinned silently, the stack runs.
  await until(app, async () => await enabled(app, "xmrAlpha.start"), "Start enabled");
  await click(app, "xmrAlpha.start");
  await untilStack(app, "running");
  await untilBadge(app, "SEQUENCER OK");
  expect(!(await shown(app, "xmrAlpha.nodePin")), "asked again after the answer");
  // I03 B1: the node changes again. The pinned value is now the certificate
  // the user accepted above (pins.rs recheck), and the card says only "Pinned".
  await click(app, "xmrAlpha.stop");
  await untilStack(app, "stopped");
  control({ XMR_FAKE_NODE_PIN: "monerodevs-2:2" });
  await click(app, "xmrAlpha.start");
  await until(app, async () => await shown(app, "xmrAlpha.nodePin"), "the second certificate question");
  await untilStack(app, "error");
  expect((await text(app, "xmrAlpha.nodePin.pinnedLabel")) === "Pinned, SHA-256:", "pinned label, second question");
  expect((await text(app, "xmrAlpha.nodePin.pinned")) === groups(renewed("monerodevs-2")), "pinned is not the accepted certificate");
  expect((await text(app, "xmrAlpha.nodePin.got")) === groups(renewed("monerodevs-2 2")), "second new fingerprint");
  console.log("    second change: pinned = the accepted certificate");
  await click(app, "xmrAlpha.nodePin.trust");
  await until(app, async () => await shown(app, "xmrAlpha.nodePin.confirmation"), "the second confirmation");
  await click(app, "xmrAlpha.nodePin.confirm");
  await until(app, async () => (await ev(app, "xmrAlpha.root", "st.node_pins.length")) === 0, "the second question answered", 10000);
  await until(app, async () => await enabled(app, "xmrAlpha.start"), "Start enabled");
  await click(app, "xmrAlpha.start");
  await untilStack(app, "running");
  await untilBadge(app, "SEQUENCER OK");
  control({ XMR_FAKE_NODE_PIN: null });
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

run();
