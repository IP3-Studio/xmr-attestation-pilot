// UI tests against the fake pilot, file 1 (spec/APP-v1-alpha.md draft 3,
// sections 6 and 8): the header badges, the environment card's LEZ part, dev
// setup and "Start dev over", Create's reasons, stagenet registration, the
// paused notice, "Show funder address", and no path on the page.
//
// Run with the sandbox off, the fake pilot chosen in the environment of nix
// run itself (a test file cannot choose it):
//
//   export LOGOS_BASECAMP=github:logos-co/logos-basecamp/0.4.0 \
//     XMR_ALPHA_DIR=<folder of exit-1 stand-ins> \
//     XMR_PILOT_BIN=<alpha>/basecamp/fake-pilot/xmr-pilot-fake \
//     XMR_FAKE_CONTROL=<scratch>/control.json
//   nix run .#ui-tests -- --user-dir <scratch>/ud --width 1600 --height 900
//
// The file skips itself unless state says "fake": true. It needs a fresh
// --user-dir (the fake's dev setup must not have run yet) and a control file
// that is absent or {} at the start; it leaves the fake stopped, in dev mode.
import {
  run, control, hasControl, prop, ev, shown, text, enabled, click, until, expect,
  state, stackPhase, setText, fakeTest, pathsOnPage, BASE58_ADDRESS,
} from "./lib/xmr-ui.mjs";

// spec/APP-v1-alpha.md section 7: the approved app disclaimer, word for word.
const DISCLAIMER = "Not an official Logos app. Demo and research only, test coins only, no guarantees: use at your own risk.";

const SETUP_STEPS = ["init", "build-programs", "deploy", "register-set", "allow-set",
  "consumer-config", "consumer-unpause", "show"];

async function badge(app) {
  return await text(app, "xmrAlpha.lezStateBadge");
}
async function untilBadge(app, want) {
  await until(app, async () => (await shown(app, "xmrAlpha.lezStateBadge")) && (await badge(app)) === want,
    `lezStateBadge "${want}"`);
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
async function noPaths(app, when) {
  const r = await pathsOnPage(app);
  expect(r.found.length === 0, `path on the page (${when}): ${r.found.join(", ")}`);
  expect(r.items > 100, `walked only ${r.items} items`);
  console.log(`    no /Users/ or /private/ in ${r.items} items (${when})`);
}

fakeTest("fake pilot live; header: mode, alpha, LEZ and fake badges; limits notices", async (app) => {
  expect(hasControl(), "XMR_FAKE_CONTROL is not exported in the environment of nix run");
  control({});
  expect((await stackPhase(app)) === "stopped", "the stack is not stopped at the start");
  expect((await state(app)).mode === "dev", "the fake does not start in dev mode");
  expect((await text(app, "xmrAlpha.modeBadge")) === "DEV · REGTEST", "mode badge");
  expect((await text(app, "xmrAlpha.alphaBadge")) === "ALPHA · ONE OPERATOR · ONE MAC", "alpha badge");
  expect((await text(app, "xmrAlpha.lezBadge")) === "LEZ: STANDALONE · ONE SEQUENCER · THIS MAC", "LEZ badge");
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
  console.log("    badges: DEV · REGTEST | ALPHA · ONE OPERATOR · ONE MAC | LEZ: STANDALONE · ONE SEQUENCER · THIS MAC | FAKE PILOT · NOTHING IS ON LEZ (error colour)");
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
  for (const k of ["zone", "attest", "consumer", "admin", "relayer"]) {
    expect(await shown(app, `xmrAlpha.lez.${k}`), `id ${k} hidden`);
    const t = await ev(app, `xmrAlpha.lez.${k}`, "children[0].text");
    expect(/: \S{4}…\S{4}$/.test(t), `id ${k} not shortened`);
    expect((await prop(app, `xmrAlpha.lez.${k}.copy`, "value")).length >= 32, `copy value of ${k} short`);
  }
  expect(await shown(app, "xmrAlpha.lez.relayerBalance"), "relayer balance hidden");
  await createOn(app);
  console.log("    8 steps DONE, 5 ids shortened with copy values, Create on");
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

fakeTest("stagenet: SET NOT REGISTERED, Create off, Register on LEZ confirmation, SetRegisteredElsewhere", async (app) => {
  await click(app, "xmrAlpha.modeStagenet");
  await until(app, async () => (await text(app, "xmrAlpha.modeBadge")) === "STAGENET", "stagenet mode badge");
  control({ XMR_FAKE_LEZ: "not_registered", XMR_FAKE_LEZ_LEDGER: "elsewhere" });
  await click(app, "xmrAlpha.start");
  await untilStack(app, "running");
  await untilBadge(app, "SET NOT REGISTERED");
  await createOff(app, "Create is off: register the observer set on LEZ first.");
  const set = await text(app, "xmrAlpha.lez.setStatus");
  expect(set.includes("not registered"), "set status does not say not registered");
  console.log("    set:", set);
  await until(app, async () => (await shown(app, "xmrAlpha.lez.register")) && (await enabled(app, "xmrAlpha.lez.register")), "Register enabled");
  await click(app, "xmrAlpha.lez.register");
  expect(await shown(app, "xmrAlpha.lez.registerConfirmation"), "no confirmation");
  expect(!(await shown(app, "xmrAlpha.lez.register")), "Register stays while confirming");
  const msg = await prop(app, "xmrAlpha.lez.registerConfirmation", "message");
  for (const w of ["three admin transactions", "stagenet LEZ deployment", "set ledger", "cannot be undone", "at most four sets"]) {
    expect(msg.includes(w), `the confirmation does not say "${w}"`);
  }
  await click(app, "xmrAlpha.lez.registerCancel");
  expect(!(await shown(app, "xmrAlpha.lez.registerConfirmation")), "the confirmation stays after Not now");
  expect((await ev(app, "xmrAlpha.root", "st.lez.setup.phase")) !== "running", "Not now registered");

  await click(app, "xmrAlpha.lez.register");
  await click(app, "xmrAlpha.lez.registerConfirm");
  await until(app, async () => await shown(app, "xmrAlpha.lez.setFailed"), "the ledger refusal");
  const refused = await text(app, "xmrAlpha.lez.setFailed");
  expect(refused.includes("SetRegisteredElsewhere"), "the refusal does not name SetRegisteredElsewhere");
  console.log("    refused:", refused, "| badge:", await badge(app));
  expect(!(await enabled(app, "xmrAlpha.create")), "Create enabled after the refusal");
});

fakeTest("stagenet: Register on LEZ again once the ledger allows it; SEQUENCER OK; Create on", async (app) => {
  control({ XMR_FAKE_LEZ_LEDGER: "none" });
  await until(app, async () => (await shown(app, "xmrAlpha.lez.register")) && (await enabled(app, "xmrAlpha.lez.register")), "Register enabled again");
  await click(app, "xmrAlpha.lez.register");
  await click(app, "xmrAlpha.lez.registerConfirm");
  await untilBadge(app, "SEQUENCER OK");
  await until(app, async () => !(await shown(app, "xmrAlpha.lez.register")), "Register hidden once registered");
  const set = await text(app, "xmrAlpha.lez.setStatus");
  expect(set.includes(": registered · allowed for the app · in the consumer"), "set status after registering");
  console.log("    set:", set);
  await createOn(app);
});

fakeTest("stagenet paused: red notice with the operator's commands as text to copy, no path", async (app) => {
  control({ XMR_FAKE_LEZ_PAUSED: "1" });
  await until(app, async () => await shown(app, "xmrAlpha.lezPausedBadge"), "paused badge");
  await until(app, async () => await shown(app, "xmrAlpha.lez.pauseCommands"), "commands");
  const msg = await prop(app, "xmrAlpha.lez.paused", "message");
  expect(msg.includes("run these from the alpha folder"), "stagenet notice does not point at the commands");
  const cmds = await text(app, "xmrAlpha.lez.pauseCommands");
  expect(cmds.includes("consumer-unpause") && cmds.includes("block-agreement"), "commands missing");
  expect(cmds.includes("--deployment stagenet"), "commands not for the stagenet deployment");
  expect(!/\/Users\/|\/private\//.test(cmds), "path in the commands");
  expect((await prop(app, "xmrAlpha.lez.copyPauseCommands", "value")) === cmds, "copy button does not copy the commands");
  console.log("    commands:\n" + cmds.split("\n").map((l) => "      " + l).join("\n"));
  await noPaths(app, "stagenet, paused");
  control({ XMR_FAKE_LEZ_PAUSED: "0" });
  await until(app, async () => !(await shown(app, "xmrAlpha.lezPausedBadge")), "unpaused");
});

fakeTest("stagenet: Show funder address, then it is hidden again", async (app) => {
  expect(!(await shown(app, "xmrAlpha.funderAddress")), "address shown before asking");
  await click(app, "xmrAlpha.showFunder");
  await until(app, async () => (await ev(app, "xmrAlpha.funderAddress", "text.length")) >= 95, "address shown");
  expect(await shown(app, "xmrAlpha.funderAddress"), "address item hidden");
  expect(await shown(app, "xmrAlpha.copyFunderAddress"), "no copy button");
  expect(await shown(app, "xmrAlpha.hideFunder"), "no Hide button");
  expect(!BASE58_ADDRESS.test(await ev(app, "xmrAlpha.root", "stateJson")), "an address in state");
  console.log("    address shown, length", await ev(app, "xmrAlpha.funderAddress", "text.length"));
  await click(app, "xmrAlpha.hideFunder");
  await until(app, async () => (await ev(app, "xmrAlpha.funderAddress", "text.length")) === 0, "address gone");
  expect(!(await shown(app, "xmrAlpha.funderAddress")), "address item still shown");
  expect(await shown(app, "xmrAlpha.showFunder"), "Show button not back");
  expect((await ev(app, "xmrAlpha.root", "funderAddress.length")) === 0, "the view still holds the address");
  console.log("    address hidden; the view holds none");
});

fakeTest("no text item on the page holds /Users/ or /private/", async (app) => {
  await noPaths(app, "stagenet, end");
});

fakeTest("stop, back to dev", async (app) => {
  await click(app, "xmrAlpha.stop");
  await untilStack(app, "stopped");
  await click(app, "xmrAlpha.modeDev");
  await until(app, async () => (await text(app, "xmrAlpha.modeBadge")) === "DEV · REGTEST", "dev mode badge");
  control({ XMR_FAKE_LEZ: null, XMR_FAKE_LEZ_LEDGER: null, XMR_FAKE_LEZ_PAUSED: null });
});

run();
