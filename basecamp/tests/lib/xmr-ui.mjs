// Shared helpers for the xmr_attestation_alpha UI tests (not a test file).
//
// The builder runs every tests/*.mjs as a test file; files in tests/lib/ are
// not run, but they are in the module source, so a test imports this one as
// "./lib/xmr-ui.mjs".
//
// The pilot is chosen by the environment of `nix run .#ui-tests` itself
// (XMR_PILOT_BIN, XMR_ALPHA_DIR, XMR_FAKE_CONTROL); a test file cannot choose
// it (spec section 8). Every click first scrolls its item into view.
import { resolve } from "node:path";
import { writeFileSync, renameSync } from "node:fs";

const fw = await import(resolve(process.env.LOGOS_QT_MCP, "test-framework/framework.mjs"));
export const run = fw.run;

// ------------------------------------------------------------ the control file

const CONTROL = process.env.XMR_FAKE_CONTROL || "";
let knobs = {};

export function hasControl() {
  return CONTROL.length > 0;
}

// Changes the fake's knobs at run time: written atomically (temporary file,
// then rename). The fake re-reads the file every 250 ms.
export function control(change) {
  if (!CONTROL) throw new Error("XMR_FAKE_CONTROL is not set in the environment of nix run");
  knobs = Object.assign({}, knobs, change);
  for (const k of Object.keys(knobs)) if (knobs[k] === null) delete knobs[k];
  writeFileSync(CONTROL + ".tmp", JSON.stringify(knobs));
  renameSync(CONTROL + ".tmp", CONTROL);
}

// ------------------------------------------------------------ the inspector

export async function idOf(app, name) {
  const r = await app.findByProperty("objectName", name);
  if (r.error || !r.matches || !r.matches.length) throw new Error(`no item "${name}"`);
  return r.matches[0].id;
}

export async function exists(app, name) {
  const r = await app.findByProperty("objectName", name);
  return !r.error && !!r.matches && r.matches.length > 0;
}

export async function prop(app, name, p) {
  const r = await app.getProperties(await idOf(app, name));
  const f = (r.properties || []).find((x) => x.name === p);
  if (!f) throw new Error(`${name} has no ${p}`);
  return f.value;
}

// Runs a QML expression in the context of the named item.
export async function ev(app, name, expression) {
  const r = await app.inspector.send("evaluate", { objectId: await idOf(app, name), expression });
  if (r.error) throw new Error(`evaluate ${name}: ${r.error}`);
  return r.result;
}

export async function shown(app, name) {
  return (await ev(app, name, "visible")) === true;
}

export async function text(app, name) {
  return await prop(app, name, "text");
}

export async function enabled(app, name) {
  return (await ev(app, name, "enabled")) === true;
}

// The view's toast (Main.qml: bottom centre, up to 520 px wide, shown 6 s
// after each notice) lies above the page. A synthesized click at the centre
// of an item under it would land on the toast and be lost (a candidate cause
// of I03 B3, where "Try again" followed the refusal's "Not done" toast; the
// other, the fake's control poll, is fixed in the fake). A user would close
// the toast or wait; the test closes it, as its close button does, and says so.
export async function uncover(app, name) {
  if (!(await exists(app, "xmrAlpha.toast"))) return;
  const t = JSON.parse(await ev(app, "xmrAlpha.toast",
    "JSON.stringify({ v: visible, p: mapToItem(null, 0, 0), w: width, h: height })"));
  if (!t.v) return;
  const c = JSON.parse(await ev(app, name, "JSON.stringify(mapToItem(null, width / 2, height / 2))"));
  if (c.x < t.p.x || c.x > t.p.x + t.w || c.y < t.p.y || c.y > t.p.y + t.h) return;
  console.log(`    the toast covered ${name}; closed it before the click`);
  await ev(app, "xmrAlpha.toast", "hide()");
  await until(app, async () => !(await ev(app, "xmrAlpha.toast", "visible")), "the toast closed", 2000);
}

// Scrolls the item into view (salvage.md: a synthesized click lands at the
// item's centre, so it must be on screen), closes a toast that covers it,
// then clicks it.
export async function click(app, name) {
  await ev(app, name, "scroll.contentItem.contentY = Math.max(0, Math.min(mapToItem(scroll.contentItem.contentItem, 0, 0).y - scroll.height / 3, scroll.contentItem.contentHeight - scroll.height))");
  await uncover(app, name);
  const r = await app.inspector.send("click", { objectId: await idOf(app, name) });
  if (r.error) throw new Error(`click ${name}: ${r.error}`);
}

export async function until(app, f, what, timeout = 20000) {
  await app.waitFor(async () => { if (!(await f())) throw new Error(what); }, { timeout, interval: 250, description: what });
}

export function expect(cond, what) {
  if (!cond) throw new Error(what);
}

// The parsed state the view shows (Main.qml's `st`), as a JS object.
export async function state(app) {
  return JSON.parse(await ev(app, "xmrAlpha.root", "JSON.stringify(st)"));
}

export async function stackPhase(app) {
  return await ev(app, "xmrAlpha.root", "st.stack.phase");
}

// Sets a text field's text (the amount field).
export async function setText(app, name, value) {
  await ev(app, name, `text = ${JSON.stringify(value)}`);
}

// ------------------------------------------------------------ guards

// The inspector port (3768 unless QML_INSPECTOR_PORT) is shared: if another
// Basecamp holds it, the framework talks to that app. Every test checks that
// the app it talks to was started for this test file.
// `nix run .#ui-tests` starts a Basecamp for each test file through
// logos-basecamp-dev-launch, which appends `--user-dir $BASECAMP_TEST_USER_DIR`
// (a fresh folder per file); that folder names this file's own app.
let guarded = false;
export async function guard(app) {
  if (guarded) return;
  const mine = process.env.BASECAMP_TEST_USER_DIR || "";
  if (mine.length > 0) {
    const list = JSON.parse(await ev(app, "xmrAlpha.root", "JSON.stringify(Qt.application.arguments)"));
    if (list.indexOf(mine) < 0)
      throw new Error("the inspector answers for another Basecamp (not started with this file's user dir); run UI tests one at a time");
  }
  guarded = true;
}

// "fake": true in state, once the pilot is live (up to 60 s). null while not
// known; then true or false.
let fakeKnown = null;
export async function isFake(app) {
  if (fakeKnown !== null) return fakeKnown;
  await guard(app);
  await until(app, async () => {
    const live = await ev(app, "xmrAlpha.root", "live");
    const err = await ev(app, "xmrAlpha.root", "pilotError");
    return live === true || (typeof err === "string" && err.length > 0);
  }, "the pilot is live (or has failed)", 60000);
  fakeKnown = (await ev(app, "xmrAlpha.root", "st.fake === true")) === true;
  return fakeKnown;
}

// A test that needs the fake pilot: the file skips itself (every test logs a
// skip and passes) when state lacks "fake": true (spec section 8).
let skipNoted = false;
export function fakeTest(name, fn) {
  fw.test(name, async (app) => {
    await guard(app);
    if (!(await isFake(app))) {
      if (!skipNoted) console.log("  SKIP: state lacks \"fake\": true; this file runs only against the fake pilot");
      skipNoted = true;
      console.log(`  (skipped: ${name})`);
      return;
    }
    await fn(app);
  });
}

// Every text and message of every item under the page (the scroll view, the
// toast and the notices list included) that holds /Users/ or /private/.
// Round 3 (R3-D5): the stagenet operator commands are left out, by their
// objectNames only: they carry the install's absolute paths on purpose, so
// they run verbatim in a terminal. `commands` counts the items left out.
export const COMMAND_ITEMS = /^xmrAlpha\.lez\.(pauseCommands\.|pauseFailedCommands$|copyPauseFailedCommands$)/;
export async function pathsOnPage(app) {
  const bad = await ev(app, "xmrAlpha.root", `(function () {
    var found = [];
    var seen = [];
    var commands = 0;
    function check(item, key) {
      var v = item[key];
      if (typeof v === "string" && /\\/Users\\/|\\/private\\//.test(v)) {
        if (${COMMAND_ITEMS}.test(item.objectName || "")) { ++commands; return; }
        found.push((item.objectName || "?") + "." + key);
      }
    }
    function walk(item, depth) {
      if (!item || depth > 80 || seen.indexOf(item) >= 0) return;
      seen.push(item);
      check(item, "text"); check(item, "message"); check(item, "title");
      check(item, "value"); check(item, "placeholderText");
      var kids = item.children || [];
      for (var i = 0; i < kids.length; ++i) walk(kids[i], depth + 1);
      if (item.contentItem) walk(item.contentItem, depth + 1);
    }
    walk(root, 0);
    for (var n = 0; n < root.notices.length; ++n)
      if (/\\/Users\\/|\\/private\\//.test(root.notices[n].text)) found.push("notices[" + n + "]");
    return JSON.stringify({ found: found, items: seen.length, commands: commands });
  })()`);
  return JSON.parse(bad);
}

// Logs only lengths of anything address-like, never the value.
export const BASE58_ADDRESS = /[1-9A-HJ-NP-Za-km-z]{95,106}/;
