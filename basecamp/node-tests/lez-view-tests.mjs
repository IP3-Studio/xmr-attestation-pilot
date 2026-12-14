import test from "node:test";
import assert from "node:assert/strict";
import { alpha, plain } from "./load-alpha.mjs";

// Draft 3's LEZ view logic (spec/APP-v1-alpha.md section 6): the header badges,
// the lane's colours, Create and Pay gating, short ids and no path ever shown.

const ID = "a".repeat(64);
const HASH = "e".repeat(64);
const ZONE = "0123456789abcdef".repeat(4);
const ACCOUNT = "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU";

function lez(fields = {}) {
  return {
    deployment: "dev", sequencer: "ok", started_here: true, height: "70", block_interval: "2s", zone_id: ZONE,
    programs: { attest: ACCOUNT, consumer: ACCOUNT }, accounts: { admin: ACCOUNT, relayer: ACCOUNT,
    relayer_balance: "999991394776" },
    setup: { phase: "done", step: null, code_name: null, detail: "" },
    set: { observer_set_id: HASH, registered: true, allowed: true, in_consumer: true, ledger: null },
    app_paused: false,
    consumer: { configured: true, paused: false, min_threshold: 3, max_amount_atomic: "10000000000000" },
    ready: true, ...fields,
  };
}
const PKG = { statement_hash: HASH, approvals: 3, verified: true, observers: ["observer-1", "observer-2", "observer-3"] };
function step(stage, fields = {}) {
  return { stage, shown_as: "", code: null, code_name: null, tx: "c".repeat(64), block: "61", depth: "4",
           fee: "8662400", resends: 0, can_send: false, running: false, ...fields };
}
function agreement(fields = {}, lezFields = {}) {
  return {
    agreement_id: ID, amount_atomic: "250000000000", amount_xmr: "0.250000000000", created_at: 1796823000,
    stage: "attested", detail: "", txid: "f".repeat(64), confirmations: 10, k: 10,
    pay: { state: "sent", txid: "f".repeat(64) },
    marks: { suspect_reorg: false, equivocation: false, pause: "none" },
    observers: [], package: PKG, alerts: [],
    lez: { read_at_height: "67", agreement: { stage: "applied", code: null, code_name: null, block: "57",
           created_at_lez_height: "57" },
           publish: step("not_submitted", { can_send: true, tx: null, block: null, depth: null, fee: null }),
           consume: step("not_submitted", { can_send: true, tx: null, block: null, depth: null, fee: null }),
           ...lezFields },
    ...fields,
  };
}
function state({ mode = "dev", phase = "running", lezFields = {}, agreements = [], fake = false, funder = null,
                 noLez = false } = {}) {
  return alpha.parseState(JSON.stringify({
    mode, fake, alpha_dir_ok: true, port_base: 18700,
    stack: { phase, detail: "", chain: { network: "regtest", height: "130" }, auto_mine: true, funder, observers: [] },
    ...(noLez ? {} : { lez: lez(lezFields) }),
    agreements,
  }));
}
const badge = (s) => alpha.lezStateBadge(s).text;

// ------------------------------------------------------------------ badges

test("LEZ state badge: LEZ SETTING UP comes above SEQUENCER UNKNOWN and STOPPED", () => {
  const setup = { phase: "running", step: "build-programs", code_name: null, detail: "" };
  for (const sequencer of ["ok", "down", "unknown"])
    assert.equal(badge(state({ lezFields: { sequencer, setup, ready: false } })), "LEZ SETTING UP", sequencer);
  assert.equal(alpha.lezStateBadge(state({ lezFields: { setup, ready: false } })).tone, "busy");
});

test("LEZ state badge: the rest of the order of precedence, one at a time", () => {
  const failed = { phase: "failed", step: "deploy", code_name: "InitIncomplete", detail: "" };
  const unknown = alpha.lezStateBadge(state({ lezFields: { sequencer: "unknown", setup: failed, ready: true } }));
  assert.deepEqual(plain(unknown), { key: "unknown", text: "SEQUENCER UNKNOWN", tone: "bad" }, "error colour");
  assert.equal(badge(state({ lezFields: { sequencer: "down", setup: failed, ready: false } })), "SEQUENCER STOPPED");
  assert.equal(badge(state({ lezFields: { setup: failed, ready: false } })), "LEZ SETUP FAILED");
  const missing = { observer_set_id: HASH, registered: true, allowed: false, in_consumer: false, ledger: "before_send" };
  assert.equal(badge(state({ mode: "stagenet", lezFields: { deployment: "stagenet", set: missing, ready: false } })),
               "SET NOT REGISTERED");
  assert.equal(badge(state({ mode: "stagenet", lezFields: { deployment: "stagenet" } })), "SEQUENCER OK");
  assert.equal(badge(state()), "SEQUENCER OK");
  assert.equal(alpha.lezStateBadge(state()).tone, "ok");
  // A ready flag never beats the sequencer.
  assert.equal(badge(state({ lezFields: { sequencer: "down", ready: true } })), "SEQUENCER STOPPED");
  assert.equal(state({ lezFields: { sequencer: "down", ready: true } }).lez.ready, false);
  // An unrecognised sequencer word, or no LEZ state at all, is unknown, never ok.
  assert.equal(badge(state({ lezFields: { sequencer: "fine" } })), "SEQUENCER UNKNOWN");
  assert.equal(badge(state({ noLez: true })), "SEQUENCER UNKNOWN");
  assert.equal(badge(alpha.emptyState()), "SEQUENCER UNKNOWN");
});

test("fake badge, paused badge, mode badge and the fixed texts", () => {
  assert.deepEqual(plain(alpha.fakeBadge(state({ fake: true }))),
                   { visible: true, text: "FAKE PILOT · NOTHING IS ON LEZ", tone: "bad" });
  assert.equal(alpha.fakeBadge(state()).visible, false);
  assert.equal(alpha.fakeBadge(alpha.parseState(JSON.stringify({ fake: "true" }))).visible, false, "only true");
  assert.equal(alpha.lezPausedBadge(state()).visible, false);
  const paused = alpha.lezPausedBadge(state({ lezFields: { consumer: { configured: true, paused: true,
                                                                      min_threshold: 3, max_amount_atomic: "1" } } }));
  assert.deepEqual(plain(paused), { visible: true, text: "CONSUMPTION PAUSED", tone: "bad" });
  assert.equal(alpha.modeBadge(state()).text, "DEV · REGTEST");
  assert.equal(alpha.modeBadge(state({ mode: "stagenet" })).text, "STAGENET");
  assert.equal(alpha.LEZ_BADGE, "LEZ: STANDALONE · ONE SEQUENCER · THIS COMPUTER");
  // R3-D4 (round 3, U02): "this computer", not "this Mac".
  assert.equal(alpha.ALPHA_BADGE, "ALPHA · ONE OPERATOR · ONE COMPUTER");
});

// ----------------------------------------------------------------- the lane

const laneOf = (s) => plain(alpha.laneFor(s.agreements[0], s));
const stepOf = (s, which) => alpha.lezStep(s.agreements[0], s, which);
const READBACK = { publish: ["published", "already_published"], consume: ["consumed", "already_consumed"] };
const NOT_READBACK = ["not_submitted", "refused_locally", "blocked", "refused_in_simulation", "submitted", "included",
                      "reverted", "dropped", "transitional", "lez_error", "unknown", "error", "AlreadyPublished"];

function withSteps(pub, con, lezFields = {}, extra = {}) {
  return state({ lezFields, agreements: [agreement(extra, { publish: pub, consume: con })] });
}

test("green only for readback stages: Publish, then Consume", () => {
  for (const stage of READBACK.publish) {
    const s = withSteps(step(stage), step("not_submitted", { can_send: true }));
    assert.equal(stepOf(s, "publish").tone, "ok", stage);
    assert.equal(stepOf(s, "publish").done, true, stage);
    assert.deepEqual(laneOf(s), { index: 4, busy: false, failed: false, busyLabel: "" }, stage);
  }
  for (const stage of READBACK.consume) {
    const s = withSteps(step("published"), step(stage, { block: "67" }));
    assert.equal(stepOf(s, "consume").tone, "ok", stage);
    assert.deepEqual(laneOf(s), { index: 5, busy: false, failed: false, busyLabel: "" }, stage);
  }
  for (const stage of NOT_READBACK) {
    for (const can_send of [true, false]) {
      const s = withSteps(step(stage, { can_send }), step("not_submitted"));
      const p = stepOf(s, "publish");
      assert.notEqual(p.tone, "ok", `publish ${stage}`);
      assert.equal(p.done, false, `publish ${stage}`);
      const lane = laneOf(s);
      // The current stage is green only when not busy and not failed; that
      // may be Package (index 3), never Publish (index 4).
      assert.ok(lane.index < 4 || lane.busy || lane.failed, `publish ${stage}: ${JSON.stringify(lane)}`);
      const c = withSteps(step("published"), step(stage, { can_send }));
      assert.notEqual(stepOf(c, "consume").tone, "ok", `consume ${stage}`);
      const cl = laneOf(c);
      assert.ok(cl.index < 5 || cl.busy || cl.failed, `consume ${stage}: ${JSON.stringify(cl)}`);
    }
  }
  // Busy stages are busy, never failed.
  for (const stage of ["submitted", "included", "dropped", "transitional"]) {
    const s = withSteps(step(stage), step("not_submitted"));
    assert.equal(stepOf(s, "publish").tone, "busy", stage);
    assert.deepEqual(laneOf(s), { index: 4, busy: true, failed: false, busyLabel: "" }, stage);
  }
  const running = withSteps(step("not_submitted", { running: true, can_send: true }), step("not_submitted"));
  assert.equal(stepOf(running, "publish").tone, "busy");
  // Not sent yet: Package stays current; Consume is not reached before Publish is done.
  const fresh = withSteps(step("not_submitted", { can_send: true }), step("not_submitted"));
  assert.deepEqual(laneOf(fresh), { index: 3, busy: false, failed: false, busyLabel: "" });
  assert.equal(stepOf(fresh, "consume").reached, false);
  assert.equal(stepOf(withSteps(step("submitted"), step("consumed")), "consume").reached, false);
  // A package this Mac did not verify never reaches Publish, whatever LEZ says.
  const unverified = state({ agreements: [agreement({ package: { ...PKG, verified: false } },
                                                    { publish: step("published") })] });
  assert.equal(stepOf(unverified, "publish").reached, false);
  assert.equal(laneOf(unverified).index, 3);
  assert.equal(laneOf(unverified).failed, true);
});

test("never green under sequencer unknown", () => {
  for (const [pub, con] of [["published", "consumed"], ["already_published", "already_consumed"],
                            ["published", "not_submitted"], ["submitted", "not_submitted"],
                            ["not_submitted", "not_submitted"], ["refused_locally", "not_submitted"]]) {
    const s = withSteps(step(pub), step(con), { sequencer: "unknown", ready: false });
    for (const which of ["publish", "consume"]) {
      const st = stepOf(s, which);
      assert.notEqual(st.tone, "ok", `${pub}/${con} ${which}`);
      if (st.reached) {
        assert.equal(st.tone, "warn", `${pub}/${con} ${which}`);
        assert.equal(st.text, "sequencer: unknown");
      }
    }
    assert.deepEqual(laneOf(s), { index: 4, busy: true, failed: false, busyLabel: "sequencer: unknown" }, `${pub}/${con}`);
  }
  // A step whose own stage is `unknown` reads the same under an ok sequencer.
  const s = withSteps(step("unknown", { can_send: true }), step("not_submitted"));
  assert.equal(stepOf(s, "publish").text, "sequencer: unknown");
  assert.equal(laneOf(s).busyLabel, "sequencer: unknown");
  // The agreement step while it is created on LEZ.
  const created = state({ lezFields: { sequencer: "unknown" }, agreements: [agreement({ stage: "created",
    package: null }, { agreement: { stage: "submitted", block: null } })] });
  assert.equal(laneOf(created).busyLabel, "sequencer: unknown");
  const creating = state({ agreements: [agreement({ stage: "created", package: null },
                                                  { agreement: { stage: "submitted", block: null } })] });
  assert.equal(laneOf(creating).busyLabel, "Creating on LEZ…");
  const settingUp = state({ agreements: [agreement({ stage: "created", package: null })] });
  assert.equal(laneOf(settingUp).busyLabel, "Setting up…");
});

test("neutral under sequencer down, with read_at_height; never green", () => {
  const s = withSteps(step("published"), step("consumed", { block: "67" }), { sequencer: "down", ready: false });
  const p = stepOf(s, "publish");
  assert.equal(p.tone, "neutral");
  assert.equal(p.done, true);
  assert.equal(p.text, "accepted by LEZ at block 61; last read at height 67; sequencer stopped");
  assert.equal(stepOf(s, "consume").tone, "neutral");
  assert.equal(stepOf(s, "consume").text, "accepted by LEZ at block 67; last read at height 67; sequencer stopped");
  // Every stage is done: the lane has no current (green) stage.
  assert.deepEqual(laneOf(s), { index: 6, busy: false, failed: false, busyLabel: "" });
  const half = withSteps(step("published"), step("not_submitted"), { sequencer: "down", ready: false });
  assert.deepEqual(laneOf(half), { index: 5, busy: true, failed: false, busyLabel: "sequencer stopped" });
  const none = withSteps(step("not_submitted"), step("not_submitted"), { sequencer: "down", ready: false });
  assert.deepEqual(laneOf(none), { index: 4, busy: true, failed: false, busyLabel: "sequencer stopped" });
  assert.equal(alpha.acceptedLine(s.agreements[0], s),
               "Last read: published at block 61; last read at height 67; sequencer stopped");
});

test("blocked is red; permanent refusals and lez_error red; refusals that may pass later are not", () => {
  const blocked = withSteps(step("published"), step("blocked", { code_name: "AgreementBlocked" }));
  const c = stepOf(blocked, "consume");
  assert.equal(c.tone, "bad");
  assert.equal(c.text, "blocked by the operator after review; will not be consumed");
  assert.deepEqual(laneOf(blocked), { index: 5, busy: false, failed: true, busyLabel: "" });
  const permanent = withSteps(step("refused_locally", { code_name: "OutputAlreadyAttested", can_send: false }),
                              step("not_submitted"));
  assert.equal(stepOf(permanent, "publish").tone, "bad");
  assert.equal(stepOf(permanent, "publish").text, "refused before sending: OutputAlreadyAttested");
  assert.equal(stepOf(permanent, "publish").refusal,
               "this Monero output was already attested for another agreement (OutputAlreadyAttested)");
  assert.deepEqual(laneOf(permanent), { index: 4, busy: false, failed: true, busyLabel: "" });
  const lezError = withSteps(step("lez_error"), step("not_submitted"));
  assert.equal(stepOf(lezError, "publish").tone, "bad");
  const later = withSteps(step("refused_locally", { code_name: "SetNotAllowed", can_send: true }), step("not_submitted"));
  assert.equal(stepOf(later, "publish").tone, "warn");
  assert.equal(stepOf(later, "publish").refusal,
               "this observer set is not allowed for the app on LEZ (SetNotAllowed)");
  assert.equal(laneOf(later).failed, false);
  // shown_as from the pilot wins over the view's own 7.5 table.
  const shown = withSteps(step("published", { shown_as: "accepted by LEZ (one sequencer on this computer), block 61" }),
                          step("not_submitted"));
  assert.equal(stepOf(shown, "publish").text, "accepted by LEZ (one sequencer on this computer), block 61");
  assert.equal(stepOf(shown, "publish").depth_text, "4 blocks deep");
  assert.equal(stepOf(shown, "publish").fee_text, "fee 8662400");
  assert.equal(alpha.refusalText("SomethingNew"), "SomethingNew");
});

test("Publish and Consume buttons follow can_send, readiness, the pause and the marks", () => {
  const ready = withSteps(step("not_submitted", { can_send: true }), step("not_submitted", { can_send: true }));
  assert.equal(alpha.canPublish(ready.agreements[0], ready), true);
  assert.equal(alpha.canConsume(ready.agreements[0], ready), false, "not before Publish is done");
  const pub = withSteps(step("published"), step("not_submitted", { can_send: true }));
  assert.equal(alpha.canPublish(pub.agreements[0], pub), false);
  assert.equal(alpha.canConsume(pub.agreements[0], pub), true);
  const paused = withSteps(step("published"), step("not_submitted", { can_send: true }),
                           { consumer: { configured: true, paused: true, min_threshold: 3, max_amount_atomic: "1" } });
  assert.equal(alpha.canConsume(paused.agreements[0], paused), false);
  const marked = withSteps(step("not_submitted", { can_send: true }), step("not_submitted"), {},
                           { marks: { suspect_reorg: true, equivocation: false, pause: "failed" } });
  assert.equal(alpha.canPublish(marked.agreements[0], marked), false);
  assert.deepEqual(plain(alpha.markLines(marked.agreements[0])),
                   ["Publish and Consume are off for this agreement", "the pause failed: run it from a terminal",
                    "consumption is NOT paused"]);
  const unknown = withSteps(step("not_submitted", { can_send: true }), step("not_submitted"),
                            { sequencer: "unknown", ready: false });
  assert.equal(alpha.canPublish(unknown.agreements[0], unknown), false);
  const busy = withSteps(step("not_submitted", { can_send: true, running: true }), step("not_submitted"));
  assert.equal(alpha.canPublish(busy.agreements[0], busy), false, "a second click does nothing");
});

test("pre-checked here and accepted by LEZ are two lines; the consumed panel", () => {
  const act = { action_reference: "b".repeat(64), beneficiary: ACCOUNT, statement_hash: HASH,
                completed_at_lez_height: "67" };
  const s = withSteps(step("published"), step("consumed", { block: "67", depth: "1", act }));
  const a = s.agreements[0];
  assert.equal(alpha.precheckedLine(a), "Pre-checked here: 3 observer approvals verified on this computer");
  assert.equal(alpha.acceptedLine(a, s), "Accepted by LEZ in block 61, 4 blocks deep");
  const panel = plain(alpha.consumedPanel(a, s));
  assert.equal(panel.title, "Workflow completed on LEZ");
  assert.equal(panel.text, "C wrote its valueless 'workflow completed' record for this agreement in block 67. "
                         + "No token was minted, and nothing can be redeemed.");
  assert.equal(panel.beneficiary, "the admin account");
  assert.equal(panel.beneficiary_short, "7xKX…gAsU");
  assert.equal(panel.action_reference_short, "bbbb…bbbb");
  assert.equal(panel.depth_text, "1 block deep");
  assert.equal(alpha.consumedPanel(withSteps(step("published"), step("submitted")).agreements[0], s), null);
  const fresh = withSteps(step("not_submitted"), step("not_submitted"));
  assert.equal(alpha.acceptedLine(fresh.agreements[0], fresh), "");
});

// ------------------------------------------------------------------ Create

test("Create: enabled only while lez.ready, else one of the four reasons", () => {
  const gate = (s) => plain(alpha.createGate(s));
  assert.deepEqual(gate(state()), { enabled: true, reason: "" });
  assert.deepEqual(gate(state({ lezFields: { setup: { phase: "running", step: "init" }, ready: false } })),
                   { enabled: false, reason: "LEZ is setting up" });
  const missing = { observer_set_id: HASH, registered: false, allowed: false, in_consumer: false, ledger: null };
  assert.deepEqual(gate(state({ mode: "stagenet", lezFields: { deployment: "stagenet", set: missing, ready: false } })),
                   { enabled: false, reason: "register the observer set on LEZ first" });
  assert.deepEqual(gate(state({ lezFields: { sequencer: "down", ready: false } })),
                   { enabled: false, reason: "the sequencer is stopped" });
  assert.deepEqual(gate(state({ lezFields: { sequencer: "unknown", ready: false } })),
                   { enabled: false, reason: "sequencer: unknown" });
  // Beyond the four: a failed setup, and a stopped stack with LEZ still ready.
  assert.equal(gate(state({ lezFields: { setup: { phase: "failed", step: "deploy" }, ready: false } })).enabled, false);
  assert.deepEqual(gate(state({ mode: "stagenet", phase: "stopped", lezFields: { deployment: "stagenet" } })),
                   { enabled: false, reason: "start the stack first" });
  // The consumer's cap, when below 10 XMR.
  const capped = state({ lezFields: { consumer: { configured: true, paused: false, min_threshold: 3,
                                                  max_amount_atomic: "500000000000" } } });
  assert.equal(alpha.createAmount("0.5", capped).ok, true);
  assert.match(alpha.createAmount("0.6", capped).error, /At most 0.5 XMR/);
  assert.equal(alpha.createAmount("10", state()).ok, true);
  assert.match(alpha.createAmount("11", state()).error, /At most 10 XMR/);
});

// --------------------------------------------------------------------- Pay

test("Pay: hidden after external, during uncertain, and outside the allowed stages", () => {
  const funder = { unlocked_xmr: "2.000000000000", ok_to_pay: true };
  const one = (mode, fields, lezFields) => state({ mode, funder,
    agreements: [agreement({ stage: "bootstrapped", package: null, txid: null, pay: { state: "none", txid: null }, ...fields },
                           lezFields)] });
  const visible = (s) => alpha.payVisible(s.agreements[0], s);
  const pay = (s) => alpha.canPay(s.agreements[0], s);
  for (const mode of ["dev", "stagenet"]) {
    assert.equal(visible(one(mode, {})), true, mode);
    assert.equal(pay(one(mode, {})), true, mode);
    assert.equal(visible(one(mode, { pay: { state: "failed", txid: null } })), true, `${mode}: payable again`);
    for (const ps of ["external", "uncertain", "intent", "sent", "whatever"]) {
      const s = one(mode, { pay: { state: ps, txid: null } });
      assert.equal(visible(s), false, `${mode} ${ps}`);
      assert.equal(pay(s), false, `${mode} ${ps}`);
    }
    for (const stage of ["created", "waiting_payment", "in_pool", "confirming", "attesting", "attested", "failed",
                         "closed"])
      assert.equal(visible(one(mode, { stage })), false, `${mode} ${stage}`);
    // Not before the agreement reads back from LEZ.
    for (const agrStage of ["not_submitted", "submitted", "included", "unknown", "error"])
      assert.equal(visible(one(mode, {}, { agreement: { stage: agrStage } })), false, `${mode} lez ${agrStage}`);
    assert.equal(visible(one(mode, {}, { agreement: { stage: "already_applied" } })), true);
    assert.equal(visible(one(mode, { lez: null })), false, `${mode}: no LEZ part`);
  }
  assert.equal(visible(state({ phase: "stopped", agreements: [agreement({ stage: "bootstrapped",
    pay: { state: "none" } })] })), false);
  // Payment uncertain: shown as such, no Pay.
  const uncertain = one("stagenet", { pay: { state: "uncertain", txid: "f".repeat(64) } });
  assert.equal(alpha.paymentUncertain(uncertain.agreements[0]), true);
  assert.equal(alpha.paymentUncertain(one("stagenet", {}).agreements[0]), false);
  // Pay from another wallet: stagenet only, again after a reveal, never while
  // the funder's payment is in flight or uncertain.
  const reveal = (s) => alpha.canReveal(s.agreements[0], s);
  assert.equal(reveal(one("stagenet", {})), true);
  assert.equal(reveal(one("stagenet", { pay: { state: "external" } })), true);
  assert.equal(reveal(one("stagenet", { stage: "waiting_payment", pay: { state: "external" } })), true);
  assert.equal(reveal(one("stagenet", { pay: { state: "uncertain" } })), false);
  assert.equal(reveal(one("stagenet", { pay: { state: "sent" } })), false);
  assert.equal(reveal(one("dev", {})), false);
  assert.equal(reveal(one("stagenet", {}, { agreement: { stage: "submitted" } })), false);
  // Stagenet funder that cannot cover it: Pay offered but disabled.
  const poor = state({ mode: "stagenet", funder: { unlocked_xmr: "0.000000000000", ok_to_pay: false },
    agreements: [agreement({ stage: "bootstrapped", pay: { state: "none" } })] });
  assert.equal(alpha.payVisible(poor.agreements[0], poor), true);
  assert.equal(alpha.canPay(poor.agreements[0], poor), false);
});

// ------------------------------------------------------------ ids and paths

test("ids are shortened abcd…wxyz; only hex and base58 ids", () => {
  assert.equal(alpha.shortId(ZONE), "0123…cdef");
  assert.equal(alpha.shortId(ACCOUNT), "7xKX…gAsU");
  assert.equal(alpha.shortId("c".repeat(64)), "cccc…cccc");
  assert.equal(alpha.shortId("abcdef"), "abcdef", "short ids stay whole");
  assert.equal(alpha.shortId("/Users/someone/alpha/run/lez/secrets/admin.key"), "");
  assert.equal(alpha.shortId("not an id"), "");
  assert.equal(alpha.shortId(null), "");
  const s = state({ agreements: [agreement({}, { publish: step("published") })] });
  assert.equal(stepOf(s, "publish").tx_short, "cccc…cccc");
  assert.equal(s.lez.zone_id, ZONE);
  assert.equal(s.lez.accounts.admin, ACCOUNT);
  // A path where an id belongs is dropped at parse time.
  const bad = state({ lezFields: { zone_id: "/Users/someone/x", programs: { attest: "~/keys", consumer: ACCOUNT } } });
  assert.equal(bad.lez.zone_id, "");
  assert.equal(bad.lez.programs.attest, "");
});

test("no path is ever formatted, wherever it comes in", () => {
  const PATHS = ["/Users/someone/logos/alpha/run/lez/secrets/admin.json", "/private/var/folders/xy/T/x",
                 "/tmp/xmr", "~/alpha/run", "$TMPDIR/xmr-e", "/opt/homebrew/bin/monerod",
                 "file:///Users/someone/a", "C:\\Users\\someone\\a", "/some/other/place"];
  const BANNED = /\/Users\/|\/private\/|\/tmp\/|~\/|\$TMPDIR|\/opt\/|C:\\|\/some\/other/;
  for (const p of PATHS) {
    assert.doesNotMatch(alpha.noPath(`failed: ${p} (exit 1)`), BANNED, p);
    assert.doesNotMatch(alpha.noPath(p), BANNED, p);
  }
  assert.equal(alpha.noPath("could not open /Users/someone/x.json: denied"), "could not open [path]: denied");
  // Ordinary words with slashes survive.
  assert.equal(alpha.noPath("3/5 observers; Mine 1 / Mine 10; and/or"), "3/5 observers; Mine 1 / Mine 10; and/or");
  // Every text field that comes from state, at once.
  const P = "/Users/someone/alpha/run/stagenet/secrets/observer-1.key";
  const raw = JSON.stringify({
    mode: "dev", fake: true,
    stack: { phase: "running", detail: `started from ${P}`, chain: null, funder: null,
             observers: [{ id: "observer-1", health: `rejected ${P}`, friendly: `see ${P}` }] },
    lez: lez({ setup: { phase: "failed", step: "deploy", code_name: P, detail: `log at ${P}` },
               zone_id: P, block_interval: P }),
    agreements: [agreement({ detail: `oops ${P}`, alerts: [{ level: "error", text: `see ${P}` }],
                             observers: [{ id: "observer-1", reply: `rejected ${P}`, friendly: P }] },
                           { publish: step("refused_locally", { shown_as: `refused: ${P}`, code_name: P, tx: P,
                                                                block: P, fee: P }),
                             consume: step("not_submitted", { shown_as: P }) })],
  });
  const s = alpha.parseState(raw);
  const a = s.agreements[0];
  const outputs = [
    s, alpha.lezStateBadge(s), alpha.createGate(s), alpha.lezSetupSteps(s), alpha.laneFor(a, s),
    alpha.lezStep(a, s, "agreement"), alpha.lezStep(a, s, "publish"), alpha.lezStep(a, s, "consume"),
    alpha.precheckedLine(a), alpha.acceptedLine(a, s), alpha.markLines(a), alpha.stageLabel(a.stage),
    alpha.friendlyReply(a.observers[0].reply, 1, 10), alpha.shortId(P), alpha.shortHex(alpha.noPath(P)),
  ];
  for (const o of outputs)
    assert.doesNotMatch(JSON.stringify(o), /\/Users\//, JSON.stringify(o));
  // No Monero address on a LEZ surface.
  const addr = "5" + "A".repeat(94);
  assert.doesNotMatch(alpha.lezText(`pay ${addr} now`), /AAAAAAAAAA/);
  const withAddr = state({ agreements: [agreement({}, { publish: step("published", { shown_as: `to ${addr}` }) })] });
  assert.doesNotMatch(stepOf(withAddr, "publish").text, /AAAAAAAAAA/);
  // Base58 account ids (44 characters) are not mistaken for addresses.
  assert.equal(alpha.lezText(`admin ${ACCOUNT}`), `admin ${ACCOUNT}`);
});

// --------------------------------------------------------- environment LEZ

test("environment: dev setup steps, Try again, Register on LEZ, Start dev over", () => {
  const running = state({ lezFields: { setup: { phase: "running", step: "deploy" }, ready: false } });
  assert.deepEqual(plain(alpha.lezSetupSteps(running).map((x) => x.status)),
                   ["done", "done", "busy", "pending", "pending", "pending", "pending", "pending"]);
  const failed = state({ lezFields: { setup: { phase: "failed", step: "register-set", code_name: "SetRegisteredElsewhere" },
                                      ready: false } });
  const steps = alpha.lezSetupSteps(failed);
  assert.equal(steps[3].status, "failed");
  assert.equal(steps[3].code_name, "SetRegisteredElsewhere");
  assert.equal(alpha.canRetrySetup(failed), true);
  assert.equal(alpha.canRetrySetup(state()), false);
  assert.ok(alpha.lezSetupSteps(state()).every((x) => x.status === "done"));
  const missing = { observer_set_id: HASH, registered: true, allowed: true, in_consumer: false, ledger: "already_listed" };
  const sn = state({ mode: "stagenet", lezFields: { deployment: "stagenet", set: missing, ready: false } });
  assert.equal(alpha.canRegister(sn), true);
  assert.equal(alpha.canRegister(state({ mode: "stagenet", lezFields: { deployment: "stagenet" } })), false);
  assert.equal(alpha.canRegister(state({ mode: "stagenet", lezFields: { deployment: "stagenet", set: missing,
                                                                         sequencer: "unknown", ready: false } })), false);
  assert.equal(alpha.canResetDev(state({ phase: "stopped" })), true);
  assert.equal(alpha.canResetDev(state()), false);
  assert.equal(alpha.canResetDev(state({ mode: "stagenet", phase: "stopped" })), false);
});

// ------------------------------------------------ review-app fixes (fix-app)

test("M2: closing keeps a failure red, and a clean close is never green on a stage it did not reach", () => {
  const closed = (fields, lezFields = {}) => state({ agreements: [agreement({ stage: "closed", ...fields }, lezFields)] });
  // Failed at Observers (every observer refused the payment), then closed.
  const obs = closed({ package: null, confirmations: 1, alerts: [{ level: "error", text: "Every observer refused the payment" }] });
  assert.deepEqual(laneOf(obs), { index: 2, busy: false, failed: true, busyLabel: "" });
  // AddressNotWithheld (a refusal on LEZ), then closed: red at Agreement.
  const anw = closed({ package: null, txid: "", confirmations: 0, pay: { state: "none" } },
                     { agreement: { stage: "refused_locally", code_name: "AddressNotWithheld", block: null } });
  assert.deepEqual(laneOf(anw), { index: 0, busy: false, failed: true, busyLabel: "" });
  // A package that failed this Mac's re-check, then closed: red at Package.
  const pkg = closed({ package: { ...PKG, verified: false } });
  assert.deepEqual(laneOf(pkg), { index: 3, busy: false, failed: true, busyLabel: "" });
  // Consume blocked, then closed: red at Consume.
  const blocked = closed({}, { publish: step("published"), consume: step("blocked", { code_name: "AgreementBlocked" }) });
  assert.deepEqual(laneOf(blocked), { index: 5, busy: false, failed: true, busyLabel: "" });
  // Clean closes: the last completed stage, never one beyond it.
  const early = closed({ package: null, txid: "", confirmations: 0, pay: { state: "none" } });
  assert.deepEqual(laneOf(early), { index: 0, busy: false, failed: false, busyLabel: "" });
  const done = closed({}, { publish: step("published"), consume: step("consumed") });
  assert.deepEqual(laneOf(done), { index: 6, busy: false, failed: false, busyLabel: "" });
});

test("M3: a consumer agreement read back but rejected by this app is not green", () => {
  const failed = state({ agreements: [agreement({ stage: "failed", package: null, txid: "", confirmations: 0,
    pay: { state: "none" }, alerts: [{ level: "error", text: "The agreement's LEZ record failed the pilot's check" }] })] });
  const agr = stepOf(failed, "agreement");
  assert.equal(agr.done, true);
  assert.equal(agr.tone, "neutral");
  assert.equal(agr.text, "read back from LEZ, but rejected by this app");
  // A failure after the payment (the observers refused it) leaves the LEZ record green.
  const later = state({ agreements: [agreement({ stage: "failed", package: null, confirmations: 1 })] });
  assert.equal(stepOf(later, "agreement").tone, "ok");
});

test("M4: under unknown no success is claimed; under down only what was last read", () => {
  const act = { action_reference: "b".repeat(64), beneficiary: ACCOUNT, statement_hash: HASH, completed_at_lez_height: "67" };
  const steps = [step("published"), step("consumed", { block: "67", depth: "1", act })];
  const unknown = withSteps(...steps, { sequencer: "unknown", ready: false });
  const a = unknown.agreements[0];
  assert.equal(alpha.acceptedLine(a, unknown), "Last read: the publish record at block 61; sequencer: unknown (not confirmed)");
  assert.doesNotMatch(alpha.acceptedLine(a, unknown), /^Accepted by LEZ/);
  const pu = plain(alpha.consumedPanel(a, unknown));
  assert.equal(pu.title, "Not confirmed: sequencer unknown");
  assert.equal(pu.text, "Last read: C's record at block 67; sequencer: unknown (not confirmed).");
  assert.equal(pu.confirmed, false);
  assert.doesNotMatch(pu.title + pu.text, /completed/);
  const down = withSteps(...steps, { sequencer: "down", ready: false });
  const pd = plain(alpha.consumedPanel(down.agreements[0], down));
  assert.equal(pd.title, "Workflow completed on LEZ, as last read");
  assert.match(pd.text, /^Last read at height 67: C's valueless 'workflow completed' record for this agreement in block 67; sequencer stopped\./);
  assert.equal(pd.confirmed, false);
  const ok = withSteps(...steps);
  assert.equal(plain(alpha.consumedPanel(ok.agreements[0], ok)).title, "Workflow completed on LEZ");
});

test("M5: a refusal that ended the request is not busy; the stage before stays current", () => {
  for (const [stage, code] of [["refused_locally", "SetNotAllowed"], ["refused_in_simulation", "PayerUnderfunded"],
                               ["reverted", null], ["error", null], ["refused_locally", "Paused"]]) {
    const s = withSteps(step(stage, { code_name: code, can_send: true }), step("not_submitted"));
    assert.equal(stepOf(s, "publish").tone, "warn", stage);
    assert.deepEqual(laneOf(s), { index: 3, busy: false, failed: false, busyLabel: "" }, `${stage} ${code}`);
    assert.equal(alpha.canPublish(s.agreements[0], s), true, `Publish offered again after ${stage}`);
  }
  const con = withSteps(step("published"), step("refused_in_simulation", { code_name: "PayerUnderfunded", can_send: true }));
  assert.deepEqual(laneOf(con), { index: 4, busy: false, failed: false, busyLabel: "" });
  // Still busy: a stage on its way, a running command, and sequencer: unknown.
  assert.equal(laneOf(withSteps(step("dropped"), step("not_submitted"))).busy, true);
  assert.equal(laneOf(withSteps(step("refused_locally", { can_send: true, running: true }), step("not_submitted"))).busy, true);
  assert.equal(laneOf(withSteps(step("unknown", { can_send: true }), step("not_submitted"))).busy, true);
});

test("M7: a failed or pending pause holds Consume app-wide; the failed one names its command", () => {
  const ready = agreement({ agreement_id: "b".repeat(64) }, { publish: step("published"),
                                                               consume: step("not_submitted", { can_send: true }) });
  const marked = (pause) => agreement({ agreement_id: "c".repeat(64),
                                        marks: { suspect_reorg: true, equivocation: false, pause } });
  for (const [pause, held] of [["none", false], ["requested", true], ["failed", true], ["applied", false]]) {
    const s = state({ agreements: [ready, marked(pause)] });
    assert.equal(alpha.canConsume(s.agreements[0], s), !held, `pause ${pause}`);
  }
  // R3-D5 (round 3, U02): the command is lez.admin's prefix, the
  // subcommand, lez.admin's args, then its own options; none without it.
  const admin = { prefix: "PATH=/usr/bin:/bin '/opt/app x/xmr-lez-admin'",
                  args: "--deployment stagenet --root '/data x/stagenet/lez' --app-id xmr-attestation-pilot-alpha" };
  const sn = state({ mode: "stagenet", lezFields: { deployment: "stagenet", admin }, agreements: [ready, marked("failed")] });
  assert.equal(alpha.pauseFailed(sn).length, 1);
  assert.equal(alpha.pauseCommand(alpha.pauseFailed(sn)[0], sn),
               "PATH=/usr/bin:/bin '/opt/app x/xmr-lez-admin' consumer-pause --deployment stagenet --root '/data x/stagenet/lez' "
               + '--app-id xmr-attestation-pilot-alpha --reason "SUSPECT_REORG cccccccccccccccc"');
  const noAdmin = state({ mode: "stagenet", lezFields: { deployment: "stagenet" }, agreements: [ready, marked("failed")] });
  assert.equal(alpha.pauseCommand(alpha.pauseFailed(noAdmin)[0], noAdmin), "", "no lez.admin: no command");
  const eq = state({ mode: "stagenet", lezFields: { deployment: "stagenet", admin },
                     agreements: [agreement({ marks: { suspect_reorg: false, equivocation: true, pause: "failed" } })] });
  assert.match(alpha.pauseCommand(eq.agreements[0], eq), /--reason "EQUIVOCATION a{16}"$/);
  const closedMark = { ...marked("failed"), stage: "closed" };
  const released = state({ agreements: [ready, closedMark] });
  assert.equal(alpha.canConsume(released.agreements[0], released), true, "closing the marked agreement releases the hold");
  const dev = state({ lezFields: { admin }, agreements: [marked("failed")] });
  assert.equal(alpha.pauseCommand(dev.agreements[0], dev), "", "dev: no command (Start dev over resets dev)");
});

test("L2 and L3: the view's guards and no funder address from state", () => {
  for (const lead of ["files,", "a;", "log>", "|", "x&", "<", "{"]) {
    assert.doesNotMatch(alpha.noPath(`${lead}/Users/alice/x`), /alice/, lead);
    assert.doesNotMatch(alpha.noPath(`${lead}/private/var/folders/x`), /folders/, lead);
  }
  assert.doesNotMatch(alpha.noPath("file:///private/var/x"), /private/);
  const addr = "4" + "A".repeat(94);
  assert.equal(alpha.lezText(`${addr}B`), "[address]", "an address glued to another base58 character");
  assert.equal(alpha.lezText(`to ${addr}.`), "to [address].");
  assert.equal(alpha.lezText(`admin ${ACCOUNT}`), `admin ${ACCOUNT}`);
  const s = state({ mode: "stagenet", funder: { unlocked_xmr: "1.000000000000", address: addr, ok_to_pay: true } });
  assert.equal(JSON.stringify(plain(s)).includes(addr), false, "the funder address reached the view's model");
});

test("L6: publication paused shows its badge and holds Publish", () => {
  const ready = withSteps(step("not_submitted", { can_send: true }), step("not_submitted"));
  assert.equal(alpha.appPausedBadge(ready).visible, false);
  const paused = withSteps(step("not_submitted", { can_send: true }), step("not_submitted"), { app_paused: true });
  assert.deepEqual(plain(alpha.appPausedBadge(paused)), { visible: true, text: "PUBLICATION PAUSED", tone: "bad" });
  assert.equal(alpha.canPublish(paused.agreements[0], paused), false);
});
