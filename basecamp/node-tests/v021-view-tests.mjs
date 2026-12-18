import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { alpha, plain } from "./load-alpha.mjs";

// The 0.2.1 view (design draft 2, task U2): several certificate questions,
// one card per node with its own confirmation (1.7, 1.9); waiting observers in
// a neutral tone (1.6, 1.7); busy observers with "since" and "as of" (3.6);
// the observers' summary and the coordinator and funder line (1.7, D2); each
// sequencer line (5.3, D18); the older-chain card with Start dev over (5.2,
// D17). Every text the design gives is checked word for word.

const HASH = "e".repeat(64);
const ACCOUNT = "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU";
const FP_OLD = "1490714500eb04ffc91fd7b7e6844f85c2771583868cddfbafebca469522d65b";
const FP_NEW = "0123456789abcdef".repeat(4);
const read = (rel) => readFileSync(new URL(rel, import.meta.url), "utf8");
const HOSTS = {
  "monerodevs-1": "node.monerodevs.org:38089", "monerodevs-2": "node2.monerodevs.org:38089",
  "monerodevs-3": "node3.monerodevs.org:38089", boldsuck: "xmr-lux.boldsuck.org:38081",
  kernal: "stagenet.xmr.kernal.eu:38089",
};
const TAIL = "This may be a routine renewal of the node's certificate, or an attack: someone between this computer and "
  + "the node showing their own certificate. Trust the new one only if you are sure of the network you are on.";

function lez(fields = {}) {
  return {
    deployment: "stagenet", sequencer: "ok", started_here: true, height: "", block_interval: "",
    zone_id: HASH, programs: { attest: ACCOUNT, consumer: ACCOUNT }, accounts: { admin: ACCOUNT, relayer: ACCOUNT },
    setup: { phase: "done", step: null, code_name: null, detail: "" },
    set: { observer_set_id: HASH, registered: true, allowed: true, in_consumer: true, ledger: null },
    app_paused: false, consumer: { configured: true, paused: false, min_threshold: 3, max_amount_atomic: "1" },
    ready: true, ...fields,
  };
}
function observer(i, fields = {}) {
  return { id: `observer-${i}`, health: "ok", friendly: "ok", daemon_height: "100", cross_check: null, open: 0, signed: 0,
           suspect: [], ...fields };
}
function state(top = {}, lezFields = {}, stackFields = {}) {
  return alpha.parseState(JSON.stringify({
    mode: "stagenet", fake: false, alpha_dir_ok: true, port_base: 18700,
    stack: { phase: "running", detail: "", chain: null, auto_mine: false, funder: null,
             observers: [1, 2, 3, 4, 5].map((i) => observer(i)), ...stackFields },
    lez: lez(lezFields), agreements: [], ...top,
  }));
}
function pin(node, fields = {}) {
  return { mode: "stagenet", node, host: HOSTS[node], expected: FP_OLD, got: FP_NEW, ...fields };
}
// The observers that wait for `nodes`, as the pilot reports them.
function waitingObservers(nodes) {
  return [1, 2, 3, 4, 5].map((i) => {
    const [main, cross] = alpha.NODE_ASSIGN[i - 1];
    const w = nodes.filter((n) => n === main || n === cross);
    return w.length > 0
      ? observer(i, { health: "waiting", friendly: `waiting: the certificate of ${w[0]} changed`, waiting_for: w })
      : observer(i);
  });
}
// "18:58" in this computer's local time, as the view shows it.
function hhmm(unix) {
  const d = new Date(unix * 1000);
  return String(d.getHours()).padStart(2, "0") + ":" + String(d.getMinutes()).padStart(2, "0");
}

// ------------------------------------------------------------- the layout

test("the view's NODES order, ASSIGN, threshold and fallback orders are layout.rs's", () => {
  const layout = read("../../crates/xmr-pilot/src/layout.rs");
  const nodes = layout.match(/pub const NODES: \[Node; 5\] = \[([\s\S]*?)\];/);
  assert.ok(nodes, "layout.rs NODES");
  assert.deepEqual([...nodes[1].matchAll(/\("([a-z0-9-]+)",/g)].map((m) => m[1]), plain(alpha.NODE_ORDER));
  const assign = layout.match(/pub const ASSIGN: \[\(&str, &str\); OBSERVERS\] = \[([\s\S]*?)\];/);
  assert.ok(assign, "layout.rs ASSIGN");
  assert.deepEqual([...assign[1].matchAll(/\("([a-z0-9-]+)", "([a-z0-9-]+)"\)/g)].map((m) => [m[1], m[2]]),
                   plain(alpha.NODE_ASSIGN));
  assert.equal(Number(layout.match(/pub const THRESHOLD: u8 = (\d+);/)[1]), alpha.THRESHOLD);
  // design 1.3 D2: COORD_ORDER and FUNDER_ORDER (P1a), once layout.rs has them.
  for (const [name, mine] of [["COORD_ORDER", alpha.COORD_ORDER], ["FUNDER_ORDER", alpha.FUNDER_ORDER]]) {
    const m = layout.match(new RegExp(`pub const ${name}: \\[&str; 5\\] = \\[([\\s\\S]*?)\\];`));
    if (m)
      assert.deepEqual([...m[1].matchAll(/"([a-z0-9-]+)"/g)].map((x) => x[1]), plain(mine), name);
  }
  assert.deepEqual(plain(alpha.COORD_ORDER), ["kernal", "boldsuck", "monerodevs-1", "monerodevs-3", "monerodevs-2"]);
  assert.deepEqual(plain(alpha.FUNDER_ORDER), ["monerodevs-3", "boldsuck", "monerodevs-1", "kernal", "monerodevs-2"]);
  // PLAN's examples: monerodevs-2 waiting holds observers 2 and 5; boldsuck 1, 3 and 4.
  assert.deepEqual(plain(alpha.nodeObservers("monerodevs-2")), [2, 5]);
  assert.deepEqual(plain(alpha.nodeObservers("boldsuck")), [1, 3, 4]);
  assert.deepEqual(plain(alpha.runnableObservers(["monerodevs-2"])), [1, 3, 4]);
  assert.deepEqual(plain(alpha.runnableObservers(["boldsuck"])), [2, 5]);
});

// ------------------------------------------------------------- parsing

test("state: observers' waiting_for, busy and as_of; nodes; sequencer_reason; older_version; a question's reason", () => {
  const s = state({ nodes: { coordinator: "boldsuck", funder: null, waiting: ["kernal", "Bad Name", "kernal", 3] } },
                  { sequencer: "down", sequencer_reason: "older_version", setup: { phase: "older_version" } }, {
    observers: [
      observer(1, { waiting_for: ["kernal", "/Users/x", "kernal"], busy: null, as_of: null }),
      observer(2, { busy: { what: "attest", since: "1734375484" }, as_of: 1734375420 }),
      observer(3, { busy: { what: "mining", since: "1" } }),
      observer(4, { busy: "attest", as_of: "x" }),
    ] });
  assert.deepEqual(plain(s.nodes), { coordinator: "boldsuck", funder: "", waiting: ["kernal"] });
  const o = plain(s.stack.observers);
  assert.deepEqual([o[0].waiting_for, o[0].busy, o[0].as_of], [["kernal"], null, ""]);
  assert.deepEqual([o[1].busy, o[1].as_of], [{ what: "attest", since: "1734375484" }, "1734375420"]);
  assert.equal(o[2].busy, null, "an unknown busy kind");
  assert.deepEqual([o[3].busy, o[3].as_of], [null, ""]);
  assert.equal(s.lez.sequencer_reason, "older_version");
  assert.equal(s.lez.setup.phase, "older_version");
  for (const r of ["never_started", "older_version", "binaries_changed", "port_held", "not_ours", "other_chain", "unreadable"])
    assert.equal(state({}, { sequencer: "unknown", sequencer_reason: r }).lez.sequencer_reason, r);
  for (const bad of ["bogus", null, 3, "/Users/x"])
    assert.equal(state({}, { sequencer_reason: bad }).lez.sequencer_reason, "", String(bad));
  assert.equal(state().nodes, null);
  assert.equal(alpha.emptyState().nodes, null);
  // As stack.nodes (the fake, F1) too; the stack's wins over a top-level one.
  assert.deepEqual(plain(state({}, {}, { nodes: { coordinator: "kernal", funder: "monerodevs-3", waiting: [] } }).nodes),
                   { coordinator: "kernal", funder: "monerodevs-3", waiting: [] });
  assert.equal(state({ nodes: { coordinator: "boldsuck" } }, {}, { nodes: { coordinator: "kernal" } }).nodes.coordinator, "kernal");
  // A CA node's question carries why its certificate failed the check.
  const reasons = state({ node_pins: [pin("kernal", { reason: "not_valid_for_name" }), pin("boldsuck", { reason: "TLS error" }),
                                      pin("monerodevs-1", { reason: null })] }).node_pins.map((p) => p.reason);
  assert.deepEqual(plain(reasons), ["not_valid_for_name", "other", ""]);
});

// ------------------------------------------------------- the questions (1.9)

test("design 1.9: the question with the stack running, word for word", () => {
  const s = state({ node_pins: [pin("monerodevs-2")] }, {}, { observers: waitingObservers(["monerodevs-2"]) });
  const [q] = alpha.nodePinQuestions(s);
  assert.equal(alpha.nodePinText(q, s),
    "The stagenet node monerodevs-2 (node2.monerodevs.org:38089) showed a certificate that is not the one pinned for it. "
    + "Nothing was pinned, and the observers that use this node (observer-2 and observer-5) wait. The stack runs with the "
    + "other three, which is enough to attest. " + TAIL);
  // monerodevs-3 holds one observer: four run.
  const s3 = state({ node_pins: [pin("monerodevs-3")] }, {}, { observers: waitingObservers(["monerodevs-3"]) });
  assert.equal(alpha.nodePinText(alpha.nodePinQuestions(s3)[0], s3),
    "The stagenet node monerodevs-3 (node3.monerodevs.org:38089) showed a certificate that is not the one pinned for it. "
    + "Nothing was pinned, and the observer that uses this node (observer-3) waits. The stack runs with the other four, "
    + "which is enough to attest. " + TAIL);
});

test("design 1.9: the question with the stack stopped (fewer than three could run), word for word", () => {
  const s = state({ node_pins: [pin("boldsuck")] }, {}, {
    phase: "error", detail: "Only 2 of 5 observers can run: the certificate of boldsuck changed (observers 1, 3 and 4 use it). Answer the question below, then start again.",
    observers: [] });
  assert.equal(alpha.nodePinText(alpha.nodePinQuestions(s)[0], s),
    "The stagenet node boldsuck (xmr-lux.boldsuck.org:38081) showed a certificate that is not the one pinned for it. "
    + "Nothing was pinned, and the observers that use this node (observer-1, observer-3 and observer-4) wait. Fewer than "
    + "three observers could run, so the stack did not start. " + TAIL);
  // Two nodes that leave fewer than three: each question says the stack did not start.
  const two = state({ node_pins: [pin("monerodevs-3"), pin("monerodevs-1")] }, {}, { phase: "error", observers: [] });
  for (const q of alpha.nodePinQuestions(two))
    assert.match(alpha.nodePinText(q, two), /Fewer than three observers could run, so the stack did not start\./, q.node);
});

test("design 1.9: kernal and boldsuck, refused by their certificate authority: the reason in the first sentence", () => {
  const s = state({ node_pins: [pin("kernal", { reason: "not_valid_for_name" })] }, {}, { observers: waitingObservers(["kernal"]) });
  assert.equal(alpha.nodePinText(alpha.nodePinQuestions(s)[0], s),
    "The stagenet node kernal (stagenet.xmr.kernal.eu:38089) showed a certificate that its certificate authority does "
    + "not vouch for (reason: not valid for stagenet.xmr.kernal.eu). Nothing was pinned, and the observers that use this "
    + "node (observer-2 and observer-5) wait. The stack runs with the other three, which is enough to attest. " + TAIL);
  const first = (reason) => {
    const st = state({ node_pins: [pin("kernal", { reason })] }, {}, { observers: waitingObservers(["kernal"]) });
    return alpha.nodePinText(alpha.nodePinQuestions(st)[0], st).split(". Nothing")[0];
  };
  assert.equal(first("expired"), "The stagenet node kernal (stagenet.xmr.kernal.eu:38089) showed a certificate that its certificate authority does not vouch for (reason: expired)");
  assert.equal(first("unknown_issuer"), "The stagenet node kernal (stagenet.xmr.kernal.eu:38089) showed a certificate that its certificate authority does not vouch for (reason: unknown issuer)");
  assert.equal(first("handshake failed"), "The stagenet node kernal (stagenet.xmr.kernal.eu:38089) showed a certificate that its certificate authority does not vouch for");
  // Without a reason (a pilot or backend that sends none) it is the pin sentence.
  assert.equal(first(undefined), "The stagenet node kernal (stagenet.xmr.kernal.eu:38089) showed a certificate that is not the one pinned for it");
});

test("design 1.7: two questions, two cards, each with its own confirmation key", () => {
  const s = state({ node_pins: [pin("kernal"), pin("monerodevs-2", { got: "ab".repeat(32) })] }, {},
                  { observers: waitingObservers(["monerodevs-2", "kernal"]) });
  const qs = alpha.nodePinQuestions(s);
  assert.deepEqual(plain(qs).map((q) => q.node), ["monerodevs-2", "kernal"]);
  for (const q of qs)
    assert.match(alpha.nodePinText(q, s), /The stack runs with the other three, which is enough to attest\./, q.node);
  assert.deepEqual(plain(qs.map(alpha.nodePinKey)), ["monerodevs-2:" + "ab".repeat(32), "kernal:" + FP_NEW]);
  // A confirmation open on each; kernal then shows another certificate: only
  // kernal's mark goes. An answered node's question goes: its mark goes.
  const marks = { "monerodevs-2": "monerodevs-2:" + "ab".repeat(32), kernal: "kernal:" + FP_NEW };
  assert.deepEqual(plain(alpha.keepNodePinMarks(marks, qs)), marks);
  const renewed = alpha.nodePinQuestions(state({ node_pins: [pin("kernal", { got: "cd".repeat(32) }), pin("monerodevs-2", { got: "ab".repeat(32) })] }));
  assert.deepEqual(plain(alpha.keepNodePinMarks(marks, renewed)), { "monerodevs-2": marks["monerodevs-2"] });
  const answered = alpha.nodePinQuestions(state({ node_pins: [pin("kernal")] }));
  assert.deepEqual(plain(alpha.keepNodePinMarks(marks, answered)), { kernal: marks.kernal });
  assert.deepEqual(plain(alpha.keepNodePinMarks(null, qs)), {});
  // Main.qml keeps the marks per node and prunes them on every change.
  const main = read("../src/qml/Main.qml");
  assert.match(main, /property var nodePinConfirming: \(\{\}\)/);
  assert.match(main, /property var nodePinSent: \(\{\}\)/);
  assert.match(main, /onNodePinsChanged: \{\s*root\.nodePinConfirming = Alpha\.keepNodePinMarks\(root\.nodePinConfirming, root\.nodePins\)\s*root\.nodePinSent = Alpha\.keepNodePinMarks\(root\.nodePinSent, root\.nodePins\)/);
  assert.match(main, /readonly property bool confirming: pin !== null && root\.nodePinConfirming\[node\] === key/);
  assert.match(main, /model: root\.nodePins\.length/);
});

test("design 1.9: the confirmation, word for word; the line after the answer", () => {
  assert.equal(alpha.nodePinConfirmText(alpha.nodePinQuestions(state({ node_pins: [pin("monerodevs-2")] }))[0]),
    "Trust the new certificate of monerodevs-2 (node2.monerodevs.org:38089)? The app records it, and the observers that "
    + "use this node start with it now (or at the next start). If it is an attacker's, whoever holds it can see and "
    + "change what the observers that use this node read from it. Nothing is trusted until you confirm.");
  assert.equal(alpha.nodePinSentText(state()), "Sent. Waiting for the pilot to record it; the observers that wait for it then start.");
  assert.equal(alpha.nodePinSentText(state({}, {}, { phase: "error" })), "Sent. Waiting for the pilot to record it; then start the stack again.");
});

// ------------------------------------------------- waiting and busy observers

test("design 1.6-1.7: a waiting observer is neutral, never an error, with the pilot's words", () => {
  const s = state({ node_pins: [pin("monerodevs-2")] }, {}, { observers: waitingObservers(["monerodevs-2"]) });
  const o = s.stack.observers;
  assert.equal(alpha.observerTone(o[1]), "waiting");
  assert.equal(alpha.observerWords(o[1], 0), "waiting: the certificate of monerodevs-2 changed");
  assert.equal(alpha.observerTone(o[0]), "ok");
  // Without the pilot's words: from waiting_for.
  const bare = state({}, {}, { observers: [observer(2, { health: "waiting", friendly: "", waiting_for: ["monerodevs-2", "kernal"] })] });
  assert.equal(alpha.observerWords(bare.stack.observers[0], 0), "waiting: the certificates of monerodevs-2 and kernal changed");
  assert.equal(alpha.observerTone(bare.stack.observers[0]), "waiting");
  // The row: WAITING in the neutral colour; a refusal is still REFUSING.
  const row = read("../src/qml/ObserverRow.qml");
  assert.match(row, /readonly property string tone: Alpha\.observerTone\(o\)/);
  assert.match(row, /row\.tone === "waiting" \? qsTr\("WAITING"\)/);
  assert.match(row, /row\.tone === "waiting" \? Theme\.palette\.textSecondary/);
  assert.match(row, /text: Alpha\.observerWords\(row\.o, row\.now\)/);
  assert.equal(alpha.observerTone(alpha.parseState(JSON.stringify({ stack: { observers: [observer(1, { health: "rejected WrongNetwork" })] } })).stack.observers[0]), "bad");
});

test("design 1.7: Observers: 3 of 5 running · 2 waiting for an answer about monerodevs-2's certificate", () => {
  const s = state({ node_pins: [pin("monerodevs-2")] }, {}, { observers: waitingObservers(["monerodevs-2"]) });
  assert.equal(alpha.observerSummary(s), "Observers: 3 of 5 running · 2 waiting for an answer about monerodevs-2's certificate");
  const two = state({}, {}, { observers: waitingObservers(["monerodevs-2", "kernal"]).map((o) => ({ ...o, waiting_for: ["monerodevs-2", "kernal"].filter((n) => o.waiting_for && o.waiting_for.includes(n)) })) });
  assert.equal(alpha.observerSummary(two), "Observers: 3 of 5 running · 2 waiting for an answer about monerodevs-2's and kernal's certificates");
  assert.equal(alpha.observerSummary(state()), "Observers: 5 of 5 running", "after the accept");
  assert.equal(alpha.observerSummary(state({}, {}, { phase: "stopped" })), "", "only while the stack runs");
  const env = read("../src/qml/EnvironmentCard.qml");
  assert.match(env, /objectName: "xmrAlpha\.observerSummary"[\s\S]{0,160}text: Alpha\.observerSummary\(card\.st\)/);
});

test("design 3.6: busy words with since, and (as of …) when the health is an old cache; never 'not answering'", () => {
  const since = 1734375484; // 2024-12-16T18:58:04Z
  const busy = (what, asOf) => alpha.parseState(JSON.stringify({ stack: { observers: [
    observer(4, { health: `busy ${what} ${since}`, friendly: "", busy: { what, since: String(since) }, as_of: asOf }),
  ] } })).stack.observers[0];
  const at = hhmm(since);
  assert.equal(alpha.observerWords(busy("attest", since), since + 30), `busy checking the payment (since ${at})`);
  assert.equal(alpha.observerWords(busy("candidate", since), since + 30), `busy checking the payment (since ${at})`);
  assert.equal(alpha.observerWords(busy("bootstrap", since), since + 30), `busy setting up an agreement (since ${at})`);
  assert.equal(alpha.observerWords(busy("close", since), since + 30), `busy closing an agreement (since ${at})`);
  assert.equal(alpha.observerWords(busy("prescan", since), since + 30), `busy pre-scanning a payment's wallet (since ${at})`);
  // The cache is older than 2 minutes: "(as of 18:57)".
  const asOf = since - 64;
  assert.equal(alpha.observerWords(busy("attest", asOf), since + 60),
               `busy checking the payment (since ${at}) (as of ${hhmm(asOf)})`);
  assert.equal(alpha.observerWords(busy("attest", asOf), asOf + 120), `busy checking the payment (since ${at})`, "two minutes is not older");
  assert.equal(alpha.observerWords(busy("attest", asOf), 0), `busy checking the payment (since ${at})`, "no clock");
  assert.equal(alpha.observerTone(busy("attest", since)), "busy");
  assert.ok(!alpha.observerWords(busy("attest", asOf), since + 900).includes("not answering"));
  // An old cache when not busy says it too.
  const idle = alpha.parseState(JSON.stringify({ stack: { observers: [observer(1, { as_of: since })] } })).stack.observers[0];
  assert.equal(alpha.observerWords(idle, since + 600), `ok (as of ${at})`);
  // "starting" before the first health (D13): words, no time.
  const starting = alpha.parseState(JSON.stringify({ stack: { observers: [observer(1, { health: "starting", friendly: "starting", as_of: null })] } })).stack.observers[0];
  assert.equal(alpha.observerWords(starting, since), "starting");
  // The row shows BUSY in the info colour, the card's clock feeds "(as of …)".
  const row = read("../src/qml/ObserverRow.qml");
  assert.match(row, /row\.tone === "busy" \? qsTr\("BUSY"\)/);
  assert.match(row, /row\.tone === "busy" \? Theme\.palette\.info/);
  const env = read("../src/qml/EnvironmentCard.qml");
  assert.match(env, /now: card\.now/);
  assert.match(env, /onTriggered: card\.now = Date\.now\(\) \/ 1000/);
});

test("design 1.3 D2: the coordinator and funder line", () => {
  const nodes = (coordinator, funder, waiting) => state({ nodes: { coordinator, funder, waiting } });
  assert.equal(alpha.nodesLine(nodes("boldsuck", "monerodevs-3", ["kernal"])),
               "Coordinator on boldsuck (kernal is waiting) · funder on monerodevs-3");
  assert.equal(alpha.nodesLine(nodes("kernal", "monerodevs-3", [])), "Coordinator on kernal · funder on monerodevs-3");
  // The nodes passed over, in the preference order.
  assert.equal(alpha.nodesLine(nodes("monerodevs-1", "monerodevs-1", ["boldsuck", "kernal", "monerodevs-3"])),
               "Coordinator on monerodevs-1 (kernal and boldsuck are waiting) · funder on monerodevs-1 (monerodevs-3 and boldsuck are waiting)");
  assert.equal(alpha.nodesLine(nodes("kernal", null, [])), "Coordinator on kernal · funder unavailable (no node can take it)");
  assert.equal(alpha.nodesLine(state()), "", "no nodes from the pilot");
  assert.equal(alpha.nodesLine(state({ mode: "dev", nodes: { coordinator: "kernal", funder: "monerodevs-3", waiting: [] } })), "", "dev");
  const env = read("../src/qml/EnvironmentCard.qml");
  assert.match(env, /objectName: "xmrAlpha\.nodesLine"[\s\S]{0,160}text: Alpha\.nodesLine\(card\.st\)/);
});

// ------------------------------------------------------------- the sequencer

test("design 5.3 D18: each sequencer line, word for word", () => {
  const line = (sequencer, sequencer_reason, extra = {}) => alpha.sequencerLine(state({}, { sequencer, sequencer_reason, ...extra }).lez);
  assert.deepEqual(plain(line("down", "never_started")), { text: "Sequencer: not started yet", tone: "neutral" });
  assert.deepEqual(plain(line("down", "older_version")),
                   { text: "Sequencer: not started: this chain was made by an earlier version of the app", tone: "warn" });
  assert.deepEqual(plain(line("down", "binaries_changed")),
                   { text: "Sequencer: not started: its programs are not the ones this chain was set up with", tone: "warn" });
  assert.deepEqual(plain(line("unknown", "port_held")),
                   { text: "Sequencer: failed its identity check: another program holds its port", tone: "bad" });
  assert.deepEqual(plain(line("unknown", "not_ours")),
                   { text: "Sequencer: failed its identity check: the process is not this app's sequencer", tone: "bad" });
  assert.deepEqual(plain(line("unknown", "other_chain")),
                   { text: "Sequencer: failed its identity check: it serves a different chain", tone: "bad" });
  assert.deepEqual(plain(line("unknown", "unreadable")),
                   { text: "Sequencer: failed its identity check: it could not be checked", tone: "bad" });
  // "failed its identity check" only for the four identity reasons.
  for (const r of ["never_started", "older_version", "binaries_changed"])
    assert.ok(!line("down", r).text.includes("identity check"), r);
  // ok wins over a stale reason; height and interval follow.
  assert.deepEqual(plain(line("ok", "never_started", { height: "70", block_interval: "15s" })),
                   { text: "Sequencer: ok · height 70 · a block every 15s", tone: "ok" });
  // A pilot that gives no reason: stopped, or unknown (no identity-check claim).
  assert.equal(line("down", null).text, "Sequencer: stopped");
  assert.deepEqual(plain(line("unknown", null)), { text: "Sequencer: unknown", tone: "bad" });
  assert.equal(alpha.sequencerLine(null).text, "");
  const env = read("../src/qml/EnvironmentCard.qml");
  assert.match(env, /readonly property var line: Alpha\.sequencerLine\(card\.hasLez \? card\.lez : null\)/);
  assert.ok(!env.includes("unknown (failed its identity check)"), "the 0.2.0 catch-all is gone");
});

// ------------------------------------------------------------- the older chain

test("design 5.2 D17: the older-chain card offers Start dev over in dev; stagenet has no button", () => {
  const dev = state({ mode: "dev" }, { deployment: "dev", sequencer: "down", sequencer_reason: "older_version",
                                       setup: { phase: "older_version" }, ready: false }, { phase: "running" });
  assert.deepEqual(plain(alpha.olderChain(dev)), { visible: true, offerReset: true,
    text: "This Dev chain was made by an earlier version of the app. Press Start dev over to make a new one (Dev holds test data only)." });
  const stagenet = state({}, { sequencer: "down", sequencer_reason: "older_version", setup: { phase: "older_version" }, ready: false });
  assert.deepEqual(plain(alpha.olderChain(stagenet)), { visible: true, offerReset: false,
    text: "This stagenet chain was made by an earlier version of the app. The app does not delete stagenet chains, which "
        + "hold keys and may hold coins; see the README, 'A stagenet chain from an earlier version'." });
  assert.equal(alpha.olderChain(state()).visible, false);
  assert.equal(alpha.olderChain(state({}, { sequencer: "down", sequencer_reason: "binaries_changed" })).visible, false);
  // The Monero side runs; Start dev over works once the stack is stopped.
  assert.equal(alpha.canResetDev(dev), false);
  const stopped = state({ mode: "dev" }, { deployment: "dev", sequencer: "down", setup: { phase: "older_version" } }, { phase: "stopped" });
  assert.equal(alpha.olderChain(stopped).offerReset, true);
  assert.equal(alpha.canResetDev(stopped), true);
  // No setup steps to run on it.
  assert.deepEqual(plain(alpha.lezSetupSteps(dev)).map((x) => x.status), Array(8).fill("pending"));
  const env = read("../src/qml/EnvironmentCard.qml");
  assert.match(env, /objectName: "xmrAlpha\.lez\.olderChain"\n\s+Layout\.fillWidth: true\n\s+visible: card\.olderChain\.visible[\s\S]{0,300}message: card\.olderChain\.text/);
  assert.match(env, /visible: card\.olderChain\.visible && card\.olderChain\.offerReset && card\.dev/);
  // Its button opens the same confirmation as Start dev over, enabled as it is.
  assert.match(env, /objectName: "xmrAlpha\.lez\.olderChain\.resetDev"\n\s+text: qsTr\("Start dev over"\)[\s\S]{0,200}enabled: card\.canResetDev\n\s+onClicked: card\.confirmingReset = true/);
  assert.match(env, /visible: card\.dev && !card\.confirmingReset && !card\.olderChain\.offerReset/);
  assert.match(env, /model: card\.olderChain\.visible \? 0 : card\.setupSteps\.length/);
});

// ------------------------------------------------------------- the fake, live

// The fake pilot (F1's 0.2.1 knobs), its lines through the view's parsers.
// node_pins are put together as the backend does (one per mode and node; an
// ok accept drops that node's, design 1.7). Pipes only; no port is bound.
function fake(t, env) {
  const root = mkdtempSync(join(process.env.TMPDIR || tmpdir(), "xmr-u2-node-"));
  const data = join(root, "data");
  const plugin = join(root, "plugin");
  mkdirSync(data);
  mkdirSync(plugin);
  const path = new URL("../fake-pilot/xmr-pilot-fake", import.meta.url).pathname;
  const child = spawn("/usr/bin/python3", ["-I", path, "serve", "--data", data, "--resources", plugin, "--port-base", "19060"], {
    env: { PATH: "/usr/bin:/bin", HOME: root, TMPDIR: root, XMR_FAKE_TICK: "0.05", ...env },
    stdio: ["pipe", "pipe", "inherit"],
  });
  const lines = [];
  let wake = null;
  createInterface({ input: child.stdout }).on("line", (l) => { lines.push(JSON.parse(l)); if (wake) wake(); });
  let pins = [];
  let seen = 0;
  const view = (st) => alpha.parseState(JSON.stringify({ ...st, node_pins: pins }));
  // The newest line at or after `from` that passes `pred` (with the view's state).
  const until = async (pred, what, from = 0) => {
    const end = Date.now() + 15000;
    for (;;) {
      for (; seen < lines.length; ++seen) {
        const l = lines[seen];
        if (l.event === "node_pin_mismatch")
          pins = pins.filter((p) => !(p.mode === l.mode && p.node === l.node))
                     .concat([{ mode: l.mode, node: l.node, host: l.host, expected: l.expected, got: l.got, reason: l.reason }]);
      }
      for (let i = lines.length - 1; i >= from; --i) {
        const l = lines[i];
        const s = l.event === "state" ? view(l.state) : null;
        if (pred(l, s)) return { line: l, state: s, at: i };
      }
      if (Date.now() > end) throw new Error("fake pilot: no " + what);
      await new Promise((r) => { wake = r; setTimeout(r, 100); });
    }
  };
  let n = 0;
  const ask = async (cmd, fields = {}) => {
    const id = "u2-" + ++n;
    child.stdin.write(JSON.stringify({ id, cmd, ...fields }) + "\n");
    const reply = (await until((l) => l.id === id, cmd + " reply")).line;
    if (cmd === "accept_node_pin" && reply.ok !== false)
      pins = pins.filter((p) => p.node !== fields.node);
    return reply;
  };
  t.after(async () => {
    child.stdin.end();
    await new Promise((r) => { child.on("exit", r); setTimeout(r, 3000); });
    if (child.exitCode === null) child.kill("SIGKILL");
    rmSync(root, { recursive: true, force: true });
  });
  return { until, ask, lines, pins: () => pins };
}

test("the fake, live: two questions, waiting and busy rows, the coordinator line; trusting each while it runs", { timeout: 60000 }, async (t) => {
  const f = fake(t, { XMR_FAKE_MODE: "stagenet", XMR_FAKE_NODE_PIN: "monerodevs-2,kernal", XMR_FAKE_OBSERVER_BUSY: "4:attest:300" });
  await f.until((l) => l.event === "hello", "hello");
  await f.ask("start");
  const up = await f.until((l, s) => s && s.stack.phase === "running" && s.stack.observers.length === 5, "running with waiting observers");
  const s = up.state;
  const qs = alpha.nodePinQuestions(s);
  assert.deepEqual(plain(qs).map((q) => q.node), ["monerodevs-2", "kernal"]);
  for (const q of qs) {
    assert.match(alpha.nodePinText(q, s), / \(observer-2 and observer-5\) wait\. The stack runs with the other three, which is enough to attest\. /, q.node);
    assert.notEqual(alpha.nodePinKey(q), "");
  }
  const o = s.stack.observers;
  assert.deepEqual([1, 3, 4].map((i) => alpha.observerTone(o[i])), ["waiting", "busy", "waiting"]);
  for (const i of [0, 2])
    assert.ok(!["waiting", "busy", "bad"].includes(alpha.observerTone(o[i])), `observer-${i + 1}`);
  assert.match(alpha.observerWords(o[1], 0), /^waiting: the certificates? of /);
  const since = Number(o[3].busy.since);
  assert.equal(o[3].busy.what, "attest");
  assert.equal(alpha.observerWords(o[3], since + 30), `busy checking the payment (since ${hhmm(since)})`);
  assert.equal(alpha.observerWords(o[3], since + 600), `busy checking the payment (since ${hhmm(since)}) (as of ${hhmm(Number(o[3].as_of))})`);
  assert.equal(alpha.observerSummary(s), "Observers: 3 of 5 running · 2 waiting for an answer about monerodevs-2's and kernal's certificates");
  assert.equal(alpha.nodesLine(s), "Coordinator on boldsuck (kernal is waiting) · funder on monerodevs-3");
  // Trust monerodevs-2 while it runs: kernal's question stays, 2 and 5 still wait for kernal.
  const [m2, kernal] = qs;
  assert.notEqual((await f.ask("accept_node_pin", { node: m2.node, fingerprint: m2.got })).ok, false);
  assert.deepEqual(f.pins().map((p) => p.node), ["kernal"]);
  const KERNAL_ONLY = "Observers: 3 of 5 running · 2 waiting for an answer about kernal's certificate";
  const one = await f.until((l, st) => st && st.stack.phase === "running" && alpha.nodePinQuestions(st).length === 1
                                     && alpha.observerSummary(st) === KERNAL_ONLY, "kernal still asked", up.at);
  assert.match(alpha.nodePinText(alpha.nodePinQuestions(one.state)[0], one.state), /^The stagenet node kernal /);
  // Then kernal: every observer runs.
  assert.notEqual((await f.ask("accept_node_pin", { node: kernal.node, fingerprint: kernal.got })).ok, false);
  const all = await f.until((l, st) => st && st.stack.phase === "running" && alpha.observerSummary(st) === "Observers: 5 of 5 running", "5 of 5", one.at);
  assert.deepEqual(plain(alpha.nodePinQuestions(all.state)), []);
  // D4: the coordinator and funder nodes stay as chosen at the start.
  assert.equal(alpha.nodesLine(all.state), "Coordinator on boldsuck · funder on monerodevs-3");
});

test("the fake, live: boldsuck alone stops the start; the question's stopped form", { timeout: 30000 }, async (t) => {
  const f = fake(t, { XMR_FAKE_MODE: "stagenet", XMR_FAKE_NODE_PIN: "boldsuck" });
  await f.until((l) => l.event === "hello", "hello");
  await f.ask("start");
  const failed = await f.until((l, s) => s && s.stack.phase === "error" && alpha.nodePinQuestions(s).length === 1, "the failed start");
  assert.match(alpha.nodePinText(alpha.nodePinQuestions(failed.state)[0], failed.state),
               / \(observer-1, observer-3 and observer-4\) wait\. Fewer than three observers could run, so the stack did not start\. /);
  assert.equal(alpha.observerSummary(failed.state), "");
});

test("the fake, live: a Dev chain from an earlier version, then Start dev over; a sequencer reason", { timeout: 60000 }, async (t) => {
  const f = fake(t, { XMR_FAKE_MODE: "dev", XMR_FAKE_LEZ_OLD_CHAIN: "1" });
  await f.until((l) => l.event === "hello", "hello");
  await f.ask("start");
  const up = await f.until((l, s) => s && s.stack.phase === "running" && s.lez && s.lez.setup.phase === "older_version", "older chain");
  const card = alpha.olderChain(up.state);
  assert.equal(card.visible, true);
  assert.equal(card.offerReset, true);
  assert.equal(card.text, "This Dev chain was made by an earlier version of the app. Press Start dev over to make a new one (Dev holds test data only).");
  assert.equal(alpha.sequencerLine(up.state.lez).text.split(" · ")[0], "Sequencer: not started: this chain was made by an earlier version of the app");
  assert.equal(alpha.canResetDev(up.state), false, "Start dev over waits for Stop");
  await f.ask("stop");
  const stopped = await f.until((l, s) => s && s.stack.phase === "stopped", "stopped", up.at);
  assert.equal(alpha.canResetDev(stopped.state), true);
  assert.notEqual((await f.ask("reset_dev")).ok, false);
  await f.ask("start");
  const fresh = await f.until((l, s) => s && s.stack.phase === "running" && s.lez && s.lez.ready, "a fresh dev chain", stopped.at);
  assert.equal(alpha.olderChain(fresh.state).visible, false);
  assert.deepEqual(plain(alpha.sequencerLine(fresh.state.lez)).tone, "ok");
});

test("the fake, live: each identity reason gives its sequencer line", { timeout: 30000 }, async (t) => {
  const f = fake(t, { XMR_FAKE_MODE: "dev", XMR_FAKE_SEQUENCER_REASON: "port_held" });
  await f.until((l) => l.event === "hello", "hello");
  await f.ask("start");
  const st = await f.until((l, s) => s && s.lez && s.lez.sequencer_reason === "port_held", "port_held");
  assert.deepEqual(plain(alpha.sequencerLine(st.state.lez)).text.split(" · ")[0],
                   "Sequencer: failed its identity check: another program holds its port");
});
