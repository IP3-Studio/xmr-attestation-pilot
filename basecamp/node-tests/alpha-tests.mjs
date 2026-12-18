import test from "node:test";
import assert from "node:assert/strict";
import { alpha, plain } from "./load-alpha.mjs";

// They live outside tests/ because `nix run .#ui-tests` runs every tests/*.mjs
// inside Basecamp.

const ID = "a".repeat(64);
function agreement(fields) {
  return {
    agreement_id: ID, amount_atomic: "500000000000", amount_xmr: "0.500000000000", created_at: 1796823000,
    stage: "waiting_payment", detail: "", txid: null, confirmations: 0, k: 10, observers: [], package: null,
    alerts: [], ...fields,
  };
}
function state(fields = {}, stack = {}) {
  return JSON.stringify({
    mode: "dev", alpha_dir_ok: true,
    stack: { phase: "running", detail: "", chain: { network: "regtest", height: "130" }, auto_mine: true,
             funder: null, observers: [], ...stack },
    agreements: [], ...fields,
  });
}

test("xmrToAtomic converts exactly, on the digits", () => {
  const cases = {
    "1": "1000000000000", "0.25": "250000000000", ".5": "500000000000", "1.": "1000000000000",
    "0.000000000001": "1", "10": "10000000000000", "9.999999999999": "9999999999999",
    "1.234567890123": "1234567890123", "  2.5  ": "2500000000000", "007.1": "7100000000000",
    // 0.1 + 0.2 style floating-point traps
    "0.3": "300000000000", "4.35": "4350000000000", "1.005": "1005000000000",
  };
  for (const [input, atomic] of Object.entries(cases)) {
    const r = alpha.xmrToAtomic(input);
    assert.equal(r.ok, true, input);
    assert.equal(r.atomic, atomic, input);
  }
});

test("xmrToAtomic refuses what is not an amount the observers accept", () => {
  assert.equal(alpha.xmrToAtomic("").empty, true);
  assert.equal(alpha.xmrToAtomic("  ").ok, false);
  for (const bad of ["0", "0.0", "-1", "+1", "1e3", "1,5", "1.2.3", "abc", ".", "0x10", "1 000"]) {
    const r = alpha.xmrToAtomic(bad);
    assert.equal(r.ok, false, bad);
    assert.equal(r.empty, false, bad);
    assert.ok(r.error.length > 0, bad);
  }
  assert.match(alpha.xmrToAtomic("0.0000000000001").error, /12 decimal places/);
  assert.match(alpha.xmrToAtomic("10.000000000001").error, /At most 10 XMR/);
  assert.match(alpha.xmrToAtomic("11").error, /At most 10 XMR/);
  assert.match(alpha.xmrToAtomic("99999999999999999999").error, /At most 10 XMR/);
  assert.equal(alpha.MAX_ATOMIC, "10000000000000");
});

test("atomicToXmr and shortXmr write amounts as the pilot does", () => {
  assert.equal(alpha.atomicToXmr("1"), "0.000000000001");
  assert.equal(alpha.atomicToXmr("1234567890123"), "1.234567890123");
  assert.equal(alpha.atomicToXmr("10000000000000"), "10.000000000000");
  assert.equal(alpha.shortXmr("0.500000000000"), "0.5");
  assert.equal(alpha.shortXmr("1.000000000000"), "1");
  assert.equal(alpha.shortXmr("1.234567890123"), "1.234567890123");
  assert.equal(alpha.compareDecimal("9", "10"), -1);
  assert.equal(alpha.compareDecimal("10", "10"), 0);
});

test("parseState keeps the contract's fields and survives anything else", () => {
  for (const junk of ["", "not json", "[]", "null", "42", "{\"stack\": 3}"]) {
    const s = alpha.parseState(junk);
    assert.equal(s.stack.observers.length, 0, junk);
    assert.equal(s.agreements.length, 0, junk);
  }
  assert.equal(alpha.parseState("").known, false);
  const s = alpha.parseState(state({
    mode: "stagenet",
    agreements: [
      agreement({ agreement_id: "1".repeat(64), created_at: 10 }),
      agreement({ agreement_id: "2".repeat(64), created_at: 20, stage: "bogus", confirmations: "3" }),
      { amount_atomic: "1" },
    ],
  }, {
    funder: { unlocked_xmr: "1.000000000000", address: "5abc", ok_to_pay: true },
    observers: [{ id: "observer-1", health: "ok", friendly: "ready", daemon_height: 130, cross_check: null,
                  open: 1, signed: 0, suspect: ["x", 3] }],
  }));
  assert.equal(s.known, true);
  assert.equal(s.mode, "stagenet");
  assert.equal(s.stack.funder.ok_to_pay, true);
  assert.deepEqual(plain(s.stack.observers[0]), {
    id: "observer-1", health: "ok", friendly: "ready", daemon_height: "130", cross_check: "", open: 1,
    signed: 0, suspect: ["x"], waiting_for: [], busy: null, as_of: "" });
  // Newest first; an agreement without an id is dropped; an unknown stage is
  // not trusted and a non-number count is 0.
  assert.deepEqual(plain(s.agreements.map((a) => a.agreement_id)), ["2".repeat(64), "1".repeat(64)]);
  assert.equal(s.agreements[0].stage, "created");
  assert.equal(s.agreements[0].confirmations, 0);
  assert.equal(alpha.parseState(state({ mode: "mainnet" })).mode, "");
});

test("the lane is busy while waiting, never failed, and never passes Package", () => {
  // Without state the lane is draft 1's: busyLabel (new in draft 3) aside.
  const lane = (fields) => {
    const { index, busy, failed } = plain(alpha.laneFor(alpha.parseState(state({ agreements: [agreement(fields)] }))
      .agreements[0]));
    return { index, busy, failed };
  };
  assert.deepEqual(lane({ stage: "created" }), { index: 0, busy: true, failed: false });
  assert.deepEqual(lane({ stage: "bootstrapped" }), { index: 1, busy: false, failed: false });
  for (const stage of ["waiting_payment", "in_pool"])
    assert.deepEqual(lane({ stage }), { index: 1, busy: true, failed: false }, stage);
  for (const stage of ["confirming", "attesting"])
    assert.deepEqual(lane({ stage, txid: "f".repeat(64), confirmations: 3 }), { index: 2, busy: true, failed: false });
  const pkg = { statement_hash: "e".repeat(64), approvals: 3, verified: true, observers: ["observer-1"] };
  assert.deepEqual(lane({ stage: "attested", package: pkg }), { index: 3, busy: false, failed: false });
  // A package this Mac's re-check did not pass is not shown as done.
  assert.deepEqual(lane({ stage: "attested", package: { ...pkg, verified: false } }),
                   { index: 3, busy: false, failed: true });
  assert.deepEqual(lane({ stage: "failed", txid: "f".repeat(64), confirmations: 1 }),
                   { index: 2, busy: false, failed: true });
  assert.deepEqual(lane({ stage: "failed" }), { index: 0, busy: false, failed: true });
  assert.deepEqual(lane({ stage: "closed", package: pkg }), { index: 3, busy: false, failed: false });
  for (const stage of ["created", "waiting_payment", "in_pool", "confirming", "attesting"]) {
    assert.equal(alpha.isWaiting(stage), true, stage);
    assert.equal(alpha.stageTone({ stage, package: null }), "busy", stage);
  }
  assert.equal(alpha.stageTone({ stage: "failed", package: null }), "bad");
  assert.equal(alpha.stageTone({ stage: "attested", package: pkg }), "ok");
});

test("observer replies read as the contract's plain words", () => {
  const f = (r) => alpha.friendlyReply(r, 3, 10);
  assert.equal(f("retryable TxNotFound"), "waiting for the payment to be mined");
  assert.equal(f("retryable TxInPool"), "waiting for the payment to be mined");
  assert.equal(f("retryable Shallow"), "3 of 10 confirmations");
  for (const r of ["DaemonUnreachable", "WalletUnavailable", "CrossCheckUnavailable", "DepositViewMismatch",
                   "DaemonDisagreement", "AmountDisagreement", "StaleTip"])
    assert.equal(f(`retryable ${r}`), "can't check right now (retrying)", r);
  // 0.2.1 (VR V6): the nodes read a different amount; retryable, amber.
  assert.equal(alpha.replyTone("retryable AmountDisagreement"), "wait");
  assert.equal(f("unreachable connection refused"), "can't check right now (retrying)");
  for (const r of ["NotPaidToAgreement", "WrongAmount", "AmbiguousOutputs", "Coinbase", "NonZeroUnlockTime",
                   "OutputIndexOutOfRange", "RestoreHeightAboveDeposit", "DoubleSpendSeen"])
    assert.equal(f(`rejected ${r}`), "this payment doesn't match the agreement", r);
  for (const r of ["WrongNetwork", "WrongChain", "UnsupportedHardFork"])
    assert.equal(f(`rejected ${r}`), "observer misconfigured", r);
  assert.equal(f("signed"), "signed");
  assert.equal(f(""), "no answer yet");
  // Waiting and retrying are amber, refusals red, conflicts an alarm.
  assert.equal(alpha.replyTone("retryable Shallow"), "wait");
  assert.equal(alpha.replyTone("retryable DaemonUnreachable"), "wait");
  assert.equal(alpha.replyTone(""), "wait");
  assert.equal(alpha.replyTone("signed"), "ok");
  assert.equal(alpha.replyTone("rejected WrongAmount"), "bad");
  for (const r of ["rejected Equivocation", "rejected CandidateLocked", "rejected SuspectReorg", "SUSPECT_REORG"])
    assert.equal(alpha.replyTone(r), "alarm", r);
  assert.equal(alpha.healthTone("ok"), "ok");
  assert.equal(alpha.healthTone("retryable DaemonUnreachable"), "wait");
  assert.equal(alpha.healthTone("rejected WrongNetwork"), "bad");
});

test("actions follow the mode, the stack and the stage", () => {
  // Draft 3: Pay needs `bootstrapped` and the agreement read back from LEZ.
  const lezOk = { agreement: { stage: "applied", block: "57", created_at_lez_height: "57" } };
  const payable = (fields = {}) => agreement({ stage: "bootstrapped", lez: lezOk, ...fields });
  const dev = alpha.parseState(state({ agreements: [payable()] }));
  const a = dev.agreements[0];
  assert.equal(alpha.canPay(a, dev), true);
  assert.equal(alpha.canReveal(a, dev), false, "dev mode never reveals an address");
  const stopped = alpha.parseState(state({ agreements: [payable()] }, { phase: "stopped" }));
  assert.equal(alpha.canPay(stopped.agreements[0], stopped), false);
  const sn = (funder) => alpha.parseState(state({ mode: "stagenet", agreements: [payable()] }, { funder }));
  const rich = sn({ unlocked_xmr: "2.000000000000", address: "5x", ok_to_pay: true });
  assert.equal(alpha.canPay(rich.agreements[0], rich), true);
  assert.equal(alpha.canReveal(rich.agreements[0], rich), true);
  const poor = sn({ unlocked_xmr: "0.000000000000", address: "5x", ok_to_pay: false });
  assert.equal(alpha.canPay(poor.agreements[0], poor), false);
  assert.equal(alpha.canReveal(poor.agreements[0], poor), true, "another wallet can still pay");
  const paid = alpha.parseState(state({ mode: "stagenet", agreements: [payable({ stage: "confirming" })] },
                                      { funder: { unlocked_xmr: "1", address: "5x", ok_to_pay: true } }));
  assert.equal(alpha.canPay(paid.agreements[0], paid), false);
  assert.equal(alpha.canReveal(paid.agreements[0], paid), false);
  assert.equal(alpha.canClose(paid.agreements[0], paid), true);
  const closed = alpha.parseState(state({ agreements: [agreement({ stage: "closed" })] }));
  assert.equal(alpha.canClose(closed.agreements[0], closed), false);
});

test("qrRuns draws runs of dark modules and refuses a malformed matrix", () => {
  const size = 21;
  const rows = Array.from({ length: size }, (_, r) => (r === 0 ? "111" + "0".repeat(15) + "101" : "0".repeat(size)));
  const q = alpha.qrRuns({ size, rows });
  assert.equal(q.size, 21);
  assert.deepEqual(plain(q.runs), [{ r: 0, c: 0, n: 3 }, { r: 0, c: 18, n: 1 }, { r: 0, c: 20, n: 1 }]);
  assert.equal(alpha.qrRuns(null), null);
  assert.equal(alpha.qrRuns({ size, rows: rows.slice(1) }), null);
  assert.equal(alpha.qrRuns({ size, rows: [...rows.slice(1), "2".repeat(size)] }), null);
  assert.equal(alpha.qrRuns({ size: 5, rows: rows.slice(0, 5) }), null);
});

test("parsePayment keeps only a complete reveal_payment reply", () => {
  const qr = { size: 21, rows: Array.from({ length: 21 }, () => "0".repeat(21)) };
  const ok = alpha.parsePayment(JSON.stringify({ address: "5abc", amount_xmr: "0.5", amount_atomic: "500000000000",
                                                 uri: "monero:5abc?tx_amount=0.5", qr }));
  assert.equal(ok.ok, true);
  assert.equal(ok.address, "5abc");
  assert.equal(ok.qr.size, 21);
  assert.equal(alpha.parsePayment(JSON.stringify({ error: "Dev mode never shows an address." })).error,
               "Dev mode never shows an address.");
  assert.equal(alpha.parsePayment("garbage").ok, false);
  assert.equal(alpha.parsePayment(JSON.stringify({ address: "5abc", amount_xmr: "0.5", uri: "http://x" })).ok, false);
  assert.equal(alpha.shortHex("0123456789abcdef0123456789"), "01234567…456789");
});
