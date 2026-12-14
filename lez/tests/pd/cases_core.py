"""The runner's own cases (design 9.2): DEP-1 and DEP-5 (on the setup) and PLAN's phase D exit,
ATT-001, ATT-003, ATT-005, ATT-010, ATT-011, CON-001, CON-002, CON-003, CON-004."""
import math
import os
import re

from . import common as cm
from . import ref
from .chain import Call

SEGMENT_BYTES = 98_304   # lee/program_loader segment size used by segment_count (7.6)


def _fee(res):
    r = (res or {}).get("receipt") or {}
    return r.get("fee")


def _vp_account(ctx, pk):
    return cm.b58encode(cm.pda(ctx.P, cm.vp_seed(pk.st.app_id, pk.st.agreement_id)))


def _publish_ok(ctx, rec, pk, what="publish"):
    c = ctx.publish(pk, label=f"relayer publish ({what})")
    rec.check(f"{what}: relayer stage", "published", c.stage, rc=c.rc)
    return c


def _consume_ok(ctx, rec, pk, what="consume"):
    c = ctx.consume(pk, label=f"relayer consume ({what})")
    rec.check(f"{what}: relayer stage", "consumed", c.stage, rc=c.rc)
    return c


# ------------------------------------------------------------------ DEP-1, DEP-5

EXPECTED_IMAGES_RS = os.path.join(ref.ALPHA, "crates", "xmr-lez-admin", "src", "expected_images.rs")
PUBLISHED_IDS = ["7VDm7YRPvimbZgCzuFqCGf6RwPsTV3XY5W9DzT71oain", "6AtC7ekAeMXh9QgiBoUnsb69SVEnCy9DMhCy4nmJDbkh"]


def expected_image_ids(policy):
    """{attest, consumer: image id} from expected_images.rs (the only trusted source, P05), read as text."""
    text = open(EXPECTED_IMAGES_RS).read()
    out = {}
    for prog, name in (("attest", "XMR_ATTEST"), ("consumer", "XMR_CONSUMER")):
        const = f"{policy.upper().replace('-', '_')}_{name}"
        m = re.search(r"pub const " + const + r": ExpectedImage = ExpectedImage \{[^}]*?image_id: \"([0-9a-f]{64})\"", text, re.S)
        out[prog] = m.group(1) if m else None
    return out


def dep_1(ctx, rec):
    s = ctx.setup
    init, build, deploy = s["init"], s["build"], s["deploy"]
    rec.check("genesis supply to the admin (A12)", "30000000000000", init.get("genesis_supply", {}).get("balance"))
    rec.check("blocks produced after setup", True, ctx.height() > s["init_height"], heights=[s["init_height"], ctx.height()])
    rec.check("deployment.json programs_abi", "v2", ctx.dep.get("programs_abi"))
    bp = build.get("programs") or {}
    rec.check("install-programs: source prebuilt, ABI v2", ["prebuilt", "v2"], [bp.get("source"), bp.get("programs_abi")])
    policy = ctx.dep.get("policy") or init.get("policy")
    want_ids = expected_image_ids(policy)
    rec.note("expected_image_ids", {"policy": policy, **want_ids})
    headers = {"attest": init["accounts"]["attest_header"], "consumer": init["accounts"]["consumer_header"]}
    # B1 (v2): C is not compiled with P; CFG names P once, written by consumer-config after it read P's header.
    cfg = ctx.record(ctx.C, cm.cfg_seed(ctx.app_id)) or {}
    rec.check("CFG tag 0x27 (v2)", 0x27, cfg.get("tag"))
    rec.check("CFG.attest_program = P's header id (B1)", headers["attest"], cfg.get("attest_program"))
    for prog in ("attest", "consumer"):
        b, d = build["programs"][prog], deploy["programs"][prog]
        want = math.ceil(int(b["user_elf_bytes"]) / SEGMENT_BYTES)
        rec.check(f"{prog}: installed segment_count", want, b["segments"])
        rec.check(f"{prog}: deployed to exactly segment_count segment accounts", want, len(d["segments"]))
        rec.check(f"{prog}: header id as precomputed at init", headers[prog], d["header_account"])
        hdr = ctx.header(headers[prog])
        rec.note(f"{prog}_header_readback", hdr)
        rec.check(f"{prog}: header immutable (independent readback)", True, (hdr or {}).get("immutable"))
        rec.check(f"{prog}: installed image id = expected_images.rs ({policy})", want_ids[prog], b["image_id"])
        rec.check(f"{prog}: header image id = expected_images.rs ({policy})", want_ids[prog], (hdr or {}).get("image_id"))
        rec.check(f"{prog}: header first segment", d["segments"][0], (hdr or {}).get("program_first_segment"))
        rec.check(f"{prog}: tool's readback immutable", True, d.get("header", {}).get("immutable"))
    recs = (s.get("show_before_unpause") or {}).get("records") or {}
    shown = recs.get("headers") or {}
    rec.check("show: headers verified", True, shown.get("verified"), headers=shown)
    rec.check("show: expected image ids = expected_images.rs", want_ids, shown.get("expected_image_ids"))
    rec.check("show: CFG's P is this deployment's P", [headers["attest"], True],
              [(recs.get("cfg_attest_program") or {}).get("attest_program"), (recs.get("cfg_attest_program") or {}).get("is_this_deployments_p")])
    for prog, pid, sd in (("attest", ctx.P, cm.app_seed(ctx.app_id)), ("consumer", ctx.C, cm.cfg_seed(ctx.app_id))):
        dr = ctx.dry_run(Call(pid, cm.msg_read(), cm.seed_arg(sd), []), label=f"dry run root Read ({prog})")
        rec.note(f"{prog}_root_read", dr)
        rec.check(f"{prog}: root Read exits BadSender", 3, dr["code"], reason=dr["reason"])


def dep_5(ctx, rec):
    """The sweep at init. On the Nix LEZ (patch 0001) the published test accounts are absent: both read
    0 and nonce 0, nothing is imported or sent (A03). On LEZ as released: swept to a residue below a fee."""
    sweep = ctx.setup["init"].get("published_test_accounts_sweep") or {}
    rec.check("sweep complete", True, sweep.get("complete"))
    dep_sweep = ctx.dep.get("published_test_accounts_sweep") or {}
    residues = dep_sweep.get("residues") or {}
    rec.check("deployment.json holds both residues", sorted(PUBLISHED_IDS), sorted(residues))
    rec.check("sweep lists both accounts", sorted(PUBLISHED_IDS), sorted(a.get("account_id") for a in sweep.get("accounts", [])))
    for a in sweep.get("accounts", []):
        aid = a["account_id"]
        bal = ctx.balance(aid)
        nonce = ctx.nonce(aid)
        rec.check(f"{aid[:6]}: balance (RPC) = recorded residue", int(residues.get(aid, -1)), bal)
        if a.get("pre_genesis_funded") is False:
            rec.check(f"{aid[:6]}: unfunded (patch 0001): balance 0, nonce 0 before and now", [0, 0, 0, 0],
                      [int(a.get("balance_before", -1)), int(a.get("nonce_before", -1)), bal, nonce])
            rec.check(f"{aid[:6]}: nothing to sweep, no transfer", [True, []],
                      ["nothing to sweep" in (a.get("unable_to_pay") or ""), a.get("transfers")], detail=a.get("unable_to_pay"))
        else:
            fees = [int(t["fee"]["fee_base"]) for t in a.get("transfers", []) if t.get("fee")] or [int(a.get("fees") or 0)]
            rec.check(f"{aid[:6]}: balance below one transfer's fee", True, bal < min(fees), balance=bal, fee=min(fees))
            rec.check(f"{aid[:6]}: one-unit dry run refused for want of funds (admin's check)", True,
                      "Can not pay" in (a.get("unable_to_pay") or "") or "below" in (a.get("unable_to_pay") or ""),
                      detail=a.get("unable_to_pay"))
    rise = int(sweep.get("admin_balance_after", -1)) - int(sweep.get("admin_balance_before", 0))
    swept = sum(int(a.get("swept_to_admin") or 0) for a in sweep.get("accounts", []))
    rec.check("admin rise = swept sum (RS M2)", swept, rise)
    rec.check("temporary sweep wallet home gone", False, os.path.exists(os.path.join(ctx.secrets, "sweep-wallet")))
    rec.check("temporary sweep first-run file gone", False, os.path.exists(os.path.join(ctx.secrets, "sweep-wallet.first-run.txt")))


# ------------------------------------------------------------------ ATT

def att_001(ctx, rec):
    agr = ctx.agreement("att001")
    pk = ctx.package(agr, "att001")
    c = _publish_ok(ctx, rec, pk)
    tx = (c.json or {}).get("tx")
    rec.note("tx", tx)
    t = ctx.tx(tx) if tx else None
    rc = ctx.receipt(tx) if tx else None
    rec.note("receipt", rc)
    rec.note("dry_run", (c.json or {}).get("dry_run"))
    rec.note("tx_bytes", (t or {}).get("tx_bytes"))
    r = ctx.pkg_records(pk)
    rec.note("readback", r)
    vp, out = r["vp"] or {}, r["out"] or {}
    rec.check("receipt success", True, (rc or {}).get("success"))
    rec.check("VP tag", 0x11, vp.get("tag"))
    rec.check("VP protocol_version", 1, vp.get("protocol_version"))
    rec.check("VP app_id", pk.st.app_id, vp.get("app_id"))
    rec.check("VP agreement_id", pk.st.agreement_id.hex(), vp.get("agreement_id"))
    rec.check("VP statement_hash = reference hash", pk.sh.hex(), vp.get("statement_hash"))
    rec.check("VP observer_set_id", pk.st.observer_set_id.hex(), vp.get("observer_set_id"))
    rec.check("VP not_after", pk.st.not_after_lez_height, vp.get("not_after_lez_height"))
    rec.check("VP threshold", 3, vp.get("threshold"))
    rec.check("VP approval_count", 3, vp.get("approval_count"))
    rec.check("VP published_at = inclusion block", (t or {}).get("block"), vp.get("published_at_lez_height"))
    rec.check("OUT names this VP", _vp_account(ctx, pk), out.get("vp_account"))
    rec.check("OUT statement_hash", pk.sh.hex(), out.get("statement_hash"))


def att_003(ctx, rec):
    agr = ctx.agreement("att003", create=False)
    pk = ctx.package(agr, "att003", signers=(1, 2))
    extra = ref.sign(pk.sh, (1,), pk.label + "/second")       # a second valid record from observer-1
    apps = [pk.approvals[0], pk.approvals[1], extra[0]]
    rec.note("approval_ids", [a[0] for a in apps])
    rec.check("reference: DuplicateObserver", [None, "DuplicateObserver"], list(ref.check_approvals(pk.sh, apps)))
    dr = ctx.dry_run(ctx.publish_call(pk.sb, apps), label="dry run Publish (two records from observer-1)")
    rec.note("dry_run", dr)
    rec.check("simulated exit code", cm.EXIT["DuplicateObserver"], dr["code"], reason=dr["reason"])


def att_005(ctx, rec):
    agr = ctx.agreement("att005", create=False)
    pk = ctx.package(agr, "att005", signers=(1, 2, 3))
    off = ref.ref.statement_field_offsets(len(pk.st.app_id.encode()))["deposit_block_hash"] + 31
    sb2 = bytearray(pk.sb)
    sb2[off] ^= 0x01
    sb2 = bytes(sb2)
    rec.note("changed_byte_offset", off)
    rec.check("exactly one byte differs", 1, sum(a != b for a, b in zip(pk.sb, sb2)))
    ref.ref.decode_statement(sb2)   # still a valid statement
    rec.check("reference: BadSignature", [None, "BadSignature"], list(ref.check_approvals(ref.statement_hash(sb2), pk.approvals)))
    call = ctx.publish_call(sb2, pk.approvals)
    dr = ctx.dry_run(call, label="dry run Publish (changed statement byte)")
    rec.note("dry_run", dr)
    rec.check("simulated exit code", cm.EXIT["BadSignature"], dr["code"], reason=dr["reason"])
    res = ctx.send(call, label="send Publish on chain (changed statement byte)")
    rec.note("on_chain", res)
    rec.check("on chain: receipt success", False, (res.get("receipt") or {}).get("success"))
    r = ctx.pkg_records(pk)
    rec.note("readback", r)
    rec.check("on chain: no VP", None, r["vp"])
    rec.check("on chain: no OUT", None, r["out"])


def att_010(ctx, rec):
    h0 = ctx.height()
    agr = ctx.agreement("att010", create=False, not_after=h0 - 1)
    pk = ctx.package(agr, "att010", signers=(1, 2, 3))
    rec.note("not_after_lez_height", h0 - 1)
    c = ctx.publish(pk, label="relayer publish (expired)")
    rec.note("relayer", c.json)
    rec.check("relayer refuses locally Expired", ["refused_locally", cm.EXIT["Expired"]], [c.stage, c.code])
    call = ctx.publish_call(pk.sb, pk.approvals)
    dr = ctx.dry_run(call, label="dry run Publish (expired)")
    rec.note("dry_run", dr)
    rec.check("simulated exit code", cm.EXIT["Expired"], dr["code"], reason=dr["reason"])
    res = ctx.send(call, label="send Publish on chain (expired)")
    rec.note("on_chain", res)
    rec.check("on chain: receipt success", False, (res.get("receipt") or {}).get("success"))
    r = ctx.pkg_records(pk)
    rec.note("readback", r)
    rec.check("on chain: no VP", None, r["vp"])
    rec.check("on chain: no OUT", None, r["out"])


def att_011(ctx, rec):
    agr = ctx.agreement("att011", create=False)
    pk = ctx.package(agr, "att011")
    _publish_ok(ctx, rec, pk, "first publish")
    before = ctx.pkg_records(pk)
    relayer_id = ctx.relayer_id
    bal0 = ctx.balance(relayer_id)
    c = ctx.publish(pk, label="relayer publish (same package again)")
    rec.note("relayer_again", c.json)
    rec.check("relayer: already_published", "already_published", c.stage, rc=c.rc)
    rec.check("relayer: nothing sent (no tx)", None, (c.json or {}).get("tx"))
    rec.check("relayer balance unchanged", bal0, ctx.balance(relayer_id))
    sel = sorted(pk.approvals, key=lambda a: a[0].encode())[:3]
    call = ctx.publish_call(pk.sb, sel)
    dr = ctx.dry_run(call, label="dry run Publish (again)")
    rec.note("dry_run", dr)
    rec.check("simulated exit code", cm.EXIT["AlreadyPublished"], dr["code"], reason=dr["reason"])
    res = ctx.send(call, label="send Publish on chain (again)")
    rec.note("on_chain", res)
    rec.check("on chain: receipt success", False, (res.get("receipt") or {}).get("success"))
    after = ctx.pkg_records(pk)
    rec.check("VP unchanged", before["vp"], after["vp"])
    rec.check("OUT unchanged", before["out"], after["out"])
    fee = _fee(res) or {}
    rec.note("charge", {"gas_exec": fee.get("gas_exec"), "dry_run_metered_cycles": dr.get("metered_cycles"),
                        "first_publish_metered_cycles": None})


# ------------------------------------------------------------------ CON

def con_001(ctx, rec):
    agr = ctx.agreement("con001")
    agr_rec = ctx.record(ctx.C, cm.agr_seed(agr.app_id, agr.id))
    rec.check("AGR read back before publication", 0x22, (agr_rec or {}).get("tag"))
    pk = ctx.package(agr, "con001")
    _publish_ok(ctx, rec, pk)
    c = _consume_ok(ctx, rec, pk)
    tx = (c.json or {}).get("tx")
    t = ctx.tx(tx) if tx else None
    rc = ctx.receipt(tx) if tx else None
    rec.note("tx", tx)
    rec.note("receipt", rc)
    rec.note("dry_run", (c.json or {}).get("dry_run"))
    rec.note("tx_bytes", (t or {}).get("tx_bytes"))
    r = ctx.pkg_records(pk)
    rec.note("readback", r)
    used, act, agr_r, vp = r["used"] or {}, r["act"] or {}, r["agr"] or {}, r["vp"] or {}
    aref = cm.action_reference(agr.id).hex()
    rec.check("receipt success", True, (rc or {}).get("success"))
    rec.check("AGR created before publication", True,
              agr_r.get("created_at_lez_height", 1 << 64) < vp.get("published_at_lez_height", 0))
    rec.check("AGR action_reference = 2.3's hash", aref, agr_r.get("action_reference"))
    rec.check("USED tag", 0x24, used.get("tag"))
    rec.check("USED statement_hash", pk.sh.hex(), used.get("statement_hash"))
    rec.check("USED action_reference", aref, used.get("action_reference"))
    rec.check("USED consumed_at = inclusion block", (t or {}).get("block"), used.get("consumed_at_lez_height"))
    rec.check("ACT tag", 0x25, act.get("tag"))
    rec.check("ACT statement_hash", pk.sh.hex(), act.get("statement_hash"))
    rec.check("ACT agreement_id", agr.hex, act.get("agreement_id"))
    rec.check("ACT.beneficiary = AGR.beneficiary", agr_r.get("beneficiary"), act.get("beneficiary"))
    rec.check("ACT completed_at = USED consumed_at", used.get("consumed_at_lez_height"), act.get("completed_at_lez_height"))


def con_002(ctx, rec):
    agr = ctx.agreement("con002")
    pk = ctx.package(agr, "con002")
    _publish_ok(ctx, rec, pk)
    _consume_ok(ctx, rec, pk, "first consume")
    before = ctx.pkg_records(pk)
    c = ctx.consume(pk, label="relayer consume (again)")
    rec.note("relayer_again", c.json)
    rec.check("relayer: already_consumed", "already_consumed", c.stage, rc=c.rc)
    rec.check("relayer: nothing sent (no tx)", None, (c.json or {}).get("tx"))
    call = ctx.consume_call(pk.sb)
    dr = ctx.dry_run(call, label="dry run Consume (again)")
    rec.note("dry_run", dr)
    rec.check("simulated exit code", cm.EXIT["AlreadyConsumed"], dr["code"], reason=dr["reason"])
    res = ctx.send(call, label="send Consume on chain (again)")
    rec.note("on_chain", res)
    rec.check("on chain: receipt success", False, (res.get("receipt") or {}).get("success"))
    after = ctx.pkg_records(pk)
    for k in ("used", "act", "vp", "agr"):
        rec.check(f"{k.upper()} unchanged", before[k], after[k])


def _con_003_attempt(ctx, rec, payers, n):
    agr = ctx.agreement(f"con003-{n}")
    pk = ctx.package(agr, f"con003-{n}")
    c = ctx.publish(pk, label=f"relayer publish (con003 attempt {n})")
    if c.stage != "published":
        raise RuntimeError(f"publish for attempt {n}: {c.stage} {c.stdout[-300:]}")
    call = ctx.consume_call(pk.sb)
    res = ctx.send_parallel([(call, payers[0], f"send Consume payer 1 (attempt {n})"),
                             (call, payers[1], f"send Consume payer 2 (attempt {n})")])
    return pk, call, res


def con_003(ctx, rec):
    attempts = []
    chain = ctx
    payers = [ctx.new_payer("con003-payer-1"), ctx.new_payer("con003-payer-2")]
    hit = None
    for n in range(1, 6):
        pk, call, res = _con_003_attempt(chain, rec, payers, n)
        blocks = [r.get("block") for r in res]
        attempts.append({"chain": chain.name, "attempt": n, "blocks": blocks, "txs": [r.get("tx") for r in res]})
        if None not in blocks and blocks[0] == blocks[1]:
            hit = (pk, call, res)
            break
    if hit is None:
        rec.note("fallback", "2 s chain never put both consumes in one block; 15 s chain on the second port")
        chain = ctx.runner.second_chain(block_seconds=15)
        chain.case = ctx.case
        payers = [chain.new_payer("con003-payer-1"), chain.new_payer("con003-payer-2")]
        for n in range(1, 4):
            pk, call, res = _con_003_attempt(chain, rec, payers, 100 + n)
            blocks = [r.get("block") for r in res]
            attempts.append({"chain": chain.name, "attempt": 100 + n, "blocks": blocks, "txs": [r.get("tx") for r in res]})
            if None not in blocks and blocks[0] == blocks[1]:
                hit = (pk, call, res)
                break
        chain.case = None
    rec.note("attempts", attempts)
    rec.check("both consumes in one block", True, hit is not None)
    if hit is None:
        return
    pk, call, res = hit
    rec.note("chain", chain.name)
    rec.note("receipts", [{"tx": r["tx"], "block": r["block"], "receipt": r["receipt"]} for r in res])
    ok = [bool((r.get("receipt") or {}).get("success")) for r in res]
    rec.check("exactly one success", 1, sum(ok), successes=ok)
    chain.case = ctx.case
    dr = chain.dry_run(call, label="re-simulate the failed consume")
    chain.case = None
    rec.note("resimulated", dr)
    rec.check("failed one: re-simulated code AlreadyConsumed", cm.EXIT["AlreadyConsumed"], dr["code"], reason=dr["reason"])
    r = chain.pkg_records(pk)
    rec.note("readback", r)
    rec.check("one USED (consumption)", [0x24, pk.sh.hex()], [(r["used"] or {}).get("tag"), (r["used"] or {}).get("statement_hash")])
    rec.check("one ACT", [0x25, pk.sh.hex()], [(r["act"] or {}).get("tag"), (r["act"] or {}).get("statement_hash")])
    win = [res[i] for i in range(2) if ok[i]]
    if win:
        rec.check("USED consumed_at = the winner's block", win[0]["block"], (r["used"] or {}).get("consumed_at_lez_height"))


def con_004(ctx, rec):
    agr = ctx.agreement("con004")
    pk = ctx.package(agr, "con004")
    _publish_ok(ctx, rec, pk)
    call = ctx.consume_call(pk.sb)
    dr = ctx.dry_run(call, label="dry run Consume (measure)")
    rec.note("dry_run", dr)
    rec.check("consume simulates as applying", True, dr["applies"], reason=dr["reason"])
    m = dr.get("metered_cycles")
    if not m:
        rec.check("metered cycles measured", True, False)
        return
    gas = m - 1000
    rec.note("gas_limit", gas)
    res = ctx.send(call, label="send Consume on chain (gas limit = measured - 1000)", gas_limit=gas)
    rec.note("on_chain", res)
    rcpt = res.get("receipt") or {}
    rec.check("receipt success", False, rcpt.get("success"))
    rec.check("charged that gas_limit (gas_exec)", gas, int((rcpt.get("fee") or {}).get("gas_exec", -1)))
    r = ctx.pkg_records(pk)
    rec.note("readback", r)
    rec.check("no USED", None, r["used"])
    rec.check("no ACT", None, r["act"])
    c = ctx.consume(pk, label="relayer consume (after the out-of-gas attempt)")
    rec.check("afterwards the agreement still consumes", "consumed", c.stage, rc=c.rc)


CASES = [
    ("DEP-1", dep_1, False),
    ("DEP-5", dep_5, False),
    ("ATT-001", att_001, False),
    ("ATT-003", att_003, False),
    ("ATT-005", att_005, False),
    ("ATT-010", att_010, False),
    ("ATT-011", att_011, False),
    ("CON-001", con_001, False),
    ("CON-002", con_002, False),
    ("CON-003", con_003, False),
    ("CON-004", con_004, False),
]
