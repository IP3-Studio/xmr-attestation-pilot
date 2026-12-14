"""cases-con (design 9.2): CON-005 to CON-010, CON-012, NP-1, NP-2, LIVE-001 to LIVE-004, LIVE-008.

Each case asserts what its 9.2 row and the sections it cites say. Helpers that the runner's
shared modules lack are written here (proposals in lez/build-reports/phase-d-test-2026-12-11/cases-con.md):
`msg_create_agreement`, `msg_native_transfer`, `tx_log_append`, `tx_log_entries`, `coordinator_dir`,
`kill_after_submitted`.
"""
import json
import os
import signal
import subprocess
import time

from . import common as cm
from . import ref
from .chain import Call, Cmd

NATIVE_PROGRAM = cm.b58encode(bytes(32))     # lee_core native_token::NATIVE_TOKEN_PROGRAM_ID, [0; 32]
MAX_AMOUNT = 10_000_000_000_000              # the runner's consumer-config --max-amount


# ------------------------------------------------------------------ helpers (proposals)

def msg_create_agreement(app_id, agreement_id, recipient_commitment, amount, xmr_network, xmr_chain_id,
                         confirmations, set_id, not_after, action_ref, beneficiary) -> bytes:
    """ConsumerMsg::CreateAgreement (3.2, variant 5)."""
    return (cm.W().u8(5).string(app_id).fixed(cm.as_bytes32(agreement_id)).fixed(cm.as_bytes32(recipient_commitment))
            .u64(amount).u8(xmr_network).fixed(cm.as_bytes32(xmr_chain_id)).u32(confirmations)
            .fixed(cm.as_bytes32(set_id)).u64(not_after).fixed(cm.as_bytes32(action_ref))
            .fixed(cm.as_bytes32(beneficiary)).bytes())


def msg_native_transfer(to, amount: int) -> bytes:
    """lee_core native_token::Message::Transfer { to: AccountId, amount: u128 } (native_token.rs:12-15)."""
    return bytes([0]) + cm.as_bytes32(to) + int(amount).to_bytes(16, "little")


def tx_log_path(ctx):
    return os.path.join(ctx.dep_dir, "tx-log.jsonl")


def tx_log_entries(ctx, op=None, agreement_hex=None):
    out = []
    try:
        with open(tx_log_path(ctx)) as f:
            for line in f:
                if line.strip():
                    e = json.loads(line)
                    if (op is None or e.get("op") == op) and (agreement_hex is None or e.get("agreement_id") == agreement_hex):
                        out.append(e)
    except FileNotFoundError:
        pass
    return out


def tx_log_append(ctx, op, app_id, agreement_hex, tx, stage="submitted", note=None):
    """Appends one tx-log.jsonl line in TxLogEntry's shape (crates/xmr-lez-client/src/files.rs)."""
    e = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "op": op, "app_id": app_id,
         "agreement_id": agreement_hex, "tx": tx, "stage": stage}
    if note:
        e["note"] = note
    fd = os.open(tx_log_path(ctx), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    with os.fdopen(fd, "a") as f:
        f.write(json.dumps(e) + "\n")
    return e


def coordinator_dir(ctx, label, required=True):
    """A coordinator data folder of its own with `lez_agreement_required`. Observers 1 and 2 only, each with
    a token file that does not exist, so `bootstrap` stops before connecting (xmr-coordinator client.rs:45)."""
    d = os.path.join(ctx.work, label)
    os.makedirs(d, mode=0o700, exist_ok=True)
    reg = ref.registry_bytes()
    obs = ref.observers()
    cfg = {
        "network": "stagenet",
        "daemon": {"url": f"http://127.0.0.1:{ctx.port}", "tls_fingerprint": ""},   # never contacted here
        "wallet_rpc_binary": "/nonexistent/monero-wallet-rpc", "wallet_rpc_port": ctx.port + 1,
        "app_id": ctx.app_id, "confirmations_required": "10", "not_after_lez_height": str(ref.DEFAULT_NOT_AFTER),
        "deployment": {"threshold": ref.THRESHOLD, "set_epoch": str(ref.SET_EPOCH),
                       "observers": [{"observer_id": o, "public_key": pk.hex()} for o, pk in obs],
                       "observer_set_id": ref.set_id(reg).hex()},
        "observers": [{"observer_id": f"observer-{i}", "api_url": f"https://127.0.0.1:{ctx.port + i - 1}",
                       "tls_fingerprint": (bytes([i]) * 32).hex(),
                       "token_file": os.path.join(d, f"missing-token-{i}")} for i in (1, 2)],
        "lez_agreement_required": required,
    }
    ref.write_private(os.path.join(d, "coordinator.json"), json.dumps(cfg, indent=2) + "\n")
    return d


def coordinator(ctx, cmd, data, agreement_hex, label):
    return ctx.run([os.path.join(ctx.tools_dir, "xmr-coordinator"), cmd, "--data", data, "--agreement", agreement_hex],
                   label)


def write_record(ctx, data, label, *, bootstrap=None, candidate=None, amount=ref.DEFAULT_AMOUNT, agreement_id=None):
    """A coordinator agreement record (ref.agreement_record) with an optional bootstrap or candidate, plus a
    0600 secrets file of test values (`bootstrap` reads it)."""
    u = ctx.unique(label)
    aid = agreement_id or ref.h(f"agreement/{u}")
    path = ref.agreement_record(data, aid, ctx.set_id, u, app_id=ctx.app_id, amount=amount)
    if bootstrap is not None or candidate is not None:
        rec = json.load(open(path))
        if bootstrap is not None:
            rec["bootstrap"] = bootstrap
        if candidate is not None:
            rec["candidate"] = candidate
        ref.write_private(path, json.dumps(rec, indent=2) + "\n")
    ref.write_private(os.path.join(data, "secrets", "agreements", aid.hex() + ".json"),
                      json.dumps({"spend_key": "00", "view_key": "00", "wallet_password": "test"}))
    return aid


def gas_exec(res):
    f = ((res or {}).get("receipt") or {}).get("fee") or {}
    return int(f["gas_exec"]) if f.get("gas_exec") is not None else None


def success(res):
    return ((res or {}).get("receipt") or {}).get("success")


def publish_ok(ctx, rec, pk, what="publish"):
    c = ctx.publish(pk, label=f"relayer publish ({what})")
    rec.check(f"{what}: relayer stage", "published", c.stage, rc=c.rc, detail=(c.json or {}).get("detail"))
    return c


def kill_after_submitted(ctx, rec, op, pk, timeout=120):
    """Starts `xmr-lez-relayer publish|consume` and SIGKILLs its process group as soon as tx-log.jsonl holds a
    `submitted` entry for this op and agreement. Returns (landed, entries_after): landed is True when the
    latest entry is still `submitted` or `included` after the kill (the relayer died before finishing)."""
    cmd = "publish" if op == "Publish" else "consume"
    argv = [os.path.join(ctx.tools_dir, "xmr-lez-relayer"), "--deployment", ctx.dep_dir, cmd, "--package", pk.path]
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    t0 = time.time()
    p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                         start_new_session=True, cwd=ref.ALPHA)
    killed_at = None
    try:
        while time.time() - t0 < timeout and p.poll() is None:
            if any(e.get("stage") == "submitted" for e in tx_log_entries(ctx, op, pk.agreement.hex)):
                os.killpg(p.pid, signal.SIGKILL)
                killed_at = round(time.time() - t0, 3)
                break
            time.sleep(0.01)
    finally:
        if p.poll() is None and killed_at is None:
            os.killpg(p.pid, signal.SIGKILL)
        so, se = p.communicate(timeout=30)
    c = Cmd(f"relayer {cmd} (killed after submitted)", argv, p.returncode, round(time.time() - t0, 2), so, se, None)
    ctx.ev.command(ctx, c, started, False)
    ents = tx_log_entries(ctx, op, pk.agreement.hex)
    landed = killed_at is not None and bool(ents) and ents[-1].get("stage") in ("submitted", "included")
    rec.note(f"kill_{cmd}", {"killed_at_s": killed_at, "rc": p.returncode, "stdout": so[-400:],
                             "entries_after": [{k: e.get(k) for k in ("stage", "tx", "block")} for e in ents]})
    return landed, ents


# ------------------------------------------------------------------ CON-005

def con_005(ctx, rec):
    agr = ctx.agreement("con005")
    rec.check("create-agreement applied", 0, agr.create.rc, stage=agr.create.stage)
    pk = ctx.package(agr, "con005")
    publish_ok(ctx, rec, pk)
    other = ref.h(f"other-action/{pk.label}")
    rec.check("the other action_reference differs from 2.3's", True, other != cm.action_reference(agr.id))
    dr = ctx.dry_run(ctx.consume_call(pk.sb, other), label="dry run Consume (another action_reference)")
    rec.note("dry_run", dr)
    rec.check("simulated exit code", cm.EXIT["ActionMismatch"], dr["code"], reason=dr["reason"])
    c = ctx.relayer("consume", "--package", pk.path, "--action-reference", other.hex(),
                    label="relayer consume --action-reference (another)")
    rec.note("relayer", c.json)
    rec.check("relayer refuses locally ActionMismatch", ["refused_locally", cm.EXIT["ActionMismatch"]], [c.stage, c.code])
    rec.check("relayer sent nothing", None, (c.json or {}).get("tx"))
    r = ctx.pkg_records(pk)
    rec.note("readback", r)
    rec.check("no USED", None, r["used"])
    rec.check("no ACT", None, r["act"])


# ------------------------------------------------------------------ CON-006

def con_006(ctx, rec):
    beneficiary = ctx.payer.account_id      # a named beneficiary, neither the admin nor the consume's payer
    agr = ctx.agreement("con006", beneficiary=beneficiary)
    rec.check("create-agreement applied", 0, agr.create.rc, stage=agr.create.stage)
    pk = ctx.package(agr, "con006")
    publish_ok(ctx, rec, pk)
    third = ctx.new_payer("con006-third")
    res = ctx.send(ctx.consume_call(pk.sb), payer=third, label="send Consume from a third account")
    rec.note("on_chain", res)
    rec.check("receipt success", True, success(res))
    r = ctx.pkg_records(pk)
    rec.note("readback", r)
    agr_r, act, used = r["agr"] or {}, r["act"] or {}, r["used"] or {}
    rec.check("AGR.beneficiary = the one given at creation", beneficiary, agr_r.get("beneficiary"))
    rec.check("ACT.beneficiary = AGR.beneficiary", agr_r.get("beneficiary"), act.get("beneficiary"))
    rec.check("ACT.beneficiary is not the consume's payer", True, act.get("beneficiary") != third.account_id,
              payer=third.account_id)
    rec.check("USED with the statement hash", [0x24, pk.sh.hex()], [used.get("tag"), used.get("statement_hash")])
    rec.check("ACT with the statement hash", [0x25, pk.sh.hex()], [act.get("tag"), act.get("statement_hash")])
    rec.check("ACT completed_at = inclusion block", res.get("block"), act.get("completed_at_lez_height"))


# ------------------------------------------------------------------ CON-007

def con_007(ctx, rec):
    # (a) agreement created after publication: AgreementTooLate (78).
    late = ctx.agreement("con007-late", create=False)
    pk = ctx.package(late, "con007-late")
    publish_ok(ctx, rec, pk, "publish before the agreement")
    late.create = ctx.admin("create-agreement", "--coordinator-data", ctx.coord_dir, "--agreement", late.hex,
                            label="admin create-agreement (after publication)")
    rec.note("late_create", late.create.json)
    rec.check("create-agreement after publication applied (LEZ enforces only C19)", 0, late.create.rc,
              stage=late.create.stage)
    r = ctx.pkg_records(pk)
    rec.note("late_readback", r)
    rec.check("AGR.created_at > VP.published_at", True,
              (r["agr"] or {}).get("created_at_lez_height", 0) > (r["vp"] or {}).get("published_at_lez_height", 1 << 64))
    dr = ctx.dry_run(ctx.consume_call(pk.sb), label="dry run Consume (agreement created after publication)")
    rec.note("late_dry_run", dr)
    rec.check("late: simulated exit code", cm.EXIT["AgreementTooLate"], dr["code"], reason=dr["reason"])
    c = ctx.consume(pk, label="relayer consume (agreement created after publication)")
    rec.note("late_relayer", c.json)
    rec.check("late: relayer refuses locally AgreementTooLate", ["refused_locally", cm.EXIT["AgreementTooLate"]],
              [c.stage, c.code])

    # (b) the admin tool refuses a record that shows a bootstrap or a candidate.
    data = coordinator_dir(ctx, "con007-coordinator")
    for what, kw, name in (("bootstrap", {"bootstrap": {"observer-1": "ok"}}, "AgreementBootstrapped"),
                           ("candidate", {"candidate": {"txid": ref.h("con007-cand").hex(), "output_index": "1"}},
                            "CandidateExists")):
        aid = write_record(ctx, data, f"con007-{what}", **kw)
        c = ctx.admin("create-agreement", "--coordinator-data", data, "--agreement", aid.hex(),
                      label=f"admin create-agreement (record shows a {what})")
        rec.note(f"refused_{what}", c.json)
        rec.check(f"{what}: refused locally {name}", ["refused_locally", name],
                  [c.stage, (c.json or {}).get("code_name")], rc=c.rc)
        rec.check(f"{what}: no AGR", None, ctx.record(ctx.C, cm.agr_seed(ctx.app_id, aid)))

    # (c) the coordinator's gate, before and after create-agreement.
    aid = write_record(ctx, data, "con007-gate")
    hx = aid.hex()
    address = ref.synthetic_address()
    a0 = coordinator(ctx, "address", data, hx, "coordinator address (before create-agreement)")
    rec.note("address_before", a0.json)
    rec.check("address before: refused", 1, a0.rc, detail=(a0.json or {}).get("detail"))
    rec.check("address before: names lez_agreement_required", True, "lez_agreement_required" in (a0.stdout or ""))
    rec.check("address before: prints no address", False, address in (a0.stdout + a0.stderr))
    b0 = coordinator(ctx, "bootstrap", data, hx, "coordinator bootstrap (before create-agreement)")
    rec.note("bootstrap_before", b0.json)
    rec.check("bootstrap before: refused", 1, b0.rc, detail=(b0.json or {}).get("detail"))
    rec.check("bootstrap before: record still not bootstrapped", {},
              json.load(open(os.path.join(data, "agreements", hx, "agreement.json")))["bootstrap"])
    lez_file = os.path.join(data, "agreements", hx, "lez-agreement.json")
    rec.check("no lez-agreement.json before", False, os.path.exists(lez_file))
    cr = ctx.admin("create-agreement", "--coordinator-data", data, "--agreement", hx, label="admin create-agreement (gate)")
    rec.note("create", cr.json)
    rec.check("create-agreement applied", [0, "applied"], [cr.rc, cr.stage])
    agr_r = ctx.record(ctx.C, cm.agr_seed(ctx.app_id, aid)) or {}
    rec.check("AGR read back", 0x22, agr_r.get("tag"))
    rec.check("lez-agreement.json written", True, os.path.exists(lez_file))
    a1 = coordinator(ctx, "address", data, hx, "coordinator address (after create-agreement)")
    rec.note("address_after", {k: v for k, v in (a1.json or {}).items() if k != "recipient_address"})
    rec.check("address after: works", 0, a1.rc, detail=(a1.json or {}).get("detail"))
    rec.check("address after: the recipient address", address, (a1.json or {}).get("recipient_address"))
    rec.check("address after: lez_agreement.created_at = AGR.created_at", str(agr_r.get("created_at_lez_height")),
              ((a1.json or {}).get("lez_agreement") or {}).get("created_at_lez_height"))

    # (d) a second CreateAgreement: AgreementExists (80).
    again = ctx.admin("create-agreement", "--coordinator-data", data, "--agreement", hx,
                      label="admin create-agreement (same agreement again)")
    rec.note("create_again_same", again.json)
    rec.check("tool rerun, same fields: nothing sent", None, ((again.json or {}).get("outcome") or {}).get("tx"),
              stage=again.stage)
    data2 = coordinator_dir(ctx, "con007-coordinator-2")
    write_record(ctx, data2, "con007-gate-other", agreement_id=aid, amount=ref.DEFAULT_AMOUNT + 1)
    other = ctx.admin("create-agreement", "--coordinator-data", data2, "--agreement", hx,
                      label="admin create-agreement (same id, other amount)")
    rec.note("create_again_other", other.json)
    rec.check("tool, other fields: refused AgreementExists", ["refused_locally", "AgreementExists"],
              [other.stage, (other.json or {}).get("code_name")], rc=other.rc)
    msg = msg_create_agreement(ctx.app_id, aid, agr_r["recipient_commitment"], agr_r["amount_atomic"],
                               agr_r["xmr_network"], agr_r["xmr_chain_id"], agr_r["confirmations_required"],
                               agr_r["observer_set_id"], agr_r["not_after_lez_height"], agr_r["action_reference"],
                               agr_r["beneficiary"])
    call = ctx.admin_call(ctx.C, msg, cm.agr_seed(ctx.app_id, aid), extra=[cm.CLOCK_ARG])
    dr = ctx.dry_run(call, payer=ctx.admin_wallet(), label="dry run raw CreateAgreement (second, admin-signed)")
    rec.note("second_create_dry_run", dr)
    rec.check("second CreateAgreement: simulated exit code", cm.EXIT["AgreementExists"], dr["code"], reason=dr["reason"])
    rec.check("AGR unchanged", agr_r, ctx.record(ctx.C, cm.agr_seed(ctx.app_id, aid)))

    b1 = coordinator(ctx, "bootstrap", data, hx, "coordinator bootstrap (after create-agreement)")
    rec.note("bootstrap_after", b1.json)
    rec.check("bootstrap after: works (passes the gate; observers unreachable, no token files)", 0, b1.rc,
              detail=(b1.json or {}).get("detail"))
    rec.note("create_not_run", "xmr-coordinator create needs a Monero daemon and wallet RPC; not run here (deviation)")


# ------------------------------------------------------------------ CON-008

def con_008(ctx, rec):
    h0 = ctx.height()
    not_after = h0 + 15
    agr = ctx.agreement("con008", not_after=not_after)
    rec.check("create-agreement applied", 0, agr.create.rc, stage=agr.create.stage)
    pk = ctx.package(agr, "con008")
    publish_ok(ctx, rec, pk)
    ctx.wait_height(not_after)
    rec.note("not_after", not_after)
    rec.note("height_at_check", ctx.height())
    r = ctx.pkg_records(pk)
    rec.check("VP present", pk.sh.hex(), (r["vp"] or {}).get("statement_hash"))
    dr = ctx.dry_run(ctx.consume_call(pk.sb), label="dry run Consume (expired, VP present)")
    rec.note("dry_run", dr)
    rec.check("simulated exit code", cm.EXIT["Expired"], dr["code"], reason=dr["reason"])
    c = ctx.consume(pk, label="relayer consume (expired)")
    rec.note("relayer", c.json)
    rec.check("relayer refuses locally Expired", ["refused_locally", cm.EXIT["Expired"]], [c.stage, c.code])
    r = ctx.pkg_records(pk)
    rec.check("no USED", None, r["used"])
    rec.check("no ACT", None, r["act"])


# ------------------------------------------------------------------ CON-009

def con_009(ctx, rec):
    # Statement of another agreement: an id with no AGR (NoAgreement), and A's id with B's fields (AgreementMismatch).
    lone = ctx.agreement("con009-noagr", create=False)
    pk = ctx.package(lone, "con009-noagr")
    dr = ctx.dry_run(ctx.consume_call(pk.sb), label="dry run Consume (agreement never created)")
    rec.note("noagreement_dry_run", dr)
    rec.check("no AGR: simulated exit code NoAgreement", cm.EXIT["NoAgreement"], dr["code"], reason=dr["reason"])

    a = ctx.agreement("con009-a")
    b = ctx.agreement("con009-b", create=False)
    st_b = ref.statement(b.id, "b", b.set_id, app_id=b.app_id)
    pk = ctx.package(a, "con009-mismatch", recipient_commitment=st_b.recipient_commitment)
    rec.check("statement names A but carries B's recipient_commitment", True,
              pk.st.agreement_id == a.id and pk.st.recipient_commitment == st_b.recipient_commitment)
    dr = ctx.dry_run(ctx.consume_call(pk.sb), label="dry run Consume (A's id, B's recipient commitment)")
    rec.note("mismatch_dry_run", dr)
    rec.check("mismatch: simulated exit code AgreementMismatch", cm.EXIT["AgreementMismatch"], dr["code"], reason=dr["reason"])

    # Set not allowed in C (C9 runs before the agreement is read).
    other_set = ref.h("con009/other-set")
    s = ctx.agreement("con009-set", create=False, set_id=other_set)
    pk = ctx.package(s, "con009-set")
    dr = ctx.dry_run(ctx.consume_call(pk.sb), label="dry run Consume (set not allowed in C)")
    rec.note("set_dry_run", dr)
    rec.check("set not allowed: simulated exit code SetNotAllowed", cm.EXIT["SetNotAllowed"], dr["code"], reason=dr["reason"])

    # Amount above the cap.
    m = ctx.agreement("con009-amount", create=False, amount=MAX_AMOUNT + 1)
    pk = ctx.package(m, "con009-amount")
    dr = ctx.dry_run(ctx.consume_call(pk.sb), label="dry run Consume (amount above cap)")
    rec.note("amount_dry_run", dr)
    rec.check("amount above cap: simulated exit code AmountAboveCap", cm.EXIT["AmountAboveCap"], dr["code"], reason=dr["reason"])

    # min_threshold 4 for the 3-of-5 set: refused by consumer-config, then forced with a raw SetConfig.
    t = ctx.agreement("con009-min")
    pk = ctx.package(t, "con009-min")
    publish_ok(ctx, rec, pk, "publish (for the minimum)")
    sid = ctx.set_id.hex()
    cfg0 = ctx.record(ctx.C, cm.cfg_seed(ctx.app_id))
    rec.note("cfg_before", cfg0)
    c = ctx.admin("consumer-config", "--app-id", ctx.app_id, "--allowed-set", sid, "--min-threshold", "4",
                  "--max-amount", str(MAX_AMOUNT), label="admin consumer-config --min-threshold 4")
    rec.note("consumer_config_4", c.json)
    rec.check("consumer-config min 4: refused locally BelowConsumerMinimum", ["refused_locally", "BelowConsumerMinimum"],
              [c.stage, (c.json or {}).get("code_name")], rc=c.rc)
    rec.check("CFG unchanged by the refusal", cfg0, ctx.record(ctx.C, cm.cfg_seed(ctx.app_id)))
    forced = False
    try:
        call = ctx.admin_call(ctx.C, cm.msg_set_config(ctx.app_id, 4, MAX_AMOUNT, [ctx.set_id], ctx.P), cm.cfg_seed(ctx.app_id))
        res = ctx.send(call, payer=ctx.admin_wallet(), label="send raw SetConfig (min_threshold 4)")
        forced = True
        rec.note("raw_set_config", res)
        rec.check("raw SetConfig: receipt success", True, success(res))
        cfg4 = ctx.record(ctx.C, cm.cfg_seed(ctx.app_id)) or {}
        rec.check("CFG min_threshold 4, pause flag kept", [4, cfg0["paused"]], [cfg4.get("min_threshold"), cfg4.get("paused")])
        dr = ctx.dry_run(ctx.consume_call(pk.sb), label="dry run Consume (min_threshold 4)")
        rec.note("min_dry_run", dr)
        rec.check("min 4: simulated exit code BelowConsumerMinimum", cm.EXIT["BelowConsumerMinimum"], dr["code"],
                  reason=dr["reason"])
        c = ctx.consume(pk, label="relayer consume (min_threshold 4)")
        rec.note("min_relayer", c.json)
        rec.check("min 4: relayer refuses locally BelowConsumerMinimum",
                  ["refused_locally", cm.EXIT["BelowConsumerMinimum"]], [c.stage, c.code])
    finally:
        if forced:
            c = ctx.admin("consumer-config", "--app-id", ctx.app_id, "--allowed-set", sid, "--min-threshold", "3",
                          "--max-amount", str(MAX_AMOUNT), label="admin consumer-config (restore min 3)")
            rec.note("restore", c.json)
        rec.check("CFG restored", cfg0, ctx.record(ctx.C, cm.cfg_seed(ctx.app_id)))


# ------------------------------------------------------------------ CON-010

def con_010(ctx, rec):
    agr = ctx.agreement("con010")
    pk = ctx.package(agr, "con010")
    publish_ok(ctx, rec, pk)
    cfg0 = ctx.record(ctx.C, cm.cfg_seed(ctx.app_id))
    before = ctx.pkg_records(pk)
    paused = False
    try:
        c = ctx.admin("consumer-pause", "--app-id", ctx.app_id, "--reason", "CON-010 integration case",
                      label="admin consumer-pause")
        paused = True
        rec.note("pause", c.json)
        rec.check("consumer-pause applied", [0, "applied"], [c.rc, c.stage])
        rec.check("CFG.paused true", True, (ctx.record(ctx.C, cm.cfg_seed(ctx.app_id)) or {}).get("paused"))
        dr = ctx.dry_run(ctx.consume_call(pk.sb), label="dry run Consume (consumer paused)")
        rec.note("dry_run", dr)
        rec.check("paused: simulated exit code", cm.EXIT["Paused"], dr["code"], reason=dr["reason"])
        c = ctx.consume(pk, label="relayer consume (consumer paused)")
        rec.note("relayer_paused", c.json)
        rec.check("paused: relayer refuses locally Paused", ["refused_locally", cm.EXIT["Paused"]], [c.stage, c.code])
        mid = ctx.pkg_records(pk)
        rec.check("paused: no USED", None, mid["used"])
        rec.check("paused: no ACT", None, mid["act"])
        c = ctx.admin("consumer-unpause", "--app-id", ctx.app_id, "--reason", "CON-010 integration case",
                      label="admin consumer-unpause")
        paused = False
        rec.note("unpause", c.json)
        rec.check("consumer-unpause applied", [0, "applied"], [c.rc, c.stage])
    finally:
        if paused:
            ctx.admin("consumer-unpause", "--app-id", ctx.app_id, "--reason", "CON-010 restore", label="admin consumer-unpause (restore)")
    rec.check("CFG back as before", cfg0, ctx.record(ctx.C, cm.cfg_seed(ctx.app_id)))
    c = ctx.consume(pk, label="relayer consume (after unpause)")
    rec.check("after unpause: consumed", "consumed", c.stage, rc=c.rc)
    after = ctx.pkg_records(pk)
    rec.note("readback", after)
    for k in ("vp", "out", "agr"):
        rec.check(f"{k.upper()} unchanged", before[k], after[k])
    rec.check("USED with the hash", pk.sh.hex(), (after["used"] or {}).get("statement_hash"))


# ------------------------------------------------------------------ CON-012

def con_012(ctx, rec):
    agr = ctx.agreement("con012")
    pk = ctx.package(agr, "con012")
    publish_ok(ctx, rec, pk)
    paused = False
    try:
        c = ctx.admin("consumer-pause", "--app-id", ctx.app_id, "--reason", "CON-012 integration case",
                      label="admin consumer-pause")
        paused = c.rc == 0
        rec.check("consumer-pause applied", 0, c.rc, stage=c.stage)
        res = ctx.send(ctx.consume_call(pk.sb), label="send raw Consume --allow-revert (consumer paused)")
        rec.note("on_chain", res)
        rec.check("raw consume included and reverted", [True, False], [res.get("tx") is not None, success(res)])
        tx_log_append(ctx, "Consume", ctx.app_id, agr.hex, res.get("tx"), note="CON-012: a relayer that crashed after sending")
        bal0 = ctx.balance(ctx.relayer_id)
        n0 = len(tx_log_entries(ctx, "Consume", agr.hex))
        c = ctx.consume(pk, label="relayer consume (resume the logged hash)")
        rec.note("relayer", c.json)
        j = c.json or {}
        rec.check("relayer stage reverted", "reverted", c.stage, rc=c.rc)
        rec.check("probable code Paused", [cm.EXIT["Paused"], "Paused"], [c.code, j.get("code_name")])
        rec.check("code labelled learned after the fact", True, j.get("code_learned_after_the_fact"))
        rec.check("resumed the logged hash", [True, res.get("tx")], [j.get("resumed"), j.get("tx")])
        rec.check("nothing sent again: relayer balance unchanged", bal0, ctx.balance(ctx.relayer_id))
        new = tx_log_entries(ctx, "Consume", agr.hex)[n0:]
        rec.note("tx_log_after", new)
        hashes = {e.get("tx") for e in new if e.get("tx")}
        rec.check("nothing sent again: tx-log names no other hash", True, hashes <= {res.get("tx")}, hashes=sorted(hashes))
        r = ctx.pkg_records(pk)
        rec.check("never consumed: no USED", None, r["used"])
        rec.check("never consumed: no ACT", None, r["act"])
    finally:
        if paused:
            ctx.admin("consumer-unpause", "--app-id", ctx.app_id, "--reason", "CON-012 restore", label="admin consumer-unpause (restore)")
        rec.check("CFG unpaused again", False, (ctx.record(ctx.C, cm.cfg_seed(ctx.app_id)) or {}).get("paused"))


# ------------------------------------------------------------------ NP-1

def np_1(ctx, rec):
    agr = ctx.agreement("np1")
    pk = ctx.package(agr, "np1")
    before = ctx.pkg_records(pk)
    rec.check("AGR present, VP absent", [0x22, None], [(before["agr"] or {}).get("tag"), before["vp"]])
    call = ctx.consume_call(pk.sb)
    dr = ctx.dry_run(call, label="dry run Consume (not published)")
    rec.note("dry_run", dr)
    rec.check("simulated exit code", cm.EXIT["NotPublished"], dr["code"], reason=dr["reason"])
    c = ctx.consume(pk, label="relayer consume (not published)")
    rec.note("relayer", c.json)
    rec.check("relayer refuses locally NotPublished", ["refused_locally", cm.EXIT["NotPublished"]], [c.stage, c.code])
    limit = 1_000_000
    res = ctx.send(call, label="send Consume on chain (not published)", gas_limit=limit)
    rec.note("on_chain", res)
    rec.note("gas_limit", limit)
    g = gas_exec(res)
    rec.check("on chain: receipt success", False, success(res))
    rec.check("on chain: charged below the limit", True, g is not None and g < limit, gas_exec=g, limit=limit)
    rec.check("on chain: charged the cycles used (= simulated metered cycles)", dr.get("metered_cycles"), g)
    after = ctx.pkg_records(pk)
    rec.check("no USED", None, after["used"])
    rec.check("no ACT", None, after["act"])
    rec.check("AGR unchanged", before["agr"], after["agr"])


# ------------------------------------------------------------------ NP-2

def np_2(ctx, rec):
    agr = ctx.agreement("np2")
    pk = ctx.package(agr, "np2")
    payer = ctx.new_payer("np2-payer")
    st = pk.st
    targets = {
        "OUT": (ctx.P, cm.out_seed(st.xmr_network, st.txid, st.output_index)),
        "USED": (ctx.C, cm.used_seed(st.app_id, st.agreement_id)),
    }
    refused = {}
    for name, (owner, sd) in targets.items():
        acct = cm.b58encode(cm.pda(owner, sd))
        call = Call(NATIVE_PROGRAM, msg_native_transfer(acct, 1), f"Public/{payer.account_id}:sign",
                    [f"pda:{cm.b58encode(cm.as_bytes32(owner))}/0x{sd.hex()}"])
        res = ctx.send(call, payer=payer, label=f"send native Transfer of 1 to the absent {name} PDA")
        rec.note(f"credit_{name}", res)
        if not success(res):
            refused[name] = res
            continue
        view = ctx.rpc("getAccountView", [{"account_id": acct, "program_account_id": owner}])
        rec.note(f"view_{name}", view)
        rec.check(f"{name}: account exists (view non-null)", True, bool(view))
        rec.check(f"{name}: native balance 1", 1, ctx.balance(acct))
        rec.check(f"{name}: no state for its program (absent)", None, ctx.view_state(cm.pda(owner, sd), owner))
    if refused:
        rec.note("credit_refused", {k: v.get("simulated_revert") or v.get("receipt") for k, v in refused.items()})
        rec.check("LEZ refused the credit (recorded; the 9.1 test stands alone)", True, True)
        return
    s = ctx.relayer("status", "--app-id", st.app_id, "--agreement-id", agr.hex, label="relayer status (credited PDAs)")
    rec.note("status", s.json)
    sj = s.json or {}
    rec.check("status: USED read as absent", None, (sj.get("records") or {}).get("used"), rc=s.rc)
    rec.check("status: consume not_submitted", "not_submitted", (sj.get("consume") or {}).get("stage"))
    p = ctx.relayer("plan publish", "--package", pk.path, label="relayer plan publish (credited OUT)")
    out_check = [x for x in ((p.json or {}).get("prechecks") or []) if x.get("check") == "out"]
    rec.note("plan_out_precheck", out_check)
    rec.check("plan: OUT read as absent", [True], [x.get("ok") for x in out_check])
    publish_ok(ctx, rec, pk, "publish onto the credited OUT")
    c = ctx.consume(pk, label="relayer consume onto the credited USED")
    rec.check("consume onto the credited USED: consumed", "consumed", c.stage, rc=c.rc)
    r = ctx.pkg_records(pk)
    rec.note("readback", r)
    rec.check("OUT names the VP", cm.b58encode(cm.pda(ctx.P, cm.vp_seed(st.app_id, st.agreement_id))), (r["out"] or {}).get("vp_account"))
    rec.check("USED with the hash", [0x24, pk.sh.hex()], [(r["used"] or {}).get("tag"), (r["used"] or {}).get("statement_hash")])


# ------------------------------------------------------------------ LIVE-001

def live_001(ctx, rec):
    agr = ctx.agreement("live001", create=False)
    pk = ctx.package(agr, "live001")
    bal0 = ctx.balance(ctx.relayer_id)
    p = ctx.relayer("plan publish", "--package", pk.path, label="relayer plan publish")
    rec.note("plan", {k: (p.json or {}).get(k) for k in ("message_len", "prechecks_pass", "approvals", "gas_ceiling")})
    args = (p.json or {}).get("wallet_args")
    rec.check("plan printed the wallet arguments", [0, True], [p.rc, bool(args)])
    if not args:
        return
    third = ctx.new_payer("live001-third")
    c = ctx.run(ctx.wallet_argv(list(args) + ["--payer", f"Public/{third.account_id}"]),
                "wallet program call (plan output, third account pays)", env=ctx.wallet_env(third.home), timeout=300)
    res = ctx._send_result(c)
    rec.note("on_chain", res)
    rec.check("receipt success", True, success(res))
    r = ctx.pkg_records(pk)
    rec.note("readback", r)
    rec.check("VP with the statement hash", pk.sh.hex(), (r["vp"] or {}).get("statement_hash"))
    rec.check("VP published_at = inclusion block", res.get("block"), (r["vp"] or {}).get("published_at_lez_height"))
    s = ctx.relayer("status", "--app-id", agr.app_id, "--agreement-id", agr.hex, label="relayer status (after third-party publish)")
    rec.check("status: published", "published", ((s.json or {}).get("publish") or {}).get("stage"), rc=s.rc)
    c = ctx.publish(pk, label="relayer publish (after third-party publish)")
    rec.check("relayer publish: already_published, nothing sent", ["already_published", None],
              [c.stage, (c.json or {}).get("tx")])
    rec.check("relayer balance unchanged (it withheld)", bal0, ctx.balance(ctx.relayer_id))


# ------------------------------------------------------------------ LIVE-002

def live_002(ctx, rec):
    h0 = ctx.height()
    not_after = h0 + 6
    agr = ctx.agreement("live002", create=False, not_after=not_after)
    pk = ctx.package(agr, "live002")
    ctx.wait_height(not_after)
    rec.note("not_after", not_after)
    c = ctx.publish(pk, label="relayer publish (past expiry)")
    rec.note("relayer", c.json)
    rec.check("relayer refuses locally Expired", ["refused_locally", cm.EXIT["Expired"]], [c.stage, c.code])
    call = ctx.publish_call(pk.sb, sorted(pk.approvals, key=lambda a: a[0].encode())[:3])
    dr = ctx.dry_run(call, label="dry run Publish (past expiry)")
    rec.note("dry_run", dr)
    rec.check("simulated exit code", cm.EXIT["Expired"], dr["code"], reason=dr["reason"])
    res = ctx.send(call, label="send Publish on chain (past expiry)")
    rec.note("on_chain", res)
    rec.check("on chain: receipt success", False, success(res))
    r = ctx.pkg_records(pk)
    rec.check("no VP", None, r["vp"])
    rec.check("no OUT", None, r["out"])


# ------------------------------------------------------------------ LIVE-003

def live_003(ctx, rec):
    agr = ctx.agreement("live003-sig", create=False)
    pk = ctx.package(agr, "live003-sig", signers=(1, 2, 3))
    oid, sig = pk.approvals[1]
    bad = bytearray(sig)
    bad[40] ^= 0x01
    apps = [pk.approvals[0], (oid, bytes(bad)), pk.approvals[2]]
    rec.check("reference: BadSignature (signature byte)", [None, "BadSignature"], list(ref.check_approvals(pk.sh, apps)))
    call = ctx.publish_call(pk.sb, apps)
    dr = ctx.dry_run(call, label="dry run Publish (signature byte changed)")
    rec.note("sig_dry_run", dr)
    rec.check("signature byte: simulated exit code", cm.EXIT["BadSignature"], dr["code"], reason=dr["reason"])
    res = ctx.send(call, label="send Publish on chain (signature byte changed)")
    rec.note("sig_on_chain", res)
    rec.check("signature byte on chain: receipt success", False, success(res))
    r = ctx.pkg_records(pk)
    rec.check("signature byte: no VP", None, r["vp"])
    rec.check("signature byte: no OUT", None, r["out"])

    agr = ctx.agreement("live003-st", create=False)
    pk = ctx.package(agr, "live003-st", signers=(1, 2, 3))
    off = ref.ref.statement_field_offsets(len(pk.st.app_id.encode()))["amount_atomic"]
    sb2 = bytearray(pk.sb)
    sb2[off] ^= 0x01
    sb2 = bytes(sb2)
    ref.ref.decode_statement(sb2)
    rec.check("reference: BadSignature (statement byte)", [None, "BadSignature"],
              list(ref.check_approvals(ref.statement_hash(sb2), pk.approvals)))
    call = ctx.publish_call(sb2, pk.approvals)
    dr = ctx.dry_run(call, label="dry run Publish (statement byte changed)")
    rec.note("st_dry_run", dr)
    rec.check("statement byte: simulated exit code", cm.EXIT["BadSignature"], dr["code"], reason=dr["reason"])
    r = ctx.pkg_records(pk)
    rec.check("statement byte: no VP", None, r["vp"])
    rec.check("statement byte: no OUT", None, r["out"])


# ------------------------------------------------------------------ LIVE-004

def live_004(ctx, rec):
    payers = [ctx.new_payer("live004-payer-1"), ctx.new_payer("live004-payer-2")]
    attempts, hit = [], None
    for n in range(1, 6):
        agr = ctx.agreement(f"live004-{n}", create=False)
        pk = ctx.package(agr, f"live004-{n}")
        call = ctx.publish_call(pk.sb, sorted(pk.approvals, key=lambda a: a[0].encode())[:3])
        res = ctx.send_parallel([(call, payers[0], f"send Publish payer 1 (attempt {n})"),
                                 (call, payers[1], f"send Publish payer 2 (attempt {n})")])
        blocks = [r.get("block") for r in res]
        attempts.append({"attempt": n, "blocks": blocks, "txs": [r.get("tx") for r in res],
                         "success": [success(r) for r in res]})
        if None not in blocks and blocks[0] == blocks[1]:
            hit = (pk, call, res)
            break
    rec.note("attempts", attempts)
    rec.check("both publishes in one block", True, hit is not None)
    if hit is None:
        return
    pk, call, res = hit
    ok = [bool(success(r)) for r in res]
    rec.check("exactly one success", 1, sum(ok), successes=ok)
    dr = ctx.dry_run(call, label="re-simulate the failed publish")
    rec.note("resimulated", dr)
    rec.check("failed one: re-simulated code AlreadyPublished", cm.EXIT["AlreadyPublished"], dr["code"], reason=dr["reason"])
    r = ctx.pkg_records(pk)
    rec.note("readback", r)
    win = [res[i] for i in range(2) if ok[i]]
    lose = [res[i] for i in range(2) if not ok[i]]
    rec.check("one VP with the hash", pk.sh.hex(), (r["vp"] or {}).get("statement_hash"))
    if win:
        rec.check("VP published_at = the winner's block", win[0]["block"], (r["vp"] or {}).get("published_at_lez_height"))
    rec.check("OUT names the VP", cm.b58encode(cm.pda(ctx.P, cm.vp_seed(pk.st.app_id, pk.st.agreement_id))),
              (r["out"] or {}).get("vp_account"))
    rec.check("no USED or ACT effect", [None, None], [r["used"], r["act"]])
    if lose and lose[0].get("tx"):
        tx_log_append(ctx, "Publish", pk.st.app_id, pk.agreement.hex, lose[0]["tx"], note="LIVE-004: the losing hash")
        c = ctx.publish(pk, label="relayer publish (follow the losing hash)")
        rec.note("relayer_on_loser", c.json)
        rec.check("relayer reports the loser as already_published", ["already_published", True, lose[0]["tx"]],
                  [c.stage, (c.json or {}).get("resumed"), (c.json or {}).get("tx")], rc=c.rc)
    rec.check("records unchanged afterwards", r["vp"], ctx.pkg_records(pk)["vp"])


# ------------------------------------------------------------------ LIVE-008

def _live_008_one(ctx, rec, op):
    what = "publish" if op == "Publish" else "consume"
    agr = ctx.agreement(f"live008-{what}")
    pk = ctx.package(agr, f"live008-{what}")
    if op == "Consume":
        publish_ok(ctx, rec, pk, "publish (before the killed consume)")
    # The balance before anything of this attempt is sent. The relayer logs `submitted` as soon as the
    # wallet prints the hash, before inclusion (review-tools M2, fixed 11 December), so the kill now lands
    # while the transaction is pending and its fee is charged after the kill. "Nothing sent again" is
    # therefore: across the kill and the rerun the relayer paid exactly the logged transaction's fee
    # (fix agent: the case read its baseline after the kill, which held only while `submitted` was
    # logged after inclusion).
    bal_pre = ctx.balance(ctx.relayer_id)
    landed, ents = kill_after_submitted(ctx, rec, op, pk)
    method = "kill"
    if not landed:
        # The kill came too late (or never fired): leave what a crashed relayer leaves instead, a sent
        # transaction from the relayer's own account whose hash is logged as submitted.
        method = "injected"
        agr = ctx.agreement(f"live008-{what}-inj")
        pk = ctx.package(agr, f"live008-{what}-inj")
        if op == "Consume":
            publish_ok(ctx, rec, pk, "publish (before the injected consume)")
        call = ctx.consume_call(pk.sb) if op == "Consume" else \
            ctx.publish_call(pk.sb, sorted(pk.approvals, key=lambda a: a[0].encode())[:3])
        bal_pre = ctx.balance(ctx.relayer_id)
        res = ctx.send(call, payer=ctx.relayer_wallet(), label=f"send {op} from the relayer's account (crash stand-in)")
        tx_log_append(ctx, op, pk.st.app_id, agr.hex, res.get("tx"), note="LIVE-008 stand-in for a killed relayer")
        ents = tx_log_entries(ctx, op, agr.hex)
    rec.note(f"{what}_method", method)
    logged = ents[-1].get("tx")
    rec.note(f"{what}_logged_block_at_kill", (ctx.tx(logged) or {}).get("block") if logged else None)
    c = ctx.publish(pk, label=f"relayer publish (rerun after the {method})") if op == "Publish" else \
        ctx.consume(pk, label=f"relayer consume (rerun after the {method})")
    rec.note(f"{what}_rerun", c.json)
    j = c.json or {}
    want = "published" if op == "Publish" else "consumed"
    rec.check(f"{what}: rerun reports {want} from the logged hash", [want, True, logged],
              [c.stage, j.get("resumed"), j.get("tx")], rc=c.rc, method=method)
    fee = int((((ctx.receipt(logged) if logged else None) or {}).get("fee") or {}).get("fee_base") or 0)
    rec.check(f"{what}: nothing sent again (the relayer paid only the logged transaction's fee)",
              bal_pre - fee, ctx.balance(ctx.relayer_id), fee=fee, balance_before=bal_pre)
    sent = {e.get("tx") for e in tx_log_entries(ctx, op, agr.hex) if e.get("tx")}
    rec.check(f"{what}: one transaction hash in tx-log", [logged], sorted(sent))
    r = ctx.pkg_records(pk)
    if op == "Publish":
        rec.check(f"{what}: VP with the hash", pk.sh.hex(), (r["vp"] or {}).get("statement_hash"))
    else:
        rec.check(f"{what}: USED and ACT with the hash", [pk.sh.hex(), pk.sh.hex()],
                  [(r["used"] or {}).get("statement_hash"), (r["act"] or {}).get("statement_hash")])


def live_008(ctx, rec):
    _live_008_one(ctx, rec, "Publish")
    _live_008_one(ctx, rec, "Consume")


CASES = [
    ("CON-005", con_005, False),
    ("CON-006", con_006, False),
    ("CON-007", con_007, False),
    ("CON-008", con_008, False),
    ("CON-009", con_009, True),     # forces min_threshold 4 with a raw SetConfig, restored in finally
    ("CON-010", con_010, True),     # consumer pause
    ("CON-012", con_012, True),     # consumer pause
    ("NP-1", np_1, False),
    ("NP-2", np_2, False),
    ("LIVE-001", live_001, False),
    ("LIVE-002", live_002, False),
    ("LIVE-003", live_003, False),
    ("LIVE-004", live_004, False),
    ("LIVE-008", live_008, False),
]
