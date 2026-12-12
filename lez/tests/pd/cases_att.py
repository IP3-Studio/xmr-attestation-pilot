"""Publication cases of design 9.2 (agent cases-att): ATT-002, ATT-004, ATT-006 to ATT-009, ATT-012 to
ATT-017, OUT-1, OUT-2, EXP-1 to EXP-3.

Each case makes its own agreements. ATT-008 and ATT-015 change the main app's APP and C's CFG and
restore them in `finally` (mutates_shared). ATT-004, ATT-008, ATT-015 and ATT-017 register extra
observer sets made from the unit tests' fixed keys, each with its own set_epoch; ATT-017 and OUT-2
allow sets for apps of their own, which no other case uses.
"""
import base64
import json
import os
import struct

from . import common as cm
from . import ref
from .chain import Call

U64_MAX = 2 ** 64 - 1
CAP = 10_000_000                  # MAX_GAS_EXEC (6.1)
MAX_AMOUNT = "10000000000000"     # the runner's consumer-config --max-amount


# ------------------------------------------------------------------ helpers (local; see the report's proposals)

def _rcpt(res):
    return (res or {}).get("receipt") or {}


def _gas_exec(res):
    f = _rcpt(res).get("fee") or {}
    return int(f["gas_exec"]) if "gas_exec" in f else None


def _vp_b58(ctx, app_id, agreement_id):
    return cm.b58encode(cm.pda(ctx.P, cm.vp_seed(app_id, agreement_id)))


def _stmt(ctx, agr, label, **over):
    """(statement, bytes, hash) for `agr` without writing a package (cases that sign custom approvals)."""
    u = ctx.unique(label)
    st = ref.statement(agr.id, u, agr.set_id, app_id=agr.app_id, amount=agr.amount, not_after=agr.not_after, **over)
    sb = ref.encode(st)
    return st, sb, ref.statement_hash(sb)


def _sign_ids(sh, pairs, label):
    """[(observer_id, sig)] for [(observer_id, secret index)]."""
    return [(oid, ref.ref.sign(ref.secret(i), sh, ref.h(f"aux/{label}/{oid}"))) for oid, i in pairs]


def _bad_sig(sig: bytes) -> bytes:
    b = bytearray(sig)
    b[40] ^= 0x01
    return bytes(b)


def _st_records(ctx, st):
    return ctx.records(st.app_id, st.agreement_id, txid=st.txid, output_index=st.output_index)


def _ok(rec, name, c):
    """An admin command that must succeed."""
    return rec.check(name, 0, c.rc, stage=c.stage, detail=(c.json or {}).get("detail") or c.stdout[-300:] or c.stderr[-300:])


def _register(ctx, rec, label, epoch, obs=None, threshold=3):
    """Registers a set of test keys (unless SET exists already); returns its id (bytes)."""
    o = ref.observers_file(os.path.join(ctx.work, f"observers-{label}-e{epoch}.json"), threshold=threshold, obs=obs, epoch=epoch)
    sid = bytes.fromhex(o["observer_set_id"])
    if ctx.record(ctx.P, cm.set_seed(sid)) is None:
        c = ctx.admin("register-set", "--observers", o["path"], label=f"admin register-set ({label}, epoch {epoch})")
        _ok(rec, f"register-set {label} (epoch {epoch})", c)
    s = ctx.record(ctx.P, cm.set_seed(sid))
    rec.check(f"SET {label} reads back with its registry", o["registry_hex"], (s or {}).get("registry"))
    return sid


def _app_sets(ctx, app_id):
    a = ctx.record(ctx.P, cm.app_seed(app_id))
    return None if a is None else [s["observer_set_id"] for s in a["sets"]]


def _ensure_allowed(ctx, rec, app_id, sid, label):
    if sid.hex() not in (_app_sets(ctx, app_id) or []):
        c = ctx.admin("allow-set", "--app-id", app_id, "--set-id", sid.hex(), label=f"admin allow-set ({label})")
        _ok(rec, f"allow-set {label}", c)
    rec.check(f"APP of {app_id[:40]} lists {label}", True, sid.hex() in (_app_sets(ctx, app_id) or []))


def _raw_registry(threshold, obs, epoch):
    """Registry bytes (ADDENDUM 5.1) written without the reference's validation, for invalid registries."""
    w = cm.W().u16(1).u8(threshold).u8(len(obs))
    for oid, pk in sorted(obs):
        w.u8(len(oid.encode())).fixed(oid.encode(), len(oid.encode())).fixed(pk)
    return w.bytes() + struct.pack("<Q", epoch)


# ------------------------------------------------------------------ ATT-002

def att_002(ctx, rec):
    agr = ctx.agreement("att002", create=False)
    pk = ctx.package(agr, "att002", signers=(1, 2))
    rec.check("reference: BelowThreshold", [None, "BelowThreshold"], list(ref.check_approvals(pk.sh, pk.approvals)))
    dr = ctx.dry_run(ctx.publish_call(pk.sb, pk.approvals), label="dry run Publish (2 approvals)")
    rec.note("dry_run", dr)
    rec.check("simulated exit code", cm.EXIT["BelowThreshold"], dr["code"], reason=dr["reason"])


# ------------------------------------------------------------------ ATT-004

def att_004(ctx, rec):
    # (a) A registry in which two observers share a key, refused at registration (DuplicatePublicKey).
    keys = dict(ref.observers())
    obs = [(f"observer-{i}", keys[f"observer-{i}"]) for i in range(1, 5)] + [("observer-5", keys["observer-1"])]
    reg = _raw_registry(3, obs, 4)
    sid = ref.ref.observer_set_id(reg, validate=False)
    try:
        ref.ref.decode_registry(reg)
        ref_err = None
    except ref.ref.ProtocolError as e:
        ref_err = e.name
    rec.check("reference: registry refused DuplicatePublicKey", "DuplicatePublicKey", ref_err)
    doc = {"threshold": 3, "set_epoch": "4", "observer_set_id": sid.hex(),
           "observers": [{"observer_id": oid, "public_key": pk.hex()} for oid, pk in sorted(obs)]}
    path = os.path.join(ctx.work, "observers-att004-dupkey.json")
    ref.write_private(path, json.dumps(doc, indent=2) + "\n")
    c = ctx.admin("register-set", "--observers", path, label="admin register-set (two observers share a key)")
    rec.note("admin_register_set", c.json)
    rec.check("admin tool refuses the registry", True, c.rc != 0 and "DuplicatePublicKey" in (c.stdout + c.stderr),
              rc=c.rc, stage=c.stage, detail=(c.json or {}).get("detail"))
    rec.check("admin tool sent nothing", None, (c.json or {}).get("tx"))
    call = ctx.admin_call(ctx.P, cm.msg_register_set(reg), cm.set_seed(sid))
    dr = ctx.dry_run(call, payer=ctx.admin_wallet(), label="dry run RegisterSet (two observers share a key)")
    rec.note("dry_run_register_set", dr)
    rec.check("RegisterSet simulated exit code", cm.EXIT["DuplicatePublicKey"], dr["code"], reason=dr["reason"])
    rec.check("no SET for that registry", None, ctx.record(ctx.P, cm.set_seed(sid)))

    # (b) Three records, one observer's record carrying another observer's signature.
    agr = ctx.agreement("att004", create=False)
    pk = ctx.package(agr, "att004", signers=(1, 2))
    stolen = ref.sign(pk.sh, (1,), pk.label + "/for-observer-3")[0][1]    # observer-1's key, valid over the hash
    apps = [pk.approvals[0], pk.approvals[1], ("observer-3", stolen)]
    rec.check("reference: BadSignature", [None, "BadSignature"], list(ref.check_approvals(pk.sh, apps)))
    dr2 = ctx.dry_run(ctx.publish_call(pk.sb, apps), label="dry run Publish (observer-3 carries observer-1's signature)")
    rec.note("dry_run_publish", dr2)
    rec.check("Publish simulated exit code", cm.EXIT["BadSignature"], dr2["code"], reason=dr2["reason"])


# ------------------------------------------------------------------ ATT-006

def att_006(ctx, rec):
    # One invalid signature among 3: BadSignature.
    agr = ctx.agreement("att006-raw", create=False)
    pk = ctx.package(agr, "att006-raw", signers=(1, 2, 3))
    apps = [(pk.approvals[0][0], _bad_sig(pk.approvals[0][1])), pk.approvals[1], pk.approvals[2]]
    rec.check("reference: BadSignature", [None, "BadSignature"], list(ref.check_approvals(pk.sh, apps)))
    dr = ctx.dry_run(ctx.publish_call(pk.sb, apps), label="dry run Publish (one invalid signature among 3)")
    rec.note("dry_run", dr)
    rec.check("simulated exit code", cm.EXIT["BadSignature"], dr["code"], reason=dr["reason"])

    # The relayer drops it locally and publishes with 3 valid ones from 5 (observer-1's is the invalid one,
    # so it sorts first and must not take a slot).
    agr2 = ctx.agreement("att006-relayer", create=False)
    pk0 = ctx.package(agr2, "att006-relayer", signers=(1, 2, 3, 4, 5))
    apps5 = [(pk0.approvals[0][0], _bad_sig(pk0.approvals[0][1]))] + pk0.approvals[1:]
    rec.check("reference: observer-1's envelope invalid, the other four valid", [None, "BadSignature"],
              list(ref.check_approvals(pk0.sh, apps5)))
    pk2 = _rewrite_package(ctx, pk0, apps5)
    c = ctx.publish(pk2, label="relayer publish (5 approvals, observer-1's invalid)")
    j = c.json or {}
    rec.note("relayer", j)
    rec.check("relayer stage", "published", c.stage, rc=c.rc)
    sel = j.get("approvals") or {}
    rec.check("relayer lists the invalid envelope", [{"index": 0, "observer_id": "observer-1", "reason": "BadSignature"}],
              sel.get("invalid"))
    rec.check("relayer submitted 3 valid approvals", ["observer-2", "observer-3", "observer-4"], sel.get("submitted"))
    r = ctx.pkg_records(pk2)
    rec.note("readback", r)
    rec.check("VP statement_hash", pk2.sh.hex(), (r["vp"] or {}).get("statement_hash"))
    rec.check("VP approval_count", 3, (r["vp"] or {}).get("approval_count"))


def _rewrite_package(ctx, pk, approvals):
    """The package at pk.path with other approvals (same statement)."""
    pkg = ref.package(pk.path, pk.st, approvals, statement_bytes=pk.sb)
    return type(pk)(pk.agreement, pk.label, pk.st, pk.sb, pk.sh, list(approvals), pk.path, pkg)


# ------------------------------------------------------------------ ATT-007

def att_007(ctx, rec):
    agr = ctx.agreement("att007", create=False)
    pk = ctx.package(agr, "att007", signers=(1, 2))
    apps = pk.approvals + ref.sign(pk.sh, (6,), pk.label)      # observer-6, key [6;32]: not in the set
    rec.check("reference: UnknownObserver", [None, "UnknownObserver"], list(ref.check_approvals(pk.sh, apps)))
    dr = ctx.dry_run(ctx.publish_call(pk.sb, apps), label="dry run Publish (observer-6 not in the set)")
    rec.note("dry_run", dr)
    rec.check("simulated exit code", cm.EXIT["UnknownObserver"], dr["code"], reason=dr["reason"])


# ------------------------------------------------------------------ ATT-008 (shared: APP of the main app)

def att_008(ctx, rec):
    app = ctx.app_id
    sets0 = _app_sets(ctx, app)
    rec.note("app_sets_before", sets0)
    s8 = _register(ctx, rec, "att008", 8)
    allowed = paused = False
    try:
        # Set never allowed.
        agr = ctx.agreement("att008-never", create=False, set_id=s8)
        pk = ctx.package(agr, "att008-never", signers=(1, 2, 3))
        rec.check("precondition: set not in APP", False, s8.hex() in (_app_sets(ctx, app) or []))
        dr = ctx.dry_run(ctx.publish_call(pk.sb, pk.approvals), label="dry run Publish (set never allowed)")
        rec.note("dry_run_never_allowed", dr)
        rec.check("set never allowed: simulated exit code", cm.EXIT["SetNotAllowed"], dr["code"], reason=dr["reason"])

        # Allowed, then disallowed.
        c = ctx.admin("allow-set", "--app-id", app, "--set-id", s8.hex(), label="admin allow-set (att008 set)")
        allowed = c.rc == 0
        _ok(rec, "allow-set att008 set", c)
        agr2 = ctx.agreement("att008-disallowed", create=False, set_id=s8)
        pk2 = ctx.package(agr2, "att008-disallowed", signers=(1, 2, 3))
        dr0 = ctx.dry_run(ctx.publish_call(pk2.sb, pk2.approvals), label="dry run Publish (set allowed, control)")
        rec.note("dry_run_allowed_control", dr0)
        rec.check("control: applies while the set is allowed", True, dr0["applies"], reason=dr0["reason"])
        c = ctx.admin("disallow-set", "--app-id", app, "--set-id", s8.hex(), label="admin disallow-set (att008 set)")
        _ok(rec, "disallow-set att008 set", c)
        allowed = c.rc != 0
        rec.note("disallow_set", c.json)
        dr = ctx.dry_run(ctx.publish_call(pk2.sb, pk2.approvals), label="dry run Publish (set disallowed)")
        rec.note("dry_run_disallowed", dr)
        rec.check("set disallowed: simulated exit code", cm.EXIT["SetNotAllowed"], dr["code"], reason=dr["reason"])

        # App paused (set 1, allowed).
        agr3 = ctx.agreement("att008-paused", create=False)
        pk3 = ctx.package(agr3, "att008-paused", signers=(1, 2, 3))
        c = ctx.admin("pause-app", "--app-id", app, label="admin pause-app")
        paused = True
        _ok(rec, "pause-app", c)
        rec.check("APP.paused reads back true", True, (ctx.record(ctx.P, cm.app_seed(app)) or {}).get("paused"))
        dr = ctx.dry_run(ctx.publish_call(pk3.sb, pk3.approvals), label="dry run Publish (app paused)")
        rec.note("dry_run_paused", dr)
        rec.check("app paused: simulated exit code", cm.EXIT["Paused"], dr["code"], reason=dr["reason"])
    finally:
        if paused:
            c = ctx.admin("unpause-app", "--app-id", app, label="admin unpause-app (restore)")
            _ok(rec, "restore: unpause-app", c)
        if allowed:
            c = ctx.admin("disallow-set", "--app-id", app, "--set-id", s8.hex(), "--emergency",
                          label="admin disallow-set (restore)")
            _ok(rec, "restore: disallow-set att008 set", c)
        a = ctx.record(ctx.P, cm.app_seed(app)) or {}
        rec.check("restored: APP not paused", False, a.get("paused"))
        rec.check("restored: APP sets as before", sets0, [s["observer_set_id"] for s in a.get("sets", [])])


# ------------------------------------------------------------------ ATT-009

def att_009(ctx, rec):
    agr = ctx.agreement("att009", create=False)
    pk = ctx.package(agr, "att009", signers=(1, 2, 3))
    st = pk.st
    v2 = (2).to_bytes(2, "little") + pk.sb[2:]
    variants = [("statement version 2", v2, "BadVersion"), ("trailing byte", pk.sb + b"\x00", "TrailingBytes"),
                ("truncated", pk.sb[:-1], "Truncated")]
    for what, sb, name in variants:
        try:
            ref.ref.decode_statement(sb)
            got = None
        except ref.ref.ProtocolError as e:
            got = e.name
        rec.check(f"{what}: reference error", name, got)
        apps = ref.sign(ref.statement_hash(sb), (1, 2, 3), f"{pk.label}/{name}")
        call = ctx.publish_call(sb, apps, app_id=st.app_id, agreement_id=st.agreement_id, txid=st.txid,
                                output_index=st.output_index)
        dr = ctx.dry_run(call, label=f"dry run Publish ({what})")
        rec.note(f"dry_run_{name}", dr)
        rec.check(f"{what}: simulated exit code", cm.EXIT[name], dr["code"], reason=dr["reason"])


# ------------------------------------------------------------------ ATT-012

def att_012(ctx, rec):
    agr = ctx.agreement("att012", create=False)
    # The published statement, sent raw by a second payer (not this relayer: its tx-log.jsonl lacks it).
    pa = ctx.package(agr, "att012-published", signers=(1, 2, 3))
    res = ctx.send(ctx.publish_call(pa.sb, pa.approvals), label="send Publish by a second payer (statement A)")
    rec.note("published_by_second_payer", res)
    rec.check("statement A: receipt success", True, _rcpt(res).get("success"))
    vp = ctx.record(ctx.P, cm.vp_seed(agr.app_id, agr.id))
    rec.check("VP holds statement A's hash", pa.sh.hex(), (vp or {}).get("statement_hash"))
    log_path = os.path.join(ctx.dep_dir, "tx-log.jsonl")
    in_log = os.path.exists(log_path) and agr.hex in open(log_path).read()
    rec.check("this relayer's tx-log.jsonl does not hold statement A's publication", False, in_log)

    # Another validly signed statement for the same agreement (another deposit), through the relayer.
    pb = ctx.package(agr, "att012-other", signers=(2, 3, 4))
    rec.check("statement B differs", True, pb.sh != pa.sh)
    rec.check("reference: B's approvals valid", [3, None], list(ref.check_approvals(pb.sh, pb.approvals)))
    c = ctx.publish(pb, label="relayer publish (statement B for a published agreement)")
    j = c.json or {}
    rec.note("relayer", j)
    rec.check("relayer refuses AlreadyPublished", ["refused_locally", cm.EXIT["AlreadyPublished"]], [c.stage, c.code], rc=c.rc)
    rec.check("relayer sent nothing", None, j.get("tx"))
    dr = ctx.dry_run(ctx.publish_call(pb.sb, pb.approvals), label="dry run Publish (statement B)")
    rec.note("dry_run", dr)
    rec.check("simulated exit code", cm.EXIT["AlreadyPublished"], dr["code"], reason=dr["reason"])

    path = j.get("evidence") or os.path.join(ctx.dep_dir, "evidence", f"conflict-{agr.hex}.json")
    ev = json.load(open(path)) if os.path.exists(path) else None
    rec.check("evidence file written", True, ev is not None, path=path)
    if ev is None:
        return
    rec.note("evidence_file", ev)
    pkg_side, pub_side = ev.get("package") or {}, ev.get("published") or {}
    rec.check("evidence: package side holds statement B", pb.sb.hex(), pkg_side.get("statement_bytes"))
    rec.check("evidence: published side found", True, pub_side.get("found"), source=pub_side.get("source"))
    rec.check("evidence: published side holds statement A", pa.sb.hex(), pub_side.get("statement_bytes"))
    keys = dict(ref.observers())
    for side, sb, sent in (("package", pb.sb, pb.approvals), ("published", pa.sb, pa.approvals)):
        listed = (pkg_side if side == "package" else pub_side).get("approvals") or []
        rec.check(f"evidence: {side} approval list", [(o, s.hex()) for o, s in sent],
                  [(a.get("observer_id"), a.get("signature")) for a in listed])
        sh = ref.statement_hash(bytes.fromhex((pkg_side if side == "package" else pub_side).get("statement_bytes") or ""))
        ref_valid = [ref.ref.verify(keys[a["observer_id"]], sh, bytes.fromhex(a["signature"])) if a.get("observer_id") in keys
                     else False for a in listed]
        rec.check(f"evidence: {side} validity re-verified by the reference", ref_valid, [a.get("valid") for a in listed])
    # Observers whose valid signatures are on both hashes, by the reference.
    valid_a = {o for o, s in pa.approvals if ref.ref.verify(keys[o], pa.sh, s)}
    valid_b = {o for o, s in pb.approvals if ref.ref.verify(keys[o], pb.sh, s)}
    both_ref = sorted(keys[o].hex() for o in valid_a & valid_b)
    both_file = sorted(x.get("public_key") for x in ev.get("observers_on_both_hashes") or [])
    rec.check("evidence: observers on both hashes = the reference's", both_ref, both_file)
    rec.check("evidence: at least one observer on both hashes", True, len(both_file) >= 1)


# ------------------------------------------------------------------ ATT-013

def att_013(ctx, rec):
    agr = ctx.agreement("att013-reverse", create=False)
    pk = ctx.package(agr, "att013-reverse", signers=(1, 2, 3))
    rev = list(reversed(pk.approvals))
    rec.note("order", [a[0] for a in rev])
    call = ctx.publish_call(pk.sb, rev)
    dr = ctx.dry_run(call, label="dry run Publish (approvals in reverse order)")
    rec.note("dry_run", dr)
    rec.check("reverse order: simulation applies", True, dr["applies"], reason=dr["reason"])
    res = ctx.send(call, label="send Publish (approvals in reverse order)")
    rec.note("on_chain", res)
    rec.check("reverse order: receipt success", True, _rcpt(res).get("success"))
    r = ctx.pkg_records(pk)
    rec.note("readback", r)
    vp = r["vp"] or {}
    rec.check("reverse order: published (VP statement_hash)", pk.sh.hex(), vp.get("statement_hash"))
    rec.check("reverse order: VP approval_count", 3, vp.get("approval_count"))
    rec.check("reverse order: VP published_at = inclusion block", res.get("block"), vp.get("published_at_lez_height"))

    agr2 = ctx.agreement("att013-repeat", create=False)
    pk2 = ctx.package(agr2, "att013-repeat", signers=(1, 2, 3))
    rev2 = list(reversed(pk2.approvals))
    apps = rev2 + [rev2[1]]
    rec.note("order_repeat", [a[0] for a in apps])
    rec.check("reference: DuplicateObserver", [None, "DuplicateObserver"], list(ref.check_approvals(pk2.sh, apps)))
    dr2 = ctx.dry_run(ctx.publish_call(pk2.sb, apps), label="dry run Publish (reverse order, one approval repeated)")
    rec.note("dry_run_repeat", dr2)
    rec.check("repeated: simulated exit code", cm.EXIT["DuplicateObserver"], dr2["code"], reason=dr2["reason"])


# ------------------------------------------------------------------ ATT-014

def att_014(ctx, rec):
    agr = ctx.agreement("att014", create=False)
    pk = ctx.package(agr, "att014", signers=(1, 2, 3, 4, 5))
    six = pk.approvals + ref.sign(pk.sh, (6,), pk.label)
    rec.note("approvals", len(six))
    dr = ctx.dry_run(ctx.publish_call(pk.sb, six), label="dry run Publish (6 approvals)")
    rec.note("dry_run_6", dr)
    rec.check("6 approvals: simulated exit code", cm.EXIT["ApprovalCapExceeded"], dr["code"], reason=dr["reason"])
    msg = cm.msg_publish(pk.sb, pk.approvals[:3])
    big = msg + b"\x00" * (3072 - len(msg))
    rec.note("big_message_bytes", len(big))
    dr2 = ctx.dry_run(ctx.publish_call(pk.sb, pk.approvals[:3], message=big), label="dry run Publish (3 KB message)")
    rec.note("dry_run_3kb", dr2)
    rec.check("3 KB message: simulated exit code", cm.EXIT["MessageTooLarge"], dr2["code"], reason=dr2["reason"])


# ------------------------------------------------------------------ ATT-015 (shared: APP and CFG of the main app)

def _cfg(ctx):
    return ctx.record(ctx.C, cm.cfg_seed(ctx.app_id)) or {}


def att_015(ctx, rec):
    app = ctx.app_id
    s1 = ctx.set_id
    sets0, cfg0 = _app_sets(ctx, app), _cfg(ctx)
    rec.note("before", {"app_sets": sets0, "cfg": cfg0})
    # Set-1 agreements published before the rotation, and one set-1 statement not yet published.
    x1, x2 = ctx.agreement("att015-x1"), ctx.agreement("att015-x2")
    p1, p2 = ctx.package(x1, "att015-x1"), ctx.package(x2, "att015-x2")
    for p in (p1, p2):
        c = ctx.publish(p, label=f"relayer publish ({p.agreement.label.split('/')[2]}, set 1)")
        rec.check(f"{p.agreement.label.split('/')[2]}: published under set 1", "published", c.stage, rc=c.rc)
    before = {"x1": ctx.pkg_records(p1), "x2": ctx.pkg_records(p2)}
    y = ctx.agreement("att015-y", create=False)
    py = ctx.package(y, "att015-y", signers=(1, 2, 3))

    s2 = _register(ctx, rec, "att015-set2", 15)
    p_allowed2 = p_dis1 = c_changed = False
    try:
        c = ctx.admin("allow-set", "--app-id", app, "--set-id", s2.hex(), label="admin allow-set (set 2)")
        p_allowed2 = c.rc == 0
        _ok(rec, "allow-set set 2", c)
        z = ctx.agreement("att015-z", create=False, set_id=s2)
        pz = ctx.package(z, "att015-z", signers=(1, 2, 3))
        dr = ctx.dry_run(ctx.publish_call(pz.sb, pz.approvals), label="dry run Publish (set-2 statement)")
        rec.note("dry_run_set2", dr)
        rec.check("set-2 statement: simulation applies", True, dr["applies"], reason=dr["reason"])

        c = ctx.admin("disallow-set", "--app-id", app, "--set-id", s1.hex(), "--emergency",
                      label="admin disallow-set (set 1, --emergency)")
        p_dis1 = c.rc == 0
        _ok(rec, "disallow-set set 1", c)
        rec.note("disallow_set_1", {"stranded": (c.json or {}).get("stranded"), "app": (c.json or {}).get("app")})
        rec.check("APP after rotation", [s2.hex()], _app_sets(ctx, app))

        dr = ctx.dry_run(ctx.publish_call(py.sb, py.approvals), label="dry run Publish (set-1 statement after rotation)")
        rec.note("dry_run_set1_after", dr)
        rec.check("set-1 statement: simulated exit code", cm.EXIT["SetNotAllowed"], dr["code"], reason=dr["reason"])
        after = {"x1": ctx.pkg_records(p1), "x2": ctx.pkg_records(p2)}
        for k in ("x1", "x2"):
            rec.check(f"{k}: set-1 VP still reads back unchanged", before[k]["vp"], after[k]["vp"])
            rec.check(f"{k}: set-1 OUT still reads back unchanged", before[k]["out"], after[k]["out"])
            rec.check(f"{k}: VP names set 1", s1.hex(), (after[k]["vp"] or {}).get("observer_set_id"))

        # Consumable while C allows set 1.
        c = ctx.consume(p1, label="relayer consume (x1, C allows set 1)")
        rec.check("x1: consumed while C allows set 1", "consumed", c.stage, rc=c.rc)

        # C drops set 1: no longer consumable.
        c = ctx.admin("consumer-config", "--app-id", app, "--allowed-set", s2.hex(), "--min-threshold", str(cfg0["min_threshold"]),
                      "--max-amount", str(cfg0["max_amount_atomic"]), "--emergency", label="admin consumer-config (set 2 only)")
        c_changed = c.rc == 0
        _ok(rec, "consumer-config set 2 only", c)
        rec.check("CFG allows only set 2", [s2.hex()], _cfg(ctx).get("allowed_sets"))
        dr = ctx.dry_run(ctx.consume_call(p2.sb), label="dry run Consume (x2, C dropped set 1)")
        rec.note("dry_run_consume_x2", dr)
        rec.check("x2: consume simulated exit code once C drops set 1", cm.EXIT["SetNotAllowed"], dr["code"], reason=dr["reason"])
    finally:
        if c_changed:
            args = ["consumer-config", "--app-id", app]
            for s in cfg0["allowed_sets"]:
                args += ["--allowed-set", s]
            args += ["--min-threshold", str(cfg0["min_threshold"]), "--max-amount", str(cfg0["max_amount_atomic"]), "--emergency"]
            _ok(rec, "restore: consumer-config", ctx.admin(*args, label="admin consumer-config (restore)"))
        if p_dis1:
            _ok(rec, "restore: allow-set set 1", ctx.admin("allow-set", "--app-id", app, "--set-id", s1.hex(),
                                                           label="admin allow-set (restore set 1)"))
        if p_allowed2:
            _ok(rec, "restore: disallow-set set 2", ctx.admin("disallow-set", "--app-id", app, "--set-id", s2.hex(), "--emergency",
                                                              label="admin disallow-set (restore, set 2)"))
        rec.check("restored: APP sets", sets0, _app_sets(ctx, app))
        cfg1 = _cfg(ctx)
        rec.check("restored: CFG", [cfg0.get(k) for k in ("paused", "min_threshold", "max_amount_atomic", "allowed_sets")],
                  [cfg1.get(k) for k in ("paused", "min_threshold", "max_amount_atomic", "allowed_sets")])
    # With set 1 allowed in C again, x2 consumes.
    c = ctx.consume(p2, label="relayer consume (x2, C allows set 1 again)")
    rec.check("x2: consumed once C allows set 1 again", "consumed", c.stage, rc=c.rc)


# ------------------------------------------------------------------ ATT-016

def _monero_b58decode(addr):
    try:
        return ref.ref.base58_decode(addr)
    except Exception:
        return None


def att_016(ctx, rec):
    agr = ctx.agreement("att016", create=False)
    pk = ctx.package(agr, "att016")
    c = ctx.publish(pk, label="relayer publish (att016)")
    rec.check("relayer stage", "published", c.stage, rc=c.rc)
    tx = (c.json or {}).get("tx")
    t = ctx.rpc("getTransaction", [tx]) if tx else None
    raw = base64.b64decode(t[0]) if t else b""
    rec.note("tx", tx)
    rec.note("tx_bytes", len(raw))
    rec.check("getTransaction returned the transaction", True, len(raw) > 0)
    sub = ((c.json or {}).get("approvals") or {}).get("submitted") or []
    sel = [a for a in pk.approvals if a[0] in sub]
    msg = cm.msg_publish(pk.sb, sel)
    rec.check("the transaction carries the Publish message (statement bytes and the submitted approvals)", True, msg in raw,
              submitted=sub)
    rec.check("the statement bytes appear once", 1, raw.count(pk.sb))
    # Secrets and identifying data that must not be there.
    v = json.load(open(ref.VECTORS))
    (e,) = [e for e in v["address_valid"] if e["name"] == "addr-valid-synthetic-stagenet"]
    addr = ref.synthetic_address()
    needles = {"recipient address (text)": addr.encode(),
               "spend public key": bytes.fromhex(e["spend_public_key"]),
               "view public key": bytes.fromhex(e["view_public_key"])}
    dec = _monero_b58decode(addr)
    if dec:
        needles["recipient address (decoded bytes)"] = bytes(dec)
    for i in range(1, 7):
        needles[f"observer-{i} secret key"] = ref.secret(i)
    for k in list(needles):
        if k != "recipient address (text)":
            needles[k + " (hex text)"] = needles[k].hex().encode()
    found = sorted(k for k, n in needles.items() if n in raw)
    rec.note("scanned_for", sorted(needles))
    rec.check("no address, key or secret in the transaction", [], found)


# ------------------------------------------------------------------ ATT-017

def _measure(ctx, rec, what, st, sb, apps):
    call = ctx.publish_call(sb, apps)
    dr = ctx.dry_run(call, label=f"dry run Publish ({what})")
    rec.check(f"{what}: simulation applies", True, dr["applies"], reason=dr["reason"])
    res = ctx.send(call, label=f"send Publish ({what})")
    r = _st_records(ctx, st)
    ge = _gas_exec(res)
    m = {"metered_cycles": dr.get("metered_cycles"), "declared_gas": dr.get("declared_gas"), "wire_bytes": dr.get("wire_bytes"),
         "receipt": _rcpt(res), "gas_exec": ge, "tx_bytes": res.get("tx_bytes"), "block": res.get("block"),
         "message_bytes": len(cm.msg_publish(sb, apps)), "statement_bytes": len(sb)}
    rec.note(f"measure: {what}", m)
    rec.check(f"{what}: receipt success", True, _rcpt(res).get("success"))
    rec.check(f"{what}: VP published", ref.statement_hash(sb).hex(), (r["vp"] or {}).get("statement_hash"))
    rec.check(f"{what}: approval_count", len(apps), (r["vp"] or {}).get("approval_count"))
    cyc = ge if ge is not None else dr.get("metered_cycles")
    rec.check(f"{what}: measured cycles under 25% of the cap", True, cyc is not None and cyc < CAP // 4, cycles=cyc)
    return m


def att_017(ctx, rec):
    out = {}
    agr = ctx.agreement("att017-3", create=False)
    st, sb, sh = _stmt(ctx, agr, "att017-3")
    out["3 approvals"] = _measure(ctx, rec, "3 approvals", st, sb, ref.sign(sh, (1, 2, 3), "att017-3"))
    agr = ctx.agreement("att017-5", create=False)
    st, sb, sh = _stmt(ctx, agr, "att017-5")
    out["5 approvals"] = _measure(ctx, rec, "5 approvals", st, sb, ref.sign(sh, (1, 2, 3, 4, 5), "att017-5"))
    # Largest ids: a 128-byte app_id and 64-byte observer ids, five approvals.
    big_app = "xmr-attestation-pilot-alpha-largest-" + "x" * (128 - 36)
    ids = [(f"observer-{i}-" + "x" * 64)[:64] for i in range(1, 6)]
    keys = dict(ref.observers())
    obs = [(ids[i - 1], keys[f"observer-{i}"]) for i in range(1, 6)]
    sid = _register(ctx, rec, "att017-largest-ids", 17, obs=obs)
    _ensure_allowed(ctx, rec, big_app, sid, "att017 largest-ids set")
    agr = ctx.agreement("att017-largest", create=False, app_id=big_app, set_id=sid)
    st, sb, sh = _stmt(ctx, agr, "att017-largest")
    rec.check("largest ids: statement is 365 bytes", 365, len(sb))
    apps = _sign_ids(sh, [(ids[i - 1], i) for i in range(1, 6)], "att017-largest")
    rec.check("reference: largest-ids approvals valid", [5, None],
              list(ref.check_approvals(sh, apps, reg=ref.registry_bytes(3, obs, 17))))
    out["5 approvals, largest ids"] = _measure(ctx, rec, "5 approvals, largest ids", st, sb, apps)
    rec.note("measured_6_2", {k: {"cycles": v["gas_exec"], "metered": v["metered_cycles"], "declared_gas": v["declared_gas"],
                                  "tx_bytes": v["tx_bytes"], "message_bytes": v["message_bytes"],
                                  "declared_pct_of_cap": round(100 * (v["declared_gas"] or 0) / CAP, 1)}
                              for k, v in out.items()})


# ------------------------------------------------------------------ OUT-1, OUT-2

def _published(ctx, rec, label):
    agr = ctx.agreement(label, create=False)
    pk = ctx.package(agr, label, signers=(1, 2, 3))
    c = ctx.publish(pk, label=f"relayer publish ({label})")
    rec.check(f"{label}: published", "published", c.stage, rc=c.rc)
    return pk


def out_1(ctx, rec):
    pa = _published(ctx, rec, "out1-first")
    out0 = ctx.pkg_records(pa)["out"]
    agr = ctx.agreement("out1-second", create=False)
    pb = ctx.package(agr, "out1-second", signers=(1, 2, 3), txid=pa.st.txid, output_index=pa.st.output_index)
    rec.check("same output", [pa.st.txid, pa.st.output_index], [pb.st.txid, pb.st.output_index])
    c = ctx.publish(pb, label="relayer publish (reused output)")
    rec.note("relayer", c.json)
    call = ctx.publish_call(pb.sb, pb.approvals)
    dr = ctx.dry_run(call, label="dry run Publish (reused output)")
    rec.note("dry_run", dr)
    rec.check("simulated exit code", cm.EXIT["OutputAlreadyAttested"], dr["code"], reason=dr["reason"])
    res = ctx.send(call, label="send Publish on chain (reused output)")
    rec.note("on_chain", res)
    rec.check("on chain: receipt success", False, _rcpt(res).get("success"))
    r = ctx.pkg_records(pb)
    rec.note("readback", r)
    rec.check("on chain: no VP for the second agreement", None, r["vp"])
    rec.check("on chain: OUT unchanged (names the first VP)", out0, r["out"])
    rec.check("OUT names the first agreement's VP", _vp_b58(ctx, pa.st.app_id, pa.st.agreement_id), (r["out"] or {}).get("vp_account"))


def out_2(ctx, rec):
    app2 = "xmr-attestation-pilot-alpha-out2"
    pa = _published(ctx, rec, "out2-first")
    _ensure_allowed(ctx, rec, app2, ctx.set_id, "set 1 for the second app")
    ctrl = ctx.agreement("out2-control", create=False, app_id=app2)
    pc = ctx.package(ctrl, "out2-control", signers=(1, 2, 3))
    dr0 = ctx.dry_run(ctx.publish_call(pc.sb, pc.approvals), label="dry run Publish (second app, fresh output, control)")
    rec.note("dry_run_control", dr0)
    rec.check("control: second app accepts a fresh output", True, dr0["applies"], reason=dr0["reason"])
    agr = ctx.agreement("out2-second", create=False, app_id=app2)
    pb = ctx.package(agr, "out2-second", signers=(1, 2, 3), txid=pa.st.txid, output_index=pa.st.output_index)
    dr = ctx.dry_run(ctx.publish_call(pb.sb, pb.approvals), label="dry run Publish (second app, reused output)")
    rec.note("dry_run", dr)
    rec.check("simulated exit code", cm.EXIT["OutputAlreadyAttested"], dr["code"], reason=dr["reason"])


# ------------------------------------------------------------------ EXP-1 to EXP-3

def exp_1(ctx, rec):
    tries = []
    for n in range(1, 6):
        ctx.wait_blocks(1)                   # start right after a block, to simulate before the next
        h = ctx.height()
        agr = ctx.agreement(f"exp1-{n}", create=False, not_after=h + 1)
        st, sb, sh = _stmt(ctx, agr, f"exp1-{n}")
        apps = ref.sign(sh, (1, 2, 3), f"exp1-{n}")
        dr = ctx.dry_run(ctx.publish_call(sb, apps), label=f"dry run Publish (not_after = last block + 1, try {n})")
        h2 = ctx.height()
        tries.append({"try": n, "last_block": h, "not_after": h + 1, "height_after": h2, "dry_run": dr})
        if h2 == h:
            break
    rec.note("tries", tries)
    last = tries[-1]
    rec.check("no block landed between reading the height and simulating", last["last_block"], last["height_after"])
    rec.check("accepted at h = not_after (A5)", True, last["dry_run"]["applies"], code=last["dry_run"]["code"],
              reason=last["dry_run"]["reason"])


def exp_2(ctx, rec):
    h = ctx.height()
    agr = ctx.agreement("exp2", create=False, not_after=h)
    st, sb, sh = _stmt(ctx, agr, "exp2")
    dr = ctx.dry_run(ctx.publish_call(sb, ref.sign(sh, (1, 2, 3), "exp2")), label="dry run Publish (not_after = last block)")
    rec.note("dry_run", dr)
    rec.note("heights", {"last_block": h, "after": ctx.height()})
    rec.check("simulated exit code", cm.EXIT["Expired"], dr["code"], reason=dr["reason"])


def exp_3(ctx, rec):
    agr = ctx.agreement("exp3", not_after=U64_MAX)
    rec.check("create-agreement", 0, agr.create.rc, stage=agr.create.stage)
    pk = ctx.package(agr, "exp3")
    c = ctx.publish(pk, label="relayer publish (not_after = 2^64-1)")
    rec.check("published", "published", c.stage, rc=c.rc, detail=(c.json or {}).get("detail"))
    c2 = ctx.consume(pk, label="relayer consume (not_after = 2^64-1)")
    rec.check("consumed", "consumed", c2.stage, rc=c2.rc, detail=(c2.json or {}).get("detail"))
    r = ctx.pkg_records(pk)
    rec.note("readback", r)
    rec.check("VP not_after", U64_MAX, (r["vp"] or {}).get("not_after_lez_height"))
    rec.check("AGR not_after", U64_MAX, (r["agr"] or {}).get("not_after_lez_height"))
    rec.check("USED and ACT hold the hash", [0x24, pk.sh.hex(), 0x25, pk.sh.hex()],
              [(r["used"] or {}).get("tag"), (r["used"] or {}).get("statement_hash"),
               (r["act"] or {}).get("tag"), (r["act"] or {}).get("statement_hash")])


CASES = [
    ("ATT-002", att_002, False),
    ("ATT-004", att_004, False),
    ("ATT-006", att_006, False),
    ("ATT-007", att_007, False),
    ("ATT-008", att_008, True),
    ("ATT-009", att_009, False),
    ("ATT-012", att_012, False),
    ("ATT-013", att_013, False),
    ("ATT-014", att_014, False),
    ("ATT-015", att_015, True),
    ("ATT-016", att_016, False),
    ("ATT-017", att_017, False),
    ("OUT-1", out_1, False),
    ("OUT-2", out_2, False),
    ("EXP-1", exp_1, False),
    ("EXP-2", exp_2, False),
    ("EXP-3", exp_3, False),
]
