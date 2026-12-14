"""Programs ABI v2 cases (phase G design T3, review-security M2 fix 3, P03's on-chain B1):

- B1-1: a second SetConfig naming a different P exits BadConfig on chain; CFG keeps P.
- B1-2: a Consume naming a program other than CFG's P exits 83 AttestProgramMismatch on chain.
- DEP-6: the beaten sweep. On LEZ as released (published test accounts funded), a second process
  empties test account B between the sequencer's start and the sweep's send, and `init` refuses
  (InitIncomplete) and stops its sequencer. On the Nix LEZ (patch 0001) the accounts hold nothing,
  so there is nothing to take: a stranger holding B's published secret cannot pay one transfer.
"""
import json
import os
import re
import subprocess
import threading
import time
import urllib.request

from . import common as cm
from . import ref

PUB_A = ("7VDm7YRPvimbZgCzuFqCGf6RwPsTV3XY5W9DzT71oain", "10a26a9aec7d34b82364eeae45c5294dbb0a764b000b94eeb9b58511dc487c4d",
         10_000_000_000_000)
PUB_B = ("6AtC7ekAeMXh9QgiBoUnsb69SVEnCy9DMhCy4nmJDbkh", "717940b1cc55e5d6b2066dbf1d9a3f26f212f4db08d02388177fcfedd8a9be1b",
         20_000_000_000_000)
OTHER = ref.h("b1/not-a-program")


def _succ(res):
    return ((res or {}).get("receipt") or {}).get("success")


# ------------------------------------------------------------------ B1-1

def b1_1(ctx, rec):
    """A second SetConfig naming another P: BadConfig (81) in simulation and on chain; the CFG keeps P.
    Control: the same SetConfig naming P changes nothing, NoChange (9)."""
    cfg0 = ctx.record(ctx.C, cm.cfg_seed(ctx.app_id)) or {}
    rec.note("cfg_before", cfg0)
    rec.check("CFG bound to P before", ctx.P, cfg0.get("attest_program"))
    same = dict(app_id=ctx.app_id, min_threshold=cfg0.get("min_threshold"), max_amount=cfg0.get("max_amount_atomic"),
                sets=[bytes.fromhex(x) for x in cfg0.get("allowed_sets", [])])
    aw = ctx.admin_wallet()

    def call(p):
        return ctx.admin_call(ctx.C, cm.msg_set_config(same["app_id"], same["min_threshold"], same["max_amount"], same["sets"], p),
                              cm.cfg_seed(ctx.app_id))

    for name, p in (("C's own header", ctx.C), ("an id no program runs at", OTHER), ("the admin's account", ctx.admin_id)):
        dr = ctx.dry_run(call(p), payer=aw, label=f"dry run SetConfig naming {name}")
        rec.note(f"dry_run {name}", dr)
        rec.check(f"SetConfig naming {name}: simulated BadConfig", cm.EXIT["BadConfig"], dr["code"], reason=dr["reason"])
    res = ctx.send(call(OTHER), payer=aw, label="send SetConfig naming another P (allow revert)")
    rec.note("send_other", res)
    rec.check("sent SetConfig naming another P: in a block", True, bool(res.get("tx")) and res.get("block") is not None,
              tx=res.get("tx"), rc=res["rc"])
    rec.check("sent SetConfig naming another P: receipt not success", False, _succ(res), receipt=res.get("receipt"))
    rec.check("CFG unchanged after the on-chain refusal", cfg0, ctx.record(ctx.C, cm.cfg_seed(ctx.app_id)))
    dr = ctx.dry_run(call(ctx.P), payer=aw, label="dry run SetConfig naming P (control)")
    rec.note("dry_run control", dr)
    rec.check("control: SetConfig naming P with the same values: NoChange", cm.EXIT["NoChange"], dr["code"], reason=dr["reason"])


# ------------------------------------------------------------------ B1-2

def b1_2(ctx, rec):
    """Consume of a published package naming another program: exit 83 at stage 1, nothing written;
    then the relayer's Consume (naming P) consumes."""
    agr = ctx.agreement("b1-2")
    rec.check("create-agreement applied", 0, agr.create.rc, out=(agr.create.json or {}).get("stage"))
    pk = ctx.package(agr, "b1-2", signers=(1, 2, 3))
    c = ctx.publish(pk, label="relayer publish (b1-2)")
    rec.check("publish: relayer stage", "published", c.stage, rc=c.rc)
    before = ctx.pkg_records(pk)
    for name, p in (("C", ctx.C), ("an id no program runs at", OTHER), ("the zero id", bytes(32))):
        dr = ctx.dry_run(ctx.consume_call(pk.sb, attest_program=p), label=f"dry run Consume naming {name}")
        rec.note(f"dry_run {name}", dr)
        rec.check(f"Consume naming {name}: simulated AttestProgramMismatch (83)", 83, dr["code"], reason=dr["reason"])
    res = ctx.send(ctx.consume_call(pk.sb, attest_program=ctx.C), label="send Consume naming C (allow revert)")
    rec.note("send_c", res)
    rec.check("sent Consume naming C: in a block, receipt not success", [True, False],
              [bool(res.get("tx")) and res.get("block") is not None, _succ(res)], receipt=res.get("receipt"))
    after = ctx.pkg_records(pk)
    rec.check("no USED and no ACT after the refused Consume", [None, None], [after["used"], after["act"]])
    rec.check("VP unchanged", before["vp"], after["vp"])
    c = ctx.consume(pk, label="relayer consume (b1-2, names P)")
    rec.check("control: the relayer's Consume naming P consumes", "consumed", c.stage, rc=c.rc)
    fin = ctx.pkg_records(pk)
    rec.check("USED final and ACT written", [0x24, 0x25], [(fin["used"] or {}).get("tag"), (fin["act"] or {}).get("tag")])


# ------------------------------------------------------------------ DEP-6

def _rpc(port, method, params=None, timeout=2):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params if params is not None else []}).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{port}", body, {"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        reply = json.loads(r.read())
    if "error" in reply:
        raise RuntimeError(f"{method}: {reply['error']}")
    return reply["result"]


def _stranger_home(ctx, home, port, zone_hex):
    os.makedirs(home, mode=0o700)
    cfg = {"sequencer": {"sequencer_addr": f"http://127.0.0.1:{port}"}, "seq_poll_timeout": "1s",
           "seq_tx_poll_max_blocks": 120, "seq_poll_max_retries": 10, "seq_block_poll_max_amount": 100,
           "zone_id": zone_hex}
    ref.write_private(os.path.join(home, "wallet_config.json"), json.dumps(cfg, indent=2) + "\n")


def _wallet(ctx, wallet_bin, home, args, label, secret=False, timeout=300):
    return ctx.run([wallet_bin, *args], label, env=ctx.wallet_env(home), secret=secret, timeout=timeout)


def _stranger(ctx, out, port, wallet_bin, home, gate, deadline):
    """The second process: waits for the chain, imports B's published secret, sends B's funds to its
    own new account, and opens the gate once its transfer is in a block."""
    try:
        zone = None
        while time.time() < deadline:
            try:
                zone = _rpc(port, "getZoneId", timeout=1)
                break
            except Exception:
                time.sleep(0.05)
        if not zone:
            out["error"] = "the chain never answered"
            return
        out["answered_at"] = time.time()
        _stranger_home(ctx, home, port, zone)
        imp = _wallet(ctx, wallet_bin, home, ["account", "import", "public", "--secret", PUB_B[1]], "stranger: import B", secret=True)
        ref.write_private(home + ".first-run.txt", imp.stdout + imp.stderr)
        out["import_rc"] = imp.rc
        new = _wallet(ctx, wallet_bin, home, ["account", "new", "public", "--label", "stranger"], "stranger: account new", secret=True)
        ref.write_private(home + ".new.txt", new.stdout + new.stderr)
        m = re.search(r"account_id Public/(\w+)", new.stdout)
        out["stranger"] = m.group(1) if m else None
        out["b_before"] = int(_rpc(port, "getAccountBalance", [PUB_B[0]]))
        amount = PUB_B[2] - 10 ** 9
        out["amount"] = amount
        send = _wallet(ctx, wallet_bin, home, ["auth-transfer", "send", "--from", f"Public/{PUB_B[0]}", "--to",
                                               f"Public/{out['stranger']}", "--amount", str(amount)], "stranger: send B's funds")
        mt = re.search(r"Transaction hash is ([0-9a-f]{64})", send.stdout + send.stderr)
        out["send_rc"], out["tx"] = send.rc, (mt.group(1) if mt else None)
        out["send_tail"] = (send.stdout + send.stderr)[-300:]
        end = time.time() + 60
        while time.time() < end:
            out["b_nonce"] = int(_rpc(port, "getAccountsNonces", [[PUB_B[0]]])[0])
            if out["b_nonce"] > 0:
                break
            time.sleep(0.3)
        out["b_after"] = int(_rpc(port, "getAccountBalance", [PUB_B[0]]))
        out["stranger_balance"] = int(_rpc(port, "getAccountBalance", [out["stranger"]])) if out["stranger"] else None
        out["included_at"] = time.time()
    except Exception as e:  # recorded; the case's checks fail on it
        out["error"] = f"{type(e).__name__}: {e}"
    finally:
        if gate:
            open(gate, "w").close()


GATE_WALLET = """#!/bin/sh
# DEP-6: holds the sweep's first import until the stranger's transfer is in a block, so the
# order "start, a stranger empties B, the sweep sends" is fixed; then runs the real wallet.
case "$*" in
  *"account import public"*)
    i=0
    while [ ! -e '{gate}' ] && [ $i -lt 1200 ]; do /bin/sleep 0.1; i=$((i+1)); done ;;
esac
exec '{real}' "$@"
"""


def _listening(port):
    p = subprocess.run(["lsof", "-nP", f"-iTCP:{port}-{port + 1}", "-sTCP:LISTEN"], capture_output=True, text=True)
    return p.stdout.strip()


def _beaten_on_released(ctx, rec, released):
    port = ctx.port + 4
    root = os.path.join(os.path.dirname(ctx.root), "sweep-released")
    os.makedirs(root, mode=0o700, exist_ok=True)
    work = os.path.join(root, "work")
    os.makedirs(work, mode=0o700, exist_ok=True)
    gate = os.path.join(work, "gate")
    gbin = os.path.join(work, "gate-bin")
    os.makedirs(gbin, mode=0o700, exist_ok=True)
    os.symlink(os.path.join(released, "sequencer_service"), os.path.join(gbin, "sequencer_service"))
    wpath = os.path.join(gbin, "wallet")
    with open(wpath, "w") as f:
        f.write(GATE_WALLET.format(gate=gate, real=os.path.join(released, "wallet")))
    os.chmod(wpath, 0o700)
    name = "sweep-released"
    out = {}
    th = threading.Thread(target=_stranger, args=(ctx, out, port, os.path.join(released, "wallet"),
                                                   os.path.join(work, "stranger-wallet"), gate, time.time() + 300), daemon=True)
    th.start()
    argv = [os.path.join(ctx.tools_dir, "xmr-lez-admin"), "init", "--deployment", name, "--root", root, "--kind", "app-stagenet",
            "--port", str(port), "--block-interval", "2s", "--bin-dir", gbin]
    env = {k: v for k, v in os.environ.items() if k not in ("XMR_ALPHA_DIR",)}
    seq_home = os.path.join(root, "secrets", name, "sequencer")
    try:
        c = ctx.run(argv, "admin init (LEZ as released, stranger racing)", env=env, timeout=600)
    finally:
        th.join(timeout=120)
        if os.path.exists(os.path.join(seq_home, "sequencer.pid")):   # init stops it on failure; make sure
            ctx.run(["python3", "-I", os.path.join(ref.ALPHA, "lez/standalone/lez_standalone.py"), "stop", "--home", seq_home],
                    "lez_standalone stop (sweep-released)", timeout=60)
    j = c.json or {}
    rec.note("stranger", {k: v for k, v in out.items() if k != "send_tail"})
    rec.note("stranger_send_tail", out.get("send_tail"))
    rec.note("init", j)
    rec.check("stranger: no error", None, out.get("error"))
    rec.check("stranger: B funded as released before its send", PUB_B[2], out.get("b_before"))
    rec.check("stranger: its transfer of B's funds is in a block (B's nonce 1)", [0, True, 1],
              [out.get("send_rc"), bool(out.get("tx")), out.get("b_nonce")])
    rec.check("stranger: holds B's funds", out.get("amount"), out.get("stranger_balance"))
    rec.check("init refused: exit status not 0", True, c.rc != 0, rc=c.rc)
    rec.check("init refused: InitIncomplete", "InitIncomplete", j.get("code_name") or j.get("code"), stage=j.get("stage"))
    detail = j.get("detail") or c.stdout[-600:]
    rec.check("init names B and the stranger's send (nonce)", True, PUB_B[0] in detail and "nonce" in detail, detail=detail)
    dep = {}
    try:
        dep = json.load(open(os.path.join(root, name, "deployment.json")))
    except (OSError, ValueError):
        pass
    rec.check("deployment.json: init not complete", False, (dep.get("init") or {}).get("complete"), init=dep.get("init"))
    show = ctx.run([argv[0], "show", "--deployment", name, "--root", root], "admin show (beaten deployment)", env=env, timeout=60)
    rec.check("the beaten deployment is not used: show refuses", True, show.rc != 0, rc=show.rc,
              out=(show.json or {}).get("code_name") or show.stdout[-200:])
    rec.check("init stopped its sequencer: nothing listens", "", _listening(port))


def _nothing_on_nix(ctx, rec):
    """The main chain runs the Nix LEZ (patch 0001): both published accounts are absent (0, nonce 0),
    and a stranger holding B's secret cannot pay a one-unit transfer."""
    for aid, _, _ in (PUB_A, PUB_B):
        rec.check(f"Nix LEZ: {aid[:6]} balance and nonce", [0, 0], [ctx.balance(aid), ctx.nonce(aid)])
    home = os.path.join(ctx.secrets, "it-wallets", "dep6-stranger")
    os.makedirs(os.path.dirname(home), mode=0o700, exist_ok=True)
    _stranger_home(ctx, home, ctx.port, ctx.zone_id)
    w = os.path.join(ctx.lez_bin_dir, "wallet")
    imp = _wallet(ctx, w, home, ["account", "import", "public", "--secret", PUB_B[1]], "stranger: import B (Nix LEZ)", secret=True)
    ref.write_private(home + ".first-run.txt", imp.stdout + imp.stderr)
    rec.check("Nix LEZ: B's secret imports", 0, imp.rc)
    dr = _wallet(ctx, w, home, ["--dry-run", "auth-transfer", "send", "--from", f"Public/{PUB_B[0]}", "--to",
                                f"Public/{ctx.payer.account_id}", "--amount", "1"], "stranger: dry run 1 unit from B (Nix LEZ)")
    text = dr.stdout + dr.stderr
    rec.note("nix_dry_run_tail", text[-400:])
    rec.check("Nix LEZ: a one-unit transfer from B cannot be paid", True, "Can not pay" in text or "not pay" in text.lower(),
              rc=dr.rc)
    rec.check("Nix LEZ: B still 0, nonce 0", [0, 0], [ctx.balance(PUB_B[0]), ctx.nonce(PUB_B[0])])


def dep_6(ctx, rec):
    _nothing_on_nix(ctx, rec)
    released = getattr(ctx.runner.args, "released_lez_bin_dir", None) if ctx.runner else None
    rec.note("released_lez_bin_dir", released)
    if not released:
        rec.check("LEZ as released given (--released-lez-bin-dir) for the beaten sweep", True, False)
        return
    _beaten_on_released(ctx, rec, released)


CASES = [
    ("DEP-6", dep_6, False),
    ("B1-1", b1_1, False),
    ("B1-2", b1_2, False),
]
