"""Design 9.2 cases of agent cases-adm: ADM-1 to ADM-7, MAL-1, MAL-2, DEP-2, DEP-3, DEP-4.

Admin refusals are checked by simulation (raw instructions through the admin's wallet, 3.4),
as 9.2 says for every case not marked "on chain"; the admin tool's own output is recorded next
to them. Cases that need their own app use a private app id (adm3-app, adm5-app, adm7-app), so
they leave the shared app alone. DEP-3 and DEP-4 stop and restart the shared sequencer and are
therefore mutates_shared (they restore it before returning).

Helpers this module needed and pd.common / pd.chain do not have (proposals, see the report):
message encoders for CreateAgreement, AddSet, MarkOutput, Verify, Verified and Complete,
`_observers_file` for arbitrary observer lists, `_tool_tx`, `_admin_dry`, `_seq_pid`,
`_lsof_listen`, `_procs_under`, `_Squatter` and `_start_sequencer`.
"""
import http.server
import json
import os
import shutil
import socket
import subprocess
import threading
import time

from . import common as cm
from . import ref
from .chain import ALPHA, Call, parse_dry_run

ADM3_APP = "adm3-app"
ADM5_APP = "adm5-app"
ADM7_APP = "adm7-app"
LEZ_STANDALONE = os.path.join(ALPHA, "lez/standalone/lez_standalone.py")
SUCCESS_STAGES = {"published", "consumed", "applied", "already_applied", "already_published", "already_consumed", "ok"}


# ------------------------------------------------------------------ helpers (proposals)

def msg_create_agreement(app_id, agreement_id, recipient_commitment, amount, xmr_network, chain_id, confirmations,
                         set_id, not_after, action_ref, beneficiary) -> bytes:
    """ConsumerMsg::CreateAgreement (3.2, variant 5)."""
    return (cm.W().u8(5).string(app_id).fixed(cm.as_bytes32(agreement_id)).fixed(recipient_commitment).u64(amount)
            .u8(xmr_network).fixed(chain_id).u32(confirmations).fixed(cm.as_bytes32(set_id)).u64(not_after)
            .fixed(action_ref).fixed(cm.as_bytes32(beneficiary)).bytes())


def msg_mark_output(vp_account, xmr_network, txid, output_index, statement_hash) -> bytes:
    """AttestMsg::MarkOutput (3.1, variant 2)."""
    return (cm.W().u8(2).fixed(cm.as_bytes32(vp_account)).u8(xmr_network).fixed(txid).u32(output_index)
            .fixed(statement_hash).bytes())


def msg_verify(app_id, agreement_id, set_id, statement_hash, approvals) -> bytes:
    """AttestMsg::Verify (3.1, variant 3)."""
    w = cm.W().u8(3).string(app_id).fixed(cm.as_bytes32(agreement_id)).fixed(cm.as_bytes32(set_id)).fixed(statement_hash)
    return cm.wire_approvals(w, approvals).bytes()


def msg_verified(set_id, statement_hash, threshold, count) -> bytes:
    """AttestMsg::Verified (3.1, variant 4)."""
    return cm.W().u8(4).fixed(cm.as_bytes32(set_id)).fixed(statement_hash).u8(threshold).u8(count).bytes()


def msg_add_set(app_id, set_id, registry: bytes) -> bytes:
    """AttestMsg::AddSet (3.1, variant 7)."""
    return cm.W().u8(7).string(app_id).fixed(cm.as_bytes32(set_id)).vec(registry).bytes()


def msg_complete(app_id, agreement_id, statement_hash, action_ref, beneficiary, completed_at) -> bytes:
    """ConsumerMsg::Complete (3.2, variant 2)."""
    return (cm.W().u8(2).string(app_id).fixed(cm.as_bytes32(agreement_id)).fixed(statement_hash).fixed(action_ref)
            .fixed(cm.as_bytes32(beneficiary)).u64(completed_at).bytes())


def _observers_file(ctx, name, obs, threshold=3, epoch=1):
    """An observers file (bare set object) for any [(observer_id, pubkey)] list; returns (path, set_id bytes, registry)."""
    path = os.path.join(ctx.work, name)
    info = ref.observers_file(path, threshold=threshold, obs=obs, epoch=epoch)
    return path, bytes.fromhex(info["observer_set_id"]), bytes.fromhex(info["registry_hex"])


def _register(ctx, rec, label, epoch, threshold=3, obs=None):
    """register-set through the admin tool; returns the set id. Records a check that it applied."""
    path, sid, _ = _observers_file(ctx, f"observers-{label}.json", obs if obs is not None else ref.observers(), threshold, epoch)
    c = ctx.admin("register-set", "--observers", path, label=f"admin register-set ({label})")
    rec.check(f"register-set {label}: applied", [0, "applied"], [c.rc, c.stage])
    return sid


def _tool_tx(c):
    o = (c.json or {}).get("outcome") or {}
    return o.get("tx")


def _admin_dry(ctx, rec, name, call, want, payer=None):
    dr = ctx.dry_run(call, payer=payer or ctx.admin_wallet(), label=f"dry run {name}")
    rec.note(f"dry_run {name}", dr)
    rec.check(f"{name}: simulated exit code", want, dr["code"], reason=dr["reason"])
    return dr


def _tool_refused(rec, name, c, code_name):
    rec.note(f"tool {name}", c.json)
    rec.check(f"{name}: tool refuses locally {code_name}", [2, "refused_locally", code_name],
              [c.rc, c.stage, (c.json or {}).get("code_name")])
    rec.check(f"{name}: tool sent nothing", None, _tool_tx(c))


def _tx_log_lines(ctx):
    p = os.path.join(ctx.dep_dir, "tx-log.jsonl")
    if not os.path.exists(p):
        return 0
    with open(p) as f:
        return sum(1 for _ in f)


def _seq_pid(ctx):
    p = os.path.join(ctx.seq_home, "sequencer.pid")
    try:
        return int(open(p).read().strip())
    except (OSError, ValueError):
        return None


def _lsof_listen(args):
    p = subprocess.run(["lsof", "-nP", *args], capture_output=True, text=True)
    return p.stdout


def _ports_of(lsof_out):
    ports = set()
    for line in lsof_out.splitlines()[1:]:
        for tok in line.split():
            if tok.count(":") >= 1 and tok.rsplit(":", 1)[-1].isdigit() and "->" not in tok:
                ports.add(int(tok.rsplit(":", 1)[-1]))
    return sorted(ports)


def _procs_under(root):
    """[(pid, command)] of processes whose command line names `root` (excluding ps itself)."""
    p = subprocess.run(["ps", "-axww", "-o", "pid=,command="], capture_output=True, text=True)
    out = []
    for line in p.stdout.splitlines():
        line = line.strip()
        if root in line and "ps -axww" not in line:
            pid, _, cmd = line.partition(" ")
            out.append((int(pid), cmd.strip()))
    return out


def _start_sequencer(ctx, label, prefix=(), bin_dir=None):
    argv = list(prefix) + ["python3", "-I", LEZ_STANDALONE] + (["--bin-dir", bin_dir] if bin_dir else []) + \
        ["start", "--home", ctx.seq_home]
    c = ctx.run(argv, label, timeout=180)
    if c.rc == 0:
        ctx.sequencer_started = True
    return c


def _wait_up(ctx, rec, name, h_before):
    try:
        h = ctx.wait_height(h_before + 2, timeout=90)
        rec.check(f"{name}: chain resumed and produces blocks", True, h >= h_before + 2, heights=[h_before, h])
        return True
    except Exception as e:  # noqa: BLE001
        rec.check(f"{name}: chain resumed and produces blocks", True, False, error=str(e))
        return False


class _Squatter:
    """A plain HTTP listener on 127.0.0.1:port that answers JSON-RPC from a fixed table (DEP-4)."""

    def __init__(self, port, answers):
        answers = dict(answers)
        hits = self.hits = []

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                hits.append(("GET", self.path))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"OK")

            def do_POST(self):
                n = int(self.headers.get("content-length") or 0)
                try:
                    req = json.loads(self.rfile.read(n) or b"{}")
                except ValueError:
                    req = {}
                m = req.get("method")
                hits.append(("POST", m))
                if m in answers:
                    body = {"jsonrpc": "2.0", "id": req.get("id"), "result": answers[m]}
                else:
                    body = {"jsonrpc": "2.0", "id": req.get("id"), "error": {"code": -32601, "message": "method not found"}}
                data = json.dumps(body).encode()
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        class S(http.server.ThreadingHTTPServer):
            allow_reuse_address = True

        self.srv = S(("127.0.0.1", port), H)
        self.t = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.t.start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def _port_open(port):
    s = socket.socket()
    s.settimeout(1)
    try:
        s.connect(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


# ------------------------------------------------------------------ ADM-1

def adm_1(ctx, rec):
    """RegisterSet by the admin: SET read back; A4 (a declared signer actor that receives no message is accepted)."""
    # Through the admin tool (its call declares <ADMIN>@<P>:sign, which receives no message).
    path, sid, reg = _observers_file(ctx, "observers-adm1-tool.json", ref.observers(), 3, 101)
    c = ctx.admin("register-set", "--observers", path, label="admin register-set (adm1, epoch 101)")
    rec.note("tool", c.json)
    rec.check("tool: applied", [0, "applied"], [c.rc, c.stage])
    tx = _tool_tx(c)
    rc = ctx.receipt(tx) if tx else None
    rec.note("tool_receipt", rc)
    rec.check("tool: receipt success (A4)", True, (rc or {}).get("success"))
    s = ctx.record(ctx.P, cm.set_seed(sid))
    rec.note("set_readback_tool", s)
    rec.check("SET read back (tag 0x01, registry bytes = reference)", [0x01, reg.hex()], [(s or {}).get("tag"), (s or {}).get("registry")])

    # Raw, independent of the tool: root pda:<set_seed>, actor <ADMIN>@<P>:sign and nothing else.
    _, sid2, reg2 = _observers_file(ctx, "observers-adm1-raw.json", ref.observers(), 3, 102)
    call = ctx.admin_call(ctx.P, cm.msg_register_set(reg2), cm.set_seed(sid2))
    rec.note("raw_call_actors", [call.to] + call.actors)
    dr = ctx.dry_run(call, payer=ctx.admin_wallet(), label="dry run raw RegisterSet (adm1, epoch 102)")
    rec.note("raw_dry_run", dr)
    rec.check("raw: simulation applies", True, dr["applies"], reason=dr["reason"])
    res = ctx.send(call, payer=ctx.admin_wallet(), label="send raw RegisterSet (adm1, epoch 102)")
    rec.note("raw_on_chain", res)
    rec.check("raw: receipt success (A4)", True, (res.get("receipt") or {}).get("success"))
    s2 = ctx.record(ctx.P, cm.set_seed(sid2))
    rec.note("set_readback_raw", s2)
    rec.check("raw: SET read back (tag 0x01, registry bytes = reference)", [0x01, reg2.hex()],
              [(s2 or {}).get("tag"), (s2 or {}).get("registry")])


# ------------------------------------------------------------------ ADM-2

def adm_2(ctx, rec):
    """Every admin instruction signed by the relayer's key: NotAdmin (8)."""
    app = ctx.app_id
    sid = ctx.set_id
    aid = ref.h(f"adm2/{ctx.unique('agr')}")
    reg = ref.registry_bytes(3, ref.observers(), 201)
    sid_new = ref.set_id(reg)
    rp = ctx.relayer_wallet()
    rid = ctx.relayer_id
    st = ref.statement(aid, "adm2", sid)
    calls = [
        ("RegisterSet", ctx.admin_call(ctx.P, cm.msg_register_set(reg), cm.set_seed(sid_new), signer=rid)),
        ("AllowSet", ctx.admin_call(ctx.P, cm.msg_allow_set(app, sid), cm.set_seed(sid),
                                    extra=[cm.seed_arg(cm.app_seed(app))], signer=rid)),
        ("DisallowSet", ctx.admin_call(ctx.P, cm.msg_disallow_set(app, sid), cm.app_seed(app), signer=rid)),
        ("SetAppPaused", ctx.admin_call(ctx.P, cm.msg_set_app_paused(app, True), cm.app_seed(app), signer=rid)),
        ("SetConfig", ctx.admin_call(ctx.C, cm.msg_set_config(app, 3, 10 ** 12, [sid]), cm.cfg_seed(app), signer=rid)),
        ("SetPaused", ctx.admin_call(ctx.C, cm.msg_set_paused(app, True), cm.cfg_seed(app), signer=rid)),
        ("CreateAgreement", ctx.admin_call(
            ctx.C, msg_create_agreement(app, aid, st.recipient_commitment, st.amount_atomic, st.xmr_network, st.xmr_chain_id,
                                        st.confirmations_required, sid, st.not_after_lez_height, cm.action_reference(aid),
                                        ctx.admin_id),
            cm.agr_seed(app, aid), extra=[cm.CLOCK_ARG], signer=rid)),
        ("BlockAgreement", ctx.admin_call(ctx.C, cm.msg_block_agreement(app, aid), cm.used_seed(app, aid), signer=rid)),
    ]
    for name, call in calls:
        _admin_dry(ctx, rec, f"{name} signed by the relayer", call, cm.EXIT["NotAdmin"], payer=rp)


# ------------------------------------------------------------------ ADM-3

def adm_3(ctx, rec):
    """register twice (60); t = 6 of n = 11 (62); allow an unregistered set (61); a fifth set (63);
    disallow or pause an unknown app (64); an unchanged pause (9)."""
    app = ctx.app_id
    # register twice: the shared 3-of-5 set is registered at setup.
    reg1 = ref.registry_bytes()
    _admin_dry(ctx, rec, "RegisterSet of a registered set", ctx.admin_call(ctx.P, cm.msg_register_set(reg1), cm.set_seed(ctx.set_id)),
               cm.EXIT["SetAlreadyRegistered"])
    obs_path = ctx.setup["observers"]["path"]
    c = ctx.admin("register-set", "--observers", obs_path, label="admin register-set (registered set again)")
    rec.note("tool register-set again", {"rc": c.rc, "stage": c.stage, "tx": _tool_tx(c)})

    # t = 6 of n = 11
    obs11 = ref.observers(11)
    reg6 = ref.registry_bytes(6, obs11, 1)
    sid6 = ref.set_id(reg6)
    _admin_dry(ctx, rec, "RegisterSet t=6 of n=11", ctx.admin_call(ctx.P, cm.msg_register_set(reg6), cm.set_seed(sid6)),
               cm.EXIT["ThresholdAboveCap"])
    p6, _, _ = _observers_file(ctx, "observers-adm3-t6.json", obs11, 6, 1)
    c = ctx.admin("register-set", "--observers", p6, label="admin register-set (t=6 of n=11)")
    _tool_refused(rec, "register-set t=6 of n=11", c, "ThresholdAboveCap")

    # allow an unregistered set
    unreg = ref.set_id(ref.registry_bytes(3, ref.observers(), 399))
    _admin_dry(ctx, rec, "AllowSet of an unregistered set",
               ctx.admin_call(ctx.P, cm.msg_allow_set(ADM3_APP, unreg), cm.set_seed(unreg), extra=[cm.seed_arg(cm.app_seed(ADM3_APP))]),
               cm.EXIT["UnknownObserverSet"])
    c = ctx.admin("allow-set", "--app-id", ADM3_APP, "--set-id", unreg.hex(), label="admin allow-set (unregistered set)")
    _tool_refused(rec, "allow-set unregistered", c, "UnknownObserverSet")

    # a fifth set: adm3-app gets the shared set and three more, then a fifth is refused.
    sets = [ctx.set_id] + [_register(ctx, rec, f"adm3-e{e}", e) for e in (301, 302, 303, 304)]
    for s in sets[:4]:
        c = ctx.admin("allow-set", "--app-id", ADM3_APP, "--set-id", s.hex(), label=f"admin allow-set ({ADM3_APP})")
        rec.check(f"allow-set {s.hex()[:8]} on {ADM3_APP}: applied", [0, "applied"], [c.rc, c.stage])
    a = ctx.record(ctx.P, cm.app_seed(ADM3_APP))
    rec.note("app_readback_4_sets", a)
    rec.check(f"{ADM3_APP}: APP lists 4 sets", sorted(s.hex() for s in sets[:4]),
              sorted(x["observer_set_id"] for x in (a or {}).get("sets", [])))
    _admin_dry(ctx, rec, "AllowSet of a fifth set",
               ctx.admin_call(ctx.P, cm.msg_allow_set(ADM3_APP, sets[4]), cm.set_seed(sets[4]),
                              extra=[cm.seed_arg(cm.app_seed(ADM3_APP))]),
               cm.EXIT["AllowListFull"])
    c = ctx.admin("allow-set", "--app-id", ADM3_APP, "--set-id", sets[4].hex(), label="admin allow-set (fifth set)")
    _tool_refused(rec, "allow-set fifth set", c, "AllowListFull")

    # disallow or pause an unknown app
    unknown = "adm3-unknown-app"
    _admin_dry(ctx, rec, "DisallowSet for an unknown app",
               ctx.admin_call(ctx.P, cm.msg_disallow_set(unknown, ctx.set_id), cm.app_seed(unknown)), cm.EXIT["UnknownApp"])
    _admin_dry(ctx, rec, "SetAppPaused for an unknown app",
               ctx.admin_call(ctx.P, cm.msg_set_app_paused(unknown, True), cm.app_seed(unknown)), cm.EXIT["UnknownApp"])
    c = ctx.admin("disallow-set", "--app-id", unknown, "--set-id", ctx.set_id.hex(), label="admin disallow-set (unknown app)")
    _tool_refused(rec, "disallow-set unknown app", c, "UnknownApp")
    c = ctx.admin("pause-app", "--app-id", unknown, label="admin pause-app (unknown app)")
    _tool_refused(rec, "pause-app unknown app", c, "UnknownApp")

    # an unchanged pause: adm3-app is not paused; the shared CFG is unpaused at setup.
    _admin_dry(ctx, rec, "SetAppPaused(false) on an unpaused app",
               ctx.admin_call(ctx.P, cm.msg_set_app_paused(ADM3_APP, False), cm.app_seed(ADM3_APP)), cm.EXIT["NoChange"])
    cfg = ctx.record(ctx.C, cm.cfg_seed(app))
    rec.note("shared_cfg", cfg)
    _admin_dry(ctx, rec, "SetPaused(current flag) on the consumer",
               ctx.admin_call(ctx.C, cm.msg_set_paused(app, bool((cfg or {}).get("paused"))), cm.cfg_seed(app)), cm.EXIT["NoChange"])
    c = ctx.admin("unpause-app", "--app-id", ADM3_APP, label="admin unpause-app (already unpaused)")
    rec.note("tool unpause-app unchanged", {"rc": c.rc, "stage": c.stage, "tx": _tool_tx(c)})


# ------------------------------------------------------------------ ADM-4

def adm_4(ctx, rec):
    """Test-vector keys on a stagenet deployment, a non-test key on a throwaway one: refused before sending."""
    # (b) throwaway: observers 1-4 test keys plus one key from a secret that is not [i; 32] nor in alpha/vectors.
    obs = ref.observers(4) + [("observer-5", ref.ref.bip340_pubkey(ref.h("adm4/non-test-observer")))]
    path, sid, _ = _observers_file(ctx, "observers-adm4-nontest.json", obs, 3, 401)
    n0 = _tx_log_lines(ctx)
    bal0 = ctx.balance(ctx.admin_id)
    c = ctx.admin("register-set", "--observers", path, label="admin register-set (non-test key on throwaway)")
    _tool_refused(rec, "throwaway, non-test key", c, "NonTestKeyOnThrowaway")
    rec.check("throwaway: nothing logged in tx-log.jsonl", n0, _tx_log_lines(ctx))
    rec.check("throwaway: admin balance unchanged", bal0, ctx.balance(ctx.admin_id))
    rec.check("throwaway: no SET", None, ctx.record(ctx.P, cm.set_seed(sid)))

    # (a) stagenet: the same chain and accounts described by a deployment.json of kind stagenet, under a
    # scratch alpha/ (--alpha), so nothing under the real alpha/run is read or written.
    fake = os.path.join(ctx.work, "adm4-alpha")
    lez_root = os.path.join(fake, "run", "lez")
    dep_dir = os.path.join(lez_root, ctx.name)
    os.makedirs(dep_dir, mode=0o700, exist_ok=True)
    os.makedirs(os.path.join(lez_root, "secrets", ctx.name), mode=0o700, exist_ok=True)
    if not os.path.isdir(os.path.join(fake, "vectors")):
        shutil.copytree(os.path.join(ALPHA, "vectors"), os.path.join(fake, "vectors"))
    dep = json.load(open(os.path.join(ctx.dep_dir, "deployment.json")))
    dep["kind"] = "stagenet"
    ref.write_private(os.path.join(dep_dir, "deployment.json"), json.dumps(dep, indent=2) + "\n")
    rec.note("stagenet_view", {"alpha": fake, "kind": dep["kind"], "port": dep.get("port")})
    path2, sid2, _ = _observers_file(ctx, "observers-adm4-vectors.json", ref.observers(), 3, 402)
    n0, bal0 = _tx_log_lines(ctx), ctx.balance(ctx.admin_id)
    argv = [os.path.join(ctx.tools_dir, "xmr-lez-admin"), "register-set", "--deployment", ctx.name, "--alpha", fake,
            "--observers", path2]
    c = ctx.run(argv, "admin register-set (test keys on a stagenet deployment)")
    _tool_refused(rec, "stagenet, test-vector keys", c, "TestKeyOnRealDeployment")
    rec.check("stagenet: nothing logged in either tx-log.jsonl", [n0, False],
              [_tx_log_lines(ctx), os.path.exists(os.path.join(dep_dir, "tx-log.jsonl"))])
    rec.check("stagenet: admin balance unchanged", bal0, ctx.balance(ctx.admin_id))
    rec.check("stagenet: no SET", None, ctx.record(ctx.P, cm.set_seed(sid2)))
    rec.check("stagenet: scratch ledger not written", False, os.path.exists(os.path.join(lez_root, "registered-sets.jsonl")))


# ------------------------------------------------------------------ ADM-5

def adm_5(ctx, rec):
    """consumer-config creates CFG paused; unpause, pause, reconfigure: still paused; only consumer-unpause clears it."""
    sid = ctx.set_id.hex()

    def cfg():
        return ctx.record(ctx.C, cm.cfg_seed(ADM5_APP))

    rec.check("no CFG before", None, cfg())
    c = ctx.admin("consumer-config", "--app-id", ADM5_APP, "--allowed-set", sid, "--min-threshold", "3", "--max-amount",
                  "1000000000000", label="admin consumer-config (first)")
    rec.check("consumer-config (first): applied", [0, "applied"], [c.rc, c.stage])
    r1 = cfg()
    rec.note("cfg_after_first_config", r1)
    rec.check("CFG.paused after the first consumer-config", True, (r1 or {}).get("paused"))
    rec.check("CFG values after the first consumer-config", [3, 10 ** 12, [sid]],
              [(r1 or {}).get("min_threshold"), (r1 or {}).get("max_amount_atomic"), (r1 or {}).get("allowed_sets")])
    c = ctx.admin("consumer-unpause", "--app-id", ADM5_APP, "--reason", "adm5", label="admin consumer-unpause")
    rec.check("consumer-unpause: applied", [0, "applied"], [c.rc, c.stage])
    rec.check("CFG.paused after consumer-unpause", False, (cfg() or {}).get("paused"))
    c = ctx.admin("consumer-pause", "--app-id", ADM5_APP, "--reason", "adm5", label="admin consumer-pause")
    rec.check("consumer-pause: applied", [0, "applied"], [c.rc, c.stage])
    rec.check("CFG.paused after consumer-pause", True, (cfg() or {}).get("paused"))
    c = ctx.admin("consumer-config", "--app-id", ADM5_APP, "--allowed-set", sid, "--min-threshold", "2", "--max-amount",
                  "5000000000000", label="admin consumer-config (new values)")
    rec.check("consumer-config (new values): applied", [0, "applied"], [c.rc, c.stage])
    r4 = cfg()
    rec.note("cfg_after_last_config", r4)
    rec.check("CFG.paused still true after the last consumer-config", True, (r4 or {}).get("paused"))
    rec.check("CFG new values stored", [2, 5 * 10 ** 12, [sid]],
              [(r4 or {}).get("min_threshold"), (r4 or {}).get("max_amount_atomic"), (r4 or {}).get("allowed_sets")])


# ------------------------------------------------------------------ ADM-6

def adm_6(ctx, rec):
    """block-agreement: published unconsumed (0x26, consume blocked, forced 82, status blocked); again (9);
    consumed (refused locally, forced 70); relayer-signed BlockAgreement (8)."""
    app = ctx.app_id
    agr = ctx.agreement("adm6-blocked")
    pk = ctx.package(agr, "adm6-blocked")
    c = ctx.publish(pk, label="relayer publish (adm6 blocked)")
    rec.check("publish: published", "published", c.stage, rc=c.rc)
    c = ctx.admin("block-agreement", "--app-id", app, "--agreement", agr.hex, "--reason", "adm6 test block",
                  label="admin block-agreement")
    rec.note("tool block", c.json)
    rec.check("block-agreement: applied", [0, "applied"], [c.rc, c.stage])
    r = ctx.pkg_records(pk)
    rec.note("readback_after_block", r)
    rec.check("USED reads back tag 0x26", 0x26, (r["used"] or {}).get("tag"))
    rec.check("no ACT", None, r["act"])
    bal0 = ctx.balance(ctx.relayer_id)
    c = ctx.consume(pk, label="relayer consume (blocked)")
    rec.note("relayer consume blocked", c.json)
    rec.check("relayer consume: blocked, AgreementBlocked, nothing sent", ["blocked", cm.EXIT["AgreementBlocked"], None],
              [c.stage, c.code, (c.json or {}).get("tx")])
    rec.check("relayer balance unchanged", bal0, ctx.balance(ctx.relayer_id))
    call = ctx.consume_call(pk.sb)
    dr = ctx.dry_run(call, label="dry run Consume (blocked)")
    rec.note("dry_run consume blocked", dr)
    rec.check("forced: simulated exit code AgreementBlocked", cm.EXIT["AgreementBlocked"], dr["code"], reason=dr["reason"])
    res = ctx.send(call, label="send Consume on chain (blocked)")
    rec.note("on_chain consume blocked", res)
    rec.check("forced on chain: receipt success", False, (res.get("receipt") or {}).get("success"))
    r2 = ctx.pkg_records(pk)
    rec.check("records unchanged after forced consume", [r["used"], r["act"], r["vp"]], [r2["used"], r2["act"], r2["vp"]])
    s = ctx.relayer("status", "--app-id", app, "--agreement-id", agr.hex, label="relayer status (blocked)")
    rec.note("status blocked", s.json)
    rec.check("status: consume stage blocked", "blocked", ((s.json or {}).get("consume") or {}).get("stage"))

    # again
    _admin_dry(ctx, rec, "BlockAgreement again", ctx.admin_call(ctx.C, cm.msg_block_agreement(app, agr.id), cm.used_seed(app, agr.id)),
               cm.EXIT["NoChange"])
    c = ctx.admin("block-agreement", "--app-id", app, "--agreement", agr.hex, "--reason", "adm6 again",
                  label="admin block-agreement (again)")
    rec.note("tool block again", {"rc": c.rc, "stage": c.stage, "code_name": (c.json or {}).get("code_name"), "tx": _tool_tx(c)})

    # consumed
    agr2 = ctx.agreement("adm6-consumed")
    pk2 = ctx.package(agr2, "adm6-consumed")
    c = ctx.publish(pk2, label="relayer publish (adm6 consumed)")
    rec.check("consumed agreement: published", "published", c.stage, rc=c.rc)
    c = ctx.consume(pk2, label="relayer consume (adm6 consumed)")
    rec.check("consumed agreement: consumed", "consumed", c.stage, rc=c.rc)
    c = ctx.admin("block-agreement", "--app-id", app, "--agreement", agr2.hex, "--reason", "adm6 consumed",
                  label="admin block-agreement (consumed)")
    _tool_refused(rec, "block-agreement of a consumed agreement", c, "AlreadyConsumed")
    _admin_dry(ctx, rec, "BlockAgreement of a consumed agreement",
               ctx.admin_call(ctx.C, cm.msg_block_agreement(app, agr2.id), cm.used_seed(app, agr2.id)), cm.EXIT["AlreadyConsumed"])
    rec.check("consumed agreement: USED still a consumption", 0x24, (ctx.record(ctx.C, cm.used_seed(app, agr2.id)) or {}).get("tag"))

    # relayer-signed
    agr3 = ref.h(f"adm6/{ctx.unique('relayer-signed')}")
    _admin_dry(ctx, rec, "BlockAgreement signed by the relayer",
               ctx.admin_call(ctx.C, cm.msg_block_agreement(app, agr3), cm.used_seed(app, agr3), signer=ctx.relayer_id),
               cm.EXIT["NotAdmin"], payer=ctx.relayer_wallet())


# ------------------------------------------------------------------ ADM-7

def _stranded_ids(c):
    return sorted(x.get("agreement_id") for x in ((c.json or {}).get("stranded") or []))


def adm_7(ctx, rec):
    """disallow-set and consumer-config that would strand agreements: refused with the list; go through with --emergency."""
    s7 = _register(ctx, rec, "adm7", 701)
    s1 = ctx.set_id
    for args, what in ((["allow-set", "--app-id", ADM7_APP, "--set-id", s7.hex()], "allow-set"),
                       (["consumer-config", "--app-id", ADM7_APP, "--allowed-set", s7.hex(), s1.hex(), "--min-threshold", "3",
                         "--max-amount", "10000000000000"], "consumer-config")):
        c = ctx.admin(*args, label=f"admin {what} ({ADM7_APP})")
        rec.check(f"{what} {ADM7_APP}: applied", [0, "applied"], [c.rc, c.stage])
    a = ctx.agreement("adm7-published", app_id=ADM7_APP, set_id=s7)
    rec.check("agreement A created", 0, a.create.rc)
    b = ctx.agreement("adm7-unpublished", app_id=ADM7_APP, set_id=s7)
    rec.check("agreement B created", 0, b.create.rc)
    pa = ctx.package(a, "adm7-published")
    res = ctx.send(ctx.publish_call(pa.sb, pa.approvals), label="send Publish (adm7 A)")
    rec.check("A published (receipt success, VP present)", [True, 0x11],
              [(res.get("receipt") or {}).get("success"), (ctx.record(ctx.P, cm.vp_seed(ADM7_APP, a.id)) or {}).get("tag")])

    # disallow-set: B (bound, unexpired, no VP) is stranded.
    c = ctx.admin("disallow-set", "--app-id", ADM7_APP, "--set-id", s7.hex(), label="admin disallow-set (would strand)")
    rec.note("disallow refused", c.json)
    rec.check("disallow-set refused WouldStrandAgreements", [2, "refused_locally", "WouldStrandAgreements"],
              [c.rc, c.stage, (c.json or {}).get("code_name")])
    rec.check("disallow-set lists B (no VP), not A", [b.hex], _stranded_ids(c))
    rec.check("disallow-set refused: nothing sent", None, _tool_tx(c))
    rec.check("APP still lists the set", True,
              s7.hex() in [x["observer_set_id"] for x in (ctx.record(ctx.P, cm.app_seed(ADM7_APP)) or {}).get("sets", [])])
    c = ctx.admin("disallow-set", "--app-id", ADM7_APP, "--set-id", s7.hex(), "--emergency", label="admin disallow-set --emergency")
    rec.note("disallow emergency", c.json)
    rec.check("disallow-set --emergency: applied", [0, "applied"], [c.rc, c.stage])
    rec.check("disallow-set --emergency still lists B", [b.hex], _stranded_ids(c))
    rec.check("APP no longer lists the set", False,
              s7.hex() in [x["observer_set_id"] for x in (ctx.record(ctx.P, cm.app_seed(ADM7_APP)) or {}).get("sets", [])])

    # consumer-config dropping s7: A (VP, no USED) is stranded.
    args = ["consumer-config", "--app-id", ADM7_APP, "--allowed-set", s1.hex(), "--min-threshold", "3", "--max-amount", "10000000000000"]
    c = ctx.admin(*args, label="admin consumer-config dropping the set (would strand)")
    rec.note("config refused", c.json)
    rec.check("consumer-config refused WouldStrandAgreements", [2, "refused_locally", "WouldStrandAgreements"],
              [c.rc, c.stage, (c.json or {}).get("code_name")])
    rec.check("consumer-config lists A (VP, no USED)", True, a.hex in _stranded_ids(c), listed=_stranded_ids(c))
    rec.check("consumer-config refused: nothing sent", None, _tool_tx(c))
    rec.check("CFG still allows the set", True, s7.hex() in ((ctx.record(ctx.C, cm.cfg_seed(ADM7_APP)) or {}).get("allowed_sets") or []))
    c = ctx.admin(*args, "--emergency", label="admin consumer-config dropping the set --emergency")
    rec.note("config emergency", c.json)
    rec.check("consumer-config --emergency: applied", [0, "applied"], [c.rc, c.stage])
    rec.check("CFG allowed_sets after --emergency", [s1.hex()], (ctx.record(ctx.C, cm.cfg_seed(ADM7_APP)) or {}).get("allowed_sets"))


# ------------------------------------------------------------------ MAL-1, MAL-2

def mal_1(ctx, rec):
    """Not Borsh, unknown variant: BadMessage (1); Read as root, internal messages as root: BadSender (3)."""
    app = ctx.app_id
    aid = ref.h(f"mal1/{ctx.unique('agr')}")
    sh = ref.h("mal1/statement-hash")
    txid = ref.h("mal1/txid")
    vp_acct = cm.pda(ctx.P, cm.vp_seed(app, aid))
    P, C = ctx.P, ctx.C
    cases = [
        ("P: not Borsh (Publish, short vec)", P, b"\x01\xff\xff", cm.vp_seed(app, aid), [], "BadMessage"),
        ("P: not Borsh (Read + trailing byte)", P, b"\x00\x00", cm.app_seed(app), [], "BadMessage"),
        ("P: empty message", P, b"", cm.app_seed(app), [], "BadMessage"),
        ("C: not Borsh (Consume, short vec)", C, b"\x01\xff", cm.used_seed(app, aid), [], "BadMessage"),
        ("P: unknown variant 10", P, b"\x0a", cm.app_seed(app), [], "BadMessage"),
        ("C: unknown variant 7", C, b"\x07", cm.cfg_seed(app), [], "BadMessage"),
        ("P: Read as root", P, cm.msg_read(), cm.vp_seed(app, aid), [], "BadSender"),
        ("C: Read as root", C, cm.msg_read(), cm.used_seed(app, aid), [], "BadSender"),
        ("P: Verified as root at VP", P, msg_verified(ctx.set_id, sh, 3, 3), cm.vp_seed(app, aid), [], "BadSender"),
        ("P: AddSet as root at APP", P, msg_add_set(app, ctx.set_id, ref.registry_bytes()), cm.app_seed(app), [], "BadSender"),
        ("P: MarkOutput as root at OUT", P, msg_mark_output(vp_acct, 1, txid, 0, sh), cm.out_seed(1, txid, 0), [], "BadSender"),
        ("P: Verify as root at APP", P, msg_verify(app, aid, ctx.set_id, sh, []), cm.app_seed(app), [], "BadSender"),
        ("C: Complete as root at ACT", C, msg_complete(app, aid, sh, cm.action_reference(aid), ctx.admin_id, 5),
         cm.act_seed(app, aid), [], "BadSender"),
    ]
    for name, prog, msg, to_seed, extra, want in cases:
        dr = ctx.dry_run(Call(prog, msg, cm.seed_arg(to_seed), list(extra)), label=f"dry run {name}")
        rec.note(f"dry_run {name}", dr)
        rec.check(f"{name}: simulated exit code", cm.EXIT[want], dr["code"], reason=dr["reason"])


def mal_2(ctx, rec):
    """Publish at the VP account of another agreement: BadAccount (4)."""
    x = ctx.agreement("mal2-x", create=False)
    y = ctx.agreement("mal2-y", create=False)
    pk = ctx.package(x, "mal2-x", signers=(1, 2, 3))
    call = ctx.publish_call(pk.sb, pk.approvals)
    call.to = cm.seed_arg(cm.vp_seed(ctx.app_id, y.id))
    dr = ctx.dry_run(call, label="dry run Publish at another agreement's VP")
    rec.note("dry_run", dr)
    rec.check("simulated exit code", cm.EXIT["BadAccount"], dr["code"], reason=dr["reason"])


# ------------------------------------------------------------------ DEP-2

def dep_2(ctx, rec):
    """UpdateHeader on an immutable header: refused (settles the help text, 2.5; A7 second half)."""
    deploy = ctx.setup["deploy"]["programs"]
    other_first = deploy["consumer"]["segments"][0]
    before = ctx.header(ctx.P)
    rec.note("header_before", before)
    aw = ctx.admin_wallet()
    base = ["program-loader", "update-header", "--header", f"Public/{ctx.P}", "--first-segment", other_first,
            "--payer", f"Public/{ctx.admin_id}"]
    c = ctx.run(ctx.wallet_argv(["--dry-run"] + base), "wallet --dry-run program-loader update-header (P)",
                env=ctx.wallet_env(aw.home), timeout=180)
    dr = parse_dry_run(c.stdout + "\n" + c.stderr)
    dr["rc"] = c.rc
    dr["tail"] = (c.stdout + c.stderr)[-600:]
    rec.note("dry_run", dr)
    rec.check("simulation refuses UpdateHeader", True, dr["applies"] is False or c.rc != 0, applies=dr["applies"], rc=c.rc)
    rec.check("refusal is the loader's immutability assert", True, "immutable" in (c.stdout + c.stderr), tail=dr["tail"][-300:])
    c2 = ctx.run(ctx.wallet_argv(["--allow-revert"] + base), "wallet program-loader update-header on chain (P)",
                 env=ctx.wallet_env(aw.home), timeout=300)
    res = ctx._send_result(c2)
    rec.note("on_chain", res)
    rec.check("on chain: receipt success false (or not sent)", True,
              (res.get("receipt") or {}).get("success") is False or res.get("tx") is None, tx=res.get("tx"))
    after = ctx.header(ctx.P)
    rec.note("header_after", after)
    rec.check("header unchanged (immutable, image id, first segment)", before, after)


# ------------------------------------------------------------------ DEP-3

def dep_3(ctx, rec):
    """Port and process hygiene; the copied binaries run with the build tree hidden (A11)."""
    P = ctx.port
    pid = _seq_pid(ctx)
    rec.note("sequencer_pid", pid)
    tcp = _lsof_listen(["-a", "-p", str(pid), "-iTCP", "-sTCP:LISTEN"]) if pid else ""
    udp = _lsof_listen(["-a", "-p", str(pid), "-iUDP"]) if pid else ""
    rec.note("lsof_sequencer_tcp_listen", tcp)
    rec.note("lsof_sequencer_udp", udp)
    rec.check("during the run the sequencer listens on exactly P and P+1", [P, P + 1], _ports_of(tcp))
    rec.check("during the run the sequencer has no UDP socket", "", udp.strip())
    rng = _lsof_listen([f"-iTCP:18800-18899", "-sTCP:LISTEN"])
    ours_rng = [ln for ln in rng.splitlines()[1:] if ln.split()[1] == str(pid)] if pid else []
    rec.note("lsof_18800_18899_during", rng)
    rec.check("in 18800-18899 the sequencer's listeners are on P and P+1 only", [P, P + 1], _ports_of("h\n" + "\n".join(ours_rng)))
    procs = _procs_under(ctx.root)
    rec.note("processes_naming_root_during", procs)
    kinds = sorted({os.path.basename(cmd.split()[0]) for _, cmd in procs})
    rec.check("during: only our sequencer_service runs (no wallet, no r0vm)", ["sequencer_service"], kinds)

    copy = os.path.join(ctx.work, "bin-a11")
    os.makedirs(copy, mode=0o700, exist_ok=True)
    for b in ("sequencer_service", "wallet"):
        shutil.copy2(os.path.join(ctx.lez_bin_dir, b), os.path.join(copy, b))
    h0 = ctx.height()
    st = ctx.stop()
    rec.note("stop", st.stdout.strip())
    rec.check("stop: rc 0", 0, st.rc)
    time.sleep(1)
    left = _lsof_listen([f"-iTCP:{P}-{P + 1}", "-sTCP:LISTEN"])
    rec.check("after stop nothing listens on P, P+1", "", left.strip())
    rng2 = _lsof_listen([f"-iTCP:18800-18899", "-sTCP:LISTEN"])
    rec.note("lsof_18800_18899_after_stop (other agents' chains may be listed)", rng2)
    rec.check("after stop none of 18800-18899's listeners is ours", [], [ln for ln in rng2.splitlines()[1:] if ctx.root in ln
                                                                         or (pid and ln.split()[1] == str(pid))])
    procs2 = _procs_under(ctx.root)
    rec.note("processes_naming_root_after_stop", procs2)
    rec.check("after stop no sequencer_service, wallet or r0vm of ours", [], procs2)

    # A11: restart from the copies with the build tree hidden from the sequencer (sandbox-exec deny), which
    # stands for "renamed": other agents use the same build tree, so it cannot be renamed here.
    tree = os.path.dirname(os.path.dirname(os.path.realpath(ctx.lez_bin_dir)))   # …/lez-standalone-d
    prof = f'(version 1)(allow default)(deny file-read* file-write* (subpath "{tree}"))'
    probe = ctx.run(["sandbox-exec", "-p", prof, "/bin/ls", ctx.lez_bin_dir], "sandbox-exec probe: build tree hidden")
    rec.check("A11: the build tree is unreadable under the profile", True, probe.rc != 0, rc=probe.rc, err=probe.stderr[-200:])
    s = _start_sequencer(ctx, "lez_standalone start (copied binaries, build tree hidden)", prefix=["sandbox-exec", "-p", prof],
                         bin_dir=copy)
    rec.note("start_copy", s.stdout[-800:] + s.stderr[-400:])
    if s.rc != 0:
        rec.check("A11: copied sequencer starts with the build tree hidden", 0, s.rc)
        s = _start_sequencer(ctx, "lez_standalone start (restore, original binaries)")
        rec.check("restore: sequencer restarted", 0, s.rc)
        _wait_up(ctx, rec, "restore", h0)
        return
    rec.check("A11: copied sequencer starts with the build tree hidden", 0, s.rc)
    _wait_up(ctx, rec, "A11 copied sequencer", h0)
    argv = ["sandbox-exec", "-p", prof, os.path.join(copy, "wallet"), "--dry-run",
            *Call(ctx.P, cm.msg_read(), cm.seed_arg(cm.app_seed(ctx.app_id)), []).args(), "--payer", f"Public/{ctx.payer.account_id}"]
    w = ctx.run(argv, "copied wallet dry run root Read (build tree hidden)", env=ctx.wallet_env(ctx.payer.home), timeout=180)
    d = parse_dry_run(w.stdout + "\n" + w.stderr)
    rec.note("copied_wallet_dry_run", d)
    rec.check("A11: copied wallet simulates (root Read exits BadSender)", cm.EXIT["BadSender"], d["code"], reason=d["reason"])
    sh = ctx.admin("show", "--app-id", ctx.app_id, label="admin show (after A11 restart)")
    rec.check("tools pass the identity check after the restart", [0, "ok"], [sh.rc, sh.stage])


# ------------------------------------------------------------------ DEP-4

def dep_4(ctx, rec):
    """Port squatting (8.1): start refuses a taken port; with the sequencer stopped and a plain listener on P
    serving checkHealth and the zone id, every tool reports sequencer unknown, sends nothing, no success."""
    P = ctx.port
    answers = {m: ctx.rpc(m) for m in ("checkHealth", "getZoneId", "getLastBlockId")}
    rec.note("served_answers", answers)
    agr = ctx.agreement("dep4")
    pk = ctx.package(agr, "dep4")
    h0 = ctx.height()
    n0 = _tx_log_lines(ctx)
    st = ctx.stop()
    rec.check("stop: rc 0", 0, st.rc)
    time.sleep(1)
    rec.check("P free after stop", False, _port_open(P))
    sq = None
    try:
        sq = _Squatter(P, answers)
        rec.check("squatter answers checkHealth and getZoneId on P", answers["getZoneId"], ctx.rpc("getZoneId"))
        s = _start_sequencer(ctx, "lez_standalone start (P squatted)")
        rec.note("start_squatted", (s.stdout + s.stderr)[-600:])
        rec.check("start refuses while P is taken", True, s.rc != 0, rc=s.rc)
        rec.check("start spawned no sequencer", [], _procs_under(ctx.seq_home))

        runs = [
            ("admin show", ctx.admin("show", "--app-id", ctx.app_id, label="admin show (squatted)")),
            ("admin pause-app", ctx.admin("pause-app", "--app-id", ctx.app_id, label="admin pause-app (squatted)")),
            ("admin consumer-pause", ctx.admin("consumer-pause", "--app-id", ctx.app_id, "--reason", "dep4",
                                               label="admin consumer-pause (squatted)")),
            ("relayer status", ctx.relayer("status", "--app-id", ctx.app_id, "--agreement-id", agr.hex, label="relayer status (squatted)")),
            ("relayer publish", ctx.publish(pk, label="relayer publish (squatted)")),
            ("relayer consume", ctx.consume(pk, label="relayer consume (squatted)")),
        ]
        for name, c in runs:
            j = c.json or {}
            rec.note(name, j)
            stages = [j.get("stage")] + [(j.get(k) or {}).get("stage") for k in ("publish", "consume") if isinstance(j.get(k), dict)]
            seq = j.get("sequencer")
            if isinstance(seq, dict):      # `show` nests it: {"sequencer": {"sequencer": "unknown", "reason": …}}
                seq = seq.get("sequencer")
            rec.check(f"{name}: sequencer unknown", "unknown", seq, rc=c.rc, stage=j.get("stage"))
            rec.check(f"{name}: exit 1", 1, c.rc)
            rec.check(f"{name}: no stage reported as success", [], [x for x in stages if x in SUCCESS_STAGES], stages=stages)
            rec.check(f"{name}: no transaction", None, j.get("tx") or _tool_tx(c))
        rec.check("tx-log.jsonl unchanged (nothing sent)", n0, _tx_log_lines(ctx))
        rec.note("squatter_hits", sq.hits[:50])
    finally:
        if sq:
            sq.close()
    time.sleep(0.5)
    rec.check("squatter stopped: P free", False, _port_open(P))
    s = _start_sequencer(ctx, "lez_standalone start (restore)")
    rec.check("restore: sequencer restarted", 0, s.rc)
    _wait_up(ctx, rec, "restore", h0)
    r = ctx.records(ctx.app_id, agr.id)
    rec.check("nothing was published or paused while squatted", [None, False, False],
              [r["vp"], (ctx.record(ctx.P, cm.app_seed(ctx.app_id)) or {}).get("paused"),
               (ctx.record(ctx.C, cm.cfg_seed(ctx.app_id)) or {}).get("paused")])
    sh = ctx.admin("show", "--app-id", ctx.app_id, label="admin show (after restore)")
    rec.check("tools pass the identity check after restore", [0, "ok"], [sh.rc, sh.stage])


CASES = [
    ("ADM-1", adm_1, False),
    ("ADM-2", adm_2, False),
    ("ADM-3", adm_3, False),
    ("ADM-4", adm_4, False),
    ("ADM-5", adm_5, False),
    ("ADM-6", adm_6, False),
    ("ADM-7", adm_7, False),
    ("MAL-1", mal_1, False),
    ("MAL-2", mal_2, False),
    ("DEP-2", dep_2, False),
    ("DEP-3", dep_3, True),
    ("DEP-4", dep_4, True),
]
