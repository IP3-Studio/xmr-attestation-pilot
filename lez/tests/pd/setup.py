"""Setup of an app deployment, programs ABI v2 (phase G design 2.3; ADMIN_CLI_V2):
init --kind app-stagenet --policy stage-a (with the sweep) --copy-binaries, install-programs from the prebuilt v2 guests,
deploy --immutable, register-set (a 3-of-5 set of this run's own keys: an app deployment refuses
every compiled-in test key), allow-set, consumer-config (it binds only a verified P, B1), show,
consumer-unpause; then one funded payer for the runner's raw calls. Results go to ctx.setup
(DEP-1 and DEP-5 check them).
"""
import json
import os

from . import common as cm
from . import ref
from .chain import ALPHA, ChainError, rel

# app-stagenet: the install's own stagenet chain kind (A03): policy stage-a, so the 9.2 table's stagenet
# statements apply; ports outside 18800-18899; test keys refused. 2 s blocks here, for the run's length.
KIND = "app-stagenet"
PREBUILT = os.path.join(ALPHA, "lez", "programs", "prebuilt", "v2")


class SetupError(RuntimeError):
    pass


def _need(c, what):
    if c.rc != 0:
        raise SetupError(f"{what} failed: rc {c.rc}, stage {c.stage}, {(c.json or {}).get('detail') or c.stdout[-400:] or c.stderr[-400:]}")
    return c.json or {}


def setup(ctx, log=print):
    s = ctx.setup = {}
    ev = ctx.ev.chain(ctx)
    os.makedirs(ctx.work, mode=0o700, exist_ok=True)

    log(f"[setup {ctx.name}] init --kind {KIND} on port {ctx.port}, {ctx.block_seconds}s blocks")
    c = ctx.admin("init", "--kind", KIND, "--port", str(ctx.port), "--block-interval", f"{ctx.block_seconds}s",
                  "--bin-dir", ctx.lez_bin_dir, "--copy-binaries")
    ctx.sequencer_started = True   # init starts it; stop it whatever happened
    s["init"] = _need(c, "init")
    ctx.dep = json.load(open(os.path.join(ctx.dep_dir, "deployment.json")))
    s["init_height"] = ctx.height()

    log(f"[setup {ctx.name}] install-programs --from {rel(PREBUILT)}")
    s["build"] = _need(ctx.admin("install-programs", "--from", PREBUILT), "install-programs")

    log(f"[setup {ctx.name}] deploy --immutable")
    s["deploy"] = _need(ctx.admin("deploy", "--immutable"), "deploy")
    ctx.dep = json.load(open(os.path.join(ctx.dep_dir, "deployment.json")))
    ctx.P = s["init"]["accounts"]["attest_header"]
    ctx.C = s["init"]["accounts"]["consumer_header"]

    obs = ref.observers_file(os.path.join(ctx.work, "observers-3of5.json"))
    ctx.set_id = bytes.fromhex(obs["observer_set_id"])
    s["observers"] = obs
    log(f"[setup {ctx.name}] register-set {obs['observer_set_id'][:12]}…, allow-set, consumer-config")
    s["register_set"] = _need(ctx.admin("register-set", "--observers", obs["path"]), "register-set")
    s["allow_set"] = _need(ctx.admin("allow-set", "--app-id", ctx.app_id, "--set-id", obs["observer_set_id"]), "allow-set")
    s["consumer_config"] = _need(ctx.admin("consumer-config", "--app-id", ctx.app_id, "--allowed-set", obs["observer_set_id"],
                                           "--min-threshold", "3", "--max-amount", "10000000000000"), "consumer-config")
    s["show_before_unpause"] = _need(ctx.admin("show", "--app-id", ctx.app_id), "show")
    cfg = ctx.record(ctx.C, cm.cfg_seed(ctx.app_id))
    if (not cfg or not cfg["paused"] or cfg["allowed_sets"] != [obs["observer_set_id"]] or cfg["min_threshold"] != 3
            or cfg.get("attest_program") != ctx.P):
        raise SetupError(f"CFG after consumer-config is not as configured: {cfg}")
    s["consumer_unpause"] = _need(ctx.admin("consumer-unpause", "--app-id", ctx.app_id, "--reason",
                                            "integration runner: configuration checked with show"), "consumer-unpause")

    log(f"[setup {ctx.name}] runner payer")
    try:
        ctx.payer = ctx.new_payer("runner-payer", 10 ** 12)
    except ChainError as e:
        raise SetupError(str(e))

    ev.update({
        "deployment": ctx.name,
        "kind": KIND,
        "programs_abi": ctx.dep.get("programs_abi"),
        "zone_id": ctx.dep.get("zone_id"),
        "programs": {"attest": ctx.P, "consumer": ctx.C},
        "image_ids": {k: v.get("image_id") for k, v in s["build"].get("programs", {}).items() if isinstance(v, dict)},
        "bin_sha256": {k: v.get("bin_sha256") for k, v in s["build"].get("programs", {}).items() if isinstance(v, dict)},
        "manifest_sha256": s["build"].get("manifest_sha256"),
        "binaries_sha256": s["init"].get("binaries_sha256"),
        "admin": s["init"]["accounts"]["admin"]["account_id"],
        "relayer": s["init"]["accounts"]["relayer"]["account_id"],
        "runner_payer": ctx.payer.account_id,
        "observer_set_id": obs["observer_set_id"],
        "registry_hex": obs["registry_hex"],
        "app_id": ctx.app_id,
        "headers": {k: v.get("header") for k, v in s["deploy"].get("programs", {}).items()},
        "sweep": s["init"].get("published_test_accounts_sweep"),
        "setup_height": ctx.height(),
        "deployment_json": rel(os.path.join(ctx.dep_dir, "deployment.json")),
    })
    return s
