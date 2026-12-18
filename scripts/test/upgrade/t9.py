#!/usr/bin/env python3
"""T9 (design 5.3; review-security L6, L7): upgrade, crash and old-data tests.

Drives the installed `xmr-pilot` over stdin and stdout, as the Basecamp
backend does (own process group, every `XMR_*` variable removed), from a
package installed with `lgpm` into a scratch profile. No Basecamp runs.

    python3 -I t9.py --lgpm LGPM --v1 OLD.lgx --v2 NEW.lgx --work DIR \
        --port-base B [--phase upgrade,crash,olddata] \
        [--expect-v1 0.2.0] [--expect-v2 0.2.1]

- upgrade: install OLD, start dev, install NEW over it while the stack runs,
  then restart the pilot from NEW: the data, the observer keys and the dev
  LEZ chain (on the binaries copied into <data>) carry on. OLD's and NEW's
  `metadata.json` version and hello `package_version` must equal
  --expect-v1 and --expect-v2 (default 0.2.0 and 0.2.1: the real v0.2.0
  `.lgx` to the 0.2.1 candidate; phase G ran 0.2.0 to "0.2.1-test").
- crash: SIGKILL the pilot, then uninstall (remove the plugin folder, as
  lgpm has no uninstall): list what remains (processes, ports, files). Then
  reinstall NEW and start once, to see whether the next start sweeps the
  leftovers; anything still left is stopped by this script.
- olddata: a synthetic 0.1.0 stagenet <data> (an epoch-201 setup.json made
  with the package's own observer and coordinator, and a 0.1.0 sequencer
  record naming a foreign "sequencer" process that listens on B+95):
  the start retires the old set, makes an epoch-202 set with the same
  observer keys, and leaves the foreign process running.

The work folder must not exist. Needs the Bash sandbox off (ports, ps, lsof).
The stagenet start contacts the five public stagenet nodes (certificate
check); no coins move. Prints one JSON result per check; exit 0 when all pass.
"""

import argparse
import hashlib
import json
import os
import queue
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

PKG = "xmr_attestation_alpha"
RESULTS = []


def log(msg):
    print(f"[t9 {time.strftime('%H:%M:%S')}] {msg}", flush=True)


def check(name, ok, evidence):
    RESULTS.append({"check": name, "ok": bool(ok), "evidence": evidence})
    log(f"{'PASS' if ok else 'FAIL'} {name}: {json.dumps(evidence, sort_keys=True)[:2000]}")


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def ps_rows():
    out = subprocess.run(["ps", "-axo", "pid=,ppid=,pgid=,args="], capture_output=True, text=True).stdout
    rows = []
    for line in out.splitlines():
        parts = line.split(None, 3)
        if len(parts) == 4:
            rows.append({"pid": int(parts[0]), "ppid": int(parts[1]), "pgid": int(parts[2]), "args": parts[3]})
    return rows


def lstart(pid):
    r = subprocess.run(["ps", "-p", str(pid), "-o", "lstart="], capture_output=True, text=True)
    return r.stdout.strip() or None


def listeners(lo, hi):
    r = subprocess.run(["lsof", "-nP", f"-iTCP:{lo}-{hi}", "-sTCP:LISTEN", "-Fpcn"], capture_output=True, text=True)
    res, pid, cmd = [], None, None
    for line in r.stdout.splitlines():
        if line.startswith("p"):
            pid = int(line[1:])
        elif line.startswith("c"):
            cmd = line[1:]
        elif line.startswith("n"):
            res.append({"pid": pid, "cmd": cmd, "addr": line[1:]})
    return res


def procs_under(*roots):
    roots = [str(r) for r in roots]
    me = os.getpid()
    return [r for r in ps_rows() if r["pid"] != me and "t9.py" not in r["args"] and any(x in r["args"] for x in roots)]


def exe_of(args):
    """The program path of a command line whose path may hold spaces."""
    i = args.find("sequencer_service")
    return args[: i + len("sequencer_service")] if i >= 0 else args.split(" ")[0]


def short(rows, subs):
    out = []
    for r in rows:
        a = r["args"]
        for k, v in subs.items():
            a = a.replace(v, k)
        out.append({"pid": r["pid"], "ppid": r["ppid"], "pgid": r["pgid"], "args": a[:160]})
    return out


class Pilot:
    def __init__(self, exe, data, resources, base, tmp, logfile):
        env = {k: v for k, v in os.environ.items() if not k.startswith("XMR_")}
        env["TMPDIR"] = str(tmp)
        self.p = subprocess.Popen(
            [str(exe), "serve", "--data", str(data), "--resources", str(resources), "--port-base", str(base)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=open(logfile, "ab"),
            env=env, start_new_session=True, text=True, bufsize=1,
        )
        self.q = queue.Queue()
        self.replies, self.state, self.pgids, self.notices, self.events = {}, {}, set(), [], []
        self.n = 0
        self.eof = False
        threading.Thread(target=self._read, daemon=True).start()
        self.hello = self._line(20)

    def _read(self):
        for line in self.p.stdout:
            self.q.put(line.rstrip("\n"))
        self.q.put(None)

    def _line(self, wait):
        try:
            line = self.q.get(timeout=wait)
        except queue.Empty:
            return ""
        if line is None:
            self.eof = True
            return ""
        return line

    def pump(self, wait=0.25):
        line = self._line(wait)
        if not line:
            return
        try:
            v = json.loads(line)
        except ValueError:
            return
        ev = v.get("event")
        if ev == "state":
            self.state = v.get("state", {})
        elif ev == "children":
            self.pgids |= set(v.get("pgids") or [])
        elif ev == "notice":
            self.notices.append(v.get("text", ""))
        elif ev:
            self.events.append(v)
        elif "id" in v:
            self.replies[v["id"]] = v

    def cmd(self, name, wait=60, **fields):
        self.n += 1
        i = f"t9-{self.n}"
        self.p.stdin.write(json.dumps({"id": i, "cmd": name, **fields}) + "\n")
        self.p.stdin.flush()
        end = time.time() + wait
        while time.time() < end:
            if i in self.replies:
                return self.replies.pop(i)
            if self.eof:
                break
            self.pump()
        raise RuntimeError(f"no reply to {name}")

    def ok(self, name, wait=60, **fields):
        r = self.cmd(name, wait, **fields)
        if not r.get("ok"):
            raise RuntimeError(f"{name} refused: {r.get('error')}")
        return r.get("result")

    def status(self):
        st = self.ok("status", 30)
        if isinstance(st, dict):
            self.state = st
        return self.state

    def wait(self, what, pred, timeout):
        end, asked = time.time() + timeout, 0
        while time.time() < end:
            if pred(self.state):
                return self.state
            s = self.state
            if (s.get("stack") or {}).get("phase") == "error":
                raise RuntimeError(f"stack error while waiting for {what}: {s['stack'].get('detail')}")
            if ((s.get("lez") or {}).get("setup") or {}).get("phase") == "failed":
                raise RuntimeError(f"LEZ setup failed while waiting for {what}: {s['lez']['setup']}")
            if self.eof:
                raise RuntimeError(f"the pilot ended while waiting for {what}")
            if time.time() - asked > 5:
                asked = time.time()
                self.status()
                continue
            self.pump()
        raise RuntimeError(f"timed out waiting for {what}; last stack {self.state.get('stack')} lez {json.dumps(self.state.get('lez'))[:600]}")

    def shutdown(self, wait=20):
        try:
            self.cmd("shutdown", wait)
        except RuntimeError:
            pass
        try:
            return self.p.wait(wait)
        except subprocess.TimeoutExpired:
            return None


def install(lgpm, profile, lgx):
    r = subprocess.run([str(lgpm), "--modules-dir", str(profile / "modules"), "--ui-plugins-dir", str(profile / "plugins"),
                        "--allow-unsigned", "install", "--file", str(lgx)], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"lgpm install failed: {r.stdout[-400:]} {r.stderr[-400:]}")
    return profile / "plugins" / PKG


KEY_FILES = ("observer.key", "api-tls.key.pem", "channel_signing_key", "sequencer_stake_signing_key",
             "bedrock_funding_public_key", "wallet_config.json", "payer.password")


def secrets_hashes(mode_dir, every=False):
    """sha256 of the long-lived key files (observer keys and TLS keys, the
    sequencer's keys, the LEZ wallets' configs, the payer's password); with
    `every`, of every file in a `secrets` folder (logs and wallet state
    included, which change in use)."""
    out = {}
    for p in sorted(Path(mode_dir).rglob("*")):
        rel = str(p.relative_to(mode_dir))
        if not p.is_file() or "rocksdb" in rel or "ringdb" in rel:
            continue
        if (every and "/secrets/" in f"/{rel}") or p.name in KEY_FILES:
            out[rel] = sha(p)
    return out


def dev_snapshot(data, pilot):
    d = data / "dev"
    dep = json.loads((d / "lez/dev/deployment.json").read_text())
    st = pilot.state.get("lez") or {}
    seqs = [r for r in ps_rows() if "sequencer_service" in r["args"] and str(data) in r["args"]]
    setup = json.loads((d / "setup.json").read_text())
    shows = sorted(x.name for x in (d / "lez/dev/evidence").glob("show-*.json"))
    return {
        "setup_sha256": sha(d / "setup.json"),
        "observer_keys": [o for o in json.dumps(setup["deployment"]).split('"') if len(o) == 64][:10],
        "secrets": secrets_hashes(d),
        "all_secrets": secrets_hashes(d, every=True),
        "bin_dir": dep.get("bin_dir"),
        "binaries_sha256": dep.get("binaries_sha256"),
        "bin_files": {n: sha(Path(dep["bin_dir"]) / n) for n in ("sequencer_service", "wallet") if (Path(dep["bin_dir"]) / n).exists()},
        "sequencer_procs": [{"pid": r["pid"], "exe": exe_of(r["args"])} for r in seqs],
        "zone_id": st.get("zone_id"),
        "set_id": (st.get("set") or {}).get("observer_set_id"),
        "programs": st.get("programs"),
        "shows": shows,
        "setup_done": (json.loads((d / "pilot-state.json").read_text()).get("lez_setup") or {}).get("done"),
    }


def ready(s):
    return (s.get("stack") or {}).get("phase") == "running" and (s.get("lez") or {}).get("ready") is True


def kill_left(roots, extra_pgids=()):
    left = procs_under(*roots)
    pg = {r["pgid"] for r in left} | set(extra_pgids)
    for g in pg:
        try:
            os.killpg(g, signal.SIGTERM)
        except OSError:
            pass
    time.sleep(5)
    for r in procs_under(*roots):
        try:
            os.kill(r["pid"], signal.SIGKILL)
        except OSError:
            pass
    return left


def phase_upgrade(a, w):
    profile, data, tmp = w["profile"], w["data"], w["tmp"]
    plug = install(a.lgpm, profile, a.v1)
    meta1 = json.loads((plug / "metadata.json").read_text())["version"]
    p = Pilot(plug / "xmr-pilot", data, plug, a.port_base, tmp, w["logs"] / "pilot-v1.log")
    w["pilot"] = p
    hello1 = json.loads(p.hello) if p.hello else {}
    log(f"v1 hello {hello1}")
    p.status()
    p.ok("set_mode", mode="dev")
    t0 = time.time()
    p.ok("start")
    p.wait("dev running with LEZ ready (v1)", ready, 15 * 60)
    t_ready1 = round(time.time() - t0, 1)
    before = dev_snapshot(data, p)
    from_plugin = short(procs_under(plug), {"<plugin>": str(plug), "<data>": str(data)})
    log(f"v1 ready in {t_ready1}s; {len(from_plugin)} processes run from the plugin folder")
    # Install the second build over the running one.
    plug2 = install(a.lgpm, profile, a.v2)
    meta2 = json.loads((plug2 / "metadata.json").read_text())["version"]
    time.sleep(3)
    st = p.status()
    still = (st.get("stack") or {}).get("phase")
    alive_after_swap = [r["pid"] for r in from_plugin if any(x["pid"] == r["pid"] for x in ps_rows())]
    # Basecamp restarts the backend for the new plugin: the old pilot stops
    # (its shutdown, as the backend's tab close), the new one starts.
    code = p.shutdown(30)
    time.sleep(2)
    left_after_stop = listeners(a.port_base, a.port_base + 99)
    p2 = Pilot(plug2 / "xmr-pilot", data, plug2, a.port_base, tmp, w["logs"] / "pilot-v2.log")
    w["pilot"] = p2
    hello2 = json.loads(p2.hello) if p2.hello else {}
    log(f"v2 hello {hello2}")
    p2.status()
    p2.ok("set_mode", mode="dev")
    t0 = time.time()
    p2.ok("start")
    p2.wait("dev running with LEZ ready (v2)", ready, 15 * 60)
    t_ready2 = round(time.time() - t0, 1)
    after = dev_snapshot(data, p2)
    diff = {k: (before[k], after[k]) for k in before if before[k] != after[k] and k not in ("sequencer_procs", "all_secrets")}
    in_use = sorted(k for k in set(before["all_secrets"]) | set(after["all_secrets"]) if before["all_secrets"].get(k) != after["all_secrets"].get(k))
    seq_exes = [x["exe"] for x in after["sequencer_procs"]]
    copied = bool(after["bin_dir"]) and after["bin_dir"].startswith(str(data)) and seq_exes and all(
        e == str(Path(after["bin_dir"]) / "sequencer_service") for e in seq_exes)
    hashes_ok = after["binaries_sha256"] and all(after["bin_files"].get(n) == h for n, h in after["binaries_sha256"].items() if n in after["bin_files"])
    ok = (meta1 == a.expect_v1 and meta2 == a.expect_v2 and hello1.get("package_version") == a.expect_v1
          and hello2.get("package_version") == a.expect_v2 and hello2.get("resources") == "bundled"
          and still == "running" and not left_after_stop and not diff and copied and hashes_ok)
    check("1 upgrade while running: data kept, chain on copied binaries, observer keys unchanged", ok, {
        "package_versions": [meta1, meta2],
        "expected_versions": [a.expect_v1, a.expect_v2],
        "hello_v1": hello1, "hello_v2": hello2,
        "v1_ready_s": t_ready1, "v2_ready_s": t_ready2,
        "procs_from_plugin_folder_v1": from_plugin,
        "v1_pids_alive_after_folder_swap": len(alive_after_swap),
        "v1_stack_phase_after_swap": still,
        "v1_shutdown_exit": code,
        "listeners_between": left_after_stop,
        "changed_between_v1_and_v2": diff,
        "observer_keys": len(after["observer_keys"]),
        "key_files_compared": sorted(after["secrets"]),
        "secrets_files_changed_in_use": in_use,
        "setup_sha256_same": before["setup_sha256"] == after["setup_sha256"],
        "zone_id_same": before["zone_id"] == after["zone_id"],
        "set_id_same": before["set_id"] == after["set_id"],
        "shows": after["shows"], "setup_done": after["setup_done"],
        "bin_dir": after["bin_dir"].replace(str(data), "<data>") if after["bin_dir"] else None,
        "sequencer_exes": [e.replace(str(data), "<data>") for e in seq_exes],
        "binaries_match_recorded": bool(hashes_ok),
        "sequencer_pid_v1_v2": [[x["pid"] for x in before["sequencer_procs"]], [x["pid"] for x in after["sequencer_procs"]]],
    })
    return plug2


def phase_crash(a, w, plug):
    profile, data, tmp = w["profile"], w["data"], w["tmp"]
    p = w["pilot"]
    pgids = set(p.pgids)
    os.kill(p.p.pid, signal.SIGKILL)
    p.p.wait(10)
    time.sleep(3)
    subs = {"<plugin>": str(plug), "<data>": str(data)}
    after_kill = short(procs_under(data, plug), subs)
    ports_kill = listeners(a.port_base, a.port_base + 99)
    shutil.rmtree(plug)  # uninstall: Basecamp removes the plugin folder; lgpm has no uninstall
    time.sleep(2)
    after_uninstall = short(procs_under(data, plug), subs)
    ports_uninstall = listeners(a.port_base, a.port_base + 99)
    files = sorted(str(x.relative_to(data)) for x in data.glob("*/*"))
    keys = secrets_hashes(data / "dev")
    profile_left = sorted(str(x.relative_to(profile)) for x in profile.glob("*/*"))
    # The next start (reinstall, start) is what sweeps leftovers (APP 3).
    plug = install(a.lgpm, profile, a.v2)
    p3 = Pilot(plug / "xmr-pilot", data, plug, a.port_base, tmp, w["logs"] / "pilot-v2-after-crash.log")
    w["pilot"] = p3
    p3.status()
    p3.ok("set_mode", mode="dev")
    p3.ok("start")
    swept_ok, second_start = True, None
    try:
        p3.wait("dev running after the crash", ready, 5 * 60)
    except RuntimeError as e:
        swept_ok = False
        log(f"restart after crash: {str(e)[:300]}")
        first_notices = list(p3.notices)
        # The sweep ran; a second Start, as the user would press it.
        p3.ok("start")
        try:
            p3.wait("dev running at the second start", ready, 5 * 60)
            second_start = "ready"
        except RuntimeError as e2:
            second_start = str(e2)[:300]
        log(f"second start after crash: {second_start}; notices of the first: {first_notices}")
    restart_notices = list(p3.notices)
    code = p3.shutdown(30)
    time.sleep(2)
    left_final = short(procs_under(data, plug), subs)
    killed = kill_left([data, plug], pgids | set(p3.pgids))
    ok = bool(after_kill) and (data / "dev/setup.json").exists() and bool(keys) and not left_final and (swept_ok or second_start == "ready")
    check("2 SIGKILL the pilot, then uninstall: what remains is listed", ok, {
        "processes_after_sigkill": after_kill,
        "listeners_after_sigkill": ports_kill,
        "processes_after_uninstall": after_uninstall,
        "listeners_after_uninstall": ports_uninstall,
        "data_after_uninstall": files,
        "secret_files_after_uninstall": len(keys),
        "profile_after_uninstall": profile_left,
        "restart_after_reinstall_ready": swept_ok, "second_start": second_start,
        "restart_notices": restart_notices[:12], "restart_shutdown_exit": code,
        "left_after_restart_and_shutdown": left_final,
        "killed_by_script": short(killed, subs),
    })
    return plug


def phase_olddata(a, w, plug):
    root, tmp = w["root"], w["tmp"]
    if not (plug / "xmr-pilot").exists():
        plug = install(a.lgpm, w["profile"], a.v2)
    data = root / "old data" / "0"
    st = data / "stagenet"
    st.mkdir(parents=True)
    os.chmod(data, 0o700)
    os.chmod(st, 0o700)
    # 0.1.0's stagenet set: five observer keys and the epoch-201 deployment,
    # made with the package's own programs, in 0.1.0's setup.json format.
    keys, pins = [], []
    for i in range(1, 6):
        od = st / "observers" / f"observer-{i}"
        od.mkdir(parents=True)
        keys.append(subprocess.run([str(plug / "xmr-observer"), "init", "--data", str(od)], capture_output=True, text=True, check=True).stdout.strip().splitlines()[-1])
        pins.append(subprocess.run([str(plug / "xmr-observer"), "api-fingerprint", "--data", str(od)], capture_output=True, text=True, check=True).stdout.strip().splitlines()[-1])
    dargs = ["deployment", "--threshold", "3", "--set-epoch", "201"]
    for i, k in enumerate(keys):
        dargs += ["--observer", f"observer-{i + 1}={k}"]
    dep = json.loads(subprocess.run([str(plug / "xmr-coordinator"), *dargs], capture_output=True, text=True, check=True).stdout)
    node_pins = {n: "00" * 32 for n in ("monerodevs-1", "monerodevs-2", "monerodevs-3", "boldsuck", "kernal")}
    old_setup = {"format": "xmr-pilot-setup/v1", "mode": "stagenet", "deployment": dep, "api_pins": pins,
                 "node_pins": node_pins, "port_base": a.port_base, "created_at": 1796800000}
    (st / "setup.json").write_text(json.dumps(old_setup, indent=2) + "\n")
    old_text = (st / "setup.json").read_text()
    # A foreign sequencer: a process outside <data> that listens on B+95,
    # named in 0.1.0's record (pid and start time, no home).
    fdir = root / "foreign-v1" / "bin"
    fdir.mkdir(parents=True)
    fake = fdir / "sequencer_service"
    fake.write_text("#!/usr/bin/python3 -I\nimport socket,time,sys\ns=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
                    f"s.bind(('127.0.0.1',{a.port_base + 95}));s.listen(4)\nwhile True: time.sleep(60)\n")
    fake.chmod(0o755)
    fp = subprocess.Popen([str(fake), "--home", str(root / "foreign-v1" / "home")], start_new_session=True,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    w["foreign"] = fp
    time.sleep(1.5)
    f_start = lstart(fp.pid)
    (st / "pilot-state.json").write_text(json.dumps({"format": "xmr-pilot-state/v1", "lez_sequencer": {"pid": fp.pid, "start_time": f_start, "started_at": 1796800000}}) + "\n")
    ps_before = (st / "pilot-state.json").read_text()
    p = Pilot(plug / "xmr-pilot", data, plug, a.port_base, tmp, w["logs"] / "pilot-olddata.log")
    w["pilot"] = p
    p.status()
    # Stagenet runs only with the default base 18700 and data outside
    # temporary folders (layout::check_stagenet, APP 3 F9); a test base is
    # refused, so the epoch-202 start itself cannot run here.
    r = p.cmd("set_mode", 30, mode="stagenet")
    stagenet_refusal = None if r.get("ok") else r.get("error")
    stagenet_ran = False
    if r.get("ok"):
        # Not expected with a test base; if a later version allows it, start
        # stagenet and give the start up to 5 minutes to make its set.
        stagenet_ran = True
        p.ok("start")
        end = time.time() + 300
        while time.time() < end and not sorted(st.glob("setup.retired-epoch-*.json")):
            p.pump()
        while time.time() < end and not (st / "setup.json").exists():
            p.pump()
        p.ok("stop", 120)
    # The same <data> in dev: the start's sweep must leave the foreign
    # process alone, and must not touch 0.1.0's stagenet files.
    p.ok("set_mode", mode="dev")
    p.ok("start")
    p.wait("dev running on the 0.1.0 data", ready, 10 * 60)
    f_alive_mid = lstart(fp.pid) == f_start
    p.ok("stop", 120)
    code = p.shutdown(30)
    time.sleep(2)
    left = procs_under(data)
    f_alive = lstart(fp.pid) == f_start and fp.poll() is None
    f_listen = any(x["pid"] == fp.pid for x in listeners(a.port_base, a.port_base + 99))
    retired = sorted(st.glob("setup.retired-epoch-*.json"))
    new_text = (st / "setup.json").read_text() if (st / "setup.json").exists() else None
    new = json.loads(new_text) if new_text else None
    ok = (new is not None and new["deployment"].get("set_epoch") == "202" and len(retired) == 1
          and retired[0].read_text() == old_text and f_alive and f_alive_mid and f_listen and not left)
    check("3 synthetic 0.1.0 <data>: new epoch-202 set, foreign sequencer left alone", ok, {
        "stagenet_set_mode_refusal": stagenet_refusal, "stagenet_start_ran": stagenet_ran,
        "old_epoch": dep.get("set_epoch"), "setup_json_epoch_after": new["deployment"].get("set_epoch") if new else None,
        "setup_json_unchanged": new_text == old_text,
        "retired": [x.name for x in retired],
        "stagenet_pilot_state_unchanged": (st / "pilot-state.json").read_text() == ps_before,
        "dev_ready_on_old_data": True,
        "foreign_alive_same_start_time_during_and_after": [f_alive_mid, f_alive], "foreign_still_listens": f_listen,
        "shutdown_exit": code, "left_under_data": short(left, {"<data>": str(data)}),
    })
    fp.terminate()
    fp.wait(10)
    return plug


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lgpm", type=Path, required=True)
    ap.add_argument("--v1", type=Path, required=True)
    ap.add_argument("--v2", type=Path, required=True)
    ap.add_argument("--work", type=Path, required=True)
    ap.add_argument("--port-base", type=int, required=True)
    ap.add_argument("--phase", default="upgrade,crash,olddata")
    ap.add_argument("--expect-v1", default="0.2.0", help="OLD's metadata version and hello package_version")
    ap.add_argument("--expect-v2", default="0.2.1", help="NEW's metadata version and hello package_version")
    a = ap.parse_args()
    root = a.work.resolve()
    root.mkdir(parents=True)
    w = {"root": root, "profile": root / "Basecamp profile", "tmp": root / "tmp", "logs": root / "logs"}
    w["data"] = w["profile"] / "module_data" / "xmr_attestation_alpha_backend" / "0"
    for k in ("profile", "tmp", "logs"):
        w[k].mkdir(parents=True, exist_ok=True)
    w["data"].mkdir(parents=True, mode=0o700)
    phases = a.phase.split(",")
    busy = listeners(a.port_base, a.port_base + 99)
    if busy:
        sys.exit(f"the block {a.port_base}-{a.port_base + 99} is in use: {busy}")
    plug = w["profile"] / "plugins" / PKG
    try:
        if "upgrade" in phases:
            plug = phase_upgrade(a, w)
        if "crash" in phases:
            plug = phase_crash(a, w, plug)
        if "olddata" in phases:
            plug = phase_olddata(a, w, plug)
    except Exception as e:  # noqa: BLE001
        check("run", False, {"error": str(e)[:1500]})
    finally:
        p = w.get("pilot")
        if p and p.p.poll() is None:
            p.shutdown(20)
        if w.get("foreign") and w["foreign"].poll() is None:
            w["foreign"].terminate()
        kill_left([root])
        end_ports = listeners(a.port_base, a.port_base + 99)
        check("4 nothing listens on the block at the end", not end_ports and not procs_under(root), {"listeners": end_ports, "procs": len(procs_under(root))})
        (root / "results.json").write_text(json.dumps(RESULTS, indent=1) + "\n")
    sys.exit(0 if all(r["ok"] for r in RESULTS) else 1)


if __name__ == "__main__":
    main()
