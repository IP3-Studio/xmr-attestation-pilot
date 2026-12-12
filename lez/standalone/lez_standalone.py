#!/usr/bin/env python3
"""Start and stop a fresh LEZ v0.4.1 standalone sequencer (Bedrock mocked) on this Mac.

Python 3 standard library only. See README.md in this folder.

    lez_standalone.py setup  --home H --port P [--app-dev] [--block-interval 15s]
                             [--genesis-key HEX --genesis-balance N]
    lez_standalone.py start  --home H [--port P] [--timeout 120]
    lez_standalone.py health --home H [--port P]
    lez_standalone.py status --home H [--port P]
    lez_standalone.py stop   --home H [--timeout 30]
    lez_standalone.py rpc    --home H <method> ['<params as a JSON array>']
    lez_standalone.py wallet-config --wallet-home W (--port P | --home H [--port P])
                                    [--poll 1s] [--poll-count 120]

Exit codes: health 0 healthy / 1 not; status 0 running / 3 not running; others 0 ok / 1 error.

Genesis: by default the chain gets local.json's four genesis supplies. --genesis-key HEX
--genesis-balance N replace them with exactly one supply of N to the public account whose
initial key is HEX (the 66 hex digits `wallet account new public` prints after "With initial
key"). This does not unfund LEZ's published test keys (Justfile:178-179): the pre-genesis state
funds their two accounts on every chain (README.md, "Funded test accounts").

Ports: the JSON-RPC server listens on 127.0.0.1:P and the ops server (/ping, /health,
/metrics) on 127.0.0.1:P+1. Both must lie in 18800-18899, except for an app-dev home:
`setup --app-dev` records {"app_dev": true, "ports": [P, P+1]} in the home, and P and P+1
must then both lie outside 18800-18899 (and in 1024-65535); 18840-18849, kept for the real
LEZ deployments, are refused by name. For an app-dev home `start`, `health`, `status`, `rpc`
and `wallet-config --home H` accept that recorded pair and no other. `start` refuses, before
it spawns anything, when anything already accepts a TCP connection on 127.0.0.1:P or 127.0.0.1:P+1:
otherwise its health check could be answered by another process. Gossip is switched off (local.json
would bind a random UDP port) and the ops server is pinned to loopback (the config default is
0.0.0.0:9000). One port is not ours to set: in the default build every program execution
spawns `r0vm --port N` after risc0-zkvm binds an ephemeral 127.0.0.1:N for it
(risc0-zkvm-3.1.0/src/host/api/mod.rs:161-166). The `prove` build executes in process and
binds nothing for it; pass its folder with --bin-dir (README.md, "In-process variant").

Binaries: --bin-dir, else $LEZ_BIN_DIR, else $TMPDIR/lez-standalone-d/target/release
(where build.sh puts them). It must hold `sequencer_service` built with
`--features standalone`. For the default build r0vm 3.1.0 must be on PATH (or in
~/.cargo/bin). Under Claude Code's sandbox, `start`, `health`, `status`, `stop` and `rpc`
(and every wallet command) must run with the sandbox off: they bind or reach loopback ports,
spawn r0vm, or signal a process an earlier command started.
"""
import argparse
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_LEZ_SRC = HERE.parent.parent / "gate" / "lez-bench" / "lez-src"
LOCAL_JSON = Path("lez/sequencer/service/networks/local.json")
# Justfile:9, BEDROCK_FUNDING_PUBLIC_KEY; `setup` requires one even though standalone mode
# mocks Bedrock (lez/sequencer/service/src/lib.rs:667-673 ignores the node URL).
FUNDING_PUBLIC_KEY = "2e03b2eff5a45478e7e79668d2a146cf2c5c7925bce927f2b1c67f2ab4fc0d26"
PORT_MIN, PORT_MAX = 18800, 18899
# Kept for the real LEZ deployments (run/lez; spec/LEZ-PROGRAMS-v1-alpha.md 8.1): never an app-dev pair.
RESERVED_MIN, RESERVED_MAX = 18840, 18849
# An app-dev pair lies outside PORT_MIN-PORT_MAX, among the unprivileged ports.
APP_DEV_MIN, APP_DEV_MAX = 1024, 65535
STATE_FILE = "lez_standalone.json"
PID_FILE = "sequencer.pid"
LOG_FILE = "sequencer.log"
DEFAULT_RUST_LOG = "info,risc0_zkvm=warn,kameo=warn"  # Justfile:144
# A public account's initial key: the hex of the 33-byte borsh encoding of SigningKeyState,
# key type 00 (KeyType::Schnorr, the only one) then the 32-byte commitment
# (lee/state_machine/core/src/signing_key.rs:14-47). The wallet prints it in lowercase.
INITIAL_KEY_RE = re.compile(r"00[0-9a-f]{64}")
# A genesis supply is a bridge deposit; its amount is a BridgeAmount = u64
# (lez/sequencer/genesis/src/lib.rs:73-82; lez/programs/bridge/core/src/lib.rs:17).
U64_MAX = 2**64 - 1


def die(msg: str, code: int = 1) -> None:
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(code)


def bin_dir(args) -> Path:
    if args.bin_dir:
        return Path(args.bin_dir).expanduser().resolve()
    if os.environ.get("LEZ_BIN_DIR"):
        return Path(os.environ["LEZ_BIN_DIR"]).expanduser().resolve()
    return Path(os.environ.get("TMPDIR", "/tmp")) / "lez-standalone-d" / "target" / "release"


def sequencer_bin(args) -> Path:
    path = bin_dir(args) / "sequencer_service"
    if not path.is_file():
        die(f"{path} not found; build it (README.md) or pass --bin-dir / set LEZ_BIN_DIR")
    return path


def check_ports(port: int) -> None:
    if not (PORT_MIN <= port and port + 1 <= PORT_MAX):
        die(f"port {port}: the RPC port P and the ops port P+1 must both lie in {PORT_MIN}-{PORT_MAX}")


def check_app_dev_ports(port: int) -> None:
    """The rule for an app-dev home (spec/APP-v1-alpha.md 9 (a)): P and P+1 both outside
    PORT_MIN-PORT_MAX, never the real deployments' RESERVED_MIN-RESERVED_MAX."""
    pair = (port, port + 1)
    if any(RESERVED_MIN <= p <= RESERVED_MAX for p in pair):
        die(f"port {port}: {RESERVED_MIN}-{RESERVED_MAX} are kept for the real LEZ deployments "
            f"(run/lez); an app-dev home never uses them")
    if not (APP_DEV_MIN <= port and port + 1 <= APP_DEV_MAX):
        die(f"port {port}: the RPC port P and the ops port P+1 must both lie in {APP_DEV_MIN}-{APP_DEV_MAX}")
    if any(PORT_MIN <= p <= PORT_MAX for p in pair):
        die(f"port {port}: an app-dev home's RPC port P and ops port P+1 must both lie outside "
            f"{PORT_MIN}-{PORT_MAX} (the LEZ tools' range)")


def is_app_dev(state: dict) -> bool:
    return state.get("app_dev") is True


def port_taken(port: int, timeout: float = 1.0):
    """None when a TCP connection to 127.0.0.1:port is refused (nothing listens there);
    otherwise why the port cannot be treated as free."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout):
            return "accepts TCP connections"
    except ConnectionRefusedError:
        return None
    except OSError as exc:  # a timeout, or EPERM inside a sandbox: not known to be free
        return f"could not be probed ({exc})"


def refuse_taken_ports(port: int) -> None:
    """Before spawning: if anything already answers on P or P+1, the health checks below (and
    every client) could be answered by that process instead of the sequencer we start
    (spec/LEZ-PROGRAMS-v1-alpha.md 8.1)."""
    taken = [(p, why) for p in (port, port + 1) if (why := port_taken(p)) is not None]
    if taken:
        die("refusing to start: " + "; ".join(f"127.0.0.1:{p} {why}" for p, why in taken)
            + ". Something else holds the RPC port P or the ops port P+1 (another sequencer, or a "
              "process squatting the port); stop it or set up a home on other ports. Nothing was started.")


def genesis_supply_action(key: str, balance: int) -> dict:
    """GenesisAction::SupplyAccount (lez/sequencer/genesis/src/lib.rs:78-82) to the public account
    with initial key `key`, as DepositRecipient::Identified(PublicAccountEvidence::Key(key))
    (lez/programs/bridge/core/src/deposit.rs:5-11; lee/state_machine/src/transaction_message.rs:
    15-24), in the serde form of lez/sequencer/service/networks/local.json:21-30."""
    return {"supply_account": {"recipient": {"identified": {"key": key}}, "balance": balance}}


def decimal(text: str) -> int:
    """argparse type: ASCII digits only (int() would also take a sign, spaces and underscores)."""
    if not (text.isascii() and text.isdigit()):
        raise argparse.ArgumentTypeError(f"expected a decimal number, got {text!r}")
    return int(text)


def load_state(home: Path) -> dict:
    path = home / STATE_FILE
    if not path.is_file():
        die(f"{home} was not set up by this script (no {STATE_FILE}); run setup first")
    return json.loads(path.read_text())


def resolve_port(args, state: dict) -> int:
    port = args.port if args.port is not None else state["port"]
    if is_app_dev(state):
        # Only the pair recorded at setup, checked again (the state file is ours, but a hand
        # edit must not reach 18840-18849 or 18800-18899).
        recorded = state.get("ports")
        if recorded != [state.get("port"), state.get("port", 0) + 1] or port != recorded[0]:
            die(f"port {port}: this app-dev home accepts only its recorded port pair {recorded}")
        check_app_dev_ports(port)
    else:
        check_ports(port)
    return port


def env_with_r0vm() -> dict:
    # `start` reads SEQUENCER_<OPTION> env vars (start.rs:25-27); a stray one (e.g. a gossip
    # address) would change what binds, so the child gets none.
    env = {k: v for k, v in os.environ.items() if not k.startswith("SEQUENCER_")}
    extra = [str(Path.home() / ".cargo" / "bin")]
    env["PATH"] = os.pathsep.join([env.get("PATH", ""), *extra])
    env.setdefault("RUST_LOG", DEFAULT_RUST_LOG)
    return env


# Loopback only, never through a proxy from the environment or the system settings (review-tools L8).
LOOPBACK = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def rpc(port: int, method: str, params=None, timeout: float = 5.0):
    """One JSON-RPC 2.0 call to the sequencer; returns (result, error)."""
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{port}/", data=body,
                                 headers={"Content-Type": "application/json"})
    with LOOPBACK.open(req, timeout=timeout) as resp:
        reply = json.loads(resp.read())
    return reply.get("result"), reply.get("error")


def ops_health(port: int, timeout: float = 5.0):
    """GET /health on the ops server: (http status, body)."""
    try:
        with LOOPBACK.open(f"http://127.0.0.1:{port + 1}/health", timeout=timeout) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read() or b"{}")


def read_pid(home: Path):
    path = home / PID_FILE
    if not path.is_file():
        return None
    try:
        return int(path.read_text().strip())
    except ValueError:
        return None


def pid_command(pid: int) -> str:
    # -ww: never cut the line at a terminal width (a long home must reach the needle).
    # /bin/ps by its full path (fix-pilot, review-tools L4): a ps first on PATH (nix's, under the
    # dev launcher) may render the line differently, as identity.rs runs /bin/ps.
    out = subprocess.run(["/bin/ps", "-ww", "-p", str(pid), "-o", "command="], capture_output=True, text=True)
    return out.stdout.strip()


def vouches_for(cmd: str, home: Path) -> bool:
    """A sequencer_service command line that names this home as one exact argument, in the form
    cmd_start builds: [<bin>, "start", <home>, "--rpc-listen-address", ...], which `ps -o command=`
    joins with single spaces. So the line must contain " start <home> --rpc-listen-address " and
    the text before that must be the binary, `sequencer_service` or a path ending in
    `/sequencer_service`. Nothing is split on whitespace, so a home with spaces (under
    "Application Support") vouches (review-feasibility M2), and the trailing
    " --rpc-listen-address " keeps /x/home from vouching for a process started on /x/home2,
    /x/home extra or /x/home/sub (review-tools L7). The same rule as xmr-lez-client's
    identity.rs `vouches_for`."""
    home = str(home)
    if not home:
        return False
    needle = f" start {home} --rpc-listen-address "
    at = cmd.find(needle)
    while at != -1:
        bin_part = cmd[:at]
        if bin_part == "sequencer_service" or bin_part.endswith("/sequencer_service"):
            return True
        at = cmd.find(needle, at + 1)
    return False


def our_process(home: Path, pid) -> bool:
    """True when pid is alive and is a sequencer_service started on this home."""
    if pid is None:
        return False
    return vouches_for(pid_command(pid), home)


def cmd_setup(args) -> None:
    home = Path(args.home).expanduser().resolve()
    if args.app_dev:
        check_app_dev_ports(args.port)
    else:
        check_ports(args.port)
    if (args.genesis_key is None) != (args.genesis_balance is None):
        die("--genesis-key and --genesis-balance go together")
    if args.genesis_key is not None:
        if not INITIAL_KEY_RE.fullmatch(args.genesis_key):
            die("--genesis-key: expected a public account's initial key, the 66 lowercase hex digits "
                "`wallet account new public` prints after 'With initial key' (00, then 64 more)")
        if not 1 <= args.genesis_balance <= U64_MAX:
            die(f"--genesis-balance: expected 1 to {U64_MAX} (a genesis supply is a u64 bridge deposit)")
    if (home / "sequencer_config.json").exists():
        die(f"{home} is already set up; stop it and remove the folder for a fresh chain")
    lez_src = Path(args.lez_src).expanduser().resolve()
    template = json.loads((lez_src / LOCAL_JSON).read_text())
    # Only what this script must change for ports, plus the optional block interval and genesis.
    template.pop("gossip", None)  # SequencerConfig.gossip: None disables gossip (config.rs:95-97)
    template["metrics_listen_address"] = f"127.0.0.1:{args.port + 1}"  # default 0.0.0.0:9000
    if args.block_interval:
        template["block_create_timeout"] = args.block_interval
    if args.genesis_key is not None:
        # local.json:20-53 lists four supplies, two public and two private; replace all four
        # with the one supply. The sequencer's self-stake needs no supply action: it is funded
        # by its own genesis deposit (lez/sequencer/genesis/src/lib.rs:419-445). LEZ's
        # published test accounts stay funded: the pre-genesis state funds them on every chain
        # (lez/testnet_initial_state/src/lib.rs:144-166, 217-221; genesis/src/lib.rs:126-127).
        template["genesis"]["actions"] = [genesis_supply_action(args.genesis_key, args.genesis_balance)]
    home.mkdir(parents=True, exist_ok=True)
    template_path = home / "local-template.json"
    template_path.write_text(json.dumps(template, indent=4) + "\n")
    cmd = [str(sequencer_bin(args)), "setup", str(home), "--config", str(template_path),
           "--funding-public-key", FUNDING_PUBLIC_KEY, "--create-channel"]
    print("+", " ".join(cmd))
    result = subprocess.run(cmd, env=env_with_r0vm())
    if result.returncode != 0:
        die(f"sequencer_service setup failed with {result.returncode}")
    state = {"port": args.port, "ops_port": args.port + 1, "bin_dir": str(bin_dir(args)),
             "lez_src": str(lez_src), "block_create_timeout": template["block_create_timeout"],
             "set_up_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    if args.app_dev:
        state["app_dev"] = True
        state["ports"] = [args.port, args.port + 1]
    if args.genesis_key is not None:
        state["genesis_supply"] = {"key": args.genesis_key, "balance": args.genesis_balance}
    (home / STATE_FILE).write_text(json.dumps(state, indent=2) + "\n")
    print(json.dumps({"home": str(home), **state}, indent=2))


def cmd_start(args) -> None:
    home = Path(args.home).expanduser().resolve()
    state = load_state(home)
    port = resolve_port(args, state)
    if args.bin_dir is None and not os.environ.get("LEZ_BIN_DIR"):
        args.bin_dir = state.get("bin_dir")
    pid = read_pid(home)
    if our_process(home, pid):
        die(f"already running as pid {pid}")
    refuse_taken_ports(port)
    cmd = [str(sequencer_bin(args)), "start", str(home),
           "--rpc-listen-address", f"127.0.0.1:{port}",
           "--metrics-listen-address", f"127.0.0.1:{port + 1}"]
    log = open(home / LOG_FILE, "ab")
    log.write(f"\n=== {time.strftime('%Y-%m-%dT%H:%M:%S%z')} {' '.join(cmd)}\n".encode())
    log.flush()
    started = time.monotonic()
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                            env=env_with_r0vm(), start_new_session=True)
    (home / PID_FILE).write_text(f"{proc.pid}\n")
    deadline = started + args.timeout
    last = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            die(f"sequencer exited with {proc.returncode} during startup; see {home / LOG_FILE}")
        try:
            _, err = rpc(port, "checkHealth", timeout=2)
            code, body = ops_health(port, timeout=2)
            if err is None and code == 200:
                block, _ = rpc(port, "getLastBlockId")
                print(json.dumps({"pid": proc.pid, "rpc": f"http://127.0.0.1:{port}",
                                  "ops": f"http://127.0.0.1:{port + 1}", "ops_health": body,
                                  "last_block_id": block,
                                  "ready_after_s": round(time.monotonic() - started, 2),
                                  "log": str(home / LOG_FILE)}, indent=2))
                return
            last = err or body
        except (urllib.error.URLError, ConnectionError, OSError, ValueError) as exc:
            last = str(exc)
        time.sleep(0.25)
    die(f"not healthy after {args.timeout}s (last: {last}); still running as pid {proc.pid}, "
        f"see {home / LOG_FILE}")


def probe(port: int) -> dict:
    report = {"rpc": f"http://127.0.0.1:{port}"}
    try:
        _, err = rpc(port, "checkHealth")
        report["checkHealth"] = "ok" if err is None else err
        report["getLastBlockId"], _ = rpc(port, "getLastBlockId")
        report["getSequencerStatus"], _ = rpc(port, "getSequencerStatus")
    except (urllib.error.URLError, ConnectionError, OSError, ValueError) as exc:
        report["checkHealth"] = f"unreachable: {exc}"
    try:
        report["ops_health"] = ops_health(port)
    except (urllib.error.URLError, ConnectionError, OSError, ValueError) as exc:
        report["ops_health"] = f"unreachable: {exc}"
    return report


def healthy(report: dict) -> bool:
    ops = report.get("ops_health")
    return report.get("checkHealth") == "ok" and isinstance(ops, tuple) and ops[0] == 200


def cmd_health(args) -> None:
    home = Path(args.home).expanduser().resolve()
    port = resolve_port(args, load_state(home))
    report = probe(port)
    print(json.dumps(report, indent=2, default=list))
    sys.exit(0 if healthy(report) else 1)


def cmd_status(args) -> None:
    home = Path(args.home).expanduser().resolve()
    state = load_state(home)
    port = resolve_port(args, state)
    pid = read_pid(home)
    running = our_process(home, pid)
    report = {"home": str(home), "pid": pid if running else None, "running": running,
              "port": port, "ops_port": port + 1, "block_create_timeout": state.get("block_create_timeout"),
              "log": str(home / LOG_FILE)}
    if running:
        report.update(probe(port))
    print(json.dumps(report, indent=2, default=list))
    sys.exit(0 if running else 3)


def cmd_stop(args) -> None:
    home = Path(args.home).expanduser().resolve()
    load_state(home)
    pid = read_pid(home)
    if not our_process(home, pid):
        print(json.dumps({"home": str(home), "stopped": True, "note": "was not running"}))
        (home / PID_FILE).unlink(missing_ok=True)
        return
    os.kill(pid, signal.SIGTERM)  # main.rs:241-266 shuts down cleanly on SIGTERM
    started = time.monotonic()
    while time.monotonic() - started < args.timeout and our_process(home, pid):
        time.sleep(0.2)
    forced = False
    if our_process(home, pid):
        os.kill(pid, signal.SIGKILL)
        forced = True
        time.sleep(0.5)
    (home / PID_FILE).unlink(missing_ok=True)
    print(json.dumps({"home": str(home), "pid": pid, "stopped": not our_process(home, pid),
                      "forced": forced, "took_s": round(time.monotonic() - started, 2)}))


def cmd_rpc(args) -> None:
    """One raw JSON-RPC call, e.g. `rpc --home H getAccount '["<base58 id>"]'`."""
    if args.home:
        port = resolve_port(args, load_state(Path(args.home).expanduser().resolve()))
    elif args.port is not None:
        port = args.port
        check_ports(port)
    else:
        die("give --home or --port")
    params = json.loads(args.params) if args.params else []
    result, err = rpc(port, args.method, params, timeout=args.timeout)
    print(json.dumps({"error": err} if err is not None else result, indent=2))
    sys.exit(1 if err is not None else 0)


def cmd_wallet_config(args) -> None:
    """Writes wallet_config.json before the wallet's first run. Without it the wallet
    creates a default config pointing at the public testnet (lez/wallet/src/config.rs:71-79)
    and its first command reads the testnet's chain tip. With --home (a sequencer home set up by
    this script) the port defaults to, and is checked against, that home's: an app-dev home's
    recorded pair is accepted only this way."""
    if args.home:
        args.port = resolve_port(args, load_state(Path(args.home).expanduser().resolve()))
    elif args.port is not None:
        check_ports(args.port)
    else:
        die("give --port, or --home with the sequencer home")
    home = Path(args.wallet_home).expanduser().resolve()
    home.mkdir(parents=True, exist_ok=True)
    config = {
        "sequencer": {"sequencer_addr": f"http://127.0.0.1:{args.port}"},
        # lez/wallet/configs/debug/wallet_config.json polls every 30s, which makes each
        # transaction take 30s. The poller gives up after (seq_tx_poll_max_blocks - 1) polls
        # spaced seq_poll_timeout apart, whatever the blocks (lez/wallet/src/poller.rs:34-63),
        # so 1s polling needs a large count: 120 waits about two minutes.
        "seq_poll_timeout": args.poll,
        "seq_tx_poll_max_blocks": args.poll_count,
        "seq_poll_max_retries": 10,
        "seq_block_poll_max_amount": 100,
    }
    path = home / "wallet_config.json"
    if path.exists() and not args.force:
        die(f"{path} exists (use --force to overwrite)")
    path.write_text(json.dumps(config, indent=4) + "\n")
    print(json.dumps({"LEE_WALLET_HOME_DIR": str(home), "wallet_config": config}, indent=2))


def main() -> None:
    # Every file this script and the sequencer it starts create is private: the sequencer's key and
    # config included, whatever the parents' modes (design 7.1; review-tools L3).
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bin-dir", help="folder holding sequencer_service and wallet")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("setup", help="create a fresh home from local.json")
    p.add_argument("--home", required=True)
    p.add_argument("--port", type=int, required=True,
                   help=f"RPC port; P and P+1 in {PORT_MIN}-{PORT_MAX} (with --app-dev: both outside it)")
    p.add_argument("--app-dev", action="store_true",
                   help=f"a home for the app's dev deployment: records P and P+1, which must lie outside "
                        f"{PORT_MIN}-{PORT_MAX} and never in {RESERVED_MIN}-{RESERVED_MAX}")
    p.add_argument("--block-interval", help="block_create_timeout, e.g. 2s (local.json: 15s)")
    p.add_argument("--genesis-key", help="replace the genesis supplies with one to the public account "
                                         "with this initial key (66 hex digits; needs --genesis-balance)")
    p.add_argument("--genesis-balance", type=decimal, help="the amount of that one supply (1 to 2^64-1)")
    p.add_argument("--lez-src", default=str(DEFAULT_LEZ_SRC), help="LEZ v0.4.1 source for local.json")
    p.set_defaults(func=cmd_setup)

    for name, func, helptext in (("start", cmd_start, "start in the background and wait until healthy"),
                                 ("health", cmd_health, "probe RPC checkHealth and ops /health"),
                                 ("status", cmd_status, "process, ports and chain height")):
        p = sub.add_parser(name, help=helptext)
        p.add_argument("--home", required=True)
        p.add_argument("--port", type=int, help="defaults to the port given at setup")
        if name == "start":
            p.add_argument("--timeout", type=float, default=120.0)
        p.set_defaults(func=func)

    p = sub.add_parser("stop", help="SIGTERM, then SIGKILL after --timeout")
    p.add_argument("--home", required=True)
    p.add_argument("--timeout", type=float, default=30.0)
    p.set_defaults(func=cmd_stop)

    p = sub.add_parser("rpc", help="one raw JSON-RPC call; params as a JSON array")
    p.add_argument("--home", help="a home set up by this script (for its port)")
    p.add_argument("--port", type=int)
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("method")
    p.add_argument("params", nargs="?")
    p.set_defaults(func=cmd_rpc)

    p = sub.add_parser("wallet-config", help="write a wallet_config.json for this sequencer")
    p.add_argument("--wallet-home", required=True)
    p.add_argument("--home", help="the sequencer home set up by this script (for its port pair)")
    p.add_argument("--port", type=int, help="the RPC port; required without --home")
    p.add_argument("--poll", default="1s", help="seq_poll_timeout (default 1s)")
    p.add_argument("--poll-count", type=int, default=120, help="seq_tx_poll_max_blocks (default 120)")
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_wallet_config)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
