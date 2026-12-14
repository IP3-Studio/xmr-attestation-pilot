"""Writes the golden files the Rust port of lez_standalone.py is tested against
(src/home.rs, `setup_and_wallet_config_match_the_python_goldens`).

    python3 -I -B crates/xmr-lez-standalone/src/template/golden/make_golden.py [PYTHON] [--check]

Each case runs one or more `lez_standalone.py` command lines with PYTHON
(default /usr/bin/python3) in a fresh folder, with fake_sequencer_service.sh
as `sequencer_service`, and records each step's exit code, stdout and stderr,
then the folder's tree (with modes) and every file in it. Machine paths, the
time and the LEZ source folder are replaced by placeholders: @BASE@ (the case
folder), @BIN@ / @BINFAIL@ (the fake's folders), @TIME@, @LEZ_SRC@ and
@USERHOME@. --check compares instead of writing (exit 1 on a difference).
"""
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[4]
SCRIPT = REPO / "lez" / "standalone" / "lez_standalone.py"
LEZ_SRC = str((REPO / "gate" / "lez-bench" / "lez-src").resolve())
K1 = "00" + "346980052d24464b9669f2bd0cdec4d441c3ff3b358ffcc9477a5247a096f84c"
K2 = "00" + "1ad39d12ff0cd1562c4095f8f937c35292ae1955661e781dba1a6f0f7c3b99a6"
H = "@BASE@/home"
W = "@BASE@/wallet"


def setup(*extra, home=H, bindir="@BIN@"):
    return ["--bin-dir", bindir, "setup", "--home", home, *extra]


def wallet(*extra, wallet_home=W):
    return ["--bin-dir", "@BIN@", "wallet-config", "--wallet-home", wallet_home, *extra]


APP_DEV = ["--port", "19140", "--block-interval", "2s", "--genesis-key", K1, "--genesis-balance", "30000000000000", "--app-dev"]
APP_STAGENET = ["--port", "18790", "--block-interval", "15s", "--genesis-key", K2, "--genesis-balance", "30000000000000", "--app-dev"]

CASES = {
    # Homes the admin tool sets up (setup.rs standalone_setup_args).
    "s01_throwaway": [setup("--port", "18856", "--block-interval", "2s", "--genesis-key", K1, "--genesis-balance", "5")],
    "s02_standard_defaults": [setup("--port", "18800")],
    "s03_app_dev": [setup(*APP_DEV)],
    "s04_app_stagenet": [setup(*APP_STAGENET)],
    "s05_app_dev_low_port": [setup("--port", "1024", "--app-dev")],
    "s06_unicode_home": [setup(*APP_DEV, home="@BASE@/Application Support/hé☃ \U0001d11e/home")],
    "s07_max_balance": [setup("--port", "18898", "--genesis-key", K2, "--genesis-balance", "18446744073709551615")],
    "s08_relative_parts": [setup("--port", "18856", home="@BASE@/x/../home/./")],
    # Refusals before anything is created: the reserved and out-of-range ports.
    "r01_app_dev_reserved_18840": [setup("--port", "18840", "--app-dev")],
    "r02_app_dev_reserved_pair_18839": [setup("--port", "18839", "--app-dev")],
    "r03_app_dev_reserved_18849": [setup("--port", "18849", "--app-dev")],
    "r04_app_dev_in_tools_range": [setup("--port", "18850", "--app-dev")],
    "r05_app_dev_pair_into_tools_range": [setup("--port", "18799", "--app-dev")],
    "r06_app_dev_privileged": [setup("--port", "1023", "--app-dev")],
    "r07_app_dev_top": [setup("--port", "65535", "--app-dev")],
    "r08_standard_pair_out": [setup("--port", "18899")],
    "r09_standard_below": [setup("--port", "18799")],
    "r10_standard_app_port": [setup("--port", "19140")],
    # Refusals of the genesis options and of a home in use.
    "r11_key_without_balance": [setup("--port", "18856", "--genesis-key", K1)],
    "r12_uppercase_key": [setup("--port", "18856", "--genesis-key", K1.upper(), "--genesis-balance", "5")],
    "r13_zero_balance": [setup("--port", "18856", "--genesis-key", K1, "--genesis-balance", "0")],
    "r14_already_set_up": [setup(*APP_DEV), setup(*APP_DEV)],
    "r15_no_sequencer_binary": [setup("--port", "18856", bindir="@BASE@/nobin")],
    "r16_sequencer_setup_fails": [setup("--port", "18856", bindir="@BINFAIL@")],
    # wallet-config.
    "w01_port": [wallet("--port", "18856")],
    "w02_app_dev_home": [setup(*APP_DEV), wallet("--home", H)],
    "w03_app_dev_home_other_port": [setup(*APP_DEV), wallet("--home", H, "--port", "19142")],
    "w04_app_port_without_home": [wallet("--port", "19140")],
    "w05_exists_then_force": [wallet("--port", "18856"), wallet("--port", "18856"),
                              wallet("--port", "18858", "--force", "--poll", "2s", "--poll-count", "30")],
    "w06_standard_home_other_port": [setup("--port", "18856"), wallet("--home", H, "--port", "18858")],
    "w07_home_not_set_up": [wallet("--home", "@BASE@/nothing")],
    "w08_app_stagenet_home": [setup(*APP_STAGENET), wallet("--home", H, wallet_home="@BASE@/funder wallet")],
    "w09_neither": [wallet()],
}


def mask(text, base, bins, binfail):
    text = text.replace(binfail, "@BINFAIL@").replace(bins, "@BIN@").replace(base, "@BASE@")
    text = text.replace(LEZ_SRC, "@LEZ_SRC@")
    home = os.environ.get("HOME", "")
    if home:
        text = text.replace(home + "/.cargo/bin", "@USERHOME@/.cargo/bin")
    return re.sub(r'"set_up_at": "[^"]*"', '"set_up_at": "@TIME@"', text)


def block(header, body=""):
    assert body == "" or body.endswith("\n"), (header, body)
    assert not any(line.startswith("== ") for line in body.splitlines()), header
    return f"== {header}\n{body}"


def run_case(python, root, name, steps):
    base = str(root / "cases" / name)
    os.makedirs(base)
    bins, binfail = str(root / "bin"), str(root / "binfail")
    env = {k: v for k, v in os.environ.items() if not k.startswith("SEQUENCER_") and k != "LEZ_BIN_DIR"}
    out = [f"# lez_standalone.py's output for case {name} (make_golden.py; do not edit)\n"]
    for args in steps:
        real = [a.replace("@BINFAIL@", binfail).replace("@BIN@", bins).replace("@BASE@", base) for a in args]
        r = subprocess.run([python, "-I", "-B", str(SCRIPT), *real], capture_output=True, text=True, env=env)
        out.append(block("step " + json.dumps(args)))
        out.append(block(f"exit {r.returncode}"))
        out.append(block("stdout", mask(r.stdout, base, bins, binfail)))
        out.append(block("stderr", mask(r.stderr, base, bins, binfail)))
    entries = []
    for dirpath, dirnames, filenames in os.walk(base):
        for n in dirnames + filenames:
            p = Path(dirpath) / n
            entries.append((str(p.relative_to(base)), p))
    entries.sort()
    listing, files = "", []
    for rel, p in entries:
        st = os.lstat(p)
        mode = format(stat.S_IMODE(st.st_mode), "o")
        if stat.S_ISDIR(st.st_mode):
            listing += f"{rel}/ {mode}\n"
        else:
            listing += f"{rel} {mode}\n"
            files.append(block(f"file {rel}", mask(p.read_text(), base, bins, binfail)))
    out.append(block("tree", listing))
    out.extend(files)
    out.append(block("end"))
    return "".join(out)


def main():
    args = [a for a in sys.argv[1:] if a != "--check"]
    check = "--check" in sys.argv[1:]
    python = args[0] if args else "/usr/bin/python3"
    root = Path(tempfile.mkdtemp(prefix="lez-golden-")).resolve()
    try:
        for d in ("bin", "binfail", "cases"):
            (root / d).mkdir()
        shutil.copy(HERE / "fake_sequencer_service.sh", root / "bin" / "sequencer_service")
        (root / "binfail" / "sequencer_service").write_text("#!/bin/sh\nexit 7\n")
        for f in (root / "bin" / "sequencer_service", root / "binfail" / "sequencer_service"):
            f.chmod(0o755)
        bad = 0
        for name, steps in CASES.items():
            text = run_case(python, root, name, steps)
            path = HERE / f"{name}.golden"
            if check:
                if not path.is_file() or path.read_text() != text:
                    print(f"differs: {name}")
                    bad += 1
            else:
                path.write_text(text)
        print(f"{len(CASES)} cases, {bad} differ" if check else f"wrote {len(CASES)} goldens")
        sys.exit(1 if bad else 0)
    finally:
        shutil.rmtree(root)


if __name__ == "__main__":
    main()
