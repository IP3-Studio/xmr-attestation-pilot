#!/usr/bin/env python3
"""Writes lez/programs/prebuilt/v2/ from lez/programs/build.sh outputs
(design 3.7 D16, review-security H1, review-feasibility M5).

    python3 -I lez/programs/prebuilt/v2/make_manifest.py \\
      --development <programs.json, build 1> <programs.json, build 2> \\
      --stage-a <programs.json, build 1> <programs.json, build 2> \\
      --rzup-version 0.6.0 --rust-url <archive URL> --cpp-url <archive URL>

Each policy must have been built twice, from two build roots and with a
second HOME, RISC0_HOME and CARGO_HOME (a fresh `rzup install` and a fresh
`cargo fetch --locked`). The script refuses unless, for each policy, the two
builds' .elf and .bin files are byte-identical, both records name the same
rzup archives (by sha256) and v1compat kernel, and each record's binaries
still hash as recorded. Then it copies build 1's .bin files to
<policy>/<program>.bin and writes MANIFEST.json beside this script. No local
path is written: build roots, homes and the image-id tool's paths are left
out.

MANIFEST.json, per file: sha256, bytes, image id (hex and LEZ ProgramId
words), user ELF length and sha256, segment count and mark; build inputs:
the guest source tree hash (source_tree_hash.py), the rzup archives
(version, name, URL, sha256), the risc0 crate versions (lez/programs and
image-id locks), the v1compat kernel's sha256 and the third-party source
pins of scripts/fetch-third-party.sh that build.sh copies.

The trusted image ids are not this file: they live in reviewed source,
crates/xmr-lez-admin/src/expected_images.rs, generated from this manifest by
gen_expected_images.py (review-security H1).
"""
import argparse
import hashlib
import json
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, "../../../.."))
sys.dont_write_bytecode = True
sys.path.insert(0, HERE)
import source_tree_hash  # noqa: E402

POLICIES = {"development": b"D", "stage-a": b"S"}
PROGRAMS = ("xmr_attest", "xmr_consumer")
MAGIC = b"XMR-LEZ-PARAMS/2"


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fail(msg):
    sys.exit(f"make_manifest: refusing: {msg}")


def lock_versions(lock, prefix):
    out, name = {}, None
    for line in open(lock, encoding="utf-8"):
        line = line.strip()
        if line.startswith("name = "):
            name = line.split('"')[1]
        elif line.startswith("version = ") and name and name.startswith(prefix):
            out.setdefault(name, []).append(line.split('"')[1])
            name = None
    return {k: v[0] if len(v) == 1 else v for k, v in sorted(out.items())}


def third_party_pins():
    """The rows of fetch-third-party.sh whose destinations build.sh copies."""
    text = open(os.path.join(REPO, "scripts/fetch-third-party.sh"), encoding="utf-8").read()
    block = text.split("SOURCES='", 1)[1].split("'", 1)[0]
    pins = []
    for row in block.strip().splitlines():
        name, repo, commit, tarball, tree, dests = row.split("|")
        used = [d for d in dests.split() if d.startswith("gate/lez-bench/")
                or d.startswith("gate/risc0-bench/vendor/sha2-")]
        if used:
            pins.append({"name": name, "github": repo, "commit": commit, "tree_sha256": tree,
                         "tarball_sha256": None if tarball == "-" else tarball, "destinations": used})
    return pins


def check_record(path, policy):
    rec = json.load(open(path))
    if rec.get("format") != "xmr-lez-programs-build/v2" or rec.get("programs_abi") != "v2":
        fail(f"{path} is not a build.sh v2 record")
    if rec.get("policy") != policy:
        fail(f"{path} is policy {rec.get('policy')!r}, not {policy}")
    mark = MAGIC + POLICIES[policy]
    if rec.get("params_mark") != mark.hex():
        fail(f"{path}: params_mark is not {mark!r}")
    out = os.path.dirname(rec["programs"]["xmr_attest"]["bin"])
    for name in PROGRAMS:
        p = rec["programs"][name]
        if sha256(p["bin"]) != p["bin_sha256"]:
            fail(f"{p['bin']} no longer hashes as recorded in {path}")
        elf = os.path.join(out, name + ".elf")
        if sha256(elf) != p["user_elf_sha256"]:
            fail(f"{elf} no longer hashes as recorded in {path}")
        for blob in (open(p["bin"], "rb").read(), open(elf, "rb").read()):
            if blob.count(MAGIC) != 1 or mark not in blob or b"XMR-LEZ-PARAMS/1" in blob:
                fail(f"{name} of {path} does not carry the mark {mark!r} exactly once")
    return rec, out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--development", nargs=2, required=True, metavar=("BUILD1", "BUILD2"))
    ap.add_argument("--stage-a", nargs=2, required=True, metavar=("BUILD1", "BUILD2"))
    ap.add_argument("--rzup-version", required=True)
    ap.add_argument("--rust-url", required=True)
    ap.add_argument("--cpp-url", required=True)
    args = ap.parse_args()

    rzup = kernel = None
    policies = {}
    for policy, pair in (("development", args.development), ("stage-a", args.stage_a)):
        (r1, out1), (r2, out2) = (check_record(p, policy) for p in pair)
        if r1["build_root"] == r2["build_root"]:
            fail(f"{policy}: both records come from the build root {r1['build_root']}")
        if r1["rzup"]["rust"]["installed"] == r2["rzup"]["rust"]["installed"]:
            fail(f"{policy}: both records use the rzup install at {r1['rzup']['rust']['installed']}")
        for name in PROGRAMS:
            for ext in (".elf", ".bin"):
                a, b = os.path.join(out1, name + ext), os.path.join(out2, name + ext)
                if open(a, "rb").read() != open(b, "rb").read():
                    fail(f"{policy} {name}{ext}: the two builds differ ({a}, {b}); "
                         "guest reproducibility must be investigated before any commit")
        for r in (r1, r2):
            tc = {c: {k: r["rzup"][c][k] for k in ("version", "archive", "archive_sha256", "files")}
                  for c in ("rust", "cpp")}
            rzup = rzup or tc
            kernel = kernel or r["v1compat_kernel_sha256"]
            if tc != rzup or r["v1compat_kernel_sha256"] != kernel or r["lez_commit"] != r1["lez_commit"]:
                fail("the four builds do not share the rzup archives, the v1compat kernel and the LEZ commit")
        mark = MAGIC + POLICIES[policy]
        os.makedirs(os.path.join(HERE, policy), exist_ok=True)
        files = {}
        for name in PROGRAMS:
            p = r1["programs"][name]
            dest = os.path.join(HERE, policy, name + ".bin")
            shutil.copyfile(p["bin"], dest)
            if sha256(dest) != p["bin_sha256"]:
                fail(f"the copy {dest} does not hash as recorded")
            files[name] = {
                "file": f"{policy}/{name}.bin",
                "sha256": p["bin_sha256"],
                "bytes": p["bin_bytes"],
                "image_id": p["image_id"],
                "image_id_words": p["image_id_words"],
                "user_elf_bytes": p["user_elf_bytes"],
                "user_elf_sha256": p["user_elf_sha256"],
                "segments": p["segments"],
                "mark": mark.decode(),
                "mark_hex": mark.hex(),
            }
        policies[policy] = files
        lez_commit = r1["lez_commit"]

    tree, count = source_tree_hash.tree_hash(REPO)
    rzup["rust"]["url"] = args.rust_url
    rzup["cpp"]["url"] = args.cpp_url
    manifest = {
        "format": "xmr-lez-prebuilt/v2",
        "programs_abi": "v2",
        "lez_commit": lez_commit,
        "note": "The trusted image ids are crates/xmr-lez-admin/src/expected_images.rs (reviewed source), "
                "generated from this file by gen_expected_images.py; a .bin and this manifest swapped "
                "together must still fail there (review-security H1).",
        "build": {
            "script": "lez/programs/build.sh (v2; XMR_LEZ_POLICY only)",
            "host": "macOS aarch64 (aarch64-apple-darwin toolchains; no Linux rebuild, review-feasibility M5)",
            "reproduced": "each policy built twice: two build roots, and a second HOME, RISC0_HOME and "
                          "CARGO_HOME (fresh rzup install, fresh cargo fetch --locked); .elf and .bin "
                          "byte-identical",
        },
        "build_inputs": {
            "guest_source_tree": {
                "sha256": tree,
                "files": count,
                "method": "lez/programs/prebuilt/v2/source_tree_hash.py",
            },
            "rzup": {"rzup_version": args.rzup_version, **rzup},
            "risc0_crates": {
                "lez/programs/Cargo.lock": lock_versions(os.path.join(REPO, "lez/programs/Cargo.lock"), "risc0-"),
                "lez/programs/image-id/Cargo.lock": lock_versions(
                    os.path.join(REPO, "lez/programs/image-id/Cargo.lock"), "risc0-"),
            },
            "v1compat_kernel": {
                "crate": "risc0-zkos-v1compat 2.2.3",
                "file": "elfs/v1compat.elf",
                "sha256": kernel,
            },
            "third_party_sources": third_party_pins(),
        },
        "programs": policies,
    }
    path = os.path.join(HERE, "MANIFEST.json")
    open(path, "w").write(json.dumps(manifest, indent=2) + "\n")
    print(f"make_manifest: wrote {path}", file=sys.stderr)


if __name__ == "__main__":
    main()
