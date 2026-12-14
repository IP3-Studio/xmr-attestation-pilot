#!/usr/bin/env python3
"""The guest source tree hash of MANIFEST.json (design 3.7 D16).

    python3 -I lez/programs/prebuilt/v2/source_tree_hash.py [<repo>]

Prints one JSON object: the SHA-256 over the "sha256  ./path" lines, sorted
by path in byte order, of every file of this repository that
lez/programs/build.sh copies into its build root, and the file count. It is the method of tree_sha256 in
scripts/fetch-third-party.sh, over these paths:

    Cargo.toml                          ([workspace.package], inherited)
    crates/xmr-attest-protocol/
    crates/xmr-lez-wire/
    lez/programs/                       (without prebuilt/: the outputs)
    lez/standalone/make_program_bin.py  (wraps each user ELF)

Like build.sh's copy (rsync --exclude target --exclude .git), any path with
a part named "target" or ".git" is left out, and so is ".DS_Store". The
third-party sources (gate/lez-bench/{lez-src,vendor},
gate/risc0-bench/vendor/sha2-*) are not in this hash: each is pinned by its
own tree SHA-256 in scripts/fetch-third-party.sh, recorded in the manifest.
"""
import hashlib
import json
import os
import sys

PATHS = [
    "Cargo.toml",
    "crates/xmr-attest-protocol",
    "crates/xmr-lez-wire",
    "lez/programs",
    "lez/standalone/make_program_bin.py",
]
SKIP_PARTS = {"target", ".git", ".DS_Store"}
SKIP_PREFIX = "lez/programs/prebuilt/"


def files(repo):
    for top in PATHS:
        full = os.path.join(repo, top)
        if os.path.isfile(full):
            yield top
            continue
        if not os.path.isdir(full):
            sys.exit(f"source_tree_hash: {top} is missing in {repo}")
        for here, dirs, names in os.walk(full):
            dirs[:] = [d for d in dirs if d not in SKIP_PARTS]
            for n in names:
                if n in SKIP_PARTS:
                    continue
                rel = os.path.relpath(os.path.join(here, n), repo).replace(os.sep, "/")
                if (rel + "/").startswith(SKIP_PREFIX):
                    continue
                if os.path.islink(os.path.join(repo, rel)):
                    sys.exit(f"source_tree_hash: {rel} is a symlink; the method has no rule for it")
                yield rel


def tree_hash(repo):
    lines = []
    for rel in sorted(files(repo), key=lambda r: ("./" + r).encode()):
        h = hashlib.sha256()
        with open(os.path.join(repo, rel), "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        lines.append(f"{h.hexdigest()}  ./{rel}\n".encode())
    return hashlib.sha256(b"".join(lines)).hexdigest(), len(lines)


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    repo = sys.argv[1] if len(sys.argv) > 1 else os.path.normpath(os.path.join(here, "../../../.."))
    digest, count = tree_hash(repo)
    print(json.dumps({"sha256": digest, "files": count}))


if __name__ == "__main__":
    main()
