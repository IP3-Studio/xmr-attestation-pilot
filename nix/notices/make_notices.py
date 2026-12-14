#!/usr/bin/env python3
"""Write THIRD-PARTY-NOTICES.txt for one platform variant of the package.

Run by nix/package.nix at build time only (never at run time, design D11):

  python3 -I make_notices.py --header HEADER.txt --out THIRD-PARTY-NOTICES.txt \
      --component LABEL LICENCE_FILE ...      (a whole program's own licence)
      --crates LABEL TREE_FILE VENDOR_DIR ... (the Rust crates linked into it)

TREE_FILE is the output of
  cargo tree --locked --offline -e normal --prefix none -f '{p}' -p <pkg> ...
for the build's own target, so it lists the crates that are compiled into the
shipped programs (plus their proc-macros), not every crate in Cargo.lock.
Lines are "name vX.Y.Z", "name vX.Y.Z (git-url#rev)" or "name vX.Y.Z (/path)";
path packages are the project's own code and are covered by its own licence.

VENDOR_DIR is crane's vendorCargoDeps output: <hash>/<name>-<version>/ per crate.
Each crate's licence expression comes from its Cargo.toml and every licence,
copyright and notice file at the top of the crate is copied in, once per
distinct text.

The output is deterministic: sorted, no timestamps, no store paths.
"""

import argparse
import hashlib
import os
import re
import sys
import tomllib

LICENCE_NAME = re.compile(r"^(LICEN[CS]E|COPYING|COPYRIGHT|NOTICE|UNLICENSE|AUTHORS)([-._].*)?$", re.I)

# Licence words that need a person to look before a release (copyleft or not
# a recognised permissive licence). Printed in the summary and on stderr.
REVIEW = re.compile(r"\b(A?GPL|LGPL|MPL|EPL|CDDL|SSPL|BUSL|CC-BY-SA|OSL|EUPL)", re.I)

TREE_LINE = re.compile(r"^(?P<name>[A-Za-z0-9_.+-]+) v(?P<version>\S+)(?P<rest>(?: \([^)]*\))*)$")
TREE_TAGS = {"*", "proc-macro"}


def die(msg):
    print(f"make_notices: {msg}", file=sys.stderr)
    sys.exit(1)


def read_text(path):
    with open(path, "rb") as f:
        data = f.read()
    text = data.decode("utf-8", errors="replace").replace("\r\n", "\n")
    return text.rstrip() + "\n"


def index_vendor(vendor):
    """name-version -> crate dir, over every source folder of the vendor dir."""
    found = {}
    for sub in sorted(os.listdir(vendor)):
        subdir = os.path.join(vendor, sub)
        if not os.path.isdir(subdir):
            continue
        for crate in sorted(os.listdir(subdir)):
            path = os.path.join(subdir, crate)
            if os.path.isdir(path):
                found.setdefault(crate, path)
    return found


def crate_licence(crate_dir):
    expr = None
    licence_file = None
    try:
        with open(os.path.join(crate_dir, "Cargo.toml"), "rb") as f:
            pkg = tomllib.load(f).get("package", {})
        lic = pkg.get("license")
        if isinstance(lic, str):
            expr = lic.strip()
        elif isinstance(lic, dict) and lic.get("workspace"):
            expr = "(inherited from its workspace)"
        lf = pkg.get("license-file")
        if isinstance(lf, str):
            licence_file = lf
    except (OSError, tomllib.TOMLDecodeError):
        pass
    files = []
    for name in sorted(os.listdir(crate_dir)):
        path = os.path.join(crate_dir, name)
        if os.path.isfile(path) and LICENCE_NAME.match(name):
            files.append(path)
    if licence_file:
        path = os.path.normpath(os.path.join(crate_dir, licence_file))
        if os.path.isfile(path) and path not in files:
            files.append(path)
    return expr, files


def parse_tree(tree_file):
    crates = {}
    own = set()
    with open(tree_file, encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line:
                continue
            m = TREE_LINE.match(line)
            if not m:
                die(f"cannot read cargo tree line: {line!r}")
            name, version = m["name"], m["version"]
            groups = [g for g in re.findall(r"\(([^)]*)\)", m["rest"]) if g not in TREE_TAGS]
            if len(groups) > 1:
                die(f"cannot read cargo tree line: {line!r}")
            source = groups[0] if groups else None
            if source and source.startswith("/"):
                own.add(name)
                continue
            crates[(name, version)] = source or "crates.io"
    return crates, own


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--header", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--component", nargs=2, action="append", default=[], metavar=("LABEL", "FILE"))
    ap.add_argument("--crates", nargs=3, action="append", default=[], metavar=("LABEL", "TREE", "VENDOR"))
    args = ap.parse_args()

    texts = {}        # sha256 -> text
    users = {}        # sha256 -> set of "name version"
    sections = []
    review = []
    no_text = []

    def add_text(text, user):
        h = hashlib.sha256(text.encode()).hexdigest()
        texts[h] = text
        users.setdefault(h, set()).add(user)
        return h

    out = [read_text(args.header)]

    out.append("=" * 78 + "\nPART 1. THE PROGRAMS BUNDLED IN THIS PACKAGE AND THEIR OWN LICENCES\n" + "=" * 78 + "\n")
    for label, path in args.component:
        out.append(f"\n----- {label} -----\n\n{read_text(path)}")

    total = 0
    for label, tree, vendor in args.crates:
        crates, own = parse_tree(tree)
        index = index_vendor(vendor)
        rows = []
        for (name, version), source in sorted(crates.items()):
            key = f"{name}-{version}"
            crate_dir = index.get(key)
            if crate_dir is None:
                die(f"{label}: {key} is in the cargo tree but not in the vendor dir")
            expr, files = crate_licence(crate_dir)
            ids = [add_text(read_text(p), f"{name} {version}") for p in files]
            if not ids:
                no_text.append(f"{name} {version} ({label}): {expr or 'no licence field'}")
            if expr is None or REVIEW.search(expr):
                review.append(f"{name} {version} ({label}): {expr or 'no licence field'}")
            rows.append((name, version, expr or "(no licence field)", source, ids))
        total += len(rows)
        sec = [f"\n{'=' * 78}\nPART 2. RUST CRATES COMPILED INTO: {label}\n"
               f"{len(rows)} third-party crates; the project's own crates ({len(own)}) are under its own licence above.\n{'=' * 78}\n"]
        for name, version, expr, source, ids in rows:
            refs = ", ".join("#" + h[:12] for h in sorted(set(ids))) or "no licence file in the crate"
            src = "" if source == "crates.io" else f"  [{source}]"
            sec.append(f"{name} {version}  {expr}{src}\n    texts: {refs}\n")
        sections.append("".join(sec))

    out.extend(sections)

    out.append(f"\n{'=' * 78}\nPART 3. LICENCE, COPYRIGHT AND NOTICE TEXTS OF THE CRATES ({len(texts)} distinct texts)\n{'=' * 78}\n")
    for h in sorted(texts, key=lambda k: (sorted(users[k])[0], k)):
        who = ", ".join(sorted(users[h]))
        out.append(f"\n----- #{h[:12]} (sha256 {h}) -----\nUsed by: {who}\n\n{texts[h]}")

    if no_text:
        out.append(f"\n{'=' * 78}\nCRATES THAT SHIP NO LICENCE FILE ({len(no_text)}); their licence expression applies\n{'=' * 78}\n")
        out.extend(f"{x}\n" for x in sorted(no_text))

    body = "".join(out)
    if "/nix/store/" in body or "/Users/" in body:
        die("output would contain a local or store path")
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(body)

    print(f"make_notices: {total} crates, {len(texts)} distinct texts, "
          f"{len(no_text)} crates without a licence file, {len(review)} to review", file=sys.stderr)
    for r in sorted(review):
        print(f"make_notices: review: {r}", file=sys.stderr)


if __name__ == "__main__":
    main()
