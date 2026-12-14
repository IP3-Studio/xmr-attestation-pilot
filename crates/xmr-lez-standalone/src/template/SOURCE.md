# The embedded template

`local.json` is LEZ's own sequencer template, copied byte for byte so that no
file of LEZ's source tree is read at run time (phase G design 3.6, D11).

- Source: `logos-blockchain/logos-execution-zone` at
  `347821138182b9daf09b5a8472ef003d959f51b2` (LEZ v0.4.1, the commit
  `scripts/fetch-third-party.sh` pins as `gate/lez-bench/lez-src`), file
  `lez/sequencer/service/networks/local.json`.
- Size 1942 bytes, sha256
  `2e7506816a5196d194dfdd97cb35ba220738e17cfeab4c7dad6ec7901162570f`
  (checked by a unit test in `src/lib.rs`).
- Licence: LEZ is MIT licensed ("Copyright (c) 2025 Vac"); the file is
  redistributed under that licence.

`golden/` holds the outputs of `lez/standalone/lez_standalone.py` that the
Rust port is tested against (`golden/make_golden.py` writes them; see its
docstring). The goldens hold no machine paths: the case folder, the
binaries' folder, the time and the LEZ source path are placeholders.
