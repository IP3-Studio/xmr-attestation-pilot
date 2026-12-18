#!/bin/sh
# Darwin link wrapper for LEZ (design D19, 0.2.1; owner N1).
#
# nix/lez.nix passes `-C linker=<this file's store path>` in RUSTFLAGS on
# darwin only. rustc then links through this script instead of `cc`; it runs
# the same `cc` from PATH with the same arguments, plus
# `-Wl,-oso_prefix,$NIX_BUILD_TOP/`.
#
# Why: ld64 hashes the debug map (the N_OSO paths of the object files, all
# under the random build folder /nix/var/nix/builds/nix-<pid>-<n>/) into
# LC_UUID before the strip, so LC_UUID, and the signature page hash over it,
# changed with every build (v0.2.0's RC1). -oso_prefix drops the folder from
# those paths, so a rebuild gives the same bytes.
#
# Why a wrapper: the build folder is known only at build time, and RUSTFLAGS
# must stay one constant string, the same in lez-deps and both binary
# derivations, because cargo fingerprints it (nix/lez.nix). The script reads
# NIX_BUILD_TOP when it runs, so RUSTFLAGS holds only its store path.
#
# Outside a Nix build (NIX_BUILD_TOP unset) it adds nothing.
if [ -n "${NIX_BUILD_TOP:-}" ]; then
  exec cc "$@" "-Wl,-oso_prefix,${NIX_BUILD_TOP}/"
fi
exec cc "$@"
