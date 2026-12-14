# The prebuilt v2 guests and their manifest (design D16):
# lez/programs/prebuilt/v2/{development,stage-a}/{xmr_attest,xmr_consumer}.bin
# and MANIFEST.json, each .bin checked against the manifest's sha256 and length.
#
# nix/package.nix (N04) builds and checks them (its `xmr-guests` package) and
# bundles them into lib/programs/. This file re-exports that one derivation as
# `packages.<sys>.guests`, so there is a single definition (I01 B4, R1-N00).
#
# Arguments (flake.nix, perSystem): inputs, lib, pkgs, system, craneLib, src,
# module ({ packages, apps }).
# Returns: $out/programs/{development,stage-a}/*.bin and $out/programs/MANIFEST.json.
{ module, ... }:

module.packages.xmr-guests
