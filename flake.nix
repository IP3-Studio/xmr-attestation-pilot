{
  description = "XMR Attestation (Alpha): the installable Basecamp app and every program it runs";

  # Every input is pinned to a commit here and locked in flake.lock. Build with
  # --no-update-lock-file (CI and local), so a build never moves a pin:
  #   nix build --no-update-lock-file .#lgx-portable -L
  inputs = {
    # c1572d8: the builder Basecamp 0.4.0 (4ae39f3) pins, as basecamp/flake.lock does.
    logos-module-builder.url = "github:logos-co/logos-module-builder/c1572d8fab858151e2547c752a856dc96215c290";

    # One nixpkgs for the module and the alpha programs: the builder's (e9f00bd).
    nixpkgs.follows = "logos-module-builder/nixpkgs";

    # crane and rust-overlay at the commits LEZ 3478211 locks, for the alpha
    # programs (nix/alpha-programs.nix: Rust 1.94.1). rust-overlay uses our
    # nixpkgs; LEZ keeps its own copies through its own lock (below).
    crane.url = "github:ipetkov/crane/e675a36b7377bebe41d548388a2501cbb16d380d";
    rust-overlay = {
      url = "github:oxalica/rust-overlay/b2ccad3b67335d368eef49ec48b9c8166858e73d";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    # LEZ v0.4.1 (design D14, review-feasibility M3). nix/lez.nix reuses its
    # crane setup, rust-overlay pin and native inputs (circuits, rapidsnark).
    # Its other inputs stay as LEZ's own flake.lock has them.
    lez = {
      url = "github:logos-blockchain/logos-execution-zone/347821138182b9daf09b5a8472ef003d959f51b2";
      # The rapidsnark flake's own lock has no nixpkgs (RF M3), so pin it here,
      # at the nixpkgs LEZ's flake.lock gives it (ac62194c).
      inputs.rust-rapidsnark.inputs.nixpkgs.follows = "lez-rapidsnark-nixpkgs";
    };
    lez-rapidsnark-nixpkgs.url = "github:NixOS/nixpkgs/ac62194c3917d5f474c1a844b6fd6da2db95077d";
  };

  outputs = inputs@{ self, nixpkgs, crane, rust-overlay, ... }:
    let
      lib = nixpkgs.lib;

      # The three release targets (design 4.1, Q7).
      systems = [ "aarch64-darwin" "x86_64-linux" "aarch64-linux" ];
      forAllSystems = lib.genAttrs systems;

      # Each nix/*.nix file is owned by one build task (workplan.json). They all
      # take the same arguments, and later ones also get the earlier results.
      perSystem = system:
        let
          pkgs = import nixpkgs {
            inherit system;
            overlays = [ rust-overlay.overlays.default ];
          };
          common = {
            inherit inputs lib pkgs system;
            craneLib = crane.mkLib pkgs;
            # The repo itself (git-tracked files only; gate/ and target/ are not).
            src = self;
          };

          alphaPrograms = import ./nix/alpha-programs.nix common; # N01
          lezPrograms = import ./nix/lez.nix common;              # N02
          monero = import ./nix/monero.nix common;                # N03

          programs = { inherit alphaPrograms lezPrograms monero; };

          # { packages, apps }: the mkLogosQmlModule outputs for this system.
          module = import ./nix/package.nix (common // programs); # N04

          # The prebuilt v2 guests (P05, design D16): package.nix reads and
          # checks them itself; nix/guests.nix re-exports that derivation.
          guests = import ./nix/guests.nix (common // { inherit module; });

          checks = import ./nix/checks.nix (common // programs // { inherit module; }); # N05

          # The unit tests' toolchains (ci.yml job `unit-tests`): Rust 1.94.1
          # from the pinned rust-overlay (the toolchain of
          # nix/alpha-programs.nix), and node and python3 from the pinned
          # nixpkgs. A devShell only: no package, check or app uses it.
          # macOS: mkShellNoCC, as the darwin stdenv's DEVELOPER_DIR and
          # SDKROOT make /usr/bin/python3 (the xcrun stub the tests call) run
          # a python3 from PATH as its child, which a test's kill misses.
          testsShell = (if pkgs.stdenv.hostPlatform.isDarwin then pkgs.mkShellNoCC else pkgs.mkShell) {
            packages = [ pkgs.rust-bin.stable."1.94.1".minimal pkgs.nodejs pkgs.python3 ];
          };
        in
        { inherit alphaPrograms lezPrograms monero guests module checks testsShell; };

      out = forAllSystems perSystem;
    in
    {
      packages = forAllSystems (system:
        let o = out.${system}; in
        o.module.packages // {
          alpha-programs = o.alphaPrograms;
          lez = o.lezPrograms;
          monero = o.monero;
          guests = o.guests;
        });

      apps = forAllSystems (system: out.${system}.module.apps);

      checks = forAllSystems (system: out.${system}.checks);

      # `nix develop .#tests`: cargo, node and python3 for the unit tests.
      devShells = forAllSystems (system: { tests = out.${system}.testsShell; });
    };
}
