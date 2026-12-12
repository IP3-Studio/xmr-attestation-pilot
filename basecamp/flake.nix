{
  description = "XMR Attestation (Alpha): Basecamp app whose module backend runs the alpha's xmr-pilot";

  inputs = {
    # flake.lock pins c1572d8, the builder Basecamp 0.4.0 pins.
    logos-module-builder.url = "github:logos-co/logos-module-builder";
  };

  outputs = inputs@{ logos-module-builder, ... }:
    let
      lib = logos-module-builder.inputs.nixpkgs.lib;

      # What the module is built from: the backend sources, the view, the
      # icon and the UI tests. The fake pilot and the Node and native tests
      # are left out, so changing them does not rebuild the module.
      moduleSrc = lib.cleanSourceWith {
        src = ./.;
        name = "xmr_attestation_alpha-source";
        filter = path: type:
          let rel = lib.removePrefix (toString ./. + "/") (toString path);
          in !(builtins.elem rel [ "fake-pilot" "native-tests" "node-tests" "README.md" "package.json" ".gitignore" ])
             && !(lib.hasPrefix "result" rel);
      };

      module = logos-module-builder.lib.mkLogosQmlModule {
        src = moduleSrc;
        configFile = ./metadata.json;
        flakeInputs = inputs;
      };

      # The backend's own logic, built and run outside Basecamp against the
      # fake pilot: `nix build .#backend-tests -L`. Same nixpkgs (and so the
      # same Qt) as the module build.
      system = "aarch64-darwin";
      pkgs = import logos-module-builder.inputs.nixpkgs { inherit system; };
      # Only what the tests build from: the backend sources, the native tests
      # and the fake pilot. Changing the view or the UI tests does not rerun them.
      testsSrc = lib.cleanSourceWith {
        src = ./.;
        name = "xmr_attestation_alpha-backend-tests-source";
        filter = path: type:
          let rel = lib.removePrefix (toString ./. + "/") (toString path);
          in builtins.any (d: rel == d || lib.hasPrefix (d + "/") rel) [ "src" "native-tests" "fake-pilot" ]
             && !(lib.hasInfix "__pycache__" rel);
      };
      backendTests = pkgs.stdenv.mkDerivation {
        pname = "xmr_attestation_alpha-backend-tests";
        version = "0.1.0";
        src = testsSrc;
        cmakeDir = "../native-tests";
        nativeBuildInputs = [ pkgs.cmake pkgs.python3 ];
        buildInputs = [ pkgs.qt6.qtbase ];
        dontWrapQtApps = true;
        # The fake's "#!/usr/bin/env python3" is fine with the nix sandbox off
        # (this Mac's setting); patched, it also runs with the sandbox on. Only
        # the build's own copy of the source is changed.
        postPatch = ''
          patchShebangs fake-pilot/xmr-pilot-fake
        '';
        doCheck = true;
        # pilot_protocol (pure) and pilot_bridge (against the fake pilot,
        # spec section 8), then the fake pilot's own test. Every output line
        # is kept in $out.
        checkPhase = ''
          runHook preCheck
          # A failing ctest or fake-pilot test fails the build despite the tee.
          set -o pipefail
          export HOME="$TMPDIR/home"
          mkdir -p "$HOME"
          export XMR_TEST_FAKE_PILOT="$PWD/../fake-pilot/xmr-pilot-fake"
          ctest --output-on-failure -V 2>&1 | tee ctest.log
          python3 -I ../fake-pilot/test_fake_pilot.py 2>&1 | tee test_fake_pilot.log
          runHook postCheck
        '';
        installPhase = ''
          mkdir -p $out
          cp Testing/Temporary/LastTest.log ctest.log test_fake_pilot.log $out/
          # The test programs too, to rerun them outside nix (repeat runs):
          # XMR_TEST_FAKE_PILOT=<alpha>/basecamp/fake-pilot/xmr-pilot-fake.
          mkdir -p $out/bin
          cp test_pilot_protocol test_pilot_bridge $out/bin/
        '';
      };
    in
    module // {
      packages = module.packages // {
        ${system} = module.packages.${system} // { backend-tests = backendTests; };
      };
    };
}
