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
        #
        # The same `nix build --rebuild` must give the same $out. On macOS the
        # build folder differs in every build (/nix/var/nix/builds/nix-<pid>-<random>),
        # and the test programs carried it in three ways:
        # - QTest's __FILE__: the prefix map in preConfigure;
        # - Qt's QT_TESTCASE_BUILDDIR (QTEST_MAIN; only QFINDTESTDATA, which
        #   the tests do not use, reads it): QT_SKIP_DEFAULT_TESTCASE_DIRS;
        # - test_pilot_bridge's default fake path, a -D string no prefix map
        #   reaches: the build's copy of native-tests/CMakeLists.txt gets the
        #   same /build name. XMR_TEST_FAKE_PILOT (checkPhase, and every rerun
        #   from $out) wins anyway.
        postPatch = ''
          patchShebangs fake-pilot/xmr-pilot-fake
          substituteInPlace native-tests/CMakeLists.txt \
            --replace-fail 'set(FAKE_PILOT ''${CMAKE_CURRENT_SOURCE_DIR}/../fake-pilot/xmr-pilot-fake)' \
                           "set(FAKE_PILOT /build/$sourceRoot/fake-pilot/xmr-pilot-fake)"
        '';
        cmakeFlags = [ "-DQT_SKIP_DEFAULT_TESTCASE_DIRS=ON" ];
        preConfigure = ''
          export CXXFLAGS="''${CXXFLAGS-} -ffile-prefix-map=$NIX_BUILD_TOP=/build"
        '' + lib.optionalString pkgs.stdenv.hostPlatform.isDarwin ''
          export LDFLAGS="''${LDFLAGS-} -Wl,-oso_prefix,$NIX_BUILD_TOP/"
        '';
        doCheck = true;
        # pilot_protocol (pure) and pilot_bridge (against the fake pilot,
        # spec section 8), then the fake pilot's own test. Their output goes to
        # the build log (`nix log .#backend-tests`), not $out: it carries
        # timings and temporary folder names.
        checkPhase = ''
          runHook preCheck
          export HOME="$TMPDIR/home"
          mkdir -p "$HOME"
          export XMR_TEST_FAKE_PILOT="$PWD/../fake-pilot/xmr-pilot-fake"
          ctest --output-on-failure -V
          python3 -I ../fake-pilot/test_fake_pilot.py
          runHook postCheck
        '';
        # Only the test programs, to rerun them outside nix (repeat runs):
        # XMR_TEST_FAKE_PILOT=<alpha>/basecamp/fake-pilot/xmr-pilot-fake.
        installPhase = ''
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
