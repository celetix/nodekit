{ nixpkgs, inputs }:
let
  pkgs = import nixpkgs { system = inputs.system; config.allowUnfree = false; };
  inherit (pkgs) lib;
  lookup = selection: lib.getAttrFromPath selection.path pkgs;
  isEnvironment = p: p ? mkDerivation && p ? cc && p ? hostPlatform;
  environments = builtins.filter (s: isEnvironment (lookup s)) inputs.packages;
  environmentFor = set: if builtins.length environments == 1 then
    lib.getAttrFromPath (builtins.head environments).path set
    else throw "select exactly one Nix stdenv in build.packages";
  stdenv = environmentFor pkgs;
  staticLibrary = package:
    let args = lib.functionArgs package.override;
    in if args ? static then package.override ({ static = true; }
         // lib.optionalAttrs (args ? stdenv) { inherit stdenv; })
       else if args ? stdenv then package.override {
         stdenv = pkgs.stdenvAdapters.makeStaticLibraries stdenv;
       }
       else throw "package does not support a static library variant";
  selected = map (selection:
    let package = lookup selection;
    in {
      value = if selection.static then staticLibrary package else package;
      inherit (selection) static;
    }) inputs.packages;
  packages = builtins.filter (p: !(isEnvironment p)) (map (s: s.value) selected);
  # Never put a separate static libc output on a host tool's linker path.
  # Only final guest links get these -L flags. The compiler is stdenv's own cc.
  common = builtins.filter (p: (p.outputName or "out") != "static") packages;
  staticLibs = lib.unique (lib.concatMap (s:
    if (s.value.outputName or "out") == "static" then [ s.value ]
    else if s.static then [ (lib.getLib s.value) ] ++ lib.optional (s.value ? static) s.value.static
    else []) selected);
  linkFlags = map (p: "-L${p}/lib") staticLibs;
  staticFlags = lib.concatStringsSep " " linkFlags;
  roots = lib.unique ((lib.concatMap (p: [ p (lib.getDev p) (lib.getLib p) (lib.getBin p) ]) packages)
    ++ staticLibs ++ stdenv.initialPath ++ [ stdenv stdenv.cc stdenv.cc.bintools stdenv.cc.libc ]);
  # Keep all approved roots in the locked closure, but only expose tools
  # consumed by verification and CA bootstrap. No scan of every bin/ directory.
  path = lib.makeBinPath (packages ++ [ stdenv.cc stdenv.cc.bintools ] ++ stdenv.initialPath);
  certificate = assert lib.assertMsg (builtins.elem pkgs.cacert packages) "select cacert in build.packages";
    "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
  metadata = pkgs.writeText "environment-selection.json" (builtins.toJSON { inherit roots path certificate; });
  inventory = stdenv.mkDerivation {
    name = "nodekit-environment-inventory";
    nativeBuildInputs = common;
    phases = [ "buildPhase" ];
    buildPhase = ''
      python3 - ${metadata} > "$out" <<'PY'
import json, pathlib, shutil, sys
with open(sys.argv[1]) as source:
    data = json.load(source)
if not pathlib.Path(data['certificate']).is_file():
    raise ValueError('missing selected CA bundle')
tools = {}
for name in 'env sh nix nix-store debugfs e2fsck mke2fs gzip mcopy mdir sfdisk tar curl git'.split():
    tools[name] = shutil.which(name, path=data['path'])
    if not tools[name]: raise ValueError('missing verified tool: ' + name)
data['tools'] = tools
print(json.dumps(data, sort_keys=True, indent=2))
PY
    '';
  };
  # Both imports use the same locked revision; only selected guest packages may be unfree.
  guest = import nixpkgs { system = inputs.system; config.allowUnfree = true; };
  workspace = builtins.path { path = ./workspace; name = "nodekit-source"; };
  identity = inputs.identity;
  build = attrs: stdenv.mkDerivation ({
    nativeBuildInputs = common ++ (attrs.nativeBuildInputs or []);
    buildInputs = common;
    strictDeps = true;
    phases = [ "unpackPhase" "buildPhase" ];
    preBuild = ''
      export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1
      export CC=${stdenv.cc}/bin/gcc CXX=${stdenv.cc}/bin/g++
    '';
  } // builtins.removeAttrs attrs [ "nativeBuildInputs" ]);
  # One offline compiler/link probe per environment, shared by all programs.
  # Check actual symbols, not whether some unrelated .a happens to exist.
  compilerCheck = build {
    name = "nodekit-compiler-check";
    phases = [ "buildPhase" ];
    buildPhase = ''
      runHook preBuild
      export CARGO_HOME=$TMPDIR/cargo
      mkdir -p "$CARGO_HOME" src
      printf '[package]\nname="compiler-check"\nversion="0.0.0"\nedition="2024"\n[workspace]\n' > Cargo.toml
      touch src/lib.rs
      cargo rustc --offline -- -vV > "$out"
      grep -q '^rustc ' "$out"
      grep -Fx 'host: x86_64-unknown-linux-gnu' "$out"
      test "$("$CC" -dumpmachine)" = x86_64-unknown-linux-gnu
      printf 'int main(void) { return 0; }\n' > probe.c
      "$CC" -fPIE -static-pie ${staticFlags} -o probe probe.c \
        -Wl,--require-defined=TLS_method,--require-defined=EVP_sha256,--require-defined=capng_apply \
        -lssl -lcrypto -lcap-ng -pthread -ldl
      readelf -hW probe | grep -E 'Type: +DYN'
      readelf -dW probe | grep -E 'FLAGS_1.*PIE'
      readelf -lWd probe > headers
      if grep -E 'INTERP|\((NEEDED|RPATH|RUNPATH|TEXTREL)\)' headers; then exit 1; fi
    '';
  };
  # Cargo.lock owns the Git revision. Both Microsoft crates share this NAR.
  vendor = pkgs.rustPlatform.importCargoLock {
    lockFile = builtins.path { path = ./workspace/Cargo.lock; name = "Cargo.lock"; };
    outputHashes."tee-attestation-verification-crypto-1.0.8" = "sha256-sgcVyVgPItjbmDvcBpHjXNUaa4k8t+nRpZheKGGzL+c=";
  };
  # Cargo discovers both workspace members before selecting a binary. Keep
  # their entry points, but only the image tool embeds the entire image recipe.
  programSource = binary: builtins.path {
    name = "nodekit-${binary}-source";
    path = ./workspace;
    filter = path: type: let
      file = lib.removePrefix (toString ./workspace + "/") path;
    in type == "directory" || builtins.elem file [
      "Cargo.toml" "Cargo.lock" "src/main.rs" "image/Cargo.toml"
      "image/src/main.rs" "image/src/nix/discovery.rs"
    ] || lib.hasPrefix "crates/attestation/" file || (
      if binary == "image" then lib.hasPrefix "image/" file || lib.hasPrefix "src/providers/" file
      else file == "manifest.toml" || (lib.hasPrefix "src/" file
        && (!(lib.hasPrefix "src/bin/" file) || file == "src/bin/${binary}.rs"))
    );
  };
  program = binary: features: build {
    name = "nodekit-program-${binary}";
    src = programSource binary;
    NODEKIT_PROVIDER = identity.provider;
    NODEKIT_REVISION = identity.revision;
    nativeBuildInputs = [ pkgs.rustPlatform.cargoSetupHook ];
    # cargoSetupHook uses this read-only vendor tree instead of copying it.
    cargoVendorDir = "../${vendor.name}";
    cargoDepsHook = ''ln -s ${vendor} ${vendor.name}'';
    buildPhase = ''
      runHook preBuild
      test -s ${compilerCheck}
      cmp Cargo.lock ${vendor}/Cargo.lock
      export CARGO_HOME=$TMPDIR/cargo CARGO_NET_OFFLINE=true OPENSSL_STATIC=1 SOURCE_DATE_EPOCH=0
      export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=$CC
      export CFLAGS="-ffile-prefix-map=$PWD=/usr/src/nodekit -ffile-prefix-map=${vendor}=/usr/src/vendor"
      export CXXFLAGS="$CFLAGS"
      # Explicit --target keeps these linker arguments out of host build scripts and proc macros.
      export RUSTFLAGS="--remap-path-prefix=$PWD=/usr/src/nodekit --remap-path-prefix=${vendor}=/usr/src/vendor -Cdebuginfo=0 -Cstrip=symbols -Ctarget-feature=+crt-static -Crelocation-model=pic -Clinker-features=-lld ${lib.concatMapStringsSep " " (flag: "-Clink-arg=${flag}") linkFlags}"
      cargo build --frozen --release --package ${if binary == "image" then "image" else "nodekit"} \
        --bin ${binary} --target x86_64-unknown-linux-gnu ${lib.optionalString (features != []) "--features ${lib.concatStringsSep "," features}"}
      cmp Cargo.lock ${vendor}/Cargo.lock
      install -Dm755 target/x86_64-unknown-linux-gnu/release/${binary} "$out/bin/${binary}"
    '';
  };
  linux = import ./linux.nix {
    inherit pkgs guest build workspace identity inputs staticFlags compilerCheck linkFlags;
    # linuxPackagesFor inherits the kernel's stdenv, including its license policy.
    stdenv = environmentFor guest;
    inherit program;
  };
  provider = import ./providers/gcp.nix { inherit pkgs identity; boot = linux; };
in assert (stdenv.cc.isGNU or false) && stdenv.hostPlatform.libc == "glibc";
{
  packages.x86_64-linux = { inherit inventory; } // lib.optionalAttrs (inputs ? identity) {
    native = linux;
    inherit (provider) gcp archive;
  };
}
