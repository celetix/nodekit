//! Generic pinned package/overlay environment. No component-to-package mapping,
//! package-specific installers, tool inventories or library names are embedded.
const TEMPLATE: &str = r#"{ nixpkgs, overlays, inputs }:
let
  pkgs = import nixpkgs {
    system = inputs.system;
    config = { allowUnfree = false; };
    overlays = map (source: import source) overlays;
  };
  lib = pkgs.lib;
  lookup = selection: lib.getAttrFromPath selection.path pkgs;
  isEnvironment = p: p ? mkDerivation && p ? cc && p ? hostPlatform;
  environments = builtins.filter isEnvironment (map lookup inputs.packages);
  stdenv = if builtins.length environments == 1 then builtins.head environments
    else throw "select exactly one Nix stdenv in build.packages";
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
    in if selection.static then staticLibrary package else package
  ) inputs.packages;
  packages = builtins.filter (p: !(isEnvironment p)) selected;
  # Use Nix's normal multi-output development metadata. Never reinterpret an
  # absent attribute as a different output or automatically add a missing library.
  staticOutputs = map (selection:
    let package = staticLibrary (lookup selection);
    in map (name: lib.getOutput name package) package.outputs
  ) (builtins.filter (selection: selection.static) inputs.packages);
  packageRoots = lib.unique ((lib.concatMap (p: [ p (lib.getDev p) (lib.getLib p) (lib.getBin p) ]) packages)
    ++ lib.concatLists staticOutputs);
  roots = lib.unique (packageRoots ++ stdenv.initialPath ++ [ stdenv stdenv.cc stdenv.cc.bintools stdenv.cc.libc ]);
  # Explicit static outputs must not inject libc.a into dynamic build-helper
  # links. Expose all selected library prefixes only for actual static links.
  staticPrefixes = lib.concatMapStringsSep " " (p: "-B${p}/lib/") packageRoots;
  gcc = pkgs.writeShellScriptBin "gcc" ''
    for arg in "$@"; do
      case "$arg" in
        -static|-static-pie)
          exec ${stdenv.cc}/bin/gcc ${staticPrefixes} "$@"
          ;;
      esac
    done
    exec ${stdenv.cc}/bin/gcc "$@"
  '';
  path = lib.makeBinPath ([ gcc ] ++ packages ++ [ stdenv.cc stdenv.cc.bintools ] ++ stdenv.initialPath);
  metadata = pkgs.writeText "environment-selection.json" (builtins.toJSON {
    roots = roots ++ [ gcc ];
    inherit path;
    staticLibraries = staticOutputs;
  });
  inventoryScript = pkgs.writeText "environment-inventory.py" ''
    import json, pathlib
    data = json.load(open("${metadata}"))
    for outputs in data.pop("staticLibraries"):
        if not any(archive.is_file() for root in outputs for archive in pathlib.Path(root).rglob("*.a")):
            raise RuntimeError("static-library selection supplied no archive")
        data["roots"].extend(root for root in outputs if root not in data["roots"])
    tools = {}
    for directory in data["path"].split(":"):
        root = pathlib.Path(directory)
        if not root.exists():
            continue
        for entry in sorted(root.iterdir()):
            if entry.is_file() and entry.stat().st_mode & 0o111:
                tools.setdefault(entry.name, str(entry))
    # The HTTPS consumer needs a CA bundle, not a package with a particular name.
    certificates = sorted({str(pathlib.Path(root) / "etc/ssl/certs/ca-bundle.crt")
        for root in data["roots"] if (pathlib.Path(root) / "etc/ssl/certs/ca-bundle.crt").is_file()})
    if len(certificates) != 1:
        raise RuntimeError("expected one selected CA bundle")
    data.update(tools=tools, certificate=certificates[0])
    print(json.dumps(data, sort_keys=True, indent=2))
  '';
  shellInputs = builtins.filter (p: (p.outputName or "out") != "static") packages;
  inventory = stdenv.mkDerivation {
    name = "nodekit-environment-inventory";
    buildInputs = shellInputs;
    phases = [ "buildPhase" ];
    buildPhase = ''
      export PATH=${lib.escapeShellArg path}
      python3 ${inventoryScript} > "$out"
    '';
  };
in assert stdenv.cc.isGNU or false;
{
  packages.x86_64-linux.inventory = inventory;
  devShells.x86_64-linux.default = (pkgs.mkShell.override { inherit stdenv; }) {
    # This is a native environment: every selected package is available to
    # build tools AND target compiler/pkg-config hooks. No semantic role table.
    packages = shellInputs;
    buildInputs = shellInputs;
    # Explicit selections precede propagated inputs with the same .pc name.
    PKG_CONFIG_PATH = (lib.makeSearchPathOutput "dev" "lib/pkgconfig" packages)
      + ":" + (lib.makeSearchPathOutput "dev" "share/pkgconfig" packages);
    strictDeps = true;
    hardeningDisable = [ "all" ];
    NODEKIT_TOOL_INVENTORY = inventory;
    shellHook = "";
  };
}
"#;

pub fn render() -> String {
    TEMPLATE.into()
}
