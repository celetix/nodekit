# One manual kernel recipe. External modules see this boot kernel's dev output.
{ pkgs, stdenv, target, platform, seed }:
let
  inherit (pkgs) lib;
  inherit (pkgs.linux) src version;
  modular = platform.driver != null;
  configfile = stdenv.mkDerivation {
    name = "nodekit-${target}-kconfig-${version}";
    inherit src;
    nativeBuildInputs = with pkgs; [ bc bison flex perl elfutils openssl ];
    phases = [ "unpackPhase" "buildPhase" ];
    buildPhase = ''
      # Both kernel variants depend on this check of the same unmodified source.
      # Linux 6.18.67 already flushes the deferred writer close before mount_root.
      perl -0777 -ne '
        s{/\*.*?\*/}{}gs;
        my @closes = /\bfput\(out_file\);/g;
        die "unreviewed RAM writer close ordering\n" unless @closes == 1
          && /\bfput\(out_file\);\s*init_flush_fput\(\);\s*out:/;
      ' init/do_mounts_rd.c
      export ARCH=x86 KCONFIG_ALLCONFIG=${seed} KCONFIG_WARN_UNKNOWN_SYMBOLS=1 KCONFIG_WERROR=1
      make allnoconfig
      make olddefconfig
      grep -Fx '${if modular then "CONFIG_MODULES=y" else "# CONFIG_MODULES is not set"}' .config
      grep -Fx '# CONFIG_BLK_DEV_WRITE_MOUNTED is not set' .config
      cp .config "$out"
    '';
  };
  kernel = (pkgs.linuxManualConfig {
    inherit src version configfile stdenv;
    config.CONFIG_MODULES = if modular then "y" else "n";
    extraMakeFlags = [ "LOCALVERSION=" ];
  }).overrideAttrs (old: lib.optionalAttrs modular {
    # Node supports external modules but builds none in-tree. The pinned
    # certificate cleanup otherwise invokes rm without arguments on an empty
    # modules.order. Keep the normal cleanup for any nonempty list.
    postInstall = let
      cleanup = "modules.order | xargs -d'\\n' rm";
    in assert lib.assertMsg (lib.hasInfix cleanup old.postInstall) "review kernel certificate cleanup";
      lib.replaceStrings [ cleanup ] [ "modules.order | xargs -r -d'\\n' rm" ] old.postInstall;
  });
  driver = if modular then platform.driver (pkgs.linuxPackagesFor kernel) else null;
  bundle = pkgs.runCommand "nodekit-${target}-kernel-${version}" {
    nativeBuildInputs = lib.optionals modular [ pkgs.python3 pkgs.kmod ];
  } ''
    mkdir -p "$out"
    cp ${kernel}/bzImage "$out/bzImage"
    cp ${kernel}/System.map "$out/System.map"
    cp ${kernel.dev}/vmlinux "$out/vmlinux"
    cp ${kernel.dev}/lib/modules/${version}/build/.config "$out/config"
    ${lib.optionalString modular ''
    ${driver.check}
    python3 - "$out/payload" ${version} ${pkgs.writeText "module-outputs.json" (builtins.toJSON [ driver.outputs ])} <<'PY'
import json, pathlib, shutil, stat, subprocess, sys
root = pathlib.Path(sys.argv[1]); version = sys.argv[2]
for outputs in json.load(open(sys.argv[3])):
    count = 0
    for output in outputs:
        for base in ["lib/modules/" + version, "lib/firmware"]:
            source = pathlib.Path(output, base)
            if not source.exists(): continue
            for path in sorted(source.rglob("*")):
                mode = path.lstat().st_mode
                if stat.S_ISDIR(mode): continue
                if base.startswith("lib/modules/"):
                    if path.name.endswith('.ko.cer'): continue  # kmodigest sidecar, not a module
                    if ".ko." in path.name: raise ValueError("unsupported compressed module")
                    if path.suffix != ".ko": continue
                    if not stat.S_ISREG(mode): raise ValueError("invalid module inode")
                    magic = subprocess.check_output(["modinfo", "-F", "vermagic", path], text=True).split()
                    if not magic or magic[0] != version: raise ValueError("wrong module kernel release")
                    count += 1
                elif not stat.S_ISREG(mode): raise ValueError("unsupported firmware inode")
                dest = root / base / path.relative_to(source)
                dest.parent.mkdir(parents=True, exist_ok=True)
                with path.open("rb") as src, dest.open("xb") as dst: shutil.copyfileobj(src, dst)
                dest.chmod(0o444)
    if not count: raise ValueError("selected package supplied no matching kernel module")
PY
    ''}
  '';
in assert !modular || target == "node";
{ inherit driver version; output = bundle; }
