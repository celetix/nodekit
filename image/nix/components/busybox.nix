# Nixpkgs owns source patches and the minimal Kconfig merge. Nodekit selects
# the exact applets and inspects the resulting .config and dispatcher separately.
{ pkgs, build, target, config, staticFlags }:
variant:
let
  inherit (pkgs) lib;
  init = variant == "init";
  name = if init then "init-${target}" else variant;
  requested = config "busybox/${variant}.config" + lib.optionalString (init && target == "node")
    "\nCONFIG_MODPROBE_SMALL=y\nCONFIG_INSMOD=y\nCONFIG_MKNOD=y\n";
  settings = lib.filter (line: line != "" && !(lib.hasPrefix "#" line)) (lib.splitString "\n" requested);
  upstream = pkgs.busybox.override {
    enableMinimal = true;
    enableStatic = true;
    enableAppletSymlinks = false;
    useMusl = false;
    extraConfig = lib.concatMapStringsSep "\n" (line:
      assert lib.assertMsg (builtins.match "CONFIG_[A-Za-z0-9_]+=[yn]" line != null) "invalid BusyBox seed: ${line}";
      lib.replaceStrings [ "=" ] [ " " ] line
    ) settings;
  };
in build {
  pname = "nodekit-busybox-${name}";
  inherit (upstream) src version patches hardeningDisable;
  phases = [ "unpackPhase" "patchPhase" "configurePhase" "buildPhase" ];
  postPatch = upstream.postPatch + "\n" + ''
    # _GNU_SOURCE enables glibc's C23 type-generic search macros even in
    # BusyBox's gnu99 mode. Use the ordinary C functions expected by 1.37.
    substituteInPlace include/libbb.h --replace-fail '#include <string.h>' \
      $'#include <string.h>\n#undef strchr\n#undef strrchr\n#undef strstr\n#undef bsearch'
    # Kconfig forbids STATIC + PIE. Keep both semantics, but let GCC use
    # -static-pie rather than passing the conflicting -static and -pie pair.
    substituteInPlace Config.in --replace-fail \
      $'config PIE\n\tbool "Build position independent executable"\n\tdefault n\n\tdepends on !STATIC\n' \
      $'config PIE\n\tbool "Build position independent executable"\n\tdefault n\n'
  '';
  configurePhase = ''
    export ARCH=x86_64
    # This Kconfig can return success after an unknown symbol or choice warning.
    {
  '' + upstream.configurePhase + ''
    } 2>kconfig.log
    cat kconfig.log >&2
    if grep -qF ':warning:' kconfig.log; then exit 1; fi
  '';
  buildPhase = ''
    runHook preBuild
    make -j"$NIX_BUILD_CORES" CC="$CC" HOSTCC="$CC" \
      'CFLAGS_busybox=-static-pie ${staticFlags}' \
      CONFIG_EXTRA_CFLAGS="-ffile-prefix-map=$PWD=/usr/src/busybox" busybox
    mkdir -p "$out"
    cp .config "$out/config"
    cp include/applet_tables.h LICENSE "$out/"
    install -m755 busybox "$out/${if variant == "ntpd" then "ntpd" else "busybox"}"
    ${if variant == "ntpd" then ''
      # 1.37's SINGLE_APPLET_MAIN bypasses the multicall --help success
      # handler. ntpd's own option parser reports usage with status 1.
      status=0
      "$out/ntpd" --help > usage 2>&1 || status=$?
      test "$status" = 1
      grep -F 'Usage: ntpd' usage
    '' else ''
      "$out/busybox" --list > "$out/applets"
      "$out/busybox" --help 2>&1 | grep -F "BusyBox v$version"
      expected='$ '
      if test "$(id -u)" = 0; then expected='# '; fi
      env -u PS1 "$out/busybox" sh -c 'set -eu; [ "$PS1" = "$1" ]; (exit 0) & child=$!; wait "$child"' sh "$expected"
    ''}
  '';
}
