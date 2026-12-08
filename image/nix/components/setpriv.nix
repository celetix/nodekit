{ pkgs, build, static }:
build {
  pname = "nodekit-setpriv";
  inherit (pkgs.util-linux) src version;
  buildPhase = static + ''
    sh ./configure --prefix=/usr --disable-all-programs --enable-setpriv --disable-shared --enable-static \
      --disable-nls --disable-asciidoc --disable-poman --without-selinux --without-smack --without-audit \
      --without-udev --without-ncurses --without-ncursesw --without-readline
    make -j"$NIX_BUILD_CORES" setpriv LDFLAGS="$LDFLAGS -Wl,-Map,setpriv.map"
    test "$(./setpriv --version)" = "setpriv from util-linux $version"
    nm --defined-only setpriv | grep -E '[[:space:]]T[[:space:]]+capng_apply$'
    install -Dm755 setpriv "$out/setpriv"
    sed "s|$PWD|/usr/src/nodekit-build|g" setpriv.map > "$out/link-map.txt"
    cp COPYING config.h "$out/"
  '';
}
