{ pkgs, build, static }:
build {
  pname = "nodekit-dhcpcd";
  inherit (pkgs.dhcpcd) src version;
  buildPhase = static + ''
    sh ./configure --prefix=/usr --sbindir=/usr/sbin --libexecdir=/usr/libexec --sysconfdir=/etc \
      --rundir=/run/dhcpcd --dbdir=/run/dhcpcd/db --enable-static --disable-privsep --disable-seccomp \
      --disable-debug --without-dev --without-udev --without-openssl --disable-auth --disable-ipv6 \
      --disable-ipv4ll --disable-arping --disable-ntp --with-hooks=resolv.conf --with-eghooks=
    make -C src -j"$NIX_BUILD_CORES" dhcpcd LDFLAGS="$LDFLAGS"
    make -C hooks dhcpcd-run-hooks
    src/dhcpcd --version > features
    grep -Fx "dhcpcd $version" features
    grep -Fx 'Compiled in features: INET ARP' features
    sh -n hooks/dhcpcd-run-hooks
    sh -n hooks/20-resolv.conf
    mkdir "$out"
    cp LICENSE config.h config.mk hooks/{dhcpcd-run-hooks,20-resolv.conf} src/dhcpcd "$out/"
  '';
}
