# A synthetic UDS peer, not a second Nodekit service or a Cargo workspace target.
{ pkgs, build, compilerCheck, linkFlags }:
let
  libc = pkgs.closureInfo { rootPaths = [ pkgs.glibc ]; };
in build {
  name = "nodekit-mock-engine";
  nativeBuildInputs = [ pkgs.rustc pkgs.removeReferencesTo ];
  phases = [ "buildPhase" ];
  passthru.nodekitModelIntegrity = "fs-verity";
  allowedReferences = [];
  buildPhase = ''
    runHook preBuild
    rustc -vV | cmp - ${compilerCheck}
    mkdir -p "$out/bin"
    rustc --edition=2024 --target x86_64-unknown-linux-gnu --crate-name mock \
      -Copt-level=2 -Cpanic=abort -Cstrip=symbols -Ctarget-feature=+crt-static \
      -Crelocation-model=pic -Clinker-features=-lld -Clinker="$CC" \
      ${pkgs.lib.concatMapStringsSep " " (flag: "-Clink-arg=${flag}") linkFlags} \
      --remap-path-prefix="$PWD=/usr/src/mock" --remap-path-prefix="${./mock.rs}=/usr/src/mock.rs" \
      ${./mock.rs} -o "$out/bin/engine"
    # Static glibc embeds locale and loader search paths, including its bootstrap libgcc.
    # Scrub just those references; allowedReferences still rejects any other input.
    while read -r path; do
      case "$path" in
        ${pkgs.glibc}|*-libgcc) remove-references-to -t "$path" "$out/bin/engine" ;;
      esac
    done < ${libc}/store-paths
    chmod 0555 "$out/bin/engine"
  '';
}
