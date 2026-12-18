#!/bin/sh
# Trusted negative probe in the CA service root, not a real image producer.
set -eu
exec 1>&2
[ "$1" = measure ] && [ "$2" = node ] && [ "$3" = "$HOME/manifest.toml" ] || exit 39
[ "$PATH" = /usr/bin:/bin ]
case "$HOME" in /workspace/nodekit/target/image/jobs/image-verification-*) ;; *) exit 40 ;; esac
[ "$HOME" = "$TMPDIR" ]
[ -z "${NODEKIT_TEST_PARENT_SECRET+x}" ]
[ ! -e /dev/net/tun ]
[ ! -w /workspace/nodekit/manifest.toml ]
[ ! -w /workspace/nodekit/src/bin/ca.rs ]
while read -r field values; do
    case "$field" in
        Uid:|Gid:) [ "$values" = '10001 10001 10001 10001' ] || (
            set -- $values; [ "$#" = 4 ] && [ "$1:$2:$3:$4" = 10001:10001:10001:10001 ]) || exit 41 ;;
        CapInh:|CapPrm:|CapEff:|CapAmb:) [ "$values" = 0000000000000000 ] || exit 42 ;;
        NoNewPrivs:) [ "$values" = 1 ] || exit 43 ;;
    esac
done < /proc/self/status
count=0
while read -r id parent device root target options rest; do
    case "$target" in /nix/store/*)
        case ",$options," in *,ro,*) count=$((count+1)) ;; *) exit 44 ;; esac ;;
    esac
done < /proc/self/mountinfo
[ "$count" -gt 0 ]
[ -L /dev/ptmx ] && [ -c /dev/pts/ptmx ] && [ /dev/ptmx -ef /dev/pts/ptmx ] || exit 46
while IFS= read -r store; do
    case "$store" in
        /nix/store/*-coreutils-*)
            if [ -x "$store/bin/readlink" ] && [ -x "$store/bin/sleep" ]; then tools=$store; break; fi ;;
    esac
done < /etc/nodekit/bootstrap-store-paths
: "${tools:?missing bootstrap coreutils}"
sleeper=$tools/bin/sleep
shell=$("$tools/bin/readlink" /usr/bin/sh)
net=$("$tools/bin/readlink" /proc/self/ns/net)
# A fresh ordinary derivation must actually start a builder (including its
# logging PTY). Evaluation alone cannot demonstrate either boundary.
result=$("$NODEKIT_NIX" --extra-experimental-features nix-command --store local \
    --option build-users-group '' --option sandbox true --option sandbox-fallback false \
    build --impure --offline --no-link --print-out-paths \
    --argstr shell "${shell%/bin/sh}" --argstr tools "$tools" --argstr net "$net" --argstr job "$HOME" \
    --expr '{ shell, tools, net, job }: builtins.derivation {
      name = "ca-isolation-${builtins.hashString "sha256" job}";
      system = builtins.currentSystem;
      builder = "${builtins.storePath shell}/bin/sh";
      args = [ "-eu" "-c" "test ! -e /attestation; test ! -e /workspace/nodekit/manifest.toml; test ! -e \"$job\"; test \"$($reader /proc/self/ns/net)\" != \"$net\"; printf ok > \"$out\"" ];
      reader = "${builtins.storePath tools}/bin/readlink";
      inherit job net;
    }')
[ "$("$tools/bin/cat" "$result")" = ok ]
printf '\nQUALIFICATION_WORKER_BOUNDARIES_OK readonly_stores=%s uid=10001 caps=0 nnp=1 pty=1 sandbox_build=1\n' "$count"
# Hold an ordinary descendant in the supervised process group until cancellation.
(
    printf 'QUALIFICATION_GROUP_CHILD_READY\n'
    while :; do "$sleeper" 120; done
) &
wait
exit 45
