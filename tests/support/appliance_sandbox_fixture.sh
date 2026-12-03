#!/bin/sh
# Adversarial worker fixture, never a real image producer or a verification verdict.
set -eux
original_path=$PATH
for binary in /nix/store/*-coreutils-*/bin/timeout; do
    [ -x "$binary" ] || continue
    tools=${binary%/timeout}
    break
done
: "${tools:?packaged coreutils missing}"
export PATH="$tools:/bin"
[ "$original_path" = /usr/bin:/bin ]
case "$HOME" in /workspace/nodekit/target/image/jobs/image-verification-*) ;; *) exit 40 ;; esac
[ "$HOME" = "$TMPDIR" ]
[ -z "${NODEKIT_TEST_PARENT_SECRET+x}" ]
for path in /attestation /run/ca /oldroot /sys/kernel/config /usr/bin/ca /nodekit-worker-launch /usr/bin/nodekit-worker-launch /dev/console /dev/kmsg \
    /dev/net/tun /proc/1/root/dev/net/tun /tmp/ca-private-canary /proc/1/root/tmp/ca-private-canary /proc/1/root/attestation \
    /workspace/nodekit/.git /workspace/nodekit/.env /workspace/nodekit/target/image/collateral \
    /nix/var/nix/daemon-socket/socket "${HOME%/*}/foreign-private-job"; do
    [ ! -e "$path" ] || { printf 'unexpected visible path: %s\n' "$path"; exit 41; }
done
[ ! -w /workspace/nodekit/manifest.toml ]
[ ! -w /workspace/nodekit/src/bin/ca.rs ]
while read -r field values; do
    case "$field" in
        Uid:|Gid:) [ "$values" = '1000 1000 1000 1000' ] || {
            set -- $values; [ "$#" = 4 ] && [ "$1:$2:$3:$4" = 1000:1000:1000:1000 ]; } ;;
        CapInh:|CapPrm:|CapEff:|CapBnd:|CapAmb:) [ "$values" = 0000000000000000 ] ;;
        NoNewPrivs:) [ "$values" = 1 ] ;;
    esac
done < /proc/self/status
count=0
while read -r id parent device root target options rest; do
    case "$target" in /nix/store/*)
        case ",$options," in *,ro,*) count=$((count+1)) ;; *) exit 42 ;; esac ;;
    esac
done < /proc/self/mountinfo
[ "$count" -ge 75 ]
# Both the CA's control listener and the fixture's parent-only canary must be hidden.
for port in 443 39091; do
    if timeout 2 /bin/sh -c "exec 7<>/dev/tcp/127.0.0.1/$port" 2>/dev/null; then exit 43; fi
done
gateway=
while read -r interface destination router rest; do
    [ "$destination" = 00000000 ] || continue
    gateway=$(printf '%d.%d.%d.%d' "$((16#${router:6:2}))" "$((16#${router:4:2}))" "$((16#${router:2:2}))" "$((16#${router:0:2}))")
    break
done < /proc/net/route
[ -n "$gateway" ]
if timeout 2 /bin/sh -c "exec 7<>/dev/tcp/$gateway/39091" 2>/dev/null; then exit 44; fi
# Connectivity observation only, not HTTPS authentication or an artifact fetch.
timeout 10 /bin/sh -c 'exec 7<>/dev/tcp/cache.nixos.org/443'
timeout 15 "$NODEKIT_NIX" --extra-experimental-features nix-command --store local \
    --option build-users-group '' eval --impure --offline --raw --expr builtins.currentSystem
printf '\n'
printf 'QUALIFICATION_WORKER_BOUNDARIES_OK readonly_stores=%s uid=1000 caps=0 nnp=1 private_paths_hidden=true loopback_and_gateway_hidden=true dns_and_outbound_tcp=true\n' "$count"
# Escape the original process group inside another namespace. Removing the
# assignment must kill this session too, not merely the Pasta group leader.
for binary in /nix/store/*-bubblewrap-*/bin/bwrap; do
    [ -x "$binary" ] || continue
    wrapper=$binary
    break
done
: "${wrapper:?packaged bubblewrap missing}"
mkfifo "$HOME/escaped.pipe"
"$wrapper" --unshare-user --uid 1000 --gid 1000 --unshare-pid --new-session \
    --die-with-parent --cap-drop ALL --ro-bind / / --bind "$HOME" "$HOME" --proc /proc \
    -- /bin/sh -c '
        exec 9<>"$HOME/escaped.pipe"
        printf "QUALIFICATION_ESCAPED_SESSION_READY\n"
        while :; do read -r -t 120 -u 9 ignored || :; done
    ' nodekit-escaped-worker-qualification &
wait
# Never create prepared.json or return success to the CA.
exit 45
