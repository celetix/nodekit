# Node-only startup, included in /init at build time.
APPLICATION_ROLE=nodekit
RUN_OPTIONS=nosuid,nodev,noexec,size=16m,nr_inodes=1024,mode=0755
SERVICE_ROOT_OPTIONS=mode=0755,nosuid,nodev
readonly engine_cap_mask=00000000002015c0
# Provisional boot limits in MiB, not a qualified vLLM capacity profile.
readonly engine_jit_mib=16 engine_tmp_mib=32 engine_shm_mib=16

prepare_target_devices() {
    [ ! -L /dev/kmsg ] || stop invalid-kmsg-device
    check_device /dev/kmsg 1:b
    must /bin/busybox-init chown 0:0 /dev/kmsg
    must /bin/busybox-init chmod 0600 /dev/kmsg
    check_kmsg /dev/kmsg
}

prepare_target_root() {
    [ -d /run/engine-image ] || fail missing-engine-image
    must "$BOOT" mkdir -m 0755 "$sandbox/bin" "$sandbox/etc/nodekit" "$sandbox/run/root-engine" "$sandbox/run/engine-jit" "$sandbox/run/engine-cgroup"
    # FD 5 pins the preparation directory, not a child bind mount. Detaching
    # the old root at the second pivot would uncover a non-executable stub.
    # Keep exactly one measured tool in the Node's sealed tmpfs directory.
    local source_size copy_size
    source_size=$(clean "$BOOT" stat -c '%s' /bin/busybox-init) || fail init-tool-size
    clean "$BOOT" tee "$sandbox/bin/busybox-init" </bin/busybox-init >/dev/null || fail init-tool-copy
    copy_size=$(clean "$BOOT" stat -c '%s' "$sandbox/bin/busybox-init") || fail init-copy-size
    [ "$source_size" = "$copy_size" ] || fail truncated-init-tool
    must "$BOOT" chmod 0755 "$sandbox/bin/busybox-init"
    must "$BOOT" mkdir -m 0755 "$sandbox/etc/ssl" "$sandbox/etc/ssl/certs"
    for file in /init /usr/bin/setpriv /run/engine-image /etc/ssl/certs/ca-certificates.crt; do
        bind_readonly "$file"
    done
    if [ -e /run/model-host ] || [ -L /run/model-host ]; then
        bind_readonly /run/model-host
    fi
    must "$BOOT" mkdir -m 0755 "$sandbox/run/engine"
    mount_view --bind /run/engine "$sandbox/run/engine"
    # PID 1 retains this mountpoint only after device and mount checks.
    if [ -d /run/data-disk ]; then
        must "$BOOT" mkdir -m 0755 "$sandbox/disk"
        mount_view --bind /run/data-disk "$sandbox/disk"
        mount_view -o remount,bind,rw,nosuid,nodev,noexec none "$sandbox/disk"
    fi
    # Delegate migration, kill and observation only for the workload subtree.
    for file in cgroup.procs cgroup.kill cgroup.events; do
        : > "$sandbox/run/engine-cgroup/$file"
        mount_view --bind "/sys/fs/cgroup/nodekit/engine/$file" "$sandbox/run/engine-cgroup/$file"
    done
    for file in zero random urandom; do
        : > "$sandbox/dev/$file"
        mount_view --bind "/dev/$file" "$sandbox/dev/$file"
        mount_view -o remount,bind,rw,nosuid,dev,noexec none "$sandbox/dev/$file"
    done
    @PLATFORM_PREPARE_ROOT@
}

configure_target_role() {
    caps=-all,+net_bind_service,+sys_admin,+net_admin,+setuid,+setgid,+setpcap
    cap_mask=$engine_cap_mask
    # setpriv needs PR_SET_KEEPCAPS for the second UID transition. Lock
    # it in the generation after setup, not in the Node parent.
    securebits=+noroot,+noroot_locked,-no_setuid_fixup,-no_setuid_fixup_locked
    expected_securebits=noroot,noroot_locked
}

enter_target_outer() {
    # Up to 4096 pinned active files and 4096 preparing, plus sockets and transient FDs.
    # Set both limits before dropping root; the manager needs no CAP_SYS_RESOURCE.
    ulimit -n 16384 || fail descriptor-limit
    printf '0\n' > /sys/fs/cgroup/nodekit/manager/cgroup.procs
}

dispatch_target_stage() {
    if [ "${2:-}" = engine ]; then
        engine_dispatch "$@"
        fail engine-stage-returned
    fi
}

engine_open_regular() {
    # These fixed paths have only root-owned non-writable parents on the RAM
    # root, before any workload starts. Inspect and consume the same open FD.
    local parent=${1%/*}
    while [ -n "$parent" ]; do
        [ -d "$parent" ] && [ ! -L "$parent" ] && [ "$(clean "$BOOT" stat -c '%u:%g:%a' "$parent")" = 0:0:755 ] || fail unsafe-engine-parent
        parent=${parent%/*}
    done
    [ -f "$1" ] && [ ! -L "$1" ] || fail invalid-engine-file
    exec 8<"$1"
    [ -f /proc/self/fd/8 ] && [ /proc/self/fd/8 -ef "$1" ] || fail engine-file-changed
    [ "$(clean "$BOOT" stat -L -c '%d:%u:%g:%a:%h' /proc/self/fd/8)" = "$(clean "$BOOT" stat -c '%d' /):0:0:$2:1" ] || fail unsafe-engine-file
    engine_bytes=$(clean "$BOOT" stat -L -c '%s' /proc/self/fd/8) || fail engine-file-size
}

@PLATFORM_FUNCTIONS@

prepare_target() {
    must "$BOOT" mkdir -m 0700 /run/engine-image /run/engine
    engine_open_regular /opt/nodekit/engine.squashfs 444
    [ "$engine_bytes" -gt 0 ] || fail empty-engine
    mount_view -t squashfs -o ro,nosuid,nodev /proc/self/fd/8 /run/engine-image
    exec 8<&-
    found=0
    while read -r id parent dev root target rest; do
        [ "$target" = /run/engine-image ] || continue
        IFS= read -r ro <"/sys/dev/block/$dev/ro" && IFS= read -r auto <"/sys/dev/block/$dev/loop/autoclear" && [ "$ro:$auto" = 1:1 ] || fail engine-loop
        found=1
    done </proc/self/mountinfo
    [ "$found" = 1 ] || fail missing-engine-loop
    mount_view -t tmpfs -o size=1m,nr_inodes=32,nosuid,nodev,noexec,mode=2770,uid=10003,gid=10001 tmpfs /run/engine
    must "$BOOT" chmod 2770 /run/engine
    printf '%s\n' '+memory +pids' > /sys/fs/cgroup/cgroup.subtree_control
    local group=/sys/fs/cgroup/nodekit
    must "$BOOT" mkdir -m 0700 "$group"
    printf '%s\n' '+memory +pids' > "$group/cgroup.subtree_control"
    must "$BOOT" mkdir -m 0700 "$group/manager" "$group/engine"
    printf '512\n' > "$group/engine/pids.max"
    printf '1\n' > "$group/engine/memory.oom.group"
    must "$BOOT" chown 10001:10001 "$group/cgroup.procs" "$group/engine/cgroup.procs" "$group/engine/cgroup.kill"
    @PLATFORM_PREPARE@
}

engine_stdio() {
    check_device "/proc/$$/fd/0" 1:3
    read_fd_flags 0
    [ "$((fd_flags & (3 | 02000000 | 010000000)))" = 0 ] || fail engine-stdin
    [ -p "/proc/$$/fd/1" ] && [ "/proc/$$/fd/1" -ef "/proc/$$/fd/2" ] && [ ! -e "/proc/$$/fd/3" ] || fail engine-stdio
    for n in 1 2; do read_fd_flags "$n"; [ "$((fd_flags & (3 | 04000 | 02000000)))" = 1 ] || fail engine-writer; done
    check_extra_fds
}

engine_bind() {
    mount_view --bind "$1" "$sandbox/$2"
    mount_view -o "remount,bind,$3" none "$sandbox/$2"
}

engine_generation() {
    local engine_name=$1
    [ -d /proc/self/fd/0 ] || fail missing-pinned-model
    sandbox=/run/root-engine
    mount_view --make-rprivate /
    mount_view -t tmpfs -o size=2m,nr_inodes=128,nosuid,nodev,mode=0755,uid=10001,gid=10001 tmpfs "$sandbox"
    for d in bin usr nix model run run/engine jit tmp dev dev/shm proc oldroot; do must "$BOOT" mkdir -m 0755 "$sandbox/$d"; done
    for d in bin usr nix; do engine_bind "/run/engine-image/$d" "$d" ro,nosuid,nodev; done
    # FD 0 pins the original mount. After unshare, Linux rejects a bind
    # directly from another namespace's FD. Use only its unique private clone
    # in this namespace and recheck the mounted root against the pinned FD.
    local selected= mount_id parent device root target rest
    # Redirect only read, not the loop: FD 0 is the model pin.
    exec 8</proc/self/mountinfo
    while read -r mount_id parent device root target rest <&8; do
        case "$target" in
            /tmp/model-??????) ;;
            *) continue ;;
        esac
        [ "$target" -ef /proc/self/fd/0 ] || continue
        [ -z "$selected" ] || fail ambiguous-model-mount
        selected=$target
    done
    exec 8<&-
    [ -n "$selected" ] || fail missing-model-mount
    mount_view -o rbind "$selected" "$sandbox/model"
    mount_view -o remount,bind,ro,nosuid,nodev,noexec none "$sandbox/model"
    [ "$sandbox/model" -ef /proc/self/fd/0 ] || fail model-mount-changed
    exec 0</dev/null
    engine_stdio
    engine_bind /run/engine-jit jit rw,nosuid,nodev
    engine_bind /run/engine run/engine rw,nosuid,nodev,noexec
    mount_view -t tmpfs -o "size=${engine_tmp_mib}m,nr_inodes=65536,nosuid,nodev,mode=0700,uid=10003,gid=10003" tmpfs "$sandbox/tmp"
    mount_view -t tmpfs -o "size=${engine_shm_mib}m,nr_inodes=65536,nosuid,nodev,noexec,mode=0700,uid=10003,gid=10003" tmpfs "$sandbox/dev/shm"
    for d in null zero random urandom; do
        case "$d" in null) expected=1:3; access=rw;; zero) expected=1:5; access=ro;; random) expected=1:8; access=ro;; urandom) expected=1:9; access=ro;; esac
        [ ! -L "/dev/$d" ] || fail symlink-engine-device
        check_device "/dev/$d" "$expected"
        : >"$sandbox/dev/$d"
        engine_bind "/dev/$d" "dev/$d" "$access,nosuid,dev,noexec"
    done
    @PLATFORM_BIND@
    mount_view -t proc -o ro,nosuid,nodev,noexec,hidepid=2 proc "$sandbox/proc"
    must "$BOOT" ip link set lo up
    open_preparation_fds
    cd "$sandbox"; must "$BOOT" pivot_root . oldroot; cd /
    must "$BOOT" umount -n -l /oldroot; must "$BOOT" rmdir /oldroot
    must "$BOOT" mount -n -o remount,ro,nosuid,nodev none /
    ulimit -c 0 || fail engine-core-limit
    "$BOOT" env -i PATH=/usr/bin:/bin HOME=/tmp TMPDIR=/tmp LC_ALL=C TZ=UTC "$SETPRIV" \
        --reuid=10003 --regid=10003 --clear-groups --no-new-privs \
        --bounding-set=-all --inh-caps=-all --ambient-caps=-all \
        --securebits=+noroot,+noroot_locked,+keep_caps_locked,-no_setuid_fixup,-no_setuid_fixup_locked \
        "$BOOT" sh "$SELF" --engine-identity engine "$engine_name" & main=$!
    close_spare_fds
    status=0; wait "$main" || status=$?; trap - EXIT; exit "$status"
}

engine_dispatch() {
    role=engine
    case "$1:$#" in
        --engine-launch:4)
            # The Node owns the child. Close kmsg and enroll before any fork.
            exec 3<&-
            read_credentials
            [ "$uids" = '10001 10001 10001 10001' ] && [ "$gids" = "$uids" ] && [ -z "$groups" ] && [ "$nnp" = 1 ] || fail engine-launch-identity
            for mask in "$cap_inh" "$cap_prm" "$cap_eff" "$cap_bnd" "$cap_amb"; do [ "$mask" = "$engine_cap_mask" ] || fail engine-launch-capabilities; done
            [ -d /proc/self/fd/0 ] || fail missing-pinned-model
            printf '0\n' > /run/engine-cgroup/cgroup.procs || fail engine-enrollment
            # The JIT mount lives in the Node's private mount namespace, not
            # the guest root. Reuse only for the same pinned model.
            mounted=0
            while read -r id parent dev root target rest; do
                if [ "$target" = /run/engine-jit ]; then mounted=1; fi
            done < /proc/self/mountinfo
            case "$4:$mounted" in
                fresh:1) must "$BOOT" umount -n /run/engine-jit; mounted=0 ;;
                fresh:0|reuse:0|reuse:1) ;;
                *) fail engine-cache-policy ;;
            esac
            if [ "$mounted" = 0 ]; then
                mount_view -t tmpfs -o "size=${engine_jit_mib}m,nr_inodes=262144,nosuid,nodev,mode=0700,uid=10003,gid=10003" tmpfs /run/engine-jit
            fi
            exec "$BOOT" unshare -m --mount-proc -- "$BOOT" sh "$SELF" --engine-namespace engine "$3" ;;
        --engine-namespace:3)
            # Only the private launch namespace gets a writable proc view.
            printf '1000\n' > /proc/self/oom_score_adj || fail engine-oom-priority
            exec "$BOOT" unshare -m -p -n -i -f --mount-proc -- "$BOOT" sh "$SELF" --engine-generation engine "$3" ;;
        --engine-generation:3) [ "$$" -eq 1 ] || fail engine-namespace-init; engine_generation "$3" ;;
        --engine-identity:3)
            [ "$$" -ne 1 ] || fail engine-workload-child; select_preparation_fds; check_preparation_fds
            read_credentials
            [ "$uids" = '10003 10003 10003 10003' ] && [ "$gids" = "$uids" ] && [ -z "$groups" ] && [ "$nnp" = 1 ] || fail engine-identity
            for mask in "$cap_inh" "$cap_prm" "$cap_eff" "$cap_bnd" "$cap_amb"; do [ "$mask" = 0000000000000000 ] || fail engine-capabilities; done
            cd /tmp; umask 0007
            export HOME=/tmp TMPDIR=/tmp PATH=/usr/bin:/bin LC_ALL=C LANG=C TZ=UTC
            unset PWD OLDPWD SHLVL _
            engine_stdio; close_spare_fds; preparation_fds=0; check_extra_fds
            exec /usr/bin/engine "$3" ;;
        *) fail invalid-engine-stage ;;
    esac
}
