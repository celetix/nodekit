# CA-only startup, included in /init at build time. These bring-up ceilings
# are not qualified cold rebuild budgets.
APPLICATION_ROLE=ca
# Allow space beyond the live Node closure for acquisition and staging.
RUN_OPTIONS=nosuid,nodev,size=64g,nr_inodes=1048576,mode=0755
SERVICE_ROOT_OPTIONS=mode=0755,nosuid,nodev,size=1m,nr_inodes=256

prepare_target() {
    must /bin/busybox-init mkdir -m 0700 /run/ca/image /run/ca/nix /run/ca/tmp
    must /bin/busybox-init chown 10001:10001 /run/ca/image /run/ca/nix /run/ca/tmp
    printf '%s\n' '+memory +pids' > /sys/fs/cgroup/cgroup.subtree_control
    must /bin/busybox-init mkdir /sys/fs/cgroup/ca
    # 88 GiB total: tmpfs pages and compiler/worker memory share this cgroup.
    printf '%s\n' 94489280512 > /sys/fs/cgroup/ca/memory.max
    printf '%s\n' 1 > /sys/fs/cgroup/ca/memory.oom.group
    printf '%s\n' 2048 > /sys/fs/cgroup/ca/pids.max
}

configure_target_role() {
    service_directory=/workspace/nodekit
    service_home=/tmp
    service_tmp=/tmp
    service_path=/usr/bin:/bin
}

enter_target_outer() {
    printf '%s\n' "$$" > /sys/fs/cgroup/ca/cgroup.procs
    ulimit -c 0 || fail core-limit
    ulimit -n 8192 || fail descriptor-limit
}

prepare_target_root() {
    for directory in bin workspace nix etc/nodekit etc/ssl etc/ssl/certs; do
        must /bin/busybox-init mkdir -m 0755 -p "$sandbox/$directory"
    done
    bind_readonly /usr/bin/image
    bind_readonly /workspace/nodekit
    bind_readonly /etc/nodekit
    bind_readonly /etc/group
    # Each build-time literal is one validated name:absolute-path pair.
    for link in @PROGRAM_PATHS@; do
        must /bin/busybox-init ln -s "${link#*:}" "$sandbox/usr/bin/${link%%:*}"
    done
    must /bin/busybox-init ln -s /usr/bin/sh "$sandbox/bin/sh"
    must /bin/busybox-init ln -s '@CERTIFICATE@' "$sandbox/etc/ssl/certs/ca-certificates.crt"
    # Nix opens a PTY for each derivation log. Never bind the outer devpts.
    must /bin/busybox-init mkdir -m 0755 "$sandbox/dev/pts"
    mount_view -t devpts -o newinstance,nosuid,noexec,mode=0600,ptmxmode=0666 devpts "$sandbox/dev/pts"
    check_device "$sandbox/dev/pts/ptmx" 5:2
    must /bin/busybox-init ln -s pts/ptmx "$sandbox/dev/ptmx"
    # No disk, console, kmsg or complete devtmpfs is exposed to the CA.
    for runtime_device in zero full random urandom tty; do
        case "$runtime_device" in
            zero) number=1:5 ;; full) number=1:7 ;; random) number=1:8 ;;
            urandom) number=1:9 ;; tty) number=5:0 ;;
        esac
        [ ! -L "/dev/$runtime_device" ] || fail symlink-runtime-device
        check_device "/dev/$runtime_device" "$number"
        : > "$sandbox/dev/$runtime_device" || fail create-runtime-device
        mount_view --bind "/dev/$runtime_device" "$sandbox/dev/$runtime_device"
        mount_view -o remount,bind,rw,nosuid,dev,noexec none "$sandbox/dev/$runtime_device"
    done
}

prepare_target_workspace() {
    for directory in image nix tmp; do
        source=/run/ca/$directory
        [ -d "$source" ] && [ ! -L "$source" ] || fail invalid-ca-workspace
        owner=$(clean "$BOOT" stat -c '%u:%g:%a' "$source") || fail stat-ca-workspace
        [ "$owner" = 10001:10001:700 ] || fail unsafe-ca-workspace
        case "$directory" in
            image) destination=/workspace/nodekit/target/image ;;
            nix) destination=/nix ;;
            tmp) destination=/tmp ;;
        esac
        [ -d "$sandbox$destination" ] && [ ! -L "$sandbox$destination" ] || fail missing-ca-mountpoint
        mount_view --bind "$source" "$sandbox$destination"
        mount_view -o remount,bind,rw,nosuid,nodev,exec none "$sandbox$destination"
    done
    must /bin/busybox-init mkdir -m 0755 "$sandbox/nix/store"
    must /bin/busybox-init chown 10001:10001 "$sandbox/nix/store"
    # Mount writable /nix first, then protect every verified store object.
    for store in @STORE_PATHS@; do bind_readonly "$store"; done
    # Rootless namespace creation must write its own uid_map/gid_map.
    proc_access=rw
}

prepare_target_exec() {
    # Registration initializes the local store. No setup FD or key is passed.
    (
        close_spare_fds
        export PATH=/usr/bin:/bin HOME=/tmp TMPDIR=/tmp
        export NIX_USER_CONF_FILES=/dev/null NIX_CONF_DIR=/nonexistent-nodekit-config
        export NIX_CONFIG='experimental-features = nix-command
sandbox = true
sandbox-fallback = false
build-users-group =
'
        /usr/bin/nix-store --store local --load-db < /etc/nodekit/bootstrap-registration || exit 125
        while IFS= read -r store; do
            name=${store##*/}
            /usr/bin/nix-store --store local --add-root "/nix/var/nix/gcroots/bootstrap-$name" --realise "$store" >/dev/null || exit 125
        done < /etc/nodekit/bootstrap-store-paths
    ) || fail bootstrap-store-initialization
    export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
    export NIX_SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
}
