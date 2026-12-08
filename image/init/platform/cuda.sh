# Exclusive, stationary single-GPU guest. PCI inventory alone is not evidence
# of exclusive tenancy, GPU authenticity or confidential accelerator execution.
gpu_prepare_root() {
    # Non-recursive: never include configfs or the cgroup filesystem.
    bind_readonly /sys
    bind_readonly /dev/nodekit-gpu
}

gpu_pci() {
    local p vendor class count=0 vfs
    set +f
    for p in /sys/bus/pci/devices/*; do
        set -f
        [ -d "$p" ] || fail missing-pci-inventory
        IFS= read -r vendor < "$p/vendor" && IFS= read -r class < "$p/class" || fail unreadable-pci-device
        case "$class" in 0x03????|0x12????) ;; *) continue ;; esac
        [ "$vendor" = 0x10de ] || fail unexpected-accelerator
        [ ! -L "$p/physfn" ] || fail gpu-virtual-function
        if [ -e "$p/sriov_numvfs" ]; then
            IFS= read -r vfs < "$p/sriov_numvfs" && [ "$vfs" = 0 ] || fail gpu-active-vfs
        fi
        count=$((count + 1)); gpu_bdf=${p##*/}
    done
    set -f
    [ "$count" = 1 ] || fail expected-one-gpu
    case "$gpu_bdf" in
        [0-9a-f][0-9a-f][0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[01][0-9a-f].[0-7]) ;;
        *) fail gpu-address ;;
    esac
}

gpu_valid_uuid() {
    case "$1" in GPU-????????-????-????-????-????????????) ;; *) return 1 ;; esac
    local hex=${1#GPU-} IFS=-
    set -- $hex
    [ "$#" = 5 ] && [ "${#1}:${#2}:${#3}:${#4}:${#5}" = 8:4:4:4:12 ] || return 1
    case "$1$2$3$4$5" in *[!0-9a-fA-F]*) return 1 ;; esac
}

gpu_identity() {
    local a b value extra bus=
    [ "/sys/bus/pci/devices/$gpu_bdf/driver" -ef /sys/bus/pci/drivers/nvidia ] &&
        [ /sys/bus/pci/drivers/nvidia/module -ef /sys/module/nvidia ] || fail gpu-driver-binding
    set +f; set -- /proc/driver/nvidia/gpus/*; set -f
    [ "$#" = 1 ] && [ "$1" = "/proc/driver/nvidia/gpus/$gpu_bdf" ] || fail gpu-driver-inventory
    gpu_minor=; gpu_uuid=
    while read -r a b value extra; do
        case "$a $b" in
            'Device Minor:') [ -z "$gpu_minor$extra" ] && uint "$value" 247 || fail gpu-minor; gpu_minor=$value ;;
            'Bus Location:') [ -z "$bus$extra" ] && [ "$value" = "$gpu_bdf" ] || fail gpu-driver-address; bus=$value ;;
            'GPU UUID:')
                [ -z "$gpu_uuid$extra" ] || fail gpu-uuid
                gpu_valid_uuid "$value" || fail gpu-uuid
                gpu_uuid=$value ;;
        esac
    done < "$1/information"
    [ -n "$gpu_minor" ] && [ -n "$bus" ] && [ -n "$gpu_uuid" ] || fail incomplete-gpu-identity
    gpu_dir=/dev/nodekit-gpu/$gpu_bdf-$gpu_uuid
}

gpu_majors() {
    local number name extra chars=0 card= ctl=
    gpu_uvm_major=
    while read -r number name extra; do
        case "$number $name" in 'Character devices:') chars=1; continue ;; 'Block devices:') break ;; esac
        [ "$chars" = 1 ] || continue
        case "$name" in
            nvidia) [ -z "$card$extra" ] && [ "$number" = 195 ] || fail gpu-major; card=$number ;;
            nvidiactl) [ -z "$ctl$extra" ] && [ "$number" = 195 ] || fail gpu-control-major; ctl=$number ;;
            nvidia-uvm) [ -z "$gpu_uvm_major$extra" ] && uint "$number" 4095 && [ "$number" -gt 0 ] && [ "$number" != 195 ] || fail uvm-major; gpu_uvm_major=$number ;;
        esac
    done < /proc/devices
    [ -n "$card" ] && [ -n "$ctl" ] && [ -n "$gpu_uvm_major" ] || fail missing-gpu-major
}

gpu_nodes() {
    local action=$1 item major minor node expected dest
    case "$action" in stage|bind) ;; *) fail gpu-node-action ;; esac
    for item in nvidiactl "nvidia$gpu_minor" nvidia-uvm; do
        case "$item" in nvidiactl) major=195; minor=255 ;; nvidia-uvm) major=$gpu_uvm_major; minor=0 ;; *) major=195; minor=$gpu_minor ;; esac
        expected=$(printf '%x:%x' "$major" "$minor"); node=$gpu_dir/$item
        if [ -e "/dev/$item" ] || [ -L "/dev/$item" ]; then
            [ ! -L "/dev/$item" ] || fail symlink-gpu-device
            check_device "/dev/$item" "$expected"
        fi
        if [ "$action" = stage ]; then
            must "$BOOT" mknod "$node" c "$major" "$minor"
            must "$BOOT" chown 0:10003 "$node"; must "$BOOT" chmod 0660 "$node"
        fi
        [ ! -L "$node" ] || fail symlink-private-gpu
        check_device "$node" "$expected"
        [ "$(clean "$BOOT" stat -c '%u:%g:%a:%h' "$node")" = 0:10003:660:1 ] || fail private-gpu-access
        if [ "$action" = bind ]; then
            dest=$sandbox/dev/$item; : > "$dest"
            engine_bind "$node" "dev/$item" rw,nosuid,dev,noexec
            [ "$dest" -ef "$node" ] || fail gpu-bind-inode
            check_device "$dest" "$expected"
        fi
    done
}

gpu_prepare() {
    local release attempts=0 root_ok=0 id parent dev root target rest mod name
    [ "$$:$guest_supervisor" = 1:1 ] || fail gpu-requires-boot
    while read -r id parent dev root target rest; do
        if [ "$target" = / ] && [ "$dev:$root" = '1:0:/' ]; then root_ok=1; fi
    done < /proc/self/mountinfo
    [ "$root_ok" = 1 ] || fail gpu-requires-ram-root
    gpu_pci
    local boot_bdf=$gpu_bdf
    # proc sysctls need one buffered read; ash read can hit EOF after one byte.
    release=$(clean "$BOOT" tee < /proc/sys/kernel/osrelease) || fail kernel-release
    case "$release" in ''|*[!0-9.]*|*..*|.*|*.) fail kernel-release ;; esac
    for mod in nvidia nvidia-uvm; do
        case "$mod" in nvidia) name=nvidia ;; *) name=nvidia_uvm ;; esac
        [ ! -e "/sys/module/$name" ] || fail unexpected-preloaded-module
        engine_open_regular "/lib/modules/$release/kernel/drivers/video/$mod.ko" 444
        # BusyBox small insmod reads the uncompressed file for init_module.
        [ "$engine_bytes" -gt 0 ] && [ "$engine_bytes" -le 134217728 ] || fail gpu-module-size
        must "$BOOT" insmod /proc/self/fd/8
        exec 8<&-
        [ -d "/sys/module/$name" ] || fail gpu-module-not-loaded
    done
    while [ ! -r "/proc/driver/nvidia/gpus/$boot_bdf/information" ]; do
        [ "$attempts" -lt 5 ] || fail gpu-discovery-timeout
        must "$BOOT" sleep 1; attempts=$((attempts + 1))
    done
    gpu_pci; [ "$gpu_bdf" = "$boot_bdf" ] || fail gpu-replaced
    gpu_identity; gpu_majors
    must "$BOOT" mkdir -m 0710 /dev/nodekit-gpu "$gpu_dir"
    must "$BOOT" chown 0:10001 /dev/nodekit-gpu "$gpu_dir"
    gpu_nodes stage
    printf '1\n' > /proc/sys/kernel/modules_disabled || fail seal-modules
    gpu_check_seal
}

gpu_check_seal() {
    [ "$(clean "$BOOT" tee < /proc/sys/kernel/modules_disabled)" = 1 ] || fail modules-not-sealed
}

gpu_bind() {
    local dir grant
    gpu_check_seal
    gpu_pci; gpu_identity; gpu_majors
    for dir in /dev/nodekit-gpu "$gpu_dir"; do
        [ -d "$dir" ] && [ ! -L "$dir" ] && [ "$(clean "$BOOT" stat -c '%u:%g:%a' "$dir")" = 0:10001:710 ] || fail changed-gpu-grant
    done
    grant=$gpu_dir:$gpu_minor:$gpu_uvm_major
    gpu_nodes bind
    gpu_pci; gpu_identity; gpu_majors
    [ "$grant" = "$gpu_dir:$gpu_minor:$gpu_uvm_major" ] || fail gpu-changed-during-bind
}
