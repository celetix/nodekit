#!/bin/busybox-init sh
# /init on the kernel-mounted ext4 RAM root: preparation, supervision and roles.
# Nodekit serves TLS and key-bound evidence on 0.0.0.0:443, not inference or image approval. No kernel log reader or service seccomp yet.
set -efu
PATH=/bin:/sbin
IFS=' 	
'
export PATH LC_ALL=C LANG=C TZ=UTC HOME=/
unset ENV BASH_ENV CDPATH
umask 077

SELF=/init
BOOT=/bin/busybox-init
SETPRIV=/usr/bin/setpriv
preparation_fds=0
guest_supervisor=0
dhcp_pid=
log_pid=

clean() {
    # FD 4 belongs only to PID 1's temporary log anchor.
    "$BOOT" env -i PATH=/bin:/sbin LC_ALL=C LANG=C TZ=UTC HOME=/ "$@" 4>&-
}

# Role failures must never run PID 1's kill-all/poweroff path.
fail() {
    # Shared setup helpers may run during PID 1 boot too.
    [ "$guest_supervisor" = 0 ] || stop "$1"
    trap - EXIT
    printf 'init-role: stopped (%s)\n' "$1" >&2
    exit 125
}

stop() {
    if [ "$$" -ne 1 ]; then exit 125; fi
    trap - EXIT CHLD
    trap '' HUP INT TERM
    # Never write shutdown diagnostics into a full or readerless FIFO.
    # Before logging starts /dev may not be mounted: close outputs rather than
    # creating a regular /dev/null through a failed boot path.
    if [ -n "$log_pid" ]; then
        exec >/dev/null 2>&1 4>&-
        # Signal writers (including adopted children) first, tee last. Do not
        # wait for exits or draining: queued tail bytes may be lost. A racing
        # fork or uninterruptible process is left to the kernel's poweroff.
        set +f
        for process in /proc/[0-9]*; do
            set -f
            pid=${process##*/}
            case "$pid" in 1|"$log_pid") continue ;; esac
            clean "$BOOT" kill -KILL "$pid" || :
        done
        set -f
        clean "$BOOT" kill -KILL "$log_pid" || :
    else
        exec 1>&- 2>&- 4>&-
        clean "$BOOT" kill -KILL -1 || :
    fi
    exec "$BOOT" env -i "$BOOT" poweroff -f
    exit 125
}

uint() {
    case "$1" in ''|*[!0-9]*|0?*) return 1 ;; esac
    [ "${#1}" -le 10 ] && [ "$1" -le "$2" ]
}

ipv4() {
    case "$1" in ''|*[!0-9.]*) return 1 ;; esac
    address=$1
    IFS=.
    set -- $address
    IFS=' 	
'
    [ "$#" -eq 4 ] || return 1
    [ "$1.$2.$3.$4" = "$address" ] || return 1
    for octet do uint "$octet" 255 || return 1; done
    [ "$1" -gt 0 ] && [ "$1" -lt 224 ] && [ "$1" -ne 127 ]
}

# Only expand fixed sysfs globs, never a value read from external media.
# Return the unique partition directory, or an empty result for absence.
find_partition() {
    local label=$1 entry part disk line found sequence
    partition= partition_sequence=
    set +f
    set -- /sys/block/*/*/partition
    set -f
    for entry do
        [ -f "$entry" ] || continue
        part=${entry%/partition}
        IFS= read -r sequence < "${part%/*}/diskseq" || return 1
        found=0
        while IFS= read -r line; do
            [ "$line" = "PARTNAME=$label" ] || continue
            [ "$found" = 0 ] || return 1
            found=1
        done < "$part/uevent" || return 1
        [ "$found" = 1 ] || continue
        [ -z "$partition" ] || return 1
        partition=$part partition_sequence=$sequence
    done
    [ -n "$partition" ] || return 0
    # Dedicated disks only. Never select a sibling of the boot ESP.
    disk=${partition%/*}
    set +f
    set -- "$disk"/*/partition
    set -f
    [ "$#" = 1 ] && [ "$1" = "$partition/partition" ]
}

# FD 7 pins the whole disk. The kernel validated the GPT; independently
# match its primary entry to the kernel-exposed partition and requested label.
check_gpt() {
    local sector=$1 index=$2 start=$3 size=$4 label=$5 bytes table count first last scale expected actual byte
    case "$sector" in 512|4096) ;; *) return 1 ;; esac
    uint "$index" 128 && [ "$index" -gt 0 ] || return 1
    bytes=$(clean "$BOOT" hexdump -v -s "$sector" -n 92 -e '1/1 "%02x" "\n"' <&7) || return 1
    set -- $bytes
    [ "$#" = 92 ] && [ "$1$2$3$4$5$6$7$8" = 4546492050415254 ] || return 1
    shift 72
    [ "$5$6$7$8" = 00000000 ] || return 1
    table=$((0x$4$3$2$1))
    [ "$table" -ge 2 ] && [ "$table" -le 2048 ] || return 1
    shift 8
    count=$((0x$4$3$2$1))
    [ "$index" -le "$count" ] && [ "$5$6$7$8" = 80000000 ] || return 1
    bytes=$(clean "$BOOT" hexdump -v -s "$((table * sector + (index - 1) * 128))" -n 128 -e '1/1 "%02x" "\n"' <&7) || return 1
    set -- $bytes
    # Linux filesystem data type GUID in on-disk byte order, never an ESP.
    [ "$#" = 128 ] && [ "$1$2$3$4$5$6$7$8" = af3dc60f83847247 ] || return 1
    shift 8
    [ "$1$2$3$4$5$6$7$8" = 8e793d69d8477de4 ] || return 1
    shift 24
    # Keep all LBA conversions within signed 64-bit arithmetic.
    [ "$8" = 00 ] || return 1
    first=$((0x$8$7$6$5$4$3$2$1))
    shift 8
    [ "$8" = 00 ] || return 1
    last=$((0x$8$7$6$5$4$3$2$1))
    scale=$((sector / 512))
    [ "$last" -ge "$first" ] && [ "$start" = "$((first * scale))" ] &&
        [ "$size" = "$(((last - first + 1) * scale))" ] || return 1
    shift 16
    actual=
    for byte do actual=$actual$byte; done
    expected=$(printf '%s' "$label" | clean "$BOOT" hexdump -v -e '1/1 "%02x00"') || return 1
    [ "${#expected}" -eq "$((${#label} * 4))" ] || return 1
    while [ "${#expected}" -lt 144 ]; do expected=${expected}0000; done
    [ "$actual" = "$expected" ]
}

# Check both the devtmpfs inode and the sysfs major/minor association.
pinned_block() {
    local numbers
    [ -b "$1" ] && [ ! -L "$1" ] && [ "$1" -ef "$2" ] || return 1
    numbers=$(clean "$BOOT" stat -L -c '%t:%T' "$2") || return 1
    [ "$3" -ef "/sys/dev/block/$((0x${numbers%:*})):$((0x${numbers#*:}))" ]
}

mounted_partition() {
    local id parent dev root target opts tail flag
    while read -r id parent dev root target opts tail; do
        [ "$target" = "$1" ] || continue
        [ "$root" = / ] && [ "$dev" = "$2" ] || return 1
        case " $tail " in *' - ext4 '*) ;; *) return 1 ;; esac
        for flag in nosuid nodev noexec "$3"; do
            case ",$opts," in *",$flag,"*) ;; *) return 1 ;; esac
        done
        if [ "$3" = ro ]; then
            case ",$opts," in *,nosymfollow,*) ;; *) return 1 ;; esac
        fi
        return 0
    done < /proc/self/mountinfo
    return 1
}

# Recheck the same snapshot on both sides of mount(2), including the
# sequence recorded during discovery, not just the reused /dev name.
check_partition() {
    local current
    pinned_block "$parent" /proc/self/fd/7 "$disk" &&
        pinned_block "$child" /proc/self/fd/8 "$partition" &&
        IFS= read -r current < "$disk/diskseq" && [ "$partition_sequence" = "$current" ] &&
        IFS= read -r current < "$disk/ro" && [ "$current" = "$required_ro" ] &&
        IFS= read -r current < "$partition/dev" && [ "$current" = "$dev" ] &&
        IFS= read -r current < "$partition/start" && [ "$current" = "$start" ] &&
        IFS= read -r current < "$partition/size" && [ "$current" = "$size" ]
}

# Scope device FDs to a subshell in INIT's mount namespace. An open failure
# on optional data media must not abort PID 1 or leave a writable fallback.
mount_partition() (
    disk=${partition%/*}
    parent=/dev/${disk##*/}
    child=/dev/${partition##*/}
    case "$2" in
        /run/config-drive) mode=ro; required_ro=1; options=ro,noload,nosymfollow ;;
        /run/data-disk) mode=rw; required_ro=0; options=rw ;;
        *) return 1 ;;
    esac
    IFS= read -r sector < "$disk/queue/logical_block_size" || return 1
    IFS= read -r index < "$partition/partition" || return 1
    IFS= read -r start < "$partition/start" || return 1
    IFS= read -r size < "$partition/size" || return 1
    IFS= read -r dev < "$partition/dev" || return 1
    [ -b "$parent" ] && [ -b "$child" ] || return 1
    exec 7<"$parent" 8<"$child"
    check_partition && check_gpt "$sector" "$index" "$start" "$size" "$1" && check_partition || return 1
    clean "$BOOT" mount -i -n -t ext4 -o "$options,nosuid,nodev,noexec" /proc/self/fd/8 "$2" || return 1
    if mounted_partition "$2" "$dev" "$mode" && check_partition; then
        return 0
    fi
    clean "$BOOT" umount -n "$2" || return 1
    return 1
)

# A bare DNS name or a dotted-decimal IPv4 address, never a URL or shell input.
valid_model_host() {
    local label last="${1##*.}" IFS=.
    [ "${#1}" -le 253 ] || return 1
    case "$1" in ''|.*|*.|*..*|*[!a-zA-Z0-9.-]*) return 1 ;; esac
    set -- $1
    for label do
        [ "${#label}" -le 63 ] || return 1
        case "$label" in -*|*-) return 1 ;; esac
    done
    # Reject numeric shorthand and alternative IPv4 spellings normalized by URL parsers.
    case "$last" in
        0[xX]*) case "${last#??}" in *[!0-9a-fA-F]*) ;; *) return 1 ;; esac ;;
        *[!0-9]*) ;;
        *)
            [ "$#" -eq 4 ] || return 1
            for label do uint "$label" 255 || return 1; done ;;
    esac
}

parse_config() {
    local line value prefix server seen_disk=0
    while IFS= read -r line || [ -n "$line" ]; do
        value=${line#*=}
        case "$line" in
            '') continue ;;
            HOST=*)
                [ -z "$cfg_host" ] && ipv4 "${value%/*}" || return 1
                prefix=${value##*/}
                uint "$prefix" 32 && [ "$prefix" -gt 0 ] || return 1
                cfg_host=$value ;;
            MODEL_HOST=*)
                [ "$APPLICATION_ROLE" = nodekit ] && [ -z "$cfg_model_host" ] &&
                    valid_model_host "$value" || return 1
                cfg_model_host=$value ;;
            GATEWAY=*)
                [ -z "$cfg_gateway" ] && ipv4 "$value" || return 1
                cfg_gateway=$value ;;
            DNS=*)
                [ -z "$cfg_dns" ] || return 1
                case "$value" in ''|,*|*,|*,,*|*[!0-9.,]*) return 1 ;; esac
                IFS=,; set -- $value; unset IFS
                [ "$#" -le 3 ] || return 1
                for server do ipv4 "$server" || return 1; done
                cfg_dns=$value ;;
            DISK_LABEL=*)
                [ "$seen_disk" = 0 ] && [ "${#value}" -le 36 ] || return 1
                case "$value" in ''|NODEKIT_CONFIG|*[!a-zA-Z0-9_-]*) return 1 ;; esac
                disk_label=$value; seen_disk=1 ;;
            *) return 1 ;;
        esac
    done
}

# A shell read can discard NUL bytes. Capture one bounded octal dump from
# the pinned file instead, and decode only printable ASCII and line feeds.
read_config_file() {
    local file=$1 dev size bytes byte escaped= text
    [ -f "$file" ] && [ ! -L "$file" ] || return 1
    dev=$(clean "$BOOT" stat -c '%d' "${file%/*}") || return 1
    {
        [ -f /proc/self/fd/8 ] && [ "$file" -ef /proc/self/fd/8 ] || return 1
        size=$(clean "$BOOT" stat -L -c '%d:%h:%s' /proc/self/fd/8) || return 1
        case "$size" in "$dev":1:*) size=${size##*:} ;; *) return 1 ;; esac
        uint "$size" 4096 || return 1
        bytes=$(clean "$BOOT" hexdump -v -n 4097 -e '1/1 "%03o" "\n"' <&8) || return 1
    } 8<"$file" || return 1
    set -- $bytes
    [ "$#" = "$size" ] || return 1
    for byte do
        case "$byte" in 012|0[4-7][0-7]|1[0-6][0-7]|17[0-6]) ;; *) return 1 ;; esac
        escaped=$escaped\\0$byte
    done
    text=$(printf '%b' "$escaped") || return 1
    parse_config <<EOF
$text
EOF
}

read_config() {
    cfg_host= cfg_gateway= cfg_dns= cfg_model_host= disk_label=NODEKIT_DISK
    find_partition NODEKIT_CONFIG || stop ambiguous-config-drive
    [ -n "$partition" ] || return 0
    must "$BOOT" mkdir -m 0700 /run/config-drive
    mount_partition NODEKIT_CONFIG /run/config-drive || stop invalid-config-drive
    local valid=0
    read_config_file /run/config-drive/config.env && valid=1
    must "$BOOT" umount -n /run/config-drive
    must "$BOOT" rmdir /run/config-drive
    [ "$valid" = 1 ] || stop invalid-config-file
    # Only the validated download host crosses the Node's pivot, not the drive.
    if [ -n "$cfg_model_host" ]; then
        printf '%s' "$cfg_model_host" > /run/model-host || stop model-host-write
        must "$BOOT" chmod 0444 /run/model-host
    fi
}

configure_static() {
    [ -n "$cfg_host" ] && [ -n "$cfg_gateway" ] && [ -n "$cfg_dns" ] || stop missing-static-network
    must "$BOOT" ip link set lo up
    IFS=,; set -- $cfg_dns; unset IFS
    { printf 'nameserver %s\n' "$@" && printf 'options timeout:2 attempts:2\n'; } > /etc/resolv.conf || stop resolver-write
    must "$BOOT" ip address add "$cfg_host" dev eth0
    must "$BOOT" ip link set eth0 up
    must "$BOOT" ip route add default via "$cfg_gateway" dev eth0
}

mount_disk() {
    [ "$APPLICATION_ROLE" = nodekit ] || return 0
    if find_partition "$disk_label" && [ -n "$partition" ]; then
        must "$BOOT" mkdir -m 0700 /run/data-disk
        if mount_partition "$disk_label" /run/data-disk; then return 0; fi
        # Never bind a bare directory or a rejected mount into the Node.
        must "$BOOT" rmdir /run/data-disk
    fi
    printf '%s\n' 'init: model disk unavailable' >&2
}

child_running() {
    # No subprocess in this check: it is also used after arming SIGCHLD.
    [ -r "/proc/$1/status" ] || return 1
    child_state= child_parent=
    while read -r key value rest; do
        case "$key" in
            State:) child_state=$value ;;
            PPid:) child_parent=$value ;;
        esac
    done < "/proc/$1/status"
    case "$child_state" in ''|Z|X) return 1 ;; esac
    [ "$child_parent" = "$$" ]
}

dhcp_ready() {
    addresses=$(clean /bin/busybox-init ip -4 -o address show dev eth0 scope global) || return 1
    address_ready=false
    while read -r index device family cidr rest; do
        [ "$device" = eth0 ] && [ "$family" = inet ] || continue
        ipv4 "${cidr%/*}" && uint "${cidr#*/}" 32 && [ "${cidr#*/}" -gt 0 ] || continue
        address_ready=true
    done <<EOF
$addresses
EOF
    "$address_ready" || return 1

    route_ready=false
    while read -r device destination gateway flags refcnt uses metric mask rest; do
        [ "$device" = eth0 ] && [ "$destination" = 00000000 ] && [ "$mask" = 00000000 ] || continue
        case "$flags" in ''|*[!0-9a-fA-F]*) continue ;; esac
        [ "$((0x$flags & 1))" -eq 1 ] && route_ready=true
    done < /proc/net/route
    "$route_ready" || return 1

    # Upstream ignores hook exit status; an address alone is not DNS readiness.
    [ -f /etc/resolv.conf ] && [ ! -L /etc/resolv.conf ] || return 1
    dns_ready=false
    while read -r key value extra; do
        [ "$key" = nameserver ] || continue
        [ -z "$extra" ] && ipv4 "$value" || return 1
        dns_ready=true
    done < /etc/resolv.conf
    "$dns_ready"
}

configure_dhcp() {
    [ -z "$cfg_host$cfg_gateway$cfg_dns" ] || stop unexpected-static-network
    must "$BOOT" ip link set lo up
    [ -f /usr/sbin/dhcpcd ] && [ -x /usr/sbin/dhcpcd ] && [ ! -L /usr/sbin/dhcpcd ] || stop missing-dhcpcd
    must /bin/busybox-init mkdir -m 0755 /run/dhcpcd
    must /bin/busybox-init mkdir -m 0700 /run/dhcpcd/db
    # Plan A: one resident foreground root daemon in the global init root.
    # No privsep workers or upstream privsep seccomp. Event hooks are transient
    # children, also root. This is not a dedicated DHCP filesystem sandbox.
    "$BOOT" env -i PATH=/usr/libexec/dhcpcd-bin:/bin:/sbin LC_ALL=C LANG=C TZ=UTC HOME=/ \
        /usr/sbin/dhcpcd -B -4 -f /etc/dhcpcd.conf eth0 </dev/null >/run/log/system.pipe 2>&1 4>&- &
    dhcp_pid=$!
    attempts=0
    while [ "$attempts" -lt 60 ]; do
        if [ -n "$log_pid" ]; then child_running "$log_pid" || stop log-stream-exited; fi
        child_running "$dhcp_pid" || stop dhcp-exited
        if dhcp_ready; then
            child_running "$dhcp_pid" || stop dhcp-exited
            return 0
        fi
        must "$BOOT" sleep 1
        attempts=$((attempts + 1))
    done
    stop dhcp-timeout
}

start_logging() {
    must "$BOOT" mkdir -m 0700 /run/log
    must "$BOOT" mount -t tmpfs -o nosuid,nodev,noexec,size=4m,nr_inodes=32,mode=0700 tmpfs /run/log
    : > /run/log/system.log
    must "$BOOT" mkfifo -m 0600 /run/log/system.pipe
    # Bootstrap-only RDWR anchor. Neither tee nor helpers inherit it.
    exec 4<>/run/log/system.pipe
    "$BOOT" env -i PATH=/bin:/sbin LC_ALL=C LANG=C TZ=UTC HOME=/ \
        "$BOOT" tee -a /run/log/system.log </run/log/system.pipe >/dev/console 2>/dev/console 4>&- &
    log_pid=$!
    exec >/run/log/system.pipe 2>&1

    # A successful parent-side open is not proof that tee has opened its input:
    # FD 4 also counts as a reader. Check the actual child FD before dropping it.
    # These startup-only metadata probes end on readiness or child failure;
    # there is no fixed startup sleep and no steady-state polling.
    log_pipe_id=$(clean "$BOOT" stat -L -c '%d:%i' /run/log/system.pipe) || stop stat-log-pipe
    while :; do
        child_running "$log_pid" || stop log-stream-exited
        log_input_id=$(clean "$BOOT" stat -L -c '%d:%i' "/proc/$log_pid/fd/0" 2>/dev/null) || log_input_id=
        [ "$log_input_id" = "$log_pipe_id" ] && break
    done
    exec 4>&-
}

# Optional target hooks. The selected fragment below can specialize these;
# prepare_target and prepare_target_root are required for both images.
prepare_target_devices() { :; }
dispatch_target_stage() { :; }
configure_target_role() { :; }
enter_target_outer() { :; }
prepare_target_exec() { :; }
prepare_target_workspace() { prepare_private_workspace; }
start_target() { start_single_target; }

@TARGET_FUNCTIONS@

prepare_boot() {
    for directory in /dev /proc /sys /run /tmp; do
        [ -d "$directory" ] && [ ! -L "$directory" ] || stop invalid-mountpoint
    done

    must /bin/busybox-init mount -t devtmpfs -o nosuid devtmpfs /dev
    # devtmpfs supplies the real node, not the archive placeholder. Seal it
    # before handing a read-only descriptor to the unprivileged Nodekit role.
    prepare_target_devices
    must /bin/busybox-init mount -t proc -o nosuid,nodev,noexec,hidepid=2 proc /proc
    boot_root_found=0
    while read -r boot_id boot_parent boot_device boot_root boot_target boot_options boot_tail; do
        [ "$boot_target" = / ] || continue
        [ "$boot_device" = 1:0 ] || fail unexpected-root-device
        case " $boot_tail " in *' - ext4 '*) ;; *) fail unexpected-root-filesystem ;; esac
        boot_root_found=1
    done < /proc/self/mountinfo
    [ "$boot_root_found" -eq 1 ] || fail missing-root-mount
    must /bin/busybox-init mount -t tmpfs -o "$RUN_OPTIONS" tmpfs /run
    start_logging
    printf '%s\n' 'init: kernel-mounted ext4 root on ram0 (1:0)'
    must /bin/busybox-init mount -t sysfs -o ro,nosuid,nodev,noexec sysfs /sys
    must /bin/busybox-init mount -t tmpfs -o nosuid,nodev,noexec,size=64m,nr_inodes=4096,mode=1777 tmpfs /tmp

    must /bin/busybox-init mkdir -m 0700 "/run/$APPLICATION_ROLE" /run/ntpd
    must /bin/busybox-init chown 10001:10001 "/run/$APPLICATION_ROLE"
    must /bin/busybox-init chown 10002:10002 /run/ntpd
    must /bin/busybox-init mount -t cgroup2 -o nosuid,nodev,noexec cgroup2 /sys/fs/cgroup
    # Node/NTPD retain their existing limits. CA owns a bounded child cgroup.
    prepare_target
    printf '%s\n' 3 > /proc/sys/kernel/yama/ptrace_scope

    read_config
    @NETWORK_SETUP_CALL@
    mount_disk

    must /bin/busybox-init mount -t configfs -o nosuid,nodev,noexec configfs /sys/kernel/config
    slot=/sys/kernel/config/tsm/report/nodekit
    [ ! -e "$slot" ] && [ ! -L "$slot" ] || stop existing-report-slot
    must /bin/busybox-init mkdir "$slot"
    IFS= read -r provider < "$slot/provider" || stop missing-report-attribute
    [ "$provider" = tdx_guest ] || stop wrong-attestation-provider
    for attribute in inblob outblob provider generation; do
        [ -f "$slot/$attribute" ] && [ ! -L "$slot/$attribute" ] || stop missing-report-attribute
    done
    must /bin/busybox-init chown 0:10001 "$slot" "$slot/inblob" "$slot/outblob" "$slot/provider" "$slot/generation"
    must /bin/busybox-init chmod 0750 "$slot"
    must /bin/busybox-init chmod 0620 "$slot/inblob"
    must /bin/busybox-init chmod 0440 "$slot/outblob" "$slot/provider" "$slot/generation"
}

start_single_target() {
    "$BOOT" env -i PATH=/bin:/sbin LC_ALL=C LANG=C TZ=UTC HOME=/ \
        /bin/busybox-init sh "$SELF" --role "$APPLICATION_ROLE" </dev/null >/run/log/system.pipe 2>&1 4>&- &
}

supervise() {
    # Check before installing shutdown traps; ordinary invocations cannot shut
    # down a host. Conversely, role modes below cannot mutate PID 1 itself.
    [ "$$" -eq 1 ] || { printf '%s\n' 'init: PID 1 required' >&2; exit 1; }
    guest_supervisor=1
    trap 'stop unexpected-exit' EXIT
    trap 'stop signal' HUP INT TERM

    [ -f "$SELF" ] && [ -x "$SELF" ] && [ ! -L "$SELF" ] || stop invalid-init
    prepare_boot
    [ -p /run/log/system.pipe ] && [ ! -L /run/log/system.pipe ] || stop missing-log-pipe

    # Services keep write-only FIFO FDs and same-PID preparation. Only tee
    # can write the serial console and bounded backing file.
    # Any child exit, including an adopted orphan, stops the whole guest.
    trap 'stop child-exit' CHLD
    # All synchronous boot helpers have exited before this trap is installed.
    # Close the race where dhcpcd exited during the remaining boot preparation.
    if [ -n "$log_pid" ]; then child_running "$log_pid" || stop log-stream-exited; fi
    if [ -n "$dhcp_pid" ]; then child_running "$dhcp_pid" || stop dhcp-exited; fi
    "$BOOT" env -i PATH=/bin:/sbin LC_ALL=C LANG=C TZ=UTC HOME=/ \
        /bin/busybox-init sh "$SELF" --role ntpd </dev/null >/run/log/system.pipe 2>&1 4>&- &
    start_target
    wait
    stop services-ended
}

must() {
    clean "$@" || fail setup-command-failed
}

mount_view() {
    # INIT disables helpers/mtab writes; -i/-n also make the call explicit.
    # Remounts supply source AND target, avoiding mount-table inference.
    must /bin/busybox-init mount -i -n "$@"
}

# Read this shell's credentials, not a child utility's /proc/self. Saved and
# filesystem IDs matter too: changing only the effective ID is insufficient.
read_credentials() {
    seen=
    uids= gids= groups= threads= nnp=
    cap_inh= cap_prm= cap_eff= cap_bnd= cap_amb=
    while read -r key values; do
        case "$key" in
            Uid:|Gid:|Groups:|Threads:|NoNewPrivs:|CapInh:|CapPrm:|CapEff:|CapBnd:|CapAmb:)
                case " $seen " in *" $key "*) fail duplicate-status-field ;; esac
                seen="$seen $key"
                # Intentional splitting of kernel numeric fields; globbing is off.
                set -- $values
                case "$key" in
                    Uid:|Gid:)
                        [ "$#" -eq 4 ] || fail invalid-id-fields
                        values="$1 $2 $3 $4"
                        ;;
                    Groups:) values="$*" ;;
                    *) [ "$#" -eq 1 ] || fail invalid-status-field; values=$1 ;;
                esac
                case "$key" in
                    Uid:) uids=$values ;; Gid:) gids=$values ;;
                    Groups:) groups=$values ;; Threads:) threads=$values ;;
                    NoNewPrivs:) nnp=$values ;; CapInh:) cap_inh=$values ;;
                    CapPrm:) cap_prm=$values ;; CapEff:) cap_eff=$values ;;
                    CapBnd:) cap_bnd=$values ;; CapAmb:) cap_amb=$values ;;
                esac
                ;;
        esac
    done </proc/self/status
    for key in Uid: Gid: Groups: Threads: NoNewPrivs: CapInh: CapPrm: CapEff: CapBnd: CapAmb:; do
        case " $seen " in *" $key "*) ;; *) fail missing-status-field ;; esac
    done
    [ "$threads" = 1 ] || fail multithreaded-preparation
}

check_root() {
    read_credentials
    [ "$uids" = '0 0 0 0' ] && [ "$gids" = '0 0 0 0' ] || fail root-required
    [ "$cap_inh" = 0000000000000000 ] && [ "$cap_amb" = 0000000000000000 ] || fail inherited-capabilities
}

# Reserve FD 9 for fdinfo: redirecting stdin would inspect the wrong FD 0.
read_fd_flags() {
    flags_seen=0
    fd_flags=0
    exec 9<"/proc/$$/fdinfo/$1"
    while read -r -u 9 key value extra; do
        [ "$key" = flags: ] || continue
        [ "$flags_seen" -eq 0 ] && [ -z "$extra" ] || fail invalid-fd-flags
        case "$value" in ''|*[!0-7]*) fail invalid-fd-flags ;; esac
        [ "${#value}" -le 11 ] || fail invalid-fd-flags
        fd_flags=$((0$value))
        flags_seen=1
    done
    exec 9<&-
    [ "$flags_seen" -eq 1 ] || fail missing-fd-flags
}

check_device() {
    [ -c "$1" ] || fail invalid-fd-device
    device=$(clean "$BOOT" stat -L -c '%t:%T' "$1") || fail stat-fd-device
    [ "$device" = "$2" ] || fail wrong-fd-device
}

check_kmsg() {
    check_device "$1" 1:b
    kernel_owner=$(clean "$BOOT" stat -L -c '%u:%g:%a' "$1") || fail stat-kmsg-owner
    # Deny writable reopening through /proc/self/fd/3 after the UID drop.
    [ "$kernel_owner" = 0:0:600 ] || fail unsafe-kmsg-permissions
}

close_spare_fds() {
    exec 4<&- 5<&- 6<&- 7<&- 8<&- 9<&-
}

check_extra_fds() {
    # Unknown inheritable FDs are fatal; shell internals need CLOEXEC. No eval
    # of descriptor numbers or guessed maximum. The next exec closes internals.
    [ -d "/proc/$$/fdinfo" ] || fail missing-fd-inventory
    set +f
    for entry in /proc/"$$"/fdinfo/*; do
        set -f
        [ -e "$entry" ] || continue  # glob's directory FD is already closed
        descriptor=${entry##*/}
        case "$descriptor" in ''|*[!0-9]*) fail invalid-fd-number ;; esac
        case "$descriptor" in
            0|1|2|3) continue ;;
            5|6|7) [ "$preparation_fds" != 1 ] || continue ;;
        esac
        read_fd_flags "$descriptor"
        [ "$((fd_flags & 02000000))" -ne 0 ] || fail unexpected-inherited-fd
    done
    set -f
}

check_descriptors() {
    check_device "/proc/$$/fd/0" 1:3
    read_fd_flags 0
    [ "$((fd_flags & (3 | 02000000 | 010000000)))" -eq 0 ] || fail invalid-stdin-flags

    [ -p "/proc/$$/fd/1" ] && [ -p "/proc/$$/fd/2" ] || fail invalid-log-fds
    [ "/proc/$$/fd/1" -ef "/proc/$$/fd/2" ] || fail different-log-fds
    for descriptor in 1 2; do
        read_fd_flags "$descriptor"
        [ "$((fd_flags & (3 | 02000 | 04000 | 02000000)))" -eq 1 ] || fail invalid-log-flags
    done

    case "$role" in
        nodekit)
            check_kmsg "/proc/$$/fd/3"
            read_fd_flags 3
            [ "$((fd_flags & (3 | 02000000 | 010000000)))" -eq 0 ] || fail invalid-kmsg-flags
            ;;
        ntpd|ca) [ ! -e "/proc/$$/fd/3" ] || fail unexpected-kmsg-fd ;;
    esac
    if [ "$preparation_fds" = 1 ]; then check_preparation_fds; fi
    check_extra_fds
}

prepare_descriptors() {
    # Require the specific init-owned FIFO, not a file, console, null output
    # or arbitrary pipe. No kernel records are consumed by init.
    [ -p /run/log/system.pipe ] && [ ! -L /run/log/system.pipe ] || fail missing-log-pipe
    [ "/proc/$$/fd/1" -ef /run/log/system.pipe ] || fail wrong-log-fd
    [ ! -L /dev/null ] || fail invalid-null-device
    check_device /dev/null 1:3
    exec 0</dev/null 3<&-
    close_spare_fds
    if [ "$role" = nodekit ]; then
        [ ! -L /dev/kmsg ] || fail invalid-kmsg-device
        check_kmsg /dev/kmsg
        exec 3</dev/kmsg
    fi
    # Initially blocking. The eventual nodekit reader sets O_NONBLOCK.
    check_descriptors
}

# These descriptors exist only while trusted preparation code runs. Directory
# FDs retain tools outside the final root, and therefore MUST NOT reach a service.
select_preparation_fds() {
    preparation_fds=1
    BOOT=/proc/self/fd/5/busybox-init
    SELF=/proc/self/fd/6
    SETPRIV=/proc/self/fd/7
}

check_preparation_fds() {
    for descriptor in 5 6 7; do
        case "$descriptor" in
            5) [ -d "/proc/$$/fd/$descriptor" ] || fail invalid-preparation-directory ;;
            6|7) [ -f "/proc/$$/fd/$descriptor" ] || fail invalid-preparation-file ;;
        esac
        read_fd_flags "$descriptor"
        [ "$((fd_flags & (3 | 02000 | 04000 | 02000000 | 010000000)))" -eq 0 ] || fail invalid-preparation-flags
        permissions=$(clean "$BOOT" stat -L -c '%u:%g:%a' "/proc/$$/fd/$descriptor") || fail stat-preparation-fd
        [ "$permissions" = 0:0:755 ] || fail unsafe-preparation-fd
    done
}

open_preparation_fds() {
    for path in /bin "$SELF" "$SETPRIV"; do
        [ ! -L "$path" ] || fail symlink-preparation-source
    done
    exec 5</bin 6<"$SELF" 7<"$SETPRIV" 8<&- 4<&-
    [ "/proc/$$/fd/5" -ef /bin ] && [ "/proc/$$/fd/6" -ef "$SELF" ] &&
        [ "/proc/$$/fd/7" -ef "$SETPRIV" ] || fail wrong-preparation-source
    select_preparation_fds
    check_preparation_fds
}

bind_readonly() {
    source=$1
    target=$sandbox$1
    [ ! -L "$source" ] || fail symlink-bind-source
    if [ -d "$source" ]; then
        must /bin/busybox-init mkdir -p "$target"
    else
        [ -f "$source" ] || fail invalid-bind-source
        : > "$target" || fail create-bind-target
    fi
    mount_view --bind "$source" "$target"
    mount_view -o remount,bind,ro,nosuid,nodev none "$target"
}

bind_attestation() {
    # Project only four attributes of the fixed TDX slot, not configfs or its
    # directory management interface. Only inblob is writable by this role.
    slot=/sys/kernel/config/tsm/report/nodekit
    [ -d "$slot" ] && [ ! -L "$slot" ] || fail invalid-report-slot
    owner=$(clean "$BOOT" stat -c '%u:%g:%a' "$slot") || fail stat-report-slot
    [ "$owner" = 0:10001:750 ] || fail unsafe-report-slot
    must /bin/busybox-init mkdir -m 0750 "$sandbox/attestation"
    must /bin/busybox-init chown 0:10001 "$sandbox/attestation"
    for attribute in inblob outblob provider generation; do
        source=$slot/$attribute
        target=$sandbox/attestation/$attribute
        [ -f "$source" ] && [ ! -L "$source" ] || fail invalid-report-attribute
        case "$attribute" in
            inblob) permissions=620; access=rw ;;
            *) permissions=440; access=ro ;;
        esac
        owner=$(clean "$BOOT" stat -c '%u:%g:%a' "$source") || fail stat-report-attribute
        [ "$owner" = "0:10001:$permissions" ] || fail unsafe-report-attribute
        : > "$target" || fail create-report-target
        mount_view --bind "$source" "$target"
        mount_view -o "remount,bind,$access,nosuid,nodev,noexec" none "$target"
    done
}

prepare_private_workspace() {
    must /bin/busybox-init mkdir -p "$sandbox$work"
    mount_view --bind "$work" "$sandbox$work"
    mount_view -o remount,bind,rw,nosuid,nodev,noexec none "$sandbox$work"
    mount_view --bind "$work" "$sandbox/tmp"
    mount_view -o remount,bind,rw,nosuid,nodev,noexec none "$sandbox/tmp"
}

prepare_filesystem() {
    [ -e /proc/self/ns/mnt ] && [ -e /proc/1/ns/mnt ] || fail missing-mount-namespace
    [ ! /proc/self/ns/mnt -ef /proc/1/ns/mnt ] || fail shared-init-namespace
    mount_view --make-rprivate /

    [ ! -e "$sandbox" ] && [ ! -L "$sandbox" ] || fail existing-sandbox
    must /bin/busybox-init mkdir -m 0700 "$sandbox"
    mount_view -t tmpfs -o "$SERVICE_ROOT_OPTIONS" tmpfs "$sandbox"
    # Explicit searchable parents: the global umask is 077, but service UIDs
    # must traverse /usr and /etc after privilege drop. Workspaces stay 0700.
    for directory in usr usr/bin usr/sbin etc run proc dev tmp oldroot; do
        must /bin/busybox-init mkdir -m 0755 -p "$sandbox/$directory"
    done

    # Only the Node projects the one-shot isolation tools.
    # Validated temporary FDs bridge each pivot and close before workload exec.
    [ -f "$program" ] && [ -x "$program" ] && [ ! -L "$program" ] || fail invalid-service-executable
    bind_readonly "$program"
    for file in /etc/passwd /etc/hosts /etc/resolv.conf; do
        bind_readonly "$file"
    done
    # Only ntpd needs its peer data; DHCP does not select a time authority.
    if [ "$role" = ntpd ]; then bind_readonly /etc/ntp.conf; fi

    if [ "$role" = "$APPLICATION_ROLE" ]; then
        bind_attestation
        prepare_target_root
    fi

    # Global /tmp, logs and the other workspace are not bound; /tmp aliases
    # the same workspace inode. NTPD never receives an attestation path.
    [ -d "$work" ] && [ ! -L "$work" ] || fail invalid-workspace
    owner=$(clean "$BOOT" stat -c '%u:%g:%a' "$work") || fail read-workspace-owner
    [ "$owner" = "$identity:$identity:700" ] || fail wrong-workspace-owner
    proc_access=ro
    if [ "$role" = "$APPLICATION_ROLE" ]; then prepare_target_workspace; else prepare_private_workspace; fi
    mount_view -t proc -o "$proc_access,nosuid,nodev,noexec,hidepid=2" proc "$sandbox/proc"
    [ -c /dev/null ] && [ ! -L /dev/null ] || fail invalid-null-device
    : > "$sandbox/dev/null" || fail create-null-target
    mount_view --bind /dev/null "$sandbox/dev/null"
    mount_view -o remount,bind,rw,nosuid,dev,noexec none "$sandbox/dev/null"
    prepare_descriptors
    open_preparation_fds
    cd "$sandbox" || fail change-root-directory
    # The kernel mounted the ext4 RAM root. The common root is now movable in
    # this private namespace; detach it before dropping credentials.
    must "$BOOT" pivot_root . oldroot
    cd / || fail change-working-directory
    must "$BOOT" umount -n -l /oldroot
    must "$BOOT" rmdir /oldroot
    must "$BOOT" mount -n -o remount,ro,nosuid,nodev none /
    check_descriptors
}

apply_identity() {
    # This replaces the role child, not PID 1. Missing role capabilities are fatal;
    # no root fallback. The next invocation audits before fixed same-PID exec.
    exec "$BOOT" env -i PATH="$service_path" LC_ALL=C LANG=C TZ=UTC HOME="$service_home" TMPDIR="$service_tmp" \
        "$SETPRIV" \
        --reuid="$identity" --regid="$identity" --clear-groups \
        --bounding-set="$caps" --inh-caps="$caps" --ambient-caps="$caps" \
        --securebits="$securebits" \
        --no-new-privs \
        "$BOOT" sh "$SELF" --identity-stage "$role"
}

check_identity() {
    read_credentials
    expected="$identity $identity $identity $identity"
    [ "$uids" = "$expected" ] && [ "$gids" = "$expected" ] || fail wrong-role-identity
    [ -z "$groups" ] && [ "$nnp" = 1 ] || fail groups-or-privilege-policy
    for mask in "$cap_inh" "$cap_prm" "$cap_eff" "$cap_bnd" "$cap_amb"; do
        [ "$mask" = "$cap_mask" ] || fail wrong-role-capabilities
    done
    dump=$(clean "$SETPRIV" --dump) || fail read-securebits
    securebits_seen=0
    while IFS= read -r line; do
        case "$line" in
            "Securebits: $expected_securebits") securebits_seen=$((securebits_seen + 1)) ;;
            Securebits:*) fail wrong-securebits ;;
        esac
    done <<EOF
$dump
EOF
    [ "$securebits_seen" -eq 1 ] || fail missing-securebits
    check_descriptors
}

read_ntp_peer() {
    IFS= read -r ntp && ipv4 "$ntp" || return 1
    extra=
    if IFS= read -r extra || [ -n "$extra" ]; then return 1; fi
}

exec_service() {
    case "$role" in
        "$APPLICATION_ROLE") prepare_target_exec; set -- "$program" ;;
        ntpd)
            [ -f /etc/ntp.conf ] && [ ! -L /etc/ntp.conf ] || fail missing-ntp-policy
            read_ntp_peer < /etc/ntp.conf || fail invalid-ntp-peer
            set -- /usr/sbin/ntpd -n -p "$ntp"
            ;;
    esac
    cd "$service_directory" || fail change-service-directory
    # No shell command string, daemonization, ntpd hook, or privilege fallback.
    # Kernel log reading remains deferred; seccomp is explicitly not applied.
    # The identity stage entered through env -i. Remove shell-maintained
    # exports and establish the final fixed environment before closing tools.
    unset PWD OLDPWD SHLVL _
    export PATH="$service_path" LC_ALL=C LANG=C TZ=UTC HOME="$service_home" TMPDIR="$service_tmp"
    close_spare_fds
    preparation_fds=0
    check_extra_fds
    # Preparation evidence, not application/attestation readiness. A failed
    # exec still fails the role and the supervisor stops the guest.
    printf 'init-role: prepared role=%s pid=%s uid=%s caps=%s nnp=1\n' "$role" "$$" "$identity" "$cap_mask"
    exec "$@"
    fail service-exec-returned
}

# No arguments: supervisor only. All other entrypoints are fixed internal modes.
if [ "$#" -eq 0 ]; then
    supervise
fi
trap 'fail unexpected-exit' EXIT
trap 'fail signal' HUP INT TERM
dispatch_target_stage "$@"
[ "$$" -ne 1 ] || fail role-requires-child
[ "$#" -eq 2 ] || fail invalid-arguments
case "$1" in
    --role) stage=outer ;;
    --mount-stage) stage=mount ;;
    --identity-stage) stage=identity ;;
    *) fail invalid-stage ;;
esac
role=$2
case "$role" in
    "$APPLICATION_ROLE")
        identity=10001
        program=/usr/bin/$APPLICATION_ROLE
        caps=-all,+net_bind_service
        cap_mask=0000000000000400
        ;;
    ntpd)
        identity=10002
        program=/usr/sbin/ntpd
        caps=-all,+sys_time
        cap_mask=0000000002000000
        ;;
    *) fail invalid-role ;;
esac
sandbox=/run/root-$role
work=/run/$role
service_directory=$work
service_home=$work
service_tmp=$work
service_path=/bin:/sbin
securebits=+noroot,+noroot_locked,+keep_caps_locked,-no_setuid_fixup,-no_setuid_fixup_locked
expected_securebits=noroot,noroot_locked,keep_caps_locked
if [ "$role" = "$APPLICATION_ROLE" ]; then configure_target_role; fi

case "$stage" in
    outer)
        check_root
        if [ "$role" = "$APPLICATION_ROLE" ]; then enter_target_outer; fi
        exec 3<&-
        close_spare_fds
        check_extra_fds
        exec /bin/busybox-init env -i PATH=/bin:/sbin LC_ALL=C LANG=C TZ=UTC HOME=/ \
            /bin/busybox-init unshare --mount --propagation private -- \
            /bin/busybox-init sh "$SELF" --mount-stage "$role"
        ;;
    mount)
        check_root
        prepare_filesystem
        apply_identity
        ;;
    identity)
        select_preparation_fds
        check_identity
        exec_service
        ;;
esac
fail unexpected-return
