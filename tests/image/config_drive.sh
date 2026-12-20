#!/bin/bash
# Disposable native guest only. Never format an existing device.
# unshare --mount --propagation private bash tests/image/config_drive.sh /path/to/busybox-init [library-test]
set -euo pipefail
umask 077
[[ ( $# == 1 || $# == 2 ) && $EUID == 0 && ! /proc/self/ns/mnt -ef /proc/1/ns/mnt ]]
busybox=$(realpath "$1")
[[ -x $busybox ]]
mount --make-rprivate /
root=$(mktemp -d)
loops=()
cleanup() {
    umount /run/data-disk /run/config-drive 2>/dev/null || :
    for disk in "${loops[@]}"; do losetup -d "$disk"; done
    umount /etc/resolv.conf 2>/dev/null || :
    rm -rf "$root"
}
mount -t tmpfs -o nosuid,noexec,nodev,size=8m tmpfs /run
mkdir /run/log "$root/config" "$root/data" "$root/dhcp"
mkfifo /run/log/system.pipe
: > "$root/resolver"
mount --bind "$root/resolver" /etc/resolv.conf
trap cleanup EXIT
# Extract common functions, not a second renderer. Stub only network operations;
# require both block paths to be fixture-owned before opening any media.
awk '/^# Optional target hooks/ {exit} {print}' "$(dirname "$0")/../../image/init/init.sh" > "$root/probe"
cat >> "$root/probe" <<'SH'
BOOT=$1
APPLICATION_ROLE=nodekit
profile=$2
config_disk=$3
data_disk=$4
stop() { printf 'STOP:%s\n' "$1"; exit 125; }
must() {
    if [ "$2" = ip ]; then
        if [ "$profile" = dhcp ]; then exit 0; fi
        return 0
    fi
    clean "$@" || exit 98
}
find_partition NODEKIT_CONFIG || stop ambiguous-config-drive
[ "${partition##*/}" = "$config_disk" ] || exit 97
read_config
if [ "$profile" = dhcp ]; then
    ( configure_dhcp )
else
    configure_static
    [ "$cfg_host:$cfg_gateway" = '192.0.2.21/24:192.0.2.1' ]
fi
find_partition "$disk_label" || exit 96
[ "${partition##*/}" = "$data_disk" ] || exit 95
mount_disk
SH
printf '%s\n' 'HOST=192.0.2.21/24' 'GATEWAY=192.0.2.1' 'DNS=192.0.2.2,192.0.2.3' \
    'DISK_LABEL=CUSTOM_DATA' 'MODEL_HOST=static.example' > "$root/config/config.env"
printf '%s\n' 'DISK_LABEL=CUSTOM_DATA' 'MODEL_HOST=dhcp.example' > "$root/dhcp/config.env"
make_disk() {
    local image="$root/$1.img"
    truncate -s 68M "$image"
    printf 'label: gpt\nstart=2048,size=131072,type=L,name="%s"\n' "$2" | sfdisk --quiet "$image"
    mke2fs -q -t ext4 -F -O verity -E offset=1048576 -b 4096 -d "$root/$1" "$image" 16384
}
attach() {
    local disk
    disk=$(losetup --find --show --partscan "$@")
    loops+=("$disk")
    for _ in {1..100}; do [[ -b ${disk}p1 ]] && return 0; sleep 0.05; done
    return 1
}
config= data=
probe() { "$busybox" sh "$root/probe" "$busybox" "$1" "$config" "$data"; }
reject() {
    local output status=0
    output=$(probe "$1") || status=$?
    [[ $status == 125 && $output == "STOP:$2" ]]
}
reject static missing-static-network
probe dhcp
[[ ! -e /run/data-disk ]]
make_disk config NODEKIT_CONFIG
make_disk dhcp NODEKIT_CONFIG
make_disk data CUSTOM_DATA
attach "$root/data.img"
data=${loops[0]##*/}p1
attach --read-only "$root/dhcp.img"
config=${loops[1]##*/}p1
probe dhcp
[[ $(</run/model-host) == dhcp.example && $(stat -c %a /run/model-host) == 444 ]]
rm /run/model-host
findmnt -n --mountpoint /run/data-disk -O rw,nosuid,nodev,noexec -t ext4
umount /run/data-disk
rmdir /run/data-disk
losetup -d "${loops[1]}"
unset 'loops[1]'
attach --read-only "$root/config.img"
config=${loops[1]##*/}p1
reject dhcp unexpected-static-network
[[ ! -e /run/config-drive && ! -s /etc/resolv.conf ]]
rm /run/model-host
probe static
[[ $(</run/model-host) == static.example && $(stat -c %a /run/model-host) == 444 ]]
cmp /etc/resolv.conf <(printf 'nameserver 192.0.2.2\nnameserver 192.0.2.3\noptions timeout:2 attempts:2\n')
[[ ! -e /run/config-drive ]]
findmnt -n --mountpoint /run/data-disk -O rw,nosuid,nodev,noexec -t ext4
printf '{}' > /run/data-disk/immutable
fsverity enable /run/data-disk/immutable
fsverity digest /run/data-disk/immutable
if [[ $# == 2 ]]; then
    [[ -x $2 ]]
    for test in verified_install_and_reopen repair_only_the_unleased_corrupt_inode; do
        "$2" --ignored --exact "model::store::download::tests::$test" | grep '1 passed'
    done
fi
attach --read-only "$root/dhcp.img"
reject static ambiguous-config-drive
reject dhcp ambiguous-config-drive
echo CONFIG_DRIVE_FIXTURE_OK
