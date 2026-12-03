//! CA fragments rendered by the same INIT producer. No alternate entrypoint,
//! writable policy file or guest role selector is introduced.
use anyhow::Result;
use std::fmt::Write;

use super::super::runtime::RuntimeView;

// Bring-up ceilings. Cold/warm/two-job measurements are an acceptance gate;
// Building the composition does not approve a CA image for client trust.
pub const RUN_OPTIONS: &str = "nosuid,nodev,size=20g,nr_inodes=1048576,mode=0755";
pub const ROOT_OPTIONS: &str = "mode=0755,nosuid,nodev,size=1m,nr_inodes=256";

pub const BOOT: &str = r"    must /bin/busybox-init mkdir -m 0700 /run/ca/image /run/ca/nix /run/ca/tmp
    must /bin/busybox-init chown 10001:10001 /run/ca/image /run/ca/nix /run/ca/tmp
    check_device /dev/net/tun a:c8
    must /bin/busybox-init chown 0:10001 /dev/net/tun
    must /bin/busybox-init chmod 0660 /dev/net/tun
    # The root cgroup may host PID 1 while delegating controllers to children.
    printf '%s\n' '+memory +pids' > /sys/fs/cgroup/cgroup.subtree_control
    must /bin/busybox-init mkdir /sys/fs/cgroup/ca
    printf '%s\n' 25769803776 > /sys/fs/cgroup/ca/memory.max
    # CONFIG_SWAP=n in the common kernel: no swap or work disk is introduced.
    printf '%s\n' 1 > /sys/fs/cgroup/ca/memory.oom.group
    printf '%s\n' 2048 > /sys/fs/cgroup/ca/pids.max";

pub const EXEC: &str = r#"        ca)
            # Store registration is filesystem initialization, never a build or
            # acquisition. No setup FD or key exists in the Nix subprocess.
            (
                close_spare_fds
                export PATH=/usr/bin:/bin HOME=/tmp TMPDIR=/tmp
                export NIX_USER_CONF_FILES=/dev/null NIX_CONF_DIR=/nonexistent-nodekit-config
                export NIX_CONFIG='experimental-features = nix-command
build-users-group =
'
                /usr/bin/nix-store --store local --load-db < /etc/nodekit/bootstrap-registration || exit 125
                while IFS= read -r store; do
                    name=${store##*/}
                    /usr/bin/nix-store --store local --add-root "/nix/var/nix/gcroots/bootstrap-$name" --realise "$store" >/dev/null || exit 125
                done < /etc/nodekit/bootstrap-store-paths
            ) || fail bootstrap-store-initialization
            set -- /usr/bin/ca
            ;;"#;

const FUNCTIONS: &str = r#"prepare_ca_root() {
    for directory in bin workspace nix etc/nodekit etc/ssl etc/ssl/certs dev/net; do
        must /bin/busybox-init mkdir -m 0755 -p "$sandbox/$directory"
    done
    bind_readonly /usr/bin/image
    bind_readonly /workspace/nodekit
    bind_readonly /etc/nodekit
    bind_readonly /etc/group
@PROGRAM_LINKS@
    must /bin/busybox-init ln -s /usr/bin/sh "$sandbox/bin/sh"
    must /bin/busybox-init ln -s '@CERTIFICATE@' "$sandbox/etc/ssl/certs/ca-certificates.crt"
    # bubblewrap's private /dev needs these bootstrap character devices. No
    # disk, console, kmsg or complete devtmpfs is exposed to the CA service.
    for runtime_device in zero full random urandom tty net/tun; do
        case "$runtime_device" in
            zero) number=1:5 ;; full) number=1:7 ;; random) number=1:8 ;;
            urandom) number=1:9 ;; tty) number=5:0 ;; net/tun) number=a:c8 ;;
        esac
        [ ! -L "/dev/$runtime_device" ] || fail symlink-runtime-device
        check_device "/dev/$runtime_device" "$number"
        : > "$sandbox/dev/$runtime_device" || fail create-runtime-device
        mount_view --bind "/dev/$runtime_device" "$sandbox/dev/$runtime_device"
        mount_view -o remount,bind,rw,nosuid,dev,noexec none "$sandbox/dev/$runtime_device"
    done
}

prepare_ca_workspaces() {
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
        # Compilers and Nix need execution in these bounded work paths. Neither
        # the read-only root nor a blanket noexec fallback supplies this budget.
        mount_view -o remount,bind,rw,nosuid,nodev,exec none "$sandbox$destination"
    done
    must /bin/busybox-init mkdir -m 0755 "$sandbox/nix/store"
    must /bin/busybox-init chown 10001:10001 "$sandbox/nix/store"
    # Mount writable /nix first, then protect every exact bootstrap store object.
    # A read-only parent root alone does not seal these child mounts.
@STORE_MOUNTS@
}
"#;

pub fn functions(view: &RuntimeView) -> Result<String> {
    view.validate()?;
    let mut programs = String::new();
    for (name, path) in &view.programs {
        writeln!(
            programs,
            "    must /bin/busybox-init ln -s '{path}' \"$sandbox/usr/bin/{name}\""
        )?;
    }
    let mut stores = String::new();
    for path in &view.stores {
        writeln!(stores, "    bind_readonly '{path}'")?;
    }
    Ok(FUNCTIONS
        .replace("@PROGRAM_LINKS@", programs.trim_end())
        .replace("@STORE_MOUNTS@", stores.trim_end())
        .replace("@CERTIFICATE@", &view.certificate))
}
