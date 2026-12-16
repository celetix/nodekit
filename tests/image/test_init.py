#!/usr/bin/env python3
"""Source-level checks for the unified initramfs entrypoint; not a guest boot test."""
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[2]
INIT = ROOT / "image/init/init.sh"


class InitramfsTests(unittest.TestCase):
    def test_common_init_template_scaffold_is_valid_shell(self):
        source = INIT.read_text()
        # Rust tests also parse both complete rendered targets.
        subprocess.run(["/bin/sh", "-n"], input=source, text=True, check=True)
        self.assertEqual(source.splitlines()[0], "#!/bin/busybox-init sh")
        self.assertIn("SELF=/init", source)
        self.assertFalse((ROOT / "image/init/initramfs.sh").exists())
        self.assertFalse((ROOT / "image/init/rootfs.sh").exists())

    def test_kernel_mounted_ext4_root_and_service_pivots_replace_copy_bootstrap(self):
        source = INIT.read_text()
        self.assertNotIn('switch_root', source)
        self.assertNotIn('cp -a', source)
        self.assertNotIn('mount -t ramfs', source)
        self.assertIn('pivot_root . oldroot', source)
        self.assertIn('unexpected-root-device', source)
        self.assertIn('unexpected-root-filesystem', source)
        self.assertFalse((ROOT / 'image/init/init-runtime.sh').exists())

    def test_boot_setup_precedes_fixed_service_launch(self):
        source = INIT.read_text()
        boot = source.index("prepare_boot() {")
        supervisor = source.index("supervise() {")
        prepare_call = source.index("    prepare_boot", supervisor)
        launch = source.index('/bin/busybox-init sh "$SELF" --role ntpd', prepare_call)
        self.assertLess(boot, supervisor)
        self.assertLess(prepare_call, launch)
        for operation in [
            "mount -t devtmpfs",
            "mount -t proc",
            "mount -t sysfs",
            "mount -t tmpfs",
            "mount -t cgroup2",
            "mount -t configfs",
            "ip address add",
            "ip route add default",
        ]:
            self.assertIn(operation, source)

    def test_logging_starts_early_and_releases_only_the_bootstrap_anchor(self):
        source = INIT.read_text()
        logging = source[source.index("start_logging() {"):source.index("prepare_boot() {")]
        boot = source[source.index("prepare_boot() {"):source.index("supervise() {")]
        self.assertLess(boot.index("fail missing-root-mount"), boot.index("start_logging"))
        self.assertLess(boot.index("tmpfs /run"), boot.index("start_logging"))
        for later in ["init: kernel-mounted", "mount -t sysfs", "tmpfs /tmp", "@NETWORK_SETUP_CALL@"]:
            self.assertLess(boot.index("start_logging"), boot.index(later))
        self.assertLess(logging.index("mkfifo -m 0600"), logging.index("exec 4<>"))
        self.assertLess(logging.index("exec 4<>"), logging.index("tee -a /run/log/system.log"))
        self.assertLess(logging.index("tee -a /run/log/system.log"), logging.index("exec >/run/log/system.pipe 2>&1"))
        self.assertLess(logging.index('"/proc/$log_pid/fd/0"'), logging.index("exec 4>&-"))
        self.assertIn('child_running "$log_pid" || stop log-stream-exited', logging)
        self.assertEqual(source.count(">/run/log/system.pipe 2>&1 4>&- &"), 3)
        self.assertNotIn("nodekit log-", source)
        self.assertNotIn("serial.offset", source)

    def test_shutdown_is_silent_and_signals_tee_last_without_a_drain_wait(self):
        source = INIT.read_text()
        stop = source[source.index("stop() {"):source.index("uint() {")]
        self.assertIn('if [ "$$" -ne 1 ]; then exit 125; fi', stop)
        self.assertIn('1|"$log_pid") continue', stop)
        self.assertLess(stop.index('exec >/dev/null 2>&1 4>&-'), stop.index('kill -KILL "$pid"'))
        self.assertLess(stop.index('kill -KILL "$pid"'), stop.index('kill -KILL "$log_pid"'))
        self.assertLess(stop.index('kill -KILL "$log_pid"'), stop.index("poweroff -f"))
        for removed in ['wait "$log_pid"', 'sleep 2', 'log_deadline_pid', 'printf', 'init: stopped']:
            self.assertNotIn(removed, stop)
        self.assertIn('\n    wait\n', source, 'normal supervisor wait must remain')

    def test_service_root_has_no_tools_and_preparation_fds_close_before_exec(self):
        source = INIT.read_text()
        for binding in ['bind_readonly "$SELF"', 'bind_readonly "$SETPRIV"', 'bind_readonly /bin', 'bind_readonly /lib']:
            self.assertNotIn(binding, source)
        enter = source.index('must "$BOOT" pivot_root . oldroot')
        detach = source.index('must "$BOOT" umount -n -l /oldroot')
        remove = source.index('must "$BOOT" rmdir /oldroot')
        self.assertLess(source.index('    open_preparation_fds\n'), enter)
        self.assertLess(enter, detach)
        self.assertLess(detach, remove)
        self.assertIn('tmp oldroot;', source)
        readonly = source.index('must "$BOOT" mount -n -o remount,ro,nosuid,nodev none /')
        self.assertLess(remove, readonly)
        self.assertNotIn('chroot .', source)
        self.assertNotIn('mount_view -o remount,ro,nosuid,nodev none "$sandbox"', source)
        service = source[source.index('exec_service() {'):source.index('# No arguments: supervisor only.')]
        self.assertLess(service.index('close_spare_fds'), service.index('check_extra_fds'))
        self.assertLess(service.index('check_extra_fds'), service.index('exec "$@"'))
        self.assertIn('preparation_fds=0', service)
        self.assertNotIn('LOADER=', source)
        self.assertNotIn('LIBRARIES=', source)
        self.assertIn('SETPRIV=/proc/self/fd/7', source)
        self.assertIn('dump=$(clean "$SETPRIV" --dump)', source)
        self.assertIn('for descriptor in 5 6 7; do', source)
        self.assertIn('exec 5</bin 6<"$SELF" 7<"$SETPRIV" 8<&-', source)
        self.assertNotIn('4|5|6|7|8)', source)
        self.assertIn('check_preparation_fds', source)
        self.assertIn('sandbox=/run/root-$role', source)
        self.assertNotIn('/run/nodekit-root-', source)

    def test_node_engine_uses_one_shot_enrolled_launch_and_no_sibling(self):
        node = (INIT.parent / 'node.sh').read_text()
        subprocess.run(['/bin/sh', '-n'], input=node, text=True, check=True)
        for old in ('--role engine', 'engine_supervise()', 'engine_reader=', 'prepare_engine_reader'):
            self.assertNotIn(old, node + INIT.read_text())
        launch = node.split('--engine-launch:4)', 1)[1].split('--engine-namespace:3)', 1)[0]
        self.assertLess(launch.index('exec 3<&-'), launch.index('cgroup.procs'))
        self.assertLess(launch.index('cgroup.procs'), launch.index('unshare'))
        self.assertIn('[ "$target" -ef /proc/self/fd/0 ] || continue', node)
        self.assertIn('mount_view -o rbind "$selected" "$sandbox/model"', node)
        self.assertIn('mount_view -o remount,bind,ro,nosuid,nodev,noexec none "$sandbox/model"', node)
        self.assertLess(node.index('fail model-mount-changed'), node.index('exec 0</dev/null'))
        self.assertIn('--bounding-set=-all --inh-caps=-all --ambient-caps=-all', node)
        self.assertIn('fail engine-capabilities', node)
        self.assertNotIn('sys_admin', (INIT.parent / 'ca.sh').read_text())
        self.assertNotIn('sys_admin', INIT.read_text())
        caps = sum(1 << bit for bit in (6, 7, 8, 10, 12, 21))
        self.assertIn(f'engine_cap_mask={caps:016x}', node)

    def test_model_fd_budget_is_set_before_the_node_privilege_drop(self):
        node = (INIT.parent / 'node.sh').read_text()
        outer = node.split('enter_target_outer() {', 1)[1].split('\n}', 1)[0]
        self.assertNotIn('if [ -d /run/engine-image ]; then', node)
        self.assertIn('[ -d /run/engine-image ] || fail missing-engine-image', node)
        prepare = node.split('prepare_target() {', 1)[1].split('\n}', 1)[0]
        self.assertNotIn('return 0', prepare)
        self.assertIn('engine_open_regular /opt/nodekit/engine.squashfs 444', prepare)
        self.assertIn('fail missing-engine-loop', prepare)
        self.assertIn('ulimit -n 16384 || fail descriptor-limit', outer)
        self.assertNotIn('ulimit -n', INIT.read_text())
        self.assertIn('ulimit -n 8192', (INIT.parent / 'ca.sh').read_text())

    def test_file_locking_is_not_conditional_on_dhcp(self):
        kernel = INIT.parent.parent / 'config/kernel'
        self.assertIn('CONFIG_FILE_LOCKING=y', (kernel / 'base.config').read_text().splitlines())
        producer = (INIT.parent.parent / 'nix/linux.nix').read_text()
        self.assertNotIn('CONFIG_FILE_LOCKING', producer)
        self.assertIn('lib.optionalString dhcp "CONFIG_PACKET=y\\n"', producer)

    def test_no_disk_root_or_device_mapper_boot_path_remains(self):
        source = INIT.read_text()
        for retired in ["veritysetup", "switch_root", "/dev/vda", "/dev/vdb", "/newroot", "/sbin/init"]:
            self.assertNotIn(retired, source)

    def test_node_identity_database_keeps_passwd_and_only_ca_adds_group_file(self):
        assembly = (ROOT / "image/src/assembly.rs").read_text()
        self.assertIn('"etc/passwd"', assembly)
        self.assertRegex(assembly, r'if target == Target::Ca \{\s*tree.text\(\s*"etc/group"')
        self.assertNotIn("/etc/group", INIT.read_text())
        self.assertNotIn('"etc/os-release"', assembly)
        self.assertNotIn('"etc/mtab"', assembly)
        self.assertNotIn('"etc/nsswitch.conf"', assembly)
        self.assertNotIn('/etc/nsswitch.conf', INIT.read_text())
        self.assertNotIn('dhcpcd:x:', assembly)
        self.assertNotIn('Kernel::embed(', assembly)
        self.assertIn('ext4::verify(', assembly)
        self.assertNotIn('ext4::build(', assembly)
        self.assertNotIn('uki::Tools', assembly)

    def test_real_kmsg_is_sealed_after_devtmpfs_before_service_launch(self):
        source = INIT.read_text()
        boot = source[source.index('prepare_boot() {'):source.index('supervise() {')]
        self.assertLess(boot.index('mount -t devtmpfs'), boot.index('    prepare_target_devices'))
        node = (INIT.parent / 'node.sh').read_text().split('prepare_target_devices() {', 1)[1].split('\n}', 1)[0]
        self.assertLess(node.index('chmod 0600 /dev/kmsg'), node.index('check_kmsg /dev/kmsg'))
        self.assertIn('chown 0:0 /dev/kmsg', node)
        self.assertIn('check_device /dev/kmsg 1:b', node)

    def test_dhcp_is_one_foreground_root_daemon_with_transient_hooks(self):
        source = INIT.read_text()
        self.assertIn('/usr/sbin/dhcpcd -B -4 -f /etc/dhcpcd.conf eth0', source)
        self.assertNotIn('/run/dhcpcd/empty', source)
        self.assertNotIn('10003', source)
        self.assertIn('one resident foreground root daemon in the global init root', source)


if __name__ == "__main__":
    unittest.main()
