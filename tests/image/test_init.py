#!/usr/bin/env python3
"""Source-level checks for the unified initramfs entrypoint; not a guest boot test."""
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[2]
INIT = ROOT / "image/init/init.sh"


class InitramfsTests(unittest.TestCase):
    def test_unified_init_is_valid_shell_and_the_only_init_script(self):
        source = INIT.read_text()
        subprocess.run(["/bin/sh", "-n", str(INIT)], check=True)
        self.assertEqual(source.splitlines()[0], "#!/bin/busybox-init sh")
        self.assertIn("SELF=/init", source)
        self.assertFalse((ROOT / "image/init/initramfs.sh").exists())
        self.assertFalse((ROOT / "image/init/rootfs.sh").exists())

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

    def test_tee_precedes_network_and_shutdown_keeps_it_alive_to_drain(self):
        source = INIT.read_text()
        boot = source[source.index("prepare_boot() {"):source.index("supervise() {")]
        self.assertLess(boot.index("mkfifo -m 0600"), boot.index("exec 4<>"))
        self.assertLess(boot.index("exec 4<>"), boot.index("tee -a /run/log/system.log"))
        self.assertLess(boot.index("tee -a /run/log/system.log"), boot.index("@NETWORK_SETUP_CALL@"))
        stop = source[source.index("stop() {"):source.index("uint() {")]
        self.assertIn('if [ "$$" -ne 1 ]; then exit 125; fi', stop)
        self.assertIn('1|"$log_pid") continue', stop)
        self.assertLess(stop.index("exec 4>&-"), stop.index('wait "$log_pid"'))
        self.assertLess(stop.index('wait "$log_pid"'), stop.index("kill -KILL -1"))
        self.assertLess(stop.index("kill -KILL -1"), stop.index("poweroff -f"))
        self.assertIn("sleep 2", stop)
        self.assertEqual(source.count(">/run/log/system.pipe 2>&1 4>&- &"), 3)
        self.assertNotIn("nodekit log-", source)
        self.assertNotIn("serial.offset", source)

    def test_service_root_has_no_tools_and_preparation_fds_close_before_exec(self):
        source = INIT.read_text()
        for binding in ['bind_readonly "$SELF"', 'bind_readonly "$SETPRIV"', 'bind_readonly /bin', 'bind_readonly /lib']:
            self.assertNotIn(binding, source)
        self.assertLess(source.index('    open_preparation_fds\n'), source.index('must "$BOOT" pivot_root . oldroot'))
        detach = source.index('must "$BOOT" umount -n -l /oldroot')
        remove = source.index('must "$BOOT" rmdir /oldroot')
        readonly = source.index('must "$BOOT" mount -n -o remount,ro,nosuid,nodev none /')
        self.assertLess(detach, remove)
        self.assertLess(remove, readonly)
        self.assertNotIn('mount_view -o remount,ro,nosuid,nodev none "$sandbox"', source)
        service = source[source.index('exec_service() {'):source.index('# No arguments: supervisor only.')]
        self.assertLess(service.index('close_spare_fds'), service.index('check_extra_fds'))
        self.assertLess(service.index('check_extra_fds'), service.index('exec "$@"'))
        self.assertIn('preparation_fds=0', service)
        self.assertIn('"$LOADER" --inhibit-cache --library-path "$LIBRARIES" "$SETPRIV"', source)
        self.assertIn('check_preparation_fds', source)
        self.assertIn('sandbox=/run/root-$role', source)
        self.assertNotIn('/run/nodekit-root-', source)

    def test_no_disk_root_or_device_mapper_boot_path_remains(self):
        source = INIT.read_text()
        for retired in ["veritysetup", "switch_root", "/dev/vda", "/dev/vdb", "/newroot", "/sbin/init"]:
            self.assertNotIn(retired, source)

    def test_root_identity_database_keeps_passwd_but_not_group_file(self):
        assembly = (ROOT / "image/src/assembly.rs").read_text()
        self.assertIn('"etc/passwd"', assembly)
        self.assertNotIn('"etc/group"', assembly)
        self.assertNotIn("/etc/group", INIT.read_text())
        self.assertNotIn('"etc/os-release"', assembly)
        self.assertNotIn('"etc/mtab"', assembly)
        self.assertNotIn('"etc/nsswitch.conf"', assembly)
        self.assertNotIn('/etc/nsswitch.conf', INIT.read_text())
        self.assertNotIn('dhcpcd:x:', assembly)
        self.assertIn('self.uki.build(out, temp.path(), os_release().as_bytes())?', assembly)

    def test_dhcp_is_one_foreground_root_daemon_with_transient_hooks(self):
        source = INIT.read_text()
        self.assertIn('/usr/sbin/dhcpcd -B -4 -f /etc/dhcpcd.conf eth0', source)
        self.assertNotIn('/run/dhcpcd/empty', source)
        self.assertNotIn('10003', source)
        self.assertIn('one resident foreground root daemon in the global init root', source)


if __name__ == "__main__":
    unittest.main()
