"""Unprivileged shell/helper fixtures; no mounts, network mutation or guest boot.

Set NODEKIT_TEST_INIT to the supervisor BusyBox,
NODEKIT_TEST_DHCP to the separate DHCP shell/tools BusyBox and
NODEKIT_TEST_DHCPCD_PAYLOAD to the built dhcpcd payload for upstream-hook tests.
Only absolute fixture paths are relocated; production hook logic is unmodified.
"""
import os
from pathlib import Path
import shlex
import signal
import shutil
import struct
import sys
import subprocess
import tempfile
import unittest
from init_fixture import node

ROOT = Path(__file__).resolve().parents[2]
DHCP = os.environ.get("NODEKIT_TEST_DHCP")
PAYLOAD = os.environ.get("NODEKIT_TEST_DHCPCD_PAYLOAD")
INIT = os.environ.get("NODEKIT_TEST_INIT")
SHELL = [INIT, "sh"] if INIT else ["/bin/sh"]


class ConfigDrive(unittest.TestCase):
    """Run the shared functions directly; no target rendering or mount privileges."""

    def run_init(self, root, body):
        source = (ROOT / 'image/init/init.sh').read_text().split('# Optional target hooks.', 1)[0]
        source = source.replace('/etc/resolv.conf', str(root / 'resolver')).replace('/sys/block/', str(root / 'block') + '/')
        source = source.replace('/run/data-disk', str(root / 'data'))
        source = source.replace('/run/model-host', str(root / 'model-host'))
        source = source.replace('/proc/self/mountinfo', str(root / 'mountinfo'))
        if INIT:
            source += '\nBOOT=' + shlex.quote(str(Path(INIT).resolve())) + '\n'
        else:
            if not shutil.which('hexdump'):
                self.skipTest('requires hexdump or the INIT BusyBox')
            source += '\nclean() { shift; "$@"; }\nPATH=/bin:/usr/bin:/sbin:/usr/sbin\n'
            if sys.platform == 'darwin':
                # Darwin has no procfs. Exercise byte parsing and link counts,
                # not Linux FD identity, using the file behind the test FD.
                source = source.replace('/proc/self/fd/8', str(root / 'config.env'))
                # BSD hexdump skips from the current offset, not SEEK_SET.
                source = source.replace(' <&7)', ' <disk)')
                source = source.replace("stat -c '%d'", "stat -f '%d'").replace("stat -L -c '%d:%h:%s'", "stat -Lf '%d:%l:%z'")
        source += '''
APPLICATION_ROLE=nodekit
stop() { printf 'STOP:%s\\n' "$1"; exit 125; }
must() { shift; printf '%s\\n' "$*"; }
mount_partition() { exit 98; }
'''
        return subprocess.run(SHELL + ['-c', source + body], cwd=root, capture_output=True, text=True, timeout=5)

    def test_literal_config_and_profile_policy(self):
        static = b'HOST=10.0.0.15/24\nGATEWAY=10.0.0.1\nDNS=1.1.1.1,8.8.8.8\n'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / 'config.env'
            def run(data, profile):
                if data is not None:
                    config.write_bytes(data)
                # Stop at the first network command for DHCP: no daemon is run.
                body = 'read_config\n'
                if data is not None:
                    body += 'read_config_file "$PWD/config.env" || stop invalid-config-file\n'
                body += 'printf "label:%s\\nmodel:%s\\n" "$disk_label" "$cfg_model_host"\n'
                if profile == 'dhcp':
                    body += 'must() { [ "$*" = "$BOOT ip link set lo up" ] && exit 0; exit 97; }\n'
                return self.run_init(root, body + 'configure_' + profile + '\nmount_disk\n')

            for data, label in [(None, 'NODEKIT_DISK'), (b'DISK_LABEL=SSD-2', 'SSD-2')]:
                result = run(data, 'dhcp')
                self.assertEqual(result.returncode, 0, result)
                self.assertIn('label:' + label, result.stdout)
                self.assertEqual(run(data, 'static').returncode, 125)
            for data in [static, static + b'DISK_LABEL=SSD_2\n', static.ljust(4096, b'\n')]:
                result = run(data, 'static')
                self.assertEqual(result.returncode, 0, result)
                self.assertIn('ip address add 10.0.0.15/24 dev eth0', result.stdout)
                self.assertIn('ip route add default via 10.0.0.1 dev eth0', result.stdout)
                self.assertIn('model disk unavailable', result.stderr)
                self.assertEqual((root / 'resolver').read_text(), 'nameserver 1.1.1.1\nnameserver 8.8.8.8\noptions timeout:2 attempts:2\n')
            for data, profile in [(b'', 'dhcp'), (static, 'static')]:
                self.assertIn('model:\n', run(data, profile).stdout)
                configured = run(data + b'MODEL_HOST=models.example\nDISK_LABEL=SSD', profile)
                self.assertEqual(configured.returncode, 0, configured)
                self.assertIn('label:SSD\nmodel:models.example\n', configured.stdout)
                self.assertEqual(run(data + b'CIDR=10.0.0.15/24', profile).returncode, 125)
            for line in static.splitlines():
                self.assertEqual(run(line, 'dhcp').returncode, 125)
                self.assertEqual(run(static.replace(line, b''), 'static').returncode, 125)
                self.assertEqual(run(static + line, 'static').returncode, 125)
            for invalid in [b'HOST=10.0.0.1', b'HOST=10.0.0.1/24/24', b'HOST=10.0.0.1/0', b'HOST=10.0.0.1/33',
                            b'GATEWAY=127.0.0.1', b'GATEWAY=10.00.0.1', b'DNS=1.1.1.1,', b'DNS=1.1.1.1,,1.1.1.1',
                            b'DNS=1.1.1.1,8.8.8.8,2.2.2.2,3.3.3.3', b'DNS=224.1.1.1', b'PREFIX=24', b'BOGUS',
                            b'DISK_LABEL=one\nDISK_LABEL=two', b'DISK_LABEL=NODEKIT_CONFIG', b'DISK_LABEL=/dev/vda',
                            b'DISK_LABEL=ab\x00cd', b'DISK_LABEL=\xff', b'DISK_LABEL=X\r\n', b'DISK_LABEL=',
                            b'DISK_LABEL=' + b'x' * 37, b'DISK_LABEL=$(touch injected)', b'DISK_LABEL="disk"', b'\n' * 4097]:
                with self.subTest(invalid=invalid[:64]):
                    result = run(invalid, 'dhcp')
                    self.assertEqual(result.returncode, 125, result)
                    self.assertIn('STOP:invalid-config-file', result.stdout)
            self.assertFalse((root / 'injected').exists())
            self.assertFalse((root / 'data').exists())

    def test_model_host_is_a_literal_node_only_host(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            longest = '.'.join(['a' * 63] * 3 + ['b' * 61])
            def parse(value, role='nodekit'):
                return self.run_init(root, f'''APPLICATION_ROLE={role}
read_config
parse_config <<'CONFIG' || stop invalid-config-file
MODEL_HOST={value}
CONFIG
printf '%s' "$cfg_model_host"
''')
            for host in ('models.example', 'Mirror-2.example', '10.0.0.1', 'localhost', longest):
                result = parse(host)
                self.assertEqual((result.returncode, result.stdout), (0, host))
            self.assertEqual(parse('models.example', 'ca').returncode, 125)
            for host in ('', 'host:443', 'https://host', 'x@y', 'x/y', 'x?y', 'x#y', 'x y',
                         '.host', 'x..y', 'x.', '-x', 'x-.y', 'a_b', '127.1', '010.0.0.1',
                         '0x7f000001', '256.1.1.1', 'a' * 64, longest + 'z', '$(touch injected)',
                         'one\nMODEL_HOST=two'):
                with self.subTest(host=host):
                    self.assertEqual(parse(host).returncode, 125)
            self.assertFalse((root / 'injected').exists())

    def test_only_the_selected_host_survives_config_unmount(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result = self.run_init(root, '''
find_partition() { partition=fixture; }
mount_partition() { :; }
read_config_file() { cfg_model_host=mirror.example; }
must() {
    case "$2" in
        mkdir|rmdir) : ;;
        umount) unmounted=1 ;;
        chmod) [ "$unmounted" = 1 ] && clean "$@" ;;
        *) exit 97 ;;
    esac
}
read_config
''')
            self.assertEqual(result.returncode, 0, result)
            path = root / 'model-host'
            self.assertEqual(path.read_bytes(), b'mirror.example')
            self.assertEqual(path.stat().st_mode & 0o777, 0o444)
            script = (ROOT / 'image/init/node.sh').read_text()
            self.assertIn('bind_readonly /run/model-host', script.split('prepare_target_root() {')[1].split('\n}')[0])
            self.assertNotIn('/run/model-host', script.split('engine_generation() {')[1])
            self.assertNotIn('/run/model-host', (ROOT / 'image/init/ca.sh').read_text())

    def test_ca_never_scans_for_model_storage(self):
        with tempfile.TemporaryDirectory() as directory:
            result = self.run_init(Path(directory), 'APPLICATION_ROLE=ca\nfind_partition() { exit 97; }\nmount_disk\n')
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_unsafe_files_and_partition_ambiguity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            actual, config = root / 'actual', root / 'config.env'
            actual.write_bytes(b'DISK_LABEL=SSD')
            for create in [lambda: config.symlink_to(actual), lambda: config.hardlink_to(actual), lambda: os.mkfifo(config)]:
                create()
                self.assertEqual(self.run_init(root, 'read_config_file "$PWD/config.env"').returncode, 1)
                config.unlink()
            for disk, name, label, success in [('a', 'a1', 'NODEKIT_CONFIG', True), ('a', 'a2', 'ESP', False),
                                                ('b', 'b1', 'NODEKIT_CONFIG', False)]:
                part = root / 'block' / disk / name
                part.mkdir(parents=True)
                (part.parent / 'diskseq').write_text('123\n')
                (part / 'partition').write_text('1\n')
                (part / 'uevent').write_text(f'PARTNAME={label}\n')
                result = self.run_init(root, 'find_partition NODEKIT_CONFIG && [ -n "$partition" ]')
                self.assertEqual(result.returncode == 0, success, result)
                if name == 'a2':
                    shutil.rmtree(part)

    def test_changed_device_and_unsafe_mount_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            part = root / 'block/a/a1'
            part.mkdir(parents=True)
            (part / 'partition').write_text('1\n')
            (part / 'uevent').write_text('PARTNAME=NODEKIT_CONFIG\n')
            (part.parent / 'diskseq').write_text('42\n')
            (part.parent / 'ro').write_text('1\n')
            for key, value in [('dev', '8:1'), ('start', '2048'), ('size', '8192')]:
                (part / key).write_text(value + '\n')
            result = self.run_init(root, '''
find_partition NODEKIT_CONFIG
pinned_block() { :; }
disk=${partition%/*} parent=fixture child=fixture required_ro=1 dev=8:1 start=2048 size=8192
check_partition || exit 97
printf '43\\n' > block/a/diskseq
check_partition
''')
            self.assertEqual(result.returncode, 1, result)
            mount = '21 1 8:1 / /mnt ro,nosuid,nodev,noexec,nosymfollow - ext4 /dev/a1 ro\n'
            for field in ['', '8:1', 'ro,', 'nosuid', 'nodev', 'noexec', 'nosymfollow', 'ext4']:
                (root / 'mountinfo').write_text(mount.replace(field, '') if field else mount)
                result = self.run_init(root, 'mounted_partition /mnt 8:1 ro')
                self.assertEqual(result.returncode, int(bool(field)), (field, result.stderr))

    def test_primary_gpt_must_match_the_kernel_range_type_and_label(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for sector in (512, 4096):
                image = bytearray(3 * sector)
                image[sector:sector + 8] = b'EFI PART'
                struct.pack_into('<QII', image, sector + 72, 2, 128, 128)
                entry = 2 * sector
                image[entry:entry + 16] = bytes.fromhex('af3dc60f838472478e793d69d8477de4')
                struct.pack_into('<QQ', image, entry + 32, 2048, 2304)
                image[entry + 56:entry + 62] = 'SSD'.encode('utf-16le')
                for change in [None, sector, sector + 84, entry, entry + 32, entry + 40, entry + 56, entry + 127]:
                    data = image.copy()
                    if change is not None:
                        data[change] ^= 1
                    (root / 'disk').write_bytes(data)
                    scale = sector // 512
                    result = self.run_init(root, f'check_gpt {sector} 1 {2048 * scale} {257 * scale} SSD 7<disk')
                    self.assertEqual(result.returncode, int(change is not None), (change, result.stderr))


class NetworkShell(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.functions = node('dhcp').split('# No arguments: supervisor only.', 1)[0]

    def make_launcher(self, path):
        path.write_text('''#!/bin/sh
case "$1" in
  env) shift; exec /usr/bin/env "$@" ;;
  sh) shift; exec /bin/sh "$@" ;;
  *) exit 97 ;;
esac
''')
        path.chmod(0o755)

    def run_shell(self, body, replacements=None):
        source = self.functions
        for before, after in (replacements or {}).items():
            source = source.replace(before, str(after))
        source += '\nstop() { printf "STOP:%s\\n" "$1"; exit 125; }\n' + body
        return subprocess.run(SHELL + ["-c", source], capture_output=True, text=True, timeout=5)

    def test_both_rendered_scripts_have_valid_syntax(self):
        for profile in ("static", "dhcp"):
            result = subprocess.run(SHELL + ["-n"], input=node(profile), text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_static_policy_and_ntp_are_validated_independently(self):
        for path in ('image/src/recipe.rs', 'image/src/assembly.rs', 'image/nix/linux.nix', 'image/init/init.sh'):
            self.assertNotIn('network.conf', (ROOT / path).read_text())
        ntp = (ROOT / "image/config/ntp.conf").read_text()
        for body, expected in [
            (f"read_ntp_peer <<'EOF'\n{ntp}EOF\n", 0),
            ("read_ntp_peer <<'EOF'\n-p evil\nEOF\n", 1),
            ("read_ntp_peer <<'EOF'\n1.1.1.1\n8.8.8.8\nEOF\n", 1),
        ]:
            result = self.run_shell(body)
            self.assertEqual(result.returncode, expected, result.stderr)

    def test_config_drive_rejection_precedes_network_changes(self):
        for mode in ('dhcp', 'static'):
            boot = node(mode).split('prepare_boot() {', 1)[1].split('\n}', 1)[0]
            start = boot.index('    read_config\n')
            end = boot.index('    mount_disk\n', start)
            self.assertIn(f'    configure_{mode}\n', boot[start:end])
            result = self.run_shell('''
find_partition() { partition=fixture; }
must() { [ "$2" = mkdir ] || exit 97; }
mount_partition() { return 1; }
''' + boot[start:end])
            self.assertEqual(result.returncode, 125, result.stderr)
            self.assertIn('STOP:invalid-config-drive', result.stdout)

    def test_readiness_requires_valid_address_active_default_route_and_dns(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            route, resolver = root / "route", root / "resolv.conf"
            replacements = {"/proc/net/route": route, "/etc/resolv.conf": resolver}
            valid_route = "eth0 00000000 0202000A 0003 0 0 0 00000000"
            cases = [
                ("2: eth0 inet 10.0.2.15/24 scope global eth0", valid_route, "nameserver 10.0.2.3\n", 0),
                ("", valid_route, "nameserver 10.0.2.3\n", 1),
                ("2: eth0 inet 0.0.0.0/24", valid_route, "nameserver 10.0.2.3\n", 1),
                ("2: eth0 inet 10.0.2.15/24", "eth0 0002000A 00000000 0001 0 0 0 00FFFFFF", "nameserver 10.0.2.3\n", 1),
                ("2: eth0 inet 10.0.2.15/24", "eth0 00000000 0202000A 0002 0 0 0 00000000", "nameserver 10.0.2.3\n", 1),
                ("2: eth0 inet 10.0.2.15/24", "eth0 00000000 0202000A 0003 0 0 0 00000080", "nameserver 10.0.2.3\n", 1),
                ("2: eth0 inet 10.0.2.15/24", valid_route, "# hook failed\n", 1),
                ("2: eth0 inet 10.0.2.15/24", valid_route, "nameserver 8.8.8.8 injected\n", 1),
            ]
            for address, routes, dns, expected in cases:
                route.write_text(routes + "\n")
                resolver.write_text(dns)
                result = self.run_shell(f"clean() {{ printf '%s\\n' {shlex.quote(address)}; }}\ndhcp_ready\n", replacements)
                self.assertEqual(result.returncode, expected, (address, routes, dns, result.stderr))

    def test_startup_wait_timeout_and_exit_paths_without_real_dhcp(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            launcher = root / "launcher"
            self.make_launcher(launcher)
            daemon = root / "daemon"
            daemon.write_text("#!/bin/sh\nexit 0\n")
            daemon.chmod(0o755)
            replacements = {"/bin/busybox-init": launcher, "/bin/busybox": launcher, "/usr/sbin/dhcpcd": daemon, "/run/log/system.pipe": root / "log"}
            for scenario, expected in [("ready", 0), ("timeout", 125), ("exit", 125), ("exit-at-ready", 125)]:
                body = '''
clean() { :; }
cfg_host= cfg_gateway= cfg_dns=
checks=0
child_running() {
    checks=$((checks + 1))
    case "$scenario:$checks" in exit:*|exit-at-ready:2) return 1 ;; esac
}
dhcp_ready() { [ "$scenario" != timeout ]; }
configure_dhcp
wait
printf 'READY\\n'
'''
                result = self.run_shell(f"scenario={scenario}\n" + body, replacements)
                self.assertEqual(result.returncode, expected, result.stderr)
                self.assertIn("READY" if expected == 0 else "STOP:dhcp-", result.stdout)
                if scenario == "timeout":
                    self.assertIn("STOP:dhcp-timeout", result.stdout)

    @unittest.skipUnless(Path("/proc/self/status").exists(), "Linux supervisor fixture")
    def test_supervision_ignores_boot_helpers_but_stops_for_daemon_or_role_exit(self):
        # Exercise the real supervisor control flow with only the PID-1 gate,
        # boot preparation, shutdown action and executable paths substituted.
        # Every subprocess is confined to a fresh process group and cleaned up.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log, marker, role, launcher = (root / name for name in ("log", "roles", "role", "launcher"))
            os.mkfifo(log)
            self.addCleanup(os.close, os.open(log, os.O_RDWR | os.O_NONBLOCK))
            self.make_launcher(launcher)
            for scenario in ("early-daemon-exit", "daemon-exit", "role-exit", "early-mirror-exit", "mirror-exit"):
                marker.write_text("")
                duration = "0.1" if scenario == "role-exit" else "10"
                role.write_text(f'#!/bin/sh\nprintf "%s\\n" "$2" >> {shlex.quote(str(marker))}\nexec /bin/sleep {duration}\n')
                role.chmod(0o755)
                source = self.functions
                gate = '''[ "$$" -eq 1 ] || { printf '%s\\n' 'init: PID 1 required' >&2; exit 1; }'''
                self.assertEqual(source.count(gate), 1)
                source = source.replace(gate, "true").replace("/bin/busybox-init", str(launcher)).replace("/bin/busybox", str(launcher)).replace("/run/log/system.pipe", str(log))
                daemon_duration = "0.2" if scenario == "daemon-exit" else "10"
                boot = f'/bin/sleep {daemon_duration} </dev/null >/dev/null 2>&1 & dhcp_pid=$!; /bin/true'
                if scenario == "early-daemon-exit":
                    boot = '/bin/true & dhcp_pid=$!; wait "$dhcp_pid"; /bin/true'
                elif scenario == "early-mirror-exit":
                    boot = '/bin/true & log_pid=$!; wait "$log_pid"; /bin/true'
                elif scenario == "mirror-exit":
                    boot = '/bin/sleep 0.2 </dev/null >/dev/null 2>&1 & log_pid=$!; /bin/true'
                source += f'''\nSELF={shlex.quote(str(role))}
stop() {{ trap - EXIT; trap '' CHLD; printf 'STOP:%s\\n' "$1"; exit 125; }}
prepare_boot() {{ {boot}; }}
supervise
'''
                process = subprocess.Popen(SHELL + ["-c", source], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
                try:
                    stdout, stderr = process.communicate(timeout=5)
                    self.assertEqual(process.returncode, 125, stderr)
                    expected = {"early-daemon-exit": "dhcp-exited", "early-mirror-exit": "log-stream-exited"}.get(scenario, "child-exit")
                    self.assertIn(f"STOP:{expected}", stdout)
                    if scenario in ("early-daemon-exit", "early-mirror-exit"):
                        self.assertEqual(marker.read_text(), "")
                    else:
                        self.assertEqual(set(marker.read_text().splitlines()), {"nodekit", "ntpd"})
                finally:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait(timeout=5)

    @unittest.skipUnless(Path("/proc/self/status").exists(), "Linux process liveness fixture")
    def test_live_child_then_reaped_exit(self):
        result = self.run_shell('/bin/sleep 0.1 &\npid=$!\nchild_running "$pid"\nwait "$pid"\n! child_running "$pid"\n')
        self.assertEqual(result.returncode, 0, result.stderr)


@unittest.skipUnless(DHCP and PAYLOAD, "requires built DHCP BusyBox and dhcpcd payload")
class UpstreamResolver(unittest.TestCase):
    def test_bound_renew_expire_with_only_packaged_applets_preserves_inode(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            etc, tools, hooks = root / "etc", root / "tools", root / "hooks"
            for path in (etc, tools, hooks):
                path.mkdir()
            payload = Path(PAYLOAD)
            source = (payload / "usr/libexec/dhcpcd-run-hooks").read_text()
            source = source.replace("/usr/libexec/dhcpcd-hooks", str(hooks)).replace("/run/dhcpcd", str(root / "run")).replace("/etc/", str(etc) + "/")
            runner = root / "runner"
            runner.write_text(source)
            hook = (payload / "usr/libexec/dhcpcd-hooks/20-resolv.conf").read_text()
            (hooks / "20-resolv.conf").write_text(hook.replace("/etc/", str(etc) + "/"))
            for command in ("cat", "chmod", "echo", "mkdir", "rm"):
                (tools / command).symlink_to(Path(DHCP).resolve())
            resolver = etc / "resolv.conf"
            resolver.write_text("")
            ntp = etc / "ntp.conf"
            ntp.write_text("162.159.200.1\n")
            inode = resolver.stat().st_ino
            with resolver.open("rb") as retained:
                for reason, dns in [("BOUND", "10.0.2.3 1.1.1.1"), ("RENEW", "8.8.8.8"), ("EXPIRE", "")]:
                    env = dict(PATH=str(tools), LC_ALL="C", interface="eth0", protocol="dhcp", interface_order="eth0", reason=reason,
                               if_configured="true", if_up="false" if reason == "EXPIRE" else "true", if_down="true" if reason == "EXPIRE" else "false",
                               new_domain_name_servers=dns, new_ntp_servers="192.0.2.10")
                    result = subprocess.run([DHCP, "sh", str(runner)], env=env, capture_output=True, text=True, timeout=5)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stderr, "")
                    self.assertEqual(resolver.stat().st_ino, inode)
                    retained.seek(0)
                    content = retained.read().decode()
                    self.assertEqual(content, resolver.read_text())
                    self.assertEqual([line for line in content.splitlines() if line.startswith("nameserver ")], [f"nameserver {value}" for value in dns.split()])
                    self.assertEqual(ntp.read_text(), "162.159.200.1\n")


if __name__ == "__main__":
    unittest.main()
