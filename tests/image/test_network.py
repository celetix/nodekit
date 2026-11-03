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
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
TEMPLATE = (ROOT / "image/init/init.sh").read_text()
FUNCTIONS = TEMPLATE.split("# No arguments: supervisor only.", 1)[0]
DHCP = os.environ.get("NODEKIT_TEST_DHCP")
PAYLOAD = os.environ.get("NODEKIT_TEST_DHCPCD_PAYLOAD")
INIT = os.environ.get("NODEKIT_TEST_INIT")
SHELL = [INIT, "sh"] if INIT else ["/bin/sh"]


class NetworkShell(unittest.TestCase):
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
        source = FUNCTIONS.replace("@NETWORK_SETUP_CALL@", "configure_dhcp")
        for before, after in (replacements or {}).items():
            source = source.replace(before, str(after))
        source += '\nstop() { printf "STOP:%s\\n" "$1"; exit 125; }\n' + body
        return subprocess.run(SHELL + ["-c", source], capture_output=True, text=True, timeout=5)

    def test_both_rendered_scripts_have_valid_syntax(self):
        for call in ("configure_static", "configure_dhcp"):
            result = subprocess.run(SHELL + ["-n"], input=TEMPLATE.replace("@NETWORK_SETUP_CALL@", call), text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_static_policy_and_ntp_are_validated_independently(self):
        network = (ROOT / "image/config/network.conf").read_text()
        ntp = (ROOT / "image/config/ntp.conf").read_text()
        for body, expected in [
            (f"read_network <<'EOF'\n{network}EOF\n", 0),
            (f"read_network <<'EOF'\n{network}{ntp}EOF\n", 1),
            (f"read_ntp_peer <<'EOF'\n{ntp}EOF\n", 0),
            ("read_ntp_peer <<'EOF'\n-p evil\nEOF\n", 1),
            ("read_ntp_peer <<'EOF'\n1.1.1.1\n8.8.8.8\nEOF\n", 1),
        ]:
            result = self.run_shell(body)
            self.assertEqual(result.returncode, expected, result.stderr)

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
                source = FUNCTIONS.replace("@NETWORK_SETUP_CALL@", "configure_dhcp")
                gate = '[ "$$" -eq 1 ] ||'
                self.assertEqual(source.count(gate), 1)
                source = source.replace(gate, "true ||").replace("/bin/busybox-init", str(launcher)).replace("/bin/busybox", str(launcher)).replace("/run/log/system.pipe", str(log))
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
