"""Built inventories and isolated full role-preparation fixtures (DGL only).

NODEKIT_TEST_INIT/DHCP name real BusyBox outputs. The optional role fixture runs
inside a disposable, networkless namespace/container with limited setup caps.
It extracts the verified ext4 image into /tmp, substitutes static read-only service
probes, and uses a private regular file instead of host /dev/kmsg. It never runs
ntpd, reads host kernel logs, mounts host-root paths, or changes system time.
"""
import fcntl
import gzip
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import unittest

INIT = os.environ.get("NODEKIT_TEST_INIT")
DHCP = os.environ.get("NODEKIT_TEST_DHCP")
IMAGE = os.environ.get("NODEKIT_TEST_INITRD")
PROBE = os.environ.get("NODEKIT_TEST_SERVICE_PROBE")


def extract_image(destination):
    with tempfile.NamedTemporaryFile(suffix='.ext4') as image:
        image.write(gzip.decompress(Path(IMAGE).read_bytes()))
        image.flush()
        subprocess.run(['/usr/sbin/debugfs', '-R', f'rdump / {destination}', image.name], check=True, capture_output=True)
    assert (destination / 'init').is_file()
    # Do not retain guest devices in a host fixture. Private null/kmsg below.
    for name in ('null', 'console'):
        (destination / 'dev' / name).unlink(missing_ok=True)


@unittest.skipUnless(INIT and DHCP, "requires built INIT and DHCP BusyBox")
class BuiltInventories(unittest.TestCase):
    def test_exact_inventories_and_no_supervisor_in_dhcp(self):
        for binary, applets in [
            (INIT, "chmod chown env hexdump insmod ip kill ln mkdir mkfifo mknod mount pivot_root poweroff rmdir sh sleep stat tee umount unlink unshare"),
            (DHCP, "cat chmod echo mkdir rm sh"),
        ]:
            result = subprocess.run([binary, "--list"], capture_output=True, text=True, check=True)
            self.assertEqual(result.stdout.splitlines(), applets.split())
        for applet in "env hexdump kill poweroff sleep stat tee mount umount ip unshare pivot_root switch_root cp rmdir mkfifo chown".split():
            result = subprocess.run([DHCP, applet, "--help"], capture_output=True, timeout=3)
            self.assertNotEqual(result.returncode, 0, applet)


@unittest.skipUnless(IMAGE and PROBE and os.environ.get("NODEKIT_TEST_ROLE_ROOT") == "1", "opt-in disposable role-root container")
class RoleRoots(unittest.TestCase):
    def run_role(self, role, extra_fd=False, setpriv_mode=None):
        self.assertEqual(os.getuid(), 0)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "root"
            root.mkdir(mode=0o755)
            extract_image(root)
            # This isolated role test starts after PID 1's setup. Represent the
            # prepared engine directories and cgroup files inside the fixture
            # root only. The separate lifecycle test mounts the actual volume.
            for directory in ['run/engine-image', 'run/engine', 'dev/nodekit-gpu',
                              'sys/fs/cgroup/nodekit/manager', 'sys/fs/cgroup/nodekit/engine']:
                (root / directory).mkdir(parents=True, exist_ok=True)
            for name in ['manager/cgroup.procs', 'engine/cgroup.procs', 'engine/cgroup.kill', 'engine/cgroup.events']:
                (root / 'sys/fs/cgroup/nodekit' / name).touch()
            for device in ['zero', 'random', 'urandom']:
                (root / 'dev' / device).touch()
            # Keep all preparation/UID/capability/securebits/FD logic unchanged.
            script = root / "init"
            source = script.read_text().replace(
                "# No arguments: supervisor only.",
                'check_kmsg() { [ -f "$1" ] || fail invalid-fixture-kmsg; }\n# No arguments: supervisor only.',
            )
            script.write_text(source)
            script.chmod(0o755)
            for executable in ("usr/bin/nodekit", "usr/sbin/ntpd"):
                shutil.copyfile(PROBE, root / executable)
                (root / executable).chmod(0o755)
            (root / "dev/null").touch(mode=0o666)
            (root / "dev/kmsg").write_bytes(b"private fixture; never host kmsg\n")
            (root / "dev/kmsg").chmod(0o600)
            # Authorized projection fixture only: no configfs or real quote API.
            slot = root / 'sys/kernel/config/tsm/report/nodekit'
            slot.mkdir(parents=True, mode=0o750)
            os.chown(slot, 0, 10001)
            for name, content in [('inblob', b''), ('outblob', b'not a quote\n'), ('provider', b'tdx_guest\n'), ('generation', b'0\n')]:
                path = slot / name
                path.write_bytes(content)
                os.chown(path, 0, 10001)
                path.chmod(0o620 if name == 'inblob' else 0o440)
            if setpriv_mode is not None:
                (root / 'usr/bin/setpriv').chmod(setpriv_mode)
            for name, uid in [("nodekit", 10001), ("ntpd", 10002)]:
                work = root / "run" / name
                work.mkdir(mode=0o700)
                os.chown(work, uid, uid)
            logs = root / "run/log"
            logs.mkdir(mode=0o700)
            fifo = logs / "system.pipe"
            os.mkfifo(fifo, 0o600)
            anchor = os.open(fifo, os.O_RDWR | os.O_NONBLOCK)
            output = os.open(fifo, os.O_WRONLY)
            mounts = []
            inherited = None
            process = None
            try:
                devices = [(f'/dev/{name}', str(root / 'dev' / name)) for name in ('null', 'zero', 'random', 'urandom')]
                for src, dst in [(str(root), str(root)), ("/proc", str(root / "proc")), *devices]:
                    subprocess.run(["mount", "--bind", src, dst], check=True)
                    mounts.append(dst)
                passed = ()
                if extra_fd:
                    inherited = fcntl.fcntl(anchor, fcntl.F_DUPFD, 20)
                    passed = (inherited,)
                process = subprocess.Popen(["unshare", "--mount", "--propagation", "private", "--", "chroot", str(root), "/bin/busybox-init", "sh", "/init", "--role", role], stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT, pass_fds=passed, start_new_session=True)
                code = process.wait(timeout=15)
                content = bytearray()
                while True:
                    try:
                        block = os.read(anchor, 65536)
                    except BlockingIOError:
                        break
                    if not block:
                        break
                    content.extend(block)
                text = content.decode()
                print(text, flush=True)
                if extra_fd:
                    self.assertEqual(code, 125, text)
                    self.assertIn("unexpected-inherited-fd", text)
                elif setpriv_mode is not None:
                    self.assertEqual(code, 125, text)
                    self.assertIn('unsafe-preparation-fd', text)
                else:
                    self.assertEqual(code, 0, text)
                    self.assertIn(f"PROBE {role} PID {process.pid} UID", text)
                    self.assertIn("TOOL_FDS_CLOSED", text)
                    self.assertIn("TREE /usr/", text)
            finally:
                if process is not None:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait(timeout=3)
                if inherited is not None:
                    os.close(inherited)
                os.close(output)
                os.close(anchor)
                for target in reversed(mounts):
                    subprocess.run(["umount", "-l", target], check=True)

    def test_nodekit_root_after_actual_uid_and_capability_drop(self):
        self.run_role("nodekit")

    def test_ntpd_root_after_actual_uid_and_capability_drop(self):
        self.run_role("ntpd")

    def test_unknown_inheritable_fd_is_rejected_before_preparation(self):
        self.run_role("ntpd", extra_fd=True)

    def test_setpriv_permissions_are_rejected_not_repaired(self):
        self.run_role('ntpd', setpriv_mode=0o644)


if __name__ == "__main__":
    unittest.main()
