"""Built inventories and isolated full role-preparation fixtures (DGL only).

NODEKIT_TEST_INIT/DHCP name real BusyBox outputs. The optional role fixture runs
inside a disposable, networkless container with explicitly limited setup caps.
It extracts the real initramfs into /tmp, substitutes static read-only service
probes, and uses a private regular file instead of host /dev/kmsg. It never runs
ntpd, reads host kernel logs, mounts host-root paths, or changes system time.
"""
import fcntl
import gzip
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import tempfile
import unittest

INIT = os.environ.get("NODEKIT_TEST_INIT")
DHCP = os.environ.get("NODEKIT_TEST_DHCP")
IMAGE = os.environ.get("NODEKIT_TEST_INITRAMFS")
PROBE = os.environ.get("NODEKIT_TEST_SERVICE_PROBE")


def extract_image(destination):
    data = gzip.decompress(Path(IMAGE).read_bytes())
    offset = 0
    while True:
        header = data[offset:offset + 110]
        assert header[:6] == b"070701"
        fields = [int(header[6 + 8*i:14 + 8*i], 16) for i in range(13)]
        offset += 110
        name = data[offset:offset + fields[11] - 1].decode().lstrip("/")
        offset = (offset + fields[11] + 3) & ~3
        content = data[offset:offset + fields[6]]
        offset = (offset + fields[6] + 3) & ~3
        if name == "TRAILER!!!":
            break
        assert name and ".." not in Path(name).parts
        path = destination / name
        path.parent.mkdir(parents=True, exist_ok=True)
        mode = fields[1]
        if stat.S_ISDIR(mode):
            path.mkdir(exist_ok=True)
            path.chmod(mode & 0o7777)
        elif stat.S_ISREG(mode):
            path.write_bytes(content)
            path.chmod(mode & 0o7777)
        elif stat.S_ISLNK(mode):
            # The pinned kernel gen_init_cpio terminates link bodies with NUL.
            assert content.endswith(b"\0") and b"\0" not in content[:-1]
            path.symlink_to(content[:-1].decode())
        # Device nodes are not reproduced. Only private null/kmsg fixtures below.


@unittest.skipUnless(INIT and DHCP, "requires built INIT and DHCP BusyBox")
class BuiltInventories(unittest.TestCase):
    def test_exact_inventories_and_no_supervisor_in_dhcp(self):
        for binary, applets in [
            (INIT, "chmod chown env ip kill mkdir mkfifo mount pivot_root poweroff rmdir sh sleep stat tee umount unshare"),
            (DHCP, "cat chmod echo mkdir rm sh"),
        ]:
            result = subprocess.run([binary, "--list"], capture_output=True, text=True, check=True)
            self.assertEqual(result.stdout.splitlines(), applets.split())
        for applet in "env kill poweroff sleep stat tee mount umount ip unshare pivot_root mkfifo chown rmdir".split():
            result = subprocess.run([DHCP, applet, "--help"], capture_output=True, timeout=3)
            self.assertNotEqual(result.returncode, 0, applet)


@unittest.skipUnless(IMAGE and PROBE and os.environ.get("NODEKIT_TEST_ROLE_ROOT") == "1", "opt-in disposable role-root container")
class RoleRoots(unittest.TestCase):
    def run_role(self, role, extra_fd=False):
        self.assertEqual(os.getuid(), 0)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "root"
            root.mkdir(mode=0o755)
            extract_image(root)
            # Keep all preparation/UID/capability/securebits/FD logic unchanged.
            # Only the unavailable guest kernel device is replaced by private data.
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
                for src, dst in [(str(root), str(root)), ("/proc", str(root / "proc")), ("/dev/null", str(root / "dev/null"))]:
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


if __name__ == "__main__":
    unittest.main()
