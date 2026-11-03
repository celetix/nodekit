"""Unprivileged FIFO/tee/FD/shutdown fixtures. No real mounts or poweroff.

NODEKIT_TEST_INIT selects the built BusyBox INIT shell/applets on DGL.
The real shutdown body is tested only with a private process inventory, a
substituted PID-1 gate, and a launcher that intercepts kill-all and poweroff.
"""
import os
from pathlib import Path
import shlex
import signal
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
FUNCTIONS = (ROOT / "image/init/init.sh").read_text().split("# No arguments: supervisor only.", 1)[0]
INIT = os.environ.get("NODEKIT_TEST_INIT")
# The production fdinfo reader uses ash's read -u; dash is not a substitute.
SHELL = [INIT, "sh"] if INIT else ["/bin/bash"]


class LoggingTests(unittest.TestCase):
    def launcher(self, root):
        path = root / "busybox"
        path.write_text('''#!/bin/sh
case "$1:$2:$3" in
  kill:-KILL:-1) exit 0 ;;
  poweroff:*) printf 'FIXTURE_POWEROFF\\n'; exit 0 ;;
esac
''' + (f'exec {shlex.quote(INIT)} "$@"\n' if INIT else 'exec "$@"\n'))
        path.chmod(0o755)
        return path

    def functions(self, launcher):
        return FUNCTIONS.replace("/bin/busybox-init", str(launcher)).replace("/bin/busybox", str(launcher)).replace("@NETWORK_SETUP_CALL@", "configure_dhcp")

    def test_streams_to_both_outputs_before_eof_and_preserves_partial_lines(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fifo, log, console = (root / name for name in ("pipe", "log", "console"))
            os.mkfifo(fifo, 0o600)
            anchor = os.open(fifo, os.O_RDWR | os.O_NONBLOCK)
            log.write_bytes(b"retained\n")
            command = [INIT, "tee"] if INIT else ["tee"]
            try:
                with fifo.open("rb", buffering=0) as reader, console.open("wb", buffering=0) as output:
                    consumer = subprocess.Popen(command + ["-a", str(log)], stdin=reader, stdout=output, stderr=subprocess.PIPE)
                try:
                    data = b"dhcp error\nntpd error\nnodekit partial"
                    with fifo.open("wb", buffering=0) as writer:
                        writer.write(data)
                    deadline = time.monotonic() + 3
                    while time.monotonic() < deadline and console.read_bytes() != data:
                        time.sleep(0.01)
                    self.assertEqual(console.read_bytes(), data)
                    self.assertEqual(log.read_bytes(), b"retained\n" + data)
                    self.assertIsNone(consumer.poll(), "bootstrap anchor should keep tee alive")
                    os.close(anchor)
                    anchor = None
                    _, errors = consumer.communicate(timeout=3)
                    self.assertEqual(consumer.returncode, 0, errors)
                finally:
                    if consumer.poll() is None:
                        consumer.kill()
                    consumer.communicate(timeout=3)
            finally:
                if anchor is not None:
                    os.close(anchor)

    def test_tee_reports_full_file_at_eof_and_broken_console(self):
        command = [INIT, "tee"] if INIT else ["tee"]
        result = subprocess.run(command + ["/dev/full"], input=b"error line\n", capture_output=True, timeout=3)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"error line\n")
        reader, writer = os.pipe()
        os.close(reader)
        try:
            result = subprocess.run(command, input=b"error line\n", stdout=writer, stderr=subprocess.PIPE, timeout=3)
            self.assertNotEqual(result.returncode, 0)
        finally:
            os.close(writer)

    def test_service_fd_contract_accepts_only_same_writeonly_fifo(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fifo = root / "pipe"
            os.mkfifo(fifo, 0o600)
            anchor = os.open(fifo, os.O_RDWR | os.O_NONBLOCK)
            launcher = self.launcher(root)
            source = self.functions(launcher).replace("/run/log/system.pipe", str(fifo)) + '''
fail() { printf '%s\\n' "$1" >&2; exit 125; }
role=ntpd
exec 0</dev/null 3<&-
close_spare_fds
prepare_descriptors
'''
            try:
                for kind, expected in [("fifo", 0), ("append", 125), ("nonblock", 125), ("readwrite", 125), ("file", 125), ("null", 125)]:
                    path = fifo if kind in ("fifo", "append", "nonblock", "readwrite") else root / kind
                    if kind == "null":
                        path = Path("/dev/null")
                    flags = os.O_RDWR if kind == "readwrite" else os.O_WRONLY
                    if kind == "append":
                        flags |= os.O_APPEND
                    if kind == "nonblock":
                        flags |= os.O_NONBLOCK
                    if kind == "file":
                        flags |= os.O_CREAT
                    fd = os.open(path, flags, 0o600)
                    try:
                        result = subprocess.run(SHELL + ["-c", source], stdin=subprocess.DEVNULL, stdout=fd, stderr=subprocess.STDOUT, timeout=3)
                        self.assertEqual(result.returncode, expected, kind)
                    finally:
                        os.close(fd)
            finally:
                os.close(anchor)

    def test_real_shutdown_body_drains_or_times_out_without_host_shutdown(self):
        for blocked in (False, True):
            with self.subTest(blocked=blocked), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                fifo, log, console, inventory = (root / name for name in ("pipe", "log", "console", "inventory"))
                os.mkfifo(fifo, 0o600)
                inventory.mkdir()
                launcher = self.launcher(root)
                source = self.functions(launcher)
                guard = 'if [ "$$" -ne 1 ]; then exit 125; fi'
                self.assertEqual(source.count(guard), 1)
                source = source.replace(guard, "if false; then exit 125; fi")
                source = source.replace("/proc/[0-9]*", shlex.quote(str(inventory)) + "/[0-9]*")
                self.assertNotIn("/proc/[0-9]*", source)
                q = shlex.quote
                source += f'''
exec 4<>{q(str(fifo))}
{q(str(launcher))} tee -a {q(str(log))} <{q(str(fifo))} >{q(str(console))} 4>&- &
log_pid=$!
{q(str(launcher))} sleep 20 >{q(str(fifo))} 2>&1 4>&- &
writer_pid=$!
/bin/mkdir {q(str(inventory))}/1 {q(str(inventory))}/"$log_pid" {q(str(inventory))}/"$writer_pid"
'''
                if blocked:
                    source += f'{q(str(launcher))} kill -STOP "$log_pid"\n'
                source += f"printf 'shutdown tail without newline' >{q(str(fifo))}\nstop fixture\n"
                process = subprocess.Popen(SHELL + ["-c", source], stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
                started = time.monotonic()
                try:
                    stdout, stderr = process.communicate(timeout=5)
                    self.assertEqual(process.returncode, 0, stderr)
                    self.assertIn(b"FIXTURE_POWEROFF", stdout)
                    self.assertLess(time.monotonic() - started, 4)
                    if blocked:
                        self.assertIn(b"log drain incomplete", stderr)
                    else:
                        self.assertEqual(console.read_bytes(), b"shutdown tail without newline")
                        self.assertEqual(log.read_bytes(), console.read_bytes())
                finally:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait(timeout=3)


if __name__ == "__main__":
    unittest.main()
