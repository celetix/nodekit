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
from init_fixture import node

ROOT = Path(__file__).resolve().parents[2]
FUNCTIONS = node("dhcp").split("# No arguments: supervisor only.", 1)[0]
INIT = os.environ.get("NODEKIT_TEST_INIT")
# The production fdinfo reader uses ash's read -u; dash is not a substitute.
SHELL = [INIT, "sh"] if INIT else ["/bin/bash"]


class LoggingTests(unittest.TestCase):
    def launcher(self, root):
        path = root / "busybox"
        events = shlex.quote(str(root / "events"))
        path.write_text(f'''#!/bin/sh
case "$1:$2:$3" in
  mount:*) exit 0 ;;
  kill:-KILL:-1) printf 'kill-all\\n' >> {events}; exit 0 ;;
  kill:-KILL:*) printf 'kill %s\\n' "$3" >> {events} ;;
  poweroff:*) printf 'poweroff\\n' >> {events}; exit 0 ;;
esac
''' + (f'exec {shlex.quote(INIT)} "$@"\n' if INIT else 'exec "$@"\n'))
        path.chmod(0o755)
        return path

    def functions(self, launcher):
        return FUNCTIONS.replace("/bin/busybox-init", str(launcher)).replace("/bin/busybox", str(launcher))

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

    def logging_source(self, root, launcher):
        return self.functions(launcher).replace("/run/log", str(root / "log")).replace("/dev/console", str(root / "console"))

    def wait_for(self, predicate, process):
        # Fixture deadline only; the production startup/shutdown has no timer.
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if predicate():
                return
            self.assertIsNone(process.poll(), "fixture exited before readiness")
            time.sleep(0.01)
        self.fail("fixture readiness deadline")

    def process_state(self, pid):
        try:
            status = Path(f'/proc/{pid}/status').read_text()
        except FileNotFoundError:
            return None
        return next(line.split()[1] for line in status.splitlines() if line.startswith('State:'))

    def cleanup_group(self, process):
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.communicate(timeout=3)

    def test_real_startup_captures_init_and_service_output_and_releases_anchor(self):
        for delayed in (False, True):
            with self.subTest(delayed=delayed), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                launcher = self.launcher(root)
                source = self.logging_source(root, launcher)
                ready, redirected, gate = (root / name for name in ("ready", "redirected", "gate"))
                os.mkfifo(gate, 0o600)
                gate_fd = os.open(gate, os.O_RDWR | os.O_NONBLOCK)
                q = shlex.quote
                if delayed:
                    # Stall the child BEFORE opening its FIFO input. The real
                    # parent handshake must not confuse its RDWR anchor with tee.
                    start = source.index('    "$BOOT" env -i', source.index('start_logging() {'))
                    end = source.index('    log_pid=$!', start)
                    launch = source[start:end].rstrip()
                    self.assertTrue(launch.endswith('&'))
                    source = source[:start] + f'( IFS= read -r release <{q(str(gate))};\n' + launch[:-1].replace('"$BOOT" env -i', 'exec "$BOOT" env -i', 1) + ' ) &\n' + source[end:]
                    redirect = f'exec >{root}/log/system.pipe 2>&1'
                    source = source.replace(redirect, redirect + f'\n    : >{q(str(redirected))}')
                source += f'''
printf 'early console only\\n'
start_logging
printf 'init stdout\\n'
printf 'init stderr\\n' >&2
( printf 'service stdout\\n'; printf 'service stderr\\n' >&2 ) &
writer_pid=$!
wait "$writer_pid"
printf '%s\\n' "$log_pid" >{q(str(ready))}
IFS= read -r release
exec >/dev/null 2>&1
wait "$log_pid"
'''
                process = subprocess.Popen(SHELL + ["-c", source], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
                try:
                    if delayed:
                        self.wait_for(redirected.exists, process)
                        self.assertFalse(ready.exists())
                        self.assertTrue(Path(f'/proc/{process.pid}/fd/4').exists())
                        os.write(gate_fd, b'release\n')
                    self.wait_for(lambda: ready.exists() and ready.read_text().strip(), process)
                    tee_pid = int(ready.read_text())
                    self.assertFalse(Path(f'/proc/{process.pid}/fd/4').exists())
                    self.assertFalse(Path(f'/proc/{tee_pid}/fd/4').exists())
                    fifo = root / 'log/system.pipe'
                    for pid, fds in [(process.pid, (1, 2)), (tee_pid, (0,))]:
                        for fd in fds:
                            self.assertTrue(os.path.samefile(f'/proc/{pid}/fd/{fd}', fifo))
                    data = b'init stdout\ninit stderr\nservice stdout\nservice stderr\n'
                    self.wait_for(lambda: (root / 'console').read_bytes() == data, process)
                    self.assertEqual((root / 'log/system.log').read_bytes(), data)
                    stdout, stderr = process.communicate(b'finish\n', timeout=3)
                    self.assertEqual(process.returncode, 0, stderr)
                    self.assertEqual(stdout, b'early console only\n')
                    self.assertEqual(stderr, b'')
                finally:
                    os.close(gate_fd)
                    self.cleanup_group(process)

    def test_startup_fails_if_consumer_dies_before_opening_input(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = self.logging_source(root, self.launcher(root))
            start = source.index('    "$BOOT" env -i', source.index('start_logging() {'))
            end = source.index('    log_pid=$!', start)
            source = source[:start] + '    /bin/false 4>&- &\n' + source[end:]
            # Keep the real stop() PID-1 gate: failure must not kill host processes.
            result = subprocess.run(SHELL + ['-c', source + '\nstart_logging\n'], capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 125)
            self.assertFalse((root / 'events').exists())

    # Bash emits an asynchronous "Killed" diagnostic before entering stop;
    # against a dead FIFO that kills bash with SIGPIPE. That is not ash's
    # behavior, so shutdown ordering must use the actual pinned INIT shell.
    @unittest.skipUnless(INIT, "shutdown behavior requires the pinned BusyBox INIT")
    def test_shutdown_is_silent_nonwaiting_and_signals_consumer_last(self):
        for state in ('running', 'stopped-full', 'exited'):
            with self.subTest(state=state), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                inventory, ready = root / 'inventory', root / 'ready'
                inventory.mkdir()
                launcher = self.launcher(root)
                source = self.logging_source(root, launcher)
                guard = 'if [ "$$" -ne 1 ]; then exit 125; fi'
                self.assertEqual(source.count(guard), 1)
                source = source.replace(guard, 'if false; then exit 125; fi')
                source = source.replace('/proc/[0-9]*', shlex.quote(str(inventory)) + '/[0-9]*')
                self.assertNotIn('/proc/[0-9]*', source)
                q = shlex.quote
                source += f'''
start_logging
"$BOOT" sleep 20 &
writer_pid=$!
/bin/mkdir {q(str(inventory))}/1 {q(str(inventory))}/"$log_pid" {q(str(inventory))}/"$writer_pid"
printf '%s %s\\n' "$log_pid" "$writer_pid" >{q(str(ready))}
IFS= read -r release
stop fixture
'''
                process = subprocess.Popen(SHELL + ['-c', source], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
                extra_writer = None
                try:
                    self.wait_for(lambda: ready.exists() and len(ready.read_text().split()) == 2, process)
                    tee_pid, writer_pid = map(int, ready.read_text().split())
                    if state == 'stopped-full':
                        os.kill(tee_pid, signal.SIGSTOP)
                        self.wait_for(lambda: self.process_state(tee_pid) == 'T', process)
                        extra_writer = os.open(root / 'log/system.pipe', os.O_WRONLY | os.O_NONBLOCK)
                        while True:
                            try:
                                os.write(extra_writer, b'queued tail\n' * 1024)
                            except BlockingIOError:
                                break
                    elif state == 'exited':
                        os.kill(tee_pid, signal.SIGKILL)
                        self.wait_for(lambda: self.process_state(tee_pid) in (None, 'Z'), process)
                    stdout, stderr = process.communicate(b'stop\n', timeout=3)
                    self.assertEqual(process.returncode, 0, stderr)
                    self.assertEqual(stdout, b'')
                    self.assertEqual(stderr, b'')
                    self.assertEqual((root / 'events').read_text().splitlines(), [f'kill {writer_pid}', f'kill {tee_pid}', 'poweroff'])
                    # No assumption that queued tail bytes made it to either sink.
                finally:
                    if extra_writer is not None:
                        os.close(extra_writer)
                    self.cleanup_group(process)

    def test_early_shutdown_has_no_logger_or_output_and_keeps_host_safety_gate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = self.functions(self.launcher(root))
            result = subprocess.run(SHELL + ['-c', source + '\nstop fixture\n'], capture_output=True, timeout=3)
            self.assertEqual(result.returncode, 125)
            self.assertFalse((root / 'events').exists())
            source = source.replace('if [ "$$" -ne 1 ]; then exit 125; fi', 'if false; then exit 125; fi')
            result = subprocess.run(SHELL + ['-c', source + '\nstop fixture\n'], capture_output=True, timeout=3)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stdout + result.stderr, b'')
            self.assertEqual((root / 'events').read_text().splitlines(), ['kill-all', 'poweroff'])


if __name__ == "__main__":
    unittest.main()
