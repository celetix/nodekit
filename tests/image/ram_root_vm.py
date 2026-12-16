#!/usr/bin/env python3
"""Boot an already verified GCP disk through OVMF, stopping at the real /init root check."""
import argparse
from pathlib import Path
import selectors
import shutil
import subprocess
import tempfile
import time


MARKER = b'init: kernel-mounted ext4 root on ram0 (1:0)'


def await_root(process, timeout):
    deadline = time.monotonic() + timeout
    tail = b''
    with selectors.DefaultSelector() as events:
        events.register(process.stdout, selectors.EVENT_READ)
        while (remaining := deadline - time.monotonic()) > 0 and events.select(remaining):
            chunk = process.stdout.read1(4096)
            if not chunk:
                break
            tail = (tail + chunk)[-16384:]
            if MARKER in tail.replace(b'\r\n', b'\n').split(b'\n')[:-1]:
                return
    raise RuntimeError('No /init RAM root confirmation before exit or timeout:\n' + tail.decode(errors='replace'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('disk', type=Path)
    parser.add_argument('code', type=Path)
    parser.add_argument('variables', type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / 'disk.raw').symlink_to(args.disk.resolve(strict=True))
        (root / 'code.fd').symlink_to(args.code.resolve(strict=True))
        shutil.copyfile(args.variables, root / 'vars.fd')
        command = [
            'qemu-system-x86_64', '-machine', 'q35,accel=tcg', '-cpu', 'max', '-m', '16G', '-smp', '2',
            '-nodefaults', '-display', 'none', '-serial', 'stdio', '-monitor', 'none', '-nic', 'none', '-no-reboot',
            '-drive', 'if=pflash,unit=0,format=raw,readonly=on,file=code.fd',
            '-drive', 'if=pflash,unit=1,format=raw,file=vars.fd',
            '-drive', 'if=virtio,format=raw,readonly=on,file=disk.raw',
        ]
        with subprocess.Popen(command, cwd=root, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE) as guest:
            try:
                await_root(guest, 900)
            finally:
                guest.kill()
                guest.wait()
    print(MARKER.decode())


if __name__ == '__main__':
    main()
