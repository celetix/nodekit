#!/usr/bin/env python3
"""Opt-in native mount fixture, not configfs, full role preparation or a guest boot.

Run as root on a disposable builder:
  python3 tests/image/test_attestation_mount.py /path/to/pinned/busybox-init
Each case enters a private mount namespace before covering /sys/kernel/config.
Only the helper executable path is substituted in extracted production functions.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def function(source, name):
    start = source.index(name + "() {\n")
    return source[start:source.index("\n}\n", start) + 3]


def child(busybox, case):
    assert not os.path.samefile('/proc/self/ns/mnt', '/proc/1/ns/mnt'), 'private mount namespace required'
    subprocess.run(["mount", "--make-rprivate", "/"], check=True)
    subprocess.run(["mount", "-t", "tmpfs", "-o", "nosuid,nodev,noexec", "tmpfs", "/sys/kernel/config"], check=True)
    slot = Path("/sys/kernel/config/tsm/report/nodekit")
    slot.mkdir(parents=True)
    os.chown(slot, 0, 10001)
    slot.chmod(0o750)
    for name, data in [("inblob", b""), ("outblob", b"fixture only"), ("provider", b"tdx_guest\n"), ("generation", b"0\n")]:
        path = slot / name
        path.write_bytes(data)
        os.chown(path, 0, 10001)
        path.chmod(0o620 if name == "inblob" else 0o440)
    (slot / "not-exposed").write_bytes(b"outside projection")
    if case == "symlink":
        (slot / "provider").unlink()
        (slot / "provider").symlink_to(slot / "generation")
    elif case == "mode":
        (slot / "inblob").chmod(0o660)
    elif case == "owner":
        os.chown(slot / "inblob", 10001, 10001)
    elif case == "missing":
        (slot / "generation").unlink()
    elif case == "slot-mode":
        slot.chmod(0o755)
    elif case == "slot-link":
        slot.rename(slot.with_name("actual"))
        slot.symlink_to(slot.with_name("actual"))

    source = (ROOT / "image/init/init.sh").read_text()
    helpers = "\n".join(function(source, name) for name in ["clean", "must", "mount_view", "bind_attestation"])
    helpers = helpers.replace("/bin/busybox-init", str(busybox))
    gate = next(line for line in source.splitlines() if 'if [ "$role" = nodekit ]; then bind_attestation; fi' in line)
    with tempfile.TemporaryDirectory(prefix="nodekit-projection-") as temporary:
        parent = Path(temporary)
        parent.chmod(0o755)
        sandbox = parent / "root"
        sandbox.mkdir()
        subprocess.run(["mount", "-t", "tmpfs", "-o", "mode=0755,nosuid,nodev", "tmpfs", str(sandbox)], check=True)
        script = f'''set -efu
BOOT={busybox}
preparation_fds=0
sandbox={sandbox}
role={"ntpd" if case == "ntpd" else "nodekit"}
fail() {{ printf '%s\\n' "$1" >&2; exit 125; }}
{helpers}
{gate}
'''
        result = subprocess.run([str(busybox), "sh"], input=script, text=True, capture_output=True, timeout=10)
        expected = {
            "symlink": "invalid-report-attribute", "mode": "unsafe-report-attribute",
            "owner": "unsafe-report-attribute", "missing": "invalid-report-attribute",
            "slot-mode": "unsafe-report-slot", "slot-link": "invalid-report-slot",
        }
        if case in expected:
            assert result.returncode == 125, (case, result)
            assert result.stderr.strip() == expected[case], (case, result)
        else:
            assert result.returncode == 0, result
            subprocess.run(["mount", "-o", "remount,ro,nosuid,nodev", "none", str(sandbox)], check=True)
            if case == "ntpd":
                assert not (sandbox / "attestation").exists()
            else:
                for attribute in ["inblob", "outblob", "provider", "generation"]:
                    original = (slot / attribute).stat()
                    projected = (sandbox / "attestation" / attribute).stat()
                    assert (original.st_dev, original.st_ino) == (projected.st_dev, projected.st_ino)
                check = r'''
import os, pathlib, sys
root = pathlib.Path(sys.argv[1])
slot = root / 'attestation'
assert os.getuid() == 10001 and os.getgid() == 10001 and not os.getgroups()
assert sorted(p.name for p in slot.iterdir()) == ['generation', 'inblob', 'outblob', 'provider']
mounts = {row.split()[4]: row.split()[5].split(',') for row in pathlib.Path('/proc/self/mountinfo').read_text().splitlines()}
assert 'ro' in mounts[str(root)]
for name in ['inblob', 'outblob', 'provider', 'generation']:
    path = slot / name
    expected = ['rw' if name == 'inblob' else 'ro', 'nosuid', 'nodev', 'noexec']
    assert all(flag in mounts[str(path)] for flag in expected), (path, mounts[str(path)])
    stat = path.stat()
    assert (stat.st_uid, stat.st_gid, stat.st_mode & 0o7777) == (0, 10001, 0o620 if name == 'inblob' else 0o440)
assert (slot / 'provider').read_bytes() == b'tdx_guest\n'
assert (slot / 'generation').read_bytes() == b'0\n'
fd = os.open(slot / 'inblob', os.O_WRONLY)
assert os.write(fd, b'x' * 64) == 64
os.close(fd)
for path, flags in [(slot / 'inblob', os.O_RDONLY), (slot / 'provider', os.O_WRONLY), (slot / 'generation', os.O_WRONLY), (slot / 'outblob', os.O_WRONLY), (slot / 'new', os.O_WRONLY | os.O_CREAT)]:
    try:
        fd = os.open(path, flags, 0o600)
    except PermissionError:
        pass
    except OSError as error:
        assert error.errno == 30, error
    else:
        os.close(fd)
        raise AssertionError(('unexpected access', path, flags))
'''
                subprocess.run([
                    "setpriv", "--reuid=10001", "--regid=10001", "--clear-groups",
                    "--bounding-set=-all,+net_bind_service", "--inh-caps=-all,+net_bind_service",
                    "--ambient-caps=-all,+net_bind_service", "--no-new-privs",
                    sys.executable, "-c", check, str(sandbox),
                ], check=True, timeout=10)
                assert (slot / "inblob").read_bytes() == b"x" * 64
        # Detach fixture mounts before TemporaryDirectory cleanup; no global mounts touched.
        subprocess.run(["umount", "-R", str(sandbox)], check=True)
    print(json.dumps({"case": case, "passed": True, "hardware": False}))


if __name__ == "__main__":
    assert os.geteuid() == 0, "opt-in root fixture, disposable builder only"
    busybox = Path(sys.argv[1]).resolve(strict=True)
    if len(sys.argv) == 4 and sys.argv[2] == "--child":
        child(busybox, sys.argv[3])
    else:
        for case in ["nodekit", "ntpd", "symlink", "mode", "owner", "missing", "slot-mode", "slot-link"]:
            subprocess.run(["unshare", "--mount", sys.executable, __file__, str(busybox), "--child", case], check=True, timeout=20)
