"""Privileged, disposable native Linux fixture, never a guest/deployment.

Supply the actual rendered Node INIT, INIT BusyBox, setpriv and two static test
programs (engine_fixture.c and the Nodekit --lib test executable built with
--features fs-verity, including engine_role_probe.rs). Host tools only supply
private media, mounts and observations. No host clock, kmsg or attestation.
"""

import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time


PROBE = '--ignored --exact model::engine_role_probe::lifecycle --nocapture --test-threads=1'
MODEL = (b'{}', b'weights')


def run(*args, **kwargs):
    return subprocess.run(list(map(str, args)), check=True, **kwargs)


def inner(root, cg):
    assert os.getpid() == 1 and os.geteuid() == 0
    run("mount", "--make-rprivate", "/")
    run("mount", "--bind", root, root)
    # Only attach the private regular file created for this run. The loop
    # mount is autocleared when this disposable namespace goes away.
    disk = root / 'run/data-disk'
    run('mount', '-t', 'ext4', '-o', 'loop,nosuid,nodev,noexec', root.parent / 'data.ext4', disk)
    for content in MODEL:
        digest = hashlib.sha256(content).hexdigest()
        blob = disk / 'models/blobs/sha256' / digest[:2] / digest
        blob.parent.mkdir(parents=True, exist_ok=True)
        blob.write_bytes(content)
        blob.chmod(0o444)
        run('fsverity', 'enable', blob)
    run("mount", "-t", "proc", "proc", root / "proc")
    run("mount", "-t", "sysfs", "-o", "ro", "sysfs", root / "sys")
    run("mount", "--bind", cg, root / "sys/fs/cgroup")
    run("mount", "-t", "tmpfs", "-o", "mode=0755", "tmpfs", root / "sys/kernel/config")
    slot = root / "sys/kernel/config/tsm/report/nodekit"
    slot.mkdir(parents=True, mode=0o750)
    os.chown(slot, 0, 10001)
    for name in ("inblob", "outblob", "generation", "provider"):
        attr = slot / name
        attr.write_text({"provider": "tdx_guest\n", "generation": "0\n"}.get(name, ""))
        os.chown(attr, 0, 10001)
        attr.chmod(0o620 if name == "inblob" else 0o440)
    (root / "hostroot").mkdir()
    os.chdir(root)
    run("pivot_root", ".", "hostroot")
    os.chdir("/")
    run("/bin/busybox-init", "umount", "-n", "-l", "/hostroot")
    os.rmdir("/hostroot")
    os.execve(
        "/bin/busybox-init", ["busybox-init", "sh", "/init"], {"PATH": "/bin:/sbin"}
    )


def children(pid):
    return [
        int(n) for n in Path(f"/proc/{pid}/task/{pid}/children").read_text().split()
    ]


def arguments(pid):
    try:
        return Path(f"/proc/{pid}/cmdline").read_bytes().rstrip(b"\0").split(b"\0")
    except (FileNotFoundError, ProcessLookupError):
        return []


def kill_owned(pid, allowed, expected):
    fd = os.pidfd_open(pid)
    try:
        assert pid in allowed() and expected(arguments(pid))
        signal.pidfd_send_signal(fd, signal.SIGKILL)
    finally:
        os.close(fd)


def connect_engine(init):
    path = f'/proc/{init}/root/run/engine/ipc.sock'
    for _ in range(300):
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(10)
        try:
            client.connect(path)
            return client
        except (ConnectionRefusedError, FileNotFoundError):
            client.close()
            time.sleep(0.05)
    raise RuntimeError('engine socket did not become ready')


def wait_ready(init, marker):
    path = Path(f'/proc/{init}/root/run/nodekit/{marker}')
    for _ in range(240):
        if path.exists() and path.read_bytes() == b'ready':
            return
        time.sleep(0.05)
    raise RuntimeError(f'no confirmed generation for {marker}')


def check_group_oom(init, cg):
    # Use only the disposable ancestor for pressure, never VM-wide exhaustion.
    # The engine child keeps its actual production memory.max throughout.
    engine = cg / 'nodekit/engine'
    events = engine / 'memory.events'
    def group_kills():
        return int(dict(line.split() for line in events.read_text().splitlines())['oom_group_kill'])

    before = group_kills()
    with connect_engine(init) as client:
        (cg / 'memory.max').write_text(str(32 << 20))
        try:
            if (cg / 'memory.swap.max').exists():
                (cg / 'memory.swap.max').write_text('0')
            assert (engine / 'memory.max').read_text().strip() == 'max'
            client.sendall(b'!')  # Test engine forks one worker that faults at most 64 MiB.
            try:
                assert not client.recv(1)
            except ConnectionResetError:
                pass
            assert group_kills() > before
        finally:
            (cg / 'memory.max').write_text('max')
    wait_ready(init, 'oom-ready')
    with connect_engine(init) as client:
        client.sendall(b'POST /v1/chat/completions HTTP/1.1\r\nContent-Length: 7\r\n\r\nfixture')
        with client.makefile('rb') as response:
            assert b'"content":"warm"' in response.read()
    print('bounded ancestor OOM: group kill and warm engine restart', flush=True)


def check_handoff(process, cg, scenario):
    # Nodekit is the sole application child, not a sibling of a shell manager.
    (init,) = children(process.pid)

    def roles():
        return children(init)

    def is_node(args):
        return args == [b"/usr/bin/nodekit", *PROBE.encode().split()]

    (node,) = [p for p in roles() if is_node(arguments(p))]
    assert all(b'--engine-supervisor' not in arguments(p) for p in roles())
    assert (cg / 'nodekit/manager/cgroup.procs').read_text().split() == [str(node)]
    def adjustment(pid):
        return int(Path(f'/proc/{pid}/oom_score_adj').read_text())

    baseline = adjustment(process.pid)
    assert baseline < 1000
    assert all(adjustment(pid) == baseline for pid in [init, *roles()])
    if scenario == "drain":
        group = cg / "nodekit/engine/cgroup.procs"

        def members():
            return [int(p) for p in group.read_text().split()]

        def is_main(args):
            return args == [b"/usr/bin/engine", b"fixture"]

        def is_waiter(args):
            return b"unshare" in args and args[-3:] == [b"--engine-generation", b"engine", b"fixture"]

        for _ in range(200):
            procs = members()
            mains = [p for p in procs if is_main(arguments(p))]
            waiters = [p for p in procs if is_waiter(arguments(p))]
            if len(mains) == len(waiters) == 1:
                break
            time.sleep(0.05)
        else:
            raise RuntimeError("next engine generation not observed")
        kill_owned(waiters[0], members, is_waiter)
        for _ in range(220):
            procs = members()
            if mains[0] not in procs and any(is_main(arguments(p)) for p in procs):
                break
            time.sleep(0.05)
        else:
            raise RuntimeError("engine waiter death did not fence/restart")
        wait_ready(init, 'waiter-ready')
        check_group_oom(init, cg)
        assert node in roles()
    kill_owned(node, roles, is_node)
    process.wait(timeout=8)


def check(script, busybox, setpriv, engine, client, scenario):
    with tempfile.TemporaryDirectory(dir="/var/tmp", prefix="nk-engine-role-") as td:
        work = Path(td)
        root = work / "root"
        root.mkdir(mode=0o755)
        for d in [
            "bin",
            "usr/bin",
            "usr/sbin",
            "proc",
            "sys",
            "dev",
            "opt/nodekit",
            "etc/nodekit",
            "etc/ssl/certs",
            "run/nodekit",
            "run/data-disk",
            "run/ntpd",
        ]:
            (root / d).mkdir(mode=0o755, parents=True, exist_ok=True)
        for name, src in [
            ("bin/busybox-init", busybox),
            ("usr/bin/setpriv", setpriv),
            ("usr/bin/nodekit", client),
            ("usr/sbin/ntpd", client),
        ]:
            shutil.copyfile(src, root / name)
            (root / name).chmod(0o755)
        # Replace only the external boot setup and select the ignored test
        # instead of the service entrypoints. Leave data projection intact.
        text = script.read_text()
        assert text.count("\n    prepare_boot\n") == 1
        # BusyBox normally calls global sync(2) before the PID-namespace
        # poweroff. Never flush unrelated builder filesystems in this fixture.
        assert text.count('"$BOOT" poweroff -f') == 1
        text = text.replace('"$BOOT" poweroff -f', '"$BOOT" poweroff -nf')
        for original, program in [('set -- "$program" ;;', '"$program"'), ('set -- /usr/sbin/ntpd -n -p "$ntp"', '/usr/sbin/ntpd')]:
            assert text.count(original) == 1
            text = text.replace(original, f'set -- {program} {PROBE}' + (' ;;' if original.endswith(';;') else ''))
        (root / "init").write_text(
            text.replace(
                "\n    prepare_boot\n",
                "\n    start_logging\n    prepare_target\n",
            ).replace("1:b", "1:5")
        )
        (root / "init").chmod(0o755)
        # This network-isolated fixture uses the disposable guest's public
        # bundle. Release assembly independently compares the pinned Nix bytes.
        bundle = 'etc/ssl/certs/ca-certificates.crt'
        shutil.copyfile(Path('/') / bundle, root / bundle)
        for name in ("passwd", "hosts", "resolv.conf", "ntp.conf"):
            (root / "etc" / name).write_text(
                "162.159.200.1\n" if name == "ntp.conf" else ""
            )
        for name, uid in [("nodekit", 10001), ("ntpd", 10002)]:
            d = root / "run" / name
            d.chmod(0o700)
            os.chown(d, uid, uid)
        (root / "dev/console").touch()
        for name, typ, maj, minor in [
            ("loop-control", stat.S_IFCHR, 10, 237),
            ("kmsg", stat.S_IFCHR, 1, 5),
            # Harmless aliases in the private fixture root, never real GPUs.
            ("nvidiactl", stat.S_IFCHR, 1, 3),
            ("nvidia7", stat.S_IFCHR, 1, 3),
            ("nvidia-uvm", stat.S_IFCHR, 1, 3),
            ("null", stat.S_IFCHR, 1, 3),
            ("zero", stat.S_IFCHR, 1, 5),
            ("random", stat.S_IFCHR, 1, 8),
            ("urandom", stat.S_IFCHR, 1, 9),
        ] + [(f"loop{i}", stat.S_IFBLK, 7, i) for i in range(64)]:
            dest = root / "dev" / name
            os.mknod(dest, typ | 0o600, os.makedev(maj, minor))
            dest.chmod(
                0o666 if name in ("null", "zero", "random", "urandom") else 0o600
            )
        disk = work / 'data.ext4'
        with disk.open('xb') as output:
            output.truncate(64 << 20)
        run('mke2fs', '-q', '-F', '-t', 'ext4', '-O', 'verity', '-b', '4096', disk)
        tree = work / 'engine'
        for d in ['usr/bin', 'nix', 'bin']:
            (tree / d).mkdir(parents=True)
        shutil.copyfile(engine, tree / 'usr/bin/engine')
        (tree / 'usr/bin/engine').chmod(0o555)
        image = root / 'opt/nodekit/engine.squashfs'
        run('mksquashfs', tree, image, '-comp', 'zstd', '-processors', '1',
            '-noappend', '-no-progress', stdout=subprocess.DEVNULL)
        image.chmod(0o444)
        if scenario == "missing-engine":
            image.unlink()
        if scenario == "empty-engine":
            image.write_bytes(b'')
        if scenario == "writable-engine":
            image.chmod(0o644)
        if scenario == "symlink-engine":
            image.rename(image.with_suffix(".other"))
            image.symlink_to("engine.other")
        cg = Path("/sys/fs/cgroup") / work.name
        cg.mkdir()
        try:
            process = subprocess.Popen(
                [
                    "unshare",
                    "--mount",
                    "--pid",
                    "--net",
                    "--fork",
                    "--kill-child",
                    sys.executable,
                    str(Path(__file__).resolve()),
                    "inner",
                    root,
                    cg,
                ]
            )
            try:
                if scenario in ("receipt", "drain"):
                    for _ in range(1200):
                        if (root / "run/nodekit/passed").exists():
                            break
                        if process.poll() is not None:
                            raise RuntimeError("early role exit")
                        time.sleep(0.05)
                    assert (root / "run/nodekit/passed").read_bytes() == b"cold warm"
                    assert (cg / "nodekit/engine/memory.max").read_text().strip() == 'max'
                    assert (cg / "nodekit/engine/memory.oom.group").read_text().strip() == '1'
                    assert (cg / "nodekit/engine/pids.max").read_text().strip() == '512'
                    check_handoff(process, cg, scenario)
                else:
                    # Preparation rejects the inputs before launching any role.
                    process.wait(timeout=15)
                    assert not (root / "run/nodekit/passed").exists()
                    assert not (cg / "nodekit").exists()
            finally:
                if process.poll() is None:
                    process.send_signal(signal.SIGKILL)
                    process.wait(timeout=10)
                console = (root / "dev/console").read_bytes()
                assert b"fixture-private-" not in console and b"X" * 32 not in console
                print("serial", console.decode(errors="replace")[-800:], flush=True)
                if scenario in ("receipt", "drain"):
                    assert b"prepared role=nodekit" in console
        finally:
            # On assertion failure the namespace waiter may die before the
            # manager. Fence the entire fixture-only subtree before removing it.
            (cg / 'cgroup.kill').write_text('1')
            for _ in range(100):
                if 'populated 0' in (cg / 'cgroup.events').read_text():
                    break
                time.sleep(0.05)
            gen = cg / "nodekit/engine"
            if gen.exists():
                gen.rmdir()
            for child in ['nodekit/manager', 'nodekit']:
                if (cg / child).exists():
                    (cg / child).rmdir()
            cg.rmdir()
        print("passed", scenario, flush=True)


if sys.argv[1:2] == ["inner"] and len(sys.argv) == 4:
    inner(*map(Path, sys.argv[2:]))
elif (
    sys.argv[1:2] == ["--disposable"]
    and len(sys.argv) == 7
    and os.geteuid() == 0
    and __debug__
):
    script, *bins = map(Path, sys.argv[2:])
    hashes = json.loads((script.parent / "sources.json").read_bytes())
    assert (
        hashlib.sha256(script.read_bytes()).hexdigest()
        == hashes["scripts"][script.name]
    )
    os.umask(0o022)
    for mode in ("missing-engine", "empty-engine", "symlink-engine", "writable-engine", "receipt", "drain"):
        check(script, *bins, mode)
else:
    raise SystemExit(__doc__)
