#!/usr/bin/env python3
"""Capture on two freshly provisioned native builders; compare retrieved receipts offline."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile


ROLES = ('ca', 'node')
NATIVE = ('bzImage', 'kernel.config', 'cmdline.txt', 'initrd.gz')
DISK = ('disk.raw', 'layout.txt')
ARCHIVE = 'disk.raw.tar.gz'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def inventory(directory, names):
    require(sorted(p.name for p in directory.iterdir()) == sorted(names), f'wrong inventory: {directory}')
    return {name: digest(directory / name) for name in names}


def measure(image, role, jobs):
    with tempfile.TemporaryDirectory(dir=jobs) as temporary:
        manifest = Path(temporary) / 'manifest.toml'
        manifest.write_bytes(Path('manifest.toml').read_bytes())
        manifest.chmod(0o600)
        output = subprocess.check_output([image, 'measure', role, manifest, '--provider', 'gcp',
                                          '--format', 'intel-tdx-v4', '--revision', os.environ.get('NODEKIT_REVISION', '00000000')])
        require(len(output) <= 16384, 'oversized measurement')
        receipt = json.loads(output)
        require(receipt['inputs']['target'] == role and receipt['inputs']['provider'] == 'gcp'
                and receipt['inputs']['manifest_sha256'] == digest(manifest), 'wrong measurement identity')
        return receipt


def native_input(disk, role, key):
    # Query build dependencies, not runtime references. Require the original
    # local derivation and output; never rebuild missing evidence during capture.
    def query(option, path):
        return subprocess.check_output(['nix-store', '--store', 'local', '--query', option, path],
                                       text=True).splitlines()

    deriver, = query('--deriver', disk)
    name = f'-nodekit-native-{role}-{key}'
    native_drv, = [p for p in query('--references', deriver) if p.endswith(name + '.drv')]
    output, = query('--outputs', native_drv)
    native = Path(output)
    require(native.is_dir() and native.name.endswith(name), 'missing or wrong native producer')
    for path in (native, disk):
        require(not query('--references', path), f'unexpected runtime reference: {path}')
    return native


def role_record(image, role, jobs):
    # Two isolated job directories contend for the same cold key and out-links.
    with ThreadPoolExecutor(2) as pool:
        first, second = pool.map(lambda _: measure(image, role, jobs), range(2))
    require(first == second, 'same-key concurrent measurements differ')
    key = first['key']
    roots = jobs.parent / 'cache/roots'
    archive = roots / ('archive-' + key)
    disk = roots / key
    boot = roots / ('native-' + key)
    require(not os.path.lexists(archive) and not os.path.lexists(disk), 'measurement packaged a disk')
    require(os.readlink(boot) == first['artifact'], 'wrong measurement out-link')
    hashes = inventory(boot, NATIVE)
    payload = hashlib.sha256(b'nodekit:gcp-payload:v3\0')
    for name in sorted(hashes):
        payload.update(name.encode() + b'\0' + (boot / name).stat().st_size.to_bytes(8, 'big') + hashes[name].encode())
    require(first['payload_sha256'] == payload.hexdigest(), 'wrong boot inventory digest')
    subprocess.run([image, 'build', role, '--provider', 'gcp'], check=True)
    require(os.readlink(boot) == first['artifact'], 'deployment replaced measurement')
    require(measure(image, role, jobs) == first, 'warm measurement differs')
    native = native_input(disk.resolve(strict=True), role, key)
    require(native == boot.resolve(strict=True), 'deployment did not reuse measured boot inputs')
    hashes |= inventory(disk, DISK) | inventory(archive, [ARCHIVE])
    with gzip.open(native / 'initrd.gz', 'rb') as raw:
        hashes['rootfs.ext4'] = hashlib.file_digest(raw, 'sha256').hexdigest()
    return {'receipt': first, 'sha256': hashes}


def capture(image, output):
    require((platform.system(), platform.machine()) == ('Linux', 'x86_64') and os.geteuid() != 0,
            'use an unprivileged native x86_64 Linux builder')
    store = Path('/nix/store')
    require(store.is_dir() and not Path('target/image/cache').exists(), 'use a fresh workspace and store')
    for path in store.iterdir():
        if not path.name.endswith(('.drv', '.chroot')) and path.name[33:] != 'nodekit-environment-inventory':
            require(not path.name[33:].startswith(('nodekit-', 'celetix-vllm-engine-')),
                    f'prior Nodekit store output: {path}')
    jobs = Path('target/image/jobs').resolve()
    jobs.mkdir(mode=0o700, parents=True, exist_ok=True)
    result = {'boot': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
              'manifest': digest(Path('manifest.toml')), 'roles': {}}
    with output.open('x') as stream:
        for role in ROLES:
            record = role_record(image.resolve(strict=True), role, jobs)
            require(digest(Path('manifest.toml')) == result['manifest'], 'manifest changed during capture')
            result['roles'][role] = record
            print(json.dumps({role: record}, sort_keys=True), flush=True)
        json.dump(result, stream, sort_keys=True, indent=2)


def compare(left, right):
    require(left['boot'] and right['boot'] and left['boot'] != right['boot'], 'same builder boot')
    require(left['manifest'] == right['manifest'], 'different manifest')
    for record in (left, right):
        require(set(record['roles']) == set(ROLES), 'incomplete role inventory')
        for role, data in record['roles'].items():
            hashes = data['sha256']
            require(set(hashes) == {*NATIVE, *DISK, ARCHIVE, 'rootfs.ext4'}, 'incomplete artifact inventory')
            require(all(len(h) == 64 and len(bytes.fromhex(h)) == 32 for h in hashes.values()), 'invalid digest')
            receipt = data['receipt']
            require(receipt['inputs']['target'] == role and receipt['inputs']['manifest_sha256'] == record['manifest'],
                    'role or manifest mismatch')
            require(set(receipt['measurements']) == {'kind', 'firmware_sha384', 'mrtd', 'rtmr1', 'rtmr2', 'rtmr3'},
                    'missing measurement')
    for role in ROLES:
        a, b = left['roles'][role], right['roles'][role]
        for name, value in a['sha256'].items():
            require(value == b['sha256'][name], f'{role}: different {name}')
        require(a['receipt'] == b['receipt'], f'{role}: different measurement receipt')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(required=True, dest='mode')
    run = modes.add_parser('capture')
    run.add_argument('image', type=Path)
    run.add_argument('output', type=Path)
    check = modes.add_parser('compare')
    check.add_argument('left', type=Path)
    check.add_argument('right', type=Path)
    args = parser.parse_args()
    if args.mode == 'capture':
        capture(args.image, args.output)
    else:
        compare(json.loads(args.left.read_text()), json.loads(args.right.read_text()))
        print('Matching CA and Node artifact digests and measurement receipts')


if __name__ == '__main__':
    main()
