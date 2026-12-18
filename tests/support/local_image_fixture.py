#!/usr/bin/python3
"""Fake image worker for orchestration tests ONLY; no cryptographic verdict."""
import hashlib
import json
import os
import signal
import sys
import time
from pathlib import Path

mode = Path('mode').read_text() if Path('mode').exists() else ''
assert sys.argv[1:3] == ['measure', 'node']
manifest = Path(sys.argv[3])
assert manifest.name == 'manifest.toml'
assert sys.argv[4:-1] == ['--provider', 'gcp', '--format', 'intel-tdx-v4', '--revision']
assert sys.argv[-1] in ('a' * 40, '66899003f8e7b1f4baacd6859b3dff8ba86bbb7f')
args = dict(zip(sys.argv[4::2], sys.argv[5::2]))
if mode == 'wait':
    import ctypes
    assert ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) == 0  # PR_SET_CHILD_SUBREAPER
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    child = os.fork()
    if child == 0:
        def late_fork(*_):
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            if os.fork() == 0:
                os.setsid()
                grandchild = os.fork()
                if grandchild:
                    Path('late-pids.json').write_text(json.dumps([os.getpid(), grandchild]))
                time.sleep(120)
                os._exit(0)

        signal.signal(signal.SIGTERM, late_fork)
        Path('session-ready').touch()
        time.sleep(120)
        sys.exit(0)
    while not Path('session-ready').exists():
        time.sleep(0.01)
    Path('pids.pending').write_text(json.dumps([os.getpid(), child]))
    Path('pids.pending').replace('pids.json')
    time.sleep(120)
if mode == 'flood':
    sys.stderr.write('x' * (9 * 1024 * 1024))
    sys.stderr.flush()
if mode == 'oversized-result':
    sys.stdout.write(' ' * 16385)
if mode == 'extra-json':
    sys.stdout.write(' ')
if mode == 'truncated':
    print('{')
    sys.exit(0)
print('measurement fixture log', file=sys.stderr)
identity = dict(target='ca' if mode == 'wrong-target' else 'node',
                revision=args['--revision'], provider=args['--provider'], format=args['--format'],
                manifest_sha256=hashlib.sha256(manifest.read_bytes()).hexdigest(),
                image_sha256='a'*64, workspace_sha256='b'*64,
                environment_sha256='c'*64, closure_sha256='d'*64)
domain = b'nodekit:image-cache:v2\0'
if mode == 'legacy-cache':
    del identity['target']
    domain = b'nodekit:image-cache:v1\0'
key = hashlib.sha256(domain + json.dumps(identity, separators=(',', ':')).encode()).hexdigest()
payload = manifest.parent / 'payload'
payload.mkdir()
hash = hashlib.sha256(b'nodekit:gcp-payload:v3\0')
for name in ['bzImage', 'cmdline.txt', 'initrd.gz', 'kernel.config']:
    data = name.encode()
    (payload / name).write_bytes(data)
    (payload / name).chmod(0o444)
    hash.update(data + b'\0' + len(data).to_bytes(8, 'big') + hashlib.sha256(data).hexdigest().encode())
artifact = '/nix/store/' + 'a'*32 + '-nodekit-native-node-' + key
if 'NODEKIT_NIX' in os.environ:
    # The actual CA executable checks real store bytes; only unit tests use
    # the job-local directory. No synthetic disk enters the product graph.
    import subprocess
    artifact = subprocess.check_output([os.environ['NODEKIT_NIX'], '--store', 'local',
        '--extra-experimental-features', 'nix-command', '--option', 'build-users-group', '',
        'store', 'add-path', '--offline', '--name', 'nodekit-native-node-' + key, payload], text=True).strip()
root = Path.cwd() / 'target/image/cache/roots' / ('native-' + key)
root.parent.mkdir(parents=True, exist_ok=True)
if not root.is_symlink():
    root.symlink_to(artifact)
result = dict(key=key, inputs=identity,
              artifact=artifact,
              payload_sha256='f'*64 if mode == 'wrong-payload' else hash.hexdigest(), measurements=dict(kind='gcp-image-expectations-v1',
                firmware_sha384='624ac419f063f0d17a261e6ba512174cd174194ffd06e72531dce3514ec7e148aa876331b95dfa20cd4341004b280fb1',
                mrtd='a'*96, rtmr1='b'*96, rtmr2='c'*96, rtmr3='0'*96))
if mode == 'forged-verdict':
    result['certificate_policy'] = dict(kind='gcp-certificate-policy-v1', not_after=9999999999)
if mode == 'wrong-key':
    result['key'] = '0'*64
print(json.dumps(result), flush=True)
if mode == 'extra-json':
    print('{}', flush=True)
if mode == 'failed-after-result':
    sys.exit(23)
