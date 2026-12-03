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
args = dict(zip(sys.argv[2::2], sys.argv[3::2]))
request = json.loads(Path(args['--request']).read_text())
if mode == 'wait':
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    child = os.fork()
    if child == 0:
        time.sleep(120)
        sys.exit(0)
    Path('pids.pending').write_text(json.dumps([os.getpid(), child]))
    Path('pids.pending').replace('pids.json')
    time.sleep(120)
if mode == 'flood':
    sys.stdout.write('x' * (9 * 1024 * 1024))
    sys.stdout.flush()
assert sys.argv[1] == 'prepare-local'
assert set(request) == {'target', 'revision', 'provider', 'manifest'}
assert request['target'] == 'node'
identity = dict(target='ca' if mode == 'wrong-target' else 'node',
                revision=request['revision'], provider=request['provider'], format='intel-tdx-v4',
                manifest_sha256=hashlib.sha256(request['manifest'].encode()).hexdigest(),
                image_sha256='a'*64, workspace_sha256='b'*64,
                environment_sha256='c'*64, closure_sha256='d'*64)
domain = b'nodekit:image-cache:v2\0'
if mode == 'legacy-cache':
    del identity['target']
    domain = b'nodekit:image-cache:v1\0'
key = hashlib.sha256(domain + json.dumps(identity, separators=(',', ':')).encode()).hexdigest()
result = dict(key=key, inputs=identity,
              artifact=str(Path(args['--cache']) / key / 'workspace/target/image/artifacts/gcp-assembly' / ('e'*64)),
              payload_sha256='f'*64, measurements=dict(kind='gcp-image-expectations-v1',
                firmware_sha384='624ac419f063f0d17a261e6ba512174cd174194ffd06e72531dce3514ec7e148aa876331b95dfa20cd4341004b280fb1',
                mrtd='a'*96, rtmr1='b'*96, rtmr2='c'*96, rtmr3='0'*96))
if mode == 'forged-verdict':
    result['certificate_policy'] = dict(kind='gcp-certificate-policy-v1', not_after=9999999999)
if mode == 'wrong-key':
    result['key'] = '0'*64
Path(args['--result']).write_text(json.dumps(result))
if mode == 'failed-after-result':
    sys.exit(23)
