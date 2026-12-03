#!/usr/bin/python3
"""Namespace isolation probe; intentionally not a native attestation verifier."""
import ctypes
import hashlib
import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

args = dict(zip(sys.argv[2::2], sys.argv[3::2]))
source = Path(args['--source'])
work = Path(args['--request']).parent
probe = json.loads((source / 'src/probe.json').read_text())
assert not Path(probe['canary']).exists()
assert not Path('/proc/1/root' + probe['canary']).exists()
assert not Path('/proc/%d/mem' % probe['parent']).exists()
assert not (source / '.env').exists()
assert not (source / '.git').exists()
# Real production layout: writable artifact cache/current job below source/target
# does not expose the source root, other state or CA-owned collateral.
assert not (source / 'target/image/collateral/canary').exists()
assert not os.environ.get('NODEKIT_TEST_PARENT_SECRET')
assert ctypes.CDLL(None).ptrace(16, probe['parent'], None, None) == -1
try:
    (source / 'src/forbidden').write_text('no')
except OSError:
    pass
else:
    raise AssertionError('source is writable')
# Neither direct loopback nor the gateway may reach the parent's listener.
for address in ['127.0.0.1', probe['gateway']]:
    try:
        with socket.create_connection((address, probe['port']), timeout=1):
            raise AssertionError('host loopback exposed')
    except (OSError, TimeoutError):
        pass
# Unmounting proc must not reveal a parent's proc/memory/namespace handles.
assert subprocess.run(['/usr/bin/umount', '/proc'], capture_output=True).returncode != 0
# The CA derives DNS from its execution environment. A private-mount test may
# provide a loopback DNS stub; only DNS traffic may reach that host service.
assert socket.getaddrinfo('example.com', 443, socket.AF_INET)
(work / 'isolation.pending').write_text(json.dumps({'filesystem': True, 'processes': True, 'network': True, 'dns': True}))
(work / 'isolation.pending').replace(work / 'isolation.json')
if probe['wait']:
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    child = os.fork()
    if child == 0:
        os.setsid()
        (work / 'escaped-session').write_text('started')
        time.sleep(120)
        sys.exit(0)
    time.sleep(120)
request = json.loads(Path(args['--request']).read_text())
assert sys.argv[1] == 'prepare-local'
assert set(request) == {'provider', 'revision', 'manifest'}
# Intentionally incomplete: the isolation probe cannot claim a verified node.
result = {'key': 'a'*64, 'inputs': {}, 'artifact': '/fixture/not-a-real-artifact'}
Path(args['--result']).write_text(json.dumps(result))
if probe.get('fail'):
    (work / 'failed-after-result').write_text('ready')
    sys.exit(23)
