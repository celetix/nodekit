#!/usr/bin/python3
"""Probe the trusted launcher's inputs and a real, isolated Nix derivation."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

assert sys.argv[1:3] == ['measure', 'node']
assert sys.argv[4:] == ['--provider', 'gcp', '--format', 'intel-tdx-v4', '--revision', 'a' * 40]
source = Path.cwd()
work = Path(sys.argv[3]).parent
assert work.parent == source / 'target/image/jobs'
assert Path.home() == work == Path(os.environ['TMPDIR'])
assert (work / 'manifest.toml').read_bytes() == b'fixture\n'
assert not (work / 'resolv.conf').exists()
assert set(os.environ) <= {'PATH', 'HOME', 'TMPDIR', 'LC_ALL', 'TZ', 'NODEKIT_NIX',
                           'NODEKIT_BOOTSTRAP_CA', 'NIX_SSL_CERT_FILE', 'LC_CTYPE'}
assert os.geteuid() != 0
status = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines())
assert int(status['NoNewPrivs']) == 1
assert all(int(status[k], 16) == 0 for k in ['CapInh', 'CapPrm', 'CapEff', 'CapAmb'])
probe = json.loads((source / 'src/probe.json').read_text())
if probe.get('fail'):
    print('{}', flush=True)
    (work / 'failed-after-result').touch()
    sys.exit(23)

# The direct launcher can see the caller's filesystem. Only the derivation is
# isolated. Use the existing locked Nixpkgs store input and never contact a service.
manifest = __import__('tomllib').loads((source / 'manifest.toml').read_text())
pin = manifest['build']['nixpkgs']
nix = [os.environ['NODEKIT_NIX'], '--store', 'local', '--extra-experimental-features',
       'nix-command flakes', '--option', 'build-users-group', '', '--option', 'sandbox', 'true',
       '--option', 'sandbox-fallback', 'false']
metadata = json.loads(subprocess.check_output(nix + ['flake', 'metadata', '--offline', '--json',
                      'github:NixOS/nixpkgs/' + pin['rev']]))
assert metadata['locked']['narHash'] == pin['nar_hash']
net = os.readlink('/proc/self/ns/net')
canary = Path(probe['canary'])
assert canary.is_file()
recipe = work / 'probe.nix'
recipe.write_text('''let p = import %s { system = "x86_64-linux"; }; in
p.runCommand "worker-%s" {} ''
  test ! -e %s
  test ! -e /attestation
  test "$(readlink /proc/self/ns/net)" != "%s"
  echo ok > "$out"
''\n''' % (metadata['path'], work.name, canary, net))
output = subprocess.check_output(nix + ['build', '--offline', '--file', str(recipe),
                                 '--no-link', '--print-out-paths'], text=True, timeout=60).strip()
assert Path(output).read_text() == 'ok\n'
(work / 'isolation.pending').write_text(json.dumps({'derivation': True, 'launcher': True}))
(work / 'isolation.pending').replace(work / 'isolation.json')
if probe['wait']:
    # Match image measure: adopt detached helpers before the Nix client exits.
    import ctypes
    assert ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) == 0  # PR_SET_CHILD_SUBREAPER
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    if os.fork() == 0:
        (work / 'group-child').touch()
        time.sleep(120)
        sys.exit(23)
    # Hold a real build as well as an ordinary process-group descendant.
    # The Nix builder may call setsid(); do not infer its exit from the CLI.
    recipe.write_text('''let p = import %s { system = "x86_64-linux"; }; in
p.runCommand "cancel-%s" {} ''
  # Coreutils dispatches sleep by argv[0]; mark the waiting shell instead.
  exec -a 'nodekit-cancel-%s' ${p.bash}/bin/bash -c '${p.coreutils}/bin/sleep 120; exit 0'
''\n''' % (metadata['path'], work.name, work.name))
    subprocess.run(nix + ['build', '--offline', '--file', str(recipe), '--no-link'],
                   check=True, timeout=150)
# Never issue an authenticated result from the probe.
sys.exit(23)
