#!/usr/bin/env python3
"""Opt-in Docker/APT resolver test, never a guest build.

Run `cargo build --locked -p image`, then `python3 tests/image/test_apt.py`.
Requires Docker and signed Debian repository access. Publishes a fresh lock only
in an isolated workspace copy; the real manifest and artifacts are untouched.
"""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[2]


def main():
    launcher = ROOT / 'target/debug/image'
    assert launcher.is_file(), 'build the current image launcher first'
    original = (ROOT / 'manifest.toml').read_bytes()
    before = tomllib.loads(original.decode())
    with tempfile.TemporaryDirectory(prefix='nodekit-apt-inline-test-') as temporary:
        workspace = Path(temporary)
        for name in ['Cargo.toml', 'Cargo.lock', 'manifest.toml']:
            shutil.copy2(ROOT / name, workspace / name)
        for name in ['image', 'src']:
            shutil.copytree(ROOT / name, workspace / name,
                            ignore=shutil.ignore_patterns('__pycache__'))
        assert not (workspace / 'image/apt.sh').exists()
        subprocess.run([str(launcher), 'lock'], cwd=workspace, check=True, timeout=300)
        after = tomllib.loads((workspace / 'manifest.toml').read_text())
        prior_lock = before['build'].pop('apt')
        fresh_lock = after['build'].pop('apt')
        assert before == after, 'resolution changed non-lock manifest fields'
        assert prior_lock['inputs_sha256'] == fresh_lock['inputs_sha256']
        assert (ROOT / 'manifest.toml').read_bytes() == original
        assert not (workspace / 'target/image/artifacts').exists()
        print(json.dumps({
            'isolated_resolution_and_offline_install': 'passed',
            'input_identity_unchanged': True,
            'real_manifest_unchanged': True,
            'resolved_archives': len(fresh_lock['lock']),
            'same_archives_as_committed': prior_lock['lock'] == fresh_lock['lock'],
            'guest_components_built': False,
        }, indent=2))


if __name__ == '__main__':
    main()
