#!/usr/bin/env python3
"""Opt-in native Nix lock integration; no image build or guest execution.

Build the image CLI first, then run this file on the temporary Linux builder.
Requires NODEKIT_NIX (or nix on PATH) and the approved manifest lock.
Only temporary manifest fixtures and generated files are changed; no store tampering.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[2]


def fixture(data):
    """Render schema-3 negative fixtures, including mixed package arrays."""
    lines = []

    def literal(value):
        if isinstance(value, dict):
            return '{ ' + ', '.join(json.dumps(k) + ' = ' + literal(v) for k, v in value.items()) + ' }'
        if isinstance(value, list):
            return '[' + ', '.join(map(literal, value)) + ']'
        return json.dumps(value)

    def table(values, path):
        if path:
            lines.append('[' + '.'.join(path) + ']')
        for key, value in values.items():
            if not isinstance(value, dict):
                lines.append(key + ' = ' + literal(value))
        lines.append('')
        for key, value in values.items():
            if isinstance(value, dict):
                table(value, path + [key])

    table(data, [])
    return '\n'.join(lines).encode()


def main():
    launcher = Path(os.environ.get('NODEKIT_TEST_IMAGE_CLI', ROOT / 'target/debug/image')).resolve()
    assert launcher.is_file(), 'build the current image CLI first'
    original = (ROOT / 'manifest.toml').read_bytes()
    parsed = tomllib.loads(original.decode())
    assert parsed['schema'] == 3
    with tempfile.TemporaryDirectory(prefix='nodekit-nix-lock-test-') as temporary:
        workspace = Path(temporary)
        for name in ['Cargo.toml', 'Cargo.lock']:
            shutil.copy2(ROOT / name, workspace / name)
        for name in ['image', 'src', 'crates']:
            shutil.copytree(ROOT / name, workspace / name,
                            ignore=shutil.ignore_patterns('target', '__pycache__'))
        manifest = workspace / 'manifest.toml'
        manifest.write_bytes(b'# retained fixture comment\n' + original)
        expected = manifest.read_bytes()
        log = []

        def run(args, *, succeeds, match=None, environment=None):
            before = manifest.read_bytes()
            result = subprocess.run([str(launcher), *args], cwd=workspace, env=environment,
                                    capture_output=True, text=True, timeout=600)
            log.append({'args': args, 'returncode': result.returncode,
                        'stdout': result.stdout, 'stderr': result.stderr})
            assert (result.returncode == 0) == succeeds, result.stdout + result.stderr
            if match:
                assert match in result.stdout + result.stderr
            if args != ['lock', '--unlock']:
                assert manifest.read_bytes() == before, 'ordinary operation mutated manifest'
            return result

        run(['lock'], succeeds=True)
        poisoned = os.environ.copy()
        marker = workspace / 'ambient-executed'
        startup = workspace / 'startup.sh'
        startup.write_text('touch ' + str(marker) + '\n')
        poisoned.update(NIX_CONFIG='substituters = file:///nonexistent', NIX_PATH='/nonexistent',
                        NIX_USER_CONF_FILES='/nonexistent', RUSTFLAGS='invalid ambient flag',
                        BASH_ENV=str(startup), ENV=str(startup))
        run(['lock'], succeeds=True, environment=poisoned)
        assert not marker.exists()
        assert manifest.read_bytes() == expected
        run(['lock', '--unlock'], succeeds=True)
        assert manifest.read_bytes() == expected, 'idempotent unlock changed formatting/comments'
        assert not list((workspace / 'target/image/artifacts').iterdir())

        for kind in ['missing', 'inputs', 'closure']:
            data = copy.deepcopy(parsed)
            if kind == 'missing':
                del data['build']['lock']
                message = 'missing build.lock'
            else:
                data['build']['lock'][kind + '_sha256'] = '0' * 64
                message = 'build.lock inputs differ' if kind == 'inputs' else 'environment differs'
            manifest.write_bytes(fixture(data))
            run(['lock'], succeeds=False, match=message)
        manifest.write_bytes(expected)
        generated = workspace / 'target/image/environment' / parsed['build']['lock']['inputs_sha256']
        (generated / 'injected.nix').write_text('{}')
        run(['lock'], succeeds=False, match='unexpected generated environment input')
        (generated / 'injected.nix').unlink()
        sentinel = workspace / 'sentinel'
        sentinel.write_text('unchanged')
        (generated / 'flake.nix').unlink()
        (generated / 'flake.nix').symlink_to(sentinel)
        run(['lock'], succeeds=False, match='generated input must be a regular file')
        assert sentinel.read_text() == 'unchanged'
        assert (ROOT / 'manifest.toml').read_bytes() == original
        print(json.dumps({'status': 'passed', 'image_built': False,
                          'manifest_sha256': hashlib.sha256(original).hexdigest(),
                          'checks': log}, indent=2))


if __name__ == '__main__':
    main()
