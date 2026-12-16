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


def verify_lock(workspace):
    """Reconstruct both digests from emitted bytes without calling Rust hash helpers."""
    lock = tomllib.loads((workspace / 'manifest.toml').read_text())['build']['lock']
    state = workspace / 'target/image/environment'
    generated = state / lock['inputs_sha256']
    files = {p.relative_to(generated).as_posix(): p.read_bytes().decode()
             for p in sorted(generated.rglob('*')) if p.is_file()}
    closure = json.loads((state / 'closure.json').read_bytes())
    records = {p: {'narHash': row['narHash'], 'references': sorted(set(row['references']))}
               for p, row in closure.items()}
    if not files or not records or any(set(row['references']) - records.keys() for row in records.values()):
        raise ValueError('empty inputs or incomplete Nix closure')
    for field, data in [('inputs_sha256', files), ('closure_sha256', records)]:
        raw = json.dumps(data, ensure_ascii=False, separators=(',', ':'), sort_keys=True).encode()
        if hashlib.sha256(raw).hexdigest() != lock[field]:
            raise ValueError('independent lock mismatch: ' + field)
    return lock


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
                assert match in result.stdout + result.stderr, (args, match, result.stderr[-1500:])
            if args != ['lock']:
                assert manifest.read_bytes() == before, 'ordinary operation mutated manifest'
            return result

        run(['lock'], succeeds=True)
        first = verify_lock(workspace)
        poisoned = os.environ.copy()
        # The production source allowlist must not reject the harness itself
        # before the negative build.lock cases reach their intended checks.
        marker = workspace / 'target/ambient-executed'
        startup = workspace / 'target/startup.sh'
        startup.write_text('touch ' + str(marker) + '\n')
        poisoned.update(NIX_CONFIG='substituters = file:///nonexistent', NIX_PATH='/nonexistent',
                        NIX_USER_CONF_FILES='/nonexistent', RUSTFLAGS='invalid ambient flag',
                        BASH_ENV=str(startup), ENV=str(startup))
        run(['lock'], succeeds=True, environment=poisoned)
        assert verify_lock(workspace) == first
        assert not marker.exists()
        assert manifest.read_bytes() == expected
        run(['lock'], succeeds=True)
        assert manifest.read_bytes() == expected, 'idempotent lock changed formatting/comments'
        assert not (workspace / 'target/image/artifacts').exists()
        assert not (workspace / 'target/image/cache/roots').exists()

        for kind in ['missing', 'inputs', 'closure']:
            data = copy.deepcopy(parsed)
            if kind == 'missing':
                del data['build']['lock']
                message = 'missing build.lock'
            else:
                data['build']['lock'][kind + '_sha256'] = '0' * 64
                message = 'build.lock inputs differ' if kind == 'inputs' else 'environment closure differs'
            manifest.write_bytes(fixture(data))
            run(['build', 'node'], succeeds=False, match=message)
        manifest.write_bytes(expected)
        generated = workspace / 'target/image/environment' / parsed['build']['lock']['inputs_sha256']
        (generated / 'injected.nix').write_text('{}')
        run(['lock'], succeeds=False, match='unexpected generated environment entry')
        (generated / 'injected.nix').unlink()
        sentinel = workspace / 'sentinel'
        sentinel.write_text('unchanged')
        (generated / 'flake.nix').unlink()
        (generated / 'flake.nix').symlink_to(sentinel)
        run(['lock'], succeeds=False, match='invalid staged file')
        assert sentinel.read_text() == 'unchanged'
        assert (ROOT / 'manifest.toml').read_bytes() == original
        print(json.dumps({'status': 'passed', 'image_built': False,
                          'manifest_sha256': hashlib.sha256(original).hexdigest(),
                          'checks': log}, indent=2))


if __name__ == '__main__':
    main()
