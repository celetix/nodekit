"""Offline negative controls for the native qualification tools, not build evidence."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from reproducibility import ARCHIVE, DISK, NATIVE, ROLES, compare, native_input
from resource_budget import check_budget
from test_nix import verify_lock


class QualificationTests(unittest.TestCase):
    def test_native_evidence_uses_build_edges_and_rejects_runtime_references(self):
        key = 'a' * 64
        name = f'hash-nodekit-native-node-{key}'
        with tempfile.TemporaryDirectory() as tmp:
            native = Path(tmp) / name
            native.mkdir()
            disk = Path(tmp) / 'disk'
            prefix = ['disk.drv\n', f'other.drv\n{name}.drv\n', f'{native}\n']
            with patch('reproducibility.subprocess.check_output', side_effect=prefix + ['', '']):
                self.assertEqual(native_input(disk, 'node', key), native)
            for outputs in [prefix + ['rootfs\n'], prefix + ['', 'native\n'],
                            ['disk.drv\n', 'unrelated.drv\n']]:
                with patch('reproducibility.subprocess.check_output', side_effect=outputs):
                    with self.assertRaises(ValueError):
                        native_input(disk, 'node', key)

    def test_comparison_requires_two_boots_complete_roles_and_exact_measurements(self):
        result = {'boot': 'a', 'manifest': 'a' * 64, 'roles': {}}
        for role in ROLES:
            result['roles'][role] = {
                'receipt': {'inputs': {'target': role, 'manifest_sha256': result['manifest']},
                            'measurements': {name: 'b' * 96 for name in
                                             ['kind', 'firmware_sha384', 'mrtd', 'rtmr1', 'rtmr2', 'rtmr3']}},
                'sha256': {name: 'c' * 64 for name in [*NATIVE, *DISK, ARCHIVE, 'rootfs.ext4']},
            }
        with self.assertRaises(ValueError):
            compare(result, result)
        other = copy.deepcopy(result)
        other['boot'] = 'b'
        compare(result, other)
        for role in ROLES:
            for name in other['roles'][role]['sha256']:
                changed = copy.deepcopy(other)
                changed['roles'][role]['sha256'][name] = 'd' * 64
                with self.assertRaises(ValueError):
                    compare(result, changed)
            changed = copy.deepcopy(other)
            changed['roles'][role]['receipt']['measurements']['rtmr2'] = 'e' * 96
            with self.assertRaises(ValueError):
                compare(result, changed)
            changed['roles'].pop(role)
            with self.assertRaises(ValueError):
                compare(result, changed)

    def test_resource_pressure_is_not_a_successful_run(self):
        baseline = {'capacity_bytes': 100, 'capacity_inodes': 80, 'memory.max': 200, 'pids.max': 10,
                    'used_bytes': 4, 'used_inodes': 5, 'memory.peak': 100, 'pids.peak': 3,
                    'memory.events.max': 0, 'memory.events.oom': 0, 'memory.events.oom_kill': 0, 'pids.events.max': 0}
        self.assertEqual(check_budget(baseline, baseline), [])
        for field, value in [('used_bytes', 100), ('used_inodes', 80), ('memory.peak', 200), ('pids.peak', 10),
                             ('memory.max', None), ('pids.events.max', 1), ('memory.events.oom_kill', 1)]:
            self.assertTrue(check_budget(baseline, baseline | {field: value}), field)

    def test_independent_lock_checks_exact_input_bytes_and_normalized_closure(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            inputs = hashlib.sha256(b'{"flake.nix":"abc"}').hexdigest()
            closure = hashlib.sha256(b'{"a":{"narHash":"sha256-x","references":["a"]}}').hexdigest()
            (root / 'manifest.toml').write_text(f'[build.lock]\ninputs_sha256="{inputs}"\nclosure_sha256="{closure}"\n')
            state = root / 'target/image/environment'
            (state / inputs).mkdir(parents=True)
            recipe = state / inputs / 'flake.nix'
            recipe.write_text('abc')
            records = state / 'closure.json'
            records.write_text(json.dumps({'a': {'narHash': 'sha256-x', 'references': ['a', 'a'], 'extra': 10}}))
            verify_lock(root)
            recipe.write_text('abc\n')
            with self.assertRaisesRegex(ValueError, 'inputs_sha256'):
                verify_lock(root)
            recipe.write_text('abc')
            records.write_text(records.read_text().replace('sha256-x', 'sha256-y'))
            with self.assertRaisesRegex(ValueError, 'closure_sha256'):
                verify_lock(root)


if __name__ == '__main__':
    unittest.main()
