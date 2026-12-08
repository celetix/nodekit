"""Read-only identity checks using the real rendered dedicated Node policy.
No test here invokes insmod, mknod, mount or writes a host sysctl.
"""
from pathlib import Path
import subprocess
import tempfile
import unittest

from init_fixture import node


class DedicatedGpu(unittest.TestCase):
    bdf = '0000:06:00.0'
    uuid = 'GPU-12345678-1234-5678-abcd-123456789abc'
    registrations = 'Character devices:\n195 nvidia\n195 nvidiactl\n507 nvidia-uvm\n\nBlock devices:\n'

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.gpu = self.root / 'sys/bus/pci/devices' / self.bdf
        self.driver = self.root / 'sys/bus/pci/drivers/nvidia'
        module = self.root / 'sys/module/nvidia'
        for path in [self.gpu, self.driver, module]:
            path.mkdir(parents=True)
        (self.gpu / 'vendor').write_text('0x10de\n')
        (self.gpu / 'class').write_text('0x030200\n')
        (self.gpu / 'driver').symlink_to(self.driver)
        (self.driver / 'module').symlink_to(module)
        self.report = self.root / 'proc/driver/nvidia/gpus' / self.bdf / 'information'
        self.report.parent.mkdir(parents=True)
        self.info = f'GPU UUID:\t{self.uuid}\nBus Location:\t{self.bdf}\nDevice Minor:\t7\n'
        self.report.write_text(self.info)
        self.devices = self.root / 'proc/devices'
        self.devices.write_text(self.registrations)
        source = node(gpu=True).split('# No arguments: supervisor only.', 1)[0]
        for prefix in ['/sys/bus/pci/', '/sys/module/', '/proc/driver/nvidia/', '/proc/devices']:
            source = source.replace(prefix, str(self.root) + prefix)
        self.source = source + '\ngpu_pci; gpu_identity; gpu_majors\nprintf "%s\\n" "$gpu_dir:$gpu_minor:$gpu_uvm_major"\n'

    def invoke(self, *, ok=False):
        p = subprocess.run(['/bin/sh', '-c', self.source], capture_output=True, text=True)
        if ok:
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(p.stdout.strip(), f'/dev/nodekit-gpu/{self.bdf}-{self.uuid}:7:507')
        else:
            self.assertNotEqual(p.returncode, 0)

    def test_exact_bound_card_and_dynamic_major(self):
        self.invoke(ok=True)

    def test_invalid_driver_facts(self):
        for info in [self.info.replace(self.bdf, '0000:07:00.0'), self.info.replace('7\n', '255\n'),
                     self.info.replace('7\n', '07\n'), self.info.replace(self.uuid, '../escape'),
                     self.info.replace(self.uuid, self.uuid.replace('12345678', '123-5678')),
                     self.info + 'Device Minor: 7\n', 'Device Minor: 7\n']:
            with self.subTest(info=info):
                self.report.write_text(info); self.invoke()

    def test_registration_section_and_numbers(self):
        for regs in [self.registrations.replace('507', '0'), self.registrations.replace('507', '195'),
                     self.registrations.replace('507', '0507'), self.registrations.replace('195 nvidiactl', '196 nvidiactl'),
                     self.registrations.replace('507 nvidia-uvm', '507 nvidia-uvm\n505 nvidia-uvm'),
                     self.registrations.replace('507 nvidia-uvm', '') + '507 nvidia-uvm\n']:
            with self.subTest(regs=regs):
                self.devices.write_text(regs); self.invoke()

    def test_absent_multiple_virtual_or_wrong_driver(self):
        (self.gpu / 'class').write_text('0x040300\n'); self.invoke()
        (self.gpu / 'class').write_text('0x030200\n')
        second = self.gpu.parent / '0000:07:00.0'
        second.symlink_to(self.gpu); self.invoke(); second.unlink()
        (self.gpu / 'physfn').symlink_to(second); self.invoke(); (self.gpu / 'physfn').unlink()
        (self.gpu / 'sriov_numvfs').write_text('1\n'); self.invoke(); (self.gpu / 'sriov_numvfs').unlink()
        (self.gpu / 'driver').unlink(); self.invoke()
