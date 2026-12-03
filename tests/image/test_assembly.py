#!/usr/bin/env python3
"""Source contracts, not an image build or guest boot."""
from pathlib import Path
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]


class AssemblyContractTests(unittest.TestCase):
    def test_native_assembly_preserves_kernel_and_builds_only_ext4_root(self):
        source = (ROOT / "image/src/assembly.rs").read_text()
        for output in ["bzImage", "rootfs.ext4", "initrd.gz", "kernel.config", "cmdline.txt", "assembly.toml"]:
            self.assertIn(f'"{output}"', source)
        for retired in ["initramfs.cpio.gz", "nodekit.efi", "Kernel::embed", "Kernel::archive", "veritysetup"]:
            self.assertNotIn(retired, source)
        self.assertIn('fs::copy(kernel.file("bzImage")?', source)
        self.assertIn("schema: 7", source)
        self.assertIn("target: self.target", source)
        self.assertIn("root: self.layout", source)
        self.assertIn("ext4::verify", source)
        self.assertIn("runtime_ready: false", source)

    def test_ext4_tools_are_host_only_and_no_integrity_or_loader_toolchain(self):
        manifest = (ROOT / "manifest.toml").read_text()
        self.assertIn('[build.nixpkgs]', manifest)
        self.assertIn('e2fsprogs', tomllib.loads(manifest)['build']['packages'])
        self.assertNotIn('fn dependencies(', (ROOT / 'image/src/assembly.rs').read_text())
        self.assertNotIn('[build.apt]', manifest)
        self.assertNotIn("[components.veritysetup]", manifest)
        self.assertNotIn("systemd-boot-efi =", manifest)
        self.assertNotIn("systemd-ukify =", manifest)
        init = (ROOT / "image/src/components/init.rs").read_text()
        self.assertNotIn("mke2fs", init)
        self.assertNotIn("e2fsck", init)

    def test_gpt_packaging_consumes_both_producers_without_mutation(self):
        source = (ROOT / "image/src/providers/gcp/mod.rs").read_text()
        for name in ["bzImage", "initrd.gz"]:
            self.assertIn(f'self.native.file("{name}")', source)
        for path in ["::/EFI/BOOT/BOOTX64.EFI", "::/EFI/BOOT/initrd.gz"]:
            self.assertIn(path, source)
        for retired in ["loader.conf", "Kernel::embed", "rootfs.verity", "root.hash", "patch_initramfs", "/dev/vda"]:
            self.assertNotIn(retired, source)
        self.assertIn("gcp_boot_verified=false", source)


if __name__ == "__main__":
    unittest.main()
