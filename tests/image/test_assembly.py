#!/usr/bin/env python3
"""Source-level assembly contract checks; not an image build or guest boot."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


class AssemblyContractTests(unittest.TestCase):
    def test_native_assembly_has_one_compressed_cpio_root(self):
        source = (ROOT / "image/src/assembly.rs").read_text()
        for output in ["bzImage", "initramfs.cpio.gz", "nodekit.efi", "cmdline.txt", "assembly.toml"]:
            self.assertIn(f'"{output}"', source)
        for retired in ["rootfs.img", "rootfs.verity", "root.hash", "veritysetup", "mke2fs"]:
            self.assertNotIn(retired, source)
        self.assertIn("schema: 4", source)
        self.assertIn("runtime_ready: false", source)
        self.assertNotIn("initramfs-tree.toml", source)

    def test_manifest_and_image_components_have_no_integrity_toolchain(self):
        manifest = (ROOT / "manifest.toml").read_text()
        self.assertNotIn("[components.veritysetup]", manifest)
        self.assertNotIn("e2fsprogs", manifest)
        source = (ROOT / "image/src/main.rs").read_text()
        self.assertNotIn("Veritysetup", source)

    def test_gcp_preview_copies_native_uki_without_a_second_loader_or_disk_root(self):
        source = (ROOT / "image/src/gcp_uefi.rs").read_text()
        self.assertIn('self.native.file("nodekit.efi")', source)
        self.assertNotIn('self.native.file("bzImage")', source)
        self.assertNotIn('loader.conf', source)
        self.assertIn('::/EFI/BOOT/BOOTX64.EFI', source)
        for retired in ["rootfs.img", "rootfs.verity", "root.hash", "patch_initramfs", "/dev/vda"]:
            self.assertNotIn(retired, source)
        self.assertIn("gcp_boot_verified=false", source)


if __name__ == "__main__":
    unittest.main()
