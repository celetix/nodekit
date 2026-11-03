#!/usr/bin/env python3
"""Policy checks for fixed roles in the one initramfs PID 1; no guest execution."""
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[2]
INIT = ROOT / "image/init/init.sh"


class FixedRolePolicyTests(unittest.TestCase):
    def test_entrypoint_has_fixed_role_dispatch_and_identity_transition(self):
        source = INIT.read_text()
        subprocess.run(["/bin/sh", "-n", str(INIT)], check=True)
        for fragment in [
            "--role nodekit",
            "--role ntpd",
            "--identity-stage",
            "--mount-stage",
            "/usr/bin/setpriv",
            "--reuid=\"$identity\"",
            "--regid=\"$identity\"",
            "--clear-groups",
            "--bounding-set",
            "--securebits",
            "--no-new-privs",
            "/usr/bin/nodekit idle",
            "/usr/sbin/ntpd -n -p",
        ]:
            self.assertIn(fragment, source)

    def test_roles_have_no_arbitrary_command_or_runtime_readiness_claim(self):
        source = INIT.read_text()
        self.assertNotIn("runtime_ready=true", source)
        self.assertIn("Nodekit is an idle placeholder", source)
        self.assertIn("seccomp=not-applied-idle-bringup", (ROOT / "image/src/components/init.rs").read_text())

    def test_no_external_rootfs_or_integrity_activation_dependencies(self):
        source = INIT.read_text()
        for retired in ["veritysetup", "switch_root", "/dev/vda", "/dev/vdb", "/newroot", "/etc/verity"]:
            self.assertNotIn(retired, source)


if __name__ == "__main__":
    unittest.main()
