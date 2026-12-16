#!/usr/bin/env python3
"""Policy checks for fixed roles in the one initramfs PID 1; no guest execution."""
from pathlib import Path
import re
import subprocess
import unittest
from init_fixture import node

ROOT = Path(__file__).resolve().parents[2]
INIT = ROOT / "image/init/init.sh"


class FixedRolePolicyTests(unittest.TestCase):
    def test_entrypoint_has_fixed_role_dispatch_and_identity_transition(self):
        source = node()
        subprocess.run(["/bin/sh", "-n"], input=source, text=True, check=True)
        for fragment in [
            'APPLICATION_ROLE=nodekit',
            '--role "$APPLICATION_ROLE"',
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
            'program=/usr/bin/$APPLICATION_ROLE',
            '"$APPLICATION_ROLE") prepare_target_exec; set -- "$program" ;;',
            "/usr/sbin/ntpd -n -p",
        ]:
            self.assertIn(fragment, source)

    def test_roles_have_no_arbitrary_command_or_runtime_readiness_claim(self):
        source = node()
        self.assertNotIn("runtime_ready=true", source)
        self.assertIn("Nodekit serves TLS and key-bound evidence on 0.0.0.0:443", source)
        self.assertNotIn("/usr/bin/nodekit idle", source)
        self.assertNotIn("/usr/bin/nodekit serve", source)
        self.assertIn("seccomp=not-applied-bringup", (ROOT / "image/src/init.rs").read_text())

    def test_exact_role_capabilities_are_passed_and_audited(self):
        source = node()
        for role, uid, caps, mask in [
            ("nodekit", "10001", "-all,+net_bind_service", "0000000000000400"),
            ("ntpd", "10002", "-all,+sys_time", "0000000002000000"),
        ]:
            label = '"$APPLICATION_ROLE"' if role == 'nodekit' else role
            blocks = re.findall(r"\n    " + re.escape(label) + r"\)\n(.*?)\n        ;;", source, re.S)
            self.assertEqual(len(blocks), 1)
            self.assertIn(f"identity={uid}\n", blocks[0])
            self.assertIn(f"caps={caps}\n", blocks[0])
            self.assertIn(f"cap_mask={mask}", blocks[0])
        for fragment in [
            '--bounding-set="$caps" --inh-caps="$caps" --ambient-caps="$caps"',
            'for mask in "$cap_inh" "$cap_prm" "$cap_eff" "$cap_bnd" "$cap_amb"',
            '[ "$mask" = "$cap_mask" ] || fail wrong-role-capabilities',
            '--no-new-privs',
        ]:
            self.assertIn(fragment, source)
        node_role = source.split('configure_target_role() {', 2)[-1].split('\n}', 1)[0]
        self.assertIn('caps=-all,+net_bind_service,+sys_admin,+net_admin,+setuid,+setgid,+setpcap', node_role)
        self.assertIn('cap_mask=$engine_cap_mask', node_role)
        self.assertNotIn('/run/engine-image', node_role)
        self.assertNotIn("ip_unprivileged_port_start", source)

    def test_tsm_projection_is_node_only_and_attribute_limited(self):
        source = node()
        projection = source.split("bind_attestation() {", 1)[1].split("\nprepare_filesystem()", 1)[0]
        self.assertIn('APPLICATION_ROLE=nodekit', source)
        self.assertIn('if [ "$role" = "$APPLICATION_ROLE" ]; then\n        bind_attestation', source)
        self.assertIn('for attribute in inblob outblob provider generation', projection)
        self.assertIn('inblob) permissions=620; access=rw', projection)
        self.assertIn('*) permissions=440; access=ro', projection)
        self.assertIn('[ "$owner" = "0:10001:$permissions" ]', projection)
        self.assertIn('[ "$owner" = 0:10001:750 ]', projection)
        self.assertIn('[ -f "$source" ] && [ ! -L "$source" ]', projection)
        self.assertIn('"remount,bind,$access,nosuid,nodev,noexec"', projection)
        self.assertNotIn('mount_view --bind "$slot"', projection)

    def test_no_external_rootfs_or_integrity_activation_dependencies(self):
        source = INIT.read_text()
        for retired in ["veritysetup", "switch_root", "/dev/vda", "/dev/vdb", "/newroot", "/etc/verity"]:
            self.assertNotIn(retired, source)


if __name__ == "__main__":
    unittest.main()
