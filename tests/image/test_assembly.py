#!/usr/bin/env python3
"""Source contracts, not an image build or guest boot."""
from pathlib import Path
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]


class AssemblyContractTests(unittest.TestCase):
    def test_drive_profile_is_bound_by_build_not_service_arguments(self):
        init = (ROOT / 'image/init/init.sh').read_text()
        producer = (ROOT / 'image/nix/linux.nix').read_text()
        self.assertIn("'@NETWORK_SETUP_CALL@' 'configure_${network}'", producer)
        self.assertIn('    read_config\n    @NETWORK_SETUP_CALL@\n    mount_disk\n', init)
        self.assertIn('read_config_file /run/config-drive/config.env', init)
        graph = producer + (ROOT / 'image/nix/default.nix').read_text()
        for retired in ['prepare-drives', '/run/static-network', 'drives-static', 'drives-dhcp']:
            self.assertNotIn(retired, graph + init)
        for service in ['src/main.rs', 'src/bin/ca.rs']:
            self.assertNotIn('config_drive::boot', (ROOT / service).read_text())
        self.assertEqual([p.name for p in (ROOT / 'src/bin').glob('*.rs')], ['ca.rs'])

    def test_native_assembly_preserves_kernel_and_builds_only_ext4_root(self):
        source = (ROOT / "image/src/assembly.rs").read_text()
        for output in ["bzImage", "initrd.gz", "kernel.config", "cmdline.txt"]:
            self.assertIn(f'"{output}"', source)
        for retired in ["initramfs.cpio.gz", "nodekit.efi", "Kernel::embed", "Kernel::archive", "veritysetup"]:
            self.assertNotIn(retired, source)
        producer = (ROOT / 'image/nix/linux.nix').read_text()
        self.assertIn('install -m444 ${kernel.output}/bzImage "$out/bzImage"', producer)
        self.assertNotIn('assembly.toml', producer + source)
        self.assertIn('allowedReferences = [];', producer)
        self.assertIn('rootfs = pkgs.runCommand', producer)
        self.assertIn('gzip -n -9 -c ${rootfs}', producer)
        self.assertIn('pkgs.linkFarm', producer)
        self.assertIn('inherit verification;', producer)
        self.assertIn('fs::read_link(farm.join(name))', source)
        self.assertIn('&paths["rootfs"]', source)
        self.assertIn('image.target == c.identity.target', source)
        self.assertIn('image.key() == c.identity.key()?', source)
        self.assertIn('ext4::verify', source)
        launcher = (ROOT / 'image/src/nix.rs').read_text()
        self.assertIn('"{attr}.entries"', launcher)
        stages = ['"native.volume.verification"', 'crate::assembly::verify_engine(',
                  'launcher.release(&originals', '"native.verification"', 'crate::assembly::verify_root(',
                  'launcher.release(&volume_link', 'launcher.realize(&graph, "native"',
                  'crate::assembly::verify_boot(', 'launcher.release(&inputs_link',
                  'let result = if deployment', 'launcher.realize(&graph, "gcp"']
        positions = [launcher.index(stage) for stage in stages]
        self.assertEqual(positions, sorted(positions))
        self.assertIn('if appliance {', launcher)
        self.assertNotIn('if id.provider == "gcp" {', launcher)
        self.assertIn('efi::verify', source)

    def test_ext4_tools_are_host_only_and_no_integrity_or_loader_toolchain(self):
        manifest = (ROOT / "manifest.toml").read_text()
        self.assertIn('[build.nixpkgs]', manifest)
        self.assertIn('e2fsprogs', tomllib.loads(manifest)['build']['packages'])
        self.assertNotIn('fn dependencies(', (ROOT / 'image/src/assembly.rs').read_text())
        self.assertNotIn('[build.apt]', manifest)
        self.assertNotIn("[components.veritysetup]", manifest)
        self.assertNotIn("systemd-boot-efi =", manifest)
        self.assertNotIn("systemd-ukify =", manifest)
        init = (ROOT / "image/src/init.rs").read_text()
        self.assertNotIn("mke2fs", init)
        self.assertNotIn("e2fsck", init)

    def test_both_roles_use_the_same_manual_kernel(self):
        kernel = (ROOT / 'image/nix/components/kernel.nix').read_text()
        self.assertEqual(kernel.count('pkgs.linuxManualConfig'), 1)
        self.assertIn('modular = platform.driver != null;', kernel)
        self.assertNotIn('nvidiaPackages', kernel)
        self.assertIn('config.CONFIG_MODULES = if modular then "y" else "n";', kernel)
        self.assertIn('pkgs.linuxPackagesFor kernel', kernel)
        self.assertNotIn('standalone =', kernel)
        self.assertNotIn('make -j', kernel)
        self.assertNotIn('CONFIG_MODULES=', (ROOT / 'image/config/kernel/node.config').read_text())
        for target, flag in [('ca', 'n'), ('cuda', 'y')]:
            seed = (ROOT / f'image/config/kernel/{target}.config').read_text()
            self.assertIn(f'CONFIG_MODULES={flag}', seed.splitlines())

    def test_ram_root_requires_the_real_pid_one_confirmation(self):
        import os
        from types import SimpleNamespace
        from ram_root_vm import MARKER, await_root
        self.assertIn(b"'" + MARKER + b"'", (ROOT / 'image/init/init.sh').read_bytes())
        for data, valid in [(MARKER + b'\r\n', True), (b'VFS: Mounted root (ext4 filesystem)\n', False),
                            (b'not ' + MARKER + b'\n', False), (MARKER, False)]:
            r, w = os.pipe()
            with os.fdopen(r, 'rb') as output:
                with os.fdopen(w, 'wb') as writer:
                    writer.write(data)
                if valid:
                    await_root(SimpleNamespace(stdout=output), 1)
                else:
                    with self.assertRaises(RuntimeError):
                        await_root(SimpleNamespace(stdout=output), 1)

    def test_upstream_ram_writer_flush_is_checked_not_patched(self):
        import subprocess
        kernel = (ROOT / 'image/nix/components/kernel.nix').read_text()
        self.assertNotIn('substituteInPlace init/do_mounts_rd.c', kernel)
        guard = kernel.split("perl -0777 -ne '", 1)[1].split("' init/do_mounts_rd.c", 1)[0]
        site = 'fput(out_file);\n/* deferred close */\ninit_flush_fput();\nout:\n'
        for text, valid in [(site, True), (site * 2, False), ('fput(out_file);\nout:', False),
                            ('init_flush_fput(); fput(out_file); out:', False), ('/* ' + site.replace('/* deferred close */', '') + ' */', False)]:
            result = subprocess.run(['perl', '-0777', '-ne', guard], input=text, text=True, capture_output=True)
            self.assertEqual(result.returncode == 0, valid, text)

    def test_one_locked_source_and_no_internal_builder(self):
        manifest = tomllib.loads((ROOT / 'manifest.toml').read_text())
        self.assertEqual(set(manifest['components']), {'engine'})
        self.assertIn(manifest['components']['engine'], [dict(backend='vllm', platform='cuda'), dict(backend='mock', platform='none')])
        nix = (ROOT / 'image/nix/default.nix').read_text()
        self.assertIn('importCargoLock', nix)
        self.assertIn('boot = linux', nix)
        self.assertIn('src = programSource binary', nix)
        self.assertNotIn('src = workspace;', nix)
        self.assertNotIn('devShells', nix)
        launcher = (ROOT / 'image/src/nix.rs').read_text()
        for retired in ['--internal-build', 'job.json', 'launch.sh', 'unshare --', 'vendor_sources', 'flake_command("develop"']:
            self.assertNotIn(retired, launcher)
        self.assertIn('sandbox-fallback = false', launcher)

    def test_standard_hooks_and_guest_only_link_flags(self):
        nix = (ROOT / 'image/nix/default.nix').read_text()
        for removed in ['writeShellScriptBin "gcc"', 'export NIX_LDFLAGS=', 'export PATH=',
                        'hardeningDisable = [ "all" ]', 'rglob("*.a")', '"cargo-vendor-dir"']:
            self.assertNotIn(removed, nix)
        self.assertIn('rustPlatform.cargoSetupHook', nix)
        self.assertEqual(nix.count('cargo rustc --offline'), 1)
        self.assertIn('test -s ${compilerCheck}', nix)
        self.assertIn('-Clink-arg=${flag}', nix)
        self.assertIn('--target x86_64-unknown-linux-gnu', nix)
        busybox = (ROOT / 'image/nix/components/busybox.nix').read_text()
        for feature in ['enableMinimal = true', 'extraConfig =', 'inherit (upstream) src version patches',
                        '"patchPhase"', 'upstream.configurePhase', 'CFLAGS_busybox=-static-pie', 'env -u PS1']:
            self.assertIn(feature, busybox)
        for removed in ['Makefile.flags', 'shell/ash.c', 'python3']:
            self.assertNotIn(removed, busybox)
        linux = (ROOT / 'image/nix/linux.nix').read_text()
        self.assertIn('pkgs.replaceVars', linux)
        self.assertIn('consumeEntire functions', linux)
        self.assertIn("parts['volume']/'engine-artifact.json'", linux)
        self.assertNotIn('dedicated-nvidia-v1', linux)
        self.assertNotIn('vllm', linux)

    def test_backend_requirements_are_build_only(self):
        linux = (ROOT / 'image/nix/linux.nix').read_text()
        recipe = (ROOT / 'image/nix/components/engine/default.nix').read_text()
        self.assertIn('nodekit = program "nodekit" engine.cargoFeatures;', linux)
        self.assertIn('lib.optionalString (!ca) engine.kernelConfig', linux)
        self.assertIn('ca = program "ca" [];', linux)
        self.assertIn('image = program "image" [];', linux)
        self.assertNotIn('hasEngine', linux)
        self.assertIn('cargoFeatures = pkgs.lib.optional verity "fs-verity";', recipe)
        self.assertIn('selection.backend == "vllm" && selection.platform == "cuda"', recipe)
        self.assertIn('selection.backend == "mock" && selection.platform == "none"', recipe)
        self.assertIn('else throw "unsupported engine backend/platform pair"', recipe)
        for backend in ['vllm', 'mock']:
            definition = (ROOT / f'image/nix/components/engine/{backend}.nix').read_text()
            self.assertIn('passthru.nodekitModelIntegrity = "fs-verity";', definition)
            self.assertNotIn('nvidiaPackages', definition)
            self.assertNotIn('nodekitDeviceProfile', definition)
        self.assertIn('kernelConfig = pkgs.lib.optionalString verity "CONFIG_FS_VERITY=y', recipe)
        self.assertNotIn('--cfg', recipe + (ROOT / 'image/nix/default.nix').read_text())
        for name in ['base', 'ca', 'node']:
            self.assertNotIn('CONFIG_FS_VERITY', (ROOT / f'image/config/kernel/{name}.config').read_text())
        manifest = tomllib.loads((ROOT / 'Cargo.toml').read_text())
        self.assertEqual(manifest['features'], {'fs-verity': ['dep:composefs-ioctls']})
        self.assertNotIn('unexpected_cfgs', manifest['workspace']['lints']['rust'])
        main = (ROOT / 'src/main.rs').read_text()
        self.assertIn('engine::Engine::new()', main)
        self.assertIn('mod state;', main)
        self.assertNotIn('mod engine;', (ROOT / 'src/bin/ca.rs').read_text())
        vllm = (ROOT / 'src/engine/backend/vllm.rs').read_text()
        self.assertIn('#[cfg(not(feature = "fs-verity"))]\ncompile_error!', vllm)
        self.assertNotIn('Option<EnginePin>', (ROOT / 'image/src/manifest.rs').read_text())
        self.assertNotIn('Option<Serving>', (ROOT / 'src/task.rs').read_text())
        ioctls = [p.relative_to(ROOT).as_posix() for p in (ROOT / 'src').rglob('*.rs') if 'composefs_ioctls' in p.read_text()]
        self.assertEqual(ioctls, ['src/model/store/verity.rs'])
        self.assertNotIn('engine-artifact.json', (ROOT / 'src/lib.rs').read_text())

    def test_platform_owns_the_driver_and_init_hooks(self):
        platform = (ROOT / 'image/nix/components/platform/default.nix').read_text()
        cuda = (ROOT / 'image/nix/components/platform/cuda.nix').read_text()
        self.assertIn('scope.nvidiaPackages.production', cuda)
        self.assertIn('kernel/cuda.config', cuda)
        self.assertIn('CONFIG_MODULES=n', platform)
        self.assertIn('driver = null;', platform)
        node = (ROOT / 'image/init/node.sh').read_text()
        self.assertNotIn('gpu_', node)
        self.assertNotIn('nvidia', node)
        for marker in ['PLATFORM_FUNCTIONS', 'PLATFORM_PREPARE_ROOT', 'PLATFORM_PREPARE', 'PLATFORM_BIND']:
            self.assertEqual(node.count(f'@{marker}@'), 1)
            self.assertIn(f'{marker} = "";', platform)
            self.assertIn(f'{marker} = ', cuda)
        mock = (ROOT / 'image/nix/components/engine/mock.nix').read_text()
        self.assertIn('rustc --edition=2024', mock)
        self.assertNotIn('cargo build', mock)
        self.assertNotIn('vllm.nix', mock)

    def test_guest_build_labels_are_required_only_by_service_entry_points(self):
        for label in ('NODEKIT_PROVIDER', 'NODEKIT_REVISION'):
            readers = {p.relative_to(ROOT).as_posix() for p in (ROOT / 'src').rglob('*.rs')
                       if label in p.read_text()}
            self.assertEqual(readers, {'src/main.rs', 'src/bin/ca.rs'})
            for source in readers:
                self.assertIn(f' env!("{label}")', (ROOT / source).read_text())

    def test_public_https_uses_the_measured_platform_bundle_only_in_the_manager(self):
        linux = (ROOT / 'image/nix/linux.nix').read_text()
        bundle = 'etc/ssl/certs/ca-certificates.crt'
        self.assertIn('lib.optionalAttrs (!ca) {\n      "' + bundle + '" = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";', linux)
        assembly = (ROOT / 'image/src/assembly.rs').read_text()
        self.assertIn('"' + bundle + '"', assembly)
        self.assertIn('fs::read(&crate::environment::inventory()?.certificate)', assembly)
        node = (ROOT / 'image/init/node.sh').read_text()
        self.assertIn('/' + bundle, node.split('prepare_target_root() {')[1].split('\n}')[0])
        self.assertNotIn('/etc/ssl', node.split('engine_generation() {')[1])
        for path in ('src/model/hub.rs', 'src/endpoint.rs'):
            self.assertNotIn('tls_backend_preconfigured', (ROOT / path).read_text())
        self.assertIn('transport_provider()', (ROOT / 'src/https.rs').read_text())

    def test_lifecycle_uses_pinned_ordinary_files_not_a_model_image(self):
        probe = (ROOT / 'tests/image/engine_role_probe.rs').read_text()
        runner = (ROOT / 'tests/image/engine_runtime_fixture.py').read_text()
        model = (ROOT / 'src/engine/model.rs').read_text()
        self.assertIn('VerifiedFiles::open', probe)
        self.assertIn('desired.mount(', probe)
        self.assertIn("run('fsverity', 'enable', blob)", runner)
        self.assertNotIn('model.sq', runner)
        self.assertNotIn('Model::new(', probe)
        self.assertNotIn('pub fn new(', model)
        self.assertNotIn('SQUASHFS_MAGIC', model)

    def test_ca_provisions_only_private_pts_and_requires_a_real_derivation(self):
        ca = (ROOT / 'image/init/ca.sh').read_text()
        self.assertIn('mount_view -t devpts -o newinstance,nosuid,noexec,mode=0600,ptmxmode=0666', ca)
        self.assertIn('check_device "$sandbox/dev/pts/ptmx" 5:2', ca)
        self.assertIn('ln -s pts/ptmx "$sandbox/dev/ptmx"', ca)
        self.assertNotIn('--bind /dev/pts', ca)
        self.assertNotIn('/dev/net/tun', ca)
        fixture = (ROOT / 'tests/support/appliance_sandbox_fixture.sh').read_text()
        self.assertIn('build --impure --offline', fixture)
        self.assertIn('--option sandbox true --option sandbox-fallback false', fixture)
        self.assertNotIn('eval --impure', fixture)

    def test_engine_directory_modes_are_independent_of_bootstrap_storage(self):
        import shlex
        import shutil
        import subprocess
        import tempfile
        engine = (ROOT / 'image/nix/components/engine/default.nix').read_text()
        action, = [shlex.split(line.rstrip(' \\'))[1] for line in engine.splitlines() if line.strip().startswith('-action ')]
        if not shutil.which('mksquashfs'):
            self.skipTest('requires the pinned squashfs-tools on PATH')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            package = root / 'nix/store/example'
            nested = package / 'lib/subdir'
            nested.mkdir(parents=True)
            (nested / 'data').write_bytes(b'unchanged')
            for mode in (0o555, 0o755):
                for directory in (package, package / 'lib', nested):
                    directory.chmod(mode)
                subprocess.run(['mksquashfs', 'nix/store/example', str(mode), '-no-strip', '-action', action,
                                '-all-root', '-no-xattrs', '-all-time', '1', '-mkfs-time', '1', '-processors', '1'],
                               cwd=root, check=True, stdout=subprocess.DEVNULL)
            self.assertEqual((root / str(0o555)).read_bytes(), (root / str(0o755)).read_bytes())

    def test_engine_registration_matches_the_volume_closure(self):
        import tempfile
        import re
        engine = (ROOT / 'image/nix/components/engine/default.nix').read_text()
        self.assertEqual(engine.count('pkgs.closureInfo'), 1)
        self.assertIn('rootPaths = [ engine engineShell ]', engine)
        self.assertIn('${closure}/store-paths', engine)
        linux = (ROOT / 'image/nix/linux.nix').read_text()
        self.assertIn("registration(Path('${closure}'))", engine)
        self.assertIn("'hash', 'convert', '--to', 'sri'", engine)
        self.assertNotIn("'--from', 'nix32'", engine)
        self.assertIn('unsafeDiscardReferences.out = true', engine)
        self.assertNotIn('unsafeDiscardReferences', linux)
        self.assertIn('disallowedReferences = lib.optional (!ca) engine.volume', linux)
        start = linux.index('def registration(path):')
        code = linux[start:linux.index("\n'';", start)]
        scope = {'re': re}
        exec(code, scope)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            paths = root / 'store-paths'
            records = root / 'registration'
            digest = 'sha256:' + '0' * 52
            paths.write_text('shell\nengine\n')
            valid = f'engine\n{digest}\n10\n\n1\nshell\nshell\n{digest}\n1\n\n0\n'
            records.write_text(valid)
            self.assertEqual(list(scope['registration'](root)), ['engine', 'shell'])
            for bad in [valid.replace(digest, '0' * 64), valid.replace('1\nshell\n', '1\nmissing\n'), valid + valid]:
                records.write_text(bad)
                with self.assertRaises(ValueError):
                    scope['registration'](root)
            records.write_text(valid)
            paths.write_text('engine\n')
            with self.assertRaises(ValueError):
                scope['registration'](root)

    def test_diskless_measurement_rehashes_the_boot_inventory(self):
        import hashlib
        expected = (ROOT / 'src/providers/gcp/expected.rs').read_text()
        fixture = (ROOT / 'tests/support/local_image_fixture.py').read_text()
        worker = (ROOT / 'src/worker.rs').read_text()
        digest = hashlib.sha256(b'nodekit:gcp-payload:v3\0')
        for name in ['bzImage', 'cmdline.txt', 'initrd.gz', 'kernel.config']:
            value = name.encode()
            digest.update(value + b'\0' + len(value).to_bytes(8, 'big') + hashlib.sha256(value).hexdigest().encode())
            self.assertIn(name, expected)
            self.assertIn(name, fixture)
        self.assertIn(digest.hexdigest(), worker)
        self.assertNotIn('disk.raw', expected + fixture)
        self.assertIn('nodekit-native-', expected)
        self.assertIn('nodekit:gcp-payload:v3', expected)

    def test_gpt_packaging_consumes_both_producers_without_mutation(self):
        source = (ROOT / "image/src/providers/gcp/mod.rs").read_text()
        producer = (ROOT / 'image/nix/providers/gcp.nix').read_text()
        self.assertIn('self.native.read("bzImage")', source)
        self.assertIn('self.native.recorded("initrd.gz")', source)
        self.assertIn('mkfs.fat --invariant', producer)
        self.assertIn('--offset=2048', producer)
        self.assertIn('fat=(-g 8/32 -s 1)', producer)
        self.assertIn('"$((sectors / 2))"', producer)
        self.assertIn('disk.raw@@$((2048 * 512))', producer)
        self.assertNotIn('esp.img', producer)
        self.assertIn('boot::from_native', source)
        self.assertIn('boot::canonical_gpt', source)
        self.assertIn('::/EFI/BOOT/initrd.1', producer)
        self.assertIn('sfdisk', producer)
        disk, archive = producer.split('archive = pkgs.runCommand', 1)
        self.assertNotIn('disk.raw.tar.gz', disk)
        self.assertNotIn('gnutar', disk)
        self.assertIn('gzip -n -9', archive)
        self.assertIn('-C ${gcp} disk.raw', archive)
        self.assertNotIn('mkfs.fat', archive)
        self.assertIn('esp::read_parts', source)
        for path in ["::/EFI/BOOT/BOOTX64.EFI", "::/EFI/BOOT/initrd.gz"]:
            self.assertIn(path, source)
        for retired in ["loader.conf", "Kernel::embed", "rootfs.verity", "root.hash", "patch_initramfs", "/dev/vda"]:
            self.assertNotIn(retired, source)
        self.assertIn("gcp_boot_verified=false", source)


if __name__ == "__main__":
    unittest.main()
