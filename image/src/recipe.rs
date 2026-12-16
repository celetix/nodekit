use std::{collections::BTreeMap, fs, path::Path};

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};

/// The CA verifier embeds this explicit allowlist, never ambient build scripts,
/// user configuration, target state or test fixtures.
pub struct Sources {
    pub files: BTreeMap<&'static str, &'static [u8]>,
}
impl Sources {
    pub fn new() -> Self {
        macro_rules! sources {
            ($($name:literal),* $(,)?) => {
                Self { files: BTreeMap::from([
                    $(($name, include_bytes!(concat!("../../", $name)).as_slice())),*
                ]) }
            };
        }
        sources!(
            "Cargo.toml",
            "Cargo.lock",
            "image/Cargo.toml",
            "src/providers/gcp.rs",
            "src/providers/gcp/expected.rs",
            "crates/attestation/Cargo.toml",
            "crates/attestation/src/lib.rs",
            "crates/attestation/src/snp.rs",
            "crates/attestation/src/tdx/mod.rs",
            "crates/attestation/src/tdx/mrtd.rs",
            "crates/attestation/src/tdx/rtmr.rs",
            "image/config/busybox/dhcp.config",
            "image/config/busybox/init.config",
            "image/config/busybox/ntpd.config",
            "image/config/dhcpcd.conf",
            "image/config/kernel/base.config",
            "image/config/kernel/ca.config",
            "image/config/kernel/cuda.config",
            "image/config/kernel/node.config",
            "image/config/mke2fs.conf",
            "image/config/ntp.conf",
            "image/init/ca.sh",
            "image/init/init.sh",
            "image/init/node.sh",
            "image/init/platform/cuda.sh",
            "image/src/artifact.rs",
            "image/src/assembly.rs",
            "image/src/cache.rs",
            "image/src/efi.rs",
            "image/src/elf.rs",
            "image/src/environment.rs",
            "image/src/ext4.rs",
            "image/src/init.rs",
            "image/src/main.rs",
            "image/src/manifest.rs",
            "image/src/measure.rs",
            "image/src/nix/discovery.rs",
            "image/src/nix/staging.rs",
            "image/src/nix.rs",
            "image/src/providers/gcp/acpi.rs",
            "image/src/providers/gcp/aml.rs",
            "image/src/providers/gcp/binding.rs",
            "image/src/providers/gcp/boot.rs",
            "image/src/providers/gcp/esp.rs",
            "image/src/providers/gcp/event_log.rs",
            "image/src/providers/gcp/firmware.rs",
            "image/src/providers/gcp/mod.rs",
            "image/src/providers/mod.rs",
            "image/src/recipe.rs",
            "image/src/runtime.rs",
            "image/src/stream_io.rs",
            "image/src/target.rs",
            "image/src/tree.rs",
            "image/src/workspace.rs",
            "image/nix/components/busybox.nix",
            "image/nix/components/dhcpcd.nix",
            "image/nix/components/engine/default.nix",
            "image/nix/components/engine/mock.nix",
            "image/nix/components/engine/mock.rs",
            "image/nix/components/engine/vllm.lock",
            "image/nix/components/engine/vllm.nix",
            "image/nix/components/kernel.nix",
            "image/nix/components/platform/cuda.nix",
            "image/nix/components/platform/default.nix",
            "image/nix/components/setpriv.nix",
            "image/nix/default.nix",
            "image/nix/linux.nix",
            "image/nix/providers/gcp.nix",
        )
    }
    pub fn verify(&self, root: &Path) -> Result<()> {
        use std::{io::Read as _, os::unix::fs::MetadataExt as _};
        let root = root.canonicalize()?;
        for (name, expected) in &self.files {
            let path = root.join(name);
            ensure!(
                path.canonicalize()? == path,
                "recipe input crosses a symlink: {name}"
            );
            let file = crate::stream_io::regular(&path)?;
            let meta = file.metadata()?;
            ensure!(
                meta.nlink() == 1 && meta.len() == expected.len() as u64,
                "recipe source changed: {name}; rebuild the image launcher"
            );
            let mut actual = Vec::with_capacity(expected.len());
            file.take(meta.len() + 1)
                .read_to_end(&mut actual)
                .with_context(|| format!("read recipe source {name}"))?;
            ensure!(
                actual == *expected,
                "recipe source changed: {name}; rebuild the image launcher"
            );
        }
        Ok(())
    }

    /// The image executable must retain the same declared recipe bytes it will
    /// later require from a verification workspace. This does not run the tool.
    pub fn verify_embedded(&self, binary: &[u8]) -> Result<()> {
        for (name, bytes) in &self.files {
            ensure!(
                !bytes.is_empty() && binary.windows(bytes.len()).any(|part| part == *bytes),
                "image executable is missing declared recipe input: {name}"
            );
        }
        Ok(())
    }

    /// Only declared inputs; never ambient .cargo settings, targets or credentials.
    pub fn stage(&self, root: &Path) -> Result<()> {
        for (name, bytes) in &self.files {
            let path = root.join(name);
            fs::create_dir_all(path.parent().context("missing source parent")?)?;
            fs::write(path, bytes)?;
        }
        Ok(())
    }

    pub fn hash(&self) -> String {
        let mut hash = Sha256::new();
        hash_field(&mut hash, b"nodekit:recipe-sources:v1");
        for (name, content) in &self.files {
            hash_field(&mut hash, name.as_bytes());
            hash_field(&mut hash, content);
        }
        format!("{:x}", hash.finalize())
    }
}

pub fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub fn hash_field(hash: &mut Sha256, bytes: &[u8]) {
    hash.update(bytes.len().to_string());
    hash.update(b":");
    hash.update(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_lock_cannot_be_substituted_through_an_ancestor_symlink() {
        let sources = Sources::new();
        let staged = tempfile::tempdir().unwrap();
        sources.stage(staged.path()).unwrap();
        let engine = staged.path().join("image/nix/components/engine");
        let outside = staged.path().join("other");
        fs::rename(&engine, &outside).unwrap();
        std::os::unix::fs::symlink(&outside, &engine).unwrap();
        assert!(sources.verify(staged.path()).is_err());
    }

    #[test]
    fn exact_reviewed_sources_reject_changes_and_symlinks() -> Result<()> {
        let sources = Sources::new();
        sources.verify(Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap())?;
        let t = tempfile::tempdir()?;
        sources.stage(t.path())?;
        sources.verify(t.path())?;
        for (name, bytes) in &sources.files {
            let path = t.path().join(name);
            fs::write(&path, "changed")?;
            assert!(sources.verify(t.path()).is_err());
            fs::write(path, bytes)?;
        }
        Ok(())
    }
}
