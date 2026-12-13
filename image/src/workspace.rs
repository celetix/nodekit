use crate::recipe;
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, path::Path};
// Temporary fixture value, not a verified repository revision or an approval.
pub const TEST_REVISION: &str = "00000000";
#[derive(Clone)]
pub struct Nodekit {
    pub files: BTreeMap<String, Vec<u8>>,
    #[cfg(test)]
    version: String,
    hash: String,
    provider: String,
    revision: String,
}

impl Nodekit {
    pub fn load(root: &Path, provider: &str, revision: &str) -> Result<Self> {
        ensure!(
            !provider.is_empty()
                && provider.len() <= 64
                && provider
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'),
            "invalid build provider identifier"
        );
        ensure!(
            revision == TEST_REVISION
                || (revision.len() == 40
                    && revision
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))),
            "build revision must be a full repository commit or the explicit test placeholder"
        );

        ensure!(
            fs::symlink_metadata(root.join("src"))?.is_dir(),
            "runtime source root must be a real directory"
        );
        let mut files = BTreeMap::new();
        for name in ["Cargo.toml", "Cargo.lock", "manifest.toml"] {
            let path = root.join(name);
            ensure!(
                fs::symlink_metadata(&path)?.is_file(),
                "workspace input is not regular: {name}"
            );
            files.insert(name.into(), fs::read(path)?);
        }
        // Fail closed on new build scripts/assets/config rather than silently
        // leaving a Cargo input out of the source key. Expand this policy explicitly.
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            let name = entry.file_name();
            // Public documentation moved from the root to a flat docs/ directory.
            // Never stage it in the runtime workspace or follow links into it.
            if name == "docs" {
                ensure!(entry.file_type()?.is_dir(), "expected real docs directory");
                for doc in fs::read_dir(entry.path())? {
                    let doc = doc?;
                    ensure!(
                        doc.file_type()?.is_file()
                            && doc.path().extension().is_some_and(|s| s == "md"),
                        "unsupported non-documentation input"
                    );
                }
                continue;
            }
            ensure!(
                matches!(
                    name.to_str(),
                    Some(
                        "Cargo.toml"
                            | "Cargo.lock"
                            | "src"
                            | "crates"
                            | "image"
                            | "tests"
                            | "target"
                            | "manifest.toml"
                            | ".git"
                            | ".gitignore"
                            | ".dockerignore"
                    )
                ) || entry.path().extension().is_some_and(|ext| ext == "md"),
                "unsupported nodekit package input: {}",
                entry.path().display()
            );
        }
        snapshot_tree(root, &root.join("src"), &mut files)?;
        snapshot_attestation(root, &mut files)?;
        let package: toml::Value = toml::from_str(std::str::from_utf8(&files["Cargo.toml"])?)?;
        let package = package
            .get("package")
            .context("missing runtime package table")?;
        ensure!(
            package.get("name").and_then(toml::Value::as_str) == Some("nodekit"),
            "runtime package must be nodekit"
        );
        let version = package
            .get("version")
            .and_then(toml::Value::as_str)
            .context("nodekit must declare its own literal Cargo version")?
            .to_owned();
        ensure!(!version.is_empty(), "missing package version");
        let hash = snapshot_hash(&files);
        Ok(Self {
            files,
            #[cfg(test)]
            version,
            hash,
            provider: provider.into(),
            revision: revision.into(),
        })
    }

    /// Apply exact candidate recipe bytes to a captured local source tree.
    /// Parsing a manifest does not authorize its package set or build code.
    pub fn with_manifest(mut self, manifest: &[u8]) -> Result<Self> {
        ensure!(manifest.len() <= 64 * 1024, "manifest exceeds limit");
        crate::manifest::Manifest::parse(manifest)?;
        self.files.insert("manifest.toml".into(), manifest.to_vec());
        self.hash = snapshot_hash(&self.files);
        Ok(self)
    }

    pub fn source_hash(&self) -> &str {
        &self.hash
    }

    pub fn check_manifest(&self, expected: &[u8]) -> Result<()> {
        ensure!(
            !expected.is_empty() && self.files["manifest.toml"] == expected,
            "manifest changed while capturing runtime sources"
        );
        Ok(())
    }

    pub fn verify_embedded(&self, bytes: &[u8]) -> Result<()> {
        [
            ("manifest", self.files["manifest.toml"].as_slice()),
            ("provider", self.provider.as_bytes()),
            ("revision", self.revision.as_bytes()),
        ]
        .into_iter()
        .try_for_each(|(name, value)| {
            ensure!(
                !value.is_empty() && bytes.windows(value.len()).any(|window| window == value),
                "compiled runtime is missing embedded {name}"
            );
            Ok(())
        })
    }

    fn inputs(&self, sources: &recipe::Sources) -> Result<BTreeMap<&str, &[u8]>> {
        let mut files: BTreeMap<&str, &[u8]> =
            sources.files.iter().map(|(&k, &v)| (k, v)).collect();
        for (name, data) in &self.files {
            if let Some(old) = files.insert(name, data) {
                ensure!(old == data.as_slice(), "conflicting source input: {name}");
            }
        }
        Ok(files)
    }

    /// An operator pin is a build input, never a peer-selected Git lookup.
    /// Compare the captured bytes, not git status (which can ignore files or
    /// normalize content through checkout filters). No fetch or checkout.
    pub fn verify_release(&self, root: &Path, sources: &recipe::Sources) -> Result<()> {
        let git = |args: &[&str]| -> Result<Vec<u8>> {
            let result = crate::environment::tool("git")
                .current_dir(root)
                .args([
                    "--no-replace-objects",
                    "--no-lazy-fetch",
                    "-c",
                    "protocol.allow=never",
                ])
                .args(args)
                .output()?;
            ensure!(
                result.status.success(),
                "local release Git object unavailable"
            );
            Ok(result.stdout)
        };
        let head = git(&["rev-parse", "--show-toplevel", "--verify", "HEAD^{commit}"])?;
        ensure!(
            head == format!("{}\n{}\n", root.display(), self.revision).as_bytes(),
            "release requires the approved local Nodekit commit as HEAD"
        );
        let tree = git(&[
            "ls-tree",
            "-rz",
            "--full-tree",
            &self.revision,
            "--",
            "Cargo.toml",
            "Cargo.lock",
            "manifest.toml",
            "src",
            "image",
            "crates/attestation/Cargo.toml",
            "crates/attestation/src",
        ])?;
        let mut files = self.inputs(sources)?;
        for line in std::str::from_utf8(&tree)?.split_terminator('\0') {
            let (entry, name) = line.split_once('\t').context("invalid release Git entry")?;
            let oid = entry
                .strip_prefix("100644 blob ")
                .or_else(|| entry.strip_prefix("100755 blob "))
                .context("release inputs must be regular Git blobs")?;
            let bytes = files
                .remove(name)
                .with_context(|| format!("missing release input: {name}"))?;
            ensure!(
                git(&["cat-file", "blob", oid])? == bytes,
                "release input differs from approved commit: {name}"
            );
        }
        ensure!(
            files.is_empty(),
            "uncommitted release input: {:?}",
            files.keys().next()
        );
        Ok(())
    }

    /// The Nix input and CA workspace must contain exactly the approved files,
    /// not even an extra Cargo configuration or an empty directory.
    pub fn verify_staged(&self, root: &Path, sources: &recipe::Sources) -> Result<()> {
        let mut expected = std::collections::BTreeSet::new();
        for (name, bytes) in self.inputs(sources)? {
            let path = root.join(name);
            expected.extend(
                Path::new(name)
                    .ancestors()
                    .filter(|p| !p.as_os_str().is_empty()),
            );
            ensure!(
                path.canonicalize()? == path
                    && fs::symlink_metadata(&path)?.is_file()
                    && fs::read(path)? == bytes,
                "changed staged file: {name}"
            );
        }
        let mut dirs = vec![root.to_owned()];
        while let Some(dir) = dirs.pop() {
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                let path = entry.path();
                ensure!(
                    expected.remove(path.strip_prefix(root)?),
                    "unexpected staged entry: {}",
                    path.display()
                );
                if entry.file_type()?.is_dir() {
                    dirs.push(path);
                } else {
                    ensure!(entry.file_type()?.is_file(), "unexpected staged link");
                }
            }
        }
        ensure!(expected.is_empty(), "incomplete staged workspace");
        Ok(())
    }

    pub fn stage(&self, root: &Path, sources: &recipe::Sources) -> Result<()> {
        sources.stage(root)?;
        for (name, bytes) in &self.files {
            let path = root.join(name);
            fs::create_dir_all(path.parent().context("missing workspace parent")?)?;
            fs::write(path, bytes)?;
        }
        Ok(())
    }
}
fn snapshot_tree(root: &Path, path: &Path, files: &mut BTreeMap<String, Vec<u8>>) -> Result<()> {
    let name = path.strip_prefix(root)?;
    ensure!(
        name.components().count() <= 16,
        "runtime source tree too deep"
    );
    let metadata = fs::symlink_metadata(path)?;
    if metadata.is_dir() {
        for entry in fs::read_dir(path)? {
            snapshot_tree(root, &entry?.path(), files)?;
        }
    } else {
        ensure!(
            metadata.is_file() && metadata.len() <= 16 * 1024 * 1024,
            "unsupported runtime source file: {}",
            path.display()
        );
        files.insert(
            name.to_str()
                .context("non-UTF8 runtime source path")?
                .into(),
            fs::read(path)?,
        );
    }
    Ok(())
}

// This is the only runtime path dependency. Reject new crates/build inputs until
// their snapshot policy is explicit; tests and fixtures are not release inputs.
fn snapshot_attestation(root: &Path, files: &mut BTreeMap<String, Vec<u8>>) -> Result<()> {
    let crates = root.join("crates");
    ensure!(
        fs::symlink_metadata(&crates)?.is_dir(),
        "crates must be a real directory"
    );
    for entry in fs::read_dir(&crates)? {
        ensure!(
            entry?.file_name() == "attestation",
            "unsupported runtime crate"
        );
    }
    let path = crates.join("attestation");
    ensure!(
        fs::symlink_metadata(&path)?.is_dir(),
        "attestation must be a real directory"
    );
    for entry in fs::read_dir(&path)? {
        let entry = entry?;
        ensure!(
            matches!(
                entry.file_name().to_str(),
                Some("Cargo.toml" | "src" | "tests")
            ) || entry.path().extension().is_some_and(|ext| ext == "md"),
            "unsupported attestation package input: {}",
            entry.path().display()
        );
    }
    ensure!(
        fs::symlink_metadata(path.join("Cargo.toml"))?.is_file(),
        "attestation manifest must be regular"
    );
    ensure!(
        fs::symlink_metadata(path.join("src"))?.is_dir(),
        "attestation source root must be a real directory"
    );
    snapshot_tree(root, &path.join("Cargo.toml"), files)?;
    snapshot_tree(root, &path.join("src"), files)
}

fn snapshot_hash(files: &BTreeMap<String, Vec<u8>>) -> String {
    let mut hash = Sha256::new();
    recipe::hash_field(&mut hash, b"nodekit:workspace-source:v1");
    for (name, bytes) in files {
        recipe::hash_field(&mut hash, name.as_bytes());
        recipe::hash_field(&mut hash, bytes);
    }
    format!("{:x}", hash.finalize())
}

#[cfg(test)]
#[path = "../../tests/image/workspace.rs"]
mod staging_tests;

#[cfg(test)]
#[path = "../../tests/image/nodekit_workspace.rs"]
mod workspace_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn workspace(root: &Path) {
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname=\"nodekit\"\nversion=\"0.1.1\"\n[dependencies]\nattestation={path=\"crates/attestation\"}\n[workspace]\nmembers=[]",
        )
        .unwrap();
        fs::write(root.join("Cargo.lock"), "version=4").unwrap();
        fs::write(
            root.join("manifest.toml"),
            "# exact embedded fixture\nschema = 2\n",
        )
        .unwrap();
        fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
        fs::create_dir_all(root.join("crates/attestation/src")).unwrap();
        fs::write(
            root.join("crates/attestation/Cargo.toml"),
            "[package]\nname=\"attestation\"\nversion=\"0.1.0\"",
        )
        .unwrap();
        fs::write(root.join("crates/attestation/src/lib.rs"), "// fixture\n").unwrap();
    }

    #[test]
    fn captured_manifest_is_frozen_and_mismatched_input_is_rejected() {
        let root = tempfile::tempdir().unwrap();
        workspace(root.path());
        let runtime = Nodekit::load(root.path(), "gcp", TEST_REVISION).unwrap();
        let original = fs::read(root.path().join("manifest.toml")).unwrap();
        runtime.check_manifest(&original).unwrap();
        fs::write(root.path().join("manifest.toml"), "changed after capture").unwrap();
        assert!(runtime.check_manifest(b"changed after capture").is_err());
        assert!(runtime.check_manifest(&[]).is_err());
        let staged = tempfile::tempdir().unwrap();
        runtime
            .stage(staged.path(), &recipe::Sources::new())
            .unwrap();
        assert_eq!(
            fs::read(staged.path().join("manifest.toml")).unwrap(),
            original
        );
        fs::remove_file(root.path().join("manifest.toml")).unwrap();
        assert!(Nodekit::load(root.path(), "gcp", TEST_REVISION).is_err());
        std::os::unix::fs::symlink(
            staged.path().join("manifest.toml"),
            root.path().join("manifest.toml"),
        )
        .unwrap();
        assert!(Nodekit::load(root.path(), "gcp", TEST_REVISION).is_err());
    }

    #[test]
    fn metadata_must_be_present_verbatim() {
        let root = tempfile::tempdir().unwrap();
        workspace(root.path());
        let runtime = Nodekit::load(root.path(), "gcp", TEST_REVISION).unwrap();
        let values = [
            runtime.files["manifest.toml"].as_slice(),
            b"gcp",
            TEST_REVISION.as_bytes(),
        ];
        let bytes = values
            .iter()
            .flat_map(|value| value.iter().copied().chain([0]))
            .collect::<Vec<_>>();
        runtime.verify_embedded(&bytes).unwrap();
        assert!((0..values.len()).all(|missing| {
            let incomplete = values
                .iter()
                .enumerate()
                .filter(|(index, _)| *index != missing)
                .flat_map(|(_, value)| value.iter().copied().chain([0]))
                .collect::<Vec<_>>();
            runtime.verify_embedded(&incomplete).is_err()
        }));
        assert!(
            [
                ("", TEST_REVISION),
                ("gcp\n", TEST_REVISION),
                ("gcp", "HEAD"),
                ("gcp", "")
            ]
            .into_iter()
            .all(|(provider, revision)| Nodekit::load(root.path(), provider, revision).is_err())
        );
    }

    #[test]
    fn version_equality_never_hides_changed_added_or_removed_sources() {
        let temp = tempfile::tempdir().unwrap();
        workspace(temp.path());
        let first = Nodekit::load(temp.path(), "native", TEST_REVISION).unwrap();
        fs::write(temp.path().join("src/extra.rs"), "// new input").unwrap();
        let next = Nodekit::load(temp.path(), "native", TEST_REVISION).unwrap();
        assert_eq!(first.version, next.version);
        assert_ne!(first.hash, next.hash);
        fs::remove_file(temp.path().join("src/extra.rs")).unwrap();
        assert_eq!(
            first.hash,
            Nodekit::load(temp.path(), "native", TEST_REVISION)
                .unwrap()
                .hash
        );
        fs::write(temp.path().join("src/main.rs"), "fn main() { panic!() }").unwrap();
        assert_ne!(
            first.hash,
            Nodekit::load(temp.path(), "native", TEST_REVISION)
                .unwrap()
                .hash
        );
    }

    #[test]
    fn only_regular_markdown_is_ignored_under_docs() {
        let root = tempfile::tempdir().unwrap();
        workspace(root.path());
        let before = Nodekit::load(root.path(), "native", TEST_REVISION).unwrap();
        let docs = root.path().join("docs");
        fs::create_dir(&docs).unwrap();
        fs::write(docs.join("INFERENCE.md"), "contract").unwrap();
        assert_eq!(
            before.hash,
            Nodekit::load(root.path(), "native", TEST_REVISION)
                .unwrap()
                .hash
        );
        std::os::unix::fs::symlink("/etc/passwd", docs.join("bad.md")).unwrap();
        assert!(Nodekit::load(root.path(), "native", TEST_REVISION).is_err());
    }

    #[test]
    fn rejects_untracked_build_inputs_and_symlinks() {
        let temp = tempfile::tempdir().unwrap();
        workspace(temp.path());
        std::os::unix::fs::symlink("/etc/passwd", temp.path().join("src/alias")).unwrap();
        assert!(Nodekit::load(temp.path(), "native", TEST_REVISION).is_err());
        fs::remove_file(temp.path().join("src/alias")).unwrap();
        fs::write(temp.path().join("build.rs"), "fn main() {}").unwrap();
        assert!(Nodekit::load(temp.path(), "native", TEST_REVISION).is_err());
    }
}
