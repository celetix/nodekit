use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::Serialize;
use sha2::{Digest, Sha256};

use super::{BuildContext, Component, Dependency, Payload, RecipeInput, SourceIdentity};
use crate::{
    elf, recipe,
    source::{run, tool},
};

// Temporary fixture value, not a verified repository revision or an approval.
pub const TEST_REVISION: &str = "00000000";

const CONFIG: &str = "embedded-inputs=manifest,provider,revision\ntarget=x86_64-unknown-linux-gnu\nprofile=release\nattestation-modules=tdx,snp\nattestation-selection=concrete-types\nlink=glibc-static-pie\ncrt-static=true\nrelocation-model=pic\nlink-self-contained=no\nlinker-features=-lld\nopenssl=environment-static\nsource-date-epoch=0\nstrip=symbols\n";

// Rust's GNU target selects static PIE for crt-static + PIC. Use the selected
// system GCC/binutils/glibc rather than Rust-provided C objects or a bundled LLD.
pub const TARGET_FLAGS: &[&str] = &[
    "-Ctarget-feature=+crt-static",
    "-Crelocation-model=pic",
    "-Clink-self-contained=no",
    "-Clinker-features=-lld",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Program {
    Node,
    Ca,
    Image,
}

impl Program {
    pub fn name(self) -> &'static str {
        match self {
            Self::Node => "nodekit",
            Self::Ca => "ca",
            Self::Image => "image",
        }
    }

    fn package(self) -> &'static str {
        match self {
            Self::Node | Self::Ca => "nodekit",
            Self::Image => "image",
        }
    }
}

const IMAGE_CONFIG: &str = "embedded-inputs=declared-image-recipe\ntarget=x86_64-unknown-linux-gnu\nprofile=release\nlink=glibc-static-pie\ncrt-static=true\nrelocation-model=pic\nlink-self-contained=no\nlinker-features=-lld\nopenssl=environment-static\nsource-date-epoch=0\nstrip=symbols\n";

#[derive(Clone)]
pub struct Nodekit {
    program: Program,
    builder_sources: Option<recipe::Sources>,
    files: BTreeMap<String, Vec<u8>>,
    version: String,
    hash: String,
    provider: String,
    revision: String,
}

impl Nodekit {
    pub fn payload(output: &Dependency) -> Result<Payload<'_>> {
        Self::program_payload(output, Program::Node)
    }

    pub fn program_payload(output: &Dependency, program: Program) -> Result<Payload<'_>> {
        output.expect(program.name())?;
        check_program_layout(&output.root().join("payload"), program)?;
        Ok(output.payload("payload/"))
    }

    /// Select a concrete workspace executable, binding every builder-side input
    /// used by CA's discovery module or by the image executable itself.
    pub fn select(mut self, program: Program, sources: &recipe::Sources) -> Self {
        self.program = program;
        self.builder_sources = (program != Program::Node).then(|| sources.clone());
        if program == Program::Image {
            self.version = env!("CARGO_PKG_VERSION").into();
        }
        self
    }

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
        let hash = snapshot_hash(&files);
        Ok(Self {
            program: Program::Node,
            builder_sources: None,
            files,
            version,
            hash,
            provider: provider.into(),
            revision: revision.into(),
        })
    }

    /// Apply exact candidate recipe bytes to a captured local source tree.
    /// Parsing a manifest does not authorize its package/overlay source pins.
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

    fn input_hash(&self) -> String {
        let mut hash = Sha256::new();
        recipe::hash_field(&mut hash, b"nodekit:executable-inputs:v2");
        recipe::hash_field(&mut hash, self.program.name().as_bytes());
        if let Some(sources) = &self.builder_sources {
            recipe::hash_field(&mut hash, sources.hash().as_bytes());
        }
        recipe::hash_field(&mut hash, self.hash.as_bytes());
        recipe::hash_field(&mut hash, self.provider.as_bytes());
        recipe::hash_field(&mut hash, self.revision.as_bytes());
        format!("{:x}", hash.finalize())
    }

    fn compile_environment(&self, command: &mut std::process::Command) {
        command
            .env("NODEKIT_PROVIDER", &self.provider)
            .env("NODEKIT_REVISION", &self.revision);
    }

    fn verify_embedded(&self, bytes: &[u8]) -> Result<()> {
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

    pub fn stage(&self, root: &Path, sources: &recipe::Sources) -> Result<()> {
        sources.stage(root)?;
        for (name, bytes) in &self.files {
            let path = root.join(name);
            fs::create_dir_all(path.parent().context("missing workspace parent")?)?;
            fs::write(path, bytes)?;
        }
        Ok(())
    }

    fn source_record(&self) -> Result<String> {
        #[derive(Serialize)]
        struct Record<'a> {
            kind: &'static str,
            program: &'static str,
            builder_sha256: Option<String>,
            version: &'a str,
            sha256: String,
            workspace_sha256: &'a str,
            provider: &'a str,
            revision: &'a str,
            files: BTreeMap<&'a str, String>,
        }
        Ok(toml::to_string_pretty(&Record {
            kind: "workspace",
            program: self.program.name(),
            builder_sha256: self.builder_sources.as_ref().map(recipe::Sources::hash),
            version: &self.version,
            sha256: self.input_hash(),
            workspace_sha256: &self.hash,
            provider: &self.provider,
            revision: &self.revision,
            files: self
                .files
                .iter()
                .map(|(path, bytes)| (path.as_str(), recipe::sha256(bytes)))
                .collect(),
        })?)
    }
}

impl Component for Nodekit {
    type Pins = ();

    fn implementation_inputs() -> Vec<RecipeInput> {
        vec![
            (
                "image/src/components/nodekit.rs",
                include_bytes!("nodekit.rs"),
            ),
            ("image/src/elf.rs", include_bytes!("../elf.rs")),
        ]
    }

    fn name(&self) -> &'static str {
        self.program.name()
    }

    fn source(&self) -> SourceIdentity {
        SourceIdentity::workspace(self.version.clone(), self.input_hash())
    }

    fn config(&self) -> &'static str {
        match self.program {
            Program::Node | Program::Ca => CONFIG,
            Program::Image => IMAGE_CONFIG,
        }
    }

    fn outputs(&self) -> &'static [&'static str] {
        &["payload", "sources.toml", "build-options.txt"]
    }

    fn compile(&self, context: &BuildContext, work: &Path, staging: &Path) -> Result<u64> {
        let workspace = work.join("workspace");
        if workspace.exists() {
            fs::remove_dir_all(&workspace)?;
        }
        fs::create_dir(&workspace)?;
        // Compile exactly the selected executable. In particular, compiling image
        // must not execute its image pipeline or share the launcher's target dir.
        if let Some(sources) = &self.builder_sources {
            ensure!(
                sources.hash() == context.sources.hash(),
                "builder source selection changed"
            );
        }
        self.stage(&workspace, &context.sources)?;
        let cargo = work.join("cargo");
        fs::create_dir_all(&cargo)?;
        fs::copy(
            context.state.join("vendor-config.toml"),
            cargo.join("config.toml"),
        )?;
        let target = work.join("target");
        let native_flags = format!(
            "-ffile-prefix-map={}=/usr/src/nodekit-build -ffile-prefix-map={}=/usr/src/nodekit -ffile-prefix-map={}=/usr/src/vendor",
            work.display(),
            workspace.display(),
            context.state.join("vendor").display()
        );
        let mut command = tool("cargo");
        self.compile_environment(&mut command);
        run(command
            .args([
                "build",
                "--frozen",
                "--release",
                "--package",
                self.program.package(),
                "--bin",
                self.program.name(),
                "--target",
                recipe::RUST_HOST,
            ])
            .arg("--target-dir")
            .arg(&target)
            .current_dir(&workspace)
            .env("RUSTC", &crate::environment::inventory()?.tools["rustc"])
            .env("CARGO_HOME", &cargo)
            .env(
                "CARGO_ENCODED_RUSTFLAGS",
                format!(
                    "--remap-path-prefix={}=/usr/src/nodekit-build\x1f{}\x1f--remap-path-prefix={}=/usr/src/vendor",
                    work.display(),
                    rustflags(&workspace, &cargo),
                    context.state.join("vendor").display()
                ),
            )
            .env("CC", &context.compiler)
            .env("CXX", "g++")
            .env("CFLAGS", &native_flags)
            .env("CXXFLAGS", &native_flags)
            // Use the environment's thread-enabled OpenSSL archives if selected.
            // Vendored Configure treats GNU -static as disabling OpenSSL threads.
            .env("OPENSSL_STATIC", "1")
            .env(
                "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER",
                &context.compiler,
            )
            .env("SOURCE_DATE_EPOCH", "0"))?;
        ensure!(
            fs::read(workspace.join("Cargo.lock"))? == self.files["Cargo.lock"],
            "Cargo modified the committed lock"
        );
        elf::package_static_pie(
            &target
                .join(recipe::RUST_HOST)
                .join("release")
                .join(self.program.name()),
            &staging.join("payload"),
            &format!("usr/bin/{}", self.program.name()),
        )?;
        fs::write(staging.join("sources.toml"), self.source_record()?)?;
        fs::write(staging.join("build-options.txt"), self.config())?;
        Ok(0)
    }

    fn verify(&self, root: &Path) -> Result<()> {
        ensure!(
            fs::read_to_string(root.join("sources.toml"))? == self.source_record()?,
            "nodekit source receipt mismatch"
        );
        ensure!(
            fs::read_to_string(root.join("build-options.txt"))? == self.config(),
            "workspace executable build policy mismatch"
        );
        let binary = check_program_layout(&root.join("payload"), self.program)?;
        elf::verify_static_pie(&binary)?;
        let bytes = fs::read(binary)?;
        if self.program == Program::Image {
            self.builder_sources
                .as_ref()
                .context("missing image recipe snapshot")?
                .verify_embedded(&bytes)?;
        } else {
            self.verify_embedded(&bytes)?;
        }
        // Do not execute the payload: it requires a TSM slot and starts a server.
        // Embedded bytes are input hints, not proof of provider identity or approval.
        Ok(())
    }
}

fn rustflags(workspace: &Path, cargo: &Path) -> String {
    [
        format!(
            "--remap-path-prefix={}=/usr/src/nodekit",
            workspace.display()
        ),
        format!("--remap-path-prefix={}=/usr/src/cargo", cargo.display()),
        "-Cdebuginfo=0".into(),
        "-Cstrip=symbols".into(),
    ]
    .into_iter()
    .chain(TARGET_FLAGS.iter().map(|flag| (*flag).to_owned()))
    .collect::<Vec<_>>()
    .join("\x1f")
}

// A static runtime contributes exactly one executable, never a loader/library
// closure. Check both freshly built output and the producer's assembly handoff.
#[cfg(test)]
fn check_payload_layout(root: &Path) -> Result<PathBuf> {
    check_program_layout(root, Program::Node)
}

fn check_program_layout(root: &Path, program: Program) -> Result<PathBuf> {
    let mut path = root.to_owned();
    for name in ["usr", "bin", program.name()] {
        ensure!(
            fs::symlink_metadata(&path)?.is_dir(),
            "nodekit payload directory must be regular"
        );
        let entries = fs::read_dir(&path)?.collect::<std::io::Result<Vec<_>>>()?;
        ensure!(
            entries.len() == 1 && entries[0].file_name() == name,
            "executable payload must contain only usr/bin/{}",
            program.name()
        );
        path.push(name);
    }
    let metadata = fs::symlink_metadata(&path)?;
    ensure!(
        metadata.is_file() && metadata.permissions().mode() & 0o7777 == 0o755,
        "nodekit executable must be regular mode 0755"
    );
    Ok(path)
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
#[path = "../../../tests/image/nodekit_workspace.rs"]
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
            .stage(staged.path(), &recipe::Sources::new(&[]).unwrap())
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
    fn metadata_overrides_command_environment_and_is_bound_to_receipts() {
        let root = tempfile::tempdir().unwrap();
        workspace(root.path());
        let runtime = Nodekit::load(root.path(), "gcp", TEST_REVISION).unwrap();
        let mut command = std::process::Command::new("not-executed");
        command
            .env("NODEKIT_PROVIDER", "poison-provider")
            .env("NODEKIT_REVISION", "poison-revision");
        runtime.compile_environment(&mut command);
        let environment = command.get_envs().collect::<BTreeMap<_, _>>();
        assert_eq!(
            environment[std::ffi::OsStr::new("NODEKIT_PROVIDER")],
            Some(std::ffi::OsStr::new("gcp"))
        );
        assert_eq!(
            environment[std::ffi::OsStr::new("NODEKIT_REVISION")],
            Some(std::ffi::OsStr::new(TEST_REVISION))
        );
        let record: toml::Value = toml::from_str(&runtime.source_record().unwrap()).unwrap();
        assert_eq!(record["provider"].as_str(), Some("gcp"));
        assert_eq!(record["revision"].as_str(), Some(TEST_REVISION));
        assert_eq!(
            record["sha256"].as_str(),
            Some(runtime.source().sha256.as_str())
        );
        assert_eq!(
            record["workspace_sha256"].as_str(),
            Some(runtime.source_hash())
        );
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
    fn static_pie_flags_preserve_remapping_and_use_the_image_c_toolchain() {
        let flags = rustflags(Path::new("/work space"), Path::new("/cargo"));
        let flags = flags.split('\x1f').collect::<Vec<_>>();
        for expected in [
            "-Ctarget-feature=+crt-static",
            "-Crelocation-model=pic",
            "-Clink-self-contained=no",
            "-Clinker-features=-lld",
            "-Cstrip=symbols",
            "--remap-path-prefix=/work space=/usr/src/nodekit",
        ] {
            assert!(flags.contains(&expected));
        }
        assert!(CONFIG.contains("link=glibc-static-pie\n"));
    }

    #[test]
    fn payload_excludes_loaders_libraries_aliases_and_wrong_modes() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        fs::create_dir_all(root.join("usr/bin")).unwrap();
        let binary = root.join("usr/bin/nodekit");
        fs::write(&binary, "fixture, not a compiled ELF").unwrap();
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(check_payload_layout(root).unwrap(), binary);
        fs::create_dir(root.join("lib64")).unwrap();
        assert!(check_payload_layout(root).is_err());
        fs::remove_dir(root.join("lib64")).unwrap();
        for mode in [0o644, 0o4755] {
            fs::set_permissions(&binary, fs::Permissions::from_mode(mode)).unwrap();
            assert!(check_payload_layout(root).is_err());
        }
        fs::remove_file(&binary).unwrap();
        std::os::unix::fs::symlink("/bin/sh", &binary).unwrap();
        assert!(check_payload_layout(root).is_err());
        fs::remove_file(&binary).unwrap();
        fs::remove_dir(root.join("usr/bin")).unwrap();
        std::os::unix::fs::symlink("/bin", root.join("usr/bin")).unwrap();
        assert!(check_payload_layout(root).is_err());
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
