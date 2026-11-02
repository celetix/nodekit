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
    source::{capture, run, tool},
};

const CONFIG: &str = "target=x86_64-unknown-linux-gnu\nprofile=release\nlink=glibc-static-pie\ncrt-static=true\nrelocation-model=pic\nlink-self-contained=no\nlinker-features=-lld\nsource-date-epoch=0\nstrip=symbols\n";

// Rust's GNU target selects static PIE for crt-static + PIC. Use the selected
// system GCC/binutils/glibc rather than Rust-provided C objects or a bundled LLD.
pub const TARGET_FLAGS: &[&str] = &[
    "-Ctarget-feature=+crt-static",
    "-Crelocation-model=pic",
    "-Clink-self-contained=no",
    "-Clinker-features=-lld",
];

pub struct Nodekit {
    files: BTreeMap<String, Vec<u8>>,
    version: String,
    hash: String,
}

impl Nodekit {
    pub fn payload(output: &Dependency) -> Result<Payload<'_>> {
        output.expect("nodekit")?;
        check_payload_layout(&output.root().join("payload"))?;
        Ok(output.payload("payload/"))
    }

    pub fn load(root: &Path) -> Result<Self> {
        ensure!(
            fs::symlink_metadata(root.join("src"))?.is_dir(),
            "runtime source root must be a real directory"
        );
        let mut files = BTreeMap::new();
        for name in ["Cargo.toml", "Cargo.lock"] {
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
            files,
            version,
            hash,
        })
    }

    pub fn source_hash(&self) -> &str {
        &self.hash
    }

    fn source_record(&self) -> Result<String> {
        #[derive(Serialize)]
        struct Record<'a> {
            kind: &'static str,
            version: &'a str,
            sha256: &'a str,
            files: BTreeMap<&'a str, String>,
        }
        Ok(toml::to_string_pretty(&Record {
            kind: "workspace",
            version: &self.version,
            sha256: &self.hash,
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

    fn dependencies((): &()) -> Result<BTreeMap<String, String>> {
        Ok(BTreeMap::new())
    }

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
        "nodekit"
    }

    fn source(&self) -> SourceIdentity {
        SourceIdentity::workspace(self.version.clone(), self.hash.clone())
    }

    fn config(&self) -> &'static str {
        CONFIG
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
        // Cargo resolves every workspace member, but only compiles -p nodekit.
        // Copy the checked builder sources for valid workspace metadata; never
        // run cargo from inside an image build.rs or share its target directory.
        context.sources.stage(&workspace)?;
        for (name, bytes) in &self.files {
            let path = workspace.join(name);
            fs::create_dir_all(path.parent().context("missing workspace parent")?)?;
            fs::write(path, bytes)?;
        }
        let cargo = work.join("cargo");
        let target = work.join("target");
        let flags = rustflags(&workspace, &cargo);
        run(tool("/opt/rust/bin/cargo")
            .args([
                "build",
                "--locked",
                "--release",
                "--package",
                "nodekit",
                "--target",
                recipe::RUST_HOST,
            ])
            .arg("--target-dir")
            .arg(&target)
            .current_dir(&workspace)
            .env("PATH", "/opt/rust/bin:/usr/bin:/bin")
            .env("RUSTC", "/opt/rust/bin/rustc")
            .env("CARGO_HOME", &cargo)
            .env("CARGO_ENCODED_RUSTFLAGS", flags)
            .env(
                "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER",
                format!("/usr/bin/{}", context.compiler),
            )
            .env("SOURCE_DATE_EPOCH", "0"))?;
        ensure!(
            fs::read(workspace.join("Cargo.lock"))? == self.files["Cargo.lock"],
            "Cargo modified the committed lock"
        );
        elf::package_static_pie(
            &target.join(recipe::RUST_HOST).join("release/nodekit"),
            &staging.join("payload"),
            "usr/bin/nodekit",
        )?;
        fs::write(staging.join("sources.toml"), self.source_record()?)?;
        fs::write(staging.join("build-options.txt"), CONFIG)?;
        Ok(0)
    }

    fn verify(&self, root: &Path) -> Result<()> {
        ensure!(
            fs::read_to_string(root.join("sources.toml"))? == self.source_record()?,
            "nodekit source receipt mismatch"
        );
        ensure!(
            fs::read_to_string(root.join("build-options.txt"))? == CONFIG,
            "nodekit build policy mismatch"
        );
        let binary = check_payload_layout(&root.join("payload"))?;
        elf::verify_static_pie(&binary)?;
        let executable = binary
            .to_str()
            .context("non-UTF8 nodekit executable path")?;
        let version = capture(tool(executable).arg("--version"))?;
        ensure!(
            version.trim() == format!("nodekit {}", self.version),
            "nodekit version mismatch"
        );
        let help = capture(tool(executable).arg("--help"))?;
        ensure!(
            help.contains("not implemented") && help.contains("blocking placeholder"),
            "scaffold incorrectly advertises runtime readiness"
        );
        let serve = tool(executable).arg("serve").output()?;
        ensure!(
            serve.status.code() == Some(1)
                && String::from_utf8(serve.stderr)?.contains("refusing to start"),
            "unimplemented runtime did not fail closed"
        );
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
fn check_payload_layout(root: &Path) -> Result<PathBuf> {
    let mut path = root.to_owned();
    for name in ["usr", "bin", "nodekit"] {
        ensure!(
            fs::symlink_metadata(&path)?.is_dir(),
            "nodekit payload directory must be regular"
        );
        let entries = fs::read_dir(&path)?.collect::<std::io::Result<Vec<_>>>()?;
        ensure!(
            entries.len() == 1 && entries[0].file_name() == name,
            "nodekit payload must contain only usr/bin/nodekit"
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
            "[package]\nname=\"nodekit\"\nversion=\"0.1.1\"\n[workspace]\nmembers=[]",
        )
        .unwrap();
        fs::write(root.join("Cargo.lock"), "version=4").unwrap();
        fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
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
        let first = Nodekit::load(temp.path()).unwrap();
        fs::write(temp.path().join("src/extra.rs"), "// new input").unwrap();
        let next = Nodekit::load(temp.path()).unwrap();
        assert_eq!(first.version, next.version);
        assert_ne!(first.hash, next.hash);
        fs::remove_file(temp.path().join("src/extra.rs")).unwrap();
        assert_eq!(first.hash, Nodekit::load(temp.path()).unwrap().hash);
        fs::write(temp.path().join("src/main.rs"), "fn main() { panic!() }").unwrap();
        assert_ne!(first.hash, Nodekit::load(temp.path()).unwrap().hash);
    }

    #[test]
    fn rejects_untracked_build_inputs_and_symlinks() {
        let temp = tempfile::tempdir().unwrap();
        workspace(temp.path());
        std::os::unix::fs::symlink("/etc/passwd", temp.path().join("src/alias")).unwrap();
        assert!(Nodekit::load(temp.path()).is_err());
        fs::remove_file(temp.path().join("src/alias")).unwrap();
        fs::write(temp.path().join("build.rs"), "fn main() {}").unwrap();
        assert!(Nodekit::load(temp.path()).is_err());
    }
}
