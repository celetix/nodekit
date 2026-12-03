use std::{collections::BTreeMap, fs, path::Path};

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};

use crate::{
    components::{EnvironmentCheck, EnvironmentReport, RecipeInput, Requirements},
    manifest::{BuildPins, PackagePin},
};

pub const PLATFORM: &str = "x86_64-linux";
pub const RUST_HOST: &str = "x86_64-unknown-linux-gnu";

// Executable contract of the current GCC/glibc build recipes, not a package pin.
pub const COMPILER: &str = "gcc";

// Only common build infrastructure. Producers declare their own code/configs
// through Component; never scan ambient checkout files or maintain their list here.
const COMMON_INPUTS: &[RecipeInput] = &[
    ("Cargo.toml", include_bytes!("../../Cargo.toml")),
    ("Cargo.lock", include_bytes!("../../Cargo.lock")),
    ("image/Cargo.toml", include_bytes!("../Cargo.toml")),
    (
        "image/src/nix/renderer.rs",
        include_bytes!("nix/renderer.rs"),
    ),
    ("image/src/nix.rs", include_bytes!("nix.rs")),
    (
        "image/src/nix/discovery.rs",
        include_bytes!("nix/discovery.rs"),
    ),
    ("image/src/main.rs", include_bytes!("main.rs")),
    ("image/src/target.rs", include_bytes!("target.rs")),
    ("image/src/build.rs", include_bytes!("build.rs")),
    ("image/src/cache.rs", include_bytes!("cache.rs")),
    ("image/src/verify.rs", include_bytes!("verify.rs")),
    (
        "image/src/providers/mod.rs",
        include_bytes!("providers/mod.rs"),
    ),
    (
        "crates/attestation/Cargo.toml",
        include_bytes!("../../crates/attestation/Cargo.toml"),
    ),
    (
        "crates/attestation/src/lib.rs",
        include_bytes!("../../crates/attestation/src/lib.rs"),
    ),
    (
        "crates/attestation/src/tdx/mod.rs",
        include_bytes!("../../crates/attestation/src/tdx/mod.rs"),
    ),
    (
        "crates/attestation/src/tdx/mrtd.rs",
        include_bytes!("../../crates/attestation/src/tdx/mrtd.rs"),
    ),
    (
        "crates/attestation/src/tdx/rtmr.rs",
        include_bytes!("../../crates/attestation/src/tdx/rtmr.rs"),
    ),
    (
        "crates/attestation/src/snp.rs",
        include_bytes!("../../crates/attestation/src/snp.rs"),
    ),
    ("image/src/manifest.rs", include_bytes!("manifest.rs")),
    ("image/src/recipe.rs", include_bytes!("recipe.rs")),
    ("image/src/environment.rs", include_bytes!("environment.rs")),
    (
        "image/src/components/mod.rs",
        include_bytes!("components/mod.rs"),
    ),
    ("image/src/source.rs", include_bytes!("source.rs")),
];

pub struct Recipe {
    pub compiler: String,
    pub packages: Vec<PackagePin>,
    pub sources: Sources,
    environment_checks: Vec<EnvironmentCheck>,
}

impl Recipe {
    pub fn resolve(build: &BuildPins, requirements: &[Requirements]) -> Result<Self> {
        Ok(Self {
            compiler: COMPILER.to_owned(),
            packages: build.packages.clone(),
            sources: Sources::new(requirements)?,
            environment_checks: requirements.iter().map(|r| r.check_environment).collect(),
        })
    }

    pub fn check_components(&self) -> Result<EnvironmentReport> {
        let mut reports = BTreeMap::new();
        for check in &self.environment_checks {
            let compiler = crate::environment::inventory()
                .map_or(self.compiler.as_str(), |tools| tools.tools["gcc"].as_str());
            for (name, report) in check(compiler)? {
                ensure!(
                    reports.insert(name, report).is_none(),
                    "duplicate environment report: {name}"
                );
            }
        }
        Ok(reports)
    }

    pub fn dependency_list(&self) -> String {
        let mut list = String::new();
        for package in &self.packages {
            list.push_str(package.attribute());
            if package.static_link() {
                list.push_str(";linkage=static");
            }
            list.push('\n');
        }

        list
    }
}

#[derive(Clone)]
pub struct Sources {
    files: BTreeMap<&'static str, &'static [u8]>,
}

impl Sources {
    pub fn new(requirements: &[Requirements]) -> Result<Self> {
        let mut files = BTreeMap::new();
        for &(name, bytes) in COMMON_INPUTS
            .iter()
            .chain(crate::providers::implementation_inputs())
            .chain(requirements.iter().flat_map(|r| &r.inputs))
        {
            ensure!(
                !name.is_empty()
                    && name
                        .split('/')
                        .all(|p| !p.is_empty() && p != "." && p != "..")
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"/._+-".contains(&b)),
                "unsafe recipe input: {name}"
            );
            if let Some(previous) = files.insert(name, bytes) {
                ensure!(previous == bytes, "conflicting recipe input: {name}");
            }
        }
        Ok(Self { files })
    }

    pub fn verify(&self, root: &Path) -> Result<()> {
        for (name, expected) in &self.files {
            let path = root.join(name);
            ensure!(
                fs::symlink_metadata(&path)?.is_file(),
                "recipe input is not regular: {name}"
            );
            let actual = fs::read(&path).with_context(|| format!("read recipe source {name}"))?;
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

/// Shared mechanics plus producer-declared code/helpers, not all producers.
/// Selected config and source bytes retain their separate key fields.
pub fn component_hash(implementation: &[RecipeInput]) -> String {
    let mut hash = Sha256::new();
    hash_field(&mut hash, b"nodekit:component-recipe:v1");
    // Preparation has already rejected conflicting declarations. Shared helpers
    // occur once, independent of the order in which consumers declare them.
    let inputs = COMMON_INPUTS
        .iter()
        .chain(implementation)
        .copied()
        .collect::<BTreeMap<_, _>>();
    for (name, content) in inputs {
        hash_field(&mut hash, name.as_bytes());
        hash_field(&mut hash, content);
    }
    format!("{:x}", hash.finalize())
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
    use crate::{manifest::Manifest, prepare};

    const INPUT: &[u8] = include_bytes!("../../manifest.toml");

    #[test]
    fn packages_are_preserved_in_order_without_component_requirements() {
        let mut manifest = Manifest::parse(INPUT).unwrap();
        assert_eq!(
            prepare(&manifest).unwrap().packages,
            manifest.build.packages
        );
        // Removal is not a recipe-layer dependency error. The actual build
        // system/linker must diagnose missing libraries; no auto-reinsertion.
        manifest
            .build
            .packages
            .retain(|p| p.attribute() != "libcap_ng");
        manifest
            .build
            .packages
            .push(PackagePin::Attribute("hello".into()));
        let recipe = prepare(&manifest).unwrap();
        assert_eq!(recipe.packages, manifest.build.packages);
        assert!(!recipe.packages.iter().any(|p| p.attribute() == "libcap_ng"));
        assert_eq!(recipe.packages.last().unwrap().attribute(), "hello");
        assert_eq!(recipe.compiler, COMPILER);
    }

    #[test]
    fn components_do_not_accept_package_role_tables() {
        for scope in [
            "assembly",
            "components.kernel",
            "components.busybox",
            "components.setpriv",
        ] {
            let text = format!(
                "{}\n[{scope}.dependencies]\nextra = '1'\n",
                std::str::from_utf8(INPUT).unwrap()
            );
            assert!(Manifest::parse(text.as_bytes()).is_err());
        }
    }

    #[test]
    fn nix_definition_is_part_of_the_verified_source_receipt() {
        let sources = prepare(&Manifest::parse(INPUT).unwrap()).unwrap().sources;
        assert!(!sources.files.contains_key("image/environment.nix"));
        assert!(sources.files.contains_key("image/src/nix/renderer.rs"));
        assert!(sources.files.contains_key("image/src/nix.rs"));
        assert!(!sources.files.contains_key("image/Dockerfile"));
    }

    #[test]
    fn staged_layout_separates_components_from_final_assembly() {
        let sources = prepare(&Manifest::parse(INPUT).unwrap()).unwrap().sources;
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        sources.verify(workspace).unwrap();
        let staged = tempfile::tempdir().unwrap();
        sources.stage(staged.path()).unwrap();
        sources.verify(staged.path()).unwrap();
        assert_eq!(sources.files.len(), 55);
        assert!(sources.files.contains_key("image/src/target.rs"));
        assert!(sources.files.contains_key("image/src/nix/discovery.rs"));
        assert!(sources.files.contains_key("src/providers/gcp/expected.rs"));
        assert!(sources.files.contains_key("image/src/verify.rs"));
        assert!(sources.files.contains_key("image/src/cache.rs"));
        for variant in ["init", "dhcp", "ntpd"] {
            assert!(
                sources
                    .files
                    .contains_key(format!("image/config/busybox/{variant}.config").as_str())
            );
        }
        assert!(
            !sources
                .files
                .keys()
                .any(|path| path.contains("runtime.config") || path.contains("dhcp-tools.config"))
        );
        for name in ["mod", "busybox", "init", "kernel", "nodekit", "setpriv"] {
            let path = format!("image/src/components/{name}.rs");
            assert_eq!(
                fs::read(staged.path().join(&path)).unwrap(),
                fs::read(workspace.join(path)).unwrap()
            );
            let old_name = if name == "mod" { "component" } else { name };
            for root in [workspace, staged.path()] {
                assert!(!root.join(format!("image/src/{old_name}.rs")).exists());
            }
        }
        for (name, expected) in &sources.files {
            assert_eq!(fs::read(staged.path().join(name)).unwrap(), *expected);
        }
        for root in [workspace, staged.path()] {
            assert!(root.join("image/src/assembly.rs").is_file());
            assert!(!root.join("image/src/components/assembly.rs").exists());
            assert!(!root.join("image/src/components/kconfig.rs").exists());
            assert!(root.join("image/src/providers/gcp/mod.rs").is_file());
            assert!(root.join("image/src/providers/gcp/boot.rs").is_file());
            assert!(root.join("image/src/providers/gcp/acpi.rs").is_file());
            assert!(root.join("image/src/providers/gcp/aml.rs").is_file());
            assert!(root.join("image/src/providers/gcp/binding.rs").is_file());
            assert!(root.join("image/src/providers/gcp/event_log.rs").is_file());
            assert!(root.join("src/providers/gcp.rs").is_file());
            assert!(
                !root
                    .join("image/src/providers/gcp/configuration.rs")
                    .exists()
            );
            assert!(!root.join("image/src/gcp_uefi.rs").exists());
        }
    }

    #[test]
    fn source_receipt_covers_every_declared_input_and_detects_drift() {
        let sources = prepare(&Manifest::parse(INPUT).unwrap()).unwrap().sources;
        assert!(crate::manifest::is_sha256(&sources.hash()));
        let root = tempfile::tempdir().unwrap();
        sources.stage(root.path()).unwrap();
        for (name, bytes) in &sources.files {
            let path = root.path().join(name);
            fs::write(&path, "changed").unwrap();
            assert!(sources.verify(root.path()).is_err(), "{name}");
            fs::remove_file(&path).unwrap();
            assert!(sources.verify(root.path()).is_err(), "{name}");
            fs::write(&path, bytes).unwrap();
        }
        sources.verify(root.path()).unwrap();
        fs::remove_file(root.path().join("image/config/kernel.config")).unwrap();
        std::os::unix::fs::symlink(
            workspace_config(),
            root.path().join("image/config/kernel.config"),
        )
        .unwrap();
        assert!(sources.verify(root.path()).is_err());
    }

    fn workspace_config() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("config/kernel.config")
    }

    fn declaration(inputs: Vec<RecipeInput>) -> Requirements {
        Requirements {
            inputs,
            check_environment: |_| Ok(BTreeMap::new()),
        }
    }

    #[test]
    fn source_collection_deduplicates_shared_inputs_but_rejects_conflicts_and_unsafe_paths() {
        let one = declaration(vec![("fixture/a.rs", b"a"), ("fixture/b.rs", b"b")]);
        let expected = Sources::new(&[one]).unwrap().hash();
        let reversed = declaration(vec![
            ("fixture/b.rs", b"b"),
            ("fixture/a.rs", b"a"),
            ("fixture/a.rs", b"a"),
        ]);
        assert_eq!(expected, Sources::new(&[reversed]).unwrap().hash());
        let conflicting = declaration(vec![("fixture/a.rs", b"a"), ("fixture/a.rs", b"b")]);
        assert!(Sources::new(&[conflicting]).is_err());
        for path in ["/absolute", "../outside", "a/../b", "a//b", "a/./b", ""] {
            assert!(Sources::new(&[declaration(vec![(path, b"data")])]).is_err());
        }
    }

    #[test]
    fn preparation_does_not_execute_probes_and_internal_checks_propagate_failure() {
        let manifest = Manifest::parse(INPUT).unwrap();
        let mut requirement = declaration(vec![]);
        requirement.check_environment = |_| anyhow::bail!("fixture probe failed");
        let recipe = Recipe::resolve(&manifest.build, &[requirement]).unwrap();
        assert!(
            recipe
                .check_components()
                .unwrap_err()
                .to_string()
                .contains("fixture probe failed")
        );

        let mut requirement = declaration(vec![]);
        requirement.check_environment =
            |compiler| Ok(BTreeMap::from([("fixture", compiler.to_owned())]));
        let recipe = Recipe::resolve(&manifest.build, &[requirement]).unwrap();
        assert_eq!(recipe.check_components().unwrap()["fixture"], "gcc");
        let mut recipe = recipe;
        recipe.environment_checks.push(recipe.environment_checks[0]);
        assert!(recipe.check_components().is_err());
    }
}
