use std::{collections::BTreeMap, fs, path::Path};

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};

use crate::{
    components::{EnvironmentCheck, EnvironmentReport, RecipeInput, Requirements},
    manifest::BuildPins,
};

pub const PLATFORM: &str = "linux/amd64";
pub const RUST_HOST: &str = "x86_64-unknown-linux-gnu";

// Compiler selection is implementation policy; its bytes/version are bound by
// the buildpack image digest. No ambient cc, newest-version choice or fallback.
pub const COMPILER: &str = "gcc-14";

// Only common build infrastructure. Producers declare their own code/configs
// through Component; never scan ambient checkout files or maintain their list here.
const COMMON_INPUTS: &[RecipeInput] = &[
    ("Cargo.toml", include_bytes!("../../Cargo.toml")),
    ("Cargo.lock", include_bytes!("../../Cargo.lock")),
    ("image/Cargo.toml", include_bytes!("../Cargo.toml")),
    ("image/Dockerfile", include_bytes!("../Dockerfile")),
    ("image/src/apt.rs", include_bytes!("apt.rs")),
    ("image/src/main.rs", include_bytes!("main.rs")),
    ("image/src/manifest.rs", include_bytes!("manifest.rs")),
    ("image/src/recipe.rs", include_bytes!("recipe.rs")),
    ("image/src/docker.rs", include_bytes!("docker.rs")),
    ("image/src/environment.rs", include_bytes!("environment.rs")),
    (
        "image/src/components/mod.rs",
        include_bytes!("components/mod.rs"),
    ),
    ("image/src/source.rs", include_bytes!("source.rs")),
];

pub struct Recipe {
    pub base_image: String,
    pub compiler: String,
    pub dependencies: BTreeMap<String, String>,
    pub sources: Sources,
    environment_checks: Vec<EnvironmentCheck>,
}

impl Recipe {
    pub fn resolve(build: &BuildPins, requirements: &[Requirements]) -> Result<Self> {
        let mut dependencies = BTreeMap::new();
        for requirement in requirements {
            merge(&mut dependencies, &requirement.dependencies)?;
        }

        Ok(Self {
            base_image: format!("buildpack-deps@sha256:{}", build.image.sha256),
            compiler: COMPILER.to_owned(),
            dependencies,
            sources: Sources::new(requirements)?,
            environment_checks: requirements.iter().map(|r| r.check_environment).collect(),
        })
    }

    pub fn check_components(&self) -> Result<EnvironmentReport> {
        let mut reports = BTreeMap::new();
        for check in &self.environment_checks {
            for (name, report) in check(&self.compiler)? {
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
        for (name, version) in &self.dependencies {
            list.push_str(name);
            list.push('=');
            list.push_str(version);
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

pub fn require_exact(
    pins: &BTreeMap<String, String>,
    required: &[&str],
    scope: &str,
) -> Result<()> {
    for name in required {
        ensure!(
            pins.contains_key(*name),
            "missing {scope} version pin: {name}"
        );
    }
    for name in pins.keys() {
        ensure!(
            required.contains(&name.as_str()),
            "recipe does not use {scope} dependency: {name}"
        );
    }

    Ok(())
}

fn merge(into: &mut BTreeMap<String, String>, pins: &BTreeMap<String, String>) -> Result<()> {
    for (name, version) in pins {
        if let Some(existing) = into.get(name) {
            ensure!(
                existing == version,
                "conflicting dependency versions: {name}"
            );
        } else {
            into.insert(name.clone(), version.clone());
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{manifest::Manifest, prepare};

    const INPUT: &[u8] = include_bytes!("../../manifest.toml");

    #[test]
    fn dependency_scopes_resolve_only_image_additions() {
        let manifest = Manifest::parse(INPUT).unwrap();
        let recipe = prepare(&manifest).unwrap();
        let mut expected = BTreeMap::new();
        for pins in [
            &manifest.components.kernel.dependencies,
            &manifest.components.busybox.dependencies,
            &manifest.assembly.dependencies,
        ] {
            merge(&mut expected, pins).unwrap();
        }
        assert_eq!(recipe.dependencies, expected);
        assert_eq!(recipe.dependencies.len(), 9);
        assert!(manifest.components.busybox.dependencies.is_empty());
        assert!(!recipe.dependencies.contains_key("musl"));
        assert!(!recipe.dependencies.contains_key("glibc"));
        assert_eq!(recipe.dependencies["fdisk"], "2.41.5-0+deb13u1");
        for package in ["musl-dev", "musl-tools", "libelf", "devmapper"] {
            assert!(!recipe.dependencies.contains_key(package));
        }
        assert_eq!(recipe.compiler, "gcc-14");
        let list = recipe.dependency_list();
        let names = list
            .lines()
            .map(|line| line.split_once('=').unwrap().0)
            .collect::<Vec<_>>();
        assert!(names.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn assembly_tools_are_exact_pins_not_guest_packages_or_recipe_selectors() {
        let mut manifest = Manifest::parse(INPUT).unwrap();
        let dependencies = &prepare(&manifest).unwrap().dependencies;
        for package in [
            "fdisk",
            "dosfstools",
            "mtools",
            "systemd-boot-efi",
            "systemd-ukify",
        ] {
            assert!(dependencies.contains_key(package));
        }
        manifest.assembly.dependencies.remove("fdisk");
        assert!(prepare(&manifest).is_err());
        let mut manifest = Manifest::parse(INPUT).unwrap();
        manifest
            .assembly
            .dependencies
            .insert("unused-tool".into(), "1.0".into());
        assert!(prepare(&manifest).is_err());
    }

    #[test]
    fn image_binds_compiler_without_duplicate_package_pins_or_selectors() {
        let manifest = Manifest::parse(INPUT).unwrap();
        let recipe = prepare(&manifest).unwrap();
        assert_eq!(recipe.compiler, COMPILER);
        assert_eq!(
            recipe.base_image,
            format!("buildpack-deps@sha256:{}", manifest.build.image.sha256)
        );
        for extra in [
            "[build.packages]\ngcc-14 = \"14.2.0-19\"\n",
            "[build.base]\nsha256 = \"old\"\n",
        ] {
            assert!(
                Manifest::parse(
                    format!("{}{extra}", std::str::from_utf8(INPUT).unwrap()).as_bytes()
                )
                .is_err()
            );
        }
    }

    #[test]
    fn recipes_own_dependencies_not_manifest_package_additions() {
        let mut manifest = Manifest::parse(INPUT).unwrap();
        manifest
            .components
            .kernel
            .dependencies
            .insert("openssh-server".into(), "1".into());
        assert!(prepare(&manifest).is_err());
        let mut manifest = Manifest::parse(INPUT).unwrap();
        let pin = manifest
            .components
            .kernel
            .dependencies
            .remove("bc")
            .unwrap();
        manifest
            .components
            .busybox
            .dependencies
            .insert("bc".into(), pin);
        assert!(prepare(&manifest).is_err());
    }

    #[test]
    fn conflicting_versions_never_choose_a_newest_winner() {
        let mut merged = BTreeMap::from([("shared".into(), "1".into())]);
        merge(
            &mut merged,
            &BTreeMap::from([("shared".into(), "1".into())]),
        )
        .unwrap();
        assert!(
            merge(
                &mut merged,
                &BTreeMap::from([("shared".into(), "2".into())])
            )
            .is_err()
        );
        assert_eq!(merged["shared"], "1");
        let mut manifest = Manifest::parse(INPUT).unwrap();
        manifest
            .assembly
            .dependencies
            .insert("libssl-dev".into(), "3.5.6-1".into());
        assert!(prepare(&manifest).is_err());
    }

    #[test]
    fn live_sources_retain_signature_and_expiry_checks() {
        let sources = crate::apt::sources();
        assert_eq!(sources.matches("Signed-By:").count(), 2);
        assert!(sources.contains("trixie-security"));
        assert!(sources.contains("deb.debian.org"));
        assert!(!sources.contains("snapshot"));
        assert!(!sources.contains("trusted=yes"));
        assert!(!sources.contains("Check-Valid-Until: no"));
    }

    #[test]
    fn staged_layout_separates_components_from_final_assembly() {
        let sources = prepare(&Manifest::parse(INPUT).unwrap()).unwrap().sources;
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        sources.verify(workspace).unwrap();
        let staged = tempfile::tempdir().unwrap();
        sources.stage(staged.path()).unwrap();
        sources.verify(staged.path()).unwrap();
        assert_eq!(sources.files.len(), 29);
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
        for name in ["mod", "busybox", "init", "kernel", "nodekit"] {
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
            dependencies: BTreeMap::new(),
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
        assert_eq!(recipe.check_components().unwrap()["fixture"], "gcc-14");
        let mut recipe = recipe;
        recipe.environment_checks.push(recipe.environment_checks[0]);
        assert!(recipe.check_components().is_err());
    }
}
