pub mod busybox;
pub mod dhcpcd;
pub mod init;
pub mod kernel;
pub mod nodekit;

use std::{
    collections::BTreeMap,
    env,
    fs::{self, File},
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{manifest::SourcePins, recipe};

pub type RecipeInput = (&'static str, &'static [u8]);
pub type EnvironmentReport = BTreeMap<&'static str, String>;
pub type EnvironmentCheck = fn(&str) -> Result<EnvironmentReport>;

// Shared Kconfig parsing/checking; each producer still owns its config policy.
fn config_values(text: &str) -> Result<BTreeMap<String, String>> {
    let mut values = BTreeMap::new();
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let pair = if let Some(value) = line
            .strip_prefix("# ")
            .and_then(|s| s.strip_suffix(" is not set"))
        {
            Some((value, "n"))
        } else if line.starts_with("CONFIG_") {
            Some(line.split_once('=').context("invalid Kconfig assignment")?)
        } else {
            ensure!(line.starts_with('#'), "invalid Kconfig line: {line}");
            None
        };
        if let Some((name, value)) = pair {
            ensure!(
                name.starts_with("CONFIG_") && !value.is_empty(),
                "invalid Kconfig value"
            );
            ensure!(
                values.insert(name.into(), value.into()).is_none(),
                "duplicate Kconfig symbol: {name}"
            );
        }
    }
    Ok(values)
}

fn check_config(requested: &str, resolved: &str) -> Result<()> {
    let resolved = config_values(resolved)?;
    let mut mismatches = Vec::new();
    for (name, expected) in config_values(requested)? {
        let actual = resolved.get(&name).map_or("n", String::as_str);
        if actual != expected {
            mismatches.push(format!("{name}: wanted {expected}, got {actual}"));
        }
    }
    ensure!(
        mismatches.is_empty(),
        "config requirements were not satisfied:\n{}",
        mismatches.join("\n")
    );
    Ok(())
}

/// Preparation never needs a compiled artifact or executes a target tool.
/// The composition root selects types; each implementation owns its recipe.
pub struct Requirements {
    pub dependencies: BTreeMap<String, String>,
    pub inputs: Vec<RecipeInput>,
    pub check_environment: EnvironmentCheck,
}

impl Requirements {
    pub fn of<C: Component>(pins: &C::Pins) -> Result<Self> {
        Ok(Self {
            dependencies: C::dependencies(pins)?,
            inputs: C::implementation_inputs()
                .iter()
                .chain(C::config_inputs())
                .copied()
                .collect(),
            check_environment: C::check_environment,
        })
    }
}

pub trait Component {
    type Pins;

    /// Exact Debian package names and versions from the manifest.
    fn dependencies(pins: &Self::Pins) -> Result<BTreeMap<String, String>>;

    /// Only code actually used by this implementation belongs in its key.
    fn implementation_inputs() -> Vec<RecipeInput>;

    /// All variants must be staged; selected config bytes are keyed separately.
    fn config_inputs() -> &'static [RecipeInput] {
        &[]
    }

    fn check_environment(_compiler: &str) -> Result<EnvironmentReport> {
        Ok(BTreeMap::new())
    }

    fn name(&self) -> &'static str;

    fn source(&self) -> SourceIdentity;

    fn config(&self) -> &'static str;

    /// Required top-level files/directories. Directory contents are all recorded;
    /// symlinks are rejected. These roots are code-owned, never manifest paths.
    fn outputs(&self) -> &'static [&'static str];

    /// Populate staging. Return the archive epoch or an explicit workspace epoch.
    fn compile(&self, context: &BuildContext, work: &Path, staging: &Path) -> Result<u64>;

    fn verify(&self, root: &Path) -> Result<()>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SourceKind {
    Archive,
    Workspace,
    Components,
}

pub struct SourceIdentity {
    kind: SourceKind,
    version: String,
    sha256: String,
}

impl SourceIdentity {
    pub fn archive(pin: &SourcePins) -> Self {
        Self {
            kind: SourceKind::Archive,
            version: pin.version.clone(),
            sha256: pin.sha256.clone(),
        }
    }

    pub fn workspace(version: String, sha256: String) -> Self {
        Self {
            kind: SourceKind::Workspace,
            version,
            sha256,
        }
    }

    pub fn components(version: String, sha256: String) -> Self {
        Self {
            kind: SourceKind::Components,
            version,
            sha256,
        }
    }
}

pub struct BuildContext {
    pub compiler: String,
    environment_sha256: String,
    build_image: String,
    provenance: Provenance,
    pub cache: PathBuf,
    pub sources: recipe::Sources,
    artifacts: PathBuf,
}

impl BuildContext {
    pub fn new(recipe: &recipe::Recipe, manifest: &[u8]) -> Result<Self> {
        Ok(Self {
            compiler: recipe.compiler.clone(),
            environment_sha256: env::var("NODEKIT_ENVIRONMENT_SHA256")?,
            build_image: env::var("NODEKIT_BUILD_IMAGE")?,
            provenance: Provenance {
                manifest_sha256: recipe::sha256(manifest),
                recipe_sha256: recipe.sources.hash(),
            },
            cache: PathBuf::from("/target/components"),
            sources: recipe.sources.clone(),
            artifacts: PathBuf::from("/artifacts"),
        })
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Inputs {
    component: String,
    builder_version: String,
    source_kind: SourceKind,
    version: String,
    source_sha256: String,
    config_sha256: String,
    implementation_sha256: String,
    environment_sha256: String,
    build_image: String,
    compiler: String,
}

impl Inputs {
    fn new<C: Component>(component: &C, context: &BuildContext) -> Self {
        let source = component.source();
        Self {
            component: component.name().into(),
            builder_version: env!("CARGO_PKG_VERSION").into(),
            source_kind: source.kind,
            version: source.version,
            source_sha256: source.sha256,
            config_sha256: recipe::sha256(component.config().as_bytes()),
            implementation_sha256: recipe::component_hash(&C::implementation_inputs()),
            environment_sha256: context.environment_sha256.clone(),
            build_image: context.build_image.clone(),
            compiler: context.compiler.clone(),
        }
    }

    fn key(&self) -> Result<String> {
        Ok(recipe::sha256(
            format!("nodekit:component:v2\n{}", toml::to_string(self)?).as_bytes(),
        ))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Provenance {
    // Original build provenance, not the current caller on an artifact cache hit.
    manifest_sha256: String,
    recipe_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub sha256: String,
    pub bytes: u64,
    pub mode: u32,
}

/// Verified immutable component output. Consumers use producer-owned accessors,
/// not knowledge of a producer's staging paths or execution environment.
pub struct Dependency {
    name: String,
    path: PathBuf,
    files: BTreeMap<String, Artifact>,
}

#[derive(Clone, Copy)]
pub struct Payload<'a> {
    pub root: &'a Path,
    pub files: &'a BTreeMap<String, Artifact>,
    pub prefix: &'static str,
}

impl Dependency {
    pub fn open(name: &str, path: PathBuf) -> Result<Self> {
        let files = receipt(name, &path)?;
        Ok(Self {
            name: name.into(),
            path,
            files,
        })
    }

    pub fn expect(&self, name: &str) -> Result<()> {
        ensure!(self.name == name, "wrong dependency component");
        Ok(())
    }

    pub fn key(&self) -> &str {
        // receipt checked both UTF-8 and the exact keyed directory name.
        self.path.file_name().unwrap().to_str().unwrap()
    }

    pub fn payload_hash(&self) -> Result<String> {
        Ok(recipe::sha256(toml::to_string(&self.files)?.as_bytes()))
    }

    pub fn read(&self, file: &str) -> Result<Vec<u8>> {
        let path = self.file(file)?;
        let bytes = fs::read(path)?;
        ensure!(
            recipe::sha256(&bytes) == self.files[file].sha256,
            "changed dependency bytes"
        );
        Ok(bytes)
    }

    pub fn file(&self, file: &str) -> Result<PathBuf> {
        let expected = self.files.get(file).context("missing component file")?;
        let path = self.path.join(file);
        ensure!(
            file_hash(&path)? == *expected,
            "changed dependency bytes/mode"
        );
        Ok(path)
    }

    pub fn payload(&self, prefix: &'static str) -> Payload<'_> {
        Payload {
            root: &self.path,
            files: &self.files,
            prefix,
        }
    }

    pub fn recheck(&self) -> Result<()> {
        ensure!(
            receipt(&self.name, &self.path)? == self.files,
            "changed dependency payload"
        );
        Ok(())
    }

    pub fn root(&self) -> &Path {
        &self.path
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    inputs: Inputs,
    provenance: Provenance,
    source_date_epoch: u64,
    files: BTreeMap<String, Artifact>,
}

/// Returns the immutable keyed directory, not the mutable convenience symlink.
pub fn build(component: &impl Component, context: &BuildContext) -> Result<PathBuf> {
    let inputs = Inputs::new(component, context);
    let key = inputs.key()?;
    let artifacts = context.artifacts.join(component.name());
    fs::create_dir_all(&artifacts)?;
    // Never unlink this lock inode. Different versions of the same component
    // serialize publication; other components have independent locks/caches.
    let lock = File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(artifacts.join(".lock"))?;
    lock.lock().context("lock component build")?;
    let destination = artifacts.join(&key);
    if fs::symlink_metadata(&destination).is_ok() {
        verify_record(component, &destination, &inputs)?;
        publish_current(&artifacts, &key)?;
        println!(
            "{} {}: verified artifact cache hit ({key})",
            component.name(),
            inputs.version
        );
        return Ok(destination);
    }

    let work = context.cache.join(component.name()).join(&key);
    fs::create_dir_all(&work)?;
    let pending = tempfile::Builder::new()
        .prefix(".pending-")
        .tempdir_in(&artifacts)?;
    let epoch = component.compile(context, &work, pending.path())?;
    component.verify(pending.path())?;
    let files = output_hashes(component, pending.path())?;
    for name in files.keys() {
        File::open(pending.path().join(name))?.sync_all()?;
    }
    let record = Record {
        inputs,
        provenance: Provenance {
            manifest_sha256: context.provenance.manifest_sha256.clone(),
            recipe_sha256: context.provenance.recipe_sha256.clone(),
        },
        source_date_epoch: epoch,
        files,
    };
    let mut file = File::create(pending.path().join("build-record.toml"))?;
    file.write_all(toml::to_string_pretty(&record)?.as_bytes())?;
    file.sync_all()?;
    sync_directories(pending.path())?;
    fs::rename(pending.path(), &destination)?;
    File::open(&artifacts)?.sync_all()?;
    publish_current(&artifacts, &key)?;
    println!(
        "{} {} built: {}",
        component.name(),
        record.inputs.version,
        destination.display()
    );
    Ok(destination)
}

pub fn file_hash(path: &Path) -> Result<Artifact> {
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_file(),
        "not a regular artifact: {}",
        path.display()
    );
    let mut file = File::open(path)?;
    let mut hash = Sha256::new();
    let mut bytes = 0;
    let mut buffer = vec![0u8; 65536].into_boxed_slice();
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
        bytes += u64::try_from(count)?;
    }
    Ok(Artifact {
        sha256: format!("{:x}", hash.finalize()),
        bytes,
        mode: metadata.permissions().mode() & 0o7777,
    })
}

/// Recheck a complete immutable dependency before assembly snapshots its files.
/// Bind its key and verified payload inventory, not nonsemantic original-build
/// provenance (which legitimately differs between cached and fresh builds).
pub fn receipt(name: &str, root: &Path) -> Result<BTreeMap<String, Artifact>> {
    ensure!(
        fs::symlink_metadata(root)?.is_dir(),
        "invalid dependency directory"
    );
    file_hash(&root.join("build-record.toml"))?;
    let bytes = fs::read(root.join("build-record.toml"))?;
    let record: Record = toml::from_str(std::str::from_utf8(&bytes)?)?;
    ensure!(
        record.inputs.component == name,
        "wrong dependency component"
    );
    ensure!(
        root.file_name().and_then(|s| s.to_str()) == Some(record.inputs.key()?.as_str()),
        "dependency key mismatch"
    );
    let mut actual = BTreeMap::new();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if entry.file_name() != "build-record.toml" {
            collect_output(root, &entry.path(), &mut actual)?;
        }
    }
    ensure!(actual == record.files, "dependency integrity failure");
    Ok(actual)
}

fn output_hashes(component: &impl Component, root: &Path) -> Result<BTreeMap<String, Artifact>> {
    // Checking only the declared roots would silently ignore injected siblings.
    // The receipt is the sole non-payload file, created by this module itself.
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name();
        ensure!(
            name == "build-record.toml"
                || name
                    .to_str()
                    .is_some_and(|name| component.outputs().contains(&name)),
            "unexpected component output: {}",
            entry.path().display()
        );
    }
    let mut files = BTreeMap::new();
    for name in component.outputs() {
        collect_output(root, &root.join(name), &mut files)?;
    }
    Ok(files)
}

fn collect_output(root: &Path, path: &Path, files: &mut BTreeMap<String, Artifact>) -> Result<()> {
    let relative = path.strip_prefix(root)?;
    ensure!(
        relative.components().count() <= 16,
        "artifact tree is too deep"
    );
    let metadata = fs::symlink_metadata(path)?;
    if metadata.is_dir() {
        ensure!(
            metadata.permissions().mode() & 0o7777 == 0o755,
            "artifact directory must be mode 0755: {}",
            path.display()
        );
        let before = files.len();
        for entry in fs::read_dir(path)? {
            collect_output(root, &entry?.path(), files)?;
        }
        ensure!(
            files.len() > before,
            "empty artifact directory: {}",
            path.display()
        );
    } else {
        let artifact = file_hash(path)?;
        ensure!(artifact.bytes > 0, "empty artifact: {}", path.display());
        files.insert(
            relative.to_str().context("non-UTF8 artifact path")?.into(),
            artifact,
        );
    }
    Ok(())
}

fn sync_directories(root: &Path) -> Result<()> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            sync_directories(&entry.path())?;
        }
    }
    File::open(root)?.sync_all()?;
    Ok(())
}

fn verify_record(component: &impl Component, root: &Path, inputs: &Inputs) -> Result<()> {
    ensure!(
        fs::symlink_metadata(root)?.is_dir(),
        "artifact cache is not a directory"
    );
    // Check every byte/mode before component-specific verification can execute it.
    file_hash(&root.join("build-record.toml"))?;
    let record: Record = toml::from_str(&fs::read_to_string(root.join("build-record.toml"))?)?;
    ensure!(&record.inputs == inputs, "component cache input mismatch");
    ensure!(
        record.files == output_hashes(component, root)?,
        "artifact cache integrity failure; remove the corrupt entry explicitly"
    );
    component.verify(root)
}

fn publish_current(root: &Path, key: &str) -> Result<()> {
    ensure!(crate::manifest::is_sha256(key), "invalid artifact key");
    let current = root.join("current");
    if let Ok(metadata) = fs::symlink_metadata(&current) {
        ensure!(
            metadata.file_type().is_symlink(),
            "current must be a symlink"
        );
    }
    let pending = tempfile::tempdir_in(root)?;
    std::os::unix::fs::symlink(key, pending.path().join("current"))?;
    fs::rename(pending.path().join("current"), current)?;
    File::open(root)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
#[path = "../../../tests/image/kconfig.rs"]
mod kconfig_tests;

#[cfg(test)]
#[path = "../../../tests/image/network_build.rs"]
mod network_build_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    struct Fixture {
        pin: SourcePins,
        calls: Cell<u32>,
        fail: bool,
    }

    impl Component for Fixture {
        type Pins = ();

        fn dependencies((): &()) -> Result<BTreeMap<String, String>> {
            Ok(BTreeMap::new())
        }

        fn implementation_inputs() -> Vec<RecipeInput> {
            vec![("fixture.rs", b"fixture-v1")]
        }

        fn name(&self) -> &'static str {
            "fixture"
        }
        fn source(&self) -> SourceIdentity {
            SourceIdentity::archive(&self.pin)
        }
        fn config(&self) -> &'static str {
            "CONFIG_TEST=y"
        }
        fn outputs(&self) -> &'static [&'static str] {
            &["result"]
        }
        fn compile(&self, _: &BuildContext, _: &Path, out: &Path) -> Result<u64> {
            self.calls.set(self.calls.get() + 1);
            fs::write(out.join("result"), "complete")?;
            ensure!(!self.fail, "interrupted build");
            Ok(1)
        }
        fn verify(&self, root: &Path) -> Result<()> {
            ensure!(
                fs::read_to_string(root.join("result"))? == "complete",
                "wrong content"
            );
            Ok(())
        }
    }

    fn fixture(root: &Path) -> (Fixture, BuildContext) {
        (
            Fixture {
                pin: SourcePins {
                    version: "1.0.0".into(),
                    sha256: "a".repeat(64),
                    dependencies: BTreeMap::new(),
                },
                calls: Cell::new(0),
                fail: false,
            },
            BuildContext {
                compiler: "gcc-14".into(),
                environment_sha256: "e".repeat(64),
                build_image: "image-a".into(),
                provenance: Provenance {
                    manifest_sha256: "m".into(),
                    recipe_sha256: "r".into(),
                },
                cache: root.join("cache"),
                sources: recipe::Sources::new(&[]).unwrap(),
                artifacts: root.join("artifacts"),
            },
        )
    }

    #[test]
    fn identical_inputs_skip_compilation_but_not_integrity_checks() {
        let dir = tempfile::tempdir().unwrap();
        let (component, mut context) = fixture(dir.path());
        let first = build(&component, &context).unwrap();
        context.provenance.manifest_sha256 = "unrelated-component-pin-changed".into();
        assert_eq!(first, build(&component, &context).unwrap());
        assert_eq!(component.calls.get(), 1);
        fs::write(first.join("result"), "corrupt").unwrap();
        assert!(build(&component, &context).is_err());
        assert_eq!(component.calls.get(), 1);
    }

    #[test]
    fn changed_inputs_and_builder_version_invalidate_cache() {
        let dir = tempfile::tempdir().unwrap();
        let (component, context) = fixture(dir.path());
        let original = Inputs::new(&component, &context);
        for field in [
            "builder_version",
            "version",
            "source_sha256",
            "config_sha256",
            "implementation_sha256",
            "environment_sha256",
            "build_image",
            "compiler",
        ] {
            let mut value = toml::Value::try_from(&original).unwrap();
            value[field] = toml::Value::String("changed".into());
            let changed: Inputs = value.try_into().unwrap();
            assert_ne!(original.key().unwrap(), changed.key().unwrap(), "{field}");
        }
        assert_eq!(original.builder_version, env!("CARGO_PKG_VERSION"));
        let mut changed = Inputs::new(&component, &context);
        changed.source_kind = SourceKind::Workspace;
        assert_ne!(original.key().unwrap(), changed.key().unwrap());
    }

    #[test]
    fn failure_keeps_previous_output_and_retry_is_not_a_cache_hit() {
        let dir = tempfile::tempdir().unwrap();
        let (mut component, context) = fixture(dir.path());
        let first = build(&component, &context).unwrap();
        component.pin.version = "1.0.1".into();
        component.fail = true;
        assert!(build(&component, &context).is_err());
        let current = context.artifacts.join("fixture/current");
        assert_eq!(
            fs::canonicalize(&current).unwrap(),
            fs::canonicalize(&first).unwrap()
        );
        component.fail = false;
        let next = build(&component, &context).unwrap();
        assert_ne!(next, first);
        assert_eq!(component.calls.get(), 3);
    }

    #[test]
    fn corrupt_modes_symlinks_missing_files_and_receipts_fail_closed() {
        for kind in 0..4 {
            let dir = tempfile::tempdir().unwrap();
            let (component, context) = fixture(dir.path());
            let output = build(&component, &context).unwrap();
            match kind {
                0 => fs::set_permissions(output.join("result"), fs::Permissions::from_mode(0o700))
                    .unwrap(),
                1 => {
                    fs::remove_file(output.join("result")).unwrap();
                    std::os::unix::fs::symlink("/dev/null", output.join("result")).unwrap();
                }
                2 => fs::remove_file(output.join("result")).unwrap(),
                _ => fs::write(output.join("build-record.toml"), "incomplete").unwrap(),
            }
            assert!(build(&component, &context).is_err());
        }
    }

    #[test]
    fn cache_rejects_unlisted_top_level_files_without_recompiling() {
        let dir = tempfile::tempdir().unwrap();
        let (component, context) = fixture(dir.path());
        let output = build(&component, &context).unwrap();
        fs::write(output.join("extra"), "injected").unwrap();
        assert!(build(&component, &context).is_err());
        assert_eq!(component.calls.get(), 1);
        assert_eq!(
            fs::canonicalize(context.artifacts.join("fixture/current")).unwrap(),
            fs::canonicalize(output).unwrap()
        );
    }

    #[test]
    fn assembly_dependency_receipts_bind_name_key_and_complete_payload() {
        let dir = tempfile::tempdir().unwrap();
        let (component, context) = fixture(dir.path());
        let output = build(&component, &context).unwrap();
        receipt("fixture", &output).unwrap();
        assert!(receipt("different", &output).is_err());
        fs::write(output.join("extra"), "not recorded").unwrap();
        assert!(receipt("fixture", &output).is_err());
        fs::remove_file(output.join("extra")).unwrap();
        fs::write(output.join("result"), "changed").unwrap();
        assert!(receipt("fixture", &output).is_err());
    }

    #[test]
    fn changing_only_busybox_pin_preserves_kernel_key() {
        let dir = tempfile::tempdir().unwrap();
        let (_, context) = fixture(dir.path());
        let mut manifest =
            crate::manifest::Manifest::parse(include_bytes!("../../../manifest.toml")).unwrap();
        let kernel = Inputs::new(
            &kernel::Kernel(
                &manifest.components.kernel,
                crate::manifest::NetworkProfile::Static,
            ),
            &context,
        );
        let busybox = Inputs::new(
            &busybox::BusyBox {
                pin: &manifest.components.busybox,
                variant: busybox::Variant::Init,
            },
            &context,
        );
        manifest.components.busybox.version = "1.38.1".into();
        manifest.components.busybox.sha256 = "b".repeat(64);
        assert_eq!(
            kernel,
            Inputs::new(
                &kernel::Kernel(
                    &manifest.components.kernel,
                    crate::manifest::NetworkProfile::Static
                ),
                &context
            )
        );
        assert_ne!(
            busybox.key().unwrap(),
            Inputs::new(
                &busybox::BusyBox {
                    pin: &manifest.components.busybox,
                    variant: busybox::Variant::Init,
                },
                &context
            )
            .key()
            .unwrap()
        );
    }

    #[test]
    fn recursive_inventory_tracks_extra_files_and_rejects_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let tree = dir.path().join("payload/lib");
        fs::create_dir_all(&tree).unwrap();
        for path in [&tree, &dir.path().join("payload")] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::write(tree.join("libc.so.6"), "library").unwrap();
        let mut first = BTreeMap::new();
        collect_output(dir.path(), &dir.path().join("payload"), &mut first).unwrap();
        assert!(first.contains_key("payload/lib/libc.so.6"));
        fs::write(tree.join("unexpected"), "extra").unwrap();
        let mut next = BTreeMap::new();
        collect_output(dir.path(), &dir.path().join("payload"), &mut next).unwrap();
        assert_ne!(first, next);
        std::os::unix::fs::symlink("/etc/passwd", tree.join("alias")).unwrap();
        assert!(collect_output(dir.path(), &dir.path().join("payload"), &mut next).is_err());
    }

    fn check_archive_requirements<C: Component<Pins = SourcePins>>(pin: &SourcePins) {
        assert_eq!(
            Requirements::of::<C>(pin).unwrap().dependencies,
            pin.dependencies
        );
        let mut changed = SourcePins {
            version: "999.0.0".into(),
            sha256: pin.sha256.clone(),
            dependencies: pin.dependencies.clone(),
        };
        assert!(Requirements::of::<C>(&changed).is_err());
        changed.version.clone_from(&pin.version);
        for name in pin.dependencies.keys() {
            let version = changed.dependencies.remove(name).unwrap();
            assert!(Requirements::of::<C>(&changed).is_err(), "{name}");
            changed.dependencies.insert(name.clone(), version);
        }
        changed
            .dependencies
            .insert("unused-tool".into(), "1".into());
        assert!(Requirements::of::<C>(&changed).is_err());
    }

    #[test]
    fn archive_implementations_own_supported_versions_and_exact_dependencies() {
        let manifest =
            crate::manifest::Manifest::parse(include_bytes!("../../../manifest.toml")).unwrap();
        check_archive_requirements::<kernel::Kernel>(&manifest.components.kernel);
        check_archive_requirements::<busybox::BusyBox>(&manifest.components.busybox);
        assert!(
            Requirements::of::<init::Init>(&())
                .unwrap()
                .dependencies
                .is_empty()
        );
        assert!(
            Requirements::of::<nodekit::Nodekit>(&())
                .unwrap()
                .dependencies
                .is_empty()
        );
    }

    #[test]
    fn implementation_keys_follow_producer_and_helper_ownership() {
        let producers = [
            kernel::Kernel::implementation_inputs(),
            busybox::BusyBox::implementation_inputs(),
            init::Init::implementation_inputs(),
            nodekit::Nodekit::implementation_inputs(),
            crate::assembly::Assembly::implementation_inputs(),
        ];
        for (path, affected) in [
            (
                "image/src/components/busybox.rs",
                [false, true, true, false, true],
            ),
            (
                "image/src/components/kernel.rs",
                [true, false, false, false, true],
            ),
            (
                "image/src/components/mod.rs",
                [true, true, true, false, true],
            ),
            ("image/src/elf.rs", [false, true, true, true, true]),
            ("image/src/tree.rs", [false, false, false, false, true]),
            // Other variants' config files are staged, not included in a code key.
            ("image/config/busybox/dhcp.config", [false; 5]),
        ] {
            for (inputs, changes) in producers.iter().zip(affected) {
                let altered = inputs
                    .iter()
                    .map(|&(name, bytes)| {
                        (
                            name,
                            if name == path {
                                b"changed".as_slice()
                            } else {
                                bytes
                            },
                        )
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    recipe::component_hash(inputs) != recipe::component_hash(&altered),
                    changes,
                    "{path}"
                );
                let mut reversed = inputs.clone();
                reversed.reverse();
                reversed.extend_from_slice(inputs);
                assert_eq!(
                    recipe::component_hash(inputs),
                    recipe::component_hash(&reversed)
                );
            }
        }
    }

    /// Synthetic receipts test the public output ABI, never native compiler/tool behavior.
    fn output_fixture(root: &Path, name: &str, files: &[(&str, &str, u32)]) -> Dependency {
        let (component, context) = fixture(root);
        let mut inputs = Inputs::new(&component, &context);
        inputs.component = name.into();
        let path = root.join(name).join(inputs.key().unwrap());
        fs::create_dir_all(&path).unwrap();
        let mut inventory = BTreeMap::new();
        for (file, bytes, mode) in files {
            let destination = path.join(file);
            fs::create_dir_all(destination.parent().unwrap()).unwrap();
            fs::write(&destination, bytes).unwrap();
            fs::set_permissions(&destination, fs::Permissions::from_mode(*mode)).unwrap();
            inventory.insert((*file).into(), file_hash(&destination).unwrap());
        }
        crate::elf::normalize_directories(&path).unwrap();
        let record = Record {
            inputs,
            provenance: context.provenance,
            source_date_epoch: 1,
            files: inventory,
        };
        fs::write(
            path.join("build-record.toml"),
            toml::to_string(&record).unwrap(),
        )
        .unwrap();
        Dependency::open(name, path).unwrap()
    }

    #[test]
    fn output_accessors_bind_component_identity_paths_modes_and_bytes() {
        let temp = tempfile::tempdir().unwrap();
        let kernel = output_fixture(temp.path(), "kernel", &[("bzImage", "kernel", 0o644)]);
        assert_eq!(kernel::Kernel::image(&kernel).unwrap(), b"kernel");
        assert!(init::Init::script(&kernel).is_err());
        assert!(kernel.read("../outside").is_err());

        let setup = output_fixture(temp.path(), "busybox-init", &[("busybox", "setup", 0o755)]);
        assert_eq!(
            busybox::BusyBox::program(&setup, busybox::Variant::Init).unwrap(),
            b"setup"
        );
        assert!(busybox::BusyBox::program(&setup, busybox::Variant::Dhcp).is_err());
        let ntpd = output_fixture(temp.path(), "busybox-ntpd", &[("ntpd", "clock", 0o755)]);
        assert_eq!(
            busybox::BusyBox::program(&ntpd, busybox::Variant::Ntpd).unwrap(),
            b"clock"
        );

        let init = output_fixture(
            temp.path(),
            "init",
            &[
                ("init", "unified init", 0o755),
                ("payload/usr/bin/setpriv", "tool", 0o755),
            ],
        );
        assert_eq!(init::Init::script(&init).unwrap(), b"unified init");
        let runtime = output_fixture(
            temp.path(),
            "nodekit",
            &[("payload/usr/bin/nodekit", "runtime", 0o755)],
        );
        let mut tree = crate::tree::Tree::default();
        tree.file("init", 0o755, &init::Init::script(&init).unwrap())
            .unwrap();
        tree.payload(init::Init::payload(&init).unwrap()).unwrap();
        tree.payload(nodekit::Nodekit::payload(&runtime).unwrap())
            .unwrap();
        assert!(tree.nodes.contains_key("init"));
        assert!(tree.nodes.contains_key("usr/bin/nodekit"));
        assert!(!tree.nodes.contains_key("sbin/init"));
        fs::write(runtime.root().join("payload/usr/bin/nodekit"), "changed").unwrap();
        assert!(
            crate::tree::Tree::default()
                .payload(nodekit::Nodekit::payload(&runtime).unwrap())
                .is_err()
        );
    }

    #[test]
    fn publication_rejects_invalid_keys() {
        let dir = tempfile::tempdir().unwrap();
        let first = "a".repeat(64);
        publish_current(dir.path(), &first).unwrap();
        assert!(publish_current(dir.path(), "../outside").is_err());
        assert_eq!(
            fs::read_link(dir.path().join("current")).unwrap(),
            Path::new(&first)
        );
    }
}
