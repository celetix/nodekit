//! Host-side environment acquisition. Nix is a launcher, not a pinned tool.
//! Normal execution is locked. Only `lock --unlock` may write build.lock.
mod discovery;
use std::{
    collections::BTreeMap,
    fmt::Write as _,
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    Profile, Selection, Target,
    components::{Dependency, nodekit::Nodekit},
    environment::{self, ToolInventory},
    manifest::{BuildLock, Manifest},
    providers::Format,
    recipe::{self, Recipe},
};

mod renderer;
const CONFIG: &str = "experimental-features = nix-command flakes\nbuild-users-group =\nrequire-sigs = true\nsubstituters = https://cache.nixos.org\ntrusted-public-keys = cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=\naccept-flake-config = false\n";
const ENTRY: &str = r#"set -euo pipefail
umask 022
job=$1
workspace=$2
state=$3
export HOME="$state/home" TMPDIR="$state/tmp" LC_ALL=C LANG=C TZ=UTC
export CARGO_HOME="$state/cargo" CARGO_TARGET_DIR="$state/launcher-target/$4"
export PATH="$5" SHELL="$6" CC="$7" CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="$7"
export CARGO_NET_OFFLINE=true NIX_LDFLAGS=""
# stdenv derives this seed from $out; nix develop's helper identity must not
# become an accidental Nix-executable-version input to C compilation.
read -r -a compiler_flags <<< "${NIX_CFLAGS_COMPILE-}"
normalized_flags=()
for flag in "${compiler_flags[@]}"; do
  case "$flag" in -frandom-seed=*) ;; *) normalized_flags+=("$flag");; esac
done
export NIX_CFLAGS_COMPILE="${normalized_flags[*]} -frandom-seed=nodekit-build-v1"
unset RUSTFLAGS RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER CARGO_ENCODED_RUSTFLAGS LD_PRELOAD LD_LIBRARY_PATH
cd "$workspace"
if [ "${8-}" != --isolated ]; then
  exec unshare --user --map-root-user --mount --net --fork "$SHELL" --noprofile --norc "$0" "$@" --isolated
fi
# Source shebangs and make's /bin/sh must not fall back to host binaries.
# This limits tools/network only; it is not a filesystem/secret sandbox.
mount --make-rprivate /
for directory in /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin /bin /sbin; do
  if [ -d "$directory" ] && [ ! -L "$directory" ]; then
    mount -n --bind "$state/tool-bin" "$directory"
    mount -n -o remount,bind,ro "$directory"
  fi
done
exec cargo run --frozen --release -p image -- --internal-build "$job"
"#;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    pub workspace: PathBuf,
    pub state: PathBuf,
    pub manifest_sha256: String,
    pub recipe_sha256: String,
    pub workspace_sha256: String,
    pub inputs_sha256: String,
    pub closure_sha256: String,
    pub inventory: PathBuf,
    pub store_paths: Vec<PathBuf>,
    pub nix_version: String,
    pub parent_net_namespace: PathBuf,
    pub profile: String,
    pub target: Target,
    pub format: Option<String>,
    pub revision: String,
}

impl Job {
    pub fn selection(&self) -> Result<Selection> {
        Ok(Selection {
            profile: Profile::parse(&self.profile)?,
            target: self.target,
            format: self.format.as_deref().map(Format::parse).transpose()?,
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildResult {
    pub target: Target,
    pub key: String,
}

impl BuildResult {
    fn check(&self, target: Target) -> Result<()> {
        ensure!(
            self.target == target,
            "build result target differs from requested target"
        );
        ensure!(
            crate::manifest::is_sha256(&self.key),
            "invalid build result key"
        );
        Ok(())
    }
}

// Fix object order recursively, including inside arrays. Cargo feature
// unification (serde_json/preserve_order) must not change generated file bytes.
fn sorted_json(mut value: serde_json::Value) -> Result<String> {
    value.sort_all_objects();
    Ok(serde_json::to_string_pretty(&value)?)
}

pub struct Inputs {
    files: BTreeMap<&'static str, String>,
    pub digest: String,
}

impl Inputs {
    pub fn new(manifest: &Manifest, recipe: &Recipe) -> Result<Self> {
        let pin = &manifest.build.nixpkgs;
        let mut declarations = format!(
            "  inputs.nixpkgs.url = \"github:NixOS/nixpkgs/{}\";\n",
            pin.rev
        );
        let mut root_inputs = json!({"nixpkgs": "nixpkgs"});
        let mut nodes = json!({
            "nixpkgs": {
                "locked": {"type":"github", "owner":"NixOS", "repo":"nixpkgs", "rev":pin.rev, "narHash":pin.nar_hash},
                "original": {"type":"github", "owner":"NixOS", "repo":"nixpkgs", "rev":pin.rev}
            }
        });
        let mut overlays = Vec::new();
        for (index, overlay) in manifest.build.overlays.iter().enumerate() {
            let name = format!("overlay{index}");
            writeln!(
                declarations,
                "  inputs.{name} = {{ url = \"github:{}/{}/{}\"; flake = false; }};",
                overlay.owner, overlay.repo, overlay.rev
            )?;
            root_inputs[&name] = json!(name);
            nodes[&name] = json!({
                "flake": false,
                "locked": {"type":"github", "owner":overlay.owner, "repo":overlay.repo, "rev":overlay.rev, "narHash":overlay.nar_hash},
                "original": {"type":"github", "owner":overlay.owner, "repo":overlay.repo, "rev":overlay.rev}
            });
            overlays.push(format!("sources.{name}"));
        }
        nodes["root"] = json!({"inputs": root_inputs});
        let flake = format!(
            "{{\n{declarations}  outputs = sources: import ./environment.nix {{\n    nixpkgs = sources.nixpkgs;\n    overlays = [ {} ];\n    inputs = builtins.fromJSON (builtins.readFile ./inputs.json);\n  }};\n}}\n",
            overlays.join(" ")
        );
        let packages = recipe
            .packages
            .iter()
            .map(|package| {
                Ok(json!({
                    "path": crate::manifest::attribute_parts(package.attribute())?,
                    "static": package.static_link(),
                }))
            })
            .collect::<Result<Vec<_>>>()?;
        let files = BTreeMap::from([
            ("flake.nix", flake),
            ("environment.nix", renderer::render()),
            (
                "inputs.json",
                sorted_json(json!({
                    "packages": packages, "system": recipe::PLATFORM,
                    "launcher": ENTRY, "configuration": CONFIG,
                }))?,
            ),
            (
                "flake.lock",
                sorted_json(json!({
                    "nodes": nodes, "root":"root", "version":7
                }))?,
            ),
        ]);
        let digest = recipe::sha256(serde_json::to_vec(&files)?.as_slice());
        Ok(Self { files, digest })
    }

    pub fn check_lock<'a>(&self, manifest: &'a Manifest) -> Result<&'a BuildLock> {
        let lock = manifest
            .build
            .lock
            .as_ref()
            .context("missing build.lock; explicitly run image lock --unlock")?;
        ensure!(
            lock.inputs_sha256 == self.digest,
            "build.lock inputs differ; review pins, then explicitly run image lock --unlock"
        );
        Ok(lock)
    }

    fn stage(&self, path: &Path) -> Result<()> {
        fs::create_dir_all(path)?;
        ensure!(
            fs::symlink_metadata(path)?.is_dir(),
            "generated environment must be a directory"
        );
        for (name, content) in &self.files {
            if let Ok(metadata) = fs::symlink_metadata(path.join(name)) {
                ensure!(
                    metadata.is_file(),
                    "generated input must be a regular file: {name}"
                );
            }
            fs::write(path.join(name), content)?;
        }
        Ok(())
    }

    fn verify(&self, path: &Path) -> Result<()> {
        ensure!(
            fs::read_dir(path)?.count() == self.files.len(),
            "unexpected generated environment input"
        );
        for (name, content) in &self.files {
            ensure!(
                fs::symlink_metadata(path.join(name))?.is_file(),
                "generated input must be regular"
            );
            ensure!(
                fs::read(path.join(name))? == content.as_bytes(),
                "Nix changed generated input {name}"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct StoreRecord {
    nar_hash: String,
    references: Vec<String>,
}

pub fn closure_digest(bytes: &[u8]) -> Result<(String, Vec<PathBuf>)> {
    let mut records: BTreeMap<String, StoreRecord> =
        serde_json::from_slice(bytes).context("parse Nix path-info JSON")?;
    ensure!(!records.is_empty(), "empty environment closure");
    for (path, record) in &mut records {
        ensure!(store_path(path), "invalid store path");
        ensure!(
            record.nar_hash.starts_with("sha256-"),
            "unsupported NAR hash"
        );
        record.references.sort();
        record.references.dedup();
    }
    for record in records.values() {
        ensure!(
            record.references.iter().all(|p| records.contains_key(p)),
            "incomplete store closure"
        );
    }
    Ok((
        recipe::sha256(&serde_json::to_vec(&records)?),
        records.keys().map(PathBuf::from).collect(),
    ))
}

fn store_path(path: &str) -> bool {
    path.strip_prefix("/nix/store/")
        .is_some_and(|p| !p.is_empty() && !p.contains('/') && p != "." && p != "..")
}

struct Launcher {
    binary: PathBuf,
    state: PathBuf,
    certificate: PathBuf,
    version: String,
}

impl Launcher {
    fn new(state: &Path) -> Result<Self> {
        ensure!(
            cfg!(all(target_os = "linux", target_arch = "x86_64")),
            "build environment requires native x86_64 Linux"
        );
        let binary = discovery::binary()?;
        let certificate = discovery::certificate()?;
        ensure!(certificate.is_file(), "bootstrap CA bundle missing");
        for name in [
            "home",
            "tmp",
            "nix-config",
            "xdg-cache",
            "cargo",
            "artifacts",
            "components",
            "environment",
        ] {
            fs::create_dir_all(state.join(name))?;
        }
        fs::write(state.join("nix-config/nix.conf"), CONFIG)?;
        let mut launcher = Self {
            binary,
            state: state.into(),
            certificate,
            version: String::new(),
        };
        output(launcher.command().arg("--version"))?
            .trim()
            .clone_into(&mut launcher.version);
        Ok(launcher)
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(&self.binary);
        cmd.current_dir(&self.state)
            .env_clear()
            .env("HOME", self.state.join("home"))
            .env("TMPDIR", self.state.join("tmp"))
            .env("LC_ALL", "C")
            .env("TZ", "UTC")
            .env("NIX_CONF_DIR", self.state.join("nix-config"))
            .env(
                "NIX_USER_CONF_FILES",
                self.state.join("nix-config/nix.conf"),
            )
            .env("XDG_CACHE_HOME", self.state.join("xdg-cache"))
            .env("NIX_SSL_CERT_FILE", &self.certificate)
            .args(["--store", "local"]);
        cmd
    }

    fn flake_command(&self, action: &str, environment: &Path, attr: &str) -> Command {
        let mut cmd = self.command();
        cmd.args([
            action,
            "--no-use-registries",
            "--no-update-lock-file",
            "--no-write-lock-file",
            "--option",
            "pure-eval",
            "true",
        ])
        .arg(format!("path:{}#{attr}", environment.display()));
        cmd
    }

    fn acquire(
        &self,
        inputs: &Inputs,
        environment: &Path,
    ) -> Result<(PathBuf, String, Vec<PathBuf>)> {
        inputs.stage(environment)?;
        inputs.verify(environment)?;
        let path = output(
            self.flake_command("build", environment, "inventory")
                .arg("--out-link")
                .arg(self.state.join("environment/toolchain"))
                .arg("--print-out-paths"),
        )?;
        let path = path.trim();
        ensure!(store_path(path), "Nix returned invalid inventory path");
        inputs.verify(environment)?;
        // NAR signatures are required on acquisition; recheck actual stored bytes,
        // including reused store paths, not just database registration metadata.
        run(self
            .command()
            .args(["store", "verify", "--recursive", "--no-trust", path]))?;
        // Pinned guest Nix 2.31.2 emits this object shape with --json; it does
        // not implement the newer launcher's --json-format option. The strict
        // closure parser rejects any different shape rather than reinterpreting it.
        let records = output(
            self.command()
                .args(["path-info", "--recursive", "--json", path]),
        )?;
        let (digest, paths) = closure_digest(records.as_bytes())?;
        fs::write(self.state.join("environment/closure.json"), records)?;
        Ok((PathBuf::from(path), digest, paths))
    }
}

/// Holding this guard serializes state and manifest changes for this checkout.
pub fn guard(root: &Path) -> Result<File> {
    let state = root.join("target/image");
    fs::create_dir_all(&state)?;
    let file = File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(state.join("build.lock"))?;
    file.lock()?;
    Ok(file)
}

pub fn lock(
    root: &Path,
    manifest: &Manifest,
    recipe: &Recipe,
    bytes: &[u8],
    unlock: bool,
) -> Result<()> {
    let _guard = guard(root)?;
    let inputs = Inputs::new(manifest, recipe)?;
    if !unlock {
        inputs.check_lock(manifest)?;
    }
    let state = root.join("target/image");
    let launcher = Launcher::new(&state)?;
    let generated = state.join("environment").join(&inputs.digest);
    let (_, closure_sha256, _) = launcher.acquire(&inputs, &generated)?;
    let lock = BuildLock {
        inputs_sha256: inputs.digest,
        closure_sha256,
    };
    if unlock {
        update_lock(root, bytes, &lock)?;
        for (name, old, new) in [
            (
                "inputs_sha256",
                manifest
                    .build
                    .lock
                    .as_ref()
                    .map(|v| v.inputs_sha256.as_str()),
                lock.inputs_sha256.as_str(),
            ),
            (
                "closure_sha256",
                manifest
                    .build
                    .lock
                    .as_ref()
                    .map(|v| v.closure_sha256.as_str()),
                lock.closure_sha256.as_str(),
            ),
        ] {
            println!("{name}: {} -> {new}", old.unwrap_or("<missing>"));
        }
        println!("Build lock updated for the explicit pins. No image build was started.");
    } else {
        ensure!(
            manifest.build.lock.as_ref() == Some(&lock),
            "environment differs from build.lock; refusing implicit update"
        );
        println!("Build lock verified; manifest unchanged.");
    }
    Ok(())
}

pub fn update_lock(root: &Path, original: &[u8], lock: &BuildLock) -> Result<()> {
    let path = root.join("manifest.toml");
    ensure!(
        fs::read(&path)? == original,
        "manifest changed during lock resolution"
    );
    let mut document: toml_edit::DocumentMut = std::str::from_utf8(original)?.parse()?;
    if document["build"].get("lock").is_none() {
        document["build"]["lock"] = toml_edit::Item::Table(toml_edit::Table::new());
    }
    for (name, value) in [
        ("inputs_sha256", &lock.inputs_sha256),
        ("closure_sha256", &lock.closure_sha256),
    ] {
        let item = &mut document["build"]["lock"][name];
        let decor = item.as_value().map(|value| value.decor().clone());
        *item = toml_edit::value(value);
        if let Some(decor) = decor {
            *item.as_value_mut().expect("new string value").decor_mut() = decor;
        }
    }
    let text = document.to_string();
    let parsed = Manifest::parse(text.as_bytes())?;
    ensure!(
        parsed.build.lock.as_ref() == Some(lock),
        "invalid generated build lock"
    );
    let mut pending = tempfile::NamedTempFile::new_in(root)?;
    fs::set_permissions(pending.path(), fs::metadata(&path)?.permissions())?;
    pending.write_all(text.as_bytes())?;
    pending.as_file().sync_all()?;
    ensure!(
        fs::read(&path)? == original,
        "manifest changed before lock publication"
    );
    pending.persist(&path)?;
    File::open(root)?.sync_all()?;
    Ok(())
}

/// Re-establish the locked tool closure in a fresh verification process. This
/// does not rebuild an image or reuse mutable job paths from a moved cache entry.
/// Keep the returned private state alive while using the installed tools.
pub fn verification_environment(manifest: &Manifest, recipe: &Recipe) -> Result<tempfile::TempDir> {
    let inputs = Inputs::new(manifest, recipe)?;
    let lock = inputs.check_lock(manifest)?;
    let state = tempfile::Builder::new()
        .prefix("nodekit-verify-tools-")
        .tempdir()?;
    let launcher = Launcher::new(state.path())?;
    let generated = state.path().join("environment").join(&inputs.digest);
    let (inventory, digest, store_paths) = launcher.acquire(&inputs, &generated)?;
    ensure!(
        digest == lock.closure_sha256,
        "verification environment differs from build.lock"
    );
    let tools: ToolInventory = serde_json::from_slice(&fs::read(inventory)?)?;
    environment::install(tools, store_paths, state.path(), false)?;
    Ok(state)
}

pub fn build(
    root: &Path,
    manifest: &Manifest,
    recipe: &Recipe,
    bytes: &[u8],
    selection: Selection,
    revision: &str,
) -> Result<Dependency> {
    let _guard = guard(root)?;
    let inputs = Inputs::new(manifest, recipe)?;
    let lock = inputs.check_lock(manifest)?;
    let state = root.join("target/image");
    let launcher = Launcher::new(&state)?;
    let generated = state.join("environment").join(&inputs.digest);
    let (inventory, digest, store_paths) = launcher.acquire(&inputs, &generated)?;
    ensure!(
        digest == lock.closure_sha256,
        "environment closure differs from build.lock"
    );
    let tools: ToolInventory = serde_json::from_slice(&fs::read(&inventory)?)?;
    tools.validate(&store_paths)?;
    let tool_bin = state.join("tool-bin");
    if tool_bin.exists() {
        fs::remove_dir_all(&tool_bin)?;
    }
    tools.stage_tools(&tool_bin, &store_paths)?;
    // Realize Nix's incidental develop helper online, but do not include its
    // executable-version-dependent identity in the toolchain lock.
    run(launcher
        .flake_command("develop", &generated, "default")
        .args(["-i", "-c"])
        .arg(&tools.tools["bash"])
        .args(["--noprofile", "--norc", "-c", ":"]))?;
    reject_ancestor_cargo_config(root)?;
    let nodekit = Nodekit::load(root, selection.profile.as_str(), revision)?;
    nodekit.check_manifest(bytes)?;
    let snapshot = tempfile::Builder::new()
        .prefix("workspace-")
        .tempdir_in(&state)?;
    nodekit.stage(snapshot.path(), &recipe.sources)?;
    // Obtain Cargo sources once, then use only a vendored directory in both
    // the pinned launcher and each runtime producer. No host Cargo config/cache.
    let vendor = state.join("vendor");
    if vendor.exists() {
        fs::remove_dir_all(&vendor)?;
    }
    let old_config = state.join("cargo/config.toml");
    if old_config.exists() {
        fs::remove_file(old_config)?;
    }
    let mut cargo = tools.command("cargo");
    cargo
        .current_dir(snapshot.path())
        .env("CARGO_HOME", state.join("cargo"))
        .args(["vendor", "--locked", "--versioned-dirs"])
        .arg(&vendor);
    let config = output(&mut cargo)?;
    fs::create_dir_all(state.join("cargo"))?;
    fs::write(state.join("cargo/config.toml"), &config)?;
    fs::write(state.join("vendor-config.toml"), config)?;
    ensure!(
        fs::read(snapshot.path().join("Cargo.lock"))? == fs::read(root.join("Cargo.lock"))?,
        "Cargo changed lock"
    );
    // Acquisition uses this validated inventory directly. Only the isolated
    // build child installs its process environment; the parent may later derive
    // expectations in a fresh environment after its cache workspace is moved.
    crate::source::acquire_all(manifest, &state.join("components"), &tools)?;
    let job = Job {
        workspace: snapshot.path().to_owned(),
        state: state.clone(),
        manifest_sha256: recipe::sha256(bytes),
        recipe_sha256: recipe.sources.hash(),
        workspace_sha256: nodekit.source_hash().into(),
        inputs_sha256: inputs.digest.clone(),
        closure_sha256: digest,
        inventory,
        store_paths,
        nix_version: launcher.version.clone(),
        parent_net_namespace: fs::read_link("/proc/self/ns/net")?,
        profile: selection.profile.as_str().into(),
        target: selection.target,
        format: selection.format.map(|f| f.as_str().into()),
        revision: revision.into(),
    };
    let job_path = state.join("job.json");
    fs::write(&job_path, serde_json::to_vec_pretty(&job)?)?;
    let entry = state.join("launch.sh");
    fs::write(&entry, ENTRY)?;
    let mut command = launcher.flake_command("develop", &generated, "default");
    command
        .args(["--offline", "-i", "-c"])
        .arg(&tools.tools["bash"])
        .args(["--noprofile", "--norc"])
        .arg(entry)
        .arg(&job_path)
        .arg(snapshot.path())
        .arg(&state)
        .arg(&inputs.digest)
        .arg(&tools.path)
        .arg(&tools.tools["bash"])
        .arg(&tools.tools["gcc"]);
    let result = state.join("result.json");
    if result.exists() {
        fs::remove_file(&result)?;
    }
    run(&mut command)?;
    inputs.verify(&generated)?;
    ensure!(
        fs::read(root.join("manifest.toml"))? == bytes,
        "manifest changed during build"
    );
    println!("Artifacts: {}", state.join("artifacts").display());
    open_result(&state, selection)
}

fn open_result(state: &Path, selection: Selection) -> Result<Dependency> {
    let result: BuildResult = serde_json::from_slice(&fs::read(state.join("result.json"))?)?;
    result.check(selection.target)?;
    let producer = if selection.profile == Profile::Gcp {
        "gcp-assembly"
    } else {
        "assembly"
    };
    Dependency::open(
        producer,
        state.join("artifacts").join(producer).join(result.key),
    )
}

fn output(command: &mut Command) -> Result<String> {
    let result = command
        .stderr(std::process::Stdio::inherit())
        .output()
        .with_context(|| format!("execute {command:?}"))?;
    if !result.status.success() {
        bail!(
            "command failed: {command:?}\n{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    // Progress belongs to stderr, never to the generated JSON/config output.
    std::io::stderr().write_all(&result.stderr)?;
    Ok(String::from_utf8(result.stdout)?)
}

fn run(command: &mut Command) -> Result<()> {
    ensure!(
        command
            .status()
            .with_context(|| format!("execute {command:?}"))?
            .success(),
        "command failed: {command:?}"
    );
    Ok(())
}

fn reject_ancestor_cargo_config(root: &Path) -> Result<()> {
    for parent in root.ancestors() {
        for name in [".cargo/config", ".cargo/config.toml"] {
            ensure!(
                !parent.join(name).exists(),
                "ambient ancestor Cargo configuration: {}",
                parent.join(name).display()
            );
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/image/nix_environment.rs"]
mod environment_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_job_requires_an_explicit_target() {
        let mut value = json!({
            "workspace":"/workspace", "state":"/state", "manifest_sha256":"", "recipe_sha256":"",
            "workspace_sha256":"", "inputs_sha256":"", "closure_sha256":"", "inventory":"/inventory",
            "store_paths":[], "nix_version":"", "parent_net_namespace":"net:[1]",
            "profile":"gcp", "format":"intel-tdx-v4", "revision":"00000000", "target":"ca"
        });
        let job: Job = serde_json::from_value(value.clone()).unwrap();
        let selection = job.selection().unwrap();
        assert_eq!(selection.target, Target::Ca);
        assert_eq!(selection.profile, Profile::Gcp);
        for invalid in [json!(null), json!("CA"), json!("other")] {
            value["target"] = invalid;
            assert!(serde_json::from_value::<Job>(value.clone()).is_err());
        }
        value.as_object_mut().unwrap().remove("target");
        assert!(serde_json::from_value::<Job>(value).is_err());
    }

    #[test]
    fn build_results_bind_the_target_and_reject_legacy_unlabelled_results() {
        let result = BuildResult {
            target: Target::Node,
            key: "a".repeat(64),
        };
        result.check(Target::Node).unwrap();
        assert!(result.check(Target::Ca).is_err());
        assert!(serde_json::from_value::<BuildResult>(json!("a".repeat(64))).is_err());
        assert!(serde_json::from_value::<BuildResult>(json!({"key":"a".repeat(64)})).is_err());
        assert!(
            BuildResult {
                target: Target::Node,
                key: "../artifact".into()
            }
            .check(Target::Node)
            .is_err()
        );
    }

    #[test]
    fn ca_requirements_add_runtime_and_workspace_without_acquiring_tools() {
        let manifest = Manifest::parse(include_bytes!("../../manifest.toml")).unwrap();
        let node = crate::build::requirements(&manifest, Target::Node).unwrap();
        let ca = crate::build::requirements(&manifest, Target::Ca).unwrap();
        assert_eq!(ca.len(), node.len() + 2);
        for required in [
            crate::components::Requirements::of::<crate::components::runtime::Runtime>(&())
                .unwrap(),
            crate::components::Requirements::of::<crate::components::workspace::Workspace>(&())
                .unwrap(),
        ] {
            assert!(
                ca.iter()
                    .any(|requirement| requirement.inputs == required.inputs)
            );
        }
    }

    #[test]
    fn generated_json_sorts_nested_objects_without_reordering_arrays() {
        let first =
            serde_json::from_str(r#"{"z":[{"y":2,"a":1},3,1],"a":{"z":null,"a":true}}"#).unwrap();
        let second =
            serde_json::from_str(r#"{"a":{"a":true,"z":null},"z":[{"a":1,"y":2},3,1]}"#).unwrap();
        let expected = "{\n  \"a\": {\n    \"a\": true,\n    \"z\": null\n  },\n  \"z\": [\n    {\n      \"a\": 1,\n      \"y\": 2\n    },\n    3,\n    1\n  ]\n}";
        assert_eq!(sorted_json(first).unwrap(), expected);
        assert_eq!(sorted_json(second).unwrap(), expected);
        let changed =
            serde_json::from_str(r#"{"a":{"a":true,"z":null},"z":[{"a":1,"y":2},1,3]}"#).unwrap();
        assert_ne!(sorted_json(changed).unwrap(), expected);
    }

    #[test]
    fn generated_inputs_match_the_checked_in_lock_without_unlocking() {
        use crate::providers::{Provider, gcp::Gcp};

        let bytes = include_bytes!("../../manifest.toml");
        let manifest = Manifest::parse(bytes).unwrap();
        let requirements = Gcp::new(Format::IntelTdxV4)
            .unwrap()
            .requirements(&manifest, Target::Node)
            .unwrap();
        let recipe = Recipe::resolve(&manifest.build, &requirements).unwrap();
        let inputs = Inputs::new(&manifest, &recipe).unwrap();
        inputs.check_lock(&manifest).unwrap();
        assert_eq!(
            inputs.digest,
            Inputs::new(&manifest, &crate::prepare(&manifest).unwrap())
                .unwrap()
                .digest
        );
        let dir = tempfile::tempdir().unwrap();
        inputs.stage(dir.path()).unwrap();
        inputs.verify(dir.path()).unwrap();
        for name in ["inputs.json", "flake.lock"] {
            let value =
                serde_json::from_str(&fs::read_to_string(dir.path().join(name)).unwrap()).unwrap();
            assert_eq!(sorted_json(value).unwrap(), inputs.files[name]);
        }
        // A real content change must still invalidate the lock.
        let mut changed = Manifest::parse(bytes).unwrap();
        changed.build.nixpkgs.rev = "a".repeat(40);
        assert!(
            Inputs::new(&changed, &recipe)
                .unwrap()
                .check_lock(&changed)
                .is_err()
        );
    }

    #[test]
    fn environment_is_derived_from_resolved_packages_not_a_source_template() {
        let mut manifest = Manifest::parse(include_bytes!("../../manifest.toml")).unwrap();
        let original = Inputs::new(&manifest, &crate::prepare(&manifest).unwrap()).unwrap();
        assert!(
            !Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("environment.nix")
                .exists()
        );
        let before = manifest.build.packages.clone();
        manifest.build.packages[0] = crate::manifest::PackagePin::Attribute("gcc13Stdenv".into());
        let changed = Inputs::new(&manifest, &crate::prepare(&manifest).unwrap()).unwrap();
        assert_ne!(original.digest, changed.digest);
        assert_eq!(
            original.files["environment.nix"],
            changed.files["environment.nix"]
        );
        assert!(changed.files["inputs.json"].contains("gcc13Stdenv"));
        manifest
            .build
            .packages
            .push(crate::manifest::PackagePin::Attribute("hello".into()));
        assert_ne!(
            changed.digest,
            Inputs::new(&manifest, &crate::prepare(&manifest).unwrap())
                .unwrap()
                .digest
        );
        // Restoring selections must restore the exact bytes, not merely JSON values.
        manifest.build.packages = before;
        assert_eq!(
            original.files,
            Inputs::new(&manifest, &crate::prepare(&manifest).unwrap())
                .unwrap()
                .files
        );
    }

    #[test]
    fn default_locked_and_source_changes_do_not_unlock_environment() {
        let mut m = Manifest::parse(include_bytes!("../../manifest.toml")).unwrap();
        let recipe = crate::prepare(&m).unwrap();
        let inputs = Inputs::new(&m, &recipe).unwrap();
        m.build.lock = None;
        assert!(inputs.check_lock(&m).is_err());
        m.build.lock = Some(BuildLock {
            inputs_sha256: inputs.digest.clone(),
            closure_sha256: "a".repeat(64),
        });
        inputs.check_lock(&m).unwrap();
        m.components.kernel.sha256 = "b".repeat(64);
        assert_eq!(
            Inputs::new(&m, &crate::prepare(&m).unwrap())
                .unwrap()
                .digest,
            inputs.digest
        );
        m.build
            .packages
            .push(crate::manifest::PackagePin::Attribute("hello".into()));
        assert!(
            Inputs::new(&m, &crate::prepare(&m).unwrap())
                .unwrap()
                .check_lock(&m)
                .is_err()
        );
        m.build.packages.pop();
        m.build.overlays[0].rev = "a".repeat(40);
        assert!(Inputs::new(&m, &recipe).unwrap().check_lock(&m).is_err());
    }

    #[test]
    fn lock_edit_is_structural_preserves_comments_and_rejects_races() {
        let dir = tempfile::tempdir().unwrap();
        let text = format!(
            "# keep this comment\n{}",
            include_str!("../../manifest.toml")
        );
        fs::write(dir.path().join("manifest.toml"), &text).unwrap();
        let lock = BuildLock {
            inputs_sha256: "a".repeat(64),
            closure_sha256: "b".repeat(64),
        };
        update_lock(dir.path(), text.as_bytes(), &lock).unwrap();
        let next = fs::read(dir.path().join("manifest.toml")).unwrap();
        assert!(next.starts_with(b"# keep this comment\n"));
        assert!(std::str::from_utf8(&next).unwrap().contains("[build.lock]"));
        assert_eq!(
            Manifest::parse(&next).unwrap().build.lock,
            Some(lock.clone())
        );
        assert!(update_lock(dir.path(), text.as_bytes(), &lock).is_err());
        update_lock(dir.path(), &next, &lock).unwrap();
        assert_eq!(fs::read(dir.path().join("manifest.toml")).unwrap(), next);
    }

    #[test]
    fn generated_inputs_detect_mutation_extra_files_and_symlinks() {
        let manifest = Manifest::parse(include_bytes!("../../manifest.toml")).unwrap();
        let inputs = Inputs::new(&manifest, &crate::prepare(&manifest).unwrap()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        inputs.stage(dir.path()).unwrap();
        inputs.verify(dir.path()).unwrap();
        fs::write(dir.path().join("flake.nix"), "changed").unwrap();
        assert!(inputs.verify(dir.path()).is_err());
        inputs.stage(dir.path()).unwrap();
        fs::write(dir.path().join("extra.nix"), "unexpected").unwrap();
        assert!(inputs.verify(dir.path()).is_err());
        fs::remove_file(dir.path().join("extra.nix")).unwrap();
        fs::remove_file(dir.path().join("flake.nix")).unwrap();
        std::os::unix::fs::symlink("inputs.json", dir.path().join("flake.nix")).unwrap();
        assert!(inputs.stage(dir.path()).is_err());
        assert!(inputs.verify(dir.path()).is_err());
    }

    #[test]
    fn cargo_ancestor_configuration_is_not_silently_inherited() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("checkout");
        fs::create_dir(&root).unwrap();
        fs::create_dir(dir.path().join(".cargo")).unwrap();
        fs::write(
            dir.path().join(".cargo/config.toml"),
            "[build]\nrustflags=['--cfg=ambient']\n",
        )
        .unwrap();
        assert!(reject_ancestor_cargo_config(&root).is_err());
    }

    #[test]
    fn closure_hash_ignores_registration_metadata_but_not_content_or_missing_references() {
        let path = "/nix/store/fixture-tool";
        let make = |hash: &str, time: u32| {
            serde_json::to_vec(
                &json!({path:{"narHash":hash,"references":[],"registrationTime":time}}),
            )
            .unwrap()
        };
        let first = closure_digest(&make("sha256-one", 1)).unwrap();
        assert_eq!(first, closure_digest(&make("sha256-one", 2)).unwrap());
        assert_ne!(first, closure_digest(&make("sha256-two", 1)).unwrap());
        assert!(closure_digest(b"{}").is_err());
        assert!(
            closure_digest(
                serde_json::to_vec(
                    &json!({path:{"narHash":"sha256-one","references":["/nix/store/missing"]}})
                )
                .unwrap()
                .as_slice()
            )
            .is_err()
        );
    }
}
