//! Host-side environment acquisition. Nix is a launcher, not a pinned tool.
//! Builds and measurement are read-only. Only `image lock` may update build.lock.
mod discovery;
mod staging;
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    artifact::Artifact,
    cache::{self, Captured},
    environment,
    manifest::{BuildLock, Manifest},
    recipe,
};
const CONFIG: &str = "experimental-features = nix-command flakes\nbuild-users-group =\nsandbox = true\nsandbox-fallback = false\nrequire-sigs = true\nsubstituters = https://cache.nixos.org\ntrusted-public-keys = cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=\naccept-flake-config = false\n";
// Fix object order recursively, including inside arrays. Cargo feature
// unification (serde_json/preserve_order) must not change generated file bytes.
fn sorted_json(mut value: serde_json::Value) -> Result<String> {
    value.sort_all_objects();
    Ok(serde_json::to_string_pretty(&value)?)
}

pub struct Inputs {
    files: BTreeMap<String, String>,
    pub digest: String,
}

impl Inputs {
    pub fn new(manifest: &Manifest) -> Result<Self> {
        let pin = &manifest.build.nixpkgs;
        let nodes = json!({
            "root": {"inputs":{"nixpkgs":"nixpkgs"}},
            "nixpkgs": {
                "locked": {"type":"github", "owner":"NixOS", "repo":"nixpkgs", "rev":pin.rev, "narHash":pin.nar_hash},
                "original": {"type":"github", "owner":"NixOS", "repo":"nixpkgs", "rev":pin.rev}
            }
        });
        let flake = format!(
            r#"{{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/{}";
  outputs = sources: import ./default.nix {{
    inherit (sources) nixpkgs;
    inputs = builtins.fromJSON (builtins.readFile ./inputs.json);
  }};
}}
"#,
            pin.rev
        );
        let packages = manifest
            .build
            .packages
            .iter()
            .map(|package| {
                Ok(json!({
                    "path": crate::manifest::attribute_parts(package.attribute())?,
                    "static": package.static_link(),
                }))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut files: BTreeMap<String, String> = [
            ("flake.nix", flake),
            (
                "inputs.json",
                sorted_json(json!({
                    "packages": packages, "system": "x86_64-linux",
                    "backend": manifest.components.engine.backend,
                    "platform": manifest.components.engine.platform,
                    "configuration": CONFIG,
                }))?,
            ),
            (
                "flake.lock",
                sorted_json(json!({
                    "nodes": nodes, "root":"root", "version":7
                }))?,
            ),
        ]
        .into_iter()
        .map(|(n, s)| (n.to_owned(), s))
        .collect();

        // One explicit compile-time allowlist for staging, hashing and CA reconstruction.
        for (path, bytes) in recipe::Sources::new().files {
            if let Some(name) = path.strip_prefix("image/nix/") {
                ensure!(
                    files
                        .insert(name.into(), std::str::from_utf8(bytes)?.into())
                        .is_none(),
                    "recipe shadows generated input: {name}"
                );
            }
        }
        let digest = recipe::sha256(&serde_json::to_vec(&files)?);
        Ok(Self { files, digest })
    }
    pub fn check_lock<'a>(&self, manifest: &'a Manifest) -> Result<&'a BuildLock> {
        let lock = manifest
            .build
            .lock
            .as_ref()
            .context("missing build.lock; explicitly run image lock")?;
        ensure!(
            lock.inputs_sha256 == self.digest,
            "build.lock inputs differ; review pins, then explicitly run image lock"
        );
        Ok(lock)
    }

    fn set_identity(&mut self, captured: &Captured, key: &str) -> Result<()> {
        let id = &captured.identity;
        let data = self
            .files
            .get_mut("inputs.json")
            .context("missing Nix inputs")?;
        let mut value: serde_json::Value = serde_json::from_str(data)?;
        value["identity"] = json!({
            "target": id.target, "provider": id.provider, "revision": id.revision,
            "network": captured.manifest.assembly.network_profile, "key": key,
        });
        *data = sorted_json(value)?;
        Ok(())
    }

    fn stage(&self, path: &Path) -> Result<()> {
        fs::create_dir_all(path)?;
        ensure!(
            fs::symlink_metadata(path)?.is_dir(),
            "generated environment must be a directory"
        );
        for (name, content) in &self.files {
            staging::write_once(path, name, content)?;
        }
        Ok(())
    }

    fn verify(&self, path: &Path) -> Result<()> {
        staging::verify_tree(path, &self.files)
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

pub(crate) fn store_path(path: &str) -> bool {
    path.strip_prefix("/nix/store/")
        .and_then(|p| p.split_once('-'))
        .is_some_and(|(hash, name)| {
            hash.len() == 32
                && hash
                    .bytes()
                    .all(|b| b"0123456789abcdfghijklmnpqrsvwxyz".contains(&b))
                && !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+-._?=".contains(&b))
        })
}

// Only the appliance mounts the three private subtrees of the same /run
// tmpfs here. Neither a Node target nor a workspace name authorizes store GC.
fn appliance_mounts(mounts: &str) -> bool {
    let mut device = None;
    for (root, destination) in [
        ("/ca/nix", "/nix"),
        ("/ca/image", "/workspace/nodekit/target/image"),
        ("/ca/tmp", "/tmp"),
    ] {
        let mut matching = mounts
            .lines()
            .filter(|line| line.split_whitespace().nth(4) == Some(destination));
        let Some(line) = matching.next() else {
            return false;
        };
        let mut fields = line.split_whitespace();
        let Some(dev) = fields.nth(2) else {
            return false;
        };
        if matching.next().is_some()
            || fields.next() != Some(root)
            || !line.contains(" - tmpfs ")
            || *device.get_or_insert(dev) != dev
        {
            return false;
        }
    }
    true
}

pub fn appliance_store(cache: &Path) -> Result<bool> {
    use std::os::unix::fs::MetadataExt as _;
    if cache != Path::new("/workspace/nodekit/target/image/cache")
        || rustix::process::geteuid().as_raw() != 10001
        || std::env::current_exe()? != Path::new("/usr/bin/image")
        || !appliance_mounts(&fs::read_to_string("/proc/self/mountinfo")?)
    {
        return Ok(false);
    }
    let device = cache.metadata()?.dev();
    for path in ["/nix", "/nix/store", "/nix/var/nix", "/nix/var/nix/gcroots"] {
        let path = Path::new(path);
        ensure!(
            path.canonicalize()? == path && path.metadata()?.dev() == device,
            "redirected CA store"
        );
    }
    let bootstrap = fs::read_to_string("/etc/nodekit/bootstrap-store-paths")?;
    ensure!(!bootstrap.is_empty(), "empty CA bootstrap closure");
    for path in bootstrap.lines() {
        ensure!(store_path(path), "invalid CA bootstrap root");
        let name = path
            .strip_prefix("/nix/store/")
            .context("invalid bootstrap path")?;
        let root = Path::new("/nix/var/nix/gcroots").join(format!("bootstrap-{name}"));
        ensure!(
            fs::read_link(root)? == Path::new(path),
            "unprotected CA bootstrap root"
        );
    }
    Ok(true)
}

struct Launcher {
    binary: PathBuf,
    state: PathBuf,
    certificate: PathBuf,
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
        for name in ["home", "tmp", "nix-config", "xdg-cache", "environment"] {
            fs::create_dir_all(state.join(name))?;
        }
        fs::write(state.join("nix-config/nix.conf"), CONFIG)?;
        Ok(Self {
            binary,
            state: state.into(),
            certificate,
        })
    }

    fn configure_appliance_gc(&self) -> Result<()> {
        let stats = rustix::fs::statvfs("/nix/store")?;
        let total = stats
            .f_blocks
            .checked_mul(stats.f_frsize)
            .context("invalid CA tmpfs size")?;
        ensure!(total != 0 && stats.f_files != 0, "missing CA tmpfs limits");
        // Nix 2.35 checks bytes while realizing paths, not inode availability.
        // A foreground collection also recovers space before the next acquisition.
        let low = total / 8;
        let high = total / 4;
        fs::write(
            self.state.join("nix-config/nix.conf"),
            format!("{CONFIG}min-free = {low}\nmax-free = {high}\n"),
        )?;
        eprintln!(
            "CA tmpfs before acquisition: {} of {} bytes free, {} of {} inodes free",
            stats.f_bavail * stats.f_frsize,
            total,
            stats.f_favail,
            stats.f_files
        );
        if stats.f_bavail < stats.f_blocks / 8 || stats.f_favail < stats.f_files / 8 {
            run(self.command().args(["--quiet", "store", "gc"]))?;
            let after = rustix::fs::statvfs("/nix/store")?;
            eprintln!(
                "CA tmpfs after collection: {} bytes free, {} inodes free",
                after.f_bavail * after.f_frsize,
                after.f_favail
            );
        }
        Ok(())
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

    fn realize(&self, graph: &Path, attr: &str, link: &Path) -> Result<PathBuf> {
        let out = output(
            self.flake_command("build", graph, attr)
                .arg("--out-link")
                .arg(link)
                .arg("--print-out-paths"),
        )?;
        let path = Path::new(out.trim());
        ensure!(
            store_path(out.trim()) && fs::read_link(link)? == path,
            "store root mismatch"
        );
        run(self
            .command()
            .args(["store", "verify", "--recursive", "--no-trust"])
            .arg(path))?;
        Ok(path.to_owned())
    }

    fn verification_inputs(
        &self,
        graph: &Path,
        attr: &str,
        link: &Path,
    ) -> Result<(PathBuf, BTreeMap<String, PathBuf>)> {
        let farm = self.realize(graph, attr, link)?;
        let entries = output(
            self.flake_command("eval", graph, &format!("{attr}.entries"))
                .args(["--offline", "--json"]),
        )?;
        Ok((farm, serde_json::from_str(&entries)?))
    }

    // Drop only this job's out-link. Nix owns reachability and deletion;
    // never run store GC on an operator's workstation or shared store.
    fn release(&self, link: &Path, appliance: bool) -> Result<()> {
        fs::remove_file(link)?;
        if appliance {
            run(self.command().args(["--quiet", "store", "gc"]))?;
        }
        Ok(())
    }

    fn acquire(
        &self,
        inputs: &Inputs,
        environment: &Path,
    ) -> Result<(PathBuf, String, Vec<PathBuf>)> {
        inputs.stage(environment)?;
        inputs.verify(environment)?;
        let path = self.realize(
            environment,
            "inventory",
            &self.state.join("environment/toolchain"),
        )?;
        inputs.verify(environment)?;
        // Normalize only the reviewed path-info shape, independently of the client version.
        let records = output(
            self.command()
                .args(["path-info", "--recursive", "--json"])
                .arg(&path),
        )?;
        let (digest, paths) = closure_digest(records.as_bytes())?;
        fs::write(self.state.join("environment/closure.json"), records)?;
        Ok((path, digest, paths))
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

pub fn lock(root: &Path) -> Result<()> {
    let _guard = guard(root)?;
    let bytes = cache::read_bounded(&root.join("manifest.toml"), 64 * 1024)?;
    let sources = recipe::Sources::new();
    sources.verify(root)?;
    let manifest = Manifest::parse(&bytes)?;
    let inputs = Inputs::new(&manifest)?;
    let state = root.join("target/image");
    let launcher = Launcher::new(&state)?;
    let generated = state.join("environment").join(&inputs.digest);
    let (inventory, closure_sha256, paths) = launcher.acquire(&inputs, &generated)?;
    serde_json::from_slice::<environment::ToolInventory>(&fs::read(inventory)?)?
        .validate(&paths)?;
    let lock = BuildLock {
        inputs_sha256: inputs.digest,
        closure_sha256,
    };
    sources.verify(root)?;
    update_lock(root, &bytes, &lock)?;
    println!(
        "Locked inputs {} and closure {}",
        lock.inputs_sha256, lock.closure_sha256
    );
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

/// Keep verification inputs rooted only while inspecting them. Never select
/// a build from an existing link; the approved graph determines every path.
pub fn build(
    c: &Captured,
    cache: &Path,
    key: &str,
    staging: &cache::Graph,
    deployment: bool,
    release: Option<&Path>,
) -> Result<Artifact> {
    let id = &c.identity;
    let state = staging.dir.path();
    let launcher = Launcher::new(state)?;
    if staging.appliance {
        launcher.configure_appliance_gc()?;
    }
    eprintln!(
        "Nix client: {}",
        output(launcher.command().arg("--version"))?.trim()
    );
    let mut inputs = Inputs::new(&c.manifest)?;
    let (inventory, digest, paths) = launcher.acquire(&inputs, &state.join("tools"))?;
    ensure!(
        digest == id.closure_sha256,
        "environment closure differs from build.lock"
    );
    environment::install(serde_json::from_slice(&fs::read(inventory)?)?, &paths)?;
    if let Some(root) = release {
        c.source.verify_release(root, &c.sources)?;
    }
    let roots = cache.join("roots");
    cache::private_directory(&roots)?;
    inputs.set_identity(c, key)?;
    let graph = state.join("graph");
    inputs.stage(&graph)?;
    inputs.verify(&graph)?;
    let ws = graph.join("workspace");
    c.source.stage(&ws, &c.sources)?;
    c.source.verify_staged(&ws, &c.sources)?;
    ensure!(
        !deployment || id.provider == "gcp",
        "invalid deployment target"
    );
    let volume_link = state.join("volume");
    let volume = if id.target == crate::Target::Node {
        let pin = &c.manifest.components.engine;
        let originals = state.join("engine-inputs");
        let (farm, paths) =
            launcher.verification_inputs(&graph, "native.volume.verification", &originals)?;
        let path = launcher.realize(&graph, "native.volume", &volume_link)?;
        let records = output(launcher.command().args(["path-info", "--json"]).arg(&path))?;
        let records: BTreeMap<PathBuf, StoreRecord> = serde_json::from_str(&records)?;
        ensure!(
            records.len() == 1 && records.get(&path).is_some_and(|r| r.references.is_empty()),
            "engine volume retains host store references"
        );
        let verified = crate::assembly::verify_engine(&farm, &paths, &path, pin)?;
        launcher.release(&originals, staging.appliance)?;
        Some(verified)
    } else {
        None
    };

    // The raw filesystem and kernel stay live until the gzip and EFI checks.
    let inputs_link = state.join("verification");
    let (farm, producers) =
        launcher.verification_inputs(&graph, "native.verification", &inputs_link)?;
    let has_volume = volume.is_some();
    let root = crate::assembly::verify_root(
        c,
        &fs::read(state.join("environment/closure.json"))?,
        &farm,
        &producers,
        volume,
    )?;
    if has_volume {
        launcher.release(&volume_link, staging.appliance)?;
    }

    let boot_link = if deployment {
        state.join("native")
    } else {
        roots.join(format!("native-{key}"))
    };
    let path = launcher.realize(&graph, "native", &boot_link)?;
    let native = Artifact::open(&path, key, id.target, false)?;
    crate::assembly::verify_boot(&native, c, &producers["kernel"], &root)?;
    launcher.release(&inputs_link, staging.appliance)?;
    let result = if deployment {
        let path = launcher.realize(&graph, "gcp", &roots.join(key))?;
        let image = Artifact::open(&path, key, id.target, true)?;
        crate::providers::gcp::GcpAssembly::new(&native, c.manifest.assembly.network_profile)?
            .verify(image.root())?;
        fs::remove_file(boot_link)?;
        let archive = launcher.realize(&graph, "archive", &roots.join(format!("archive-{key}")))?;
        crate::providers::gcp::verify_archive(&image, &archive)?;
        image
    } else {
        native
    };
    c.source.verify_staged(&ws, &c.sources)?;
    fs::remove_dir_all(ws)?;
    inputs.verify(&graph)?;
    result.recheck()?;
    Ok(result)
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
#[cfg(test)]
#[path = "../../tests/image/nix_environment.rs"]
mod integration;
#[cfg(test)]
pub(crate) use integration::disk_fixture;

#[cfg(test)]
mod tests {
    use super::*;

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
        let manifest = Manifest::parse(include_bytes!("../../manifest.toml")).unwrap();
        let inputs = Inputs::new(&manifest).unwrap();
        inputs.check_lock(&manifest).unwrap();
        assert_eq!(inputs.digest, Inputs::new(&manifest).unwrap().digest);
        let dir = tempfile::tempdir().unwrap();
        inputs.stage(dir.path()).unwrap();
        inputs.verify(dir.path()).unwrap();
        for name in ["inputs.json", "flake.lock"] {
            let value =
                serde_json::from_str(&fs::read_to_string(dir.path().join(name)).unwrap()).unwrap();
            assert_eq!(sorted_json(value).unwrap(), inputs.files[name]);
        }
        // A real Nix input change must still invalidate the lock.
        let mut changed = Manifest::parse(include_bytes!("../../manifest.toml")).unwrap();
        changed.build.nixpkgs.rev = "a".repeat(40);
        assert!(Inputs::new(&changed).unwrap().check_lock(&changed).is_err());
    }

    #[test]
    fn static_nix_expressions_receive_the_resolved_package_selection() {
        let mut manifest = Manifest::parse(include_bytes!("../../manifest.toml")).unwrap();
        let original = Inputs::new(&manifest).unwrap();
        for recipe in [
            "default.nix",
            "linux.nix",
            "providers/gcp.nix",
            "components/kernel.nix",
            "components/busybox.nix",
            "components/dhcpcd.nix",
            "components/setpriv.nix",
            "components/platform/default.nix",
            "components/platform/cuda.nix",
            "components/engine/default.nix",
            "components/engine/mock.nix",
            "components/engine/mock.rs",
            "components/engine/vllm.nix",
            "components/engine/vllm.lock",
        ] {
            let path = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("nix")
                .join(recipe);
            assert_eq!(original.files[recipe], fs::read_to_string(path).unwrap());
        }
        let before = manifest.build.packages.clone();
        manifest.build.packages[0] = crate::manifest::PackagePin::Attribute("gcc13Stdenv".into());
        let changed = Inputs::new(&manifest).unwrap();
        assert_ne!(original.digest, changed.digest);
        assert_eq!(original.files["default.nix"], changed.files["default.nix"]);
        assert!(changed.files["inputs.json"].contains("gcc13Stdenv"));
        manifest
            .build
            .packages
            .push(crate::manifest::PackagePin::Attribute("hello".into()));
        assert_ne!(changed.digest, Inputs::new(&manifest).unwrap().digest);
        // Restoring selections must restore the exact bytes, not merely JSON values.
        manifest.build.packages = before;
        assert_eq!(original.files, Inputs::new(&manifest).unwrap().files);
    }

    #[test]
    fn default_locked_and_source_changes_do_not_unlock_environment() {
        let mut m = Manifest::parse(include_bytes!("../../manifest.toml")).unwrap();

        let inputs = Inputs::new(&m).unwrap();
        m.build.lock = None;
        assert!(inputs.check_lock(&m).is_err());
        m.build.lock = Some(BuildLock {
            inputs_sha256: inputs.digest.clone(),
            closure_sha256: "a".repeat(64),
        });
        inputs.check_lock(&m).unwrap();
        m.assembly.network_profile = crate::manifest::NetworkProfile::Static;
        assert_eq!(Inputs::new(&m).unwrap().digest, inputs.digest);
        m.build
            .packages
            .push(crate::manifest::PackagePin::Attribute("hello".into()));
        assert!(Inputs::new(&m).unwrap().check_lock(&m).is_err());
        m.build.packages.pop();
        m.build.nixpkgs.rev = "a".repeat(40);
        assert!(Inputs::new(&m).unwrap().check_lock(&m).is_err());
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
        let inputs = Inputs::new(&manifest).unwrap();
        let dir = tempfile::tempdir().unwrap();
        inputs.stage(dir.path()).unwrap();
        inputs.verify(dir.path()).unwrap();
        fs::write(dir.path().join("flake.nix"), "changed").unwrap();
        assert!(inputs.verify(dir.path()).is_err());
        assert!(inputs.stage(dir.path()).is_err());
        fs::remove_file(dir.path().join("flake.nix")).unwrap();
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
    fn backend_and_locked_wheels_are_explicit_inputs_not_toolchain_packages() {
        use crate::manifest::Platform;

        let text = include_str!("../../manifest.toml");
        assert!(
            Manifest::parse(format!("{text}\n[[build.overlays]]\npath='vllm'\n").as_bytes())
                .is_err()
        );
        let mut manifest = Manifest::parse(text.as_bytes()).unwrap();
        let inputs = Inputs::new(&manifest).unwrap();
        let selected: serde_json::Value =
            serde_json::from_str(&inputs.files["inputs.json"]).unwrap();
        assert_eq!(selected["backend"], manifest.components.engine.backend);
        assert_eq!(
            selected["platform"],
            json!(manifest.components.engine.platform)
        );
        let generated = tempfile::tempdir().unwrap();
        inputs.stage(generated.path()).unwrap();
        let lock = generated.path().join("components/engine/vllm.lock");
        fs::write(&lock, "{}").unwrap();
        assert!(inputs.verify(generated.path()).is_err());
        assert!(inputs.stage(generated.path()).is_err());
        fs::remove_file(&lock).unwrap();
        std::os::unix::fs::symlink("vllm.nix", lock).unwrap();
        assert!(inputs.verify(generated.path()).is_err());
        let (backend, platform) = match manifest.components.engine.platform {
            Platform::Cuda => ("mock", Platform::None),
            Platform::None => ("vllm", Platform::Cuda),
        };
        manifest.components.engine.backend = backend.into();
        manifest.components.engine.platform = platform;
        let changed = Inputs::new(&manifest).unwrap();
        let selection: serde_json::Value =
            serde_json::from_str(&changed.files["inputs.json"]).unwrap();
        assert_eq!(selection["backend"], backend);
        assert_eq!(selection["platform"], json!(platform));
        assert!(selection.get("modules").is_none());
        assert_ne!(inputs.digest, changed.digest);
        assert!(changed.check_lock(&manifest).is_err());
    }

    #[test]
    fn closure_hash_ignores_registration_metadata_but_not_content_or_missing_references() {
        let path = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-fixture-tool";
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
