//! Effective build environment, installed only after source/closure verification.
use std::{
    collections::BTreeMap,
    env, fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    sync::OnceLock,
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::{
    manifest::Manifest,
    nix::{Inputs, Job},
    recipe::{self, Recipe},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ToolInventory {
    pub roots: Vec<PathBuf>,
    pub path: String,
    pub tools: BTreeMap<String, String>,
    pub certificate: PathBuf,
}

impl ToolInventory {
    pub fn validate(&self, store_paths: &[PathBuf]) -> Result<()> {
        for name in ["gcc", "rustc", "cargo", "bash"] {
            ensure!(
                self.tools.contains_key(name),
                "missing environment tool: {name}"
            );
        }
        for (name, value) in &self.tools {
            ensure!(
                !name.is_empty() && name != "." && name != ".." && !name.contains('/'),
                "invalid tool name"
            );
            let path = Path::new(value);
            ensure!(
                path.is_file() && within(path, store_paths)?,
                "tool outside verified store: {name}"
            );
            ensure!(
                fs::metadata(path)?.permissions().mode() & 0o111 != 0,
                "tool is not executable: {name}"
            );
        }
        for path in env::split_paths(&self.path)
            .chain(self.roots.iter().cloned())
            .chain([self.certificate.clone()])
        {
            ensure!(
                path.is_absolute() && within(&path, store_paths)?,
                "environment path outside closure: {}",
                path.display()
            );
        }
        Ok(())
    }

    pub fn stage_tools(&self, root: &Path, store_paths: &[PathBuf]) -> Result<()> {
        self.validate(store_paths)?;
        fs::create_dir(root)?;
        for (name, source) in &self.tools {
            std::os::unix::fs::symlink(source, root.join(name))?;
        }
        for name in ["sh", "bash", "env", "mount", "unshare", "cargo"] {
            ensure!(
                root.join(name).is_file(),
                "missing required pinned tool: {name}"
            );
        }
        Ok(())
    }

    pub fn command(&self, name: &str) -> Command {
        let executable = self.tools.get(name).map_or(name, String::as_str);
        let mut command = Command::new(executable);
        command
            .env_clear()
            .env("PATH", &self.path)
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .env("TZ", "UTC")
            .env("SSL_CERT_FILE", &self.certificate)
            .env("CURL_CA_BUNDLE", &self.certificate)
            .env("GIT_SSL_CAINFO", &self.certificate)
            .env("CARGO_HTTP_CAINFO", &self.certificate)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null");
        command
    }
}

fn within(path: &Path, roots: &[PathBuf]) -> Result<bool> {
    // Some package outputs do not contain bin/. Validate the store root even for
    // such PATH entries, while executable and library checks require real files.
    let parent = path
        .ancestors()
        .find(|p| p.parent() == Some(Path::new("/nix/store")));
    let Some(parent) = parent else {
        return Ok(false);
    };
    if !roots.iter().any(|r| r == parent) {
        return Ok(false);
    }
    if path.exists() {
        let actual = path.canonicalize()?;
        return Ok(roots.iter().any(|r| actual.starts_with(r)));
    }
    Ok(true)
}

struct Installed {
    tools: ToolInventory,
    store_paths: Vec<PathBuf>,
    variables: BTreeMap<String, String>,
}

static INSTALLED: OnceLock<Installed> = OnceLock::new();

pub fn install(
    tools: ToolInventory,
    store_paths: Vec<PathBuf>,
    state: &Path,
    from_shell: bool,
) -> Result<()> {
    tools.validate(&store_paths)?;
    let mut variables = BTreeMap::new();
    if from_shell {
        // Only the generated, host-scrubbed stdenv may supply wrapper/hook values.
        // Do not forward arbitrary CARGO_*, RUST*, LD_* or user startup settings.
        for (key, value) in env::vars() {
            if key.starts_with("NIX_CFLAGS_COMPILE")
                || key.starts_with("NIX_LDFLAGS")
                || key.starts_with("NIX_HARDENING_ENABLE")
                || key.starts_with("NIX_CC_WRAPPER_TARGET")
                || key.starts_with("NIX_BINTOOLS_WRAPPER_TARGET")
                || [
                    "NIX_CC",
                    "NIX_BINTOOLS",
                    "PKG_CONFIG_PATH",
                    "PKG_CONFIG_FOR_BUILD",
                    "PKG_CONFIG",
                    "CONFIG_SHELL",
                ]
                .contains(&key.as_str())
            {
                for suffix in value.split("/nix/store/").skip(1) {
                    let name = suffix
                        .split(|c: char| {
                            c == '/' || c == ':' || c == '\'' || c == '"' || c.is_whitespace()
                        })
                        .next()
                        .unwrap_or_default();
                    ensure!(
                        within(&Path::new("/nix/store").join(name), &store_paths)?,
                        "shell references an unlocked store input in {key}"
                    );
                }
                variables.insert(key, value);
            }
        }
    }
    for (key, value) in [
        ("HOME", state.join("home").display().to_string()),
        ("TMPDIR", state.join("tmp").display().to_string()),
        ("SHELL", tools.tools["bash"].clone()),
        ("CONFIG_SHELL", tools.tools["bash"].clone()),
    ] {
        variables.insert(key.into(), value);
    }
    fs::create_dir_all(state.join("home"))?;
    fs::create_dir_all(state.join("tmp"))?;
    INSTALLED
        .set(Installed {
            tools,
            store_paths,
            variables,
        })
        .map_err(|_| anyhow::anyhow!("environment already installed"))?;
    Ok(())
}

pub fn contains(path: &Path) -> bool {
    INSTALLED
        .get()
        .is_some_and(|installed| within(path, &installed.store_paths).unwrap_or(false))
}

pub fn inventory() -> Result<&'static ToolInventory> {
    INSTALLED
        .get()
        .map(|i| &i.tools)
        .context("verified environment is not installed")
}

pub fn tool(name: &str) -> Command {
    if let Some(installed) = INSTALLED.get() {
        let mut command = installed.tools.command(name);
        command.envs(&installed.variables);
        return command;
    }
    // Unit fixtures may probe native tools without claiming an approved image
    // environment. The production executable has no ambient PATH fallback.
    #[cfg(test)]
    {
        let mut command = Command::new(name);
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .env("TZ", "UTC");
        command
    }
    #[cfg(not(test))]
    Command::new("/__nodekit_verified_environment_missing__")
}

pub fn verify(manifest: &Manifest, recipe: &Recipe, bytes: &[u8], job: &Job) -> Result<()> {
    ensure!(
        cfg!(all(target_os = "linux", target_arch = "x86_64")),
        "internal build requires native x86_64 Linux"
    );
    ensure!(
        fs::read_link("/proc/self/ns/net")? != job.parent_net_namespace,
        "build network namespace was not isolated"
    );
    for (path, tool) in [
        ("/bin/sh", "sh"),
        ("/usr/bin/env", "env"),
        ("/usr/sbin/mke2fs", "mke2fs"),
    ] {
        ensure!(
            Path::new(path).canonicalize()?
                == job.state.join("tool-bin").join(tool).canonicalize()?,
            "host tool facade is not installed: {path}"
        );
    }
    ensure!(
        env::current_dir()?.canonicalize()? == job.workspace.canonicalize()?,
        "wrong source snapshot"
    );
    ensure!(
        recipe::sha256(bytes) == job.manifest_sha256 && recipe.sources.hash() == job.recipe_sha256,
        "source changed while preparing Nix environment"
    );
    let inputs = Inputs::new(manifest, recipe)?;
    let lock = inputs.check_lock(manifest)?;
    ensure!(
        lock.inputs_sha256 == job.inputs_sha256 && lock.closure_sha256 == job.closure_sha256,
        "wrong job lock"
    );
    let shell_inventory = env::var("NODEKIT_TOOL_INVENTORY")
        .context("internal build must be launched by nix develop")?;
    ensure!(
        Path::new(&shell_inventory) == job.inventory,
        "wrong Nix shell inventory"
    );
    let tools: ToolInventory = serde_json::from_slice(&fs::read(&job.inventory)?)?;
    install(tools, job.store_paths.clone(), &job.state, true)?;
    let rust = crate::source::capture(tool("rustc").args(["--version", "--verbose"]))?;
    ensure!(
        rust.lines()
            .any(|l| l == format!("host: {}", recipe::RUST_HOST)),
        "unexpected Rust toolchain"
    );
    let compiler = &inventory()?.tools["gcc"];
    ensure!(
        crate::source::capture(tool(compiler).arg("-dumpmachine"))?.trim() == recipe::RUST_HOST,
        "unexpected GCC target"
    );
    let reports = recipe.check_components()?;
    let report = json_report(job, &rust, &reports)?;
    fs::write(job.state.join("environment/build-environment.json"), report)?;
    Ok(())
}

fn json_report(job: &Job, rust: &str, reports: &BTreeMap<&str, String>) -> Result<Vec<u8>> {
    let installed = INSTALLED.get().context("missing environment")?;
    Ok(serde_json::to_vec_pretty(&serde_json::json!({
        "status":"verified-build-environment-not-guest-attestation", "nixVersion":job.nix_version,
        "target":job.target,
        "manifestSha256":job.manifest_sha256, "recipeSha256":job.recipe_sha256,
        "inputsSha256":job.inputs_sha256, "closureSha256":job.closure_sha256,
        "rust":rust, "tools":installed.tools, "variables":installed.variables, "components":reports,
    }))?)
}
