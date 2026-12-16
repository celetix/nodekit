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
        const REQUIRED: &[&str] = &[
            "env",
            "sh",
            "nix",
            "nix-store",
            "debugfs",
            "e2fsck",
            "mke2fs",
            "gzip",
            "mcopy",
            "mdir",
            "sfdisk",
            "tar",
            "curl",
            "git",
        ];
        ensure!(
            self.tools.len() == REQUIRED.len(),
            "unexpected tool inventory"
        );
        ensure!(self.certificate.is_file(), "missing certificate bundle");
        for &name in REQUIRED {
            ensure!(
                self.tools.contains_key(name),
                "missing environment tool: {name}"
            );
        }
        for (name, value) in &self.tools {
            let path = Path::new(value);
            ensure!(
                path.file_name().is_some_and(|file| file == name.as_str())
                    && path.is_file()
                    && within(path, store_paths)?,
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

    pub fn command(&self, name: &str) -> Command {
        let executable = self
            .tools
            .get(name)
            .map_or("/__nodekit_unapproved_tool__", String::as_str);
        let mut command = Command::new(executable);
        command
            .env_clear()
            .env("PATH", &self.path)
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .env("TZ", "UTC")
            .env("SSL_CERT_FILE", &self.certificate)
            .env("CURL_CA_BUNDLE", &self.certificate);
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

static TOOLS: OnceLock<ToolInventory> = OnceLock::new();

pub fn install(tools: ToolInventory, paths: &[PathBuf]) -> Result<()> {
    tools.validate(paths)?;
    TOOLS
        .set(tools)
        .map_err(|_| anyhow::anyhow!("verification tools already installed"))
}
pub fn inventory() -> Result<&'static ToolInventory> {
    TOOLS.get().context("missing verified tool inventory")
}

pub fn tool(name: &str) -> Command {
    if let Some(tools) = TOOLS.get() {
        return tools.command(name);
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

pub fn run(command: &mut Command) -> Result<()> {
    let status = command
        .status()
        .with_context(|| format!("start {command:?}"))?;
    ensure!(status.success(), "{command:?} failed: {status}");
    Ok(())
}

pub fn capture(command: &mut Command) -> Result<String> {
    let output = command
        .output()
        .with_context(|| format!("start {command:?}"))?;
    ensure!(
        output.status.success(),
        "{command:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8(output.stdout)?)
}
