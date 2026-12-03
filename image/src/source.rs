use std::{
    fs::{self, File},
    path::{Path, PathBuf},
    process::Command,
    time::UNIX_EPOCH,
};

use anyhow::{Context, Result, ensure};

use crate::{
    components::file_hash,
    environment::ToolInventory,
    manifest::{Manifest, SourcePins},
};

fn acquire(
    cache: &Path,
    pin: &SourcePins,
    url: &str,
    download: Option<&ToolInventory>,
) -> Result<PathBuf> {
    let downloads = cache.join("downloads");
    fs::create_dir_all(&downloads)?;
    let lock = File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(downloads.join(format!("{}.lock", pin.sha256)))?;
    lock.lock().context("lock source download")?;
    let archive = downloads.join(&pin.sha256);
    if !archive.exists() {
        let tools = download.with_context(|| {
            format!(
                "source archive not prepared: {}; refusing network during component build",
                pin.sha256
            )
        })?;
        let pending = tempfile::NamedTempFile::new_in(&downloads)?;
        run(tools
            .command("curl")
            .args([
                "--disable",
                "--fail",
                "--silent",
                "--show-error",
                "--location",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--connect-timeout",
                "20",
                "--max-time",
                "900",
                "--retry",
                "2",
                "--max-filesize",
                "536870912",
                "--output",
            ])
            .arg(pending.path())
            .arg(url))?;
        ensure!(
            file_hash(pending.path())?.sha256 == pin.sha256,
            "source archive SHA-256 mismatch"
        );
        pending.as_file().sync_all()?;
        pending.persist(&archive)?;
    }
    ensure!(
        file_hash(&archive)?.sha256 == pin.sha256,
        "cached source archive SHA-256 mismatch; remove corrupt archive explicitly"
    );
    Ok(archive)
}

pub fn acquire_all(manifest: &Manifest, cache: &Path, tools: &ToolInventory) -> Result<()> {
    let pin = &manifest.components.kernel;
    acquire(
        cache,
        pin,
        &format!(
            "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-{}.tar.xz",
            pin.version
        ),
        Some(tools),
    )?;
    let pin = &manifest.components.busybox;
    acquire(
        cache,
        pin,
        &format!(
            "https://busybox.net/downloads/busybox-{}.tar.bz2",
            pin.version
        ),
        Some(tools),
    )?;
    let pin = &manifest.components.setpriv;
    acquire(
        cache,
        pin,
        &crate::components::setpriv::Setpriv::url(pin),
        Some(tools),
    )?;
    if let Some(pin) = &manifest.components.dhcpcd {
        acquire(
            cache,
            pin,
            &format!(
                "https://github.com/NetworkConfiguration/dhcpcd/releases/download/v{0}/dhcpcd-{0}.tar.xz",
                pin.version
            ),
            Some(tools),
        )?;
    }
    Ok(())
}

pub fn prepare(
    cache: &Path,
    work: &Path,
    pin: &SourcePins,
    url: &str,
    directory: &str,
) -> Result<(PathBuf, u64)> {
    let archive = acquire(cache, pin, url, None)?;
    let pending = tempfile::Builder::new()
        .prefix("extract-")
        .tempdir_in(work)?;
    run(tool("tar")
        .args([
            "--extract",
            "--no-same-owner",
            "--no-same-permissions",
            "--delay-directory-restore",
            "--file",
        ])
        .arg(&archive)
        .arg("--directory")
        .arg(pending.path()))?;
    let extracted = pending.path().join(directory);
    let metadata = fs::symlink_metadata(&extracted)?;
    ensure!(metadata.is_dir(), "source archive root is not a directory");
    let epoch = metadata.modified()?.duration_since(UNIX_EPOCH)?.as_secs();
    let tree = work.join("source");
    if tree.exists() {
        fs::remove_dir_all(&tree)?;
    }
    fs::rename(extracted, &tree)?;
    Ok((tree, epoch))
}

pub fn tool(name: &str) -> Command {
    crate::environment::tool(name)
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::BTreeMap, os::unix::fs::PermissionsExt as _};

    #[test]
    fn acquisition_uses_explicit_tools_without_installing_a_build_environment() {
        let root = tempfile::tempdir().unwrap();
        let curl = root.path().join("curl");
        fs::write(
            &curl,
            "#!/bin/sh\nwhile [ \"$1\" != --output ]; do shift; done\nshift\nprintf approved > \"$1\"\n",
        )
        .unwrap();
        fs::set_permissions(&curl, fs::Permissions::from_mode(0o755)).unwrap();
        let tools = ToolInventory {
            roots: vec![],
            path: "/usr/bin:/bin".into(),
            tools: BTreeMap::from([("curl".into(), curl.display().to_string())]),
            certificate: root.path().join("unused-test-certificate"),
        };
        let pin = SourcePins {
            version: "1".into(),
            sha256: crate::recipe::sha256(b"approved"),
        };

        let error = acquire(root.path(), &pin, "https://fixture.invalid", None).unwrap_err();
        assert!(error.to_string().contains("refusing network"));
        let path = acquire(root.path(), &pin, "https://fixture.invalid", Some(&tools)).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"approved");

        fs::remove_file(curl).unwrap();
        assert_eq!(
            acquire(root.path(), &pin, "https://fixture.invalid", None).unwrap(),
            path
        );
        fs::write(&path, "corrupt").unwrap();
        assert!(acquire(root.path(), &pin, "https://fixture.invalid", None).is_err());
    }
}
