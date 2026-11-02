use std::{
    fs::{self, File},
    path::{Path, PathBuf},
    process::Command,
    time::UNIX_EPOCH,
};

use anyhow::{Context, Result, ensure};

use crate::{components::file_hash, manifest::SourcePins};

pub fn prepare(
    cache: &Path,
    work: &Path,
    pin: &SourcePins,
    url: &str,
    directory: &str,
) -> Result<(PathBuf, u64)> {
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
        let pending = tempfile::NamedTempFile::new_in(&downloads)?;
        run(tool("curl")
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
    drop(lock);

    let pending = tempfile::Builder::new()
        .prefix("extract-")
        .tempdir_in(work)?;
    // GNU tar detects compression from the verified archive, not its filename.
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
    let mut command = Command::new(name);
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/tmp")
        .env("LC_ALL", "C")
        .env("TZ", "UTC");
    command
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
