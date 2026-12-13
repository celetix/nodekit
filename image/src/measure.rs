//! Reconstruct an approved role from public inputs, never from live evidence.
use std::{
    fs::File,
    io::{self, Read as _, Write as _},
    os::{fd::AsFd as _, unix::fs::MetadataExt as _},
    path::{Path, PathBuf},
};

use anyhow::{Result, ensure};
use rustix::fs::{Mode, OFlags, open, openat};

use crate::{
    Profile, Target,
    cache::{self, Request},
    manifest::Manifest,
    providers::{Format, gcp::Gcp},
};

#[derive(clap::Args, Debug)]
pub struct Measure {
    #[arg(value_parser = Target::parse)]
    target: Target,
    manifest: PathBuf,
    #[arg(long, value_parser = Profile::parse)]
    provider: Profile,
    #[arg(long, value_parser = Format::parse)]
    format: Format,
    #[arg(long)]
    revision: String,
}

impl Measure {
    fn approve(&self, source: &Path) -> Result<(Request, Vec<u8>, File)> {
        ensure!(
            self.provider == Profile::Gcp && self.format == Format::IntelTdxV4,
            "unsupported automatic measurement profile"
        );
        let path = source.join(&self.manifest);
        let jobs = source.join("target/image/jobs");
        let work = path
            .parent()
            .ok_or_else(|| anyhow::anyhow!("missing measurement job"))?;
        ensure!(
            path.file_name().is_some_and(|name| name == "manifest.toml")
                && work.parent() == Some(jobs.as_path())
                && path.canonicalize()?.as_os_str() == path.as_os_str(),
            "expected jobs/<job>/manifest.toml without symlinks"
        );
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        let dir = File::from(open(work, flags | OFlags::DIRECTORY, Mode::empty())?);
        dir.lock_shared()?;
        let uid = rustix::process::geteuid().as_raw();
        let meta = dir.metadata()?;
        ensure!(
            meta.uid() == uid && meta.mode() & 0o7777 == 0o700,
            "expected private measurement directory"
        );
        let file = File::from(openat(&dir, "manifest.toml", flags, Mode::empty())?);
        let meta = file.metadata()?;
        ensure!(
            meta.is_file()
                && meta.nlink() == 1
                && meta.uid() == uid
                && meta.mode() & 0o7777 == 0o600
                && (1..=64 * 1024).contains(&meta.len()),
            "expected private measurement manifest"
        );
        let mut manifest = String::new();
        file.take(64 * 1024 + 1).read_to_string(&mut manifest)?;
        ensure!(
            manifest.len() as u64 == meta.len(),
            "measurement manifest length changed"
        );
        let approved = cache::read_bounded(&source.join("manifest.toml"), 64 * 1024)?;
        Manifest::parse(&approved)?;
        Manifest::parse(manifest.as_bytes())?;
        let reference: toml::Value = toml::from_str(std::str::from_utf8(&approved)?)?;
        let candidate: toml::Value = toml::from_str(&manifest)?;
        // Different serialization or networking is not permission to execute
        // different build code. Revision labels do not authorize Git retrieval.
        for table in ["build", "components"] {
            ensure!(
                reference.get(table) == candidate.get(table),
                "unapproved local {table} inputs"
            );
        }
        Ok((
            Request {
                target: self.target,
                provider: self.provider.as_str().into(),
                format: Some(self.format.as_str().into()),
                revision: self.revision.clone(),
                manifest,
            },
            approved,
            dir,
        ))
    }

    pub fn run(self, source: &Path) -> Result<()> {
        // Reserve the original channel (close-on-exec) for the final result.
        // All producer diagnostics, including inherited subprocess stdout, go
        // to stderr. This is a one-shot CLI, before any subprocess is started.
        let mut output = File::from(io::stdout().as_fd().try_clone_to_owned()?);
        rustix::stdio::dup2_stdout(io::stderr())?;
        ensure!(
            !rustix::process::geteuid().is_root(),
            "measurement requires an unprivileged user"
        );
        let (request, approved, job) = self.approve(source)?;
        // Keep orphaned Nix helpers in this job's ancestry until the launcher exits.
        #[cfg(target_os = "linux")]
        rustix::process::set_child_subreaper(Some(rustix::process::getpid()))?;
        let cache = source.join("target/image/cache");
        cache::private_directory(&cache)?;
        ensure!(cache.canonicalize()? == cache, "invalid cache path");
        // Stop at the verified GCP boot payload; disk packaging is deployment-only.
        let result = (|| -> Result<_> {
            let prepared = cache::prepare(source, &request, &approved, false, Some(&job))?;
            let expected = Gcp::new(self.format)?.expected(&prepared.image, &cache)?;
            let bytes = prepared.encode_expected(&expected)?;
            Ok((prepared, bytes))
        })();
        // This one-shot process has no unrelated children. Also drain on failure;
        // do not orphan a detached helper into a concurrent caller's job.
        #[cfg(target_os = "linux")]
        loop {
            match rustix::process::wait(rustix::process::WaitOptions::empty()) {
                Ok(_) | Err(rustix::io::Errno::INTR) => (),
                Err(rustix::io::Errno::CHILD) => break,
                Err(error) => return Err(error.into()),
            }
        }
        let (_prepared, result) = result?;
        ensure!(result.len() <= 16 * 1024, "image measurement exceeds limit");
        output.write_all(&result)?;
        Ok(())
    }
}

#[cfg(test)]
#[path = "../../tests/image/measure.rs"]
mod tests;
