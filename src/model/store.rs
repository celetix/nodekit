//! Verify cached bytes through pinned file descriptors, never by pathname alone.
mod download;
mod evict;
#[cfg(feature = "fs-verity")]
mod verity;

use super::{Error, FileMeasurement, Identity, ModelFile, hub::Inventory};
pub use download::Cache;
use rustix::fs::{
    FlockOperation, Mode, OFlags, ResolveFlags, StatVfsMountFlags, flock, fstatfs, fstatvfs,
    openat2,
};
use std::{
    collections::BTreeMap,
    fs::File,
    io::Seek as _,
    os::{
        fd::{AsFd as _, BorrowedFd},
        unix::fs::MetadataExt as _,
    },
    sync::Arc,
};

// Unlike aborting a spawn_blocking waiter, this interrupts the actual hash
// between reads. An outstanding kernel read must still return before cleanup.
struct CheckedRead<'a> {
    file: &'a File,
    changed: Option<&'a tokio::sync::watch::Receiver<()>>,
}

impl std::io::Read for CheckedRead<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        if self
            .changed
            .is_some_and(|rx| rx.has_changed().unwrap_or(true))
        {
            return Err(std::io::Error::other("model preparation superseded"));
        }
        std::io::Read::read(&mut self.file, bytes)
    }
}

/// Only these handles may populate a protected execution view. Do not mount
/// a snapshot directory from the untrusted disk, even after a successful hash.
pub struct VerifiedFiles {
    identity: Identity,
    files: BTreeMap<String, Arc<VerifiedBlob>>,
}

struct VerifiedBlob {
    file: File,
    content: FileMeasurement,
    #[cfg(feature = "fs-verity")]
    measurement: [u8; 32],
}

enum Lookup {
    Missing,
    Damaged(File),
    Verified(VerifiedBlob),
}

fn check_disk(disk: &File) -> Result<(), Error> {
    let policy = StatVfsMountFlags::NOSUID | StatVfsMountFlags::NODEV | StatVfsMountFlags::NOEXEC;
    if !disk.metadata()?.is_dir()
        || fstatfs(disk)?.f_type != 0xef53
        || !fstatvfs(disk)?.f_flag.contains(policy)
    {
        return Err("unsafe model data volume".into());
    }
    Ok(())
}

impl VerifiedFiles {
    /// `disk` is the independently selected and pinned `/disk` mount. This
    /// blocking operation belongs on a bounded preparation worker, not H2.
    ///
    /// # Errors
    /// Fails closed on unsafe mounts, missing verity, alias traversal, resource
    /// exhaustion, I/O errors or any mismatch with the independent Hub inventory.
    pub fn open(disk: &File, inventory: &Inventory) -> Result<Self, Error> {
        check_disk(disk)?;
        let mut blobs = BTreeMap::new();
        for entry in inventory.files() {
            let hash = &entry.sha256;
            if blobs.contains_key(hash) {
                continue;
            }
            let path = format!("models/blobs/sha256/{}/{hash}", &hash[..2]);
            let Lookup::Verified(blob) = inspect(disk, &path, entry, None)? else {
                return Err("missing or damaged model blob".into());
            };
            blobs.insert(hash.clone(), Arc::new(blob));
        }
        Self::assemble(inventory, &blobs)
    }

    // Each digest is verified once through the descriptor retained by every
    // alias. Never reconstruct a model by trusting the pathname after repair.
    fn assemble(
        inventory: &Inventory,
        blobs: &BTreeMap<String, Arc<VerifiedBlob>>,
    ) -> Result<Self, Error> {
        let mut files = BTreeMap::new();
        for entry in inventory.files() {
            let blob = blobs
                .get(&entry.sha256)
                .ok_or("missing pinned model file")?;
            #[cfg(feature = "fs-verity")]
            if verity::measure(&blob.file)? != blob.measurement {
                return Err("model verity root changed".into());
            }
            files.insert(entry.path.clone(), Arc::clone(blob));
        }
        let identity = Identity::from_measurements(
            inventory.source(),
            inventory.revision(),
            inventory.files(),
            |path| files.get(path).map(|blob| &blob.content),
        )?;
        if identity.digest() != inventory.digest() {
            return Err("unexpected model inventory".into());
        }
        Ok(Self { identity, files })
    }

    #[must_use]
    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    pub fn handles(&self) -> impl Iterator<Item = (&str, BorrowedFd<'_>)> {
        self.files
            .iter()
            .map(|(path, blob)| (path.as_str(), blob.file.as_fd()))
    }

    #[cfg(feature = "fs-verity")]
    pub(crate) fn check_projection(&self, path: &str, pinned: &File) -> Result<(), Error> {
        let blob = self.files.get(path).ok_or("unknown model projection")?;
        if verity::measure(pinned)? != blob.measurement {
            return Err("model mount verity root changed".into());
        }
        Ok(())
    }
}

fn inspect(
    dir: &File,
    path: &str,
    entry: &ModelFile,
    changed: Option<&tokio::sync::watch::Receiver<()>>,
) -> Result<Lookup, Error> {
    if changed.is_some_and(|rx| rx.has_changed().unwrap_or(true)) {
        return Err("model preparation superseded".into());
    }
    let mut file = match openat2(
        dir,
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS,
    ) {
        Ok(fd) => File::from(fd),
        Err(rustix::io::Errno::NOENT) => return Ok(Lookup::Missing),
        Err(error) => return Err(error.into()),
    };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err("unsafe model blob".into());
    }
    flock(&file, FlockOperation::NonBlockingLockShared)?;
    #[cfg(feature = "fs-verity")]
    if !verity::enabled(&file)? {
        return Ok(Lookup::Damaged(file));
    }
    if meta.len() != entry.size {
        return Ok(Lookup::Damaged(file));
    }
    #[cfg(feature = "fs-verity")]
    let measurement = verity::measure(&file)?;
    let content = entry.measure_bytes(CheckedRead {
        file: &file,
        changed,
    })?;
    #[cfg(feature = "fs-verity")]
    if verity::measure(&file)? != measurement {
        return Err("model verity root changed".into());
    }
    let Some(content) = content else {
        return Ok(Lookup::Damaged(file));
    };
    file.rewind()?;
    Ok(Lookup::Verified(VerifiedBlob {
        file,
        content,
        #[cfg(feature = "fs-verity")]
        measurement,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_changed_snapshot_interrupts_pinned_reads() {
        use std::io::{Read as _, Seek as _, Write as _};
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(b"ab").unwrap();
        file.rewind().unwrap();
        let (tx, rx) = tokio::sync::watch::channel(());
        let mut reader = CheckedRead {
            file: &file,
            changed: Some(&rx),
        };
        reader.read_exact(&mut [0]).unwrap();
        tx.send_replace(());
        assert!(reader.read_exact(&mut [0]).is_err());
    }

    #[test]
    fn rejects_mutable_files_links_and_special_files_before_hashing() {
        let dir = tempfile::tempdir().unwrap();
        let disk = File::open(dir.path()).unwrap();
        std::fs::write(dir.path().join("plain"), b"{}").unwrap();
        std::os::unix::fs::symlink("plain", dir.path().join("link")).unwrap();
        let entry = ModelFile {
            path: "config.json".into(),
            size: 2,
            sha256: "a".repeat(64),
        };
        assert!(!matches!(
            inspect(&disk, "plain", &entry, None),
            Ok(Lookup::Verified(_))
        ));
        std::fs::hard_link(dir.path().join("plain"), dir.path().join("alias")).unwrap();
        for path in ["alias", "link", "../escape", "/dev/null", "."] {
            assert!(inspect(&disk, path, &entry, None).is_err());
        }
    }
}
