//! Cache pressure is never authorization to remove a live generation.
use super::{Cache, Error, Inventory};
use rustix::fs::{
    AtFlags, FlockOperation, Mode, OFlags, ResolveFlags, flock, fstatvfs, openat2, statat, unlinkat,
};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    os::{fd::AsRawFd, unix::fs::MetadataExt as _},
    time::{Duration, SystemTime},
};

const LIMIT: usize = 65_536;

fn entries(dir: &File) -> std::io::Result<fs::ReadDir> {
    fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))
}

fn open(dir: &File, name: &str, flags: OFlags) -> Result<File, Error> {
    Ok(File::from(openat2(
        dir,
        name,
        OFlags::CLOEXEC | OFlags::RDONLY | OFlags::NONBLOCK | flags,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )?))
}

// Eviction and repair both operate under the prefix lock and must never
// unlink an active file or a replacement that reused the original name.
pub(super) fn remove(dir: &File, name: &str, file: &File) -> Result<bool, Error> {
    if flock(file, FlockOperation::NonBlockingLockExclusive).is_err() {
        return Ok(false);
    }
    let meta = file.metadata()?;
    let entry = statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.ino() != entry.st_ino
        || meta.dev() != entry.st_dev
    {
        return Ok(false);
    }
    unlinkat(dir, name, AtFlags::empty())?;
    dir.sync_all()?;
    Ok(true)
}

impl Cache {
    pub(super) fn expired_partials(&self) -> Result<(), Error> {
        for item in entries(&self.tmp)?.take(LIMIT) {
            let name = item?.file_name();
            let Some(name) = name.to_str().filter(|s| crate::model::hex(s, 32)) else {
                continue;
            };
            let Ok(file) = open(&self.tmp, name, OFlags::empty()) else {
                continue;
            };
            if file
                .metadata()?
                .modified()?
                .elapsed()
                .is_ok_and(|age| age > Duration::from_secs(7200))
            {
                remove(&self.tmp, name, &file)?;
            }
        }
        Ok(())
    }

    pub(super) fn make_room(
        &self,
        origin: &Inventory,
        protected: &BTreeSet<String>,
    ) -> Result<(), Error> {
        let mut unique = BTreeSet::new();
        let mut required = 0_u64;
        for file in origin.files() {
            if unique.insert(file.sha256.as_str())
                && open(
                    &self.blobs,
                    &format!("{}/{}", &file.sha256[..2], file.sha256),
                    OFlags::PATH,
                )
                .is_err()
            {
                required = required.saturating_add(file.size);
            }
        }
        let free = || -> Result<u64, Error> {
            let v = fstatvfs(&self.disk)?;
            Ok(v.f_bavail.saturating_mul(v.f_frsize))
        };
        if free()? >= required {
            return Ok(());
        }
        let mut candidates = Vec::new();
        let mut visited = 0;
        for n in 0..=255u8 {
            let key = format!("{n:02x}");
            let Ok(dir) = open(&self.blobs, &key, OFlags::DIRECTORY) else {
                continue;
            };
            for entry in entries(&dir)? {
                visited += 1;
                if visited > LIMIT {
                    return Err("model cache scan limit".into());
                }
                let name = entry?.file_name();
                let Some(hash) = name
                    .to_str()
                    .filter(|s| crate::model::hex(s, 64) && s.starts_with(&key))
                else {
                    continue;
                };
                if protected.contains(hash) || unique.contains(hash) {
                    continue;
                }
                let Ok(file) = open(&dir, hash, OFlags::empty()) else {
                    continue;
                };
                let meta = file.metadata()?;
                if !meta.is_file() || meta.nlink() != 1 {
                    continue;
                }
                #[cfg(feature = "fs-verity")]
                if super::verity::measure(&file).is_err() {
                    continue;
                }
                candidates.push((
                    meta.accessed().unwrap_or(SystemTime::UNIX_EPOCH),
                    hash.to_owned(),
                    meta.ino(),
                ));
            }
        }
        candidates.sort_unstable();
        for (_, hash, inode) in candidates {
            let dir = open(&self.blobs, &hash[..2], OFlags::DIRECTORY)?;
            if flock(&dir, FlockOperation::NonBlockingLockExclusive).is_err() {
                continue;
            }
            let Ok(file) = open(&dir, &hash, OFlags::empty()) else {
                continue;
            };
            if file.metadata()?.ino() == inode && remove(&dir, &hash, &file)? {
                drop(file);
                if free()? >= required {
                    return Ok(());
                }
            }
        }
        Err("not enough unreserved model disk space".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removal_refuses_shared_leases_extra_links_and_swapped_paths() {
        let root = tempfile::tempdir().unwrap();
        let dir = File::open(root.path()).unwrap();
        let path = root.path().join("blob");
        let file = File::create_new(&path).unwrap();
        let lease = File::open(&path).unwrap();
        flock(&lease, FlockOperation::NonBlockingLockShared).unwrap();
        assert!(!remove(&dir, "blob", &file).unwrap());
        drop(lease);
        let other = root.path().join("other");
        fs::hard_link(&path, &other).unwrap();
        assert!(!remove(&dir, "blob", &file).unwrap());
        fs::remove_file(&other).unwrap();
        fs::rename(&path, &other).unwrap();
        fs::write(&path, b"winner").unwrap();
        assert!(!remove(&dir, "blob", &file).unwrap());
        assert_eq!(fs::read(&path).unwrap(), b"winner");
        assert!(remove(&dir, "other", &file).unwrap());
    }
}
