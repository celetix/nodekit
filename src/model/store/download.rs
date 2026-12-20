//! Single-writer, no-replace installation. All paths below are relative to
//! pinned directory handles; the external filesystem is never a trust root.
#[cfg(feature = "fs-verity")]
use super::verity;
use super::{
    CheckedRead, Error, Inventory, Lookup, VerifiedBlob, VerifiedFiles, check_disk, evict, inspect,
};
use crate::model::{ModelFile, hub};
use rustix::{
    fs::{
        AtFlags, FlockOperation, Mode, OFlags, RenameFlags, ResolveFlags, flock, mkdirat, openat2,
        renameat_with, unlinkat,
    },
    io::Errno,
};
use std::{collections::BTreeMap, fs::File, sync::Arc, time::Duration};
use tokio::{
    io::AsyncWriteExt as _,
    sync::{Semaphore, watch},
    task::{JoinSet, spawn_blocking},
};

fn confined() -> ResolveFlags {
    ResolveFlags::BENEATH | ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS
}

fn directory(parent: &File, name: &str) -> Result<File, Error> {
    match mkdirat(parent, name, Mode::RWXU) {
        Ok(()) => parent.sync_all()?,
        Err(Errno::EXIST) => (),
        Err(error) => return Err(error.into()),
    }
    Ok(File::from(openat2(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        confined(),
    )?))
}

struct Pending {
    dir: File,
    name: String,
}

impl Drop for Pending {
    fn drop(&mut self) {
        let _ = unlinkat(&self.dir, self.name.as_str(), AtFlags::empty());
    }
}

impl Pending {
    fn create(dir: File) -> Result<(Self, tokio::fs::File), Error> {
        let name = format!(
            "{:032x}",
            u128::from_le_bytes(crate::certificate::entropy()?)
        );
        let writer = openat2(
            &dir,
            name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
            confined(),
        )?;
        let pending = Self { dir, name };
        flock(&writer, FlockOperation::NonBlockingLockExclusive)?;
        Ok((pending, tokio::fs::File::from_std(File::from(writer))))
    }

    fn install(
        self,
        prefix: &File,
        entry: &ModelFile,
        damaged: Option<&File>,
        changed: Option<&watch::Receiver<()>>,
    ) -> Result<(), Error> {
        let reader = File::from(openat2(
            &self.dir,
            self.name.as_str(),
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
            confined(),
        )?);
        let meta = reader.metadata()?;
        if !meta.is_file() || meta.len() != entry.size {
            return Err("invalid staged model file".into());
        }
        #[cfg(feature = "fs-verity")]
        verity::enable(&reader)?;
        if entry
            .measure_bytes(CheckedRead {
                file: &reader,
                changed,
            })?
            .is_none()
        {
            return Err("staged model file digest mismatch".into());
        }
        // FS_IOC_ENABLE_VERITY requires MAY_WRITE even on the read-only descriptor.
        // Keep the private staging mode until verification, then seal permissions before publication.
        rustix::fs::fchmod(&reader, Mode::RUSR | Mode::RGRP | Mode::ROTH)?;
        reader.sync_all()?;
        if changed.is_some_and(|rx| rx.has_changed().unwrap_or(true)) {
            return Err("model preparation superseded".into());
        }
        // Keep the suspect inode until the replacement is verified and synced.
        // Failure to remove the exact locked inode must not turn into overwrite.
        if let Some(old) = damaged
            && !evict::remove(prefix, &entry.sha256, old)?
        {
            // The name no longer belongs to the original inode. The caller
            // will verify the winner, never replace or retry it by name.
            return Ok(());
        }
        match renameat_with(
            &self.dir,
            self.name.as_str(),
            prefix,
            entry.sha256.as_str(),
            RenameFlags::NOREPLACE,
        ) {
            Ok(()) => {
                prefix.sync_all()?;
                self.dir.sync_all()?;
            }
            Err(Errno::EXIST) => (), // full verified re-open is mandatory even after a race
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }
}

/// One cache per mounted data disk. The client has no service credentials;
/// only a pinned Hub inventory can select a download.
pub struct Cache {
    pub(super) disk: File,
    pub(super) blobs: File,
    pub(super) tmp: File,
    preparation: Arc<tokio::sync::Mutex<()>>,
    client: reqwest::Client,
    download_origin: reqwest::Url,
    slots: Arc<Semaphore>,
}

impl Cache {
    /// # Errors
    /// Requires the previously selected data mount and platform HTTPS roots.
    pub fn new(disk: File) -> Result<Self, Error> {
        check_disk(&disk)?;
        let download_origin = hub::download_origin(std::path::Path::new("/run/model-host"))?;
        let client = hub::client(Duration::from_secs(3600))?;
        let models = directory(&disk, "models")?;
        let blobs = directory(&directory(&models, "blobs")?, "sha256")?;
        let tmp = directory(&models, "tmp")?;
        Ok(Self {
            disk,
            blobs,
            tmp,
            client,
            download_origin,
            slots: Arc::new(Semaphore::new(4)),
            preparation: Arc::default(),
        })
    }

    /// Prepare exclusively from the independent inventory. The owner must
    /// recheck generation and admission before using the returned handles.
    /// # Errors
    /// Any changed origin, failed transfer or unsafe cache fails
    /// preparation. No failed object is substituted or silently overwritten.
    pub async fn prepare(
        self: &Arc<Self>,
        origin: Arc<Inventory>,
        protected: Arc<std::collections::BTreeSet<String>>,
        changed: watch::Receiver<()>,
    ) -> Result<VerifiedFiles, Error> {
        let guard = self.preparation.clone().lock_owned().await;
        if changed.has_changed()? {
            return Err("model preparation superseded".into());
        }
        let cache = self.clone();
        let inventory = origin.clone();
        let guard = spawn_blocking(move || {
            check_disk(&cache.disk)?;
            cache.expired_partials()?;
            cache.make_room(&inventory, &protected)?;
            Ok::<_, Error>(guard)
        })
        .await??;
        let mut jobs = JoinSet::new();
        let mut unique = std::collections::BTreeSet::new();
        let mut files = origin
            .files()
            .iter()
            .filter(|entry| unique.insert(entry.sha256.clone()));
        // Never drop the JoinSet on first error. A sibling can still own a
        // temporary inode, an outstanding write or a blocking verity check.
        let mut blobs = BTreeMap::new();
        let mut outcome = Ok(());
        loop {
            while outcome.is_ok() && jobs.len() < 4 && !changed.has_changed().unwrap_or(true) {
                let Some(entry) = files.next().cloned() else {
                    break;
                };
                let cache = Arc::clone(self);
                let inventory = Arc::clone(&origin);
                let cancel = changed.clone();
                jobs.spawn(async move {
                    let blob = cache.fetch(&entry, &inventory, cancel).await?;
                    Ok::<_, Error>((entry.sha256, Arc::new(blob)))
                });
            }
            let Some(job) = jobs.join_next().await else {
                break;
            };
            if outcome.is_ok() {
                outcome = job
                    .unwrap_or_else(|error| Err(error.into()))
                    .map(|(hash, blob)| {
                        blobs.insert(hash, blob);
                    });
            }
        }
        outcome?;
        if changed.has_changed()? {
            return Err("model preparation superseded".into());
        }
        let cache = Arc::clone(self);
        spawn_blocking(move || {
            let _guard = guard;
            check_disk(&cache.disk)?;
            VerifiedFiles::assemble(&origin, &blobs)
        })
        .await?
    }

    async fn fetch(
        &self,
        entry: &ModelFile,
        origin: &Inventory,
        mut changed: watch::Receiver<()>,
    ) -> Result<VerifiedBlob, Error> {
        let slot = self.slots.clone().acquire_owned().await?;
        let blobs = self.blobs.try_clone()?;
        let key = entry.sha256[..2].to_owned();
        let (prefix, slot) =
            spawn_blocking(move || directory(&blobs, &key).map(|prefix| (prefix, slot))).await??;
        // This lock is shared by competing preparations, not a proof of bytes.
        // Locking the prefix also serializes the directory durability barrier.
        tokio::time::timeout(Duration::from_secs(3600), async {
            loop {
                if changed.has_changed().unwrap_or(true) {
                    return Err(Errno::CANCELED);
                }
                match flock(&prefix, FlockOperation::NonBlockingLockExclusive) {
                    Err(Errno::AGAIN) => tokio::time::sleep(Duration::from_millis(100)).await,
                    result => return result,
                }
            }
        })
        .await??;
        let expected = entry.clone();
        let cancel = changed.clone();
        let (prefix, lookup) = spawn_blocking(move || {
            inspect(&prefix, &expected.sha256, &expected, Some(&cancel))
                .map(|status| (prefix, status))
        })
        .await??;
        let damaged = match lookup {
            Lookup::Verified(blob) => return Ok(blob),
            Lookup::Missing => None,
            Lookup::Damaged(file) => {
                // Do not spend bandwidth or touch the name while another
                // execution owns a shared lease on this inode.
                flock(&file, FlockOperation::NonBlockingLockExclusive)?;
                Some(file)
            }
        };
        let tmp = self.tmp.try_clone()?;
        let (pending, mut writer) = spawn_blocking(move || Pending::create(tmp)).await??;
        let result: Result<(), Error> = tokio::select! {
            biased;
            _ = changed.changed() => Err("model preparation superseded".into()),
            result = tokio::time::timeout(
                Duration::from_secs(3600),
                transfer(&self.client, &self.download_origin, origin, entry, &mut writer),
            ) => result.unwrap_or_else(|e| Err(e.into())),
        };
        // Join even the cancelled write, then unlink or install on the
        // blocking pool. Do not detach an unobserved cleanup task.
        let flushed = writer.flush().await;
        let writer = writer.into_std().await;
        let entry = entry.clone();
        spawn_blocking(move || {
            let _slot = slot;
            result?;
            flushed?;
            if changed.has_changed()? {
                return Err("model preparation superseded".into());
            }
            writer.sync_all()?;
            drop(writer);
            pending.install(&prefix, &entry, damaged.as_ref(), Some(&changed))?;
            // One replacement attempt per digest, including a publication
            // race. A second bad result fails rather than looping.
            match inspect(&prefix, &entry.sha256, &entry, Some(&changed))? {
                Lookup::Verified(blob) => Ok(blob),
                _ => Err("installed model file failed verification".into()),
            }
        })
        .await?
    }
}

// Only resume a partial write owned by this live operation. Never adopt an
// unauthenticated partial object left on disk by another process or boot.
async fn transfer(
    client: &reqwest::Client,
    download_origin: &reqwest::Url,
    origin: &Inventory,
    entry: &ModelFile,
    writer: &mut tokio::fs::File,
) -> Result<(), Error> {
    if let Some(bytes) = origin.git_bytes(client, entry).await? {
        writer.write_all(&bytes).await?;
        return Ok(());
    }
    let total = entry.size;
    let mut offset = 0;
    let mut retries = hub::Retries::default();
    loop {
        // Resolve again at the commit on retry. Never retain a temporary CDN URL.
        let Some(mut response) = origin
            .download(client, download_origin, entry, offset, &mut retries)
            .await?
        else {
            continue;
        };
        let remaining = total.checked_sub(offset).ok_or("invalid transfer offset")?;
        if response.headers().contains_key("content-encoding")
            || response
                .content_length()
                .is_some_and(|size| size != remaining)
            || !correct_range(response.status(), response.headers(), offset, total)
        {
            return Err("invalid model object response".into());
        }
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    let end = offset
                        .checked_add(chunk.len() as u64)
                        .filter(|&n| n <= total)
                        .ok_or("model object too large")?;
                    writer.write_all(&chunk).await?;
                    offset = end;
                }
                Ok(None) if offset == total => return Ok(()),
                Ok(None) | Err(_) if offset < total => {
                    retries.wait(None).await?;
                    break;
                }
                _ => return Err("incomplete model object".into()),
            }
        }
    }
}

fn correct_range(
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
    offset: u64,
    total: u64,
) -> bool {
    let mut ranges = headers.get_all("content-range").iter();
    if offset == 0 {
        return status == reqwest::StatusCode::OK && ranges.next().is_none();
    }
    offset < total
        && status == reqwest::StatusCode::PARTIAL_CONTENT
        && ranges.next().is_some_and(|v| {
            v.as_bytes() == format!("bytes {offset}-{}/{total}", total - 1).as_bytes()
        })
        && ranges.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest as _, Sha256};
    use std::io;

    #[test]
    fn ranges_are_exact_and_never_rewind_a_partial_write() {
        use reqwest::{StatusCode, header::HeaderMap};
        let mut headers = HeaderMap::new();
        assert!(correct_range(StatusCode::OK, &headers, 0, 8));
        assert!(!correct_range(StatusCode::OK, &headers, 4, 8));
        headers.insert("content-range", "bytes 4-7/8".parse().unwrap());
        assert!(correct_range(StatusCode::PARTIAL_CONTENT, &headers, 4, 8));
        assert!(!correct_range(StatusCode::PARTIAL_CONTENT, &headers, 3, 8));
        assert!(!correct_range(StatusCode::PARTIAL_CONTENT, &headers, 4, 9));
        headers.append("content-range", "bytes 4-7/8".parse().unwrap());
        assert!(!correct_range(StatusCode::PARTIAL_CONTENT, &headers, 4, 8));
    }

    #[tokio::test]
    #[ignore = "downloads about 273 MB from the public Hub; no model execution or cloud credentials"]
    async fn pinned_hub_files_match_independent_inventory() {
        use std::io::Seek as _;
        let origin = Inventory::fetch(
            "HuggingFaceTB/SmolLM2-135M",
            "93efa2f097d58c2a74874c7e644dbc9b0cee75a2",
        )
        .await
        .unwrap();
        assert_eq!(origin.files().len(), 8);
        assert_eq!(
            origin.digest(),
            "sha256:0d33cdd78f3912ae768babd5991ebfd733eb950e6955187ce814c9466e001664"
        );
        assert!(origin.raw.contains_key("config.json"));
        assert!(!origin.raw.contains_key("model.safetensors"));
        let http = hub::client(Duration::from_secs(300)).unwrap();
        let base = reqwest::Url::parse("https://huggingface.co").unwrap();
        for entry in origin.files() {
            let mut staged = tokio::fs::File::from_std(tempfile::tempfile().unwrap());
            transfer(&http, &base, &origin, entry, &mut staged)
                .await
                .unwrap();
            staged.flush().await.unwrap();
            let mut file = staged.into_std().await;
            file.rewind().unwrap();
            let mut hash = Sha256::new();
            assert_eq!(io::copy(&mut file, &mut hash).unwrap(), entry.size);
            assert_eq!(format!("{:x}", hash.finalize()), entry.sha256);
        }
    }

    #[cfg(feature = "fs-verity")]
    #[tokio::test]
    #[ignore = "requires the isolated config_drive.sh fixture with a verity-enabled data disk"]
    async fn repair_only_the_unleased_corrupt_inode() {
        use std::{io::Write as _, os::unix::fs::MetadataExt as _};
        let disk = File::open("/run/data-disk").unwrap();
        let cache = Arc::new(Cache::new(disk).unwrap());
        let valid = b"correct";
        let wrong = b"corrupt";
        let hash = format!("{:x}", Sha256::digest(valid));
        let files = vec![ModelFile {
            path: "config.json".into(),
            size: valid.len() as u64,
            sha256: hash.clone(),
        }];
        let source = "test/repair".to_owned();
        let revision = "a".repeat(40);
        let inventory = |bytes: &[u8]| {
            Arc::new(Inventory {
                digest: crate::model::inventory_digest(&source, &revision, &files).unwrap(),
                source: source.clone(),
                revision: revision.clone(),
                files: files.clone(),
                raw: BTreeMap::from([("config.json".to_owned(), Some(bytes.to_vec()))]),
            })
        };
        let (_tx, rx) = watch::channel(());
        let prepare = |bytes: &[u8]| cache.prepare(inventory(bytes), Arc::default(), rx.clone());
        let path = format!("/run/data-disk/models/blobs/sha256/{}/{hash}", &hash[..2]);
        directory(&cache.blobs, &hash[..2]).unwrap();
        File::create_new(&path).unwrap().write_all(wrong).unwrap();
        let old = File::open(&path).unwrap();
        verity::enable(&old).unwrap();
        let old_inode = old.metadata().unwrap().ino();
        flock(&old, FlockOperation::NonBlockingLockShared).unwrap();
        assert!(prepare(valid).await.is_err());
        assert_eq!(std::fs::metadata(&path).unwrap().ino(), old_inode);
        flock(&old, FlockOperation::Unlock).unwrap();
        // A bad replacement must not remove the original or retry forever.
        assert!(prepare(wrong).await.is_err());
        assert_eq!(std::fs::metadata(&path).unwrap().ino(), old_inode);
        let repaired = prepare(valid).await.unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), valid);
        let new_inode = std::fs::metadata(&path).unwrap().ino();
        assert_ne!(new_inode, old_inode);
        // A valid hit must not use even the available synthetic source bytes.
        let remembered = inventory(valid).metadata().unwrap();
        assert_eq!(remembered.raw.get("config.json"), Some(&None));
        let hit = cache
            .prepare(remembered, Arc::default(), rx.clone())
            .await
            .unwrap();
        assert_eq!(hit.identity().digest(), repaired.identity().digest());
        assert_eq!(std::fs::metadata(&path).unwrap().ino(), new_inode);
        drop((hit, repaired));
        std::fs::remove_file(&path).unwrap();
        File::create_new(&path).unwrap().write_all(b"x").unwrap();
        prepare(valid).await.unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), valid);
    }

    #[cfg(feature = "fs-verity")]
    #[tokio::test]
    #[ignore = "requires the isolated config_drive.sh fixture with a verity-enabled data disk"]
    async fn verified_install_and_reopen() {
        let disk = File::open("/run/data-disk").unwrap();
        let models = directory(&disk, "models").unwrap();
        let root = directory(&directory(&models, "blobs").unwrap(), "sha256").unwrap();
        let entry = ModelFile {
            path: "config.json".into(),
            size: 2,
            sha256: format!("{:x}", Sha256::digest(b"{}")),
        };
        let prefix = directory(&root, &entry.sha256[..2]).unwrap();
        let (temp, mut writer) = Pending::create(directory(&models, "tmp").unwrap()).unwrap();
        writer.write_all(b"{}").await.unwrap();
        writer.flush().await.unwrap();
        writer.sync_all().await.unwrap();
        drop(writer.into_std().await);
        temp.install(&prefix, &entry, None, None).unwrap();
        let published =
            rustix::fs::statat(&prefix, entry.sha256.as_str(), AtFlags::SYMLINK_NOFOLLOW).unwrap();
        assert_eq!(published.st_mode & 0o777, 0o444);
        let files = vec![entry];
        let source = "owner/repo".to_owned();
        let revision = "a".repeat(40);
        let digest = crate::model::inventory_digest(&source, &revision, &files).unwrap();
        let origin = Inventory {
            raw: BTreeMap::new(),
            source,
            revision,
            files,
            digest,
        };
        let snapshot = VerifiedFiles::open(&disk, &origin).unwrap();
        assert_eq!(snapshot.identity().digest(), origin.digest());
        assert_eq!(snapshot.handles().count(), 1);
        let hash = &origin.files[0].sha256;
        let source = format!("/run/data-disk/models/blobs/sha256/{}/{hash}", &hash[..2]);
        std::fs::rename(&source, format!("{source}.moved")).unwrap();
        std::fs::write(&source, b"[]").unwrap();
        assert!(VerifiedFiles::open(&disk, &origin).is_err());
        let mut desired = crate::state::Desired::default();
        let body = serde_json::json!({"generation":1,"models":[{"id":"sku","source":origin.source(),
            "revision":origin.revision()}],
            "placements":[{"id":"pabc23","model":"sku","state":"running"}]});
        assert_eq!(
            desired.accept(&serde_json::to_vec(&body).unwrap()),
            Ok(true)
        );
        let model = desired.mount(1, "pabc23", snapshot).unwrap();
        let (placement, identity) = model.execution();
        assert_eq!(placement, "pabc23");
        assert_eq!(identity.digest(), origin.digest());
        model.assert_readonly_fixture();
    }
}
