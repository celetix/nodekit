//! Build the pathname mapping in trusted memory from pinned inodes. No
//! directory entries on the data disk become part of the engine namespace.
use crate::{
    https::Error,
    model::{Identity, store::VerifiedFiles},
};
use rustix::mount::{MountFlags, UnmountFlags, mount, mount_bind, mount_remount, unmount};
use std::{
    fs::{self, File},
    os::{
        fd::AsRawFd as _,
        unix::fs::{MetadataExt as _, PermissionsExt as _},
    },
    path::{Path, PathBuf},
};

pub(super) struct MountedModel {
    dir: PathBuf,
    pub(super) placement: String,
    files: VerifiedFiles,
}

impl MountedModel {
    pub(super) fn create(placement: String, files: VerifiedFiles) -> Result<(Self, File), Error> {
        let dir = tempfile::Builder::new()
            .prefix("model-")
            .rand_bytes(6)
            .tempdir_in("/tmp")?;
        let policy = MountFlags::NODEV | MountFlags::NOSUID | MountFlags::NOEXEC;
        mount(
            "tmpfs",
            dir.path(),
            "tmpfs",
            policy,
            c"size=16m,nr_inodes=65536,mode=0755",
        )?;
        // Never recursively remove a still-mounted tree on an error path.
        let view = Self {
            dir: dir.keep(),
            placement,
            files,
        };
        for (path, handle) in view.files.handles() {
            let target = view.dir.join(path);
            let parent = target.parent().ok_or("missing model file parent")?;
            create_parents(&view.dir, parent)?;
            File::create_new(&target)?;
            let source = format!("/proc/self/fd/{}", handle.as_raw_fd());
            let original = fs::metadata(&source)?;
            if original.mode() & 0o004 == 0 {
                return Err("engine cannot read model file".into());
            }
            mount_bind(source, &target)?;
            mount_remount(&target, policy | MountFlags::BIND | MountFlags::RDONLY, c"")?;
            let pinned = File::open(&target)?;
            let meta = pinned.metadata()?;
            if original.dev() != meta.dev() || original.ino() != meta.ino() {
                return Err("model mount differs from verified file".into());
            }
            #[cfg(feature = "fs-verity")]
            view.files.check_projection(path, &pinned)?;
        }
        mount_remount(
            &view.dir,
            policy | MountFlags::BIND | MountFlags::RDONLY,
            c"",
        )?;
        let root = File::open(&view.dir)?;
        Ok((view, root))
    }

    pub(super) fn identity(&self) -> &Identity {
        self.files.identity()
    }
}

fn create_parents(root: &Path, parent: &Path) -> Result<(), Error> {
    let mut dir = root.to_owned();
    for component in parent.strip_prefix(root)?.components() {
        dir.push(component);
        match fs::create_dir(&dir) {
            Ok(()) => fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))?,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && dir.is_dir() => (),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

impl Drop for MountedModel {
    fn drop(&mut self) {
        if unmount(&self.dir, UnmountFlags::DETACH).is_ok() {
            let _ = fs::remove_dir(&self.dir);
        } else {
            eprintln!("nodekit: failed to retire model view");
        }
    }
}
