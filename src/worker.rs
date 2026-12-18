//! Direct, bounded execution of the trusted image tool. The Nix sandbox applies
//! to derivations, not to this process, its caller or the Nix client itself.
use std::{
    fs::{self, File},
    os::fd::{AsFd as _, OwnedFd},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::Duration,
};

use crate::https::Error;
use tokio::sync::OwnedSemaphorePermit;

#[path = "../image/src/nix/discovery.rs"]
pub mod discovery;

/// One permit and directory lease through child teardown, payload I/O and diagnostics.
pub struct Work {
    path: PathBuf,
    _lease: File,
    _permit: OwnedSemaphorePermit,
}

impl Work {
    /// Create a private job and prune only inactive, managed job directories.
    /// # Errors
    /// Fails on I/O errors rather than removing a possibly live job.
    pub async fn create(
        jobs: &Path,
        prefix: &'static str,
        permit: OwnedSemaphorePermit,
    ) -> Result<Arc<Self>, Error> {
        let jobs = jobs.to_owned();
        tokio::task::spawn_blocking(move || Self::allocate(&jobs, prefix, permit)).await?
    }

    fn allocate(
        jobs: &Path,
        prefix: &str,
        permit: OwnedSemaphorePermit,
    ) -> Result<Arc<Self>, Error> {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        const PREFIXES: [&str; 3] = ["cli-ca-", "core-ca-", "image-verification-"];
        if !PREFIXES.contains(&prefix) || jobs.canonicalize()? != jobs {
            return Err("invalid measurement job location".into());
        }
        // Serialize allocation and cleanup, never the measurements themselves.
        let guard = File::open(jobs)?;
        guard.lock()?;
        let mut inactive = Vec::new();
        for entry in fs::read_dir(jobs)? {
            let entry = entry?;
            let name = entry.file_name();
            if !PREFIXES
                .iter()
                .any(|prefix| name.as_encoded_bytes().starts_with(prefix.as_bytes()))
            {
                continue;
            }
            let meta = entry.metadata()?;
            let path = entry.path();
            if !meta.is_dir()
                || meta.uid() != rustix::process::geteuid().as_raw()
                || meta.mode() & 0o7777 != 0o700
                || !fs::symlink_metadata(path.join(".cache-key")).is_ok_and(|m| m.is_file())
            {
                continue;
            }
            let lease = File::open(&path)?;
            match lease.try_lock() {
                Ok(()) => inactive.push((meta.modified()?, path, lease)),
                Err(fs::TryLockError::WouldBlock) => (),
                Err(fs::TryLockError::Error(error)) => return Err(error.into()),
            }
        }
        inactive.sort_unstable_by(|a, b| (&b.0, &b.1).cmp(&(&a.0, &a.1)));
        for (_, path, _lease) in inactive.into_iter().skip(16) {
            fs::remove_dir_all(path)?;
        }
        let job = tempfile::Builder::new()
            .prefix(prefix)
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(jobs)?;
        let lease = File::open(job.path())?;
        lease.lock_shared()?;
        File::create_new(job.path().join(".cache-key"))?;
        Ok(Arc::new(Self {
            path: job.keep(),
            _lease: lease,
            _permit: permit,
        }))
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Start from a trusted executable and workspace, never paths supplied by a peer.
/// # Errors
/// Rejects root, noncanonical inputs, an unsafe job directory or missing tools.
pub fn command(image: &Path, source: &Path, work: &Path) -> Result<Command, Error> {
    use std::os::unix::fs::MetadataExt as _;
    let uid = rustix::process::geteuid();
    let job = std::fs::symlink_metadata(work)?;
    let binary = std::fs::symlink_metadata(image)?;
    if uid.is_root()
        || !binary.is_file()
        || binary.mode() & 0o6002 != 0
        || image.canonicalize()? != image
        || source.canonicalize()? != source
        || !std::fs::symlink_metadata(source.join("manifest.toml"))?.is_file()
        || !job.is_dir()
        || job.uid() != uid.as_raw()
        || job.mode() & 0o7777 != 0o700
        || work.canonicalize()? != work
        || work.parent() != Some(source.join("target/image/jobs").as_path())
    {
        return Err("invalid image executable, workspace or job directory".into());
    }
    let mut command = Command::new(image);
    let certificate = discovery::certificate()?;
    command
        .current_dir(source)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", work)
        .env("TMPDIR", work)
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .env("NODEKIT_NIX", discovery::binary()?)
        .env("NODEKIT_BOOTSTRAP_CA", &certificate)
        .env("NIX_SSL_CERT_FILE", certificate);
    Ok(command)
}

/// Only public metadata and the original decoded manifest enter the child.
/// # Errors
/// Rejects unsupported profiles, invalid inputs and existing job files.
pub fn measurement(
    command: &mut Command,
    work: &Path,
    target: &str,
    provider: &str,
    format: &str,
    revision: &str,
    manifest: &str,
) -> Result<(), Error> {
    use std::{io::Write as _, os::unix::fs::OpenOptionsExt as _};
    if !matches!(target, "node" | "ca")
        || provider != "gcp"
        || format != "intel-tdx-v4"
        || !(1..=64 * 1024).contains(&manifest.len())
        || !(revision == "00000000"
            || revision.len() == 40
                && revision
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    {
        return Err("unsupported image measurement".into());
    }
    let path = work.join("manifest.toml");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?
        .write_all(manifest.as_bytes())?;
    command.args(["measure", target]).arg(path).args([
        "--provider",
        provider,
        "--format",
        format,
        "--revision",
        revision,
    ]);
    Ok(())
}

/// Re-read the checked store path after validating its role, key and GC root.
/// Keep the job slot during blocking I/O even if the HTTP task is cancelled.
/// # Errors
/// Rejects redirected paths, extra entries, incorrect modes or a changed payload.
pub async fn verify_payload(path: &Path, digest: &str, permit: Arc<Work>) -> Result<(), Error> {
    let path = path.to_owned();
    let digest = digest.to_owned();
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        check_payload(&path, &digest)
    })
    .await?
}

fn check_payload(path: &Path, digest: &str) -> Result<(), Error> {
    use crate::providers::gcp::expected::{PAYLOAD, payload_hash};
    use rustix::fs::{Mode, OFlags, open, openat};
    use sha2::{Digest as _, Sha256};
    use std::{fs::File, io::Read as _, os::unix::fs::MetadataExt as _};

    if path.canonicalize()? != path || std::fs::read_dir(path)?.count() != PAYLOAD.len() {
        return Err("unexpected GCP output directory".into());
    }
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let dir = open(path, flags | OFlags::DIRECTORY, Mode::empty())?;
    let mut files: [(u64, String); PAYLOAD.len()] = Default::default();
    let mut buffer = vec![0; 1024 * 1024];
    for (name, slot) in PAYLOAD.into_iter().zip(&mut files) {
        let mut file = File::from(openat(&dir, name, flags, Mode::empty())?);
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.mode() & 0o7777 != 0o444
            || meta.len() == 0
            || meta.len() > 10 << 30
        {
            return Err("invalid GCP payload file".into());
        }
        let mut hash = Sha256::new();
        let mut remaining = meta.len();
        while remaining > 0 {
            let count = file.read(&mut buffer)?;
            if count == 0 || count as u64 > remaining {
                return Err("changed GCP payload length".into());
            }
            hash.update(&buffer[..count]);
            remaining -= count as u64;
        }
        if file.read(&mut buffer[..1])? != 0 {
            return Err("changed GCP payload length".into());
        }
        *slot = (meta.len(), format!("{:x}", hash.finalize()));
    }
    if payload_hash(files) != digest {
        return Err("GCP payload digest mismatch".into());
    }
    Ok(())
}

struct Job {
    child: Option<Child>,
    pid: rustix::process::Pid,
    permit: Arc<Work>,
}

impl Job {
    fn start(mut command: Command, permit: Arc<Work>) -> Result<Self, Error> {
        use rustix::thread::{CapabilitySet, CapabilitySets};
        // Linux capabilities and NoNewPrivileges belong to the spawning thread.
        // Do not alter the CA listener or a reusable Tokio runtime thread.
        // Fail before spawning on kernels without CONFIG_PROC_CHILDREN.
        File::open("/proc/thread-self/children")?;
        rustix::process::set_child_subreaper(Some(rustix::process::getpid()))?;
        let child = std::thread::Builder::new()
            .spawn(move || -> Result<Child, Error> {
                rustix::thread::set_no_new_privs(true)?;
                rustix::thread::clear_ambient_capability_set()?;
                rustix::thread::set_capabilities(
                    None,
                    CapabilitySets {
                        effective: CapabilitySet::empty(),
                        permitted: CapabilitySet::empty(),
                        inheritable: CapabilitySet::empty(),
                    },
                )?;
                Ok(command.spawn()?)
            })?
            .join()
            .map_err(|_| "image spawn thread failed")??;
        let pid = rustix::process::Pid::from_raw(i32::try_from(child.id())?)
            .ok_or("invalid image PID")?;
        Ok(Self {
            child: Some(child),
            pid,
            permit,
        })
    }

    async fn finish(mut self) -> Result<std::process::ExitStatus, Error> {
        let child = self.child.take().ok_or("missing local child")?;
        let pid = self.pid;
        let permit = Arc::clone(&self.permit);
        tokio::task::spawn_blocking(move || finish(child, pid, permit, false)).await?
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        if let Some(child) = self.child.take() {
            let pid = self.pid;
            let permit = Arc::clone(&self.permit);
            tokio::task::spawn_blocking(move || {
                let _ = finish(child, pid, permit, true);
            });
        }
    }
}

fn process_ids(pid: i32) -> std::io::Result<Option<(i32, i32)>> {
    let stat = match fs::read(format!("/proc/{pid}/stat")) {
        Ok(bytes) => bytes,
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let stat = String::from_utf8_lossy(&stat);
    Ok(stat.rsplit_once(") ").and_then(|(_, fields)| {
        let mut values = fields.split_whitespace().skip(1);
        Some((values.next()?.parse().ok()?, values.next()?.parse().ok()?))
    }))
}

// The stopped image subreaper cannot fork or reap. Each exiting direct
// child reparents its surviving children here before its pidfd is readable.
// Walk successive generations, not a fixed number of process-tree snapshots.
fn drain_descendants(leader: rustix::process::Pid, pinned: &mut Vec<OwnedFd>) -> Result<(), Error> {
    use rustix::process::{Pid, PidfdFlags, pidfd_open};
    let owner = leader.as_raw_pid();
    let mut seen = std::collections::BTreeSet::new();
    loop {
        let start = pinned.len();
        for thread in fs::read_dir(format!("/proc/{owner}/task"))? {
            let children = fs::read_to_string(thread?.path().join("children"))?;
            for value in children.split_whitespace() {
                let raw = value.parse::<i32>()?;
                if !seen.insert(raw) {
                    continue;
                }
                let child = Pid::from_raw(raw).ok_or("invalid image child PID")?;
                let fd = pidfd_open(child, PidfdFlags::empty())?;
                if process_ids(raw)?.map(|ids| ids.0) != Some(owner) {
                    return Err("image child changed parent during cancellation".into());
                }
                pinned.push(fd);
            }
        }
        if start == pinned.len() {
            return Ok(());
        }
        stop_descendants(&pinned[start..])?;
    }
}

fn stop_descendants(pinned: &[OwnedFd]) -> Result<(), Error> {
    use rustix::{
        event::{PollFd, PollFlags, poll},
        process::{Signal, pidfd_send_signal},
    };
    for fd in pinned {
        match pidfd_send_signal(fd, Signal::KILL) {
            Ok(()) | Err(rustix::io::Errno::SRCH) => (),
            Err(e) => return Err(e.into()),
        }
    }
    for fd in pinned {
        let mut descriptors = [PollFd::new(fd, PollFlags::IN)];
        loop {
            match poll(&mut descriptors, None) {
                Err(rustix::io::Errno::INTR) => (),
                Ok(1)
                    if descriptors[0]
                        .revents()
                        .intersects(PollFlags::IN | PollFlags::HUP) =>
                {
                    break;
                }
                _ => return Err("unconfirmed image descendant exit".into()),
            }
        }
    }
    Ok(())
}

fn cancel(pid: rustix::process::Pid, pinned: &mut Vec<OwnedFd>) -> Result<(), Error> {
    use rustix::process::{Signal, WaitId, WaitIdOptions, kill_process, kill_process_group};
    // Keep the image subreaper alive while Nix handles TERM. Orphans then
    // stay attributable to this job, including builders in other sessions.
    match kill_process(pid, Signal::STOP) {
        Ok(()) => wait(
            &WaitId::Pid(pid),
            WaitIdOptions::STOPPED | WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
        )?,
        Err(rustix::io::Errno::SRCH) => return Ok(()),
        Err(e) => return Err(e.into()),
    }
    let _ = kill_process_group(pid, Signal::TERM);
    std::thread::sleep(Duration::from_secs(2));
    drain_descendants(pid, pinned)
}

// Keep the leader waitable to fence process-group identity. Reap only our own
// descendants. Do not recycle the slot on uncertain cleanup.
fn finish(
    mut child: Child,
    pid: rustix::process::Pid,
    permit: Arc<Work>,
    cancelled: bool,
) -> Result<std::process::ExitStatus, Error> {
    use rustix::process::{PidfdFlags, WaitId, WaitIdOptions, pidfd_open};
    let result = (|| {
        let mut pinned = Vec::new();
        let capture = if cancelled {
            cancel(pid, &mut pinned)
        } else {
            Ok(())
        };
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        wait(
            &WaitId::Pid(pid),
            WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
        )?;
        // After the image leader exits, its zombies belong to this subreaper.
        // A failed drain retains the slot even if the known children exit.
        let cleanup = if capture.is_err() {
            stop_descendants(&pinned)
        } else {
            Ok(())
        };
        for fd in &pinned {
            wait(&WaitId::PidFd(fd.as_fd()), WaitIdOptions::EXITED)?;
        }
        drop(pinned);
        let parent = rustix::process::getpid().as_raw_pid();
        let group = pid.as_raw_pid();
        for entry in std::fs::read_dir("/proc")? {
            let entry = entry?;
            let Ok(raw) = entry.file_name().to_string_lossy().parse::<i32>() else {
                continue;
            };
            let Some(adopted) = rustix::process::Pid::from_raw(raw) else {
                continue;
            };
            if adopted == pid {
                continue;
            }
            if process_ids(raw)? == Some((parent, group)) {
                let descriptor = pidfd_open(adopted, PidfdFlags::empty())?;
                wait(&WaitId::PidFd(descriptor.as_fd()), WaitIdOptions::EXITED)?;
            }
        }
        let status = child.wait()?;
        capture?;
        cleanup?;
        Ok(status)
    })();
    if result.is_err() {
        eprintln!("image worker teardown failed; slot retained");
        std::mem::forget(permit);
    }
    result
}

fn wait(
    id: &rustix::process::WaitId<'_>,
    options: rustix::process::WaitIdOptions,
) -> Result<(), Error> {
    loop {
        match rustix::process::waitid(id.clone(), options) {
            Ok(Some(_)) => return Ok(()),
            Ok(None) => return Err("missing worker exit status".into()),
            Err(rustix::io::Errno::INTR) => {}
            Err(error) => return Err(error.into()),
        }
    }
}

fn channel() -> std::io::Result<(tokio::net::UnixStream, Stdio)> {
    let (reader, writer) = std::os::unix::net::UnixStream::pair()?;
    reader.set_nonblocking(true)?;
    Ok((
        tokio::net::UnixStream::from_std(reader)?,
        std::os::fd::OwnedFd::from(writer).into(),
    ))
}

async fn drain(
    mut reader: tokio::net::UnixStream,
    mut destination: impl std::io::Write,
    limit: usize,
    error: &'static str,
) -> Result<(), Error> {
    use tokio::io::AsyncReadExt as _;
    let mut buffer = vec![0; 8192];
    let mut remaining = limit;
    loop {
        let count = reader.read(&mut buffer).await?;
        if count == 0 {
            return Ok(());
        }
        remaining = remaining.checked_sub(count).ok_or(error)?;
        destination.write_all(&buffer[..count])?;
    }
}

/// Collect stdout and stderr concurrently. Cancellation owns process-group cleanup.
/// # Errors
/// Rejects spawn, stream, exit and teardown failures before returning a result.
pub async fn run(mut command: Command, permit: Arc<Work>) -> Result<Vec<u8>, Error> {
    use std::os::unix::process::CommandExt as _;
    let (stdout, output_writer) = channel()?;
    let (stderr, log_writer) = channel()?;
    let log = File::create_new(permit.path().join("measure.log"))?;
    command
        .stdin(Stdio::null())
        .stdout(output_writer)
        .stderr(log_writer)
        .process_group(0);
    let job = Job::start(command, permit)?;
    let descriptor = tokio::io::unix::AsyncFd::new(rustix::process::pidfd_open(
        job.pid,
        rustix::process::PidfdFlags::NONBLOCK,
    )?)?;
    let mut output = Vec::new();
    let status = {
        let streams = async {
            tokio::try_join!(
                drain(
                    stdout,
                    &mut output,
                    16 * 1024,
                    "local image result exceeds limit"
                ),
                drain(
                    stderr,
                    log,
                    8 * 1024 * 1024,
                    "local image log exceeds limit"
                ),
            )
        };
        tokio::pin!(streams);
        let drained = tokio::select! {
            ready = descriptor.readable() => { ready?.retain_ready(); false }
            result = &mut streams => {
                result?;
                descriptor.readable().await?.retain_ready();
                true
            }
        };
        let status = job.finish().await?;
        if !drained {
            tokio::time::timeout(Duration::from_secs(2), streams).await??;
        }
        status
    };
    if !status.success() {
        return Err("local image job failed; inspect the bounded job log".into());
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_check_rejects_replacement_extra_entries_modes_and_links() {
        use crate::providers::gcp::expected::{PAYLOAD, payload_hash};
        use sha2::{Digest as _, Sha256};
        use std::{
            fs,
            os::unix::fs::{PermissionsExt as _, symlink},
        };
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().canonicalize().unwrap();
        let digest = payload_hash(PAYLOAD.map(|name| {
            let file = dir.join(name);
            fs::write(&file, name).unwrap();
            fs::set_permissions(file, fs::Permissions::from_mode(0o444)).unwrap();
            (
                name.len() as u64,
                format!("{:x}", Sha256::digest(name.as_bytes())),
            )
        }));
        // Independent Python producer in tests/support/local_image_fixture.py.
        assert_eq!(
            digest,
            "0af3956aea543125b544867cf8320b8e08c10582540107b012b1c6eb4dde430d"
        );
        check_payload(&dir, &digest).unwrap();
        assert!(check_payload(&dir, &"0".repeat(64)).is_err());
        let extra = dir.join("disk.raw.tar.gz");
        fs::write(&extra, "extra").unwrap();
        assert!(check_payload(&dir, &digest).is_err());
        fs::remove_file(extra).unwrap();
        let initrd = dir.join("initrd.gz");
        fs::set_permissions(&initrd, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(check_payload(&dir, &digest).is_err());
        fs::write(&initrd, "initrd.xx").unwrap();
        fs::set_permissions(&initrd, fs::Permissions::from_mode(0o444)).unwrap();
        assert!(check_payload(&dir, &digest).is_err());
        fs::remove_file(&initrd).unwrap();
        symlink("bzImage", initrd).unwrap();
        assert!(check_payload(&dir, &digest).is_err());
    }

    #[test]
    fn prune_only_managed_inactive_records_and_hold_the_slot_for_clones() {
        let root = tempfile::tempdir().unwrap();
        let jobs = root.path().canonicalize().unwrap();
        let slots = Arc::new(tokio::sync::Semaphore::new(2));
        let allocate = || {
            Work::allocate(
                &jobs,
                "core-ca-",
                Arc::clone(&slots).try_acquire_owned().unwrap(),
            )
            .unwrap()
        };
        let live = allocate();
        let held = Arc::clone(&live);
        drop(live);
        let unrelated = jobs.join("core-ca-unmanaged");
        fs::create_dir(&unrelated).unwrap();
        let link = jobs.join("core-ca-symlink");
        std::os::unix::fs::symlink(held.path(), &link).unwrap();
        for _ in 0..20 {
            drop(allocate());
        }
        let newest = allocate();
        assert!(held.path().is_dir() && newest.path().is_dir());
        assert!(unrelated.is_dir() && link.is_symlink());
        assert_eq!(fs::read_dir(&jobs).unwrap().count(), 16 + 2 + 2);
        assert_eq!(slots.available_permits(), 0);
        drop(held);
        assert_eq!(slots.available_permits(), 1);
    }

    #[tokio::test]
    async fn child_privilege_drop_does_not_change_the_callers_thread() {
        let work = tempfile::tempdir().unwrap();
        let before = rustix::thread::capabilities(None).unwrap();
        let nnp = rustix::thread::no_new_privs().unwrap();
        let mut command = Command::new("/bin/sh");
        command.env_clear().arg("-c").arg(
            "while read -r k v; do case $k in CapInh:|CapPrm:|CapEff:|CapAmb:) test \"$v\" = 0000000000000000 || exit 1;; NoNewPrivs:) printf %s \"$v\";; esac; done </proc/self/status",
        );
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let permit = Work::create(work.path(), "cli-ca-", slots.acquire_owned().await.unwrap())
            .await
            .unwrap();
        let output = run(command, permit).await.unwrap();
        assert_eq!(output, b"1");
        assert_eq!(rustix::thread::capabilities(None).unwrap(), before);
        assert_eq!(rustix::thread::no_new_privs().unwrap(), nnp);
    }

    #[tokio::test]
    async fn drains_both_channels_at_the_exact_limits_and_observes_exit() {
        let work = tempfile::tempdir().unwrap();
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        for exit in ["0", "42"] {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", "head -c 8192 /dev/zero; head -c 8388608 /dev/zero >&2; head -c 8192 /dev/zero; exit \"$1\"", "fixture", exit]);
            let permit = Work::create(
                work.path(),
                "cli-ca-",
                Arc::clone(&slots).acquire_owned().await.unwrap(),
            )
            .await
            .unwrap();
            let log = permit.path().join("measure.log");
            let result = tokio::time::timeout(Duration::from_secs(10), run(command, permit))
                .await
                .unwrap();
            if exit == "0" {
                assert_eq!(result.unwrap(), vec![0; 16 * 1024]);
            } else {
                assert!(result.unwrap_err().to_string().contains("job failed"));
            }
            assert_eq!(std::fs::metadata(log).unwrap().len(), 8 * 1024 * 1024);
            assert_eq!(slots.available_permits(), 1);
        }
    }
}
