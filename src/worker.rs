//! Secret-free Linux build process boundary. No Quote, policy, source approval,
//! certificate, assignment or trust state belongs in this module.
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use crate::https::Error;

#[path = "../image/src/nix/discovery.rs"]
pub mod discovery;

pub struct Paths<'a> {
    pub image: &'a Path,
    pub source: &'a Path,
    pub cache: &'a Path,
    pub launcher: &'a Path,
}

/// Exec only the trusted namespace tool, before the caller creates any secrets.
/// # Errors
/// Returns only when privilege reset or exec fails.
#[must_use]
pub fn trampoline() -> Error {
    use std::os::unix::process::CommandExt as _;
    if let Err(error) = rustix::thread::set_no_new_privs(true)
        .and_then(|()| rustix::thread::clear_ambient_capability_set())
    {
        return error.into();
    }
    std::process::Command::new("/usr/bin/bwrap")
        .args(std::env::args_os().skip(2))
        .exec()
        .into()
}

/// Trusted outer bwrap → Pasta → capability-free inner bwrap → image tool.
/// Only public files and dedicated working storage cross this boundary.
/// # Errors
/// Fails closed on missing tools, resolver, runtime inventory or unsafe paths.
pub fn command(paths: &Paths<'_>, work: &Path) -> Result<std::process::Command, Error> {
    let resolvers = std::fs::read_to_string("/etc/resolv.conf")?;
    let resolver = resolvers
        .lines()
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            (fields.next()? == "nameserver")
                .then(|| fields.next()?.parse::<std::net::IpAddr>().ok())
                .flatten()
        })
        .ok_or("execution environment has no DNS resolver")?;
    let forward = if resolver.is_ipv4() {
        "169.254.0.53"
    } else {
        "fd00::53"
    };
    std::fs::write(work.join("resolv.conf"), format!("nameserver {forward}\n"))?;
    let mut command = std::process::Command::new(paths.launcher);
    command
        .arg("--worker-bwrap")
        .arg("--ro-bind")
        .arg(paths.launcher)
        .arg("/nodekit-worker-launch");
    let bootstrap = bootstrap_stores()?;
    for path in ["/usr/bin/pasta", "/usr/bin/bwrap"] {
        public_runtime_mount(&mut command, path, bootstrap.as_deref())?;
    }
    mounts(&mut command, paths, work)?;
    command.args([
        "--cap-add",
        "CAP_SYS_ADMIN",
        "--cap-add",
        "CAP_NET_ADMIN",
        "--cap-add",
        "CAP_NET_BIND_SERVICE",
        "--dev-bind",
        "/dev/net/tun",
        "/dev/net/tun",
        "--",
        "/usr/bin/pasta",
        "--netns-only",
        "--foreground",
        "--config-net",
        "--no-map-gw",
        "--tcp-ports",
        "none",
        "--udp-ports",
        "none",
        "--tcp-ns",
        "none",
        "--udp-ns",
        "none",
    ]);
    // Pinned Pasta parses twice: --dns none would erase dns-forward/dns-host.
    command.args([
        "--dns",
        forward,
        "--dns-forward",
        forward,
        "--dns-host",
        &resolver.to_string(),
        "--",
        "/nodekit-worker-launch",
        "--worker-bwrap",
    ]);
    mounts(&mut command, paths, work)?;
    command.arg("--").arg(paths.image);
    Ok(command)
}

/// Fixed root-owned image inventory, never a caller/peer trust policy.
/// # Errors
/// Rejects writable, noncanonical or malformed runtime inventory.
pub fn bootstrap_stores() -> Result<Option<Vec<PathBuf>>, Error> {
    use std::{io::Read as _, os::unix::fs::MetadataExt as _};
    let path = Path::new("/etc/nodekit/bootstrap-store-paths");
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err("bootstrap inventory must be a root-owned immutable input".into());
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(512 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 512 * 1024 {
        return Err("bootstrap inventory exceeds limit".into());
    }
    let paths = parse_bootstrap_stores(std::str::from_utf8(&bytes)?)?;
    for path in &paths {
        let metadata = std::fs::symlink_metadata(path)?;
        if !(metadata.is_dir() || metadata.is_file()) || path.canonicalize()? != *path {
            return Err("bootstrap store object is not canonical".into());
        }
    }
    Ok(Some(paths))
}

/// Parse the immutable bootstrap inventory without resolving arbitrary aliases.
/// # Errors
/// Rejects invalid, duplicate, unsorted or excessive entries.
pub fn parse_bootstrap_stores(text: &str) -> Result<Vec<PathBuf>, Error> {
    let mut paths = Vec::new();
    for path in text.lines() {
        let name = path
            .strip_prefix("/nix/store/")
            .ok_or("invalid bootstrap store path")?;
        let (hash, suffix) = name.split_once('-').ok_or("invalid bootstrap store name")?;
        if hash.len() != 32
            || !hash
                .bytes()
                .all(|byte| b"0123456789abcdfghijklmnpqrsvwxyz".contains(&byte))
            || suffix.is_empty()
            || name.len() > 255
            || !suffix
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"+._?=-".contains(&byte))
            || paths.len() == 1024
        {
            return Err("invalid bootstrap store inventory".into());
        }
        let path = PathBuf::from(path);
        if paths.last().is_some_and(|previous| previous >= &path) {
            return Err("bootstrap store inventory is not unique and sorted".into());
        }
        paths.push(path);
    }
    if paths.is_empty() {
        return Err("empty bootstrap store inventory".into());
    }
    Ok(paths)
}

/// Preserve canonical store aliases, including $ORIGIN-relative ELF RUNPATH.
/// # Errors
/// Rejects aliases escaping the bootstrap inventory.
pub fn public_runtime_mount(
    command: &mut std::process::Command,
    path: &str,
    bootstrap: Option<&[PathBuf]>,
) -> Result<(), Error> {
    let source = Path::new(path);
    if let Some(stores) = bootstrap
        && std::fs::symlink_metadata(source)?.file_type().is_symlink()
    {
        let target = source.canonicalize()?;
        if !stores.iter().any(|root| target.starts_with(root)) {
            return Err("runtime alias escapes bootstrap inventory".into());
        }
        command.arg("--symlink").arg(target).arg(source);
    } else {
        command.args(["--ro-bind", path, path]);
    }
    Ok(())
}

fn mounts(
    command: &mut std::process::Command,
    paths: &Paths<'_>,
    work: &Path,
) -> Result<(), Error> {
    command.args([
        "--unshare-user",
        "--uid",
        "1000",
        "--gid",
        "1000",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--dir",
        "/usr/sbin",
        "--dir",
        "/usr/local/bin",
        "--dir",
        "/usr/local/sbin",
        "--dir",
        "/sbin",
    ]);
    let bootstrap = bootstrap_stores()?;
    let public: &[&str] = if bootstrap.is_some() {
        &[
            "/usr/bin/env",
            "/bin/sh",
            "/etc/ssl/certs",
            "/etc/nsswitch.conf",
            "/etc/passwd",
            "/etc/group",
            "/etc/resolv.conf",
        ]
    } else {
        &[
            "/usr/bin",
            "/usr/lib",
            "/usr/lib64",
            "/bin",
            "/lib",
            "/lib64",
            "/etc/ssl/certs",
            "/etc/ld.so.cache",
            "/etc/nsswitch.conf",
            "/etc/resolv.conf",
        ]
    };
    for &path in public {
        if Path::new(path).exists() {
            public_runtime_mount(command, path, bootstrap.as_deref())?;
        }
    }
    for name in [
        "Cargo.toml",
        "Cargo.lock",
        "manifest.toml",
        "src",
        "crates",
        "image",
    ] {
        let path = paths.source.join(name);
        if std::fs::symlink_metadata(&path)?.file_type().is_symlink() {
            return Err("verification source entry must not be a symlink".into());
        }
        command.arg("--ro-bind").arg(&path).arg(&path);
    }
    let nix = discovery::binary()?;
    let certificate = discovery::certificate()?;
    for path in [paths.image, nix.as_path(), certificate.as_path()] {
        command.arg("--ro-bind").arg(path).arg(path);
    }
    for path in [paths.cache, work, Path::new("/nix")] {
        command.arg("--bind").arg(path).arg(path);
    }
    // Re-seal AFTER the writable /nix bind. Inner workers cannot change tools.
    if let Some(stores) = bootstrap {
        for path in stores {
            command.arg("--ro-bind").arg(&path).arg(&path);
        }
    }
    command.args(["--tmpfs", "/nix/var/nix/daemon-socket"]);
    command
        .arg("--ro-bind")
        .arg(work.join("resolv.conf"))
        .arg("/etc/resolv.conf");
    command.args(["--remount-ro", "/"]);
    command.arg("--chdir").arg(paths.source);
    Ok(())
}

struct Job {
    child: Option<std::process::Child>,
    pid: rustix::process::Pid,
    permit: Arc<tokio::sync::OwnedSemaphorePermit>,
}

impl Job {
    async fn finish(mut self) -> Result<std::process::ExitStatus, Error> {
        let child = self.child.take().ok_or("missing local child")?;
        let pid = self.pid;
        let permit = Arc::clone(&self.permit);
        tokio::task::spawn_blocking(move || finish(child, pid, permit)).await?
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        if let Some(child) = self.child.take() {
            let pid = self.pid;
            let permit = Arc::clone(&self.permit);
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::TERM);
            tokio::task::spawn_blocking(move || {
                std::thread::sleep(Duration::from_secs(2));
                let _ = finish(child, pid, permit);
            });
        }
    }
}

// Keep the leader waitable while reaping adopted namespace inits. Its PID fences
// process-group identity. Concurrency is bounded; a kernel-stuck child can still
// prevent completion. Never recycle that job's permit on unproven cleanup.
fn finish(
    mut child: std::process::Child,
    pid: rustix::process::Pid,
    permit: Arc<tokio::sync::OwnedSemaphorePermit>,
) -> Result<std::process::ExitStatus, Error> {
    use rustix::process::{PidfdFlags, WaitId, WaitIdOptions, pidfd_open};
    use std::os::fd::AsFd as _;
    let result = (|| {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        wait(
            &WaitId::Pid(pid),
            WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
        )?;
        let parent = std::process::id().to_string();
        let group = pid.as_raw_nonzero().get().to_string();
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
            let stat = match std::fs::read_to_string(entry.path().join("stat")) {
                Ok(stat) => stat,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                    ) =>
                {
                    continue;
                }
                Err(error) => return Err(error.into()),
            };
            let Some((_, fields)) = stat.rsplit_once(") ") else {
                continue;
            };
            let mut fields = fields.split_whitespace().skip(1);
            if fields.next() == Some(parent.as_str()) && fields.next() == Some(group.as_str()) {
                let descriptor = pidfd_open(adopted, PidfdFlags::empty())?;
                wait(&WaitId::PidFd(descriptor.as_fd()), WaitIdOptions::EXITED)?;
            }
        }
        Ok(child.wait()?)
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

/// Run an already configured secret-free command with bounded output and owned
/// process-group teardown. Dropping the future cancels; cleanup retains its slot.
/// # Errors
/// Rejects spawn/output/exit failures, never leaving a successful result behind.
pub async fn run(
    mut command: std::process::Command,
    log_path: &Path,
    permit: Arc<tokio::sync::OwnedSemaphorePermit>,
) -> Result<(), Error> {
    use std::{
        io::Write as _,
        os::{fd::OwnedFd, unix::process::CommandExt as _},
        process::Stdio,
    };
    use tokio::io::AsyncReadExt as _;
    let (reader, writer) = std::os::unix::net::UnixStream::pair()?;
    reader.set_nonblocking(true)?;
    let mut reader = tokio::net::UnixStream::from_std(reader)?;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::from(OwnedFd::from(writer.try_clone()?)))
        .stderr(Stdio::from(OwnedFd::from(writer)))
        .process_group(0);
    rustix::process::set_child_subreaper(Some(rustix::process::getpid()))?;
    let child = command.spawn()?;
    let pid =
        rustix::process::Pid::from_raw(i32::try_from(child.id())?).ok_or("invalid child PID")?;
    let job = Job {
        child: Some(child),
        pid,
        permit,
    };
    drop(command);
    let descriptor = tokio::io::unix::AsyncFd::new(rustix::process::pidfd_open(
        pid,
        rustix::process::PidfdFlags::NONBLOCK,
    )?)?;
    let mut log = std::fs::File::create(log_path)?;
    let mut buffer = vec![0; 8192];
    let mut bytes = 0usize;
    let mut eof = false;
    loop {
        tokio::select! {
            ready = descriptor.readable() => { ready?.retain_ready(); break; }
            read = reader.read(&mut buffer), if !eof => {
                let count = read?;
                eof = count == 0;
                bytes += count;
                if bytes > 8 * 1024 * 1024 { return Err("local image log exceeds limit".into()); }
                log.write_all(&buffer[..count])?;
            }
        }
    }
    let status = job.finish().await?;
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let count = reader.read(&mut buffer).await?;
            if count == 0 {
                return Ok::<(), Error>(());
            }
            bytes += count;
            if bytes > 8 * 1024 * 1024 {
                return Err("local image log exceeds limit".into());
            }
            log.write_all(&buffer[..count])?;
        }
    })
    .await??;
    if !status.success() {
        return Err("local image job failed; inspect the bounded job log".into());
    }
    Ok(())
}
