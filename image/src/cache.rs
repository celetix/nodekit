//! Bind approved input identities to Nix results. No component cache or authorization state.
use crate::{
    Profile, Target,
    artifact::Artifact,
    manifest::{Manifest, is_sha256},
    nix,
    providers::{Format, Provider},
    recipe::{self, Sources},
    workspace::Nodekit,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{Read, Write as _},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::Path,
};
/// Internal cache inputs after local approval, never deserialized from the peer.
pub struct Request {
    pub target: Target,
    pub revision: String,
    pub provider: String,
    pub format: Option<String>,
    pub manifest: String,
}

/// Fixed struct field order, with no JSON dictionaries or Quote-derived inputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub target: Target,
    pub revision: String,
    pub provider: String,
    format: Option<String>,
    manifest_sha256: String,
    image_sha256: String,
    workspace_sha256: String,
    environment_sha256: String,
    pub closure_sha256: String,
}

impl Identity {
    pub fn key(&self) -> Result<String> {
        let mut bytes = b"nodekit:image-cache:v2\0".to_vec();
        bytes.extend(serde_json::to_vec(self)?);
        Ok(recipe::sha256(&bytes))
    }
}

pub struct Captured {
    pub source: Nodekit,
    pub sources: Sources,
    pub manifest: Manifest,
    pub identity: Identity,
}

impl Captured {
    fn local(root: &Path, request: &Request) -> Result<Self> {
        ensure!(
            request.manifest.len() <= 64 * 1024,
            "manifest exceeds limit"
        );
        let manifest = Manifest::parse(request.manifest.as_bytes())?;
        let profile = Profile::parse(&request.provider)?;
        let provider =
            profile.provider(request.format.as_deref().map(Format::parse).transpose()?)?;
        let sources = Sources::new();
        sources.verify(root)?;
        let source = Nodekit::load(root, profile.as_str(), &request.revision)?
            .with_manifest(request.manifest.as_bytes())?;
        let inputs = nix::Inputs::new(&manifest)?;
        let lock = inputs.check_lock(&manifest)?;
        let format = provider.as_ref().map(Provider::format);
        let identity = Identity {
            target: request.target,
            revision: request.revision.clone(),
            provider: profile.as_str().into(),
            format: format.map(|format| format.as_str().into()),
            manifest_sha256: recipe::sha256(request.manifest.as_bytes()),
            image_sha256: sources.hash(),
            workspace_sha256: source.source_hash().into(),
            environment_sha256: inputs.digest,
            closure_sha256: lock.closure_sha256.clone(),
        };
        Ok(Self {
            source,
            sources,
            manifest,
            identity,
        })
    }
}
pub fn private_directory(path: &Path) -> Result<()> {
    if let Err(error) = fs::DirBuilder::new().mode(0o700).create(path)
        && error.kind() != std::io::ErrorKind::AlreadyExists
    {
        return Err(error.into());
    }
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_dir()
            && metadata.uid() == rustix::process::geteuid().as_raw()
            && metadata.mode() & 0o777 == 0o700,
        "cache directory must be private and not a symlink"
    );
    Ok(())
}

pub fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    ensure!(
        fs::symlink_metadata(path)?.is_file(),
        "input must be a regular file"
    );
    let mut bytes = Vec::new();
    crate::stream_io::regular(path)?
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "input exceeds limit");
    Ok(bytes)
}

// Serialize only lease registration and pruning. Nix still schedules builds.
pub struct Graph {
    pub dir: tempfile::TempDir,
    pub appliance: bool,
    _lease: File,
}

fn graph_key(name: &str) -> Option<&str> {
    let (key, suffix) = name.strip_prefix("graph-")?.split_once('-')?;
    (is_sha256(key) && suffix.len() == 6 && suffix.bytes().all(|c| c.is_ascii_alphanumeric()))
        .then_some(key)
}

fn inactive(dir: &File) -> std::io::Result<bool> {
    match dir.try_lock() {
        Ok(()) => Ok(true),
        Err(fs::TryLockError::WouldBlock) => Ok(false),
        Err(fs::TryLockError::Error(error)) => Err(error),
    }
}

// A caller still holding its job after image exits must be able to rehash the
// disk. This marker can only prevent eviction, never select or authorize data.
fn protect_jobs(jobs: &Path, held: &mut BTreeSet<String>) -> Result<()> {
    if !jobs.try_exists()? {
        return Ok(());
    }
    ensure!(jobs.canonicalize()? == jobs, "redirected jobs directory");
    let guard = File::open(jobs)?;
    guard.lock_shared()?;
    for item in fs::read_dir(jobs)? {
        let item = item?;
        if !item.file_type()?.is_dir() {
            continue;
        }
        let path = item.path();
        let marker = path.join(".cache-key");
        if !marker.try_exists()? {
            continue;
        }
        let dir = File::open(&path)?;
        if !inactive(&dir)? {
            let graph = String::from_utf8(read_bounded(&marker, 77)?)?;
            if !graph.is_empty() {
                ensure!(graph_key(&graph).is_some(), "invalid live graph lease");
                held.insert(graph);
            }
        }
    }
    Ok(())
}

fn prune_roots(roots: &Path, held: &BTreeSet<String>, keep: usize) -> Result<()> {
    let mut groups = BTreeMap::new();
    for entry in fs::read_dir(roots)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let (key, producer) = if let Some(k) = name.strip_prefix("native-") {
            (k, "native")
        } else if let Some(k) = name.strip_prefix("archive-") {
            (k, "gcp-archive")
        } else {
            (name, "gcp")
        };
        if !is_sha256(key) || held.contains(key) || !entry.file_type()?.is_symlink() {
            continue;
        }
        let to = fs::read_link(entry.path())?;
        let Some(to) = to.to_str() else { continue };
        if !nix::store_path(to)
            || !["node", "ca"].iter().any(|role| {
                to.split_once('-')
                    .is_some_and(|(_, name)| name == format!("nodekit-{producer}-{role}-{key}"))
            })
        {
            continue;
        }
        let time = entry.metadata()?.modified()?;
        let (latest, paths) = groups.entry(key.to_owned()).or_insert((time, Vec::new()));
        *latest = (*latest).max(time);
        paths.push(entry.path());
    }
    let mut groups: Vec<_> = groups.into_iter().collect();
    groups.sort_unstable_by(|(a, (ta, _)), (b, (tb, _))| (tb, b).cmp(&(ta, a)));
    for (_, (_, links)) in groups.into_iter().skip(keep) {
        for link in links {
            fs::remove_file(link)?;
        }
    }
    Ok(())
}

impl Graph {
    fn register(dir: &tempfile::TempDir, job: &File) -> Result<()> {
        use rustix::fs::{Mode, OFlags, openat};
        match openat(
            job,
            ".cache-key",
            OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => {
                let mut marker = File::from(fd);
                let meta = marker.metadata()?;
                ensure!(
                    meta.is_file()
                        && meta.nlink() == 1
                        && meta.len() == 0
                        && meta.uid() == rustix::process::geteuid().as_raw(),
                    "invalid job lease"
                );
                // A cancelled worker may still be draining this specific graph.
                // Its key alone must not pin every failed retry of that key.
                let name = dir
                    .path()
                    .file_name()
                    .ok_or_else(|| anyhow::anyhow!("missing graph name"))?;
                marker.write_all(name.as_encoded_bytes())?;
            }
            Err(rustix::io::Errno::NOENT) => (), // standalone CLI job
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }

    fn create(cache: &Path, key: &str, job: Option<&File>) -> Result<Self> {
        use rustix::fs::{Mode, OFlags};
        ensure!(is_sha256(key), "invalid graph identity");
        let guard = File::open(cache)?;
        guard.lock()?;
        let appliance = job.is_some() && nix::appliance_store(cache)?;
        let mut jobs = BTreeSet::new();
        protect_jobs(&cache.with_file_name("jobs"), &mut jobs)?;
        let mut held = BTreeSet::from([key.to_owned()]);
        for entry in fs::read_dir(cache)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some(owner) = graph_key(name) else {
                continue;
            };
            if jobs.contains(name) {
                continue;
            }
            let dir = match rustix::fs::open(
                entry.path(),
                OFlags::DIRECTORY | OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => File::from(fd),
                Err(rustix::io::Errno::NOENT) => continue,
                Err(e) => return Err(e.into()),
            };
            if inactive(&dir)? {
                // TempDir may have been removed between enumeration and locking.
                if let Err(error) = fs::remove_dir_all(entry.path())
                    && error.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(error.into());
                }
            } else {
                held.insert(owner.to_owned());
            }
        }
        held.extend(
            jobs.iter()
                .filter_map(|name| graph_key(name).map(str::to_owned)),
        );
        let roots = cache.join("roots");
        private_directory(&roots)?;
        // The volatile CA store cannot retain several complete Node disks.
        prune_roots(&roots, &held, if appliance { 0 } else { 4 })?;
        let dir = tempfile::Builder::new()
            .prefix(&format!("graph-{key}-"))
            .rand_bytes(6)
            .tempdir_in(cache)?;
        let lease = File::open(dir.path())?;
        lease.lock_shared()?;
        if let Some(job) = job {
            Self::register(&dir, job)?;
        }
        Ok(Self {
            dir,
            appliance,
            _lease: lease,
        })
    }
}

pub struct Prepared {
    pub key: String,
    pub image: Artifact,
    inputs: Identity,
    // Keep the toolchain GC root live through firmware and disk inspection.
    _tools: Graph,
}

impl Prepared {
    pub fn encode_expected(
        &self,
        measurements: &crate::providers::gcp::Expected,
    ) -> Result<Vec<u8>> {
        #[derive(Serialize)]
        struct Output<'a> {
            key: &'a str,
            inputs: &'a Identity,
            artifact: &'a Path,
            payload_sha256: String,
            measurements: &'a crate::providers::gcp::Expected,
        }
        Ok(serde_json::to_vec(&Output {
            key: &self.key,
            inputs: &self.inputs,
            artifact: self.image.root(),
            payload_sha256: self.image.payload_hash()?,
            measurements,
        })?)
    }
}

pub fn prepare(
    source: &Path,
    request: &Request,
    approved: &[u8],
    deployment: bool,
    job: Option<&File>,
) -> Result<Prepared> {
    let captured = Captured::local(source, request)?;
    ensure!(
        read_bounded(&source.join("manifest.toml"), 64 * 1024)? == approved,
        "approval manifest changed before build"
    );
    let cache = source.join("target/image/cache");
    fs::create_dir_all(source.join("target/image"))?;
    private_directory(&cache)?;
    ensure!(cache.canonicalize()? == cache, "redirected image cache");
    let key = captured.identity.key()?;
    let tools = Graph::create(&cache, &key, job)?;
    let release =
        (job.is_none() && request.revision != crate::workspace::TEST_REVISION).then_some(source);
    let image = nix::build(&captured, &cache, &key, &tools, deployment, release)?;
    captured.sources.verify(source)?;
    let after = Nodekit::load(source, &request.provider, &request.revision)?;
    after.check_manifest(approved)?;
    ensure!(
        after
            .with_manifest(request.manifest.as_bytes())?
            .source_hash()
            == captured.source.source_hash(),
        "changed approved workspace"
    );
    Ok(Prepared {
        key,
        image,
        inputs: captured.identity,
        _tools: tools,
    })
}
#[cfg(test)]
#[path = "../../tests/image/cache.rs"]
mod tests;
