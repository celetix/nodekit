//! Local-source image preparation. This caches artifacts, never attestation or
//! revision approval. Run only with operator-approved build code/manifest pins,
//! in a worker without CA credentials: the Nix launcher is not a secret sandbox.
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::{
    Profile, Selection, Target, build,
    components::{Dependency, nodekit::Nodekit},
    manifest::{Manifest, is_sha256},
    nix,
    providers::{Format, Provider},
    recipe::{self, Recipe},
};

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    #[serde(default)]
    pub target: Target,
    pub revision: String,
    pub provider: String,
    pub format: Option<String>,
    pub manifest: String,
}

/// Fixed struct field order, with no JSON dictionaries or Quote-derived inputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    target: Target,
    revision: String,
    provider: String,
    format: Option<String>,
    manifest_sha256: String,
    image_sha256: String,
    workspace_sha256: String,
    environment_sha256: String,
    closure_sha256: String,
}

impl Identity {
    fn key(&self) -> Result<String> {
        let mut bytes = b"nodekit:image-cache:v2\0".to_vec();
        bytes.extend(serde_json::to_vec(self)?);
        Ok(recipe::sha256(&bytes))
    }

    fn producer(&self) -> &str {
        if self.provider == "gcp" {
            "gcp-assembly"
        } else {
            "assembly"
        }
    }
}

struct Captured {
    source: Nodekit,
    recipe: Recipe,
    manifest: Manifest,
    identity: Identity,
    selection: Selection,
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
        let requirements = match &provider {
            Some(provider) => provider.requirements(&manifest, request.target)?,
            None => build::requirements(&manifest, request.target)?,
        };
        let recipe = Recipe::resolve(&manifest.build, &requirements)?;
        // Executed image code must match its declared local source bytes.
        recipe.sources.verify(root)?;
        let source = Nodekit::load(root, profile.as_str(), &request.revision)?
            .with_manifest(request.manifest.as_bytes())?;
        let inputs = nix::Inputs::new(&manifest, &recipe)?;
        let lock = inputs.check_lock(&manifest)?;
        let format = provider.as_ref().map(Provider::format);
        let identity = Identity {
            target: request.target,
            revision: request.revision.clone(),
            provider: profile.as_str().into(),
            format: format.map(|format| format.as_str().into()),
            manifest_sha256: recipe::sha256(request.manifest.as_bytes()),
            image_sha256: recipe.sources.hash(),
            workspace_sha256: source.source_hash().into(),
            environment_sha256: inputs.digest,
            closure_sha256: lock.closure_sha256.clone(),
        };
        Ok(Self {
            source,
            recipe,
            manifest,
            identity,
            selection: Selection {
                profile,
                target: request.target,
                format,
            },
        })
    }

    fn build(&self, pending: &Path, manifest: &[u8]) -> Result<Dependency> {
        let root = pending.join("workspace");
        self.source.stage(&root, &self.recipe.sources)?;
        self.recipe.sources.verify(&root)?;
        let image = nix::build(
            &root,
            &self.manifest,
            &self.recipe,
            manifest,
            self.selection,
            &self.identity.revision,
        )?;
        self.recipe.sources.verify(&root)?;
        let after = Nodekit::load(&root, &self.identity.provider, &self.identity.revision)?;
        ensure!(
            after.source_hash() == self.source.source_hash(),
            "build source changed"
        );
        image.recheck()?;
        Ok(image)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Complete {
    inputs: Identity,
    artifact_key: String,
    payload_sha256: String,
}

impl Complete {
    fn artifact_path(&self, entry: &Path) -> Result<PathBuf> {
        ensure!(is_sha256(&self.artifact_key), "invalid cached artifact key");
        Ok(entry
            .join("workspace/target/image/artifacts")
            .join(self.inputs.producer())
            .join(&self.artifact_key))
    }

    fn open(entry: &Path, expected: &Identity) -> Result<Dependency> {
        ensure!(fs::symlink_metadata(entry)?.is_dir(), "invalid cache entry");
        let complete: Self =
            serde_json::from_slice(&read_bounded(&entry.join("complete.json"), 16 * 1024)?)?;
        ensure!(complete.inputs == *expected, "cached image inputs differ");
        let image = Dependency::open(expected.producer(), complete.artifact_path(entry)?)?;
        ensure!(
            image.payload_hash()? == complete.payload_sha256,
            "cached image payload differs"
        );
        Ok(image)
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
        metadata.is_dir() && metadata.mode() & 0o777 == 0o700,
        "cache directory must be private and not a symlink"
    );
    Ok(())
}

fn cached(
    cache: &Path,
    identity: &Identity,
    build: impl FnOnce(&Path) -> Result<Dependency>,
) -> Result<Dependency> {
    private_directory(cache)?;
    let locks = cache.join("locks");
    private_directory(&locks)?;
    let key = identity.key()?;
    let lock_path = locks.join(&key);
    if lock_path.try_exists()? {
        ensure!(
            fs::symlink_metadata(&lock_path)?.is_file(),
            "invalid cache lock"
        );
    }
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(lock_path)?;
    lock.lock().context("lock image preparation")?;
    // Check only after taking the cross-process lock. A concurrent success is
    // reused; a failed build leaves no complete entry to adopt.
    let entry = cache.join(key);
    match fs::symlink_metadata(&entry) {
        Ok(_) => return Complete::open(&entry, identity),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let pending = tempfile::Builder::new()
        .prefix(".pending-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(cache)?;
    let image = build(pending.path())?;
    image.expect(identity.producer())?;
    image.recheck()?;
    let complete = Complete {
        inputs: identity.clone(),
        artifact_key: image.key().into(),
        payload_sha256: image.payload_hash()?,
    };
    ensure!(
        image.root() == complete.artifact_path(pending.path())?,
        "artifact outside preparation workspace"
    );
    publish_json(&pending.path().join("complete.json"), &complete)?;
    fs::rename(pending.path(), &entry)?;
    File::open(cache)?.sync_all()?;
    Complete::open(&entry, identity)
}

pub fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    ensure!(
        fs::symlink_metadata(path)?.is_file(),
        "input must be a regular file"
    );
    let mut bytes = Vec::new();
    File::open(path)?
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "input exceeds limit");
    Ok(bytes)
}

pub fn publish_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let parent = path.parent().context("missing result parent")?;
    let mut pending = tempfile::NamedTempFile::new_in(parent)?;
    pending.write_all(&serde_json::to_vec(value)?)?;
    pending.as_file().sync_all()?;
    pending.persist_noclobber(path)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

#[derive(Serialize)]
struct Output<'a> {
    key: String,
    inputs: &'a Identity,
    artifact: &'a Path,
}

pub struct Prepared {
    pub key: String,
    pub image: Dependency,
    inputs: Identity,
    manifest: Manifest,
    recipe: Recipe,
}

impl Prepared {
    pub fn environment(&self) -> Result<tempfile::TempDir> {
        nix::verification_environment(&self.manifest, &self.recipe)
    }

    pub fn write_expected(
        &self,
        result: &Path,
        measurements: &crate::providers::gcp::Expected,
    ) -> Result<()> {
        #[derive(Serialize)]
        struct ExpectedOutput<'a> {
            #[serde(flatten)]
            prepared: Output<'a>,
            payload_sha256: String,
            measurements: &'a crate::providers::gcp::Expected,
        }
        publish_json(
            result,
            &ExpectedOutput {
                prepared: Output {
                    key: self.key.clone(),
                    inputs: &self.inputs,
                    artifact: self.image.root(),
                },
                payload_sha256: self.image.payload_hash()?,
                measurements,
            },
        )
    }

    pub fn write(&self, result: &Path) -> Result<()> {
        publish_json(
            result,
            &Output {
                key: self.key.clone(),
                inputs: &self.inputs,
                artifact: self.image.root(),
            },
        )
    }
}

pub fn prepare(source: &Path, cache: &Path, request: &Request) -> Result<Prepared> {
    let captured = Captured::local(source, request)?;
    let image = cached(cache, &captured.identity, |pending| {
        captured.build(pending, request.manifest.as_bytes())
    })?;
    Ok(Prepared {
        key: captured.identity.key()?,
        image,
        inputs: captured.identity,
        manifest: captured.manifest,
        recipe: captured.recipe,
    })
}

pub fn paths(source: &Path, cache: &Path, result: &Path) -> Result<(PathBuf, PathBuf, PathBuf)> {
    let source = source.canonicalize()?;
    private_directory(cache)?;
    let cache = cache.canonicalize()?;
    let result = std::path::absolute(result)?;
    let result = result
        .parent()
        .context("missing result parent")?
        .canonicalize()?
        .join(result.file_name().context("missing result filename")?);
    ensure!(
        (!result.starts_with(&source) || result.starts_with(source.join("target/image/jobs")))
            && !result.starts_with(&cache),
        "result must be outside source inputs and artifact cache"
    );
    ensure!(
        !result.try_exists()?,
        "result already exists; use a fresh result path"
    );
    Ok((source, cache, result))
}

pub fn command(args: &[String]) -> Result<()> {
    let [
        source_flag,
        source,
        cache_flag,
        cache,
        request_flag,
        request,
        result_flag,
        result,
    ] = args
    else {
        bail!(
            "usage: image prepare --source <local-workspace> --cache <private-directory> --request <json-file> --result <json-file>"
        );
    };
    ensure!(
        source_flag == "--source"
            && cache_flag == "--cache"
            && request_flag == "--request"
            && result_flag == "--result",
        "invalid prepare arguments"
    );
    let request: Request = serde_json::from_slice(&read_bounded(Path::new(request), 512 * 1024)?)?;
    let (source, cache, result) = paths(Path::new(source), Path::new(cache), Path::new(result))?;
    let prepared = prepare(&source, &cache, &request)?;
    prepared.write(&result)?;
    println!("Prepared image: {}", prepared.image.root().display());
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/image/cache.rs"]
mod tests;
