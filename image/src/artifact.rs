//! Bind a verified store output to its producer, role, approved inputs and exact inventory.
use crate::{Target, manifest::is_sha256, providers::gcp, recipe};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256, Sha384};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct FileInfo {
    pub sha256: String,
    pub bytes: u64,
    pub mode: u32,
    #[serde(skip)]
    pub initrd_sha384: Option<[u8; 48]>,
}

pub fn file_hash(path: &Path) -> Result<FileInfo> {
    let mut file = crate::stream_io::regular(path)?;
    let metadata = file.metadata()?;
    let mut hash = Sha256::new();
    let mut initrd = path
        .file_name()
        .is_some_and(|n| n == "initrd.gz")
        .then(Sha384::new);
    let mut bytes = 0;
    let mut buffer = vec![0u8; 65536].into_boxed_slice();
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
        if let Some(digest) = &mut initrd {
            digest.update(&buffer[..count]);
        }
        bytes += u64::try_from(count)?;
    }
    Ok(FileInfo {
        sha256: format!("{:x}", hash.finalize()),
        initrd_sha384: initrd.map(|digest| digest.finalize().into()),
        bytes,
        mode: metadata.permissions().mode() & 0o7777,
    })
}

#[derive(Debug)]
pub struct Artifact {
    pub target: Target,
    name: &'static str,
    key: String,
    path: PathBuf,
    files: BTreeMap<String, FileInfo>,
}
impl Artifact {
    pub fn open(path: &Path, key: &str, target: Target, provider: bool) -> Result<Self> {
        let valid = if provider {
            path.to_str().is_some_and(|s| {
                crate::nix::store_path(s)
                    && s.split_once('-').is_some_and(|(_, name)| {
                        name == format!("nodekit-gcp-{}-{key}", target.as_str())
                    })
            })
        } else {
            gcp::boot_output(path, target.as_str(), key)
        };
        ensure!(is_sha256(key) && valid, "unexpected store output identity");
        let name = if provider { "gcp-assembly" } else { "assembly" };
        Ok(Self {
            target,
            name,
            key: key.to_owned(),
            path: path.to_owned(),
            files: inventory(path, name)?,
        })
    }
    #[cfg(test)]
    pub fn from_disk(path: &Path) -> Result<Self> {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .context("missing disk name")?;
        let (prefix, key) = name.rsplit_once('-').context("missing key")?;
        let target = Target::parse(prefix.rsplit('-').next().context("missing role")?)?;
        Self::open(path, key, target, true)
    }
    pub fn key(&self) -> &str {
        &self.key
    }
    pub fn expect(&self, name: &str) -> Result<()> {
        ensure!(self.name == name, "wrong image producer");
        Ok(())
    }
    pub fn payload_hash(&self) -> Result<String> {
        self.expect("assembly")?;
        Ok(gcp::payload_hash(gcp::PAYLOAD.map(|name| {
            let file = &self.files[name];
            (file.bytes, file.sha256.clone())
        })))
    }

    pub fn read(&self, file: &str) -> Result<Vec<u8>> {
        let expected = self.recorded(file)?;
        let input = crate::stream_io::regular(&self.path.join(file))?;
        let meta = input.metadata()?;
        ensure!(
            meta.len() == expected.bytes && meta.permissions().mode() & 0o7777 == expected.mode,
            "changed dependency metadata"
        );
        let mut bytes = Vec::new();
        input
            .take(expected.bytes.saturating_add(1))
            .read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 == expected.bytes && recipe::sha256(&bytes) == expected.sha256,
            "changed dependency bytes"
        );
        Ok(bytes)
    }

    /// Metadata of an already checked receipt. Consumers using the path directly
    /// must validate bytes during consumption rather than treating the path as proof.
    pub fn recorded(&self, file: &str) -> Result<&FileInfo> {
        self.files.get(file).context("missing component file")
    }

    #[cfg(test)]
    pub fn file(&self, file: &str) -> Result<PathBuf> {
        let expected = self.files.get(file).context("missing component file")?;
        let path = self.path.join(file);
        ensure!(
            file_hash(&path)? == *expected,
            "changed dependency bytes/mode"
        );
        Ok(path)
    }

    pub fn root(&self) -> &Path {
        &self.path
    }
    pub fn recheck(&self) -> Result<()> {
        ensure!(
            inventory(&self.path, self.name)? == self.files,
            "image inventory changed"
        );
        Ok(())
    }
}
fn inventory(path: &Path, producer: &str) -> Result<BTreeMap<String, FileInfo>> {
    ensure!(
        path.parent() == Some(Path::new("/nix/store"))
            && path.canonicalize()? == path
            && fs::symlink_metadata(path)?.is_dir(),
        "invalid image store root"
    );
    output_files(path, producer)
}

fn output_files(path: &Path, producer: &str) -> Result<BTreeMap<String, FileInfo>> {
    let mut files = BTreeMap::new();
    let required: &[&str] = if producer == "gcp-assembly" {
        &["disk.raw", "layout.txt"]
    } else {
        &gcp::PAYLOAD
    };
    for &name in required {
        let file = file_hash(&path.join(name))?;
        ensure!(
            file.bytes != 0 && file.mode == 0o444,
            "invalid image output: {name}"
        );
        files.insert(name.to_owned(), file);
    }
    ensure!(
        fs::read_dir(path)?.count() == files.len(),
        "unexpected image output"
    );
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_output_contains_only_the_four_boot_files() -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir()?;
        for name in ["bzImage", "kernel.config", "cmdline.txt", "initrd.gz"] {
            let path = tmp.path().join(name);
            fs::write(&path, name)?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o444))?;
        }
        let files = output_files(tmp.path(), "assembly")?;
        assert_eq!(files.len(), 4);
        assert_eq!(
            files["initrd.gz"].initrd_sha384,
            Some(Sha384::digest(b"initrd.gz").into())
        );
        assert!(files["bzImage"].initrd_sha384.is_none());
        fs::write(tmp.path().join("extra"), "unexpected")?;
        assert!(output_files(tmp.path(), "assembly").is_err());
        Ok(())
    }

    #[test]
    fn partial_and_corrupt_publications_never_become_hits() -> Result<()> {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        let tmp = tempfile::tempdir()?;
        let check = || output_files(tmp.path(), "gcp-assembly");
        let disk = tmp.path().join("disk.raw");
        let layout = tmp.path().join("layout.txt");
        let publish = |file: &Path, data: &[u8]| -> Result<()> {
            fs::write(file, data)?;
            fs::set_permissions(file, fs::Permissions::from_mode(0o444))?;
            Ok(())
        };
        assert!(check().is_err());
        publish(&disk, b"good")?;
        assert!(check().is_err());
        publish(&layout, b"layout")?;
        let good = check()?;
        fs::remove_file(&disk)?;
        symlink(&layout, &disk)?;
        assert!(check().is_err());
        fs::remove_file(&disk)?;
        publish(&disk, b"evil")?;
        assert_ne!(check()?, good);
        fs::remove_file(&disk)?;
        publish(&disk, b"good")?;
        assert_eq!(check()?, good);
        publish(&tmp.path().join("partial"), b"extra")?;
        assert!(check().is_err());
        Ok(())
    }

    #[test]
    fn output_paths_bind_the_exact_key_and_role() {
        let key = "a".repeat(64);
        let path = format!("/nix/store/{}-nodekit-native-ca-{key}", "b".repeat(32));
        assert!(gcp::boot_output(Path::new(&path), "ca", &key));
        assert!(!gcp::boot_output(Path::new(&path), "node", &key));
        assert!(!gcp::boot_output(Path::new(&path), "ca", &"b".repeat(64)));
        for bad in [
            format!("{path}/.."),
            format!("{path}/"),
            path.replace("/nix/store/", "/tmp/"),
            path.replace('b', "o"),
            path.replace("native", "gcp"),
        ] {
            assert!(!gcp::boot_output(Path::new(&bad), "ca", &key));
        }
    }
}
