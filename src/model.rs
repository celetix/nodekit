//! Content identity of the execution files, independent of mirror URLs and SKU.
//! The caller must obtain the expected inventory from the pinned source, not
//! from an untrusted delivery request. This module does not authenticate a host.
// Library protocol fixtures run the same private modules as the Node binary.
#[cfg(all(test, target_os = "linux", feature = "fs-verity"))]
pub mod hub;
#[cfg(all(test, target_os = "linux", feature = "fs-verity"))]
pub mod store;

#[cfg(all(test, target_os = "linux", feature = "fs-verity"))]
#[path = "../tests/image/engine_role_probe.rs"]
mod engine_role_probe;

use crate::https::Error;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{
    collections::BTreeMap,
    io::{self, Read},
};

pub const FILE_LIMIT: usize = 4096;
const PATH_LIMIT: usize = 512;
const DOMAIN: &[u8] = b"celetix:model-files:v1\0";

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelFile {
    pub path: String,
    pub size: u64,
    /// Lowercase hex of the original file bytes, not a Git object ID or a verity root.
    pub sha256: String,
}

/// A complete byte measurement, not constructible from catalog fields.
pub struct FileMeasurement {
    size: u64,
    sha256: String,
}

impl ModelFile {
    /// Return a measurement only for a complete read matching the pinned hash.
    /// # Errors
    /// Cancellation, short reads and I/O errors are not evidence of corruption.
    pub fn measure_bytes(&self, reader: impl Read) -> io::Result<Option<FileMeasurement>> {
        let mut hash = Sha256::new();
        let size = io::copy(&mut reader.take(self.size.saturating_add(1)), &mut hash)?;
        if size != self.size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "model read length mismatch",
            ));
        }
        let sha256 = format!("{:x}", hash.finalize());
        Ok((sha256 == self.sha256).then_some(FileMeasurement { size, sha256 }))
    }
}

/// Authenticated output metadata. No SKU, storage bucket, URL or local path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Identity {
    source: String,
    revision: String,
    digest: String,
}

#[must_use]
pub fn hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
}

fn component(s: &str) -> bool {
    !matches!(s, "" | "." | "..")
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

#[must_use]
pub fn valid_path(path: &str) -> bool {
    path.len() <= PATH_LIMIT && path.split('/').all(component)
}

/// Check an immutable model reference syntactically, without network access.
///
/// # Errors
/// Rejects noncanonical repository names and anything but a full, nonzero commit.
pub fn validate_source(source: &str, revision: &str) -> Result<(), Error> {
    if source.len() > 256
        || !source
            .split_once('/')
            .is_some_and(|(owner, repo)| component(owner) && component(repo))
        || !hex(revision, 40)
        || revision.bytes().all(|c| c == b'0')
    {
        return Err("invalid pinned model source".into());
    }
    Ok(())
}

fn validate_reference(source: &str, revision: &str, digest: &str) -> Result<(), Error> {
    validate_source(source, revision)?;
    if !digest.strip_prefix("sha256:").is_some_and(|h| hex(h, 64)) {
        return Err("invalid model digest".into());
    }
    Ok(())
}

impl Identity {
    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }

    #[must_use]
    pub fn revision(&self) -> &str {
        &self.revision
    }

    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }

    // Only authenticated response plaintext can enter through this path.
    // In particular a delivery DTO is not a measured Identity.
    pub(crate) fn from_authenticated(bytes: &[u8]) -> Result<Self, Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            source: String,
            revision: String,
            digest: String,
        }
        let Fields {
            source,
            revision,
            digest,
        } = serde_json::from_slice(bytes)?;
        validate_reference(&source, &revision, &digest)?;
        Ok(Self {
            source,
            revision,
            digest,
        })
    }

    /// Bind the inventory to the exact measurements retained by the model store.
    /// # Errors
    /// Rejects invalid inventories, missing measurements and mismatched contents.
    pub fn from_measurements<'a>(
        source: &str,
        revision: &str,
        files: &[ModelFile],
        measured: impl Fn(&str) -> Option<&'a FileMeasurement>,
    ) -> Result<Self, Error> {
        let digest = inventory_digest(source, revision, files)?;
        for file in files {
            let actual = measured(&file.path).ok_or("unmeasured model file")?;
            if actual.size != file.size || actual.sha256 != file.sha256 {
                return Err("model file differs from pinned source".into());
            }
        }
        Ok(Self {
            source: source.into(),
            revision: revision.into(),
            digest,
        })
    }

    /// Measure the complete, independently selected file set exactly once.
    /// `open` must return the pinned file that the engine will actually see;
    /// the caller must exclude unlisted files and prevent replacement on read.
    ///
    /// # Errors
    /// Rejects malformed inventories before I/O, short/long files, read failures
    /// and mismatches, including changes to non-weight inputs such as templates.
    pub fn measure<R: Read>(
        source: &str,
        revision: &str,
        files: &[ModelFile],
        mut open: impl FnMut(&str) -> io::Result<R>,
    ) -> Result<Self, Error> {
        let digest = inventory_digest(source, revision, files)?;
        for file in files {
            if file.measure_bytes(open(&file.path)?)?.is_none() {
                return Err("model file differs from pinned source".into());
            }
        }
        Ok(Self {
            source: source.into(),
            revision: revision.into(),
            digest,
        })
    }
}

/// Canonical inventory checksum, not a measured execution identity.
///
/// # Errors
/// Rejects invalid source, path, hash, length and inventory combinations.
pub fn inventory_digest(
    source: &str,
    revision: &str,
    files: &[ModelFile],
) -> Result<String, Error> {
    validate_source(source, revision)?;
    if !(1..=FILE_LIMIT).contains(&files.len()) {
        return Err("invalid model file count".into());
    }
    let mut ordered = BTreeMap::new();
    let mut total = 0u64;
    for file in files {
        let path = file.path.as_str();
        if !valid_path(path) || !hex(&file.sha256, 64) || ordered.insert(path, file).is_some() {
            return Err("invalid model file entry".into());
        }
        total = total.checked_add(file.size).ok_or("model size overflow")?;
    }
    if total == 0
        || i64::try_from(total).is_err()
        || ordered.keys().any(|path| {
            path.match_indices('/')
                .any(|(i, _)| ordered.contains_key(&path[..i]))
        })
    {
        return Err("invalid model file set".into());
    }

    let mut content = Sha256::new()
        .chain_update(DOMAIN)
        .chain_update(u32::try_from(files.len())?.to_be_bytes());
    for (path, file) in ordered {
        content.update(u32::try_from(path.len())?.to_be_bytes());
        content.update(path.as_bytes());
        content.update(file.size.to_be_bytes());
        for i in (0..64).step_by(2) {
            content.update([u8::from_str_radix(&file.sha256[i..i + 2], 16)?]);
        }
    }
    Ok(format!("sha256:{:x}", content.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &str, bytes: &[u8]) -> ModelFile {
        ModelFile {
            path: path.into(),
            size: bytes.len() as u64,
            sha256: format!("{:x}", Sha256::digest(bytes)),
        }
    }

    #[test]
    fn inventory_rejects_invalid_inputs_before_open() {
        let check = |files: &[ModelFile]| {
            assert!(
                Identity::measure::<io::Empty>("owner/model", &"a".repeat(40), files, |_| panic!(
                    "unexpected open"
                ))
                .is_err()
            );
        };
        check(&[]);
        check(&[file("a", b"")]);
        for path in [
            "/a",
            "../a",
            "a//x",
            "a/.",
            "a\\b",
            "a\r\nb",
            &"a".repeat(513),
        ] {
            check(&[file(path, b"1")]);
        }
        check(&[file("a", b"1"), file("a", b"2")]);
        check(&[file("a/b/c", b"1"), file("a", b"2"), file("a-", b"3")]);
        let mut huge = file("a", b"x");
        huge.size = u64::MAX;
        check(&[huge]);
        assert!(validate_source("owner/repo", "main").is_err());
        assert!(validate_source("https://host/repo", &"a".repeat(40)).is_err());
    }

    #[test]
    fn retained_measurements_must_cover_the_exact_inventory() {
        let files = [file("config.json", b"{}"), file("template.txt", b"ok")];
        let config = files[0].measure_bytes(&b"{}"[..]).unwrap().unwrap();
        let template = files[1].measure_bytes(&b"ok"[..]).unwrap().unwrap();
        let revision = "a".repeat(40);
        assert!(Identity::from_measurements("owner/model", &revision, &files, |_| None).is_err());
        assert!(
            Identity::from_measurements("owner/model", &revision, &files, |_| Some(&config))
                .is_err()
        );
        let identity = Identity::from_measurements("owner/model", &revision, &files, |path| {
            Some(if path == "config.json" {
                &config
            } else {
                &template
            })
        })
        .unwrap();
        assert_eq!(
            identity.digest(),
            inventory_digest("owner/model", &revision, &files).unwrap()
        );
    }

    #[test]
    fn all_inputs_are_measured_in_path_order() {
        let mut files = [
            file("model.safetensors", b"weights"),
            file("config.json", b"{}"),
        ];
        let check = |files: &[ModelFile], config: &'static [u8]| {
            Identity::measure("owner/model", &"a".repeat(40), files, |name| {
                Ok(if name == "model.safetensors" {
                    &b"weights"[..]
                } else {
                    config
                })
            })
        };
        let first = check(&files, b"{}").unwrap();
        files.reverse();
        assert_eq!(check(&files, b"{}").unwrap(), first);
        for bad in [&b"[]"[..], b"{", b"{} "] {
            assert!(check(&files, bad).is_err());
        }
        files[0].path = "tokenizer.json".into();
        assert_ne!(check(&files, b"{}").unwrap(), first);
    }
}
