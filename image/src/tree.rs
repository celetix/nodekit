//! Explicit guest filesystem trees. Component payloads may contain regular files
//! only; links and devices are created exclusively by the assembly recipe.
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, FileTimes},
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
    time::{Duration, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};

use crate::{
    components::{Artifact, Payload},
    recipe::sha256,
};

pub const EPOCH: u64 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Content {
    Directory,
    File(Vec<u8>),
    Symlink(String),
    Character(u32, u32),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    pub mode: u32,
    pub content: Content,
}

#[derive(Default)]
pub struct Tree {
    pub nodes: BTreeMap<String, Node>,
}

impl Tree {
    pub fn add(&mut self, path: &str, mode: u32, content: Content) -> Result<()> {
        safe_path(path)?;
        if let Content::Symlink(target) = &content {
            safe_path(target.strip_prefix('/').unwrap_or(target))?;
        }
        ensure!(mode & !0o1777 == 0, "privileged guest mode: {path}");
        if let Some((parent, _)) = path.rsplit_once('/') {
            self.add(parent, 0o755, Content::Directory)?;
        }
        let node = Node { mode, content };
        if let Some(old) = self.nodes.get(path) {
            ensure!(old == &node, "conflicting guest path: {path}");
        } else {
            self.nodes.insert(path.into(), node);
        }
        Ok(())
    }

    pub fn file(&mut self, path: &str, mode: u32, bytes: &[u8]) -> Result<()> {
        self.add(path, mode, Content::File(bytes.into()))
    }

    pub fn text(&mut self, path: &str, text: &str) -> Result<()> {
        self.file(path, 0o644, text.as_bytes())
    }

    pub fn payload(&mut self, payload: Payload<'_>) -> Result<()> {
        let Payload {
            root,
            files,
            prefix,
        } = payload;
        let mut count = 0;
        for (path, expected) in files {
            if let Some(destination) = path.strip_prefix(prefix) {
                self.file(
                    destination,
                    expected.mode,
                    &read_file(root, path, expected)?,
                )?;
                count += 1;
            }
        }
        ensure!(count > 0, "empty component payload: {prefix}");
        Ok(())
    }

    pub fn materialize(&self, root: &Path) -> Result<()> {
        fs::create_dir(root)?;
        fs::set_permissions(root, fs::Permissions::from_mode(0o755))?;
        for (path, node) in &self.nodes {
            let destination = root.join(path);
            match &node.content {
                Content::Directory => fs::create_dir(&destination)?,
                Content::File(bytes) => fs::write(&destination, bytes)?,
                Content::Symlink(target) => {
                    symlink(target, &destination)?;
                    continue;
                }
                // gen_init_cpio encodes device metadata; no host mknod is needed.
                Content::Character(_, _) => continue,
            }
            fs::set_permissions(&destination, fs::Permissions::from_mode(node.mode))?;
        }
        // Source-file mtimes are consumed by gen_init_cpio. Normalize after all
        // writes; guest ownership is fixed by the archive generator.
        for (path, node) in &self.nodes {
            if matches!(node.content, Content::Directory | Content::File(_)) {
                let time = UNIX_EPOCH + Duration::from_secs(EPOCH);
                File::open(root.join(path))?
                    .set_times(FileTimes::new().set_accessed(time).set_modified(time))?;
            }
        }
        Ok(())
    }

    pub fn cpio_spec(&self, source: &Path) -> Result<String> {
        let base = source.to_str().context("non-UTF8 staging path")?;
        ensure!(
            !base.chars().any(char::is_whitespace),
            "whitespace in cpio source path"
        );
        let mut out = String::new();
        for (path, node) in &self.nodes {
            let mode = node.mode;
            let line = match &node.content {
                Content::Directory => format!("dir /{path} {mode:o} 0 0\n"),
                Content::File(_) => format!("file /{path} {base}/{path} {mode:o} 0 0\n"),
                Content::Symlink(target) => format!("slink /{path} {target} {mode:o} 0 0\n"),
                Content::Character(major, minor) => {
                    format!("nod /{path} {mode:o} 0 0 c {major} {minor}\n")
                }
            };
            out.push_str(&line);
        }
        Ok(out)
    }

    #[cfg(test)]
    pub fn verify_extracted(&self, root: &Path) -> Result<()> {
        let mut actual = BTreeMap::new();
        collect(root, root, &mut actual)?;
        let expected: BTreeMap<_, _> = self
            .nodes
            .iter()
            .map(|(path, node)| (path.clone(), node.content.clone()))
            .collect();
        ensure!(actual == expected, "extracted filesystem content mismatch");
        Ok(())
    }

    /// Independently inspect newc metadata/content, without extracting device
    /// nodes or following archive paths on the build host.
    pub fn verify_cpio(&self, bytes: &[u8]) -> Result<()> {
        let mut position = 0usize;
        let mut actual = BTreeMap::new();
        let mut inodes = BTreeSet::new();
        loop {
            let header = take(bytes, &mut position, 110)?;
            ensure!(&header[..6] == b"070701", "expected newc archive");
            let fields: Vec<u32> = header[6..]
                .as_chunks::<8>()
                .0
                .iter()
                .map(|part| Ok(u32::from_str_radix(std::str::from_utf8(part)?, 16)?))
                .collect::<Result<_>>()?;
            let name = take(bytes, &mut position, fields[11] as usize)?;
            ensure!(name.last() == Some(&0), "invalid cpio name");
            let name = std::str::from_utf8(&name[..name.len() - 1])?;
            padding(bytes, &mut position, 4)?;
            let data = take(bytes, &mut position, fields[6] as usize)?;
            padding(bytes, &mut position, 4)?;
            if name == "TRAILER!!!" {
                ensure!(
                    data.is_empty() && bytes[position..].iter().all(|b| *b == 0),
                    "invalid cpio trailer"
                );
                break;
            }
            let path = name.strip_prefix('/').unwrap_or(name);
            safe_path(path)?;
            ensure!(
                fields[2] == 0 && fields[3] == 0 && u64::from(fields[5]) == EPOCH,
                "cpio ownership/time mismatch"
            );
            ensure!(
                inodes.insert(fields[0]) && fields[12] == 0,
                "unexpected cpio inode/checksum"
            );
            let directory = fields[1] & 0o170_000 == 0o040_000;
            ensure!(
                fields[4] == if directory { 2 } else { 1 },
                "unexpected cpio hard links"
            );
            let content = match fields[1] & 0o170_000 {
                0o040_000 => {
                    ensure!(data.is_empty(), "directory with data");
                    Content::Directory
                }
                0o100_000 => Content::File(data.to_vec()),
                // The pinned kernel generator includes a terminating NUL for
                // symlink bodies (unlike some other newc writers).
                0o120_000 => {
                    let target = data
                        .strip_suffix(&[0])
                        .context("unterminated cpio symlink")?;
                    ensure!(!target.contains(&0), "embedded NUL in symlink");
                    Content::Symlink(std::str::from_utf8(target)?.into())
                }
                0o020_000 => {
                    ensure!(data.is_empty(), "device with data");
                    Content::Character(fields[9], fields[10])
                }
                _ => anyhow::bail!("unexpected cpio entry type"),
            };
            ensure!(
                actual
                    .insert(
                        path.to_owned(),
                        Node {
                            mode: fields[1] & 0o7777,
                            content
                        }
                    )
                    .is_none(),
                "duplicate cpio path"
            );
        }
        ensure!(actual == self.nodes, "cpio payload mismatch");
        Ok(())
    }
}

pub fn read_file(root: &Path, relative: &str, expected: &Artifact) -> Result<Vec<u8>> {
    safe_path(relative)?;
    let path = root.join(relative);
    let metadata = fs::symlink_metadata(&path)?;
    ensure!(
        metadata.is_file() && metadata.permissions().mode() & 0o7777 == expected.mode,
        "changed dependency type/mode"
    );
    let bytes = fs::read(path)?;
    ensure!(
        bytes.len() as u64 == expected.bytes && sha256(&bytes) == expected.sha256,
        "changed dependency bytes"
    );
    Ok(bytes)
}

fn safe_path(path: &str) -> Result<()> {
    ensure!(
        !path.is_empty()
            && path.len() <= 240
            && path
                .split('/')
                .all(|p| !p.is_empty() && p != "." && p != "..")
            && path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._+-".contains(&b)),
        "unsafe guest path: {path}"
    );
    Ok(())
}

#[cfg(test)]
fn collect(root: &Path, directory: &Path, actual: &mut BTreeMap<String, Content>) -> Result<()> {
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        let relative = path
            .strip_prefix(root)?
            .to_str()
            .context("non-UTF8 extracted path")?
            .to_owned();
        safe_path(&relative)?;
        let kind = fs::symlink_metadata(&path)?.file_type();
        let content = if kind.is_symlink() {
            Content::Symlink(
                fs::read_link(&path)?
                    .to_str()
                    .context("non-UTF8 link")?
                    .into(),
            )
        } else if kind.is_dir() {
            collect(root, &path, actual)?;
            Content::Directory
        } else {
            ensure!(kind.is_file(), "unexpected extracted special file");
            Content::File(fs::read(&path)?)
        };
        actual.insert(relative, content);
    }
    Ok(())
}

fn take<'a>(bytes: &'a [u8], position: &mut usize, count: usize) -> Result<&'a [u8]> {
    let end = position.checked_add(count).context("cpio size overflow")?;
    let result = bytes.get(*position..end).context("truncated cpio")?;
    *position = end;
    Ok(result)
}

fn padding(bytes: &[u8], position: &mut usize, alignment: usize) -> Result<()> {
    let count = (alignment - *position % alignment) % alignment;
    ensure!(
        take(bytes, position, count)?.iter().all(|b| *b == 0),
        "invalid cpio padding"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_only_identical_files_and_rejects_unsafe_paths_and_types() {
        let mut tree = Tree::default();
        tree.file("lib/libc.so.6", 0o644, b"one").unwrap();
        tree.file("lib/libc.so.6", 0o644, b"one").unwrap();
        assert!(tree.file("lib/libc.so.6", 0o644, b"two").is_err());
        assert!(tree.file("lib/libc.so.6", 0o755, b"one").is_err());
        assert!(tree.file("lib", 0o644, b"one").is_err());
        for name in [
            "../escape",
            "/absolute",
            "etc/../passwd",
            "etc//passwd",
            "bad\ncommand",
            "bad name",
        ] {
            assert!(tree.file(name, 0o644, b"one").is_err());
        }
        assert!(tree.file("suid", 0o4755, b"one").is_err());
        assert!(
            tree.add("bad-link", 0o777, Content::Symlink("../escape".into()))
                .is_err()
        );
        assert!(
            tree.add(
                "bad-link",
                0o777,
                Content::Symlink("busybox\nfile /bad".into())
            )
            .is_err()
        );
    }

    #[test]
    fn detects_extra_extracted_files_and_never_follows_links() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let mut tree = Tree::default();
        tree.file("bin/busybox", 0o755, b"binary").unwrap();
        tree.add("bin/sh", 0o777, Content::Symlink("busybox".into()))
            .unwrap();
        tree.materialize(&root).unwrap();
        tree.verify_extracted(&root).unwrap();
        fs::write(root.join("extra"), b"extra").unwrap();
        assert!(tree.verify_extracted(&root).is_err());
        assert!(tree.verify_cpio(b"not an archive").is_err());
    }
}
