//! Explicit guest filesystem trees. Components supply regular files only;
//! the assembly recipe alone declares links, devices and guest metadata.
use std::{
    collections::BTreeMap,
    fs::{self, File, FileTimes},
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
    time::{Duration, UNIX_EPOCH},
};

use crate::{
    components::{Artifact, Payload},
    recipe::sha256,
};
use anyhow::{Result, ensure};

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
            link_destination(path, target)?;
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
                // Device metadata is written inside the image, never on the host.
                Content::Character(_, _) => continue,
            }
            fs::set_permissions(&destination, fs::Permissions::from_mode(node.mode))?;
        }
        for (path, node) in &self.nodes {
            if matches!(node.content, Content::Directory | Content::File(_)) {
                let time = UNIX_EPOCH + Duration::from_secs(EPOCH);
                File::open(root.join(path))?
                    .set_times(FileTimes::new().set_accessed(time).set_modified(time))?;
            }
        }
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

pub fn safe_path(path: &str) -> Result<()> {
    ensure!(
        !path.is_empty()
            && path.len() <= 4096
            && !path.starts_with('/')
            && path
                .split('/')
                .all(|part| !part.is_empty() && part.len() <= 255 && part != "." && part != "..")
            && path
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"/._+-[]@,".contains(&c)),
        "unsafe guest path: {path}"
    );
    Ok(())
}

/// Validate original link text without rewriting it (NAR hashes bind the text).
/// Normalization is only for checking its destination; parent traversal may not
/// escape the guest root. A closed runtime index additionally checks membership
/// and resolves intermediate links before any entry reaches assembly.
pub fn link_destination(path: &str, target: &str) -> Result<String> {
    safe_path(path)?;
    ensure!(
        !target.is_empty()
            && target.len() <= 4096
            && target
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"/._+-[]@,".contains(&c)),
        "unsafe guest link target"
    );
    let mut parts: Vec<_> = if target.starts_with('/') {
        Vec::new()
    } else {
        path.rsplit_once('/')
            .map_or_else(Vec::new, |(parent, _)| parent.split('/').collect())
    };
    for part in target.strip_prefix('/').unwrap_or(target).split('/') {
        match part {
            "" => anyhow::bail!("empty guest link component"),
            "." => {}
            ".." => {
                ensure!(parts.pop().is_some(), "guest link escapes root");
            }
            name => parts.push(name),
        }
    }
    let destination = parts.join("/");
    safe_path(&destination)?;
    Ok(destination)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_paths_modes_conflicts_and_parent_links() {
        let mut tree = Tree::default();
        for bad in [
            "",
            "/absolute",
            "../escape",
            "a/../b",
            "a//b",
            "a b",
            "a\nb",
            "a\"b",
            "a/./b",
        ] {
            assert!(tree.text(bad, "x").is_err());
        }
        assert!(tree.file("setuid", 0o4755, b"x").is_err());
        assert!(tree.text(&"x".repeat(256), "x").is_err());
        assert!(
            tree.add("bad-link", 0o777, Content::Symlink("../escape".into()))
                .is_err()
        );
        assert!(
            tree.add("bad-link", 0o777, Content::Symlink("x\ncommand".into()))
                .is_err()
        );
        tree.text("etc/config", "x").unwrap();
        assert!(tree.text("etc/config", "different").is_err());
        assert!(
            tree.add("etc", 0o777, Content::Symlink("tmp".into()))
                .is_err()
        );
        tree.add("link", 0o777, Content::Symlink("/etc/config".into()))
            .unwrap();
        assert!(tree.text("link/child", "x").is_err());
    }

    #[test]
    fn materializes_files_and_links_without_host_devices() {
        let mut tree = Tree::default();
        tree.file("bin/program", 0o755, b"program").unwrap();
        tree.add("dev/null", 0o666, Content::Character(1, 3))
            .unwrap();
        tree.add("bin/link", 0o777, Content::Symlink("program".into()))
            .unwrap();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        tree.materialize(&root).unwrap();
        assert_eq!(fs::read(root.join("bin/program")).unwrap(), b"program");
        assert_eq!(
            fs::read_link(root.join("bin/link")).unwrap(),
            Path::new("program")
        );
        assert!(!root.join("dev/null").exists());
        assert_eq!(
            fs::metadata(root.join("bin/program"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o755
        );
    }
}
