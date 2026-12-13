use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::artifact::file_hash;
use crate::{
    environment,
    environment::{capture, run, tool},
    nix, recipe,
    tree::{Content, Tree},
};

const PROGRAMS: &[&str] = &["env", "nix", "nix-store", "sh"];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoreRecord {
    nar_hash: String,
    nar_size: u64,
    references: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeView {
    pub stores: Vec<String>,
    pub programs: BTreeMap<String, String>,
    pub certificate: String,
}

impl RuntimeView {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.stores.is_empty() && self.stores.len() <= 1024,
            "invalid runtime store count"
        );
        ensure!(
            self.stores.windows(2).all(|pair| pair[0] < pair[1]),
            "runtime store paths are not unique and sorted"
        );
        for path in &self.stores {
            ensure!(store_root(path)? == path, "invalid runtime store path");
        }
        ensure!(
            self.programs.keys().map(String::as_str).collect::<Vec<_>>() == PROGRAMS,
            "unexpected runtime program set"
        );
        for path in self
            .programs
            .values()
            .chain(std::iter::once(&self.certificate))
        {
            crate::tree::safe_path(path.strip_prefix('/').context("relative runtime program")?)?;
            ensure!(
                self.stores
                    .binary_search(&store_root(path)?.to_owned())
                    .is_ok(),
                "runtime program leaves store closure"
            );
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum Entry {
    Directory,
    File {
        sha256: String,
        bytes: u64,
        executable: bool,
    },
    Symlink {
        target: String,
    },
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    view: RuntimeView,
    records: BTreeMap<String, StoreRecord>,
    entries: BTreeMap<String, Entry>,
}

/// Reconstruct the expected guest closure from the approved tool inventory,
/// independently of the Nix producer's registration and root filesystem.
pub fn verify(bootstrap: &Path, closure: &[u8], tree: &mut Tree) -> Result<RuntimeView> {
    let inventory = environment::inventory()?;
    let programs = PROGRAMS
        .iter()
        .map(|name| {
            Ok((
                (*name).to_owned(),
                inventory
                    .tools
                    .get(*name)
                    .context("missing bootstrap runtime program")?
                    .clone(),
            ))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    let certificate = inventory
        .certificate
        .to_str()
        .context("non-UTF8 certificate path")?
        .to_owned();
    let mut roots = BTreeSet::new();
    for path in programs.values().chain(std::iter::once(&certificate)) {
        roots.insert(store_root(path)?.to_owned());
    }
    let raw = capture(
        query("nix")
            .args(["path-info", "--recursive", "--json"])
            .args(&roots),
    )?;
    let (_, paths) = nix::closure_digest(raw.as_bytes())?;
    let stores = paths
        .iter()
        .map(|path| Ok(path.to_str().context("non-UTF8 store path")?.to_owned()))
        .collect::<Result<Vec<_>>>()?;
    let records: BTreeMap<String, StoreRecord> = serde_json::from_str(&raw)?;
    let approved: BTreeMap<String, StoreRecord> = serde_json::from_slice(closure)?;
    ensure!(
        records
            .iter()
            .all(|(path, record)| approved.get(path) == Some(record)),
        "runtime escaped pinned environment"
    );
    run(query("nix")
        .args(["store", "verify", "--recursive", "--no-trust"])
        .args(&roots))?;
    let view = RuntimeView {
        stores,
        programs,
        certificate,
    };
    let mut entries = BTreeMap::new();
    for path in &view.stores {
        snapshot(Path::new(path), &mut entries)?;
    }
    let index = Index {
        view,
        records,
        entries,
    };
    index.validate()?;

    let raw = crate::cache::read_bounded(&bootstrap.join("registration"), 4 * 1024 * 1024)?;
    let canonical = registration(std::str::from_utf8(&raw)?, &index.records)?;
    let blobs = index
        .entries
        .iter()
        .filter_map(|(path, e)| {
            if let Entry::File { sha256, .. } = e {
                Some((sha256.as_str(), path))
            } else {
                None
            }
        })
        .collect::<BTreeMap<_, _>>();
    for (path, node) in index.tree(|hash| Ok(fs::read(blobs[hash])?))?.nodes {
        tree.add(&path, node.mode, node.content)?;
    }
    tree.file(
        "etc/nodekit/bootstrap-registration",
        0o444,
        canonical.as_bytes(),
    )?;
    tree.file(
        "etc/nodekit/bootstrap-store-paths",
        0o444,
        format!("{}\n", index.view.stores.join("\n")).as_bytes(),
    )?;
    Ok(index.view)
}
fn query(name: &str) -> std::process::Command {
    let mut command = tool(name);
    command
        .env("NIX_CONF_DIR", "/nonexistent-nodekit-config")
        .env("NIX_USER_CONF_FILES", "/dev/null")
        .env(
            "NIX_CONFIG",
            "experimental-features = nix-command\nbuild-users-group =\n",
        );
    command.args(["--store", "local"]);
    command
}

fn store_root(path: &str) -> Result<&str> {
    let rest = path
        .strip_prefix("/nix/store/")
        .context("runtime path outside Nix store")?;
    let name = rest.split('/').next().context("missing store name")?;
    crate::tree::safe_path(name)?;
    ensure!(
        name.len() > 33
            && name.as_bytes()[32] == b'-'
            && name
                .bytes()
                .take(32)
                .all(|byte| b"0123456789abcdfghijklmnpqrsvwxyz".contains(&byte)),
        "invalid runtime store root"
    );
    Ok(&path[.."/nix/store/".len() + name.len()])
}

fn snapshot(path: &Path, entries: &mut BTreeMap<String, Entry>) -> Result<()> {
    let name = path.to_str().context("non-UTF8 runtime path")?.to_owned();
    ensure!(
        name.len() <= 4096 && name.split('/').count() <= 64 && entries.len() < 131_072,
        "runtime path bound exceeded"
    );
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.permissions().mode() & 0o7000 == 0,
        "privileged runtime inode"
    );
    let entry = if meta.is_dir() {
        Entry::Directory
    } else if meta.is_file() {
        let artifact = file_hash(path)?;
        Entry::File {
            sha256: artifact.sha256,
            bytes: artifact.bytes,
            executable: meta.permissions().mode() & 0o111 != 0,
        }
    } else {
        ensure!(
            meta.file_type().is_symlink(),
            "runtime contains a special inode"
        );
        Entry::Symlink {
            target: fs::read_link(path)?
                .to_str()
                .context("non-UTF8 runtime link")?
                .into(),
        }
    };
    entries.insert(name, entry);
    if meta.is_dir() {
        for child in fs::read_dir(path)? {
            snapshot(&child?.path(), entries)?;
        }
    }
    Ok(())
}

impl Index {
    fn tree(&self, read: impl Fn(&str) -> Result<Vec<u8>>) -> Result<Tree> {
        let mut tree = Tree::default();
        for (path, entry) in &self.entries {
            let path = path.strip_prefix('/').context("invalid runtime path")?;
            match entry {
                Entry::Directory => tree.add(path, 0o755, Content::Directory)?,
                Entry::Symlink { target } => {
                    tree.add(path, 0o777, Content::Symlink(target.clone()))?;
                }
                Entry::File {
                    sha256,
                    bytes,
                    executable,
                } => {
                    let content = if *bytes == 0 {
                        Vec::new()
                    } else {
                        read(sha256)?
                    };
                    ensure!(
                        content.len() as u64 == *bytes && recipe::sha256(&content) == *sha256,
                        "runtime blob changed"
                    );
                    tree.file(path, if *executable { 0o555 } else { 0o444 }, &content)?;
                }
            }
        }
        Ok(tree)
    }

    fn validate(&self) -> Result<()> {
        self.view.validate()?;
        ensure!(
            self.view.stores == self.records.keys().cloned().collect::<Vec<_>>(),
            "runtime store set differs"
        );
        for (path, entry) in &self.entries {
            crate::tree::safe_path(path.strip_prefix('/').context("relative runtime path")?)?;
            ensure!(
                self.records.contains_key(store_root(path)?),
                "entry outside runtime closure"
            );
            let parent = Path::new(path)
                .parent()
                .context("missing runtime parent")?
                .to_str()
                .context("invalid runtime parent")?;
            if parent != "/nix/store" {
                ensure!(
                    self.entries.get(parent) == Some(&Entry::Directory),
                    "runtime parent is not a directory"
                );
            }
            if let Entry::Symlink { .. } = entry {
                self.resolve(path)?;
            }
            if let Entry::File { sha256, bytes, .. } = entry {
                ensure!(
                    sha256.len() == 64
                        && sha256
                            .bytes()
                            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
                    "invalid runtime digest"
                );
                ensure!(
                    *bytes != 0 || *sha256 == recipe::sha256(&[]),
                    "invalid empty runtime file"
                );
            }
        }
        for (path, record) in &self.records {
            ensure!(
                matches!(
                    self.entries.get(path),
                    Some(Entry::Directory | Entry::File { .. })
                ) && record
                    .references
                    .iter()
                    .all(|reference| self.records.contains_key(reference)),
                "runtime closure is incomplete"
            );
        }
        for path in self.view.programs.values() {
            ensure!(
                matches!(
                    self.resolve(path)?,
                    Entry::File {
                        executable: true,
                        ..
                    }
                ),
                "runtime program is not executable"
            );
        }
        ensure!(
            matches!(
                self.resolve(&self.view.certificate)?,
                Entry::File { bytes: 1.., .. }
            ),
            "runtime certificate bundle missing"
        );
        Ok(())
    }

    fn resolve(&self, path: &str) -> Result<&Entry> {
        let mut path = path.to_owned();
        // Resolve intermediate directory links too, never consulting host roots.
        for _ in 0..64 {
            let mut prefix = String::new();
            let parts: Vec<_> = path.trim_start_matches('/').split('/').collect();
            let mut replacement = None;
            for (i, part) in parts.iter().enumerate() {
                prefix.push('/');
                prefix.push_str(part);
                if let Some(Entry::Symlink { target }) = self.entries.get(&prefix) {
                    let mut next =
                        crate::tree::link_destination(prefix.trim_start_matches('/'), target)?;
                    for suffix in &parts[i + 1..] {
                        next.push('/');
                        next.push_str(suffix);
                    }
                    replacement = Some(format!("/{next}"));
                    break;
                }
            }
            if let Some(next) = replacement {
                path = next;
            } else {
                ensure!(
                    self.records.contains_key(store_root(&path)?),
                    "runtime link leaves closure"
                );
                return self.entries.get(&path).context("dangling runtime link");
            }
        }
        anyhow::bail!("cyclic or excessive runtime link chain")
    }
}

// closureInfo uses structured exportReferencesGraph, not the old hex DB dump.
fn registration_hash(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hash| {
        hash.len() == 52
            && matches!(hash.as_bytes()[0], b'0' | b'1')
            && hash
                .bytes()
                .all(|c| b"0123456789abcdfghijklmnpqrsvwxyz".contains(&c))
    })
}

fn registration(raw: &str, records: &BTreeMap<String, StoreRecord>) -> Result<String> {
    let mut lines = raw.lines();
    let mut result = BTreeMap::new();
    let mut hashes = Vec::with_capacity(records.len());
    while let Some(path) = lines.next() {
        let record = records
            .get(path)
            .context("unexpected registered runtime path")?;
        let hash = lines.next().context("missing registration hash")?;
        ensure!(registration_hash(hash), "invalid registration hash");
        hashes.push((hash, record.nar_hash.as_str()));
        let size: u64 = lines.next().context("missing registration size")?.parse()?;
        ensure!(
            size == record.nar_size,
            "runtime registration size mismatch"
        );
        ensure!(lines.next() == Some(""), "invalid registration deriver");
        let count: usize = lines
            .next()
            .context("missing registration reference count")?
            .parse()?;
        ensure!(count <= records.len(), "excessive registration references");
        let mut references = Vec::new();
        for _ in 0..count {
            references.push(
                lines
                    .next()
                    .context("missing registration reference")?
                    .to_owned(),
            );
        }
        references.sort();
        ensure!(
            references == record.references,
            "runtime registration references changed"
        );
        let mut value = format!("{path}\n{hash}\n{size}\n\n{count}\n");
        for reference in references {
            value.push_str(&reference);
            value.push('\n');
        }
        ensure!(
            result.insert(path, value).is_none(),
            "duplicate runtime registration"
        );
    }
    ensure!(
        result.keys().copied().collect::<BTreeSet<_>>()
            == records.keys().map(String::as_str).collect(),
        "missing runtime registration"
    );
    // Keep registration order for comparison, independently of sorted guest records.
    ensure!(!hashes.is_empty(), "empty runtime registration");
    let sri = capture(
        query("nix")
            // The canonical registration includes the algorithm prefix.
            // --from nix32 requires a bare digest instead.
            .args(["hash", "convert", "--to", "sri"])
            .args(hashes.iter().map(|&(hash, _)| hash)),
    )?;
    ensure!(
        sri.lines()
            .eq(hashes.into_iter().map(|(_, expected)| expected)),
        "runtime registration hash mismatch"
    );
    Ok(result.into_values().collect())
}

#[cfg(test)]
#[path = "../../tests/image/runtime.rs"]
mod tests;
