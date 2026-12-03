//! Deterministic, journal-free RAM-root image. No mounts, loop devices, fakeroot
//! or host device nodes. Verify every inode and directory, not just mkfs status.
use crate::{
    source::{run, tool},
    tree::{self, Content, EPOCH, Tree},
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::BTreeSet,
    fmt::Write,
    fs::{self, File},
    path::Path,
    process::Command,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Layout {
    pub bytes: u64,
    pub inodes: u32,
}

impl Layout {
    pub fn for_target(target: crate::Target) -> Self {
        match target {
            crate::Target::Node => Self {
                bytes: 64 * 1024 * 1024,
                inodes: 1024,
            },
            // Pinned bootstrap closure: 179,205,024 file bytes / 5,594 entries.
            // Leave room for both static executables, fixed source and ext4 metadata.
            crate::Target::Ca => Self {
                bytes: 256 * 1024 * 1024,
                inodes: 16_384,
            },
        }
    }
}
const UUID: &str = "b8ada93b-b081-4bb6-918f-0c19513bca91";
const FEATURES: &str = "none,extent,filetype,sparse_super,large_file,dir_index,64bit,metadata_csum,flex_bg,extra_isize";
pub const MKE2FS: &str = include_str!("../config/mke2fs.conf");

fn fs_tool(name: &str) -> Command {
    let mut command = tool(name);
    command
        .env("E2FSPROGS_FAKE_TIME", EPOCH.to_string())
        .env("SOURCE_DATE_EPOCH", EPOCH.to_string());
    command
}

pub fn build(tree: &Tree, work: &Path, image: &Path, layout: Layout) -> Result<()> {
    let staging = work.join("rootfs");
    // Paths are embedded in a debugfs batch: accept no command delimiters.
    ensure!(
        staging
            .to_str()
            .context("non-UTF8 staging path")?
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"/._+-".contains(&c)),
        "unsafe ext4 staging path"
    );
    tree.materialize(&staging)?;
    let config = work.join("mke2fs.conf");
    fs::write(&config, MKE2FS)?;
    File::create_new(image)?.set_len(layout.bytes)?;
    run(fs_tool("/usr/sbin/mke2fs")
        .env("MKE2FS_CONFIG", &config)
        .args([
            "-q",
            "-t",
            "ext4",
            "-T",
            "nodekit",
            "-b",
            "4096",
            "-I",
            "256",
            "-N",
            &layout.inodes.to_string(),
            "-m",
            "0",
            "-O",
            FEATURES,
            "-U",
            UUID,
            "-L",
            "nodekit-root",
            "-E",
        ])
        .arg(format!(
            "root_owner=0:0,hash_seed={UUID},lazy_itable_init=0,lazy_journal_init=0,nodiscard"
        ))
        .arg(image)
        .arg((layout.bytes / 4096).to_string()))?;
    populate(tree, &staging, work, image)?;
    verify(tree, image, layout)
}

fn populate(tree: &Tree, staging: &Path, work: &Path, image: &Path) -> Result<()> {
    // Sorted population avoids host readdir order and host UID/GID dependence.
    let mut script = String::new();
    for (path, node) in &tree.nodes {
        match &node.content {
            Content::Directory if path == "lost+found" => {}
            Content::Directory => writeln!(script, "mkdir /{path}")?,
            Content::File(_) => writeln!(script, "write {}/{path} /{path}", staging.display())?,
            Content::Symlink(target) => writeln!(script, "symlink /{path} {target}")?,
            Content::Character(major, minor) => {
                let (parent, leaf) = path.rsplit_once('/').unwrap_or(("", path));
                writeln!(script, "cd /{parent}\nmknod {leaf} c {major} {minor}\ncd /")?;
            }
        }
    }
    let root = tree::Node {
        mode: 0o755,
        content: Content::Directory,
    };
    for (path, node) in
        std::iter::once(("/", &root)).chain(tree.nodes.iter().map(|(p, n)| (p.as_str(), n)))
    {
        let path = if path == "/" {
            "/".into()
        } else {
            format!("/{path}")
        };
        for (field, value) in [
            ("uid", "0"),
            ("gid", "0"),
            ("atime", "1"),
            ("mtime", "1"),
            ("ctime", "1"),
            ("crtime", "1"),
            ("atime_extra", "0"),
            ("mtime_extra", "0"),
            ("ctime_extra", "0"),
            ("crtime_extra", "0"),
            ("generation", "0"),
        ] {
            writeln!(script, "set_inode_field {path} {field} {value}")?;
        }
        let kind = match node.content {
            Content::Directory => 0o040_000,
            Content::File(_) => 0o100_000,
            Content::Symlink(_) => 0o120_000,
            Content::Character(_, _) => 0o020_000,
        };
        writeln!(
            script,
            "set_inode_field {path} mode 0{:o}",
            kind | node.mode
        )?;
    }
    let commands = work.join("populate.debugfs");
    fs::write(&commands, script)?;
    debugfs(
        fs_tool("/usr/sbin/debugfs")
            .arg("-w")
            .arg("-f")
            .arg(commands)
            .arg(image),
    )?;
    Ok(())
}

pub fn verify(tree: &Tree, image: &Path, layout: Layout) -> Result<()> {
    ensure!(
        fs::metadata(image)?.len() == layout.bytes,
        "wrong RAM-root image size"
    );
    run(fs_tool("/usr/sbin/e2fsck").args(["-f", "-n"]).arg(image))?;
    let superblock = inspect(image, "show_super_stats -h")?;
    let blocks = (layout.bytes / 4096).to_string();
    let inodes = layout.inodes.to_string();
    for (field, expected) in [
        ("Filesystem UUID", UUID),
        ("Filesystem volume name", "nodekit-root"),
        ("Filesystem state", "clean"),
        ("Block size", "4096"),
        ("Block count", blocks.as_str()),
        ("Inode count", inodes.as_str()),
        ("Inode size", "256"),
    ] {
        let value = superblock
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| *name == field)
            .map(|(_, value)| value.trim());
        ensure!(value == Some(expected), "ext4 superblock mismatch: {field}");
    }
    let features = superblock
        .lines()
        .find_map(|line| line.strip_prefix("Filesystem features:"))
        .context("missing ext4 features")?;
    ensure!(
        features.split_whitespace().collect::<BTreeSet<_>>()
            == FEATURES.split(',').filter(|s| *s != "none").collect(),
        "unexpected ext4 features: {features}"
    );
    let root = tree::Node {
        mode: 0o755,
        content: Content::Directory,
    };
    let mut inodes = BTreeSet::new();
    for (path, node) in std::iter::once(("/".to_owned(), &root)).chain(
        tree.nodes
            .iter()
            .map(|(path, node)| (format!("/{path}"), node)),
    ) {
        let inode = verify_inode(image, &path, node)?;
        ensure!(inodes.insert(inode), "unexpected ext4 hard link");
        if node.content == Content::Directory {
            verify_directory(tree, image, &path)?;
        }
    }
    Ok(())
}

fn inspect(image: &Path, request: &str) -> Result<String> {
    debugfs(
        fs_tool("/usr/sbin/debugfs")
            .arg("-R")
            .arg(request)
            .arg(image),
    )
}

fn verify_inode(image: &Path, path: &str, node: &tree::Node) -> Result<u32> {
    let stat = inspect(image, &format!("stat {path}"))?;
    let tokens: Vec<_> = stat.split_whitespace().collect();
    let value = |field: &str| -> Result<&str> {
        let index = tokens
            .iter()
            .position(|t| *t == field)
            .context("missing inode field")?;
        tokens
            .get(index + 1)
            .copied()
            .context("missing inode value")
    };
    let kind = match &node.content {
        Content::Directory => "directory",
        Content::File(bytes) => {
            let file = tempfile::NamedTempFile::new()?;
            inspect(image, &format!("dump {path} {}", file.path().display()))?;
            ensure!(
                fs::read(file.path())? == *bytes,
                "ext4 file mismatch: {path}"
            );
            "regular"
        }
        Content::Symlink(target) => {
            if target.len() < 60 {
                ensure!(
                    stat.lines()
                        .any(|line| line == format!("Fast link dest: \"{target}\"")),
                    "ext4 link mismatch: {path}"
                );
            } else {
                // Nix's absolute store links do not fit ext4's fast-link inode.
                // Read the stored link bytes, without following its destination.
                let file = tempfile::NamedTempFile::new()?;
                inspect(image, &format!("dump {path} {}", file.path().display()))?;
                ensure!(
                    fs::read(file.path())? == target.as_bytes(),
                    "ext4 long link mismatch: {path}"
                );
            }
            "symlink"
        }
        Content::Character(major, minor) => {
            ensure!(
                stat.lines().any(|line| line.starts_with(&format!(
                    "Device major/minor number: {major:02}:{minor:02} "
                ))),
                "ext4 device mismatch: {path}: {stat}"
            );
            "character"
        }
    };
    ensure!(
        value("Type:")? == kind && u32::from_str_radix(value("Mode:")?, 8)? == node.mode,
        "inode type/mode mismatch: {path}"
    );
    ensure!(
        value("User:")? == "0" && value("Group:")? == "0",
        "inode ownership mismatch: {path}"
    );
    for field in ["ctime:", "atime:", "mtime:", "crtime:"] {
        ensure!(
            value(field)? == "0x00000001:00000000",
            "inode time mismatch: {path}: {field}"
        );
    }
    Ok(value("Inode:")?.parse()?)
}

fn verify_directory(tree: &Tree, image: &Path, path: &str) -> Result<()> {
    let listing = inspect(image, &format!("ls -p {path}"))?;
    let mut actual = BTreeSet::new();
    for line in listing.lines().filter(|s| !s.is_empty()) {
        if line == "/0/000000/0/0//0/" {
            continue;
        }
        let fields: Vec<_> = line.split('/').collect();
        ensure!(
            fields.len() == 8 && fields[0].is_empty() && fields[7].is_empty(),
            "malformed ext4 directory listing"
        );
        ensure!(
            actual.insert(fields[5]),
            "duplicate ext4 name: {path}: {line}"
        );
    }
    let expected: BTreeSet<_> = tree
        .nodes
        .keys()
        .filter_map(|name| {
            let (parent, leaf) = name.rsplit_once('/').unwrap_or(("", name));
            (parent == path.trim_start_matches('/')).then_some(leaf)
        })
        .chain([".", ".."])
        .collect();
    ensure!(
        actual == expected,
        "ext4 directory membership mismatch: {path}"
    );
    Ok(())
}

fn debugfs(command: &mut Command) -> Result<String> {
    let result = command.output()?;
    let stderr = String::from_utf8(result.stderr)?;
    // debugfs may exit zero after command failure. Check diagnostics and results.
    ensure!(
        result.status.success() && stderr.lines().all(|s| s.starts_with("debugfs ")),
        "debugfs failed: {stderr}"
    );
    Ok(String::from_utf8(result.stdout)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "pinned e2fsprogs required; no mount or privilege"]
    fn real_ext4_is_reproducible_and_rejects_mutated_content_and_metadata() {
        let temp = tempfile::tempdir().unwrap();
        let mut tree = Tree::default();
        tree.add("lost+found", 0o700, Content::Directory).unwrap();
        tree.file("init", 0o755, b"fixture, not a guest boot\n")
            .unwrap();
        tree.add("tmp", 0o1777, Content::Directory).unwrap();
        tree.add("dev/null", 0o666, Content::Character(1, 3))
            .unwrap();
        tree.add("dev/console", 0o600, Content::Character(5, 1))
            .unwrap();
        tree.add("link", 0o777, Content::Symlink("/init".into()))
            .unwrap();
        let program = format!("nix/store/{}-fixture/bin/[", "a".repeat(32));
        tree.file(&program, 0o555, b"fixture only").unwrap();
        tree.add("long-link", 0o777, Content::Symlink(format!("/{program}")))
            .unwrap();
        tree.add(
            "relative/link",
            0o777,
            Content::Symlink("../long-link".into()),
        )
        .unwrap();
        let layout = Layout::for_target(crate::Target::Node);
        let mut hashes = Vec::new();
        for name in ["first", "different-directory"] {
            let work = temp.path().join(name);
            fs::create_dir(&work).unwrap();
            let image = work.join("root.ext4");
            build(&tree, &work, &image, layout).unwrap();
            hashes.push(crate::components::file_hash(&image).unwrap().sha256);
            std::thread::sleep(std::time::Duration::from_millis(1100));
        }
        assert_eq!(hashes[0], hashes[1]);
        let image = temp.path().join("first/root.ext4");
        debugfs(
            fs_tool("/usr/sbin/debugfs")
                .args(["-w", "-R", "set_inode_field /init uid 10001"])
                .arg(&image),
        )
        .unwrap();
        assert!(verify(&tree, &image, layout).is_err());
        debugfs(
            fs_tool("/usr/sbin/debugfs")
                .args(["-w", "-R", "set_inode_field /init uid 0"])
                .arg(&image),
        )
        .unwrap();
        tree.nodes.get_mut("init").unwrap().content = Content::File(b"different bytes".to_vec());
        assert!(verify(&tree, &image, layout).is_err());
    }
}
