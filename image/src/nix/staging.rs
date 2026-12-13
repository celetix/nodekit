//! Materialize the exact approved expressions and data; never import ambient siblings.
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Write as _,
    os::unix::fs::MetadataExt as _,
    path::Path,
};

fn check_file(path: &Path, expected: &str) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_file() && metadata.nlink() == 1 && metadata.len() == expected.len() as u64,
        "invalid staged file {}",
        path.display()
    );
    ensure!(
        fs::read(path)? == expected.as_bytes(),
        "changed staged file {}",
        path.display()
    );
    Ok(())
}

pub fn write_once(root: &Path, name: &str, data: &str) -> Result<()> {
    ensure!(
        fs::symlink_metadata(root)?.is_dir(),
        "invalid staging directory"
    );
    let mut names = name.split('/').peekable();
    let mut path = root.to_owned();
    while let Some(part) = names.next() {
        ensure!(
            !part.is_empty() && part != "." && part != "..",
            "unsafe staging path"
        );
        path.push(part);
        if names.peek().is_some() {
            match fs::create_dir(&path) {
                Ok(()) => (),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => ensure!(
                    fs::symlink_metadata(&path)?.is_dir(),
                    "staging parent is not a directory"
                ),
                Err(e) => return Err(e.into()),
            }
        } else {
            match File::create_new(&path) {
                Ok(mut f) => f.write_all(data.as_bytes())?,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => check_file(&path, data)?,
                Err(e) => return Err(e.into()),
            }
        }
    }
    Ok(())
}

pub fn verify_tree(root: &Path, files: &BTreeMap<String, String>) -> Result<()> {
    let mut dirs = BTreeMap::<&Path, BTreeSet<&std::ffi::OsStr>>::new();
    for name in files.keys() {
        let mut path = Path::new(name);
        while let Some(parent) = path.parent() {
            dirs.entry(parent)
                .or_default()
                .insert(path.file_name().context("missing staged filename")?);
            path = parent;
        }
    }
    for (dir, expected) in dirs {
        let dir = root.join(dir);
        ensure!(
            fs::symlink_metadata(&dir)?.is_dir(),
            "invalid generated directory"
        );
        let mut count = 0;
        for entry in fs::read_dir(dir)? {
            ensure!(
                expected.contains(entry?.file_name().as_os_str()),
                "unexpected generated environment entry"
            );
            count += 1;
        }
        ensure!(
            count == expected.len(),
            "missing generated environment entry"
        );
    }
    for (name, data) in files {
        check_file(&root.join(name), data)?;
    }
    Ok(())
}
