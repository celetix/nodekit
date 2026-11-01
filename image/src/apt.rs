use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
    io::Write,
    path::Path,
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    manifest::{Manifest, is_debian_package_version, is_sha256},
    recipe::{self, Recipe, hash_field, sha256},
};

pub const DOCKERFILE: &str = include_str!("../Dockerfile");
pub const WORKER_PATH: &str = "/usr/local/libexec/nodekit-apt";

// Hash the executable policy, not its packaging location. Docker materializes
// this same quoted heredoc; Rust does not generate or maintain another script.
// Keeping identical bytes preserves existing archive locks after relocation.
fn worker() -> &'static str {
    let (_, body) = DOCKERFILE
        .split_once("COPY <<'APT_WORKER' /usr/local/libexec/nodekit-apt\n")
        .expect("Dockerfile must define the APT worker");
    let end = body
        .find("\nAPT_WORKER\n")
        .expect("unterminated APT worker");
    &body[..=end]
}

pub const ARCH: &str = "amd64";
const SUITE: &str = "trixie";
const BEGIN: &str = "# BEGIN GENERATED APT LOCK\n";
const END: &str = "# END GENERATED APT LOCK\n";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Lock {
    pub inputs_sha256: String,
    #[serde(rename = "lock")]
    pub packages: Vec<Package>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Installed {
    pub name: String,
    pub architecture: String,
    pub version: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Package {
    pub name: String,
    pub architecture: String,
    pub version: String,
    pub sha256: String,
}

impl Package {
    fn installed(&self) -> Installed {
        Installed {
            name: self.name.clone(),
            architecture: self.architecture.clone(),
            version: self.version.clone(),
        }
    }
}

impl Lock {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            is_sha256(&self.inputs_sha256),
            "invalid APT lock input hash"
        );
        let rows = self
            .packages
            .iter()
            .map(Package::installed)
            .collect::<Vec<_>>();
        if !rows.is_empty() {
            checked_inventory(&rows)?;
        }
        let mut hashes = BTreeSet::new();
        for package in &self.packages {
            ensure!(
                is_sha256(&package.sha256),
                "invalid .deb SHA-256: {}",
                package.name
            );
            ensure!(hashes.insert(&package.sha256), "duplicate APT archive hash");
        }
        Ok(())
    }

    pub fn verify_roots(&self, recipe: &Recipe) -> Result<()> {
        self.validate()?;
        let final_set = self
            .packages
            .iter()
            .map(|p| (&p.name, &p.version))
            .collect::<BTreeMap<_, _>>();
        for (name, pattern) in requests(recipe)? {
            ensure!(
                final_set
                    .get(&name)
                    .is_some_and(|version| matches_request(version, &pattern)),
                "APT lock does not satisfy {name}={pattern}; run image lock"
            );
        }
        Ok(())
    }

    pub fn digest(&self) -> Result<String> {
        Ok(sha256(toml::to_string(self)?.as_bytes()))
    }

    pub fn files(&self) -> Result<BTreeMap<&'static str, String>> {
        self.validate()?;
        let mut requests = String::new();
        let mut archives = String::new();
        for package in &self.packages {
            writeln!(requests, "{}={}", package.name, package.version)?;
            writeln!(
                archives,
                "{}\t{}\t{}\t{}",
                package.name, package.architecture, package.version, package.sha256
            )?;
        }
        Ok(BTreeMap::from([
            ("apt.sources", sources()),
            ("requests.txt", requests),
            ("archives.tsv", archives),
            ("apt-lock.sha256", format!("{}\n", self.digest()?)),
        ]))
    }

    /// The image digest binds the base. Its inventory is captured from that
    /// image at acquisition, never duplicated as hundreds of manifest pins.
    pub fn expected_inventory(&self, base: &str) -> Result<String> {
        self.validate()?;
        let mut rows = inventory(base)?
            .into_iter()
            .map(|row| (row.name.clone(), row))
            .collect::<BTreeMap<_, _>>();
        for package in &self.packages {
            let row = package.installed();
            ensure!(
                rows.get(&row.name) != Some(&row),
                "APT delta redundantly includes image package: {}",
                row.name
            );
            rows.insert(row.name.clone(), row);
        }
        Ok(inventory_text(&rows.into_values().collect::<Vec<_>>()))
    }

    pub fn verify_installed(&self, base: &str, text: &str) -> Result<()> {
        inventory(text)?;
        ensure!(
            text == self.expected_inventory(base)?,
            "installed package inventory differs from image plus APT delta"
        );
        Ok(())
    }
}

fn checked_inventory(rows: &[Installed]) -> Result<BTreeMap<String, &Installed>> {
    ensure!(
        !rows.is_empty() && rows.len() <= 4096,
        "invalid APT inventory size"
    );
    let mut result = BTreeMap::new();
    let mut previous = "";
    for row in rows {
        ensure!(
            row.name.len() >= 2
                && row.name.len() <= 128
                && row.name.as_bytes()[0].is_ascii_lowercase()
                && row
                    .name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+.-".contains(&b)),
            "invalid APT package name"
        );
        ensure!(
            !row.version.is_empty()
                && row.version.len() <= 256
                && row.version.as_bytes()[0].is_ascii_digit()
                && row
                    .version
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".+:~-".contains(&b)),
            "invalid APT package version"
        );
        ensure!(
            row.architecture == ARCH || row.architecture == "all",
            "invalid APT package architecture"
        );
        ensure!(
            previous < row.name.as_str(),
            "APT inventory must be sorted with unique package names"
        );
        previous = &row.name;
        result.insert(row.name.clone(), row);
    }
    Ok(result)
}

pub fn inventory(text: &str) -> Result<Vec<Installed>> {
    ensure!(text.ends_with('\n'), "unterminated APT inventory");
    let rows = text
        .lines()
        .map(|line| {
            let fields = line.split('\t').collect::<Vec<_>>();
            ensure!(fields.len() == 3, "malformed APT inventory");
            Ok(Installed {
                name: fields[0].into(),
                architecture: fields[1].into(),
                version: fields[2].into(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    checked_inventory(&rows)?;
    Ok(rows)
}

fn inventory_text(rows: &[Installed]) -> String {
    let mut text = String::new();
    for row in rows {
        writeln!(text, "{}\t{}\t{}", row.name, row.architecture, row.version)
            .expect("writing to a String cannot fail");
    }
    text
}

/// Manifest dependencies are Debian package names and exact Debian versions.
/// APT resolves only transitive dependencies during explicit `image lock`.
pub fn requests(recipe: &Recipe) -> Result<BTreeMap<String, String>> {
    let mut requests = BTreeMap::new();
    for (package, version) in &recipe.dependencies {
        ensure!(
            is_debian_package_version(version),
            "invalid Debian package pin: {package}={version}"
        );
        requests.insert(package.clone(), version.clone());
    }
    Ok(requests)
}

fn matches_request(version: &str, pinned: &str) -> bool {
    version == pinned
}

pub fn request_list(recipe: &Recipe) -> Result<String> {
    let mut list = String::new();
    for (name, pattern) in requests(recipe)? {
        writeln!(list, "{name}={pattern}")?;
    }
    Ok(list)
}

pub fn sources() -> String {
    format!(
        "Types: deb\nURIs: http://deb.debian.org/debian\nSuites: {SUITE} {SUITE}-updates\nComponents: main\nArchitectures: {ARCH}\nSigned-By: /usr/share/keyrings/debian-archive-keyring.gpg\n\nTypes: deb\nURIs: http://security.debian.org/debian-security\nSuites: {SUITE}-security\nComponents: main\nArchitectures: {ARCH}\nSigned-By: /usr/share/keyrings/debian-archive-keyring.gpg\n"
    )
}

pub fn input_hash(recipe: &Recipe) -> Result<String> {
    let mut hash = Sha256::new();
    for field in [
        "nodekit:apt-delta-inputs:v2",
        &recipe.base_image,
        recipe::PLATFORM,
        ARCH,
        &sources(),
        &recipe.dependency_list(),
        &request_list(recipe)?,
        worker(),
    ] {
        hash_field(&mut hash, field.as_bytes());
    }
    Ok(format!("{:x}", hash.finalize()))
}

pub fn locked<'a>(manifest: &'a Manifest, recipe: &Recipe) -> Result<&'a Lock> {
    let lock = manifest
        .build
        .apt
        .as_ref()
        .context("APT lock is missing; run image lock")?;
    ensure!(
        lock.inputs_sha256 == input_hash(recipe)?,
        "APT lock is stale; run image lock"
    );
    lock.verify_roots(recipe)?;
    Ok(lock)
}

/// Called before package installation; hashes the actual archives copied out of
/// the resolver container. The signed APT metadata remains the source of trust.
pub fn candidate(recipe: &Recipe, directory: &Path) -> Result<Lock> {
    let base = fs::read_to_string(directory.join("base.tsv"))?;
    let mut packages = BTreeMap::<String, Package>::new();
    let text = fs::read_to_string(directory.join("archives.tsv"))?;
    ensure!(
        text.is_empty() || text.ends_with('\n'),
        "unterminated APT archive records"
    );
    let mut hashes = std::collections::BTreeSet::new();
    let mut names = std::collections::BTreeSet::new();
    for line in text.lines() {
        let fields = line.split('\t').collect::<Vec<_>>();
        ensure!(
            fields.len() == 4 && is_sha256(fields[3]),
            "malformed APT archive record"
        );
        ensure!(
            hashes.insert(fields[3].to_owned()) && names.insert(fields[0]),
            "duplicate APT archive"
        );
        packages.insert(
            fields[0].into(),
            Package {
                name: fields[0].into(),
                architecture: fields[1].into(),
                version: fields[2].into(),
                sha256: fields[3].into(),
            },
        );
    }
    verify_archives(&directory.join("archives"), &hashes)?;
    let lock = Lock {
        inputs_sha256: input_hash(recipe)?,
        packages: packages.into_values().collect(),
    };
    lock.verify_roots(recipe)?;
    lock.expected_inventory(&base)?;
    Ok(lock)
}

fn verify_archives(directory: &Path, hashes: &BTreeSet<String>) -> Result<()> {
    ensure!(
        fs::symlink_metadata(directory)?.is_dir(),
        "archive root must be a regular directory"
    );
    let mut found = BTreeSet::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_str().context("non-UTF8 archive path")?;
        // APT's own lock and partial directory are not installable archives.
        if name == "lock" {
            ensure!(entry.file_type()?.is_file(), "invalid APT cache lock");
            continue;
        }
        if name == "partial" {
            ensure!(
                entry.file_type()?.is_dir() && fs::read_dir(entry.path())?.next().is_none(),
                "unfinished APT download"
            );
            continue;
        }
        ensure!(
            entry.file_type()?.is_file()
                && entry
                    .path()
                    .extension()
                    .is_some_and(|extension| extension == "deb"),
            "unexpected APT archive output"
        );
        let hash = sha256(&fs::read(entry.path())?);
        ensure!(
            hashes.contains(&hash) && found.insert(hash),
            "extra, duplicate or corrupt APT archive"
        );
    }
    ensure!(&found == hashes, "missing APT archives");
    Ok(())
}

fn render(lock: &Lock) -> Result<String> {
    lock.validate()?;
    // Validation excludes quotes, escapes and control characters from values.
    let mut text = format!(
        "[build.apt]\ninputs_sha256 = \"{}\"\n\n# Resolved APT portion of this pinned input set; generated by image lock.\nlock = [\n",
        lock.inputs_sha256
    );
    for package in &lock.packages {
        writeln!(
            text,
            "  {{ name = \"{}\", architecture = \"{}\", version = \"{}\", sha256 = \"{}\" }},",
            package.name, package.architecture, package.version, package.sha256
        )?;
    }
    text.push_str("]\n");
    Ok(text)
}

pub fn replace(source: &str, lock: &Lock) -> Result<String> {
    let parsed = Manifest::parse(source.as_bytes())?;
    let section = format!("{BEGIN}{}{END}", render(lock)?);
    let updated = if let Some(start) = source.find(BEGIN) {
        ensure!(
            source.matches(BEGIN).count() == 1 && source.matches(END).count() == 1,
            "ambiguous APT lock markers"
        );
        let end = source.find(END).context("missing APT lock end marker")? + END.len();
        ensure!(start < end, "reversed APT lock markers");
        format!("{}{}{}", &source[..start], section, &source[end..])
    } else {
        ensure!(!source.contains(END), "orphan APT lock marker");
        ensure!(
            parsed.build.apt.is_none(),
            "existing APT lock lacks generated markers"
        );
        format!("{}\n{section}", source.trim_end())
    };
    // No hand-edited data inside a marker may disappear as a side effect.
    let without_lock = |text: &str| -> Result<toml::Value> {
        let mut value: toml::Value = toml::from_str(text)?;
        value["build"]
            .as_table_mut()
            .context("missing build table")?
            .remove("apt");
        Ok(value)
    };
    ensure!(
        without_lock(source)? == without_lock(&updated)?,
        "APT lock publication would change other manifest data"
    );
    Manifest::parse(updated.as_bytes())?;
    Ok(updated)
}

pub fn update_guard(root: &Path) -> Result<fs::File> {
    let state = root.join("target/image");
    fs::create_dir_all(&state)?;
    let guard = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(state.join("apt-lock.lock"))?;
    guard.lock()?;
    Ok(guard)
}

pub fn format_manifest(root: &Path, original: &[u8]) -> Result<()> {
    let _guard = update_guard(root)?;
    let manifest = Manifest::parse(original)?;
    let lock = manifest
        .build
        .apt
        .as_ref()
        .context("no existing APT lock to format")?;
    publish(&root.join("manifest.toml"), original, lock)?;
    println!("APT lock formatted; no dependency resolution or Docker invocation.");
    Ok(())
}

pub fn publish(path: &Path, original: &[u8], lock: &Lock) -> Result<()> {
    ensure!(
        fs::symlink_metadata(path)?.is_file(),
        "manifest must be a regular file"
    );
    let updated = replace(std::str::from_utf8(original)?, lock)?;
    let parent = path.parent().context("manifest has no parent")?;
    let mut pending = tempfile::NamedTempFile::new_in(parent)?;
    pending
        .as_file()
        .set_permissions(fs::metadata(path)?.permissions())?;
    pending.write_all(updated.as_bytes())?;
    pending.as_file().sync_all()?;
    ensure!(
        fs::read(path)? == original,
        "manifest changed during APT lock generation; refusing to publish"
    );
    pending.persist(path)?;
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
pub fn fixture_lock(recipe: &Recipe) -> Lock {
    let packages = requests(recipe)
        .unwrap()
        .into_iter()
        .map(|(name, version)| Package {
            sha256: sha256(format!("{name}={version}").as_bytes()),
            name,
            architecture: "amd64".into(),
            version,
        })
        .collect::<Vec<_>>();
    Lock {
        inputs_sha256: input_hash(recipe).unwrap(),
        packages,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const INPUT: &str = include_str!("../../manifest.toml");

    fn fixture() -> (Manifest, Recipe, Lock) {
        let manifest = Manifest::parse(INPUT.as_bytes()).unwrap();
        let recipe = crate::prepare(&manifest).unwrap();
        let lock = fixture_lock(&recipe);
        (manifest, recipe, lock)
    }

    #[test]
    fn missing_and_stale_locks_fail_without_implicit_resolution() {
        let (mut manifest, recipe, lock) = fixture();
        manifest.build.apt = None;
        assert!(locked(&manifest, &recipe).is_err());
        manifest.build.apt = Some(lock);
        assert!(locked(&manifest, &recipe).is_ok());
        manifest
            .components
            .kernel
            .dependencies
            .insert("bc".into(), "1.07.2".into());
        assert!(locked(&manifest, &crate::prepare(&manifest).unwrap()).is_err());
        manifest.build.apt.as_mut().unwrap().inputs_sha256 =
            input_hash(&crate::prepare(&manifest).unwrap()).unwrap();
        assert!(locked(&manifest, &crate::prepare(&manifest).unwrap()).is_err());
    }

    #[test]
    fn input_identity_includes_base_and_package_pins_not_lock_or_rust() {
        let (mut manifest, recipe, lock) = fixture();
        manifest.build.apt = Some(lock);
        manifest.build.rust.version = "1.98.0".into();
        assert_eq!(
            input_hash(&recipe).unwrap(),
            input_hash(&crate::prepare(&manifest).unwrap()).unwrap()
        );
        manifest
            .components
            .kernel
            .dependencies
            .insert("bc".into(), "1.07.2".into());
        assert_ne!(
            input_hash(&recipe).unwrap(),
            input_hash(&crate::prepare(&manifest).unwrap()).unwrap()
        );
        let mut other = crate::prepare(&Manifest::parse(INPUT.as_bytes()).unwrap()).unwrap();
        other.base_image = format!("buildpack-deps@sha256:{}", "a".repeat(64));
        assert_ne!(input_hash(&recipe).unwrap(), input_hash(&other).unwrap());
    }

    #[test]
    fn manifest_pins_debian_packages_directly() {
        let (manifest, recipe, _) = fixture();
        let mapped = requests(&recipe).unwrap();
        assert_eq!(recipe.dependencies.len(), 9);
        assert_eq!(mapped.len(), 9);
        assert_eq!(mapped["bison"], "2:3.8.2+dfsg-1+b2");
        assert_eq!(mapped["libelf-dev"], "0.192-4");
        assert_eq!(mapped["dosfstools"], "4.2-1.2");
        assert_eq!(mapped["fdisk"], "2.41.5-0+deb13u1");
        assert_eq!(mapped["mtools"], "4.0.48-1");
        assert_eq!(mapped["systemd-boot-efi"], "257.13-1~deb13u1");
        assert_eq!(mapped["systemd-ukify"], "257.13-1~deb13u1");
        for name in ["musl", "musl-dev", "musl-tools", "libc6-dev"] {
            assert!(!mapped.contains_key(name));
        }
        let committed = locked(&manifest, &recipe).unwrap();
        // Ordinary acquisition and explicit resolution request identical exact
        // Debian package versions; the generated lock adds archive hashes.
        assert!(!request_list(&recipe).unwrap().contains('*'));
        assert!(!committed.files().unwrap()["requests.txt"].contains('*'));
        assert_eq!(committed.files().unwrap().len(), 4);
        assert!(!committed.files().unwrap().contains_key("apt.sh"));
        assert!(worker().starts_with("#!/bin/sh\n"));
        assert!(worker().ends_with("esac\n"));
        assert_eq!(DOCKERFILE.matches("COPY <<'APT_WORKER'").count(), 1);
    }

    #[test]
    fn exact_roots_reject_version_drift_and_missing_packages() {
        let (_, mut recipe, lock) = fixture();
        for (name, version) in [
            ("flex", "2.6.4-8.2+b5"),
            ("flex", "2.6.4-rc1-1"),
            ("bison", "3.8.2+dfsg-1"),
            ("fdisk", "2.41.5-1"),
        ] {
            let mut bad = lock.clone();
            bad.packages
                .iter_mut()
                .find(|p| p.name == name)
                .unwrap()
                .version = version.into();
            assert!(bad.verify_roots(&recipe).is_err(), "{name}={version}");
        }
        let mut missing = lock;
        missing.packages.retain(|p| p.name != "libelf-dev");
        assert!(missing.verify_roots(&recipe).is_err());
        recipe.dependencies.insert("flex".into(), "2.6.4-*".into());
        assert!(requests(&recipe).is_err());
        recipe
            .dependencies
            .insert("flex".into(), "2.6.4-8.2+b4".into());
        recipe
            .dependencies
            .insert("unmapped".into(), "1.0-1".into());
        assert_eq!(requests(&recipe).unwrap()["unmapped"], "1.0-1");
        assert!(input_hash(&recipe).is_ok());
    }

    #[test]
    fn inventory_and_archive_hashes_are_strict() {
        let (_, _, lock) = fixture();
        lock.validate().unwrap();
        for text in [
            "",
            "foo\tarm64\t1\n",
            "foo\tall\t1",
            "foo\tall\t1\nfoo\tall\t1\n",
            "zoo\tall\t1\naaa\tall\t1\n",
            "foo\tall\t1 --option\n",
        ] {
            assert!(inventory(text).is_err(), "{text}");
        }
        let mut bad = lock.clone();
        bad.packages[0].sha256 = "invalid".into();
        assert!(bad.validate().is_err());
        let mut bad = lock.clone();
        bad.packages[1].sha256 = bad.packages[0].sha256.clone();
        assert!(bad.validate().is_err());
        let mut bad = lock;
        bad.packages.reverse();
        assert!(bad.validate().is_err());
    }

    #[test]
    fn verifies_the_complete_installed_set_not_only_roots() {
        let (_, _, lock) = fixture();
        let base = "base-package\tamd64\t1\n";
        let text = lock.expected_inventory(base).unwrap();
        lock.verify_installed(base, &text).unwrap();
        assert!(
            lock.verify_installed(base, &text.replace("base-package\tamd64\t1\n", ""))
                .is_err()
        );
        assert!(
            lock.verify_installed(
                base,
                &text.replace("base-package\tamd64\t1\n", "base-package\tamd64\t2\n")
            )
            .is_err()
        );
        assert!(
            lock.verify_installed(base, &format!("{text}zz-extra\tall\t1\n"))
                .is_err()
        );
    }

    #[test]
    fn delta_replaces_only_locked_rows_and_rejects_redundant_pins() {
        let (_, _, lock) = fixture();
        let first = &lock.packages[0];
        let base = format!(
            "{}\t{}\t0\nzz-image-tool\tall\t9\n",
            first.name, first.architecture
        );
        let expected = lock.expected_inventory(&base).unwrap();
        assert!(expected.contains(&format!(
            "{}\t{}\t{}\n",
            first.name, first.architecture, first.version
        )));
        assert!(expected.contains("zz-image-tool\tall\t9\n"));
        lock.verify_installed(&base, &expected).unwrap();
        assert!(
            lock.verify_installed(
                &base,
                &expected.replace("zz-image-tool\tall\t9\n", "zz-image-tool\tall\t10\n")
            )
            .is_err()
        );
        let unchanged = inventory_text(&[first.installed()]);
        assert!(lock.expected_inventory(&unchanged).is_err());
    }

    #[test]
    fn empty_delta_preserves_the_image_and_legacy_whole_inventory_fields_are_rejected() {
        let (_, recipe, mut lock) = fixture();
        lock.packages.clear();
        lock.validate().unwrap();
        assert!(lock.verify_roots(&recipe).is_err());
        let base = "image-package\tamd64\t1\n";
        lock.verify_installed(base, base).unwrap();
        assert_eq!(lock.files().unwrap()["archives.tsv"], "");
        let text = replace(INPUT, &lock).unwrap();
        let legacy = text.replace("[build.apt]\n", "[build.apt]\nbase_packages = []\n");
        assert!(Manifest::parse(legacy.as_bytes()).is_err());
        let (_, _, lock) = fixture();
        let text = replace(INPUT, &lock).unwrap();
        let legacy = text.replacen("{ name = ", "{ origin = \"apt\", name = ", 1);
        assert!(Manifest::parse(legacy.as_bytes()).is_err());
    }

    fn downloads(recipe: &Recipe, directory: &Path) {
        fs::create_dir(directory.join("archives")).unwrap();
        fs::write(directory.join("base.tsv"), "base-package\tamd64\t1\n").unwrap();
        let mut records = String::new();
        for package in fixture_lock(recipe).packages {
            let (name, version) = (package.name, package.version);
            let bytes = format!("synthetic archive {name} {version}");
            let hash = sha256(bytes.as_bytes());
            fs::write(
                directory.join("archives").join(format!("{hash}.deb")),
                bytes,
            )
            .unwrap();
            writeln!(records, "{name}\tamd64\t{version}\t{hash}").unwrap();
        }
        fs::write(directory.join("archives.tsv"), records).unwrap();
    }

    #[test]
    fn downloaded_bytes_missing_extra_and_symlink_archives_are_checked_before_install() {
        let (_, recipe, _) = fixture();
        let dir = tempfile::tempdir().unwrap();
        downloads(&recipe, dir.path());
        let lock = candidate(&recipe, dir.path()).unwrap();
        let hash = &lock.packages[0].sha256;
        let path = dir.path().join("archives").join(format!("{hash}.deb"));
        let bytes = fs::read(&path).unwrap();
        fs::write(&path, b"corrupt").unwrap();
        assert!(candidate(&recipe, dir.path()).is_err());
        fs::remove_file(&path).unwrap();
        assert!(candidate(&recipe, dir.path()).is_err());
        let outside = dir.path().join("outside");
        fs::write(&outside, &bytes).unwrap();
        std::os::unix::fs::symlink(&outside, &path).unwrap();
        assert!(candidate(&recipe, dir.path()).is_err());
        fs::remove_file(&path).unwrap();
        fs::write(&path, bytes).unwrap();
        fs::write(dir.path().join("archives/extra.deb"), b"extra").unwrap();
        assert!(candidate(&recipe, dir.path()).is_err());
    }

    #[test]
    fn compact_format_preserves_every_pin_digest_and_generated_build_input() {
        let (_, _, lock) = fixture();
        let original = lock.digest().unwrap();
        let replaced = replace(INPUT, &lock).unwrap();
        assert!(!replaced.contains("[build.apt.lock]"));
        assert!(replaced.contains("\nlock = [\n"));
        for label in ["packages", "locked_packages"] {
            let legacy = replaced.replace("\nlock = [\n", &format!("\n{label} = [\n"));
            assert!(Manifest::parse(legacy.as_bytes()).is_err());
        }
        let decoded = Manifest::parse(replaced.as_bytes())
            .unwrap()
            .build
            .apt
            .unwrap();
        assert_eq!(decoded.digest().unwrap(), original);
        assert_eq!(decoded.files().unwrap(), lock.files().unwrap());
        assert_eq!(
            render(&lock).unwrap().lines().count(),
            lock.packages.len() + 6
        );
        assert_eq!(replace(&replaced, &lock).unwrap(), replaced);
        let directory = tempfile::tempdir().unwrap();
        fs::write(directory.path().join("manifest.toml"), &replaced).unwrap();
        format_manifest(directory.path(), replaced.as_bytes()).unwrap();
        assert_eq!(
            fs::read_to_string(directory.path().join("manifest.toml")).unwrap(),
            replaced
        );
    }

    #[test]
    fn first_lock_is_added_to_the_same_manifest_and_unknown_fields_are_never_discarded() {
        let (_, _, lock) = fixture();
        let without = INPUT.split(BEGIN).next().unwrap();
        assert!(
            Manifest::parse(without.as_bytes())
                .unwrap()
                .build
                .apt
                .is_none()
        );
        let updated = replace(without, &lock).unwrap();
        assert_eq!(
            Manifest::parse(updated.as_bytes())
                .unwrap()
                .build
                .apt
                .unwrap()
                .digest()
                .unwrap(),
            lock.digest().unwrap()
        );
        let unmarked = updated.replace(BEGIN, "").replace(END, "");
        assert!(replace(&unmarked, &lock).is_err());
        let unknown = updated.replace("[build.apt]\n", "[build.apt]\nunknown = true\n");
        assert!(replace(&unknown, &lock).is_err());
    }

    #[test]
    fn publication_preserves_other_fields_comments_and_rejects_late_changes() {
        let (_, _, lock) = fixture();
        let original = format!("# keep my comment\n{INPUT}");
        let replaced = replace(&original, &lock).unwrap();
        assert!(replaced.starts_with("# keep my comment\n"));
        assert_eq!(replaced.matches(BEGIN).count(), 1);
        assert_eq!(replace(&replaced, &lock).unwrap(), replaced);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("manifest.toml");
        fs::write(&path, &original).unwrap();
        publish(&path, original.as_bytes(), &lock).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), replaced);
        assert!(publish(&path, original.as_bytes(), &lock).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), replaced);
        let hostile = replaced.replace(END, &format!("[changed]\nvalue = 1\n{END}"));
        assert!(replace(&hostile, &lock).is_err());
    }
}
