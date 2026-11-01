use std::{collections::BTreeMap, env, process::Command};

use anyhow::{Context, Result, ensure};

use crate::{
    apt,
    manifest::{Manifest, is_sha256},
    recipe::{self, Recipe, sha256},
};

pub fn verify(manifest: &Manifest, recipe: &Recipe, source: &[u8]) -> Result<()> {
    ensure!(
        cfg!(all(target_os = "linux", target_arch = "x86_64")),
        "internal build mode requires Linux x86_64"
    );
    let expected_manifest = env::var("NODEKIT_MANIFEST_SHA256")
        .context("internal mode must be started by the image launcher")?;
    ensure!(
        sha256(source) == expected_manifest,
        "manifest changed while preparing Docker"
    );
    let expected_recipe = env::var("NODEKIT_RECIPE_SHA256")?;
    ensure!(
        recipe.sources.hash() == expected_recipe,
        "recipe changed while preparing Docker"
    );
    // main compares this to the captured runtime snapshot before verification.
    let workspace_hash = env::var("NODEKIT_WORKSPACE_SHA256")?;
    ensure!(
        is_sha256(&workspace_hash),
        "invalid workspace source fingerprint"
    );
    let environment_hash = env::var("NODEKIT_ENVIRONMENT_SHA256")?;
    let image_id = env::var("NODEKIT_BUILD_IMAGE")?;
    ensure!(
        is_sha256(&environment_hash),
        "invalid environment fingerprint"
    );
    ensure!(
        image_id.strip_prefix("sha256:").is_some_and(is_sha256),
        "invalid build image ID"
    );

    let build = &manifest.build;
    let architecture = output(Command::new("dpkg").arg("--print-architecture"))?;
    ensure!(
        architecture.trim() == apt::ARCH,
        "unexpected package architecture"
    );
    let packages = output(Command::new("dpkg-query").args([
        "-W",
        "-f=${Package}\t${Architecture}\t${Version}\t${db:Status-Status}\n",
    ]))?;
    let lock_hash = verify_packages(manifest, recipe, &packages)?;

    let rust = output(Command::new("rustc").args(["--version", "--verbose"]))?;
    ensure!(
        rust.lines()
            .any(|line| line == format!("release: {}", build.rust.version)),
        "Rust version does not match manifest"
    );
    ensure!(
        rust.lines()
            .any(|line| line == format!("host: {}", recipe::RUST_HOST)),
        "Rust host does not match manifest"
    );
    let cargo = output(Command::new("cargo").arg("--version"))?;
    let compiler_path = format!("/usr/bin/{}", recipe.compiler);
    let compiler = output(Command::new(&compiler_path).arg("--version"))?;
    ensure!(
        output(Command::new(&compiler_path).arg("-dumpmachine"))?.trim()
            == recipe::RUST_HOST.replace("-unknown", ""),
        "image compiler has an unexpected target"
    );
    ensure!(
        output(Command::new(&compiler_path).arg("-dumpversion"))?.trim() == "14",
        "image must provide the selected GCC 14 compiler"
    );
    let mut component_reports = String::new();
    for (name, report) in recipe.check_components()? {
        use std::fmt::Write;
        writeln!(&mut component_reports, "[{name}]\n{report}")?;
    }

    let mut rows = packages.lines().collect::<Vec<_>>();
    rows.sort_unstable();
    let report = format!(
        "status: build environment verified\n\
         manifest-sha256: {expected_manifest}\n\
         recipe-source-sha256: {expected_recipe}\n\
         workspace-source-sha256: {workspace_hash}\n\
         environment-inputs-sha256: {environment_hash}\n\
         docker-image: {image_id}\n\
         apt-lock-sha256: {lock_hash}\n\
         platform: {}\n\n\
         [rust]\n{rust}\n\
         [cargo]\n{cargo}\n\
         [compiler]\n{compiler}\n\
         {component_reports}\
         [packages: name architecture version status]\n{}\n",
        recipe::PLATFORM,
        rows.join("\n")
    );

    // Publish only after verification. This is a build record, not an attestation
    // or proof of bit-for-bit reproducibility. No guest artifacts are fabricated.
    let mut pending = tempfile::NamedTempFile::new_in("/output")?;
    std::io::Write::write_all(&mut pending, report.as_bytes())?;
    pending.persist("/output/build-environment.txt")?;
    println!("Build environment verified; preparing component builds.");

    Ok(())
}

fn verify_packages(manifest: &Manifest, recipe: &Recipe, packages: &str) -> Result<String> {
    package_versions(packages)?;
    let lock = apt::locked(manifest, recipe)?;
    let mut full = packages
        .lines()
        .map(|line| {
            line.strip_suffix("\tinstalled")
                .context("non-installed package in build environment")
        })
        .collect::<Result<Vec<_>>>()?;
    full.sort_unstable();
    let inventory = format!("{}\n", full.join("\n"));
    let base = std::fs::read_to_string("/usr/local/share/nodekit/base-packages.tsv")?;
    lock.verify_installed(&base, &inventory)?;
    ensure!(
        std::fs::read_to_string("/usr/local/share/nodekit/build-packages.tsv")? == inventory,
        "package inventory changed after installation"
    );
    let lock_hash = lock.digest()?;
    ensure!(
        std::fs::read_to_string("/usr/local/share/nodekit/apt-lock.sha256")?
            == format!("{lock_hash}\n"),
        "build image contains a different APT lock"
    );
    // locked() checks the logical requirements against Debian roots; the full
    // image-plus-lock inventory check above checks their exact installed versions.
    Ok(lock_hash)
}

fn output(command: &mut Command) -> Result<String> {
    let result = command
        .output()
        .with_context(|| format!("execute {command:?}"))?;
    ensure!(
        result.status.success(),
        "{command:?} failed: {}\n{}",
        result.status,
        String::from_utf8_lossy(&result.stderr)
    );

    String::from_utf8(result.stdout).context("tool output is not UTF-8")
}

fn package_versions(text: &str) -> Result<BTreeMap<String, String>> {
    let mut packages = BTreeMap::new();
    for line in text.lines() {
        let fields = line.split('\t').collect::<Vec<_>>();
        ensure!(fields.len() == 4, "malformed dpkg-query output");
        if fields[3] != "installed" {
            continue;
        }
        ensure!(
            fields[1] == apt::ARCH || fields[1] == "all",
            "unexpected package architecture"
        );
        ensure!(
            packages
                .insert(fields[0].to_owned(), fields[2].to_owned())
                .is_none(),
            "duplicate package name in build environment"
        );
    }

    Ok(packages)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_inventory_excludes_removed_packages_and_keeps_epochs() {
        let packages = package_versions(
            "bison\tamd64\t2:3.8.2+dfsg-1+b2\tinstalled\n\
             ca-certificates\tall\t20250419\tinstalled\n\
             removed\tamd64\t1\tconfig-files\n",
        )
        .unwrap();
        assert_eq!(packages.len(), 2);
        assert_eq!(packages["bison"], "2:3.8.2+dfsg-1+b2");
    }

    #[test]
    fn rejects_malformed_ambiguous_and_wrong_architecture_inventory() {
        for text in [
            "gcc\t14\n",
            "gcc\tarm64\t14\tinstalled\n",
            "gcc\tamd64\t14\tinstalled\ngcc\tamd64\t15\tinstalled\n",
        ] {
            assert!(package_versions(text).is_err());
        }
    }
}
