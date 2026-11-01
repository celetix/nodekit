use std::{collections::BTreeMap, fs, path::Path, process::Command};

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};

use crate::{
    apt,
    manifest::{Manifest, is_sha256},
    recipe::{self, Recipe, hash_field, sha256},
};

struct Inputs {
    files: BTreeMap<&'static str, String>,
    args: BTreeMap<&'static str, String>,
    fingerprint: String,
}

impl Inputs {
    fn new(manifest: &Manifest, recipe: &Recipe, dockerfile: &str) -> Result<Self> {
        let build = &manifest.build;
        let mut files = apt::locked(manifest, recipe)?.files()?;
        files.insert("Dockerfile", dockerfile.to_owned());
        let args = BTreeMap::from([
            ("BUILD_BASE", recipe.base_image.clone()),
            ("RUST_VERSION", build.rust.version.clone()),
            ("RUST_HOST", recipe::RUST_HOST.to_owned()),
            ("RUST_SHA256", build.rust.sha256.clone()),
        ]);

        let mut hash = Sha256::new();
        hash_field(&mut hash, b"nodekit:build-environment:v2");
        hash_field(&mut hash, recipe::PLATFORM.as_bytes());
        hash_field(&mut hash, recipe.compiler.as_bytes());
        for (name, value) in args.iter().chain(&files) {
            hash_field(&mut hash, name.as_bytes());
            hash_field(&mut hash, value.as_bytes());
        }
        let fingerprint = format!("{:x}", hash.finalize());

        Ok(Self {
            files,
            args,
            fingerprint,
        })
    }
}

pub fn build_and_run(
    root: &Path,
    manifest: &Manifest,
    recipe: &Recipe,
    source: &[u8],
    workspace_source_hash: &str,
    profile: &str,
) -> Result<()> {
    let root = root.canonicalize().context("resolve workspace path")?;
    let dockerfile =
        fs::read_to_string(root.join("image/Dockerfile")).context("read image/Dockerfile")?;
    let inputs = Inputs::new(manifest, recipe, &dockerfile)?;
    let state = root.join("target/image");
    let cargo_cache = state.join("cache/cargo");
    let target_cache = state.join("cache/target");
    let reports = state.join("environment");
    let artifacts = state.join("artifacts");
    for path in [&cargo_cache, &target_cache, &reports, &artifacts] {
        fs::create_dir_all(path).with_context(|| format!("create {}", path.display()))?;
    }

    // Resolve identity and mounts before spending time on a Docker build.
    let user = format!("{}:{}", host_id("-u")?, host_id("-g")?);
    let mounts = [
        bind(&root, "/work", true)?,
        bind(&cargo_cache, "/cargo", false)?,
        bind(&target_cache, "/target", false)?,
        bind(&reports, "/output", false)?,
        bind(&artifacts, "/artifacts", false)?,
    ];

    // A fresh context contains only generated environment inputs, never the
    // source tree, host target directory, credentials, or obsolete files.
    let context = tempfile::Builder::new()
        .prefix("docker-")
        .tempdir_in(&state)?;
    for (name, content) in &inputs.files {
        fs::write(context.path().join(name), content)?;
    }
    let iid_file = context.path().join("image.id");
    let tag = format!("nodekit-image:{}", inputs.fingerprint);
    let mut build = Command::new("docker");
    build.args(["build", "--platform", recipe::PLATFORM, "--tag", &tag]);
    build.arg("--iidfile").arg(&iid_file);
    for (name, value) in &inputs.args {
        build.arg("--build-arg").arg(format!("{name}={value}"));
    }
    build.arg(context.path());

    println!("Preparing build environment {tag}");
    run(&mut build, "Docker build")?;
    let image_id = fs::read_to_string(&iid_file).context("read built image ID")?;
    let image_id = image_id.trim();
    ensure!(
        image_id.strip_prefix("sha256:").is_some_and(is_sha256),
        "Docker returned an invalid image ID"
    );

    // Run the actual build result, not a mutable tag. No Docker socket or host
    // credentials are mounted. The workspace is read-only; caches are separate.
    let mut container = Command::new("docker");
    container.args([
        "run",
        "--rm",
        "--platform",
        recipe::PLATFORM,
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--user",
        &user,
        "--tmpfs",
        "/tmp:rw,nosuid,nodev,size=256m",
    ]);
    for mount in &mounts {
        container.arg("--mount").arg(mount);
    }
    for (name, value) in [
        ("NODEKIT_MANIFEST_SHA256", sha256(source)),
        ("NODEKIT_RECIPE_SHA256", recipe.sources.hash()),
        ("NODEKIT_WORKSPACE_SHA256", workspace_source_hash.to_owned()),
        ("NODEKIT_ENVIRONMENT_SHA256", inputs.fingerprint),
        ("NODEKIT_BUILD_IMAGE", image_id.to_owned()),
        // BEGIN TEMP GCP UEFI PROFILE
        ("NODEKIT_IMAGE_PROFILE", profile.to_owned()),
        // END TEMP GCP UEFI PROFILE
    ] {
        container.arg("--env").arg(format!("{name}={value}"));
    }
    container.arg(image_id);

    run(&mut container, "container component build")?;
    println!("Component artifacts: {}", artifacts.display());
    println!(
        "Environment report: {}",
        reports.join("build-environment.txt").display()
    );

    Ok(())
}

/// Explicit dependency resolution only; never entered by ordinary image builds.
/// Docker is invoked only here on the host, not by the APT worker or guest.
pub fn generate_lock(root: &Path, recipe: &Recipe, source: &[u8]) -> Result<()> {
    let root = root.canonicalize()?;
    let state = root.join("target/image");
    let _guard = apt::update_guard(&root)?;
    ensure!(
        fs::read(root.join("manifest.toml"))? == source,
        "manifest changed before APT lock generation"
    );
    let context = tempfile::Builder::new()
        .prefix("apt-resolve-")
        .tempdir_in(&state)?;
    let inputs = context.path().join("inputs");
    let result = context.path().join("result");
    fs::create_dir(&inputs)?;
    fs::create_dir(&result)?;
    for (name, content) in [
        ("apt.sources", apt::sources()),
        ("requests.txt", apt::request_list(recipe)?),
    ] {
        fs::write(inputs.join(name), content)?;
    }
    let worker_image = build_apt_worker(context.path(), recipe)?;
    let container = AptContainer::start(&inputs, &worker_image)?;
    container.worker("resolve")?;
    container.copy("/apt-state/.", &result)?;
    let lock = apt::candidate(recipe, &result)?;
    for (name, content) in lock.files()? {
        fs::write(inputs.join(name), content)?;
    }
    // Remove the only network attachment before running any package scripts.
    run(
        Command::new("docker").args(["network", "disconnect", "bridge", &container.0]),
        "disconnect APT resolver",
    )?;
    container.worker("install")?;
    let final_file = context.path().join("final.tsv");
    container.copy("/apt-state/final.tsv", &final_file)?;
    lock.verify_installed(
        &fs::read_to_string(result.join("base.tsv"))?,
        &fs::read_to_string(final_file)?,
    )?;
    apt::publish(&root.join("manifest.toml"), source, &lock)?;
    println!(
        "APT delta lock published: {} added/replaced packages; no guest components built.",
        lock.packages.len()
    );
    Ok(())
}

// Build only the Dockerfile's script stage: no APT resolution, installation or
// Rust download. Run its returned immutable ID, never a mutable resolver tag.
fn build_apt_worker(context: &Path, recipe: &Recipe) -> Result<String> {
    let directory = context.join("worker");
    fs::create_dir(&directory)?;
    fs::write(directory.join("Dockerfile"), apt::DOCKERFILE)?;
    let iid = directory.join("image.id");
    run(
        Command::new("docker")
            .args([
                "build",
                "--platform",
                recipe::PLATFORM,
                "--network=none",
                "--target",
                "apt-worker",
                "--build-arg",
            ])
            .arg(format!("BUILD_BASE={}", recipe.base_image))
            .arg("--iidfile")
            .arg(&iid)
            .arg(&directory),
        "build APT worker stage",
    )?;
    let image = fs::read_to_string(iid)?.trim().to_owned();
    ensure!(
        image.strip_prefix("sha256:").is_some_and(is_sha256),
        "Docker returned an invalid APT worker image ID"
    );
    Ok(image)
}

struct AptContainer(String);

impl AptContainer {
    fn start(inputs: &Path, base: &str) -> Result<Self> {
        let name = format!(
            "nodekit-apt-{}",
            &sha256(inputs.as_os_str().as_encoded_bytes())[..20]
        );
        // --rm plus a bounded lifetime also removes the resolver after a killed
        // launcher. Cleanup uses a returned ID, never a possibly colliding name.
        let output = Command::new("docker")
            .args([
                "run",
                "--detach",
                "--rm",
                "--init",
                "--name",
                &name,
                "--platform",
                recipe::PLATFORM,
                "--network",
                "bridge",
                "--cap-drop=NET_RAW",
                "--mount",
                &bind(inputs, "/build-inputs", true)?,
                "--entrypoint",
                "/bin/sleep",
                base,
                "900",
            ])
            .output()
            .context("start APT resolver")?;
        ensure!(
            output.status.success(),
            "start APT resolver failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let id = String::from_utf8(output.stdout)?;
        let id = id.trim();
        ensure!(is_sha256(id), "Docker returned an invalid container ID");
        Ok(Self(id.to_owned()))
    }

    fn worker(&self, operation: &str) -> Result<()> {
        run(
            Command::new("docker").args(["exec", &self.0, "/bin/sh", apt::WORKER_PATH, operation]),
            "APT worker",
        )
    }

    fn copy(&self, source: &str, destination: &Path) -> Result<()> {
        run(
            Command::new("docker")
                .args(["cp", &format!("{}:{source}", self.0)])
                .arg(destination),
            "read APT resolver output",
        )
    }
}

impl Drop for AptContainer {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "--force", &self.0])
            .output();
    }
}

fn bind(source: &Path, destination: &str, readonly: bool) -> Result<String> {
    let source = source.to_str().context("Docker bind paths must be UTF-8")?;
    ensure!(
        !source.contains([',', '\n', '\r']),
        "Docker bind paths must not contain commas or line breaks"
    );
    let mode = if readonly { ",readonly" } else { "" };

    Ok(format!("type=bind,src={source},dst={destination}{mode}"))
}

fn host_id(flag: &str) -> Result<u32> {
    let output = Command::new("id")
        .arg(flag)
        .output()
        .context("read host user identity")?;
    ensure!(output.status.success(), "id {flag} failed");

    String::from_utf8(output.stdout)?
        .trim()
        .parse()
        .context("invalid host user identity")
}

fn run(command: &mut Command, operation: &str) -> Result<()> {
    let status = command
        .status()
        .with_context(|| format!("start {operation}"))?;
    ensure!(status.success(), "{operation} failed: {status}");

    Ok(())
}

#[cfg(test)]
#[path = "../../tests/image/uki_environment.rs"]
mod uki_environment;

#[cfg(test)]
mod tests {
    use super::*;

    const INPUT: &[u8] = include_bytes!("../../manifest.toml");

    fn inputs(manifest: &mut Manifest, dockerfile: &str) -> Inputs {
        let recipe = crate::prepare(manifest).unwrap();
        manifest.build.apt = Some(apt::fixture_lock(&recipe));
        Inputs::new(manifest, &recipe, dockerfile).unwrap()
    }

    #[test]
    fn inputs_are_derived_without_copying_workspace_files() {
        let mut manifest = Manifest::parse(INPUT).unwrap();
        let inputs = inputs(&mut manifest, "FROM example\n");
        assert_eq!(inputs.files.len(), 5);
        assert!(!inputs.files.contains_key("apt.sh"));
        assert!(!inputs.files.contains_key("base.tsv"));
        assert!(!inputs.files.contains_key("final.tsv"));
        assert_eq!(
            inputs.args["BUILD_BASE"],
            format!("buildpack-deps@sha256:{}", manifest.build.image.sha256)
        );
        assert_eq!(inputs.args["RUST_SHA256"], manifest.build.rust.sha256);
        assert_eq!(inputs.args["RUST_HOST"], recipe::RUST_HOST);
        assert!(inputs.files["requests.txt"].contains("libelf-dev="));
        assert!(!inputs.files["requests.txt"].contains("musl"));
        assert!(!inputs.files["requests.txt"].contains("libc6-dev="));
        assert!(inputs.files.contains_key("archives.tsv"));
        assert!(!inputs.files.contains_key("apt-bootstrap-packages.txt"));
        assert!(!inputs.files.contains_key("manifest.toml"));
        assert!(!inputs.files.contains_key("Cargo.lock"));
    }

    #[test]
    fn environment_key_tracks_tools_and_recipe_not_manifest_formatting() {
        let mut manifest = Manifest::parse(INPUT).unwrap();
        let original = inputs(&mut manifest, "recipe").fingerprint;
        let commented = format!("# comment\n{}", std::str::from_utf8(INPUT).unwrap());
        let mut same = Manifest::parse(commented.as_bytes()).unwrap();
        assert_eq!(original, inputs(&mut same, "recipe").fingerprint);
        assert_ne!(
            original,
            inputs(&mut manifest, "changed recipe").fingerprint
        );
        manifest.build.rust.version = "1.98.0".into();
        assert_ne!(original, inputs(&mut manifest, "recipe").fingerprint);
        manifest.build.image.sha256 = "a".repeat(64);
        assert_ne!(original, inputs(&mut manifest, "recipe").fingerprint);
    }

    #[test]
    fn delta_lock_changes_environment_identity_and_rejects_stale_inputs() {
        let mut manifest = Manifest::parse(INPUT).unwrap();
        let original = inputs(&mut manifest, "recipe").fingerprint;
        let recipe = crate::prepare(&manifest).unwrap();
        let lock = manifest.build.apt.as_mut().unwrap();
        lock.packages[0].sha256 = "a".repeat(64);
        assert_ne!(
            original,
            Inputs::new(&manifest, &recipe, "recipe")
                .unwrap()
                .fingerprint
        );
        manifest.build.image.sha256 = "a".repeat(64);
        assert!(Inputs::new(&manifest, &crate::prepare(&manifest).unwrap(), "recipe").is_err());
    }

    #[test]
    fn component_dependency_pins_affect_environment_inputs() {
        let mut manifest = Manifest::parse(INPUT).unwrap();
        let original = inputs(&mut manifest, "recipe").fingerprint;
        manifest
            .components
            .kernel
            .dependencies
            .insert("bc".into(), "1.07.2".into());
        let kernel = inputs(&mut manifest, "recipe").fingerprint;
        assert_ne!(original, kernel);
        manifest
            .assembly
            .dependencies
            .insert("fdisk".into(), "2.41.5-1".into());
        assert_ne!(kernel, inputs(&mut manifest, "recipe").fingerprint);
    }

    // Opt-in package-environment test only: no kernel, BusyBox, runtime or
    // appliance builds. Works in an amd64 Docker environment/emulator.
    #[test]
    #[ignore = "requires Docker and Debian repository access"]
    fn apt_locked_install_and_preinstall_rejection_in_docker() {
        let manifest = Manifest::parse(INPUT).unwrap();
        let recipe = crate::prepare(&manifest).unwrap();
        let lock = apt::locked(&manifest, &recipe).unwrap();
        let full = include_str!("../Dockerfile")
            .split("\nARG RUST_VERSION")
            .next()
            .unwrap();
        let acquire = full.split("\nRUN --network=none").next().unwrap();
        let acquired = apt_test_image(&manifest, &recipe, acquire);
        for mutation in [
            "printf x >> \"$archive\"",
            "rm \"$archive\"",
            "cp \"$archive\" /apt-state/archives/extra.deb",
            "mv \"$archive\" /tmp/outside.deb; ln -s /tmp/outside.deb \"$archive\"",
            "printf 'unlisted\\tamd64\\t1\\tabc\\n' >> /build-inputs/archives.tsv",
            "printf '\\n' >> /apt-state/base.tsv",
        ] {
            let script = format!(
                "set -eu; cp /apt-state/base.tsv /tmp/original-base; set -- /apt-state/archives/*.deb; archive=$1; {mutation}; if /bin/sh /usr/local/libexec/nodekit-apt install; then exit 99; fi; dpkg-query -W -f='${{Package}}\\t${{Architecture}}\\t${{Version}}\\n' > /tmp/rows; sort /tmp/rows > /tmp/actual; cmp /tmp/actual /tmp/original-base"
            );
            run(
                Command::new("docker").args([
                    "run",
                    "--rm",
                    "--network=none",
                    &acquired,
                    "/bin/sh",
                    "-c",
                    &script,
                ]),
                "reject invalid archives before installation",
            )
            .unwrap();
        }
        let installed = apt_test_image(&manifest, &recipe, full);
        let output = Command::new("docker")
            .args([
                "run",
                "--rm",
                "--network=none",
                &installed,
                "dpkg-query",
                "-W",
                "-f=${Package}\\t${Architecture}\\t${Version}\\n",
            ])
            .output()
            .unwrap();
        assert!(output.status.success());
        let text = String::from_utf8(output.stdout).unwrap();
        let mut lines = text.lines().collect::<Vec<_>>();
        lines.sort_unstable();
        let base = Command::new("docker")
            .args([
                "run",
                "--rm",
                "--network=none",
                &installed,
                "cat",
                "/usr/local/share/nodekit/base-packages.tsv",
            ])
            .output()
            .unwrap();
        assert!(base.status.success());
        lock.verify_installed(
            &String::from_utf8(base.stdout).unwrap(),
            &format!("{}\n", lines.join("\n")),
        )
        .unwrap();
        // No running container remains; ordinary Docker layer caching is kept.
    }

    // Prepares the complete builder and runs version/interface probes only.
    // It never builds or runs a guest component, kernel or appliance.
    #[test]
    #[ignore = "requires Docker, Debian repositories and the pinned Rust archive"]
    fn buildpack_environment_contains_the_pinned_toolchain() {
        let manifest = Manifest::parse(INPUT).unwrap();
        let recipe = crate::prepare(&manifest).unwrap();
        let image = apt_test_image(&manifest, &recipe, include_str!("../Dockerfile"));
        let script = r#"
set -eu
test "$(gcc-14 -dumpmachine)" = x86_64-linux-gnu
test "$(gcc-14 -dumpversion)" = 14
gcc-14 --version
getconf GNU_LIBC_VERSION
for input in libc.a libc_nonshared.a rcrt1.o crti.o crtn.o; do
    path=$(readlink -f "$(gcc-14 -print-file-name=$input)")
    case "$path" in /usr/lib/x86_64-linux-gnu/*) test -f "$path";; *) exit 1;; esac
    printf '%s\n' "$path"
done
if command -v musl-gcc; then exit 1; fi
# -### prints driver commands; it never invokes the compiler, assembler or linker.
if ! driver=$(gcc-14 -### -fpie -static-pie -x c /dev/null -o /dev/null 2>&1); then
    printf '%s\n' "$driver" >&2
    exit 1
fi
printf '%s\n' "$driver"
for required in rcrt1.o --no-dynamic-linker; do
    case "$driver" in *"$required"*) ;; *) exit 1;; esac
done
rustc --version --verbose
# Validate the producer's exact flags without compiling or linking a program.
cfg=$(rustc --print cfg --target x86_64-unknown-linux-gnu @NODEKIT_STATIC_FLAGS@)
printf '%s\n' "$cfg" | grep -Fx 'target_feature="crt-static"'
cargo --version
pkg-config --modversion openssl uuid libelf
test -f /usr/include/linux/types.h
make --version
bison --version
flex --version
gzip --version
"#
        .replace(
            "@NODEKIT_STATIC_FLAGS@",
            &crate::components::nodekit::TARGET_FLAGS.join(" "),
        );
        let output = Command::new("docker")
            .args([
                "run",
                "--rm",
                "--platform",
                recipe::PLATFORM,
                "--init",
                "--network=none",
                "--read-only",
                "--tmpfs",
                "/tmp:rw,noexec,nosuid,nodev,size=1048576,mode=1777",
                "--ulimit",
                "core=0",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--user",
                "65534:65534",
                &image,
                "/usr/bin/timeout",
                "30",
                "/bin/sh",
                "-ec",
                &script,
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8(output.stdout).unwrap();
        println!("verified builder {image}\n{text}");
        assert!(
            text.lines()
                .any(|line| line == format!("release: {}", manifest.build.rust.version))
        );
        assert!(
            text.lines()
                .any(|line| line == format!("host: {}", recipe::RUST_HOST))
        );
    }

    fn apt_test_image(manifest: &Manifest, recipe: &Recipe, dockerfile: &str) -> String {
        let inputs = Inputs::new(manifest, recipe, dockerfile).unwrap();
        let context = tempfile::tempdir().unwrap();
        for (name, bytes) in inputs.files {
            fs::write(context.path().join(name), bytes).unwrap();
        }
        let id = context.path().join("image.id");
        let mut build = Command::new("docker");
        build
            .args(["build", "--platform", recipe::PLATFORM, "--iidfile"])
            .arg(&id);
        for (name, value) in inputs.args {
            build.arg("--build-arg").arg(format!("{name}={value}"));
        }
        build.arg(context.path());
        run(&mut build, "test builder Dockerfile").unwrap();
        fs::read_to_string(id).unwrap().trim().to_owned()
    }

    #[test]
    fn mount_arguments_preserve_spaces_and_reject_csv_injection() {
        assert_eq!(
            bind(Path::new("/tmp/a b"), "/work", true).unwrap(),
            "type=bind,src=/tmp/a b,dst=/work,readonly"
        );
        assert!(bind(Path::new("/tmp/a,dst=/other"), "/work", true).is_err());
        assert!(bind(Path::new("/tmp/a\nb"), "/work", true).is_err());
    }

    #[test]
    fn hashes_have_standard_sha256_encoding() {
        assert_eq!(
            sha256(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
