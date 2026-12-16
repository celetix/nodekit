//! Two independent workspaces, same Nix store. This tests reuse, not reproducibility.
use super::*;

#[test]
#[ignore = "native Nix, NODEKIT_TEST_IMAGE_CLI and access to the pinned GCP firmware required"]
fn build_network_components_and_check_reuse() -> Result<()> {
    use crate::workspace::{Nodekit, TEST_REVISION};
    use std::{
        os::unix::fs::PermissionsExt as _,
        process::{Command, Stdio},
    };

    let cli = PathBuf::from(std::env::var_os("NODEKIT_TEST_IMAGE_CLI").unwrap()).canonicalize()?;
    let checkout = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let runtime = Nodekit::load(checkout, "gcp", TEST_REVISION)?;
    let sources = crate::recipe::Sources::new();
    let measurement = tempfile::tempdir()?;
    let deployment = tempfile::tempdir()?;
    runtime.stage(measurement.path(), &sources)?;
    runtime.stage(deployment.path(), &sources)?;

    // Measure first. No pre-existing archive or deployment out-link is necessary.
    let jobs = measurement.path().join("target/image/jobs");
    fs::create_dir_all(&jobs)?;
    let job = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(jobs)?;
    let manifest = job.path().join("manifest.toml");
    fs::copy(measurement.path().join("manifest.toml"), &manifest)?;
    fs::set_permissions(&manifest, fs::Permissions::from_mode(0o600))?;
    let result = Command::new(&cli)
        .current_dir(measurement.path())
        .args(["measure", "node"])
        .arg(manifest)
        .args([
            "--provider",
            "gcp",
            "--format",
            "intel-tdx-v4",
            "--revision",
            TEST_REVISION,
        ])
        .stderr(Stdio::inherit())
        .output()?;
    assert!(result.status.success());
    let receipt: serde_json::Value = serde_json::from_slice(&result.stdout)?;
    let key = receipt["key"].as_str().unwrap();
    let roots = measurement.path().join("target/image/cache/roots");
    assert_eq!(fs::read_dir(&roots)?.count(), 1);
    assert!(!roots.join(key).is_symlink());
    assert!(!roots.join(format!("archive-{key}")).is_symlink());
    let path = roots.join(format!("native-{key}")).canonicalize()?;
    assert_eq!(receipt["artifact"].as_str(), path.to_str());
    let boot = Artifact::open(&path, key, Target::Node, false)?;
    assert_eq!(receipt["payload_sha256"], boot.payload_hash()?);
    assert!(!path.join("disk.raw").exists());

    assert!(
        Command::new(&cli)
            .current_dir(deployment.path())
            .args(["build", "node", "--provider", "gcp"])
            .status()?
            .success()
    );
    let roots = deployment.path().join("target/image/cache/roots");
    assert_eq!(fs::read_dir(&roots)?.count(), 2);
    assert!(!roots.join(format!("native-{key}")).is_symlink());
    let disk = Artifact::open(&roots.join(key).canonicalize()?, key, Target::Node, true)?;
    boot.recheck()?;
    crate::providers::gcp::GcpAssembly::new(
        &boot,
        crate::manifest::Manifest::parse(&fs::read(checkout.join("manifest.toml"))?)?
            .assembly
            .network_profile,
    )?
    .verify(disk.root())?;
    crate::providers::gcp::verify_archive(
        &disk,
        &roots.join(format!("archive-{key}")).canonicalize()?,
    )?;

    let standalone = tempfile::tempdir()?;
    runtime.stage(standalone.path(), &sources)?;
    assert!(
        Command::new(cli)
            .current_dir(standalone.path())
            .args(["build", "node"])
            .status()?
            .success()
    );
    let links = fs::read_dir(standalone.path().join("target/image/cache/roots"))?
        .collect::<std::io::Result<Vec<_>>>()?;
    assert_eq!(links.len(), 1);
    let link = &links[0];
    let name = link.file_name();
    let native_key = name
        .to_str()
        .and_then(|s| s.strip_prefix("native-"))
        .unwrap();
    assert_ne!(native_key, key);
    Artifact::open(
        &link.path().canonicalize()?,
        native_key,
        Target::Node,
        false,
    )?
    .recheck()
}
