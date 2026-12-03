//! Opt-in end-to-end replacement for the old Docker-context network fixture.
//! Uses the normal image CLI twice; never starts a DHCP client or a guest.
use super::*;
use crate::{
    manifest::{Manifest, NetworkProfile},
    prepare,
};

#[test]
#[ignore = "two full native Nix builds, approved build.lock and NODEKIT_TEST_IMAGE_CLI required"]
fn build_network_components_and_check_reproducibility() {
    assert_eq!(std::env::consts::OS, "linux");
    assert_eq!(std::env::consts::ARCH, "x86_64");
    let cli = PathBuf::from(std::env::var_os("NODEKIT_TEST_IMAGE_CLI").expect("built image CLI"))
        .canonicalize()
        .unwrap();
    let checkout = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let bytes = fs::read(checkout.join("manifest.toml")).unwrap();
    let manifest = Manifest::parse(&bytes).unwrap();
    assert_eq!(manifest.assembly.network_profile, NetworkProfile::Dhcp);
    let recipe = prepare(&manifest).unwrap();
    let runtime = nodekit::Nodekit::load(checkout, "gcp", nodekit::TEST_REVISION).unwrap();
    let root = tempfile::tempdir().unwrap();
    let mut outputs = Vec::new();
    for name in ["first", "different-location"] {
        let workspace = root.path().join(name);
        fs::create_dir(&workspace).unwrap();
        runtime.stage(&workspace, &recipe.sources).unwrap();
        assert_eq!(fs::read(workspace.join("manifest.toml")).unwrap(), bytes);
        assert!(
            std::process::Command::new(&cli)
                .current_dir(&workspace)
                .args(["--profile", "gcp"])
                .status()
                .unwrap()
                .success()
        );
        assert_eq!(fs::read(workspace.join("manifest.toml")).unwrap(), bytes);
        outputs.push(workspace.join("target/image/artifacts"));
    }
    for name in [
        "kernel",
        "busybox-init",
        "busybox-ntpd",
        "init",
        "nodekit",
        "busybox-dhcp",
        "dhcpcd",
        "assembly",
        "gcp-assembly",
    ] {
        let first = receipt(
            name,
            &outputs[0]
                .join(name)
                .join("current")
                .canonicalize()
                .unwrap(),
        )
        .unwrap();
        let second = receipt(
            name,
            &outputs[1]
                .join(name)
                .join("current")
                .canonicalize()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(first, second, "independent producer mismatch: {name}");
    }
}
