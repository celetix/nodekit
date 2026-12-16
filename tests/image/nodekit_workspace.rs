use super::{Nodekit, TEST_REVISION};
use std::{fs, path::Path};
#[test]
fn root_package_snapshot_captures_library_and_binary_sources_not_tests_or_builder() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let nodekit = Nodekit::load(root, "native", TEST_REVISION).unwrap();
    assert!(!root.join("runtime").exists());
    assert_eq!(
        nodekit.files.keys().map(String::as_str).collect::<Vec<_>>(),
        [
            "Cargo.lock",
            "Cargo.toml",
            "crates/attestation/Cargo.toml",
            "crates/attestation/src/lib.rs",
            "crates/attestation/src/snp.rs",
            "crates/attestation/src/tdx/mod.rs",
            "crates/attestation/src/tdx/mrtd.rs",
            "crates/attestation/src/tdx/rtmr.rs",
            "manifest.toml",
            "src/attestation.rs",
            "src/bin/ca.rs",
            "src/binding.rs",
            "src/binding/placement.rs",
            "src/certificate.rs",
            "src/endpoint.rs",
            "src/engine/backend/mod.rs",
            "src/engine/backend/vllm.rs",
            "src/engine/mod.rs",
            "src/engine/model.rs",
            "src/engine/mount.rs",
            "src/engine/process.rs",
            "src/https.rs",
            "src/https/certificates.rs",
            "src/https/routing.rs",
            "src/lib.rs",
            "src/main.rs",
            "src/model.rs",
            "src/model/hub.rs",
            "src/model/store.rs",
            "src/model/store/download.rs",
            "src/model/store/evict.rs",
            "src/model/store/verity.rs",
            "src/providers/gcp.rs",
            "src/providers/gcp/expected.rs",
            "src/providers/mod.rs",
            "src/roots/intel-sgx.der",
            "src/session.rs",
            "src/session/input.rs",
            "src/session/output.rs",
            "src/session/output/model.rs",
            "src/session/output/stream.rs",
            "src/state.rs",
            "src/state/runtime.rs",
            "src/task.rs",
            "src/task/stream.rs",
            "src/task/stream/protection.rs",
            "src/verification.rs",
            "src/wire.rs",
            "src/worker.rs",
        ]
    );
    check_runtime_manifest(&nodekit);
}

fn check_runtime_manifest(nodekit: &Nodekit) {
    let manifest: toml::Value =
        toml::from_str(std::str::from_utf8(&nodekit.files["Cargo.toml"]).unwrap()).unwrap();
    assert_eq!(manifest["package"]["name"].as_str(), Some("nodekit"));
    assert_eq!(manifest["package"]["default-run"].as_str(), Some("nodekit"));
    let features = manifest["features"].as_table().unwrap();
    assert_eq!(features.len(), 1);
    assert_eq!(
        features["fs-verity"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>(),
        ["dep:composefs-ioctls"]
    );
    assert_eq!(manifest["target"]["cfg(target_os = \"linux\")"]["dependencies"]["composefs-ioctls"]["optional"].as_bool(), Some(true));
    assert!(
        manifest["dependencies"]["attestation"]
            .get("features")
            .is_none()
    );
    assert_eq!(
        manifest["dependencies"]["attestation"]["path"].as_str(),
        Some("crates/attestation")
    );
    assert!(
        manifest["dependencies"]["attestation"]
            .get("default-features")
            .is_none()
    );
    let attestation: toml::Value = toml::from_str(
        std::str::from_utf8(&nodekit.files["crates/attestation/Cargo.toml"]).unwrap(),
    )
    .unwrap();
    assert!(attestation.get("features").is_none());
    assert!(
        [
            "dcap-qvl",
            "tee-attestation-verification-lib",
            "openssl",
            "x509-parser"
        ]
        .iter()
        .all(|name| attestation["dependencies"][*name].get("optional").is_none())
    );
    for dependency in ["hyper", "http-body-util", "rustls", "rcgen"] {
        assert!(attestation["dependencies"].get(dependency).is_none());
    }
    assert!(include_str!("../../image/nix/default.nix").contains("OPENSSL_STATIC=1"));
    assert_eq!(
        manifest["package"]["version"].as_str(),
        Some(nodekit.version.as_str())
    );
    assert_ne!(nodekit.version, env!("CARGO_PKG_VERSION"));
    assert_eq!(
        manifest["workspace"]["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>(),
        ["image", "crates/attestation"]
    );
}

#[test]
fn concrete_backend_selection_is_a_hashed_source_input_not_a_cargo_feature() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let original = Nodekit::load(root, "native", TEST_REVISION).unwrap();
    let staged = tempfile::tempdir().unwrap();
    original
        .files
        .iter()
        .try_for_each(|(name, bytes)| -> std::io::Result<()> {
            let path = staged.path().join(name);
            fs::create_dir_all(path.parent().unwrap())?;
            fs::write(path, bytes)
        })
        .unwrap();
    let name = "src/main.rs";
    let source = std::str::from_utf8(&original.files[name]).unwrap();
    let changed = source.replace("tdx::Attester", "snp::Attester");
    assert_ne!(changed, source);
    fs::write(staged.path().join(name), changed).unwrap();
    assert_ne!(
        Nodekit::load(staged.path(), "native", TEST_REVISION)
            .unwrap()
            .hash,
        original.hash
    );
    assert_eq!(
        fs::read(staged.path().join("Cargo.toml")).unwrap(),
        original.files["Cargo.toml"]
    );
    fs::write(staged.path().join(name), source).unwrap();
    assert_eq!(
        Nodekit::load(staged.path(), "native", TEST_REVISION)
            .unwrap()
            .hash,
        original.hash
    );
}

#[test]
fn runtime_crate_inputs_are_staged_hashed_and_fail_closed() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let original = Nodekit::load(root, "native", TEST_REVISION).unwrap();
    let staged = tempfile::tempdir().unwrap();
    for (name, bytes) in &original.files {
        let path = staged.path().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }
    assert_eq!(
        Nodekit::load(staged.path(), "native", TEST_REVISION)
            .unwrap()
            .hash,
        original.hash
    );

    for name in [
        "manifest.toml",
        "crates/attestation/Cargo.toml",
        "crates/attestation/src/lib.rs",
        "crates/attestation/src/tdx/mod.rs",
        "crates/attestation/src/tdx/mrtd.rs",
        "crates/attestation/src/tdx/rtmr.rs",
        "crates/attestation/src/snp.rs",
    ] {
        let path = staged.path().join(name);
        let mut changed = original.files[name].clone();
        changed.extend_from_slice(b"\n");
        fs::write(&path, changed).unwrap();
        assert_ne!(
            Nodekit::load(staged.path(), "native", TEST_REVISION)
                .unwrap()
                .hash,
            original.hash
        );
        fs::write(path, &original.files[name]).unwrap();
    }
    let extra = staged.path().join("crates/attestation/src/extra.rs");
    fs::write(&extra, "// new runtime input").unwrap();
    assert_ne!(
        Nodekit::load(staged.path(), "native", TEST_REVISION)
            .unwrap()
            .hash,
        original.hash
    );
    fs::remove_file(extra).unwrap();
    let fixture = staged.path().join("crates/attestation/tests/fixture.bin");
    fs::create_dir_all(fixture.parent().unwrap()).unwrap();
    fs::write(fixture, "test-only").unwrap();
    assert_eq!(
        Nodekit::load(staged.path(), "native", TEST_REVISION)
            .unwrap()
            .hash,
        original.hash
    );

    for name in [
        "crates/unknown",
        "crates/attestation/build.rs",
        "crates/attestation/.cargo",
    ] {
        let path = staged.path().join(name);
        fs::write(&path, "unsupported input").unwrap();
        assert!(Nodekit::load(staged.path(), "native", TEST_REVISION).is_err());
        fs::remove_file(path).unwrap();
    }
    let alias = staged.path().join("crates/attestation/src/alias.rs");
    std::os::unix::fs::symlink(root.join("src/main.rs"), &alias).unwrap();
    assert!(Nodekit::load(staged.path(), "native", TEST_REVISION).is_err());
    fs::remove_file(alias).unwrap();
    fs::remove_dir_all(staged.path().join("crates/attestation/src")).unwrap();
    std::os::unix::fs::symlink(
        root.join("crates/attestation/src"),
        staged.path().join("crates/attestation/src"),
    )
    .unwrap();
    assert!(Nodekit::load(staged.path(), "native", TEST_REVISION).is_err());
}
