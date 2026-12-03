use std::{fs, os::unix::fs::PermissionsExt, path::Path};

use super::{Component, Nodekit, Program, TEST_REVISION};

#[test]
fn executable_producers_have_distinct_names_inputs_and_payloads() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let manifest = crate::Manifest::parse(&fs::read(root.join("manifest.toml")).unwrap()).unwrap();
    let sources = crate::recipe::Sources::new(
        &crate::build::requirements(&manifest, crate::Target::Node).unwrap(),
    )
    .unwrap();
    let runtime = Nodekit::load(root, "gcp", TEST_REVISION).unwrap();
    let mut keys = std::collections::BTreeSet::new();
    for program in [Program::Node, Program::Ca, Program::Image] {
        let selected = runtime.clone().select(program, &sources);
        assert_eq!(selected.name(), program.name());
        assert!(keys.insert(selected.input_hash()));
        assert_eq!(selected.source_hash(), runtime.source_hash());
        let record: toml::Value = toml::from_str(&selected.source_record().unwrap()).unwrap();
        assert_eq!(record["program"].as_str(), Some(program.name()));
        assert_eq!(
            record.get("builder_sha256").is_some(),
            program != Program::Node
        );
        let temp = tempfile::tempdir().unwrap();
        fs::create_dir_all(temp.path().join("usr/bin")).unwrap();
        let binary = temp.path().join("usr/bin").join(program.name());
        fs::write(&binary, b"payload-layout-only").unwrap();
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
        super::check_program_layout(temp.path(), program).unwrap();
        let wrong = if program == Program::Node {
            Program::Ca
        } else {
            Program::Node
        };
        assert!(super::check_program_layout(temp.path(), wrong).is_err());
    }
}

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
            "src/https.rs",
            "src/https/certificates.rs",
            "src/https/routing.rs",
            "src/lib.rs",
            "src/main.rs",
            "src/providers/gcp.rs",
            "src/providers/gcp/expected.rs",
            "src/providers/mod.rs",
            "src/roots/intel-sgx.der",
            "src/session.rs",
            "src/task.rs",
            "src/task/stream.rs",
            "src/verification.rs",
            "src/wire.rs",
            "src/worker.rs",
        ]
    );
    let manifest: toml::Value =
        toml::from_str(std::str::from_utf8(&nodekit.files["Cargo.toml"]).unwrap()).unwrap();
    assert_eq!(manifest["package"]["name"].as_str(), Some("nodekit"));
    assert_eq!(manifest["package"]["default-run"].as_str(), Some("nodekit"));
    assert!(manifest.get("features").is_none());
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
    assert!(super::CONFIG.contains("openssl=environment-static\n"));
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
