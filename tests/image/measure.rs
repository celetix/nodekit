use super::*;
use clap::Parser as _;
use std::{
    fs,
    os::unix::fs::{PermissionsExt as _, symlink},
};

const MANIFEST: &str = include_str!("../../manifest.toml");

fn fixture(target: Target) -> (tempfile::TempDir, Measure) {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().canonicalize().unwrap();
    let work = source.join("target/image/jobs/measurement");
    fs::create_dir_all(&work).unwrap();
    fs::write(source.join("manifest.toml"), MANIFEST).unwrap();
    let manifest = work.join("manifest.toml");
    fs::write(&manifest, MANIFEST).unwrap();
    fs::set_permissions(&work, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&manifest, fs::Permissions::from_mode(0o600)).unwrap();
    (
        root,
        Measure {
            target,
            manifest,
            provider: Profile::Gcp,
            revision: "00000000".into(),
            format: Format::IntelTdxV4,
        },
    )
}

#[test]
fn both_roles_preserve_exact_approved_variants_and_reject_changed_build_inputs() {
    for target in [Target::Node, Target::Ca] {
        let (root, args) = fixture(target);
        let source = root.path().canonicalize().unwrap();
        let variant = format!("# exact bytes\r\n{MANIFEST}")
            .replace("network_profile = \"dhcp\"", "network_profile = \"static\"");
        fs::write(&args.manifest, &variant).unwrap();
        let (request, approved, _job) = args.approve(&source).unwrap();
        assert_eq!(approved, MANIFEST.as_bytes());
        assert_eq!(request.target, target);
        assert_eq!(request.format.as_deref(), Some("intel-tdx-v4"));
        assert_eq!(request.manifest, variant);
        let mut alternate: toml::Value = toml::from_str(MANIFEST).unwrap();
        let engine = &mut alternate["components"]["engine"];
        let (backend, platform) = if engine["backend"].as_str() == Some("mock") {
            ("vllm", "cuda")
        } else {
            ("mock", "none")
        };
        engine["backend"] = backend.into();
        engine["platform"] = platform.into();
        let alternate = toml::to_string(&alternate).unwrap();
        Manifest::parse(alternate.as_bytes()).unwrap();
        for changed in [alternate, MANIFEST.replace("gcc14Stdenv", "otherStdenv")] {
            assert_ne!(changed, MANIFEST);
            fs::write(&args.manifest, changed).unwrap();
            assert!(args.approve(&source).is_err());
        }
        assert_eq!(
            fs::read_to_string(source.join("manifest.toml")).unwrap(),
            MANIFEST
        );
    }
}

#[test]
fn measurement_rejects_unsupported_formats_and_non_job_inputs_before_build() {
    let (root, mut args) = fixture(Target::Ca);
    let source = root.path().canonicalize().unwrap();
    for format in [Format::IntelTdxV5, Format::AmdSevSnpV3] {
        args.format = format;
        assert!(args.approve(&source).is_err());
    }
    args.format = Format::IntelTdxV4;
    args.provider = Profile::Native;
    assert!(args.approve(&source).is_err());
    args.provider = Profile::Gcp;
    for bytes in [vec![], vec![0xff], vec![b' '; 65537]] {
        fs::write(&args.manifest, bytes).unwrap();
        assert!(args.approve(&source).is_err());
    }
    fs::remove_file(&args.manifest).unwrap();
    symlink(source.join("manifest.toml"), &args.manifest).unwrap();
    assert!(args.approve(&source).is_err());
    args.manifest = source.join("manifest.toml");
    assert!(args.approve(&source).is_err());
    assert!(!source.join("target/image/cache").exists());
}

#[test]
fn measurement_rejects_wrong_depth_name_permissions_and_hardlinks() {
    let (root, mut args) = fixture(Target::Node);
    let source = root.path().canonicalize().unwrap();
    let original = args.manifest.clone();
    let job = original.parent().unwrap();
    for path in [
        job.join("other.toml"),
        job.join("nested/manifest.toml"),
        job.parent().unwrap().join("manifest.toml"),
    ] {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::copy(&original, &path).unwrap();
        args.manifest = path;
        assert!(args.approve(&source).is_err());
    }
    args.manifest.clone_from(&original);
    for (path, bad, good) in [(job, 0o755, 0o700), (original.as_path(), 0o644, 0o600)] {
        fs::set_permissions(path, fs::Permissions::from_mode(bad)).unwrap();
        assert!(args.approve(&source).is_err());
        fs::set_permissions(path, fs::Permissions::from_mode(good)).unwrap();
    }
    args.approve(&source).unwrap();
    fs::hard_link(&original, job.join("alias")).unwrap();
    assert!(args.approve(&source).is_err());
}

#[test]
fn measurement_has_no_credential_or_evidence_arguments() {
    let args = [
        "image",
        "measure",
        "node",
        "manifest.toml",
        "--provider",
        "gcp",
        "--revision",
        "00000000",
        "--format",
        "intel-tdx-v4",
    ];
    assert!(crate::Command::try_parse_from(args).is_ok());
    for flag in [
        "--source",
        "--cache",
        "--request",
        "--result",
        "--nonce",
        "--report",
        "--key",
        "--target",
        "--format",
    ] {
        assert!(crate::Command::try_parse_from(args.into_iter().chain([flag, "x"])).is_err());
    }
    for index in [2, 3, 4, 6, 8] {
        let mut missing = args.to_vec();
        missing.drain(index..index + if index < 4 { 1 } else { 2 });
        assert!(crate::Command::try_parse_from(missing).is_err());
    }
}
