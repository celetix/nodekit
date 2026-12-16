use std::{fs, path::Path};

use super::*;
use crate::{Command, Profile, Target, manifest::Manifest, recipe::Sources};
use clap::Parser as _;

const MANIFEST: &[u8] = include_bytes!("../../manifest.toml");

#[test]
fn image_depends_on_attestation_without_platform_features() {
    let manifest: toml::Value = toml::from_str(include_str!("../../image/Cargo.toml")).unwrap();
    assert!(manifest.get("features").is_none());
    let dependency = &manifest["dependencies"]["attestation"];
    assert!(dependency.get("features").is_none());
    assert!(dependency.get("default-features").is_none());
}

#[test]
fn evidence_format_labels_are_explicit_and_round_trip() {
    for (format, label) in [
        (Format::IntelTdxV4, "intel-tdx-v4"),
        (Format::IntelTdxV5, "intel-tdx-v5"),
        (Format::AmdSevSnpV3, "amd-sev-snp-v3"),
        (Format::AmdSevSnpV4, "amd-sev-snp-v4"),
        (Format::AmdSevSnpV5, "amd-sev-snp-v5"),
    ] {
        assert_eq!(format.as_str(), label);
        assert_eq!(Format::parse(label).unwrap(), format);
    }
    for invalid in ["", "tdx", "intel-tdx-v6", "amd-sev-snp-v2", "INTEL-TDX-V4"] {
        assert!(Format::parse(invalid).is_err());
    }
}

#[test]
fn gcp_selects_its_supported_recipe_before_building() {
    let manifest = Manifest::parse(MANIFEST).unwrap();
    let mut recipes = Vec::new();
    for format in [Format::IntelTdxV4, Format::IntelTdxV5] {
        let provider = gcp::Gcp::new(format).unwrap();
        assert_eq!(provider.format(), format);
        recipes.push(crate::nix::Inputs::new(&manifest).unwrap().digest);
    }
    assert_eq!(recipes[0], recipes[1]);
    for format in [
        Format::AmdSevSnpV3,
        Format::AmdSevSnpV4,
        Format::AmdSevSnpV5,
    ] {
        assert!(
            gcp::Gcp::new(format)
                .unwrap_err()
                .to_string()
                .contains("not implemented")
        );
    }
}

#[test]
fn provider_recipe_stages_complete_sources_and_detects_drift() {
    let sources = Sources::new();
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    sources.verify(workspace).unwrap();
    let staged = tempfile::tempdir().unwrap();
    sources.stage(staged.path()).unwrap();
    sources.verify(staged.path()).unwrap();
    assert!(!staged.path().join("image/src/gcp_uefi.rs").exists());
    for name in [
        "image/nix/linux.nix",
        "image/src/target.rs",
        "image/src/providers/mod.rs",
        "image/src/providers/gcp/mod.rs",
        "image/src/providers/gcp/firmware.rs",
        "image/src/providers/gcp/boot.rs",
        "image/src/providers/gcp/acpi.rs",
        "image/src/providers/gcp/aml.rs",
        "image/src/providers/gcp/binding.rs",
        "image/src/providers/gcp/event_log.rs",
        "src/providers/gcp.rs",
        "crates/attestation/Cargo.toml",
        "crates/attestation/src/lib.rs",
        "crates/attestation/src/tdx/mod.rs",
        "crates/attestation/src/tdx/mrtd.rs",
        "crates/attestation/src/tdx/rtmr.rs",
        "crates/attestation/src/snp.rs",
    ] {
        let path = staged.path().join(name);
        let original = fs::read(&path).unwrap();
        assert_eq!(original, fs::read(workspace.join(name)).unwrap());
        fs::write(&path, b"changed").unwrap();
        assert!(sources.verify(staged.path()).is_err(), "{name}");
        fs::write(path, original).unwrap();
    }
}

#[test]
fn cli_requires_explicit_role_and_rejects_legacy_commands() {
    assert!(matches!(
        Command::try_parse_from(["image", "lock"]),
        Ok(Command::Lock)
    ));
    for args in [
        "image",
        "image build",
        "image build CA",
        "image lock --unlock",
        "image --target ca",
        "image prepare",
        "image prepare-ca",
        "image prepare-local",
        "image build node --profile gcp",
        "image build node --provider gcp-uefi",
        "image build ca --format intel-tdx-v6",
        "image build ca --provider gcp --provider native",
    ] {
        assert!(
            Command::try_parse_from(args.split_whitespace()).is_err(),
            "{args}"
        );
    }
    assert!(Profile::Native.provider(Some(Format::IntelTdxV4)).is_err());
    assert!(Profile::Gcp.provider(Some(Format::AmdSevSnpV5)).is_err());
    assert_eq!(
        Profile::Gcp.provider(None).unwrap().unwrap().format(),
        Format::IntelTdxV4
    );
    let Command::Build { format, .. } = Command::try_parse_from([
        "image",
        "build",
        "node",
        "--provider",
        "gcp",
        "--format",
        "intel-tdx-v5",
    ])
    .unwrap() else {
        panic!()
    };
    assert_eq!(format, Some(Format::IntelTdxV5));
}

#[test]
fn both_compositions_are_independent_of_provider_and_option_order() {
    let manifest = Manifest::parse(MANIFEST).unwrap();
    for target in [Target::Node, Target::Ca] {
        for profile in [Profile::Native, Profile::Gcp] {
            for args in [
                [
                    "image",
                    "build",
                    "--provider",
                    profile.as_str(),
                    target.as_str(),
                ],
                [
                    "image",
                    "build",
                    target.as_str(),
                    "--provider",
                    profile.as_str(),
                ],
            ] {
                let Command::Build {
                    target: role,
                    provider,
                    format,
                } = Command::try_parse_from(args).unwrap()
                else {
                    panic!()
                };
                assert_eq!(role, target);
                assert_eq!(provider, profile);
                assert_eq!(
                    provider.provider(format).unwrap().is_some(),
                    profile == Profile::Gcp
                );
                assert!(crate::nix::Inputs::new(&manifest).is_ok());
            }
        }
    }
    assert!(matches!(
        Command::try_parse_from(["image", "build", "ca"]),
        Ok(Command::Build {
            provider: Profile::Native,
            target: Target::Ca,
            format: None
        })
    ));
}

#[test]
fn runtime_recipe_does_not_override_concrete_backend_selection() {
    let source = include_str!("../../image/nix/default.nix");
    // The only optional dependency is file integrity, never a provider selector.
    let recipe = include_str!("../../image/nix/components/engine/default.nix");
    assert!(recipe.contains("cargoFeatures = pkgs.lib.optional verity \"fs-verity\""));
    assert!(!source.contains("--features ${identity.provider}"));
    assert!(!source.contains("--no-default-features"));
    assert!(source.contains("cargo build --frozen"));
}
#[test]
fn provider_contract_preserves_concrete_measurements_without_an_enum() {
    fn accept<P: Provider<Inputs = gcp::Inputs, Measurements = attestation::tdx::Measurements>>(
        _: &P,
    ) {
    }
    accept(&gcp::Gcp::new(Format::IntelTdxV4).unwrap());
}
