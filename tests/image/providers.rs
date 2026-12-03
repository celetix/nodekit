use std::{fs, path::Path};

use super::*;
use crate::{Profile, Selection, Target, arguments, manifest::Manifest, recipe::Recipe};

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
        let requirements = provider.requirements(&manifest, Target::Node).unwrap();
        let recipe = Recipe::resolve(&manifest.build, &requirements).unwrap();
        crate::nix::Inputs::new(&manifest, &recipe).unwrap();
        recipes.push(recipe);
    }
    // Quote structure versions do not inherently change the guest recipe.
    assert_eq!(recipes[0].sources.hash(), recipes[1].sources.hash());
    assert_eq!(recipes[0].packages, recipes[1].packages);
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
    let manifest = Manifest::parse(MANIFEST).unwrap();
    let provider = gcp::Gcp::new(Format::IntelTdxV5).unwrap();
    let recipe = Recipe::resolve(
        &manifest.build,
        &provider.requirements(&manifest, Target::Node).unwrap(),
    )
    .unwrap();
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    recipe.sources.verify(workspace).unwrap();
    let staged = tempfile::tempdir().unwrap();
    recipe.sources.stage(staged.path()).unwrap();
    recipe.sources.verify(staged.path()).unwrap();
    assert!(!staged.path().join("image/src/gcp_uefi.rs").exists());
    for name in [
        "image/src/build.rs",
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
        assert!(recipe.sources.verify(staged.path()).is_err(), "{name}");
        fs::write(path, original).unwrap();
    }
}

#[test]
fn cli_preserves_legacy_commands_and_rejects_unsupported_selections() {
    let parse =
        |args: &[&str]| arguments(&args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>());
    for args in [vec![], vec!["lock"], vec!["lock", "--unlock"]] {
        assert_eq!(parse(&args).unwrap(), (false, Selection::default()));
    }
    let (_, selected) = parse(&["--profile", "gcp"]).unwrap();
    assert_eq!(selected.profile, Profile::Gcp);
    assert_eq!(selected.profile.as_str(), "gcp");
    assert_eq!(selected.target, Target::Node);
    assert_eq!(
        selected
            .profile
            .provider(selected.format)
            .unwrap()
            .unwrap()
            .format(),
        Format::IntelTdxV4
    );
    let (_, selected) = parse(&["--profile", "gcp", "--format", "intel-tdx-v5"]).unwrap();
    assert_eq!(
        selected
            .profile
            .provider(selected.format)
            .unwrap()
            .unwrap()
            .format(),
        Format::IntelTdxV5
    );
    let (_, selected) = parse(&["--profile", "gcp", "--format", "amd-sev-snp-v5"]).unwrap();
    assert!(selected.profile.provider(selected.format).is_err());
    let (_, selected) = parse(&["--profile", "native", "--format", "intel-tdx-v4"]).unwrap();
    assert!(selected.profile.provider(selected.format).is_err());
    assert!(parse(&["--profile", "gcp", "--format", "intel-tdx-v6"]).is_err());
    assert!(parse(&["--profile", "gcp", "--format"]).is_err());
    assert!(parse(&["--profile", "gcp-uefi"]).is_err());
    assert!(parse(&["--profile", "unknown"]).is_err());
    for args in [
        vec!["--unlock"],
        vec!["lock", "--format"],
        vec!["--profile", "gcp", "--unlock"],
        vec!["--target"],
        vec!["--target", "CA"],
        vec!["--target", "node", "--target", "ca"],
        vec!["--profile", "gcp", "--profile", "native"],
        vec!["--format", "intel-tdx-v4", "--format", "intel-tdx-v5"],
        vec!["lock", "--target", "ca"],
        vec!["--internal-build", "job.json", "--target", "node"],
    ] {
        assert!(parse(&args).is_err());
    }
}

#[test]
fn both_compositions_are_independent_of_provider_and_option_order() {
    let manifest = Manifest::parse(MANIFEST).unwrap();
    for target in [Target::Node, Target::Ca] {
        for profile in [Profile::Native, Profile::Gcp] {
            for args in [
                vec!["--profile", profile.as_str(), "--target", target.as_str()],
                vec!["--target", target.as_str(), "--profile", profile.as_str()],
            ] {
                let (_, selected) =
                    arguments(&args.into_iter().map(str::to_owned).collect::<Vec<_>>()).unwrap();
                assert_eq!(selected.target, target);
                assert_eq!(selected.profile, profile);
                let requirements = match selected.profile.provider(selected.format).unwrap() {
                    Some(provider) => provider.requirements(&manifest, selected.target),
                    None => crate::build::requirements(&manifest, selected.target),
                };
                assert!(requirements.is_ok());
            }
        }
    }
    let (_, selected) = arguments(&["--target".into(), "ca".into()]).unwrap();
    assert_eq!(selected.profile, Profile::Native);
    assert_eq!(selected.target, Target::Ca);
}

#[test]
fn runtime_recipe_does_not_override_concrete_backend_selection() {
    let source = include_str!("../../image/src/components/nodekit.rs");
    assert!(
        source.contains("\\nattestation-modules=tdx,snp\\nattestation-selection=concrete-types\\n")
    );
    assert!(!source.contains("\"--no-default-features\""));
    assert!(!source.contains("\"--features\""));
    let launcher = include_str!("../../image/src/nix.rs");
    assert!(launcher.contains("format: selection.format.map(|f| f.as_str().into())"));
}

#[test]
fn provider_contract_preserves_concrete_measurements_without_an_enum() {
    fn accept<P: Provider<Inputs = gcp::Inputs, Measurements = attestation::tdx::Measurements>>(
        _: &P,
    ) {
    }
    accept(&gcp::Gcp::new(Format::IntelTdxV4).unwrap());
}
