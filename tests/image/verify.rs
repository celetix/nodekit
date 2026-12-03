use super::*;

fn source() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .into()
}

fn request() -> Request {
    Request {
        target: crate::Target::Node,
        provider: "gcp".into(),
        revision: "00000000".into(),
        format: None,
        manifest: include_str!("../../manifest.toml").into(),
    }
}

#[test]
fn local_manifest_variants_do_not_authorize_different_build_code() {
    let mut request = request();
    request.manifest.push_str("\n# another exact variant\n");
    approve_local(&source(), &mut request).unwrap();
    assert_eq!(request.format.as_deref(), Some("intel-tdx-v4"));
    request.manifest = request
        .manifest
        .replace("network_profile = \"dhcp\"", "network_profile = \"static\"");
    approve_local(&source(), &mut request).unwrap();
    request.manifest = request.manifest.replace("6.18.60", "6.18.61");
    assert!(approve_local(&source(), &mut request).is_err());
    let mut value: toml::Value = toml::from_str(&request.manifest).unwrap();
    value["build"]["overlays"][0]["repo"] = "other-code".into();
    request.manifest = toml::to_string(&value).unwrap();
    assert!(approve_local(&source(), &mut request).is_err());
}

#[test]
fn native_snp_format_mismatch_and_oversized_manifests_are_rejected() {
    let mut candidate = request();
    candidate.provider = "native".into();
    assert!(approve_local(&source(), &mut candidate).is_err());
    candidate = request();
    candidate.format = Some("intel-tdx-v5".into());
    assert!(approve_local(&source(), &mut candidate).is_err());
    candidate = request();
    candidate.manifest = " ".repeat(64 * 1024 + 1);
    assert!(approve_local(&source(), &mut candidate).is_err());
}

#[test]
fn ca_preparation_cannot_execute_the_node_recipe() {
    let mut candidate = request();
    candidate.target = crate::Target::Ca;
    let error = approve_local(Path::new("/nonexistent-workspace"), &mut candidate).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("assignment preparation requires Node target")
    );
}

#[test]
fn cli_ca_preparation_reuses_local_pins_without_allowlisting_measurements() {
    let mut candidate = request();
    candidate.target = crate::Target::Ca;
    approve_source(&source(), &mut candidate).unwrap();
    assert_eq!(candidate.format.as_deref(), Some("intel-tdx-v4"));
    candidate.manifest = candidate.manifest.replace("6.18.60", "6.18.61");
    assert!(approve_source(&source(), &mut candidate).is_err());
}

#[test]
fn ca_command_rejects_node_target_before_acquisition_or_build() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("request.json");
    std::fs::write(&path, serde_json::to_vec(&request()).unwrap()).unwrap();
    let error = ca_command(&[
        "--source".into(),
        "/nonexistent-workspace".into(),
        "--cache".into(),
        temp.path().join("cache").display().to_string(),
        "--request".into(),
        path.display().to_string(),
        "--result".into(),
        temp.path().join("result.json").display().to_string(),
    ])
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("preparation target differs from required role")
    );
    assert!(!temp.path().join("cache").exists());
    assert!(!temp.path().join("result.json").exists());
}

#[test]
fn preparation_accepts_no_evidence_trust_or_verdict_fields() {
    let mut value = serde_json::to_value(request()).unwrap();
    for field in [
        "time",
        "root",
        "collateral",
        "expected_measurements",
        "verified",
        "report",
        "auxiliary",
        "report_data",
        "certificate_policy",
        "policy",
    ] {
        value[field] = serde_json::json!(0);
        assert!(serde_json::from_value::<Request>(value.clone()).is_err());
        value.as_object_mut().unwrap().remove(field);
    }
    serde_json::from_value::<Request>(value).unwrap();
}
