use super::*;

fn evidence() -> attestation::Evidence {
    let bytes = include_bytes!("../image/fixtures/gcp-binding/quote.bin");
    let end = 636 + u32::from_le_bytes(bytes[632..636].try_into().unwrap()) as usize;
    attestation::Evidence {
        report: bytes[..end].to_vec(),
        auxiliary: Vec::new(),
    }
}

fn expected() -> Expected {
    // Retained independent firmware and disk reconstruction vectors from
    // gcp-mrtd/gcp_boot tests, not values extracted from the presented Quote.
    Expected {
        kind: "gcp-image-expectations-v1".into(),
        firmware_sha384: nodekit::providers::gcp::expected::FIRMWARE_SHA384.into(),
        mrtd: "f21e6b48743fe14c2d090078ca1197f09ae4c99438677f2c79901ef80e2aeefe2f9a7eb6e3eb3b5047c4f1511731e5d3".into(),
        rtmr1: "00fd57bacda0c91f6a075d84800f7f87c49f68880f3e591d98d6afd39fac905566a2622dc293fc865265f53e82532a94".into(),
        rtmr2: "fbb7713f915f9409b6a398d263662c92919f1b385ffd22e60eeb1d00eafcbe8e9729bfd526fd416f027b78798195ee39".into(),
        rtmr3: "0".repeat(96),
    }
}

#[tokio::test]
async fn ca_authenticates_then_compares_independent_image_measurements() {
    let verifier = tdx::Verifier::new(
        include_bytes!("../image/fixtures/gcp-binding/intel-root.der"),
        include_bytes!("../image/fixtures/gcp-binding/collateral.json"),
    )
    .unwrap();
    let text = "617b2f3a51351b957f1f960638678293b5b4685e06bcdc340aa80cc858e57e9972476ed8bce5c1ea8e710cc8fbb2fb72cd066a2354548633b02644ec88abfb4b";
    let data = std::array::from_fn(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap());
    let mut evidence = evidence();
    // Historical fixture authentication only, never present freshness/issuance.
    let quote = verifier
        .authenticate_at(&evidence, data, 1_794_073_654)
        .await
        .unwrap();
    image_policy(&quote, &expected()).unwrap();
    for field in ["mrtd", "rtmr1", "rtmr2", "rtmr3", "firmware_sha384", "kind"] {
        let mut value = serde_json::to_value(expected()).unwrap();
        value[field] = "1".repeat(96).into();
        let expected = serde_json::from_value(value).unwrap();
        assert!(image_policy(&quote, &expected).is_err(), "{field}");
    }
    assert!(
        verifier
            .authenticate_at(&evidence, [0; 64], 1_794_073_654)
            .await
            .is_err()
    );
    evidence.report[640] ^= 1;
    assert!(
        verifier
            .authenticate_at(&evidence, data, 1_794_073_654)
            .await
            .is_err()
    );
}

#[tokio::test]
#[ignore = "contacts official Intel PCS; historical Quote, not fresh hardware or issuance"]
async fn official_intel_collateral_is_authenticated_and_reused_without_quote_caching() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("target/image")).unwrap();
    let config = fixture(root.path(), "");
    let text = "617b2f3a51351b957f1f960638678293b5b4685e06bcdc340aa80cc858e57e9972476ed8bce5c1ea8e710cc8fbb2fb72cd066a2354548633b02644ec88abfb4b";
    let data = std::array::from_fn(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap());
    let quote = tokio::time::timeout(
        Duration::from_secs(90),
        config.authenticate(&evidence(), data),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        quote.claims().earliest_expiration_date
            > u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap()
    );
    let directory = root.path().join("target/image/collateral");
    let files = std::fs::read_dir(&directory)
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(files.len(), 1);
    let path = files[0].path();
    let written = std::fs::metadata(&path).unwrap().modified().unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let saved: dcap_qvl::QuoteCollateralV3 = serde_json::from_slice(&bytes).unwrap();
    assert!(saved.pck_certificate_chain.is_some());
    config.authenticate(&evidence(), data).await.unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().modified().unwrap(),
        written
    );
    let mut tampered = evidence();
    tampered.report[640] ^= 1;
    assert!(config.authenticate(&tampered, data).await.is_err());
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    if let Some(directory) = std::env::var_os("NODEKIT_TEST_NETWORK_RECORDS") {
        let directory = std::path::Path::new(&directory);
        std::fs::create_dir_all(directory).unwrap();
        std::fs::write(directory.join("intel-collateral.json"), &bytes).unwrap();
        std::fs::write(directory.join("intel-receipt.json"), serde_json::to_vec(&serde_json::json!({
            "collateral_sha256": format!("{:x}", Sha256::digest(&bytes)),
            "root_sha256": format!("{:x}", Sha256::digest(INTEL_ROOT)),
            "quote_sha256": format!("{:x}", Sha256::digest(evidence().report)),
            "authenticated_at": time::OffsetDateTime::now_utc().unix_timestamp(),
            "expires": quote.claims().earliest_expiration_date,
            "cache_reused": true, "tampered_quote_rejected": true, "fresh_hardware_quote": false,
        })).unwrap()).unwrap();
    }
    println!(
        "official PCS collateral SHA-256={:x}; authenticated expiry={}; cache unchanged after tampered Quote; no fresh hardware claim",
        Sha256::digest(&bytes),
        quote.claims().earliest_expiration_date
    );
}

#[tokio::test]
async fn invalid_binding_is_rejected_before_collateral_access() {
    let root = tempfile::tempdir().unwrap();
    let config = fixture(root.path(), "");
    assert!(
        config
            .authenticate(&evidence(), [0; 64])
            .await
            .err()
            .unwrap()
            .to_string()
            .contains("REPORTDATA mismatch")
    );
    assert!(!root.path().join("target").exists());
}
