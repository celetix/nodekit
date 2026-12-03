//! Explicit live qualification against independently derived artifact expectations.
//! These witnesses never assign Nodes, sign certificates or approve CLI images.
use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hyper::{Request, StatusCode, body::Bytes, header};
use nodekit::{
    certificate::{self, Certificate},
    https::{self, Certificates, Connection},
    providers::gcp::expected::Expected,
    verification::{self, Evidence, EvidenceBody, Verifier as _, tdx},
};
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};
use serde_json::json;

fn identity() -> Result<Certificates, https::Error> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    Certificates::new(&key, Certificate::create_self_signed(&key, true)?)
}

fn address(role: &str) -> Result<SocketAddr, https::Error> {
    Ok(std::env::var(format!("NODEKIT_TEST_{}_ADDRESS", role.to_uppercase()))?.parse()?)
}

fn expectations(role: &str, output: &Path) -> Result<Expected, https::Error> {
    let directory = PathBuf::from(std::env::var("NODEKIT_TEST_GCP_EXPECTATIONS")?);
    let record: serde_json::Value =
        serde_json::from_slice(&fs::read(directory.join(format!("{role}.json")))?)?;
    assert_eq!(record["target"], role);
    assert_eq!(record["approved"], false);
    let expected: Expected = serde_json::from_value(record["expected"].clone())?;
    expected.measurements()?;
    fs::write(
        output.join("artifact.json"),
        serde_json::to_vec_pretty(&record)?,
    )?;
    Ok(expected)
}

async fn read_evidence(
    connection: &mut Connection,
    role: &str,
    nonce: &[u8; 32],
    output: &Path,
) -> Result<EvidenceBody, https::Error> {
    let mut request = Request::builder()
        .method("POST")
        .uri("https://nodekit/attestation")
        .header(header::CONTENT_TYPE, "application/json");
    if role == "ca" {
        // Deliberately synthetic: this witness checks binding/encoding, not a live account.
        request = request.header(
            header::AUTHORIZATION,
            nodekit::session::bearer_header("witness-fixture-key").unwrap(),
        );
    }
    let response = connection
        .request(
            request.body(())?,
            Bytes::from(serde_json::to_vec(
                &json!({"nonce":URL_SAFE_NO_PAD.encode(nonce)}),
            )?),
            768 * 1024,
        )
        .await?;
    fs::write(output, response.body())?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
    assert!(!response.headers().contains_key(header::CONTENT_ENCODING));
    if role == "ca" {
        Ok(nodekit::session::parse_evidence(response.body())?.0)
    } else {
        EvidenceBody::parse(response.body())
    }
}

async fn attest(
    role: &str,
    output: &Path,
    identity: &Certificates,
) -> Result<Vec<u8>, https::Error> {
    let root = output.join(role);
    fs::create_dir(&root)?;
    let expected = expectations(role, &root)?;
    let revision = std::env::var(format!(
        "NODEKIT_TEST_{}_REVISION",
        role.to_ascii_uppercase()
    ))
    .or_else(|_| std::env::var("NODEKIT_TEST_EXPECTED_REVISION"))?;
    let address = address(role)?;
    let mut connection = if role == "ca" {
        Connection::connect_ca(address).await?
    } else {
        Connection::connect(address, identity).await?
    };
    let spki = connection.spki().to_vec();
    fs::write(root.join("spki.der"), &spki)?;
    if role == "ca" {
        let denied = connection
            .request(
                Request::builder()
                    .uri("https://nodekit/node")
                    .header("x-forwarded-for", "127.0.0.1")
                    .body(())?,
                Bytes::new(),
                1024,
            )
            .await?;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    }
    let mut previous_report = None;
    let mut previous_data = None;
    for index in 0..2 {
        let nonce = certificate::entropy::<32>()?;
        let data = nodekit::attestation::report_data(&nonce, &spki);
        let body = read_evidence(
            &mut connection,
            role,
            &nonce,
            &root.join(format!("response-{index}.json")),
        )
        .await?;
        assert_eq!(body.provider, "gcp");
        assert_eq!(body.revision, revision);
        assert_eq!(body.manifest.as_bytes(), nodekit::MANIFEST);
        let evidence = Evidence {
            report: body.report,
            auxiliary: body.auxiliary,
        };
        assert_eq!(
            evidence.report.get(..2),
            Some(4u16.to_le_bytes().as_slice())
        );
        tdx::Verifier::check_evidence(&evidence, data)?;
        let wrong_data = nodekit::attestation::report_data(&nonce, b"wrong TLS SPKI");
        assert!(tdx::Verifier::check_evidence(&evidence, wrong_data).is_err());
        if let Some(old) = previous_data {
            assert!(tdx::Verifier::check_evidence(&evidence, old).is_err());
        }
        if let Some(old) = &previous_report {
            assert_ne!(&evidence.report, old);
        }
        let collateral = verification::fetch_intel_collateral(&evidence, data).await?;
        fs::write(root.join(format!("collateral-{index}.json")), &collateral)?;
        let verifier = tdx::Verifier::new(verification::INTEL_ROOT, &collateral)?;
        let quote = verifier.authenticate(&evidence, data).await?;
        fs::write(
            root.join(format!("claims-{index}.json")),
            serde_json::to_vec_pretty(quote.claims())?,
        )?;
        verification::check_gcp_measurements(&quote, &expected)?;
        let mut wrong = expected.clone();
        wrong.rtmr2 = "0".repeat(96);
        assert!(verification::check_gcp_measurements(&quote, &wrong).is_err());
        assert!(verification::gcp_tcb_allowed(&quote));
        fs::write(
            root.join(format!("proof-{index}.json")),
            serde_json::to_vec_pretty(&json!({
                "role":role,"address":address,"revision":revision,"nonce":nonce,"report_data":data.as_slice(),
                "verified_at":time::OffsetDateTime::now_utc().unix_timestamp(),
                "hardware_authenticated":true,"independent_measurements_match":true,
                "tcb_allowed":true,"wrong_spki_rejected":true,"previous_nonce_rejected":index>0,
                "wrong_measurements_rejected":true,"CA_approved":false,
                "witness_assigns_nodes":false,"witness_issues_certificates":false,
            }))?,
        )?;
        previous_report = Some(evidence.report);
        previous_data = Some(data);
    }
    Ok(spki)
}

#[tokio::test]
#[ignore = "requires explicit live GCP addresses and independently derived artifact expectations"]
async fn fresh_ca_and_node_quotes_match_independent_artifacts() -> Result<(), https::Error> {
    assert_eq!(std::env::var("NODEKIT_TEST_LIVE_GCP")?.as_str(), "1");
    let output = PathBuf::from(std::env::var("NODEKIT_TEST_GCP_OUTPUT")?);
    fs::create_dir(&output)?;
    let identity = identity()?;
    tokio::time::timeout(Duration::from_secs(120), async {
        attest("node", &output, &identity).await?;
        attest("ca", &output, &identity).await?;
        Ok::<(), https::Error>(())
    })
    .await??;
    Ok(())
}

#[tokio::test]
#[ignore = "requires live GCP appliances and a captured CA-issued Node certificate"]
async fn ca_issued_node_certificate_reconnects_with_attested_keys() -> Result<(), https::Error> {
    assert_eq!(std::env::var("NODEKIT_TEST_LIVE_GCP")?.as_str(), "1");
    let inputs = PathBuf::from(std::env::var("NODEKIT_TEST_ISSUED_INPUTS")?);
    let output = PathBuf::from(std::env::var("NODEKIT_TEST_GCP_OUTPUT")?);
    fs::create_dir(&output)?;
    let identity = identity()?;
    tokio::time::timeout(Duration::from_secs(120), async {
        // Fresh challenges in THIS process; disk evidence is output only, never
        // an authorization/trust cache or a replacement for new appraisal.
        let node_spki = attest("node", &output, &identity).await?;
        let ca_spki = attest("ca", &output, &identity).await?;
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let issuer = Certificate::verify_self_signed(&fs::read(inputs.join("ca.der"))?, true, now)?;
        assert_eq!(issuer.spki(), ca_spki);
        let leaf = Certificate::verify_issued(
            &fs::read(inputs.join("node.der"))?, &issuer, &node_spki, now,
        )?;
        assert!(leaf.not_after() > now + certificate::RENEW_SECONDS);
        assert!(leaf.not_after() <= now + certificate::LEAF_SECONDS);
        let mut connection = Connection::connect_issued(address("node")?, &issuer, &leaf, &identity).await?;
        assert_eq!(connection.spki(), leaf.spki());
        let response = connection.request(
            Request::builder().method("HEAD").uri("https://nodekit/cert").body(())?,
            Bytes::new(), 0,
        ).await?;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        fs::write(output.join("issued-proof.json"), serde_json::to_vec_pretty(&json!({
            "verified_at":now,"not_after":leaf.not_after(),"issuer_sni":certificate::issuer_sni(issuer.spki()),
            "issuer_matches_fresh_attested_CA":true,"leaf_matches_fresh_attested_Node":true,
            "issued_tls_and_protocol_confirmation":true,"possession_only_client":true,
            "production_leaf_limit":certificate::LEAF_SECONDS,"CA_approved":false,
        }))?)?;
        Ok::<(), https::Error>(())
    }).await??;
    Ok(())
}
