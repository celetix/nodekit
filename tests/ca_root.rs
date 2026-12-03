//! Native appliance-userspace fixture only. Its ordinary-file TSM must never
//! produce successful attestation. This is not a guest or hardware qualification.
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hyper::{Request, StatusCode, body::Bytes};
use nodekit::{certificate, https};

#[tokio::test]
#[ignore = "actual CA root in a disposable native mount/network/PID fixture"]
async fn ca_root_serves_profile_checked_tls_and_rejects_fixture_evidence() {
    assert_eq!(std::env::var("NODEKIT_TEST_CA_ROLE_ROOT").unwrap(), "1");
    let mut ca = https::Connection::connect_ca("127.0.0.1:443".parse().unwrap())
        .await
        .unwrap();
    let response = ca
        .request(
            Request::builder()
                .uri("https://nodekit/node")
                .body(())
                .unwrap(),
            Bytes::new(),
            16384,
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let value: serde_json::Value = serde_json::from_slice(response.body()).unwrap();
    assert_eq!(value["nodes"], serde_json::json!([]));
    let body =
        serde_json::to_vec(&serde_json::json!({ "nonce": URL_SAFE_NO_PAD.encode(certificate::entropy::<32>().unwrap()) }))
            .unwrap();
    let response = ca
        .request(
            Request::builder()
                .method("POST")
                .uri("https://nodekit/attestation")
                .header("content-type", "application/json")
                .header(
                    "authorization",
                    nodekit::session::bearer_header("fixture-key").unwrap(),
                )
                .body(())
                .unwrap(),
            Bytes::from(body),
            16384,
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let mut external = https::Connection::connect_ca("198.18.0.1:443".parse().unwrap())
        .await
        .unwrap();
    assert_eq!(ca.spki(), external.spki());
    let response = external
        .request(
            Request::builder()
                .uri("https://nodekit/node")
                .header("x-forwarded-for", "127.0.0.1")
                .body(())
                .unwrap(),
            Bytes::new(),
            0,
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    println!(
        "native CA role: profile-checked TLS/H2, loopback-only control, fixture attestation rejected; no CA approval"
    );
}
