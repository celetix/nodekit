//! Shared CA/Nodekit server logic: routing, request validation and responses.
//! Transport and attestation binding remain separate modules.

use std::{sync::Arc, time::Duration};

use ::attestation::{Evidence, tdx::Attester};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Body, Bytes, Incoming},
    header,
};
use rcgen::KeyPair;

pub mod attestation;
pub mod binding;
pub mod certificate;
pub mod https;
pub mod model;
pub mod providers;
pub mod session;
mod task;
pub mod verification;
mod wire;
#[cfg(target_os = "linux")]
pub mod worker;

/// Exact manifest bytes captured and staged by the image runtime producer.
pub const MANIFEST: &[u8] = include_bytes!("../manifest.toml");
/// Build-selected provider, not runtime environment or evidence-derived identity.
pub const PROVIDER: &str = env!("NODEKIT_PROVIDER");
/// Nodekit repository revision; the image builder currently supplies a test placeholder.
pub const REVISION: &str = env!("NODEKIT_REVISION");

/// Canonical platform-issued Node ID accepted by both CA assignment endpoints.
#[must_use]
pub fn valid_node_id(id: &str) -> bool {
    const LETTERS: &[u8] = b"abcdefghjkmnpqrstvwxyz";
    let b = id.as_bytes();
    b.len() == 10
        && LETTERS.contains(&b[0])
        && b[1..]
            .iter()
            .all(|c| LETTERS.contains(c) || (b'2'..=b'9').contains(c))
}

/// Run the node endpoint with owned process resources.
///
/// # Errors
/// Returns TLS, runtime or listener initialization failures.
pub fn run(
    key: KeyPair,
    attester: Attester,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let bootstrap = certificate::Certificate::create_self_signed(&key, false)?;
    let certificates = Arc::new(https::Certificates::new(&key, bootstrap)?);
    let bindings = Arc::new(binding::Bindings::default());
    let tasks = task::Tasks::load()?;
    https::run_with_certificates(
        key,
        Arc::clone(&certificates),
        https::ClientAuth::Possession,
        move |key| {
            let state = Arc::new((key, attester, certificates, bindings, tasks));
            move |request| {
                let state = Arc::clone(&state);
                async move {
                    if request.uri().path() == "/task" {
                        return state.4.handle(request, &state.2, &state.3).await;
                    }
                    let response = match request.uri().path() {
                        "/bind" => state.3.handle(request, &state.2).await,
                        "/cert" => certificate_response(request, &state.2, state.4.model()).await,
                        _ => handle(request, &state.0, &state.1).await,
                    };
                    response.map(task::full)
                }
            }
        },
    )
}

/// Node-only installation routes. Certificate storage proves issuer-key
/// possession in that issuer's namespace; it grants no management permission.
/// The CA binary intentionally does not expose these routes.
pub async fn handle_node(
    request: Request<Incoming>,
    key: &KeyPair,
    attester: &Attester,
    certificates: &https::Certificates,
) -> Response<Full<Bytes>> {
    if request.uri().path() == "/cert" {
        return certificate_response(request, certificates, None).await;
    }
    handle(request, key, attester).await
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CertificateBody {
    #[serde(with = "wire")]
    issuer: Vec<u8>,
    #[serde(with = "wire")]
    certificate: Vec<u8>,
}

async fn certificate_response(
    request: Request<Incoming>,
    store: &https::Certificates,
    model: Option<&str>,
) -> Response<Full<Bytes>> {
    const LIMIT: usize = 24 * 1024;

    if request.uri().query().is_some() {
        return https::empty(StatusCode::BAD_REQUEST);
    }
    if request.method() == Method::HEAD && request.uri().path() == "/cert" {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        let mut response = https::empty(StatusCode::NO_CONTENT);
        if let Some(model) = model
            && request
                .extensions()
                .get::<Arc<https::TlsContext>>()
                .and_then(|c| c.current_issued(store))
                .is_some()
        {
            response.headers_mut().insert(
                "nodekit-generate-model",
                header::HeaderValue::from_str(&URL_SAFE_NO_PAD.encode(model))
                    .expect("base64url header"),
            );
        }
        return response;
    }
    if request.method() != Method::POST {
        let mut response = https::empty(StatusCode::METHOD_NOT_ALLOWED);
        let allow = "POST, HEAD";
        response
            .headers_mut()
            .insert(header::ALLOW, header::HeaderValue::from_static(allow));
        return response;
    }
    let Some(context) = request
        .extensions()
        .get::<Arc<https::TlsContext>>()
        .cloned()
    else {
        return https::empty(StatusCode::FORBIDDEN);
    };
    let mut types = request.headers().get_all(header::CONTENT_TYPE).iter();
    if !types
        .next()
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"application/json"))
        || types.next().is_some()
        || request.headers().contains_key(header::CONTENT_ENCODING)
    {
        return https::empty(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    if request.body().size_hint().lower() > LIMIT as u64 {
        return https::empty(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let body = match tokio::time::timeout(
        Duration::from_secs(5),
        Limited::new(request.into_body(), LIMIT).collect(),
    )
    .await
    {
        Ok(Ok(body)) => body.to_bytes(),
        Ok(Err(error)) => {
            return https::empty(if error.is::<LengthLimitError>() {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            });
        }
        Err(_) => return https::empty(StatusCode::REQUEST_TIMEOUT),
    };
    if !store.admit() {
        return https::empty(StatusCode::TOO_MANY_REQUESTS);
    }
    let Ok(body) = serde_json::from_slice::<CertificateBody>(&body) else {
        return https::empty(StatusCode::BAD_REQUEST);
    };
    https::empty(
        if context
            .install(store, &body.issuer, &body.certificate)
            .is_ok()
        {
            StatusCode::NO_CONTENT
        } else {
            StatusCode::BAD_REQUEST
        },
    )
}

/// Routes requests for both binaries using their own process key and attester.
/// Supply the same key used by the HTTPS server. Evidence is not role or image
/// approval; challenge freshness and measurement/TCB policy belong to the verifier.
/// Native evidence is transmitted unchanged; no provider-specific data gate or
/// interpretation belongs in this router.
pub async fn handle(
    request: Request<Incoming>,
    key: &KeyPair,
    attester: &Attester,
) -> Response<Full<Bytes>> {
    handle_evidence(request, key, attester, || Ok(None)).await
}

/// CA-only response extension. Issue metadata only after valid native evidence;
/// Node and method/error paths never invoke the issuer.
pub async fn handle_ca(
    mut request: Request<Incoming>,
    key: &KeyPair,
    attester: &Attester,
    sessions: &Arc<session::CaSessions>,
) -> Response<Full<Bytes>> {
    if request.method() != Method::POST || request.uri().path() != "/attestation" {
        return handle(request, key, attester).await;
    }
    let Some(fingerprint) = session::KeyFingerprint::from_headers(request.headers()) else {
        let mut response = https::empty(StatusCode::UNAUTHORIZED);
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            header::HeaderValue::from_static("Bearer"),
        );
        return response;
    };
    request.headers_mut().remove(header::AUTHORIZATION);
    let exporter = request
        .extensions()
        .get::<Arc<session::SessionExporter>>()
        .cloned();
    handle_evidence(request, key, attester, || {
        let exporter = exporter
            .as_deref()
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
        sessions.issue(exporter, fingerprint).map(Some)
    })
    .await
}

async fn handle_evidence(
    request: Request<Incoming>,
    key: &KeyPair,
    attester: &Attester,
    issue: impl FnOnce() -> Result<Option<session::Metadata>, StatusCode>,
) -> Response<Full<Bytes>> {
    match (request.method(), request.uri().path()) {
        (&Method::POST, "/attestation") => attest(request, key, attester, issue).await,
        (_, "/attestation") => {
            let mut response = https::empty(StatusCode::METHOD_NOT_ALLOWED);
            response
                .headers_mut()
                .insert(header::ALLOW, header::HeaderValue::from_static("POST"));
            response
        }
        _ => https::empty(StatusCode::NOT_FOUND),
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AttestationBody {
    #[serde(deserialize_with = "wire::deserialize_array")]
    nonce: [u8; 32],
}

const MANIFEST_LIMIT: usize = 64 * 1024;
const RESPONSE_LIMIT: usize = 768 * 1024;

#[derive(serde::Serialize)]
struct AttestationView {
    provider: &'static str,
    revision: &'static str,
    manifest: &'static str,
    #[serde(serialize_with = "wire::serialize")]
    report: Vec<u8>,
    #[serde(serialize_with = "wire::serialize")]
    auxiliary: Vec<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    session: Option<session::Metadata>,
}

impl AttestationView {
    fn new(evidence: Evidence) -> Option<Self> {
        if PROVIDER.is_empty()
            || PROVIDER.len() > 64
            || REVISION.is_empty()
            || REVISION.len() > 40
            || evidence.report.is_empty()
            || evidence.report.len() > 16 * 1024
            || evidence.auxiliary.len() > 64 * 1024
        {
            return None;
        }
        // Attester owns native parsing. These are build candidates, not a
        // format selector or authenticated approval of this process/image.
        Some(Self {
            provider: PROVIDER,
            revision: REVISION,
            manifest: manifest_text(MANIFEST)?,
            report: evidence.report,
            auxiliary: evidence.auxiliary,
            session: None,
        })
    }
}

fn manifest_text(bytes: &[u8]) -> Option<&str> {
    if bytes.is_empty() || bytes.len() > MANIFEST_LIMIT {
        return None;
    }
    // No lossy decoding, TOML reserialization or newline normalization.
    std::str::from_utf8(bytes).ok()
}

#[cfg(test)]
fn attestation_response(evidence: Evidence) -> Response<Full<Bytes>> {
    evidence_response(evidence, || Ok(None))
}

fn evidence_response(
    evidence: Evidence,
    issue: impl FnOnce() -> Result<Option<session::Metadata>, StatusCode>,
) -> Response<Full<Bytes>> {
    let Some(mut view) = AttestationView::new(evidence) else {
        return https::empty(StatusCode::INTERNAL_SERVER_ERROR);
    };
    view.session = match issue() {
        Ok(session) => session,
        Err(status) => return https::empty(status),
    };
    match serde_json::to_vec(&view) {
        Ok(body) if body.len() <= RESPONSE_LIMIT => {
            let mut response = Response::new(Full::new(Bytes::from(body)));
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                header::HeaderValue::from_static("application/json"),
            );
            response
        }
        _ => https::empty(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

async fn attest(
    request: Request<Incoming>,
    key: &KeyPair,
    attester: &Attester,
    issue: impl FnOnce() -> Result<Option<session::Metadata>, StatusCode>,
) -> Response<Full<Bytes>> {
    const BODY_LIMIT: usize = 512;

    // The wire contract uses one bare application/json type, without encodings.
    let mut types = request.headers().get_all(header::CONTENT_TYPE).iter();
    if !types
        .next()
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"application/json"))
        || types.next().is_some()
        || request.headers().contains_key(header::CONTENT_ENCODING)
    {
        return https::empty(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    if request.body().size_hint().lower() > BODY_LIMIT as u64 {
        return https::empty(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let body = match tokio::time::timeout(
        Duration::from_secs(5),
        Limited::new(request.into_body(), BODY_LIMIT).collect(),
    )
    .await
    {
        Ok(Ok(body)) => body.to_bytes(),
        Ok(Err(error)) => {
            return https::empty(if error.is::<LengthLimitError>() {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            });
        }
        Err(_) => return https::empty(StatusCode::REQUEST_TIMEOUT),
    };
    let Ok(body) = serde_json::from_slice::<AttestationBody>(&body) else {
        return https::empty(StatusCode::BAD_REQUEST);
    };

    let Ok(Ok(evidence)) = tokio::time::timeout(
        Duration::from_secs(5),
        attestation::attest(&body.nonce, key, attester),
    )
    .await
    else {
        // Cancellation does not stop kernel I/O or release the worker permit.
        return https::empty(StatusCode::SERVICE_UNAVAILABLE);
    };

    evidence_response(evidence, issue)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    #[test]
    fn http_bodies_require_base64url_strings_not_byte_arrays() {
        let nonce = [255u8; 32];
        let value = serde_json::json!({"nonce": URL_SAFE_NO_PAD.encode(nonce)});
        assert_eq!(
            serde_json::from_value::<AttestationBody>(value)
                .unwrap()
                .nonce,
            nonce
        );
        for value in [
            serde_json::json!({"nonce": nonce}),
            serde_json::json!({"nonce": ""}),
            serde_json::json!({"nonce": URL_SAFE_NO_PAD.encode([0; 31])}),
            serde_json::json!({"nonce": URL_SAFE_NO_PAD.encode([0; 33])}),
            serde_json::json!({"nonce": format!("{}=", URL_SAFE_NO_PAD.encode(nonce))}),
        ] {
            assert!(serde_json::from_value::<AttestationBody>(value).is_err());
        }
        let valid = serde_json::json!({"issuer":"AP8", "certificate":"-_8"});
        let decoded: CertificateBody = serde_json::from_value(valid.clone()).unwrap();
        assert_eq!(decoded.issuer, [0, 255]);
        assert_eq!(decoded.certificate, [251, 255]);
        for field in ["issuer", "certificate"] {
            for value in [
                serde_json::json!([0, 255]),
                serde_json::json!("AP8="),
                serde_json::json!("+/8"),
            ] {
                let mut invalid = valid.clone();
                invalid[field] = value;
                assert!(serde_json::from_value::<CertificateBody>(invalid).is_err());
            }
        }
    }

    const TDX_V4: &[u8] =
        include_bytes!("../crates/attestation/tests/fixtures/attestation/tdx-quote.bin");
    const TDX_V5: &[u8] =
        include_bytes!("../crates/attestation/tests/fixtures/attestation/tdx-v5-quote.bin");
    const SNP_V3: &[u8] = include_bytes!(
        "../crates/attestation/tests/fixtures/attestation/snp-milan-attestation_report.bin"
    );
    const SNP_V5: &[u8] = include_bytes!(
        "../crates/attestation/tests/fixtures/attestation/snp-turin-attestation_report.bin"
    );

    #[tokio::test]
    async fn response_adds_exact_build_inputs_without_changing_evidence_bytes() {
        // Header-only v4 variant for serialization, not a signed v4 fixture.
        let mut snp_v4 = SNP_V3.to_vec();
        snp_v4[..4].copy_from_slice(&4u32.to_le_bytes());
        // Serialization fixtures only: provider approval/native verification
        // remain separate. The HTTP envelope does not infer a platform.
        for report in [TDX_V4, TDX_V5, SNP_V3, snp_v4.as_slice(), SNP_V5] {
            let evidence = Evidence {
                report: report.to_vec(),
                // Preserve auxiliary bytes without interpreting or trusting them.
                auxiliary: vec![0, 127, 255],
            };
            let response = attestation_response(evidence.clone());
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert!(body.len() <= RESPONSE_LIMIT);
            let actual: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(actual["manifest"].as_str().unwrap().as_bytes(), MANIFEST);
            assert_eq!(
                actual,
                serde_json::json!({
                    "provider": PROVIDER,
                    "revision": REVISION,
                    "manifest": std::str::from_utf8(MANIFEST).unwrap(),
                    "report": URL_SAFE_NO_PAD.encode(&evidence.report),
                    "auxiliary": URL_SAFE_NO_PAD.encode(&evidence.auxiliary),
                }),
            );
            let decoded = verification::EvidenceBody::parse(&body).unwrap();
            assert_eq!(decoded.report, evidence.report);
            assert_eq!(decoded.auxiliary, evidence.auxiliary);
        }
    }

    #[tokio::test]
    async fn native_quote_response_does_not_require_acpi_or_provider_data() {
        let response = attestation_response(Evidence {
            report: TDX_V4.to_vec(),
            auxiliary: Vec::new(),
        });
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 5);
        assert_eq!(value["auxiliary"], "");
        assert_eq!(value["report"], URL_SAFE_NO_PAD.encode(TDX_V4));
    }

    #[test]
    fn manifest_round_trip_preserves_utf8_escaping_and_line_endings() {
        let bytes = "# 원문\r\nname = \"a\\\\b\"\r\n# tab:\t\n".as_bytes();
        let text = manifest_text(bytes).unwrap();
        let encoded = serde_json::to_vec(text).unwrap();
        let decoded: String = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded.as_bytes(), bytes);
        assert!(manifest_text(&[]).is_none());
        assert!(manifest_text(&[0xff]).is_none());
        assert!(manifest_text(&vec![b'a'; MANIFEST_LIMIT]).is_some());
        assert!(manifest_text(&vec![b'a'; MANIFEST_LIMIT + 1]).is_none());
    }

    #[test]
    fn worst_case_json_escaping_fits_the_response_limit() {
        // Bounds test, not a valid manifest/quote or successful attestation.
        let manifest = "\u{0001}".repeat(MANIFEST_LIMIT);
        let value = serde_json::json!({
            "provider": "\u{0001}".repeat(64),
            "revision": "\u{0001}".repeat(40),
            "manifest": manifest_text(manifest.as_bytes()).unwrap(),
            "report": URL_SAFE_NO_PAD.encode(vec![255u8; 16 * 1024]),
            "auxiliary": URL_SAFE_NO_PAD.encode(vec![255u8; 64 * 1024]),
        });
        assert!(serde_json::to_vec(&value).unwrap().len() <= RESPONSE_LIMIT);
    }

    #[test]
    fn ca_does_not_issue_on_invalid_evidence_or_downgrade_on_issuance_failure() {
        let failed = evidence_response(
            Evidence {
                report: vec![],
                auxiliary: vec![],
            },
            || panic!("issued before evidence validation"),
        );
        assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let full = evidence_response(
            Evidence {
                report: vec![1],
                auxiliary: vec![],
            },
            || Err(StatusCode::SERVICE_UNAVAILABLE),
        );
        assert_eq!(full.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn oversized_or_empty_evidence_is_not_serialized() {
        for evidence in [
            Evidence {
                report: Vec::new(),
                auxiliary: Vec::new(),
            },
            Evidence {
                report: vec![0; 16 * 1024 + 1],
                auxiliary: Vec::new(),
            },
            Evidence {
                report: TDX_V4.to_vec(),
                auxiliary: vec![0; 64 * 1024 + 1],
            },
        ] {
            let response = attestation_response(evidence);
            assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
            assert!(!response.headers().contains_key(header::CONTENT_TYPE));
            assert!(
                response
                    .into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .is_empty()
            );
        }
    }
}
