//! Native TLS fixture: only the evidence bytes and the preselected placement are synthetic.
use super::*;
use crate::{
    binding,
    session::{CaSessions, KeyFingerprint},
};
use sha2::{Digest as _, Sha256};

async fn remote_control_connection(
    address: SocketAddr,
    identity: &Certificates,
    expected: &[u8],
    source: std::net::IpAddr,
) -> Connection {
    let (cert, client) = identity.client_identity().unwrap();
    let config = rustls::ClientConfig::builder_with_provider(transport_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(CaBootstrapVerifier))
        .with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(client)));
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind(SocketAddr::new(source, 0)).unwrap();
    let connection = Connection::handshake(
        Box::new(socket.connect(address).await.unwrap()),
        "nodekit".into(),
        config,
        Instant::now() + certificate_lifetime(cert.not_after()),
    )
    .await
    .unwrap();
    assert_eq!(connection.spki(), expected);
    connection
}

async fn assignment_server(
    store: Arc<Certificates>,
    mut node: Connection,
    leaf: Certificate,
) -> (
    SocketAddr,
    SocketAddr,
    tokio::task::JoinHandle<Result<(), Error>>,
) {
    let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let private = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let attestation = public.local_addr().unwrap();
    let management = private.local_addr().unwrap();
    let sessions = Arc::new(CaSessions::default());
    let placement = Arc::new(binding::Placement::default());
    let worker = placement.clone();
    tokio::spawn(async move {
        worker
            .serve(&mut node, &leaf, Instant::now() + Duration::from_secs(120))
            .await
    });
    let control_sessions = Arc::clone(&sessions);
    let control = serve_on(
        private,
        Arc::clone(&store),
        ClientAuth::Possession,
        move |req| {
            let sessions = Arc::clone(&control_sessions);
            let placement = placement.clone();
            async move {
                if req.uri().path() != "/assign" {
                    return empty(StatusCode::NOT_FOUND);
                }
                let status = match binding::prepare(req, &sessions).await {
                    Ok((name, lease)) if name == "abcdef2345" => placement
                        .confirm(lease)
                        .await
                        .err()
                        .unwrap_or(StatusCode::NO_CONTENT),
                    Ok(_) => StatusCode::NOT_FOUND,
                    Err(s) => s,
                };
                binding::assign_response(status)
            }
        },
    );
    let evidence = serve_on(public, store, ClientAuth::None, move |req| {
        let sessions = Arc::clone(&sessions);
        async move {
            if req.uri().path() != "/attestation" {
                return empty(StatusCode::NOT_FOUND);
            }
            let exporter = req.extensions().get::<Arc<SessionExporter>>().unwrap();
            crate::evidence_response(
                attestation::Evidence {
                    // Header-only TDX v4 fixture for session framing, not appraisal.
                    report: vec![4, 0, 2, 0, 0x81, 0, 0, 0],
                    auxiliary: vec![],
                },
                &crate::BUILD,
                || {
                    sessions
                        .issue(
                            exporter,
                            KeyFingerprint::from_headers(req.headers())
                                .ok_or(StatusCode::UNAUTHORIZED)?,
                        )
                        .map(Some)
                },
            )
        }
    });
    let task = tokio::spawn(async move {
        tokio::try_join!(control, evidence)?;
        Ok(())
    });
    (attestation, management, task)
}

async fn issued(cli: &mut Connection) -> (serde_json::Value, crate::session::Metadata) {
    let evidence = cli
        .request(
            Request::post("https://nodekit/attestation")
                .header(header::AUTHORIZATION, "Bearer fixture-A")
                .body(())
                .unwrap(),
            Bytes::new(),
            768 * 1024,
        )
        .await
        .unwrap();
    let (_, session) = crate::session::parse_evidence(evidence.body()).unwrap();
    (
        serde_json::json!({"sessionId":URL_SAFE_NO_PAD.encode(session.id),"nodeId":"abcdef2345","apiKeyFingerprint":URL_SAFE_NO_PAD.encode(Sha256::digest(b"celetix/api-key-binding/v1\0fixture-A"))}),
        session,
    )
}

#[tokio::test]
async fn key_release_requires_possession_issuing_session_and_issuer_owned_connection() {
    let (ca_key, ca, ca_identity) = issuer();
    let (_, _, core_identity) = issuer();
    let (_, _, foreign_identity) = issuer();
    let node = server(false, transport_provider()).await;
    let leaf = ca
        .issue(
            &ca_key,
            &node.spki,
            OffsetDateTime::now_utc().unix_timestamp() + 3600,
        )
        .unwrap();
    let mut bootstrap = Connection::connect(node.address, &ca_identity)
        .await
        .unwrap();
    install(&mut bootstrap, &ca, &leaf).await;
    assert_eq!(
        post(&mut bootstrap, "/bind", serde_json::json!({}))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    let mut foreign = Connection::connect_issued(node.address, &ca, &leaf, &foreign_identity)
        .await
        .unwrap();
    assert_eq!(
        post(&mut foreign, "/bind", serde_json::json!({}))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    let node_conn = Connection::connect_issued(node.address, &ca, &leaf, &ca_identity)
        .await
        .unwrap();
    let mut verify_key = Connection::connect_issued(node.address, &ca, &leaf, &ca_identity)
        .await
        .unwrap();
    let (attestation, management, server) =
        assignment_server(Arc::new(ca_identity), node_conn, leaf).await;
    let mut cli = Connection::connect_ca(attestation).await.unwrap();
    let (assign, meta) = issued(&mut cli).await;
    assert_eq!(
        post(&mut cli, "/assign", assign.clone()).await.status(),
        StatusCode::NOT_FOUND
    );
    if let Ok(source) = std::env::var("NODEKIT_TEST_CONTROL_PEER") {
        let mut remote = remote_control_connection(
            management,
            &core_identity,
            ca.spki(),
            source.parse().unwrap(),
        )
        .await;
        assert_eq!(
            post(&mut remote, "/assign", assign.clone()).await.status(),
            StatusCode::NO_CONTENT
        );
    }
    let mut core = Connection::connect_ca_management(management, &core_identity)
        .await
        .unwrap();
    assert_eq!(core.spki(), ca.spki());
    assert_eq!(core.peer_certificate(), cli.peer_certificate());
    reject_invalid_assignments(&mut core, &assign).await;
    let ack = post(&mut core, "/assign", assign.clone()).await;
    assert_eq!(ack.status(), StatusCode::NO_CONTENT);
    assert!(ack.body().is_empty());
    reject_invalid_assignments(&mut core, &assign).await;
    let count = node.bind_count.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(
        post(&mut core, "/assign", assign).await.status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        node.bind_count.load(std::sync::atomic::Ordering::Relaxed),
        count
    );
    confirm_installed_key(&mut verify_key, &cli, &meta).await;
    let renewed = ca
        .issue(
            &ca_key,
            &node.spki,
            OffsetDateTime::now_utc().unix_timestamp() + 7200,
        )
        .unwrap();
    node.store.install(&ca, renewed.der()).unwrap();
    assert_eq!(
        post(&mut core, "/assign", issued(&mut cli).await.0)
            .await
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    server.abort();
}

async fn reject_invalid_assignments(core: &mut Connection, assign: &serde_json::Value) {
    let mut wrong = assign.clone();
    wrong["apiKeyFingerprint"] = URL_SAFE_NO_PAD
        .encode(Sha256::digest(b"celetix/api-key-binding/v1\0fixture-B"))
        .into();
    let mut absent = assign.clone();
    absent["sessionId"] = URL_SAFE_NO_PAD.encode([0u8; 32]).into();
    for unusable in [wrong, absent] {
        let response = post(core, "/assign", unusable).await;
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
        assert_eq!(response.body().as_ref(), br#"{"code":"session_expired"}"#);
    }
    for id in [
        "verified",
        "abcdef234",
        "abcdef23456",
        "2bcdef2345",
        "Abcdef2345",
        "abcde_2345",
        "abcdei2345",
    ] {
        let mut bad = assign.clone();
        bad["nodeId"] = id.into();
        assert_eq!(
            post(core, "/assign", bad).await.status(),
            StatusCode::BAD_REQUEST
        );
    }
    let mut extra = assign.clone();
    extra["key"] = true.into();
    assert_eq!(
        post(core, "/assign", extra).await.status(),
        StatusCode::BAD_REQUEST
    );
    let mut malformed = assign.clone();
    malformed["sessionId"] = serde_json::json!([0, 1]);
    assert_eq!(
        post(core, "/assign", malformed).await.status(),
        StatusCode::BAD_REQUEST
    );
}

async fn confirm_installed_key(
    connection: &mut Connection,
    cli: &Connection,
    meta: &crate::session::Metadata,
) {
    let key = cli.session_root(meta).unwrap().data_key(&meta.id).unwrap();
    let mut body = serde_json::json!({"sessionId":URL_SAFE_NO_PAD.encode(meta.id),"key":URL_SAFE_NO_PAD.encode(*key),"validUntil":OffsetDateTime::now_utc().unix_timestamp()+300});
    assert_eq!(
        post(connection, "/bind", body.clone()).await.status(),
        StatusCode::NO_CONTENT
    );
    body["key"] = URL_SAFE_NO_PAD.encode([0u8; 32]).into();
    assert_eq!(
        post(connection, "/bind", body).await.status(),
        StatusCode::CONFLICT
    );
}
