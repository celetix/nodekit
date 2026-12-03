//! Native TLS fixture: only the evidence bytes and the preselected placement are synthetic.
use super::*;
use crate::{
    binding,
    session::{CaSessions, KeyFingerprint},
};
use sha2::{Digest as _, Sha256};

async fn control_connection(
    address: SocketAddr,
    identity: &Certificates,
    expected: &[u8],
    source: Option<std::net::IpAddr>,
) -> Connection {
    let (cert, client) = identity.client_identity().unwrap();
    let config = rustls::ClientConfig::builder_with_provider(transport_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(CaBootstrapVerifier))
        .with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(client)));
    let connection = if let Some(ip) = source {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(SocketAddr::new(ip, 0)).unwrap();
        Connection::handshake(
            Box::new(socket.connect(address).await.unwrap()),
            "nodekit".into(),
            config,
            Instant::now() + certificate_lifetime(cert.not_after()),
        )
        .await
        .unwrap()
    } else {
        Connection::open(address, "nodekit".into(), config, Some(cert.not_after()))
            .await
            .unwrap()
    };
    assert_eq!(connection.spki(), expected);
    connection
}

async fn assignment_server(
    store: Arc<Certificates>,
    mut node: Connection,
    leaf: Certificate,
) -> (SocketAddr, tokio::task::JoinHandle<Result<(), Error>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let config = ServerConfig::builder_with_provider(transport_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(Arc::new(ClientVerifier { mandatory: false }))
        .with_cert_resolver(Arc::new(certificates::Selection::new(Arc::clone(&store))));
    let sessions = Arc::new(CaSessions::default());
    let placement = Arc::new(binding::Placement::default());
    let worker = placement.clone();
    tokio::spawn(async move {
        worker
            .serve(&mut node, &leaf, Instant::now() + Duration::from_secs(120))
            .await
    });
    let task = tokio::spawn(serve_with_store(
        listener,
        config,
        move |req| {
            let sessions = sessions.clone();
            let placement = placement.clone();
            async move {
                if req.uri().path() == "/assign" {
                    let status = match binding::prepare(req, &sessions).await {
                        Ok((name, lease)) if name == "abcdef2345" => placement
                            .confirm(lease)
                            .await
                            .err()
                            .unwrap_or(StatusCode::NO_CONTENT),
                        Ok(_) => StatusCode::NOT_FOUND,
                        Err(s) => s,
                    };
                    return empty(status);
                }
                let exporter = req.extensions().get::<Arc<SessionExporter>>().unwrap();
                crate::evidence_response(
                    attestation::Evidence {
                        report: vec![1],
                        auxiliary: vec![],
                    },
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
        },
        Some(store),
    ));
    (address, task)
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
async fn key_release_requires_local_control_issuing_session_and_issuer_owned_connection() {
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
    let (address, server) = assignment_server(Arc::new(ca_identity), node_conn, leaf).await;
    let mut cli = Connection::connect_ca(address).await.unwrap();
    let (assign, meta) = issued(&mut cli).await;
    assert_eq!(
        post(&mut cli, "/assign", assign.clone()).await.status(),
        StatusCode::FORBIDDEN
    );
    if let Ok(source) = std::env::var("NODEKIT_TEST_CONTROL_PEER") {
        let mut remote = control_connection(
            address,
            &core_identity,
            ca.spki(),
            Some(source.parse().unwrap()),
        )
        .await;
        assert_eq!(
            post(&mut remote, "/assign", assign.clone()).await.status(),
            StatusCode::FORBIDDEN
        );
    }
    let mut core = control_connection(address, &core_identity, ca.spki(), None).await;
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
        assert!(response.body().is_empty());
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
