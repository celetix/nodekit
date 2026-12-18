use super::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PublicKeyData, SubjectPublicKeyInfo,
};

struct Server {
    address: SocketAddr,
    spki: Vec<u8>,
    store: Arc<Certificates>,
    bind_count: Arc<std::sync::atomic::AtomicUsize>,
    task: tokio::task::JoinHandle<Result<(), Error>>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn server(ca: bool, provider: Arc<rustls::crypto::CryptoProvider>) -> Server {
    service_server(ca, provider, None).await
}

async fn service_server(
    ca: bool,
    provider: Arc<rustls::crypto::CryptoProvider>,
    tasks: Option<crate::task::Tasks>,
) -> Server {
    #[cfg(all(target_os = "linux", feature = "fs-verity"))]
    let management = tasks
        .as_ref()
        .map(|_| crate::state::runtime::Management::fixture());
    let tasks = tasks.map(Arc::new);
    let bindings = (!ca).then(|| Arc::new(crate::binding::Bindings::default()));
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let spki = key.subject_public_key_info();
    let store = Arc::new(
        Certificates::new(&key, Certificate::create_self_signed(&key, ca).unwrap()).unwrap(),
    );
    let builder = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap();
    let builder = if ca {
        builder.with_no_client_auth()
    } else {
        builder.with_client_cert_verifier(Arc::new(ClientVerifier))
    };
    let config =
        builder.with_cert_resolver(Arc::new(certificates::Selection::new(Arc::clone(&store))));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let serving = Arc::clone(&store);
    let bind_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = Arc::clone(&bind_count);
    let task = tokio::spawn(serve_with_store(
        listener,
        config,
        move |request| {
            let serving = Arc::clone(&serving);
            let bindings = bindings.clone();
            let counter = Arc::clone(&counter);
            let tasks = tasks.clone();
            #[cfg(all(target_os = "linux", feature = "fs-verity"))]
            let management = management.clone();
            async move {
                #[cfg(all(target_os = "linux", feature = "fs-verity"))]
                if request.uri().path() == "/state"
                    && let Some(manager) = management
                {
                    return manager
                        .handle(request, &serving)
                        .await
                        .map(crate::task::full);
                }
                if request.uri().path() == "/task"
                    && let (Some(tasks), Some(bindings)) = (tasks.as_ref(), bindings.as_ref())
                {
                    return tasks.handle(request, &serving, bindings).await;
                }
                if request.uri().path() == "/bind"
                    && let Some(bindings) = bindings
                {
                    counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    return bindings
                        .handle(request, &serving)
                        .await
                        .map(crate::task::full);
                }
                if request.uri().path() == "/cert" {
                    crate::certificate_response(request, &serving)
                        .await
                        .map(crate::task::full)
                } else {
                    empty(StatusCode::NOT_FOUND).map(crate::task::full)
                }
            }
        },
        Some(Arc::clone(&store)),
    ));
    Server {
        address,
        spki,
        store,
        bind_count,
        task,
    }
}

#[path = "binding_exchange.rs"]
mod binding_exchange;
#[cfg(unix)]
#[path = "task_exchange.rs"]
mod task_exchange;

fn issuer() -> (KeyPair, Certificate, Certificates) {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = Certificate::create_self_signed(&key, true).unwrap();
    let store = Certificates::new(&key, cert.clone()).unwrap();
    (key, cert, store)
}

async fn post(
    connection: &mut Connection,
    path: &str,
    value: serde_json::Value,
) -> Response<Bytes> {
    connection
        .request(
            Request::builder()
                .method("POST")
                .uri(format!("https://nodekit{path}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(())
                .unwrap(),
            Bytes::from(serde_json::to_vec(&value).unwrap()),
            2048,
        )
        .await
        .unwrap()
}

async fn install(connection: &mut Connection, issuer: &Certificate, leaf: &Certificate) {
    assert_eq!(
        post(
            connection,
            "/cert",
            serde_json::json!({
                "issuer":URL_SAFE_NO_PAD.encode(issuer.der()), "certificate":URL_SAFE_NO_PAD.encode(leaf.der())
            })
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn two_unregistered_issuers_install_over_mtls_and_select_independently_by_sni() {
    let server = server(false, transport_provider()).await;
    let (a_key, a, a_identity) = issuer();
    let (b_key, b, b_identity) = issuer();
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let a_leaf = a.issue(&a_key, &server.spki, now + 900).unwrap();
    let b_leaf = b.issue(&b_key, &server.spki, now + 3600).unwrap();
    let missing = Connection::connect_issued(server.address, &a, &a_leaf, &a_identity)
        .await
        .err()
        .unwrap();
    assert!(needs_reappraisal(&missing));
    let offline = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = offline.local_addr().unwrap();
    drop(offline);
    let transport = Connection::connect_issued(address, &a, &a_leaf, &a_identity)
        .await
        .err()
        .unwrap();
    assert!(!needs_reappraisal(&transport));
    let mut bootstrap = Connection::connect(server.address, &a_identity)
        .await
        .unwrap();
    install(&mut bootstrap, &a, &a_leaf).await;
    let mut other = Connection::connect(server.address, &b_identity)
        .await
        .unwrap();
    install(&mut other, &b, &b_leaf).await;
    let mut a_connection = Connection::connect_issued(server.address, &a, &a_leaf, &a_identity)
        .await
        .unwrap();
    let b_connection = Connection::connect_issued(server.address, &b, &b_leaf, &b_identity)
        .await
        .unwrap();
    assert_eq!(a_connection.spki(), b_connection.spki());
    assert_ne!(a_connection.leaf, b_connection.leaf);
    assert!(
        Connection::connect_issued(server.address, &b, &a_leaf, &b_identity)
            .await
            .is_err()
    );
    assert_eq!(
        post(
            &mut a_connection,
            "/cert",
            serde_json::json!({
                "issuer":URL_SAFE_NO_PAD.encode(a.der()), "certificate":URL_SAFE_NO_PAD.encode(a_leaf.der())
            })
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    let renewal = a.issue(&a_key, &server.spki, now + 3600).unwrap();
    install(&mut bootstrap, &a, &renewal).await;
    assert!(
        Connection::connect_issued(server.address, &a, &renewal, &a_identity)
            .await
            .is_ok()
    );
    assert!(
        Connection::connect_issued(server.address, &b, &b_leaf, &b_identity)
            .await
            .is_ok()
    );
    let changed = Connection::connect_issued(server.address, &a, &a_leaf, &a_identity)
        .await
        .err()
        .unwrap();
    assert!(needs_reappraisal(&changed));
    assert!(
        Connection::connect(server.address, &a_identity)
            .await
            .is_ok()
    );
    assert_eq!(a_connection.leaf, a_leaf.der());
}

#[tokio::test]
async fn install_rejects_foreign_client_keys_but_same_key_retries_are_idempotent() {
    let server = server(false, transport_provider()).await;
    let (key, issuer, identity) = issuer();
    let (_, _, foreign) = self::issuer();
    let leaf = issuer
        .issue(&key, &server.spki, issuer.not_after())
        .unwrap();
    let mut first = Connection::connect(server.address, &identity)
        .await
        .unwrap();
    let mut second = Connection::connect(server.address, &foreign).await.unwrap();
    let body = serde_json::json!({"issuer":URL_SAFE_NO_PAD.encode(issuer.der()), "certificate":URL_SAFE_NO_PAD.encode(leaf.der())});
    assert_eq!(
        post(&mut second, "/cert", body.clone()).await.status(),
        StatusCode::BAD_REQUEST
    );
    assert!(
        Connection::connect_issued(server.address, &issuer, &leaf, &identity)
            .await
            .is_err()
    );
    assert_eq!(
        post(&mut first, "/cert", body.clone()).await.status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        post(&mut first, "/cert", body).await.status(),
        StatusCode::NO_CONTENT
    );
    let mut retry = Connection::connect(server.address, &identity)
        .await
        .unwrap();
    install(&mut retry, &issuer, &leaf).await;
}

#[tokio::test]
async fn certificate_http_rejects_old_arrays_and_padding_without_installing() {
    let server = server(false, transport_provider()).await;
    let (key, issuer, identity) = issuer();
    let leaf = issuer
        .issue(&key, &server.spki, issuer.not_after())
        .unwrap();
    let mut connection = Connection::connect(server.address, &identity)
        .await
        .unwrap();
    let valid = serde_json::json!({
        "issuer": URL_SAFE_NO_PAD.encode(issuer.der()),
        "certificate": URL_SAFE_NO_PAD.encode(leaf.der()),
    });
    let old = serde_json::json!({"issuer": issuer.der(), "certificate": leaf.der()});
    assert_eq!(
        post(&mut connection, "/cert", old).await.status(),
        StatusCode::BAD_REQUEST
    );
    for field in ["issuer", "certificate"] {
        let mut array = valid.clone();
        array[field] = serde_json::json!(if field == "issuer" {
            issuer.der()
        } else {
            leaf.der()
        });
        assert_eq!(
            post(&mut connection, "/cert", array).await.status(),
            StatusCode::BAD_REQUEST
        );
        let mut padded = valid.clone();
        padded[field] = serde_json::json!(format!("{}=", valid[field].as_str().unwrap()));
        assert_eq!(
            post(&mut connection, "/cert", padded).await.status(),
            StatusCode::BAD_REQUEST
        );
    }
    assert!(
        Connection::connect_issued(server.address, &issuer, &leaf, &identity)
            .await
            .is_err()
    );
    install(&mut connection, &issuer, &leaf).await;
    assert!(
        Connection::connect_issued(server.address, &issuer, &leaf, &identity)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn same_key_issuer_renewal_does_not_require_reauthenticating_old_connection() {
    let server = server(false, transport_provider()).await;
    let (key, issuer, identity) = issuer();
    let mut connection = Connection::connect(server.address, &identity)
        .await
        .unwrap();
    let renewed = Certificate::create_self_signed(&key, true).unwrap();
    assert_ne!(renewed.der(), issuer.der());
    let leaf = renewed
        .issue(&key, &server.spki, renewed.not_after())
        .unwrap();
    install(&mut connection, &renewed, &leaf).await;
    assert!(
        Connection::connect_issued(server.address, &renewed, &leaf, &identity)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn self_signed_ca_tls_requires_explicit_ca_role_verifier_without_sdk_client_auth() {
    let ca = server(true, transport_provider()).await;
    let (_, _, identity) = issuer();
    assert!(Connection::connect(ca.address, &identity).await.is_err());
    let connection = Connection::connect_ca(ca.address).await.unwrap();
    assert_eq!(connection.spki(), ca.spki);
    let node = server(false, transport_provider()).await;
    assert!(Connection::connect_ca(node.address).await.is_err());
}

#[tokio::test]
async fn ca_transport_does_not_fall_back_to_classical_kx_in_either_direction() {
    let classical = Arc::new(rustls::crypto::ring::default_provider());
    let legacy_ca = server(true, Arc::clone(&classical)).await;
    let ca = server(true, transport_provider()).await;
    // Same TLS 1.3, h2 and valid CA profile in all cases; only KX differs.
    let old_config = || {
        rustls::ClientConfig::builder_with_provider(Arc::clone(&classical))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(CaBootstrapVerifier))
            .with_no_client_auth()
    };
    assert!(
        Connection::open(legacy_ca.address, "nodekit".into(), old_config(), None)
            .await
            .is_ok()
    );
    assert!(
        Connection::open(ca.address, "nodekit".into(), old_config(), None)
            .await
            .is_err()
    );
    assert!(Connection::connect_ca(legacy_ca.address).await.is_err());
    assert!(Connection::connect_ca(ca.address).await.is_ok());
}

fn client_config(der: Option<&[u8]>, key: &KeyPair) -> rustls::ClientConfig {
    let builder = rustls::ClientConfig::builder_with_provider(transport_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(BootstrapVerifier));
    let mut config = if let Some(der) = der {
        // Deliberately bypass the builder's key-match check for the bad TLS
        // CertificateVerify test. Production uses the store's matching key.
        let signing = rustls::crypto::ring::sign::any_supported_type(
            &rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
        let key = Arc::new(rustls::sign::CertifiedKey::new(
            vec![rustls::pki_types::CertificateDer::from(der.to_vec())],
            signing,
        ));
        builder.with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(key)))
    } else {
        builder.with_no_client_auth()
    };
    config.alpn_protocols = vec![b"h2".to_vec()];
    config
}

async fn confirms(address: SocketAddr, config: rustls::ClientConfig) -> bool {
    let Ok(mut connection) = Connection::open(address, "nodekit".into(), config, None).await else {
        return false;
    };
    connection
        .request(
            Request::builder()
                .method("HEAD")
                .uri("https://nodekit/cert")
                .body(())
                .unwrap(),
            Bytes::new(),
            0,
        )
        .await
        .is_ok_and(|r| r.status() == StatusCode::NO_CONTENT)
}

fn client_params(ca: bool, seconds: i64) -> CertificateParams {
    let mut params = CertificateParams::new(vec!["nodekit".into()]).unwrap();
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::OrganizationName, "nodekit");
    params.is_ca = if ca {
        IsCa::Ca(BasicConstraints::Constrained(0))
    } else {
        IsCa::ExplicitNoCa
    };
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    if ca {
        params.key_usages.push(KeyUsagePurpose::KeyCertSign);
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
    }
    params.not_before = OffsetDateTime::now_utc() - time::Duration::seconds(30);
    params.not_after = OffsetDateTime::now_utc() + time::Duration::seconds(seconds);
    params
}

#[tokio::test]
async fn possession_verifier_rejects_missing_expired_wrong_profile_and_invalid_tls_signature() {
    let server = server(false, transport_provider()).await;
    let (key, cert, _) = issuer();
    let foreign = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    assert!(!confirms(server.address, client_config(None, &key)).await);
    assert!(!confirms(server.address, client_config(Some(cert.der()), &foreign)).await);
    let node = Certificate::create_self_signed(&key, false).unwrap();
    assert!(!confirms(server.address, client_config(Some(node.der()), &key)).await);
    let expired = client_params(true, -1).self_signed(&key).unwrap();
    assert!(!confirms(server.address, client_config(Some(expired.der()), &key)).await);
    let mut bad = cert.der().to_vec();
    *bad.last_mut().unwrap() ^= 1;
    assert!(!confirms(server.address, client_config(Some(&bad), &key)).await);
    assert!(confirms(server.address, client_config(Some(cert.der()), &key)).await);
    // A non-CA client profile also proves possession; it is not an issuer.
    let client = client_params(false, 3600).self_signed(&key).unwrap();
    assert!(confirms(server.address, client_config(Some(client.der()), &key)).await);
}

#[test]
fn client_verifier_has_no_root_allowlist_but_rejects_supplied_chains() {
    use rustls::server::danger::ClientCertVerifier as _;
    let (_, cert, _) = issuer();
    let der = rustls::pki_types::CertificateDer::from(cert.der());
    let verifier = ClientVerifier;
    assert!(verifier.offer_client_auth());
    assert!(verifier.client_auth_mandatory());
    assert!(verifier.root_hint_subjects().is_empty());
    assert!(
        verifier
            .verify_client_cert(&der, &[], rustls::pki_types::UnixTime::now())
            .is_ok()
    );
    assert!(
        verifier
            .verify_client_cert(
                &der,
                std::slice::from_ref(&der),
                rustls::pki_types::UnixTime::now()
            )
            .is_err()
    );
}

#[tokio::test]
async fn outbound_client_expiry_is_enforced_even_when_peer_does_not_enforce_it() {
    let (key, _, _) = issuer();
    let der = client_params(true, 3).self_signed(&key).unwrap();
    let cert =
        Certificate::verify_client(der.der(), OffsetDateTime::now_utc().unix_timestamp()).unwrap();
    let identity = Certificates::new(&key, cert).unwrap();
    let node_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let node = Certificate::create_self_signed(&node_key, false).unwrap();
    let mut config = ServerConfig::builder_with_provider(transport_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(node.der().to_vec())],
            rustls::pki_types::PrivateKeyDer::Pkcs8(node_key.serialize_der().into()),
        )
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let peer = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let stream = TlsAcceptor::from(Arc::new(config))
            .accept(socket)
            .await
            .unwrap();
        http2::Builder::new(TokioExecutor::new())
            .serve_connection(
                TokioIo::new(stream),
                service_fn(|_| async { Ok::<_, Infallible>(empty(StatusCode::NO_CONTENT)) }),
            )
            .await
            .ok();
    });
    let mut connection = Connection::connect(address, &identity).await.unwrap();
    connection
        .request(
            Request::builder()
                .method("HEAD")
                .uri("https://nodekit/cert")
                .body(())
                .unwrap(),
            Bytes::new(),
            0,
        )
        .await
        .unwrap();
    identity.renew_bootstrap().unwrap();
    assert_eq!(
        connection
            .while_open(tokio::time::sleep(Duration::from_secs(5)))
            .await
            .unwrap_err()
            .to_string(),
        "connection lifetime expired"
    );
    peer.abort();
    peer.await.ok();
}

#[tokio::test]
async fn store_selection_never_substitutes_bootstrap_for_unknown_sni() {
    let node = server(false, transport_provider()).await;
    let (key, cert, identity) = issuer();
    assert!(
        Connection::open(
            node.address,
            "unknown.nodekit".into(),
            client_config(Some(cert.der()), &key),
            Some(cert.not_after())
        )
        .await
        .is_err()
    );
    assert!(Connection::connect(node.address, &identity).await.is_ok());
}

#[tokio::test]
async fn issued_connection_completes_first_request_without_an_extra_quote() {
    let server = server(false, transport_provider()).await;
    let (key, issuer, identity) = issuer();
    let leaf = issuer
        .issue(&key, &server.spki, issuer.not_after())
        .unwrap();
    let mut bootstrap = Connection::connect(server.address, &identity)
        .await
        .unwrap();
    install(&mut bootstrap, &issuer, &leaf).await;
    let mut connection = Connection::connect_issued(server.address, &issuer, &leaf, &identity)
        .await
        .unwrap();
    connection
        .while_open(tokio::time::sleep(Duration::from_secs(6)))
        .await
        .unwrap();
}

#[tokio::test]
async fn issued_connection_expires_without_falling_back_or_sliding_on_renewal() {
    let server = server(false, transport_provider()).await;
    let (key, issuer, identity) = issuer();
    let mut params = CertificateParams::new(vec![certificate::issuer_sni(issuer.spki())]).unwrap();
    params.distinguished_name = DistinguishedName::new();
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.not_before = OffsetDateTime::from_unix_timestamp(issuer.not_before()).unwrap();
    params.not_after = OffsetDateTime::now_utc() + time::Duration::seconds(3);
    let root = rcgen::Issuer::from_ca_cert_der(
        &rustls::pki_types::CertificateDer::from(issuer.der()),
        &key,
    )
    .unwrap();
    let der = params
        .signed_by(
            &SubjectPublicKeyInfo::from_der(&server.spki).unwrap(),
            &root,
        )
        .unwrap();
    let leaf = Certificate::verify_issued(
        der.der(),
        &issuer,
        &server.spki,
        OffsetDateTime::now_utc().unix_timestamp(),
    )
    .unwrap();
    let mut bootstrap = Connection::connect(server.address, &identity)
        .await
        .unwrap();
    install(&mut bootstrap, &issuer, &leaf).await;
    let mut connection = Connection::connect_issued(server.address, &issuer, &leaf, &identity)
        .await
        .unwrap();
    let renewal = issuer
        .issue(&key, &server.spki, issuer.not_after())
        .unwrap();
    install(&mut bootstrap, &issuer, &renewal).await;
    assert!(
        connection
            .while_open(tokio::time::sleep(Duration::from_secs(5)))
            .await
            .is_err()
    );
    assert!(
        Connection::connect_issued(server.address, &issuer, &leaf, &identity)
            .await
            .is_err()
    );
    assert!(
        Connection::connect_issued(server.address, &issuer, &renewal, &identity)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn client_expiry_bounds_outbound_waits_and_inbound_sessions_without_sliding() {
    let server = server(false, transport_provider()).await;
    let (key, _, _) = issuer();
    let der = client_params(true, 3).self_signed(&key).unwrap();
    let cert =
        Certificate::verify_client(der.der(), OffsetDateTime::now_utc().unix_timestamp()).unwrap();
    let identity = Certificates::new(&key, cert.clone()).unwrap();
    let mut connection = Connection::connect(server.address, &identity)
        .await
        .unwrap();
    install(
        &mut connection,
        &cert,
        &short_leaf(&cert, &key, &server.spki),
    )
    .await;

    // Raw H2 has no local certificate timer: closure here proves the SERVER's
    // immutable authenticated-client deadline, not the outbound Connection timer.
    let stream = TlsConnector::from(Arc::new(client_config(Some(cert.der()), &key)))
        .connect(
            rustls::pki_types::ServerName::try_from("nodekit").unwrap(),
            TcpStream::connect(server.address).await.unwrap(),
        )
        .await
        .unwrap();
    let (mut sender, driver) = h2::client::handshake(stream).await.unwrap();
    let driver = tokio::spawn(driver);
    let (response, _) = sender
        .send_request(
            Request::builder()
                .method("HEAD")
                .uri("https://nodekit/cert")
                .body(())
                .unwrap(),
            true,
        )
        .unwrap();
    assert_eq!(response.await.unwrap().status(), StatusCode::NO_CONTENT);
    identity.renew_bootstrap().unwrap();
    assert!(identity.bootstrap().unwrap().not_after() > cert.not_after());
    assert!(
        connection
            .while_open(tokio::time::sleep(Duration::from_secs(5)))
            .await
            .is_err()
    );
    timeout(Duration::from_secs(2), driver)
        .await
        .unwrap()
        .unwrap()
        .ok();
    assert!(Connection::connect(server.address, &identity).await.is_ok());
}

fn short_leaf(issuer: &Certificate, key: &KeyPair, spki: &[u8]) -> Certificate {
    // Fixture-only: production issuance correctly refuses <10 minutes of headroom.
    let mut params = CertificateParams::new(vec![certificate::issuer_sni(issuer.spki())]).unwrap();
    params.distinguished_name = DistinguishedName::new();
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.not_before = OffsetDateTime::from_unix_timestamp(issuer.not_before()).unwrap();
    params.not_after = OffsetDateTime::from_unix_timestamp(issuer.not_after()).unwrap();
    let root = rcgen::Issuer::from_ca_cert_der(
        &rustls::pki_types::CertificateDer::from(issuer.der()),
        key,
    )
    .unwrap();
    let der = params
        .signed_by(&SubjectPublicKeyInfo::from_der(spki).unwrap(), &root)
        .unwrap();
    Certificate::verify_issued(
        der.der(),
        issuer,
        spki,
        OffsetDateTime::now_utc().unix_timestamp(),
    )
    .unwrap()
}

#[tokio::test]
async fn installation_http_rejects_old_routes_queries_encoding_duplicate_and_oversized_bodies() {
    let server = server(false, transport_provider()).await;
    let (_, _, identity) = issuer();
    let mut connection = Connection::connect(server.address, &identity)
        .await
        .unwrap();
    for old in [
        "/certificate",
        "/certificate/challenge",
        "/pki/cert",
        "/cert/challenge",
    ] {
        assert_eq!(
            post(&mut connection, old, serde_json::json!({}))
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
    }
    for (path, content_type, body, status) in [
        (
            "/cert?x=1",
            "application/json",
            "{}".to_owned(),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/cert",
            "text/plain",
            "{}".to_owned(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
        ),
        (
            "/cert",
            "application/json",
            "{\"certificate\":[],\"certificate\":[],\"issuer\":[]}".to_owned(),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/cert",
            "application/json",
            "{\"certificate\":[],\"issuer\":[],\"signature\":[]}".to_owned(),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/cert",
            "application/json",
            " ".repeat(25 * 1024),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ] {
        let response = connection
            .request(
                Request::builder()
                    .method("POST")
                    .uri(format!("https://nodekit{path}"))
                    .header(header::CONTENT_TYPE, content_type)
                    .body(())
                    .unwrap(),
                Bytes::from(body),
                0,
            )
            .await
            .unwrap();
        assert_eq!(response.status(), status);
    }
    let response = connection
        .request(
            Request::builder()
                .method("POST")
                .uri("https://nodekit/cert")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CONTENT_ENCODING, "gzip")
                .body(())
                .unwrap(),
            Bytes::from_static(b"{}"),
            0,
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
}

#[tokio::test]
async fn installation_admission_is_bounded_without_a_challenge_endpoint() {
    let server = server(false, transport_provider()).await;
    let (_, _, identity) = issuer();
    let mut connection = Connection::connect(server.address, &identity)
        .await
        .unwrap();
    for _ in 0..8 {
        assert!(server.store.admit());
    }
    assert_eq!(
        post(&mut connection, "/cert", serde_json::json!({}))
            .await
            .status(),
        StatusCode::TOO_MANY_REQUESTS
    );
}
