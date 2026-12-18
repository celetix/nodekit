use std::{
    ffi::OsString,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    os::unix::ffi::OsStringExt,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hyper::{Request, Response, Version, body::Bytes, header};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error, RootCertStore, SignatureScheme,
    StreamOwned,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

// Shared by the binary's private-state tests and process integration tests;
// individual consumers intentionally use different fixture subsets.
#[allow(dead_code)]
pub mod peer {
    use super::*;

    pub type Exchange = (SocketAddr, [u8; 32]);

    // A real TLS/H2 peer. Reports are deliberately invalid cryptographic evidence:
    // this tests transport/candidate handling, not hardware authentication.
    pub struct Peer {
        pub address: SocketAddr,
        pub spki: Vec<u8>,
        pub nonces: tokio::sync::mpsc::UnboundedReceiver<[u8; 32]>,
        pub active: Arc<std::sync::atomic::AtomicUsize>,
        pub installations: Arc<std::sync::atomic::AtomicUsize>,
        pub exchanges: Arc<Mutex<Vec<Exchange>>>,
        pub freeze: tokio::sync::watch::Sender<bool>,
        task: Option<tokio::task::JoinHandle<()>>,
    }

    #[derive(Clone, Copy)]
    pub enum Reply {
        Evidence,
        LocalEvidence,
        LocalChanging,
        LocalReplay,
        LocalReplayVariant,
        SavedReplay,
        Invalid,
        Oversized,
        Stall,
        Unavailable,
        Redirect,
        Encoded,
    }

    impl Peer {
        pub async fn open(address: SocketAddr, reply: Reply, name: &str) -> Self {
            use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, PublicKeyData};
            let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
            let certificate = CertificateParams::new(vec![name.into()])
                .unwrap()
                .self_signed(&key)
                .unwrap();
            let mut config =
                rustls::ServerConfig::builder_with_provider(nodekit::https::transport_provider())
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(
                        vec![certificate.der().clone()],
                        rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
                    )
                    .unwrap();
            config.alpn_protocols = vec![b"h2".to_vec()];
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
            let listener = tokio::net::TcpListener::bind(address).await.unwrap();
            let address = listener.local_addr().unwrap();
            let (nonces_tx, nonces) = tokio::sync::mpsc::unbounded_channel();
            let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let counter = Arc::clone(&active);
            let installations = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let attempts = Arc::clone(&installations);
            let exchanges = Arc::new(Mutex::new(Vec::new()));
            let requests = Arc::clone(&exchanges);
            let (freeze, frozen) = tokio::sync::watch::channel(false);
            let task = tokio::spawn(async move {
                let mut connections = tokio::task::JoinSet::new();
                loop {
                    tokio::select! {
                        accepted = listener.accept() => {
                            let (stream, remote) = accepted.unwrap();
                            let acceptor = acceptor.clone();
                            let nonces = nonces_tx.clone();
                            let counter = Arc::clone(&counter);
                            let attempts = Arc::clone(&attempts);
                            let requests = Arc::clone(&requests);
                            let mut frozen = frozen.clone();
                            connections.spawn(async move {
                                let _active = Active::new(counter);
                                let Ok(stream) = acceptor.accept(stream).await else { return; };
                                let service = hyper::service::service_fn(move |request: Request<hyper::body::Incoming>| {
                                    let nonces = nonces.clone();
                                    let attempts = Arc::clone(&attempts);
                                    let requests = Arc::clone(&requests);
                                    async move { peer_response(request, reply, nonces, &attempts, remote, &requests).await }
                                });
                                let connection = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service);
                                tokio::pin!(connection);
                                loop {
                                    if *frozen.borrow() {
                                        if frozen.changed().await.is_err() { break; }
                                        continue;
                                    }
                                    tokio::select! {
                                        _ = &mut connection => break,
                                        changed = frozen.changed() => { if changed.is_err() { break; } }
                                    }
                                }
                            });
                        }
                        _ = connections.join_next(), if !connections.is_empty() => {}
                    }
                }
            });
            Self {
                address,
                spki: key.subject_public_key_info(),
                nonces,
                active,
                installations,
                exchanges,
                freeze,
                task: Some(task),
            }
        }

        pub async fn stop(&mut self) {
            if let Some(task) = self.task.take() {
                task.abort();
                let _ = task.await;
            }
        }
    }

    impl Drop for Peer {
        fn drop(&mut self) {
            if let Some(task) = self.task.take() {
                task.abort();
            }
        }
    }

    struct Active(Arc<std::sync::atomic::AtomicUsize>);

    impl Active {
        fn new(count: Arc<std::sync::atomic::AtomicUsize>) -> Self {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Self(count)
        }
    }

    impl Drop for Active {
        fn drop(&mut self) {
            self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    async fn peer_response(
        request: Request<hyper::body::Incoming>,
        reply: Reply,
        nonces: tokio::sync::mpsc::UnboundedSender<[u8; 32]>,
        installations: &std::sync::atomic::AtomicUsize,
        remote: SocketAddr,
        exchanges: &Mutex<Vec<Exchange>>,
    ) -> Result<Response<http_body_util::Full<Bytes>>, std::convert::Infallible> {
        use http_body_util::BodyExt;
        if request.method() == "POST" && request.uri().path() == "/cert" {
            installations.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            return Ok(Response::builder()
                .status(403)
                .body(http_body_util::Full::new(Bytes::new()))
                .unwrap());
        }
        assert_eq!(request.method(), "POST");
        assert_eq!(request.uri().path(), "/attestation");
        let body = http_body_util::Limited::new(request.into_body(), 512)
            .collect()
            .await
            .unwrap()
            .to_bytes();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let nonce: [u8; 32] = URL_SAFE_NO_PAD
            .decode(value["nonce"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        exchanges.lock().unwrap().push((remote, nonce));
        let _ = nonces.send(nonce);
        let mut status = 200;
        let body = match reply {
        Reply::Evidence | Reply::Encoded => serde_json::json!({"provider":"native","format":"intel-tdx-v4","revision":"a".repeat(40),"manifest":URL_SAFE_NO_PAD.encode(b"fixture\n"),"report":"BAACAIEAAAA","auxiliary":"Bwg"}).to_string(),
        Reply::LocalEvidence | Reply::LocalChanging => {
            let manifest = if matches!(reply, Reply::LocalChanging) { format!("fixture {nonce:?}") } else { "fixture\n".into() };
            serde_json::json!({"provider":"gcp","format":"intel-tdx-v4","revision":"a".repeat(40),"manifest":URL_SAFE_NO_PAD.encode(manifest),"report":"BAACAIEAAAA","auxiliary":""}).to_string()
        }
        Reply::LocalReplay | Reply::LocalReplayVariant => {
            let quote = include_bytes!("../image/fixtures/gcp-binding/quote.bin");
            let end = 636 + u32::from_le_bytes(quote[632..636].try_into().unwrap()) as usize;
            let manifest = if matches!(reply, Reply::LocalReplayVariant) {
                format!("{}\n# Same revision, separate automatic assignment variant.\n", include_str!("../../manifest.toml"))
            } else { include_str!("../../manifest.toml").to_owned() };
            serde_json::json!({"provider":"gcp", "revision":"66899003f8e7b1f4baacd6859b3dff8ba86bbb7f", "format":"intel-tdx-v4", "manifest":URL_SAFE_NO_PAD.encode(manifest), "report":URL_SAFE_NO_PAD.encode(&quote[..end]), "auxiliary":""}).to_string()
        }
        Reply::SavedReplay => {
            let body = std::fs::read_to_string(std::env::var_os("NODEKIT_TEST_REPLAY_BODY").unwrap()).unwrap();
            nodekit::verification::EvidenceBody::parse(body.as_bytes()).unwrap();
            body
        }
        Reply::Invalid => "{}".to_owned(),
        Reply::Oversized => " ".repeat(768*1024+1),
        Reply::Stall => { tokio::time::sleep(Duration::from_secs(30)).await; "{}".into() }
        Reply::Unavailable => { status=503; String::new() }
        Reply::Redirect => { status=307; String::new() }
    };
        let mut response = Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "application/json");
        if matches!(reply, Reply::Encoded) {
            response = response.header(header::CONTENT_ENCODING, "gzip");
        }
        if matches!(reply, Reply::Redirect) {
            response = response.header(header::LOCATION, "https://example.invalid/attestation");
        }
        Ok(response
            .body(http_body_util::Full::new(Bytes::from(body)))
            .unwrap())
    }
}

// Kill and reap the child even if a protocol assertion panics.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(binary: &str, directory: &std::path::Path, port: u16) -> (Server, SocketAddr) {
    let mut server = Server(
        Command::new(binary)
            // Arguments, including non-UTF8 bytes and the retired override, are ignored.
            .args([
                "--help",
                "--version",
                "idle",
                "serve",
                "--unknown",
                "--listen",
                "127.0.0.1:0",
            ])
            .arg(OsString::from_vec(vec![0xff]))
            .current_dir(directory)
            .env("HOME", directory)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        assert!(
            server.0.try_wait().unwrap().is_none(),
            "server exited before listening"
        );
        if TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_ok() {
            return (server, address);
        }
        assert!(
            Instant::now() < deadline,
            "server did not listen on {address}"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn socket(address: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect_timeout(&address, Duration::from_secs(2)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream
}

fn connect(
    address: SocketAddr,
    config: Arc<ClientConfig>,
    name: &'static str,
) -> std::io::Result<StreamOwned<ClientConnection, TcpStream>> {
    let mut stream = StreamOwned::new(
        ClientConnection::new(config, ServerName::try_from(name).unwrap())
            .map_err(std::io::Error::other)?,
        socket(address),
    );
    while stream.conn.is_handshaking() {
        stream.conn.complete_io(&mut stream.sock)?;
    }
    Ok(stream)
}

// Fixture discovery ONLY: record the public leaf then reject the handshake.
// Actual HTTP exchanges use ordinary certificate/name/signature validation.
// This is not a production trust bootstrap or an attestation implementation.
#[derive(Debug)]
struct Capture(Mutex<Option<CertificateDer<'static>>>);

impl ServerCertVerifier for Capture {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        *self.0.lock().unwrap() = Some(end_entity.clone().into_owned());
        Err(Error::General(
            "fixture capture rejects the handshake".into(),
        ))
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("fixture capture never authenticates".into()))
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("fixture capture never authenticates".into()))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

fn capture(address: SocketAddr) -> CertificateDer<'static> {
    let capture = Arc::new(Capture(Mutex::new(None)));
    let mut client = ClientConfig::builder_with_provider(nodekit::https::transport_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(capture.clone())
        .with_no_client_auth();
    client.alpn_protocols = vec![b"h2".to_vec()];
    assert!(connect(address, Arc::new(client), "nodekit").is_err());
    capture.0.lock().unwrap().take().unwrap()
}

#[derive(Debug)]
struct PinnedCa(CertificateDer<'static>);

impl ServerCertVerifier for PinnedCa {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if leaf.as_ref() != self.0.as_ref()
            || !chain.is_empty()
            || !ocsp.is_empty()
            || name.to_str() != "nodekit"
        {
            return Err(Error::General("fixture CA pin differs".into()));
        }
        nodekit::certificate::Certificate::verify_self_signed(
            leaf,
            true,
            i64::try_from(now.as_secs()).unwrap(),
        )
        .map_err(|_| Error::General("fixture CA profile invalid".into()))?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.2 unsupported".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            signature,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

fn identity() -> nodekit::https::Certificates {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let certificate = nodekit::certificate::Certificate::create_self_signed(&key, true).unwrap();
    nodekit::https::Certificates::new(&key, certificate).unwrap()
}

pub async fn management_connection() -> Result<nodekit::https::Connection, nodekit::https::Error> {
    nodekit::https::Connection::connect_ca_management("127.0.0.1:444".parse()?, &identity()).await
}

fn management_client(config: &ClientConfig) -> Arc<ClientConfig> {
    let mut config = config.clone();
    let (_, key) = identity().client_identity().unwrap();
    config.client_auth_cert_resolver = Arc::new(rustls::sign::SingleCertAndKey::from(key));
    Arc::new(config)
}

fn client(
    certificate: Option<&CertificateDer<'static>>,
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> Arc<ClientConfig> {
    if let Some(cert) =
        certificate.filter(|der| x509_parser::parse_x509_certificate(der).unwrap().1.is_ca())
    {
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedCa(cert.clone())))
            .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec()];
        return Arc::new(config);
    }
    let mut roots = RootCertStore::empty();
    if let Some(certificate) = certificate {
        roots.add(certificate.clone()).unwrap();
    }
    let (_, client_key) = identity().client_identity().unwrap();
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(client_key)));
    config.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(config)
}

struct Session {
    sender: h2::client::SendRequest<Bytes>,
    driver: tokio::task::JoinHandle<Result<(), h2::Error>>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl Session {
    async fn open(address: SocketAddr, config: &Arc<ClientConfig>) -> Self {
        Self::open_from(address, config, None).await
    }

    async fn open_from(
        address: SocketAddr,
        config: &Arc<ClientConfig>,
        source: Option<std::net::IpAddr>,
    ) -> Self {
        let stream = if let Some(source) = source {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind(SocketAddr::new(source, 0)).unwrap();
            socket.connect(address).await.unwrap()
        } else {
            tokio::net::TcpStream::connect(address).await.unwrap()
        };
        let stream = TlsConnector::from(Arc::clone(config))
            .connect(ServerName::try_from("nodekit").unwrap(), stream)
            .await
            .unwrap();
        assert_eq!(
            stream.get_ref().1.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        let (sender, connection) = h2::client::handshake(stream).await.unwrap();
        Self {
            sender,
            driver: tokio::spawn(connection),
        }
    }

    async fn exchange(
        &mut self,
        request: Request<()>,
        body: &str,
        streamed: bool,
    ) -> Response<Bytes> {
        let (response, mut stream) = self.sender.send_request(request, body.is_empty()).unwrap();
        if !body.is_empty() {
            if streamed {
                let middle = body.len() / 2;
                stream
                    .send_data(Bytes::copy_from_slice(&body.as_bytes()[..middle]), false)
                    .unwrap();
                stream
                    .send_data(Bytes::copy_from_slice(&body.as_bytes()[middle..]), true)
                    .unwrap();
            } else {
                stream
                    .send_data(Bytes::copy_from_slice(body.as_bytes()), true)
                    .unwrap();
            }
        }
        timeout(Duration::from_secs(3), async {
            let response = response.await.unwrap();
            assert_eq!(response.version(), Version::HTTP_2);
            let (parts, mut body) = response.into_parts();
            let mut bytes = Vec::new();
            while let Some(chunk) = body.data().await {
                let chunk = chunk.unwrap();
                bytes.extend_from_slice(&chunk);
                body.flow_control().release_capacity(chunk.len()).unwrap();
            }
            Response::from_parts(parts, Bytes::from(bytes))
        })
        .await
        .unwrap()
    }

    async fn post_json(&mut self, ca: bool, body: &str, streamed: bool) -> Response<Bytes> {
        let mut request = evidence_request(ca, "POST", "/attestation");
        request
            .headers_mut()
            .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        if !streamed {
            request.headers_mut().insert(
                header::CONTENT_LENGTH,
                body.len().to_string().parse().unwrap(),
            );
        }
        self.exchange(request, body, streamed).await
    }
}

fn evidence_request(ca: bool, method: &str, path: &str) -> Request<()> {
    let mut req = request(method, path);
    if ca && method == "POST" && path == "/attestation" {
        req.headers_mut().insert(
            header::AUTHORIZATION,
            nodekit::session::bearer_header("fixture-key").unwrap(),
        );
    }
    req
}

fn request(method: &str, path: &str) -> Request<()> {
    Request::builder()
        .method(method)
        .uri(format!("https://nodekit{path}"))
        .version(Version::HTTP_2)
        .body(())
        .unwrap()
}

fn empty_response(response: &Response<Bytes>, status: u16) {
    assert_eq!(response.status().as_u16(), status);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert!(!response.headers().contains_key(header::CONNECTION));
    assert!(!response.headers().contains_key(header::TRANSFER_ENCODING));
    assert!(response.body().is_empty());
}

fn stop(mut server: Server) -> String {
    server.0.kill().unwrap();
    server.0.wait().unwrap();
    let mut output = String::new();
    server
        .0
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut output)
        .unwrap();
    assert_eq!(output, "");
    let mut errors = String::new();
    server
        .0
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut errors)
        .unwrap();
    errors
}

fn check_ca_logs(errors: &str) {
    assert!(errors.contains("certificate issuance failed; not authorized"));
    for line in errors.lines() {
        let (address, message) = line
            .strip_prefix("ca: ")
            .unwrap()
            .rsplit_once(": ")
            .unwrap();
        address.parse::<SocketAddr>().unwrap();
        assert!(matches!(
            message,
            "certificate issuance failed; not authorized"
        ));
    }
}

fn check_certificate(certificate: &CertificateDer<'_>, ca: bool) -> Vec<u8> {
    let (_, parsed) = x509_parser::parse_x509_certificate(certificate.as_ref()).unwrap();
    assert_eq!(parsed.subject().iter_common_name().count(), 0);
    let san = parsed.subject_alternative_name().unwrap().unwrap();
    assert!(san.value.general_names.iter().any(|name| matches!(
        name,
        x509_parser::extensions::GeneralName::DNSName("nodekit")
    )));
    assert_eq!(
        parsed.public_key().algorithm.algorithm.to_id_string(),
        "1.2.840.10045.2.1"
    );
    assert_eq!(
        parsed
            .public_key()
            .algorithm
            .parameters
            .as_ref()
            .unwrap()
            .as_oid()
            .unwrap()
            .to_id_string(),
        "1.2.840.10045.3.1.7"
    );
    assert_eq!(
        parsed.validity().not_after.timestamp() - parsed.validity().not_before.timestamp(),
        86_430
    );
    assert_eq!(parsed.is_ca(), ca);
    let usage = parsed.extended_key_usage().unwrap().unwrap();
    assert!(usage.value.server_auth);
    assert_eq!(usage.value.client_auth, ca);
    parsed.public_key().raw.to_vec()
}

fn rejects_other_protocols(address: SocketAddr, config: &Arc<ClientConfig>) {
    let mut http1 = config.as_ref().clone();
    http1.alpn_protocols = vec![b"http/1.1".to_vec()];
    assert!(connect(address, Arc::new(http1), "nodekit").is_err());

    let mut absent = config.as_ref().clone();
    absent.alpn_protocols.clear();
    if let Ok(mut stream) = connect(address, Arc::new(absent), "nodekit") {
        // Rustls may complete TLS without ALPN; the application must close it
        // before serving even an otherwise-valid HTTP/2 preface.
        let _ = stream.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        let mut response = Vec::new();
        if let Err(error) = stream.read_to_end(&mut response) {
            assert!(matches!(
                error.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
            ));
        }
        assert_eq!(response, Vec::<u8>::new());
    }

    let mut plaintext = socket(address);
    plaintext
        .write_all(b"GET /attestation HTTP/1.1\r\nHost: nodekit\r\n\r\n")
        .unwrap();
    let mut rejected = Vec::new();
    if let Err(error) = plaintext.read_to_end(&mut rejected) {
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
    }
    assert!(!rejected.starts_with(b"HTTP/"));
}

fn assert_hybrid_only(
    address: SocketAddr,
    certificate: &CertificateDer<'static>,
    config: &Arc<ClientConfig>,
) {
    let hybrid = connect(address, Arc::clone(config), "nodekit").unwrap();
    assert_eq!(
        hybrid.conn.negotiated_key_exchange_group().unwrap().name(),
        rustls::NamedGroup::X25519MLKEM768
    );
    drop(hybrid);
    let classical = client(
        Some(certificate),
        Arc::new(rustls::crypto::ring::default_provider()),
    );
    assert!(connect(address, classical, "nodekit").is_err());
}

async fn check_ca_listeners(management: SocketAddr, certificate: &CertificateDer<'_>) {
    // TLS 1.3 clients can observe a missing-certificate alert only on their first read.
    if let Ok(mut anonymous) = nodekit::https::Connection::connect_ca(management).await {
        assert!(
            anonymous
                .request(request("GET", "/node"), Bytes::new(), 1024)
                .await
                .is_err()
        );
    }
    let mut control = management_connection().await.unwrap();
    assert_eq!(control.peer_certificate(), certificate.as_ref());
    for method in ["HEAD", "POST"] {
        let response = control
            .request(
                evidence_request(true, method, "/attestation"),
                Bytes::new(),
                1024,
            )
            .await
            .unwrap();
        empty_response(&response, 404);
    }
    let response = control
        .request(request("GET", "/assign"), Bytes::new(), 1024)
        .await
        .unwrap();
    empty_response(&response, 405);
}

fn rejects_occupied_management_port(binary: &str, management: SocketAddr) {
    let _occupied = std::net::TcpListener::bind(management).unwrap();
    let mut child = Server(Command::new(binary).stderr(Stdio::null()).spawn().unwrap());
    let deadline = Instant::now() + Duration::from_secs(10);
    while child.0.try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline, "CA started without management");
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(child.0.wait().unwrap().code(), Some(1));
}

pub fn serves_https(binary: &str, name: &str, port: u16) {
    let directory = tempfile::tempdir().unwrap();
    let management: SocketAddr = "127.0.0.1:444".parse().unwrap();
    if name == "ca" {
        rejects_occupied_management_port(binary, management);
    }
    let (mut server, address) = start(binary, directory.path(), port);
    let certificate = capture(address);
    let public_key = check_certificate(&certificate, name == "ca");
    let config = client(Some(&certificate), nodekit::https::transport_provider());
    assert_hybrid_only(address, &certificate, &config);
    assert!(
        connect(
            address,
            client(None, nodekit::https::transport_provider()),
            "nodekit"
        )
        .is_err()
    );
    assert!(connect(address, Arc::clone(&config), "wrong-name").is_err());
    assert_eq!(capture(address), certificate);
    rejects_other_protocols(address, &config);
    let mut roots = RootCertStore::empty();
    roots.add(certificate.clone()).unwrap();
    let mut tls12 =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    tls12.alpn_protocols = vec![b"h2".to_vec()];
    assert!(connect(address, Arc::new(tls12), "nodekit").is_err());

    let occupied = Command::new(binary).output().unwrap();
    assert_eq!(occupied.status.code(), Some(1));
    assert_eq!(occupied.stdout, b"");
    assert!(
        String::from_utf8(occupied.stderr)
            .unwrap()
            .starts_with(&format!("{name}: "))
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let assignments = runtime.block_on(async {
        let assignments = if name == "ca" {
            check_ca_listeners(management, &certificate).await;
            let management_config = management_client(&config);
            manages_nodes(management, &management_config, &public_key).await;
            Some(connects_nodes(management, &management_config).await)
        } else {
            None
        };
        certificate_routes(address, &config, name == "ca").await;
        let ca = name == "ca";
        routes_and_reuses_connection(address, &config, ca).await;
        rejects_attestation_input(address, &config, ca).await;
        binds_nonce_to_tls_key(address, &config, &public_key, ca).await;
        bounds_stalled_attestation_body(address, &config, ca).await;
        assignments
    });
    assert!(server.0.try_wait().unwrap().is_none());
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
    let errors = stop(server);
    if name == "ca" {
        check_ca_logs(&errors);
    } else {
        assert_eq!(errors, "");
    }

    // Restart changes the process key. An old pin must not silently trust it.
    let (server, address) = start(binary, directory.path(), port);
    assert!(connect(address, config, "nodekit").is_err());
    let replacement = capture(address);
    let replacement_key = check_certificate(&replacement, name == "ca");
    assert_ne!(replacement_key, public_key);
    runtime.block_on(async {
        let config = client(Some(&replacement), nodekit::https::transport_provider());
        binds_nonce_to_tls_key(address, &config, &replacement_key, name == "ca").await;
        if let Some(previous) = assignments {
            let mut session = Session::open(management, &management_client(&config)).await;
            let response = session.exchange(request("GET", "/node"), "", false).await;
            assert_eq!(response.status(), 200);
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(response.body()).unwrap(),
                serde_json::json!({"nodes":[]})
            );
            assert_ne!(response.headers()[header::ETAG], previous);
            empty_response(
                &put_nodes(&mut session, Some(&previous), r#"{"nodes":[]}"#, false).await,
                412,
            );
        }
    });
    assert_eq!(stop(server), "");
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
}

async fn certificate_routes(address: SocketAddr, config: &Arc<ClientConfig>, ca: bool) {
    let mut session = Session::open(address, config).await;
    empty_response(
        &session.exchange(request("HEAD", "/cert"), "", false).await,
        if ca { 404 } else { 204 },
    );
    for old in [
        "/certificate",
        "/certificate/challenge",
        "/pki/cert",
        "/cert/challenge",
    ] {
        empty_response(
            &session.exchange(request("POST", old), "{}", false).await,
            404,
        );
    }
}

async fn put_nodes(
    session: &mut Session,
    etag: Option<&str>,
    body: &str,
    streamed: bool,
) -> Response<Bytes> {
    let mut request = request("PUT", "/node");
    request
        .headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    if let Some(tag) = etag {
        request
            .headers_mut()
            .insert(header::IF_MATCH, tag.parse().unwrap());
    }
    if !streamed {
        request.headers_mut().insert(
            header::CONTENT_LENGTH,
            body.len().to_string().parse().unwrap(),
        );
    }
    session.exchange(request, body, streamed).await
}

async fn connects_nodes(address: SocketAddr, config: &Arc<ClientConfig>) -> String {
    let mut peer = peer::Peer::open(
        "127.0.0.1:0".parse().unwrap(),
        peer::Reply::Evidence,
        "nodekit",
    )
    .await;
    let mut session = Session::open(address, config).await;
    let current = session.exchange(request("GET", "/node"), "", false).await;
    let tag = current.headers()[header::ETAG].to_str().unwrap();
    let body =
        serde_json::json!({"nodes":[{"id":"abcdef2345","address":peer.address.to_string()}]})
            .to_string();
    let response = put_nodes(&mut session, Some(tag), &body, false).await;
    empty_response(&response, 204);
    let tag = response.headers()[header::ETAG].to_str().unwrap();
    timeout(Duration::from_secs(3), peer.nonces.recv())
        .await
        .unwrap()
        .unwrap();
    empty_response(&put_nodes(&mut session, Some(tag), &body, false).await, 204);
    assert!(
        timeout(Duration::from_millis(150), peer.nonces.recv())
            .await
            .is_err()
    );
    // Verification is always enabled in the real CA. This unsupported/native
    // fixture cannot receive a certificate and its bootstrap socket is closed.
    assert_eq!(peer.active.load(std::sync::atomic::Ordering::SeqCst), 0);
    let cleared = put_nodes(&mut session, Some(tag), r#"{"nodes":[]}"#, false).await;
    empty_response(&cleared, 204);
    timeout(Duration::from_secs(3), async {
        while peer.active.load(std::sync::atomic::Ordering::SeqCst) != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    peer.stop().await;
    cleared.headers()[header::ETAG].to_str().unwrap().to_owned()
}

async fn manages_nodes(
    address: SocketAddr,
    config: &Arc<ClientConfig>,
    public_key: &[u8],
) -> String {
    use sha2::{Digest, Sha256};
    let before = std::fs::read("/attestation/inblob").unwrap();
    control_ignores_source_address(address, config).await;
    let mut session = Session::open(address, config).await;
    let initial = session.exchange(request("GET", "/node"), "", false).await;
    assert_eq!(initial.status(), 200);
    assert_eq!(initial.headers()[header::CONTENT_TYPE], "application/json");
    assert_eq!(initial.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(initial.body()).unwrap(),
        serde_json::json!({"nodes":[]})
    );
    let initial = initial.headers()[header::ETAG].to_str().unwrap().to_owned();
    assert_eq!(initial, format!("\"{:x}:0\"", Sha256::digest(public_key)));
    let first = r#"{"nodes":[{"id":"bbbbbbbbbb","address":"[2001:db8::1]:443"},{"id":"aaaaaaaaaa","address":"10.0.0.1:443"}]}"#;
    let response = put_nodes(&mut session, Some(&initial), first, true).await;
    empty_response(&response, 204);
    let applied = response.headers()[header::ETAG]
        .to_str()
        .unwrap()
        .to_owned();
    assert_ne!(initial, applied);
    check_detail(&mut session).await;
    drop(session);

    // State belongs to the CA, not one request or TLS/H2 connection.
    let mut session = Session::open(address, config).await;
    let response = session.exchange(request("GET", "/node"), "", false).await;
    assert_eq!(response.headers()[header::ETAG], applied);
    let sorted = r#"{"nodes":[{"id":"aaaaaaaaaa","address":"10.0.0.1:443"},{"id":"bbbbbbbbbb","address":"[2001:db8::1]:443"}]}"#;
    assert_eq!(response.body().as_ref(), sorted.as_bytes());
    let unchanged = put_nodes(&mut session, Some(&applied), sorted, false).await;
    empty_response(&unchanged, 204);
    assert_eq!(unchanged.headers()[header::ETAG], applied);
    empty_response(
        &put_nodes(&mut session, Some(&initial), r#"{"nodes":[]}"#, false).await,
        412,
    );
    rejects_node_updates(&mut session, &applied, sorted).await;

    // Both requests observed the same tag; only one may change the snapshot.
    let mut other = Session::open(address, config).await;
    let a = r#"{"nodes":[{"id":"aaaaaaaaaa","address":"10.0.0.2:443"}]}"#;
    let b = r#"{"nodes":[{"id":"cccccccccc","address":"10.0.0.3:443"}]}"#;
    let (a_response, b_response) = tokio::join!(
        put_nodes(&mut session, Some(&applied), a, false),
        put_nodes(&mut other, Some(&applied), b, false)
    );
    assert!(matches!(
        (a_response.status().as_u16(), b_response.status().as_u16()),
        (204, 412) | (412, 204)
    ));
    let winner = if a_response.status() == 204 { a } else { b };
    let response = session.exchange(request("GET", "/node"), "", false).await;
    assert_eq!(response.body().as_ref(), winner.as_bytes());
    let tag = response.headers()[header::ETAG]
        .to_str()
        .unwrap()
        .to_owned();
    empty_response(
        &put_nodes(&mut session, Some(&tag), r#"{"nodes":[]}"#, false).await,
        204,
    );
    let cleared = session.exchange(request("GET", "/node"), "", false).await;
    assert_eq!(cleared.body().as_ref(), b"{\"nodes\":[]}");
    let cleared_tag = cleared.headers()[header::ETAG].to_str().unwrap().to_owned();
    bounds_nodes_body(address, config, &cleared_tag).await;
    assert_eq!(std::fs::read("/attestation/inblob").unwrap(), before);
    cleared_tag
}

async fn check_detail(session: &mut Session) {
    let path = "/node/aaaaaaaaaa";
    let response = session.exchange(request("GET", path), "", false).await;
    assert_eq!(response.status(), 200);
    assert!(!response.headers().contains_key(header::ETAG));
    let detail: serde_json::Value = serde_json::from_slice(response.body()).unwrap();
    assert_eq!(detail["id"], "aaaaaaaaaa");
    assert_eq!(detail["address"], "10.0.0.1:443");
    assert!(matches!(
        detail["status"].as_str(),
        Some("pending" | "unavailable")
    ));
    assert!(detail.get("issuer").is_none() && detail.get("certificate").is_none());
    for (method, target, body, code) in [
        ("GET", "/node/cccccccccc", "", 404),
        ("POST", path, "", 405),
        ("GET", path, "{}", 400),
        ("GET", "/node/aaaaaaaaaa?x=1", "", 400),
    ] {
        empty_response(
            &session.exchange(request(method, target), body, false).await,
            code,
        );
    }
}

async fn rejects_node_updates(session: &mut Session, tag: &str, snapshot: &str) {
    empty_response(
        &put_nodes(session, None, r#"{"nodes":[]}"#, false).await,
        428,
    );
    for body in [
        "",
        "{}",
        r#"{"nodes":[],"extra":true}"#,
        r#"{"nodes":[{"id":"abcdef2345","address":"example.com:443"}]}"#,
        r#"{"nodes":[{"id":"xxxxxxxxxx","address":"10.0.0.2:443"},{"id":"xxxxxxxxxx","address":"10.0.0.3:443"}]}"#,
        r#"{"nodes":[{"id":"abc234","address":"10.0.0.2:443"}]}"#,
        r#"{"nodes":[{"id":"abcdeo2345","address":"10.0.0.2:443"}]}"#,
    ] {
        empty_response(&put_nodes(session, Some(tag), body, false).await, 400);
    }
    let huge = " ".repeat(256 * 1024 + 1);
    empty_response(&put_nodes(session, Some(tag), &huge, true).await, 413);
    let response = session.exchange(request("GET", "/node"), "", false).await;
    assert_eq!(response.headers()[header::ETAG], tag);
    assert_eq!(response.body().as_ref(), snapshot.as_bytes());
    empty_response(
        &session
            .exchange(request("GET", "/node?x=1"), "", false)
            .await,
        400,
    );
    let method = session.exchange(request("POST", "/node"), "", false).await;
    empty_response(&method, 405);
    assert_eq!(method.headers()[header::ALLOW], "GET, PUT");
    empty_response(
        &session.exchange(request("GET", "/node/"), "", false).await,
        404,
    );
}

async fn control_ignores_source_address(address: SocketAddr, config: &Arc<ClientConfig>) {
    // The isolated native runner provisions this address on its private loopback
    // interface before dropping privileges. This is a real TCP peer, not an
    // injected request extension or a caller-controlled Forwarded header.
    let Some(source) = std::env::var_os("NODEKIT_TEST_CONTROL_PEER") else {
        return;
    };
    let source: std::net::IpAddr = source.to_str().unwrap().parse().unwrap();
    assert!(!source.is_loopback());
    let mut session = Session::open_from(address, config, Some(source)).await;
    let response = session.exchange(request("GET", "/node"), "", false).await;
    assert_eq!(response.status(), 200);
    // Removing the source check does not bypass the PUT precondition.
    let mut put = request("PUT", "/node");
    put.headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    empty_response(&session.exchange(put, "{}", false).await, 428);
    empty_response(
        &session
            .exchange(request("GET", "/attestation"), "", false)
            .await,
        404,
    );
}

async fn bounds_nodes_body(address: SocketAddr, config: &Arc<ClientConfig>, etag: &str) {
    let mut session = Session::open(address, config).await;
    let mut pending = request("PUT", "/node");
    pending
        .headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    pending
        .headers_mut()
        .insert(header::IF_MATCH, etag.parse().unwrap());
    pending
        .headers_mut()
        .insert(header::CONTENT_LENGTH, "100".parse().unwrap());
    let (response, mut body) = session.sender.send_request(pending, false).unwrap();
    body.send_data(Bytes::from_static(b"{"), false).unwrap();
    let during = session.exchange(request("GET", "/node"), "", false).await;
    assert_eq!(during.headers()[header::ETAG], etag);
    assert_eq!(during.body().as_ref(), b"{\"nodes\":[]}");
    let response = timeout(Duration::from_secs(7), response)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), 408);
    drop(response);
    let after = session.exchange(request("GET", "/node"), "", false).await;
    assert_eq!(after.headers()[header::ETAG], etag);
    assert_eq!(after.body().as_ref(), b"{\"nodes\":[]}");
}

async fn routes_and_reuses_connection(address: SocketAddr, config: &Arc<ClientConfig>, ca: bool) {
    let mut session = Session::open(address, config).await;
    if ca {
        let mut spoofed = request("GET", "/node");
        *spoofed.uri_mut() = "https://nodekit:444/node".parse().unwrap();
        spoofed
            .headers_mut()
            .insert("x-forwarded-for", "127.0.0.1".parse().unwrap());
        empty_response(&session.exchange(spoofed, "", false).await, 404);
        for auth in [vec![], vec!["Basic abc"], vec!["Bearer a", "Bearer b"]] {
            let mut req = request("POST", "/attestation");
            for value in auth {
                req.headers_mut()
                    .append(header::AUTHORIZATION, value.parse().unwrap());
            }
            let response = session.exchange(req, "", false).await;
            empty_response(&response, 401);
            assert_eq!(response.headers()[header::WWW_AUTHENTICATE], "Bearer");
        }
    }
    let request = |method, path| evidence_request(ca, method, path);
    for (method, path, status) in [
        ("POST", "/attestation", 415),
        ("GET", "/attestation", 405),
        ("OPTIONS", "/attestation", 405),
        ("POST", "/", 404),
        ("POST", "/attestation/", 404),
        ("GET", "/node", 404),
        ("PUT", "/node", 404),
        ("GET", "/node/aaaaaaaaaa", 404),
        ("POST", "/assign", 404),
        ("GET", "/nodes", 404),
        ("PUT", "/nodes", 404),
    ] {
        let response = session.exchange(request(method, path), "", false).await;
        empty_response(&response, status);
        if status == 405 {
            assert_eq!(response.headers()[header::ALLOW], "POST");
        }
    }
    // The removed HTTP/1 override must not impose a 32-header ceiling on H2.
    let mut headers = request("POST", "/attestation");
    for index in 0..40 {
        headers.headers_mut().insert(
            format!("x-fixture-{index}")
                .parse::<header::HeaderName>()
                .unwrap(),
            "value".parse().unwrap(),
        );
    }
    empty_response(&session.exchange(headers, "", false).await, 415);

    // Declared oversized body is rejected before bytes arrive; another stream
    // on this same connection must remain usable afterwards.
    let mut oversized = request("POST", "/attestation");
    oversized
        .headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    oversized
        .headers_mut()
        .insert(header::CONTENT_LENGTH, "1000000000".parse().unwrap());
    let (response, _body) = session.sender.send_request(oversized, false).unwrap();
    let response = timeout(Duration::from_secs(3), response)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status().as_u16(), 413);
    empty_response(
        &session
            .exchange(request("GET", "/attestation"), "", false)
            .await,
        405,
    );

    // Stalled TLS and H2-preface connections must not block a healthy session.
    let _slow_handshake = socket(address);
    let mut slow_preface = connect(address, Arc::clone(config), "nodekit").unwrap();
    slow_preface.write_all(b"PRI * HTTP/2.0\r\n").unwrap();
    slow_preface.flush().unwrap();
    empty_response(
        &session
            .exchange(request("POST", "/attestation"), "", false)
            .await,
        415,
    );
}

async fn bounds_stalled_attestation_body(
    address: SocketAddr,
    config: &Arc<ClientConfig>,
    ca: bool,
) {
    let mut session = Session::open(address, config).await;
    let started = Instant::now();
    let mut stalled = evidence_request(ca, "POST", "/attestation");
    stalled
        .headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    stalled
        .headers_mut()
        .insert(header::CONTENT_LENGTH, "100".parse().unwrap());
    let (response, mut body) = session.sender.send_request(stalled, false).unwrap();
    body.send_data(Bytes::from_static(b"{"), false).unwrap();
    // H2 multiplexing: a separate stream succeeds while this body is pending.
    empty_response(&session.post_json(ca, "{}", false).await, 400);
    let response = timeout(Duration::from_secs(7), response)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), 408);
    assert!(started.elapsed() >= Duration::from_secs(4));
    assert!(started.elapsed() < Duration::from_secs(7));
    // The request deadline must not tear down a healthy multiplexed connection.
    empty_response(&session.post_json(ca, "{}", false).await, 400);
}

async fn rejects_attestation_input(address: SocketAddr, config: &Arc<ClientConfig>, ca: bool) {
    let mut session = Session::open(address, config).await;
    let previous = std::fs::read("/attestation/inblob").unwrap();
    let nonce = serde_json::to_string(&URL_SAFE_NO_PAD.encode([0u8; 32])).unwrap();
    for body in [
        String::new(),
        "{}".into(),
        "null".into(),
        "[]".into(),
        r#"{"nonce":"AA=="}"#.into(),
        serde_json::json!({"nonce": URL_SAFE_NO_PAD.encode([0; 31])}).to_string(),
        serde_json::json!({"nonce": URL_SAFE_NO_PAD.encode([0; 33])}).to_string(),
        serde_json::json!({"nonce": format!("{}B", "A".repeat(42))}).to_string(),
        serde_json::json!({"nonce": format!("{}=", URL_SAFE_NO_PAD.encode([0; 32]))}).to_string(),
        serde_json::json!({"nonce": vec![0; 32]}).to_string(),
        serde_json::json!({"nonce": vec![0; 31]}).to_string(),
        serde_json::json!({"nonce": vec![0; 33]}).to_string(),
        serde_json::json!({"nonce": vec![-1; 32]}).to_string(),
        serde_json::json!({"nonce": vec![256; 32]}).to_string(),
        serde_json::json!({"nonce": vec![0.5; 32]}).to_string(),
        format!(r#"{{"nonce":{nonce},"nonce":{nonce}}}"#),
        format!(r#"{{"nonce":{nonce},"publicKey":[]}}"#),
        format!(r#"{{"nonce":{nonce},"reportData":[]}}"#),
        format!(r#"{{"nonce":{nonce},"provider":"gcp"}}"#),
        format!(r#"{{"nonce":{nonce},"revision":"00000000"}}"#),
        format!(r#"{{"nonce":{nonce},"manifest":"schema = 3"}}"#),
        format!(r#"{{"nonce":{nonce},"format":"intel-tdx-v4"}}"#),
        format!(r#"{{"nonce":{nonce}}}{{}}"#),
    ] {
        empty_response(&session.post_json(ca, &body, false).await, 400);
    }
    for headers in [
        vec![("content-type", "text/plain")],
        vec![("content-type", "application/json; charset=utf-8")],
        vec![
            ("content-type", "application/json"),
            ("content-type", "application/json"),
        ],
        vec![
            ("content-type", "application/json"),
            ("content-encoding", "gzip"),
        ],
    ] {
        let mut invalid = evidence_request(ca, "POST", "/attestation");
        for (name, value) in headers {
            invalid.headers_mut().append(name, value.parse().unwrap());
        }
        empty_response(&session.exchange(invalid, "", false).await, 415);
    }
    assert_eq!(std::fs::read("/attestation/inblob").unwrap(), previous);

    let body = format!(r#"{{"nonce":{nonce}}}"#);
    for streamed in [false, true] {
        for size in [511, 512, 513] {
            let padded = format!("{body}{}", " ".repeat(size - body.len()));
            let response = session.post_json(ca, &padded, streamed).await;
            // Ordinary files cannot commit generation or produce a quote.
            empty_response(&response, if size > 512 { 413 } else { 503 });
        }
    }
}

async fn binds_nonce_to_tls_key(
    address: SocketAddr,
    config: &Arc<ClientConfig>,
    public_key: &[u8],
    ca: bool,
) {
    use sha2::{Digest, Sha256, Sha512};

    let mut session = Session::open(address, config).await;
    let public_key_hash = Sha256::digest(public_key);
    for nonce in [[0u8; 32], [255u8; 32]] {
        let response = session
            .post_json(
                ca,
                &serde_json::json!({"nonce": URL_SAFE_NO_PAD.encode(nonce)}).to_string(),
                false,
            )
            .await;
        empty_response(&response, 503);
        let mut expected = Sha512::new();
        for field in [
            b"nodekit/key-attestation/v1".as_slice(),
            nonce.as_slice(),
            public_key_hash.as_ref(),
        ] {
            expected.update((field.len() as u64).to_be_bytes());
            expected.update(field);
        }
        assert_eq!(
            std::fs::read("/attestation/inblob").unwrap(),
            expected.finalize().to_vec()
        );
        assert_eq!(std::fs::read("/attestation/generation").unwrap(), b"0\n");
    }
}
