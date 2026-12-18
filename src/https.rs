use std::{
    convert::Infallible,
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use crate::certificate::{self, Certificate};
use crate::session::{Metadata, SessionExporter, SessionRoot};
use http_body_util::Full;
use hyper::{
    Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header,
    server::conn::http2,
    service::service_fn,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rcgen::KeyPair;
use rustls::ServerConfig;
mod certificates;
pub mod routing;
pub use certificates::{Certificates, TlsContext};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::{Instant, Sleep, timeout},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// Transport errors contain no evidence or private-key material.
pub type Error = Box<dyn std::error::Error + Send + Sync>;

/// Client key possession is independent of application authority/trust.
#[derive(Clone, Copy)]
pub enum ClientAuth {
    None,
    Possession,
}

pub const ATTESTATION_PORT: u16 = 443;
pub const CA_MANAGEMENT_PORT: u16 = 444;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// TLS provider for CA/Node channels only (including bootstrap and issued mTLS).
/// Keep ring's record ciphers, signature verification and signing; take only
/// the hybrid key-exchange implementation from aws-lc-rs. No process default.
#[must_use]
pub fn transport_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::CryptoProvider {
        kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768],
        ..rustls::crypto::ring::default_provider()
    })
}
const CONNECTION_LIFETIME: Duration = Duration::from_secs(3600);

/// Build TLS from the owned process key, then move that same key into the
/// handler factory. Sharing needed by requests stays inside the application.
/// Both binaries use the logical TLS name `nodekit`; it does not identify a role.
/// The self-signed leaf is not a trust bootstrap. Caller authentication and
/// attestation-based peer trust remain separate. There is no plaintext fallback.
///
/// # Errors
/// Returns certificate/configuration, runtime, listener or connection errors.
pub fn run<F, Fut>(
    key: KeyPair,
    handler: impl FnOnce(KeyPair) -> F,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    let certificate = Certificate::create_self_signed(&key, false)?;
    let store = Arc::new(Certificates::new(&key, certificate)?);
    run_with_certificates(key, store, ClientAuth::None, handler)
}

/// Serve an explicitly constructed process certificate store. The owned key
/// moves into the application; the transport retains only its TLS signer.
/// # Errors
/// Returns TLS, listener or runtime initialization failures.
pub fn run_with_certificates<F, Fut, B>(
    key: KeyPair,
    store: Arc<Certificates>,
    client_auth: ClientAuth,
    handler: impl FnOnce(KeyPair) -> F,
) -> Result<(), Error>
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: hyper::body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Error>,
{
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async move {
            let listener =
                TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, ATTESTATION_PORT)).await?;
            // Construct the application only after bind and inside its runtime:
            // the Node may now start its engine management task.
            serve_on(listener, store, client_auth, handler(key)).await
        })
}

/// Serve one already-bound socket with its own TLS policy and request handler.
/// # Errors
/// Returns TLS configuration, certificate renewal or listener failures.
pub async fn serve_on<F, Fut, B>(
    listener: TcpListener,
    store: Arc<Certificates>,
    client_auth: ClientAuth,
    handler: F,
) -> Result<(), Error>
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: hyper::body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Error>,
{
    let builder = ServerConfig::builder_with_provider(transport_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let builder = match client_auth {
        ClientAuth::None => builder.with_no_client_auth(),
        ClientAuth::Possession => builder.with_client_cert_verifier(Arc::new(ClientVerifier)),
    };
    let config =
        builder.with_cert_resolver(Arc::new(certificates::Selection::new(Arc::clone(&store))));
    serve_with_store(listener, config, handler, Some(store)).await
}

/// Actual accepted TCP peer, inserted by the transport, never from HTTP headers.
/// Applications may inspect it for local-only development endpoints; it is not
/// coordinator authentication. Do not forward those endpoints through a proxy.
#[derive(Clone, Copy, Debug)]
pub struct PeerAddr(SocketAddr);

impl PeerAddr {
    #[must_use]
    pub const fn address(self) -> SocketAddr {
        self.0
    }
}

/// Construct an empty endpoint response using the same body type as data responses.
#[must_use]
pub fn empty(status: StatusCode) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = status;
    response
}

/// Derive the caller identity and its lifetime from the completed handshake,
/// never from a request header. Reject a supplied chain rather than ignoring it.
fn inbound_context(
    tls: &rustls::ServerConnection,
    selected: Option<Arc<Certificate>>,
) -> Result<(Arc<TlsContext>, Duration), Error> {
    let client = match tls.peer_certificates() {
        Some([der]) => Some(Certificate::verify_client(
            der,
            OffsetDateTime::now_utc().unix_timestamp(),
        )?),
        None => None,
        Some(_) => return Err("unexpected TLS client certificate chain".into()),
    };
    let lifetime = client.as_ref().map_or(CONNECTION_LIFETIME, |cert| {
        certificate_lifetime(cert.not_after())
    });
    let context = TlsContext::new(
        client,
        tls.server_name() == Some(certificate::BOOTSTRAP_NAME),
    )
    .with_selected(selected);
    Ok((Arc::new(context), lifetime))
}

fn ca_exporter(
    tls: &rustls::ServerConnection,
    selected: Option<&Certificate>,
) -> Result<Option<Arc<SessionExporter>>, Error> {
    selected
        .filter(|cert| cert.is_ca())
        .map(|ca| {
            SessionExporter::capture(
                |out, label, ctx| tls.export_keying_material(out, label, ctx).map(|_| ()),
                ca.spki(),
            )
            .map(Arc::new)
        })
        .transpose()
}

async fn serve_with_store<F, Fut, B>(
    listener: TcpListener,
    mut config: ServerConfig,
    handler: F,
    store: Option<Arc<Certificates>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: hyper::body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Error>,
{
    // HTTP/2 only. Session resumption and early-data policy are unchanged.
    config.alpn_protocols = vec![b"h2".to_vec()];
    config.send_tls13_tickets = 0;
    config.max_early_data_size = 0;
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    let config = Arc::new(config);
    let handler = Arc::new(handler);
    // Reserve half the CA's existing process budget for each listener.
    let limit = match &store {
        Some(store) if store.bootstrap()?.is_ca() => 32,
        _ => 64,
    };
    let connections = Arc::new(Semaphore::new(limit));

    loop {
        let incoming = async {
            let permit = Arc::clone(&connections).acquire_owned().await?;
            let (stream, peer) = listener.accept().await?;
            Ok::<_, Error>((permit, stream, peer))
        };
        let (permit, stream, peer) = if let Some(store) = &store {
            let expires = store.bootstrap()?.not_after() - certificate::RENEW_SECONDS;
            let delay = Duration::from_secs(
                u64::try_from(expires - OffsetDateTime::now_utc().unix_timestamp()).unwrap_or(0),
            );
            tokio::select! {
                result = incoming => result?,
                () = tokio::time::sleep(delay) => { store.renew_bootstrap()?; continue; }
            }
        } else {
            incoming.await?
        };
        let handler = Arc::clone(&handler);
        let selection = store
            .as_ref()
            .map(|store| Arc::new(certificates::Selection::new(Arc::clone(store))));
        let acceptor = if let Some(selection) = &selection {
            let mut config = (*config).clone();
            config.cert_resolver = selection.clone();
            TlsAcceptor::from(Arc::new(config))
        } else {
            TlsAcceptor::from(Arc::clone(&config))
        };

        tokio::spawn(async move {
            let _permit = permit;
            let _ = timeout(CONNECTION_LIFETIME, async move {
                let Ok(Ok(stream)) = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await
                else {
                    return;
                };
                // A peer may omit ALPN entirely; do not serve HTTP without h2 negotiation.
                if stream.get_ref().1.alpn_protocol() != Some(b"h2".as_slice()) {
                    return;
                }
                let tls = stream.get_ref().1;
                let selected = selection.as_ref().and_then(|selected| selected.selected());
                let Ok((context, client_lifetime)) = inbound_context(tls, selected.clone()) else {
                    return;
                };
                let Ok(exporter) = ca_exporter(tls, selected.as_deref()) else {
                    return;
                };
                let lifetime = selected
                    .map_or(CONNECTION_LIFETIME, |cert| {
                        certificate_lifetime(cert.not_after())
                    })
                    .min(client_lifetime);
                let started = Arc::new(AtomicBool::new(false));
                let stream = DeadlineIo::new(stream, Arc::clone(&started));
                let service = service_fn(move |mut request: Request<Incoming>| {
                    started.store(true, Ordering::Release);
                    if let Some(exporter) = &exporter {
                        request.extensions_mut().insert(Arc::clone(exporter));
                    }
                    request.extensions_mut().insert(PeerAddr(peer));
                    request.extensions_mut().insert(Arc::clone(&context));
                    let response = handler(request);
                    async move {
                        let mut response = response.await;
                        response.headers_mut().insert(
                            header::CACHE_CONTROL,
                            header::HeaderValue::from_static("no-store"),
                        );
                        Ok::<_, Infallible>(response)
                    }
                });

                // Bound incomplete prefaces, idle peers, streams and headers;
                // useful long-lived sessions are no longer killed after 10s.
                let _ = timeout(
                    lifetime,
                    http2::Builder::new(TokioExecutor::new())
                        .max_concurrent_streams(16)
                        .max_header_list_size(16 * 1024)
                        .serve_connection(TokioIo::new(stream), service),
                )
                .await;
            })
            .await;
        });
    }
}

// One deadline-driven I/O wrapper, not a polling task. Require the first
// application request within 5s: preface, SETTINGS or partial headers alone
// cannot slide that deadline. Afterwards incoming traffic (including ping ACKs)
// renews a 45s idle deadline; the outer one-hour lifetime still bounds abuse.
struct DeadlineIo<T> {
    io: T,
    started: Arc<AtomicBool>,
    serving: bool,
    last_read: Instant,
    deadline: Pin<Box<Sleep>>,
}

impl<T> DeadlineIo<T> {
    fn new(io: T, started: Arc<AtomicBool>) -> Self {
        Self {
            io,
            started,
            serving: false,
            last_read: Instant::now(),
            deadline: Box::pin(tokio::time::sleep(HANDSHAKE_TIMEOUT)),
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for DeadlineIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.serving && this.started.load(Ordering::Acquire) {
            this.serving = true;
            this.deadline
                .as_mut()
                .reset(this.last_read + Duration::from_secs(45));
        }
        if this.deadline.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "H2 preface/idle deadline",
            )));
        }
        let before = buffer.filled().len();
        let result = Pin::new(&mut this.io).poll_read(cx, buffer);
        let received = buffer.filled().len() - before;
        if received != 0 {
            this.last_read = Instant::now();
            if this.serving {
                this.deadline
                    .as_mut()
                    .reset(Instant::now() + Duration::from_secs(45));
            }
        }
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for DeadlineIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

trait ConnectionIo: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> ConnectionIo for T {}

type ConnectionStream = tokio_rustls::client::TlsStream<Box<dyn ConnectionIo>>;

#[derive(Debug)]
struct ChangedLeaf;

impl std::fmt::Display for ChangedLeaf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("issued Node leaf differs from installation")
    }
}

impl std::error::Error for ChangedLeaf {}

/// A positive identity rejection invalidates the installed credential. A TCP
/// refusal, timeout, EOF or H2 outage alone says nothing about peer identity.
#[must_use]
pub fn needs_reappraisal(error: &Error) -> bool {
    if error.is::<ChangedLeaf>() {
        return true;
    }
    let tls = error.downcast_ref::<rustls::Error>().or_else(|| {
        error
            .downcast_ref::<std::io::Error>()?
            .get_ref()?
            .downcast_ref::<rustls::Error>()
    });
    matches!(
        tls,
        Some(
            rustls::Error::InvalidCertificate(_)
                | rustls::Error::AlertReceived(
                    rustls::AlertDescription::AccessDenied
                        | rustls::AlertDescription::UnrecognisedName
                )
        )
    )
}

/// An owned TLS/H2 connection. Bootstrap proves possession, not trusted identity;
/// issued connections require the caller's approved issuer and exact leaf.
/// Node evidence bootstrap carries no service credentials. CA session issuance
/// intentionally discloses the service bearer to the TLS peer before appraisal.
/// Dropping it drops the H2 driver/socket; there is no detached driver task.
pub struct Connection {
    sender: h2::client::SendRequest<Bytes>,
    driver: h2::client::Connection<ConnectionStream, Bytes>,
    ping: h2::PingPong,
    heartbeat: Heartbeat,
    exporter: Option<SessionExporter>,
    spki: Vec<u8>,
    leaf: Vec<u8>,
}

impl Connection {
    /// Connect directly to an assigned literal address, TLS1.3/H2 only.
    /// # Errors
    /// Fails on deadlines, invalid bootstrap certificates or protocol errors.
    pub async fn connect(address: SocketAddr, identity: &Certificates) -> Result<Self, Error> {
        Self::connect_with_identity(address, identity, Arc::new(BootstrapVerifier)).await
    }

    /// Possession mTLS to the CA management listener. The caller must independently
    /// authenticate the CA before using this connection for management.
    /// # Errors
    /// Rejects invalid client or CA profiles and TLS/H2 failures.
    pub async fn connect_ca_management(
        address: SocketAddr,
        identity: &Certificates,
    ) -> Result<Self, Error> {
        Self::connect_with_identity(address, identity, Arc::new(CaBootstrapVerifier)).await
    }

    async fn connect_with_identity(
        address: SocketAddr,
        identity: &Certificates,
        verifier: Arc<dyn rustls::client::danger::ServerCertVerifier>,
    ) -> Result<Self, Error> {
        let (client, key) = identity.client_identity()?;
        let config = rustls::ClientConfig::builder_with_provider(transport_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(key)));
        Self::open(
            address,
            certificate::BOOTSTRAP_NAME.to_owned(),
            config,
            Some(client.not_after()),
        )
        .await
    }

    /// Explicit CA-role bootstrap: bounded self-signed CA:true TLS certificate.
    /// This proves key possession only; caller must attest/authorize the CA.
    /// # Errors
    /// Rejects malformed CA profiles and TLS/H2 failures.
    pub async fn connect_ca(address: SocketAddr) -> Result<Self, Error> {
        Self::open(
            address,
            certificate::BOOTSTRAP_NAME.to_owned(),
            Self::ca_config()?,
            None,
        )
        .await
    }

    /// Perform CA bootstrap TLS/H2 over an owned byte stream, without a hint.
    /// The relay operator supplies no certificate, trusted key or verifier.
    /// Dropping this connection also closes the stream; no detached driver.
    /// # Errors
    /// Rejects invalid CA profiles, `CertificateVerify` and protocol/deadline failures.
    pub async fn connect_ca_stream<S>(stream: S) -> Result<Self, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::connect_ca_routed_stream(stream, None).await
    }

    /// A single end-to-end TLS session with an optional advisory CA SNI.
    /// Hint mismatch is not a TLS pin failure: callers appraise the actual key.
    /// # Errors
    /// Rejects malformed hints, invalid CA profiles, signatures and TLS/H2 failures.
    pub async fn connect_ca_routed_stream<S>(stream: S, hint: Option<&str>) -> Result<Self, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::handshake(
            Box::new(stream),
            routing::ca_name(hint)?,
            Self::ca_config()?,
            Instant::now() + CONNECTION_LIFETIME,
        )
        .await
    }

    fn ca_config() -> Result<rustls::ClientConfig, Error> {
        Ok(
            rustls::ClientConfig::builder_with_provider(transport_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(CaBootstrapVerifier))
                .with_no_client_auth(),
        )
    }

    /// Reconnect using the caller's OWN approved issuer and exact expected leaf.
    /// No bootstrap fallback or received-chain trust is performed here.
    /// # Errors
    /// Rejects wrong issuer, SNI, leaf/key, expiry or TLS/H2 errors.
    pub async fn connect_issued(
        address: SocketAddr,
        issuer: &Certificate,
        leaf: &Certificate,
        identity: &Certificates,
    ) -> Result<Self, Error> {
        let (client, key) = identity.client_identity()?;
        Certificate::verify_issued(
            leaf.der(),
            issuer,
            leaf.spki(),
            OffsetDateTime::now_utc().unix_timestamp(),
        )?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(rustls::pki_types::CertificateDer::from(
            issuer.der().to_vec(),
        ))?;
        let config = rustls::ClientConfig::builder_with_provider(transport_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(key)));
        let mut connection = Self::open(
            address,
            certificate::issuer_sni(issuer.spki()),
            config,
            Some(client.not_after()),
        )
        .await?;
        if connection.spki != leaf.spki() || connection.leaf != leaf.der() {
            return Err(Box::new(ChangedLeaf));
        }
        // Complete an application exchange before the server's first-request
        // deadline. H2 PING alone must not bypass the slow-client guard.
        let request = Request::builder()
            .method("HEAD")
            .uri(format!("https://{}/cert", leaf.name()))
            .body(())?;
        let response = connection.request(request, Bytes::new(), 0).await?;
        if response.status() != StatusCode::NO_CONTENT {
            return Err("issued certificate protocol confirmation failed".into());
        }
        Ok(connection)
    }

    async fn open(
        address: SocketAddr,
        name: String,
        config: rustls::ClientConfig,
        client_expires: Option<i64>,
    ) -> Result<Self, Error> {
        let client_deadline =
            Instant::now() + client_expires.map_or(CONNECTION_LIFETIME, certificate_lifetime);
        let socket = tokio::time::timeout_at(
            client_deadline.min(Instant::now() + HANDSHAKE_TIMEOUT),
            TcpStream::connect(address),
        )
        .await??;
        socket.set_nodelay(true)?;
        Self::handshake(Box::new(socket), name, config, client_deadline).await
    }

    async fn handshake(
        socket: Box<dyn ConnectionIo>,
        name: String,
        mut config: rustls::ClientConfig,
        client_deadline: Instant,
    ) -> Result<Self, Error> {
        config.alpn_protocols = vec![b"h2".to_vec()];
        config.resumption = rustls::client::Resumption::disabled();
        config.enable_early_data = false;
        let connector = TlsConnector::from(Arc::new(config));
        let stream = tokio::time::timeout_at(
            client_deadline.min(Instant::now() + HANDSHAKE_TIMEOUT),
            connector.connect(rustls::pki_types::ServerName::try_from(name)?, socket),
        )
        .await??;
        if stream.get_ref().1.alpn_protocol() != Some(b"h2".as_slice()) {
            return Err("peer did not negotiate h2".into());
        }
        let certificates = stream
            .get_ref()
            .1
            .peer_certificates()
            .ok_or("missing TLS leaf")?;
        let (_, certificate) = x509_parser::parse_x509_certificate(certificates[0].as_ref())
            .map_err(|_| "invalid TLS leaf")?;
        let spki = certificate.public_key().raw.to_vec();
        let exporter = if certificate.is_ca() {
            Some(SessionExporter::capture(
                |out, label, ctx| {
                    stream
                        .get_ref()
                        .1
                        .export_keying_material(out, label, ctx)
                        .map(|_| ())
                },
                &spki,
            )?)
        } else {
            None
        };
        let expires = client_deadline.min(
            Instant::now() + certificate_lifetime(certificate.validity().not_after.timestamp()),
        );
        let leaf = certificates[0].as_ref().to_vec();
        let (sender, mut driver) = tokio::time::timeout_at(
            expires.min(Instant::now() + HANDSHAKE_TIMEOUT),
            h2::client::Builder::new()
                .enable_push(false)
                .max_header_list_size(16 * 1024)
                .handshake(stream),
        )
        .await??;
        let ping = driver.ping_pong().ok_or("missing H2 ping handle")?;
        if Instant::now() >= expires {
            return Err("certificate expired during H2 setup".into());
        }
        Ok(Self {
            sender,
            driver,
            ping,
            heartbeat: Heartbeat {
                next: Instant::now() + Duration::from_secs(20),
                outstanding: None,
                expires,
            },
            spki,
            leaf,
            exporter,
        })
    }

    /// Derive a retained root for accepted metadata on this actual CA connection.
    /// This operation is not itself evidence appraisal.
    /// # Errors
    /// Rejects non-CA connections and key derivation failures.
    pub fn session_root(&self, metadata: &Metadata) -> Result<SessionRoot, Error> {
        self.exporter
            .as_ref()
            .ok_or("missing CA TLS exporter")?
            .derive(metadata)
    }

    /// SPKI from this connection's handshake, not from a response field.
    #[must_use]
    pub fn spki(&self) -> &[u8] {
        &self.spki
    }

    /// Exact peer leaf DER captured at this connection's TLS handshake.
    /// This is transport evidence, not approval of the peer's software or role.
    /// It does not change when the peer later renews its certificate.
    #[must_use]
    pub fn peer_certificate(&self) -> &[u8] {
        &self.leaf
    }

    /// Perform one bounded exchange while driving this same TLS/H2 connection.
    /// No redirects, compression decoding or automatic request retries.
    /// # Errors
    /// Returns transport, framing, body-limit or deadline failures.
    pub async fn request(
        &mut self,
        request: Request<()>,
        body: Bytes,
        limit: usize,
    ) -> Result<Response<Bytes>, Error> {
        if body.len() > 64 * 1024 {
            return Err("outbound request exceeds limit".into());
        }
        let sender = &mut self.sender;
        let exchange = async {
            std::future::poll_fn(|cx| sender.poll_ready(cx)).await?;
            let (response, mut send) = sender.send_request(request, body.is_empty())?;
            if !body.is_empty() {
                send.send_data(body, true)?;
            }
            let (parts, mut receive) = response.await?.into_parts();
            let mut lengths = parts.headers.get_all(header::CONTENT_LENGTH).iter();
            let length = lengths
                .next()
                .map(|value| -> Result<usize, Error> {
                    value
                        .to_str()?
                        .parse::<usize>()
                        .map_err(|_| "invalid content length".into())
                })
                .transpose()?;
            if lengths.next().is_some() || length.is_some_and(|length| length > limit) {
                return Err::<Response<Bytes>, Error>(
                    "response content length exceeds limit or is duplicated".into(),
                );
            }
            let mut bytes = Vec::new();
            while let Some(data) = receive.data().await {
                let data = data?;
                if data.len() > limit.saturating_sub(bytes.len()) {
                    return Err("response exceeds limit".into());
                }
                bytes.extend_from_slice(&data);
                receive.flow_control().release_capacity(data.len())?;
            }
            if receive.trailers().await?.is_some()
                || length.is_some_and(|length| length != bytes.len())
            {
                return Err("unexpected trailers or content length mismatch".into());
            }
            Ok(Response::from_parts(parts, Bytes::from(bytes)))
        };
        drive(
            &mut self.driver,
            &mut self.ping,
            &mut self.heartbeat,
            timeout(REQUEST_TIMEOUT, exchange),
        )
        .await?
        .map_err(|error| -> Error { error.into() })?
    }

    /// Drive TLS/H2 and keepalive while unrelated local work is pending.
    /// Dropping this future never resets outstanding ping or lifetime deadlines.
    /// # Errors
    /// Rejects connection loss, missing ACKs and absolute lifetime expiry.
    pub async fn while_open<F: Future>(&mut self, work: F) -> Result<F::Output, Error> {
        drive(&mut self.driver, &mut self.ping, &mut self.heartbeat, work).await
    }

    /// Keep the connection driven until close or a transport deadline.
    /// # Errors
    /// Returns on peer close, ping failure or the bounded connection lifetime.
    pub async fn closed(&mut self) -> Result<(), Error> {
        self.while_open(std::future::pending::<()>()).await
    }
}

// Preserve fractional seconds and capture the deadline before any later await.
// H2 setup or a certificate replacement must never slide the accepted expiry.
fn certificate_lifetime(expires: i64) -> Duration {
    u64::try_from(expires)
        .ok()
        .and_then(|seconds| std::time::UNIX_EPOCH.checked_add(Duration::from_secs(seconds)))
        .and_then(|expiry| expiry.duration_since(std::time::SystemTime::now()).ok())
        .unwrap_or_default()
        .min(CONNECTION_LIFETIME)
}

struct Heartbeat {
    next: Instant,
    outstanding: Option<Instant>,
    expires: Instant,
}

async fn drive<F: Future>(
    driver: &mut h2::client::Connection<ConnectionStream, Bytes>,
    ping: &mut h2::PingPong,
    heartbeat: &mut Heartbeat,
    work: F,
) -> Result<F::Output, Error> {
    tokio::pin!(work);
    loop {
        let deadline = heartbeat.outstanding.unwrap_or(heartbeat.next);
        tokio::select! {
            biased;
            result = &mut *driver => { result?; return Err("H2 connection closed".into()); }
            () = tokio::time::sleep_until(heartbeat.expires) => return Err("connection lifetime expired".into()),
            () = tokio::time::sleep_until(deadline) => {
                if heartbeat.outstanding.is_some() { return Err("H2 ping ACK deadline expired".into()); }
                ping.send_ping(h2::Ping::opaque())?;
                heartbeat.outstanding = Some(Instant::now() + HANDSHAKE_TIMEOUT);
            }
            acknowledged = std::future::poll_fn(|cx| ping.poll_pong(cx)), if heartbeat.outstanding.is_some() => {
                acknowledged?;
                heartbeat.outstanding = None;
                heartbeat.next = Instant::now() + Duration::from_secs(20);
            }
            result = &mut work => return Ok(result),
        }
    }
}

// The explicit bootstrap policy is intentionally not a trust-all verifier:
// single bounded self-signed P256 leaf, signature/validity/name/EKU checks, then
// ordinary TLS1.3 CertificateVerify. The temporary leaf trust anchor is scoped
// to this handshake only; no TOFU pin, shared trust-store insertion or CA approval.
#[derive(Debug)]
struct BootstrapVerifier;

impl rustls::client::danger::ServerCertVerifier for BootstrapVerifier {
    fn verify_server_cert(
        &self,
        leaf: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        name: &rustls::pki_types::ServerName<'_>,
        ocsp: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let invalid = || rustls::Error::General("invalid bootstrap leaf".into());
        if leaf.len() > 16 * 1024 || !intermediates.is_empty() {
            return Err(invalid());
        }
        let (remaining, cert) =
            x509_parser::parse_x509_certificate(leaf.as_ref()).map_err(|_| invalid())?;
        let key = cert.public_key();
        if !remaining.is_empty()
            || cert.subject() != cert.issuer()
            || cert.is_ca()
            || cert.signature_algorithm != cert.tbs_certificate.signature
            || key.algorithm.algorithm.to_id_string() != "1.2.840.10045.2.1"
            || key
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .is_none_or(|oid| oid.to_id_string() != "1.2.840.10045.3.1.7")
            || cert.verify_signature(None).is_err()
        {
            return Err(invalid());
        }
        let mut roots = rustls::RootCertStore::empty();
        roots.add(leaf.clone().into_owned())?;
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()
        .map_err(|_| invalid())?;
        verifier.verify_server_cert(leaf, intermediates, name, ocsp, now)
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS1.2 is not supported".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        signature: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            signature,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![rustls::SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

/// Certificate profile and key-possession verification, never CA approval.
/// No trust roots or caller-key allowlist; `CertificateVerify` is mandatory.
#[derive(Debug)]
struct ClientVerifier;

impl rustls::server::danger::ClientCertVerifier for ClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        leaf: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        let invalid = || rustls::Error::General("invalid client possession certificate".into());
        if !intermediates.is_empty() {
            return Err(invalid());
        }
        Certificate::verify_client(leaf, i64::try_from(now.as_secs()).map_err(|_| invalid())?)
            .map_err(|_| invalid())?;
        Ok(rustls::server::danger::ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS1.2 is not supported".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        signature: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            signature,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![rustls::SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

#[derive(Debug)]
struct CaBootstrapVerifier;

impl rustls::client::danger::ServerCertVerifier for CaBootstrapVerifier {
    fn verify_server_cert(
        &self,
        leaf: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        name: &rustls::pki_types::ServerName<'_>,
        ocsp: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let invalid = || rustls::Error::General("invalid CA bootstrap certificate".into());
        if !intermediates.is_empty()
            || !ocsp.is_empty()
            || routing::ca_hint(&name.to_str()).is_err()
        {
            return Err(invalid());
        }
        // Routing SNI is NOT the certificate identity. Keep the exact existing
        // CA:true/nodekit profile; attestation authorizes the ACTUAL TLS key.
        Certificate::verify_self_signed(
            leaf,
            true,
            i64::try_from(now.as_secs()).map_err(|_| invalid())?,
        )
        .map_err(|_| invalid())?;
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        signature: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        BootstrapVerifier.verify_tls12_signature(message, cert, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        signature: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        BootstrapVerifier.verify_tls13_signature(message, cert, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![rustls::SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

#[cfg(test)]
async fn serve<F, Fut>(listener: TcpListener, config: ServerConfig, handler: F) -> Result<(), Error>
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    serve_with_store(listener, config, handler, None).await
}

#[cfg(test)]
#[path = "../tests/support/certificates.rs"]
mod certificate_tests;

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, PublicKeyData};
    use rustls::{
        ClientConfig, RootCertStore,
        pki_types::{PrivatePkcs8KeyDer, ServerName},
    };
    use tokio_rustls::TlsConnector;

    use super::*;

    #[tokio::test]
    async fn real_ca_resolver_accepts_other_key_hint_without_changing_certificate_identity() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let certificate = Certificate::create_self_signed(&key, true).unwrap();
        let expected = certificate.spki().to_vec();
        let store = Arc::new(Certificates::new(&key, certificate).unwrap());
        let config = ServerConfig::builder_with_provider(transport_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(certificates::Selection::new(Arc::clone(&store))));
        let server = tokio::spawn(serve_with_store(
            listener,
            config,
            |_| async { empty(StatusCode::METHOD_NOT_ALLOWED) },
            Some(store),
        ));
        let other_key = "a".repeat(64);
        for hint in [None, Some(other_key.as_str())] {
            let stream = TcpStream::connect(address).await.unwrap();
            let mut connection = Connection::connect_ca_routed_stream(stream, hint)
                .await
                .unwrap();
            assert_eq!(connection.spki(), expected);
            assert_eq!(
                Certificate::verify_self_signed(
                    connection.peer_certificate(),
                    true,
                    OffsetDateTime::now_utc().unix_timestamp()
                )
                .unwrap()
                .name(),
                certificate::BOOTSTRAP_NAME
            );
            let request = Request::builder()
                .method("HEAD")
                .uri("https://nodekit/attestation")
                .body(())
                .unwrap();
            assert_eq!(
                connection
                    .request(request, Bytes::new(), 0)
                    .await
                    .unwrap()
                    .status(),
                StatusCode::METHOD_NOT_ALLOWED
            );
        }
        server.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn both_tls_peers_derive_distinct_sessions_across_requests_and_connections() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = Certificate::create_self_signed(&key, true).unwrap();
        let store = Arc::new(Certificates::new(&key, cert).unwrap());
        let config = ServerConfig::builder_with_provider(transport_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(certificates::Selection::new(Arc::clone(&store))));
        let sessions = Arc::new(crate::session::CaSessions::default());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let server = tokio::spawn(serve_with_store(
            listener,
            config,
            move |request| {
                let tx = tx.clone();
                let sessions = Arc::clone(&sessions);
                async move {
                    let exporter = request.extensions().get::<Arc<SessionExporter>>().unwrap();
                    // Synthetic native bytes exercise the success response path, not appraisal.
                    crate::evidence_response(
                        attestation::Evidence {
                            // Header-only TDX v4 fixture for session framing, not appraisal.
                            report: vec![4, 0, 2, 0, 0x81, 0, 0, 0],
                            auxiliary: vec![],
                        },
                        &crate::BUILD,
                        || {
                            let fingerprint =
                                crate::session::KeyFingerprint::from_headers(request.headers())
                                    .ok_or(StatusCode::UNAUTHORIZED)?;
                            let meta = sessions.issue(exporter, fingerprint)?;
                            tx.send(exporter.derive(&meta).unwrap())
                                .unwrap_or_else(|_| panic!("test peer gone"));
                            Ok(Some(meta))
                        },
                    )
                }
            },
            Some(store),
        ));
        // Failed assertions may print both operands; compare digests, not key bytes.
        let digest =
            |root: &SessionRoot| ring::digest::digest(&ring::digest::SHA256, root.as_bytes());
        let mut conn = Connection::connect_ca(address).await.unwrap();
        let mut previous = None;
        for _ in 0..2 {
            let req = Request::builder()
                .header(header::AUTHORIZATION, "Bearer fixture-key")
                .method("POST")
                .uri("https://nodekit/attestation")
                .body(())
                .unwrap();
            let response = conn.request(req, Bytes::new(), 768 * 1024).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let (_, meta) = crate::session::parse_evidence(response.body()).unwrap();
            let root = conn.session_root(&meta).unwrap();
            assert_eq!(
                digest(&rx.recv().await.unwrap()).as_ref(),
                digest(&root).as_ref()
            );
            if let Some((old_meta, old_root)) = &previous {
                assert_ne!(digest(old_root).as_ref(), digest(&root).as_ref());
                assert_eq!(
                    digest(&conn.session_root(old_meta).unwrap()).as_ref(),
                    digest(old_root).as_ref()
                );
            }
            previous = Some((meta, root));
        }
        drop(conn);
        let (meta, retained) = previous.unwrap();
        let another = Connection::connect_ca(address).await.unwrap();
        assert_ne!(
            digest(&another.session_root(&meta).unwrap()).as_ref(),
            digest(&retained).as_ref()
        );
        server.abort();
        let _ = server.await;
    }

    #[test]
    fn ca_routing_sni_does_not_relax_certificate_profile_or_accept_arbitrary_names() {
        use rustls::client::danger::ServerCertVerifier;
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let ca = Certificate::create_self_signed(&key, true).unwrap();
        let node = Certificate::create_self_signed(&key, false).unwrap();
        let route = routing::ca_name(Some(&"a".repeat(64))).unwrap();
        let name = ServerName::try_from(route).unwrap();
        let now = rustls::pki_types::UnixTime::now();
        let leaf = rustls::pki_types::CertificateDer::from(ca.der());
        assert!(
            CaBootstrapVerifier
                .verify_server_cert(&leaf, &[], &name, &[], now)
                .is_ok()
        );
        assert!(
            CaBootstrapVerifier
                .verify_server_cert(
                    &rustls::pki_types::CertificateDer::from(node.der()),
                    &[],
                    &name,
                    &[],
                    now
                )
                .is_err()
        );
        assert!(
            CaBootstrapVerifier
                .verify_server_cert(&leaf, std::slice::from_ref(&leaf), &name, &[], now)
                .is_err()
        );
        for invalid in ["arbitrary.example", "a.ca.nodekit", "nodekit.example"] {
            assert!(
                CaBootstrapVerifier
                    .verify_server_cert(
                        &leaf,
                        &[],
                        &ServerName::try_from(invalid).unwrap(),
                        &[],
                        now
                    )
                    .is_err()
            );
        }
    }

    #[test]
    fn bootstrap_checks_signature_validity_name_and_chain_without_claiming_identity() {
        use rustls::client::danger::ServerCertVerifier;
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = CertificateParams::new(vec!["nodekit".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let name = ServerName::try_from("nodekit").unwrap();
        let now = rustls::pki_types::UnixTime::now();
        assert!(
            BootstrapVerifier
                .verify_server_cert(cert.der(), &[], &name, &[], now)
                .is_ok()
        );
        assert!(
            BootstrapVerifier
                .verify_server_cert(
                    cert.der(),
                    std::slice::from_ref(cert.der()),
                    &name,
                    &[],
                    now
                )
                .is_err()
        );
        let wrong = ServerName::try_from("wrong-name").unwrap();
        assert!(
            BootstrapVerifier
                .verify_server_cert(cert.der(), &[], &wrong, &[], now)
                .is_err()
        );
        let mut corrupt = cert.der().to_vec();
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(
            BootstrapVerifier
                .verify_server_cert(&corrupt.into(), &[], &name, &[], now)
                .is_err()
        );
        let mut params = CertificateParams::new(vec!["nodekit".into()]).unwrap();
        params.not_before = OffsetDateTime::now_utc() - time::Duration::days(2);
        params.not_after = OffsetDateTime::now_utc() - time::Duration::days(1);
        let expired = params.self_signed(&key).unwrap();
        assert!(
            BootstrapVerifier
                .verify_server_cert(expired.der(), &[], &name, &[], now)
                .is_err()
        );
    }

    #[tokio::test]
    async fn only_a_complete_request_replaces_the_fixed_initial_deadline() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut client, server) = tokio::io::duplex(64);
        let started = Arc::new(AtomicBool::new(false));
        let mut io = DeadlineIo::new(server, Arc::clone(&started));
        let initial = io.deadline.deadline();
        client.write_all(b"PRI ").await.unwrap();
        io.read_exact(&mut [0u8; 4]).await.unwrap();
        assert_eq!(io.deadline.deadline(), initial);
        client
            .write_all(b"* HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .await
            .unwrap();
        io.read_exact(&mut [0u8; 20]).await.unwrap();
        assert_eq!(io.deadline.deadline(), initial);
        started.store(true, Ordering::Release);
        client.write_all(b"x").await.unwrap();
        io.read_u8().await.unwrap();
        assert!(io.deadline.deadline() > initial + Duration::from_secs(35));
        io.deadline.as_mut().reset(Instant::now());
        assert_eq!(
            io.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[tokio::test]
    async fn reuses_h2_connection_with_the_same_key_and_preserves_responses() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let key = Arc::new(KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap());
        let expected_public_key = key.subject_public_key_info();
        let certificate = CertificateParams::new(vec!["fixture".to_owned()])
            .unwrap()
            .self_signed(key.as_ref())
            .unwrap();
        let config = ServerConfig::builder_with_provider(transport_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(certificate.der().clone()).unwrap();
        let mut client = ClientConfig::builder_with_provider(transport_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![b"h2".to_vec()];
        let connector = TlsConnector::from(Arc::new(client));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let observed = Arc::clone(&seen);
        let handler_key = Arc::clone(&key);
        let task = tokio::spawn(serve(listener, config, move |request| {
            let key = Arc::clone(&handler_key);
            let observed = Arc::clone(&observed);
            async move {
                tokio::task::yield_now().await;
                observed.lock().unwrap().push(key);
                let peer = request.extensions().get::<PeerAddr>().unwrap().address();
                assert!(peer.ip().is_loopback());
                assert_ne!(peer.port(), 0);
                if request.uri().path() != "/custom" {
                    return empty(StatusCode::NOT_FOUND);
                }
                let mut response = Response::new(Full::new(Bytes::from_static(b"custom body")));
                *response.status_mut() = StatusCode::CREATED;
                response.headers_mut().insert(
                    header::CONTENT_TYPE,
                    header::HeaderValue::from_static("text/plain"),
                );
                response
            }
        }));

        // Both requests use one authenticated TLS/H2 connection, not two sockets.
        let stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let stream = connector
            .connect(ServerName::try_from("fixture").unwrap(), stream)
            .await
            .unwrap();
        assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        let (mut sender, connection) = h2::client::handshake(stream).await.unwrap();
        let driver = tokio::spawn(connection);
        for (path, status, body) in [("/custom", 201, "custom body"), ("/unknown", 404, "")] {
            if path == "/unknown" {
                tokio::time::sleep(Duration::from_secs(11)).await;
            }
            let request = Request::builder()
                .uri(format!("https://fixture{path}"))
                .body(())
                .unwrap();
            let (response, _) = sender.send_request(request, true).unwrap();
            let response = timeout(Duration::from_secs(2), response)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(response.version(), hyper::Version::HTTP_2);
            assert_eq!(response.status().as_u16(), status);
            assert!(!response.headers().contains_key(header::CONNECTION));
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            if status == 201 {
                assert_eq!(response.headers()[header::CONTENT_TYPE], "text/plain");
            }
            let mut received = Vec::new();
            let mut incoming = response.into_body();
            while let Some(chunk) = incoming.data().await {
                received.extend_from_slice(&chunk.unwrap());
            }
            assert_eq!(received, body.as_bytes());
        }
        driver.abort();
        task.abort();
        let _ = task.await;

        let keys = seen.lock().unwrap();
        assert_eq!(keys.len(), 2);
        assert!(Arc::ptr_eq(&keys[0], &keys[1]));
        assert!(Arc::ptr_eq(&keys[0], &key));
        assert_eq!(keys[0].subject_public_key_info(), expected_public_key);
    }
}
