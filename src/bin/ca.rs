use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    net::SocketAddr,
    process::ExitCode,
    sync::{Arc, Mutex},
    time::Duration,
};

use nodekit::worker::discovery as nix_discovery;

use attestation::{
    Attester as _, Verifier as _,
    tdx::{self, Attester},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Body, Bytes, Incoming},
    header::{self, HeaderMap, HeaderValue},
};
use nodekit::providers::gcp::expected::Expected;
use nodekit::{
    binding::{self, Placement},
    certificate::{self, Certificate},
    https,
    session::CaSessions,
    verification::{self, EvidenceBody, INTEL_ROOT},
};
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256, PublicKeyData};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::{
    sync::Semaphore,
    task::JoinHandle,
    time::{Instant, sleep},
};

const BODY_LIMIT: usize = 256 * 1024;
const NODE_LIMIT: usize = 1024;

fn main() -> ExitCode {
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--worker-bwrap")
    {
        return worker_bwrap();
    }
    std::hint::black_box((nodekit::MANIFEST, nodekit::PROVIDER, nodekit::REVISION));

    match (|| -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        // No separate verification command/configuration or issuance switch.
        // Tool availability is checked when an assignment needs a build.
        let verification = Some(Arc::new(Local::discover()?));
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let attester = Attester::open()?;

        run(key, attester, verification)
    })() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ca: {error}");
            ExitCode::FAILURE
        }
    }
}

// Trusted bootstrap trampoline, before any key/attester/runtime is created.
// NNP remains set. Clearing ambient capabilities makes non-root bwrap's exec
// unprivileged; bwrap rejects inherited permitted capabilities. This executable
// is projected only into the trusted bootstrap view, never the image worker.
fn worker_bwrap() -> ExitCode {
    eprintln!(
        "ca: worker launcher failed: {}",
        nodekit::worker::trampoline()
    );
    ExitCode::FAILURE
}

fn run(
    key: KeyPair,
    attester: Attester,
    verification: Option<Arc<Local>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let certificate = Certificate::create_self_signed(&key, true)?;
    let certificates = Arc::new(https::Certificates::new(&key, certificate.clone())?);
    https::run_with_certificates(
        key,
        Arc::clone(&certificates),
        https::ClientAuth::OptionalPossession,
        move |key| {
            let signer = Arc::new(Signer { key, certificates });
            let mut nodes = Nodes::with_verification(&signer.key, verification);
            nodes.signer = Some(Arc::clone(&signer));
            let ca = Arc::new(Ca {
                nodes: Mutex::new(nodes),
                sessions: Arc::default(),
                signer,
                attester,
            });
            move |request| {
                let ca = Arc::clone(&ca);
                async move { ca.handle(request).await }
            }
        },
    )
}

struct Ca {
    sessions: Arc<CaSessions>,
    signer: Arc<Signer>,
    attester: Attester,
    nodes: Mutex<Nodes>,
}

impl Ca {
    async fn handle(&self, request: Request<Incoming>) -> Response<Full<Bytes>> {
        if request.uri().path() == "/assign" {
            if request.method() != Method::POST {
                return binding::post_only();
            }
            return https::empty(
                self.assign(request)
                    .await
                    .err()
                    .unwrap_or(StatusCode::NO_CONTENT),
            );
        }
        if request.uri().path() == "/node" || request.uri().path().starts_with("/node/") {
            let peer = request.extensions().get::<https::PeerAddr>().copied();
            return nodes_response(request, peer.map(https::PeerAddr::address), &self.nodes).await;
        }
        nodekit::handle_ca(request, &self.signer.key, &self.attester, &self.sessions).await
    }

    async fn assign(&self, request: Request<Incoming>) -> Result<(), StatusCode> {
        let (node_id, lease) = binding::prepare(request, &self.sessions).await?;
        let placement = || -> Result<Arc<Placement>, StatusCode> {
            let nodes = self
                .nodes
                .lock()
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            let node = nodes.entries.get(&node_id).ok_or(StatusCode::NOT_FOUND)?;
            Ok(Arc::clone(&node.ready))
        };
        let current = placement()?;
        current.confirm(lease).await?;
        if !Arc::ptr_eq(&current, &placement()?) {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        Ok(())
    }
}

#[derive(Clone, Default, Serialize)]
#[serde(tag = "status", rename_all = "lowercase")]
enum VerificationStatus {
    #[default]
    Pending,
    Unavailable,
    Ready {
        issuer: String,
        certificate: String,
        model: Option<String>,
        #[serde(skip)]
        until: i64,
        #[serde(skip)]
        deadline: Instant,
    },
}

type StatusSlot = Arc<Mutex<VerificationStatus>>;
type Ready = Arc<Placement>;

struct Control {
    status: StatusSlot,
    active: Arc<Mutex<bool>>,
    ready: Ready,
}

// Workers own only their private slot, never Ca/Nodes or a lookup by ID. An
// obsolete worker cannot publish into a replacement entry; no generation needed.
struct Node {
    status: StatusSlot,
    address: SocketAddr,
    task: Option<JoinHandle<()>>,
    candidate: Arc<Mutex<Option<Candidate>>>,
    active: Arc<Mutex<bool>>,
    ready: Ready,
    signer: Option<Arc<Signer>>,
}

impl Node {
    fn new(address: SocketAddr) -> Self {
        Self {
            status: Arc::default(),
            address,
            task: None,
            candidate: Arc::new(Mutex::new(None)),
            active: Arc::new(Mutex::new(true)),
            ready: Arc::default(),
            signer: None,
        }
    }

    fn start(
        &mut self,
        attempts: &Arc<Semaphore>,
        sockets: &Arc<Semaphore>,
        verification: Option<Arc<Local>>,
    ) {
        if self.task.is_some() {
            return;
        }
        self.task = Some(tokio::spawn(connect_node(
            self.address,
            Arc::clone(&self.candidate),
            Arc::clone(attempts),
            Arc::clone(sockets),
            verification,
            self.signer.clone(),
            Control {
                status: Arc::clone(&self.status),
                active: Arc::clone(&self.active),
                ready: Arc::clone(&self.ready),
            },
        )));
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        if let Ok(mut active) = self.active.lock() {
            *active = false;
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
        if let Ok(mut slot) = self.candidate.lock() {
            *slot = None;
        }
    }
}

// Evidence plus an optional image binding, never service authorization. Neither
// this slot nor any result survives its owning assignment/connection.
#[derive(Clone, Serialize)]
struct Candidate {
    received_at: std::time::SystemTime,
    nonce: [u8; 32],
    spki: Vec<u8>,
    expected_report_data: Vec<u8>,
    response: EvidenceBody,
    binding: Option<LocalBinding>,
}

async fn bootstrap(
    address: SocketAddr,
    identity: &https::Certificates,
) -> Result<(https::Connection, Candidate), https::Error> {
    identity.renew_bootstrap()?;
    let mut connection = https::Connection::connect(address, identity).await?;
    let candidate = challenge(&mut connection).await?;
    Ok((connection, candidate))
}

async fn challenge(connection: &mut https::Connection) -> Result<Candidate, https::Error> {
    let mut nonce = [0u8; 32];
    rustls::crypto::ring::default_provider()
        .secure_random
        .fill(&mut nonce)
        .map_err(|_| "challenge entropy unavailable")?;
    let request = Request::builder()
        .method(Method::POST)
        .uri("https://nodekit/attestation")
        .header(header::CONTENT_TYPE, "application/json")
        .body(())?;
    let body = Bytes::from(serde_json::to_vec(
        &serde_json::json!({"nonce":URL_SAFE_NO_PAD.encode(nonce)}),
    )?);
    let response = connection.request(request, body, 768 * 1024).await?;
    let mut types = response.headers().get_all(header::CONTENT_TYPE).iter();
    if response.status() != StatusCode::OK
        || !types
            .next()
            .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"application/json"))
        || types.next().is_some()
        || response.headers().contains_key(header::CONTENT_ENCODING)
    {
        return Err("unexpected evidence response status or representation".into());
    }
    let response = EvidenceBody::parse(response.body())?;
    let spki = connection.spki().to_vec();
    let expected_report_data = nodekit::attestation::report_data(&nonce, &spki).to_vec();
    let candidate = Candidate {
        received_at: std::time::SystemTime::now(),
        nonce,
        spki,
        expected_report_data,
        response,
        binding: None,
    };
    Ok(candidate)
}

async fn connect_node(
    address: SocketAddr,
    candidate: Arc<Mutex<Option<Candidate>>>,
    attempts: Arc<Semaphore>,
    sockets: Arc<Semaphore>,
    verification: Option<Arc<Local>>,
    signer: Option<Arc<Signer>>,
    control: Control,
) {
    // Also runs when task abortion drops the in-flight build/verification.
    struct Clear(Arc<Mutex<Option<Candidate>>>);
    impl Drop for Clear {
        fn drop(&mut self) {
            if let Ok(mut slot) = self.0.lock() {
                *slot = None;
            }
        }
    }
    let _clear = Clear(Arc::clone(&candidate));
    if let (Some(signer), Some(config)) = (signer.as_ref(), verification.as_ref()) {
        certified_node(
            address, &candidate, &attempts, &sockets, config, signer, &control,
        )
        .await;
        return;
    }
    let identity = match signer {
        Some(signer) => Arc::clone(&signer.certificates),
        None => {
            // Only private transport/producer fixtures omit the production signer.
            #[cfg(test)]
            {
                test_identity()
            }
            #[cfg(not(test))]
            {
                return;
            }
        }
    };
    let mut delay = Duration::from_secs(1);
    loop {
        let Ok(socket) = Arc::clone(&sockets).acquire_owned().await else {
            return;
        };
        let Ok(attempt) = Arc::clone(&attempts).acquire_owned().await else {
            return;
        };
        let result = bootstrap(address, &identity).await;
        drop(attempt);

        match result {
            Ok((mut connection, received)) => {
                {
                    let Ok(mut slot) = candidate.lock() else {
                        return;
                    };
                    *slot = Some(received.clone());
                }
                eprintln!("ca: {address}: received unverified evidence");
                let established = Instant::now();
                if let Some(config) = &verification {
                    match local_check(config, &mut connection, &received).await {
                        Ok(fresh) => {
                            let Ok(mut slot) = candidate.lock() else {
                                return;
                            };
                            *slot = Some(fresh);
                            eprintln!(
                                "ca: {address}: image binding verified; no certificate issued"
                            );
                        }
                        Err(_) => {
                            eprintln!("ca: {address}: image verification failed; not authorized");
                        }
                    }
                }
                // No attestation polling/retry on this key. A new connection
                // starts with a new challenge and reuses only image artifacts.
                let _ = connection.closed().await;
                let Ok(mut slot) = candidate.lock() else {
                    return;
                };
                *slot = None;
                if established.elapsed() >= Duration::from_secs(60) {
                    delay = Duration::from_secs(1);
                }
            }
            Err(_) => eprintln!("ca: {address}: bootstrap failed; retrying"),
        }
        // No socket or attempt permit is held across backoff. A Node abort also
        // drops the locally-driven H2 connection; no detached driver survives.
        drop(socket);
        let mut jitter = [0u8; 2];
        let _ = rustls::crypto::ring::default_provider()
            .secure_random
            .fill(&mut jitter);
        sleep(delay + Duration::from_millis(u64::from(u16::from_be_bytes(jitter)) % 251)).await;
        delay = (delay * 2).min(Duration::from_secs(30));
    }
}

// One process identity, shared as a whole with scoped assignment tasks. No
// copied private keys, signing RPC/queue, Ca ownership or ID lookup in a task.
struct Signer {
    key: KeyPair,
    certificates: Arc<https::Certificates>,
}

struct Issued {
    issuer: Arc<Certificate>,
    leaf: Certificate,
}

impl Issued {
    fn ready(&self, connection: &https::Connection, deadline: Instant) -> VerificationStatus {
        VerificationStatus::Ready {
            issuer: URL_SAFE_NO_PAD.encode(self.issuer.der()),
            certificate: URL_SAFE_NO_PAD.encode(self.leaf.der()),
            model: connection.generate_model().map(str::to_owned),
            until: self.leaf.not_after() - certificate::RENEW_SECONDS,
            deadline,
        }
    }
}

impl Signer {
    fn issue(
        &self,
        slot: &Mutex<Option<Candidate>>,
        fresh: Candidate,
        active: &Mutex<bool>,
    ) -> Result<Issued, https::Error> {
        let active = active.lock().map_err(|_| "assignment state unavailable")?;
        if !*active {
            return Err("assignment removed before signing".into());
        }
        let mut current = slot.lock().map_err(|_| "candidate state unavailable")?;
        let previous = current.as_ref().ok_or("assignment no longer active")?;
        if previous.spki != fresh.spki
            || fresh.received_at.elapsed()? > Duration::from_secs(120)
            || fresh.response.revision.len() != 40
            || fresh.response.revision.bytes().all(|b| b == b'0')
        {
            return Err("candidate is not issuable".into());
        }
        let binding = fresh.binding.as_ref().ok_or("missing image binding")?;
        binding.check(&binding.key, &fresh)?;
        if fresh.expected_report_data
            != nodekit::attestation::report_data(&fresh.nonce, &fresh.spki)
        {
            return Err("candidate challenge binding changed".into());
        }
        let policy = binding
            .certificate_policy
            .as_ref()
            .filter(|policy| policy.kind == "gcp-certificate-policy-v1")
            .ok_or("image binding does not satisfy certificate policy")?;
        // Linearize final authorization + signing with Node::drop's slot clear.
        // No await under this lock; removal can cancel every subsequent exchange.
        self.certificates.renew_bootstrap()?;
        let issuer = self.certificates.bootstrap()?;
        let leaf = issuer.issue(&self.key, &fresh.spki, i64::try_from(policy.not_after)?)?;
        *current = Some(fresh);
        Ok(Issued { issuer, leaf })
    }
}

async fn install_certificate(
    connection: &mut https::Connection,
    issued: &Issued,
) -> Result<(), https::Error> {
    let leaf = &issued.leaf;
    let request = Request::builder()
        .method(Method::POST)
        .uri("https://nodekit/cert")
        .header(header::CONTENT_TYPE, "application/json")
        .body(())?;
    let response = connection
        .request(
            request,
            Bytes::from(serde_json::to_vec(
                &serde_json::json!({"issuer":URL_SAFE_NO_PAD.encode(issued.issuer.der()),"certificate":URL_SAFE_NO_PAD.encode(leaf.der())}),
            )?),
            0,
        )
        .await?;
    if response.status() != StatusCode::NO_CONTENT {
        return Err("certificate installation rejected".into());
    }
    Ok(())
}

async fn enroll_certificate(
    address: SocketAddr,
    slot: &Mutex<Option<Candidate>>,
    attempts: &Arc<Semaphore>,
    config: &Local,
    signer: &Signer,
    active: &Mutex<bool>,
) -> Result<Issued, https::Error> {
    let attempt = Arc::clone(attempts).acquire_owned().await?;
    let (mut connection, first) = bootstrap(address, &signer.certificates).await?;
    drop(attempt);
    *slot.lock().map_err(|_| "candidate state unavailable")? = Some(first.clone());
    let fresh = local_check(config, &mut connection, &first).await?;
    let leaf = signer.issue(slot, fresh, active)?;
    install_certificate(&mut connection, &leaf).await?;
    // The bootstrap connection ends here. Never carry its image binding into a
    // different connection. The issued leaf is a bounded credential, not a Quote cache.
    Ok(leaf)
}

async fn certified_node(
    address: SocketAddr,
    slot: &Mutex<Option<Candidate>>,
    attempts: &Arc<Semaphore>,
    sockets: &Arc<Semaphore>,
    config: &Local,
    signer: &Signer,
    control: &Control,
) {
    let mut issued: Option<Issued> = None;
    let mut delay = Duration::from_secs(1);
    loop {
        let Ok(socket) = Arc::clone(sockets).acquire_owned().await else {
            return;
        };
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let needs_issue = issued
            .as_ref()
            .is_none_or(|issued| issued.leaf.not_after() - certificate::RENEW_SECONDS <= now);
        if needs_issue {
            let result =
                enroll_certificate(address, slot, attempts, config, signer, &control.active).await;
            let Ok(mut candidate) = slot.lock() else {
                return;
            };
            *candidate = None;
            if let Ok(leaf) = result {
                issued = Some(leaf);
            } else {
                issued = None;
                if let Ok(mut s) = control.status.lock() {
                    *s = VerificationStatus::Unavailable;
                }
                eprintln!("ca: {address}: certificate issuance failed; not authorized");
            }
        }
        if let Some(credential) = &issued {
            let leaf = &credential.leaf;
            let Ok(attempt) = Arc::clone(attempts).acquire_owned().await else {
                return;
            };
            let connected = match signer.certificates.renew_bootstrap() {
                Ok(()) => {
                    https::Connection::connect_issued(
                        address,
                        &credential.issuer,
                        leaf,
                        &signer.certificates,
                    )
                    .await
                }
                Err(error) => Err(error),
            };
            drop(attempt);
            match connected {
                Ok(mut connection) => {
                    eprintln!("ca: {address}: issued certificate TLS confirmed");
                    let established = Instant::now();
                    let remaining = u64::try_from(
                        leaf.not_after()
                            - certificate::RENEW_SECONDS
                            - time::OffsetDateTime::now_utc().unix_timestamp(),
                    )
                    .unwrap_or(0);
                    let deadline = established + Duration::from_secs(remaining);
                    if let Ok(mut s) = control.status.lock() {
                        *s = credential.ready(&connection, deadline);
                    }
                    let renewed = control.ready.serve(&mut connection, leaf, deadline).await;
                    if let Ok(mut s) = control.status.lock() {
                        *s = VerificationStatus::Pending;
                    }
                    if established.elapsed() >= Duration::from_secs(60) {
                        delay = Duration::from_secs(1);
                    }
                    if renewed {
                        issued = None;
                        continue;
                    }
                }
                Err(error) => {
                    if let Ok(mut s) = control.status.lock() {
                        *s = VerificationStatus::Unavailable;
                    }
                    if https::needs_reappraisal(&error) {
                        issued = None;
                    }
                }
            }
        }
        drop(socket);
        let jitter = certificate::entropy::<2>().unwrap_or([0; 2]);
        sleep(delay + Duration::from_millis(u64::from(u16::from_be_bytes(jitter)) % 251)).await;
        delay = (delay * 2).min(Duration::from_secs(30));
    }
}

// Internally derived workspace paths, not a deserializable operational policy.
// Only public build files cross the namespace boundary, never Ca/key/Attester.
struct Local {
    image: std::path::PathBuf,
    source: std::path::PathBuf,
    cache: std::path::PathBuf,
    work: std::path::PathBuf,
    slots: Arc<Semaphore>,
    collateral: tokio::sync::Mutex<()>,
    #[cfg(test)]
    fixture: bool,
}

fn worker_slots() -> Arc<Semaphore> {
    Arc::new(Semaphore::new(2))
}

fn local_read(path: &std::path::Path, limit: usize) -> Result<Vec<u8>, https::Error> {
    use std::io::Read as _;
    if !std::fs::symlink_metadata(path)?.is_file() {
        return Err("local input is not a regular file".into());
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err("local input exceeds limit".into());
    }
    Ok(bytes)
}

impl Local {
    fn discover() -> Result<Self, https::Error> {
        let source = std::env::current_dir()?.canonicalize()?;
        let image = std::env::current_exe()?
            .parent()
            .ok_or("missing executable directory")?
            .join("image");
        Ok(Self {
            cache: source.join("target/image/cache"),
            work: source.join("target/image/jobs"),
            source,
            image,
            slots: worker_slots(),
            collateral: tokio::sync::Mutex::new(()),
            #[cfg(test)]
            fixture: false,
        })
    }

    fn initialize(&self) -> Result<(), https::Error> {
        #[cfg(test)]
        if self.fixture {
            return Ok(());
        }
        if rustix::process::geteuid().is_root() {
            return Err("run CA verification as an unprivileged service user".into());
        }
        if !self.source.join("manifest.toml").is_file() || !self.image.is_file() {
            return Err(
                "run CA from the nodekit workspace with its sibling image executable".into(),
            );
        }
        // Do not expose this whole tree to the worker. Only cache + its own job
        // are writable mounts, even though both live below source/target.
        for path in [self.source.join("target"), self.source.join("target/image")] {
            std::fs::create_dir_all(&path)?;
            if path.canonicalize()? != path {
                return Err("build state must not be a symlink".into());
            }
        }
        private_directory(&self.cache)?;
        private_directory(&self.work)?;
        for tool in ["/usr/bin/bwrap", "/usr/bin/pasta"] {
            if !std::path::Path::new(tool).is_file() {
                return Err("verification requires bubblewrap and pasta".into());
            }
        }
        Ok(())
    }
}

fn private_directory(path: &std::path::Path) -> Result<(), https::Error> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    match std::fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_dir() || meta.permissions().mode() & 0o777 != 0o700 || path.canonicalize()? != path
    {
        return Err("CA state directory must be private, canonical and not a symlink".into());
    }
    Ok(())
}

impl Local {
    async fn authenticate(
        &self,
        evidence: &attestation::Evidence,
        expected: [u8; 64],
    ) -> Result<tdx::AuthenticatedQuote, https::Error> {
        // Check native nested lengths and the live TLS binding BEFORE QVL's
        // allocating parser or any network access. Only embedded PCK chains are
        // supported here; no encrypted-PPID provisioning/key configuration.
        tdx::Verifier::check_evidence(evidence, expected)?;
        let parsed = dcap_qvl::quote::Quote::parse(&evidence.report)?;
        let key = format!("{:x}", Sha256::digest(parsed.raw_cert_chain()?));
        let _guard = self.collateral.lock().await;
        let directory = self.source.join("target/image/collateral");
        private_directory(&directory)?;
        let path = directory.join(&key);
        // Cache collateral, never a Quote or approval. Reauthenticate every
        // use, including signature, revocation and current-time validity.
        if path.try_exists()? {
            let bytes = local_read(&path, 2 * 1024 * 1024)?;
            let verifier = tdx::Verifier::new(INTEL_ROOT, &bytes)?;
            if std::fs::metadata(&path)?
                .modified()?
                .elapsed()
                .is_ok_and(|age| age < Duration::from_hours(1))
                && let Ok(quote) = verifier.authenticate(evidence, expected).await
            {
                return Ok(quote);
            }
        }
        let bytes = verification::fetch_intel_collateral(evidence, expected).await?;
        let verifier = tdx::Verifier::new(INTEL_ROOT, &bytes)?;
        let quote = verifier.authenticate(evidence, expected).await?;
        // Bound persistent storage. No attacker-selected filenames and no cache
        // writes at all until authentication succeeds. Current Quotes are never
        // saved as reusable verification decisions.
        if path.exists() || std::fs::read_dir(&directory)?.take(64).count() < 64 {
            use std::io::Write as _;
            let mut pending = tempfile::NamedTempFile::new_in(&directory)?;
            pending.write_all(&bytes)?;
            pending.as_file().sync_all()?;
            pending.persist(&path)?;
            std::fs::File::open(&directory)?.sync_all()?;
        }
        Ok(quote)
    }
}

#[derive(Serialize)]
struct LocalBuild<'a> {
    target: &'static str,
    provider: &'a str,
    revision: &'a str,
    manifest: &'a str,
}

impl<'a> From<&'a EvidenceBody> for LocalBuild<'a> {
    fn from(body: &'a EvidenceBody) -> Self {
        Self {
            target: "node",
            provider: &body.provider,
            revision: &body.revision,
            manifest: &body.manifest,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalPrepared {
    key: String,
    inputs: PreparedIdentity,
    artifact: std::path::PathBuf,
    payload_sha256: String,
    measurements: Expected,
}

// Field order matches the image cache identity, independent of JSON map features.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PreparedIdentity {
    target: String,
    revision: String,
    provider: String,
    format: Option<String>,
    manifest_sha256: String,
    image_sha256: String,
    workspace_sha256: String,
    environment_sha256: String,
    closure_sha256: String,
}

impl LocalPrepared {
    fn check(&self, config: &Local, first: &Candidate) -> Result<(), https::Error> {
        let mut identity = b"nodekit:image-cache:v2\0".to_vec();
        identity.extend(serde_json::to_vec(&self.inputs)?);
        let sha256 = |value: &str| {
            value.len() == 64
                && value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        if self.key != format!("{:x}", Sha256::digest(identity))
            || self.inputs.target != "node"
            || self.inputs.provider != first.response.provider
            || self.inputs.revision != first.response.revision
            || self.inputs.format.as_deref() != Some("intel-tdx-v4")
            || self.inputs.manifest_sha256
                != format!("{:x}", Sha256::digest(first.response.manifest.as_bytes()))
            || [
                &self.payload_sha256,
                &self.inputs.image_sha256,
                &self.inputs.workspace_sha256,
                &self.inputs.environment_sha256,
                &self.inputs.closure_sha256,
            ]
            .iter()
            .any(|value| !sha256(value))
            || self.artifact.parent()
                != Some(
                    config
                        .cache
                        .join(&self.key)
                        .join("workspace/target/image/artifacts/gcp-assembly")
                        .as_path(),
                )
            || !self
                .artifact
                .file_name()
                .and_then(|v| v.to_str())
                .is_some_and(sha256)
        {
            return Err("prepared image identity differs from requested artifacts".into());
        }
        self.measurements.measurements()?;
        Ok(())
    }
}

fn image_policy(
    quote: &tdx::AuthenticatedQuote,
    expected: &Expected,
) -> Result<Option<CertificatePolicy>, https::Error> {
    verification::check_gcp_measurements(quote, expected)?;
    let claims = quote.claims();
    if !verification::gcp_tcb_allowed(quote) {
        return Ok(None);
    }
    Ok(Some(CertificatePolicy {
        kind: "gcp-certificate-policy-v1".into(),
        not_after: claims.earliest_expiration_date,
    }))
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LocalBinding {
    kind: String,
    key: String,
    provider: String,
    revision: String,
    manifest_sha256: String,
    report_sha256: String,
    report_data: Vec<u8>,
    service_authorized: bool,
    #[serde(default)]
    certificate_policy: Option<CertificatePolicy>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CertificatePolicy {
    kind: String,
    not_after: u64,
}

impl LocalBinding {
    fn check(&self, key: &str, fresh: &Candidate) -> Result<(), https::Error> {
        if self.kind != "local-image-binding-v1"
            || self.key != key
            || self.provider != fresh.response.provider
            || self.revision != fresh.response.revision
            || self.manifest_sha256
                != format!("{:x}", Sha256::digest(fresh.response.manifest.as_bytes()))
            || self.report_sha256 != format!("{:x}", Sha256::digest(&fresh.response.report))
            || self.report_data != fresh.expected_report_data
            || self.service_authorized
        {
            return Err("local image binding result differs from the live challenge".into());
        }
        Ok(())
    }
}

async fn local_check(
    config: &Local,
    connection: &mut https::Connection,
    first: &Candidate,
) -> Result<Candidate, https::Error> {
    use std::os::unix::fs::PermissionsExt as _;
    if first.response.provider != "gcp" {
        return Err("local image verification supports GCP TDX only".into());
    }
    let deadline = Instant::now() + Duration::from_mins(45);
    let permit = Arc::new(
        connection
            .while_open(tokio::time::timeout_at(
                deadline,
                Arc::clone(&config.slots).acquire_owned(),
            ))
            .await???,
    );
    config.initialize()?;
    let work = tempfile::Builder::new()
        .prefix("image-verification-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(&config.work)?
        .keep();
    eprintln!("ca: local verification records: {}", work.display());
    let prepare = work.join("prepare.json");
    std::fs::write(
        &prepare,
        serde_json::to_vec(&LocalBuild::from(&first.response))?,
    )?;
    let prepared = work.join("prepared.json");
    connection
        .while_open(tokio::time::timeout_at(
            deadline,
            local_job(
                config,
                "prepare-local",
                &work,
                &prepare,
                &prepared,
                Arc::clone(&permit),
            ),
        ))
        .await???;
    let prepared: LocalPrepared = serde_json::from_slice(&local_read(&prepared, 16 * 1024)?)?;
    prepared.check(config, first)?;
    let mut fresh = challenge(connection).await?;
    if first.spki != fresh.spki
        || first.response.provider != fresh.response.provider
        || first.response.revision != fresh.response.revision
        || first.response.manifest != fresh.response.manifest
    {
        return Err("node build changed during preparation".into());
    }
    let request = work.join("verify.json");
    std::fs::write(
        &request,
        serde_json::to_vec(&serde_json::json!({
            "build": LocalBuild::from(&fresh.response), "report": fresh.response.report,
            "auxiliary": fresh.response.auxiliary, "report_data": fresh.expected_report_data,
        }))?,
    )?;
    let verification = connection
        .while_open(tokio::time::timeout(
            Duration::from_mins(2),
            Box::pin(verify_candidate(config, &prepared, &fresh)),
        ))
        .await;
    let policy = match verification {
        Ok(Ok(Ok(policy))) => policy,
        result => {
            let error = match result {
                Err(e) | Ok(Ok(Err(e))) => e,
                Ok(Err(e)) => e.into(),
                Ok(Ok(Ok(_))) => unreachable!(),
            };
            std::fs::write(work.join("verification.log"), error.to_string())?;
            return Err(error);
        }
    };
    let binding = LocalBinding {
        kind: "local-image-binding-v1".into(),
        key: prepared.key,
        provider: fresh.response.provider.clone(),
        revision: fresh.response.revision.clone(),
        manifest_sha256: format!("{:x}", Sha256::digest(fresh.response.manifest.as_bytes())),
        report_sha256: format!("{:x}", Sha256::digest(&fresh.response.report)),
        report_data: fresh.expected_report_data.clone(),
        service_authorized: false,
        certificate_policy: policy,
    };
    binding.check(&binding.key, &fresh)?;
    std::fs::write(work.join("binding.json"), serde_json::to_vec(&binding)?)?;
    fresh.binding = Some(binding);
    Ok(fresh)
}

async fn verify_candidate(
    config: &Local,
    prepared: &LocalPrepared,
    fresh: &Candidate,
) -> Result<Option<CertificatePolicy>, https::Error> {
    let evidence = attestation::Evidence {
        report: fresh.response.report.clone(),
        auxiliary: fresh.response.auxiliary.clone(),
    };
    if evidence.report.get(..2) != Some(&4u16.to_le_bytes()) {
        return Err("quote version differs from selected GCP provider".into());
    }
    let expected = fresh.expected_report_data.as_slice().try_into()?;
    let quote = config.authenticate(&evidence, expected).await?;
    image_policy(&quote, &prepared.measurements)
}

// Bootstrap a nonzero-UID user namespace before foreground Pasta. With NNP,
// Pasta's default UID-0 mapping loses SETFCAP before bwrap's exec, so Linux
// rejects bwrap's nested mapping of parent UID 0. Only this trusted namespace
// receives network/setup capabilities; the CA's host capabilities are unchanged.
// Pasta skips creating another user namespace, then inner bwrap drops every
// capability and hides Pasta's TUN/network handles. Both bwrap layers own PID
// namespaces; teardown must also stop descendants that escape the process group.
// There is no direct-execution fallback.
fn sandbox(config: &Local, work: &std::path::Path) -> Result<std::process::Command, https::Error> {
    #[cfg(test)]
    if config.fixture {
        return Ok(std::process::Command::new(&config.image));
    }
    let executable = std::env::current_exe()?;
    #[cfg(test)]
    let executable = executable
        .parent()
        .and_then(std::path::Path::parent)
        .ok_or("missing test CA executable parent")?
        .join("ca");
    nodekit::worker::command(
        &nodekit::worker::Paths {
            image: &config.image,
            source: &config.source,
            cache: &config.cache,
            launcher: &executable,
        },
        work,
    )
}

#[cfg(test)]
use nodekit::worker::parse_bootstrap_stores;

async fn local_job(
    config: &Local,
    action: &str,
    work: &std::path::Path,
    request: &std::path::Path,
    result: &std::path::Path,
    permit: Arc<tokio::sync::OwnedSemaphorePermit>,
) -> Result<(), https::Error> {
    let mut command = sandbox(config, work)?;
    command
        .arg(action)
        .arg("--source")
        .arg(&config.source)
        .arg("--cache")
        .arg(&config.cache)
        .arg("--request")
        .arg(request)
        .arg("--result")
        .arg(result)
        .current_dir(&config.source)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", work)
        .env("TMPDIR", work)
        .env("LC_ALL", "C")
        .env("TZ", "UTC");
    #[cfg(test)]
    let discover_tools = !config.fixture;
    #[cfg(not(test))]
    let discover_tools = true;
    if discover_tools {
        command.env("NODEKIT_NIX", nix_discovery::binary()?);
        command.env("NODEKIT_BOOTSTRAP_CA", nix_discovery::certificate()?);
    }
    nodekit::worker::run(command, &work.join(format!("{action}.log")), permit).await
}

struct Nodes {
    boot_key: String,
    version: u64,
    entries: BTreeMap<String, Node>,
    attempts: Arc<Semaphore>,
    sockets: Arc<Semaphore>,
    verification: Option<Arc<Local>>,
    signer: Option<Arc<Signer>>,
}

impl Nodes {
    #[cfg(test)]
    fn new(key: &KeyPair) -> Self {
        Self::with_verification(key, None)
    }

    fn with_verification(key: &KeyPair, verification: Option<Arc<Local>>) -> Self {
        Self {
            boot_key: format!("{:x}", Sha256::digest(key.subject_public_key_info())),
            version: 0,
            entries: BTreeMap::new(),
            attempts: Arc::new(Semaphore::new(8)),
            sockets: Arc::new(Semaphore::new(NODE_LIMIT)),
            verification,
            signer: None,
        }
    }

    fn start(&mut self) {
        for node in self.entries.values_mut() {
            node.signer.clone_from(&self.signer);
            node.start(&self.attempts, &self.sockets, self.verification.clone());
        }
    }

    // The public process-key digest distinguishes restarts; this is a resource
    // version, not an authentication credential or a node-generation counter.
    fn etag(&self) -> String {
        format!("\"{}:{}\"", self.boot_key, self.version)
    }

    fn snapshot(&self) -> (String, NodeList) {
        (
            self.etag(),
            NodeList {
                nodes: self
                    .entries
                    .iter()
                    .map(|(id, node)| NodeView {
                        id: id.clone(),
                        address: node.address,
                    })
                    .collect(),
            },
        )
    }

    fn replace(
        &mut self,
        expected: &str,
        desired: BTreeMap<String, SocketAddr>,
    ) -> Result<String, StatusCode> {
        if expected != self.etag() {
            return Err(StatusCode::PRECONDITION_FAILED);
        }
        if self.entries.len() == desired.len()
            && desired.iter().all(|(id, address)| {
                self.entries
                    .get(id)
                    .is_some_and(|node| node.address == *address)
            })
        {
            return Ok(self.etag());
        }
        let version = self
            .version
            .checked_add(1)
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;

        self.entries.retain(|id, _| desired.contains_key(id));
        for (id, address) in desired {
            match self.entries.entry(id) {
                Entry::Vacant(entry) => {
                    entry.insert(Node::new(address));
                }
                Entry::Occupied(mut entry) if entry.get().address != address => {
                    entry.insert(Node::new(address));
                }
                Entry::Occupied(_) => {}
            }
        }
        self.version = version;
        Ok(self.etag())
    }
}

async fn nodes_response<B>(
    request: Request<B>,
    peer: Option<SocketAddr>,
    nodes: &Mutex<Nodes>,
) -> Response<Full<Bytes>>
where
    B: Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    // Temporary development reachability restriction, NOT coordinator auth.
    // Never expose this endpoint through a loopback reverse proxy. Forwarded
    // headers cannot grant access. Missing transport context fails closed.
    if !peer.is_some_and(|peer| peer.ip().to_canonical().is_loopback()) {
        return https::empty(StatusCode::FORBIDDEN);
    }
    if request.uri().query().is_some() {
        return https::empty(StatusCode::BAD_REQUEST);
    }
    if let Some(id) = request.uri().path().strip_prefix("/node/") {
        if !nodekit::valid_node_id(id) {
            return https::empty(StatusCode::NOT_FOUND);
        }
        if request.method() != Method::GET {
            let mut r = https::empty(StatusCode::METHOD_NOT_ALLOWED);
            r.headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET"));
            return r;
        }
        let id = id.to_owned();
        if let Err(s) = read_body(request.into_body(), 0).await {
            return https::empty(if s == StatusCode::PAYLOAD_TOO_LARGE {
                StatusCode::BAD_REQUEST
            } else {
                s
            });
        }
        return node_detail(&id, nodes);
    }
    match *request.method() {
        Method::GET => {
            if let Err(status) = read_body(request.into_body(), 0).await {
                return https::empty(if status == StatusCode::PAYLOAD_TOO_LARGE {
                    StatusCode::BAD_REQUEST
                } else {
                    status
                });
            }
            let snapshot = match nodes.lock() {
                Ok(nodes) => nodes.snapshot(),
                Err(_) => return https::empty(StatusCode::INTERNAL_SERVER_ERROR),
            };
            match serde_json::to_vec(&snapshot.1) {
                Ok(body) => {
                    let mut response = tagged_response(StatusCode::OK, &snapshot.0, body);
                    response.headers_mut().insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json"),
                    );
                    response
                }
                Err(_) => https::empty(StatusCode::INTERNAL_SERVER_ERROR),
            }
        }
        Method::PUT => put_nodes(request, nodes).await,
        _ => {
            let mut response = https::empty(StatusCode::METHOD_NOT_ALLOWED);
            response
                .headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET, PUT"));
            response
        }
    }
}

fn node_detail(id: &str, nodes: &Mutex<Nodes>) -> Response<Full<Bytes>> {
    #[derive(Serialize)]
    struct Detail<'a> {
        id: &'a str,
        address: SocketAddr,
        #[serde(flatten)]
        state: VerificationStatus,
    }
    let snapshot = {
        let Ok(nodes) = nodes.lock() else {
            return https::empty(StatusCode::INTERNAL_SERVER_ERROR);
        };
        let Some(node) = nodes.entries.get(id) else {
            return https::empty(StatusCode::NOT_FOUND);
        };
        let Ok(state) = node.status.lock() else {
            return https::empty(StatusCode::INTERNAL_SERVER_ERROR);
        };
        let state = match &*state {
            VerificationStatus::Ready {
                until, deadline, ..
            } if *until <= time::OffsetDateTime::now_utc().unix_timestamp()
                || *deadline <= Instant::now() =>
            {
                VerificationStatus::Pending
            }
            s => s.clone(),
        };
        Detail {
            id,
            address: node.address,
            state,
        }
    };
    match serde_json::to_vec(&snapshot) {
        Ok(body) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body)))
            .expect("static headers"),
        Err(_) => https::empty(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NodesBody {
    nodes: Vec<NodeBody>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeBody {
    id: String,
    address: SocketAddr,
}

#[derive(Serialize)]
struct NodeList {
    nodes: Vec<NodeView>,
}

#[derive(Serialize)]
struct NodeView {
    id: String,
    address: SocketAddr,
}

impl NodesBody {
    fn validate(self) -> Result<BTreeMap<String, SocketAddr>, StatusCode> {
        if self.nodes.len() > NODE_LIMIT {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        let mut entries = BTreeMap::new();
        let mut addresses = BTreeSet::new();
        for node in self.nodes {
            if !nodekit::valid_node_id(&node.id) {
                return Err(StatusCode::BAD_REQUEST);
            }
            // Scope IDs are local interface identifiers, not portable endpoints.
            if matches!(node.address, SocketAddr::V6(address) if address.scope_id() != 0 || address.flowinfo() != 0)
            {
                return Err(StatusCode::BAD_REQUEST);
            }
            let address = SocketAddr::new(node.address.ip().to_canonical(), node.address.port());
            if address.port() == 0
                || address.ip().is_unspecified()
                || address.ip().is_multicast()
                || address.ip() == std::net::IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
                || !addresses.insert(address)
                || entries.insert(node.id, address).is_some()
            {
                return Err(StatusCode::BAD_REQUEST);
            }
        }
        Ok(entries)
    }
}

async fn put_nodes<B>(request: Request<B>, nodes: &Mutex<Nodes>) -> Response<Full<Bytes>>
where
    B: Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let mut types = request.headers().get_all(header::CONTENT_TYPE).iter();
    if !types
        .next()
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"application/json"))
        || types.next().is_some()
        || request.headers().contains_key(header::CONTENT_ENCODING)
    {
        return https::empty(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let expected = match expected_tag(request.headers()) {
        Ok(tag) => tag.to_owned(),
        Err(status) => return https::empty(status),
    };
    let body = match read_body(request.into_body(), BODY_LIMIT).await {
        Ok(body) => body,
        Err(status) => return https::empty(status),
    };
    let Ok(body) = serde_json::from_slice::<NodesBody>(&body) else {
        return https::empty(StatusCode::BAD_REQUEST);
    };
    let desired = match body.validate() {
        Ok(desired) => desired,
        Err(status) => return https::empty(status),
    };

    // Comparison and mutation share one short lock; no await or serialization
    // occurs under it. Invalid requests never partially update the assignment.
    let result = match nodes.lock() {
        Ok(mut nodes) => {
            let result = nodes.replace(&expected, desired);
            if result.is_ok() {
                nodes.start();
            }
            result
        }
        Err(_) => return https::empty(StatusCode::INTERNAL_SERVER_ERROR),
    };
    match result {
        Ok(tag) => tagged_response(StatusCode::NO_CONTENT, &tag, Vec::new()),
        Err(status) => https::empty(status),
    }
}

fn expected_tag(headers: &HeaderMap) -> Result<&str, StatusCode> {
    let mut tags = headers.get_all(header::IF_MATCH).iter();
    let tag = tags.next().ok_or(StatusCode::PRECONDITION_REQUIRED)?;
    let tag = tag.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
    // This endpoint requires exactly one concrete strong tag, not a wildcard,
    // weak tag or tag list that bypasses the observed-snapshot contract.
    if tags.next().is_some()
        || !(2..=96).contains(&tag.len())
        || !tag.starts_with('"')
        || !tag.ends_with('"')
        || !tag.as_bytes()[1..tag.len() - 1]
            .iter()
            .all(|b| *b == 0x21 || (0x23..=0x7e).contains(b))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(tag)
}

async fn read_body<B>(body: B, limit: usize) -> Result<Bytes, StatusCode>
where
    B: Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    if body.size_hint().lower() > limit as u64 {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    match tokio::time::timeout(Duration::from_secs(5), Limited::new(body, limit).collect()).await {
        Ok(Ok(body)) => Ok(body.to_bytes()),
        Ok(Err(error)) => Err(if error.is::<LengthLimitError>() {
            StatusCode::PAYLOAD_TOO_LARGE
        } else {
            StatusCode::BAD_REQUEST
        }),
        Err(_) => Err(StatusCode::REQUEST_TIMEOUT),
    }
}

fn tagged_response(status: StatusCode, tag: &str, body: Vec<u8>) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    // Only Nodes::etag supplies this generated, bounded ASCII value.
    response.headers_mut().insert(
        header::ETAG,
        HeaderValue::from_str(tag).expect("generated ETag"),
    );
    response
}

#[cfg(test)]
fn test_identity() -> Arc<https::Certificates> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let certificate = Certificate::create_self_signed(&key, true).unwrap();
    Arc::new(https::Certificates::new(&key, certificate).unwrap())
}

// Reuse the real TLS/H2 fixture; the process harness in this shared test file is
// intentionally unused by the private-state unit tests.
#[cfg(test)]
#[allow(dead_code)]
#[path = "../../tests/support/http.rs"]
mod http_fixture;

#[cfg(test)]
#[path = "../../tests/support/local_verify.rs"]
mod local_tests;

#[cfg(test)]
#[path = "../../tests/support/issuance.rs"]
mod issuance_tests;

#[cfg(test)]
#[path = "../../tests/support/assignment_verify.rs"]
mod assignment_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write as _;

    #[test]
    fn bootstrap_inventory_accepts_only_bounded_sorted_store_roots() {
        let first = format!("/nix/store/{}-a", "a".repeat(32));
        let second = format!("/nix/store/{}-b", "b".repeat(32));
        assert_eq!(
            parse_bootstrap_stores(&format!("{first}\n{second}\n"))
                .unwrap()
                .len(),
            2
        );
        for text in [
            String::new(),
            "/usr/bin/nix".into(),
            format!("{first}/bin/nix"),
            format!("{first}\n{first}"),
            format!("{second}\n{first}"),
            format!("{first}'"),
            format!("{first}\n\n{second}"),
        ] {
            assert!(parse_bootstrap_stores(&text).is_err(), "{text}");
        }
        let mut excessive = String::new();
        for index in 0..1025 {
            writeln!(&mut excessive, "/nix/store/{}-{index:04}", "a".repeat(32)).unwrap();
        }
        assert!(parse_bootstrap_stores(&excessive).is_err());
    }

    use super::http_fixture::peer::{Peer, Reply};

    async fn wait_for(mut condition: impl FnMut() -> bool) {
        tokio::time::timeout(Duration::from_secs(4), async {
            while !condition() {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }

    fn running(address: SocketAddr) -> Node {
        let mut node = Node::new(address);
        node.start(
            &Arc::new(Semaphore::new(8)),
            &Arc::new(Semaphore::new(NODE_LIMIT)),
            None,
        );
        node
    }

    #[tokio::test]
    async fn evidence_is_bound_to_this_tls_key_and_retained_across_idle_pings() {
        let mut peer = Peer::open("127.0.0.1:0".parse().unwrap(), Reply::Evidence, "nodekit").await;
        let node = running(peer.address);
        let nonce = tokio::time::timeout(Duration::from_secs(3), peer.nonces.recv())
            .await
            .unwrap()
            .unwrap();
        wait_for(|| node.candidate.lock().unwrap().is_some()).await;
        {
            let slot = node.candidate.lock().unwrap();
            let candidate = slot.as_ref().unwrap();
            assert_eq!(candidate.nonce, nonce);
            assert_eq!(candidate.spki, peer.spki);
            assert_eq!(
                candidate.expected_report_data,
                nodekit::attestation::report_data(&nonce, &peer.spki)
            );
            assert_eq!(candidate.response.report, [1, 2, 3]);
            assert_eq!(candidate.response.auxiliary, [7, 8]);
        }
        // Past the old 10s connection deadline and the first real H2 ping/ACK.
        sleep(Duration::from_secs(22)).await;
        assert_eq!(peer.active.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(peer.nonces.try_recv().is_err()); // no attestation polling
        assert!(node.candidate.lock().unwrap().is_some());
        drop(node);
        wait_for(|| peer.active.load(std::sync::atomic::Ordering::SeqCst) == 0).await;
    }

    #[tokio::test]
    async fn missing_ping_ack_clears_the_candidate_without_waiting_for_tcp_eof() {
        let peer = Peer::open("127.0.0.1:0".parse().unwrap(), Reply::Evidence, "nodekit").await;
        let node = running(peer.address);
        wait_for(|| node.candidate.lock().unwrap().is_some()).await;
        peer.freeze.send(true).unwrap(); // TCP stays open; stop driving peer H2.
        tokio::time::timeout(Duration::from_secs(28), async {
            while node.candidate.lock().unwrap().is_some() {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        drop(node);
        peer.freeze.send(false).unwrap();
        wait_for(|| peer.active.load(std::sync::atomic::Ordering::SeqCst) == 0).await;
    }

    #[tokio::test]
    async fn same_address_restart_reconnects_with_new_nonce_and_actual_key() {
        let mut first =
            Peer::open("127.0.0.1:0".parse().unwrap(), Reply::Evidence, "nodekit").await;
        let node = running(first.address);
        let nonce = tokio::time::timeout(Duration::from_secs(3), first.nonces.recv())
            .await
            .unwrap()
            .unwrap();
        wait_for(|| node.candidate.lock().unwrap().is_some()).await;
        first.stop().await;
        wait_for(|| node.candidate.lock().unwrap().is_none()).await;
        let mut next = Peer::open(first.address, Reply::Evidence, "nodekit").await;
        let fresh = tokio::time::timeout(Duration::from_secs(4), next.nonces.recv())
            .await
            .unwrap()
            .unwrap();
        assert_ne!(nonce, fresh);
        assert_ne!(first.spki, next.spki);
        wait_for(|| node.candidate.lock().unwrap().is_some()).await;
        assert_eq!(
            node.candidate.lock().unwrap().as_ref().unwrap().spki,
            next.spki
        );
        drop(node);
        wait_for(|| next.active.load(std::sync::atomic::Ordering::SeqCst) == 0).await;
    }

    #[tokio::test]
    async fn reconciliation_preserves_workers_and_cancels_removed_or_replaced_sockets() {
        let first = Peer::open("127.0.0.1:0".parse().unwrap(), Reply::Evidence, "nodekit").await;
        let second = Peer::open("127.0.0.1:0".parse().unwrap(), Reply::Evidence, "nodekit").await;
        let state = state();
        let desired = BTreeMap::from([("node".into(), first.address)]);
        {
            let mut nodes = state.lock().unwrap();
            let etag = nodes.etag();
            nodes.replace(&etag, desired.clone()).unwrap();
            nodes.start();
        }
        let old = Arc::clone(&state.lock().unwrap().entries["node"].candidate);
        wait_for(|| old.lock().unwrap().is_some()).await;
        {
            let mut nodes = state.lock().unwrap();
            let task = nodes.entries["node"].task.as_ref().unwrap().id();
            let etag = nodes.etag();
            assert_eq!(nodes.replace(&etag, desired).unwrap(), etag);
            nodes.start();
            assert_eq!(nodes.entries["node"].task.as_ref().unwrap().id(), task);
            nodes
                .replace(&etag, BTreeMap::from([("node".into(), second.address)]))
                .unwrap();
            nodes.start();
            assert!(!Arc::ptr_eq(&old, &nodes.entries["node"].candidate));
        }
        wait_for(|| first.active.load(std::sync::atomic::Ordering::SeqCst) == 0).await;
        wait_for(|| {
            state.lock().unwrap().entries["node"]
                .candidate
                .lock()
                .unwrap()
                .is_some()
        })
        .await;
        {
            let mut nodes = state.lock().unwrap();
            let etag = nodes.etag();
            nodes.replace(&etag, BTreeMap::new()).unwrap();
        }
        wait_for(|| second.active.load(std::sync::atomic::Ordering::SeqCst) == 0).await;
    }

    #[tokio::test]
    async fn failures_never_become_candidates_and_body_deadlines_close_the_socket() {
        for reply in [
            Reply::Invalid,
            Reply::Oversized,
            Reply::Unavailable,
            Reply::Redirect,
            Reply::Encoded,
            Reply::Stall,
        ] {
            let peer = Peer::open("127.0.0.1:0".parse().unwrap(), reply, "nodekit").await;
            let started = Instant::now();
            assert!(bootstrap(peer.address, &test_identity()).await.is_err());
            assert!(started.elapsed() < Duration::from_secs(13));
            wait_for(|| peer.active.load(std::sync::atomic::Ordering::SeqCst) == 0).await;
        }
        let peer = Peer::open(
            "127.0.0.1:0".parse().unwrap(),
            Reply::Evidence,
            "wrong-name",
        )
        .await;
        assert!(bootstrap(peer.address, &test_identity()).await.is_err());
    }

    #[tokio::test]
    async fn removing_a_failed_node_cancels_its_backoff() {
        let mut peer = Peer::open("127.0.0.1:0".parse().unwrap(), Reply::Invalid, "nodekit").await;
        let node = running(peer.address);
        tokio::time::timeout(Duration::from_secs(3), peer.nonces.recv())
            .await
            .unwrap()
            .unwrap();
        wait_for(|| peer.active.load(std::sync::atomic::Ordering::SeqCst) == 0).await;
        drop(node);
        sleep(Duration::from_millis(1400)).await;
        assert!(peer.nonces.try_recv().is_err());
        assert_eq!(peer.active.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn attempts_are_bounded_and_cancellation_releases_queued_work() {
        let mut peer = Peer::open("127.0.0.1:0".parse().unwrap(), Reply::Stall, "nodekit").await;
        let attempts = Arc::new(Semaphore::new(1));
        let sockets = Arc::new(Semaphore::new(2));
        let mut first = Node::new(peer.address);
        first.start(&attempts, &sockets, None);
        tokio::time::timeout(Duration::from_secs(3), peer.nonces.recv())
            .await
            .unwrap()
            .unwrap();
        let mut second = Node::new(peer.address);
        second.start(&attempts, &sockets, None);
        let mut third = Node::new(peer.address);
        third.start(&attempts, &sockets, None);
        drop(third); // cancellation while queued for a socket slot
        assert!(
            tokio::time::timeout(Duration::from_millis(100), peer.nonces.recv())
                .await
                .is_err()
        );
        assert!(first.candidate.lock().unwrap().is_none());
        drop(first);
        tokio::time::timeout(Duration::from_secs(3), peer.nonces.recv())
            .await
            .unwrap()
            .unwrap();
        drop(second);
        wait_for(|| sockets.available_permits() == 2 && attempts.available_permits() == 1).await;
        wait_for(|| peer.active.load(std::sync::atomic::Ordering::SeqCst) == 0).await;
    }

    #[test]
    fn evidence_envelope_validation_preserves_native_auxiliary_and_rejects_bad_metadata() {
        let valid = serde_json::json!({"provider":"gcp","revision":"a".repeat(40),"manifest":"x","report":"AQ","auxiliary":"Bwg"});
        assert_eq!(
            EvidenceBody::parse(&serde_json::to_vec(&valid).unwrap())
                .unwrap()
                .auxiliary,
            [7, 8]
        );
        for (field, value) in [
            ("provider", serde_json::json!("")),
            ("revision", serde_json::json!("not-a-revision")),
            ("manifest", serde_json::json!("x".repeat(65537))),
            ("report", serde_json::json!("")),
            (
                "report",
                serde_json::json!(URL_SAFE_NO_PAD.encode(vec![0; 16385])),
            ),
            (
                "auxiliary",
                serde_json::json!(URL_SAFE_NO_PAD.encode(vec![0; 65537])),
            ),
            ("extra", serde_json::json!(true)),
        ] {
            let mut bad = valid.clone();
            bad[field] = value;
            assert!(EvidenceBody::parse(&serde_json::to_vec(&bad).unwrap()).is_err());
        }
    }

    fn state() -> Mutex<Nodes> {
        Mutex::new(Nodes::new(
            &KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap(),
        ))
    }

    fn tag(state: &Mutex<Nodes>) -> String {
        state.lock().unwrap().etag()
    }

    async fn call(
        state: &Mutex<Nodes>,
        method: &str,
        etag: Option<&str>,
        body: &str,
    ) -> Response<Full<Bytes>> {
        let mut request = Request::builder()
            .method(method)
            .uri("/node")
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(etag) = etag {
            request = request.header(header::IF_MATCH, etag);
        }
        nodes_response(
            request
                .body(Full::new(Bytes::copy_from_slice(body.as_bytes())))
                .unwrap(),
            Some("127.0.0.1:1234".parse().unwrap()),
            state,
        )
        .await
    }

    async fn value(state: &Mutex<Nodes>) -> serde_json::Value {
        let response = call(state, "GET", None, "").await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::ETAG], tag(state));
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap()
    }

    async fn detail_json(id: &str, state: &Mutex<Nodes>) -> serde_json::Value {
        serde_json::from_slice(
            &node_detail(id, state)
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn node_detail_reads_only_the_current_slots_without_changing_assignment_etags() {
        let state = state();
        let id = "abcdef2345";
        assert_eq!(node_detail(id, &state).status(), StatusCode::NOT_FOUND);
        let desired = |addr: &str| BTreeMap::from([(id.to_owned(), addr.parse().unwrap())]);
        let tag1 = tag(&state);
        state
            .lock()
            .unwrap()
            .replace(&tag1, desired("127.0.0.1:9000"))
            .unwrap();
        let old = state.lock().unwrap().entries[id].status.clone();
        assert_eq!(detail_json(id, &state).await["status"], "pending");
        let tag2 = tag(&state);
        *old.lock().unwrap() = VerificationStatus::Ready {
            issuer: "issuer".into(),
            certificate: "cert".into(),
            model: Some("m".into()),
            until: i64::MAX,
            deadline: Instant::now() + Duration::from_secs(5),
        };
        assert_eq!(detail_json(id, &state).await["certificate"], "cert");
        assert_eq!(tag(&state), tag2);
        *old.lock().unwrap() = VerificationStatus::Unavailable;
        assert!(detail_json(id, &state).await.get("certificate").is_none());
        state
            .lock()
            .unwrap()
            .replace(&tag2, desired("127.0.0.1:9001"))
            .unwrap();
        *old.lock().unwrap() = VerificationStatus::Unavailable;
        let replaced = detail_json(id, &state).await;
        assert_eq!(replaced["status"], "pending");
        assert_eq!(replaced["address"], "127.0.0.1:9001");
    }

    #[tokio::test]
    async fn replaces_snapshots_canonically_and_keeps_noop_version() {
        let nodes = state();
        assert_eq!(value(&nodes).await, serde_json::json!({"nodes": []}));
        let initial = tag(&nodes);
        let first = r#"{"nodes":[{"id":"bbbbbbbbbb","address":"[2001:db8::1]:443"},{"id":"aaaaaaaaaa","address":"10.0.0.1:443"}]}"#;
        assert_eq!(
            call(&nodes, "PUT", Some(&initial), first).await.status(),
            StatusCode::NO_CONTENT
        );
        let applied = tag(&nodes);
        assert_ne!(applied, initial);
        let expected = serde_json::json!({"nodes":[{"id":"aaaaaaaaaa","address":"10.0.0.1:443"},{"id":"bbbbbbbbbb","address":"[2001:db8::1]:443"}]});
        assert_eq!(value(&nodes).await, expected);
        assert_eq!(
            call(&nodes, "PUT", Some(&applied), &expected.to_string())
                .await
                .status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(tag(&nodes), applied);
        assert_eq!(
            call(&nodes, "PUT", Some(&initial), r#"{"nodes":[]}"#)
                .await
                .status(),
            StatusCode::PRECONDITION_FAILED
        );
        let changed = r#"{"nodes":[{"id":"aaaaaaaaaa","address":"10.0.0.2:443"},{"id":"cccccccccc","address":"10.0.0.3:443"}]}"#;
        assert_eq!(
            call(&nodes, "PUT", Some(&applied), changed).await.status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            value(&nodes).await,
            serde_json::from_str::<serde_json::Value>(changed).unwrap()
        );
        assert_eq!(
            call(&nodes, "PUT", Some(&tag(&nodes)), r#"{"nodes":[]}"#)
                .await
                .status(),
            StatusCode::NO_CONTENT
        );
        let cleared = tag(&nodes);
        assert_eq!(value(&nodes).await, serde_json::json!({"nodes":[]}));
        assert_eq!(
            call(&nodes, "PUT", Some(&cleared), r#"{"nodes":[]}"#)
                .await
                .status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(tag(&nodes), cleared);
    }

    #[tokio::test]
    async fn invalid_snapshot_never_partially_updates_or_clears_state() {
        let nodes = state();
        let valid = r#"{"nodes":[{"id":"abcdef2345","address":"10.0.0.1:443"}]}"#;
        assert_eq!(
            call(&nodes, "PUT", Some(&tag(&nodes)), valid)
                .await
                .status(),
            StatusCode::NO_CONTENT
        );
        let etag = tag(&nodes);
        for bad in [
            "",
            "{}",
            "null",
            "[]",
            r#"{"nodes":null}"#,
            r#"{"nodes":[],"nodes":[]}"#,
            r#"{"nodes":[],"extra":1}"#,
            r#"{"nodes":[{"id":"aaaaaaaaaa","address":"10.0.0.2:443","ready":true}]}"#,
            r#"{"nodes":[{"id":"aaaaaaaaaa","address":"10.0.0.2:443"},{"id":"aaaaaaaaaa","address":"10.0.0.3:443"}]}"#,
            r#"{"nodes":[{"id":"aaaaaaaaaa","address":"10.0.0.2:443"},{"id":"bbbbbbbbbb","address":"[::ffff:10.0.0.2]:443"}]}"#,
            r#"{"nodes":[{"id":"aaaaaaaaaa","address":"10.0.0.2:443"},{"id":"bad id","address":"10.0.0.3:443"}]}"#,
            r#"{"nodes":[{"id":"","address":"10.0.0.2:443"}]}"#,
            r#"{"nodes":[{"id":"한글","address":"10.0.0.2:443"}]}"#,
            r#"{"nodes":[{"id":"aaaaaaaaaa","address":"example.com:443"}]}"#,
            r#"{"nodes":[{"id":"aaaaaaaaaa","address":"https://10.0.0.2:443/"}]}"#,
            r#"{"nodes":[{"id":"aaaaaaaaaa","address":"0.0.0.0:443"}]}"#,
            r#"{"nodes":[{"id":"aaaaaaaaaa","address":"[::]:443"}]}"#,
            r#"{"nodes":[{"id":"aaaaaaaaaa","address":"224.0.0.1:443"}]}"#,
            r#"{"nodes":[{"id":"aaaaaaaaaa","address":"255.255.255.255:443"}]}"#,
            r#"{"nodes":[{"id":"aaaaaaaaaa","address":"10.0.0.2:0"}]}"#,
            r#"{"nodes":[{"id":"aaaaaaaaaa","address":"[fe80::1%1]:443"}]}"#,
            r#"{"nodes":[]}{}"#,
        ] {
            assert_eq!(
                call(&nodes, "PUT", Some(&etag), bad).await.status(),
                StatusCode::BAD_REQUEST,
                "{bad}"
            );
            assert_eq!(tag(&nodes), etag);
            assert_eq!(
                value(&nodes).await,
                serde_json::from_str::<serde_json::Value>(valid).unwrap()
            );
        }
    }

    #[tokio::test]
    async fn input_limits_and_id_boundary_are_exact() {
        let nodes = state();
        let body = |count: usize| {
            serde_json::json!({"nodes":(0..count).map(|i| serde_json::json!({
            "id":format!("n{i:09x}").replace('0', "g").replace('1', "h"),"address":format!("10.0.{}.{}:443",i/256,i%256)
        })).collect::<Vec<_>>()})
            .to_string()
        };
        assert_eq!(
            call(&nodes, "PUT", Some(&tag(&nodes)), &body(NODE_LIMIT))
                .await
                .status(),
            StatusCode::NO_CONTENT
        );
        let etag = tag(&nodes);
        assert_eq!(
            call(&nodes, "PUT", Some(&etag), &body(NODE_LIMIT + 1))
                .await
                .status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(tag(&nodes), etag);
        for length in [9, 10, 11, 64] {
            let body =
                serde_json::json!({"nodes":[{"id":"x".repeat(length),"address":"10.0.0.1:443"}]})
                    .to_string();
            assert_eq!(
                call(&nodes, "PUT", Some(&tag(&nodes)), &body)
                    .await
                    .status(),
                if length == 10 {
                    StatusCode::NO_CONTENT
                } else {
                    StatusCode::BAD_REQUEST
                }
            );
        }
        let mut padded = r#"{"nodes":[]}"#.to_owned();
        padded.push_str(&" ".repeat(BODY_LIMIT - padded.len()));
        assert_eq!(
            call(&nodes, "PUT", Some(&tag(&nodes)), &padded)
                .await
                .status(),
            StatusCode::NO_CONTENT
        );
        let etag = tag(&nodes);
        padded.push(' ');
        assert_eq!(
            call(&nodes, "PUT", Some(&etag), &padded).await.status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(tag(&nodes), etag);
    }

    #[tokio::test]
    async fn only_transport_loopback_context_allows_local_control() {
        let nodes = state();
        for peer in [None, Some("10.0.0.1:1234".parse().unwrap())] {
            let request = Request::builder()
                .method("GET")
                .uri("/node")
                .header("origin", "https://coordinator.example")
                .header("x-forwarded-for", "127.0.0.1")
                .header("forwarded", "for=127.0.0.1")
                .body(Full::new(Bytes::new()))
                .unwrap();
            assert_eq!(
                nodes_response(request, peer, &nodes).await.status(),
                StatusCode::FORBIDDEN
            );
        }
        for peer in ["[::1]:1234", "[::ffff:127.0.0.1]:1234"] {
            let request = Request::builder()
                .uri("/node")
                .body(Full::new(Bytes::new()))
                .unwrap();
            assert_eq!(
                nodes_response(request, Some(peer.parse().unwrap()), &nodes)
                    .await
                    .status(),
                StatusCode::OK
            );
        }
    }

    #[tokio::test]
    async fn headers_methods_queries_and_get_bodies_are_checked() {
        let nodes = state();
        assert_eq!(
            call(&nodes, "PUT", None, r#"{"nodes":[]}"#).await.status(),
            StatusCode::PRECONDITION_REQUIRED
        );
        for invalid in ["*", "W/\"tag\"", "\"a\", \"b\"", "\"bad tag\""] {
            assert_eq!(
                call(&nodes, "PUT", Some(invalid), r#"{"nodes":[]}"#)
                    .await
                    .status(),
                StatusCode::BAD_REQUEST
            );
        }
        assert_eq!(
            call(&nodes, "PUT", Some("\"stale\""), r#"{"nodes":[]}"#)
                .await
                .status(),
            StatusCode::PRECONDITION_FAILED
        );
        assert_eq!(
            call(&nodes, "GET", None, "{}").await.status(),
            StatusCode::BAD_REQUEST
        );
        let method = call(&nodes, "POST", None, "").await;
        assert_eq!(method.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(method.headers()[header::ALLOW], "GET, PUT");
        let etag = tag(&nodes);
        for (name, extra, status) in [
            (
                "content-type",
                "application/json",
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
            (
                "content-encoding",
                "gzip",
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
            ("if-match", etag.as_str(), StatusCode::BAD_REQUEST),
        ] {
            let request = Request::builder()
                .method("PUT")
                .uri("/node")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::IF_MATCH, &etag)
                .header(name, extra)
                .body(Full::new(Bytes::from_static(b"{\"nodes\":[]}")))
                .unwrap();
            assert_eq!(
                nodes_response(request, Some("127.0.0.1:1".parse().unwrap()), &nodes)
                    .await
                    .status(),
                status
            );
        }
        let request = Request::builder()
            .uri("/node?x=1")
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(
            nodes_response(request, Some("127.0.0.1:1".parse().unwrap()), &nodes)
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(tag(&nodes), etag);
    }

    #[test]
    fn simultaneous_writers_cannot_both_replace_the_same_snapshot() {
        let nodes = Arc::new(state());
        let etag = tag(&nodes);
        let barrier = Arc::new(std::sync::Barrier::new(3));
        let workers: Vec<_> = (1..=2)
            .map(|n| {
                let nodes = Arc::clone(&nodes);
                let barrier = Arc::clone(&barrier);
                let etag = etag.clone();
                std::thread::spawn(move || {
                    let desired = BTreeMap::from([(
                        format!("n{n}"),
                        format!("10.0.0.{n}:443").parse().unwrap(),
                    )]);
                    barrier.wait();
                    nodes.lock().unwrap().replace(&etag, desired)
                })
            })
            .collect();
        barrier.wait();
        let results: Vec<_> = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect();
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| **result == Err(StatusCode::PRECONDITION_FAILED))
                .count(),
            1
        );
        assert_eq!(nodes.lock().unwrap().version, 1);
    }

    #[test]
    fn process_restart_and_counter_exhaustion_do_not_reuse_a_version() {
        let first = state();
        let second = state();
        assert_ne!(tag(&first), tag(&second));
        let mut nodes = first.lock().unwrap();
        nodes.version = u64::MAX;
        let expected = nodes.etag();
        assert_eq!(
            nodes.replace(
                &expected,
                BTreeMap::from([("n".into(), "10.0.0.1:443".parse().unwrap())])
            ),
            Err(StatusCode::INTERNAL_SERVER_ERROR)
        );
        assert!(nodes.entries.is_empty());
        assert_eq!(nodes.etag(), expected);
    }
}
