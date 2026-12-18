use super::http_fixture::peer::{Peer, Reply};
use super::*;
use std::{os::unix::fs::PermissionsExt as _, path::Path, sync::atomic::Ordering};

#[tokio::test]
#[ignore = "requires a real prepared local image and independently provisioned trust inputs"]
async fn real_local_image_worker_rejects_historical_quote_replay_on_fresh_tls() {
    let mut config = Local::discover().unwrap();
    config.image = config.source.join("target/debug/image");
    config.initialize().unwrap();
    let mut peer = Peer::open(
        "127.0.0.1:0".parse().unwrap(),
        if std::env::var_os("NODEKIT_TEST_LOCAL_VARIANT").is_some() {
            Reply::LocalReplayVariant
        } else {
            Reply::LocalReplay
        },
        "nodekit",
    )
    .await;
    let records = kept_records(&config);
    config.work = records.path().into();
    let state = assign(config, peer.address).await;
    tokio::time::timeout(Duration::from_mins(50), async {
        loop {
            if std::fs::read_dir(records.path()).unwrap().any(|entry| {
                std::fs::read_to_string(entry.unwrap().path().join("verification.log"))
                    .is_ok_and(|log| log.contains("REPORTDATA mismatch"))
            }) {
                break;
            }
            let idle = state
                .lock()
                .unwrap()
                .verification
                .as_ref()
                .unwrap()
                .slots
                .available_permits()
                == 2;
            if idle {
                for entry in std::fs::read_dir(records.path()).unwrap() {
                    let record = entry.unwrap().path();
                    if record.join("measure.log").exists() {
                        for name in ["measure.log", "verification.log"] {
                            eprintln!(
                                "{}",
                                std::fs::read_to_string(record.join(name)).unwrap_or_default()
                            );
                        }
                        panic!(
                            "assignment verification finished without the expected replay rejection"
                        );
                    }
                }
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    assert!(
        state.lock().unwrap().entries[TEST_NODE_ID]
            .candidate
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .binding
            .is_none()
    );
    drop(state);
    let first_nonce = peer.nonces.recv().await.unwrap();
    let fresh_nonce = peer.nonces.recv().await.unwrap();
    assert_ne!(first_nonce, fresh_nonce);
    let record = std::fs::read_dir(records.path())
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let log = std::fs::read_to_string(record.join("verification.log")).unwrap();
    assert!(log.contains("REPORTDATA mismatch"), "{log}");
    assert!(!record.join("binding.json").exists());
    let destination =
        Path::new(&std::env::var("NODEKIT_TEST_LOCAL_RECORDS").unwrap()).to_path_buf();
    std::fs::create_dir_all(&destination).unwrap();
    let check: serde_json::Value =
        serde_json::from_slice(&std::fs::read(record.join("verify.json")).unwrap()).unwrap();
    let expected = nodekit::attestation::report_data(&fresh_nonce, &peer.spki).to_vec();
    assert_eq!(check["report_data"], serde_json::json!(expected));
    std::fs::write(
        destination.join("challenge-context.json"),
        serde_json::to_vec(&serde_json::json!({
            "first_nonce": first_nonce, "nonce":fresh_nonce, "spki":peer.spki,
            "expected_report_data":expected, "fresh_hardware_quote":false,
        }))
        .unwrap(),
    )
    .unwrap();
    for entry in std::fs::read_dir(record).unwrap() {
        let entry = entry.unwrap();
        if entry.path().is_file() {
            std::fs::copy(entry.path(), destination.join(entry.file_name())).unwrap();
        }
    }
}

fn kept_records(config: &Local) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("assignment-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .disable_cleanup(true)
        .tempdir_in(&config.work)
        .unwrap()
}

pub fn fixture(root: &Path, mode: &str) -> Local {
    let image = root.join("image-fixture");
    std::fs::write(&image, include_str!("local_image_fixture.py")).unwrap();
    std::fs::set_permissions(&image, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(root.join("mode"), mode).unwrap();
    Local {
        image,
        source: root.into(),
        cache: root.join("target/image/cache"),
        work: root.into(),
        slots: worker_slots(),
        collateral: tokio::sync::Mutex::new(()),
        fixture: true,
    }
}

async fn check(config: &Local, address: SocketAddr) -> Result<(), https::Error> {
    let (mut connection, first) = bootstrap(address, &test_identity()).await?;
    local_check(config, &mut connection, &first)
        .await
        .map(|_| ())
}

pub const TEST_NODE_ID: &str = "abcdef2345";

pub async fn assign(config: Local, address: SocketAddr) -> Mutex<Nodes> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let state = Mutex::new(Nodes::with_verification(&key, Some(Arc::new(config))));
    let etag = state.lock().unwrap().etag();
    let request = Request::builder()
        .method(Method::PUT)
        .uri("/node")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::IF_MATCH, etag)
        .body(Full::new(Bytes::from(
            serde_json::to_vec(&serde_json::json!({
                "nodes": [{"id":TEST_NODE_ID, "address":address}],
            }))
            .unwrap(),
        )))
        .unwrap();
    assert_eq!(
        nodes_response(request, &state).await.status(),
        StatusCode::NO_CONTENT
    );
    state
}

pub async fn wait(mut predicate: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !predicate() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn local_orchestration_rechallenges_the_same_tls_key_after_preparation() {
    // Deliberately invalid reports and a fake artifact producer. Unlike the old
    // delegated-verdict path, this MUST NOT be able to manufacture a binding.
    let mut peer = Peer::open(
        "127.0.0.1:0".parse().unwrap(),
        Reply::LocalEvidence,
        "nodekit",
    )
    .await;
    let root = tempfile::tempdir().unwrap();
    let state = assign(fixture(root.path(), ""), peer.address).await;
    let etag = state.lock().unwrap().etag();
    wait(|| {
        std::fs::read_dir(root.path())
            .unwrap()
            .any(|entry| entry.unwrap().path().join("verification.log").exists())
    })
    .await;
    assert!(
        state.lock().unwrap().entries[TEST_NODE_ID]
            .candidate
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .binding
            .is_none()
    );
    assert_eq!(state.lock().unwrap().etag(), etag);
    let first = peer.nonces.recv().await.unwrap();
    let second = peer.nonces.recv().await.unwrap();
    assert_ne!(first, second);
    assert!(peer.nonces.try_recv().is_err());
    let record = std::fs::read_dir(root.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.join("verify.json").is_file())
        .unwrap();
    assert_eq!(
        std::fs::read(record.join("manifest.toml")).unwrap(),
        b"fixture\n"
    );
    assert_eq!(
        std::fs::read_to_string(record.join("measure.log")).unwrap(),
        "measurement fixture log\n"
    );
    let check: serde_json::Value =
        serde_json::from_slice(&std::fs::read(record.join("verify.json")).unwrap()).unwrap();
    assert_eq!(
        check["report_data"],
        serde_json::json!(nodekit::attestation::report_data(&second, &peer.spki).to_vec())
    );
    assert_eq!(peer.active.load(Ordering::SeqCst), 1);
    let slot = Arc::clone(&state.lock().unwrap().entries[TEST_NODE_ID].candidate);
    drop(state);
    wait(|| slot.lock().unwrap().is_none() && peer.active.load(Ordering::SeqCst) == 0).await;
}

#[tokio::test]
async fn changed_manifest_and_failure_after_writing_result_are_not_success() {
    for (reply, mode, expected) in [
        (Reply::LocalChanging, "", "node build changed"),
        (
            Reply::LocalEvidence,
            "failed-after-result",
            "local image job failed",
        ),
        (
            Reply::LocalEvidence,
            "oversized-result",
            "result exceeds limit",
        ),
        (Reply::LocalEvidence, "extra-json", "trailing characters"),
        (Reply::LocalEvidence, "truncated", "EOF"),
        (Reply::LocalEvidence, "forged-verdict", "unknown field"),
        (Reply::LocalEvidence, "wrong-key", "prepared image identity"),
        (
            Reply::LocalEvidence,
            "wrong-payload",
            "GCP payload digest mismatch",
        ),
        (
            Reply::LocalEvidence,
            "wrong-target",
            "prepared image identity",
        ),
        (Reply::LocalEvidence, "legacy-cache", "missing field"),
    ] {
        let peer = Peer::open("127.0.0.1:0".parse().unwrap(), reply, "nodekit").await;
        let root = tempfile::tempdir().unwrap();
        let error = check(&fixture(root.path(), mode), peer.address)
            .await
            .unwrap_err();
        assert!(error.to_string().contains(expected), "{error}");
    }
}

pub fn dead(pid: u32) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(text) => text
            .split_once(") ")
            .is_some_and(|(_, rest)| rest.starts_with('Z')),
        Err(_) => true,
    }
}

#[tokio::test]
async fn disconnect_aborts_preparation_and_its_process_group() {
    let mut peer = Peer::open(
        "127.0.0.1:0".parse().unwrap(),
        Reply::LocalEvidence,
        "nodekit",
    )
    .await;
    let root = tempfile::tempdir().unwrap();
    let config = fixture(root.path(), "wait");
    let address = peer.address;
    let task = tokio::spawn(async move { check(&config, address).await });
    let pids = root.path().join("pids.json");
    wait(|| pids.exists()).await;
    let pids: Vec<u32> = serde_json::from_slice(&std::fs::read(pids).unwrap()).unwrap();
    peer.stop().await;
    assert!(task.await.unwrap().is_err());
    wait(|| pids.iter().all(|pid| dead(*pid))).await;
}

#[tokio::test]
async fn cancellation_and_excessive_logs_fail_closed() {
    for mode in ["wait", "flood"] {
        let peer = Peer::open(
            "127.0.0.1:0".parse().unwrap(),
            Reply::LocalEvidence,
            "nodekit",
        )
        .await;
        let root = tempfile::tempdir().unwrap();
        let config = fixture(root.path(), mode);
        let slots = Arc::clone(&config.slots);
        let capacity = slots.available_permits();
        let address = peer.address;
        let task = tokio::spawn(async move { check(&config, address).await });
        if mode == "wait" {
            let pids = root.path().join("pids.json");
            wait(|| pids.exists()).await;
            let pids: Vec<u32> = serde_json::from_slice(&std::fs::read(pids).unwrap()).unwrap();
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            wait(|| slots.available_permits() == capacity).await;
            let late: Vec<u32> =
                serde_json::from_slice(&std::fs::read(root.path().join("late-pids.json")).unwrap())
                    .unwrap();
            assert_eq!(late.len(), 2);
            assert!(
                late.iter()
                    .all(|pid| !Path::new(&format!("/proc/{pid}")).exists())
            );
            assert!(
                pids.iter()
                    .all(|pid| !Path::new(&format!("/proc/{pid}")).exists())
            );
        } else {
            assert!(
                task.await
                    .unwrap()
                    .unwrap_err()
                    .to_string()
                    .contains("log exceeds limit")
            );
        }
    }
}

#[tokio::test]
async fn outstanding_ping_deadline_survives_while_open_cancellation() {
    let peer = Peer::open("127.0.0.1:0".parse().unwrap(), Reply::Evidence, "nodekit").await;
    let (mut connection, _) = bootstrap(peer.address, &test_identity()).await.unwrap();
    peer.freeze.send(true).unwrap();
    connection
        .while_open(sleep(Duration::from_secs(21)))
        .await
        .unwrap();
    let started = Instant::now();
    assert!(
        connection
            .while_open(std::future::pending::<()>())
            .await
            .unwrap_err()
            .to_string()
            .contains("ping ACK deadline")
    );
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn binding_result_must_match_every_challenge_identity_field() {
    let peer = Peer::open(
        "127.0.0.1:0".parse().unwrap(),
        Reply::LocalEvidence,
        "nodekit",
    )
    .await;
    let (_connection, candidate) = bootstrap(peer.address, &test_identity()).await.unwrap();
    let value = serde_json::json!({"kind":"local-image-binding-v1", "key":"a".repeat(64), "provider":candidate.response.provider, "revision":candidate.response.revision,
        "manifest_sha256":format!("{:x}",Sha256::digest(candidate.response.manifest.as_bytes())), "report_sha256":format!("{:x}",Sha256::digest(&candidate.response.report)),
        "report_data":candidate.expected_report_data, "service_authorized":false});
    serde_json::from_value::<LocalBinding>(value.clone())
        .unwrap()
        .check(&"a".repeat(64), &candidate)
        .unwrap();
    for field in [
        "kind",
        "key",
        "provider",
        "revision",
        "manifest_sha256",
        "report_sha256",
        "report_data",
        "service_authorized",
    ] {
        let mut altered = value.clone();
        altered[field] = match field {
            "report_data" => serde_json::json!(vec![0; 64]),
            "service_authorized" => true.into(),
            _ => "other".into(),
        };
        assert!(
            serde_json::from_value::<LocalBinding>(altered)
                .unwrap()
                .check(&"a".repeat(64), &candidate)
                .is_err()
        );
    }
}
