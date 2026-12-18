use super::{
    http_fixture::peer::{Peer, Reply},
    local_tests::{TEST_NODE_ID, assign, dead, fixture, wait},
    *,
};
use std::{os::unix::fs::PermissionsExt as _, path::Path, sync::atomic::Ordering};

#[path = "assigned_image.rs"]
mod artifacts;

#[tokio::test]
async fn removal_and_replacement_cancel_builds_without_blocking_http_or_publishing_stale_results() {
    let peer = Peer::open(
        "127.0.0.1:0".parse().unwrap(),
        Reply::LocalEvidence,
        "nodekit",
    )
    .await;
    let next = Peer::open("127.0.0.1:0".parse().unwrap(), Reply::Evidence, "nodekit").await;
    let root = tempfile::tempdir().unwrap();
    let state = assign(fixture(root.path(), "wait"), peer.address).await;
    let pids = root.path().join("pids.json");
    wait(|| pids.exists()).await;
    let pids: Vec<u32> = serde_json::from_slice(&std::fs::read(pids).unwrap()).unwrap();
    let old = Arc::clone(&state.lock().unwrap().entries[TEST_NODE_ID].candidate);
    let started = Instant::now();
    {
        let mut nodes = state.lock().unwrap();
        let etag = nodes.etag();
        nodes
            .replace(&etag, BTreeMap::from([(TEST_NODE_ID.into(), next.address)]))
            .unwrap();
        nodes.start();
    }
    let request = Request::builder()
        .uri("/node")
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert_eq!(
        nodes_response(request, &state).await.status(),
        StatusCode::OK
    );
    assert!(started.elapsed() < Duration::from_millis(250));
    wait(|| old.lock().unwrap().is_none() && pids.iter().all(|pid| dead(*pid))).await;
    wait(|| {
        state.lock().unwrap().entries[TEST_NODE_ID]
            .candidate
            .lock()
            .unwrap()
            .is_some()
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
    drop(state);
    wait(|| next.active.load(Ordering::SeqCst) == 0).await;
}

#[tokio::test]
async fn queued_verification_is_cancelled_with_its_assignment() {
    let peer = Peer::open(
        "127.0.0.1:0".parse().unwrap(),
        Reply::LocalEvidence,
        "nodekit",
    )
    .await;
    let root = tempfile::tempdir().unwrap();
    let config = fixture(root.path(), "");
    let slots = Arc::clone(&config.slots);
    let held = Arc::clone(&slots).acquire_many_owned(2).await.unwrap();
    let state = assign(config, peer.address).await;
    wait(|| {
        state.lock().unwrap().entries[TEST_NODE_ID]
            .candidate
            .lock()
            .unwrap()
            .is_some()
    })
    .await;
    assert!(
        !std::fs::read_dir(root.path())
            .unwrap()
            .any(|entry| entry.unwrap().path().is_dir())
    );
    drop(state);
    drop(held);
    wait(|| slots.available_permits() == 2 && peer.active.load(Ordering::SeqCst) == 0).await;
    assert!(
        !std::fs::read_dir(root.path())
            .unwrap()
            .any(|entry| entry.unwrap().path().is_dir())
    );
}

#[tokio::test]
async fn rejected_candidate_is_discarded_and_a_restart_gets_two_new_challenges() {
    let mut peer = Peer::open(
        "127.0.0.1:0".parse().unwrap(),
        Reply::LocalEvidence,
        "nodekit",
    )
    .await;
    let root = tempfile::tempdir().unwrap();
    let state = assign(fixture(root.path(), ""), peer.address).await;
    let slot = Arc::clone(&state.lock().unwrap().entries[TEST_NODE_ID].candidate);
    let first = tokio::time::timeout(Duration::from_secs(5), peer.nonces.recv())
        .await
        .unwrap()
        .unwrap();
    let second = tokio::time::timeout(Duration::from_secs(5), peer.nonces.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(slot.lock().unwrap().as_ref().unwrap().binding.is_none());
    peer.stop().await;
    wait(|| slot.lock().unwrap().is_none()).await;
    let mut next = Peer::open(peer.address, Reply::LocalEvidence, "nodekit").await;
    let third = tokio::time::timeout(Duration::from_secs(5), next.nonces.recv())
        .await
        .unwrap()
        .unwrap();
    let fourth = tokio::time::timeout(Duration::from_secs(5), next.nonces.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(slot.lock().unwrap().as_ref().unwrap().binding.is_none());
    assert_ne!(first, third);
    assert_ne!(second, fourth);
    assert_ne!(third, fourth);
    assert_ne!(peer.spki, next.spki);
    assert_eq!(slot.lock().unwrap().as_ref().unwrap().spki, next.spki);
    drop(state);
    wait(|| slot.lock().unwrap().is_none()).await;
}

fn measurement_config(root: &Path, waiting: bool) -> Local {
    let source = root.join("source");
    let cache = source.join("target/image/cache");
    let work = source.join("target/image/jobs");
    for dir in [&source, &cache, &work] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::fs::create_dir(source.join("src")).unwrap();
    std::fs::write(source.join("manifest.toml"), nodekit::MANIFEST).unwrap();
    let canary = root.join("host-private");
    std::fs::write(&canary, "host secret canary").unwrap();
    std::fs::write(
        source.join("src/probe.json"),
        serde_json::to_vec(&serde_json::json!({
            "canary":canary, "wait":waiting,
        }))
        .unwrap(),
    )
    .unwrap();
    let image = root.join("image");
    std::fs::write(&image, include_str!("sandbox_fixture.py")).unwrap();
    std::fs::set_permissions(&image, std::fs::Permissions::from_mode(0o700)).unwrap();
    Local {
        image,
        source,
        cache,
        work,
        slots: worker_slots(),
        collateral: tokio::sync::Mutex::new(()),
        fixture: false,
    }
}

#[tokio::test]
#[ignore = "requires an unprivileged native host and Nix discovery; fake result only"]
async fn direct_measurement_preserves_failure_after_result_publication() {
    let root = tempfile::tempdir().unwrap();
    let config = measurement_config(root.path(), false);
    let path = config.source.join("src/probe.json");
    let mut probe: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    probe["fail"] = true.into();
    std::fs::write(path, serde_json::to_vec(&probe).unwrap()).unwrap();
    let work = config.work.clone();
    let slots = Arc::clone(&config.slots);
    let mut peer = Peer::open(
        "127.0.0.1:0".parse().unwrap(),
        Reply::LocalEvidence,
        "nodekit",
    )
    .await;
    let state = assign(config, peer.address).await;
    wait(|| {
        slots.available_permits() == 2
            && std::fs::read_dir(&work)
                .unwrap()
                .any(|entry| entry.unwrap().path().join("failed-after-result").exists())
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
    peer.nonces.recv().await.unwrap();
    assert!(peer.nonces.try_recv().is_err());
    for entry in std::fs::read_dir(&work).unwrap() {
        let record = entry.unwrap().path();
        assert!(record.join("manifest.toml").exists());
        assert!(!record.join("prepared.json").exists());
        assert!(!record.join("verify.json").exists());
        assert!(!record.join("binding.json").exists());
    }
}

fn processes_with(path: &Path) -> Vec<u32> {
    let needle = path.as_os_str().as_encoded_bytes();
    std::fs::read_dir("/proc")
        .unwrap()
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let pid = entry.file_name().to_str()?.parse::<u32>().ok()?;
            let command = std::fs::read(entry.path().join("cmdline")).ok()?;
            command
                .windows(needle.len())
                .any(|bytes| bytes == needle)
                .then_some(pid)
        })
        .collect()
}

#[tokio::test]
#[ignore = "requires an unprivileged native host with a preloaded pinned Nix store"]
async fn direct_launcher_drops_capabilities_and_nix_isolates_the_derivation() {
    for waiting in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let config = measurement_config(root.path(), waiting);
        let work = config.work.clone();
        let image = config.image.clone();
        let peer = Peer::open(
            "127.0.0.1:0".parse().unwrap(),
            Reply::LocalEvidence,
            "nodekit",
        )
        .await;
        let state = assign(config, peer.address).await;
        tokio::time::timeout(Duration::from_secs(90), async {
            loop {
                let ready = std::fs::read_dir(&work).unwrap().any(|entry| {
                    entry
                        .unwrap()
                        .path()
                        .join(if waiting {
                            "group-child"
                        } else {
                            "isolation.json"
                        })
                        .exists()
                });
                if ready {
                    break;
                }
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap_or_else(|error| {
            for entry in std::fs::read_dir(&work).unwrap() {
                for action in ["measure.log", "verification.log"] {
                    eprintln!(
                        "{}",
                        std::fs::read_to_string(entry.as_ref().unwrap().path().join(action))
                            .unwrap_or_default()
                    );
                }
            }
            panic!("sandbox probe: {error}");
        });
        let pids = processes_with(&image);
        if waiting {
            assert!(pids.len() >= 2);
        }
        let builder = if waiting {
            let job = std::fs::read_dir(&work)
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .file_name();
            let marker =
                std::path::PathBuf::from(format!("nodekit-cancel-{}", job.to_str().unwrap()));
            let pid = tokio::time::timeout(Duration::from_secs(60), async {
                loop {
                    if let Some(pid) = processes_with(&marker).into_iter().find(|pid| {
                        std::fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|cmd| {
                            cmd.split(|&b| b == 0).next()
                                == Some(marker.as_os_str().as_encoded_bytes())
                        })
                    }) {
                        break pid;
                    }
                    sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("actual sandboxed derivation did not start");
            Some(pid)
        } else {
            None
        };
        let slot = Arc::clone(&state.lock().unwrap().entries[TEST_NODE_ID].candidate);
        if !waiting {
            assert!(slot.lock().unwrap().as_ref().unwrap().binding.is_none());
        }
        drop(state);
        wait(|| {
            pids.iter().all(|pid| dead(*pid))
                && slot.lock().unwrap().is_none()
                && builder.is_none_or(|pid| !Path::new(&format!("/proc/{pid}")).exists())
        })
        .await;
        for record in std::fs::read_dir(&work).unwrap() {
            let proof: serde_json::Value = serde_json::from_slice(
                &std::fs::read(record.unwrap().path().join("isolation.json")).unwrap(),
            )
            .unwrap();
            assert_eq!(
                proof,
                serde_json::json!({"derivation":true,"launcher":true})
            );
        }
    }
}
