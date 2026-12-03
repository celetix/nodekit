use super::http::peer::{Peer, Reply};
use hyper::{Method, Request, StatusCode, body::Bytes, header};
use nodekit::https;
use std::{
    os::unix::fs::{DirBuilderExt as _, PermissionsExt as _},
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn management(
    connection: &mut https::Connection,
    method: Method,
    etag: Option<&str>,
    body: Bytes,
) -> hyper::Response<Bytes> {
    let mut request = Request::builder()
        .method(method)
        .uri("https://nodekit/node");
    if let Some(etag) = etag {
        request = request
            .header(header::IF_MATCH, etag)
            .header(header::CONTENT_TYPE, "application/json");
    }
    connection
        .request(request.body(()).unwrap(), body, 256 * 1024)
        .await
        .unwrap()
}

fn start_server(output: &Path) -> (Server, std::path::PathBuf) {
    std::fs::create_dir_all(output).unwrap();
    // Real CA executable and mandatory namespace supervisor, but an explicitly
    // fake artifact producer. It cannot authenticate a Quote or return a verdict.
    let source = output.join("workspace");
    for name in ["src", "crates", "image", "target/debug", "target/image"] {
        std::fs::create_dir_all(source.join(name)).unwrap();
    }
    for name in ["Cargo.toml", "Cargo.lock", "manifest.toml"] {
        std::fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR")).join(name),
            source.join(name),
        )
        .unwrap();
    }
    let binary = source.join("target/debug/ca");
    std::fs::copy(env!("CARGO_BIN_EXE_ca"), &binary).unwrap();
    let image = source.join("target/debug/image");
    std::fs::write(&image, include_str!("local_image_fixture.py")).unwrap();
    std::fs::set_permissions(&image, std::fs::Permissions::from_mode(0o700)).unwrap();
    let work = source.join("target/image/jobs");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&work)
        .unwrap();
    let log = std::fs::File::create(output.join("server.log")).unwrap();
    let server = Server(
        Command::new(binary)
            .current_dir(&source)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap(),
    );
    (server, work)
}

async fn wait_for_worker_cleanup(server: &Server) {
    let pid = server.0.id();
    let children = format!("/proc/{pid}/task/{pid}/children");
    tokio::time::timeout(Duration::from_secs(5), async {
        while !std::fs::read_to_string(&children)
            .unwrap()
            .trim()
            .is_empty()
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires namespace helpers and mount-only TSM fixture; fake artifact producer, no fresh hardware"]
async fn normal_ca_server_put_starts_image_verification_without_a_second_command() {
    let output = std::env::var("NODEKIT_TEST_PROCESS_RECORDS").unwrap();
    let output = Path::new(&output);
    let mut peer = Peer::open(
        "127.0.0.1:0".parse().unwrap(),
        Reply::LocalReplay,
        "nodekit",
    )
    .await;
    let (mut server, work) = start_server(output);
    let mut connection = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            assert!(server.0.try_wait().unwrap().is_none());
            if let Ok(connection) =
                https::Connection::connect_ca("127.0.0.1:443".parse().unwrap()).await
            {
                break connection;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    let initial = management(&mut connection, Method::GET, None, Bytes::new()).await;
    assert_eq!(initial.status(), StatusCode::OK);
    let etag = initial.headers()[header::ETAG].to_str().unwrap();
    let added = management(
        &mut connection,
        Method::PUT,
        Some(etag),
        Bytes::from(
            serde_json::to_vec(&serde_json::json!({
                "nodes":[{"id":"abcdef2345", "address":peer.address}],
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(added.status(), StatusCode::NO_CONTENT);
    let assigned = added.headers()[header::ETAG].to_str().unwrap();
    connection
        .while_open(tokio::time::timeout(Duration::from_mins(3), async {
            loop {
                if std::fs::read_dir(&work).unwrap().any(|record| {
                    std::fs::read_to_string(record.unwrap().path().join("verification.log"))
                        .is_ok_and(|log| log.contains("REPORTDATA mismatch"))
                }) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }))
        .await
        .unwrap()
        .unwrap();
    let first = peer.nonces.recv().await.unwrap();
    let fresh = peer.nonces.recv().await.unwrap();
    assert_ne!(first, fresh);
    let snapshot = management(&mut connection, Method::GET, None, Bytes::new()).await;
    assert_eq!(snapshot.headers()[header::ETAG], assigned);
    let cleared = management(
        &mut connection,
        Method::PUT,
        Some(assigned),
        Bytes::from_static(b"{\"nodes\":[]}"),
    )
    .await;
    assert_eq!(cleared.status(), StatusCode::NO_CONTENT);
    wait_for_worker_cleanup(&server).await;
    let record = std::fs::read_dir(&work)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let request: serde_json::Value =
        serde_json::from_slice(&std::fs::read(record.join("verify.json")).unwrap()).unwrap();
    assert_eq!(
        request["report_data"],
        serde_json::json!(nodekit::attestation::report_data(&fresh, &peer.spki).to_vec())
    );
    assert!(!record.join("binding.json").exists());
    std::fs::write(
        output.join("proof.json"),
        serde_json::to_vec(&serde_json::json!({
            "normal_server":true, "assignment_put":true, "fresh_rechallenge":true,
            "replay_rejected":true, "etag_unchanged_by_verification":true,
            "first_nonce":first, "nonce":fresh, "spki":peer.spki,
            "certificate_issued":false, "fresh_hardware_quote":false, "artifact_producer_fixture":true,
        }))
        .unwrap(),
    )
    .unwrap();
}
