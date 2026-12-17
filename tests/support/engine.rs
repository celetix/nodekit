use super::*;
use hyper::StatusCode;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

#[test]
fn engine_accepts_only_literal_model_names() {
    use crate::engine::model::validate_name;
    for bad in [
        "",
        ".",
        "-o",
        "x;cmd",
        "../x",
        "abc//x",
        "x/..",
        "x\n",
        &"x".repeat(257),
    ] {
        assert!(validate_name(bad).is_err());
    }
    assert!(validate_name("org/weights-1.2_3").is_ok());
    let command = Vllm.command(&Model::fixture("org/model"));
    assert_eq!(command.get_program(), "/bin/busybox-init");
    assert_eq!(
        command.get_args().collect::<Vec<_>>(),
        ["sh", "/init", "--engine-launch", "engine", "org/model"]
    );
}

#[tokio::test]
async fn switch_withdraws_immediately_and_stale_loads_cannot_publish() {
    let engine = Engine::new();
    let mut driver = Driver {
        backend: Vllm,
        desired: engine.desired.subscribe(),
        published: engine.published.clone(),
    };
    let serving = Serving {
        published: engine.published.subscribe(),
    };
    assert_eq!(engine.state(), State::Idle);
    assert!(!engine.restart());
    let first = Model::fixture("first");
    assert!(engine.start(first.clone()));
    assert!(!engine.start(Model::fixture("second")));
    driver.desired.mark_unchanged();
    let endpoint = Arc::new(
        Endpoint::for_execution("first".into(), SOCKET.as_ref(), first.execution()).unwrap(),
    );
    assert!(driver.publish_ready(&endpoint));
    let (_, lease) = serving.acquire("first", "pabc23").unwrap();
    assert_eq!(
        serving.acquire("first", "pabc24").err(),
        Some(StatusCode::SERVICE_UNAVAILABLE)
    );
    assert_eq!(
        serving.acquire("wrong", "pabc23").err(),
        Some(StatusCode::NOT_FOUND)
    );
    engine.switch(first);
    assert_eq!(engine.state(), State::Ready);
    assert!(!driver.desired.has_changed().unwrap());
    engine.switch(Model::fixture("second"));
    assert_eq!(engine.state(), State::Draining);
    assert_eq!(
        serving.acquire("first", "pabc23").err(),
        Some(StatusCode::SERVICE_UNAVAILABLE)
    );
    assert!(endpoint.leases.try_write().is_err());
    assert!(!driver.publish_ready(&endpoint));
    drop(lease);
    assert!(endpoint.leases.try_write().is_ok());
    driver.desired.mark_unchanged();
    let next = Arc::new(
        Endpoint::for_execution(
            "second".into(),
            SOCKET.as_ref(),
            Model::fixture("second").execution(),
        )
        .unwrap(),
    );
    assert!(driver.publish_ready(&next));
    assert!(engine.restart());
    assert!(!driver.publish_ready(&next));
    driver.desired.mark_unchanged();
    assert!(driver.publish_ready(&next));
    assert!(engine.drain());
    assert!(!engine.drain());
    assert!(!engine.restart());
    assert!(serving.acquire("second", "pabc23").is_err());
    driver.desired.mark_unchanged();
    assert!(!driver.publish_ready(&next));
    engine.stop();
    assert!(!engine.restart());
    assert!(driver.desired.borrow().is_none());
}

#[tokio::test]
async fn readiness_requires_health_and_exactly_the_requested_model_on_the_uds() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ipc.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let endpoint = Endpoint::for_execution(
        "expected".into(),
        &path,
        Model::fixture("expected").execution(),
    )
    .unwrap();
    let server = tokio::spawn(async move {
        for (path, status, body) in [
            ("/health", 503, ""),
            ("/health", 200, ""),
            ("/v1/models", 200, r#"{"data":[{"id":"wrong"}]}"#),
            ("/health", 200, ""),
            (
                "/v1/models",
                200,
                r#"{"data":[{"id":"expected"},{"id":"other"}]}"#,
            ),
            ("/health", 200, ""),
            ("/v1/models", 200, r#"{"data":[{"id":"expected"}]}"#),
        ] {
            let (socket, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(socket);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            assert_eq!(line, format!("GET {path} HTTP/1.1\r\n"));
            while line != "\r\n" {
                line.clear();
                assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
            }
            let response = format!(
                "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            reader
                .into_inner()
                .write_all(response.as_bytes())
                .await
                .unwrap();
        }
    });
    for expected in [false, false, false, true] {
        assert_eq!(Vllm.ready(&endpoint).await, expected);
    }
    server.await.unwrap();
}
