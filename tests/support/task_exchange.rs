//! Use real issued mTLS/H2 and a loopback HTTP engine fixture (no GPU or model).
use super::*;
use crate::task::Tasks;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

fn generate(id: &str, stream: bool) -> Value {
    json!({"taskId":id,"operation":"generate","request":{"model":"fixture","messages":[{"role":"user","content":"fixture input"}],"max_tokens":16,"stream":stream}})
}

fn event(content: &str, finish: Option<&str>) -> String {
    let chunk = json!({"object":"chat.completion.chunk","id":"answer","model":"fixture","choices":[{"index":0,"delta":{"content":content},"finish_reason":finish}]});
    format!("data: {chunk}\r\n\r\n")
}

async fn engine_input(socket: &mut TcpStream) -> Value {
    let mut input = BufReader::new(socket);
    let mut line = String::new();
    input.read_line(&mut line).await.unwrap();
    assert_eq!(line, "POST /v1/chat/completions HTTP/1.1\r\n");
    let mut len = None;
    loop {
        line.clear();
        input.read_line(&mut line).await.unwrap();
        if line == "\r\n" {
            break;
        }
        let (k, v) = line.split_once(':').unwrap();
        assert!(!matches!(
            k.to_ascii_lowercase().as_str(),
            "authorization" | "x-api-key" | "session-id"
        ));
        if k.eq_ignore_ascii_case("content-length") {
            len = Some(v.trim().parse::<usize>().unwrap());
        }
    }
    let mut bytes = vec![0; len.unwrap()];
    input.read_exact(&mut bytes).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

async fn check_rejections(core: &mut Connection) {
    for (field, value) in [
        ("operation", json!("embed")),
        ("operation", json!("http://remote/")),
        ("sessionId", Value::Null),
        ("sessionId", json!("bad")),
        ("url", json!("elsewhere")),
    ] {
        let mut request = generate("never", false);
        request[field] = value;
        assert_eq!(post(core, "/task", request).await.status(), 400);
    }
    let mut unknown = generate("never", false);
    unknown["request"]["target"] = json!("other");
    assert_eq!(post(core, "/task", unknown).await.status(), 400);
    let mut hidden = generate("never", false);
    hidden["request"]["model"] = json!("other");
    assert_eq!(post(core, "/task", hidden).await.status(), 404);
    let mut missing = generate("never", false);
    missing["sessionId"] = URL_SAFE_NO_PAD.encode([3; 32]).into();
    assert_eq!(post(core, "/task", missing).await.status(), 422);
    assert_eq!(
        post(core, "/task/never/cancel", Value::Null).await.status(),
        404
    );
}

async fn prepared(engine: SocketAddr) -> (Server, Connection) {
    let (ca_key, ca, ca_identity) = issuer();
    let (_, _, core_identity) = issuer();
    let tasks = Tasks::new(Some((engine, "fixture".into()))).unwrap();
    let node = service_server(false, transport_provider(), Some(tasks)).await;
    let leaf = ca
        .issue(
            &ca_key,
            &node.spki,
            OffsetDateTime::now_utc().unix_timestamp() + 3600,
        )
        .unwrap();
    let mut bootstrap = Connection::connect(node.address, &core_identity)
        .await
        .unwrap();
    assert_eq!(
        post(&mut bootstrap, "/task", generate("never", false))
            .await
            .status(),
        403
    );
    bootstrap = Connection::connect(node.address, &ca_identity)
        .await
        .unwrap();
    install(&mut bootstrap, &ca, &leaf).await;
    let mut ca_conn = Connection::connect_issued(node.address, &ca, &leaf, &ca_identity)
        .await
        .unwrap();
    // A second mTLS identity on the same issued Node reaches ordinary request
    // validation, not a per-caller pin check. Do not launch a fixture task here.
    assert_eq!(post(&mut ca_conn, "/task", json!({})).await.status(), 400);
    let mut core_conn = Connection::connect_issued(node.address, &ca, &leaf, &core_identity)
        .await
        .unwrap();
    assert_eq!(core_conn.generate_model(), Some("fixture"));
    let session = URL_SAFE_NO_PAD.encode([5; 32]);
    assert_eq!(post(&mut ca_conn,"/bind",json!({"sessionId":session,"validUntil":OffsetDateTime::now_utc().unix_timestamp()+60,"key":URL_SAFE_NO_PAD.encode([4;32])})).await.status(),204);
    let mut protected = generate("cc", false);
    protected["sessionId"] = session.into();
    assert_eq!(post(&mut core_conn, "/task", protected).await.status(), 503);
    (node, core_conn)
}

#[tokio::test]
async fn generate_forwards_only_validated_engine_input_once() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_node, mut core) = prepared(listener.local_addr().unwrap()).await;
    check_rejections(&mut core).await;
    let reply = json!({"id":"answer","object":"chat.completion","model":"fixture","choices":[{"index":0,"message":{"role":"assistant","content":"engine answer"},"finish_reason":"stop"}],"usage":{"total_tokens":9}});
    let output = reply.clone();
    let engine = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        assert_eq!(engine_input(&mut s).await, generate("x", false)["request"]);
        let body = output.to_string();
        s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
    });
    let res = post(&mut core, "/task", generate("execute", false)).await;
    assert_eq!(res.status(), 200);
    assert_eq!(res.headers()[header::CONTENT_TYPE], "application/json");
    assert_eq!(serde_json::from_slice::<Value>(res.body()).unwrap(), reply);
    assert_eq!(
        post(&mut core, "/task", generate("execute", true))
            .await
            .status(),
        409
    );
    engine.await.unwrap();
}

#[tokio::test]
async fn engine_errors_are_redacted_and_ambiguous_work_is_not_replayed() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (_node, mut core) = prepared(address).await;
    let engine = tokio::spawn(async move {
        for status in ["307 Temporary Redirect", "200 OK"] {
            let (mut s, _) = listener.accept().await.unwrap();
            assert_eq!(engine_input(&mut s).await, generate("x", false)["request"]);
            let body = "invalid fixture output";
            s.write_all(format!("HTTP/1.1 {status}\r\nLocation: http://{address}/other\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
        }
    });
    for id in ["redirect", "malformed"] {
        let reply = post(&mut core, "/task", generate(id, false)).await;
        assert_eq!(reply.status(), 502);
        assert!(reply.body().is_empty());
        assert_eq!(
            post(&mut core, "/task", generate(id, false)).await.status(),
            409
        );
    }
    engine.await.unwrap();
}

#[tokio::test]
async fn real_stream_releases_first_delta_before_engine_finish() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_node, mut core) = prepared(listener.local_addr().unwrap()).await;
    let (release, wait) = tokio::sync::oneshot::channel();
    let first = event("서울", None);
    let expected = first.clone();
    let engine = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        assert_eq!(engine_input(&mut s).await, generate("x", true)["request"]);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nConnection: close\r\n\r\n").await.unwrap();
        let split = first.find('서').unwrap() + 1;
        let bytes = first.as_bytes();
        s.write_all(&bytes[..split]).await.unwrap();
        s.write_all(&bytes[split..]).await.unwrap();
        wait.await.unwrap();
        s.write_all(format!("{}data: [DONE]\n\n", event("", Some("stop"))).as_bytes())
            .await
            .unwrap();
    });
    let sender = &mut core.sender;
    let read = async {
        let req = Request::post("https://nodekit/task")
            .header(header::CONTENT_TYPE, "application/json")
            .body(())
            .unwrap();
        let (response, mut tx) = sender.send_request(req, false).unwrap();
        tx.send_data(Bytes::from(generate("sse", true).to_string()), true)
            .unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "text/event-stream"
        );
        let mut body = response.into_body();
        let mut received = Vec::new();
        while received.len() < expected.len() {
            received.extend_from_slice(&body.data().await.unwrap().unwrap());
        }
        assert_eq!(received, expected.as_bytes());
        release.send(()).unwrap();
        while let Some(bytes) = body.data().await {
            received.extend_from_slice(&bytes.unwrap());
        }
        assert!(received.ends_with(b"data: [DONE]\n\n"));
    };
    drive(
        &mut core.driver,
        &mut core.ping,
        &mut core.heartbeat,
        tokio::time::timeout(Duration::from_secs(5), read),
    )
    .await
    .unwrap()
    .unwrap();
    engine.await.unwrap();
}
