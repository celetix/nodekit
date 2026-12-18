//! Real issued mTLS/H2 to Node; private HTTP/1 Unix socket to the fixture engine.
use super::*;
use crate::task::Tasks;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
};

fn engine_listener() -> (tempfile::TempDir, UnixListener) {
    let dir = tempfile::tempdir().unwrap();
    let listener = UnixListener::bind(dir.path().join("ipc.sock")).unwrap();
    (dir, listener)
}

fn generate(id: &str, stream: bool) -> Value {
    json!({"taskId":id,"placementId":"pabc23","operation":"generate","request":{"model":"fixture","messages":[{"role":"user","content":"fixture input"}],"max_tokens":16,"stream":stream}})
}

fn event(content: &str, finish: Option<&str>) -> String {
    let chunk = json!({"object":"chat.completion.chunk","id":"answer","model":"fixture","choices":[{"index":0,"delta":{"content":content},"finish_reason":finish}]});
    format!("data: {chunk}\r\n\r\n")
}

async fn engine_input(socket: &mut UnixStream) -> Value {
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
    let rejected = post(core, "/task", missing).await;
    assert_eq!(rejected.status(), 422);
    assert_eq!(rejected.headers()[header::CONTENT_TYPE], "application/json");
    assert_eq!(
        rejected.body().as_ref(),
        br#"{"code":"binding_unavailable"}"#
    );
    assert_eq!(
        post(core, "/task/never/cancel", Value::Null).await.status(),
        404
    );
}

async fn prepared(engine: &UnixListener) -> (Server, Connection) {
    let (ca_key, ca, ca_identity) = issuer();
    let (_, _, core_identity) = issuer();
    let address = engine.local_addr().unwrap();
    let tasks = Tasks::socket_fixture(address.as_pathname().unwrap(), "fixture");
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
    let mut stale = generate("stale", false);
    stale["placementId"] = json!("pabc24");
    assert_eq!(post(&mut core_conn, "/task", stale).await.status(), 503);
    let session = URL_SAFE_NO_PAD.encode([5; 32]);
    assert_eq!(post(&mut ca_conn,"/bind",json!({"sessionId":session,"validUntil":OffsetDateTime::now_utc().unix_timestamp()+60,"key":URL_SAFE_NO_PAD.encode([4;32])})).await.status(),204);
    let mut protected = generate("cc", false);
    protected["sessionId"] = session.into();
    assert_eq!(post(&mut core_conn, "/task", protected).await.status(), 400);
    (node, core_conn)
}

#[cfg(all(target_os = "linux", feature = "fs-verity"))]
#[tokio::test]
async fn private_state_requires_current_issued_leaf_and_monotonic_intent() {
    async fn exchange(connection: &mut Connection, body: Option<Value>) -> Response<Bytes> {
        let method = if body.is_some() { "PUT" } else { "GET" };
        let request = Request::builder()
            .method(method)
            .uri("https://nodekit/state")
            .header(header::CONTENT_TYPE, "application/json")
            .body(())
            .unwrap();
        let data = body.map_or_else(Bytes::new, |v| Bytes::from(v.to_string()));
        connection.request(request, data, 65536).await.unwrap()
    }
    let (_dir, listener) = engine_listener();
    let (node, mut core) = prepared(&listener).await;
    let (_, _, identity) = issuer();
    let mut bootstrap = Connection::connect(node.address, &identity).await.unwrap();
    assert_eq!(exchange(&mut bootstrap, None).await.status(), 403);
    let snapshot = json!({"generation":2,"models":[],"placements":[]});
    assert_eq!(
        exchange(&mut core, Some(snapshot.clone())).await.status(),
        202
    );
    assert_eq!(exchange(&mut core, Some(snapshot)).await.status(), 204);
    let stale = json!({"generation":1,"models":[],"placements":[]});
    assert_eq!(exchange(&mut core, Some(stale)).await.status(), 409);
    let report = exchange(&mut core, None).await;
    assert_eq!(report.status(), 200);
    let value: Value = serde_json::from_slice(report.body()).unwrap();
    assert_eq!(value["generation"], 2);
    assert_eq!(value["placements"], json!([]));
    assert_eq!(value.get("disk"), Some(&Value::Null));
    assert!(value.get("cache").is_none());
    assert!(value.get("urls").is_none());

    let mut reference = json!({
        "generation": 3,
        "models": [{"id":"sku", "source":"owner/repo", "revision":"a".repeat(40)}],
        "placements": []
    });
    let mut old = reference.clone();
    old["models"][0]["digest"] = json!(format!("sha256:{}", "b".repeat(64)));
    assert_eq!(exchange(&mut core, Some(old)).await.status(), 400);
    assert_eq!(
        exchange(&mut core, Some(reference.clone())).await.status(),
        202
    );
    let report = exchange(&mut core, None).await;
    let value: Value = serde_json::from_slice(report.body()).unwrap();
    assert_eq!(value["generation"], 3);
    let models = value["models"].as_array().unwrap();
    assert_eq!(models.len(), 1);
    assert_eq!(models[0].as_object().unwrap().len(), 2);
    assert_eq!(models[0]["id"], "sku");
    // No data disk in this fixture. No Hub access is needed for acceptance.
    assert!(matches!(
        models[0]["state"].as_str(),
        Some("preparing" | "failed")
    ));
    reference["generation"] = json!(4);
    reference["models"][0]["revision"] = json!("b".repeat(40));
    assert_eq!(exchange(&mut core, Some(reference)).await.status(), 409);
}

#[tokio::test]
async fn protected_unary_validates_all_slots_before_engine_and_seals_only_supported_facts() {
    use crate::session::{
        input::{Encoder, Position},
        output,
    };
    let (_dir, listener) = engine_listener();
    let (_node, mut core) = prepared(&listener).await;
    let pos = Position {
        message: 0,
        role: 1,
        block: 0,
        array: true,
    };
    let mut plan = Encoder::new(
        &[5; 32],
        "fixture",
        16,
        false,
        false,
        &[pos, Position { block: 1, ..pos }],
    )
    .unwrap();
    let left = plan.encrypt_next(&[4; 32], b"hidden ").unwrap();
    let right = plan.encrypt_next(&[4; 32], b"input").unwrap();
    let ctx = plan.finish().unwrap();
    let mut valid = generate("sealed", false);
    valid["sessionId"] = URL_SAFE_NO_PAD.encode([5; 32]).into();
    valid["request"]["messages"][0]["content"] =
        json!([{"type":"text","text":left},{"type":"text","text":right}]);

    let mut invalid = valid.clone();
    invalid["taskId"] = "bad-slot".into();
    let last_slot = &mut invalid["request"]["messages"][0]["content"][1]["text"];
    let mut damaged = URL_SAFE_NO_PAD.decode(last_slot.as_str().unwrap()).unwrap();
    *damaged.last_mut().unwrap() ^= 1; // Valid framing, wrong AEAD tag in the final slot.
    *last_slot = URL_SAFE_NO_PAD.encode(damaged).into();
    assert_eq!(post(&mut core, "/task", invalid).await.status(), 400);
    let mut stream = valid.clone();
    stream["taskId"] = "bad-stream-context".into();
    stream["request"]["stream"] = true.into();
    assert_eq!(post(&mut core, "/task", stream).await.status(), 400);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
    let engine = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let input = engine_input(&mut socket).await;
        assert_eq!(input["messages"][0]["content"], "hidden input");
        let bytes=json!({"object":"chat.completion","model":"fixture","id":"sensitive-engine-id","choices":[{"index":0,"message":{"role":"assistant","content":"protected answer"},"finish_reason":"length"}],"private":"engine-only"}).to_string();
        socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bytes}",bytes.len()).as_bytes()).await.unwrap();
        listener
    });
    let resp = post(&mut core, "/task", valid.clone()).await;
    assert_eq!(resp.status(), 200);
    let carrier: Value = serde_json::from_slice(resp.body()).unwrap();
    let wire = carrier.to_string();
    for forbidden in ["protected answer", "sensitive-engine-id", "engine-only"] {
        assert!(!wire.contains(forbidden));
    }
    let record = carrier["choices"][0]["message"]["content"]
        .as_str()
        .unwrap();
    let bound = output::model::Record::open(&[4; 32], ctx, resp.headers()).unwrap();
    assert_eq!(bound.identity().source(), "test/fixture");
    let result = bound.decrypt_result(&[4; 32], record).unwrap();
    assert_eq!(result.text().unwrap(), "protected answer");
    assert_eq!(result.carrier("fixture", record).unwrap(), carrier);
    assert_eq!(post(&mut core, "/task", valid).await.status(), 409);
    let listener = engine.await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn protected_stream_binds_every_chunk_and_finish_to_the_admitted_execution() {
    use crate::session::{
        input::{Encoder, Position},
        output::model::Record,
    };
    let (_dir, listener) = engine_listener();
    let (_node, mut core) = prepared(&listener).await;
    let key = [4; 32];
    let mut encoder = Encoder::new(
        &[5; 32],
        "fixture",
        16,
        true,
        false,
        &[Position {
            message: 0,
            role: 1,
            block: 0,
            array: false,
        }],
    )
    .unwrap();
    let mut body = generate("protected-sse", true);
    body["sessionId"] = URL_SAFE_NO_PAD.encode([5; 32]).into();
    body["request"]["messages"][0]["content"] =
        encoder.encrypt_next(&key, b"private").unwrap().into();
    let context = encoder.finish().unwrap();
    let job = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let input = engine_input(&mut socket).await;
        assert_eq!(input["messages"][0]["content"], "private");
        assert!(input.get("placementId").is_none());
        let events = format!(
            "{}{}{}data: [DONE]\n\n",
            event("one", None),
            event("two", None),
            event("", Some("stop"))
        );
        socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n{events}").as_bytes()).await.unwrap();
    });
    let reply = post(&mut core, "/task", body).await;
    assert_eq!(reply.status(), 200);
    let bound = Record::open(&key, context, reply.headers()).unwrap();
    let records = std::str::from_utf8(reply.body())
        .unwrap()
        .lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .filter(|s| *s != "[DONE]")
        .map(|s| {
            let chunk: Value = serde_json::from_str(s).unwrap();
            let record = chunk["choices"][0]["delta"]["content"].as_str().unwrap();
            assert_eq!(
                &URL_SAFE_NO_PAD.decode(record).unwrap()[50..82],
                &bound.hash()
            );
            record.to_owned()
        })
        .collect::<Vec<_>>();
    assert_eq!(records.len(), 3);
    let mut decoder = bound.decoder(&key);
    assert_eq!(decoder.decrypt_chunk(&records[0]).unwrap(), "one");
    assert_eq!(decoder.decrypt_chunk(&records[1]).unwrap(), "two");
    decoder.finish(&records[2]).unwrap();
    job.await.unwrap();
}

#[tokio::test]
async fn generate_forwards_only_validated_engine_input_once() {
    let (_dir, listener) = engine_listener();
    let (_node, mut core) = prepared(&listener).await;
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
    let (_dir, listener) = engine_listener();
    let (_node, mut core) = prepared(&listener).await;
    let engine = tokio::spawn(async move {
        for status in ["307 Temporary Redirect", "200 OK"] {
            let (mut s, _) = listener.accept().await.unwrap();
            assert_eq!(engine_input(&mut s).await, generate("x", false)["request"]);
            let body = "invalid fixture output";
            s.write_all(format!("HTTP/1.1 {status}\r\nLocation: /other\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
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
    let (_dir, listener) = engine_listener();
    let (_node, mut core) = prepared(&listener).await;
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
