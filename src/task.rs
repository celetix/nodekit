//! Node-only foreground execution. A task is an engine operation, not a public API path.
mod stream;

use crate::{
    binding::{self, Acquired, Bindings},
    endpoint::{Endpoint, RUN_LIMIT, Serving},
    https::{self, Certificates, TlsContext},
    session::{
        input::{self, Position, ResponseContext},
        output,
    },
    wire,
};
use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header,
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    io,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::Semaphore,
    time::{Instant, timeout_at},
};

const INPUT_LIMIT: usize = 1024 * 1024;
const OUTPUT_LIMIT: usize = 8 * 1024 * 1024;
const FENCE: Duration = Duration::from_secs(120);
type Output = UnsyncBoxBody<Bytes, io::Error>;

pub(crate) fn full(body: Full<Bytes>) -> Output {
    body.map_err(|never| match never {}).boxed_unsync()
}

#[derive(Deserialize)]
#[serde(
    tag = "operation",
    rename_all = "lowercase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum Task {
    Generate {
        task_id: String,
        placement_id: String,
        #[serde(default, deserialize_with = "session_id")]
        session_id: Option<[u8; 32]>,
        request: Generate,
    },
}

// Omitted means ordinary. Explicit null, arrays and malformed IDs never do.
fn session_id<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u8; 32]>, D::Error> {
    wire::deserialize_array(d).map(Some)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Generate {
    model: String,
    messages: Vec<Message>,
    #[serde(default = "default_tokens")]
    max_tokens: u32,
    #[serde(default)]
    stream: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream_options: Option<StreamOptions>,
}

fn default_tokens() -> u32 {
    1024
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StreamOptions {
    include_usage: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Message {
    role: Role,
    content: Content,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum Content {
    Text(String),
    Blocks(Vec<Block>),
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
enum Block {
    #[serde(rename = "text")]
    Text { text: String },
}

impl Generate {
    fn open(&mut self, binding: &Acquired, id: &[u8; 32]) -> Result<ResponseContext, StatusCode> {
        let mut slots = Vec::new();
        for (i, m) in self.messages.iter().enumerate() {
            let pos = Position {
                message: u32::try_from(i).map_err(|_| StatusCode::BAD_REQUEST)?,
                block: 0,
                array: false,
                role: match m.role {
                    Role::System => 0,
                    Role::User => 1,
                    Role::Assistant => 2,
                },
            };
            match &m.content {
                Content::Text(t) => slots.push((pos, t.as_str())),
                Content::Blocks(b) if !b.is_empty() && b.len() <= 4096 - slots.len() => {
                    for (j, Block::Text { text }) in b.iter().enumerate() {
                        slots.push((
                            Position {
                                block: u32::try_from(j).map_err(|_| StatusCode::BAD_REQUEST)?,
                                array: true,
                                ..pos
                            },
                            text,
                        ));
                    }
                }
                Content::Blocks(_) => return Err(StatusCode::BAD_REQUEST),
            }
            if slots.len() > 4096 {
                return Err(StatusCode::BAD_REQUEST);
            }
        }
        let opened = input::decrypt_input(
            &binding.key,
            id,
            &self.model,
            self.max_tokens,
            (
                self.stream,
                self.stream_options
                    .as_ref()
                    .is_some_and(|o| o.include_usage),
            ),
            &slots,
        )
        .map_err(|_| StatusCode::BAD_REQUEST)?;
        let mut texts = opened.texts.into_iter();
        for m in &mut self.messages {
            let count = match &m.content {
                Content::Text(_) => 1,
                Content::Blocks(b) => b.len(),
            };
            let mut plain = String::new();
            for _ in 0..count {
                let t = texts.next().ok_or(StatusCode::BAD_REQUEST)?;
                plain.push_str(std::str::from_utf8(&t).map_err(|_| StatusCode::BAD_REQUEST)?);
            }
            m.content = Content::Text(plain);
        }
        Ok(opened.context)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Role {
    User,
    Assistant,
    System,
}

impl Endpoint {
    async fn generate(
        &self,
        request: &Generate,
        guard: ActiveTask,
        protection: Option<(&Acquired, ResponseContext)>,
    ) -> Result<Response<Output>, StatusCode> {
        let deadline = Instant::now() + RUN_LIMIT;
        let protection = protection
            .map(|(binding, ctx)| {
                let (_, identity) = &self.execution;
                let record = output::model::Record::seal(&binding.key, ctx, identity)
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                Ok::<_, StatusCode>((binding, record))
            })
            .transpose()?;
        let payload = serde_json::to_vec(request).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        if let Some((binding, _)) = &protection {
            binding.check_live()?;
        }
        let mut upstream = self
            .client
            // HTTP framing only: the client always connects over AF_UNIX.
            .post("http://localhost/v1/chat/completions")
            .header(header::CONTENT_TYPE, "application/json")
            .body(payload)
            .send()
            .await
            .map_err(|err| engine_failure(&err))?;
        let media = validate_engine_response(&upstream, request.stream)?;
        let output = if request.stream {
            let res: Response<reqwest::Body> = upstream.into();
            let usage = request
                .stream_options
                .as_ref()
                .is_some_and(|o| o.include_usage);
            let events =
                stream::Events::new(res.into_body(), deadline, self.model.clone(), usage, guard);
            if let Some((binding, record)) = &protection {
                events.protect(binding, record)
            } else {
                events
            }
            .boxed_unsync()
        } else {
            let mut bytes = Vec::new();
            while let Some(chunk) = timeout_at(deadline, upstream.chunk())
                .await
                .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
                .map_err(|err| engine_failure(&err))?
            {
                if chunk.len() > OUTPUT_LIMIT - bytes.len() {
                    return Err(StatusCode::BAD_GATEWAY);
                }
                bytes.extend_from_slice(&chunk);
            }
            let value: Value =
                serde_json::from_slice(&bytes).map_err(|_| StatusCode::BAD_GATEWAY)?;
            if !completion(&value, &self.model) {
                return Err(StatusCode::BAD_GATEWAY);
            }
            let bytes = if let Some((binding, record)) = &protection {
                binding.check_live()?;
                let result = output::GenerateResult::from_engine(
                    &value,
                    &self.model,
                    time::OffsetDateTime::now_utc().unix_timestamp(),
                )
                .map_err(|_| StatusCode::BAD_GATEWAY)?;
                let sealed = record
                    .encrypt_result(&binding.key, &result)
                    .map_err(|_| StatusCode::BAD_GATEWAY)?;
                let wire = serde_json::to_vec(
                    &result
                        .carrier(&self.model, &sealed)
                        .map_err(|_| StatusCode::BAD_GATEWAY)?,
                )
                .map_err(|_| StatusCode::BAD_GATEWAY)?;
                if wire.len() > OUTPUT_LIMIT {
                    return Err(StatusCode::BAD_GATEWAY);
                }
                binding.check_live()?;
                wire
            } else {
                bytes
            };
            full(Full::new(Bytes::from(bytes)))
        };
        let mut reply = Response::builder().header(header::CONTENT_TYPE, media);
        if let Some((binding, record)) = protection {
            binding.check_live()?;
            reply = reply
                .header(output::model::HEADER, record.header().clone())
                .header(header::CACHE_CONTROL, "no-store");
        }
        Ok(reply.body(output).expect("static response headers"))
    }
}

fn validate_engine_response(
    upstream: &reqwest::Response,
    stream: bool,
) -> Result<&'static str, StatusCode> {
    let media = if stream {
        "text/event-stream"
    } else {
        "application/json"
    };
    let mut types = upstream.headers().get_all(header::CONTENT_TYPE).iter();
    if upstream.status() != StatusCode::OK
        || !types
            .next()
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(';').next())
            .is_some_and(|s| s.trim().eq_ignore_ascii_case(media))
        || types.next().is_some()
        || upstream.headers().contains_key(header::CONTENT_ENCODING)
        || upstream
            .content_length()
            .is_some_and(|n| n > OUTPUT_LIMIT as u64)
    {
        return Err(StatusCode::BAD_GATEWAY);
    }
    Ok(media)
}

fn engine_failure(err: &reqwest::Error) -> StatusCode {
    if err.is_timeout() {
        StatusCode::GATEWAY_TIMEOUT
    } else {
        StatusCode::BAD_GATEWAY
    }
}

fn completion(v: &Value, model: &str) -> bool {
    let Some([choice]) = v["choices"].as_array().map(Vec::as_slice) else {
        return false;
    };
    v["object"] == "chat.completion"
        && v["model"] == model
        && v["id"].as_str().is_some_and(|id| !id.is_empty())
        && choice["index"] == 0
        && choice["message"]["role"] == "assistant"
        && choice["message"]["content"].is_string()
        && matches!(choice["finish_reason"].as_str(), Some("stop" | "length"))
}

// None is active; Some(deadline) is a terminal/uncertain submission fence.
// Active IDs cannot age out while an HTTP/2 consumer holds a stalled stream.
type Ids = Arc<Mutex<BTreeMap<String, Option<Instant>>>>;

struct ActiveTask {
    id: String,
    seen: Ids,
    _permit: tokio::sync::OwnedSemaphorePermit,
    generation: Option<tokio::sync::OwnedRwLockReadGuard<()>>,
}

impl Drop for ActiveTask {
    fn drop(&mut self) {
        if let Ok(mut seen) = self.seen.lock()
            && let Some(slot) = seen.get_mut(&self.id)
        {
            *slot = Some(Instant::now() + FENCE);
        }
    }
}

pub(crate) struct Tasks {
    engine: Serving,
    seen: Ids,
    slots: Arc<Semaphore>,
}

impl Tasks {
    pub(crate) fn with_engine(engine: Serving) -> Self {
        Self {
            engine,
            seen: Ids::default(),
            slots: Arc::new(Semaphore::new(4)),
        }
    }

    #[cfg(all(test, unix))]
    pub(crate) fn socket_fixture(path: &std::path::Path, model: &str) -> Self {
        Self::with_engine(Serving::fixture(
            Endpoint::socket(model.to_owned(), path).unwrap(),
        ))
    }

    fn admit(&self, id: String) -> Result<ActiveTask, StatusCode> {
        let mut seen = self
            .seen
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let now = Instant::now();
        seen.retain(|_, until| until.is_none_or(|t| t > now));
        if seen.contains_key(&id) {
            return Err(StatusCode::CONFLICT);
        }
        if seen.len() >= 1024 {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        let permit = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
        // Install before the first upstream byte; retain even for ambiguous failure or caller loss.
        seen.insert(id.clone(), None);
        Ok(ActiveTask {
            id,
            seen: Arc::clone(&self.seen),
            _permit: permit,
            generation: None,
        })
    }

    pub(crate) async fn handle(
        &self,
        request: Request<Incoming>,
        store: &Certificates,
        bindings: &Bindings,
    ) -> Response<Output> {
        if request.method() != Method::POST {
            return binding::post_only().map(full);
        }
        match self.execute(request, store, bindings).await {
            Ok(r) => r,
            Err(StatusCode::UNPROCESSABLE_ENTITY) => Response::builder()
                .status(StatusCode::UNPROCESSABLE_ENTITY)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CACHE_CONTROL, "no-store")
                .body(full(Full::new(Bytes::from_static(
                    br#"{"code":"binding_unavailable"}"#,
                ))))
                .expect("static binding error"),
            Err(status) => https::empty(status).map(full),
        }
    }

    async fn execute(
        &self,
        request: Request<Incoming>,
        store: &Certificates,
        bindings: &Bindings,
    ) -> Result<Response<Output>, StatusCode> {
        // Check the Node's own selected certificate, not the caller's SPKI.
        // The listener requires possession mTLS; this is not caller role authorization.
        let context = request
            .extensions()
            .get::<Arc<TlsContext>>()
            .cloned()
            .ok_or(StatusCode::FORBIDDEN)?;
        if context.current_issued(store).is_none() {
            return Err(StatusCode::FORBIDDEN);
        }
        let Task::Generate {
            task_id,
            placement_id,
            session_id,
            mut request,
        } = binding::read(request, INPUT_LIMIT).await?;
        let leaf = context.current_issued(store).ok_or(StatusCode::FORBIDDEN)?;
        if !crate::valid_id(&placement_id, 6)
            || !(1..=64).contains(&task_id.len())
            || !task_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            || request.messages.is_empty()
            || request.messages.len() > 1024
            || !(1..=32768).contains(&request.max_tokens)
            || (request.stream_options.is_some() && !request.stream)
            || request.model.trim().is_empty()
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        let acquired = if let Some(id) = session_id {
            Some((id, bindings.acquire(leaf.name(), &id)?))
        } else {
            if request
                .messages
                .iter()
                .any(|m| matches!(m.content, Content::Blocks(_)))
            {
                return Err(StatusCode::BAD_REQUEST);
            }
            None
        };
        let (engine, lease) = self.engine.acquire(&request.model, &placement_id)?;
        let mut guard = self.admit(task_id)?;
        guard.generation = Some(lease);
        let protection = if let Some((id, key)) = &acquired {
            let ctx = request.open(key, id)?;
            context.current_issued(store).ok_or(StatusCode::FORBIDDEN)?;
            Some((key, ctx))
        } else {
            None
        };
        if let Some((key, _)) = protection {
            return timeout_at(key.deadline(), engine.generate(&request, guard, protection))
                .await
                .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?;
        }
        engine.generate(&request, guard, None).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn idle_tasks() -> Tasks {
        Tasks::with_engine(Serving {
            published: tokio::sync::watch::channel((crate::endpoint::State::Idle, None)).1,
        })
    }

    #[tokio::test(start_paused = true)]
    async fn active_ids_survive_backpressure_and_dropped_tasks_are_fenced() {
        let tasks = idle_tasks();
        let active: Vec<_> = (0..4)
            .map(|n| tasks.admit(n.to_string()).unwrap())
            .collect();
        tokio::time::advance(FENCE * 2).await;
        assert_eq!(tasks.admit("0".into()).err(), Some(StatusCode::CONFLICT));
        assert_eq!(
            tasks.admit("later".into()).err(),
            Some(StatusCode::TOO_MANY_REQUESTS)
        );
        drop(active);
        assert_eq!(tasks.admit("0".into()).err(), Some(StatusCode::CONFLICT));
        assert!(tasks.admit("later".into()).is_ok());
        tokio::time::advance(FENCE).await;
        assert!(tasks.admit("0".into()).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn socket_engine_still_requires_a_canonical_model_name() {
        for model in ["", " x", "line\nbreak", &"m".repeat(257)] {
            assert!(Endpoint::socket(model.to_owned(), crate::endpoint::SOCKET.as_ref()).is_err());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    #[ignore = "requires the isolated engine volume/restart fixture on a native disposable VM"]
    async fn supervised_engine_socket_fixture() {
        let tasks = Tasks::socket_fixture(crate::endpoint::SOCKET.as_ref(), "fixture");
        let request: Generate = serde_json::from_value(
            serde_json::json!({"model":"fixture","messages":[{"role":"user","content":"fixture"}]}),
        )
        .unwrap();
        let (endpoint, _lease) = tasks.engine.acquire("fixture", "pabc23").unwrap();
        let response = endpoint
            .generate(&request, tasks.admit("fixture".into()).unwrap(), None)
            .await
            .unwrap();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        let content = &value["choices"][0]["message"]["content"];
        assert!(content == "cold" || content == "warm");
        println!("fixture-cache={content}");
    }

    #[tokio::test]
    async fn usage_is_an_ordered_engine_event_not_a_synthetic_chunk() {
        let tasks = idle_tasks();
        let finish = serde_json::json!({"id":"a","object":"chat.completion.chunk","model":"m","choices":[{"delta":{},"index":0,"finish_reason":"length"}]});
        let usage = serde_json::json!({"id":"a","object":"chat.completion.chunk","model":"m","choices":[],"usage":{"total_tokens":12}});
        for (i, (events, ok)) in [
            (format!("data: {finish}\n\ndata: {usage}\n\n"), true),
            (format!("data: {finish}\n\n"), false),
            (format!("data: {usage}\n\ndata: {finish}\n\n"), false),
        ]
        .into_iter()
        .enumerate()
        {
            let bytes = format!("{events}data: [DONE]\n\n");
            let stream = stream::Events::new(
                reqwest::Body::from(bytes.clone()),
                Instant::now() + RUN_LIMIT,
                "m".into(),
                true,
                tasks.admit(i.to_string()).unwrap(),
            );
            let result = stream.collect().await;
            if ok {
                assert_eq!(result.unwrap().to_bytes(), bytes);
            } else {
                assert!(result.is_err());
            }
        }
    }

    #[tokio::test]
    async fn truncated_or_invalid_sse_never_gets_a_success_terminal() {
        let tasks = idle_tasks();
        let finish = serde_json::json!({"id":"a","object":"chat.completion.chunk","model":"m","choices":[{"delta":{},"index":0,"finish_reason":"stop"}]});
        let frames = [
            "data: [DONE]\n\n".into(),
            format!("data: {finish}\n\n"),
            format!("data: {finish}\n\ndata: [DONE]"),
            ": ignored\rdata: [DONE]\n\n".into(),
            "data: {}\n\n".into(),
            "x".repeat(130 * 1024),
        ];
        for (index, data) in frames.into_iter().enumerate() {
            let stream = stream::Events::new(
                reqwest::Body::from(data),
                Instant::now() + RUN_LIMIT,
                "m".into(),
                false,
                tasks.admit(index.to_string()).unwrap(),
            );
            assert!(stream.collect().await.is_err());
        }
    }
}
