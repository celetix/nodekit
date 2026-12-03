//! Node-only foreground execution. A task is an engine operation, not a public API path.
mod stream;

use crate::{
    binding::{self, Bindings},
    https::{self, Certificates, TlsContext},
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
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::Semaphore,
    time::{Instant, timeout_at},
};

const INPUT_LIMIT: usize = 1024 * 1024;
const OUTPUT_LIMIT: usize = 8 * 1024 * 1024;
const RUN_LIMIT: Duration = Duration::from_secs(60);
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
    content: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Role {
    User,
    Assistant,
    System,
}

struct Engine {
    client: reqwest::Client,
    url: String,
    model: String,
}

impl Engine {
    fn new(address: SocketAddr, model: String) -> Result<Self, https::Error> {
        if !address.ip().is_loopback()
            || address.port() == 0
            || model.trim() != model
            || model.is_empty()
            || model.len() > 256
            || model.chars().any(char::is_control)
        {
            return Err("invalid local generate engine configuration".into());
        }
        let client = reqwest::Client::builder()
            .no_proxy()
            .http1_only()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(3))
            .timeout(RUN_LIMIT)
            .build()?;
        Ok(Self {
            client,
            url: format!("http://{address}/v1/chat/completions"),
            model,
        })
    }

    async fn generate(
        &self,
        request: &Generate,
        guard: ActiveTask,
    ) -> Result<Response<Output>, StatusCode> {
        let deadline = Instant::now() + RUN_LIMIT;
        let payload = serde_json::to_vec(request).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let mut upstream = self
            .client
            .post(&self.url)
            .header(header::CONTENT_TYPE, "application/json")
            .body(payload)
            .send()
            .await
            .map_err(|err| engine_failure(&err))?;
        if upstream.status() != StatusCode::OK {
            return Err(StatusCode::BAD_GATEWAY);
        }
        let media = if request.stream {
            "text/event-stream"
        } else {
            "application/json"
        };
        let mut types = upstream.headers().get_all(header::CONTENT_TYPE).iter();
        if !types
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
        let output = if request.stream {
            let res: Response<reqwest::Body> = upstream.into();
            let usage = request
                .stream_options
                .as_ref()
                .is_some_and(|o| o.include_usage);
            stream::Events::new(res.into_body(), deadline, self.model.clone(), usage, guard)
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
            full(Full::new(Bytes::from(bytes)))
        };
        Ok(Response::builder()
            .header(header::CONTENT_TYPE, media)
            .body(output)
            .expect("static response headers"))
    }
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
    engine: Option<Engine>,
    seen: Ids,
    slots: Arc<Semaphore>,
}

impl Tasks {
    pub(crate) fn model(&self) -> Option<&str> {
        self.engine.as_ref().map(|engine| engine.model.as_str())
    }

    pub(crate) fn load() -> Result<Self, https::Error> {
        use std::env::{VarError::NotPresent, var};
        let engine = match (var("NODEKIT_GENERATE_ADDR"), var("NODEKIT_GENERATE_MODEL")) {
            (Err(NotPresent), Err(NotPresent)) => None,
            (Ok(address), Ok(model)) => Some((address.parse()?, model)),
            _ => {
                return Err("generate engine address and model must be configured together".into());
            }
        };
        Self::new(engine)
    }

    pub(crate) fn new(engine: Option<(SocketAddr, String)>) -> Result<Self, https::Error> {
        Ok(Self {
            engine: engine
                .map(|(addr, model)| Engine::new(addr, model))
                .transpose()?,
            seen: Ids::default(),
            slots: Arc::new(Semaphore::new(4)),
        })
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
            session_id,
            request,
        } = binding::read(request, INPUT_LIMIT).await?;
        let leaf = context.current_issued(store).ok_or(StatusCode::FORBIDDEN)?;
        if !(1..=64).contains(&task_id.len())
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
        if let Some(id) = session_id {
            // This engine adapter handles ordinary text only. A live binding is NOT
            // permission to forward protected strings, or to emit unprotected output.
            return Err(if bindings.live(leaf.name(), &id)? {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::UNPROCESSABLE_ENTITY
            });
        }
        let engine = self
            .engine
            .as_ref()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if request.model != engine.model {
            return Err(StatusCode::NOT_FOUND);
        }
        let guard = self.admit(task_id)?;
        engine.generate(&request, guard).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn active_ids_survive_backpressure_and_dropped_tasks_are_fenced() {
        let tasks = Tasks::new(None).unwrap();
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

    #[test]
    fn engine_configuration_only_accepts_fixed_local_generate_targets() {
        for addr in ["0.0.0.0:80", "192.0.2.5:8000", "127.0.0.1:0"] {
            assert!(Engine::new(addr.parse().unwrap(), "model".into()).is_err());
        }
        let engine = Engine::new("[::1]:8000".parse().unwrap(), "model".into()).unwrap();
        assert_eq!(engine.url, "http://[::1]:8000/v1/chat/completions");
    }

    #[tokio::test]
    async fn usage_is_an_ordered_engine_event_not_a_synthetic_chunk() {
        let tasks = Tasks::new(None).unwrap();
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
        let tasks = Tasks::new(None).unwrap();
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
