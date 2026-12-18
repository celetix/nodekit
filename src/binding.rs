//! Service authorization for two private operations; never a task or a trust verdict.
mod placement;
use crate::{
    https::{self, Certificates, Connection, TlsContext},
    session::CaSessions,
    wire,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Body as _, Bytes, Incoming},
    header,
};
pub use placement::Placement;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use time::OffsetDateTime;
use tokio::time::Instant;
use zeroize::{Zeroize, Zeroizing};

const MAX_SECONDS: i64 = 300;
const BODY_LIMIT: usize = 1024;
const BINDINGS_LIMIT: usize = 1024;

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Assign {
    #[serde(deserialize_with = "wire::deserialize_array")]
    pub session_id: [u8; 32],
    pub node_id: String,
    #[serde(deserialize_with = "wire::deserialize_array")]
    pub api_key_fingerprint: [u8; 32],
}

/// Possession mTLS and session checks do not establish the caller's service role.
/// # Errors
/// Refuses missing client certificates and invalid assignments.
pub async fn prepare(
    request: Request<Incoming>,
    sessions: &CaSessions,
) -> Result<(String, Lease), StatusCode> {
    let context = request
        .extensions()
        .get::<Arc<TlsContext>>()
        .cloned()
        .ok_or(StatusCode::FORBIDDEN)?;
    if context.client_at(now()).is_none() {
        return Err(StatusCode::FORBIDDEN);
    }
    let body = read::<Assign>(request, BODY_LIMIT).await?;
    if !crate::valid_node_id(&body.node_id) {
        return Err(StatusCode::BAD_REQUEST);
    }
    if context.client_at(now()).is_none() {
        return Err(StatusCode::FORBIDDEN);
    }
    let lease = sessions.binding(&body)?;
    Ok((body.node_id, lease))
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Bind {
    #[serde(
        serialize_with = "wire::serialize",
        deserialize_with = "wire::deserialize_array"
    )]
    session_id: [u8; 32],
    #[serde(serialize_with = "serialize_key", deserialize_with = "deserialize_key")]
    key: [u8; 32],
    valid_until: i64,
}

// Unlike public wire fields, erase temporary key encodings owned by this codec.
fn serialize_key<S: serde::Serializer>(key: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
    let encoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(key));
    s.serialize_str(&encoded)
}

fn deserialize_key<'de, D: serde::Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
    use serde::de::Error as _;
    let encoded = Zeroizing::new(String::deserialize(d)?);
    let mut bytes = Zeroizing::new([0; 32]);
    if encoded.len() != 43
        || URL_SAFE_NO_PAD.decode_slice(encoded.as_bytes(), bytes.as_mut_slice()) != Ok(32)
    {
        return Err(D::Error::custom("invalid binding key"));
    }
    Ok(*bytes)
}

impl Drop for Bind {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

/// CA-local key material and the two non-sliding bounds from the live session.
pub struct Lease {
    id: [u8; 32],
    key: Zeroizing<[u8; 32]>,
    expires: i64,
    deadline: Instant,
}

impl Lease {
    pub(crate) fn new(
        id: [u8; 32],
        key: Zeroizing<[u8; 32]>,
        expires: i64,
        deadline: Instant,
    ) -> Self {
        Self {
            id,
            key,
            expires,
            deadline,
        }
    }

    fn live(&self) -> bool {
        now() < self.expires && Instant::now() < self.deadline
    }

    /// Use only the worker's already authenticated, issued connection. No redial or retry.
    /// # Errors
    /// Any nonempty, failed, expired or ambiguous exchange is not ready.
    async fn send(
        &self,
        conn: &mut Connection,
        name: &str,
        cert_until: i64,
    ) -> Result<(i64, Instant), https::Error> {
        let wall = now();
        let remaining = self
            .deadline
            .saturating_duration_since(Instant::now())
            .as_secs()
            .min(MAX_SECONDS.unsigned_abs());
        let until = (wall + i64::try_from(remaining)?)
            .min(self.expires)
            .min(cert_until);
        if until <= wall {
            return Err("binding deadline passed".into());
        }
        let deadline = Instant::now() + Duration::from_secs((until - wall).unsigned_abs());
        let body = Bind {
            session_id: self.id,
            key: *self.key,
            valid_until: until,
        };
        let bytes = Bytes::from_owner(Zeroizing::new(serde_json::to_vec(&body)?));
        let req = Request::post(format!("https://{name}/bind"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(())?;
        let response = conn.request(req, bytes, 0).await?;
        if response.status() != StatusCode::NO_CONTENT
            || now() >= until
            || Instant::now() >= deadline
            || !self.live()
        {
            return Err("Node did not confirm a live binding".into());
        }
        Ok((until, deadline))
    }
}

/// # Errors
/// Reject incorrect method/media type, query, malformed or oversized JSON, and slow bodies.
pub(crate) async fn read<T: DeserializeOwned>(
    request: Request<Incoming>,
    limit: usize,
) -> Result<T, StatusCode> {
    if request.method() != Method::POST {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    if request.uri().query().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut types = request.headers().get_all(header::CONTENT_TYPE).iter();
    if !types
        .next()
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"application/json"))
        || types.next().is_some()
        || request.headers().contains_key(header::CONTENT_ENCODING)
    {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    if request.body().size_hint().lower() > limit as u64 {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let bytes = tokio::time::timeout(
        Duration::from_secs(5),
        Limited::new(request.into_body(), limit).collect(),
    )
    .await
    .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
    .map_err(|e| {
        if e.is::<LengthLimitError>() {
            StatusCode::PAYLOAD_TOO_LARGE
        } else {
            StatusCode::BAD_REQUEST
        }
    })?
    .to_bytes();
    serde_json::from_slice(&bytes).map_err(|_| StatusCode::BAD_REQUEST)
}

struct Entry {
    key: Zeroizing<[u8; 32]>,
    until: i64,
    deadline: Instant,
}

// The name is from the handshake-selected issued leaf, never supplied in JSON.
type Slot = (String, [u8; 32]);

#[derive(Default)]
pub(crate) struct Bindings {
    entries: Mutex<BTreeMap<Slot, Entry>>,
}

#[derive(Clone)]
pub(crate) struct Acquired {
    pub key: Zeroizing<[u8; 32]>,
    until: i64,
    deadline: Instant,
}

impl Acquired {
    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    pub fn check_live(&self) -> Result<(), StatusCode> {
        if self.until <= now() || self.deadline <= Instant::now() {
            return Err(StatusCode::UNPROCESSABLE_ENTITY);
        }
        Ok(())
    }
}

impl Bindings {
    pub(crate) fn acquire(&self, issuer: &str, id: &[u8; 32]) -> Result<Acquired, StatusCode> {
        let entries = self
            .entries
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let e = entries
            .get(&(issuer.to_owned(), *id))
            .ok_or(StatusCode::UNPROCESSABLE_ENTITY)?;
        let handle = Acquired {
            key: e.key.clone(),
            until: e.until,
            deadline: e.deadline,
        };
        handle.check_live()?;
        Ok(handle)
    }

    #[cfg(test)]
    pub(crate) fn live(&self, issuer: &str, id: &[u8; 32]) -> Result<bool, StatusCode> {
        let entries = self
            .entries
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        Ok(entries
            .get(&(issuer.to_owned(), *id))
            .is_some_and(|entry| entry.until > now() && entry.deadline > Instant::now()))
    }

    fn install(
        self: &Arc<Self>,
        issuer: &str,
        b: &Bind,
        cert_until: i64,
    ) -> Result<(), StatusCode> {
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let wall = now();
        let seconds = b
            .valid_until
            .checked_sub(wall)
            .filter(|n| (1..=MAX_SECONDS).contains(n) && b.valid_until <= cert_until)
            .ok_or(StatusCode::GONE)?;
        let deadline = Instant::now() + Duration::from_secs(seconds.unsigned_abs());
        let slot = (issuer.to_owned(), b.session_id);
        if let Some(entry) = entries.get_mut(&slot) {
            if *entry.key != b.key || b.valid_until < entry.until {
                return Err(StatusCode::CONFLICT);
            }
            if b.valid_until == entry.until {
                return if Instant::now() < entry.deadline {
                    Ok(())
                } else {
                    Err(StatusCode::GONE)
                };
            }
            entry.until = b.valid_until;
            entry.deadline = deadline;
            return Ok(());
        }
        if entries.len() >= BINDINGS_LIMIT {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        entries.insert(
            slot.clone(),
            Entry {
                key: Zeroizing::new(b.key),
                until: b.valid_until,
                deadline,
            },
        );
        drop(entries);
        let state = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut next = deadline;
            loop {
                tokio::time::sleep_until(next).await;
                let Some(state) = state.upgrade() else { break };
                let Ok(mut entries) = state.entries.lock() else {
                    break;
                };
                let Some(entry) = entries.get(&slot) else {
                    break;
                };
                if entry.deadline <= Instant::now() || entry.until <= now() {
                    entries.remove(&slot);
                    break;
                }
                next = entry.deadline;
            }
        });
        Ok(())
    }

    pub(crate) async fn handle(
        self: &Arc<Self>,
        request: Request<Incoming>,
        store: &Certificates,
    ) -> Response<Full<Bytes>> {
        if request.method() != Method::POST {
            return post_only();
        }
        let context = request.extensions().get::<Arc<TlsContext>>().cloned();
        let Some(context) = context.filter(|c| c.binding_issuer(store, now()).is_some()) else {
            return https::empty(StatusCode::FORBIDDEN);
        };
        let result = match read::<Bind>(request, BODY_LIMIT).await {
            Ok(body) => context
                .binding_issuer(store, now())
                .ok_or(StatusCode::FORBIDDEN)
                .and_then(|(issuer, until)| self.install(issuer, &body, until)),
            Err(status) => Err(status),
        };
        https::empty(result.err().unwrap_or(StatusCode::NO_CONTENT))
    }
}

/// Encode an assignment result without revealing why a session cannot be used.
#[must_use]
pub fn assign_response(status: StatusCode) -> Response<Full<Bytes>> {
    let mut response = https::empty(status);
    if status == StatusCode::UNPROCESSABLE_ENTITY {
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("application/json"),
        );
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-store"),
        );
        *response.body_mut() = Full::new(Bytes::from_static(br#"{"code":"session_expired"}"#));
    }
    response
}

#[must_use]
pub fn post_only() -> Response<Full<Bytes>> {
    let mut response = https::empty(StatusCode::METHOD_NOT_ALLOWED);
    response
        .headers_mut()
        .insert(header::ALLOW, header::HeaderValue::from_static("POST"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn binding_install_is_bounded_idempotent_and_expires_after_renewal() {
        let registry = Arc::new(Bindings::default());
        let wall = now();
        let mut body = Bind {
            session_id: [1; 32],
            key: [2; 32],
            valid_until: wall + 20,
        };
        let cert_until = wall + 60;
        let slot = ("issuer-a".to_owned(), body.session_id);
        let install = |b: &Bind| registry.install("issuer-a", b, cert_until);
        install(&body).unwrap();
        let deadline = registry.entries.lock().unwrap()[&slot].deadline;
        tokio::time::advance(Duration::from_secs(3)).await;
        install(&body).unwrap();
        assert_eq!(registry.entries.lock().unwrap()[&slot].deadline, deadline);
        assert!(!registry.live("issuer-b", &body.session_id).unwrap());
        body.key[0] = 5;
        registry.install("issuer-b", &body, cert_until).unwrap();
        assert_eq!(install(&body), Err(StatusCode::CONFLICT));
        body.key[0] = 2;
        body.valid_until -= 1;
        assert_eq!(install(&body), Err(StatusCode::CONFLICT));
        body.valid_until = wall + 30;
        install(&body).unwrap();
        for invalid in [wall, wall + 61, i64::MAX] {
            body.valid_until = invalid;
            assert_eq!(install(&body), Err(StatusCode::GONE));
        }
        tokio::time::advance(Duration::from_secs(40)).await;
        tokio::task::yield_now().await;
        assert!(registry.entries.lock().unwrap().is_empty());
    }
}
