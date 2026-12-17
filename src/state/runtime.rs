//! Private deployment boundary. The issued server leaf is checked again after
//! reading the body; the caller's possession certificate is NOT a role grant.
use super::{Desired, Intent, MAX_BODY, Rejection};
use crate::{
    engine::{Engine, State},
    https::{self, Certificates, TlsContext},
    model::{hub::Inventory, store::Cache},
};
use http_body_util::{BodyExt as _, Full, LengthLimitError, Limited};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Body as _, Bytes, Incoming},
    header,
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::{Mutex, OnceCell, Semaphore, watch},
    task::spawn_blocking,
};

pub(crate) struct Management {
    engine: Engine,
    cache: Option<OnceCell<Arc<Cache>>>,
    disk_probe: Arc<Semaphore>,
    inner: Mutex<Local>,
    upload: Semaphore,
}

#[derive(Default)]
struct Local {
    desired: Desired,
    files: BTreeMap<String, &'static str>,
    // Only independently verified metadata, never raw bytes or an on-disk trust flag.
    inventories: BTreeMap<String, Arc<Inventory>>,
    active: Option<String>,
    // A single in-process preparation loop coalesces newer snapshots. The
    // sender is a cancellation signal, never an acknowledgement of cleanup.
    work: Option<watch::Sender<()>>,
    preparing_execution: bool,
}

fn json_reply(status: StatusCode, value: &Value) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(value.to_string())));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    response
}

impl Management {
    pub(crate) fn new(engine: Engine) -> Arc<Self> {
        // Neither listener startup nor attestation waits for the model disk.
        Arc::new(Self {
            engine,
            cache: Some(OnceCell::new()),
            disk_probe: Arc::new(Semaphore::new(1)),
            inner: Mutex::default(),
            upload: Semaphore::new(1),
        })
    }

    #[cfg(test)]
    pub(crate) fn fixture() -> Arc<Self> {
        Arc::new(Self {
            engine: Engine::new(),
            cache: None,
            disk_probe: Arc::new(Semaphore::new(1)),
            inner: Mutex::default(),
            upload: Semaphore::new(1),
        })
    }

    async fn model_cache(&self) -> Result<&Arc<Cache>, https::Error> {
        let cache = self.cache.as_ref().ok_or("model disk unavailable")?;
        cache
            .get_or_try_init(|| async {
                spawn_blocking(|| Cache::new(File::open("/disk")?).map(Arc::new)).await?
            })
            .await
    }

    async fn disk_capacity(&self) -> Option<Value> {
        self.cache.as_ref()?;
        // A timeout cannot interrupt statvfs. The blocking job, not its
        // waiter, owns the only permit until the syscall actually returns.
        let permit = self.disk_probe.clone().try_acquire_owned().ok()?;
        let probe = spawn_blocking(move || {
            let _permit = permit;
            let s = rustix::fs::statvfs("/disk").ok()?;
            Some(json!({
                "capacity": s.f_blocks.checked_mul(s.f_frsize)?,
                "available": s.f_bavail.checked_mul(s.f_frsize)?,
            }))
        });
        tokio::time::timeout(Duration::from_millis(250), probe)
            .await
            .ok()?
            .ok()?
    }

    pub(crate) async fn handle(
        self: &Arc<Self>,
        request: Request<Incoming>,
        certificates: &Certificates,
    ) -> Response<Full<Bytes>> {
        match self.exchange(request, certificates).await {
            Ok(reply) => reply,
            Err(status) => https::empty(status),
        }
    }

    async fn exchange(
        self: &Arc<Self>,
        request: Request<Incoming>,
        certificates: &Certificates,
    ) -> Result<Response<Full<Bytes>>, StatusCode> {
        let tls = request
            .extensions()
            .get::<Arc<TlsContext>>()
            .cloned()
            .ok_or(StatusCode::FORBIDDEN)?;
        let current = || {
            tls.current_issued(certificates)
                .ok_or(StatusCode::FORBIDDEN)
        };
        current()?;
        if request.uri().query().is_some()
            || request.headers().contains_key(header::CONTENT_ENCODING)
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        let put = match *request.method() {
            Method::PUT => true,
            Method::GET => false,
            _ => return Err(StatusCode::METHOD_NOT_ALLOWED),
        };
        let _permit = if put {
            let mut types = request.headers().get_all(header::CONTENT_TYPE).iter();
            if !types
                .next()
                .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"application/json"))
                || types.next().is_some()
            {
                return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
            }
            Some(
                self.upload
                    .try_acquire()
                    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
            )
        } else {
            None
        };
        let bytes = read_body(request.into_body(), if put { MAX_BODY } else { 0 }).await?;
        // Take the live snapshot *after* the optional probe. PUT never waits
        // for disk telemetry, and no filesystem call holds the state mutex.
        let disk = if put {
            None
        } else {
            self.disk_capacity().await
        };
        let mut local = self.inner.lock().await;
        current()?;
        local.observe(&self.engine);
        if !put {
            return Ok(json_reply(
                StatusCode::OK,
                &local.report(&self.engine, disk.as_ref()),
            ));
        }
        let advanced = local.desired.accept(&bytes).map_err(|error| match error {
            Rejection::Conflict => StatusCode::CONFLICT,
            Rejection::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Rejection::Unsupported => StatusCode::UNPROCESSABLE_ENTITY,
            Rejection::Malformed => StatusCode::BAD_REQUEST,
            Rejection::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        })?;
        let generation = local.desired.generation();
        if advanced {
            let live = local.desired.placement().cloned();
            match live.as_ref().map(|p| p.state) {
                Some(Intent::Stopped) => self.engine.stop(),
                Some(Intent::Draining) => {
                    let _ = self.engine.drain();
                }
                _ => (),
            }
            let Local { desired, files, .. } = &mut *local;
            files.retain(|id, status| desired.models.contains_key(id) && *status == "ready");
            for id in desired.models.keys() {
                files.entry(id.clone()).or_insert("preparing");
            }
            local.observe(&self.engine);
            if let Some(work) = &local.work {
                work.send_replace(());
            } else {
                let (work, changed) = watch::channel(());
                local.work = Some(work);
                tokio::spawn(Arc::clone(self).run(changed));
            }
        } else if local.complete(&self.engine) {
            return Ok(https::empty(StatusCode::NO_CONTENT));
        }
        Ok(json_reply(
            StatusCode::ACCEPTED,
            &json!({"generation":generation}),
        ))
    }

    async fn run(self: Arc<Self>, mut changed: watch::Receiver<()>) {
        loop {
            let generation = {
                let local = self.inner.lock().await;
                changed.borrow_and_update();
                local.desired.generation()
            };
            self.prepare(generation, &mut changed).await;
            let mut local = self.inner.lock().await;
            local.preparing_execution = false;
            local.observe(&self.engine);
            if local.desired.generation() == generation {
                local.work = None;
                return;
            }
        }
    }

    async fn prepare(&self, generation: i64, changed: &mut watch::Receiver<()>) {
        let ids = {
            let local = self.inner.lock().await;
            if local.desired.generation() != generation {
                return;
            }
            let mut ids: Vec<_> = local.desired.models.keys().cloned().collect();
            if let Some(p) = local.desired.placement() {
                ids.sort_by_key(|id| *id != p.model);
            }
            ids
        };
        for id in ids {
            let (desired, start, remembered, pinned) = {
                let mut local = self.inner.lock().await;
                if local.desired.generation() != generation {
                    return;
                }
                let Some((desired, start)) = local.begin_preparation(&id) else {
                    continue;
                };
                // Do not hold the state lock during Hub requests or filesystem I/O.
                (
                    desired,
                    start,
                    local.remembered(&id),
                    local
                        .inventories
                        .iter()
                        .filter(|(sku, _)| local.files.get(*sku) == Some(&"ready"))
                        .map(|(_, inventory)| Arc::clone(inventory))
                        .collect::<Vec<_>>(),
                )
            };
            let result = async {
                let cache = self.model_cache().await?;
                let inventory = if let Some(remembered) = remembered {
                    remembered
                } else {
                    tokio::select! {
                        biased;
                        _ = changed.changed() => return Err("model preparation superseded".into()),
                        result = desired.resolve(&id) => Arc::new(result?),
                    }
                };
                let protected = spawn_blocking(move || {
                    pinned
                        .iter()
                        .flat_map(|i| i.files())
                        .map(|f| f.sha256.clone())
                        .collect::<BTreeSet<_>>()
                })
                .await?;
                let files = cache
                    .prepare(Arc::clone(&inventory), Arc::new(protected), changed.clone())
                    .await?;
                if changed.has_changed()? {
                    return Err("model preparation superseded".into());
                }
                let inventory = inventory.metadata()?;
                if let Some(placement) = start.clone() {
                    let model = tokio::task::spawn_blocking(move || {
                        desired.mount(generation, &placement, files)
                    })
                    .await??;
                    Ok::<_, https::Error>((Some(model), inventory))
                } else {
                    Ok((None, inventory))
                }
            }
            .await;
            let mut local = self.inner.lock().await;
            if local.desired.generation() != generation {
                drop(local);
                // A superseded mount must retire before the stop can be observed.
                let _ = spawn_blocking(move || drop(result)).await;
                return;
            }
            local.preparing_execution = false;
            let status = match result {
                Ok((model, inventory)) => {
                    local.remember(id.clone(), inventory);
                    if let Some(model) = model {
                        if self.engine.start(model) {
                            local.active = start;
                            "ready"
                        } else {
                            "failed"
                        }
                    } else {
                        "ready"
                    }
                }
                Err(_) => "failed",
            };
            local.files.insert(id, status);
        }
    }
}

async fn read_body(body: Incoming, limit: usize) -> Result<Bytes, StatusCode> {
    if body.size_hint().lower() > limit as u64 {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let body = tokio::time::timeout(Duration::from_secs(10), Limited::new(body, limit).collect())
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
        .map_err(|e| {
            if e.is::<LengthLimitError>() {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            }
        })?;
    if body.trailers().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(body.to_bytes())
}

impl Local {
    fn begin_preparation(&mut self, id: &str) -> Option<(Desired, Option<String>)> {
        let placement = self.desired.placement().filter(|p| p.model == id).cloned();
        let start = match &placement {
            Some(p) if p.state != Intent::Running || self.active.as_ref() == Some(&p.id) => {
                return None;
            }
            Some(p) => Some(p.id.clone()),
            None if self.files.get(id) == Some(&"ready") => return None,
            None => None,
        };
        self.preparing_execution = start.is_some();
        let desired = Desired {
            generation: self.desired.generation(),
            models: BTreeMap::from([(id.to_owned(), self.desired.models[id].clone())]),
            placement,
            ..Desired::default()
        };
        Some((desired, start))
    }

    fn remembered(&self, id: &str) -> Option<Arc<Inventory>> {
        let expected = self.desired.models.get(id)?;
        self.inventories
            .get(id)
            .filter(|inventory| {
                inventory.source() == expected.source && inventory.revision() == expected.revision
            })
            .cloned()
    }

    fn remember(&mut self, id: String, inventory: Arc<Inventory>) {
        // At most one running plus 32 prefetched inventories. Keep recently
        // detached metadata when space permits, but never pin its disk blobs.
        if self.inventories.len() >= 33 && !self.inventories.contains_key(&id) {
            let Some(old) = self
                .inventories
                .keys()
                .find(|key| !self.desired.models.contains_key(*key))
                .cloned()
            else {
                return;
            };
            self.inventories.remove(&old);
        }
        self.inventories.insert(id, inventory);
    }

    fn observe(&mut self, engine: &Engine) {
        if !self.preparing_execution
            && engine.state() == State::Idle
            && let Some(p) = self.desired.placement().cloned()
            && p.state == Intent::Stopped
        {
            let generation = self.desired.generation();
            if self.desired.confirm_cleanup(generation, &p.id) {
                self.active = None;
            }
        }
    }

    fn state(&self, engine: &Engine) -> &'static str {
        let Some(p) = self.desired.placement() else {
            return "idle";
        };
        let observed = engine.state();
        if observed == State::Failed {
            return "failed";
        }
        match p.state {
            Intent::Stopped => {
                if self.desired.cleaned {
                    "stopped"
                } else {
                    "stopping"
                }
            }
            Intent::Draining => {
                if !self.preparing_execution && matches!(observed, State::Drained | State::Idle) {
                    "drained"
                } else {
                    "draining"
                }
            }
            Intent::Running if self.files.get(&p.model) == Some(&"failed") => "failed",
            Intent::Running if self.active.as_ref() != Some(&p.id) => "preparing",
            Intent::Running if observed == State::Ready => "ready",
            Intent::Running => "loading",
        }
    }

    fn complete(&self, engine: &Engine) -> bool {
        matches!(self.state(engine), "idle" | "ready" | "drained" | "stopped")
            && self.files.iter().all(|(id, s)| {
                *s == "ready"
                    || self
                        .desired
                        .placement()
                        .is_some_and(|p| p.model == *id && p.state != Intent::Running)
            })
    }

    fn report(&self, engine: &Engine, disk: Option<&Value>) -> Value {
        let models: Vec<_> = self
            .desired
            .models
            .keys()
            .map(|id| {
                json!({
                    "id": id,
                    "state": self.files.get(id).copied().unwrap_or("preparing"),
                })
            })
            .collect();
        let placements: Vec<_> = self
            .desired
            .placement()
            .map(|p| {
                let state = self.state(engine);
                let mut item = json!({"id":p.id,"state":state});
                if state == "failed" {
                    item["failureCode"] = "execution_failed".into();
                }
                item
            })
            .into_iter()
            .collect();
        json!({"generation":self.desired.generation(),"models":models,"placements":placements,"disk":disk})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn busy_disk_probe_does_not_queue_or_invent_free_space() {
        assert!(Management::fixture().disk_capacity().await.is_none());
        let manager = Management::new(Engine::new());
        let _held = manager.disk_probe.acquire().await.unwrap();
        let disk = manager.disk_capacity().await;
        let report = manager
            .inner
            .lock()
            .await
            .report(&manager.engine, disk.as_ref());
        assert_eq!(report.get("disk"), Some(&Value::Null));
        assert!(report.get("cache").is_none());
    }

    #[test]
    fn idle_is_not_cleanup_while_execution_files_are_in_flight() {
        let engine = Engine::new();
        let mut local = Local {
            preparing_execution: true,
            ..Local::default()
        };
        let mut snapshot = json!({
            "generation":1,
            "models":[{"id":"sku","source":"owner/model","revision":"a".repeat(40)}],
            "placements":[{"id":"pabc23","model":"sku","state":"running"}]
        });
        local
            .desired
            .accept(&serde_json::to_vec(&snapshot).unwrap())
            .unwrap();
        for (generation, intent, state) in [(2, "draining", "draining"), (3, "stopped", "stopping")]
        {
            snapshot["generation"] = json!(generation);
            snapshot["placements"][0]["state"] = json!(intent);
            local
                .desired
                .accept(&serde_json::to_vec(&snapshot).unwrap())
                .unwrap();
            local.observe(&engine);
            assert_eq!(local.state(&engine), state);
            assert_eq!(
                local.report(&engine, None)["models"],
                json!([{"id":"sku","state":"preparing"}])
            );
            assert!(!local.complete(&engine));
        }
        local.preparing_execution = false;
        local.observe(&engine);
        assert_eq!(local.state(&engine), "stopped");
    }
}
