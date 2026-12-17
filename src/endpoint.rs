//! Task admission against the live execution published by the Node binary.
#[cfg(unix)]
use crate::https;
use std::sync::Arc;
use tokio::sync::{OwnedRwLockReadGuard, RwLock, watch};

pub const RUN_LIMIT: std::time::Duration = std::time::Duration::from_secs(60);
pub const SOCKET: &str = "/run/engine/ipc.sock";

/// Serving state, separate from Node identity and certificate validity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Idle,
    Loading,
    Ready,
    Draining,
    Drained,
    Stopping,
    Failed,
}

/// One connection pool per process generation. The manager never reuses it
/// after replacing the listener, even if the model name is unchanged.
pub struct Endpoint {
    pub client: reqwest::Client,
    pub model: String,
    pub(crate) execution: (String, crate::model::Identity),
    pub leases: Arc<RwLock<()>>,
}

#[cfg(all(test, unix))]
fn fixture_identity() -> crate::model::Identity {
    crate::model::Identity::measure(
        "test/fixture",
        &"a".repeat(40),
        &[crate::model::ModelFile {
            path: "config.json".into(),
            size: 2,
            sha256: "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a".into(),
        }],
        |_| Ok(&b"{}"[..]),
    )
    .unwrap()
}

impl Endpoint {
    #[cfg(all(test, unix))]
    pub(crate) fn socket(model: String, path: &std::path::Path) -> Result<Self, https::Error> {
        Self::for_execution(model, path, ("pabc23", &fixture_identity()))
    }

    /// Construct one generation's local HTTP/1.1 pool.
    /// # Errors
    /// Rejects invalid model names and transport setup failures.
    #[cfg(unix)]
    pub fn for_execution(
        model: String,
        path: &std::path::Path,
        (placement, identity): (&str, &crate::model::Identity),
    ) -> Result<Self, https::Error> {
        if model.trim() != model
            || model.is_empty()
            || model.len() > 256
            || model.chars().any(char::is_control)
        {
            return Err("invalid local generate engine configuration".into());
        }
        // HTTP over AF_UNIX never negotiates TLS or uses listener credentials.
        let client = reqwest::Client::builder()
            .unix_socket(path)
            .no_proxy()
            .http1_only()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(std::time::Duration::from_secs(3))
            .timeout(RUN_LIMIT)
            .build()?;
        Ok(Self {
            client,
            model,
            execution: (placement.to_owned(), identity.clone()),
            leases: Arc::default(),
        })
    }
}

#[derive(Clone)]
pub struct Serving {
    pub published: watch::Receiver<(State, Option<Arc<Endpoint>>)>,
}

impl Serving {
    // Take the lease while still holding the watch borrow. Publishing Draining
    // excludes new tasks before the manager waits for existing bodies to drop.
    /// # Errors
    /// Reject a missing or superseded execution, mismatched SKU or closed admission.
    pub fn acquire(
        &self,
        name: &str,
        placement: &str,
    ) -> Result<(Arc<Endpoint>, OwnedRwLockReadGuard<()>), hyper::StatusCode> {
        let current = self.published.borrow();
        let endpoint = current
            .1
            .as_ref()
            .ok_or(hyper::StatusCode::SERVICE_UNAVAILABLE)?;
        if endpoint.execution.0 != placement {
            return Err(hyper::StatusCode::SERVICE_UNAVAILABLE);
        }
        if endpoint.model != name {
            return Err(hyper::StatusCode::NOT_FOUND);
        }
        let lease = Arc::clone(&endpoint.leases)
            .try_read_owned()
            .map_err(|_| hyper::StatusCode::SERVICE_UNAVAILABLE)?;
        Ok((Arc::clone(endpoint), lease))
    }

    #[cfg(all(test, unix))]
    pub(crate) fn fixture(endpoint: Endpoint) -> Self {
        Self {
            published: watch::channel((State::Ready, Some(Arc::new(endpoint)))).1,
        }
    }
}
