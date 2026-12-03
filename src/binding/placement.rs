//! Connection-scoped bind acknowledgements. No sockets, drivers or identity lookup owned here.
use super::{Lease, now};
use crate::{
    certificate::{self, Certificate},
    https::Connection,
};
use hyper::StatusCode;
use std::{collections::BTreeMap, sync::Mutex, time::Duration};
use tokio::{
    sync::{mpsc, oneshot},
    time::{Instant, timeout, timeout_at},
};

type Deadline = (i64, Instant);
struct BindJob {
    lease: Lease,
    done: oneshot::Sender<Deadline>,
}

#[derive(Default)]
pub struct Placement(Mutex<Option<mpsc::Sender<BindJob>>>);

impl Placement {
    fn channel(&self) -> Result<mpsc::Sender<BindJob>, StatusCode> {
        self.0
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
            .clone()
            .filter(|c| !c.is_closed())
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)
    }

    /// # Errors
    /// A missing/replaced/unconfirmed connection, timeout or stale ACK is not usable.
    pub async fn confirm(&self, lease: Lease) -> Result<(), StatusCode> {
        let session_expires = lease.expires;
        let session_deadline = lease.deadline;
        if !lease.live() {
            return Err(StatusCode::UNPROCESSABLE_ENTITY);
        }
        let current = self.channel()?;
        let (done, result) = oneshot::channel();
        current
            .try_send(BindJob { lease, done })
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let reply = timeout(Duration::from_secs(10), result).await;
        // Only CA's own session bounds can turn a late result into a session
        // rejection. A bind deadline or a failed service call alone cannot.
        if now() >= session_expires || Instant::now() >= session_deadline {
            return Err(StatusCode::UNPROCESSABLE_ENTITY);
        }
        let (until, deadline) = reply
            .ok()
            .and_then(Result::ok)
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if !current.same_channel(&self.channel()?) || until <= now() || deadline <= Instant::now() {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        Ok(())
    }

    /// Called by the assignment worker only on an exact, confirmed issued connection.
    /// A fresh queue/cache per connection fences old ACKs on replacement or loss.
    pub async fn serve(
        &self,
        connection: &mut Connection,
        leaf: &Certificate,
        renewal: Instant,
    ) -> bool {
        if connection.peer_certificate() != leaf.der()
            || leaf.is_ca()
            || leaf.name() == certificate::BOOTSTRAP_NAME
        {
            return false;
        }
        let (sender, mut jobs) = mpsc::channel::<BindJob>(16);
        if let Ok(mut slot) = self.0.lock() {
            *slot = Some(sender);
        } else {
            return false;
        }
        let mut known = BTreeMap::<[u8; 32], Deadline>::new();
        loop {
            if Instant::now() >= renewal {
                return true;
            }
            let Ok(event) = connection
                .while_open(timeout_at(renewal, jobs.recv()))
                .await
            else {
                return false;
            };
            let job = match event {
                Ok(Some(job)) => job,
                Ok(None) => return false,
                Err(_) => return true,
            };
            if job.done.is_closed() || !job.lease.live() {
                continue;
            }
            let wall = now();
            known.retain(|_, (until, deadline)| *until > wall && *deadline > Instant::now());
            let id = job.lease.id;
            let bound = if let Some(bound) = known.get(&id) {
                *bound
            } else {
                let cert_until = leaf.not_after() - certificate::RENEW_SECONDS;
                let Ok(Ok(bound)) =
                    timeout_at(renewal, job.lease.send(connection, leaf.name(), cert_until)).await
                else {
                    return false;
                };
                known.insert(id, bound);
                bound
            };
            let _ = job.done.send(bound);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn session_expiry_during_bind_is_not_a_placement_outage() {
        for (lifetime, expected) in [
            (1, StatusCode::UNPROCESSABLE_ENTITY),
            (30, StatusCode::SERVICE_UNAVAILABLE),
        ] {
            let (sender, mut jobs) = mpsc::channel(1);
            let placement = Placement(Mutex::new(Some(sender)));
            let lease = Lease::new(
                [1; 32],
                zeroize::Zeroizing::new([2; 32]),
                now() + 30,
                Instant::now() + Duration::from_secs(lifetime),
            );
            let worker = async {
                let job = jobs.recv().await.unwrap();
                tokio::time::advance(Duration::from_secs(2)).await;
                drop(job);
            };
            let (result, ()) = tokio::join!(placement.confirm(lease), worker);
            assert_eq!(result, Err(expected));
        }
    }
}
