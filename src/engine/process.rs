use super::{
    Endpoint, Model, SOCKET, Serving, State,
    backend::{Backend, Vllm},
};
use crate::https::Error;
use rustix::process::{self, Pid, PidfdFlags, WaitOptions};
use std::{
    fs, io,
    os::unix::{fs::FileTypeExt, process::CommandExt},
    process::{Child, Command},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::unix::AsyncFd,
    sync::watch,
    time::{Instant, sleep, timeout},
};

const LOAD_LIMIT: Duration = Duration::from_mins(15);
const STABLE: Duration = Duration::from_secs(60);
const MAX_FAILURES: u32 = 6;

type Published = (State, Option<Arc<Endpoint>>);

/// In-process control handle. Commands express desired state; `state` reports
/// progress. Only the Node's trusted owner may supply prepared model mounts.
#[derive(Clone)]
pub struct Engine {
    desired: watch::Sender<Option<Model>>,
    published: watch::Sender<Published>,
}

impl Engine {
    /// Create an idle engine. The Node runtime drives it once attached.
    #[must_use]
    pub fn new() -> Self {
        Self {
            desired: watch::channel(None).0,
            published: watch::channel((State::Idle, None)).0,
        }
    }

    // Linearize withdrawal with the desired-state update. A caller returning
    // from switch/stop must not leave an admission window on the old pool.
    fn change(&self, update: impl FnOnce(&mut Option<Model>) -> bool) -> bool {
        self.desired.send_if_modified(|slot| {
            if !update(slot) {
                return false;
            }
            self.published.send_if_modified(|(state, endpoint)| {
                if endpoint.take().is_some() {
                    *state = State::Draining;
                } else if slot.is_none() && *state != State::Failed {
                    // Even a start immediately followed by stop must wait for
                    // the driver to acknowledge the latest empty assignment.
                    *state = State::Stopping;
                } else if *state == State::Idle && slot.is_some() {
                    // A subsequent stop must await the driver's Idle ACK.
                    *state = State::Loading;
                } else {
                    return false;
                }
                true
            });
            true
        })
    }

    /// Request a start only when there is no current assignment.
    #[must_use]
    pub fn start(&self, model: Model) -> bool {
        self.change(|slot| {
            if slot.is_some() {
                return false;
            }
            *slot = Some(model);
            true
        })
    }

    /// Close admission now, then hold the generation after backend quiescence.
    /// Only an explicit stop or replacement may release the held workload.
    #[must_use]
    pub fn drain(&self) -> bool {
        self.change(|slot| {
            let Some(model) = slot else {
                return false;
            };
            if model.draining {
                return false;
            }
            model.draining = true;
            true
        })
    }

    /// Drain and release the current assignment. A stop is not a crash.
    pub fn stop(&self) {
        self.change(|slot| slot.take().is_some());
    }

    /// Reuse the exact pinned mount. Explicit restart also resets failure backoff.
    #[must_use]
    pub fn restart(&self) -> bool {
        self.change(|slot| slot.as_ref().is_some_and(|model| !model.draining))
    }

    /// Replace a local assignment, coalescing repeats of the same prepared model.
    pub fn switch(&self, model: Model) {
        self.change(|slot| {
            if slot.as_ref().is_some_and(|old| old.same(&model)) {
                return false;
            }
            *slot = Some(model);
            true
        });
    }

    #[must_use]
    pub fn state(&self) -> State {
        self.published.borrow().0
    }

    pub(crate) fn attach(
        &self,
    ) -> Result<(Serving, impl Future<Output = ()> + Send + 'static + use<>), Error> {
        // Only the process that successfully binds the Node listener starts
        // this driver. Orphans must not trip guest PID 1's fail-stop trap.
        process::set_child_subreaper(Some(process::getpid()))?;
        let serving = Serving {
            published: self.published.subscribe(),
        };
        let mut driver = Driver {
            backend: Vllm,
            desired: self.desired.subscribe(),
            published: self.published.clone(),
        };
        Ok((serving, async move {
            if let Err(error) = driver.run().await {
                driver.publish(State::Failed);
                eprintln!("nodekit: engine management stopped: {error}");
            }
        }))
    }
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}

struct Driver<B> {
    backend: B,
    desired: watch::Receiver<Option<Model>>,
    published: watch::Sender<Published>,
}

impl<B: Backend> Driver<B> {
    fn publish(&self, state: State) {
        self.published.send_replace((state, None));
    }

    async fn run(&mut self) -> Result<(), Error> {
        let mut failures = 0;
        let mut cached: Option<Model> = None;
        loop {
            let model = self.desired.borrow_and_update().clone();
            let Some(model) = model else {
                cached = None;
                self.publish(State::Idle);
                if self.desired.changed().await.is_err() {
                    return Ok(());
                }
                continue;
            };
            if model.draining {
                // A generation that died or never loaded cannot acknowledge a
                // held idle engine. Do not create a new process to drain it.
                self.publish(State::Failed);
                if self.desired.changed().await.is_err() {
                    return Ok(());
                }
                continue;
            }
            self.publish(State::Loading);
            let endpoint = Arc::new(Endpoint::for_execution(
                model.name.clone(),
                SOCKET.as_ref(),
                model.execution(),
            )?);
            let reuse = cached.as_ref().is_some_and(|old| old.same(&model));
            let mut child = Generation::launch(self.backend.command(&model), &model, reuse)?;
            let started = self.serve(&child, &endpoint).await;
            let stable = started
                .as_ref()
                .is_ok_and(|time| time.is_some_and(|at| at.elapsed() >= STABLE));
            self.publish(State::Draining);
            // The last stream body holds a lease even after the handler returns.
            // Never reuse the socket while an old request could still connect.
            let drained = timeout(crate::endpoint::RUN_LIMIT, endpoint.leases.write())
                .await
                .is_ok();
            if drained && matches!(started, Ok(Some(_))) {
                self.hold_if_requested(&model, &child, &endpoint).await;
            }
            drop(endpoint);
            self.publish(State::Stopping);
            child.stop().await?;
            if !drained {
                return Err("engine requests did not drain".into());
            }
            let started = started?;
            cached = started.map(|_| model);
            match self.desired.has_changed() {
                Err(_) => return Ok(()),
                Ok(true) => {
                    failures = 0;
                    continue;
                }
                Ok(false) => (),
            }
            if stable {
                failures = 0;
            }
            self.publish(State::Failed);
            failures += 1;
            if failures > MAX_FAILURES {
                if self.desired.changed().await.is_err() {
                    return Ok(());
                }
                failures = 0;
                continue;
            }
            tokio::select! {
                () = sleep(Duration::from_secs(1 << (failures - 1))) => (),
                changed = self.desired.changed() => {
                    if changed.is_err() { return Ok(()); }
                    failures = 0;
                }
            }
        }
    }

    async fn hold_if_requested(&self, model: &Model, child: &Generation, endpoint: &Endpoint) {
        let mut pending = self.desired.clone();
        if !pending
            .borrow_and_update()
            .as_ref()
            .is_some_and(|next| next.draining && next.same(model))
        {
            return;
        }
        let paused = tokio::select! {
            biased;
            _ = pending.changed() => return,
            _ = child.exit.readable() => return,
            result = timeout(crate::endpoint::RUN_LIMIT, self.backend.drain(endpoint)) => matches!(result,Ok(true)),
        };
        {
            let intent = pending.borrow();
            if intent.has_changed() {
                return;
            }
            self.publish(if paused {
                State::Drained
            } else {
                State::Failed
            });
        }
        tokio::select! {
            _ = pending.changed() => (),
            _ = child.exit.readable() => (),
        }
    }

    fn publish_ready(&self, endpoint: &Arc<Endpoint>) -> bool {
        // Hold the assignment read lock through publication. A newer change
        // either wins here or synchronously revokes this endpoint in change().
        let desired = self.desired.borrow();
        if desired.has_changed() || desired.as_ref().is_none_or(|model| model.draining) {
            return false;
        }
        self.published
            .send_replace((State::Ready, Some(Arc::clone(endpoint))));
        true
    }

    async fn serve(
        &self,
        child: &Generation,
        endpoint: &Arc<Endpoint>,
    ) -> Result<Option<Instant>, Error> {
        // Watch on a clone so run() can still distinguish a requested change
        // from an unexpected exit after draining and reaping this generation.
        let mut pending = self.desired.clone();
        let load = async {
            loop {
                if matches!(
                    timeout(Duration::from_secs(2), self.backend.ready(endpoint)).await,
                    Ok(true)
                ) {
                    break;
                }
                sleep(Duration::from_millis(250)).await;
            }
        };
        tokio::select! {
            biased;
            _ = pending.changed() => return Ok(None),
            exit = child.exit.readable() => { exit?.retain_ready(); return Ok(None); },
            loaded = timeout(LOAD_LIMIT, load) => if loaded.is_err() { return Ok(None); },
        }
        if !self.publish_ready(endpoint) {
            return Ok(None);
        }
        let started = Instant::now();
        tokio::select! {
            exit = child.exit.readable() => exit?.retain_ready(),
            _ = pending.changed() => (),
        }
        Ok(Some(started))
    }
}

/// One-shot measured namespace setup. No shell command text, host paths,
/// inherited service environment, or management listener enter the workload.
pub(super) fn isolated_command() -> Command {
    let mut cmd = Command::new("/bin/busybox-init");
    cmd.args(["sh", "/init", "--engine-launch", "engine"]);
    cmd
}

fn empty() -> io::Result<bool> {
    Ok(fs::read_to_string("/run/engine-cgroup/cgroup.events")?
        .lines()
        .any(|line| line == "populated 0"))
}

fn clear_socket() -> io::Result<()> {
    match fs::symlink_metadata(SOCKET) {
        Ok(meta) if meta.file_type().is_socket() => fs::remove_file(SOCKET),
        Ok(_) => Err(io::Error::other("unexpected engine socket inode")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

struct Generation {
    child: Child,
    group: Pid,
    exit: AsyncFd<std::os::fd::OwnedFd>,
    stopped: bool,
}

impl Generation {
    fn launch(mut command: Command, model: &Model, reuse: bool) -> Result<Self, Error> {
        if !empty()? {
            return Err("previous engine generation still active".into());
        }
        clear_socket()?;
        let (mut reader, writer) = io::pipe()?;
        std::thread::Builder::new()
            .name("engine-output".into())
            .spawn(move || {
                // Never parse, persist, forward or accumulate raw workload output.
                let _ = io::copy(&mut reader, &mut io::sink());
            })?;
        // FD 0 is the pinned model directory only for setup. The isolated
        // workload receives /dev/null instead. FD 3 is closed by the launcher.
        let mut child = command
            .arg(if reuse { "reuse" } else { "fresh" })
            .env_clear()
            .current_dir("/")
            .process_group(0)
            .stdin(model.root.try_clone()?)
            .stdout(writer.try_clone()?)
            .stderr(writer)
            .spawn()?;
        let exit = (|| -> Result<_, Error> {
            let pid = Pid::from_raw(i32::try_from(child.id())?).ok_or("invalid engine PID")?;
            Ok((
                pid,
                AsyncFd::new(process::pidfd_open(pid, PidfdFlags::NONBLOCK)?)?,
            ))
        })();
        match exit {
            Ok((group, exit)) => Ok(Self {
                child,
                group,
                exit,
                stopped: false,
            }),
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = kill_group();
                Err(error)
            }
        }
    }

    async fn stop(&mut self) -> Result<(), Error> {
        // Kill the same-UID setup waiter first: it might not have entered the
        // generation cgroup yet. Then fence all workers, including setsid().
        let _ = self.child.kill();
        timeout(Duration::from_secs(5), self.exit.readable())
            .await??
            .retain_ready();
        self.child.wait()?;
        kill_group()?;
        timeout(Duration::from_secs(5), async {
            loop {
                if empty()? {
                    match process::waitpgid(self.group, WaitOptions::NOHANG) {
                        Err(rustix::io::Errno::CHILD) => break Ok::<_, Error>(()),
                        Ok(Some(_)) | Err(rustix::io::Errno::INTR) => continue,
                        Ok(None) => (),
                        Err(e) => return Err(e.into()),
                    }
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await??;
        clear_socket()?;
        self.stopped = true;
        Ok(())
    }
}

fn kill_group() -> io::Result<()> {
    fs::write("/run/engine-cgroup/cgroup.kill", b"1\n")
}

impl Drop for Generation {
    fn drop(&mut self) {
        if !self.stopped {
            let _ = self.child.kill();
            let _ = kill_group();
        }
    }
}

#[cfg(test)]
#[path = "../../tests/support/engine.rs"]
mod tests;
