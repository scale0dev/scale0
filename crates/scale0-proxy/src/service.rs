// SPDX-License-Identifier: BUSL-1.1
//! Per-service sleep/wake state machine, wake de-duplication and the idle reaper (RT-004/006).

use crate::waker::{WakeError, Waker};
use futures_util::FutureExt;
use futures_util::future::{BoxFuture, Shared};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::time::Instant;

type WakeFut = Shared<BoxFuture<'static, Result<SocketAddr, WakeError>>>;
type SleepFut = Shared<BoxFuture<'static, Result<(), WakeError>>>;

enum State {
    Sleeping,
    Waking(WakeFut),
    Awake(SocketAddr),
    Draining(SleepFut),
}

/// Externally visible state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceState {
    Sleeping,
    Waking,
    Awake,
    Draining,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One routable service.
pub struct Service {
    name: String,
    state: Mutex<State>,
    last_activity: Mutex<Instant>,
    streams: AtomicUsize,
    /// Streams opened since the proxy started.
    requests: AtomicU64,
    idle_timeout_secs: AtomicU64,
    min_replicas: AtomicU32,
    /// Further copies of the service that take their share of requests while it is awake. The
    /// address the state holds is the first copy (FLT-020).
    replicas: Mutex<Vec<SocketAddr>>,
    /// Which copy answers next.
    turn: AtomicUsize,
    waker: Arc<dyn Waker>,
}

impl Service {
    pub(crate) fn new(
        name: String,
        waker: Arc<dyn Waker>,
        idle_timeout: Option<Duration>,
        min_replicas: u32,
    ) -> Arc<Self> {
        let s = Arc::new(Self {
            name,
            state: Mutex::new(State::Sleeping),
            last_activity: Mutex::new(Instant::now()),
            streams: AtomicUsize::new(0),
            requests: AtomicU64::new(0),
            idle_timeout_secs: AtomicU64::new(0),
            min_replicas: AtomicU32::new(0),
            replicas: Mutex::new(Vec::new()),
            turn: AtomicUsize::new(0),
            waker,
        });
        s.configure(idle_timeout, min_replicas);
        s
    }

    pub(crate) fn configure(&self, idle_timeout: Option<Duration>, min_replicas: u32) {
        self.idle_timeout_secs.store(
            idle_timeout.map_or(0, |d| d.as_secs().max(1)),
            Ordering::Relaxed,
        );
        self.min_replicas.store(min_replicas, Ordering::Relaxed);
    }

    /// Service name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Current state.
    #[must_use]
    pub fn state(&self) -> ServiceState {
        match &*lock(&self.state) {
            State::Sleeping => ServiceState::Sleeping,
            State::Waking(_) => ServiceState::Waking,
            State::Awake(_) => ServiceState::Awake,
            State::Draining(_) => ServiceState::Draining,
        }
    }

    /// Open streams / in-flight requests.
    #[must_use]
    pub fn active_streams(&self) -> usize {
        self.streams.load(Ordering::Relaxed)
    }

    /// Requests (streams) the service has received since the proxy started.
    #[must_use]
    pub fn requests(&self) -> u64 {
        self.requests.load(Ordering::Relaxed)
    }

    /// The upstream when awake: the copies take turns.
    #[must_use]
    pub fn awake_upstream(&self) -> Option<SocketAddr> {
        match &*lock(&self.state) {
            State::Awake(a) => Some(self.pick(*a)),
            _ => None,
        }
    }

    /// The next copy in turn among the first one and the others.
    fn pick(&self, first: SocketAddr) -> SocketAddr {
        let others = lock(&self.replicas);
        if others.is_empty() {
            return first;
        }
        let at = self.turn.fetch_add(1, Ordering::Relaxed) % (others.len() + 1);
        if at == 0 { first } else { others[at - 1] }
    }

    /// Replace the other copies. Open streams are not touched; new requests spread over the new set.
    pub fn set_replicas(&self, others: Vec<SocketAddr>) {
        *lock(&self.replicas) = others;
    }

    /// The other copies now.
    #[must_use]
    pub fn replicas(&self) -> Vec<SocketAddr> {
        lock(&self.replicas).clone()
    }

    /// Record activity now.
    pub fn touch(&self) {
        *lock(&self.last_activity) = Instant::now();
    }

    /// Tell the proxy the service is already running at `addr` (agent restart recovery).
    pub fn adopt_running(&self, addr: SocketAddr) {
        let mut st = lock(&self.state);
        if matches!(&*st, State::Sleeping) {
            *st = State::Awake(addr);
            drop(st);
            self.touch();
        }
    }

    /// The upstream failed to accept a connection: forget it so the next request wakes again.
    pub fn mark_unreachable(&self, addr: SocketAddr) {
        {
            // One of the other copies: drop it from the rotation and carry on with the rest.
            let mut others = lock(&self.replicas);
            if let Some(at) = others.iter().position(|a| *a == addr) {
                others.remove(at);
                return;
            }
        }
        let mut st = lock(&self.state);
        if matches!(&*st, State::Awake(a) if *a == addr) {
            *st = State::Sleeping;
        }
    }

    /// Open a stream guard (counts as activity until dropped).
    #[must_use]
    pub fn open_stream(self: &Arc<Self>) -> StreamGuard {
        self.streams.fetch_add(1, Ordering::Relaxed);
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.touch();
        StreamGuard {
            service: Arc::clone(self),
        }
    }

    /// Wait until the service is awake, waking it at most once however many callers wait.
    ///
    /// # Errors
    /// The wake failure.
    pub async fn ensure_awake(self: &Arc<Self>) -> Result<SocketAddr, WakeError> {
        loop {
            enum Next {
                Wake(WakeFut),
                AfterSleep(SleepFut),
            }
            let next = {
                let mut st = lock(&self.state);
                match &*st {
                    State::Awake(a) => return Ok(self.pick(*a)),
                    State::Waking(f) => Next::Wake(f.clone()),
                    State::Draining(f) => Next::AfterSleep(f.clone()),
                    State::Sleeping => {
                        let f = self.start_wake();
                        *st = State::Waking(f.clone());
                        Next::Wake(f)
                    }
                }
            };
            match next {
                Next::Wake(f) => return f.await.map(|a| self.pick(a)),
                Next::AfterSleep(f) => {
                    let _ = f.await;
                }
            }
        }
    }

    fn start_wake(self: &Arc<Self>) -> WakeFut {
        let me = Arc::clone(self);
        // Run the wake as its own task so it completes even if every waiting client goes away.
        let handle = tokio::spawn(async move {
            let started = Instant::now();
            let result = me.waker.wake(&me.name).await;
            let mut st = lock(&me.state);
            *st = match &result {
                Ok(addr) => State::Awake(*addr),
                Err(_) => State::Sleeping,
            };
            drop(st);
            me.touch();
            tracing::info!(
                service = %me.name,
                ok = result.is_ok(),
                elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                "wake finished"
            );
            result
        });
        async move {
            handle
                .await
                .unwrap_or_else(|e| Err(WakeError::Failed(format!("wake task failed: {e}"))))
        }
        .boxed()
        .shared()
    }

    /// Put the service to sleep when it has been idle long enough. Returns whether it slept.
    pub async fn reap_if_idle(self: &Arc<Self>) -> bool {
        let idle_secs = self.idle_timeout_secs.load(Ordering::Relaxed);
        if idle_secs == 0 || self.min_replicas.load(Ordering::Relaxed) > 0 {
            return false;
        }
        let fut = {
            let mut st = lock(&self.state);
            let State::Awake(addr) = &*st else {
                return false;
            };
            let addr = *addr;
            let idle = Instant::now().saturating_duration_since(*lock(&self.last_activity));
            if self.streams.load(Ordering::Relaxed) > 0 || idle < Duration::from_secs(idle_secs) {
                return false;
            }
            let f = self.start_sleep(addr);
            *st = State::Draining(f.clone());
            f
        };
        fut.await.is_ok()
    }

    fn start_sleep(self: &Arc<Self>, addr: SocketAddr) -> SleepFut {
        let me = Arc::clone(self);
        let handle = tokio::spawn(async move {
            let result = me.waker.sleep(&me.name).await;
            let mut st = lock(&me.state);
            *st = match &result {
                Ok(()) => State::Sleeping,
                // The container may still be running: stay awake and try again later.
                Err(_) => State::Awake(addr),
            };
            drop(st);
            if result.is_err() {
                me.touch();
            }
            tracing::info!(service = %me.name, ok = result.is_ok(), "sleep finished");
            result
        });
        async move {
            handle
                .await
                .unwrap_or_else(|e| Err(WakeError::Failed(format!("sleep task failed: {e}"))))
        }
        .boxed()
        .shared()
    }
}

/// Keeps a service "active" while a request/stream is open.
pub struct StreamGuard {
    service: Arc<Service>,
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.service.streams.fetch_sub(1, Ordering::Relaxed);
        self.service.touch();
    }
}
