use crate::proxy::WakeSleepBackend;
use crate::routing::{RouteState, RouterState};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone)]
pub struct ServiceActivity {
    pub active_streams: usize,
    pub last_activity: Instant,
    pub in_flight_wake: bool,
}

impl Default for ServiceActivity {
    fn default() -> Self {
        Self {
            active_streams: 0,
            last_activity: Instant::now(),
            in_flight_wake: false,
        }
    }
}

/// Tracks open HTTP/SSE/WebSocket stream counts and last-activity timestamps per service.
#[derive(Clone, Default)]
pub struct ActivityTracker {
    inner: Arc<RwLock<HashMap<String, ServiceActivity>>>,
    global_active_streams: Arc<AtomicUsize>,
}

impl ActivityTracker {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn touch(&self, service_key: &str) {
        if let Ok(mut map) = self.inner.write() {
            let entry = map.entry(service_key.to_string()).or_default();
            entry.last_activity = Instant::now();
        }
    }

    pub fn set_in_flight_wake(&self, service_key: &str, in_flight: bool) {
        if let Ok(mut map) = self.inner.write() {
            let entry = map.entry(service_key.to_string()).or_default();
            entry.in_flight_wake = in_flight;
            entry.last_activity = Instant::now();
        }
    }

    #[must_use]
    pub fn acquire_stream(self: &Arc<Self>, service_key: &str) -> ActiveStreamGuard {
        self.global_active_streams.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut map) = self.inner.write() {
            let entry = map.entry(service_key.to_string()).or_default();
            entry.active_streams += 1;
            entry.last_activity = Instant::now();
        }
        ActiveStreamGuard {
            tracker: Arc::clone(self),
            service_key: service_key.to_string(),
        }
    }

    #[must_use]
    pub fn active_streams_for(&self, service_key: &str) -> usize {
        self.inner
            .read()
            .ok()
            .and_then(|map| map.get(service_key).map(|a| a.active_streams))
            .unwrap_or(0)
    }

    #[must_use]
    pub fn global_active_streams(&self) -> usize {
        self.global_active_streams.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn is_idle(&self, service_key: &str, idle_timeout: Duration) -> bool {
        if let Ok(map) = self.inner.read()
            && let Some(entry) = map.get(service_key)
        {
            return entry.active_streams == 0
                && !entry.in_flight_wake
                && entry.last_activity.elapsed() >= idle_timeout;
        }
        false
    }
}

/// RAII guard keeping a service marked active while an HTTP/SSE/WebSocket stream is open.
pub struct ActiveStreamGuard {
    tracker: Arc<ActivityTracker>,
    service_key: String,
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        self.tracker
            .global_active_streams
            .fetch_sub(1, Ordering::Relaxed);
        if let Ok(mut map) = self.tracker.inner.write()
            && let Some(entry) = map.get_mut(&self.service_key)
        {
            entry.active_streams = entry.active_streams.saturating_sub(1);
            entry.last_activity = Instant::now();
        }
    }
}

/// Spawns a stream-aware idle reaper that sleeps inactive services without interrupting open streams.
pub fn spawn_idle_reaper(
    router: RouterState,
    tracker: Arc<ActivityTracker>,
    backend: Arc<dyn WakeSleepBackend>,
    tick_interval: Duration,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(tick_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                () = cancel.cancelled() => break,
                _ = ticker.tick() => {
                    let candidates: Vec<(String, String, u32)> = {
                        let table = router.load();
                        table
                            .routes()
                            .values()
                            .filter_map(|r| {
                                if matches!(r.state, RouteState::Active { .. })
                                    && !r.idle_timeout.is_zero()
                                    && tracker.is_idle(&r.service_key, r.idle_timeout)
                                    && router
                                        .swapped_elapsed(&r.service_key)
                                        .is_none_or(|d| d >= r.idle_timeout)
                                {
                                    Some((
                                        r.service_key.clone(),
                                        r.container_id.clone(),
                                        r.grace_period_secs,
                                    ))
                                } else {
                                    None
                                }
                            })
                            .collect()
                    };

                    for (key, container_id, grace) in candidates {
                        // Re-check right before sleeping in case a stream started or container swapped.
                        if tracker.active_streams_for(&key) > 0 {
                            continue;
                        }
                        let still_same = router
                            .load()
                            .get(&key)
                            .is_some_and(|r| r.container_id == container_id);
                        if !still_same {
                            continue;
                        }
                        if let Err(err) = backend.sleep(&key, &container_id, grace).await {
                            tracing::warn!(service = %key, error = %err, "idle reaper sleep RPC failed");
                        } else {
                            router.mark_sleeping_if_container(&key, &container_id);
                        }
                    }
                }
            }
        }
    })
}
