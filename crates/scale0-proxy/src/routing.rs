use arc_swap::ArcSwap;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteState {
    Active { upstream: SocketAddr },
    Sleeping,
}

#[derive(Debug, Clone)]
pub struct ServiceRoute {
    pub service_key: String,
    pub container_id: String,
    pub container_port: u32,
    pub health_path: String,
    pub default_host: String,
    pub disable_default_domain: bool,
    pub custom_domains: Vec<String>,
    pub state: RouteState,
    pub idle_timeout: Duration,
    pub wake_timeout: Duration,
    pub grace_period_secs: u32,
}

#[derive(Debug, Clone, Default)]
pub struct RoutingTable {
    routes: HashMap<String, ServiceRoute>,
}

impl RoutingTable {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn upsert(&mut self, route: ServiceRoute) {
        self.routes.insert(route.service_key.clone(), route);
    }

    pub fn remove(&mut self, service_key: &str) -> Option<ServiceRoute> {
        self.routes.remove(service_key)
    }

    #[must_use]
    pub fn get(&self, service_key: &str) -> Option<&ServiceRoute> {
        self.routes.get(service_key)
    }

    #[must_use]
    pub fn routes(&self) -> &HashMap<String, ServiceRoute> {
        &self.routes
    }

    #[must_use]
    pub fn match_host(&self, host_header: &str) -> Option<&ServiceRoute> {
        let host = normalize_host(host_header);
        if host.is_empty() {
            return None;
        }
        // Check custom domains (exact + wildcard) first.
        for route in self.routes.values() {
            for pattern in &route.custom_domains {
                if domain_matches(pattern, host) {
                    return Some(route);
                }
            }
        }
        // Then check default *.scale0.app host unless disabled.
        self.routes.values().find(|route| {
            !route.disable_default_domain && route.default_host.eq_ignore_ascii_case(host)
        })
    }
}

#[must_use]
pub fn normalize_host(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some((host, _port)) = trimmed.rsplit_once(':')
        && !host.contains(']')
        && trimmed.matches(':').count() == 1
    {
        return host;
    }
    trimmed
}

#[must_use]
pub fn domain_matches(pattern: &str, host: &str) -> bool {
    let pat = pattern.trim().to_ascii_lowercase();
    let h = host.trim().to_ascii_lowercase();
    if let Some(suffix) = pat.strip_prefix("*.") {
        // Requires at least one non-empty subdomain label before `.suffix`.
        if let Some(prefix) = h.strip_suffix(suffix) {
            return prefix.ends_with('.') && prefix.len() > 1;
        }
        false
    } else {
        pat == h
    }
}

/// Lock-free `ArcSwap`-backed routing table supporting zero-downtime blue/green swaps.
#[derive(Clone, Default)]
pub struct RouterState {
    inner: Arc<ArcSwap<RoutingTable>>,
    last_swapped: Arc<RwLock<HashMap<String, Instant>>>,
}

impl RouterState {
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(ArcSwap::from_pointee(RoutingTable::new())),
            last_swapped: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    fn record_swap(&self, service_key: &str) {
        if let Ok(mut guard) = self.last_swapped.write() {
            guard.insert(service_key.to_string(), Instant::now());
        }
    }

    #[must_use]
    pub fn swapped_elapsed(&self, service_key: &str) -> Option<Duration> {
        self.last_swapped
            .read()
            .ok()
            .and_then(|guard| guard.get(service_key).map(Instant::elapsed))
    }

    #[must_use]
    pub fn load(&self) -> arc_swap::Guard<Arc<RoutingTable>> {
        self.inner.load()
    }

    pub fn upsert_route(&self, route: ServiceRoute) {
        let key = route.service_key.clone();
        self.inner.rcu(|current| {
            let mut next = (**current).clone();
            next.upsert(route.clone());
            next
        });
        self.record_swap(&key);
    }

    pub fn remove_route(&self, service_key: &str) {
        self.inner.rcu(|current| {
            let mut next = (**current).clone();
            next.remove(service_key);
            next
        });
        if let Ok(mut guard) = self.last_swapped.write() {
            guard.remove(service_key);
        }
    }

    /// Atomically swaps a route's upstream address (blue -> green) without dropping live connections.
    pub fn swap_upstream(
        &self,
        service_key: &str,
        new_upstream: SocketAddr,
        new_container_id: Option<String>,
    ) -> bool {
        let mut found = false;
        self.inner.rcu(|current| {
            let mut next = (**current).clone();
            if let Some(route) = next.routes.get_mut(service_key) {
                found = true;
                route.state = RouteState::Active {
                    upstream: new_upstream,
                };
                if let Some(cid) = &new_container_id {
                    route.container_id = cid.clone();
                }
            }
            next
        });
        if found {
            self.record_swap(service_key);
        }
        found
    }

    pub fn mark_sleeping(&self, service_key: &str) -> bool {
        let mut found = false;
        self.inner.rcu(|current| {
            let mut next = (**current).clone();
            if let Some(route) = next.routes.get_mut(service_key) {
                found = true;
                route.state = RouteState::Sleeping;
            }
            next
        });
        found
    }

    pub fn mark_sleeping_if_container(
        &self,
        service_key: &str,
        expected_container_id: &str,
    ) -> bool {
        let mut found = false;
        self.inner.rcu(|current| {
            let mut next = (**current).clone();
            if let Some(route) = next.routes.get_mut(service_key)
                && route.container_id == expected_container_id
            {
                found = true;
                route.state = RouteState::Sleeping;
            }
            next
        });
        found
    }
}
