// SPDX-License-Identifier: BUSL-1.1
//! Routing table with atomic swap (RT-002).

use crate::service::Service;
use crate::waker::Waker;
use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// One public host name routed to a service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Route {
    pub host: String,
    pub service: String,
}

/// Sleep behaviour of a service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceDef {
    pub name: String,
    #[serde(default)]
    pub idle_timeout_secs: Option<u64>,
    #[serde(default)]
    pub min_replicas: u32,
    /// Set when the service is already running (for example after an agent restart).
    #[serde(default)]
    pub running_at: Option<SocketAddr>,
    /// Addresses of further copies of the service; requests take turns over all copies (FLT-020).
    #[serde(default)]
    pub also_at: Vec<SocketAddr>,
}

/// A complete table. Newer generations replace older ones as a whole.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RouteSet {
    pub generation: u64,
    #[serde(default)]
    pub routes: Vec<Route>,
    #[serde(default)]
    pub services: Vec<ServiceDef>,
}

/// The pushed table is older than the live one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("stale route table: generation {offered} is older than the live generation {live}")]
pub struct StaleGeneration {
    pub offered: u64,
    pub live: u64,
}

/// An immutable snapshot readers use without locking.
pub struct Table {
    pub generation: u64,
    hosts: HashMap<String, Arc<Service>>,
    services: BTreeMap<String, Arc<Service>>,
}

impl Table {
    /// The service behind `host` (lower-case, without port).
    #[must_use]
    pub fn lookup(&self, host: &str) -> Option<&Arc<Service>> {
        self.hosts.get(host)
    }

    /// The one service that has a route, when exactly one has.
    #[must_use]
    pub fn sole_routed(&self) -> Option<&Arc<Service>> {
        let mut routed = self.hosts.values();
        let first = routed.next()?;
        routed.all(|s| Arc::ptr_eq(s, first)).then_some(first)
    }

    /// Every service, by name.
    pub fn host_names(&self) -> impl Iterator<Item = &str> {
        self.hosts.keys().map(String::as_str)
    }

    pub fn services(&self) -> impl Iterator<Item = &Arc<Service>> {
        self.services.values()
    }
}

/// The live table.
pub struct Routes {
    current: ArcSwap<Table>,
    waker: Arc<dyn Waker>,
}

impl Routes {
    #[must_use]
    pub fn new(waker: Arc<dyn Waker>) -> Self {
        Self {
            current: ArcSwap::from_pointee(Table {
                generation: 0,
                hosts: HashMap::new(),
                services: BTreeMap::new(),
            }),
            waker,
        }
    }

    /// A consistent view of one generation.
    #[must_use]
    pub fn load(&self) -> arc_swap::Guard<Arc<Table>> {
        self.current.load()
    }

    /// Replace the whole table. Services that stay keep their state (a swap never puts an awake
    /// service to sleep); removed ones are dropped.
    ///
    /// # Errors
    /// [`StaleGeneration`] when `set` is older than the live table.
    pub fn swap(&self, set: &RouteSet) -> Result<(), StaleGeneration> {
        loop {
            let live = self.current.load_full();
            if set.generation < live.generation {
                return Err(StaleGeneration {
                    offered: set.generation,
                    live: live.generation,
                });
            }
            let mut services: BTreeMap<String, Arc<Service>> = BTreeMap::new();
            for def in &set.services {
                let idle = def.idle_timeout_secs.map(Duration::from_secs);
                let svc = match live.services.get(&def.name) {
                    Some(existing) => {
                        existing.configure(idle, def.min_replicas);
                        Arc::clone(existing)
                    }
                    None => Service::new(
                        def.name.clone(),
                        Arc::clone(&self.waker),
                        idle,
                        def.min_replicas,
                    ),
                };
                if let Some(addr) = def.running_at {
                    svc.adopt_running(addr);
                }
                svc.set_replicas(def.also_at.clone());
                services.insert(def.name.clone(), svc);
            }
            let mut hosts = HashMap::new();
            for r in &set.routes {
                if let Some(svc) = services.get(&r.service) {
                    hosts.insert(r.host.to_ascii_lowercase(), Arc::clone(svc));
                }
            }
            let next = Arc::new(Table {
                generation: set.generation,
                hosts,
                services,
            });
            let prev = self.current.compare_and_swap(&live, next);
            if Arc::ptr_eq(&prev, &live) {
                return Ok(());
            }
        }
    }
}
