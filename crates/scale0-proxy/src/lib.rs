// SPDX-License-Identifier: BUSL-1.1
//! `scale0-proxy`: sleep/wake reverse proxy (ENG-04).

pub mod admin;
pub mod auto;
pub mod body;
pub mod proto;
pub mod routes;
pub mod server;
pub mod service;
pub mod tls;
pub mod waker;

pub use routes::{Route, RouteSet, Routes, ServiceDef, StaleGeneration};
pub use server::{Proxy, ProxyConfig, ProxyService, ServiceStatus};
pub use service::{Service, ServiceState};
pub use waker::{WakeError, Waker};
