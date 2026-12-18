// SPDX-License-Identifier: Apache-2.0
//! DOK-011 / RT-013: measured container-level cold starts through the real proxy.
//!
//! Each sample is a request to a sleeping service: connect, buffered wake (start container,
//! wait healthy), first byte, full response. `SCALE0_WAKES` overrides the count (default 30);
//! `SCALE0_WAKE_REPORT` writes the numbers as JSON.
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use std::time::Instant;

fn percentile(sorted: &[f64], p: f64) -> f64 {
    let rank = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[rank.min(sorted.len() - 1)]
}

#[test]
fn measure_cold_starts() {
    assert!(docker_available(), "no Docker engine is reachable");
    let wakes: usize = std::env::var("SCALE0_WAKES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(30);
    let (_t, dir) = temp_project();
    web_project(&dir, "1s", "");
    let _c = Cleanup(dir.clone());
    assert_eq!(scale0(&dir, &["up", "--quiet"]).code, 0);
    let addr = proxy_addr(&dir);
    let mut samples = Vec::new();
    for i in 0..wakes {
        assert!(
            wait_until(30, || {
                let r = scale0(&dir, &["ps", "--json"]);
                r.json()["data"]["services"][0]["state"] == "sleeping"
            }),
            "sample {i}: service never slept"
        );
        let t = Instant::now();
        let (status, body) = http_get(&addr, "web.localhost");
        let ms = t.elapsed().as_secs_f64() * 1000.0;
        assert_eq!((status, body.trim()), (200, "hello"), "sample {i}");
        samples.push(ms);
    }
    let mut sorted = samples.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let report = serde_json::json!({
        "samples": samples.len(),
        "p50_ms": percentile(&sorted, 0.50),
        "p95_ms": percentile(&sorted, 0.95),
        "min_ms": sorted[0],
        "max_ms": sorted[sorted.len() - 1],
        "all_ms": samples,
    });
    println!("WAKE_REPORT {report}");
    if let Ok(path) = std::env::var("SCALE0_WAKE_REPORT") {
        std::fs::write(path, serde_json::to_string_pretty(&report).unwrap()).unwrap();
    }
    assert!(samples.len() >= 30 || std::env::var("SCALE0_WAKES").is_ok());
}
