// SPDX-License-Identifier: BUSL-1.1
//! Outbound control channel to the control plane (ADR-0018, RT-010).
//!
//! The agent only ever dials out: `POST /v1/hosts/register`, a long-lived SSE
//! `GET /v1/hosts/{id}/commands`, and `POST /v1/commands/{id}/result`.

use crate::agent::Agent;
use crate::commands::{Command, CommandResult};
use futures_util::StreamExt;
use scale0_provider_sdk::SecretValue;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// Exponential backoff with jitter, bounded.
#[derive(Debug, Clone, Copy)]
pub struct Backoff {
    pub min: Duration,
    pub max: Duration,
}

impl Backoff {
    /// Delay before retry number `attempt` (0-based). `jitter` in `[0, 1]` scales the random
    /// part: the result is in `[base/2, base]` where `base = min(max, min * 2^attempt)`.
    #[must_use]
    pub fn delay(&self, attempt: u32, jitter: f64) -> Duration {
        let factor = 2u32.saturating_pow(attempt.min(20));
        let base = self.min.saturating_mul(factor).min(self.max);
        let j = jitter.clamp(0.0, 1.0);
        base.mul_f64(0.5 + 0.5 * j)
    }
}

fn random_unit() -> f64 {
    let mut b = [0u8; 4];
    if getrandom::fill(&mut b).is_err() {
        return 0.5;
    }
    f64::from(u32::from_le_bytes(b)) / f64::from(u32::MAX)
}

/// Control channel settings.
#[derive(Clone)]
pub struct ControlConfig {
    pub base_url: String,
    pub host_id: String,
    pub token: SecretValue,
    pub backoff: Backoff,
    /// A session that lasted this long resets the backoff.
    pub healthy_after: Duration,
}

/// Incremental server-sent-events parser.
#[derive(Debug, Default)]
pub struct SseParser {
    buf: String,
}

impl SseParser {
    /// Feed bytes; returns the `data` payload of every completed event.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<String> {
        self.buf
            .push_str(&String::from_utf8_lossy(chunk).replace("\r\n", "\n"));
        let mut out = Vec::new();
        while let Some(end) = self.buf.find("\n\n") {
            let block: String = self.buf.drain(..end + 2).collect();
            let data: Vec<&str> = block
                .lines()
                .filter(|l| !l.starts_with(':'))
                .filter_map(|l| l.strip_prefix("data:"))
                .map(str::trim_start)
                .collect();
            if !data.is_empty() {
                out.push(data.join("\n"));
            }
        }
        out
    }
}

/// Runs the channel for one agent.
pub struct ControlClient {
    cfg: ControlConfig,
    http: reqwest::Client,
}

impl ControlClient {
    #[must_use]
    pub fn new(cfg: ControlConfig) -> Self {
        Self {
            cfg,
            http: reqwest::Client::new(),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.cfg.base_url.trim_end_matches('/'))
    }

    async fn register(&self) -> Result<(), String> {
        let resp = self
            .http
            .post(self.url("/v1/hosts/register"))
            .bearer_auth(self.cfg.token.expose())
            .header("x-scale0-proto", "1.0")
            .json(&serde_json::json!({
                "host_id": self.cfg.host_id,
                "agent_version": env!("CARGO_PKG_VERSION"),
            }))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if resp.status().is_success() {
            Ok(())
        } else {
            Err(format!("registration answered {}", resp.status()))
        }
    }

    async fn post_result(&self, id: &str, result: &CommandResult) -> Result<(), String> {
        self.http
            .post(self.url(&format!("/v1/commands/{id}/result")))
            .bearer_auth(self.cfg.token.expose())
            .header("x-scale0-proto", "1.0")
            .json(result)
            .send()
            .await
            .map_err(|e| e.to_string())?
            .error_for_status()
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// One connected session: register, stream commands, answer them. Returns when the stream
    /// ends or fails.
    async fn session(&self, agent: &Agent, cancel: &CancellationToken) -> Result<(), String> {
        self.register().await?;
        let resp = self
            .http
            .get(self.url(&format!("/v1/hosts/{}/commands", self.cfg.host_id)))
            .bearer_auth(self.cfg.token.expose())
            .header("x-scale0-proto", "1.0")
            .header("accept", "text/event-stream")
            .send()
            .await
            .map_err(|e| e.to_string())?
            .error_for_status()
            .map_err(|e| e.to_string())?;
        let mut stream = resp.bytes_stream();
        let mut parser = SseParser::default();
        loop {
            let next = tokio::select! {
                () = cancel.cancelled() => return Ok(()),
                n = stream.next() => n,
            };
            let Some(chunk) = next else {
                return Err("command stream closed".into());
            };
            let chunk = chunk.map_err(|e| e.to_string())?;
            for payload in parser.push(&chunk) {
                let cmd: Command = match serde_json::from_str(&payload) {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::warn!(error = %e, "ignoring a malformed command");
                        continue;
                    }
                };
                let result = agent.execute(&cmd).await;
                if let Err(e) = self.post_result(&cmd.id, &result).await {
                    tracing::warn!(command = %cmd.id, error = %e, "could not report a result");
                }
            }
        }
    }

    /// Keep the channel up until `cancel` fires, reconnecting with backoff and jitter.
    pub async fn run(&self, agent: &Agent, cancel: CancellationToken) {
        let mut attempt: u32 = 0;
        loop {
            let started = tokio::time::Instant::now();
            let outcome = self.session(agent, &cancel).await;
            if cancel.is_cancelled() {
                return;
            }
            if started.elapsed() >= self.cfg.healthy_after {
                attempt = 0;
            }
            let delay = self.cfg.backoff.delay(attempt, random_unit());
            tracing::warn!(
                error = %outcome.err().unwrap_or_default(),
                retry_in_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
                "control channel down"
            );
            attempt = attempt.saturating_add(1);
            tokio::select! {
                () = cancel.cancelled() => return,
                () = tokio::time::sleep(delay) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_exponentially_is_bounded_and_jittered() {
        let b = Backoff {
            min: Duration::from_millis(500),
            max: Duration::from_secs(30),
        };
        let top = |a| b.delay(a, 1.0);
        assert_eq!(top(0), Duration::from_millis(500));
        assert_eq!(top(1), Duration::from_secs(1));
        assert_eq!(top(2), Duration::from_secs(2));
        assert_eq!(top(6), Duration::from_secs(30), "capped");
        assert_eq!(top(50), Duration::from_secs(30), "no overflow");
        assert_eq!(
            b.delay(2, 0.0),
            Duration::from_secs(1),
            "jitter floor is half"
        );
        for a in 0..12 {
            assert!(b.delay(a, 0.3) <= top(a) && b.delay(a, 0.3) >= b.delay(a, 0.0));
        }
    }

    #[test]
    fn sse_events_are_parsed_across_chunk_boundaries() {
        let mut p = SseParser::default();
        assert!(p.push(b": keepalive\n\n").is_empty());
        assert!(p.push(b"data: {\"a\":").is_empty());
        let got = p.push(b"1}\n\ndata: second\r\n\r\n");
        assert_eq!(got, vec!["{\"a\":1}".to_string(), "second".to_string()]);
    }
}
