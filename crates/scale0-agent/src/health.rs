// SPDX-License-Identifier: BUSL-1.1
//! Health probing of a freshly woken container.

use async_trait::async_trait;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Decides whether a service listening at `addr` is ready for traffic.
#[async_trait]
pub trait HealthProbe: Send + Sync {
    /// `path` is the service's health path; without one a TCP connect is enough.
    async fn is_healthy(&self, addr: SocketAddr, path: Option<&str>) -> bool;
}

/// The real probe: HTTP GET (2xx/3xx) or a plain TCP connect.
#[derive(Debug, Default, Clone, Copy)]
pub struct NetProbe;

#[async_trait]
impl HealthProbe for NetProbe {
    async fn is_healthy(&self, addr: SocketAddr, path: Option<&str>) -> bool {
        let attempt = async {
            let mut stream = TcpStream::connect(addr).await.ok()?;
            let Some(path) = path else {
                return Some(true);
            };
            let req =
                format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            stream.write_all(req.as_bytes()).await.ok()?;
            let mut buf = [0u8; 64];
            let mut got = 0;
            while got < 12 {
                let n = stream.read(&mut buf[got..]).await.ok()?;
                if n == 0 {
                    break;
                }
                got += n;
            }
            let line = std::str::from_utf8(&buf[..got]).ok()?;
            let code = line.split_whitespace().nth(1)?.parse::<u16>().ok()?;
            Some((200..400).contains(&code))
        };
        matches!(
            tokio::time::timeout(Duration::from_secs(2), attempt).await,
            Ok(Some(true))
        )
    }
}
