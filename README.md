# scale0

> **Full-stack cloud that scales to zero. On your AWS or ours.**

Open-source CLI, declarative `scale0.toml` engine, pluggable cloud providers, sleep/wake proxy, on-node agent, and local MCP server for `scale0`.

## Crates

| Crate | Purpose |
| :--- | :--- |
| `scale0-core` | `scale0.toml` parser, resource graph, planner, and pluggable `Provider` trait |
| `scale0-provider-aws` | AWS SDK v2 provider (`eco` & `prod` topologies, STS `AssumeRole`, GPU routing, clean teardown) |
| `scale0-proxy` | Sub-second Rust sleep/wake reverse proxy & ACME TLS |
| `scale0-agent` | On-node container & GPU runtime daemon |
| `scale0-mcp` | Local `stdio` Model Context Protocol (MCP) server for AI coding agents |
| `scale0-cli` | The `scale0` CLI binary |

## Quick Start

```bash
curl -fsSL https://scale0.sh | sh
scale0 login
scale0 connect aws
scale0 init
scale0 up
```

## License

* `scale0-cli`, `scale0-core`, `scale0-mcp`: **Apache-2.0**
* `scale0-provider-aws`, `scale0-proxy`, `scale0-agent`: **BSL 1.1** (Source-available; free for personal use, open-source, and small teams up to 10 developers / < \$1M revenue; commercial license required for larger enterprises or hosted PaaS offerings)
