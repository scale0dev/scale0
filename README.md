# scale0

> **Full-stack cloud that scales to zero. On your AWS or ours.**

Open-source CLI, declarative `scale0.toml` engine, pluggable cloud providers, sleep/wake proxy, on-node agent, and local MCP server for `scale0`.

## Status

Pre-alpha, rebuilt from specs. What exists today runs fully offline (no cloud account needed):

| Crate | Purpose | State |
| :--- | :--- | :--- |
| `scale0-spec` | `scale0.toml` parsing, validation, defaults, JSON Schema export | built, tested |
| `scale0-provider-sdk` | The provider contract (`Provider`/`Session`), capabilities, typed errors, redacting `SecretValue` | built, tested |
| `scale0-engine` | Planner (capability-gated DAG + diff), state backends, executor, destroy with leak check | built, tested |
| `scale0-provider-conformance` | `FakeCloud`, fault injector and the provider conformance suite every provider must pass | built, tested |

| `scale0-provider-docker` | The Docker provider: containers, networks, volumes, stores, builds; scale-to-zero at container level | built, live-tested on Docker |
| `scale0-proxy` | Hyper/Tower sleep-wake proxy: atomic routing, buffered wake, idle reaper, SNI TLS, ACME HTTP-01 | built, tested (Pebble) |
| `scale0-agent` | Label-derived container lifecycle, health-gated wake, route sync, control channel | built, tested |
| `scale0-cli` | `scale0 init/plan/up/down/ps/logs/dev`, stable `--json` output | built, e2e on real Docker |
| `scale0-detach` | Spawn a background process without leaking stdio pipes (Windows) | built |
| `scale0-provider-aws` | The AWS provider: scale-to-zero hosts (eco) and Fargate + ALB + RDS (prod) in your own account | built, live-tested on AWS |

The local MCP server for AI agents ships inside `scale0-cli`.

## Develop

```bash
./scripts/check.sh      # fmt, clippy -D warnings, tests, cargo-deny, secret scan (same as CI)
```

## License

scale0 is **source-available**. The schema, provider contract, conformance kit and CLI are
**Apache-2.0**; the engine, providers, proxy and agent are **BSL 1.1** (free for personal use and for
teams of up to 10 developers under US$1M revenue; hosted or resale use needs a commercial licence).
The exact terms per crate are in [LICENSING.md](./LICENSING.md).

Website: [scale0.dev](https://scale0.dev) · Docs: [docs.scale0.dev](https://docs.scale0.dev)
