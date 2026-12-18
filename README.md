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

Planned (see the roadmap in the private repo): `scale0-provider-aws`, `scale0-mcp`.

## Develop

```bash
./scripts/check.sh      # fmt, clippy -D warnings, tests, cargo-deny, secret scan (same as CI)
```

## License

* `scale0-cli`, `scale0-core`, `scale0-mcp`: **Apache-2.0**
* `scale0-provider-aws`, `scale0-proxy`, `scale0-agent`: **BSL 1.1** (Source-available; free for personal use, open-source, and small teams up to 10 developers / < \$1M revenue; commercial license required for larger enterprises or hosted PaaS offerings)
