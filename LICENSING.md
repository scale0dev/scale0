# Licensing

scale0 is **source-available**, not "open source": parts of it are under the Business Source
License 1.1, which restricts large-company and hosted-service use. The ecosystem surfaces are
Apache-2.0.

| Crate | Licence | Why |
| :--- | :--- | :--- |
| `scale0-engine` | BUSL-1.1 (`LICENSE-BSL`) | the engine is the product's core value |
| `scale0-provider-*` (future), `scale0-proxy`, `scale0-agent` | BUSL-1.1 | runtime and cloud integrations |
| `scale0-spec`, `scale0-provider-sdk`, `scale0-provider-conformance` | Apache-2.0 (`LICENSE-APACHE`) | config schema and the provider contract must be free for anyone to implement against |
| `scale0-cli`, `scale0-mcp` (future) | Apache-2.0 | developer-facing surfaces |

## FAQ (plain language; the licence text prevails)

**Can I use scale0 for free?** Yes: personally, for non-commercial work, or inside an
organisation (with affiliates) of at most 10 developers and under US$1M annual revenue.

**What counts as a developer?** Anyone who writes, reviews or deploys software for the
organisation using scale0: employees, contractors and consultants.

**I'm an agency deploying for clients.** Your client's size decides, not yours.

**Can I resell it or build a hosting service on it?** Not under the free grant. Contact
`licensing@scale0.dev` for a commercial licence.

**What happens to old versions?** Each version converts to Apache-2.0 four years after its
publication (the Change Date applies per version).

**Does the licence cover the name and logo?** No. Trademarks are not licensed.
