# Quince

[Quince](https://quince.sh) reviews GitHub pull requests with Amp. Read [how it works](https://quince.sh/how-it-works), compare [benchmark results](https://quince.sh/benchmarks) or open the [private dashboard](https://quince.sh/dashboard). Signed-in users still see their reviews at `/`.

Standalone GitHub App reviewer extracted from `lox/amp-mcp-gateway` at `9bd7c36943e525cb720d59f5207b5bd79a3b43f3`. Keep the GitHub App, required `Amp Review` check, execution modes and `lox-reviewbot` ReviewBench identity unchanged.

Run `mise trust`, `mise install`, then `mise run check`. Build with `mise exec -- go build -o bin/quince ./cmd/quince`. For deployment use the Dockerfile, which also installs the pinned Amp CLI. Run one process on one persistent SQLite volume behind an HTTPS proxy preserving Host. Start with at least 1 GB of memory.

The [Fly configuration](fly.toml) targets one always-on performance CPU with 2 GB RAM in Ashburn, Virginia. [Buildkite deploys main](docs/deploy.md) to quince.sh. Never start a second worker against a copy of the ledger.

Set `PUBLIC_URL` to the HTTPS origin, `AMP_OWNER_ID` to the existing primary Amp user ID and `AMP_WORKSPACE_ID` to the allowed workspace. Register the exact `/auth/amp/callback` URL on that origin and provide `AMP_LOGIN_CLIENT_ID` and `AMP_OIDC_SECRET`. Set independent `QUINCE_STORAGE_KEY` and `QUINCE_SESSION_KEY` secrets, each 32 random bytes encoded as standard base64. Do not reuse gateway keys. Optionally set `AMP_API_BASE_URL` for a custom HTTPS `/api/v2` endpoint.

`bin/quince -database /data/reviews.db -listen :8080` starts **all** account workers, including reconciliation. Never start on a copy of live data for testing. Use the [cutover procedure](docs/cutover.md) before switching an existing App. `/healthz` checks liveness; `/health` checks worker progress and memory.

See [review settings and read-only MCP](docs/reviews.md) and [ReviewBench](docs/reviewbench.md).

The [shared App staging pilot](docs/onboarding.md) uses a separate command, GitHub App and volumes. It cannot run reviews.
