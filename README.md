# ![Quince](docs/quince.png)

[Quince](https://quince.sh) reviews GitHub pull requests and direct pushes with Amp. You can also [review a local commit before pushing](docs/trunk/setup.md) and reuse the findings when the same change lands on trunk. Read [how it works](https://quince.sh/how-it-works), compare [benchmark results](https://quince.sh/benchmarks) or open the [private dashboard](https://quince.sh/dashboard). Signed-in users still see their reviews at `/`.

See the [customer guide](docs/customer-guide.md) for billing, approval waits, queue limits, data handling and support.

Upgrading an existing integration? [Switch the reviewer modes and required GitHub check](docs/deploy.md#switch-to-quince) without reinstalling the GitHub App.

Run `mise trust`, `mise install`, then `mise run check`. Build with `mise exec -- go build -o bin/quince ./cmd/quince`. For deployment use the Dockerfile, which also installs the pinned Amp CLI. Run one process on one persistent SQLite volume behind an HTTPS proxy preserving Host. Start with at least 1 GB of memory.

[Buildkite publishes signed main builds](docs/deploy.md) for OVH. The [Fly configuration](fly.toml) describes the original deployment. Never start a second worker against a copy of the ledger.

Set `PUBLIC_URL` to the HTTPS origin and keep `AMP_OWNER_ID` set to the existing primary Amp user ID. Configure [GitHub sign-in](docs/onboarding.md) before starting. The pinned GitHub user administers that existing account. Amp workspace membership no longer grants dashboard access. Set independent `QUINCE_STORAGE_KEY` and `QUINCE_SESSION_KEY` secrets, each 32 random bytes encoded as standard base64. Do not reuse gateway keys.

`bin/quince -database /data/reviews.db -listen :8080` starts connected account workers, including reconciliation. Never start on a copy of live data for testing. Use the [cutover procedure](docs/cutover.md) before switching an existing App. `/health` checks worker progress and memory. `/healthz` reports readiness and returns 503 on shutdown. Quince keeps serving requests for one second so the edge can withdraw it, then allows 30 seconds for active requests to finish.

See [review settings and MCP](docs/reviews.md) and [ReviewBench](docs/reviewbench.md).

Anyone can [sign up with GitHub](docs/onboarding.md#self-service-signup). Quince uses one GitHub App and one SQLite database for all customers. The [staging pilot](docs/onboarding.md#shared-app-staging-pilot) uses a separate command, GitHub App and volumes. It cannot run reviews.
