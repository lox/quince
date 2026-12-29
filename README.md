# ![Quince](docs/quince.png)

[Quince](https://quince.sh) reviews GitHub pull requests and direct pushes with Amp. You can also [review a local commit before pushing](docs/trunk/setup.md) and reuse the findings when the same change lands on trunk. Read [how it works](https://quince.sh/how-it-works), compare [benchmark results](https://quince.sh/benchmarks) or open the [private dashboard](https://quince.sh/dashboard). Signed-in users still see their reviews at `/`.

See the [customer guide](docs/customer-guide.md) for billing, approval waits, queue limits, data handling and support.

Upgrading an existing integration? [Switch the reviewer modes and required GitHub check](docs/upgrading.md) without reinstalling the GitHub App.

## Self-hosting

Quince runs as one container with a persistent SQLite volume. Bring your own GitHub App and Amp service account. [Deploy on Fly.io](docs/self-hosting.md).

## Development

Install Git, curl and Python 3.8+ on your PATH. The source retrieval test runs the same shell command as a reviewer orb against a local HTTPS server.

Run `mise trust`, `mise install`, then `mise run check`. Build with `mise exec -- go build -o bin/quince ./cmd/quince`. Never start a test worker on a copy of live data.

See [account setup](docs/onboarding.md), [review settings and MCP](docs/reviews.md) and [ReviewBench](docs/reviewbench.md).
