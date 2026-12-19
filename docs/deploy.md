# Deploy Quince

The `lox/quince` Buildkite pipeline runs `.buildkite/check` and `.buildkite/build-image` in parallel on GitHub pushes and pull requests. Branch builds need no Fly credentials.

On `main`, `.buildkite/pipeline.yml` controls deployment. Only a push to `main` publishes the commit-tagged image. After checks pass, one deploy at a time verifies the current main SHA and public origin, deploys with `--ha=false`, then checks liveness and the sign-in page.

Keep fork builds disabled. The check step shares mise tools, Go modules and compiled packages across repository branches, including `main`. Isolate untrusted builds from that volume before enabling forks.

If a check is slow, look at `/quince-cache` usage in the agent pre-command log. An empty volume means the job must install tools and compile dependencies again. Even on a warm volume, `-count=1` forces Go to run every test.

Before merging, check for active reviews. A restart can interrupt a running review and leave its check waiting for recovery. Do not rerun it while the original thread may still be working. Follow [cutover](cutover.md) for ledger moves, not routine releases.

## Buildkite secret

Create a deploy token on a trusted machine with `fly tokens create deploy --app lox-quince --name buildkite --expiry 2160h`. Store it as `QUINCE_FLY_DEPLOY` in the Hosted cluster. Replace it before 90 days and revoke the previous token. Keep OAuth and storage keys in Fly.

Restrict agent access to this pipeline's ID and main webhook builds:

```yaml
- pipeline_id: "QUINCE_PIPELINE_ID"
  build_branch: "main"
  build_source: "webhook"
```
