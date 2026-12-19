# Deploy Quince

The `lox/quince` Buildkite pipeline runs `.buildkite/check` and `.buildkite/build-image` in parallel on GitHub pushes and pull requests. Branch builds need no Fly credentials.

On `main`, `.buildkite/pipeline.yml` controls deployment. Only a push to `main` publishes the commit-tagged image. After checks pass, one deploy at a time verifies the current main SHA and public origin, deploys with `--ha=false`, then checks liveness and the sign-in page.

Keep fork builds disabled. The check step shares mise tools, Go modules and compiled packages across repository branches, including `main`. Isolate untrusted builds from that volume before enabling forks.

If a check is slow, look at `/quince-cache` usage in the agent pre-command log. An empty volume means the job must install tools and compile dependencies again. Even on a warm volume, `-count=1` forces Go to run every test.

Before merging, check for active reviews. A restart can interrupt a running review and leave its check waiting for recovery. Do not rerun it while the original thread may still be working. Follow [cutover](cutover.md) for ledger moves, not routine releases.

## Switch to Quince

1. Before deploying, install [the Quince plugin](reviews/pinned-models.js) alongside the previous plugin under a different filename in each execution account. Confirm `quince` and `quince-escalate` are available alongside `reviewbot-v1` and `reviewbot-v1-escalate`. Keep both versions through the rollback window.
2. Inventory required `Amp Review` checks in repository and organisation rulesets and classic branch protection. Pause merges on affected branches. Drain reviews and deploy one worker. Keep the existing GitHub App and installation IDs.
3. Verify one new `Quince` check from the same App on a fresh pull request. Replace `Amp Review` with `Quince` in each affected rule, retaining the App binding and all other requirements. Follow the open PR procedure below before resuming merges.
4. To roll back, pause merges, drain reviews, restore the previous release and reverse the required check change. Repeat the open PR procedure with `Amp Review` as the required name.

### Open PRs during cutover or rollback

Existing checks keep their names. Reconciliation skips reviewed commits. For each open, non-draft PR, inspect the current head SHA. If the same App already posted the required check, leave it alone. Never replay deliveries or rerun queued, running or unresolved reviews.

If the latest review for that SHA has finished and the required check is missing, fix any underlying failure first. Choose **one** action. Either starts a full review and can spend Amp credits.

- If the review has a GitHub check under the old name, use **Re-run** on that check.
- If the review has no GitHub check, have the integration owner select **Re-run frozen review** on that exact SHA in the [dashboard](https://quince.sh/dashboard).

Verify the replacement check on the current head before resuming merges.

## Buildkite secret

Create a deploy token on a trusted machine with `fly tokens create deploy --app lox-quince --name buildkite --expiry 2160h`. Store it as `QUINCE_FLY_DEPLOY` in the Hosted cluster. Replace it before 90 days and revoke the previous token. Keep OAuth and storage keys in Fly.

Restrict agent access to this pipeline's ID and main webhook builds:

```yaml
- pipeline_id: "QUINCE_PIPELINE_ID"
  build_branch: "main"
  build_source: "webhook"
```
