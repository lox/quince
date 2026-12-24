# Deploy Quince

The `lox/quince` Buildkite pipeline checks code and builds branch images without publishing. Only a GitHub push to `main` can run `ovh-publish` after checks pass. The publisher skips superseded commits and uses short-lived Buildkite identities to sign with AWS KMS and publish to `candidate/quince` in private Zot. Buildkite has no cluster credentials.

The `ovh-publish` step pins the public `OVH_KEY_ARN` and `OVH_TS_CLIENT_ID` from `mise run bootstrap:app quince` in `lox/ops`. Keep both `.buildkite/ovh` scripts in sync with the reviewed `mise run app:plan quince` output. A successful publish means the registry has the signed image. The OVH promotion worker verifies it and rolls out one replica.

In a private owner-only Quince Amp orb, check `kubectl lox release` and then `kubectl lox events` for the running build and readiness. Only use `kubectl lox release quince` with an operator kubeconfig. Verify `/healthz`, `/health` and the GitHub link on `/login`.

Only `check` runs on the `ovh` queue. Smolkite gives each job a fresh VM with Go and Node selected by `.buildkite/smolkite.yml`. Keep fork builds disabled: this worker runs trusted code only. Pipeline upload, Docker builds and publishing stay on the hosted `default` queue.

Enable [Smolkite project checkout and preparation](https://github.com/lox/smolkite/blob/main/docs/projects.md) for this pipeline. Smolkite warms the Go compiler and npm download caches from `main`, then discards the checkout. Each job checks out its own commit, installs `node_modules` and runs the full check with `-count=1`.

Look for `using the prepared environment` in the job log. Branch builds use a copy of the prepared VM when the recipe and its inputs match `main`. Workers with PR snapshot support can do the same for verified PRs from this repository. If inputs differ or preparation fails, the job starts from the generic VM. Only branch builds can fall back to Buildkite cache archives. PRs and tags never read or write them.

Before merging, check for active reviews. A restart can interrupt a running review and leave its check waiting for recovery. Do not rerun it while the original thread may still be working.

## Track Quince on OVH

Protect `lox/quince` main against deletion and force pushes and enable **Both** in the primary account. Install the matching OVH promoter and chart before the next Quince rollout. The pod receives `QUINCE_OVH_REPOSITORY_ID=1502540554` and a read-only projection of `release-status` at `/run/quince-release/deployment.json`. No deployment token or cluster access is needed. Do not configure another server reporter. If enabling the evidence feed, use the same repository ID.

The promoter records `sequence` and `sha` after readiness, including healthy restorations. Quince reads the file on its minute refresh and retains the last accepted revision if the file is missing or stale. Allow for Kubernetes projection delay. Check the reported SHA in **Repositories → Edit → Track deployments** against the ready build and look for **Quince / production** on main. This reports coverage only. It does not gate promotion or prove that the running image was reviewed.

## Report review coverage before publishing

The one local addition to the vendored publisher is the report-only call to `.buildkite/review-release` after signing. Preserve it when syncing from ops. It uses the actual OCI manifest from the signed layout, checks the [release](reviews.md#verify-a-release), and uploads `quince-release.json` to Buildkite on success. Missing configuration, pending reviews and failed verification print `Review coverage unconfirmed (report only)` and do not block publishing. This does not change the OVH promotion worker.

For a trusted pilot job only, provide `QUINCE_RELEASE_REPOSITORY_ID`, `QUINCE_RELEASE_TOKEN`, and absolute paths for `QUINCE_RELEASE_CLI`, `QUINCE_REVIEW_KEY`, `QUINCE_BUILDER_PRIVATE_KEY` and `QUINCE_BUILDER_PUBLIC_KEY`. The publisher reads the [reported production commit](reviews.md#track-production) with `quince deployed` unless the deployment system supplies the full SHA in `QUINCE_RELEASE_BASE`. Never give the publisher the deployment write token. Use a dedicated pilot key. Never expose signing material to PRs or untrusted checkout scripts. Keep the verifier and trust pins outside the checkout.

Before enforcing, isolate signing from repository-controlled code, then run `quince gate` independently at promotion against the exact manifest and current deployment baseline. Verify the normal KMS signature too. Promote only that digest on exit zero. Retry pending reviews before promotion; regenerate the bundle if evidence or the baseline changes.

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

## Historical Fly migration

Quince runs on OVH. These notes describe the original ledger transfer, not a release or a standing rollback target. Never start a second worker against a copy of the ledger.

Keep `https://quince.sh`, the GitHub client, pinned GitHub user and primary Amp owner. Rotating `QUINCE_SESSION_KEY` signs users out. The [gateway extraction](cutover.md) command `-copy-from` omits standalone onboarding records. Never use it for this move.

1. Test only with an empty disposable volume and fixture credentials. Check `amp --version` inside Kata: the CLI loads native modules from `/tmp`. Verify outbound access, origin TLS and the production hostname before routing traffic. Keep promotion disabled.
2. Freeze merges, webhook intake and UI writes. Drain reviews and uncertain writes, stop Fly and prevent restarts, including old Buildkite retries. Snapshot the entire stopped `/data` directory, including `reviews.db.accounts` and SQLite sidecars. Verify checksums, account counts and SQLite integrity on private copies before startup.
3. If the old key only exists on Fly, run `quince -database /data/reviews.db -rekey-to /data/ovh-stage` offline there with the original `QUINCE_STORAGE_KEY` and `AMP_OWNER_ID`. Pipe the new storage key from 1Password to stdin over a private, non-recorded channel without a TTY (standard base64, 32 decoded bytes). Use a fresh directory. Require exit zero and verify the per-account review counts. Discard the entire stage on failure. Transfer only the stage contents to OVH and compare checksums against the stage. Keep the original snapshot with its original key available on Fly.
4. Start one OVH worker with the matching storage key and the restored directory writable by UID 10001. Check account history and health privately. Switch both apex records through the existing `quince.sh` Terraform stack in `lox/ops` with Cloudflare strict TLS. Verify login, MCP, a signed webhook and delivery reconciliation before enabling promotion. Retire the old Fly deploy token.
5. After any OVH startup, assume the ledger changed. To roll back, drain and stop OVH, transfer the latest complete ledger back while both workers are stopped, verify it, then restore Fly with the matching storage key and restore DNS. Never restart Fly on stale data.
