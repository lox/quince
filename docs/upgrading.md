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
