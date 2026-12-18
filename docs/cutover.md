# Move one review ledger per owner

Only one process may dispatch reviews for an App. Moving its webhook alone leaves periodic reconciliation, cleanup and manual reruns active. SQLite locks do not protect separate copies. Keep the old image and encrypted snapshots, disable automatic deploys and restarts, and get approval before changing production or running a paid review.

## Before stopping intake

1. Build the standalone image and a separate gateway image with the companion `gateway-cutover.patch` applied to the README revision. Run `git apply --check` before applying and `mise run check` afterwards. Set `REVIEWS_ORIGIN` to the new HTTPS origin on that gateway release. It redirects authenticated review page GETs, has no production review service or workers, rejects old webhook POSTs and stops advertising review tools. Keep this change out of the live gateway until cutover.
2. Verify Amp login with the new client on an empty isolated volume: same workspace, two distinct users, sign out, sign back in, deny another workspace. Stop it and discard that volume. Register a separate Amp remote MCP server at the new origin's `/mcp`, with workload identity for that origin. Never forward a gateway bearer token. Verify only `list_reviews` and `get_review` appear and public threads cannot inspect findings.
3. Inventory all primary and linked accounts, App and installation IDs, repository mappings, pending approvals, latest delivery IDs, check IDs, thread links, outstanding cleanup and usage. Record per-owner counts by status. Keep the existing App, permissions, signing secret, execution accounts, plugin versions and branch protection. Preserve custom project mappings, particularly `sporevm/sporevm` → `lox/sporevm` and `sporevm/orb-workspace` → `lox/orb-workspace`.

## Cut over offline

1. Freeze new account provisioning and owner changes during the rollback window. Block webhook intake at the edge with 503 and record the delivery interval. Keep GitHub sending so failed deliveries can be redelivered. Do not disable integrations in the UI: that cancels work. Drain running jobs and uncertain check writes, then stop the old process and prevent it from restarting. If a running or unknown job remains, recover it on the original service alone and repeat the freeze. Confirm outstanding Amp threads and GitHub writes before manually resolving anything.
2. Snapshot the stopped gateway's full directory, including `.accounts`, WAL and sidecars. Keep keys separately. Work on disposable copies only. Check SQLite `PRAGMA integrity_check` returns `ok` for every database. Supply the gateway master as `SOURCE_STORAGE_KEY`, the new key as `QUINCE_STORAGE_KEY` and the original `AMP_OWNER_ID` to the offline process. Use an empty private destination directory:

   ```sh
   bin/quince -copy-from /snapshot/gateway.db -database /stage/reviews.db
   ```

   This runs no workers. It re-encrypts identity, registry, review settings, pending decisions and the ledger under new account keys. Browser sessions, OAuth grants and unrelated gateway records stay behind. Queued jobs keep their delivery, head, revision and frozen context. Completed checks keep their original IDs. The tool refuses running or unknown jobs. Discard the whole stage on any error. Check counts by status and integrity again. Never mount the gateway snapshot on the new host or leave its key in the runtime.
3. Start only the patched gateway on its original volume. Verify old review endpoints cannot accept a write. Install the staged review volume on the new host and start one review process. Check `/health`, sign in as each owner and compare settings, history, usage, pending rows and known checks. Switch the existing App webhook to the displayed URL (only the origin changes), verify signed ping and release intake. Redeliver failed events in order with their original delivery IDs, including closures and check rerequests. Never synthesize reruns. Reconciliation covers only recent eligible open PRs.
4. With approval, observe one real event, one review and the expected GitHub check, annotations, usage and thread archival. Confirm a redelivery creates no second run and the original check's rerequest still works. Verify MCP reads the same history. Keep the original database protected as a stale backup, never a second active reviewer. Schedule removal of its review credentials after the rollback window.

## Roll back without losing newer reviews

Before the new worker or UI has written anything, stop it, restore the old image and webhook routing, and redeliver missed events. **After startup assume writes have happened.** Freeze and drain as above, stop both processes, back up both volumes, and make a disposable copy of the latest gateway volume. Match account registries exactly. If they diverged, stop and reconcile IDs through normal account provisioning first. Never substitute an email or drop an account.

Swap the offline key roles: `SOURCE_STORAGE_KEY` is now the review key and `QUINCE_STORAGE_KEY` the original gateway key. Run:

```sh
bin/quince -copy-from /snapshot/reviews.db -database /gateway-stage/gateway.db -restore-gateway-stage
```

This replaces only the review partition in the staged gateway v1 databases. Verify integrity and counts, discard any failed stage, and swap the whole directory while stopped. Keep the standalone worker stopped. Restart the original gateway image, restore webhook and MCP routing, and verify the newest review and original check IDs before replaying missed deliveries. Never roll back by booting stale history.
