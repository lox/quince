# Account setup

For a new installation, start with [self-hosting on Fly](self-hosting.md).

## Self-service signup

See the [customer guide](customer-guide.md) for approval waits, queue limits, data handling and support. For the shared GitHub App, subscribe to **Pull request**, **Check run**, **Check suite** and **Push**. GitHub sends **Re-run all checks** through **Check suite**. Push delivery is required for per-push reviews. Existing repositories remain PR-only until their owner opts in. Trunk reviews can reuse [local review receipts](trunk/setup.md) from the linked Amp owner or the Amp user named on the repository.

Leave `QUINCE_GITHUB_USER_ID` and `AMP_OWNER_ID` unchanged. They identify the primary owner. All other sign-ins use the numeric GitHub user ID. Set the GitHub App’s installation audience to **Any account** before public rollout. Signing in grants no access to another dashboard or to MCP.

Keep one process on the volume. Credentials, settings and review payloads remain encrypted. Back up the shared database and its SQLite sidecars together. New customers start polling only after connecting Amp. Each customer can run two reviews at once, subject to three shared execution slots.

Customers confirm eligible personal or organisation installations in `/setup/`. Each installation belongs to one customer until disconnected. The shared webhook routes by installation after signature verification. Each customer supplies their own [four-scope service account token](reviews.md#projectless-reviews). New accounts support private projectless reviews in standard orbs only. The agent can use integrations available to that account. The token allows thread access but cannot read charges. Check [Amp billing](https://ampcode.com/workspace/billing). New customers start with no approved repositories. Confirming billing and enabling repositories can start reviews immediately.

To leave, disable reviews, resolve unknown outcomes and wait for cleanup. In **Connections**, disconnect GitHub accounts and remove Amp accounts, default last. Disconnecting preserves history and releases the installation. Revoke dedicated tokens in Amp and uninstall the App on GitHub if no longer needed. Type `DELETE` in **Delete Quince account** to erase settings and review history. Quince retains the account ID and deletion marker to prevent reactivation. Provider records and existing backups are unaffected.

## Provisioning the GitHub App

An upgrade reuses the encrypted credentials and webhook URL. Keep the same App ID and slug and leave both signing variables unset. Startup stops if an account contains a different App or multiple Apps, or two accounts claim the same installation. Resolve these cases before switching. Only the deployment's App signing credentials are shared.

For an empty deployment or a planned rotation, supply **both** `QUINCE_GITHUB_PRIVATE_KEY` (RSA PEM) and `QUINCE_GITHUB_WEBHOOK_SECRET` (16–1024 bytes) through the deployment secret store. Drain work and snapshot before rotation. Quince saves the pair in the encrypted ledger, so remove both overrides after provisioning. Set the webhook URL from the startup log in GitHub, use the matching secret, and check a signed ping. All installations share that URL. A new deployment starts paused; review the assignments before resuming in **Settings**.

To switch Amp accounts, use **Connections → Make default** and check the affected repositories before confirming. Pinned repositories keep their account. To rotate a key for the same account, wait for reviews and cleanup to finish, then use **Connections → Rotate key**. Quince checks scopes for projectless tokens or matching projects for enabled repositories on full-access keys. Rotation cannot switch modes. Confirm the workspace in Amp before saving.
