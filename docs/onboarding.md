# Owner setup on quince.sh

By default only the primary owner can sign in. Setup adds a named key to the signed-in customer's encrypted review configuration. It cannot replace a key, change a payer, enable a repository or start a review.

1. [Drain any scoped pilot reviews](reviews.md#before-upgrading-from-the-scoped-http-pilot) before upgrading and take a restorable volume snapshot. No database conversion or second service is needed.
2. On the existing `quince-reviewbot` App, add `https://quince.sh/setup/callback` as an OAuth callback. Set the Setup URL to `https://quince.sh/setup/`, enable **Redirect on update**, and leave automatic OAuth on installation off. Keep the existing webhook URL and signing secret. Verify **Members: read** and approve permission changes for each organisation before testing.
3. Set `QUINCE_GITHUB_USER_ID` to the numeric GitHub user ID of the administrator, not an organisation or installation ID. This grants full dashboard control of the existing `AMP_OWNER_ID` account. Supply `QUINCE_GITHUB_CLIENT_ID` and `QUINCE_GITHUB_CLIENT_SECRET` from the App’s OAuth settings. Owner setup no longer reads `QUINCE_AMP_SERVICE_ACCOUNT_ID`.
4. Deploy Quince. Open `/setup/`, sign in with GitHub and confirm the installations. Quince adds new installations with no repositories enabled. Choose a saved account or name and save a [projectless token](reviews.md#projectless-reviews) or a full-access service account key. Expect **Key saved**. Setup verifies the scoped token with Amp but only checks the format of full-access keys. Never paste credentials into a PR, log or chat.
5. Verify the service account and workspace billing in Amp. In **Repositories**, select the repositories, choose the account and review the projectless assignments or matched projects. Confirming changes who pays for those repositories. Eligible open PRs can incur charges immediately. Revoke unused keys and any abandoned pilot tokens in Amp.

## Invite-only beta

Leave `QUINCE_GITHUB_USER_ID` and `AMP_OWNER_ID` unchanged. Set `QUINCE_GITHUB_INVITES` to comma-separated numeric GitHub user IDs and restart. For example, `123,456:user_example` admits two customers and grants read-only MCP access for the second to the independently verified Amp user `user_example`. Verify that mapping with the customer before granting access. Omit the suffix to disable MCP. Never use a billing credential as a login.

First sign-in creates a separate encrypted ledger under `<database>.accounts` and starts its worker. Back up and restore that directory with the primary database. A pending creation resumes on restart. Keep a single process on the volume. Each customer can run two reviews at once, subject to the three shared execution slots.

Customers confirm eligible personal or organisation installations in `/setup/`. Each installation belongs to one customer until disconnected. The shared webhook routes by installation after signature verification. Each customer supplies their own [four-scope service account token](reviews.md#projectless-reviews). Beta accounts support private projectless reviews in standard orbs only. The agent can use integrations available to that account. Quince shows review and thread counts; check actual charges in Amp. New customers start with no approved repositories. Confirming billing and enabling repositories can start reviews immediately.

To leave, disable reviews, resolve unknown outcomes and wait for cleanup. In **Connections**, disconnect GitHub accounts and remove Amp accounts, default last. Disconnecting preserves history and releases the installation. Revoke dedicated tokens in Amp and uninstall the App on GitHub if no longer needed. Type `DELETE` in **Delete Quince account** to erase settings and review history. Quince retains the ledger ID and deletion marker to prevent reactivation. Provider records and existing backups are unaffected.

Removing an invitation and restarting suspends sign-in, MCP, intake and new executions. It preserves installation ownership, queued work and history, and allows recovery and cleanup. Reinstating the invitation can resume charges. Never change the primary owner to invite someone.

## Provisioning the GitHub App

An upgrade reuses the encrypted credentials and webhook URL for `quince-reviewbot` (App ID `4690225`). Leave both signing variables unset. Startup stops if a ledger contains a different App or multiple Apps, or two ledgers claim the same installation. Resolve these cases before switching. Only the deployment's App signing credentials are shared.

For an empty deployment or a planned rotation, supply **both** `QUINCE_GITHUB_PRIVATE_KEY` (RSA PEM) and `QUINCE_GITHUB_WEBHOOK_SECRET` (16–1024 bytes) through the deployment secret store. Drain work and snapshot before rotation. Quince saves the pair in the encrypted ledger, so remove both overrides after provisioning. Set the webhook URL from the startup log in GitHub, use the matching secret, and check a signed ping. All installations share that URL. A new deployment starts paused; review the assignments before resuming in **Settings**.

To switch Amp accounts, use **Connections → Make default** and check the affected repositories before confirming. Pinned repositories keep their account. To rotate a key for the same account, wait for reviews and cleanup to finish, then use **Connections → Rotate key**. Quince checks scopes for projectless tokens or matching projects for enabled repositories on full-access keys. Rotation cannot switch modes. Confirm the workspace in Amp before saving.

# Shared App staging pilot

`quince-onboard` stops at **Pending verification**. It has no webhook, signing key, review worker, MCP endpoint or activation path. Use synthetic repositories and disposable workspaces only. Leave the production App, `lox` and `sporevm` unchanged.

Build with `mise exec -- go build -o bin/quince-onboard ./cmd/quince-onboard`. Run one broker and a separate VM per invited user. Give each process a fresh private volume, a distinct `PUBLIC_URL` (canonical HTTPS hostname without port or trailing slash) and its own `ONBOARDING_STORAGE_KEY` (32 random bytes in standard base64). Never mount a review database. Use a trusted HTTPS proxy preserving Host and Origin, restrict ingress to testers, rate limit requests and disable logging of query strings, headers and request bodies. Allow `/redeem` only from tenant servers. Keep secret values in the deployment secret store.

Pause onboarding before upgrading or rolling back. Deploy the broker and every tenant together because the handoff format changed. Resume with fresh sign-ins.

## Broker

Register a separate GitHub App with **Members: read**, callback `https://join.example.org/callback` on the broker host, no webhooks and no automatic OAuth on install. Select **Any account** so other organisations can install it. The broker still requires an invitation and checks ownership separately for each installation.

Set the App’s [Setup URL](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/about-the-setup-url) to `https://join.example.org/` and enable **Redirect on update**. Use the broker root, not the OAuth callback. Quince ignores the redirect parameters and asks GitHub which installations the signed-in user owns.

Use the App's `GITHUB_APP_ID`, `GITHUB_APP_SLUG`, `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET`. Set `ONBOARDING_INVITES` to a JSON object keyed by numeric GitHub user ID, for example `{"123":{"Origin":"https://one.example.org","RuntimeKey":"<unique random key>"}}`. Generate an independent 32-byte random base64 key for each runtime. Share each key only with its assigned tenant. Keep the broker registry on one persistent volume.

Run `bin/quince-onboard -role broker -database /data/registry.db` behind the proxy on `127.0.0.1:8080`. The broker trusts the operator's routing configuration. Never reuse a host, user mapping or key for another tenant.

## Tenant

Set `ONBOARDING_BROKER` to the broker origin, `GITHUB_USER_ID` and `ONBOARDING_RUNTIME_KEY` to this invitation's values and `AMP_SERVICE_ACCOUNT_ID` to the dedicated account's user ID independently confirmed by its workspace administrator. Never copy the invitation list or GitHub client secret here. Run `bin/quince-onboard -role tenant -database /data/tenant.db` behind this VM's proxy. Restrict outbound access to the broker and Amp.

1. Sign in as the invited GitHub user. If no eligible installation appears, choose **Install Quince on GitHub** and select the account and repositories. GitHub returns you to Quince. Use **Install on another organisation** to add more. Sessions expire after ten minutes or on broker restart.
2. Check the list, then choose **Continue to Amp**. Quince rechecks ownership and links all displayed accounts together. Opening the page links nothing. Another owner cannot take over a linked installation.
3. As a workspace admin, open [Amp Service Accounts](https://ampcode.com/workspace/service-accounts). On the dedicated account, choose **⋮ → Create Access Token…**. Grant exactly `amp.api:threads:write`, `amp.api:threads.meta:read` and `amp.api:threads.contents:read`. These scopes do not sandbox an agent. Keep unrelated projects, secrets and integrations off this account. Confirm the tenant host before entering the token. Never submit a personal or full-access key.
4. Expect **Pending verification**. GitHub ownership is checked again at submission. Amp's `GET /api/v2/actor` confirms the ID and scopes only. Independently verify the service account, workspace billing authority, project UUID and source repository with the workspace admin. No approval enables execution in this build.
5. Choose **Manage GitHub accounts** to add organisations later. All installations for this tenant share the same pending Amp credential. Quince does not request another token or enable any repositories. Verify each project and source repository separately.

For teardown, revoke the Amp token and GitHub authorisation, remove the invite, restart the broker and destroy the disposable tenant VM, volume and backups. Removing the invite alone does not revoke credentials or release a reservation. Stop the pilot before discarding the registry. Do not transfer reservations or copy tokens to review workers.
