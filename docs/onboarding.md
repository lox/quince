# Owner setup on quince.sh

The existing Quince process can run setup for its primary Amp owner. This is a single-owner deployment, not a boundary for other customers. It uses the existing encrypted volume and keeps pending connections separate from live review settings. No webhook, worker, repository setting or payer changes during setup.

1. Check for active reviews and take a restorable volume snapshot. No database conversion or second service is needed.
2. On the existing `quince-reviewbot` App, add `https://quince.sh/setup/callback` as an OAuth callback. Set the Setup URL to `https://quince.sh/setup/`, enable **Redirect on update**, and leave automatic OAuth on installation off. Keep the existing webhook URL and signing secret. Verify **Members: read** and approve permission changes for each organisation before testing.
3. Set `QUINCE_GITHUB_USER_ID` to the numeric GitHub user ID of the administrator, not an organisation or installation ID. This grants full dashboard control of the existing `AMP_OWNER_ID` account. Set `QUINCE_AMP_SERVICE_ACCOUNT_ID` to the independently verified service account ID. Supply `QUINCE_GITHUB_CLIENT_ID` and `QUINCE_GITHUB_CLIENT_SECRET` from the App’s OAuth settings. All four settings are required at startup.
4. Deploy the normal Quince image. Open `/setup/` or choose **GitHub and Amp setup** in the dashboard menu. Sign in with GitHub. Confirm the expected installations and use the dedicated scoped token described below. Expect **Pending verification**. Compare existing review settings and history before and after. Never paste the token into a PR, log or chat.
5. The switch signs out existing browser sessions. Keep the previous Amp login configuration until the rollback window closes. To roll back, restore the previous image with the same volume and rotate `QUINCE_SESSION_KEY` so old sessions cannot resume. Revoke the token in Amp if abandoning the connection.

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
