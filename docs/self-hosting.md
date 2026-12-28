# Run Quince on Fly.io

Use a fresh GitHub App and a dedicated [Amp service account](reviews.md#projectless-reviews). Quince stores reviews on your volume. Amp still receives the source for review. Anyone can sign in and create a separate dashboard, so restrict the GitHub App to your account unless you intend to share it.

1. From a checkout with [flyctl](https://fly.io/docs/flyctl/install/) installed, run `fly auth login` and `fly apps create YOUR-APP`. Replace both occurrences of `your-quince` in [fly.toml](../fly.toml) with that name. Run `fly volumes create quince_data --region iad --size 1` in the configured region.
2. [Register a GitHub App](https://github.com/settings/apps/new) with homepage `https://YOUR-APP.fly.dev`, callback `/setup/callback` and setup URL `/setup/` on that same origin. Enable **Redirect on update**, leave automatic OAuth on installation off and disable webhooks until step 4. Grant **Checks: read/write**, **Contents: read**, **Pull requests: read** and organisation **Members: read**. Generate a client secret and a private key.
3. Stage the following [Fly secrets](https://fly.io/docs/reference/secrets/) with `fly secrets set --stage` before deploying. Keep secrets outside the checkout and back up the storage key separately.

   | Name | Value |
   | --- | --- |
   | `QUINCE_GITHUB_APP_ID`, `QUINCE_GITHUB_APP_SLUG` | Numeric App ID and the slug from `github.com/apps/SLUG` |
   | `QUINCE_GITHUB_CLIENT_ID`, `QUINCE_GITHUB_CLIENT_SECRET` | The App’s OAuth credentials |
   | `QUINCE_GITHUB_PRIVATE_KEY`, `QUINCE_GITHUB_WEBHOOK_SECRET` | Full multiline RSA PEM and a fresh random secret shared with GitHub |
   | `QUINCE_GITHUB_USER_ID`, `AMP_OWNER_ID` | Your numeric GitHub user ID (`gh api user --jq .id`) and your personal Amp user ID. This links the administrator accounts. |
   | `QUINCE_STORAGE_KEY`, `QUINCE_SESSION_KEY` | Run `openssl rand -base64 32` separately for each |

4. Run `fly deploy --ha=false`. Check `/healthz` for HTTP 200. Copy the **GitHub App webhook** URL from `fly logs` into GitHub, set the matching secret and enable **Pull request**, **Check run**, **Check suite** and **Push**. Check the ping succeeds. Quince now stores the signing pair encrypted, so run `fly secrets unset QUINCE_GITHUB_PRIVATE_KEY QUINCE_GITHUB_WEBHOOK_SECRET`.
5. Install the App on a test repository. Visit `/setup/`, sign in as the administrator, connect Amp, enable the repository and resume reviews in **Settings**. Open a ready PR and look for the **Quince** check. Existing open PRs can also start paid reviews.

For optional [production tracking](reviews.md#track-production) through GitHub Deployments, grant **Deployments: read** and subscribe to **Deployment status**. The CI token option needs neither.

Keep one always-on Machine. Back up the stopped `/data` volume before upgrades. Never start a second worker on a copy. See [account setup](onboarding.md) for key rotation and shared installations.
