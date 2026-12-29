# Reviewing changes with Quince

[Connect GitHub and Amp](https://quince.sh/setup/), check that the service account inherits the [Quince workspace MCP server](reviews.md#projectless-reviews) with Amp Workload Identity, then enable reviews in **Repositories**. Saving a token alone starts no reviews. Once you confirm billing, eligible open pull requests updated in the last seven days can spend credits immediately.

## Can I push straight to main?

Yes. Edit a single repository and choose **Main**. This follows your protected default branch, even if it has a different name. Only enable this where you trust everyone with push access to spend credits. Quince starts from the current tip. Each push gets a **Quince / trunk** check on its last commit. This happens after landing, so don't require this check before merging.

If the branch is unprotected, follow the GitHub rulesets link. Create an active ruleset for the default branch that restricts deletions and blocks force pushes. You can still push directly. Return to Quince and choose **Check again and save**.

Open the check on GitHub for line annotations and suggested fixes, or find the push in [Reviews](https://quince.sh/dashboard). Quince doesn’t send a separate alert. If the check fails, read the summary to see whether Quince found a blocking issue or couldn’t finish the review.

## How do I check everything since production?

With **Main** or **Both** on, choose **Repositories → Edit → Track deployments**. Pick a dedicated bot that creates GitHub deployments and reports success in `production`, or save the one-time token as `QUINCE_DEPLOY_TOKEN` and run the displayed command after each successful rollout. Use a higher rollout number even when rolling back. If GitHub can’t list deployments, ask the app owner to enable **Deployments: read** and **Deployment status**, or use CI.

Open **Deploys** to see the last reported production commit for each tracked repository. Choose a repository to compare it with the default branch, filter pushes needing attention, or compare recent deployments. Quince counts a multi-commit push once. A PR link identifies a review Quince reused for the landed changes.

The **Quince / production** check on the latest main commit links to the same report. It doesn’t verify your artifact or block deployment. To replace a token, stop tracking and connect again, then report the running commit.

## Can I get findings in the Amp thread that pushed?

After enabling **Main** or **Both**, choose **Copy instructions**. You can also return to **Repositories → Edit → Set up Amp feedback**. Append the instructions to `AGENTS.md` at the repository root and commit the file. [Connect GitHub in Amp](https://ampcode.com/settings/integrations) and make sure Amp can access the repository.

The instructions ask Amp to watch each push for 30 minutes and report findings in the pushing thread. No plugin is required. If you push outside Amp, archive the thread or miss a result, check GitHub or Quince directly.

## When does Quince reuse a PR review?

Choose **Pull requests** for incremental PR reviews with PR text and history. Choose **Both** to review PRs and pushes to the default branch. With **Both**, Quince reviews the full PR diff without PR text or history. It automatically reuses a result only when both snapshots and review policy match. A squash can qualify. A different starting tree cannot. Blocking findings still block the check. Re-running the check requests a fresh review.

## How can I verify a review?

Expand a review in [Reviews](https://quince.sh/dashboard) and choose **Verify signature**. Quince checks the signature against your account’s key and the stored result. A valid signature can describe a blocking review. Accepting findings later doesn’t rewrite the signed verdict.

Download the attestation. Open **Verification details** for the full commit IDs and your account’s public key for [offline verification](reviews.md#verify-a-signed-review). For a reused result, follow the link to the original and download both. A local submission confirms who sent the report, not that an independent reviewer ran. Older reviews have no signature.

## Who pays?

Hosted reviews use the connected Amp account’s workspace credits. Check usage in [Amp billing](https://ampcode.com/workspace/billing).

The [scoped token](reviews.md#projectless-reviews) lets Quince manage review threads but doesn’t give it access to usage charges. Missing usage doesn’t mean zero cost. A partial total includes only recorded usage. A provider estimate is not an extra charge.

## Why hasn’t a check appeared?

Check that the repository is enabled and the pull request is open and ready for review. In [Reviews](https://quince.sh/dashboard), look for:

- **Awaiting approval.** Only branches in the same repository from owners, members or collaborators qualify for automatic review. For forks and other unverified contributions, Quince creates no GitHub check and starts no Amp work until the Quince account owner approves. Open **reviews awaiting approval**, inspect the comparison and payer, then choose **Approve review** or **Dismiss**. Approval covers one review, including any escalation. A new head commit or rerun needs fresh approval.
- **Queued.** Each Quince account can run two reviews at once. All accounts share three execution slots. Extra work waits for capacity. Refresh Reviews to see the latest wait time. Requests awaiting approval don’t hold up other reviews.
- **Unknown outcome.** Quince pauses the account’s queue if it can’t tell whether Amp is still running a review. Check the service account’s threads in Amp before resolving the outcome in Quince.

When the review finishes, the **Quince** check on GitHub brings the findings and suggested fixes together in one review.

## What can Amp read?

New accounts use private Amp threads without an Amp project. Quince reads the repository on GitHub and sends the thread the source at the merge base and pull request head, including files outside the diff. Quince keeps its GitHub token on the server. Amp processes the source and pull request context in a standard orb. Quince requests GPT-6.2 Sol at medium effort for the first review and DeepSeek V4.1 Flash at high effort for the second. Open **Review details** to see the model and effort Amp reported for each thread.

**A standard orb is not a sandbox.** The agent can use integrations available to the service account. Use a dedicated account without unrelated integrations, secrets or GitHub access. Inspect external changes before approving them.

## What does Quince keep?

Quince encrypts saved credentials, settings and review payloads in its database. It keeps review history until you delete your Quince account. The 30-day usage chart and latest 100 reviews are display limits. Disconnecting a GitHub account releases the installation and clears its repository settings but keeps review history.

To delete your Quince data:

1. Disable reviews, resolve unknown outcomes and wait for cleanup.
2. In **Connections**, disconnect GitHub accounts and remove Amp accounts, leaving the default until last. Separately revoke dedicated tokens in Amp and uninstall Quince on GitHub to end access.
3. Under **Delete Quince account**, type `DELETE` and confirm. Quince erases settings and review history and retains your account ID and a deletion marker to prevent reactivation. Deletion leaves existing backups and provider records, including Amp threads and GitHub checks, unchanged.

## Support

For setup problems or failed reviews, [open a public Quince issue](https://github.com/lox/quince/issues/new). Include the step that failed, the approximate time and time zone, and a redacted error message. Leave out credentials, code, private repository details, thread links and raw logs.
