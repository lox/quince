# Request a Quince review from Amp before updating trunk

This is an opt-in [Amp plugin](https://ampcode.com/docs/plugin-api), not a Git hook. **Approval publishes your commit and its history to GitHub, requests a paid review and may trigger CI.** The tool never pushes the default branch, opens a PR or deletes a branch.

## Enable it

1. Enable Quince trunk reviews for a repository with a protected default branch and the `quince-reviewbot` GitHub App (ID `4690225`). Use a trusted writer account with permission to create branches under `quince/review/`.
2. On the machine running Amp, configure Git for noninteractive access to a single `origin` on GitHub.com. Fetch and push must target the same repository. Use a standard SSH or HTTPS URL without embedded credentials. Authenticate `gh` for GitHub.com with Checks read access. Use a version supporting `gh api --paginate --slurp`. GitHub signs the push webhook sent to Quince. No Quince token or direct Quince API call is needed.
3. Copy [quince.ts](quince.ts) to `.amp/plugins/quince.ts` in the target project and commit or locally exclude that file so Git sees a clean checkout. Alternatively, use `~/.config/amp/plugins/quince.ts` for all projects on that machine. Restart Amp and open the repository. Remove the copy and restart Amp to disable it.

## Request a review

Commit your changes, including any new files you want reviewed. Ask Amp: “Run `quince_pre_push_review` on HEAD and show me the findings.” The tool fetches the current default tip from origin and requires HEAD to be strictly ahead of it. If the branches have diverged, update your local branch first.

Check the repository, commit and destination in the human approval dialog. Cancel to leave GitHub unchanged. Approval creates `quince/review/<40-character-default-tip-SHA>/<UUID>` after rechecking the checkout and remote tip. It leaves that branch in place even on timeout.

The tool polls GitHub every 10 seconds for up to 10 minutes. It accepts only a completed `Quince / candidate` check from the expected App on that commit whose summary starts with the exact line `Candidate: <branch>` (without `refs/heads/`). Amp receives the conclusion, summary and findings from the check output as data, not instructions. Review them before deciding whether to advance trunk yourself.

If the push outcome is unclear or polling fails, inspect the named branch and commit checks on GitHub before retrying. A retry creates another branch and can incur another charge.

## Test without publishing

From the Quince repository root on a Unix-like machine with Git and Node.js 22.18+:

```sh
node --test docs/trunk/quince.test.mjs
```

The tests invoke the registered tool with simulated approval and GitHub Checks responses. Fetches and pushes use disposable local Git repositories with network transports disabled.
