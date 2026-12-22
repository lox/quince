# Review committed changes in Amp before pushing

Ask Amp to run `quince_pre_push_review` when you want a second opinion on committed `HEAD`. This [Amp plugin](https://ampcode.com/docs/plugin-api) is not a Git hook. It never pushes, creates a remote branch or opens a PR. **Each request starts a fresh, billable Amp review.**

## Enable it

1. In Quince, edit a single repository and choose **Main** or **Both**. Quince uses your linked Amp identity. If you signed up with GitHub, open **Local reviews**, enter your Amp user ID (ask Amp for it) and copy the MCP URL under **Connect the Amp plugin**. Leave the ID blank for hosted reviews only. Save the change. Any qualifying thread of that user can report a result. Quince cannot independently verify the reviewer ran.
2. Connect the remote MCP server as `quince` in Amp, with workload identity for `https://quince.sh`. For GitHub signups use the displayed `https://quince.sh/mcp/local/<installation>` URL. It only exposes `local_review_policy` and `record_local_review`. Existing Amp-linked owners use `https://quince.sh/mcp`. Start a private thread with multiplayer disabled and no other participants.
3. Configure noninteractive Git read access to a single GitHub.com `origin`. Fetch and push URLs must name the same repository. Use SSH or HTTPS without embedded credentials. No GitHub CLI or write access is needed for the review.
4. Copy [quince.ts](quince.ts) to `~/.config/amp/plugins/quince.ts` on the machine running Amp. Alternatively, put it in `.amp/plugins/quince.ts` in the project and commit or locally exclude it. Restart Amp. To disable the plugin, remove the copy and restart Amp.

## Request a review

Commit the changes, including new files, and leave the checkout clean. Ask Amp: “Run `quince_pre_push_review` on HEAD. Show me the verdict, findings and reviewer thread ID. Don’t push.”

The plugin reads the current default tip from `origin`, not a local tracking branch. `HEAD` must be strictly ahead of that tip. Fetch missing history and update your branch first if necessary. The plugin sends the complete committed diff to a private Amp reviewer, not the coding conversation. The reviewer can read tracked files and list directories in the two frozen Git trees, but cannot edit, run commands or delegate. The diff must be nonempty UTF-8 text, at most 256 KiB including context. Larger changes need hosted review; the plugin never truncates the diff.

Before recording, the plugin rechecks the checkout, repository, commits and trees. If they changed, review the new snapshot instead. Quince receives the repository name, commit and tree IDs, policy ID, reviewer thread ID and reviewer’s JSON report, not the diff or repository files. Findings can quote code. If recording cannot be confirmed, check Quince before paying for another run.

Decide separately whether to push. `reusable` means eligible for reuse, not approval. When the protected default branch advances, Quince falls back to a hosted review if the trees or policy differ, a finding cannot be anchored to a changed line, or at least two high or critical findings require escalation.

## Test offline

From the Quince repository root on a Unix-like machine with Git and Node.js 22.18+:

```sh
node --test docs/trunk/quince.test.mjs
```

The tests use disposable local Git repositories with network transports disabled. They mock GitHub URL discovery, Amp and MCP, and check that remote refs stay unchanged.
