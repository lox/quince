# Reviews

Quince runs one Go process with one SQLite database for all customers. The owner approves repositories in the browser. Agents can only [read review state](#inspect-reviews-from-an-agent).

## Before upgrading from the scoped HTTP pilot

If you ran reviews with `amp_pat_` tokens, **drain them on the old release before upgrading**. The CLI cannot recover or archive those threads. An unresolved review can block the entire account queue.

1. Stop webhook intake and manual reruns. Leave the old worker running with its original credentials. Resolve unknown outcomes there and verify in Amp that all pilot threads have stopped and been archived.
2. Run `SELECT count(*) FROM reviews WHERE status IN ('queued','running','unknown') OR cleanup = 1;` on each account database. When all counts reach zero, stop all old workers and prevent automatic restarts.
3. **Repeat the query on every database after shutdown.** The old worker checks open PRs every five minutes and can start a review between the first count and shutdown. If any count is nonzero, restart the old release with its original credentials and repeat the drain. Do not upgrade until every stopped database reports zero and Amp confirms no pilot threads remain active.
4. Snapshot the drained volume, then upgrade. Quince disables old scoped project UUID assignments. In **Repositories**, explicitly assign a new projectless account or map projects with a full-access key, then enable the desired repositories. Resume intake and revoke the retired tokens.

## Projectless reviews

Use a dedicated Amp service account without full access. Leave **Members Can Drive Threads** off and disconnect GitHub, unrelated integrations and secrets. Choose **Create Access Token** and grant exactly `amp.api:threads:write`, `amp.api:threads.meta:read`, `amp.api:threads.meta:write` and `amp.api:threads.contents:read`. These permissions apply to threads accessible to this account, not just one review.

Before enabling reviews or upgrading, check **Inherited from Workspace** on the service account. Reuse the Quince workspace MCP server at `https://quince.sh/mcp` (your own HTTPS origin plus `/mcp` for self-hosting) with **Amp Workload Identity**. If missing, have a workspace admin add it. A project server or `/mcp/local/<installation>` won’t work. Allow `get_review_diff`, `list_review_files` and `read_review_file` without approval. The four-scope token cannot check MCP settings.

Save the `amp_pat_` token under a new name. Quince verifies the service account and scopes with Amp. In **Repositories**, select private visibility, review the projectless assignments and confirm billing. No project mapping, plugin or GitHub connection in Amp is required. Reviews run in standard orbs. **This is not a sandbox.** The token grants thread access but cannot read charges. Reviews still spend workspace credits. Check [Amp billing](https://ampcode.com/workspace/billing).

The account needs `openai/gpt-6.2-sol` at medium effort and `deepseek/deepseek-v4.1-flash` at high effort for second reviews. Check `GET /api/v2/threads/models` with the same token and no project. Quince checks the model and effort on every assistant response in the main thread. Missing or mismatched values fail that reviewer, even after a restart. A failed second review leaves the first review intact. **Review details** and `get_review` show what Amp reported, stopping at the first mismatch.

Forward Authorization to `/mcp` without logging it. Amp signs each request for the server origin. Quince checks the private thread against the running review, deadline and current assignment. It verifies the service account and live GitHub target before fetching the merge base and head into a temporary bare repository. Git runs on the server (included in Docker). The reviewer receives text, never the GitHub token or a setup script. The fetch limit is 128 MiB. Each diff, tree listing or file must fit in 4 MiB of UTF-8 text without NUL bytes.

Quince accepts a result only after that thread acknowledges the last diff page. File reads, another reviewer’s cursor and partial downloads do not count. Restarting Quince invalidates unfinished cursors; read again from the first page. Completed receipts survive restarts. If delivery fails, check workspace MCP settings, thread privacy and source limits before rerunning. Keep `/review-source-v1.py` and `/review-source/{job}` reachable for pre-upgrade threads. New launches cannot use the old pack route.

If Amp accepted a launch but Quince lost its ID, check the service account and stop the thread before reconciling. Quince never guesses the thread from its title or retries launch automatically.

## External pull requests

Before creating a check or starting either kind of reviewer, Quince reads the live PR from GitHub. Only same-repository branches from an `OWNER`, `MEMBER` or `COLLABORATOR` run automatically. Forks, previous contributors and missing or unfamiliar author information require owner approval, even on private repositories.

In **Reviews**, open **reviews awaiting approval**. Inspect the linked comparison and the billing account, then choose **Approve review** or **Dismiss**. Approval covers one frozen review. It grants no future trust. A new head or rerun needs its own approval. Quince checks the assignment and live head again before launch. Waiting reviews do not pause the queue. Approval does not isolate the orb.

Changing the review settings or account cancels requests waiting under the old policy. Use **Re-run frozen review** to request approval under the new settings.

Quince records GitHub’s author association and branch source (`same_repository`, `fork` or `unknown`) for analysis. Neither this metadata nor the risk classification enters the reviewer prompt.

## Ownership and execution authority

The configured GitHub user administers the primary account. Each [GitHub user](onboarding.md#self-service-signup) manages a separate dashboard, connections and review queue. An installation or organisation role alone grants no dashboard access. Existing linked accounts retain their workers and MCP routing without gaining browser access.

Use **one GitHub App**, with separate installations for each account.
Private Apps can only be installed on their
owning account. The deployment owns the App ID, private key, webhook secret
and webhook URL. Each repository selects a named Amp account and, for full-access keys, a project.
Enabling a row is the repository approval: there is no
second allowlist, owner-wide approval or automatic enrolment.

A webhook signature authenticates the App, not permission to spend credits.
Intake additionally matches the approved installation, repository name and numeric
repository ID before recording work. GitHub verifies new installation owner IDs
and repository IDs on save; subsequent execution verifies the App/installation/
owner again and uses a token restricted to that repository. Repository recreation
or transfer does not inherit approval. Unknown installations and repositories are
rejected without creating jobs. A pull request event from a configured
installation's repository with no row is still rejected, but the repository is
listed under **Awaiting approval** in **Repositories**; **Choose account** opens
the repository confirmation flow, and **Ignore** hides it until the
repository is recreated with a new ID. All installations of an App use its one webhook
URL; the account segment routes to an isolated service account, never grants access.

Browser login is **not an execution credential**. The dashboard session lasts up to 12 hours. Setup can reuse the GitHub access token in server memory for ten minutes to verify installations. Signing out or restarting Quince ends both grants.
For mapped projects, use an [Amp service account](https://ampcode.com/docs/collaborate/workspaces#service-accounts)
API key, authorised to launch orbs in the mapped projects. A workspace admin creates
it under **Workspace Settings → Service Accounts → Generate a Full-Access Key**. This
requires Enterprise, or Team with a payment method. Threads belong to the service
account and usage is billed to its workspace. Connect its GitHub access separately
so the orb can clone the mapped repositories; service App credentials never supply
that access. Ensure the execution account loads the pinned review-mode plugin.

Store the key once under a name such as `reviews-bot`. Repositories on the same
or different installations can share one credential, or use separate service
accounts for different trust/billing boundaries. Full-access keys start with `sgamp_sa_`.
The first connection becomes this owner's default. In **Repositories**, use
**Keep reviews off** (or **Keep current review status** for a batch) to pin an account
or return to the default without turning reviews on. New repositories start off. When you edit only new repositories,
Quince suggests the default account if it supports projectless reviews. Otherwise
it suggests pinning the only scoped account, or asks you to choose if there are
several. Without a scoped account, Quince keeps the mapped default. An account
you picked in setup takes precedence. Check the payer before confirming.

The **Public** badge marks repositories GitHub reports as public when the page loads.
These can receive pull requests from outside contributors. The badge does not change
which PRs Quince reviews. No badge does not guarantee a private repository, especially
if GitHub discovery is incomplete.

**Connections → Make default** previews all inherited assignments across GitHub
accounts, including disabled ones. Resolve missing matches and choose among
ambiguous projects before confirming the billing change. Pinned accounts and
review rules stay unchanged. Use **Rotate key** only for the same Amp account
after cleanup. Scoped tokens cannot run the CLI.
The service does not prove a full-access key's owner or introspect its scopes before launch.
Keep **Members Can Drive Threads** off unless workspace members should be able to
use the account's connected access. When enabled, new service-account orb threads
are workspace-shared and multiplayer; do not assume the service's visibility
setting overrides Amp workspace policy.

All configuration and credentials have one source of truth: the encrypted
`reviews/config/v1` record for each account in the shared database. For versions 2 and 3, Quince
uses a single shared installation account as the default, falling back to the
sole assigned account or sole saved key when no previous bindings exist.
It preserves other assignments as pins and leaves ambiguous defaults unset.
Saving repository settings writes version 4 with the resolved account and whether
each repository follows the default. Changing GitHub App credentials at startup
also writes version 4. Earlier binaries reject this version
to avoid charging the wrong account. Snapshot before upgrading and roll forward
after edits rather than starting an older worker on the updated database. App keys
live in the encrypted App record; execution keys live in the account's named credential map,
never duplicated per installation. Job snapshots contain settings, identity and
execution-credential bindings and PR context, never keys. [Operator setup](onboarding.md)
explains how to provision or rotate the GitHub App credentials.
Settings apply to all repositories unless overridden.
Changes fence only affected queued/running jobs; a shared key change fences all
jobs using that key. Committed revocation does not depend on the browser remaining
connected. GitHub identity verification does not hold the execution mutex; a
concurrent config save rejects the stale candidate rather than overwriting it.
Pausing/removing already verified configuration needs no GitHub request.

Removing an installation or repository retains history and cleanup access to its
original named execution key. Drain cleanup before rotating that key: old jobs
never borrow a replacement to archive threads or read usage. Saved execution
credentials stay until you choose **Connections → Remove**. Only remove a
non-default account after moving its pins and draining queued, running, unknown
and cleanup work. Revoke the old key in Amp only if nothing else uses it.

## Configure a review integration

1. Install the GitHub App on selected repositories. Required repository permissions: **Checks: read/write**,
   **Contents: read**, **Pull requests: read** (plus GitHub's mandatory metadata
   read). Subscribe to **Pull request**, **Check run**, **Check suite** and **Push** events.
   GitHub sends **Re-run all checks** as a **Check suite** rerequest.
2. In **Connections → Connect GitHub**, confirm the accounts you administer.
   Choose a saved Amp service account or save a new key. Neither action
   enables reviews. To reconnect after reinstalling the App, disable reviews
   for that owner, then **Disconnect** the old connection in Quince. This
   clears its repository settings but keeps history. Revoke access on GitHub.
3. **Repositories** shows saved rows immediately, then checks verified GitHub
   installations in the background using metadata-only tokens. Newly listed
   repositories stay unselected. Without JavaScript, use **Load from GitHub**.
   The footer shows server render time, excluding background requests.
   Select one or more repositories, choose a service
   account and **Review changes**. For [projectless reviews](#projectless-reviews), confirm the repositories and costs and skip to step 5. For mapped projects, Quince runs `amp projects list --json` with that
   key and matches primary HTTPS or SSH GitHub URLs across Amp namespaces.
   Archived projects, secondary remotes and name-only matches do not qualify.
   For missing matches, check project access and retry, change accounts, or
   review just the repositories with matches. Excluded repositories keep their
   assignments. Choose between multiple matches and confirm the account and
   costs to save. Quince checks project access again when you confirm.
   The mapped project must contain that repository, grant the execution
   account access and allow fetching the exact PR commits, including fork heads.
   Each review confirms the project exists for the execution key before launching;
   if it does not, the review fails with that message instead of pausing the account.
4. Install [pinned-models.js](reviews/pinned-models.js) in the execution account's
   **User or Workspace Plugins repository** (once, not additionally in each
   project). Replace the legacy all-purpose plugin with this production-only
   version: it removes the evaluation judge and message-triggered shell setup hook.
   Keep evaluation tooling separate from production execution accounts. It registers
   `quince` with main model `openai/gpt-6.2-sol`, medium reasoning and the same
   Oracle model at high reasoning, and `quince-escalate` with
   `deepseek/deepseek-v4.1-flash` at high reasoning (see
   [Escalation](#escalation)). Plugin provisioning is a separate operator step;
   this feature never changes global plugins, so deploying a model change here does
   nothing until the updated file is reinstalled in that repository.
5. In **Settings**, set the default severity, visibility and timeout (5–120 minutes).
   A fresh deployment starts paused. Choose **Resume all** when ready to pay
   for reviews on enabled repositories. A signed webhook ping verifies delivery
   even while paused and never authorises spending.

Enabling also scans **all approved, enabled repositories**, not only repositories
already seen in webhooks. Review project setup runs before the prompt: keep setup,
plugins and project secrets trusted and minimal. The prompt's instruction to treat
PR content as data is not a sandbox against malicious repository code. GitHub App
keys/tokens are never passed to the CLI or review orb. Amp/project access comes
from the execution account and project, not a GitHub credential injected by the
service.

Reviews leave full test suites, builds and repository-wide checks to CI: the
prompt allows only the narrowest test that settles a specific suspected defect.

### Escalation

Each reviewer can return up to 40 findings within 512 KiB of JSON. Before
ranking, Quince trims one leading line of unchanged context if the next line
in the reported range changed. It drops findings that still start on an
unchanged line. If the remaining range includes any unchanged lines, Quince
annotates only the changed start line.

Quince saves and publishes at most 20 findings, including when it recovers
an interrupted review. A single review keeps its original order unless more
than 20 findings qualify, in which case Quince keeps the most severe and
preserves the order of ties.

When the first review has two or more high or critical findings on changed lines,
the service runs a second, independent review in `quince-escalate` with the
same prompt, within the same job timeout. It discards a second-review finding
if it overlaps a first-review finding in the same file that is at least as
severe. A more severe finding is kept alongside the first, so the first
reviewer's lower rating cannot hide a blocking issue. It publishes the 20 most
severe remaining findings across both reviews, favoring the first reviewer on
ties. If the cap displaces a first-review finding, an omission notice replaces
the first summary. Quince publishes one combined result without attributing
findings to individual reviewers. A failed or unparseable second review leaves
the first review unchanged. The second reviewer stops after 7 minutes
even when the job timeout allows more. Three minutes of the job timeout are kept
back for stopping the second reviewer, the final GitHub check and publication, and
escalation is skipped unless at least two minutes beyond that remain; in practice a
5-minute timeout never escalates. The check links the first reviewer's thread.

On diffs with at least 1,000 added or modified lines the second reviewer starts
alongside the first, because those PRs almost always escalate, provided a spare
host execution slot is free and, on a re-review, the previous review would itself
have escalated; otherwise it runs after the first review as usual. If
the first review then does not escalate, the second run is stopped and its thread
archived.

The first review is saved before escalation. If the service shuts down or the job
times out during the second review or the final GitHub check, the job is left
unknown rather than cancelled (an owner cancellation, revoked configuration or
superseded PR still cancels it without findings); recovery archives any running thread and, once Amp shows every thread
stopped, re-checks authorization and the PR and publishes the first review alone,
or closes the check as cancelled if the PR has moved on. Quince keeps the
escalation outcome internally for diagnostics. History includes usage for all
threads. The second model usually bills Amp credits, about $0.11 per escalated
review in ReviewBench runs.

When either reviewer finishes with an answer that is not valid review JSON, the
service asks the same thread once to resend only the JSON before treating the
review as failed.

The Docker image includes a pinned native Amp CLI; Node is only a build tool, not
a review service runtime. For non-container deployment install the version pinned
in `Dockerfile` on the service PATH. The Go executor uses the official CLI's
`--execute --stream-json --orb-execute` protocol, as the old Amp SDK did. Each call
has an isolated temporary HOME and a minimal environment. It rejects a stream
whose mode is not the one requested (`quince` or `quince-escalate`); this verifies the mode key, **not cryptographic
attestation of its model definition**. Keep the execution account's plugin under
operator control.

Size the host for the native CLI and its plugin subprocesses as well as the Go
service, even though review inference runs in remote orbs. The deployment baseline
is 1 GB. One review's CLI processes measured about 213 MiB
(about 255 MiB at their peaks) and the service with its sidecars about 80 MiB, so
the 1 GB host runs three at once, about 850 MiB at peak: three host slots. Raise
the slot count only with the host's memory.

## Lifecycle and operational limits

The history list shows each PR's title, frozen head, outcome, findings by severity,
elapsed time and Amp credits without expanding the row. A completed review with
blocking findings is distinct from a failed review execution. Elapsed time includes
queue time and all attempts, and the queued part is shown separately for reviews
recorded since start times were stored; running values update on refresh. Each
attempt also shows the tokens and turns its CLI stream reported, available as soon
as the attempt ends; this has no cost and never replaces Amp's usage. Costs sum recorded
usage across attempts, marking incomplete totals as partial rather than treating
missing usage as zero. The separate provider estimate is not an additional charge.

The 30-day overview includes all reviews created today (so far) and the preceding
29 UTC days, not just the latest 100 history rows. Daily charts show reviews by
outcome, the average time waiting in the queue and reviewing, recorded costs on a
shared USD scale for Amp credits and provider estimates, and how long unknown
outcomes paused the queue. Wait times count reviews with a stored start time and
still-queued reviews, which count their wait so far; review time counts only
reviews that started, from their latest claim until they ended or became unknown.
Each review records when its unknown outcome began and ended, so pauses before
this record existed are not shown. Overlapping unknown reviews count as one pause,
split across the UTC days it covers. A review created before the window counts
toward pauses only while it is still unknown.
All attempts are attributed to the review's creation day, including retries and
later usage collection; this is not a billing-date ledger. Totals show usage
coverage and mark missing attempts as partial. Expand the daily breakdown for
exact values; a dash means no reported usage, not zero. Refresh to update.

- [Trunk reviews](customer-guide.md#can-i-push-straight-to-main) use signed pushes to the protected default branch. The repository owner authorizes its writers to spend credits. No GitHub writer permissions are required for Quince beyond Checks write. Projectless reviewers get the same thread-bound source grant, using the two push endpoints. Snapshot reviews never request tests.
- Every five minutes Quince checks for missing pushes on the protected branch. It gives delayed webhooks another scan to arrive, waits for pending reviews and stops each recovered range before the next known push. Failed and cancelled ranges stay in history for manual rerun. Quince skips them during recovery without treating them as passes. An aggregate comparison doesn't certify intermediate commits. A reported reset or a change to a different protected default branch stops trunk and local reviews. Quince records **Trunk coverage interrupted** in review history. Disable and re-enable trunk reviews to start from the current protected tip.
- Snapshot evidence lives in the encrypted review ledger with a customer-scoped lookup index. Quince compares the merge-base and head trees under the same repository assignment and review instructions. It never chains separate results or reuses owner acceptance. Bump `contentVersion` when changing reviewer modes, validation or escalation policy outside the prompt. After changing the service account's model externally, reset the repository's trunk baseline to invalidate previous evidence.
- For repositories with PR reviews enabled, signed `opened`, `reopened`, `synchronize` and `ready_for_review` events enqueue
  non-draft PRs. `closed` and `converted_to_draft` are accepted; the live GitHub
  state check cancels closed/draft work, so delayed events cannot cancel a reopened
  PR. Other actions do not launch reviews. Delivery IDs deduplicate; an active, unapproved or unknown head cannot
  be enqueued again. GitHub's **Re-run** on the Quince check and **Re-run all
  checks** (a `check_suite` rerequest) both rerun the head's latest review; the
  suite's own checks name its PRs, so fork PRs rerun too.
  Explicit reruns use stored base/head SHAs and the current review scope, while
  reauthorising against current mappings/settings. Superseded heads do not execute.
- **Both** reviews the full PR diff without PR text or previous findings so the same change can reuse the review on the protected default branch.
- With **Pull requests**, a new head on a PR that already has a successful review is an incremental
  re-review: the job freezes that review's head and published findings, and the
  prompt asks for an in-depth review of the changes since, a re-check of each
  earlier finding and the complete set of findings for the PR. A force-push or
  rebase that drops the earlier head falls back to a full review. Explicit reruns
  always review the whole PR.
- Persist and atomically claim before dispatch. Two active reviews per service
  account, oldest queued first, and never two for one pull request: a newer head
  waits until its running review notices it is superseded and stops. Three host
  slots with FIFO waiters leave one for another account or an early second
  reviewer. At most 100 queued/running jobs per account. The shared App
  supports twenty installations, each with at most one hundred repository rows;
  an account stores at most twenty execution keys. Installations in one
  account share its two active reviews. No replicas: the
  service's existing process/volume lock remains required.
- Live PR state is checked before launch, every ten seconds during execution and
  before publication. Exact base/head comparisons select changed right-side lines.
  As in the source service, advancing the base does not invalidate a frozen review
  or trigger another paid review of the same head. A new head supersedes it.
  Missing patches cannot produce annotations; comparisons at GitHub's 300-file
  limit fail explicitly. Only the [selected findings](#escalation) determine
  the conclusion. A blocking severity
  yields `failure`, advisory findings `neutral`, none `success`. If findings are
  omitted, the free-form summary is replaced with an omission notice, matching
  the source check publisher so discarded claims do not remain in the summary.
  If the publication checkpoint fails, closing the check sends only a failure or
  cancellation message, never the findings; any computed result stays in history.
- Safe GitHub reads make up to three attempts. If GitHub times out, drops the
  connection or returns a server error before Quince tries to create a trunk
  check, Quince retries the same push after two minutes, then four minutes later.
  After that, rerun the failed review from history. Check creation/publication never
  automatically replays an ambiguous write. Definite HTTP rejections (such as
  401/403/422) fail the job without pausing the account; timeouts, transport errors
  and server errors remain ambiguous. Only an explicit terminal transient
  Amp result can continue the known thread, at most twice within the job timeout.
  Malformed/truncated streams or uncertain launches remain `unknown`. Cancellation
  signals the CLI; if remote cancellation cannot be confirmed, the outcome also
  remains unknown, marked stopped: recovery archives its threads and closes the
  check as cancelled without publishing any late answer. A job timeout is handled
  the same way, except that a saved first review can still publish alone. Any unknown outcome pauses new executions for that account,
  without occupying a host execution slot; other accounts keep running. Inspect
  GitHub and stop the external execution before acknowledging a rerun, or choose
  **Resolve without re-running** (also available when paused). Resolve records the
  owner's acknowledgement; it does not stop a remote orb or repair a GitHub check.
  GitHub reruns cannot acknowledge unknown outcomes. To close a check left open,
  use **Close GitHub check** on the failed or cancelled review: it reads the check
  and, only if GitHub still shows it in progress, closes it as cancelled without
  findings.
- To merge despite blocking findings, use **Accept findings** on that review with
  a short reason. It works only while the PR is still at the reviewed head: it
  turns the check `neutral`, which passes a required check, and its title and
  summary name who accepted the findings and why. The findings stay annotated on
  their lines. A new commit gets a normal review, which must be accepted again if
  it still blocks, and a rerun starts unaccepted. Only the dashboard owner
  can accept, as with reruns. The acceptance is saved as pending before GitHub
  is updated, and the update is sent once, even if the browser disconnects. If
  GitHub rejects it, the review can be accepted again. If GitHub's answer is
  lost, the review shows **Accepting** until maintenance reads the check back:
  a neutral check confirms the acceptance, and one still failing five minutes
  later releases it.
- On restart, Quince resumes tracking a review with a known check, reviewer
  threads and unchanged credentials. It reserves the same PR and host capacity
  before workers start. Other PRs can use spare capacity. It does not launch a
  new reviewer or reset the timeout. An uncertain launch, publication or
  missing binding still pauses the account. Recovery can requeue pre-dispatch work,
  discover an already-created check, or confirm a completed publication by its
  App, external ID, SHA and conclusion. It never guesses that an uncertain launch
  failed. SIGTERM detaches the pinned CLI from an orb thread, which keeps running
  remotely. A resumed review that reaches its deadline without a confirmed
  answer stops without publishing. After Amp accepts a stop, Quince keeps
  the slot until the next maintenance pass. If the thread still runs, Quince
  releases the slot and pauses the account for reconciliation. While the PR is still current, recovery
  waits for the recorded threads to stop, then publishes the
  first reviewer's final answer from `amp threads export` like a live review; a
  thread that ended without valid review JSON fails the job and closes its check.
  Once a PR is closed, draft or superseded instead, recovery archives each recorded thread that
  is still working, which stops its executor. When `amp threads export` then shows
  each thread idle, recovery closes its still-open check as cancelled (no findings)
  and the account resumes, normally within two maintenance passes. A launch
  that ended before Amp named its first reviewer's thread is looked up by its unique thread
  title (`Review owner/repo#N · <token>`, unique to the job and reviewer)
  in the execution account's thread list,
  a minute after the launch ended (or after recovery first sees a crashed one),
  reading up to ten pages. Found threads are recorded by reviewer and handled as above;
  a second reviewer's answer is never published as the first. When the
  list reaches back past the launch and has no first reviewer's thread, no review ran: the
  job fails, its check closes as a failure and the account resumes. Other
  persistently unknown jobs, such as an uncertain check creation or publication,
  need the owner.
  Check creation recovery is bounded to 1,000 checks for the commit.
- A failed finalization database write stops the worker and propagates through
  the service's supervised process. After storage is healthy, restart recovery
  handles the last durable checkpoint; the worker never silently leaves a review
  running while continuing to dispatch new work.
- Reconciliation runs every five minutes, at most 1,000 open PRs per mapped
  repository and ten new reviews per pass. It considers PRs updated between five
  minutes and seven days ago, and never repeats a known head. Older/missing events
  require a GitHub redelivery or a new PR event. Dependency errors leave the next
  pass to retry reads rather than manufacturing a successful review.
- A published review archives its threads and reads their usage straight after
  publication, before releasing its execution slot, so its orb stops billing;
  other outcomes wait for cleanup because their remote thread may still be working.
  Cleanup then processes up to twenty terminal records per minute. Successful archival
  and usage capture are persisted separately; failed archival retries on later
  passes. Amp limits usage reads to about 60 per hour per user, so a failed read
  retries after 15 minutes, 1, 2 and 4 hours; only then is usage recorded explicitly
  as unavailable, not as zero. Amp credits and
  provider list-price estimates are separate. The UI shows the latest 100 reviews
  plus the next unresolved outcome when older,
  linked checks/threads, frozen SHAs, findings, stage and errors; all history remains
  stored. Filters by configured repository, exact pull request number and status
  search all stored history and show the newest 100 matches. There is no retention
  deletion, historical pagination or spend budget yet.

## Inspect reviews from an agent

The standalone `/mcp` endpoint includes two read-only tools. They admit only the account owner’s own Amp threads and read only that account’s reviews. Private, thread-group-shared
and workspace-shared threads can read them, so workspace members who can open
such a thread see its review state, including findings on private repositories.
Public threads are refused.

- `list_reviews` takes optional exact `repository`, `number` and `status` filters
  (other statuses are refused) and returns the newest 100 matching reviews. It
  also returns `paused_by`, the unknown review that is stopping the account from
  starting others even when it is older than that page, and the account's
  `running` and `queued` counts.
- `get_review` takes a review ID and adds the combined summary and findings,
  each Amp thread with its archive state and usage,
  the check run ID and the job's settings. Both tools report `accepted` (who,
  why and when) once GitHub confirms the owner's acceptance of a blocking
  review's findings, and `accepting` while that confirmation is pending.

Both tools include `contributor` after the live PR check. Its `external` flag means the PR requires approval under the rule above, even if approval has already been granted. After the frozen comparison, `shadow_risk` records a routing experiment. It never starts a reviewer, enters the prompt or sets the check conclusion.

- `level` is `elevated` when a path matches a known area (`access`, `build`, `ci`, `dependencies`, `migrations`, `ownership` or `release`). `areas` lists the matches across both sides of renames, including files without patches. `normal` means no match, not proof of safety.
- `would_escalate` is true for external PRs with elevated risk. `primary_triggered` records whether the first review independently met the existing two-finding threshold. An absent value means unknown, including reused reviews.
- To count additional candidates, filter successful reviews for `would_escalate: true` and `primary_triggered: false`. This counts review attempts, not distinct PRs or billed launches. A large comparison may already have started a speculative review.

Times are RFC 3339 UTC. Costs report how many attempts recorded usage, so a
partial or missing total is visible; a thread's `credits_usd` is null until its
usage is recorded. Neither tool returns the PR body or any
credential. Resolving, accepting, rerunning, cancelling and closing checks stay
in the browser.

## Verify a signed review

Open a review, choose **Verify signature**, then **Download attestation**. Get the Ed25519 public key from **Verification details** on the expected account over a trusted connection. Pin that key. Don’t accept a replacement supplied alongside a report. The [offline verifier](reviews/verify.mjs) needs Node.js and no packages:

```sh
node docs/reviews/verify.mjs quince.pem review.json
node docs/reviews/verify.mjs quince.pem coverage.json original.json
```

The second command verifies both signatures and the link between statements. Exit zero means the signatures and supplied link check out. It does **not** mean approval or freshness. Check the repository ID, commits, policy and verdict yourself. For snapshot coverage, compare the two trees with `git rev-parse <merge-base>^{tree} <head>^{tree}`. Check Quince for superseding reviews. A local submission records the authenticated Amp user and their claim; only a hosted review records a Quince-run review. A no-change statement records identical trees. Neither coverage nor no-change represents a new reviewer run.

Quince stores a DSSE envelope with the encrypted review. Its in-toto v1 statement names the head commit and uses the Quince `https://quince.sh/attestations/review/v1` predicate. PR-only reviews include the frozen PR coordinates and any incremental starting head, and are never reusable. Snapshot reviews include the merge base and both trees. The result digest covers the stored summary and findings encoded as Go JSON. The source digest hashes the original signed payload bytes. The file excludes source code, finding text and private thread IDs, but includes repository metadata and, for local submissions, the submitter ID.

Each account has a separate encrypted signing seed. Keep it with the database and storage key during backups and transfers. The key ID is the SHA-256 fingerprint of the public key’s DER SubjectPublicKeyInfo. This is an account signature, not a GitHub or Sigstore publication. History from before signing remains unsigned and cannot satisfy reuse.

## Verify a release

Use **Main** or **Both**. The pilot supports one repository on the primary account. Set `QUINCE_RELEASE_REPOSITORY_ID` to its numeric GitHub ID and `QUINCE_RELEASE_TOKEN_SHA256` to the hex SHA-256 of a random bearer token (at least 32 characters, no trailing newline). Omit both to disable `GET /api/v1/release-evidence?from=SHA&to=SHA`. The token grants read access to signed metadata for that repository, including local submitter IDs. Keep bundles private.

Build `go build -o quince ./cmd/quince` from a trusted version matching the server policy. In a full Git checkout, pin the account public key as above, set `QUINCE_RELEASE_TOKEN` in the job's secrets and, if self-hosted, set `QUINCE_URL` to the HTTPS origin (default `https://quince.sh`). Set `REPO_ID` independently and use the deployed and candidate commits from trusted deployment state:

```sh
range="$DEPLOYED_SHA..$CANDIDATE_SHA"
quince verify -repo "$REPO_ID" -key review.pem "$range"
```

The report covers up to 256 consecutive trunk comparisons in the current tracking period. Both endpoints must be push boundaries. A multi-commit push covers the net change, not intermediate commits. Quince checks Git ancestry, both trees, signatures and the policy in the verifier (`-fail-on high` by default). It accepts complete hosted reviews, matching reuse and unchanged trees. Advisories pass. Blockers, local reports, omissions, gaps and superseded reviews fail. Rerun the affected trunk check for fresh hosted evidence.

On a trusted builder at the target commit, use a separate Ed25519 signing key (PKCS#8 PEM). Archive the resulting in-toto DSSE statement with the exact artifact. It binds the SHA-256 of the file or OCI manifest to the range, policy and embedded signed reviews. The builder vouches for the build: checking HEAD and tracked changes cannot establish which inputs produced the bytes. Use an isolated clean build and verify build provenance separately.

```sh
quince attest -repo "$REPO_ID" -key review.pem -artifact image.json \
  -signing-key private.pem "$range" > release.json
```

At deployment, pin the builder's public key (SubjectPublicKeyInfo PEM) independently. `gate` exits nonzero if verification fails, Quince is unreachable or the live evidence differs. Use `verify` with these same flags for offline inspection only. It cannot detect superseded results.

```sh
quince gate -repo "$REPO_ID" -key review.pem -artifact image.json \
  -builder-key builder.pem -bundle release.json "$range"
```

### Track production

**Deploys** shows the last reported commit, when Quince received the report and the latest production check snapshot. Choose a repository for push-level coverage and the last 20 successful reports in this tracking period. Rollbacks move the baseline even when the commit is older. Replays don’t add history. Quince doesn’t import past deployments or infer a rollout from a merge. A legacy baseline has no report time.

If the check snapshot is over five minutes old or the baseline changes, Quince waits for a fresh check. A gap in push history, a baseline inside a push or a range over 256 pushes can prevent a full comparison. Use the linked GitHub diff to inspect the endpoints. Coverage describes the current reviews, not what passed at deployment time.

Tracking is optional. With **Main** or **Both** enabled, open **Repositories → Edit → Track deployments**. Pick a dedicated bot from recent GitHub production deployments, or create a write-only CI token for this repository. The latter is shown once. Save it as `QUINCE_DEPLOY_TOKEN` in the trusted rollout job and copy the generated command. The first successful report establishes the baseline. **Stop tracking** revokes the reporter and clears the baseline. Turning off trunk reviews also disconnects dashboard reporters. No release evidence token is needed for this check.

Alternatively, for the primary repository with the evidence feed enabled, choose **one** server-managed reporter. This takes precedence over dashboard settings and cannot be edited in the browser.

- For a deployment script, set `QUINCE_DEPLOY_TOKEN_SHA256` on the server to the SHA-256 hex digest of a separate random token of at least 32 characters. Set `QUINCE_DEPLOY_TOKEN` only in the trusted rollout job. After confirming the rollout succeeded, run `quince deployed -repo "$REPO_ID" -sequence "$ROLLOUT_NUMBER" "$DEPLOYED_SHA"`. Use a full commit SHA and a positive sequence that increases with each rollout, even rollbacks. Repeating the same report is safe. Older or conflicting reports fail.
- For GitHub Deployments, set `QUINCE_DEPLOYER_ID` to the numeric GitHub user ID of a dedicated deployment bot. Grant the App **Deployments: read** and subscribe to **Deployment status**. Both the deployment and its successful status must come from that bot and name the `production` environment. Quince orders reports by status ID. Do not trust a shared bot that untrusted workflows can act as.

`quince deployed -repo "$REPO_ID"` prints the last reported SHA using `QUINCE_RELEASE_TOKEN`. Reports live in the repository's current trunk tracking period, separately for each reporter. Confirm the running commit when switching reporters or restarting trunk tracking. Publication alone never advances production. With tracking enabled, `attest` and `gate` reject ranges that don't start at the reported SHA. `verify` can still inspect historical ranges.

Quince refreshes **Quince / production** on the current protected branch tip about once a minute. Open the check to compare the tip with production or jump to a missing or blocked review. For a failed attempt, **Retry review** starts a new hosted review. Missing pushes use normal reconciliation. Pending reviews and an already deployed tip show as neutral. Older tips retain their last snapshot. Don't require this check for merging or use it as deployment authorization. Always confirm the running version independently and run `gate` on the exact artifact.

## Record a local review

The [Amp plugin](trunk/setup.md) uses `local_review_policy` and `record_local_review` in a private, single-user thread. Amp-linked owners use `/mcp` for any repository with trunk reviews enabled. GitHub signups use `/mcp/local/{installation}`, which exposes only those two tools. The installation selects the account. Only the Amp user named on the repository can submit through this endpoint. A blank ID allows no submissions. Quince checks the verified caller and current repository settings on both calls.

The plugin sends the commit and tree IDs, then records the separate reviewer thread ID and report against that policy. This trusts the submitting user, not a signed statement from the reviewer. Quince does not fetch the local code, control the developer's thread or collect its usage. Report text can contain code and can appear on GitHub when the change lands. A local receipt never satisfies a PR check.

Quince signs and publishes each local finding on its first line, even if the reviewer selected a range. For trunk, Quince checks GitHub’s trees, verifies that each first line changed and recomputes the verdict. It runs a hosted review if a finding starts outside the patch, the report needs escalation or it reaches the publication limit.
