# Quince on ReviewBench

To publish a candidate, run a manual Buildkite build of the current `main` in `lox/quince` with `PUBLISH_REVIEWBENCH=1`. The check step must pass. Configure `QUINCE_GHCR_PUSH` for the Quince pipeline’s manual main builds with permission to publish `ghcr.io/lox/quince-reviewbench`. Branch builds test the image without publishing. A manual build does not deploy quince.sh.

Use the digest in the build annotation. Verify anonymous pull and test the candidate before submitting it. For Quince 1.0, coordinate the registration with the ReviewBench maintainers. Publishing an image does not change the leaderboard.

## Historical submission

[Registration #144](https://github.com/review-bench/ReviewBench/pull/144) merged as `lox-reviewbot`. Keep that name and the existing public image:

`ghcr.io/lox/amp-mcp-gateway-reviewbench@sha256:1439f72f65017907d076a558e7d7048c515014a4c7e02123d515179b6d75c782`

Exclude this digest from package cleanup. Use the [registered configuration](https://github.com/review-bench/ReviewBench/blob/main/agents/lox-reviewbot.json) (`reviewbot-v2`) with that image. The modes below apply to the new Quince image.

## Agent contract

[ReviewBench](https://review-bench.ai/) scores reviewers on 219 frozen public PRs.
A vendor supplies a `linux/amd64` image on `ghcr.io`, pinned by digest, that
follows its [agent contract](https://github.com/review-bench/ReviewBench/blob/main/AGENT_CONTRACT.md):
one container per PR, checkout at `/work/repo`, findings JSON at `$RB_OUT`, and
egress only to declared hosts. There is no GitHub App or API access.

[`cmd/reviewbench-agent`](../cmd/reviewbench-agent) runs the same review as the
service: the `quince` mode from [pinned-models.js](reviews/pinned-models.js),
the embedded methodology and severity rubric, `ParseResult` validation and
changed-line anchoring. Differences from production: the Amp CLI runs locally in
the container rather than in an orb (there is nothing to clone from), and the
prompt says the checkout is already at head. It fails the PR unless the thread
records plugin mode `quince` (locally run plugin modes report their base
mode, `medium`, in the stream, so the stream's label is not checked). Each finding's message is
`[severity] title: message Suggested fix: suggestion`.

The standard `pr.json` omits contributor facts, so the shared instructions show
`unknown` for both GitHub author association and PR source. To measure the
effect of real contributor context, copy the frozen Quince review's `contributor`
object into `pr.json`, for example `"contributor":{"association":"MEMBER","source":"fork"}`.
The adapter treats unrecognised values as `unknown` and never looks up live PRs.

Each reviewer can return up to 40 candidates within 512 KiB of JSON. Both modes
write at most 20 findings to the benchmark output, keeping the most severe.
The `mode` configuration label picks the reviewer. `quince` (the default)
is the first reviewer alone. `quince-pair` is what production runs: when the
first review finds two or more high or critical issues on changed lines, the
`quince-escalate` mode reviews the PR again. The adapter uses the same
[merge rules as production](reviews.md#escalation): it removes second-review
findings that overlap the first review, then keeps the 20 most severe findings
across both reviews, favoring the first on ties. The container's time limit
stands in for the production job timeout. If the second
reviewer fails or stalls, the first review is kept. Unlike production, the second
reviewer never starts early on large diffs, so paired runs can take longer.
Set `RB_AMP_LOG_FILE` to keep
the Amp CLI's log, for example when a run hangs.

## Build and try

```sh
docker build --platform linux/amd64 -f cmd/reviewbench-agent/Dockerfile -t quince-reviewbench .
# from a ReviewBench clone; spends Amp credits
scripts/try-agent.sh quince-reviewbench --pr 0 -e AMP_API_KEY
```

The key must belong to an account that may run `quince` threads. The agent
keeps the thread private and archives it after the last attempt. It shares the
service’s limit of three calls in one thread under one deadline. It retries
explicit transient failures after 5 then 20 seconds. If a completed answer fails
validation and a call remains, it asks once for corrected JSON without another
review. It never retries a truncated stream or accepts a different thread.

## Capture anchored candidates

For a separate judging pass, run the locally built image with capture enabled
from a ReviewBench checkout (spends Amp credits). For example:

```sh
key=DisciplinedSoftware_Codebase-Conversion_1-4b46d68c
capture="${TRY_AGENT_WORK:-$PWD/.try-agent}/out/$key/candidates.json"
scripts/try-agent.sh quince-reviewbench --set full --pr 9 -e AMP_API_KEY \
  -e RB_CONFIG_MODE=quince-pair -e RB_CAPTURE_CANDIDATES=1 &&
  jq -e '.findings | type == "array"' "$capture" >/dev/null &&
  mkdir -p candidates && cp "$capture" "candidates/$key.json"
```

Copy the file before rerunning that key: `try-agent.sh` clears its work output
and copies only `/work/out/findings.json` to `./findings/<key>.json`.
If capture fails, the agent logs a warning and still publishes the review.
The optional `/work/out/candidates.json` uses the same `pr`, `agent` and
`findings` format, with `producer` set to the reviewer mode. It lists all
anchored `quince` findings followed by any `quince-escalate`
findings, each in reviewer order. A skipped or failed reviewer contributes none.

Count a second finding as an overlap if its inclusive line range intersects
any first finding in the same file, even one missing from the published set.
Then compare the remaining findings with the published file by location and
message, counting duplicates and ignoring `producer`. Unmatched candidates
lost to the publication cap.

## Review presets

Use [ReviewBench 4055596](https://github.com/review-bench/ReviewBench/tree/4055596a2bfa9e933a086e5311116f8b1c2b118a).
`dev` selects the original 25 development PRs. Use `full` (219 PRs) for
comparisons with ReviewBench. For internal experiments, `standard` selects
the 215 PRs outside `stress`. We froze the [four stress cases](stress.json)
after they hit the 20-finding limit in the original Sol run. This split
depends on that result, so it is not an independent test set. Both subsets
retain full-manifest indices and reject missing or duplicate stress matches
before starting any reviews. List the cases offline:

```sh
python3 docs/reviewbench.py ../ReviewBench standard
python3 docs/reviewbench.py ../ReviewBench stress
```

At this revision the stress output should be:

```text
9 DisciplinedSoftware_Codebase-Conversion_1-4b46d68c
48 WhatIfWeDigDeeper_application-tracker_261-c1bdc879
111 hoangsonww_Claude-Code-Agent-Monitor_58-cd6b385a
195 tallclub_matimo_77-7e783139
```

To spend Amp credits, append `--run quince-reviewbench` with `AMP_API_KEY`
exported. Run from a fresh directory using absolute paths to the script and
checkout to keep `./findings` separate from other runs. This runs the image
built above in `quince-pair` mode and stops on the first failure. Judging
is separate.

## Local scoring

To score locally, follow ReviewBench's
[offline evaluation](https://github.com/review-bench/ReviewBench/blob/main/docs/OFFLINE_EVAL.md)
with judge `claude-sonnet-5`. Its `models.json` example also needs
`"compat": { "forceAdaptiveThinking": true }` and `"maxTokens": 8192` (as in its
Harbor export); otherwise Anthropic rejects every judge call and the matcher
reports invalid JSON. Use `--concurrency 1` unless the Anthropic key allows more
concurrent connections.

## Public benchmarks

`/` and `/benchmarks` read compiled aggregates, never account history.
`internal/webui/quince-bench.json` is an exact copy of the
[23 December replay](https://github.com/lox/quince-bench/blob/2e9275dc68a9ea6a72ddbfc522c9e327f7c09419/results/2026-12-23/summary.json).
We replayed the saved reviews after fixing comment anchoring. `reviewedAt`
identifies the original reviewer code and `quince` the replay. We kept the
original costs and times. The [21 December baseline](https://github.com/lox/quince-bench/tree/2e9275dc68a9ea6a72ddbfc522c9e327f7c09419/results/2026-12-21/)
keeps its original scores.

`internal/webui/model-trial.json` holds the
[25-PR model trial](https://github.com/lox/quince-bench/blob/29c19a5963989a0fcb19891904b2c856f5331d29/results/README.md).
Each pair lists Fable before Neon. `weak` counts claims graded 0 or 1. The
trial uses a smaller sample, so keep it separate from the 137-PR table.

When refreshing the snapshot, pin `reportURL` to the same results revision.
Check the dates, second-review gains and seven-minute fallback against that
replay. Keep the default pair first: it supplies the homepage price, calculator
and blocking audit. Keep Fable before Neon in both score lists. Quince Bench
counts each known cause once across files. The 13 bugs on the failed PR count
as misses for every row.

The comparison shows the lower and higher judge totals for overall and
high-severity recall. Equal totals show once, even if the judges credited
different bugs. The expanded breakdown gives each judge’s scores and 95%
confidence interval for overall recall. For each judge and threshold, resample
whole repositories 20,000 times (seed 20261221) to calculate that interval.

### Cost and time per completed PR

Use the same 136 completed PRs for all five rows. Add the second review only
on PRs where the primary triggered it. Take the median of the summed durations
including setup and retries. The original baseline included the failed setup
in its timing; excluding it leaves both displayed Sol medians unchanged.

For the [cost column](https://quince.sh/benchmarks#reviewers), price the direct
reviewer calls, excluding benchmark coordination, judges, orbs and subscription
fees. We used the December 2026 standard API rates per million tokens below,
assuming 30-minute cache writes for [Sol](https://developers.openai.com/api/docs/models/gpt-6.2-sol)
and 5-minute writes for [Sonnet](https://platform.claude.com/docs/en/models/sonnet-5-6/overview).
No Sol request crossed 272,000 input tokens. Subscription charges of zero
aren’t a price estimate.

| Reviewer | Input ($2) | Cache reads ($0.10) | Cache writes ($2.50) | Output ($10) | Estimated USD |
| --- | ---: | ---: | ---: | ---: | ---: |
| Sol, 136 PRs | 0 | 146,997,955 | 12,415,389 | 574,806 | 51.486328 |
| Sonnet, 136 PRs | 4,168 | 198,291,203 | 13,429,242 | 2,230,243 | 75.7129913 |
| Sonnet after Sol, 43 of those PRs | 1,494 | 81,337,147 | 5,490,757 | 944,237 | 31.3059652 |

DeepSeek’s recorded Amp charges totalled $5.55 after Sol (43 PRs) and $4.88
after Sonnet (42 PRs). Divide each configuration’s total by 136 for `meanUSD`.
The [calculator](https://quince.sh/benchmarks#cost) rounds after multiplication:
100 × ($51.486328 + $5.55) ÷ 136 = $41.94. Group the default pair by lines
added plus deleted in the pinned manifest to refresh the size breakdown.
Keep per-PR receipts private.

### ReviewBench runs

The [comparison](https://quince.sh/benchmarks#reviewbench-snapshot) uses the full
219-PR local run and selected entries from the [ReviewBench leaderboard](https://review-bench.ai/).
The peer rows in `internal/webui/site.html` are a dated snapshot. Refresh them
and the date together using grounded scores, high severity and balanced F1.
Check that the corpus and scoring rules still match before updating. Keep the
single local run distinct from official three-run averages.

The older ReviewBench scores stay in a separate `benchmarks.json`. To reproduce them,
check out [the saved runs](https://github.com/lox/amp-mcp-gateway/tree/dce0da82d91123946e439c8536512b0d2f964599/docs/reviewbench)
with Git LFS and run the following from Quince. The exporter runs the pinned
scoreboard locally. It derives standard and stress results from the same
219 scored PRs, averaging precision and recall separately where defined
before calculating F1. When no finding matches a high-severity reference
in a subset, recall is zero and precision and F1 display as N/A. The
exporter does not start reviews or call a judge.

```sh
python3 -I docs/benchmark_snapshot.py ../amp-mcp-gateway/docs/reviewbench/scoreboard.py
```

When refreshing the snapshot, check the sample sizes, example, comparisons and
methodology in `internal/webui/site.html` against the same runs.
