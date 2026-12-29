package reviews

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"ampcode.com/lox/quince/internal/store"
	"golang.org/x/sync/semaphore"
)

// Use real Git objects for the GitHub read endpoints. The existing fixture
// captures the check runs and the signed webhook goes through normal intake.
func TestTrunkReview(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", append([]string{"-c", "user.name=Test", "-c", "user.email=test@example.org", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %s", args, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q", "-b", "main")
	git("commit", "-qm", "base", "--allow-empty")
	base := git("rev-parse", "HEAD")
	branch := "quince/review/" + base + "/test"
	git("switch", "-qc", branch)
	git("commit", "-qm", "intermediate", "--allow-empty")
	if err := os.WriteFile(dir+"/main.go", []byte("package main\n"), 0600); err != nil {
		t.Fatal(err)
	}
	git("add", "main.go")
	git("commit", "-qm", "candidate")
	candidate := git("rev-parse", "HEAD")
	git("switch", "-q", "main")
	f, gh := newGitHub(t)
	protected := true
	defaultBranch := "main"
	f.pushResponse = func(path string) any {
		switch {
		case path == "/deployments":
			return []any{map[string]any{"environment": "production", "creator": map[string]any{"id": 77, "login": "deploy[bot]", "type": "Bot"}}}
		case path == "":
			return map[string]any{"id": 44, "full_name": "lox/repo", "default_branch": defaultBranch}
		case strings.HasPrefix(path, "/branches/"):
			ref := strings.TrimPrefix(path, "/branches/")
			return map[string]any{"name": ref, "protected": protected, "commit": map[string]string{"sha": git("rev-parse", ref)}}
		case strings.HasPrefix(path, "/git/commits/"):
			sha := strings.TrimPrefix(path, "/git/commits/")
			return map[string]any{"sha": sha, "tree": map[string]string{"sha": git("rev-parse", sha+"^{tree}")}}
		case strings.HasPrefix(path, "/compare/"):
			from, to, _ := strings.Cut(strings.TrimPrefix(path, "/compare/"), "...")
			merge := git("merge-base", from, to)
			var commits []map[string]string
			for _, sha := range strings.Fields(git("rev-list", "--reverse", from+".."+to)) {
				commits = append(commits, map[string]string{"sha": sha})
			}
			return map[string]any{"status": "ahead", "merge_base_commit": map[string]string{"sha": merge}, "commits": commits, "total_commits": len(commits), "files": []any{map[string]string{"filename": "main.go", "patch": git("diff", merge, to, "--", "main.go")}}}
		}
		return nil
	}
	const issue = `{"summary":"Issue","findings":[{"severity":"high","title":"Missing entry point","message":"Cannot build","suggestion":"Add main","path":"main.go","startLine":1}]}`
	amp := &fakeAmp{execute: func(_ context.Context, _ string, j Job, onThread func(string) error) (string, error) {
		if !j.ContentOnly || j.Previous != nil || strings.Contains(prompt(j), "Frozen title") {
			t.Error("not a full snapshot review")
		}
		return issue, onThread(testThread)
	}}
	s, st, _, _ := fixtureService(t, "user", amp, gh, semaphore.NewWeighted(3))
	a := fixtureApp(t, "lox")
	a.TimeoutMinutes = 30 // Leave room for escalation on the recovered push.
	if err := s.Save(ctx, a); err != nil {
		t.Fatal(err)
	}
	p := fixturePull("lox/repo", 44)
	push := func(ref, before, after, id string) {
		t.Helper()
		if code := deliver(t, s, a, p, id, "push", "", func(v map[string]any) {
			v["ref"], v["before"], v["after"], v["created"] = "refs/heads/"+ref, before, after, ref != "main"
			v["head_commit"] = map[string]string{"id": after, "message": git("log", "-1", "--format=%s", after)}
		}); code != 202 {
			t.Fatalf("push %d", code)
		}
	}
	push(branch, "", candidate, "disabled")
	in := s.Configuration().Integrations[a.ID]
	r := &in.Installations[0].Repositories[0]
	r.Trunk, r.SkipPR = true, true
	protected = false
	if err := s.SaveIntegration(ctx, in, nil); err == nil {
		t.Fatal("unprotected branch accepted")
	}
	protected = true
	if err := s.SaveIntegration(ctx, in, nil); err != nil {
		t.Fatal(err)
	}
	deliver(t, s, a, p, "pr", "pull_request", "opened", nil)
	push("feature", "", candidate, "ignored")
	push(branch, "", candidate, "old-candidate-branch")
	if len(history(t, s)) != 0 {
		t.Fatal("unexpected review")
	}
	step := func() Job {
		t.Helper()
		if err := s.Step(ctx); err != nil {
			t.Fatal(err)
		}
		j := history(t, s)[0]
		if j.Status != store.ReviewSucceeded {
			t.Fatalf("%s: %s %s", j, j.Status, j.Error)
		}
		check := f.checks[j.CheckID]
		name := "Quince"
		if j.Kind != "" {
			name += " / " + j.Kind
		}
		if check["head_sha"] != j.HeadSHA || check["conclusion"] != j.Conclusion || check["name"] != name {
			t.Fatalf("wrong check: %v", check)
		}
		t.Logf("%s: %s, reused=%t, Amp launches=%d", j, j.Conclusion, j.ReusedFrom != "", len(amp.modes))
		return j
	}
	snapshot := LocalSnapshot{Repository: "lox/repo", BaseSHA: base, HeadSHA: candidate, BaseTree: git("rev-parse", base+"^{tree}"), HeadTree: git("rev-parse", candidate+"^{tree}")}
	caller := LocalCaller{UserID: "user", ThreadID: testThread}
	if _, err := s.LocalReviewPolicy(ctx, LocalCaller{UserID: "other", ThreadID: testThread}, snapshot); err == nil {
		t.Fatal("accepted a local review from another user")
	}
	policy, err := s.LocalReviewPolicy(ctx, caller, snapshot)
	if err != nil || policy.FailOn != "high" || !strings.Contains(policy.Instructions, "Use static inspection only") {
		t.Fatal("local policy", err)
	}
	// Only the first line of the local range is in the GitHub patch.
	ranged := strings.Replace(issue, `"startLine":1`, `"startLine":1,"endLine":2`, 1)
	local := LocalReview{LocalSnapshot: snapshot, ThreadID: "T-00000000-0000-0000-0000-000000000789", Policy: policy.Policy, Result: ranged}
	original, err := s.RecordLocalReview(ctx, caller, local)
	if err != nil || original.Conclusion != "failure" || !original.Reusable || len(f.checks) != 0 || len(amp.modes) != 0 {
		t.Fatal("local receipt", original, err)
	}
	if err := s.Rerun(ctx, original.ID, "rerun-local", false); err == nil {
		t.Fatal("submitted local commit to hosted reviewer")
	}
	git("merge", "--squash", branch)
	git("commit", "-qm", "squashed")
	squash := git("rev-parse", "HEAD")
	push("main", base, squash, "landed")
	push("main", base, squash, "duplicate")
	s, err = New(ctx, "user", st, amp, gh, semaphore.NewWeighted(3))
	if err != nil {
		t.Fatal(err)
	}
	landed := step()
	if len(landed.Result.Findings) != 1 || landed.Result.Findings[0].EndLine != 1 || len(amp.modes) != 0 {
		t.Fatal("local range extending past the patch should reuse its changed start line")
	}
	localJob, err := s.Review(ctx, original.ID)
	if err != nil {
		t.Fatal(err)
	}
	submission, ok := s.VerifyAttestation(localJob)
	if !ok || submission.Claim != "local-submission" || submission.Submitter != caller.UserID || submission.HeadTree != snapshot.HeadTree {
		t.Fatal("lost local submission across restart")
	}
	coverage, ok := s.VerifyAttestation(landed)
	if !ok || coverage.Claim != "coverage" || coverage.SourceID != original.ID || coverage.SourceDigest != localJob.AttestationDigest() || coverage.Verdict != "failure" || coverage.ResultDigest != submission.ResultDigest || coverage.HeadCommit != squash {
		t.Fatal("squash needs its own signed link to the blocking submission")
	}
	published := fmt.Sprint(f.checks[landed.CheckID]["output"])
	if landed.ReusedFrom != original.ID || landed.LocalThread != local.ThreadID || landed.Conclusion != "failure" || len(amp.modes) != 0 || len(history(t, s)) != 2 || len(landed.Threads) != 0 || !strings.Contains(published, "Missing entry point") || !strings.Contains(published, "Trusted local Amp review") {
		t.Fatal("squash lost findings or ran again")
	}
	if err := s.Rerun(ctx, landed.ID, "manual", false); err != nil {
		t.Fatal(err)
	}
	if j := step(); j.ReusedFrom != "" || j.LocalThread != "" || len(amp.modes) != 1 {
		t.Fatal("manual rerun reused")
	}
	// A new receipt for the same comparison cannot be anchored on GitHub.
	// It masks the earlier answer, forcing a fresh review on the next match.
	policy, err = s.LocalReviewPolicy(ctx, caller, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	local.ThreadID, local.Policy, local.Result = "T-00000000-0000-0000-0000-000000000790", policy.Policy, strings.Replace(issue, "main.go", "unrelated.go", 1)
	if _, err := s.RecordLocalReview(ctx, caller, local); err != nil {
		t.Fatal(err)
	}
	git("commit", "-qm", "metadata", "--allow-empty")
	empty := git("rev-parse", "HEAD")
	s.Reconcile(ctx)
	if history(t, s)[0].HeadSHA == empty {
		t.Error("recovered before allowing a delivery interval")
	}
	s.Reconcile(ctx)
	if j := step(); !j.NoChange || j.BaseSHA != squash || len(amp.modes) != 1 {
		t.Fatal("missed empty push launched a reviewer")
	} else if claim, ok := s.VerifyAttestation(j); !ok || claim.Claim != "no-change" || claim.Reusable {
		t.Fatal("empty push must not claim a review")
	}
	git("rm", "main.go")
	git("commit", "-qm", "revert")
	revert := git("rev-parse", "HEAD")
	push("main", empty, revert, "reverse")
	if j := step(); j.ReusedFrom != "" || len(amp.modes) != 2 || j.Conclusion != "neutral" || j.ResultDigest != "" || !strings.Contains(j.Result.Summary, "main.go:1") {
		t.Fatal("reversed snapshots matched or an unchanged-line finding was silently dropped")
	} else if !strings.Contains(j.Result.Summary, "Issue") || !strings.Contains(fmt.Sprint(f.checks[j.CheckID]["output"]), "Issue") {
		t.Error("lost reviewer summary")
	}
	git("restore", "--source="+squash, "--staged", "--worktree", "main.go")
	git("commit", "-qm", "again")
	push("main", revert, git("rev-parse", "HEAD"), "again")
	if j := step(); j.ReusedFrom != "" || len(amp.modes) != 3 {
		t.Fatal("reused unanchorable local findings")
	}
	// Deliver the newer push first. Its final tree matches the earlier
	// squash exactly, but it starts from a different snapshot.
	before := git("rev-parse", "HEAD")
	if err := os.WriteFile(dir+"/other", []byte("unrelated"), 0600); err != nil {
		t.Fatal(err)
	}
	git("add", "other")
	git("commit", "-qm", "advance main")
	moved := git("rev-parse", "HEAD")
	git("rm", "other")
	git("commit", "-qm", "same endpoint")
	after := git("rev-parse", "HEAD")
	push("main", moved, after, "second")
	if j := step(); j.ReusedFrom != "" || j.HeadTree != landed.HeadTree || j.BaseTree == landed.BaseTree || len(amp.modes) != 4 {
		t.Fatal("reused a different base")
	}
	push("main", before, moved, "first")
	if j := step(); j.HeadSHA != moved || len(amp.modes) != 5 {
		t.Fatal("later fast-forward displaced earlier push")
	}
	s.Reconcile(ctx)
	if j := history(t, s)[0]; j.Status != store.ReviewSucceeded {
		t.Fatal("duplicate after reconciliation")
	}
	// Both scopes enabled: review the full PR from its merge base for reuse on trunk.
	r.SkipPR = false
	if err := s.SaveIntegration(ctx, in, nil); err != nil {
		t.Fatal(err)
	}
	git("switch", "-qc", "feature")
	if err := os.WriteFile(dir+"/main.go", []byte("package main\nfunc main() {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	git("commit", "-qam", "feature")
	p.Base.SHA, p.Head.SHA = after, git("rev-parse", "HEAD")
	cleanReview := func(base, head, thread string) LocalReceipt {
		t.Helper()
		input := LocalSnapshot{Repository: "lox/repo", BaseSHA: base, HeadSHA: head, BaseTree: git("rev-parse", base+"^{tree}"), HeadTree: git("rev-parse", head+"^{tree}")}
		policy, err := s.LocalReviewPolicy(ctx, caller, input)
		if err != nil {
			t.Fatal(err)
		}
		receipt, err := s.RecordLocalReview(ctx, caller, LocalReview{LocalSnapshot: input, ThreadID: thread, Policy: policy.Policy, Result: `{"summary":"Clean","findings":[]}`})
		if err != nil || !receipt.Reusable || receipt.Conclusion != "success" {
			t.Fatal(receipt, err)
		}
		return receipt
	}
	cleanReview(after, p.Head.SHA, "T-00000000-0000-0000-0000-000000000791")
	f.mu.Lock()
	f.pulls["lox/repo"] = p
	f.mu.Unlock()
	amp.execute = func(_ context.Context, _ string, j Job, onThread func(string) error) (string, error) {
		if strings.Contains(prompt(j), p.Title) || strings.Contains(sourcePrompt(j), p.Title) || j.Previous != nil {
			t.Error("PR metadata in snapshot review")
		}
		return `{"summary":"Clean","findings":[]}`, onThread(testThread)
	}
	deliver(t, s, a, p, "review", "pull_request", "opened", nil)
	pr := step()
	if pr.Contributor == nil || pr.ShadowRisk == nil || strings.Contains(instructions(pr), "GitHub author association") || pr.PolicyDigest != SnapshotPolicyDigest(pr.FailOn) {
		t.Fatal("PR shadow metadata missing or changed snapshot policy")
	}
	if pr.ReusedFrom != "" || len(amp.modes) != 6 {
		t.Fatal("local receipt satisfied a PR check")
	}
	git("switch", "-q", "main")
	git("merge", "--ff-only", "feature")
	_, reporterRevision := s.Snapshot()
	if _, err := s.SetReporter(ctx, "lox/repo", 44, reporterRevision, "77"); err != nil {
		t.Fatal(err)
	}
	production := func(conclusion, text string) map[string]any {
		t.Helper()
		if err := s.refreshProduction(ctx); err != nil {
			t.Fatal(err)
		}
		var found map[string]any
		for _, c := range f.checks {
			if c["name"] != productionCheck {
				continue
			}
			if found != nil || c["head_sha"] != p.Head.SHA || c["conclusion"] != conclusion || !strings.Contains(fmt.Sprint(c["output"]), text) {
				t.Fatalf("want %s %s, got %v", conclusion, text, c)
			}
			found = c
		}
		if found == nil {
			t.Fatal("no production check")
		}
		t.Log(conclusion, found["output"])
		return found
	}
	deploy := func(seq, actor int, env, state, sha string) int {
		return deliver(t, s, a, p, fmt.Sprint("deployment-", seq), "deployment_status", "created", func(v map[string]any) {
			v["deployment"] = map[string]any{"environment": "production", "sha": sha, "creator": map[string]int{"id": 77}}
			v["deployment_status"] = map[string]any{"id": seq, "state": state, "environment": env, "creator": map[string]int{"id": actor}}
		})
	}
	deploy(10, 78, "production", "success", after)
	deploy(11, 77, "preview", "success", after)
	deploy(12, 77, "production", "failure", after)
	production("action_required", "unknown")
	if deploy(13, 77, "production", "success", after) != 202 {
		t.Fatal("deployment not accepted")
	}
	production("action_required", "Missing review")
	s.TrackProduction(44, 77)
	production("action_required", "unknown")
	if deploy(13, 77, "production", "success", after) != 202 {
		t.Fatal("managed reporter not accepted")
	}
	push("main", after, p.Head.SHA, "ff")
	production("neutral", "Reviewing")
	ff := step()
	production("success", "1 from PRs")
	writes := f.concludes
	production("success", "1 from PRs")
	if f.concludes != writes {
		t.Fatal("unchanged readiness republished")
	}
	report := func() DeployReport {
		t.Helper()
		reports, err := s.Deploys(ctx, "lox/repo")
		if err != nil || len(reports) != 1 {
			t.Fatal("expected one deployment report", err)
		}
		r := reports[0]
		t.Logf("report #%d: %d pushes, %d need attention, %d deployments", r.Current.Sequence, len(r.Changes), r.Attention, len(r.History))
		return r
	}
	if r := report(); len(r.Changes) != 1 || r.Changes[0].PR != p.Number || !r.Changes[0].Covered || r.Changes[0].Title != "feature" {
		t.Fatal("missing signed PR coverage", r)
	}
	deploy(14, 77, "production", "success", p.Head.SHA)
	if r := report(); r.Tip != "" || r.Current.SHA != p.Head.SHA {
		t.Fatal("stale coverage after deployment", r)
	}
	deploy(13, 77, "production", "success", after)
	production("neutral", "Already in production")
	if r := report(); r.Tip != r.Current.SHA || len(r.Changes) != 0 || len(r.History) != 2 {
		t.Fatal("expected deployed tip", r)
	}
	if _, err := s.ReleaseEvidence(ctx, 44, after, ff.HeadSHA, true); err == nil {
		t.Fatal("accepted old baseline after rollout")
	}
	if _, err := s.ReleaseEvidence(ctx, 44, after, ff.HeadSHA, false); err != nil {
		t.Fatal("lost historical range", err)
	}
	deploy(15, 77, "production", "success", after)
	deploy(15, 77, "production", "success", after)
	deploy(16, 77, "production", "failure", p.Head.SHA)
	production("success", "1 from PRs")
	if r := report(); len(r.Changes) != 1 || len(r.History) != 3 || r.History[0].From != p.Head.SHA || r.History[0].Label != "Rollback" || r.Current.SHA != after {
		t.Fatal("rollback did not restore coverage", r)
	}
	deploy(16, 77, "production", "success", before)
	if err := s.refreshProduction(ctx); err != nil {
		t.Fatal(err)
	}
	if r := report(); len(r.Changes) != 3 || r.Changes[0].PR != p.Number || r.Changes[1].Covered || r.Changes[2].Head != moved || r.Attention != 2 {
		t.Fatal("expected PR and two outdated push reviews", r)
	}
	deploy(17, 77, "production", "success", after)
	decision, ok := s.VerifyAttestation(pr)
	if !ok || decision.Claim != "hosted-review" || decision.PullRequest != p.Number || decision.BaseTree != ff.BaseTree {
		t.Fatal("missing signed PR review")
	}
	covered, ok := s.VerifyAttestation(ff)
	if !ok || covered.SourceDigest != pr.AttestationDigest() || covered.SourceID != pr.ID || covered.PolicyDigest != decision.PolicyDigest {
		t.Fatal("missing signed PR coverage")
	}
	if ff.ReusedFrom != pr.ID || ff.Conclusion != "success" || len(amp.modes) != 6 {
		t.Fatal("fast-forward did not reuse PR")
	}
	chain, err := s.ReleaseEvidence(ctx, 44, after, ff.HeadSHA, true)
	if err != nil || len(chain) != 1 || chain[0].Original == nil {
		t.Fatal("missing release evidence", err)
	}
	claim, source, err := chain[0].Verify(s.signingKey.Public().(ed25519.PublicKey), 44, "high")
	if err != nil || claim.ID != ff.ID || source.ID != pr.ID {
		t.Fatal("wrong release source", err)
	}
	for _, id := range []int64{45, 0} {
		if _, err := s.ReleaseEvidence(ctx, id, after, ff.HeadSHA, true); err == nil {
			t.Fatal("cross-repository release")
		}
	}
	// A valid result digest alone must not authorize reuse. Corrupt only the
	// signature, then submit the same comparison through a different PR.
	originalSig := pr.Attestation.Signatures[0].Sig
	pr.Attestation.Signatures[0].Sig = strings.Repeat("A", 86) + "=="
	if err := s.update(ctx, &pr); err != nil {
		t.Fatal(err)
	}
	probe := pr
	probe.Number++
	probe.Attestation, probe.Result, probe.ResultDigest = nil, nil, ""
	session, err := gh.session(ctx, a, pr.Repository)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.resolveEvidence(ctx, session, &probe, nil); err != nil || probe.ReusedFrom != "" || probe.Result != nil {
		t.Fatal("reused a result with an invalid signature", err)
	}
	pr.Attestation.Signatures[0].Sig = originalSig
	if err := s.update(ctx, &pr); err != nil {
		t.Fatal(err)
	}
	if err := s.resolveEvidence(ctx, session, &probe, nil); err != nil || probe.ReusedFrom != pr.ID {
		t.Fatal("valid signature did not restore reuse", err)
	}
	// A failed manual rerun of a reused check must mask the older pass.
	if err := s.Rerun(ctx, ff.ID, "retry-review", false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReleaseEvidence(ctx, 44, after, ff.HeadSHA, true); err == nil {
		t.Fatal("pending rerun left old approval live")
	}
	f.mu.Lock()
	f.rejectCreate = 422
	f.mu.Unlock()
	if err := s.Step(ctx); err != nil || history(t, s)[0].Status != store.ReviewFailed {
		t.Fatal("expected definite check rejection", err)
	}
	if _, err := s.ReleaseEvidence(ctx, 44, after, ff.HeadSHA, true); err == nil {
		t.Fatal("failed rerun left old approval live")
	}
	f.mu.Lock()
	f.rejectCreate = 0
	f.mu.Unlock()
	failedCheck := production("action_required", "Review failed")
	button := failedCheck["actions"].([]any)[0].(map[string]any)
	clickRetry := func(id string) int {
		return deliver(t, s, a, p, id, "check_run", "requested_action", func(v map[string]any) {
			v["check_run"] = failedCheck
			v["requested_action"] = button
		})
	}
	deploy(18, 77, "production", "success", after)
	if clickRetry("stale") != 409 {
		t.Fatal("stale button accepted")
	}
	failedCheck = production("action_required", "Review failed")
	button = failedCheck["actions"].([]any)[0].(map[string]any)
	if clickRetry("retry") != 202 || clickRetry("duplicate") != 409 {
		t.Fatal("expected exactly one retry")
	}
	production("neutral", "Reviewing")
	// Keep the failed attempt as the latest outcome for the following recovery checks.
	f.mu.Lock()
	f.rejectCreate = 422
	f.mu.Unlock()
	if err := s.Step(ctx); err != nil || history(t, s)[0].Status != store.ReviewFailed {
		t.Fatal("retry did not run", err)
	}
	f.mu.Lock()
	f.rejectCreate = 0
	f.mu.Unlock()
	request := func(id string) Job {
		deliver(t, s, a, p, id, "pull_request", "reopened", nil)
		return step()
	}
	if j := request("after-failure"); j.ReusedFrom != "" || len(amp.modes) != 7 {
		t.Fatal("reused a superseded pass")
	}
	r.FailOn = "medium"
	if err := s.SaveIntegration(ctx, in, nil); err != nil {
		t.Fatal(err)
	}
	if j := request("after-policy-change"); j.ReusedFrom != "" || len(amp.modes) != 8 {
		t.Fatal("reused a different policy")
	}
	// Wait for a queued push. If check creation fails, leave that range
	// for manual retry and recover only the subsequent missed push.
	f.mu.Lock()
	delete(f.pulls, "lox/repo")
	f.rejectCreate = 422
	f.mu.Unlock()
	git("commit", "-qm", "queued", "--allow-empty")
	queued := git("rev-parse", "HEAD")
	push("main", p.Head.SHA, queued, "queued")
	if err := os.WriteFile(dir+"/main.go", []byte("package main\nfunc main() { println(1) }\n"), 0600); err != nil {
		t.Fatal(err)
	}
	git("commit", "-qam", "missed")
	s.Reconcile(ctx)
	if j := history(t, s)[0]; j.HeadSHA != queued {
		t.Errorf("recovery raced queued push: %s", j)
	}
	if err := s.Step(ctx); err != nil || history(t, s)[0].Status != store.ReviewFailed {
		t.Fatal("expected check rejection", err)
	}
	f.mu.Lock()
	f.rejectCreate = 0
	f.mu.Unlock()
	s.Reconcile(ctx)
	s.Reconcile(ctx)
	if j := history(t, s)[0]; j.BaseSHA != queued || j.HeadSHA != git("rev-parse", "HEAD") {
		t.Errorf("recovery included an earlier range: %s", j)
	}
	amp.byMode = func(_ context.Context, mode string, onThread func(string) error) (string, error) {
		if mode == EscalationMode {
			return `{"summary":"Second","findings":[{"severity":"high","title":"Second caller","message":"m","suggestion":"s","path":"other.go","startLine":5}]}`, onThread("T-00000000-0000-0000-0000-000000000456")
		}
		return `{"summary":"First","findings":[{"severity":"high","title":"A","message":"m","suggestion":"s","path":"main.go","startLine":2},{"severity":"high","title":"B","message":"m","suggestion":"s","path":"main.go","startLine":2},{"severity":"high","title":"First caller","message":"m","suggestion":"s","path":"caller.go","startLine":3}]}`, onThread(testThread)
	}
	j := step()
	output := fmt.Sprint(f.checks[j.CheckID]["output"])
	if j.Omitted != 2 || !strings.Contains(output, "First caller") || !strings.Contains(output, "Second caller") || len(amp.modes) != 10 {
		t.Fatalf("lost escalated findings: %s", output)
	}
	amp.byMode = nil
	commit := func(text string) string {
		t.Helper()
		if err := os.WriteFile(dir+"/main.go", []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		git("commit", "-qam", "local change")
		return git("rev-parse", "HEAD")
	}
	clean := commit("package main\nfunc main() { println(2) }\n")
	pass := cleanReview(j.HeadSHA, clean, "T-00000000-0000-0000-0000-000000000792")
	push("main", j.HeadSHA, clean, "local-ff")
	if got := step(); got.ReusedFrom != pass.ID || got.Conclusion != "success" || len(amp.modes) != 10 {
		t.Fatal("fast-forward ignored local pass")
	}
	preview := commit("package main\nfunc main() { println(3) }\n")
	cleanReview(clean, preview, "T-00000000-0000-0000-0000-000000000793")
	changed := commit("package main\nfunc main() { println(4) }\n")
	push("main", clean, changed, "edited-after-review")
	if got := step(); got.ReusedFrom != "" || len(amp.modes) != 11 {
		t.Fatal("local pass survived a change to the head tree")
	}
	middle := commit("package main\nfunc main() { println(5) }\n")
	tip := commit("package main\nfunc main() { println(6) }\n")
	s.Reconcile(ctx)
	s.Reconcile(ctx)
	aggregate := history(t, s)[0]
	if aggregate.BaseSHA != changed || aggregate.HeadSHA != tip || aggregate.Event != "reconcile.trunk" {
		t.Fatal("expected aggregate recovery")
	}
	push("main", changed, middle, "late-first")
	push("main", middle, tip, "late-second")
	if history(t, s)[0].ID != aggregate.ID {
		t.Fatal("late webhooks overlapped recovered range")
	}
	step()
	s.Reconcile(ctx)
	next := commit("package main\nfunc main() { println(7) }\n")
	known := commit("package main\nfunc main() { println(8) }\n")
	last := commit("package main\nfunc main() { println(9) }\n")
	push("main", next, known, "isolated-middle")
	step()
	s.Reconcile(ctx)
	s.Reconcile(ctx)
	if got := step(); got.BaseSHA != tip || got.HeadSHA != next || len(amp.modes) != 14 {
		t.Fatal("recovery did not continue from the aggregate tip")
	}
	s.Reconcile(ctx)
	s.Reconcile(ctx)
	if got := step(); got.BaseSHA != known || got.HeadSHA != last || len(amp.modes) != 15 {
		t.Fatal("recovery overlapped the delivered middle push")
	}
	s.Reconcile(ctx)
	retryHead := commit("package main\nfunc main() { println(10) }\n")
	push("main", last, retryHead, "outage")
	f.mu.Lock()
	f.branchUnavailable = true
	f.mu.Unlock()
	if err := s.Step(ctx); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.branchUnavailable = false
	f.mu.Unlock()
	retry := history(t, s)[0]
	if retry.Status != store.ReviewQueued || retry.CheckID != 0 || len(amp.modes) != 15 {
		t.Fatalf("lost push during branch lookup outage: %s %s", retry.Status, retry.Error)
	}
	s.Reconcile(ctx)
	resolved, _ := s.config.resolve(a.ID, retry.InstallationID, retry.Repository)
	if cursor, err := s.cursor(ctx, resolved); err != nil || cursor != last {
		t.Fatal("advanced past an unverified push", cursor, err)
	}
	git("commit", "-qm", "independent push", "--allow-empty")
	nextHead := git("rev-parse", "HEAD")
	push("main", retryHead, nextHead, "during-outage")
	if got := step(); got.HeadSHA != nextHead || !got.NoChange || len(amp.modes) != 15 {
		t.Fatal("waiting push blocked the next review")
	}
	if err := s.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Review(ctx, retry.ID); err != nil || got.Attempts != 1 || got.Status != store.ReviewQueued {
		t.Fatal("retried before the delay elapsed", err)
	}
	advance := func(j Job, delay time.Duration) {
		t.Helper()
		if j.RetryAt < time.Unix(0, j.Attempted).Add(delay).Unix() || j.RetryAt > time.Now().Add(delay).Unix() {
			t.Fatalf("expected %s retry delay, got retry at %d", delay, j.RetryAt)
		}
		j.RetryAt = time.Now().Unix() - 1
		if err := s.update(ctx, &j); err != nil {
			t.Fatal(err)
		}
	}
	advance(retry, 2*time.Minute)
	if err := s.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Review(ctx, retry.ID); err != nil || got.Status != store.ReviewSucceeded || got.RetryAt != 0 || got.Attempts != 2 || len(amp.modes) != 16 {
		t.Fatal("expected one review after GitHub recovered")
	}
	finalHead := commit("package main\nfunc main() { println(11) }\n")
	push("main", nextHead, finalHead, "persistent-outage")
	f.mu.Lock()
	f.onToken = func() bool { return true }
	f.mu.Unlock()
	for i, want := range []string{store.ReviewQueued, store.ReviewQueued, store.ReviewFailed} {
		if err := s.Step(ctx); err != nil {
			t.Fatal(err)
		}
		got := history(t, s)[0]
		if got.Status != want || got.Attempts != i+1 || got.CheckID != 0 || len(amp.modes) != 16 {
			t.Fatalf("unexpected outage attempt %d: %s %s", i+1, got.Status, got.Error)
		}
		if want == store.ReviewQueued {
			advance(got, []time.Duration{2 * time.Minute, 4 * time.Minute}[i])
		}
	}
	f.mu.Lock()
	f.onToken = nil
	f.mu.Unlock()
	if code := deliver(t, s, a, p, "reset", "push", "", func(v map[string]any) { v["forced"], v["ref"], v["after"] = true, "refs/heads/main", base }); code != 202 {
		t.Fatal(code)
	}
	if j := history(t, s)[0]; j.Error != errGap.Error() || j.CheckID != 0 {
		t.Fatal("missing reset warning")
	}
	push("main", base, p.Head.SHA, "gap")
	if err := s.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if j := history(t, s)[0]; j.Status != store.ReviewFailed || j.Error != errGap.Error() || len(amp.modes) != 16 {
		t.Fatal("reviewed across a reset")
	}
	// Start a fresh epoch and rename the default branch without moving HEAD.
	for _, enabled := range []bool{false, true} {
		r.Trunk = enabled
		if err := s.SaveIntegration(ctx, in, nil); err != nil {
			t.Fatal(err)
		}
	}
	count := len(history(t, s))
	git("branch", "-m", "trunk")
	defaultBranch = "trunk"
	s.Reconcile(ctx)
	s.Reconcile(ctx)
	rows := history(t, s)
	if len(rows) != count+1 || rows[0].Error != errGap.Error() || rows[0].HeadSHA != finalHead || len(amp.modes) != 16 {
		t.Fatal("expected one coverage warning after default branch rename")
	}
	if _, err := s.LocalReviewPolicy(ctx, caller, snapshot); err != errGap {
		t.Fatal("local reviews still enabled after rename", err)
	}
}
