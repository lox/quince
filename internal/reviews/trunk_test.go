package reviews

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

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
	f.pushResponse = func(path string) any {
		switch {
		case path == "":
			return map[string]any{"id": 44, "full_name": "lox/repo", "default_branch": "main"}
		case strings.HasPrefix(path, "/branches/"):
			ref := strings.TrimPrefix(path, "/branches/")
			return map[string]any{"name": ref, "protected": protected, "commit": map[string]string{"sha": git("rev-parse", ref)}}
		case strings.HasPrefix(path, "/git/commits/"):
			sha := strings.TrimPrefix(path, "/git/commits/")
			return map[string]any{"sha": sha, "tree": map[string]string{"sha": git("rev-parse", sha+"^{tree}")}}
		case strings.HasPrefix(path, "/compare/"):
			from, to, _ := strings.Cut(strings.TrimPrefix(path, "/compare/"), "...")
			merge := git("merge-base", from, to)
			return map[string]any{"status": "ahead", "merge_base_commit": map[string]string{"sha": merge}, "files": []any{map[string]string{"filename": "main.go", "patch": git("diff", merge, to, "--", "main.go")}}}
		}
		return nil
	}
	amp := &fakeAmp{execute: func(_ context.Context, _ string, j Job, onThread func(string) error) (string, error) {
		if !j.ContentOnly || j.Previous != nil || strings.Contains(prompt(j), "Frozen title") {
			t.Error("not a full snapshot review")
		}
		return `{"summary":"Issue","findings":[{"severity":"high","title":"Missing entry point","message":"Cannot build","suggestion":"Add main","path":"main.go","startLine":1}]}`, onThread(testThread)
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
	push(branch, "", candidate, "candidate")
	original := step()
	if original.Conclusion != "failure" || len(amp.modes) != 1 || !strings.HasPrefix(fmt.Sprint(f.checks[original.CheckID]["output"].(map[string]any)["summary"]), "Candidate: "+branch+"\n") {
		t.Fatal("candidate finding missing")
	}
	git("merge", "--squash", branch)
	git("commit", "-qm", "squashed")
	squash := git("rev-parse", "HEAD")
	push("main", base, squash, "landed")
	push("main", base, squash, "duplicate")
	s, err := New(ctx, "user", st, amp, gh, semaphore.NewWeighted(3))
	if err != nil {
		t.Fatal(err)
	}
	landed := step()
	if landed.ReusedFrom != original.ID || landed.Conclusion != "failure" || len(amp.modes) != 1 || len(history(t, s)) != 2 || len(landed.Threads) != 0 || !strings.Contains(fmt.Sprint(f.checks[landed.CheckID]["output"]), "Missing entry point") {
		t.Fatal("squash lost findings or ran again")
	}
	if err := s.Rerun(ctx, landed.ID, "manual", false); err != nil {
		t.Fatal(err)
	}
	if j := step(); j.ReusedFrom != "" || len(amp.modes) != 2 {
		t.Fatal("manual rerun reused")
	}
	git("commit", "-qm", "metadata", "--allow-empty")
	empty := git("rev-parse", "HEAD")
	s.Reconcile(ctx)
	if j := step(); !j.NoChange || j.BaseSHA != squash || len(amp.modes) != 2 {
		t.Fatal("missed empty push launched a reviewer")
	}
	git("rm", "main.go")
	git("commit", "-qm", "revert")
	revert := git("rev-parse", "HEAD")
	push("main", empty, revert, "reverse")
	if j := step(); j.ReusedFrom != "" || len(amp.modes) != 3 || j.Conclusion != "neutral" || j.ResultDigest != "" || !strings.Contains(j.Result.Summary, "main.go:1") {
		t.Fatal("reversed snapshots matched or an unchanged-line finding was silently dropped")
	}
	git("restore", "--source="+squash, "--staged", "--worktree", "main.go")
	git("commit", "-qm", "again")
	push("main", revert, git("rev-parse", "HEAD"), "again")
	if j := step(); j.ReusedFrom == "" || len(amp.modes) != 3 {
		t.Fatal("identical snapshots missed")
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
	// Content-only PRs use the actual merge base, never the title/body.
	r.SkipPR, r.ContentOnly = false, true
	if err := s.SaveIntegration(ctx, in, nil); err != nil {
		t.Fatal(err)
	}
	git("switch", "-qc", "feature")
	if err := os.WriteFile(dir+"/main.go", []byte("package main\nfunc main() {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	git("commit", "-qam", "feature")
	p.Base.SHA, p.Head.SHA = after, git("rev-parse", "HEAD")
	f.mu.Lock()
	f.pulls["lox/repo"] = p
	f.mu.Unlock()
	amp.execute = func(_ context.Context, _ string, j Job, onThread func(string) error) (string, error) {
		if strings.Contains(prompt(j), p.Title) || strings.Contains(sourcePrompt(j, "https://example.org"), p.Title) || j.Previous != nil {
			t.Error("PR metadata in snapshot review")
		}
		return `{"summary":"Clean","findings":[]}`, onThread(testThread)
	}
	deliver(t, s, a, p, "review", "pull_request", "opened", nil)
	pr := step()
	git("switch", "-q", "main")
	git("merge", "--ff-only", "feature")
	push("main", after, p.Head.SHA, "ff")
	ff := step()
	if ff.ReusedFrom != pr.ID || ff.Conclusion != "success" || len(amp.modes) != 6 {
		t.Fatal("fast-forward did not reuse PR")
	}
	// A failed manual rerun of a reused check must mask the older pass.
	if err := s.Rerun(ctx, ff.ID, "retry-review", false); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.rejectCreate = 422
	f.mu.Unlock()
	if err := s.Step(ctx); err != nil || history(t, s)[0].Status != store.ReviewFailed {
		t.Fatal("expected definite check rejection", err)
	}
	f.mu.Lock()
	f.rejectCreate = 0
	f.mu.Unlock()
	request := func(id string) Job {
		ref := "quince/review/" + after + "/" + id
		git("branch", ref, p.Head.SHA)
		push(ref, "", p.Head.SHA, id)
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
	if j := history(t, s)[0]; j.Status != store.ReviewFailed || j.Error != errGap.Error() || len(amp.modes) != 10 {
		t.Fatal("reviewed across a reset")
	}
}
