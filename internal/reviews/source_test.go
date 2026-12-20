package reviews

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sync/semaphore"
)

func TestScopedCredential(t *testing.T) {
	s, _, _, _ := fixtureService(t, "user", &fakeAmp{}, &GitHub{}, semaphore.NewWeighted(1))
	s.SetSourceURL("https://quince.example/review-source")
	const valid = `{"actor":{"id":"user_sa_fixture","type":"user","scopes":["amp.api:threads:write","amp.api:threads.contents:read","amp.api:threads.meta:read","amp.api:threads.meta:write"]}}`
	for _, body := range []string{
		strings.Replace(valid, "user_sa_fixture", "user_personal", 1),
		strings.Replace(valid, `,"amp.api:threads.meta:write"`, "", 1),
		strings.Replace(valid, `]`, `,"extra"]`, 1),
	} {
		s.scoped.transport = reviewTransport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})
		if err := s.AddServiceKey(t.Context(), "review-bot", "amp_pat_fixture"); err == nil || s.ProjectlessAccount("review-bot") {
			t.Fatal("accepted invalid actor or permissions")
		}
	}
}

func TestReviewPack(t *testing.T) {
	repo, orb := t.TempDir(), t.TempDir()
	git := func(dir string, input []byte, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.org", "GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.org")
		cmd.Stdin = bytes.NewReader(input)
		b, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, b)
		}
		return strings.TrimSpace(string(b))
	}
	commit := func(value string) string {
		if err := os.WriteFile(filepath.Join(repo, "value"), []byte(value+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		git(repo, nil, "add", "value")
		git(repo, nil, "commit", "-qm", value)
		return git(repo, nil, "rev-parse", "HEAD")
	}
	git(repo, nil, "init", "-q")
	old := commit("historical-only")
	base := commit("before")
	commit("intermediate")
	head := commit("after")
	commit("unrelated-tip")
	pack, err := reviewPack(t.Context(), "file://"+repo, "fixture", base, head)
	if err != nil {
		t.Fatal(err)
	}
	git(orb, nil, "init", "-q")
	if err := os.WriteFile(filepath.Join(orb, ".git/shallow"), []byte(base+"\n"+head+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	git(orb, pack, "index-pack", "--stdin")
	if got, want := git(orb, nil, "diff", base, head), git(repo, nil, "diff", base, head); got != want || !strings.Contains(got, "+after") {
		t.Fatal(got)
	}
	if got := git(orb, nil, "cat-file", "--batch-all-objects", "--batch-check=%(objecttype) %(objectname)"); strings.Contains(got, old) || strings.Count(got, "commit ") != 2 {
		t.Fatal(got)
	}
	if got := git(orb, nil, "remote"); got != "" {
		t.Fatal(got)
	}
	t.Run("two restarts before download", func(t *testing.T) { testScopedRestart(t, repo, base, head, false, 0) })
	t.Run("terminal error after restart", func(t *testing.T) { testScopedRestart(t, repo, base, head, true, 0) })
	for _, status := range []int{403, 413} {
		t.Run(fmt.Sprintf("HTTP %d after restart", status), func(t *testing.T) { testScopedRestart(t, repo, base, head, false, status) })
	}
}

func testScopedRestart(t *testing.T, repo, base, head string, terminal bool, sourceStatus int) {
	ctx := t.Context()
	// Redirect only the fixture's Git transport, leaving the real fetch and pack intact.
	bin := t.TempDir()
	real, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	script := fmt.Sprintf("#!/bin/sh\nexec %q -c %q \"$@\"\n", real, "url.file://"+repo+".insteadOf=https://github.com/lox/repo.git")
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	f, gh := newGitHub(t)
	p := f.pulls["lox/repo"]
	p.Head.SHA = head
	f.pulls["lox/repo"] = p
	gh.Client = &http.Client{Transport: reviewTransport(func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "/compare/") {
			if !strings.HasSuffix(r.URL.Path, p.Base.SHA+"..."+head) {
				t.Fatal("wrong comparison")
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(fmt.Sprintf(`{"merge_base_commit":{"sha":%q},"files":[{"filename":"value","patch":"@@ -1 +1 @@\n-before\n+after"}]}`, base)))}, nil
		}
		return http.DefaultTransport.RoundTrip(r)
	})}
	a := fixtureApp(t, "lox")
	a.AmpKey = "amp_pat_fixture"
	a.Projects["lox/repo"] = Projectless
	s, st, _, _ := fixtureService(t, "user", &fakeAmp{}, gh, semaphore.NewWeighted(3))
	shutdown, stop := context.WithCancel(ctx)
	defer stop()
	var launches, archives int
	var received string
	var failedAt time.Time
	const actor = "user_sa_fixture"
	const endpoint = "https://quince.example/review-source"
	amp := httpAmp{sourceURL: endpoint, transport: reviewTransport(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Authorization") != "Bearer "+a.AmpKey || r.URL.Host != "ampcode.com" {
			t.Fatal("unexpected Amp authority")
		}
		status := 200
		var result any
		switch r.Method + " " + strings.TrimPrefix(r.URL.Path, "/api/v2/") {
		case "GET actor":
			result = map[string]any{"actor": map[string]any{"id": actor, "type": "user", "scopes": []string{"amp.api:threads:write", "amp.api:threads.contents:read", "amp.api:threads.meta:read", "amp.api:threads.meta:write"}}}
		case "POST threads":
			launches++
			status = 201
			var body map[string]string
			if json.NewDecoder(r.Body).Decode(&body) != nil || body["visibility"] != "private" || body["orbProvider"] != "builtin" || len(body) != 4 || !strings.Contains(body["message"], endpoint+"/"+history(t, s)[0].ID) || !strings.Contains(body["message"], base) || strings.Contains(body["message"], a.AmpKey) {
				t.Fatal("unexpected launch")
			}
			if !strings.Contains(body["message"], "User-Agent: Quince-Reviewer/1.0 (+https://quince.sh)") || !strings.Contains(body["message"], `"sourceError"`) {
				t.Fatal("missing source client identity or failure format")
			}
			result = map[string]any{"thread": map[string]string{"id": testThread}}
		case "GET threads/" + testThread + "/metadata":
			if !failedAt.IsZero() {
				result = map[string]any{"id": testThread, "agentState": map[string]any{"state": "error", "updatedAt": failedAt}}
				break
			}
			state := "idle"
			if received == "" && (sourceStatus == 0 || shutdown.Err() == nil) {
				stop()
				state = "working"
			}
			result = map[string]any{"id": testThread, "creatorUserID": actor, "agentState": map[string]string{"state": state}}
		case "GET threads/" + testThread + "/messages":
			text := fmt.Sprintf(`{"sourceReceipt":%q,"summary":"Reviewed","findings":[{"path":"value","startLine":1,"severity":"high","title":"Regression","message":"Changed value","suggestion":"Restore the original value"}]}`, received)
			if sourceStatus != 0 {
				text = fmt.Sprintf(`{"sourceError":%d,"summary":"untrusted","findings":[]}`, sourceStatus)
			}
			result = map[string]any{"messages": []any{
				map[string]any{"role": "user", "content": []any{map[string]string{"type": "text", "text": "Review"}}},
				map[string]any{"role": "user", "content": []any{map[string]string{"type": "tool_result"}}},
				map[string]any{"role": "assistant", "content": []any{map[string]string{"type": "text", "text": text}}},
			}}
		case "PATCH experimental/threads/" + testThread:
			archives++
			status = 204
		default:
			t.Fatal(r.Method, r.URL.Path)
		}
		data, _ := json.Marshal(result)
		return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(data))}, nil
	})}
	s.scoped = amp
	if err := s.Save(ctx, a); err != nil {
		t.Fatal(err)
	}
	deliver(t, s, a, p, "deploy", "pull_request", "opened", nil)
	if err := s.Step(shutdown); err != nil {
		t.Fatal(err)
	}
	j := history(t, s)[0]
	if j.Status != "unknown" || j.CheckID == 0 || len(j.Threads) != 1 || archives != 0 {
		t.Fatalf("interrupted: %s %s", j.Status, j.Error)
	}
	for range 2 {
		s, err = New(ctx, "user", st, &fakeAmp{}, gh, semaphore.NewWeighted(3))
		if err != nil {
			t.Fatal(err)
		}
		s.scoped = amp
		if got := history(t, s)[0]; got.Status != "running" || got.CheckID != j.CheckID {
			t.Fatal(got.Status, got.CheckID)
		}
	}
	download := func(user, thread string, want int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest("GET", endpoint+"/"+j.ID, nil)
		req.SetPathValue("job", j.ID)
		w := httptest.NewRecorder()
		s.ServeSource(w, req, user, thread)
		if w.Code != want || want != 200 && w.Body.Len() != 0 {
			t.Fatalf("source: %d want %d", w.Code, want)
		}
		return w
	}
	download(actor, "T-00000000-0000-0000-0000-000000000999", 403)
	download("user_sa_other", testThread, 403)
	failedAt = time.Now()
	if err := s.Maintain(ctx); err != nil || history(t, s)[0].Status != "running" || f.finished != 0 {
		t.Fatal("did not allow automatic retry", err)
	}
	if terminal || sourceStatus != 0 {
		failedAt = time.Time{}
		if terminal {
			failedAt = time.Now().Add(-2 * time.Minute)
		}
		if err := s.Maintain(ctx); err != nil {
			t.Fatal(err)
		}
		got := history(t, s)[0]
		if sourceStatus != 0 {
			if !strings.Contains(got.Error, fmt.Sprintf("HTTP %d", sourceStatus)) || strings.Contains(got.Error, "untrusted") {
				t.Fatal(got.Error)
			}
			t.Log(got.Error)
		}
		if got.Status != "failed" || got.Result != nil || f.finished != 1 || launches != 1 {
			t.Fatalf("status=%s finished=%d launches=%d", got.Status, f.finished, launches)
		}
		download(actor, testThread, 403)
		if err := s.Maintain(ctx); err != nil || archives != 1 {
			t.Fatal("missing archive", err, archives)
		}
		t.Logf("status=%s finished=%d launches=%d archives=%d", got.Status, f.finished, launches, archives)
		return
	}
	failedAt = time.Time{}
	received = receipt(a.AmpKey, "T-00000000-0000-0000-0000-000000000999")
	if answer, err := amp.Answer(ctx, a.AmpKey, testThread); !errors.Is(err, errReviewSource) || answer != "" {
		t.Fatal("accepted a different thread's receipt", err)
	}
	w := download(actor, testThread, 200)
	received = w.Header().Get("X-Quince-Receipt")
	if received == "" || !bytes.HasPrefix(w.Body.Bytes(), []byte("PACK")) {
		t.Fatal("missing receipt or pack")
	}
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	got := history(t, s)[0]
	if got.Status != "succeeded" || got.CheckID != j.CheckID || got.Conclusion != "failure" || len(got.Result.Findings) != 1 || launches != 1 || f.finished != 1 {
		t.Fatalf("%s %s %s launches=%d checks=%d", got.Status, got.Error, got.Conclusion, launches, f.finished)
	}
	download(actor, testThread, 403)
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if archives != 1 {
		t.Fatalf("archives=%d", archives)
	}
	t.Logf("launches=%d check=%d finished=%d conclusion=%s archives=%d", launches, j.CheckID, f.finished, got.Conclusion, archives)
}
