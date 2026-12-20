package reviews

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"golang.org/x/sync/semaphore"
)

const scopedProject = "019be013-5e1d-78ca-a580-b6aea4fc7083"
const idleReview = `{"id":"` + testThread + `","creatorUserID":"bot","projectID":"` + scopedProject + `","stats":{"userMessageCount":1},"agentState":{"state":"idle"},"repositories":[{"url":"https://github.com/lox/repo"}]}`
const actorJSON = `{"actor":{"type":"user","id":"bot","scopes":["amp.api:threads:write","amp.api:threads.contents:read","amp.api:threads.meta:write","amp.api:threads.meta:read"]}}`

func ampResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}

func TestScopedReview(t *testing.T) {
	f, gh := newGitHub(t)
	legacy := &fakeAmp{}
	s, _, _, _ := fixtureService(t, "owner", legacy, gh, semaphore.NewWeighted(1))
	a := fixtureApp(t, "lox")
	a.AmpKey, a.Projects["lox/repo"] = "amp_pat_fixture", scopedProject
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	p := fixturePull("lox/repo", 44)
	f.pulls["lox/repo"] = p
	creates, archives := 0, 0
	s.scoped.transport = reviewTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme != "https" || r.URL.Host != "ampcode.com" || r.Header.Get("Authorization") != "Bearer amp_pat_fixture" {
			t.Fatal("wrong destination or credential")
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v2/actor":
			return ampResponse(200, actorJSON), nil
		case "POST /api/v2/threads":
			creates++
			var req struct{ Project, Model, Visibility, OrbSandbox, OrbProvider, Message string }
			if json.NewDecoder(r.Body).Decode(&req) != nil || req.Project != scopedProject || req.Model != "quince" || req.Visibility != "private" || req.OrbSandbox != "isolated" || req.OrbProvider != "builtin" || !strings.Contains(req.Message, p.Head.SHA) || strings.Contains(req.Message, a.AmpKey) {
				t.Fatal("unsafe launch")
			}
			return ampResponse(201, `{"thread":{"id":"`+testThread+`","model":"quince"}}`), nil
		case "GET /api/v2/threads/" + testThread + "/metadata":
			return ampResponse(200, idleReview), nil
		case "GET /api/v2/threads/" + testThread + "/messages":
			if r.URL.Query().Get("cursor") != "a+b" {
				return ampResponse(200, `{"messages":[{"role":"user"}],"nextCursor":"a+b"}`), nil
			}
			return ampResponse(200, `{"messages":[{"role":"assistant","state":{"type":"complete","stopReason":"end_turn"},"content":[{"type":"text","text":"{\"summary\":\"Scoped review\",\"findings\":[]}"}]}]}`), nil
		case "PATCH /api/v2/experimental/threads/" + testThread:
			var patch struct{ Archived bool }
			if json.NewDecoder(r.Body).Decode(&patch) != nil || !patch.Archived {
				t.Fatal("not archived")
			}
			archives++
			return ampResponse(204, ""), nil
		}
		t.Fatalf("unexpected Amp request %s", r.URL.Path)
		return nil, nil
	})
	if deliver(t, s, a, p, "scoped", "pull_request", "opened", nil) != 202 {
		t.Fatal("intake")
	}
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	j := history(t, s)[0]
	if j.Status != "succeeded" || j.Result.Summary != "Scoped review" || f.checks[j.CheckID]["conclusion"] != "success" || creates != 1 || archives != 1 || len(legacy.modes)+len(legacy.keys) != 0 {
		t.Fatalf("review: %s %s", j.Status, j.Error)
	}
	if th := j.Threads[0]; !th.Archived || th.Usage != nil || th.UsageError == "" || th.UsageAttempts != 0 {
		t.Fatalf("cleanup: %+v", th)
	}
}

func TestScopedLostEscalationPausesWithoutReplay(t *testing.T) {
	f, gh := newGitHub(t)
	s, _, _, _ := fixtureService(t, "owner", &fakeAmp{}, gh, semaphore.NewWeighted(2))
	a := fixtureApp(t, "lox")
	a.AmpKey, a.TimeoutMinutes = "amp_pat_fixture", 30
	if err := s.Save(t.Context(), a); err == nil {
		t.Fatal("accepted mutable project name")
	}
	a.Projects["lox/repo"] = scopedProject
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	p := fixturePull("lox/repo", 44)
	f.pulls["lox/repo"] = p
	answer, _ := json.Marshal(fullAnswer(t, true))
	creates := 0
	s.scoped.transport = reviewTransport(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/api/v2/actor":
			return ampResponse(200, actorJSON), nil
		case "/api/v2/threads":
			creates++
			if creates == 1 {
				return ampResponse(201, `{"thread":{"id":"`+testThread+`","model":"quince"}}`), nil
			}
			var body struct{ Model string }
			if json.NewDecoder(r.Body).Decode(&body) != nil || body.Model != EscalationMode {
				t.Error("expected escalation")
			}
			return ampResponse(503, ""), nil
		case "/api/v2/threads/" + testThread + "/metadata":
			return ampResponse(200, idleReview), nil
		case "/api/v2/threads/" + testThread + "/messages":
			return ampResponse(200, `{"messages":[{"role":"assistant","state":{"type":"complete","stopReason":"end_turn"},"content":[{"type":"text","text":`+string(answer)+`}]}]}`), nil
		}
		t.Errorf("unexpected request %s", r.URL.Path)
		return ampResponse(400, ""), nil
	})
	if deliver(t, s, a, p, "lost", "pull_request", "opened", nil) != 202 {
		t.Fatal("intake")
	}
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := s.clean(t.Context(), history(t, s)[0]); err != nil {
		t.Fatal(err)
	}
	j := history(t, s)[0]
	if j.Status != "unknown" || j.Phase != "escalating" || creates != 2 || f.finished != 0 {
		t.Fatalf("status %s phase %s creates %d finished %d", j.Status, j.Phase, creates, f.finished)
	}
}

func TestScopedLaunchFailure(t *testing.T) {
	for _, status := range []int{201, 302, 403, 503} {
		calls := 0
		api := httpAmp{transport: reviewTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			resp := ampResponse(status, "secret diagnostic")
			resp.Header.Set("Location", "https://other.ampcode.com/")
			return resp, nil
		})}
		_, err := api.Execute(t.Context(), "amp_pat_fixture", ReviewMode, Job{Project: scopedProject, Visibility: "private"}, nil, nil)
		if calls != 1 || err == nil || strings.Contains(err.Error(), "secret") || errors.Is(err, errAmbiguous) != (status != 403) {
			t.Fatalf("status %d calls %d err %v", status, calls, err)
		}
	}
}

func TestScopedPermissions(t *testing.T) {
	for _, actor := range []string{
		strings.Replace(actorJSON, `"amp.api:threads.meta:write",`, "", 1),
		strings.Replace(actorJSON, `[`, `["amp.git:write",`, 1),
		strings.Replace(actorJSON, `"user"`, `"m2m"`, 1),
	} {
		api := httpAmp{transport: reviewTransport(func(r *http.Request) (*http.Response, error) {
			if r.Method != "GET" || r.URL.Path != "/api/v2/actor" {
				t.Fatal("unexpected preflight")
			}
			return ampResponse(200, actor), nil
		})}
		if api.Project(t.Context(), "amp_pat_fixture", scopedProject) == nil {
			t.Fatal("accepted incorrect actor or scopes")
		}
	}
}

func TestScopedRecoveryRejectsUnrelatedAnswer(t *testing.T) {
	for _, change := range [][2]string{{testThread, "other"}, {scopedProject, "other"}, {"lox/repo", "another/repo"}, {"idle", "working"}, {`"userMessageCount":1`, `"userMessageCount":2`}} {
		api := httpAmp{transport: reviewTransport(func(r *http.Request) (*http.Response, error) {
			if !strings.HasSuffix(r.URL.Path, "/metadata") {
				t.Fatalf("read untrusted messages for %q", change)
			}
			return ampResponse(200, strings.Replace(idleReview, change[0], change[1], 1)), nil
		})}
		if _, err := api.Answer(t.Context(), "amp_pat_fixture", testThread, Job{Project: scopedProject, Repository: "lox/repo"}); err == nil {
			t.Fatalf("accepted %q", change)
		}
	}
}

func TestScopedCancellationDuringLaunch(t *testing.T) {
	for _, cause := range []error{errStopped, errTimedOut, context.Canceled} {
		ctx, cancel := context.WithCancelCause(t.Context())
		var recorded, archived bool
		api := httpAmp{transport: reviewTransport(func(r *http.Request) (*http.Response, error) {
			if r.Method == "POST" {
				cancel(cause)
				if r.Context().Err() != nil {
					t.Fatal("lost launch response")
				}
				return ampResponse(201, `{"thread":{"id":"`+testThread+`","model":"quince"}}`), nil
			}
			if r.Method != "PATCH" || !strings.HasSuffix(r.URL.Path, testThread) || r.Context().Err() != nil {
				t.Fatal("unexpected cleanup")
			}
			archived = true
			return ampResponse(204, ""), nil
		})}
		_, err := api.Execute(ctx, "amp_pat_fixture", ReviewMode, Job{Project: scopedProject, Visibility: "private"}, func(id string) error { recorded = id == testThread; return ctx.Err() }, nil)
		if !errors.Is(err, errAmbiguous) || !recorded || archived != (cause != context.Canceled) {
			t.Fatalf("cause %v recorded %v archived %v err %v", cause, recorded, archived, err)
		}
	}
}
