package gateway

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"ampcode.com/lox/quince/internal/browserauth"
	"ampcode.com/lox/quince/internal/reviews"
	"ampcode.com/lox/quince/internal/store"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/sync/semaphore"
)

func TestReviewsBrowserAuthorizationAndSecretRetention(t *testing.T) {
	g, st := fixture(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	private := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	in := reviews.Integration{ID: "lox", AppID: 1, PrivateKey: private, WebhookSecret: "long-enough-fake-hook-secret", Settings: reviews.Settings{FailOn: "high", Visibility: "private", TimeoutMinutes: 30}, Installations: []reviews.Installation{{ID: 11, Owner: "lox", ExecutionCredential: "bot", Repositories: []reviews.Repository{{Name: "lox/repo", Project: "lox/repo"}}}}}
	raw, err := json.Marshal(reviews.Configuration{Version: 3, Integrations: map[string]reviews.Integration{"lox": in}, Credentials: map[string]string{"bot": "fake-execution-key"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveToken(t.Context(), store.KeyReviewsConfig, raw); err != nil {
		t.Fatal(err)
	}
	g.Reviews, err = reviews.New(t.Context(), g.cfg.AmpUserID, st, reviews.CLI{Binary: "/nonexistent"}, &reviews.GitHub{}, semaphore.NewWeighted(4))
	if err != nil {
		t.Fatal(err)
	}
	h, cookie := adminUI(t, g)
	values := url.Values{"private_key": {private}, "app_id": {"2"}}
	for _, path := range []string{"/connections?replace=bot", "/settings", "/repositories", "/integrations/reviews/unknown/rerun", "/integrations/reviews/unknown/cancel", "/integrations/reviews/unknown/close-check", "/integrations/reviews/unknown/accept", "/integrations/reviews/lox/pending/approve", "/integrations/reviews/lox/pending/ignore"} {
		if w := formRequest(h, nil, "POST", path, values); w.Code != http.StatusSeeOther {
			t.Fatalf("anonymous %s: %d", path, w.Code)
		}
		r := httptest.NewRequest("POST", path, strings.NewReader(values.Encode()))
		r.AddCookie(cookie)
		r.Header.Set("Origin", "https://attacker.example")
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("CSRF %s: %d", path, w.Code)
		}
	}
	if w := formRequest(h, cookie, "POST", "/integrations/reviews", values); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("legacy credential mutation: %d", w.Code)
	}
	for _, query := range []string{"", "?app=lox", "?repo=lox%2Frepo&pr=1"} {
		legacy := formRequest(h, cookie, "GET", "/integrations/reviews"+query, nil)
		if legacy.Code != http.StatusPermanentRedirect || legacy.Header().Get("Location") != "/"+query {
			t.Fatalf("old bookmark %q: %d %s", query, legacy.Code, legacy.Header().Get("Location"))
		}
	}
	for _, path := range []string{"/", "/?new=1", "/dashboard?app=lox", "/?app=lox"} {
		w := formRequest(h, cookie, "GET", path, nil)
		body := w.Body.String()
		if w.Code != http.StatusOK || !strings.Contains(body, "Review history</h2>") || strings.Contains(body, "private_key") || strings.Contains(body, "Add integration") || strings.Contains(body, "fake-execution-key") || strings.Contains(body, private) {
			t.Fatalf("editor or secrets exposed at %s", path)
		}
	}
	// Filters normalize "#1" to an exact number and ignore unconfigured values.
	w := formRequest(h, cookie, "GET", "/?repo=LOX/repo&pr=%231&status=bogus", nil)
	if body := w.Body.String(); w.Code != http.StatusOK || !strings.Contains(body, `<option value="lox/repo" selected>`) || !strings.Contains(body, `name="pr" inputmode="numeric" pattern="#?[0-9]+" placeholder="Exact number" value="1"`) || strings.Contains(body, `<option value="bogus"`) || strings.Contains(body, `" selected>queued`) || !strings.Contains(body, "No reviews match these filters.") {
		t.Fatal("history filter not parsed")
	}
	if body := formRequest(h, cookie, "GET", "/?repo=lox/repo&pr=1", nil).Body.String(); !strings.Contains(body, `href="/?pr=1&amp;repo=lox%2Frepo">Refresh`) {
		t.Fatal("refresh dropped the active filters")
	}
	if body := formRequest(h, cookie, "GET", "/?repo=acme/other", nil).Body.String(); strings.Contains(body, " selected>acme/other") || strings.Contains(body, "No reviews match") {
		t.Fatal("unconfigured repository applied as a filter")
	}
	if w := formRequest(h, cookie, "POST", "/integrations/reviews/import", nil); w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("history import is still exposed over HTTP: %d", w.Code)
	}
}

func TestReviewRerunReturnsToPullHistory(t *testing.T) {
	g, st := fixture(t)
	config := reviews.Configuration{Version: 2, Credentials: map[string]string{}, Integrations: map[string]reviews.Integration{
		"app": {ID: "app", Enabled: true, Installations: []reviews.Installation{
			{ID: 11, OwnerID: 22, Owner: "lox", Repositories: []reviews.Repository{{ID: 33, Name: "lox/repo", Project: "lox/repo", Enabled: true}}},
		}},
	}}
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveToken(t.Context(), "reviews/config/v1", raw); err != nil {
		t.Fatal(err)
	}
	g.Reviews, err = reviews.New(t.Context(), g.cfg.AmpUserID, st, reviews.CLI{Binary: "/nonexistent"}, &reviews.GitHub{}, semaphore.NewWeighted(4))
	if err != nil {
		t.Fatal(err)
	}
	j := reviews.Job{ID: "cancelled-review", App: "app", OwnerID: g.cfg.AmpUserID, InstallationID: 11, RepositoryID: 33,
		Repository: "lox/repo", Number: 119, Status: "cancelled", Delivery: "original", Created: time.Now().Add(-time.Hour).UnixNano(),
		BaseSHA: strings.Repeat("a", 40), HeadSHA: strings.Repeat("b", 40), Context: reviews.Context{Title: "A change", BaseRef: "main", HeadRef: "feature"}}
	// A different repository's PR with the same number must not appear after redirect.
	other := j
	other.ID, other.Delivery, other.Repository, other.RepositoryID = "other-review", "other", "acme/repo", 44
	for _, job := range []reviews.Job{j, other} {
		raw, err = json.Marshal(job)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.InsertReview(t.Context(), store.ReviewRecord{ID: job.ID, Scope: job.App, Delivery: job.Delivery,
			Head: digest([]any{job.RepositoryID, job.Number, job.HeadSHA}), Pull: digest([]any{job.RepositoryID, job.Number}),
			Status: job.Status, Created: job.Created, Payload: raw}, nil); err != nil {
			t.Fatal(err)
		}
	}
	h, cookie := adminUI(t, g)
	w := formRequest(h, cookie, "GET", "/?status=cancelled", nil)
	// Follow the rendered form, as a browser would, rather than constructing its URL.
	_, action, ok := strings.Cut(w.Body.String(), `action="/integrations/reviews/`+j.ID+`/rerun`)
	if !ok {
		t.Fatal("cancelled review has no rerun action")
	}
	suffix, _, _ := strings.Cut(action, `"`)
	w = formRequest(h, cookie, "POST", "/integrations/reviews/"+j.ID+"/rerun"+html.UnescapeString(suffix), nil)
	want := "/?pr=119&repo=lox%2Frepo#review-history"
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != want {
		t.Fatalf("rerun redirect: %d %q, want %q", w.Code, w.Header().Get("Location"), want)
	}
	redirect, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	// Browsers retain the fragment locally; it is not part of the HTTP request.
	w = formRequest(h, cookie, "GET", redirect.RequestURI(), nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `id="review-history"`) || !strings.Contains(w.Body.String(), "2 matching reviews") {
		t.Fatalf("rerun history did not show both attempts: %d %s", w.Code, w.Body.String())
	}
	jobs, err := g.Reviews.History(t.Context(), reviews.HistoryFilter{Repository: "lox/repo", Number: 119})
	if err != nil || len(jobs) != 2 || jobs[0].Status != "queued" || jobs[0].Context != j.Context {
		t.Fatalf("rerun did not queue the frozen review: %+v, %v", jobs, err)
	}
}

func TestReviewUsageOverview(t *testing.T) {
	for _, tc := range []struct {
		name  string
		usage reviews.DailyUsage
		want  []string
	}{
		{"empty", reviews.DailyUsage{}, []string{"No reviews requested in this period"}},
		{"missing", reviews.DailyUsage{Reviews: 2, Threads: 3}, []string{"No recorded costs yet", "Usage recorded for 0 / 3 attempts", "<strong>—</strong>"}},
		{"zero", reviews.DailyUsage{Reviews: 1, Threads: 1, Known: 1}, []string{"$0.0000", "Estimates for 0 / 1 attempts", "<strong>—</strong>"}},
		{"waits and pauses", reviews.DailyUsage{Reviews: 3, Passed: 2, Open: 1, Waited: 3, Ran: 2, Queued: 6 * time.Minute, Running: 30 * time.Minute, MaxQueued: 4 * time.Minute, Pauses: 2, Paused: 90 * time.Minute}, []string{"<strong>2m</strong>", "Longest 4m", "<strong>15m</strong>", "<strong>2×</strong>", "1h30m in total", "<td>1h30m · 2×</td>"}},
		{"pause only", reviews.DailyUsage{Paused: time.Hour}, []string{"1h in total", "Queue paused"}},
		{"partial", reviews.DailyUsage{Reviews: 3, Threads: 4, Known: 2, Estimates: 1, Credits: .375, ProviderEstimate: 1.5}, []string{"$0.3750 (partial)", "$1.5000 (partial)", "Usage recorded for 2 / 4 attempts", "<strong>3</strong>"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			days := make([]reviews.DailyUsage, 30)
			days[4] = tc.usage
			for i := range days {
				days[i].Date = time.Date(2026, 10, 17+i, 0, 0, 0, 0, time.UTC)
			}
			var body strings.Builder
			if err := page.ExecuteTemplate(&body, "reviews", map[string]any{"ReviewUsage": days}); err != nil {
				t.Fatal(err)
			}
			for _, want := range append(tc.want, "17 Oct 2026", "15 Nov 2026") {
				if !strings.Contains(body.String(), want) {
					t.Fatalf("missing %q", want)
				}
			}
			if strings.Contains(body.String(), "NaN") || strings.Contains(body.String(), "ZgotmplZ") {
				t.Fatal("invalid chart coordinates")
			}
		})
	}
}

func TestReviewHistorySeparatesQueueTime(t *testing.T) {
	created := time.Date(2026, 11, 15, 8, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name    string
		started time.Duration
		want    string
	}{
		{"waited behind another review", 150 * time.Second, "2m30s queued"},
		{"picked up by the next poll", 3 * time.Second, ""},
		{"recorded before start times", -1, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := reviews.Job{Status: "succeeded", Conclusion: "success", Result: &reviews.Result{}, Created: created.UnixNano(), Completed: created.Add(400 * time.Second).Unix()}
			if tc.started >= 0 {
				j.Started = created.Add(tc.started).UnixNano()
			}
			var body strings.Builder
			if err := page.ExecuteTemplate(&body, "reviews", map[string]any{"ReviewJobs": []reviews.Job{j}}); err != nil {
				t.Fatal(err)
			}
			_, summary, _ := strings.Cut(body.String(), `<summary class="review-summary">`)
			summary, _, _ = strings.Cut(summary, "</summary>")
			if !strings.Contains(summary, "6m40s") || (tc.want == "") == strings.Contains(summary, "queued") || !strings.Contains(summary, tc.want) {
				t.Fatalf("want total 6m40s and %q: %s", tc.want, summary)
			}
		})
	}
}

func TestReviewThreadShowsStreamUsageWithBilledUsage(t *testing.T) {
	j := reviews.Job{Status: "succeeded", Threads: []reviews.Thread{
		{ID: "T-00000000-0000-0000-0000-000000000001", Usage: &reviews.Usage{CostUSD: .02}, Stream: &reviews.StreamUsage{InputTokens: 1079070, OutputTokens: 5409, Turns: 13}},
		{ID: "T-00000000-0000-0000-0000-000000000002", Usage: &reviews.Usage{CostUSD: .25, ProviderEstimateUSD: new(1.5)}},
		{ID: "T-00000000-0000-0000-0000-000000000003", Stream: &reviews.StreamUsage{InputTokens: 900, OutputTokens: 7, Turns: 2}},
	}}
	var body strings.Builder
	if err := page.ExecuteTemplate(&body, "reviews", map[string]any{"ReviewJobs": []reviews.Job{j}}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Amp credits: $0.0200 · Provider estimate: not reported · stream reported 1079070 input and 5409 output tokens over 13 turns",
		"Amp credits: $0.2500 · Provider estimate: $1.5000",
		"Usage pending · stream reported 900 input and 7 output tokens over 2 turns",
		"https://ampcode.com/threads/T-00000000-0000-0000-0000-000000000001",
	} {
		if !strings.Contains(body.String(), want) {
			t.Fatalf("missing %q", want)
		}
	}
}

func TestLocalReviewHistory(t *testing.T) {
	j := reviews.Job{ID: "local-1", Kind: "local", Repository: "example/repo", HeadSHA: "abcdef0", BaseSHA: "0123456", Status: "succeeded", Conclusion: "failure", LocalThread: "T-example", Result: &reviews.Result{Summary: "Missing guard"}}
	var body strings.Builder
	if err := page.ExecuteTemplate(&body, "review-history", map[string]any{"ReviewJobs": []reviews.Job{j}}); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"Trusted local review", "https://ampcode.com/threads/T-example", "Missing guard", "Blocking issues", "abcdef0"} {
		if !strings.Contains(body.String(), text) {
			t.Errorf("local review missing %q", text)
		}
	}
	for _, text := range []string{"github.com", "GitHub check", "method=\"post\"", "Re-run", "Amp account", "Usage pending", "$0", "#0"} {
		if strings.Contains(body.String(), text) {
			t.Errorf("local review showed %q", text)
		}
	}
}

func TestBranchReviewHistory(t *testing.T) {
	const kind = "trunk"
	for _, reused := range []bool{true, false} {
		j := reviews.Job{ID: "review-2", Kind: kind, Repository: "example/repo", HeadSHA: "abcdef0", BaseSHA: "0123456", Status: "succeeded", Context: reviews.Context{BaseRef: "main"}}
		want := []string{j.String(), "main", "example/repo/compare/0123456..abcdef0", "Re-run frozen review"}
		if reused {
			j.ReusedFrom = "review-1"
			j.LocalThread = "T-local"
			want = append(want, "review-1", "Reused local review", "https://ampcode.com/threads/T-local")
		} else {
			j.NoChange = true
			want = append(want, "No changes")
		}
		var body strings.Builder
		if err := page.ExecuteTemplate(&body, "reviews", map[string]any{"ReviewJobs": []reviews.Job{j}}); err != nil {
			t.Fatal(err)
		}
		for _, text := range want {
			if !strings.Contains(body.String(), text) {
				t.Errorf("%s missing %q", kind, text)
			}
		}
		for _, text := range []string{"#0", "/pull/0", "pr=0"} {
			if strings.Contains(body.String(), text) {
				t.Errorf("%s showed %q", kind, text)
			}
		}
		m := summarizeReview(j)
		if m.Kind != kind || m.BaseRef != "main" || m.BaseSHA != j.BaseSHA || m.ReusedFrom != j.ReusedFrom || m.NoChange != j.NoChange {
			t.Fatalf("MCP summary: %+v", m)
		}
	}
}

func TestReviewHistoryAtAGlance(t *testing.T) {
	created := time.Date(2026, 11, 15, 8, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		job  reviews.Job
		want []string
	}{
		{"blocking, multiple attempts", reviews.Job{Status: "succeeded", Conclusion: "failure", Result: &reviews.Result{Findings: []reviews.Finding{{Severity: "high"}, {Severity: "medium"}, {Severity: "medium"}}}, Threads: []reviews.Thread{{Usage: &reviews.Usage{CostUSD: .125, ProviderEstimateUSD: new(1.5)}}, {Usage: &reviews.Usage{CostUSD: .375, ProviderEstimateUSD: new(2.25)}}}}, []string{"Blocking issues", "1 high", "2 medium", "$0.5000", "Est. $3.7500"}},
		{"advisory, partial usage", reviews.Job{Status: "succeeded", Conclusion: "neutral", Result: &reviews.Result{Findings: []reviews.Finding{{Severity: "low"}}}, Threads: []reviews.Thread{{Usage: &reviews.Usage{CostUSD: .25, ProviderEstimateUSD: new(1.5)}}, {}}}, []string{"Advisory issues", "1 low", "$0.2500 (partial)", "Est. $1.5000 (partial)"}},
		{"zero is known", reviews.Job{Status: "succeeded", Conclusion: "success", Result: &reviews.Result{}, Threads: []reviews.Thread{{Usage: &reviews.Usage{}}}}, []string{"Passed", "$0.0000", "Est. Not reported"}},
		{"pending is not zero", reviews.Job{Status: "unknown", Threads: []reviews.Thread{{}}}, []string{"unknown", "Pending", "Est. Pending", "review-findings\">—"}},
		{"failed usage is not zero", reviews.Job{Status: "failed", Threads: []reviews.Thread{{UsageError: "unavailable"}}}, []string{"Review failed", "Unavailable"}},
		{"queued before thread creation", reviews.Job{Status: "queued"}, []string{"Pending", "Est. Pending"}},
		{"combined findings", reviews.Job{Status: "succeeded", Conclusion: "failure", Result: &reviews.Result{Findings: []reviews.Finding{{Severity: "high"}, {Severity: "high"}, {Severity: "low"}}}, Escalation: &reviews.Escalation{Added: 1}}, []string{"Blocking issues", "2 high", "1 low"}},
		{"internal failure leaves the published outcome", reviews.Job{Status: "succeeded", Conclusion: "failure", Result: &reviews.Result{}, Escalation: &reviews.Escalation{Error: "Amp mode mismatch"}}, []string{"Blocking issues"}},
		{"unfinished findings stay internal", reviews.Job{Status: "running", Phase: "escalating", Conclusion: "failure", Result: &reviews.Result{Summary: "provisional", Findings: []reviews.Finding{{Severity: "high"}}}}, []string{"review-findings\">—"}},
		{"retry before next thread", reviews.Job{Status: "running", Threads: []reviews.Thread{{Usage: &reviews.Usage{CostUSD: .25, ProviderEstimateUSD: new(1.5)}}}}, []string{"$0.2500 (partial)", "Est. $1.5000 (partial)"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := tc.job
			j.Repository, j.Number, j.Context.Title = "example/repo", 42, "Fix <unsafe> lifecycle"
			j.Created, j.Completed = created.UnixNano(), created.Add(203*time.Second).Unix()
			if j.Status == "queued" || j.Status == "running" {
				j.Completed = 0
			} else {
				tc.want = append(tc.want, "3m23s")
			}
			var body strings.Builder
			if err := page.ExecuteTemplate(&body, "reviews", map[string]any{"ReviewJobs": []reviews.Job{j}}); err != nil {
				t.Fatal(err)
			}
			if j.Status == "unknown" && (!strings.Contains(body.String(), `name="acknowledge" required`) || !strings.Contains(body.String(), "Automatic replay is stopped")) {
				t.Fatal("unknown review missing explicit acknowledgement gate")
			}
			for _, internal := range []string{"2nd review", "Second reviewer", "Amp mode mismatch", "escalating", "provisional"} {
				if strings.Contains(body.String(), internal) {
					t.Fatalf("history exposed %q", internal)
				}
			}
			if j.Phase == "escalating" {
				if got := summarizeReview(publicReview(j)); got.Phase != "reviewing" || got.Conclusion != "" || len(got.Findings) != 0 {
					t.Fatal(got)
				}
			}
			_, summary, _ := strings.Cut(body.String(), `<summary class="review-summary">`)
			summary, _, _ = strings.Cut(summary, "</summary>")
			for _, want := range append(tc.want, "Fix &lt;unsafe&gt; lifecycle", "example/repo#42", "15 Nov · 08:00 UTC") {
				if !strings.Contains(summary, want) {
					t.Fatalf("collapsed row missing %q: %s", want, summary)
				}
			}
			if tc.name != "zero is known" && strings.Contains(summary, "$0.0000") {
				t.Fatal("missing usage shown as zero")
			}
		})
	}
}

// Reviews store Created and Started in nanoseconds but Completed and
// Accepted.At in seconds;
// agents read all three as the same instants the page shows.
func TestReviewSummaryTimesAndPartialCost(t *testing.T) {
	created := time.Date(2026, 12, 10, 1, 0, 0, 0, time.UTC)
	j := reviews.Job{ID: "r1", Repository: "lox/repo", Number: 7, Status: "succeeded", Conclusion: "failure",
		Created: created.UnixNano(), Started: created.Add(30 * time.Second).UnixNano(), Completed: created.Add(5 * time.Minute).Unix(),
		Accepted: &reviews.Acceptance{By: "Lachlan", Reason: "known flake", At: created.Add(time.Hour).Unix()},
		Threads:  []reviews.Thread{{ID: "T-a", Usage: &reviews.Usage{CostUSD: .25, ProviderEstimateUSD: new(1.5)}}, {ID: "T-b", UsageError: "unavailable"}},
		Result:   &reviews.Result{Findings: []reviews.Finding{{Severity: "high"}, {Severity: "low"}, {Severity: "high"}}}}
	got := summarizeReview(j)
	if got.Created != "2026-12-10T01:00:00Z" || got.Started != "2026-12-10T01:00:30Z" || got.Completed != "2026-12-10T01:05:00Z" {
		t.Fatalf("times: %s %s %s", got.Created, got.Started, got.Completed)
	}
	if got.Accepted == nil || *got.Accepted != (reviewAccept{By: "Lachlan", Reason: "known flake", At: "2026-12-10T02:00:00Z"}) {
		t.Fatalf("accepted: %+v", got.Accepted)
	}
	// An unconfirmed claim must not read as a passed check to agents.
	j.Accepted.Pending = true
	if pending := summarizeReview(j); pending.Accepted != nil || pending.Accepting == nil || pending.Accepting.Reason != "known flake" {
		t.Fatalf("pending acceptance reported as confirmed: %+v %+v", pending.Accepted, pending.Accepting)
	}
	j.Accepted.Pending = false
	if got.Cost != (reviewCost{CreditsUSD: .25, ProviderEstimateUSD: 1.5, Attempts: 2, AttemptsWithUsage: 1, AttemptsWithEstimate: 1}) {
		t.Fatalf("cost: %+v", got.Cost)
	}
	if got.Findings["high"] != 2 || got.Findings["low"] != 1 || len(got.Findings) != 2 || strings.Join(got.Threads, ",") != "T-a,T-b" {
		t.Fatalf("findings or threads: %+v %v", got.Findings, got.Threads)
	}
}

// Review data stays inside the workspace: the owner's private and shared
// threads can read it, public threads cannot. Agents filter only by the
// statuses reviews have.
func TestReviewToolsAdmitWorkspaceThreadsAndStatuses(t *testing.T) {
	g, st := fixture(t)
	var err error
	if g.Reviews, err = reviews.New(t.Context(), g.cfg.AmpUserID, st, reviews.CLI{Binary: "/nonexistent"}, &reviews.GitHub{}, semaphore.NewWeighted(1)); err != nil {
		t.Fatal(err)
	}
	call := func(visibility, tool string, args map[string]any) (bool, string) {
		t.Helper()
		identity := ampIdentity{UserID: g.cfg.AmpUserID, ThreadID: "T-00000000-0000-0000-0000-000000000001", ThreadVisibility: visibility}
		h := g.mcpHandler()
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.ServeHTTP(w, r.WithContext(withAmpIdentity(r.Context(), identity)))
		}))
		defer server.Close()
		session, err := mcp.NewClient(&mcp.Implementation{Name: "reviews-test", Version: "1"}, nil).Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: server.URL, MaxRetries: -1, DisableStandaloneSSE: true}, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer session.Close()
		result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: tool, Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		return result.IsError, result.Content[0].(*mcp.TextContent).Text
	}
	const publicRefusal = "review state is unavailable in public threads"
	for visibility, allowed := range map[string]bool{"private": true, "thread_group_shared": true, "thread_workspace_shared": true, "public_unlisted": false, "": false} {
		if failed, text := call(visibility, "list_reviews", map[string]any{}); failed == allowed || !allowed && text != publicRefusal {
			t.Errorf("list_reviews from %q thread: error=%v %q", visibility, failed, text)
		}
		// With no stored review, an admitted caller reaches the lookup.
		if _, text := call(visibility, "get_review", map[string]any{"id": "missing"}); allowed != (text == "review unavailable") || !allowed && text != publicRefusal {
			t.Errorf("get_review from %q thread: %q", visibility, text)
		}
	}
	for status, refused := range map[string]bool{"maintenance": true, "failed": false, "": false} {
		if failed, text := call("private", "list_reviews", map[string]any{"status": status}); failed != refused {
			t.Errorf("status %q: refused=%v, want %v (%q)", status, failed, refused, text)
		}
	}
	// Jobs saved before the single-review presentation included a generated footer.
	j := reviews.Job{ID: "combined", OwnerID: g.cfg.AmpUserID, App: "quince", RepositoryID: 12, Number: 7, HeadSHA: "abc", Phase: "completed", Conclusion: "failure",
		Contributor: &reviews.Contributor{Association: "MEMBER", Source: "fork", External: true}, ShadowRisk: &reviews.ShadowRisk{Level: "elevated", Areas: []string{"ci"}, WouldEscalate: true, PrimaryTriggered: new(true)},
		Escalation: &reviews.Escalation{Added: 1}, Threads: []reviews.Thread{{ID: "T-a", Usage: &reviews.Usage{CostUSD: 0.25}}, {ID: "T-b", Usage: &reviews.Usage{CostUSD: 0.125}}},
		Result: &reviews.Result{Summary: "Review complete.\n\n_A second reviewer, run because this review found two or more high or critical issues, added 1 finding(s)._", Findings: []reviews.Finding{{Severity: "high"}, {Severity: "high"}, {Severity: "medium"}}}}
	payload, err := json.Marshal(j)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.InsertReview(t.Context(), store.ReviewRecord{ID: j.ID, Scope: j.App, Status: store.ReviewSucceeded, Head: digest([]any{12, 7, "abc"}), Pull: digest([]any{12, 7}), Payload: payload}, nil); err != nil {
		t.Fatal(err)
	}
	failed, text := call("private", "get_review", map[string]any{"id": j.ID})
	var detail reviewDetail
	if failed || strings.Contains(text, "escalation") || json.Unmarshal([]byte(text), &detail) != nil || detail.Summary != "Review complete." || len(detail.FindingList) != 3 || detail.Cost.CreditsUSD != 0.375 {
		t.Fatal(text)
	}
	if detail.Contributor == nil || detail.Contributor.Source != "fork" || detail.ShadowRisk == nil || !detail.ShadowRisk.WouldEscalate || detail.ShadowRisk.PrimaryTriggered == nil || !*detail.ShadowRisk.PrimaryTriggered {
		t.Fatal(text)
	}
}
func adminUI(t *testing.T, g *Gateway) (http.Handler, *http.Cookie) {
	t.Helper()
	a, err := browserauth.New(browserauth.Config{BaseURL: "http://localhost", SessionKey: base64.StdEncoding.EncodeToString(make([]byte, 32)), Demo: true, DemoPassword: "test-login", AmpUserID: g.cfg.AmpUserID})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	a.Register(mux)
	a.RegisterSite(mux, g.UI())
	r := httptest.NewRequest("POST", "/login", strings.NewReader("password=test-login"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return mux, w.Result().Cookies()[0]
}
func formRequest(h http.Handler, cookie *http.Cookie, method, path string, values url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(values.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
