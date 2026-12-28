package reviews

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ampcode.com/lox/quince/internal/store"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/sync/semaphore"
)

const testThread = "T-00000000-0000-0000-0000-000000000123"

type fakeAmp struct {
	execute    func(context.Context, string, Job, func(string) error) (string, error)
	byMode     func(ctx context.Context, mode string, onThread func(string) error) (string, error)
	keys       []string
	stopped    bool
	usageErr   error
	projectErr error
	onProject  func()
	launched   func(titles []string) ([]listedThread, bool, error)
	answer     string
	modes      []string
	mu         sync.Mutex
}

func (f *fakeAmp) Execute(ctx context.Context, key, mode string, j Job, onThread func(string) error, onUsage func(string, StreamUsage)) (string, error) {
	f.mu.Lock()
	f.modes = append(f.modes, mode)
	f.mu.Unlock()
	if f.projectErr != nil {
		return "", errAmbiguous // The CLI exits before naming a thread.
	}
	if f.byMode != nil {
		return f.byMode(ctx, mode, onThread)
	}
	if f.execute != nil {
		return f.execute(ctx, key, j, onThread)
	}
	if err := onThread(testThread); err != nil {
		return "", err
	}
	onUsage(testThread, StreamUsage{InputTokens: 100, OutputTokens: 7, Turns: 2})
	return `{"summary":"Reviewed","findings":[{"severity":"high","title":"Wrong result","message":"This input returns the wrong value","suggestion":"Check the input","path":"main.go","startLine":3,"endLine":5},{"severity":"critical","title":"Unchanged","message":"Not in this diff","suggestion":"Ignore","path":"main.go","startLine":2}]}`, nil
}
func (f *fakeAmp) Archive(_ context.Context, key, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys = append(f.keys, key+":"+id)
	return nil
}
func (f *fakeAmp) Usage(_ context.Context, key, id string) (*Usage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys = append(f.keys, key+":"+id)
	if f.usageErr != nil {
		return nil, f.usageErr
	}
	return &Usage{CostUSD: 0.23, InputTokens: 120, OutputTokens: 9, Requests: 2}, nil
}
func (f *fakeAmp) Stopped(context.Context, string, string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.stopped, nil
}
func (f *fakeAmp) Answer(context.Context, string, *Thread) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.answer, nil
}
func (f *fakeAmp) Projects(context.Context, string) (map[string][]string, error) {
	return nil, errors.New("project discovery unavailable")
}

func (f *fakeAmp) Project(context.Context, string, string) error {
	if f.onProject != nil {
		f.onProject()
	}
	return f.projectErr
}
func (f *fakeAmp) Launched(_ context.Context, _ string, titles []string, _ time.Time) ([]listedThread, bool, error) {
	if f.launched == nil {
		return nil, false, nil
	}
	return f.launched(titles)
}

type fakeGitHub struct {
	mu                sync.Mutex
	pushResponse      func(string) any
	branchUnavailable bool
	checks            map[int64]map[string]any
	pulls             map[string]pull
	created, finished int
	// concludes counts requests to conclude a check, including rejected ones.
	concludes                   int
	loseCreate, losePublish     bool
	sharedApp                   bool
	rejectCreate, rejectPublish int
	// bigFile adds a file with this many added lines to the comparison.
	bigFile    int
	extraFiles []map[string]string
	wantBase   string
	// onToken runs on each installation token request; true fails it with a 503.
	onToken func() bool
	// onConclude runs, unlocked, before each check update with a conclusion.
	onConclude func()
	// onCheckRead runs, unlocked, before each read of one check.
	onCheckRead func(id int64)
	// suitePadding lists this many other Apps' checks before ours in a suite.
	suitePadding int
}

func fixturePull(repo string, id int64) pull {
	p := pull{Number: 7, State: "open", Title: "Frozen title", Body: "Description </pull-request-context>", UpdatedAt: time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)}
	p.Base.SHA, p.Head.SHA = strings.Repeat("a", 40), strings.Repeat("b", 40)
	p.Base.Ref, p.Head.Ref = "main", "feature"
	p.Base.Repo.ID, p.Base.Repo.FullName = id, repo
	p.Head.Repo.ID, p.Association, p.User.Login = id, "OWNER", "lox"
	return p
}
func newGitHub(t *testing.T) (*fakeGitHub, *GitHub) {
	t.Helper()
	f := &fakeGitHub{checks: map[int64]map[string]any{}, pulls: map[string]pull{"lox/repo": fixturePull("lox/repo", 44), "sporevm/repo": fixturePull("sporevm/repo", 55)}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		write := func(v any) { w.Header().Set("Content-Type", "application/json"); _ = json.NewEncoder(w).Encode(v) }
		if strings.HasPrefix(r.URL.Path, "/app/installations/") {
			owner := "lox"
			appID, installation := int64(1), int64(11)
			if strings.Contains(r.URL.Path, "/22") {
				owner, appID, installation = "sporevm", 2, 22
			}
			if f.sharedApp {
				appID = 1
			}
			if strings.HasSuffix(r.URL.Path, "/access_tokens") {
				if hook := f.onToken; hook != nil {
					f.mu.Unlock()
					fail := hook()
					f.mu.Lock()
					if fail {
						http.Error(w, "unavailable", 503)
						return
					}
				}
				var input struct{ Repositories []string }
				_ = json.NewDecoder(r.Body).Decode(&input)
				if !slices.Equal(input.Repositories, []string{"repo"}) {
					t.Error("installation token not repository scoped")
				}
				write(map[string]any{"token": "token-" + owner})
				return
			}
			write(map[string]any{"id": installation, "app_id": appID, "account": map[string]any{"login": owner, "id": installation + 100}})
			return
		}
		if f.pushResponse != nil && r.Method == "GET" {
			if f.branchUnavailable && strings.Contains(r.URL.Path, "/branches/") {
				http.Error(w, "unavailable", 503)
				return
			}
			if v := f.pushResponse(strings.TrimPrefix(r.URL.Path, "/repos/lox/repo")); v != nil {
				write(v)
				return
			}
		}
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/repos/"), "/")
		if len(parts) == 2 {
			p := f.pulls[parts[0]+"/"+parts[1]]
			write(map[string]any{"id": p.Base.Repo.ID, "full_name": p.Base.Repo.FullName})
			return
		}
		if len(parts) < 3 {
			http.NotFound(w, r)
			return
		}
		repo := parts[0] + "/" + parts[1]
		if r.Header.Get("Authorization") != "Bearer token-"+parts[0] {
			t.Error("cross-App installation credential")
			http.Error(w, "denied", 403)
			return
		}
		p := f.pulls[repo]
		switch {
		case parts[2] == "pulls":
			if len(parts) == 3 {
				write([]pull{p})
			} else {
				write(p)
			}
		case parts[2] == "compare":
			base := f.wantBase
			if base == "" {
				base = strings.Repeat("a", 40)
			}
			if parts[3] != base+"..."+strings.Repeat("b", 40) {
				t.Error("comparison not pinned")
			}
			files := []any{map[string]string{"filename": "main.go", "patch": "@@ -2,3 +2,4 @@\n context\n-old\n+new\n+other\n context"}}
			for _, file := range f.extraFiles {
				files = append(files, file)
			}
			if f.bigFile > 0 {
				files = append(files, map[string]string{"filename": "big.go", "patch": fmt.Sprintf("@@ -0,0 +1,%d @@\n", f.bigFile) + strings.Repeat("+line\n", f.bigFile)})
			}
			write(map[string]any{"files": files})
		case parts[2] == "check-runs" && r.Method == "POST":
			var input map[string]any
			_ = json.NewDecoder(r.Body).Decode(&input)
			if f.rejectCreate != 0 {
				http.Error(w, "rejected", f.rejectCreate)
				return
			}
			f.created++
			id := int64(f.created + 100)
			input["id"] = id
			appID := 1
			if parts[0] == "sporevm" {
				appID = 2
			}
			if f.sharedApp {
				appID = 1
			}
			input["app"] = map[string]int{"id": appID}
			f.checks[id] = input
			if f.loseCreate {
				http.Error(w, "lost after write", 502)
			} else {
				write(map[string]int64{"id": id})
			}
		case parts[2] == "check-runs":
			var id int64
			_, _ = fmt.Sscan(parts[3], &id)
			if r.Method == "GET" {
				if hook := f.onCheckRead; hook != nil {
					f.mu.Unlock()
					hook(id)
					f.mu.Lock()
				}
				write(f.checks[id])
				return
			}
			var input map[string]any
			_ = json.NewDecoder(r.Body).Decode(&input)
			concluding := input["conclusion"] != nil
			if hook := f.onConclude; concluding && hook != nil {
				f.mu.Unlock()
				hook()
				f.mu.Lock()
			}
			if concluding {
				f.concludes++
			}
			if concluding && f.rejectPublish != 0 {
				http.Error(w, "rejected", f.rejectPublish)
				return
			}
			for k, v := range input {
				f.checks[id][k] = v
			}
			if input["status"] == "completed" {
				f.finished++
			}
			if concluding && f.losePublish {
				http.Error(w, "lost after write", 502)
				return
			}
			write(f.checks[id])
		case parts[2] == "check-suites":
			checks := []map[string]any{}
			for i := range f.suitePadding {
				checks = append(checks, map[string]any{"id": 900000 + i, "external_id": "other", "app": map[string]int64{"id": 1}})
			}
			for _, c := range f.checks {
				checks = append(checks, c)
			}
			page, _ := strconv.Atoi(r.URL.Query().Get("page"))
			start := min(max(page-1, 0)*100, len(checks))
			write(map[string]any{"check_runs": checks[start:min(start+100, len(checks))]})
		case parts[2] == "commits":
			checks := []map[string]any{}
			if r.URL.Query().Get("filter") == "all" {
				for _, c := range f.checks {
					checks = append(checks, c)
				}
			}
			write(map[string]any{"check_runs": checks})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return f, &GitHub{BaseURL: server.URL, Client: server.Client()}
}

var fixturePrivateKey = sync.OnceValues(newFixtureKey)

func newFixtureKey() (string, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})), nil
}

func fixtureApp(t *testing.T, owner string) App {
	t.Helper()
	pemKey, err := fixturePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	app, installation := int64(1), int64(11)
	if owner == "sporevm" {
		app, installation = 2, 22
	}
	return App{ID: owner, AppID: app, InstallationID: installation, GitHubOwnerID: installation + 100, RepositoryID: installation + 33, ExecutionCredential: owner, Owner: owner, PrivateKey: pemKey, WebhookSecret: "fake-webhook-secret-" + owner, AmpKey: "fake-execution-" + owner, Projects: map[string]string{owner + "/repo": "workspace/" + owner}, Enabled: true, FailOn: "high", Visibility: "private", TimeoutMinutes: 5}
}

// Save keeps the lifecycle fixtures concise while exercising the real config API.
func (s *Service) Save(ctx context.Context, a App) error {
	i := Installation{ID: a.InstallationID, Owner: a.Owner, ExecutionCredential: a.ExecutionCredential}
	for repo, project := range a.Projects {
		i.Repositories = append(i.Repositories, Repository{Name: repo, Project: project, Enabled: true})
	}
	return s.SaveIntegration(ctx, Integration{ID: a.ID, AppID: a.AppID, PrivateKey: a.PrivateKey, WebhookSecret: a.WebhookSecret, Enabled: a.Enabled,
		Settings: Settings{FailOn: a.FailOn, Visibility: a.Visibility, TimeoutMinutes: a.TimeoutMinutes}, Installations: []Installation{i}}, map[string]string{a.ExecutionCredential: a.AmpKey})
}

func fixtureService(t *testing.T, owner string, amp *fakeAmp, gh *GitHub, slots *semaphore.Weighted) (*Service, *store.Store, string, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "account.db")
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	st, err := store.Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	s, err := New(t.Context(), owner, st, amp, gh, slots)
	if err != nil {
		t.Fatal(err)
	}
	return s, st, path, key
}

func TestUsageSummaryWindowAttemptsAndOwner(t *testing.T) {
	t.Parallel()
	s, st, _, _ := fixtureService(t, "owner", &fakeAmp{}, &GitHub{}, semaphore.NewWeighted(1))
	now := time.Date(2026, 11, 15, 1, 0, 0, 0, time.FixedZone("east", 10*60*60))
	start := time.Date(2026, 10, 16, 0, 0, 0, 0, time.UTC)
	insert := func(id string, created time.Time, owner string, threads []Thread) {
		t.Helper()
		j := Job{ID: id, App: "app", Delivery: id, OwnerID: owner, Status: "failed", Created: created.UnixNano(), Threads: threads}
		if err := st.InsertReview(t.Context(), j.record(), nil); err != nil {
			t.Fatal(err)
		}
	}
	// Same timestamp, more than a history page; no timestamp cursor may drop ties.
	for i := range 105 {
		insert(fmt.Sprint(i), start, "owner", []Thread{{Usage: &Usage{CostUSD: .25, ProviderEstimateUSD: new(1.5)}}, {Usage: &Usage{CostUSD: .5}}, {UsageError: "unavailable"}})
	}
	insert("before", start.Add(-time.Nanosecond), "owner", nil)
	insert("at-end", now, "owner", nil)
	insert("future", now.Add(time.Second), "owner", nil)
	insert("last-day", now.Add(-time.Second), "owner", []Thread{{Usage: &Usage{CostUSD: 0, ProviderEstimateUSD: new(0.0)}}})
	days, err := s.UsageSummary(t.Context(), now)
	if err != nil {
		t.Fatal(err)
	}
	if len(days) != 30 || !days[0].Date.Equal(start) || days[0].Reviews != 105 || days[0].Threads != 315 || days[0].Known != 210 || days[0].Estimates != 105 || days[0].Credits != 78.75 || days[0].ProviderEstimate != 157.5 {
		t.Fatalf("incorrect first day: %+v", days)
	}
	if days[1].Reviews != 0 || days[29].Reviews != 1 || days[29].Known != 1 || days[29].Estimates != 1 || days[29].Credits != 0 {
		t.Fatalf("incorrect empty / zero-usage days: %+v", days)
	}
	insert("foreign", start, "another-owner", nil)
	if _, err := s.UsageSummary(t.Context(), now); err == nil {
		t.Fatal("accepted a foreign owner's usage")
	}
}

func TestUsageSummaryOutcomesWaitsAndPauses(t *testing.T) {
	t.Parallel()
	s, st, _, _ := fixtureService(t, "owner", &fakeAmp{}, &GitHub{}, semaphore.NewWeighted(1))
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	created := now.Add(-2 * time.Hour)
	insert := func(j Job) {
		t.Helper()
		// Each its own pull request: active reviews of one head are deduplicated.
		j.App, j.Delivery, j.OwnerID, j.Created, j.Number = "app", j.ID, "owner", created.UnixNano(), len(j.ID)
		if err := st.InsertReview(t.Context(), j.record(), nil); err != nil {
			t.Fatal(err)
		}
	}
	at := func(d time.Duration) int64 { return created.Add(d).UnixNano() }
	// Waited 10m, ran 20m.
	insert(Job{ID: "passed", Status: "succeeded", Conclusion: "success", Started: at(10 * time.Minute), Completed: created.Add(30 * time.Minute).Unix()})
	// Waited 50m, ran 5m; then an owner resolved an unrelated pause later.
	insert(Job{ID: "issues", Status: "succeeded", Conclusion: "failure", Started: at(50 * time.Minute), Completed: created.Add(55 * time.Minute).Unix(), Pauses: []Pause{{Start: at(time.Hour), End: at(100 * time.Minute)}}})
	// Ran 10m until unknown at 15m; the owner acknowledged it at 1h55m, which
	// is not review time. Its pause overlaps the one above: one pause, 100m.
	insert(Job{ID: "acked", Status: "cancelled", Started: at(5 * time.Minute), Attempted: at(5 * time.Minute), Completed: created.Add(115 * time.Minute).Unix(), Pauses: []Pause{{Start: at(15 * time.Minute), End: at(115 * time.Minute)}}})
	// Recorded before Started existed: no split, so it must not count as a zero wait.
	insert(Job{ID: "legacy", Status: "failed", Completed: created.Add(time.Minute).Unix()})
	// Still queued, one never claimed and one requeued by a restart: both
	// have waited 2h so far and neither is reviewing.
	insert(Job{ID: "waiting", Status: "queued"})
	insert(Job{ID: "requeued", Status: "queued", Started: at(time.Minute), Attempted: at(time.Minute)})
	days, err := s.UsageSummary(t.Context(), now)
	if err != nil {
		t.Fatal(err)
	}
	d := days[29]
	if d.Reviews != 6 || d.Passed != 1 || d.Issues != 1 || d.Failed != 1 || d.Cancelled != 1 || d.Open != 2 {
		t.Fatalf("incorrect outcomes: %+v", d)
	}
	// Waits: 10m + 50m + 5m + 2h + 2h. Reviews: 20m + 5m + 10m, over three
	// reviews that ran, not the queued ones.
	if d.Waited != 5 || d.Queued != 5*time.Hour+5*time.Minute || d.Ran != 3 || d.Running != 35*time.Minute || d.MaxQueued != 2*time.Hour {
		t.Fatalf("incorrect wait split: %+v", d)
	}
	if d.Pauses != 1 || d.Paused != 100*time.Minute {
		t.Fatalf("incorrect pauses: %+v", d)
	}
}

// A review older than the window that is still unknown keeps the queue
// paused; its pause splits across the UTC days it covers.
func TestUsageSummaryPauseAcrossDays(t *testing.T) {
	t.Parallel()
	s, st, _, _ := fixtureService(t, "owner", &fakeAmp{}, &GitHub{}, semaphore.NewWeighted(1))
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	j := Job{ID: "old", App: "app", Delivery: "old", OwnerID: "owner", Status: "unknown", Created: now.AddDate(0, 0, -40).UnixNano(), Pauses: []Pause{{Start: time.Date(2026, 11, 14, 23, 0, 0, 0, time.UTC).UnixNano()}}}
	if err := st.InsertReview(t.Context(), j.record(), nil); err != nil {
		t.Fatal(err)
	}
	days, err := s.UsageSummary(t.Context(), now)
	if err != nil {
		t.Fatal(err)
	}
	if days[28].Pauses != 1 || days[28].Paused != time.Hour || days[29].Pauses != 0 || days[29].Paused != 12*time.Hour {
		t.Fatalf("pause not split across days: %+v, %+v", days[28], days[29])
	}
	// A pause that began before the window adds time without a new pause, and
	// one recorded after now was read, such as past midnight, is ignored.
	s, st, _, _ = fixtureService(t, "owner", &fakeAmp{}, &GitHub{}, semaphore.NewWeighted(1))
	now = time.Date(2026, 11, 15, 23, 59, 59, 0, time.UTC)
	for _, j := range []Job{
		{ID: "older", Number: 1, Status: "unknown", Created: now.AddDate(0, 0, -40).UnixNano(), Pauses: []Pause{{Start: now.AddDate(0, 0, -35).UnixNano()}}},
		{ID: "late", Number: 2, Status: "failed", Created: now.Add(-time.Hour).UnixNano(), Pauses: []Pause{{Start: now.Add(2 * time.Second).UnixNano(), End: now.Add(3 * time.Second).UnixNano()}}},
	} {
		j.App, j.Delivery, j.OwnerID = "app", j.ID, "owner"
		if err := st.InsertReview(t.Context(), j.record(), nil); err != nil {
			t.Fatal(err)
		}
	}
	if days, err = s.UsageSummary(t.Context(), now); err != nil {
		t.Fatal(err)
	}
	if days[0].Pauses != 0 || days[0].Paused != 24*time.Hour || days[29].Pauses != 0 {
		t.Fatalf("pause before the window miscounted: %+v, %+v", days[0], days[29])
	}
}

// A retry claimed after an earlier attempt's pause runs until it ends.
func TestTimingIgnoresEarlierAttemptPause(t *testing.T) {
	t0 := time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC)
	j := Job{Status: "succeeded", Created: t0.UnixNano(), Started: t0.UnixNano(), Attempted: t0.Add(30 * time.Minute).UnixNano(), Completed: t0.Add(50 * time.Minute).Unix(), Pauses: []Pause{{Start: t0.Add(time.Minute).UnixNano(), End: t0.Add(30 * time.Minute).UnixNano()}}}
	if got := j.Timing(t0.Add(time.Hour)); !got.Ran || got.Running != 20*time.Minute || got.Queued != 30*time.Minute {
		t.Fatalf("retry timing: %+v", got)
	} // Unknown within the claim's second: the pause starts at the whole second
	// before the claim, and a later acknowledgement is not review time.
	claimed := t0.Add(200 * time.Millisecond)
	j = Job{Status: "cancelled", Created: t0.UnixNano(), Started: claimed.UnixNano(), Attempted: claimed.UnixNano(), Completed: t0.Add(2 * time.Hour).Unix(), Pauses: []Pause{{Start: t0.UnixNano(), End: t0.Add(2 * time.Hour).UnixNano()}}}
	if got := j.Timing(t0.Add(3 * time.Hour)); got.Running != 0 {
		t.Fatalf("acknowledgement counted as review time: %+v", got)
	}
}

// A crash marks running reviews unknown in the store without a pause; the
// pause still covers the time until the owner resolves the outcome.
func TestCrashUnknownRecordsQueuePause(t *testing.T) {
	t.Parallel()
	s, st, _, _ := fixtureService(t, "owner", &fakeAmp{}, &GitHub{}, semaphore.NewWeighted(1))
	j := Job{ID: "crashed", App: "app", Delivery: "crashed", OwnerID: "owner", Status: "running", Created: time.Now().Add(-time.Hour).UnixNano()}
	if err := st.InsertReview(t.Context(), j.record(), nil); err != nil {
		t.Fatal(err)
	}
	if err := st.RecoverReviews(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Reads before any write agree on when the pause began: the restart.
	read, err := s.Review(t.Context(), "crashed")
	if err != nil || len(read.Pauses) != 1 || read.Pauses[0].Start != s.restarted {
		t.Fatalf("pause does not start at the restart: %+v, %v", read.Pauses, err)
	}
	if err := s.Cancel(t.Context(), "crashed", true); err != nil {
		t.Fatal(err)
	}
	got, err := s.Review(t.Context(), "crashed")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Pauses) != 1 || got.Pauses[0].Start != s.restarted || got.Pauses[0].End < got.Pauses[0].Start {
		t.Fatalf("pause not recorded: %+v", got.Pauses)
	}
	days, err := s.UsageSummary(t.Context(), time.Now())
	if err != nil || days[29].Pauses != 1 {
		t.Fatalf("pause not counted: %+v, %v", days[29], err)
	}
}

func TestHealthReportsStuckQueues(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	queued := func(wait time.Duration) Job { return Job{Status: "queued", Created: ago(wait).UnixNano()} }
	// A restart requeues a review but keeps its first start; it still waits from creation.
	requeued := queued(50 * time.Minute)
	requeued.Started = ago(48 * time.Minute).UnixNano()
	running := func(attempted time.Duration) Job {
		return Job{Status: "running", TimeoutMinutes: 20, Created: ago(3 * time.Hour).UnixNano(), Started: ago(3 * time.Hour).UnixNano(), Attempted: ago(attempted).UnixNano()}
	}
	failed := func(ended time.Duration) Job {
		return Job{Status: "failed", Created: ago(ended).UnixNano(), Completed: ago(ended).Unix()}
	}
	unknownSince := func(attempted time.Duration) Job {
		return Job{Status: "unknown", TimeoutMinutes: 20, Created: ago(2 * time.Hour).UnixNano(), Attempted: ago(attempted).UnixNano()}
	}
	unknown := unknownSince(30 * time.Minute)
	blockedFor := func(d time.Duration) Job { j := unknownSince(30 * time.Minute); j.Completed = ago(d).Unix(); return j }
	// Reviews recorded before Attempted existed have only Started.
	legacyUnknown := func(started time.Duration) Job {
		j := unknownSince(0)
		j.Attempted, j.Started = 0, ago(started).UnixNano()
		return j
	}
	failedLate := func(created, ended time.Duration) Job {
		return Job{Status: "failed", Created: ago(created).UnixNano(), Completed: ago(ended).Unix()}
	}
	// A long review failing now, behind 50 newer reviews that failed earlier.
	burst := []Job{failedLate(3*time.Hour, 10*time.Minute), failedLate(20*time.Minute, 5*time.Minute), failedLate(20*time.Minute, 5*time.Minute)}
	for range 50 {
		burst = append(burst, failedLate(90*time.Minute, 70*time.Minute))
	}
	for _, tc := range []struct {
		name string
		jobs []Job
		want []string
	}{
		{"short wait", []Job{queued(44 * time.Minute)}, nil},
		{"long wait", []Job{queued(46 * time.Minute)}, []string{"queue not moving: the oldest queued review has waited 46m"}},
		{"requeued wait", []Job{requeued}, []string{"queue not moving: the oldest queued review has waited 50m"}},
		{"unknown without waiting", []Job{blockedFor(30 * time.Minute), queued(19 * time.Minute)}, nil},
		{"unknown settling", []Job{unknownSince(39 * time.Minute)}, nil},
		{"unknown left alone", []Job{unknownSince(41 * time.Minute)}, []string{"review outcome unknown: its last attempt began 41m ago"}},
		{"earliest unknown still blocks", []Job{blockedFor(22 * time.Minute), blockedFor(4 * time.Minute), queued(25 * time.Minute)}, []string{"queue paused: a review has waited 22m behind a review with an unknown outcome"}},
		{"crash left unknown just now", []Job{unknown, queued(25 * time.Minute)}, nil},
		{"pause just began", []Job{blockedFor(5 * time.Minute), queued(25 * time.Minute)}, nil},
		{"pause long enough", []Job{blockedFor(21 * time.Minute), queued(25 * time.Minute)}, []string{"queue paused: a review has waited 21m behind a review with an unknown outcome"}},
		{"older unknown settling", []Job{legacyUnknown(30 * time.Minute)}, nil},
		{"older unknown left alone", []Job{legacyUnknown(41 * time.Minute)}, []string{"review outcome unknown: its last attempt began 41m ago"}},
		{"paused", []Job{blockedFor(30 * time.Minute), queued(21 * time.Minute)}, []string{"queue paused: a review has waited 21m behind a review with an unknown outcome"}},
		{"within timeout grace", []Job{running(34 * time.Minute)}, nil},
		{"stuck running", []Job{running(36 * time.Minute)}, []string{"review stuck running: 16m past its 20m timeout"}},
		{"old failures", []Job{failed(10 * time.Minute), failed(50 * time.Minute), failed(70 * time.Minute), {Status: "succeeded", Created: ago(time.Hour).UnixNano(), Completed: ago(5 * time.Minute).Unix()}}, nil},
		{"failing", []Job{failed(10 * time.Minute), failed(30 * time.Minute), failed(50 * time.Minute)}, []string{"reviews failing: 3 failed in the last hour"}},
		{"failing behind newer reviews", burst, []string{"reviews failing: 3 failed in the last hour"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, st, _, _ := fixtureService(t, "owner", &fakeAmp{}, &GitHub{}, semaphore.NewWeighted(1))
			for i, j := range tc.jobs {
				j.ID, j.App, j.Delivery, j.OwnerID, j.Number = fmt.Sprint(i), "app", fmt.Sprint(i), "owner", i+1
				if err := st.InsertReview(t.Context(), j.record(), nil); err != nil {
					t.Fatal(err)
				}
			}
			got, err := s.Health(t.Context(), now)
			if err != nil || !slices.Equal(got, tc.want) {
				t.Fatalf("Health = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

func deliver(t *testing.T, s *Service, a App, p pull, delivery, event, action string, mutate func(map[string]any)) int {
	t.Helper()
	payload := map[string]any{"action": action, "number": p.Number, "installation": map[string]int64{"id": a.InstallationID}, "repository": map[string]any{"id": p.Base.Repo.ID, "full_name": p.Base.Repo.FullName}, "pull_request": p}
	if mutate != nil {
		mutate(payload)
	}
	body, _ := json.Marshal(payload)
	mac := hmac.New(sha256.New, []byte(a.WebhookSecret))
	mac.Write(body)
	r := httptest.NewRequest("POST", "/webhooks/reviews/"+s.Route()+"/"+a.ID, strings.NewReader(string(body)))
	r.SetPathValue("owner", s.Route())
	r.SetPathValue("app", a.ID)
	r.Header.Set("X-GitHub-Event", event)
	r.Header.Set("X-GitHub-Delivery", delivery)
	r.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	w := httptest.NewRecorder()
	s.Webhook(w, r)
	return w.Code
}
func history(t *testing.T, s *Service) []Job {
	t.Helper()
	jobs, err := s.History(t.Context(), HistoryFilter{})
	if err != nil {
		t.Fatal(err)
	}
	return jobs
}

func TestGitHubAppJWT(t *testing.T) {
	a := fixtureApp(t, "lox")
	encoded, err := appJWT(a)
	if err != nil {
		t.Fatal(err)
	}
	token, err := jwt.ParseSigned(encoded, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatal(err)
	}
	key, err := privateKey(a.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	var claims jwt.Claims
	if err := token.Claims(&key.PublicKey, &claims); err != nil {
		t.Fatal(err)
	}
	if err := claims.Validate(jwt.Expected{Issuer: fmt.Sprint(a.AppID), Time: time.Now()}); err != nil {
		t.Fatal(err)
	}
}

func TestShadowRisk(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		head                       int64
		association, source, level string
		files                      []map[string]string
		areas                      []string
		external, would            bool
	}{
		{"member fork", 55, "MEMBER", "fork", "elevated", []map[string]string{{"filename": "archive.yml", "previous_filename": ".github/workflows/test.yml"}, {"filename": "lib/go.mod"}, {"filename": "lib/go.sum"}}, []string{"ci", "dependencies"}, true, true},
		{"same repo member", 44, "MEMBER", "same_repository", "elevated", []map[string]string{{"filename": ".github/workflows/release.yml"}}, []string{"ci", "release"}, false, false},
		{"external normal", 44, "CONTRIBUTOR", "same_repository", "normal", []map[string]string{{"filename": "author.go"}}, nil, true, false},
		{"missing source", 0, "OWNER", "unknown", "elevated", []map[string]string{{"filename": "internal/auth/session.go"}}, []string{"access"}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			f, gh := newGitHub(t)
			f.extraFiles = tc.files
			amp := &fakeAmp{execute: func(_ context.Context, _ string, j Job, onThread func(string) error) (string, error) {
				baseline := j
				baseline.Contributor, baseline.ShadowRisk = nil, nil
				if prompt(j) != prompt(baseline) || sourcePrompt(j, "https://example.org") != sourcePrompt(baseline, "https://example.org") {
					t.Error("shadow metadata changed the production prompt")
				}
				return `{"summary":"Clean","findings":[]}`, onThread(testThread)
			}}
			s, _, _, _ := fixtureService(t, "owner", amp, gh, semaphore.NewWeighted(2))
			a := fixtureApp(t, "lox")
			if err := s.Save(ctx, a); err != nil {
				t.Fatal(err)
			}
			p := fixturePull("lox/repo", 44)
			deliver(t, s, a, p, "original", "pull_request", "opened", nil)
			p.Head.Repo.ID, p.Association, p.User.Login = tc.head, tc.association, "visitor-login"
			f.pulls["lox/repo"] = p
			if err := s.Step(ctx); err != nil {
				t.Fatal(err)
			}
			j := history(t, s)[0]
			if tc.external {
				if j.Status != "unapproved" || j.ShadowRisk != nil || f.created != 0 {
					t.Fatal("reviewed before approval")
				}
				if err := s.Approve(ctx, j.ID, j.HeadSHA); err != nil {
					t.Fatal(err)
				}
				if err := s.Step(ctx); err != nil {
					t.Fatal(err)
				}
				j = history(t, s)[0]
			}
			r := j.ShadowRisk
			risk, _ := json.Marshal(r)
			t.Logf("contributor=%+v risk=%s modes=%v conclusion=%s", j.Contributor, risk, amp.modes, j.Conclusion)
			if j.Contributor == nil || j.Contributor.Association != tc.association || j.Contributor.Source != tc.source || j.Contributor.External != tc.external || r == nil || r.Level != tc.level || !slices.Equal(r.Areas, tc.areas) || r.WouldEscalate != tc.would || r.PrimaryTriggered == nil || *r.PrimaryTriggered {
				t.Fatal("wrong risk record")
			}
			if !slices.Equal(amp.modes, []string{ReviewMode}) || j.Status != "succeeded" || f.checks[j.CheckID]["conclusion"] != "success" {
				t.Fatal("shadow risk affected dispatch or publication")
			}
		})
	}
}

func TestExternalApproval(t *testing.T) {
	ctx := t.Context()
	f, gh := newGitHub(t)
	amp := &fakeAmp{}
	s, st, _, _ := fixtureService(t, "owner", amp, gh, semaphore.NewWeighted(1))
	a := fixtureApp(t, "lox")
	if err := s.Save(ctx, a); err != nil {
		t.Fatal(err)
	}
	p := fixturePull("lox/repo", 44)
	if deliver(t, s, a, p, "original", "pull_request", "opened", nil) != 202 {
		t.Fatal("webhook rejected")
	}
	// A trusted webhook is not authority to launch. Use the live PR.
	p.Association, p.User.Login = "CONTRIBUTOR", "visitor"
	f.pulls["lox/repo"] = p
	step := func(want string, launches int) Job {
		t.Helper()
		if err := s.Step(ctx); err != nil {
			t.Fatal(err)
		}
		j := history(t, s)[0]
		t.Logf("%s: %s, checks=%d launches=%d", j.HeadSHA[:7], j.Status, f.created, len(amp.modes))
		if j.Status != want || f.created != launches || len(amp.modes) != launches {
			t.Fatalf("want %s and %d launches", want, launches)
		}
		return j
	}
	j := step("unapproved", 0)
	s, err := New(ctx, "owner", st, amp, gh, semaphore.NewWeighted(1))
	if err != nil {
		t.Fatal(err)
	}
	s.Reconcile(ctx)
	deliver(t, s, a, p, "duplicate", "pull_request", "reopened", nil)
	if j.Author != "visitor" || len(history(t, s)) != 1 || s.Approve(ctx, j.ID, j.BaseSHA) == nil || s.Rerun(ctx, j.ID, "retry", true) == nil {
		t.Fatal("lost or bypassed pending approval")
	}
	if err := s.Approve(ctx, j.ID, j.HeadSHA); err != nil {
		t.Fatal(err)
	}
	if s.Approve(ctx, j.ID, j.HeadSHA) == nil {
		t.Fatal("approved twice")
	}
	j = step("succeeded", 1)
	if j.ApprovedAt == 0 || s.Rerun(ctx, j.ID, "again", false) != nil {
		t.Fatal("missing approval or rerun")
	}
	j = step("unapproved", 1)
	if err := s.Approve(ctx, j.ID, j.HeadSHA); err != nil {
		t.Fatal(err)
	}
	p.Head.SHA = strings.Repeat("c", 40)
	f.pulls["lox/repo"] = p
	step("cancelled", 1)
	s.Reconcile(ctx)
	j = step("unapproved", 1)
	p.Head.SHA = strings.Repeat("d", 40)
	f.pulls["lox/repo"] = p
	deliver(t, s, a, p, "push", "pull_request", "synchronize", nil)
	step("unapproved", 1)
	if old, err := s.Review(ctx, j.ID); err != nil || old.Status != "cancelled" || s.Approve(ctx, j.ID, j.HeadSHA) == nil {
		t.Fatal("superseded approval still available")
	}
	j = history(t, s)[0]
	if j.HeadSHA != p.Head.SHA || s.Cancel(ctx, j.ID, false) != nil || s.Approve(ctx, j.ID, j.HeadSHA) == nil {
		t.Fatal("dismissal failed")
	}
	deliver(t, s, a, p, "reopen", "pull_request", "reopened", nil)
	j = step("unapproved", 1)
	if err := s.Save(ctx, a); err != nil || history(t, s)[0].Status != "unapproved" {
		t.Fatalf("unchanged policy lost waiting request: %v", err)
	}
	a.TimeoutMinutes++
	if err := s.Save(ctx, a); err != nil {
		t.Fatal(err)
	}
	if history(t, s)[0].Status != "cancelled" {
		t.Fatal("stale approval survived a policy change")
	}
	deliver(t, s, a, p, "after-change", "pull_request", "reopened", nil)
	if fresh := step("unapproved", 1); fresh.ID == j.ID || fresh.TimeoutMinutes != a.TimeoutMinutes {
		t.Fatal("same head did not get a fresh request under the new policy")
	}
}

func TestContributorTrust(t *testing.T) {
	p := fixturePull("lox/repo", 44)
	for association, want := range map[string]bool{"OWNER": true, "MEMBER": true, "COLLABORATOR": true, "CONTRIBUTOR": false, "FIRST_TIMER": false, "NONE": false, "": false, "NEW_ROLE": false} {
		p.Association = association
		if p.trusted() != want {
			t.Errorf("association %q: want trusted=%t", association, want)
		}
	}
	p.Association = "MEMBER"
	p.Head.Repo.ID++
	if p.trusted() {
		t.Fatal("trusted a fork")
	}
}

func TestSignedLifecycleAndReruns(t *testing.T) {
	t.Parallel()
	f, gh := newGitHub(t)
	amp := &fakeAmp{}
	s, st, path, _ := fixtureService(t, "user-one", amp, gh, semaphore.NewWeighted(4))
	a := fixtureApp(t, "lox")
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	p := fixturePull("lox/repo", 44)
	for _, delivery := range []string{"delivery", "delivery", "another-delivery"} {
		if got := deliver(t, s, a, p, delivery, "pull_request", "opened", nil); got != 202 {
			t.Fatalf("intake %d", got)
		}
	}
	if len(history(t, s)) != 1 {
		t.Fatal("duplicate review")
	}
	// Advancing main does not replace the frozen review coordinates. The
	// comparison fixture still requires the original a...b pair.
	current := p
	current.Base.SHA = strings.Repeat("c", 40)
	f.pulls["lox/repo"] = current
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	j := history(t, s)[0]
	if j.Status != "succeeded" || j.Conclusion != "failure" || j.Omitted != 1 || len(j.Result.Findings) != 1 || j.Result.Findings[0].EndLine != 3 {
		t.Fatalf("wrong review: %+v", j)
	}
	claim, ok := s.VerifyAttestation(j)
	if !ok || claim.PullRequest != p.Number || claim.HeadCommit != p.Head.SHA || claim.Verdict != "failure" || claim.Omitted != 1 || claim.Scope != "pull-request" {
		t.Fatal("PR-only review must attest its actual scope and verdict")
	}
	f.mu.Lock()
	check := f.checks[j.CheckID]
	f.mu.Unlock()
	if check["name"] != "Quince" || check["conclusion"] != "failure" || check["details_url"] != "https://ampcode.com/threads/"+testThread {
		t.Fatalf("check: %+v", check)
	}
	if j.Started < j.Created || j.Threads[0].Stream == nil || *j.Threads[0].Stream != (StreamUsage{InputTokens: 100, OutputTokens: 7, Turns: 2}) {
		t.Fatalf("start or stream usage lost: %+v", j)
	}
	// Publication archives and reads usage without waiting for maintenance.
	if !j.Threads[0].Archived || j.Threads[0].Usage.CostUSD != 0.23 || j.Threads[0].Usage.ProviderEstimateUSD != nil {
		t.Fatal("cleanup or unknown estimate lost")
	}
	if !slices.Equal(amp.keys, []string{a.AmpKey + ":" + testThread, a.AmpKey + ":" + testThread}) {
		t.Fatal("wrong cleanup identity")
	}
	if err := s.Rerun(t.Context(), j.ID, "manual", false); err != nil {
		t.Fatal(err)
	}
	rerun := history(t, s)[0]
	if rerun.Attestation != nil {
		t.Fatal("queued rerun inherited the original signature")
	}
	if rerun.Context != j.Context || rerun.BaseSHA != j.BaseSHA || rerun.HeadSHA != j.HeadSHA || rerun.CheckID != 0 {
		t.Fatal("rerun changed frozen context")
	}
	if rerun.Previous != nil || strings.Contains(prompt(rerun), "previous-findings") {
		t.Fatal("rerun of the first review is incremental")
	}
	// A push re-reviews from the last successful head and its published
	// findings; re-running that job reviews the whole PR again.
	if err := s.Cancel(t.Context(), rerun.ID, false); err != nil {
		t.Fatal(err)
	}
	pushed := p
	pushed.Head.SHA = strings.Repeat("d", 40)
	if got := deliver(t, s, a, pushed, "push", "pull_request", "synchronize", nil); got != 202 {
		t.Fatalf("push intake %d", got)
	}
	next := history(t, s)[0]
	if next.Previous == nil || next.Previous.HeadSHA != p.Head.SHA || !slices.Equal(next.Previous.Findings, j.Result.Findings) {
		t.Fatalf("push did not freeze the previous review: %+v", next.Previous)
	}
	if text := prompt(next); !strings.Contains(text, "git diff "+p.Head.SHA+" "+pushed.Head.SHA) || !strings.Contains(text, "Wrong result") || strings.Contains(text, "Unchanged") {
		t.Fatal("re-review prompt lacks the interdiff or published findings")
	}
	if err := s.Cancel(t.Context(), next.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := s.Rerun(t.Context(), next.ID, "manual-push", false); err != nil {
		t.Fatal(err)
	}
	if full := history(t, s)[0]; full.HeadSHA != pushed.Head.SHA || full.Previous != nil {
		t.Fatalf("rerun is not a full review: %+v", full)
	}
	// Reopening the latest reviewed head has no interdiff, so it must not
	// fall back to an older head and drop the latest review's findings.
	older := j
	older.ID, older.Delivery, older.HeadSHA, older.Created = "older", "older", strings.Repeat("e", 40), j.Created-1
	if err := st.InsertReview(t.Context(), older.record(), nil); err != nil {
		t.Fatal(err)
	}
	if got := deliver(t, s, a, p, "reopen", "pull_request", "reopened", nil); got != 202 {
		t.Fatalf("reopen intake %d", got)
	}
	if reopened := history(t, s)[0]; reopened.Delivery != "reopen" || reopened.Previous != nil {
		t.Fatalf("same-head event inherited an older review: %+v", reopened.Previous)
	}
	for _, suffix := range []string{"", "-wal"} {
		raw, _ := os.ReadFile(path + suffix)
		for _, secret := range []string{a.AmpKey, a.WebhookSecret, a.PrivateKey, p.Body} {
			if strings.Contains(string(raw), secret) {
				t.Fatal("plaintext private data in database")
			}
		}
	}
}

func TestMergeFullReview(t *testing.T) {
	t.Parallel()
	changed := map[string]map[int]bool{"main.go": {3: true, 4: true, 5: true}}
	first := Result{Summary: "Reviewed"}
	for i := range 20 {
		severity := "medium"
		if i >= 18 {
			severity = "high"
		}
		first.Findings = append(first.Findings, Finding{Path: "main.go", StartLine: 3, Severity: severity, Title: strconv.Itoa(i)})
	}
	first.Findings = append(first.Findings, Finding{Path: "main.go", StartLine: 5, Severity: "low", Title: "Below cutoff"})
	second := Result{Findings: []Finding{
		{Path: "main.go", StartLine: 5, Severity: "critical", Title: "Overlap below cutoff"},
		{Path: "main.go", StartLine: 4, Severity: "medium", Title: "Tied"},
		{Path: "main.go", StartLine: 2, Severity: "critical", Title: "Off diff"},
		{Path: "main.go", StartLine: 3, EndLine: 4, Severity: "critical", Title: "Overlap"},
		{Path: "main.go", StartLine: 4, Severity: "critical", Title: "New"},
	}}
	first, _ = Anchor(first, changed)
	if conclusion := first.conclusion("critical"); !Escalate(first) || conclusion != "neutral" {
		t.Fatalf("expected a neutral review eligible for escalation, got %s", conclusion)
	}
	second, _ = Anchor(second, changed)
	result, added := Merge(first, second)
	conclusion := result.conclusion("critical")
	var titles []string
	for _, f := range result.Findings {
		titles = append(titles, f.Title)
	}
	want := []string{"Overlap below cutoff", "Overlap", "New", "18", "19"}
	for i := range 15 {
		want = append(want, strconv.Itoa(i))
	}
	if result.Summary != "_5 finding(s) omitted to keep the 20 most severe findings._" {
		t.Fatalf("expected only the omission notice, got %q", result.Summary)
	}
	if !slices.Equal(titles, want) || added != 3 || conclusion != "failure" {
		t.Fatalf("findings %v, added %d, conclusion %s, summary %q", titles, added, conclusion, result.Summary)
	}
}

func TestMergeKeepsMoreSevereOverlap(t *testing.T) {
	t.Parallel()
	first := Result{Findings: []Finding{
		{Path: "main.go", StartLine: 3, EndLine: 5, Severity: "medium", Title: "medium"},
		{Path: "main.go", StartLine: 5, EndLine: 8, Severity: "high", Title: "high"},
	}}
	for _, tc := range []struct {
		name       string
		start, end int
		severity   string
		want       []string
	}{
		{"less severe", 3, 4, "low", []string{"high", "medium"}},
		{"equally severe", 3, 4, "medium", []string{"high", "medium"}},
		{"more severe", 3, 4, "high", []string{"high", "second", "medium"}},
		{"more severe than only one overlap", 4, 6, "high", []string{"high", "medium"}},
		{"more severe than every overlap", 4, 6, "critical", []string{"second", "high", "medium"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			second := Result{Findings: []Finding{{Path: "main.go", StartLine: tc.start, EndLine: tc.end, Severity: tc.severity, Title: "second"}}}
			result, added := Merge(first, second)
			var titles []string
			for _, f := range result.Findings {
				titles = append(titles, f.Title)
			}
			if !slices.Equal(titles, tc.want) || added != len(tc.want)-2 {
				t.Fatalf("findings %v, added %d, want %v", titles, added, tc.want)
			}
		})
	}
}

func fullAnswer(t *testing.T, escalate bool) string {
	t.Helper()
	r := Result{Summary: "Discarded claim"}
	for i := range 40 {
		f := Finding{Severity: "medium", Title: strconv.Itoa(i), Message: "m", Suggestion: "s", Path: "main.go", StartLine: 3}
		if i == 38 && escalate {
			f.Severity = "high"
		}
		if i == 39 {
			f.Severity = "critical"
		}
		r.Findings = append(r.Findings, f)
	}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestDiscoveryLimits(t *testing.T) {
	t.Parallel()
	const finding = `{"severity":"low","title":"t","message":"m","suggestion":"s","path":"main.go","startLine":3}`
	answer := `{"summary":"ok","findings":[` + strings.Repeat(finding+",", 40) + finding + `]}`
	if _, err := ParseResult(answer); err == nil {
		t.Fatal("accepted 41 findings")
	}
	answer = fullAnswer(t, false)
	answer = strings.ReplaceAll(answer, `"m"`, `"`+strings.Repeat("m", 8000)+`"`)
	answer = strings.ReplaceAll(answer, `"s"`, `"`+strings.Repeat("s", 4800)+`"`)
	answer = strings.Replace(answer, "Discarded claim", strings.Repeat("x", 524288-len(answer)+len("Discarded claim")), 1)
	if r, err := ParseResult(answer); err != nil || len(r.Findings) != 40 {
		t.Fatalf("40 findings at 512 KiB: %v", err)
	}
	if _, err := ParseResult(strings.Replace(answer, "x", "xx", 1)); err == nil {
		t.Fatal("accepted 512 KiB + 1 byte")
	}
}

func TestEscalationAddsSecondReviewerFindings(t *testing.T) {
	t.Parallel()
	const second = "T-00000000-0000-0000-0000-000000000456"
	oneHigh := `{"summary":"Reviewed","findings":[{"severity":"high","title":"Wrong result","message":"m","suggestion":"s","path":"main.go","startLine":3}]}`
	twoHighs := `{"summary":"Reviewed","findings":[{"severity":"high","title":"A","message":"m","suggestion":"s","path":"main.go","startLine":3},{"severity":"critical","title":"B","message":"m","suggestion":"s","path":"main.go","startLine":3,"endLine":3}]}`
	// Changed lines are main.go 3 and 4, so a big file of
	// earlyEscalationLines-2 lines reaches the early-start threshold exactly. Line 3 repeats a first finding and
	// line 2 is unchanged, so only the two findings on line 4 are new; the critical
	// on lines 3-4 overlaps a first finding.
	extra := `{"summary":"Second","findings":[{"severity":"low","title":"Off diff","message":"m","suggestion":"s","path":"main.go","startLine":2},{"severity":"medium","title":"New","message":"m","suggestion":"s","path":"main.go","startLine":4},{"severity":"low","title":"Also new","message":"m","suggestion":"s","path":"main.go","startLine":4},{"severity":"critical","title":"Same","message":"m","suggestion":"s","path":"main.go","startLine":3,"endLine":4}]}`
	single := []string{"39"}
	for i := range 19 {
		single = append(single, strconv.Itoa(i))
	}
	paired := append([]string{"39", "38"}, single[1:19]...)
	for _, tc := range []struct {
		name, first   string
		bigFile       int
		slots         int64
		previous      string // an earlier successful review of another head
		secondErr     error
		wantModes     []string
		wantFindings  []string
		wantEscalated *Escalation
	}{
		{"late critical alone", fullAnswer(t, false), 0, 0, "", nil, []string{ReviewMode}, single, nil},
		{"late critical escalates", fullAnswer(t, true), 0, 0, "", nil, []string{ReviewMode, EscalationMode}, paired, &Escalation{Threads: []string{second}}},
		{"late critical on fallback", fullAnswer(t, true), 0, 0, "", errAmbiguous, []string{ReviewMode, EscalationMode}, paired, &Escalation{Threads: []string{second}, Error: errAmbiguous.Error()}},
		{"one high does not escalate", oneHigh, 0, 0, "", nil, []string{ReviewMode}, []string{"Wrong result"}, nil},
		{"two highs merge new findings", twoHighs, 0, 0, "", nil, []string{ReviewMode, EscalationMode}, []string{"B", "A", "New", "Also new"}, &Escalation{Threads: []string{second}, Added: 2}},
		{"failed second review keeps the first", twoHighs, 0, 0, "", errAmbiguous, []string{ReviewMode, EscalationMode}, []string{"A", "B"}, &Escalation{Threads: []string{second}, Error: errAmbiguous.Error()}},
		{"large diff starts the second reviewer alongside", twoHighs, earlyEscalationLines - 2, 0, "", nil, []string{EscalationMode, ReviewMode}, []string{"B", "A", "New", "Also new"}, &Escalation{Early: true, Threads: []string{second}, Added: 2}},
		{"large diff without a spare slot escalates after", twoHighs, earlyEscalationLines - 2, 1, "", nil, []string{ReviewMode, EscalationMode}, []string{"B", "A", "New", "Also new"}, &Escalation{Threads: []string{second}, Added: 2}},
		{"early second reviewer stops when not needed", oneHigh, earlyEscalationLines - 2, 0, "", nil, []string{EscalationMode, ReviewMode}, []string{"Wrong result"}, &Escalation{Early: true, Unneeded: true, Threads: []string{second}}},
		{"re-review after an escalated review starts alongside", twoHighs, earlyEscalationLines - 2, 0, twoHighs, nil, []string{EscalationMode, ReviewMode}, []string{"B", "A", "New", "Also new"}, &Escalation{Early: true, Threads: []string{second}, Added: 2}},
		{"re-review after an unescalated review escalates after", twoHighs, earlyEscalationLines - 2, 0, oneHigh, nil, []string{ReviewMode, EscalationMode}, []string{"B", "A", "New", "Also new"}, &Escalation{Threads: []string{second}, Added: 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, gh := newGitHub(t)
			f.bigFile = tc.bigFile
			amp := &fakeAmp{}
			secondStarted := make(chan struct{})
			amp.byMode = func(ctx context.Context, mode string, onThread func(string) error) (string, error) {
				if mode == ReviewMode {
					if tc.bigFile > 0 && tc.slots == 0 && tc.previous != oneHigh {
						// The first reviewer finishes only once the second is running.
						select {
						case <-secondStarted:
						case <-time.After(5 * time.Second):
							return "", errors.New("second reviewer did not start alongside")
						}
					}
					return tc.first, onThread(testThread)
				}
				if err := onThread(second); err != nil {
					return "", err
				}
				close(secondStarted)
				// The 30-minute job would otherwise leave the second reviewer 27.
				if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > EscalationLimit {
					return "", errors.New("second reviewer has no limit of its own")
				}
				if tc.first == oneHigh {
					<-ctx.Done() // An unneeded early run is stopped.
					return "", errors.Join(errAmbiguous, ctx.Err())
				}
				return extra, tc.secondErr
			}
			slots := tc.slots
			if slots == 0 {
				slots = 4
			}
			s, st, _, _ := fixtureService(t, "user-one", amp, gh, semaphore.NewWeighted(slots))
			a := fixtureApp(t, "lox")
			a.TimeoutMinutes = 30 // Escalation needs more than its reserve left.
			if err := s.Save(t.Context(), a); err != nil {
				t.Fatal(err)
			}
			if tc.previous != "" {
				result, err := ParseResult(tc.previous)
				if err != nil {
					t.Fatal(err)
				}
				old := Job{ID: "previous", App: a.ID, OwnerID: "user-one", RepositoryID: 44, Repository: "lox/repo", Number: 7, HeadSHA: strings.Repeat("e", 40), Status: "succeeded", Result: &result, Created: 1, Revision: 1}
				if err := st.InsertReview(t.Context(), old.record(), nil); err != nil {
					t.Fatal(err)
				}
			}
			if got := deliver(t, s, a, fixturePull("lox/repo", 44), "delivery", "pull_request", "opened", nil); got != 202 {
				t.Fatalf("intake %d", got)
			}
			if err := s.Step(t.Context()); err != nil {
				t.Fatal(err)
			}
			j := history(t, s)[0]
			if j.Result == nil {
				t.Fatalf("no stored result: %s", j.Error)
			}
			if (j.Previous != nil) != (tc.previous != "") {
				t.Fatalf("previous review %+v", j.Previous)
			}
			wantTrigger := tc.wantEscalated != nil && !tc.wantEscalated.Unneeded
			if j.ShadowRisk == nil || j.ShadowRisk.PrimaryTriggered == nil || *j.ShadowRisk.PrimaryTriggered != wantTrigger {
				t.Fatalf("expected primary trigger %v, got %+v", wantTrigger, j.ShadowRisk)
			}
			titles := []string{}
			for _, f := range j.Result.Findings {
				titles = append(titles, f.Title)
			}
			if j.Status != "succeeded" || j.Conclusion != "failure" || !slices.Equal(slices.Sorted(slices.Values(amp.modes)), slices.Sorted(slices.Values(tc.wantModes))) || !slices.Equal(titles, tc.wantFindings) {
				t.Fatalf("status %s conclusion %s modes %v findings %v", j.Status, j.Conclusion, amp.modes, titles)
			}
			if !reflect.DeepEqual(j.Escalation, tc.wantEscalated) {
				t.Fatalf("escalation %+v", j.Escalation)
			}
			f.mu.Lock()
			check := f.checks[j.CheckID]
			f.mu.Unlock()
			if summary := check["output"].(map[string]any)["summary"].(string); summary != j.Result.Summary || strings.Contains(summary, "second reviewer") {
				t.Fatalf("published summary %q", summary)
			}
			annotations := check["output"].(map[string]any)["annotations"].([]any)
			if len(annotations) != len(titles) || annotations[0].(map[string]any)["title"] != titles[0] || strings.Contains(j.Result.Summary, "Discarded claim") {
				t.Fatalf("published %d annotations, summary %q", len(annotations), j.Result.Summary)
			}
			if check["details_url"] != "https://ampcode.com/threads/"+testThread || len(j.Threads) != len(tc.wantModes) {
				t.Fatalf("check link %v threads %+v", check["details_url"], j.Threads)
			}
			// Archiving also stops a second reviewer that may still be running.
			if slices.ContainsFunc(j.Threads, func(t Thread) bool { return !t.Archived }) {
				t.Fatalf("unarchived threads %+v", j.Threads)
			}
		})
	}
}

func TestEscalationLimitStopsSecondReviewer(t *testing.T) {
	const second = "T-00000000-0000-0000-0000-000000000456"
	limit := EscalationLimit
	EscalationLimit = 50 * time.Millisecond
	t.Cleanup(func() { EscalationLimit = limit })
	f, gh := newGitHub(t)
	f.bigFile = earlyEscalationLines
	amp := &fakeAmp{}
	archived := func() bool {
		amp.mu.Lock()
		defer amp.mu.Unlock()
		return slices.ContainsFunc(amp.keys, func(k string) bool { return strings.HasSuffix(k, ":"+second) })
	}
	amp.byMode = func(ctx context.Context, mode string, onThread func(string) error) (string, error) {
		if mode == EscalationMode {
			if err := onThread(second); err != nil {
				return "", err
			}
			<-ctx.Done()
			return "", errors.Join(errAmbiguous, ctx.Err())
		}
		// The first review is still running when the second hits its limit.
		for deadline := time.Now().Add(5 * time.Second); !archived(); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				return "", errors.New("second reviewer was not archived at its limit")
			}
		}
		return `{"summary":"Reviewed","findings":[]}`, onThread(testThread)
	}
	s, _, _, _ := fixtureService(t, "user-one", amp, gh, semaphore.NewWeighted(4))
	a := fixtureApp(t, "lox")
	a.TimeoutMinutes = 30
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	deliver(t, s, a, fixturePull("lox/repo", 44), "delivery", "pull_request", "opened", nil)
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	if j := history(t, s)[0]; j.Status != "succeeded" {
		t.Fatalf("status %s: %s", j.Status, j.Error)
	}
	amp.mu.Lock()
	defer amp.mu.Unlock()
	// One archive at the limit and one usage read; cleanup does not archive again.
	if n := len(slices.DeleteFunc(slices.Clone(amp.keys), func(k string) bool { return !strings.HasSuffix(k, ":"+second) })); n != 2 {
		t.Fatalf("second reviewer has %d archive or usage calls", n)
	}
}

func TestRestartDuringEscalationPublishesFirstReview(t *testing.T) {
	t.Parallel()
	const second = "T-00000000-0000-0000-0000-000000000456"
	first := fullAnswer(t, true)
	f, gh := newGitHub(t)
	amp := &fakeAmp{}
	escalating := make(chan struct{})
	amp.byMode = func(ctx context.Context, mode string, onThread func(string) error) (string, error) {
		if mode == ReviewMode {
			return first, onThread(testThread)
		}
		if err := onThread(second); err != nil {
			return "", err
		}
		close(escalating)
		<-ctx.Done() // The gateway stops before the second reviewer finishes.
		return "", errors.Join(errAmbiguous, ctx.Err())
	}
	s, st, _, _ := fixtureService(t, "user", amp, gh, semaphore.NewWeighted(4))
	a := fixtureApp(t, "lox")
	a.TimeoutMinutes = 30
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	deliver(t, s, a, fixturePull("lox/repo", 44), "first", "pull_request", "opened", nil)
	finished := func() int { f.mu.Lock(); defer f.mu.Unlock(); return f.finished }
	stepCtx, shutdown := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Step(stepCtx) }()
	<-escalating
	// A deploy shuts down gracefully: the running job is cancelled first.
	shutdown()
	<-done
	if j := history(t, s)[0]; j.Status != "unknown" || j.Phase != "escalating" || j.Result == nil || len(j.Result.Findings) != 20 || finished() != 0 {
		t.Fatalf("shutdown discarded the saved first review: %+v", j)
	}
	restarted, err := New(t.Context(), "user", st, amp, gh, semaphore.NewWeighted(4))
	if err != nil {
		t.Fatal(err)
	}
	maintain := func(want string) Job {
		t.Helper()
		if err := restarted.Maintain(t.Context()); err != nil {
			t.Fatal(err)
		}
		j := history(t, restarted)[0]
		if j.Status != want {
			t.Fatalf("status %s, want %s", j.Status, want)
		}
		return j
	}
	// The second reviewer may still be running: archive it, publish nothing yet.
	if j := maintain("unknown"); j.Phase != "escalating" || finished() != 0 || !slices.Contains(amp.keys, a.AmpKey+":"+second) {
		t.Fatalf("published before the second reviewer stopped: %+v", j)
	}
	amp.mu.Lock()
	amp.stopped = true
	amp.mu.Unlock()
	j := maintain("succeeded")
	if j.ShadowRisk == nil || j.ShadowRisk.PrimaryTriggered == nil || !*j.ShadowRisk.PrimaryTriggered {
		t.Fatal("recovery lost the primary escalation decision")
	}
	f.mu.Lock()
	output := f.checks[j.CheckID]["output"].(map[string]any)
	f.mu.Unlock()
	if finished() != 1 || len(output["annotations"].([]any)) != 20 || j.Result.Findings[0].Title != "39" || j.Conclusion != "failure" || j.Escalation == nil || j.Escalation.Error == "" {
		t.Fatalf("first review not published alone: %+v %v", j, output)
	}
	maintain("succeeded")
	if finished() != 1 {
		t.Fatal("recovered publication resent")
	}
}

func TestOwnerCancelDuringEscalationPublishesNothing(t *testing.T) {
	t.Parallel()
	f, gh := newGitHub(t)
	amp := &fakeAmp{}
	escalating := make(chan struct{})
	amp.byMode = func(ctx context.Context, mode string, onThread func(string) error) (string, error) {
		if mode == ReviewMode {
			return `{"summary":"Reviewed","findings":[{"severity":"high","title":"A","message":"m","suggestion":"s","path":"main.go","startLine":3},{"severity":"high","title":"B","message":"m","suggestion":"s","path":"main.go","startLine":4}]}`, onThread(testThread)
		}
		if err := onThread("T-00000000-0000-0000-0000-000000000456"); err != nil {
			return "", err
		}
		close(escalating)
		<-ctx.Done()
		return "", errors.Join(errAmbiguous, ctx.Err())
	}
	s, _, _, _ := fixtureService(t, "user", amp, gh, semaphore.NewWeighted(4))
	a := fixtureApp(t, "lox")
	a.TimeoutMinutes = 30
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	deliver(t, s, a, fixturePull("lox/repo", 44), "first", "pull_request", "opened", nil)
	done := make(chan error, 1)
	go func() { done <- s.Step(t.Context()) }()
	<-escalating
	if err := s.Cancel(t.Context(), history(t, s)[0].ID, false); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	j := history(t, s)[0]
	f.mu.Lock()
	check := f.checks[j.CheckID]
	f.mu.Unlock()
	if j.Status != "cancelled" || check["conclusion"] != "cancelled" || check["output"].(map[string]any)["annotations"] != nil {
		t.Fatalf("cancelled review published: %s %v", j.Status, check)
	}
}

// The last live-state check catches a PR that closed after the final poll,
// so the finished review publishes nothing.
func TestPullClosedAsReviewEndsPublishesNothing(t *testing.T) {
	t.Parallel()
	f, gh := newGitHub(t)
	amp := &fakeAmp{}
	amp.execute = func(ctx context.Context, key string, j Job, onThread func(string) error) (string, error) {
		f.mu.Lock()
		p := f.pulls["lox/repo"]
		p.State = "closed"
		f.pulls["lox/repo"] = p
		f.mu.Unlock()
		return (&fakeAmp{}).Execute(ctx, key, ReviewMode, j, onThread, func(string, StreamUsage) {})
	}
	s, _, _, _ := fixtureService(t, "user", amp, gh, semaphore.NewWeighted(4))
	a := fixtureApp(t, "lox")
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	deliver(t, s, a, fixturePull("lox/repo", 44), "first", "pull_request", "opened", nil)
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	j := history(t, s)[0]
	check := f.checks[j.CheckID]
	// The fake keeps only the last output, so count conclusions: a
	// publication followed by a cancellation would leave the same check.
	if j.Status != "cancelled" || f.concludes != 1 || check["conclusion"] != "cancelled" || check["output"].(map[string]any)["annotations"] != nil {
		t.Fatalf("review of a closed PR published: %s, %d conclusions, %v", j.Status, f.concludes, check)
	}
}

func TestSecondReviewerRegistersDuringCheckLink(t *testing.T) {
	f, gh := newGitHub(t)
	f.bigFile = earlyEscalationLines
	linking, registered := make(chan struct{}), make(chan struct{})
	gh.Client = &http.Client{Transport: reviewTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method == "PATCH" && strings.Contains(r.URL.Path, "/check-runs/") && r.Body != nil {
			select {
			case <-linking:
			default:
				close(linking)
				select {
				case <-registered:
				case <-time.After(3 * time.Second):
					t.Error("GitHub link blocked the second reviewer's source grant")
				}
			}
		}
		return http.DefaultTransport.RoundTrip(r)
	})}
	amp := &fakeAmp{byMode: func(ctx context.Context, mode string, onThread func(string) error) (string, error) {
		const result = `{"summary":"Reviewed","findings":[]}`
		if mode == ReviewMode {
			return result, onThread(testThread)
		}
		select {
		case <-linking:
		case <-ctx.Done():
			return "", ctx.Err()
		}
		if err := onThread("T-00000000-0000-0000-0000-000000000456"); err != nil {
			return "", err
		}
		close(registered)
		return result, nil
	}}
	s, _, _, _ := fixtureService(t, "user", amp, gh, semaphore.NewWeighted(3))
	a := fixtureApp(t, "lox")
	a.TimeoutMinutes = 30
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	deliver(t, s, a, fixturePull("lox/repo", 44), "first", "pull_request", "opened", nil)
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	if j := history(t, s)[0]; len(j.Threads) != 2 || j.Status != "succeeded" {
		t.Fatal(j.Status, len(j.Threads))
	}
}

// A first reviewer that fails while an early second reviewer still runs
// stops and waits for it, so the saved outcome includes the second's thread.
func TestFailedFirstReviewerWaitsForSecond(t *testing.T) {
	t.Parallel()
	const second = "T-00000000-0000-0000-0000-000000000456"
	f, gh := newGitHub(t)
	f.bigFile = earlyEscalationLines - 2
	amp := &fakeAmp{}
	started := make(chan struct{})
	var returned atomic.Bool
	amp.byMode = func(ctx context.Context, mode string, onThread func(string) error) (string, error) {
		if mode == ReviewMode {
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				return "", errors.New("second reviewer did not start alongside")
			}
			return "", errors.Join(errors.New("Amp review failed"), onThread(testThread))
		}
		close(started)
		<-ctx.Done()
		defer returned.Store(true)
		// Amp names the second thread only as its CLI is stopped.
		return "", errors.Join(errAmbiguous, onThread(second))
	}
	slots := semaphore.NewWeighted(4)
	// By the time the check closes, the second reviewer has returned and
	// released its slot: only the attempt's own slot is still held.
	joined := false
	f.onConclude = func() {
		if joined = returned.Load() && slots.TryAcquire(3); joined {
			slots.Release(3)
		}
	}
	s, _, _, _ := fixtureService(t, "user", amp, gh, slots)
	a := fixtureApp(t, "lox")
	a.TimeoutMinutes = 30
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	deliver(t, s, a, fixturePull("lox/repo", 44), "first", "pull_request", "opened", nil)
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	j := history(t, s)[0]
	var threads []string
	for _, thread := range j.Threads {
		threads = append(threads, thread.ID)
	}
	if j.Status != "failed" || !slices.Equal(threads, []string{testThread, second}) || j.Escalation == nil || !slices.Equal(j.Escalation.Threads, []string{second}) {
		t.Fatalf("status %s, threads %v, escalation %+v", j.Status, threads, j.Escalation)
	}
	if !joined || f.checks[j.CheckID]["conclusion"] != "failure" {
		t.Fatalf("second reviewer joined before finish: %v; check %v", joined, f.checks[j.CheckID])
	}
}

func TestWebhookAuthorizationAcrossAppsAndAccounts(t *testing.T) {
	t.Parallel()
	_, gh := newGitHub(t)
	slots := semaphore.NewWeighted(4)
	s, _, _, _ := fixtureService(t, "user-one", &fakeAmp{}, gh, slots)
	other, _, _, _ := fixtureService(t, "user-two", &fakeAmp{}, gh, slots)
	a, b := fixtureApp(t, "lox"), fixtureApp(t, "sporevm")
	for _, app := range []App{a, b} {
		if err := s.Save(t.Context(), app); err != nil {
			t.Fatal(err)
		}
	}
	if got := deliver(t, s, a, fixturePull("lox/repo", 44), "valid", "pull_request", "opened", nil); got != 202 {
		t.Fatalf("got %d want 202", got)
	}
	if got := deliver(t, s, b, fixturePull("sporevm/repo", 55), "second-app", "pull_request", "opened", nil); got != 202 {
		t.Fatalf("got %d want 202", got)
	}
	bad := a
	bad.WebhookSecret = b.WebhookSecret
	if got := deliver(t, s, bad, fixturePull("lox/repo", 44), "bad-signature", "pull_request", "opened", nil); got != 401 {
		t.Fatal(got)
	}
	if len(history(t, s)) != 2 || len(history(t, other)) != 0 {
		t.Fatal("tenant history leaked")
	}
	if err := other.Rerun(t.Context(), history(t, s)[0].ID, "cross-owner", true); err == nil {
		t.Fatal("cross-owner rerun accepted")
	}
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	j := history(t, s)[1]
	got := deliver(t, s, b, fixturePull("sporevm/repo", 55), "foreign-check", "check_run", "rerequested", func(m map[string]any) {
		m["check_run"] = map[string]any{"id": j.CheckID, "external_id": j.ID, "app": map[string]int64{"id": b.AppID}}
	})
	if got != 403 {
		t.Fatalf("foreign check accepted: %d", got)
	}
}

func TestDraftCancellationAndConfigurationRevocation(t *testing.T) {
	t.Parallel()
	f, gh := newGitHub(t)
	s, _, _, _ := fixtureService(t, "user", &fakeAmp{}, gh, semaphore.NewWeighted(4))
	a := fixtureApp(t, "lox")
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	p := fixturePull("lox/repo", 44)
	p.Draft = true
	if got := deliver(t, s, a, p, "draft", "pull_request", "opened", nil); got != 202 || len(history(t, s)) != 0 {
		t.Fatal("draft queued")
	}
	p.Draft = false
	deliver(t, s, a, p, "ready", "pull_request", "ready_for_review", nil)
	deliver(t, s, a, p, "closed", "pull_request", "closed", nil)
	if history(t, s)[0].Status != "queued" {
		t.Fatal("stale close cancelled an open PR")
	}
	p.State = "closed"
	f.pulls["lox/repo"] = p
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	if history(t, s)[0].Status != "cancelled" {
		t.Fatal("close did not cancel")
	}
	deliver(t, s, a, p, "reopen", "pull_request", "reopened", nil)
	a.Enabled = false
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	if history(t, s)[0].Status != "cancelled" {
		t.Fatal("revoked job executed")
	}
}

func TestAmbiguousWritesRecoverWithoutReplay(t *testing.T) {
	t.Parallel()
	for _, phase := range []string{"create", "publish", "published-checkpoint", "launch"} {
		t.Run(phase, func(t *testing.T) {
			f, gh := newGitHub(t)
			amp := &fakeAmp{}
			if phase == "launch" {
				amp.execute = func(context.Context, string, Job, func(string) error) (string, error) { return "", errAmbiguous }
			}
			s, st, _, _ := fixtureService(t, "user", amp, gh, semaphore.NewWeighted(4))
			a := fixtureApp(t, "lox")
			if err := s.Save(t.Context(), a); err != nil {
				t.Fatal(err)
			}
			f.loseCreate, f.losePublish = phase == "create", phase == "publish" || phase == "published-checkpoint"
			deliver(t, s, a, fixturePull("lox/repo", 44), "first", "pull_request", "opened", nil)
			if err := s.Step(t.Context()); err != nil {
				t.Fatal(err)
			}
			j := history(t, s)[0]
			if j.Status != "unknown" {
				t.Fatalf("expected unknown, got %s", j.Status)
			}
			if b, err := s.Blocker(t.Context()); err != nil || b == nil || b.ID != j.ID {
				t.Fatalf("unknown review does not report pausing the account: %v %v", b, err)
			}
			if phase == "published-checkpoint" {
				// GitHub accepted publication, but the final success write failed.
				// The fallback can retain the completed phase with unknown status.
				j.Phase = "completed"
				if err := s.update(t.Context(), &j); err != nil {
					t.Fatal(err)
				}
			}
			restarted, err := New(t.Context(), "user", st, amp, gh, semaphore.NewWeighted(4))
			if err != nil {
				t.Fatal(err)
			}
			if phase == "publish" || phase == "published-checkpoint" {
				// A closed check alone doesn't prove our publication landed.
				check := f.checks[j.CheckID]
				conclusion := check["conclusion"]
				check["conclusion"] = "cancelled"
				if err := restarted.Maintain(t.Context()); err != nil {
					t.Fatal(err)
				}
				if got := history(t, restarted)[0]; got.Status != "unknown" || f.concludes != 1 || len(amp.modes) != 1 {
					t.Fatalf("mismatched conclusion: %s, %d writes, %d launches", got.Status, f.concludes, len(amp.modes))
				}
				check["conclusion"] = conclusion
			}
			if phase == "create" {
				// A partial match must leave the queue paused until GitHub
				// returns the check belonging to this review.
				mismatches := map[string]any{
					"app":         map[string]int{"id": 2},
					"head_sha":    strings.Repeat("f", 40),
					"external_id": "another-job",
				}
				for _, check := range f.checks {
					for field, other := range mismatches {
						original := check[field]
						check[field] = other
						if err := restarted.Maintain(t.Context()); err != nil {
							t.Fatal(err)
						}
						if got := history(t, restarted)[0]; got.Status != "unknown" || got.CheckID != 0 {
							t.Fatalf("mismatched %s: status %s, check %d", field, got.Status, got.CheckID)
						}
						check[field] = original
					}
				}
			}
			if err := restarted.Maintain(t.Context()); err != nil {
				t.Fatal(err)
			}
			j = history(t, restarted)[0]
			want := "unknown"
			if phase == "create" {
				want = "queued"
			}
			if phase == "publish" || phase == "published-checkpoint" {
				want = "succeeded"
			}
			if j.Status != want {
				t.Fatalf("recovery %s want %s", j.Status, want)
			}
			if b, err := restarted.Blocker(t.Context()); err != nil || (b != nil) != (want == "unknown") {
				t.Fatalf("after recovery to %s, blocker %v %v", want, b, err)
			}
			if phase == "create" {
				f.loseCreate = false
				if err := restarted.Step(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			if f.created != 1 {
				t.Fatal("ambiguous check creation replayed")
			}
			if (phase == "publish" || phase == "published-checkpoint") && f.finished != 1 {
				t.Fatal("annotations replayed")
			}
		})
	}
}

func TestFinalizationStorageFailureStopsWorker(t *testing.T) {
	t.Parallel()
	for _, status := range []string{"running", "failed"} {
		t.Run(status, func(t *testing.T) {
			f, gh := newGitHub(t)
			amp := &fakeAmp{}
			s, st, path, _ := fixtureService(t, "user", amp, gh, semaphore.NewWeighted(4))
			db, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			amp.execute = func(context.Context, string, Job, func(string) error) (string, error) {
				_, err := db.Exec(`CREATE TRIGGER fail_finalization BEFORE UPDATE ON reviews
WHEN NEW.status='` + status + `' BEGIN SELECT RAISE(ABORT, 'test finalization failure'); END`)
				if err != nil {
					t.Fatal(err)
				}
				return "", errors.New("execution rejected")
			}
			a := fixtureApp(t, "lox")
			if err := s.Save(t.Context(), a); err != nil {
				t.Fatal(err)
			}
			deliver(t, s, a, fixturePull("lox/repo", 44), "write-failure", "pull_request", "opened", nil)
			if err := s.Step(t.Context()); err == nil || !strings.Contains(err.Error(), "test finalization failure") {
				t.Fatalf("worker hid persistence failure: %v", err)
			}
			if _, err := db.Exec(`DROP TRIGGER fail_finalization`); err != nil {
				t.Fatal(err)
			}
			restarted, err := New(t.Context(), "user", st, amp, gh, semaphore.NewWeighted(4))
			if err != nil {
				t.Fatal(err)
			}
			if err := restarted.Maintain(t.Context()); err != nil {
				t.Fatal(err)
			}
			want, finished := "unknown", 0
			if status == "failed" {
				want, finished = "failed", 1
			}
			if j := history(t, restarted)[0]; j.Status != want || f.finished != finished {
				t.Fatalf("recovery status %s, completed checks %d", j.Status, f.finished)
			}
		})
	}
}

func TestDefiniteGitHubRejectionsDoNotBlockAccount(t *testing.T) {
	t.Parallel()
	for _, phase := range []string{"create", "publish"} {
		for _, code := range []int{422, 408} {
			t.Run(fmt.Sprintf("%s/%d", phase, code), func(t *testing.T) {
				f, gh := newGitHub(t)
				s, _, _, _ := fixtureService(t, "user", &fakeAmp{}, gh, semaphore.NewWeighted(4))
				a := fixtureApp(t, "lox")
				if err := s.Save(t.Context(), a); err != nil {
					t.Fatal(err)
				}
				if phase == "create" {
					f.rejectCreate = code
				} else {
					f.rejectPublish = code
				}
				deliver(t, s, a, fixturePull("lox/repo", 44), "rejected", "pull_request", "opened", nil)
				if err := s.Step(t.Context()); err != nil {
					t.Fatal(err)
				}
				want := "failed"
				if code == 408 {
					want = "unknown" // A timeout is not a definite rejection.
				}
				if j := history(t, s)[0]; j.Status != want || f.finished != 0 {
					t.Fatalf("status %s, want %s; completed writes %d", j.Status, want, f.finished)
				}
				// A refused or lost publication is never followed by a close.
				if phase == "publish" && f.concludes != 1 {
					t.Fatalf("%d attempts to conclude the check, want 1", f.concludes)
				}
			})
		}
	}
}

func TestMissingAmpProjectFailsWithoutBlockingAccount(t *testing.T) {
	t.Parallel()
	f, gh := newGitHub(t)
	amp := &fakeAmp{projectErr: errors.New("no accessible project")}
	s, _, _, _ := fixtureService(t, "user", amp, gh, semaphore.NewWeighted(4))
	a := fixtureApp(t, "lox")
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	deliver(t, s, a, fixturePull("lox/repo", 44), "missing", "pull_request", "opened", nil)
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	j := history(t, s)[0]
	if j.Status != "failed" || len(amp.modes) != 0 || f.checks[j.CheckID]["conclusion"] != "failure" {
		t.Fatalf("status %s, launches %d, conclusion %v", j.Status, len(amp.modes), f.checks[j.CheckID]["conclusion"])
	}
	// Once the project exists, a plain rerun proceeds: nothing waits on acknowledgement.
	amp.projectErr = nil
	if err := s.Rerun(t.Context(), j.ID, "after-project", false); err != nil {
		t.Fatal(err)
	}
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	if j := history(t, s)[0]; j.Status != "succeeded" || len(amp.modes) == 0 {
		t.Fatalf("rerun %s after %d launches, want succeeded", j.Status, len(amp.modes))
	}
}

func TestLaunchWithoutThreadResolvesFromAmpThreadList(t *testing.T) {
	settle := launchSettle
	launchSettle = 0
	t.Cleanup(func() { launchSettle = settle })
	// found names the reviewer whose thread Amp lists: none, the first, or
	// only an early second reviewer, which cannot stand in for the first.
	for _, found := range []string{"none", "first", "second", "legacy"} {
		t.Run(found, func(t *testing.T) {
			f, gh := newGitHub(t)
			amp := &fakeAmp{}
			// The CLI exits before its stream names a thread.
			amp.execute = func(context.Context, string, Job, func(string) error) (string, error) { return "", errAmbiguous }
			covered, titles := false, []string{}
			amp.launched = func(listed []string) ([]listedThread, bool, error) {
				titles = listed
				switch found {
				case "first":
					return []listedThread{{ID: testThread, Title: listed[0]}}, covered, nil
				case "second":
					return []listedThread{{ID: testThread, Title: listed[1]}}, covered, nil
				case "legacy":
					return []listedThread{{ID: testThread, Title: listed[2]}}, covered, nil
				}
				return nil, covered, nil
			}
			s, _, _, _ := fixtureService(t, "user", amp, gh, semaphore.NewWeighted(4))
			a := fixtureApp(t, "lox")
			if err := s.Save(t.Context(), a); err != nil {
				t.Fatal(err)
			}
			deliver(t, s, a, fixturePull("lox/repo", 44), "lost", "pull_request", "opened", nil)
			if err := s.Step(t.Context()); err != nil {
				t.Fatal(err)
			}
			maintain := func() Job {
				t.Helper()
				if err := s.Maintain(t.Context()); err != nil {
					t.Fatal(err)
				}
				return history(t, s)[0]
			}
			// A listing that may not reach back to the launch cannot prove
			// no thread exists, but a thread it does find counts.
			if j := maintain(); j.Status != "unknown" || f.finished != 0 || (found != "none") != (len(j.Threads) == 1) {
				t.Fatalf("partial listing: %s, closes %d, threads %d", j.Status, f.finished, len(j.Threads))
			}
			covered = true
			j := maintain()
			other := launchTitle(j, EscalationMode)
			if want := "Review lox/repo#7 · " + j.ID[:8]; other == want || strings.Contains(other, "second") || !slices.Equal(titles, []string{want, other, want + " · second"}) {
				t.Fatalf("listed titles %q for job %s", titles, j.ID)
			}
			if (found == "second" || found == "legacy") && (j.Escalation == nil || !slices.Equal(j.Escalation.Threads, []string{testThread})) {
				t.Fatalf("second reviewer recorded as %+v", j.Escalation)
			}
			if found == "first" {
				// The launch did start a thread: keep it for the usual recovery.
				if j.Status != "unknown" || len(j.Threads) != 1 || j.Threads[0].ID != testThread || f.finished != 0 {
					t.Fatalf("found thread not recorded: %s %+v, closes %d", j.Status, j.Threads, f.finished)
				}
				return
			}
			if j.Status != "failed" || f.checks[j.CheckID]["conclusion"] != "failure" || f.finished != 1 {
				t.Fatalf("status %s, conclusion %v, closes %d", j.Status, f.checks[j.CheckID]["conclusion"], f.finished)
			}
			if got := maintain(); (found == "second" || found == "legacy") && !got.Threads[0].Archived {
				t.Fatal("orphaned second reviewer not archived")
			}
			if f.finished != 1 {
				t.Fatal("check close resent")
			}
			// Nothing waits on the owner: a plain rerun runs.
			amp.execute = nil
			if err := s.Rerun(t.Context(), j.ID, "rerun", false); err != nil {
				t.Fatal(err)
			}
			if err := s.Step(t.Context()); err != nil {
				t.Fatal(err)
			}
			if got := history(t, s)[0]; got.Status != "succeeded" {
				t.Fatalf("rerun %s, want succeeded", got.Status)
			}
		})
	}
}

func TestRestartMidReviewPublishesThreadAnswer(t *testing.T) {
	t.Parallel()
	review := fullAnswer(t, false)
	// A deploy cancels the worker; a failure elsewhere in Run cancels it with
	// that error as the cause. Neither is a timeout or an owner stop.
	causes := map[string]error{"deploy": nil, "worker-error": errors.New("storage failed"), "worker-deadline": fmt.Errorf("persist outcome: %w", context.DeadlineExceeded)}
	for _, valid := range []bool{true, false} {
		for name, cause := range causes {
			t.Run(fmt.Sprint(name, "-valid-", valid), func(t *testing.T) {
				f, gh := newGitHub(t)
				amp := &fakeAmp{}
				shutdown, stop := context.WithCancelCause(t.Context())
				amp.execute = func(ctx context.Context, _ string, _ Job, onThread func(string) error) (string, error) {
					if err := onThread(testThread); err != nil {
						return "", err
					}
					// The gateway stops; the detached thread keeps working.
					stop(cause)
					<-ctx.Done()
					return "", errors.Join(errAmbiguous, ctx.Err())
				}
				s, _, _, _ := fixtureService(t, "user", amp, gh, semaphore.NewWeighted(4))
				a := fixtureApp(t, "lox")
				if err := s.Save(t.Context(), a); err != nil {
					t.Fatal(err)
				}
				deliver(t, s, a, fixturePull("lox/repo", 44), "deploy", "pull_request", "opened", nil)
				if err := s.Step(shutdown); err != nil {
					t.Fatal(err)
				}
				maintain := func() Job {
					t.Helper()
					if err := s.Maintain(t.Context()); err != nil {
						t.Fatal(err)
					}
					return history(t, s)[0]
				}
				// The thread is still working: wait without stopping it or closing the check.
				if j := maintain(); j.Status != "unknown" || j.Threads[0].Archived || f.finished != 0 {
					t.Fatalf("status %s, archived %v, closes %d", j.Status, j.Threads[0].Archived, f.finished)
				}
				amp.stopped, amp.answer = true, "I ran out of time before finishing."
				if valid {
					amp.answer = review
				}
				j := maintain()
				if _, signed := s.VerifyAttestation(j); signed != valid {
					t.Fatalf("recovered answer: valid=%t signed=%t", valid, signed)
				}
				check := f.checks[j.CheckID]
				output, _ := check["output"].(map[string]any)
				if valid && (j.Status != "succeeded" || j.Result == nil || len(j.Result.Findings) != 20 || j.Result.Findings[0].Title != "39" || check["conclusion"] != j.Conclusion || output["annotations"] == nil) {
					t.Fatalf("thread answer not published: %s, conclusion %v, output %v", j.Status, check["conclusion"], output)
				}
				if !valid && (j.Status != "failed" || check["conclusion"] != "failure" || output["annotations"] != nil) {
					t.Fatalf("invalid answer not failed cleanly: %s, conclusion %v", j.Status, check["conclusion"])
				}
				// Nothing waits on the owner afterwards.
				amp.execute = nil
				if err := s.Rerun(t.Context(), j.ID, "rerun", false); err != nil {
					t.Fatal(err)
				}
				if err := s.Step(t.Context()); err != nil {
					t.Fatal(err)
				}
				if got := history(t, s)[0]; got.Status != "succeeded" {
					t.Fatalf("account did not resume: %s", got.Status)
				}
			})
		}
	}
}

func TestStoppedReviewNeverPublishesLateAnswer(t *testing.T) {
	review, _ := (&fakeAmp{}).Execute(t.Context(), "", ReviewMode, Job{}, func(string) error { return nil }, func(string, StreamUsage) {})
	// An owner cancel, the job's own time limit, and an owner cancel that
	// arrives after a deploy already ended the worker all stop the review.
	for _, how := range []string{"cancel", "timeout", "cancel-after-deploy"} {
		t.Run(how, func(t *testing.T) {
			if how == "timeout" {
				defer func(old func(Job) time.Duration) { jobTimeout = old }(jobTimeout)
				jobTimeout = func(Job) time.Duration { return 500 * time.Millisecond }
			}
			f, gh := newGitHub(t)
			amp := &fakeAmp{}
			var s *Service
			shutdown, deploy := context.WithCancel(t.Context())
			amp.execute = func(ctx context.Context, _ string, j Job, onThread func(string) error) (string, error) {
				if err := onThread(testThread); err != nil {
					return "", err
				}
				if how == "cancel-after-deploy" {
					deploy()
					<-ctx.Done()
				}
				if how != "timeout" {
					if err := s.Cancel(t.Context(), j.ID, false); err != nil {
						return "", err
					}
				}
				// The CLI detaches before a terminal result.
				select {
				case <-ctx.Done():
				case <-time.After(10 * time.Second):
					return "", errors.New("review was never stopped")
				}
				return "", errors.Join(errAmbiguous, ctx.Err())
			}
			s, _, _, _ = fixtureService(t, "user", amp, gh, semaphore.NewWeighted(4))
			a := fixtureApp(t, "lox")
			if err := s.Save(t.Context(), a); err != nil {
				t.Fatal(err)
			}
			deliver(t, s, a, fixturePull("lox/repo", 44), "stop", "pull_request", "opened", nil)
			if err := s.Step(shutdown); err != nil {
				t.Fatal(err)
			}
			j := history(t, s)[0]
			if j.Status != "unknown" || !j.Stopped || len(j.Threads) != 1 || f.finished != 0 {
				t.Fatalf("stopped review: %s (%s), stopped %v, threads %d, closes %d", j.Status, j.Error, j.Stopped, len(j.Threads), f.finished)
			}
			// The detached thread is stopped at once rather than left to finish.
			if err := s.Maintain(t.Context()); err != nil {
				t.Fatal(err)
			}
			if j := history(t, s)[0]; !j.Threads[0].Archived || f.finished != 0 {
				t.Fatalf("thread archived %v, closes %d", j.Threads[0].Archived, f.finished)
			}
			// It finished with a valid review anyway: close the check, publish nothing.
			amp.stopped, amp.answer = true, review
			if err := s.Maintain(t.Context()); err != nil {
				t.Fatal(err)
			}
			j = history(t, s)[0]
			output, _ := f.checks[j.CheckID]["output"].(map[string]any)
			if j.Status != "cancelled" || j.Result != nil || f.checks[j.CheckID]["conclusion"] != "cancelled" || output["annotations"] != nil {
				t.Fatalf("late answer handled as %s, conclusion %v, output %v", j.Status, f.checks[j.CheckID]["conclusion"], output)
			}
		})
	}
}

func TestDeployAfterCheckCreationRequeuesWithSameCheck(t *testing.T) {
	t.Parallel()
	f, gh := newGitHub(t)
	shutdown, deploy := context.WithCancel(t.Context())
	// A deploy lands while the project is confirmed, after the check exists
	// and before anything is dispatched to Amp.
	amp := &fakeAmp{onProject: deploy}
	s, _, _, _ := fixtureService(t, "user", amp, gh, semaphore.NewWeighted(4))
	a := fixtureApp(t, "lox")
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	deliver(t, s, a, fixturePull("lox/repo", 44), "deploy", "pull_request", "opened", nil)
	if err := s.Step(shutdown); err != nil {
		t.Fatal(err)
	}
	j := history(t, s)[0]
	if j.Status != "unknown" || j.CheckID == 0 || f.finished != 0 {
		t.Fatalf("interrupted review: %s (%s), check %d, closes %d", j.Status, j.Error, j.CheckID, f.finished)
	}
	if err := s.Maintain(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := history(t, s)[0]; got.Status != "queued" || got.CheckID != j.CheckID {
		t.Fatalf("not requeued with its check: %s, check %d", got.Status, got.CheckID)
	}
	amp.onProject = nil
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := history(t, s)[0]; got.Status != "succeeded" || got.CheckID != j.CheckID || f.created != 1 || got.Error != "" || got.Completed == 0 {
		t.Fatalf("rerun: %s (%q), check %d, created %d", got.Status, got.Error, got.CheckID, f.created)
	}
}

func TestRequeuedReviewStoppedBeforeDispatchIsNotRerun(t *testing.T) {
	t.Parallel()
	f, gh := newGitHub(t)
	shutdown, deploy := context.WithCancel(t.Context())
	amp := &fakeAmp{onProject: deploy}
	s, _, _, _ := fixtureService(t, "user", amp, gh, semaphore.NewWeighted(4))
	a := fixtureApp(t, "lox")
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	deliver(t, s, a, fixturePull("lox/repo", 44), "deploy", "pull_request", "opened", nil)
	if err := s.Step(shutdown); err != nil {
		t.Fatal(err)
	}
	if err := s.Maintain(t.Context()); err != nil {
		t.Fatal(err)
	}
	id := history(t, s)[0].ID
	// The second attempt is cancelled while GitHub is unreachable, so it
	// cannot close its existing check.
	amp.onProject = nil
	f.mu.Lock()
	f.onToken = func() bool { _ = s.Cancel(t.Context(), id, false); return true }
	f.mu.Unlock()
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.onToken = nil
	f.mu.Unlock()
	j := history(t, s)[0]
	if j.Status != "unknown" || !j.Stopped || j.Phase != "creating_check" {
		t.Fatalf("stopped attempt: %s (%s), stopped %v, phase %s", j.Status, j.Error, j.Stopped, j.Phase)
	}
	// Workers before this fix stored the same attempt as preflight.
	j.Phase = "preflight"
	if err := s.update(t.Context(), &j); err != nil {
		t.Fatal(err)
	}
	if err := s.Maintain(t.Context()); err != nil {
		t.Fatal(err)
	}
	j = history(t, s)[0]
	if j.Status != "cancelled" || f.checks[j.CheckID]["conclusion"] != "cancelled" || f.created != 1 {
		t.Fatalf("cancelled review: %s, conclusion %v, created %d", j.Status, f.checks[j.CheckID]["conclusion"], f.created)
	}
}

func TestStopsWhileFinishingAreRefused(t *testing.T) {
	t.Parallel()
	f, gh := newGitHub(t)
	shutdown, deploy := context.WithCancel(t.Context())
	amp := &fakeAmp{onProject: deploy}
	s, _, _, _ := fixtureService(t, "user", amp, gh, semaphore.NewWeighted(4))
	a := fixtureApp(t, "lox")
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	deliver(t, s, a, fixturePull("lox/repo", 44), "deploy", "pull_request", "opened", nil)
	if err := s.Step(shutdown); err != nil {
		t.Fatal(err)
	}
	if err := s.Maintain(t.Context()); err != nil {
		t.Fatal(err)
	}
	id := history(t, s)[0].ID
	// The requeued attempt is cancelled at its first token request. The
	// finalizer's own request comes after it has started finishing: a second
	// stop and a revoking save there must neither panic nor claim to stop it.
	amp.onProject = nil
	calls, finishingErr, saveErr := 0, error(nil), error(nil)
	paused := a
	paused.Enabled = false
	f.mu.Lock()
	f.onToken = func() bool {
		if calls++; calls == 1 {
			_ = s.Cancel(t.Context(), id, false)
			return true
		}
		finishingErr = s.Cancel(t.Context(), id, false)
		saveErr = s.Save(t.Context(), paused)
		return false
	}
	f.mu.Unlock()
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || !errors.Is(finishingErr, ErrFinishing) || saveErr != nil {
		t.Fatalf("finishing: %d token calls, cancel %v, save %v", calls, finishingErr, saveErr)
	}
	if j := history(t, s)[0]; j.Status != "cancelled" || f.checks[j.CheckID]["conclusion"] != "cancelled" {
		t.Fatalf("stopped attempt: %s (%s), conclusion %v", j.Status, j.Error, f.checks[j.CheckID]["conclusion"])
	}
}

func TestDeployInterruptionsExhaustedCloseKnownCheck(t *testing.T) {
	t.Parallel()
	f, gh := newGitHub(t)
	amp := &fakeAmp{}
	s, _, _, _ := fixtureService(t, "user", amp, gh, semaphore.NewWeighted(4))
	a := fixtureApp(t, "lox")
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	deliver(t, s, a, fixturePull("lox/repo", 44), "deploy", "pull_request", "opened", nil)
	// Every attempt is interrupted after its check exists, before dispatch.
	for attempt := 1; attempt <= 3; attempt++ {
		shutdown, deploy := context.WithCancel(t.Context())
		amp.onProject = deploy
		if err := s.Step(shutdown); err != nil {
			t.Fatal(err)
		}
		if err := s.Maintain(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	j := history(t, s)[0]
	if j.Status != "failed" || j.Attempts != 3 || f.created != 1 || f.checks[j.CheckID]["conclusion"] != "failure" {
		t.Fatalf("exhausted review: %s after %d attempts, created %d, conclusion %v", j.Status, j.Attempts, f.created, f.checks[j.CheckID]["conclusion"])
	}
	// The account is not left paused behind it.
	amp.onProject = nil
	deliver(t, s, a, fixturePull("lox/repo", 44), "next", "pull_request", "reopened", nil)
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := history(t, s)[0]; got.Status != "succeeded" {
		t.Fatalf("account still paused: %s", got.Status)
	}
}

func TestRerunAllChecksRerunsLatestReview(t *testing.T) {
	t.Parallel()
	f, gh := newGitHub(t)
	s, _, _, _ := fixtureService(t, "user", &fakeAmp{}, gh, semaphore.NewWeighted(4))
	a := fixtureApp(t, "lox")
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	p := fixturePull("lox/repo", 44)
	deliver(t, s, a, p, "first", "pull_request", "opened", nil)
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	suite := func(app int64) func(map[string]any) {
		return func(m map[string]any) {
			// A fork's suite lists no pull requests.
			m["check_suite"] = map[string]any{"id": 9, "head_sha": p.Head.SHA, "app": map[string]int64{"id": app}, "pull_requests": []any{}}
		}
	}
	// Another App's suite is not this integration's to rerun.
	if got := deliver(t, s, a, p, "other-app", "check_suite", "rerequested", suite(a.AppID+1)); got != 202 || len(history(t, s)) != 1 {
		t.Fatalf("foreign suite: %d, %d reviews", got, len(history(t, s)))
	}
	// Our check is the last of exactly 1,000, on the suite's tenth page.
	f.suitePadding = 999
	if got := deliver(t, s, a, p, "rerun-all", "check_suite", "rerequested", suite(a.AppID)); got != 202 {
		t.Fatalf("rerun all: %d", got)
	}
	// A redelivery finds the rerun already queued and is still accepted.
	if got := deliver(t, s, a, p, "rerun-all", "check_suite", "rerequested", suite(a.AppID)); got != 202 || len(history(t, s)) != 2 {
		t.Fatalf("redelivery: %d, %d reviews", got, len(history(t, s)))
	}
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	jobs := history(t, s)
	if len(jobs) != 2 || jobs[0].Status != "succeeded" || jobs[0].HeadSHA != p.Head.SHA || f.created != 2 {
		t.Fatalf("rerun all did not review the head again: %d reviews, %d checks", len(jobs), f.created)
	}
}

func TestRetarget(t *testing.T) {
	for _, stage := range []string{"queued", "running", "completed", "missed webhook", "unapproved", "approved"} {
		t.Run(stage, func(t *testing.T) {
			ctx := t.Context()
			f, gh := newGitHub(t)
			amp := &fakeAmp{}
			s, _, _, _ := fixtureService(t, "owner", amp, gh, semaphore.NewWeighted(1))
			a := fixtureApp(t, "lox")
			if err := s.Save(ctx, a); err != nil {
				t.Fatal(err)
			}
			step := func() {
				t.Helper()
				if err := s.Step(ctx); err != nil {
					t.Fatal(err)
				}
			}
			p := f.pulls["lox/repo"]
			external := stage == "unapproved" || stage == "approved"
			if external {
				p.Association = "CONTRIBUTOR"
				f.pulls["lox/repo"] = p
			}
			s.Reconcile(ctx)
			original := history(t, s)[0]
			p.Base.Ref, p.Base.SHA = "release", strings.Repeat("c", 40)
			retarget := func() {
				f.mu.Lock()
				f.pulls["lox/repo"], f.wantBase = p, p.Base.SHA
				f.mu.Unlock()
				if stage != "missed webhook" && deliver(t, s, a, p, "retarget", "pull_request", "edited", nil) != 202 {
					t.Error("edit rejected")
				}
			}
			launches := 0
			switch stage {
			case "running":
				amp.execute = func(ctx context.Context, key string, j Job, onThread func(string) error) (string, error) {
					retarget()
					return (&fakeAmp{}).Execute(ctx, key, ReviewMode, j, onThread, func(string, StreamUsage) {})
				}
				step()
				amp.execute = nil
				launches = 1
			case "queued":
				retarget()
				step()
			default:
				step()
				if !external {
					launches = 1
				}
				if stage == "approved" {
					if err := s.Approve(ctx, original.ID, p.Head.SHA); err != nil {
						t.Fatal(err)
					}
				}
				retarget()
				if stage == "approved" {
					step()
				}
			}
			if stage != "missed webhook" && len(history(t, s)) != 2 {
				t.Error("edit did not queue a replacement")
			}
			s.Reconcile(ctx)
			jobs := history(t, s)
			if len(jobs) != 2 || jobs[0].Context.BaseRef != p.Base.Ref || jobs[0].BaseSHA != p.Base.SHA || len(amp.modes) != launches {
				t.Fatalf("live=%s newest=%s status=%s jobs=%d launches=%d checks=%d", p.Base.Ref, jobs[0].Context.BaseRef, jobs[0].Status, len(jobs), len(amp.modes), f.created)
			}
			old := jobs[1]
			if stage == "running" && (old.Status != "cancelled" || f.concludes != 1 || f.checks[old.CheckID]["conclusion"] != "cancelled") {
				t.Fatal("stale result published")
			}
			step()
			if external {
				j := history(t, s)[0]
				if j.Status != "unapproved" || j.ApprovedAt != 0 || f.created != 0 || len(amp.modes) != 0 || s.Approve(ctx, original.ID, p.Head.SHA) == nil {
					t.Fatal("retarget did not require fresh approval")
				}
				if err := s.Approve(ctx, j.ID, p.Head.SHA); err != nil {
					t.Fatal(err)
				}
				step()
			}
			p.Base.SHA = strings.Repeat("d", 40)
			f.pulls["lox/repo"] = p
			for _, id := range []string{"retarget", "title-edit"} {
				deliver(t, s, a, p, id, "pull_request", "edited", nil)
			}
			deliver(t, s, a, p, "same-head", "pull_request", "synchronize", nil)
			s.Reconcile(ctx)
			jobs = history(t, s)
			j := jobs[0]
			if launches == 0 && (jobs[1].Status != "cancelled" || jobs[1].CheckID != 0) {
				t.Fatal("stale work was not retired before check creation")
			}
			t.Logf("target=%s jobs=%d launches=%d old=%s new=%s check=%v", j.Context.BaseRef, len(jobs), len(amp.modes), jobs[1].Status, j.Status, f.checks[j.CheckID]["conclusion"])
			if len(jobs) != 2 || len(amp.modes) != launches+1 || j.Status != "succeeded" || j.CheckID == old.CheckID || f.checks[j.CheckID]["conclusion"] != "failure" {
				t.Fatal("expected one replacement check")
			}
		})
	}
}

func TestRetargetBackAfterDelayedEdit(t *testing.T) {
	ctx := t.Context()
	f, gh := newGitHub(t)
	amp := &fakeAmp{}
	s, _, _, _ := fixtureService(t, "owner", amp, gh, semaphore.NewWeighted(1))
	a := fixtureApp(t, "lox")
	if err := s.Save(ctx, a); err != nil {
		t.Fatal(err)
	}
	// Both branches point at the same commit. Only a ref change matters.
	main := f.pulls["lox/repo"]
	release := main
	release.Base.Ref = "release"
	deliver(t, s, a, main, "metadata", "pull_request", "edited", func(payload map[string]any) {
		payload["changes"] = map[string]any{"title": map[string]string{"from": "Old title"}}
	})
	if len(history(t, s)) != 0 {
		t.Fatal("title edit started a review")
	}
	for _, p := range []pull{main, release} {
		f.pulls["lox/repo"] = p
		s.Reconcile(ctx)
		if err := s.Step(ctx); err != nil {
			t.Fatal(err)
		}
	}
	deliver(t, s, a, main, "delayed", "pull_request", "edited", nil)
	s.Reconcile(ctx)
	if err := s.Step(ctx); err != nil {
		t.Fatal(err)
	}
	s.Reconcile(ctx)
	if jobs := history(t, s); len(jobs) != 3 || jobs[0].Status != "cancelled" || len(amp.modes) != 2 {
		t.Fatal("delayed edit repeated the current comparison")
	}
	f.pulls["lox/repo"] = main
	s.Reconcile(ctx)
	if err := s.Step(ctx); err != nil {
		t.Fatal(err)
	}
	s.Reconcile(ctx)
	if jobs := history(t, s); len(jobs) != 4 || jobs[0].Context.BaseRef != "main" || jobs[0].Status != "succeeded" || len(amp.modes) != 3 {
		t.Fatal("switching back did not replace the release check exactly once")
	}
}

func TestReconciliationDoesNotRepeatKnownHeads(t *testing.T) {
	t.Parallel()
	f, gh := newGitHub(t)
	s, _, _, _ := fixtureService(t, "user", &fakeAmp{}, gh, semaphore.NewWeighted(4))
	a := fixtureApp(t, "lox")
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	s.Reconcile(t.Context())
	s.Reconcile(t.Context())
	if len(history(t, s)) != 1 {
		t.Fatal("reconciliation duplicate")
	}
	deliver(t, s, a, fixturePull("lox/repo", 44), "late", "pull_request", "synchronize", nil)
	if len(history(t, s)) != 1 {
		t.Fatal("late webhook duplicate")
	}
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	current := f.pulls["lox/repo"]
	current.Base.SHA = strings.Repeat("c", 40)
	f.pulls["lox/repo"] = current
	s.Reconcile(t.Context())
	if len(history(t, s)) != 1 {
		t.Fatal("completed head repeated after base advancement")
	}
}

type reviewTransport func(*http.Request) (*http.Response, error)

func (f reviewTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCancellationAfterCheckCreation(t *testing.T) {
	t.Parallel()
	for _, lostFinish := range []bool{false, true} {
		t.Run(fmt.Sprintf("lost-finish=%t", lostFinish), func(t *testing.T) {
			f, gh := newGitHub(t)
			f.losePublish = lostFinish
			s, _, _, _ := fixtureService(t, "user", &fakeAmp{}, gh, semaphore.NewWeighted(4))
			a := fixtureApp(t, "lox")
			if err := s.Save(t.Context(), a); err != nil {
				t.Fatal(err)
			}
			p := fixturePull("lox/repo", 44)
			deliver(t, s, a, p, "cancel-before-launch", "pull_request", "opened", nil)
			id := history(t, s)[0].ID
			transport := gh.Client.Transport
			gh.Client.Transport = reviewTransport(func(r *http.Request) (*http.Response, error) {
				response, err := transport.RoundTrip(r)
				if err == nil && r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/check-runs") {
					// Deliver the complete successful response even though cancellation
					// arrives before the worker can launch Amp.
					body, readErr := io.ReadAll(response.Body)
					response.Body.Close()
					if readErr != nil {
						return nil, readErr
					}
					response.Body = io.NopCloser(strings.NewReader(string(body)))
					if err := s.Cancel(t.Context(), id, false); err != nil {
						t.Error(err)
					}
				}
				return response, err
			})
			if err := s.Step(t.Context()); err != nil {
				t.Fatal(err)
			}
			j := history(t, s)[0]
			want := "cancelled"
			if lostFinish {
				want = "unknown"
			}
			if j.Status != want || len(j.Threads) != 0 || f.checks[j.CheckID]["conclusion"] != "cancelled" {
				t.Fatalf("status %s, threads %d, check %+v", j.Status, len(j.Threads), f.checks[j.CheckID])
			}
			gh.Client.Transport = transport
			if !lostFinish {
				deliver(t, s, a, p, "next-review", "pull_request", "opened", nil)
				if err := s.Step(t.Context()); err != nil || history(t, s)[0].Status != "succeeded" {
					t.Fatalf("cancelled review blocked account: %v", err)
				}
			}
		})
	}
}

func TestCancellationDuringExecution(t *testing.T) {
	t.Parallel()
	_, gh := newGitHub(t)
	started := make(chan Job, 1)
	amp := &fakeAmp{execute: func(ctx context.Context, _ string, j Job, onThread func(string) error) (string, error) {
		if err := onThread(testThread); err != nil {
			return "", err
		}
		started <- j
		<-ctx.Done()
		return `{"summary":"late","findings":[]}`, nil
	}}
	s, _, _, _ := fixtureService(t, "user", amp, gh, semaphore.NewWeighted(4))
	a := fixtureApp(t, "lox")
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	deliver(t, s, a, fixturePull("lox/repo", 44), "one", "pull_request", "opened", nil)
	done := make(chan error, 1)
	go func() { done <- s.Step(t.Context()) }()
	select {
	case j := <-started:
		if err := s.Cancel(t.Context(), j.ID, false); err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("did not start")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if history(t, s)[0].Status != "cancelled" {
		t.Fatal("late success after cancellation")
	}
}

// Disconnect as soon as a committed configuration change is visible. A separate
// SQLite connection observes the commit without depending on SQL call counts.
type disconnectAfterConfigCommit struct {
	context.Context
	db       *sql.DB
	previous []byte
	cancel   context.CancelFunc
}

func (c *disconnectAfterConfigCommit) Done() <-chan struct{} {
	if c.Context.Err() == nil {
		var current []byte
		if err := c.db.QueryRow(`SELECT payload FROM tokens WHERE id='reviews/config/v1'`).Scan(&current); err == nil && !bytes.Equal(current, c.previous) {
			c.cancel()
		}
	}
	return c.Context.Done()
}

func TestConfigurationRevocationSurvivesBrowserDisconnect(t *testing.T) {
	t.Parallel()
	_, gh := newGitHub(t)
	started := make(chan context.Context, 1)
	amp := &fakeAmp{execute: func(ctx context.Context, _ string, _ Job, onThread func(string) error) (string, error) {
		if err := onThread(testThread); err != nil {
			return "", err
		}
		started <- ctx
		<-ctx.Done()
		return "", errCancelled
	}}
	s, st, path, _ := fixtureService(t, "user", amp, gh, semaphore.NewWeighted(4))
	a := fixtureApp(t, "lox")
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	deliver(t, s, a, fixturePull("lox/repo", 44), "one", "pull_request", "opened", nil)
	runCtx, stop := context.WithCancel(t.Context())
	defer stop()
	done := make(chan error, 1)
	go func() { done <- s.Step(runCtx) }()
	var execution context.Context
	select {
	case execution = <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("did not start")
	}
	for _, unchanged := range []App{fixtureApp(t, "sporevm"), a} {
		if err := s.Save(t.Context(), unchanged); err != nil {
			t.Fatal(err)
		}
		if execution.Err() != nil {
			t.Fatal("unrelated or unchanged configuration cancelled execution")
		}
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	requestCtx, disconnect := context.WithCancel(t.Context())
	defer disconnect()
	request := &disconnectAfterConfigCommit{Context: requestCtx, db: db, cancel: disconnect}
	if err := db.QueryRow(`SELECT payload FROM tokens WHERE id='reviews/config/v1'`).Scan(&request.previous); err != nil {
		t.Fatal(err)
	}
	a.Enabled = false
	rejectedCtx, reject := context.WithCancel(t.Context())
	reject()
	if err := s.Save(rejectedCtx, a); err == nil || execution.Err() != nil {
		t.Fatal("failed save cancelled an authorized execution")
	}
	if err := s.Save(request, a); err != nil {
		t.Fatalf("save committed revocation: %v", err)
	}
	// Also observe the disconnect if Save no longer uses the request after commit.
	request.Done()
	if request.Err() == nil {
		t.Fatal("configuration commit did not trigger disconnect")
	}
	raw, err := st.LoadToken(t.Context(), store.KeyReviewsConfig)
	var saved Configuration
	if err != nil || json.Unmarshal(raw, &saved) != nil || saved.Integrations[a.ID].Enabled {
		t.Fatal("revocation was not persisted")
	}
	if execution.Err() == nil {
		t.Error("committed revocation left execution running after browser disconnect")
	}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if history(t, s)[0].Status != "cancelled" {
		t.Fatal("revoked review was not cancelled")
	}
}

func TestFailedPublicationCheckpointDoesNotPublishFindings(t *testing.T) {
	t.Parallel()
	f, gh := newGitHub(t)
	amp := &fakeAmp{}
	s, _, path, _ := fixtureService(t, "user", amp, gh, semaphore.NewWeighted(4))
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	amp.execute = func(ctx context.Context, key string, j Job, onThread func(string) error) (string, error) {
		text, err := (&fakeAmp{}).Execute(ctx, key, ReviewMode, j, onThread, func(string, StreamUsage) {})
		if err == nil {
			// Reject the next checkpoint once, while allowing failure finalization.
			_, err = db.Exec(`CREATE TABLE checkpoint_failure (injected INTEGER);
INSERT INTO checkpoint_failure VALUES (0);
CREATE TRIGGER reject_publication BEFORE UPDATE ON reviews
WHEN (SELECT injected FROM checkpoint_failure)=0 BEGIN
UPDATE checkpoint_failure SET injected=1;
SELECT RAISE(FAIL, 'test publication checkpoint rejected'); END`)
		}
		return text, err
	}
	a := fixtureApp(t, "lox")
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	deliver(t, s, a, fixturePull("lox/repo", 44), "one", "pull_request", "opened", nil)
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	j := history(t, s)[0]
	output := f.checks[j.CheckID]["output"].(map[string]any)
	if j.Status != "failed" || f.checks[j.CheckID]["conclusion"] != "failure" || output["summary"] != j.Error || output["annotations"] != nil || j.Result == nil {
		t.Fatalf("failed checkpoint published findings or lost history: status=%s output=%v", j.Status, output)
	}
}

func TestRecordRevisionFencesStaleWorker(t *testing.T) {
	t.Parallel()
	_, gh := newGitHub(t)
	s, st, _, _ := fixtureService(t, "user", &fakeAmp{}, gh, semaphore.NewWeighted(4))
	a := fixtureApp(t, "lox")
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	deliver(t, s, a, fixturePull("lox/repo", 44), "one", "pull_request", "opened", nil)
	j := history(t, s)[0]
	old := j.record()
	if err := s.Cancel(t.Context(), j.ID, false); err != nil {
		t.Fatal(err)
	}
	old.Status = "succeeded"
	if err := st.UpdateReview(t.Context(), old); !errors.Is(err, store.ErrReviewConflict) {
		t.Fatalf("stale worker: %v", err)
	}
}

func TestLegacyNumericCheckRerun(t *testing.T) {
	t.Parallel()
	_, gh := newGitHub(t)
	s, st, _, _ := fixtureService(t, "user", &fakeAmp{}, gh, semaphore.NewWeighted(4))
	a := fixtureApp(t, "lox")
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	p := fixturePull("lox/repo", 44)
	j := p.job("lox/repo", 44)
	j.ID, j.App, j.OwnerID = "legacy-lox-17", a.ID, "user"
	j.InstallationID, j.CheckID = 11, 101
	j.Project, j.Delivery, j.Status = "old/project", "old-delivery", "succeeded"
	j.Created = time.Date(2026, 10, 1, 1, 2, 3, 0, time.UTC).UnixNano()
	if err := st.InsertReview(t.Context(), j.record(), nil); err != nil {
		t.Fatal(err)
	}
	status := deliver(t, s, a, p, "legacy-rerun", "check_run", "rerequested", func(m map[string]any) {
		m["check_run"] = map[string]any{"id": 101, "external_id": "17", "app": map[string]int{"id": 1}}
	})
	if status != 202 {
		t.Fatalf("legacy rerun: %d", status)
	}
	if jobs := history(t, s); len(jobs) != 2 || jobs[0].Context != j.Context || jobs[0].Project != a.Projects["lox/repo"] {
		t.Fatal("rerun lost context or current project authorization")
	}
}

func TestAccountsShareCapacityWithoutMonopolizingExecution(t *testing.T) {
	t.Parallel()
	_, gh := newGitHub(t)
	slots := semaphore.NewWeighted(3)
	started, release := make(chan Job, 4), make(chan struct{})
	executor := &fakeAmp{execute: func(ctx context.Context, _ string, j Job, onThread func(string) error) (string, error) {
		if err := onThread(testThread); err != nil {
			return "", err
		}
		started <- j
		select {
		case <-release:
			return `{"summary":"ok","findings":[]}`, nil
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}}
	s, _, _, _ := fixtureService(t, "first", executor, gh, slots)
	other, _, _, _ := fixtureService(t, "second", executor, gh, slots)
	a, b := fixtureApp(t, "lox"), fixtureApp(t, "sporevm")
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	if err := other.Save(t.Context(), b); err != nil {
		t.Fatal(err)
	}
	pr := func(number int, head string) pull {
		p := fixturePull("lox/repo", 44)
		p.Number, p.Head.SHA = number, strings.Repeat(head, 40)
		return p
	}
	deliver(t, s, a, pr(7, "b"), "one", "pull_request", "opened", nil)
	deliver(t, s, a, pr(7, "c"), "one-pushed", "pull_request", "synchronize", nil)
	deliver(t, s, a, pr(8, "b"), "two", "pull_request", "opened", nil)
	deliver(t, s, a, pr(9, "b"), "three", "pull_request", "opened", nil)
	deliver(t, other, b, fixturePull("sporevm/repo", 55), "other", "pull_request", "opened", nil)
	done := make(chan error, 3)
	next := func(s *Service, want string) {
		t.Helper()
		go func() { done <- s.Step(t.Context()) }()
		select {
		case j := <-started:
			if got := fmt.Sprintf("%s#%d", j.Repository, j.Number); got != want {
				t.Fatalf("started %s, want %s", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s did not start", want)
		}
	}
	next(s, "lox/repo#7")
	// PR 7's newer head waits for its running review; the next PR starts.
	next(s, "lox/repo#8")
	// The account's third review waits, even with a host slot free.
	third := make(chan error, 1)
	go func() { third <- s.Step(t.Context()) }()
	select {
	case err := <-third:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("one account ran three reviews")
	}
	// Another account still gets the spare slot.
	next(other, "sporevm/repo#7")
	close(release)
	for range 3 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

func TestWorkerRunsAccountReviewsConcurrently(t *testing.T) {
	t.Parallel()
	_, gh := newGitHub(t)
	started, release := make(chan int, 2), make(chan struct{})
	executor := &fakeAmp{execute: func(ctx context.Context, _ string, j Job, onThread func(string) error) (string, error) {
		if err := onThread(testThread); err != nil {
			return "", err
		}
		started <- j.Number
		select {
		case <-release:
			return `{"summary":"ok","findings":[]}`, nil
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}}
	s, _, _, _ := fixtureService(t, "user", executor, gh, semaphore.NewWeighted(3))
	a := fixtureApp(t, "lox")
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	for _, number := range []int{7, 8} {
		p := fixturePull("lox/repo", 44)
		p.Number = number
		deliver(t, s, a, p, fmt.Sprint("pr-", number), "pull_request", "opened", nil)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	for range 2 {
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("reviews did not run concurrently")
		}
	}
	close(release)
	deadline := time.Now().Add(5 * time.Second)
	for slices.ContainsFunc(history(t, s), func(j Job) bool { return j.Status != "succeeded" }) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for _, j := range history(t, s) {
		if j.Status != "succeeded" {
			t.Fatalf("review %s is %s", j, j.Status)
		}
	}
}

func TestMergedDuringReviewResolvesOnceThreadStopped(t *testing.T) {
	t.Parallel()
	for _, reject := range []int{0, 403} {
		t.Run(fmt.Sprint("reject-", reject), func(t *testing.T) { testMergedDuringReview(t, reject) })
	}
}

func testMergedDuringReview(t *testing.T, reject int) {
	f, gh := newGitHub(t)
	setState := func(state string) {
		f.mu.Lock()
		p := f.pulls["lox/repo"]
		p.State = state
		f.pulls["lox/repo"] = p
		f.mu.Unlock()
	}
	calls := 0
	amp := &fakeAmp{}
	amp.execute = func(ctx context.Context, key string, j Job, onThread func(string) error) (string, error) {
		calls++
		if calls > 1 {
			return (&fakeAmp{}).Execute(ctx, key, ReviewMode, j, onThread, func(string, StreamUsage) {})
		}
		// The PR merges mid-review and the CLI exits without a terminal result.
		if err := onThread(testThread); err != nil {
			return "", err
		}
		setState("closed")
		return "", errAmbiguous
	}
	s, _, _, _ := fixtureService(t, "user", amp, gh, semaphore.NewWeighted(4))
	a := fixtureApp(t, "lox")
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	deliver(t, s, a, fixturePull("lox/repo", 44), "first", "pull_request", "opened", nil)
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	maintain := func(want string) Job {
		t.Helper()
		if err := s.Maintain(t.Context()); err != nil {
			t.Fatal(err)
		}
		j := history(t, s)[len(history(t, s))-1]
		if j.Status != want {
			t.Fatalf("status %s, want %s", j.Status, want)
		}
		return j
	}
	// The PR closed mid-review, so the detached thread is archived to stop
	// it, but the check stays open until Amp confirms it stopped.
	if j := maintain("unknown"); !j.Threads[0].Archived || !slices.Contains(amp.keys, a.AmpKey+":"+testThread) {
		t.Fatalf("detached thread not stopped: %+v", j)
	}
	setState("open")
	maintain("unknown") // An open PR waits for its review thread to finish.
	if f.finished != 0 {
		t.Fatal("check closed before the review was safely resolved")
	}
	amp.stopped = true
	setState("closed")
	f.rejectPublish = reject
	want, closed := "cancelled", 1
	if reject != 0 {
		// A definite rejection leaves the check open; history must not claim it closed.
		want, closed = "failed", 0
	}
	j := maintain(want)
	if check := f.checks[j.CheckID]; f.finished != closed || closed == 1 && (check["conclusion"] != "cancelled" || check["output"].(map[string]any)["annotations"] != nil) {
		t.Fatalf("check not closed as cancelled without findings: %v", check)
	}
	f.rejectPublish = 0
	maintain(want)
	if f.finished != closed {
		t.Fatal("cancellation resent")
	}

	next := fixturePull("lox/repo", 44)
	next.Number = 8
	f.mu.Lock()
	f.pulls["lox/repo"] = next
	f.mu.Unlock()
	deliver(t, s, a, next, "second", "pull_request", "opened", nil)
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := history(t, s)[0]; got.Number != 8 || got.Status != "succeeded" {
		t.Fatalf("account did not resume: #%d %s", got.Number, got.Status)
	}
}

func TestQueueCapacityAndUnknownHeadDoNotLaunchDuplicates(t *testing.T) {
	t.Parallel()
	_, gh := newGitHub(t)
	s, st, _, _ := fixtureService(t, "user", &fakeAmp{execute: func(context.Context, string, Job, func(string) error) (string, error) { return "", errAmbiguous }}, gh, semaphore.NewWeighted(4))
	a := fixtureApp(t, "lox")
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	p := fixturePull("lox/repo", 44)
	deliver(t, s, a, p, "initial", "pull_request", "opened", nil)
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	deliver(t, s, a, p, "late", "pull_request", "synchronize", nil)
	if len(history(t, s)) != 1 {
		t.Fatal("ambiguous launch repeated")
	}
	unknown := history(t, s)[0]
	for n := 1; n <= 101; n++ {
		p.Number = n + 100
		got := deliver(t, s, a, p, fmt.Sprint(n), "pull_request", "opened", nil)
		if n <= 100 && got != 202 || n == 101 && got != 409 {
			t.Fatalf("capacity at %d: %d", n, got)
		}
	}
	completed := p.job("lox/repo", 44)
	completed.ID, completed.App, completed.OwnerID, completed.Delivery, completed.Number, completed.Status = "legacy-lox-18", a.ID, "user", "historical", 900, "succeeded"
	if err := st.InsertReview(t.Context(), completed.record(), nil); err != nil {
		t.Fatalf("full queue blocked historical insertion: %v", err)
	}
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	if jobs, err := s.list(t.Context(), "queued", 100); err != nil || len(jobs) != 100 {
		t.Fatal("unknown execution did not pause the account")
	}
	if b, err := s.Blocker(t.Context()); err != nil || b == nil || b.ID != unknown.ID {
		t.Fatal("queue hid unresolved review from owner")
	}
	if err := s.Cancel(t.Context(), unknown.ID, false); err == nil {
		t.Fatal("unknown resolved without acknowledgement")
	}
	if err := s.Cancel(t.Context(), unknown.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	if jobs, err := s.list(t.Context(), "queued", 100); err != nil || len(jobs) != 99 {
		t.Fatal("resolved account did not resume")
	}
}

func TestUsageReadsBackOffBeforeGivingUp(t *testing.T) {
	t.Parallel()
	f, gh := newGitHub(t)
	_ = f
	amp := &fakeAmp{usageErr: errors.New("Usage information is limited to 60 requests per hour")}
	s, _, _, _ := fixtureService(t, "user", amp, gh, semaphore.NewWeighted(4))
	a := fixtureApp(t, "lox")
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	deliver(t, s, a, fixturePull("lox/repo", 44), "first", "pull_request", "opened", nil)
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	reads := func() int { return len(amp.keys) - 1 } // One archive, then usage reads.
	thread := func() Thread { return history(t, s)[0].Threads[0] }
	if got := thread(); reads() != 1 || got.UsageError != "" || got.UsageAttempts != 1 || got.UsageRetryAt < time.Now().Add(14*time.Minute).Unix() {
		t.Fatalf("first failure was final or not backed off: %+v", got)
	}
	if err := s.Maintain(t.Context()); err != nil {
		t.Fatal(err)
	}
	if reads() != 1 {
		t.Fatal("usage re-read before its retry time")
	}
	due := func() {
		t.Helper()
		j := history(t, s)[0]
		j.Threads[0].UsageRetryAt = time.Now().Unix()
		if err := s.update(t.Context(), &j); err != nil {
			t.Fatal(err)
		}
		if err := s.Maintain(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	for range usageRetries {
		due()
	}
	if got := thread(); reads() != 1+len(usageRetries) || got.UsageError != "Usage unavailable" {
		t.Fatalf("retries not exhausted: %d reads, %+v", reads(), got)
	}
	amp.usageErr = nil
	due()
	if reads() != 1+len(usageRetries) || thread().Usage != nil {
		t.Fatal("final failure was retried")
	}
}

func TestOwnerClosesCheckLeftOpenByResolve(t *testing.T) {
	t.Parallel()
	f, gh := newGitHub(t)
	amp := &fakeAmp{execute: func(_ context.Context, _ string, _ Job, onThread func(string) error) (string, error) {
		if err := onThread(testThread); err != nil {
			return "", err
		}
		return "", errAmbiguous
	}}
	s, _, _, _ := fixtureService(t, "user", amp, gh, semaphore.NewWeighted(4))
	a := fixtureApp(t, "lox")
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	deliver(t, s, a, fixturePull("lox/repo", 44), "one", "pull_request", "opened", nil)
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	j := history(t, s)[0]
	if s.CloseCheck(t.Context(), j.ID) == nil {
		t.Fatal("closed the check of an unresolved review")
	}
	// Resolving records the acknowledgement but leaves GitHub untouched.
	if err := s.Cancel(t.Context(), j.ID, true); err != nil {
		t.Fatal(err)
	}
	if f.checks[j.CheckID]["status"] != "in_progress" {
		t.Fatalf("fixture: resolve changed the check: %v", f.checks[j.CheckID])
	}
	// The owner can still close it after pausing the integration and
	// changing its settings, which revoke the review's exact binding.
	a.Enabled, a.TimeoutMinutes = false, 10
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	// A failed close leaves the ended review as it was, never unknown.
	f.mu.Lock()
	f.rejectPublish = 502
	f.mu.Unlock()
	if s.CloseCheck(t.Context(), j.ID) == nil {
		t.Fatal("reported a failed close as closed")
	}
	if got := history(t, s)[0]; got.Status != "cancelled" || f.checks[j.CheckID]["status"] != "in_progress" {
		t.Fatalf("failed close changed the review or check: %s %v", got.Status, f.checks[j.CheckID])
	}
	f.mu.Lock()
	f.rejectPublish = 0
	f.mu.Unlock()
	// A repository recreated under the same name does not own the check.
	recreate := func(id int64) {
		t.Helper()
		projects := a.Projects
		a.Projects = map[string]string{}
		if err := s.Save(t.Context(), a); err != nil {
			t.Fatal(err)
		}
		f.mu.Lock()
		p := f.pulls["lox/repo"]
		p.Base.Repo.ID = id
		f.pulls["lox/repo"] = p
		f.mu.Unlock()
		a.Projects = projects
		if err := s.Save(t.Context(), a); err != nil {
			t.Fatal(err)
		}
	}
	recreate(45)
	if s.CloseCheck(t.Context(), j.ID) == nil || f.checks[j.CheckID]["status"] != "in_progress" {
		t.Fatal("closed a check from a recreated repository")
	}
	recreate(44)
	if err := s.CloseCheck(t.Context(), j.ID); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	check, finished := f.checks[j.CheckID], f.finished
	f.mu.Unlock()
	if finished != 1 || check["conclusion"] != "cancelled" || check["output"].(map[string]any)["annotations"] != nil {
		t.Fatalf("check not closed as cancelled without findings: %v", check)
	}
	if s.CloseCheck(t.Context(), j.ID) == nil || f.finished != 1 {
		t.Fatal("closed an already completed check again")
	}
}

func TestHistoryFilterMatchesExactlyBeyondLatestPage(t *testing.T) {
	t.Parallel()
	s, st, _, _ := fixtureService(t, "owner", &fakeAmp{}, &GitHub{}, semaphore.NewWeighted(1))
	start := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	insert := func(id, repo string, number int, status string, created time.Time) {
		t.Helper()
		j := Job{ID: id, App: "app", Delivery: id, OwnerID: "owner", Repository: repo, Number: number, Status: status, Created: created.UnixNano()}
		if err := st.InsertReview(t.Context(), j.record(), nil); err != nil {
			t.Fatal(err)
		}
	}
	insert("stuck", "lox/other", 99, "unknown", start.Add(-time.Hour))
	insert("target", "lox/bridge", 1, "cancelled", start)
	insert("other-repo", "lox/gateway", 1, "cancelled", start)
	insert("other-status", "lox/bridge", 1, "succeeded", start.Add(time.Second))
	// More than a page of newer reviews, sharing one timestamp, hide the target
	// from the unfiltered list. PR #10 and #11 must not match #1.
	for i := range 120 {
		insert(fmt.Sprint("newer-", i), "lox/bridge", 10+i%2, "cancelled", start.Add(time.Hour))
	}
	ids := func(jobs []Job) []string {
		var out []string
		for _, j := range jobs {
			out = append(out, j.ID)
		}
		slices.Sort(out)
		return out
	}
	got, err := s.History(t.Context(), HistoryFilter{Repository: "lox/bridge", Number: 1, Status: "cancelled"})
	if err != nil || !slices.Equal(ids(got), []string{"target"}) {
		t.Fatalf("filtered history %v, %v", ids(got), err)
	}
	got, _ = s.History(t.Context(), HistoryFilter{Number: 1})
	if !slices.Equal(ids(got), []string{"other-repo", "other-status", "target"}) || got[0].ID != "other-status" {
		t.Fatalf("exact number match or newest-first order wrong: %v", ids(got))
	}
	got, _ = s.History(t.Context(), HistoryFilter{Number: 10})
	if len(got) != 60 {
		t.Fatalf("tied timestamps dropped: %d of 60", len(got))
	}
	if got, _ := s.History(t.Context(), HistoryFilter{Repository: "lox/bridge"}); len(got) != 100 || got[0].Created != start.Add(time.Hour).UnixNano() {
		t.Fatalf("not the newest 100: %d", len(got))
	}
	// The older review pausing the queue is reported separately, not mixed
	// into the newest page, and counts cover every stored review.
	if got, _ := s.History(t.Context(), HistoryFilter{}); len(got) != 100 || slices.ContainsFunc(got, func(j Job) bool { return j.ID == "stuck" }) {
		t.Fatalf("unfiltered page is not the newest 100: %d", len(got))
	}
	if b, err := s.Blocker(t.Context()); err != nil || b == nil || b.ID != "stuck" {
		t.Fatalf("blocker %v %v", b, err)
	}
	if counts, err := s.Counts(t.Context()); err != nil || counts["cancelled"] != 122 || counts["succeeded"] != 1 || counts["unknown"] != 1 {
		t.Fatalf("counts %v %v", counts, err)
	}
}

func TestOwnerAcceptsBlockingFindingsOnlyForCurrentHead(t *testing.T) {
	f, gh := newGitHub(t)
	s, _, _, _ := fixtureService(t, "user", &fakeAmp{}, gh, semaphore.NewWeighted(4))
	a := fixtureApp(t, "lox")
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	deliver(t, s, a, fixturePull("lox/repo", 44), "one", "pull_request", "opened", nil)
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	j := history(t, s)[0]
	if j.Conclusion != "failure" {
		t.Fatalf("fixture: review not blocking: %s", j.Conclusion)
	}
	for _, reason := range []string{"  ", strings.Repeat("あ", MaxReason+1)} {
		if !errors.Is(s.Accept(t.Context(), j.ID, "Lachlan", reason), ErrReason) {
			t.Fatalf("accepted reason of %d characters", len([]rune(reason)))
		}
	}
	// A rejected write releases the claim so the owner can try again.
	f.mu.Lock()
	f.rejectPublish = 422
	f.mu.Unlock()
	if s.Accept(t.Context(), j.ID, "Lachlan", "Known gap") == nil || history(t, s)[0].Accepted != nil {
		t.Fatal("rejected acceptance was recorded")
	}
	f.mu.Lock()
	f.rejectPublish = 0
	f.mu.Unlock()
	// A newer commit gets its own review; the old acceptance must not apply.
	f.mu.Lock()
	moved := f.pulls["lox/repo"]
	moved.Head.SHA = strings.Repeat("d", 40)
	f.pulls["lox/repo"] = moved
	f.mu.Unlock()
	if s.Accept(t.Context(), j.ID, "Lachlan", "Known gap") == nil {
		t.Fatal("accepted a review the pull request has moved on from")
	}
	f.mu.Lock()
	f.pulls["lox/repo"] = fixturePull("lox/repo", 44)
	f.mu.Unlock()
	if err := s.Accept(t.Context(), j.ID, "Lachlan", "Known gap"); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	check := f.checks[j.CheckID]
	f.mu.Unlock()
	output := check["output"].(map[string]any)
	if check["conclusion"] != "neutral" || output["title"] != "Accepted by Lachlan: 1 blocking, 0 advisory issues" || !strings.Contains(output["summary"].(string), "Known gap") || output["annotations"] != nil {
		t.Fatalf("check not passed with who and why, or annotations resent: %v", check)
	}
	if got := history(t, s)[0].Accepted; got == nil || got.By != "Lachlan" || got.Reason != "Known gap" {
		t.Fatalf("acceptance not recorded: %+v", got)
	}
	accepted := history(t, s)[0]
	if claim, ok := s.VerifyAttestation(accepted); !ok || claim.Verdict != "failure" || !reflect.DeepEqual(accepted.Attestation, j.Attestation) {
		t.Fatal("owner acceptance changed the original signed review")
	}
	if s.Accept(t.Context(), j.ID, "Lachlan", "Again") == nil {
		t.Fatal("accepted twice")
	}
	// A rerun is a fresh review on the same check: it starts unaccepted, and
	// an acceptance whose response is lost is kept rather than resent.
	if err := s.Rerun(t.Context(), j.ID, "browser:rerun", false); err != nil {
		t.Fatal(err)
	}
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	rerun := history(t, s)[0]
	if rerun.ID == j.ID || rerun.Conclusion != "failure" || rerun.Accepted != nil {
		t.Fatalf("rerun inherited acceptance: %+v", rerun)
	}
	f.mu.Lock()
	f.losePublish = true
	f.mu.Unlock()
	if s.Accept(t.Context(), rerun.ID, "Lachlan", "Still known") == nil {
		t.Fatal("lost response reported as success")
	}
	f.mu.Lock()
	conclusion := f.checks[rerun.CheckID]["conclusion"]
	f.mu.Unlock()
	if got := history(t, s)[0]; got.Accepted == nil || !got.Accepted.Pending || got.Accepted.Reason != "Still known" || conclusion != "neutral" {
		t.Fatalf("applied acceptance not kept as pending: %+v, check %v", got.Accepted, conclusion)
	}
	f.mu.Lock()
	f.losePublish = false
	f.mu.Unlock()
	if err := s.Maintain(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := history(t, s)[0].Accepted; got == nil || got.Pending {
		t.Fatalf("neutral check did not confirm the acceptance: %+v", got)
	}

	// An ambiguous failure that did not apply keeps the claim, so a late
	// write cannot race a second reason, until the check is long settled.
	fresh := func() Job {
		t.Helper()
		if err := s.Rerun(t.Context(), history(t, s)[0].ID, "browser:"+rand.Text(), false); err != nil {
			t.Fatal(err)
		}
		if err := s.Step(t.Context()); err != nil {
			t.Fatal(err)
		}
		return history(t, s)[0]
	}
	ambiguous := fresh()
	f.mu.Lock()
	f.rejectPublish = 502
	f.mu.Unlock()
	if s.Accept(t.Context(), ambiguous.ID, "Lachlan", "First") == nil {
		t.Fatal("ambiguous write reported as success")
	}
	f.mu.Lock()
	f.rejectPublish = 0
	f.mu.Unlock()
	if err := s.Maintain(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := history(t, s)[0].Accepted; got == nil || !got.Pending || s.Accept(t.Context(), ambiguous.ID, "Lachlan", "Second") == nil {
		t.Fatalf("ambiguous acceptance released before the check settled: %+v", got)
	}
	settle := acceptSettle
	acceptSettle = 0
	t.Cleanup(func() { acceptSettle = settle })
	if err := s.Maintain(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := history(t, s)[0].Accepted; got != nil {
		t.Fatalf("lost acceptance not released once the check settled: %+v", got)
	}
	f.mu.Lock()
	conclusion = f.checks[ambiguous.CheckID]["conclusion"]
	f.mu.Unlock()
	if conclusion != "failure" {
		t.Fatalf("settling resent the acceptance: %v", conclusion)
	}

	// A browser that disconnects mid-write still completes the acceptance.
	ctx, cancel := context.WithCancel(t.Context())
	f.mu.Lock()
	f.onConclude = func() { cancel(); time.Sleep(50 * time.Millisecond) }
	f.mu.Unlock()
	err := s.Accept(ctx, ambiguous.ID, "Lachlan", "Disconnected")
	f.mu.Lock()
	f.onConclude = nil
	f.mu.Unlock()
	if got := history(t, s)[0].Accepted; err != nil || got == nil || got.Pending {
		t.Fatalf("disconnect interrupted the acceptance: %v, %+v", err, got)
	}
}

// ReviewBench scores must measure the instructions production reviews use.
func TestLocalPromptSharesProductionInstructions(t *testing.T) {
	j := Job{Repository: "lox/repo", Number: 7, BaseSHA: strings.Repeat("a", 40), HeadSHA: strings.Repeat("b", 40), Context: Context{Title: "Title", Body: "Body", BaseRef: "main", HeadRef: "feature"}, FailOn: "high"}
	j.Contributor = &Contributor{Association: "MEMBER", Source: "fork", External: true}
	production, local := prompt(j), LocalPrompt(j.String(), j.BaseSHA, j.HeadSHA, j.Context, j.FailOn)
	shared := production[strings.Index(production, "\nFrozen PR context"):]
	if !strings.HasSuffix(local, shared) || strings.Contains(local, "First fetch") {
		t.Fatal("ReviewBench prompt diverged from production's review instructions")
	}
}

// One slow check read must not keep later pending acceptances from settling.
func TestSlowAcceptanceReadDoesNotStarveLaterClaims(t *testing.T) {
	f, gh := newGitHub(t)
	s, _, _, _ := fixtureService(t, "user", &fakeAmp{}, gh, semaphore.NewWeighted(4))
	a := fixtureApp(t, "lox")
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	deliver(t, s, a, fixturePull("lox/repo", 44), "one", "pull_request", "opened", nil)
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Two blocking reviews whose acceptances landed but lost their answers.
	var ids []string
	for i := range 2 {
		if i > 0 {
			if err := s.Rerun(t.Context(), ids[0], "browser:rerun", false); err != nil {
				t.Fatal(err)
			}
			if err := s.Step(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		j := history(t, s)[0]
		f.mu.Lock()
		f.losePublish = true
		f.mu.Unlock()
		_ = s.Accept(t.Context(), j.ID, "Lachlan", "Known gap")
		f.mu.Lock()
		f.losePublish = false
		f.mu.Unlock()
		ids = append(ids, j.ID)
	}
	f.mu.Lock()
	var slow int64
	f.onCheckRead = func(id int64) {
		f.mu.Lock()
		if slow == 0 {
			slow = id
		}
		stall := slow == id
		f.mu.Unlock()
		if stall {
			time.Sleep(300 * time.Millisecond)
		}
	}
	f.mu.Unlock()
	read := acceptRead
	acceptRead = 100 * time.Millisecond
	t.Cleanup(func() { acceptRead = read })
	pending := func() (n int) {
		for _, j := range history(t, s) {
			if j.Accepted != nil && j.Accepted.Pending {
				n++
			}
		}
		return n
	}
	if err := s.Maintain(t.Context()); err != nil {
		t.Fatal(err)
	}
	if pending() != 2 {
		t.Fatalf("fixture: the slow read did not spend the budget: %d pending", pending())
	}
	if err := s.Maintain(t.Context()); err != nil {
		t.Fatal(err)
	}
	if pending() != 1 {
		t.Fatalf("the claim skipped last pass was not read first: %d pending", pending())
	}
}
