package reviews

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sync/semaphore"

	"ampcode.com/lox/quince/internal/store"
)

func sharedIntegration(t *testing.T) (Integration, App) {
	t.Helper()
	a := fixtureApp(t, "lox")
	in := Integration{ID: a.ID, AppID: a.AppID, PrivateKey: a.PrivateKey, WebhookSecret: a.WebhookSecret, Enabled: true,
		Settings: Settings{FailOn: "critical", Visibility: "private", TimeoutMinutes: 17},
		Installations: []Installation{
			{ID: 11, Owner: "lox", ExecutionCredential: "bot", Repositories: []Repository{{Name: "lox/repo", Project: "work/personal", Enabled: true}}},
			{ID: 22, Owner: "sporevm", ExecutionCredential: "bot", Repositories: []Repository{{Name: "sporevm/repo", Project: "work/company", Settings: Settings{FailOn: "medium", TimeoutMinutes: 9}}}},
		}}
	return in, a
}

func TestDefaultAndRemovalAreOwnerLocal(t *testing.T) {
	ctx := t.Context()
	s, st, _, _ := fixtureService(t, "owner", &fakeAmp{}, &GitHub{}, semaphore.NewWeighted(1))
	other, _, _, _ := fixtureService(t, "other", &fakeAmp{}, &GitHub{}, semaphore.NewWeighted(1))
	for _, pair := range []struct {
		service *Service
		name    string
	}{{s, "first"}, {s, "second"}, {other, "second"}} {
		if err := pair.service.AddServiceKey(ctx, pair.name, "sgamp_sa_"+pair.name); err != nil {
			t.Fatal(err)
		}
	}
	c, rev := s.Snapshot()
	if c.DefaultCredential != "first" || other.Configuration().DefaultCredential != "second" {
		t.Fatal("adding a key changed another default")
	}
	j := Job{ID: "review", App: "shared", OwnerID: "owner", ExecutionCredential: "second", ExecutionBinding: hash("sgamp_sa_second"), Status: store.ReviewQueued, Revision: 1}
	if err := st.InsertReview(ctx, j.record(), nil); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{store.ReviewQueued, store.ReviewRunning, store.ReviewUnknown, store.ReviewSucceeded} {
		j.Status = status
		if status == store.ReviewSucceeded {
			j.Threads = []Thread{{ID: testThread, Archived: true}} // Usage still pending.
		}
		if err := st.UpdateReview(ctx, j.record()); err != nil {
			t.Fatal(err)
		}
		j.Revision++
		if err := s.RemoveServiceKey(ctx, "second", rev); err == nil {
			t.Fatalf("removed key during %s", status)
		}
	}
	j.ExecutionBinding = hash("sgamp_sa_rotated-away")
	if err := st.UpdateReview(ctx, j.record()); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveServiceKey(ctx, "second", rev); err != nil {
		t.Fatal(err)
	}
	loaded, err := New(ctx, "owner", st, &fakeAmp{}, &GitHub{}, semaphore.NewWeighted(1))
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := loaded.Configuration().Credentials["second"]; exists || loaded.Configuration().DefaultCredential != "first" || len(other.Configuration().Credentials) != 1 {
		t.Fatal("removal affected the wrong account or did not persist")
	}
	if got, err := loaded.Review(ctx, j.ID); err != nil || got.ExecutionCredential != "second" {
		t.Fatal("lost historical review identity")
	}
}

func TestProvisionApp(t *testing.T) {
	s, _, _, _ := fixtureService(t, "admin", &fakeAmp{}, &GitHub{}, semaphore.NewWeighted(1))
	in, _ := sharedIntegration(t)
	ctx := t.Context()
	if s.ProvisionApp(ctx, in.AppID, in.PrivateKey, "") == nil || s.ProvisionApp(ctx, in.AppID, "", "") == nil {
		t.Fatal("provisioned without both secrets")
	}
	if err := s.ProvisionApp(ctx, in.AppID, in.PrivateKey, in.WebhookSecret); err != nil {
		t.Fatal(err)
	}
	c, rev := s.Snapshot()
	app := c.Integrations["quince"]
	if app.AppID != in.AppID || app.Enabled || len(app.Installations) != 0 || app.PrivateKey != "" || app.WebhookSecret != "" {
		t.Fatal("new App must be paused, empty and redacted")
	}
	app.WebhookSecret = "replacement-webhook-secret"
	if s.SaveWorkspace(ctx, app, nil, rev) == nil || s.ProvisionApp(ctx, in.AppID+1, "", "") == nil || s.ProvisionApp(ctx, in.AppID, "", in.WebhookSecret) == nil {
		t.Fatal("accepted a workspace credential edit, wrong App or incomplete rotation")
	}
	if _, now := s.Snapshot(); now != rev {
		t.Fatal("rejected changes modified the saved App")
	}
	s.config.Version = 3
	if err := s.ProvisionApp(ctx, in.AppID, in.PrivateKey, in.WebhookSecret); err != nil || s.Configuration().Version != 3 {
		t.Fatal("unchanged provisioning upgraded the ledger")
	}
	s.config.Integrations[in.ID] = in
	if s.ProvisionApp(ctx, in.AppID, "", "") == nil {
		t.Fatal("silently selected one of two saved Apps")
	}
}

func TestRepositoryAccountSwitch(t *testing.T) {
	f, gh := newGitHub(t)
	f.sharedApp = true
	amp := &fakeAmp{}
	_, st, _, _ := fixtureService(t, "admin", amp, gh, semaphore.NewWeighted(2))
	in, signer := sharedIntegration(t)
	in.Installations = in.Installations[:1]
	in.Installations[0].Repositories = append(in.Installations[0].Repositories, Repository{Name: "lox/other", Project: "work/other", ID: 88, Enabled: true})
	in.Installations[0].OwnerID = 111
	in.Installations[0].Repositories[0].ID = 44
	c := emptyConfiguration()
	c.Integrations[in.ID] = in
	c.Credentials["bot"], c.Credentials["family"] = "sgamp_sa_original", "sgamp_sa_family"
	raw, _ := json.Marshal(c)
	if err := st.SaveToken(t.Context(), store.KeyReviewsConfig, raw); err != nil {
		t.Fatal(err)
	}
	load := func() *Service {
		s, err := New(t.Context(), "admin", st, amp, gh, semaphore.NewWeighted(2))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := load()
	first := fixturePull("lox/repo", 44)
	first.Number = 8
	if deliver(t, s, signer, first, "original", "pull_request", "opened", nil) != 202 {
		t.Fatal("original webhook rejected")
	}
	queued := history(t, s)[0]
	other, _ := s.config.resolve(in.ID, 11, "lox/other")
	in = s.Configuration().Integrations[in.ID]
	r := &in.Installations[0].Repositories[0]
	r.ExecutionCredential = "absent"
	if err := s.SaveIntegration(t.Context(), in, nil); err == nil {
		t.Fatal("accepted missing account")
	}
	r.ExecutionCredential = "family"
	r.Project = "family/personal"
	_, rev := s.Snapshot()
	queued.CheckID = 77
	for _, status := range []string{store.ReviewRunning, store.ReviewUnknown, store.ReviewQueued} {
		queued.Status = status
		if err := s.update(t.Context(), &queued); err != nil {
			t.Fatal(err)
		}
		if err := s.SaveWorkspace(t.Context(), in, nil, rev); err == nil || !strings.Contains(err.Error(), "lox/repo#8") {
			t.Fatalf("switch during %s: %v", status, err)
		}
	}
	queued.CheckID = 0
	if err := s.update(t.Context(), &queued); err != nil {
		t.Fatal(err)
	}
	pinned := Job{ID: "pinned", App: in.ID, OwnerID: "admin", Repository: "lox/other", RepositoryID: 88, InstallationID: 11, Status: store.ReviewRunning, Binding: other.binding()}
	if err := st.InsertReview(t.Context(), pinned.record(), nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveWorkspace(t.Context(), in, nil, rev); err != nil {
		t.Fatal(err)
	}
	s = load()
	if _, ok := s.config.authorizes(queued); ok || history(t, s)[0].ExecutionBinding != hash("sgamp_sa_original") {
		t.Fatal("pending job inherited replacement account")
	}
	if a, _ := s.config.resolve(in.ID, 11, "lox/other"); a.binding() != other.binding() {
		t.Fatal("changed sibling binding")
	}
	if code := deliver(t, s, signer, fixturePull("lox/repo", 44), "switched", "pull_request", "opened", nil); code != 202 {
		t.Fatalf("webhook: %d", code)
	}
	j := history(t, s)[0]
	if j.ExecutionCredential != "family" || j.ExecutionBinding != hash("sgamp_sa_family") || j.Project != "family/personal" {
		t.Fatal("queued with wrong identity or project")
	}
}

func TestPilotCutover(t *testing.T) {
	_, st, _, _ := fixtureService(t, "admin", &fakeAmp{}, &GitHub{}, semaphore.NewWeighted(1))
	in, _ := sharedIntegration(t)
	in.Installations[0].ExecutionCredential = "pilot"
	in.Installations[0].Repositories[0].Project = "12345678-1234-1234-1234-123456789abc"
	for n, i := range in.Installations {
		in.Installations[n].OwnerID = i.ID + 100
		i.Repositories[0].ID = i.ID + 33
		i.Repositories[0].Enabled = true
	}
	c := emptyConfiguration()
	c.Integrations[in.ID] = in
	c.Credentials["pilot"], c.Credentials["bot"] = "amp_pat_fixture", "sgamp_sa_fixture"
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveToken(t.Context(), store.KeyReviewsConfig, raw); err != nil {
		t.Fatal(err)
	}
	s, err := New(t.Context(), "admin", st, &fakeAmp{}, &GitHub{}, semaphore.NewWeighted(1))
	if err != nil {
		t.Fatal(err)
	}
	for n, i := range in.Installations {
		r := i.Repositories[0]
		_, admitted := s.config.admits(Job{App: in.ID, InstallationID: i.ID, Repository: r.Name, RepositoryID: r.ID})
		if admitted != (n == 1) {
			t.Errorf("unexpected admission for %s: %t", r.Name, admitted)
		}
	}
	in = s.Configuration().Integrations[in.ID]
	in.Installations[1].Repositories[0].Enabled = false
	if err := s.SaveIntegration(t.Context(), in, nil); err != nil {
		t.Fatalf("paused pilot blocked another installation: %v", err)
	}
	pilot := &in.Installations[0].Repositories[0]
	pilot.Enabled = true
	if err := s.SaveIntegration(t.Context(), in, nil); err == nil {
		t.Fatal("reactivated scoped UUID mapping")
	}
	pilot.Project = "work/personal"
	if err := s.SaveIntegration(t.Context(), in, map[string]string{"pilot": ""}); err == nil || !strings.Contains(err.Error(), "full-access") {
		t.Errorf("retained pilot key: %v", err)
	}
	in.Installations[0].ExecutionCredential = "bot"
	if err := s.SaveIntegration(t.Context(), in, nil); err != nil {
		t.Fatal(err)
	}
}

func TestAppKeyRotationRechecksSavedRepository(t *testing.T) {
	f, gh := newGitHub(t)
	s, _, _, _ := fixtureService(t, "admin", &fakeAmp{}, gh, semaphore.NewWeighted(1))
	a := fixtureApp(t, "lox")
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	_, before := s.Snapshot()
	key, err := newFixtureKey()
	if err != nil {
		t.Fatal(err)
	}
	a.PrivateKey = key
	f.pulls["lox/repo"] = fixturePull("lox/repo", 99)
	if err := s.Save(t.Context(), a); err == nil || !strings.Contains(err.Error(), "repository identity changed") {
		t.Fatalf("rotation with replacement repository: %v", err)
	}
	if _, revision := s.Snapshot(); revision != before {
		t.Fatal("failed rotation changed configuration")
	}
	f.pulls["lox/repo"] = fixturePull("lox/repo", 44)
	if err := s.Save(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	if _, revision := s.Snapshot(); revision == before {
		t.Fatal("verified rotation did not change configuration")
	}
}

func TestSharedAppInstallationAuthorizationAndLifecycle(t *testing.T) {
	f, gh := newGitHub(t)
	f.sharedApp = true
	amp := &fakeAmp{execute: func(ctx context.Context, key string, j Job, onThread func(string) error) (string, error) {
		if key != "fake-service-account" || j.ExecutionCredential != "bot" || j.OwnerID != "admin" {
			t.Fatal("execution escaped its account or credential binding")
		}
		if j.Repository == "lox/repo" {
			if j.Project != "work/personal" || j.FailOn != "critical" || j.TimeoutMinutes != 17 {
				t.Fatal("wrong defaults")
			}
		} else if j.Project != "work/company" || j.FailOn != "medium" || j.TimeoutMinutes != 9 {
			t.Fatal("wrong installation or overrides")
		}
		if err := onThread(testThread); err != nil {
			return "", err
		}
		return `{"summary":"No issues","findings":[]}`, nil
	}}
	s, st, _, _ := fixtureService(t, "admin", amp, gh, semaphore.NewWeighted(4))
	in, signer := sharedIntegration(t)
	if err := s.SaveIntegration(t.Context(), in, map[string]string{"bot": "fake-service-account"}); err != nil {
		t.Fatal(err)
	}
	bad := in
	bad.AppID = 9
	if err := s.SaveIntegration(t.Context(), bad, nil); err == nil {
		t.Fatal("App identity was reassigned")
	}
	bad = in
	bad.Installations = []Installation{{ID: 99, Owner: "attacker", OwnerID: 999, ExecutionCredential: "bot"}}
	if err := s.SaveIntegration(t.Context(), bad, nil); err == nil {
		t.Fatal("unverified installation was accepted")
	}
	for _, tc := range []struct {
		name, repo               string
		installation, repository int64
		want                     int
	}{
		{"approved", "lox/repo", 11, 44, 202},
		{"disabled", "sporevm/repo", 22, 55, 403},
		{"unknown-installation", "lox/repo", 99, 44, 403},
		{"wrong-installation", "lox/repo", 22, 44, 403},
		{"replacement-repository", "lox/repo", 11, 99, 403},
		{"unknown-repository", "lox/new", 11, 66, 403},
		{"unknown-owner", "attacker/repo", 33, 77, 403},
	} {
		signer.InstallationID = tc.installation
		if code := deliver(t, s, signer, fixturePull(tc.repo, tc.repository), tc.name, "pull_request", "opened", nil); code != tc.want {
			t.Fatalf("%s: %d", tc.name, code)
		}
	}
	// Enabling the second installation must not invalidate work for the first.
	in.Installations[1].Repositories[0].Enabled = true
	if err := s.SaveIntegration(t.Context(), in, nil); err != nil {
		t.Fatal(err)
	}
	s.Reconcile(t.Context())
	if len(history(t, s)) != 2 {
		t.Fatal("reconciliation duplicated or missed an installation")
	}
	restarted, err := New(t.Context(), "admin", st, amp, gh, semaphore.NewWeighted(4))
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.ProvisionApp(t.Context(), in.AppID, "", ""); err != nil {
		t.Fatal(err)
	}
	if restarted.Route() != s.Route() || !reflect.DeepEqual(restarted.Configuration(), s.Configuration()) || len(history(t, restarted)) != 2 {
		t.Fatal("provisioning changed the webhook route, repository assignments or history")
	}
	if code := deliver(t, restarted, signer, fixturePull("lox/repo", 44), "upgrade", "ping", "", nil); code != http.StatusAccepted {
		t.Fatalf("original signed webhook after restart: %d", code)
	}
	s = restarted
	for range 2 {
		if err := s.Step(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	jobs := history(t, s)
	for _, j := range jobs {
		if j.Status != "succeeded" {
			t.Fatalf("%s: %s", j.Repository, j.Status)
		}
	}
	visible := s.Configuration()
	raw, _ := json.Marshal(visible)
	if len(visible.Credentials) != 1 || strings.Contains(string(raw), "fake-service-account") || strings.Contains(string(raw), "PRIVATE KEY") || strings.Contains(string(raw), in.WebhookSecret) {
		t.Fatal("configuration duplicated or exposed keys")
	}
	if visible.Integrations[in.ID].Installations[1].OwnerID != 122 || visible.Integrations[in.ID].Installations[1].Repositories[0].ID != 55 {
		t.Fatal("identities were not verified")
	}
	// Switching one installation's payer must not silently reuse the shared key.
	in.Installations[1].ExecutionCredential = "company-bot"
	if err := s.SaveIntegration(t.Context(), in, map[string]string{"company-bot": "fake-company-key"}); err != nil {
		t.Fatal(err)
	}
	amp.execute = func(ctx context.Context, key string, j Job, onThread func(string) error) (string, error) {
		if key != "fake-company-key" || j.Repository != "sporevm/repo" || j.ExecutionCredential != "company-bot" {
			t.Fatal("rerun used the wrong installation's execution identity")
		}
		if err := onThread("T-00000000-0000-0000-0000-000000000456"); err != nil {
			return "", err
		}
		return `{"summary":"No issues","findings":[]}`, nil
	}
	for _, j := range jobs {
		if j.Repository == "sporevm/repo" {
			if err := s.Rerun(t.Context(), j.ID, "new-payer", false); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Removing an installation revokes intake and reruns, but not cleanup of its
	// already-owned threads. Cleanup uses the frozen credential, not current routing.
	in.Installations = in.Installations[:1]
	if err := s.SaveIntegration(t.Context(), in, nil); err != nil {
		t.Fatal(err)
	}
	signer.InstallationID = 22
	if deliver(t, s, signer, fixturePull("sporevm/repo", 55), "removed", "pull_request", "opened", nil) != 403 {
		t.Fatal("removed installation accepted")
	}
	for _, j := range jobs {
		if j.Repository == "sporevm/repo" && s.Rerun(t.Context(), j.ID, "removed-rerun", false) == nil {
			t.Fatal("removed installation reran")
		}
	}
	if err := s.Maintain(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(amp.keys) != 6 {
		t.Fatalf("cleanup lost removed installation: %v", amp.keys)
	}
	shared, company := 0, 0
	for _, key := range amp.keys {
		if strings.HasPrefix(key, "fake-service-account:") {
			shared++
		}
		if strings.HasPrefix(key, "fake-company-key:") {
			company++
		}
	}
	if shared != 4 || company != 2 {
		t.Fatal("cleanup borrowed a different payer's credential")
	}
}

func TestSharedCredentialRotationRevokesQueuedWork(t *testing.T) {
	f, gh := newGitHub(t)
	f.sharedApp = true
	calls := 0
	amp := &fakeAmp{execute: func(context.Context, string, Job, func(string) error) (string, error) { calls++; return "", nil }}
	s, _, _, _ := fixtureService(t, "admin", amp, gh, semaphore.NewWeighted(4))
	in, _ := sharedIntegration(t)
	in.Installations[1].Repositories[0].Enabled = true
	if err := s.SaveIntegration(t.Context(), in, map[string]string{"bot": "old-key"}); err != nil {
		t.Fatal(err)
	}
	s.Reconcile(t.Context())
	if len(history(t, s)) != 2 {
		t.Fatal("missing initial jobs")
	}
	if err := s.SaveIntegration(t.Context(), in, map[string]string{"bot": "new-key"}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.Step(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	for _, j := range history(t, s) {
		if j.Status != "cancelled" {
			t.Fatalf("old binding survived rotation: %s", j.Status)
		}
	}
	if calls != 0 {
		t.Fatal("launched queued work with replacement credentials")
	}
}

func TestLegacyConfigurationBecomesPausedVerifiedSetup(t *testing.T) {
	_, gh := newGitHub(t)
	_, st, _, _ := fixtureService(t, "admin", &fakeAmp{}, gh, semaphore.NewWeighted(4))
	a := fixtureApp(t, "lox")
	legacy := map[string]any{a.ID: map[string]any{"ID": a.ID, "AppID": a.AppID, "InstallationID": a.InstallationID, "Owner": a.Owner,
		"PrivateKey": a.PrivateKey, "WebhookSecret": a.WebhookSecret, "AmpKey": a.AmpKey, "Enabled": true, "FailOn": a.FailOn, "Visibility": a.Visibility, "TimeoutMinutes": a.TimeoutMinutes,
		"Repositories": []string{"lox/repo"}, "Projects": map[string]string{"lox/repo": "work/repo", "lox/unapproved": "work/unapproved"}}}
	raw, _ := json.Marshal(legacy)
	if err := st.SaveToken(t.Context(), store.KeyReviewsConfig, raw); err != nil {
		t.Fatal(err)
	}
	s, err := New(t.Context(), "admin", st, &fakeAmp{}, gh, semaphore.NewWeighted(4))
	if err != nil {
		t.Fatal(err)
	}
	in := s.Configuration().Integrations[a.ID]
	if in.Enabled || len(in.Installations) != 1 || len(in.Installations[0].Repositories) != 1 || in.Installations[0].Repositories[0].ID != 0 {
		t.Fatal("legacy config granted new authority")
	}
	if deliver(t, s, a, fixturePull("lox/repo", 44), "before-verification", "pull_request", "opened", nil) != 403 {
		t.Fatal("migration enabled intake")
	}
	in.Enabled = true
	if err := s.SaveIntegration(t.Context(), in, nil); err != nil {
		t.Fatal(err)
	}
	if deliver(t, s, a, fixturePull("lox/repo", 44), "verified", "pull_request", "opened", nil) != 202 {
		t.Fatal("verified legacy setup cannot resume")
	}
}

func TestSlowInstallationVerificationCannotBlockOrOverwriteRevocation(t *testing.T) {
	f, gh := newGitHub(t)
	f.sharedApp = true
	s, _, _, _ := fixtureService(t, "admin", &fakeAmp{}, gh, semaphore.NewWeighted(4))
	in, _ := sharedIntegration(t)
	one := in
	one.Installations = one.Installations[:1]
	if err := s.SaveIntegration(t.Context(), one, map[string]string{"bot": "fake-service-account"}); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}, 1), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	transport := gh.Client.Transport
	gh.Client.Transport = reviewTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/app/installations/22" {
			select {
			case entered <- struct{}{}:
			default:
			}
			select {
			case <-release:
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
		}
		return transport.RoundTrip(r)
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.SaveIntegration(ctx, in, nil) }()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("verification never started")
	}
	one.Enabled = false
	paused := make(chan error, 1)
	go func() { paused <- s.SaveIntegration(ctx, one, nil) }()
	select {
	case err := <-paused:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("GitHub verification blocked revocation")
	}
	// Even successful verification cannot overwrite the newer paused policy.
	unblock()
	if err := <-done; err == nil {
		t.Fatal("stale configuration overwrote revocation")
	}
	if ctx.Err() != nil {
		t.Fatal("save failed from timeout rather than stale policy")
	}
	stored := s.Configuration().Integrations[in.ID]
	if stored.Enabled || len(stored.Installations) != 1 {
		t.Fatal("revocation lost")
	}
}

func TestDiscoveryDoesNotAuthorizeReviews(t *testing.T) {
	f, gh := newGitHub(t)
	f.sharedApp = true
	s, _, _, _ := fixtureService(t, "admin", &fakeAmp{}, gh, semaphore.NewWeighted(4))
	in, signer := sharedIntegration(t)
	second := in.Installations[1]
	in.Installations = in.Installations[:1]
	if err := s.SaveIntegration(t.Context(), in, map[string]string{"bot": "fake-service-account"}); err != nil {
		t.Fatal(err)
	}
	signer.InstallationID = second.ID
	pull := fixturePull("sporevm/repo", 55)
	if len(s.Configuration().Integrations[in.ID].Installations) != 1 || deliver(t, s, signer, pull, "discovered", "pull_request", "opened", nil) != 403 || len(history(t, s)) != 0 {
		t.Fatal("discovery approved an installation or queued work")
	}
	in.Installations = append(in.Installations, Installation{ID: second.ID, Owner: second.Owner, ExecutionCredential: "bot"})
	if err := s.SaveIntegration(t.Context(), in, nil); err != nil {
		t.Fatal(err)
	}
	if deliver(t, s, signer, pull, "installed", "pull_request", "opened", nil) != 403 || len(history(t, s)) != 0 {
		t.Fatal("saving the installation approved a repository")
	}
	second.Repositories[0].Enabled = true
	in.Installations[1] = second
	if err := s.SaveIntegration(t.Context(), in, nil); err != nil {
		t.Fatal(err)
	}
	if deliver(t, s, signer, pull, "enabled", "pull_request", "opened", nil) != 202 || len(history(t, s)) != 1 {
		t.Fatal("enabled repository did not queue exactly one review")
	}
}

func TestInstallationRepositoriesUseMetadataOnlyTokens(t *testing.T) {
	f, gh := newGitHub(t)
	f.sharedApp = true
	s, _, _, _ := fixtureService(t, "admin", &fakeAmp{}, gh, semaphore.NewWeighted(4))
	in, _ := sharedIntegration(t)
	// Drafts are never verified, so they list nothing and call no GitHub API.
	draft := in
	draft.Enabled = false
	s.config.Integrations[in.ID] = draft
	s.config.Credentials["bot"] = "fake-service-account"
	transport := gh.Client.Transport
	calls := 0
	gh.Client.Transport = reviewTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		return transport.RoundTrip(r)
	})
	if names, err := s.InstallationRepositories(t.Context(), in.ID); err != nil || len(names) != 0 || calls != 0 {
		t.Fatalf("unverified installations were listed: %v %v %d", names, err, calls)
	}
	gh.Client.Transport = transport
	if err := s.SaveIntegration(t.Context(), in, nil); err != nil {
		t.Fatal(err)
	}
	gh.Client.Transport = reviewTransport(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/access_tokens"):
			var input map[string]any
			_ = json.NewDecoder(r.Body).Decode(&input)
			if _, scoped := input["repositories"]; scoped || !reflect.DeepEqual(input["permissions"], map[string]any{"metadata": "read"}) {
				t.Errorf("listing token is not metadata-only: %v", input)
			}
			_, _ = w.WriteString(`{"token":"list-` + strings.Split(r.URL.Path, "/")[3] + `"}`)
		case r.URL.Path == "/installation/repositories":
			owner := map[string]string{"Bearer list-11": "lox", "Bearer list-22": "sporevm"}[r.Header.Get("Authorization")]
			_, _ = w.WriteString(`{"repositories":[{"full_name":"` + strings.ToUpper(owner) + `/Zeta","private":false},{"full_name":"` + owner + `/alpha","visibility":"internal","private":false},{"full_name":"` + owner + `/old","archived":true},{"full_name":"elsewhere/repo"}]}`)
		default:
			return transport.RoundTrip(r)
		}
		return w.Result(), nil
	})
	names, err := s.InstallationRepositories(t.Context(), in.ID)
	if want := []InstallationRepository{{"lox/alpha", false}, {"lox/zeta", true}, {"sporevm/alpha", false}, {"sporevm/zeta", true}}; err != nil || !slices.Equal(names, want) {
		t.Fatalf("listed %v (%v), want %v", names, err, want)
	}
	if _, err := s.InstallationRepositories(t.Context(), "missing"); err == nil {
		t.Fatal("listed an unknown integration")
	}
}
