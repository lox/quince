package gateway

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"ampcode.com/lox/quince/internal/reviews"
	"ampcode.com/lox/quince/internal/store"
	"golang.org/x/sync/semaphore"
)

func TestInstallationSaveDuringPause(t *testing.T) {
	g, st := fixture(t)
	g.cfg.Demo = false
	h, cookie := adminUI(t, g)
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A second tab pauses the App while GitHub verifies the new installation.
		_, rev := g.Reviews.Snapshot()
		pause := formRequest(h, cookie, "POST", "/settings", url.Values{"action": {"pause"}, "revision": {rev}})
		if pause.Code != http.StatusSeeOther {
			t.Errorf("pause: %d", pause.Code)
		}
		_, _ = w.Write([]byte(`{"id":11,"app_id":1,"account":{"id":111,"login":"lox"}}`))
	}))
	defer gh.Close()
	var err error
	g.Reviews, err = reviews.New(t.Context(), g.cfg.AmpUserID, st, reviews.CLI{Binary: "/nonexistent"}, &reviews.GitHub{BaseURL: gh.URL, Client: gh.Client()}, semaphore.NewWeighted(1))
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	in := reviews.Integration{ID: "shared", AppID: 1, Enabled: true, WebhookSecret: "fixture-webhook-secret",
		PrivateKey: string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})),
		Settings:   reviews.Settings{FailOn: "high", Visibility: "private", TimeoutMinutes: 30}}
	if err := g.Reviews.SaveIntegration(t.Context(), in, nil); err != nil {
		t.Fatal(err)
	}
	_, rev := g.Reviews.Snapshot()
	candidate := g.Reviews.Configuration().Integrations["shared"]
	candidate.Installations = []reviews.Installation{{ID: 11, Owner: "lox"}}
	for range 2 {
		if err := g.Reviews.SaveWorkspace(t.Context(), candidate, nil, rev); err == nil {
			t.Fatal("stale save accepted")
		}
	}
	if g.Reviews.Configuration().Integrations["shared"].Enabled {
		t.Fatal("overwrote pause")
	}
}

func workspaceFixture(t *testing.T, gh *reviews.GitHub) (*Gateway, *store.Store, reviews.Integration) {
	t.Helper()
	g, st := fixture(t)
	g.cfg.Demo = false
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	in := reviews.Integration{ID: "shared", AppID: 1, Enabled: true, WebhookSecret: "fixture-webhook-secret", PrivateKey: string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})), Settings: reviews.Settings{FailOn: "high", Visibility: "private", TimeoutMinutes: 30}, Installations: []reviews.Installation{
		{ID: 11, Owner: "lox", OwnerID: 111, ExecutionCredential: "old", Repositories: []reviews.Repository{{ID: 44, Name: "lox/repo", Project: "lox/repo", Enabled: true}, {ID: 45, Name: "lox/other", Project: "lox/other", Enabled: true}}},
		{ID: 22, Owner: "sporevm", OwnerID: 222, ExecutionCredential: "old", Repositories: []reviews.Repository{{ID: 55, Name: "sporevm/cli", Project: "lox/cli", Enabled: true}}},
	}}
	raw, _ := json.Marshal(reviews.Configuration{Version: 2, Integrations: map[string]reviews.Integration{"shared": in}, Credentials: map[string]string{"old": "sgamp_sa_old", "family": "sgamp_sa_new"}})
	if err := st.SaveToken(t.Context(), store.KeyReviewsConfig, raw); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "amp")
	if err := os.WriteFile(bin, []byte(`#!/bin/sh
test "$1:$2:$3" = projects:list:--json || exit 1
case "$AMP_API_KEY" in sgamp_sa_new|sgamp_sa_rotated) ;; *) exit 1;; esac
echo '[{"name":"personal","namespace":"family","repositoryURL":"https://github.com/Lox/repo.git"},
{"name":"sporevm","namespace":"lox","repositoryURL":"git@github.com:SporeVM/sporevm.git"},
{"name":"tools","namespace":"team","repositoryURL":"ssh://git@github.com/lox/tools.git"},
{"name":"tools","namespace":"family","repositoryURL":"ssh://git@ssh.github.com:443/lox/tools/"},
{"name":"tools","namespace":"family","repositoryURL":"ssh://git@ssh.github.com:443/lox/tools.git"},
{"name":"cli","namespace":"family","repositoryURL":"https://github.com/sporevm/cli"},
{"name":"archived","namespace":"family","repositoryURL":"https://github.com/lox/repo","archived":true},
{"name":"other","namespace":"family","repositoryURL":"https://example.com/lox/other","remoteURLs":["https://github.com/lox/other"]}]'
`), 0700); err != nil {
		t.Fatal(err)
	}
	g.Reviews, err = reviews.New(t.Context(), g.cfg.AmpUserID, st, reviews.CLI{Binary: bin}, gh, semaphore.NewWeighted(1))
	if err != nil {
		t.Fatal(err)
	}
	return g, st, in
}

func TestWorkspaceDiscovery(t *testing.T) {
	var requests atomic.Int32
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case "/app/installations/11":
			_, _ = w.Write([]byte(`{"id":11,"app_id":1,"account":{"id":111,"login":"lox"}}`))
		case "/app/installations/11/access_tokens":
			_, _ = w.Write([]byte(`{"token":"fixture"}`))
		case "/installation/repositories":
			_, _ = w.Write([]byte(`{"repositories":[{"full_name":"lox/repo","visibility":"public"},{"full_name":"lox/other","private":true},{"full_name":"lox/new","visibility":"public"},{"full_name":"lox/unknown"}]}`))
		case "/repos/lox/new":
			_, _ = w.Write([]byte(`{"id":99,"full_name":"lox/new"}`))
		default:
			http.NotFound(w, r) // Second installation is unavailable.
		}
	}))
	defer gh.Close()
	g, _, _ := workspaceFixture(t, &reviews.GitHub{BaseURL: gh.URL, Client: gh.Client()})
	h, cookie := adminUI(t, g)
	_, rev := g.Reviews.Snapshot()
	for _, path := range []string{"/connections", "/repositories"} {
		w := formRequest(h, cookie, "GET", path, nil)
		body := w.Body.String()
		if w.Code != 200 || !strings.Contains(body, "Rendered in ") || requests.Load() != 0 || strings.Contains(body, "sgamp_sa_") {
			t.Fatalf("%s: expected a timed page from saved configuration", path)
		}
		if path == "/repositories" && (!strings.Contains(body, "lox/other") || !strings.Contains(body, "?discover=1")) {
			t.Fatal("missing saved rows or GitHub discovery link")
		}
	}
	const path = "/repositories?discover=1"
	fragment := func(revision string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		r.AddCookie(cookie)
		r.Header.Set("X-Quince-Revision", revision)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if fragment("stale").Code != 409 || requests.Load() != 0 {
		t.Fatal("stale page triggered discovery")
	}
	w := fragment(rev)
	if w.Code != 200 || w.Header().Get("X-Quince-Incomplete") != "1" || !strings.Contains(w.Body.String(), `value="lox/new"`) || strings.Contains(w.Body.String(), `value="lox/repo"`) {
		t.Fatal("partial discovery lost a healthy account or duplicated a saved row")
	}
	full := formRequest(h, cookie, "GET", path, nil).Body.String()
	for _, body := range []string{full, w.Body.String()} {
		if strings.Count(body, ">Public</span>") != 2 || !strings.Contains(body, `data-public="lox/repo"`) || !strings.Contains(body, `data-public="lox/new"`) {
			t.Fatal("expected public badges only for the public saved and discovered repositories")
		}
	}
	if !strings.Contains(full, "lox/new") || !strings.Contains(full, "sporevm/cli") || !strings.Contains(full, "Some repositories may be missing") {
		t.Fatal("non-JavaScript discovery did not preserve existing repositories and warning")
	}
	if !strings.Contains(w.Body.String(), "Default · old") {
		t.Fatal("missing mapped fallback")
	}
	addScopedAccount(t, g)
	_, rev = g.Reviews.Snapshot()
	if !strings.Contains(fragment(rev).Body.String(), "Suggested · review-bot") {
		t.Fatal("discovery did not suggest the scoped account")
	}
	form := url.Values{"revision": {rev}, "repository": {"lox/new"}, "account": {"review-bot"}, "action": {"assign"}, "step": {"confirm"}, "project:lox/new": {reviews.Projectless}, "billing": {"on"}}
	if w := formRequest(h, cookie, "POST", "/repositories", form); w.Code != 303 {
		t.Fatalf("save: %d", w.Code)
	}
	cfg := g.Reviews.Configuration()
	rows := cfg.Integrations["shared"].Installations[0].Repositories
	if r := rows[2]; r.ID != 99 || r.Enabled || r.UseDefault || r.ExecutionCredential != "review-bot" || r.Project != reviews.Projectless || cfg.DefaultCredential != "old" || rows[0].Project != "lox/repo" {
		t.Fatal("expected one new disabled projectless pin and unchanged defaults")
	}
}

type scopedActor struct{}

func (scopedActor) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != "GET" || r.URL.String() != "https://ampcode.com/api/v2/actor" || r.Header.Get("Authorization") != "Bearer amp_pat_fixture" {
		return nil, io.ErrUnexpectedEOF
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"actor":{"id":"user_sa_fixture","type":"user","scopes":["amp.api:threads:write","amp.api:threads.meta:write","amp.api:threads.meta:read","amp.api:threads.contents:read"]}}`))}, nil
}

func projectlessFixture(t *testing.T) *Gateway {
	g, _, _ := workspaceFixture(t, &reviews.GitHub{})
	addScopedAccount(t, g)
	return g
}

func addScopedAccount(t *testing.T, g *Gateway) {
	t.Helper()
	original := http.DefaultTransport
	http.DefaultTransport = scopedActor{}
	t.Cleanup(func() { http.DefaultTransport = original })
	g.Reviews.SetSourceURL("https://quince.example/review-source")
	if err := g.Reviews.AddServiceKey(t.Context(), "review-bot", "amp_pat_fixture"); err != nil {
		t.Fatal(err)
	}
}

func TestNewRepositoryVisibility(t *testing.T) {
	g := projectlessFixture(t)
	app := g.Reviews.Configuration().Integrations["shared"]
	app.Visibility = "workspace"
	if err := g.Reviews.SaveIntegration(t.Context(), app, nil); err != nil {
		t.Fatal(err)
	}
	h, cookie := adminUI(t, g)
	_, rev := g.Reviews.Snapshot()
	form := url.Values{"revision": {rev}, "repository": {"sporevm/sporevm"}, "action": {"assign"}}
	post := func() string { return formRequest(h, cookie, "POST", "/repositories", form).Body.String() }
	if strings.Contains(post(), `value="private" selected`) {
		t.Fatal("an account suggestion changed the visibility rule")
	}
	form.Set("step", "preview")
	form.Set("account", "review-bot")
	if body := post(); !strings.Contains(body, "· private ·") || !strings.Contains(body, `name="visibility" value=""`) {
		t.Fatal("preview should apply private visibility without changing the Back form")
	}
	form.Set("account", "family")
	if !strings.Contains(post(), "· workspace ·") {
		t.Fatal("mapped account lost inherited visibility")
	}
	form.Set("visibility", "private")
	if !strings.Contains(post(), "· private ·") {
		t.Fatal("mapped account lost explicit visibility")
	}
}

func TestNewRepositoryAccount(t *testing.T) {
	g := projectlessFixture(t)
	h, cookie := adminUI(t, g)
	_, rev := g.Reviews.Snapshot()
	form := url.Values{"revision": {rev}, "edit": {"lox/new"}}
	post := func() string {
		t.Helper()
		w := formRequest(h, cookie, "POST", "/repositories", form)
		if w.Code != 200 {
			t.Fatalf("status %d", w.Code)
		}
		return w.Body.String()
	}
	const pin = `value="review-bot" selected`
	if body := post(); !strings.Contains(body, pin) || !strings.Contains(body, "0 on · 1 off") {
		t.Fatal("new repository should suggest the scoped account and stay off")
	}
	form.Del("edit")
	form["repository"] = []string{"lox/new", "sporevm/new"}
	if !strings.Contains(post(), pin) {
		t.Fatal("missing bulk projectless suggestion")
	}
	form.Set("account", "family")
	if !strings.Contains(post(), `value="family" selected`) {
		t.Fatal("overrode explicit setup account")
	}
	form.Del("account")
	form.Add("repository", "lox/repo")
	if strings.Contains(post(), pin) {
		t.Fatal("suggested switching existing repositories")
	}
	form.Set("repository", "lox/new")
	form.Set("step", "back")
	form.Set("account", "")
	if strings.Contains(post(), pin) {
		t.Fatal("lost explicit default on back")
	}
	if _, after := g.Reviews.Snapshot(); after != rev {
		t.Fatal("editing changed saved assignments")
	}
	if err := g.Reviews.AddServiceKey(t.Context(), "another", "amp_pat_fixture"); err != nil {
		t.Fatal(err)
	}
	_, rev = g.Reviews.Snapshot()
	form = url.Values{"revision": {rev}, "edit": {"lox/new"}}
	if body := post(); !strings.Contains(body, "Choose a projectless account") || strings.Contains(body, pin) {
		t.Fatal("multiple scoped accounts require a choice")
	}
	projects := map[string]string{"lox/repo": reviews.Projectless, "lox/other": reviews.Projectless, "sporevm/cli": reviews.Projectless}
	if err := g.Reviews.SetDefault(t.Context(), "review-bot", projects, rev); err != nil {
		t.Fatal(err)
	}
	_, rev = g.Reviews.Snapshot()
	form.Set("revision", rev)
	if body := post(); !strings.Contains(body, "Default · review-bot · Projectless") || strings.Contains(body, "Choose a projectless account") || strings.Contains(body, pin) {
		t.Fatal("a scoped default should be inherited, not pinned")
	}
}

func TestProjectlessConfirmation(t *testing.T) {
	g := projectlessFixture(t)
	h, cookie := adminUI(t, g)
	_, rev := g.Reviews.Snapshot()
	form := url.Values{"step": {"preview"}, "revision": {rev}, "account": {"review-bot"}, "repository": {"sporevm/cli"}, "action": {"assign"}}
	post := func(want int) string {
		t.Helper()
		w := formRequest(h, cookie, "POST", "/repositories", form)
		if w.Code != want || strings.Contains(w.Body.String(), "amp_pat_fixture") {
			t.Fatalf("unexpected confirmation response %d", w.Code)
		}
		return w.Body.String()
	}
	form.Set("visibility", "workspace")
	if body := post(200); !strings.Contains(body, "<li>sporevm/cli</li>") || strings.Contains(body, `name="billing"`) {
		t.Fatal("offered billing for incompatible visibility")
	}
	form.Set("visibility", "private")
	body := post(200)
	if !strings.Contains(body, "No Amp project is required") || !strings.Contains(body, `name="project:sporevm/cli" value="Projectless"`) {
		t.Fatal("missing projectless confirmation")
	}
	if !strings.Contains(body, "scoped token") || !strings.Contains(body, `href="https://ampcode.com/workspace/billing"`) || !strings.Contains(body, `name="billing" required`) {
		t.Fatal("missing scoped billing guidance or consent")
	}
	form.Set("step", "confirm")
	form.Set("project:sporevm/cli", reviews.Projectless)
	post(400)
	form.Set("billing", "on")
	form.Set("project:sporevm/cli", "lox/cli")
	post(400)
	form.Set("project:sporevm/cli", reviews.Projectless)
	form.Set("visibility", "workspace")
	post(400)
	if _, after := g.Reviews.Snapshot(); after != rev {
		t.Fatal("preview or failed confirmation changed policy")
	}
	form.Set("visibility", "private")
	post(303)
	cfg := g.Reviews.Configuration()
	rows := cfg.Integrations["shared"].Installations
	if r := rows[1].Repositories[0]; !r.Enabled || r.ExecutionCredential != "review-bot" || r.Project != reviews.Projectless || rows[0].Repositories[0].Project != "lox/repo" || cfg.DefaultCredential != "old" {
		t.Fatal("wrong assignment")
	}
	_, rev = g.Reviews.Snapshot()
	form = url.Values{"revision": {rev}, "edit": {"sporevm/cli"}, "account": {cfg.DefaultCredential}}
	if !strings.Contains(post(200), `value="review-bot" selected`) {
		t.Fatal("setup link to the default account displaced a saved pin")
	}
}

func TestProjectPreview(t *testing.T) {
	g, _, _ := workspaceFixture(t, &reviews.GitHub{})
	h, cookie := adminUI(t, g)
	_, rev := g.Reviews.Snapshot()
	form := url.Values{"step": {"preview"}, "revision": {rev}, "account": {"family"}, "repository": {"sporevm/sporevm", "lox/other", "lox/tools"}, "action": {"enable"}}
	post := func() *httptest.ResponseRecorder { return formRequest(h, cookie, "POST", "/repositories", form) }
	body := post().Body.String()
	for _, want := range []string{"Matched · lox/sporevm", "1 matched · 1 to choose · 1 missing", "family/tools, team/tools", "Review 2 with matches"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(body, `name="billing"`) {
		t.Fatal("blocked preview offered billing consent")
	}
	if strings.Contains(body, `name="project:`) {
		t.Fatal("blocked preview resubmits project fields that only confirmation needs")
	}
	form.Set("step", "matched")
	form["matched"] = []string{"sporevm/sporevm", "lox/tools"}
	body = post().Body.String()
	if strings.Contains(body, "lox/other") || !strings.Contains(body, `name="billing"`) || !strings.Contains(body, "2 selected") {
		t.Fatal("expected a fresh preview of only the matched repositories")
	}
	if !strings.Contains(body, `<option value="">Choose a project</option><option>family/tools</option><option>team/tools</option></select>`) {
		t.Fatal("expected one option per project and no default choice")
	}
	if !strings.Contains(body, "turn on reviews for 2 repositories") {
		t.Fatal("missing new enablement warning")
	}
	form.Set("step", "confirm")
	form["repository"] = form["matched"]
	form.Set("billing", "on")
	form.Set("project:sporevm/sporevm", "lox/sporevm")
	if post().Code != 400 {
		t.Fatal("accepted ambiguous project without a choice")
	}
	if _, now := g.Reviews.Snapshot(); now != rev {
		t.Fatal("preview or invalid choice changed configuration")
	}
}

func TestWorkspaceDefault(t *testing.T) {
	g, st, _ := workspaceFixture(t, &reviews.GitHub{})
	h, cookie := adminUI(t, g)
	get := func(path string) string { return formRequest(h, cookie, "GET", path, nil).Body.String() }
	post := func(path string, f url.Values, want int) {
		t.Helper()
		if w := formRequest(h, cookie, "POST", path, f); w.Code != want {
			t.Fatalf("%s: got %d, want %d", path, w.Code, want)
		}
	}
	const change = "/connections?default=family"
	c, rev := g.Reviews.Snapshot()
	if c.DefaultCredential != "old" || !strings.Contains(get(change), "lox/other") || strings.Contains(get(change), `name="billing"`) {
		t.Fatal("missing match must block a default change")
	}
	// The old key cannot list projects, but a pin changes no execution binding.
	pin := url.Values{"revision": {rev}, "account": {"old"}, "action": {"assign"}, "step": {"preview"}, "repository": {"lox/other"}}
	post("/repositories", pin, 200)
	pin.Set("step", "confirm")
	pin.Set("billing", "on")
	pin.Set("project:lox/other", "lox/foreign")
	post("/repositories", pin, 400)
	pin.Set("project:lox/other", "lox/other")
	post("/repositories", pin, 303)
	c, rev = g.Reviews.Snapshot()
	pin.Set("revision", rev)
	pin.Set("step", "preview")
	pin.Add("repository", "lox/repo")
	post("/repositories", pin, 200)
	edit := formRequest(h, cookie, "POST", "/repositories", url.Values{"revision": {rev}, "repository": {"lox/new"}})
	if edit.Code != 200 || !strings.Contains(edit.Body.String(), `value="assign"`) || strings.Contains(edit.Body.String(), `value="enable" selected`) {
		t.Fatal("editing a single new repository should preserve review status")
	}
	app := c.Integrations["shared"]
	rows := app.Installations[0].Repositories
	rows[0].Enabled = false
	rows[0].FailOn = "medium"
	if err := g.Reviews.SaveWorkspace(t.Context(), app, nil, rev); err != nil {
		t.Fatal(err)
	}
	_, rev = g.Reviews.Snapshot()
	body := get(change)
	if !strings.Contains(body, "1 on · 1 off") || strings.Contains(body, "lox/other") {
		t.Fatal("default preview changed an override or missed a disabled repository")
	}
	f := url.Values{"revision": {rev}, "project:lox/repo": {"family/personal"}, "project:sporevm/cli": {"family/cli"}}
	post(change, f, 400)
	f.Set("billing", "on")
	f.Set("project:lox/repo", "family/cli")
	post(change, f, 400)
	f.Set("project:lox/repo", "family/personal")
	post(change, f, 303)
	post(change, f, 400)
	raw, err := st.LoadToken(t.Context(), store.KeyReviewsConfig)
	if err != nil || json.Unmarshal(raw, &c) != nil || c.DefaultCredential != "family" {
		t.Fatal("did not persist default")
	}
	inst := c.Integrations["shared"].Installations
	r := inst[0].Repositories[0]
	if r.Enabled || !r.UseDefault || r.FailOn != "medium" || r.Project != "family/personal" || r.Account(inst[0]) != "family" || inst[0].Repositories[1].Account(inst[0]) != "old" || !inst[1].Repositories[0].Enabled || inst[1].Repositories[0].Project != "family/cli" {
		t.Fatal("wrong migrated bindings")
	}
	_, rev = g.Reviews.Snapshot()
	post("/connections?remove=old", url.Values{"revision": {rev}, "remove": {"old"}}, 400)
	post("/connections?remove=family", url.Values{"revision": {rev}, "remove": {"family"}}, 400)
	if !strings.Contains(get("/repositories"), "Default · family") {
		t.Fatal("inherited account is not visible")
	}
	// Pinning the current default and returning to inheritance must be
	// distinguishable even though both use the same key and project today.
	for _, account := range []string{"family", ""} {
		_, rev = g.Reviews.Snapshot()
		post("/repositories", url.Values{"revision": {rev}, "account": {account}, "action": {"assign"}, "step": {"confirm"},
			"repository": {"lox/repo", "sporevm/cli"}, "billing": {"on"}, "project:lox/repo": {"family/personal"}, "project:sporevm/cli": {"family/cli"}}, 303)
		inst = g.Reviews.Configuration().Integrations["shared"].Installations
		off, on := inst[0].Repositories[0], inst[1].Repositories[0]
		if off.UseDefault != (account == "") || on.UseDefault != off.UseDefault || off.Enabled || !on.Enabled || off.FailOn != "medium" {
			t.Fatal("bulk assignment lost review status, inheritance or rules")
		}
	}
}

func TestTrunkOnboarding(t *testing.T) {
	var protected atomic.Bool
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app/installations/11":
			io.WriteString(w, `{"id":11,"app_id":1,"account":{"id":111,"login":"lox"}}`)
		case "/app/installations/11/access_tokens":
			io.WriteString(w, `{"token":"fixture"}`)
		case "/repos/lox/repo":
			io.WriteString(w, `{"id":44,"full_name":"lox/repo","default_branch":"stable"}`)
		case "/repos/lox/repo/branches/stable":
			json.NewEncoder(w).Encode(map[string]any{"name": "stable", "protected": protected.Load(), "commit": map[string]string{"sha": strings.Repeat("a", 40)}})
		case "/repos/lox/repo/deployments":
			io.WriteString(w, `[{"environment":"production","creator":{"id":77,"type":"Bot","login":"rollout[bot]"}}]`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer gh.Close()
	g, _, _ := workspaceFixture(t, &reviews.GitHub{BaseURL: gh.URL, Client: gh.Client()})
	h, cookie := adminUI(t, g)
	_, rev := g.Reviews.Snapshot()
	form := url.Values{"revision": {rev}, "repository": {"lox/repo"}, "action": {"assign"}, "account": {"old"}, "project:lox/repo": {"lox/repo"}, "scope": {"trunk"}, "step": {"confirm"}, "billing": {"on"}}
	w := formRequest(h, cookie, "POST", "/repositories", form)
	for _, want := range []string{"stable", "github.com/lox/repo/settings/rules", `name="scope" value="trunk"`, "Check again"} {
		if w.Code != 400 || !strings.Contains(w.Body.String(), want) {
			t.Fatalf("missing %q in protection retry: %d %s", want, w.Code, w.Body)
		}
	}
	protected.Store(true)
	w = formRequest(h, cookie, "POST", "/repositories", form)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("retry: %d %s", w.Code, w.Body)
	}
	page := formRequest(h, cookie, "GET", w.Header().Get("Location"), nil).Body.String()
	for _, want := range []string{"stable", "`lox/repo`", "Quince / trunk", "AGENTS.md", "Copy instructions", "30 minutes", "Track deployments"} {
		if !strings.Contains(page, want) {
			t.Fatalf("missing %q after enabling Main", want)
		}
	}
	for _, name := range []string{"lox/other", "unrelated/repo"} {
		if strings.Contains(formRequest(h, cookie, "GET", "/repositories?feedback="+name, nil).Body.String(), "Copy instructions") {
			t.Fatalf("offered feedback for %s", name)
		}
	}
	path := "/repositories?deploy=lox/repo"
	deploys := func(query string) string {
		t.Helper()
		w := formRequest(h, cookie, "GET", "/deploys"+query, nil)
		if w.Code != 200 || !strings.Contains(w.Body.String(), `href="/deploys" aria-current="page"`) || strings.Contains(w.Body.String(), "qdeploy_") {
			t.Fatalf("invalid Deploys page: %d", w.Code)
		}
		return w.Body.String()
	}
	if !strings.Contains(deploys(""), "Track deployments") {
		t.Fatal("missing deployment onboarding")
	}
	_, rev = g.Reviews.Snapshot()
	configure := func(reporter string) *httptest.ResponseRecorder {
		return formRequest(h, cookie, "POST", path, url.Values{"revision": {rev}, "reporter": {reporter}})
	}
	if !strings.Contains(formRequest(h, cookie, "GET", path+"&source=github", nil).Body.String(), "rollout[bot]") || configure("78").Code != 400 {
		t.Fatal("expected only detected deployment bots")
	}
	if w := configure("ci"); w.Code != 200 || !strings.Contains(w.Body.String(), "quince deployed -repo 44") || !strings.Contains(w.Body.String(), "qdeploy_11.") {
		t.Fatal("missing repository-specific setup instructions")
	}
	if configure("77").Code != 400 {
		t.Fatal("accepted a stale tracking change")
	}
	status := formRequest(h, cookie, "GET", path, nil).Body.String()
	if strings.Contains(status, "qdeploy_") || !strings.Contains(status, "Waiting for a deployment") {
		t.Fatal("expected waiting state without token disclosure")
	}
	if !strings.Contains(deploys(""), "Waiting for a deployment") || !strings.Contains(deploys("?repo=lox/repo"), "CI script") {
		t.Fatal("missing tracked repository")
	}
}

func TestRepositoryReviewScope(t *testing.T) {
	g, _, _ := workspaceFixture(t, &reviews.GitHub{})
	h, cookie := adminUI(t, g)
	form := url.Values{"repository": {"lox/repo"}, "action": {"assign"}, "account": {"old"}, "project:lox/repo": {"lox/repo"}}
	post := func(step string, want int) string {
		t.Helper()
		_, rev := g.Reviews.Snapshot()
		form.Set("revision", rev)
		form.Set("step", step)
		w := formRequest(h, cookie, "POST", "/repositories", form)
		if w.Code != want {
			t.Fatalf("%s: HTTP %d, want %d", step, w.Code, want)
		}
		return w.Body.String()
	}
	// Configure the triggers while off, without calling GitHub to pin the branch.
	form.Set("action", "disable")
	if back := post("back", 200); !strings.Contains(back, `value="disable" selected`) {
		t.Fatal("back lost the requested action")
	}
	post("confirm", 303)
	form.Set("action", "assign")
	form.Set("scope", "both")
	preview := post("preview", 200)
	if !strings.Contains(preview, `name="project:lox/repo" value="lox/repo"`) || strings.Contains(preview, "Matched projects") {
		t.Fatal("single repository must submit the matching project without a separate project list")
	}
	if strings.Count(preview, `type="checkbox"`) != 1 || !strings.Contains(preview, `name="billing" required`) || strings.Contains(preview, "trusted writers") {
		t.Fatal("expected only billing confirmation")
	}
	for _, text := range []string{`name="scope" value="both"`, "private Amp threads", "<strong>Pull requests + Main</strong>"} {
		if !strings.Contains(preview, text) {
			t.Fatalf("missing %q from confirmation", text)
		}
	}
	back := post("back", 200)
	if !strings.Contains(back, `value="both" selected>Both</option>`) || strings.Contains(back, `type="checkbox"`) || strings.Contains(back, `value="content"`) {
		t.Fatal("expected selected scope without extra checkboxes")
	}
	post("confirm", 400)
	form.Set("billing", "on")
	for _, tc := range []struct {
		scope         string
		trunk, skipPR bool
	}{
		{"both", true, false}, {"", true, false}, {"trunk", true, true}, {"pr", false, false},
	} {
		if tc.scope == "" {
			form.Del("scope")
			form.Set("minutes", "45")
		} else {
			form.Set("scope", tc.scope)
		}
		post("confirm", 303)
		r := g.Reviews.Configuration().Integrations["shared"].Installations[0].Repositories[0]
		if r.Trunk != tc.trunk || r.SkipPR != tc.skipPR {
			t.Fatalf("scope %q: %+v", tc.scope, r)
		}
	}
	form.Set("scope", "content")
	post("confirm", 400)
	form.Set("scope", "invalid")
	post("confirm", 400)
}

func TestRepositoryLocalUser(t *testing.T) {
	g, st, in := workspaceFixture(t, &reviews.GitHub{})
	h, cookie := adminUI(t, g)
	g.cfg.BaseURL = "https://quince.example"
	form := url.Values{"repository": {"lox/repo"}, "action": {"assign"}, "account": {"old"}, "project:lox/repo": {reviews.Projectless}, "billing": {"on"}}
	post := func(step string, want int) string {
		t.Helper()
		_, rev := g.Reviews.Snapshot()
		form.Set("revision", rev)
		form.Set("step", step)
		w := formRequest(h, cookie, "POST", "/repositories", form)
		if w.Code != want {
			t.Fatalf("%s: HTTP %d, want %d", step, w.Code, want)
		}
		return w.Body.String()
	}
	if strings.Contains(post("", 200), `name="local_user"`) {
		t.Fatal("linked owner was asked for an Amp user ID")
	}
	// GitHub signups use a scoped token and have no linked Amp identity.
	original := http.DefaultTransport
	http.DefaultTransport = scopedActor{}
	t.Cleanup(func() { http.DefaultTransport = original })
	in.Installations = in.Installations[:1]
	in.Installations[0].Repositories = []reviews.Repository{{ID: 44, Name: "lox/repo", Project: reviews.Projectless, Trunk: true, LocalUser: "user_Test1"}}
	raw, err := json.Marshal(reviews.Configuration{Version: 2, Integrations: map[string]reviews.Integration{"shared": in}, Credentials: map[string]string{"old": "amp_pat_fixture"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveToken(t.Context(), store.KeyReviewsConfig, raw); err != nil {
		t.Fatal(err)
	}
	primary := g.Reviews
	g.Reviews, err = reviews.New(t.Context(), "github:111", st, reviews.CLI{Binary: "/nonexistent"}, &reviews.GitHub{}, semaphore.NewWeighted(1))
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Reviews.ShareApp(t.Context(), primary, true); err != nil {
		t.Fatal(err)
	}
	g.Reviews.SetSourceURL("https://quince.example/review-source")
	g.cfg.AmpUserID = ""
	edit := post("", 200)
	if !strings.Contains(edit, `name="disconnect_local"`) || strings.Contains(edit, "user_Test1") || strings.Contains(edit, `name="local_user"`) {
		t.Fatal("expected connection status without a manual user ID")
	}
	form.Set("scope", "both")
	post("confirm", 303)
	for _, invalid := range []string{"user_", "user_a-b", "other123", "user_Test2", ""} {
		form.Set("local_user", invalid)
		post("confirm", 400)
	}
	form.Del("local_user")
	if got := g.Reviews.Configuration().Integrations["shared"].Installations[0].Repositories[0]; got.LocalUser != "user_Test1" {
		t.Fatal("existing grant changed")
	}
	if preview := post("preview", 200); strings.Contains(preview, "user_Test1") || strings.Count(preview, `type="checkbox"`) != 1 {
		t.Fatal("expected only the billing checkbox and no raw ID")
	}
	form.Set("disconnect_local", "yes")
	if preview := post("preview", 200); !strings.Contains(preview, `name="disconnect_local" value="yes"`) || !strings.Contains(preview, "Disconnect local reviews") {
		t.Fatal("missing disconnect confirmation")
	}
	post("confirm", 303)
	if got := g.Reviews.Configuration().Integrations["shared"].Installations[0].Repositories[0]; got.LocalUser != "" || !got.Trunk {
		t.Fatalf("local trust not cleared: %+v", got)
	}
	form.Del("disconnect_local")
	if edit := post("", 200); strings.Contains(edit, "Local reviews") || strings.Contains(edit, "local_user") || strings.Contains(edit, "local-setup") {
		t.Fatal("unexpected local setup for hosted reviews")
	}
}

func TestWorkspaceConfirmation(t *testing.T) {
	g, st, in := workspaceFixture(t, &reviews.GitHub{})
	h, cookie := adminUI(t, g)
	_, rev := g.Reviews.Snapshot()
	form := url.Values{"step": {"preview"}, "revision": {rev}, "account": {"family"}, "repository": {"lox/repo", "sporevm/cli"}, "action": {"enable"}}
	if w := formRequest(h, nil, "POST", "/repositories", form); w.Code != 303 {
		t.Fatal("anonymous access")
	}
	post := func(want int) string {
		t.Helper()
		w := formRequest(h, cookie, "POST", "/repositories", form)
		if w.Code != want || strings.Contains(w.Body.String(), "sgamp_sa_") {
			t.Fatalf("unexpected response or exposed key: %d", w.Code)
		}
		return w.Body.String()
	}
	if page := post(200); !strings.Contains(page, "Matched · family/personal") || !strings.Contains(page, "Matched · family/cli") {
		t.Fatal("wrong project matches")
	}
	form.Add("repository", "lox/other")
	if !strings.Contains(post(200), "No matching project") {
		t.Fatal("matched secondary remote")
	}
	form["repository"] = form["repository"][:2]
	form.Set("step", "confirm")
	form.Set("project:lox/repo", "family/personal")
	form.Set("project:sporevm/cli", "family/cli")
	post(400)
	form.Set("billing", "on")
	form.Set("project:sporevm/cli", "family/personal")
	post(400)
	if _, now := g.Reviews.Snapshot(); now != rev {
		t.Fatal("preview or failed batch changed policy")
	}
	form.Set("project:sporevm/cli", "family/cli")
	post(303)
	post(400) // A stale confirmation cannot overwrite the new policy.
	saved := g.Reviews.Configuration().Integrations["shared"].Installations
	if saved[0].Repositories[0].ExecutionCredential != "family" || saved[0].Repositories[1].ExecutionCredential != "old" || saved[1].Repositories[0].Project != "family/cli" {
		t.Fatal("wrong bulk assignment")
	}
	_, rev = g.Reviews.Snapshot()
	change := url.Values{"revision": {rev}, "key": {"sgamp_sa_rotated"}, "webhook_secret": {"should-never-change"}}
	replace := func(name string, want int) {
		t.Helper()
		w := formRequest(h, cookie, "POST", "/connections?replace="+name, change)
		if w.Code != want || strings.Contains(w.Body.String(), "sgamp_sa_rotated") {
			t.Fatalf("replace %s: HTTP %d or key exposed", name, w.Code)
		}
	}
	replace("family", 400) // No billing consent.
	change.Set("billing", "on")
	replace("unknown", 400)
	replace("old", 400) // The new key has no matching project for lox/other.
	replace("family", 303)
	replace("family", 400) // Stale retry.
	raw, err := st.LoadToken(t.Context(), store.KeyReviewsConfig)
	var stored reviews.Configuration
	if err != nil || json.Unmarshal(raw, &stored) != nil || stored.Credentials["family"] != "sgamp_sa_rotated" || stored.Credentials["old"] != "sgamp_sa_old" || stored.Integrations["shared"].WebhookSecret != in.WebhookSecret || stored.Integrations["shared"].PrivateKey != in.PrivateKey {
		t.Fatal("replacement did not preserve unrelated credentials")
	}
	disconnect := func(want int) {
		t.Helper()
		_, revision := g.Reviews.Snapshot()
		w := formRequest(h, cookie, "POST", "/connections?disconnect=sporevm", url.Values{"disconnect": {"sporevm"}, "revision": {revision}})
		if w.Code != want {
			t.Fatalf("disconnect: HTTP %d", w.Code)
		}
	}
	disconnect(400)
	_, rev = g.Reviews.Snapshot()
	form = url.Values{"step": {"confirm"}, "revision": {rev}, "repository": {"sporevm/cli"}, "action": {"disable"}}
	post(303)
	disconnect(303)
	remaining := g.Reviews.Configuration().Integrations["shared"].Installations
	if len(remaining) != 1 || remaining[0].Owner != "lox" || !remaining[0].Repositories[0].Enabled {
		t.Fatal("disconnect affected another GitHub account")
	}
}
