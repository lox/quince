package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"ampcode.com/lox/quince/internal/gateway"
	"ampcode.com/lox/quince/internal/reviews"
	"ampcode.com/lox/quince/internal/store"
	"github.com/go-jose/go-jose/v4"
	"golang.org/x/sync/semaphore"
)

// Exercise real OAuth callbacks, SQLite ledgers, workspace forms, worker steps,
// MCP source reads and publication. No outbound requests or Amp CLI are involved.
func TestBetaCustomers(t *testing.T) {
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const origin = "https://quince.sh"
	const secret = "fixture-webhook-secret"
	const githubAppID = 7654321
	t.Setenv("QUINCE_GITHUB_APP_ID", "7654321")
	t.Setenv("QUINCE_GITHUB_APP_SLUG", "orchard-review")
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	must(err)
	t.Setenv("QUINCE_GITHUB_PRIVATE_KEY", string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})))
	t.Setenv("QUINCE_GITHUB_WEBHOOK_SECRET", secret)
	t.Setenv("QUINCE_GITHUB_USER_ID", "12")
	t.Setenv("QUINCE_GITHUB_CLIENT_ID", "client")
	t.Setenv("QUINCE_GITHUB_CLIENT_SECRET", "fixture")
	t.Setenv("QUINCE_SESSION_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	cfg := accountConfig{Config: gateway.Config{Database: filepath.Join(t.TempDir(), "primary.db"), BaseURL: origin, AmpUserID: "user_original"}, EncryptionKey: base64.StdEncoding.EncodeToString(make([]byte, 32))}
	type customer struct {
		name                string
		id                  int
		base, head, thread  string
		launches, published int
		cookies             []*http.Cookie
		service             *reviews.Service
	}
	alice, bob := &customer{name: "alice", id: 13}, &customer{name: "bob", id: 14}
	customers := []*customer{alice, bob}
	bin := t.TempDir()
	real, err := exec.LookPath("git")
	must(err)
	script := fmt.Sprintf("#!/bin/sh\nexec %q -c protocol.allow=never -c protocol.file.allow=always", real)
	for _, c := range customers {
		dir := t.TempDir()
		git := func(args ...string) string {
			cmd := exec.CommandContext(ctx, real, args...)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.org", "GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.org")
			out, err := cmd.CombinedOutput()
			must(err)
			return strings.TrimSpace(string(out))
		}
		git("init", "-q")
		git("commit", "--allow-empty", "-qm", c.name)
		c.base = git("rev-parse", "HEAD")
		must(os.WriteFile(filepath.Join(dir, "value"), []byte(c.name), 0600))
		git("add", "value")
		git("commit", "-qm", "after")
		c.head = git("rev-parse", "HEAD")
		script += fmt.Sprintf(" -c %q", "url.file://"+dir+".insteadOf=https://github.com/"+c.name+"/repo.git")
	}
	must(os.WriteFile(filepath.Join(bin, "git"), []byte(script+" \"$@\"\n"), 0700))
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	pull := func(c *customer) string {
		return fmt.Sprintf(`{"state":"open","title":"Change value","author_association":"MEMBER","user":{"login":"dev"},"base":{"sha":%q,"ref":"main","repo":{"id":%d,"full_name":"%s/repo"}},"head":{"sha":%q,"ref":"branch","repo":{"id":%d}}}`, c.base, c.id+200, c.name, c.head, c.id+200)
	}
	var reg *accountRegistry
	var mux *http.ServeMux
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "test"))
	must(err)
	call := func(user, thread, name string, args map[string]string, denied bool) reviews.SourcePage {
		t.Helper()
		claims, err := json.Marshal(map[string]any{"iss": "https://ampcode.com/api/workload-identity", "aud": origin, "sub": "workspace:test:user:" + user + ":thread:" + thread, "user_id": user, "workspace_id": "test", "thread_id": thread, "thread_visibility": "private", "thread_multiplayer": false, "thread_non_owner_can_influence": false, "token_use": "mcp", "iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix()})
		must(err)
		signed, err := signer.Sign(claims)
		must(err)
		raw, err := signed.CompactSerialize()
		must(err)
		data, err := json.Marshal(args)
		must(err)
		req := httptest.NewRequest("POST", origin+"/mcp", strings.NewReader(fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, name, data)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer "+raw)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		var response struct {
			Result *struct {
				IsError           bool
				StructuredContent reviews.SourcePage
			}
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &response) != nil || response.Result == nil || response.Result.IsError != denied {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body.String())
		}
		return response.Result.StructuredContent
	}
	shared := false
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	http.DefaultTransport = githubTransport(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		w.Header().Set("Content-Type", "application/json")
		reply := func(format string, args ...any) (*http.Response, error) {
			fmt.Fprintf(w, format, args...)
			return w.Result(), nil
		}
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		path := r.URL.Path
		if path == "/api/workload-identity/.well-known/openid-configuration" {
			return reply(`{"issuer":"https://ampcode.com/api/workload-identity","jwks_uri":"https://ampcode.com/api/workload-identity/jwks.json"}`)
		}
		if path == "/api/workload-identity/jwks.json" {
			data, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "test", Algorithm: "RS256", Use: "sig"}}})
			must(err)
			return reply("%s", data)
		}
		if r.Host == "github.com" && path == "/login/oauth/access_token" {
			return reply(`{"access_token":%q,"token_type":"bearer"}`, r.FormValue("code"))
		}
		for _, c := range customers {
			if r.Host == "api.github.com" {
				installation := fmt.Sprintf(`{"id":%d,"app_id":%d,"account":{"login":%q,"type":"Organization","id":%d}}`, c.id+100, githubAppID, c.name, c.id+300)
				if token == c.name {
					switch path {
					case "/user":
						return reply(`{"id":%d,"login":%q}`, c.id, c.name)
					case "/user/installations":
						if shared && c == bob {
							return reply(`{"installations":[%s,{"id":113,"app_id":%d,"account":{"login":"alice","type":"Organization","id":313}}]}`, installation, githubAppID)
						}
						return reply(`{"installations":[%s]}`, installation)
					case "/user/memberships/orgs/alice":
						return reply(`{"role":"admin","state":"active","organization":{"id":313}}`)
					case "/user/memberships/orgs/" + c.name:
						return reply(`{"role":"admin","state":"active","organization":{"id":%d}}`, c.id+300)
					}
				}
				app := fmt.Sprintf("/app/installations/%d", c.id+100)
				if path == app {
					return reply("%s", installation)
				}
				if path == app+"/access_tokens" {
					return reply(`{"token":"gh-%s"}`, c.name)
				}
				repo := "/repos/" + c.name + "/repo"
				if !strings.HasPrefix(path, repo) {
					continue
				}
				if token != "gh-"+c.name {
					t.Fatal("wrong installation token")
				}
				switch {
				case path == repo:
					return reply(`{"id":%d,"full_name":"%s/repo"}`, c.id+200, c.name)
				case strings.Contains(path, "/pulls/"):
					return reply("%s", pull(c))
				case strings.Contains(path, "/compare/"):
					return reply(`{"merge_base_commit":{"sha":%q},"files":[{"filename":"value","patch":"@@ -0,0 +1 @@\n+new"}]}`, c.base)
				case path == repo+"/check-runs":
					return reply(`{"id":%d}`, c.id+400)
				case path == fmt.Sprintf("%s/check-runs/%d", repo, c.id+400) && r.Method == "PATCH":
					var patch struct {
						Conclusion string
						Output     struct{ Summary string }
					}
					must(json.NewDecoder(r.Body).Decode(&patch))
					if patch.Conclusion == "success" {
						if patch.Output.Summary != "Reviewed by "+c.name {
							t.Fatal("wrong publication", patch)
						}
						c.published++
					}
					return reply(`{}`)
				}
			}
			if r.Host != "ampcode.com" || token != "amp_pat_"+c.name {
				continue
			}
			switch {
			case path == "/api/v2/actor":
				return reply(`{"actor":{"id":"user_sa_%s","type":"user","scopes":["amp.api:threads:write","amp.api:threads.contents:read","amp.api:threads.meta:read","amp.api:threads.meta:write"]}}`, c.name)
			case path == "/api/v2/threads":
				var body map[string]string
				must(json.NewDecoder(r.Body).Decode(&body))
				if body["visibility"] != "private" || body["orbProvider"] != "builtin" || !strings.Contains(body["message"], c.name+"/repo#") {
					t.Fatal("wrong payer or execution mode")
				}
				c.launches++
				if c == alice && c.launches == 2 {
					w.WriteHeader(503)
					return reply(`{}`)
				}
				c.thread = fmt.Sprintf("T-00000000-0000-0000-0000-%010d%02d", c.id, c.launches)
				if !strings.Contains(body["message"], "get_review_diff") {
					t.Fatal("missing MCP source instructions")
				}
				w.WriteHeader(201)
				return reply(`{"thread":{"id":%q}}`, c.thread)
			case path == "/api/v2/threads/"+c.thread+"/metadata":
				return reply(`{"id":%q,"creatorUserID":"user_sa_%s","agentState":{"state":"idle"}}`, c.thread, c.name)
			case path == "/api/v2/threads/"+c.thread+"/messages":
				user := "user_sa_" + c.name
				call("user_sa_other", c.thread, "get_review_diff", map[string]string{}, true)
				page := call(user, c.thread, "get_review_diff", map[string]string{}, false)
				if page.Done || page.Next == "" || !strings.Contains(page.Text, "\n+"+c.name+"\n") {
					t.Fatal("wrong diff", page)
				}
				if got := call(user, c.thread, "list_review_files", map[string]string{"side": "head"}, false); got.Text != "value\n" {
					t.Fatal(got)
				}
				if got := call(user, c.thread, "read_review_file", map[string]string{"side": "head", "path": "value"}, false); got.Text != c.name {
					t.Fatal(got)
				}
				call("user_sa_other", c.thread, "get_review_diff", map[string]string{"cursor": page.Next}, true)
				if !call(user, c.thread, "get_review_diff", map[string]string{"cursor": page.Next}, false).Done {
					t.Fatal("missing diff receipt")
				}
				answer := fmt.Sprintf(`{"summary":"Reviewed by %s","findings":[]}`, c.name)
				return reply(`{"messages":[{"role":"user","content":[{"type":"text"}]},{"role":"assistant","usage":{"model":"gpt-6.2-sol","reasoningEffort":"medium"},"content":[{"type":"text","text":%q}]}]}`, answer)
			case r.Method == "PATCH" && strings.HasSuffix(path, c.thread):
				w.WriteHeader(204)
				return w.Result(), nil
			}
		}
		return nil, fmt.Errorf("unexpected request %s %s", r.Method, path)
	})
	closeAll := func() { must(reg.primary.store.Close()) }
	ready := 0
	start := func() {
		verifier, e := gateway.NewAmpVerifier(ctx, origin)
		must(e)
		reg, err = loadAccounts(ctx, cfg, "quince.sh", verifier)
		must(err)
		reg.start = func(a *accountRuntime) { a.gateway.Reviews.StartWhenConnected(func() { ready++ }) } // Step deterministically below.
		mux = http.NewServeMux()
		mux.Handle("/mcp", reg.workload(verifier))
		auth, err := registerBrowser(mux, cfg.Config, reg, http.DefaultClient)
		must(err)
		auth.RegisterSite(mux, http.HandlerFunc(reg.browser))
		mux.HandleFunc("POST /webhooks/reviews/{owner}/{app}", reg.reviewWebhook)
	}
	start()
	defer closeAll()
	do := func(c *customer, path string, form url.Values, want int) *httptest.ResponseRecorder {
		t.Helper()
		method := "GET"
		if form != nil {
			method = "POST"
		}
		r := httptest.NewRequest(method, origin+path, strings.NewReader(form.Encode()))
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for _, cookie := range c.cookies {
			if cookie.MaxAge > 0 {
				r.AddCookie(cookie)
			}
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s %d: %.700s", c.name, path, w.Code, w.Body.String())
		}
		return w
	}
	login := func(c *customer) {
		t.Helper()
		res := do(c, "/auth/github/login", nil, 303).Result()
		u, err := res.Location()
		must(err)
		c.cookies = res.Cookies()
		c.cookies = do(c, "/setup/callback?code="+c.name+"&state="+u.Query().Get("state"), nil, 303).Result().Cookies()
		c.service = reg.lookup(fmt.Sprintf("github:%d", c.id)).gateway.Reviews
	}
	ticket := func(w *httptest.ResponseRecorder) string {
		m := regexp.MustCompile(`name="ticket" value="([^"]+)"`).FindStringSubmatch(w.Body.String())
		if m == nil {
			t.Fatal(w.Body.String())
		}
		return m[1]
	}
	post := func(c *customer, path string, form url.Values) {
		t.Helper()
		_, rev := c.service.Snapshot()
		form.Set("revision", rev)
		do(c, path, form, 303)
	}
	// Both users administer Alice's organisation. Bob's stale confirmation
	// must not claim either installation after Alice confirms first.
	login(bob)
	shared = true
	stale := ticket(do(bob, "/setup/", nil, 200))
	login(alice)
	if ready != 0 {
		t.Fatal("started polling on signup")
	}
	if _, err := os.Stat(cfg.Config.Database + ".accounts"); !os.IsNotExist(err) {
		t.Fatal("signup created linked files", err)
	}
	_, aRev := alice.service.Snapshot()
	_, bRev := bob.service.Snapshot()
	if aRev == bRev {
		t.Fatal("an empty ledger accepted another customer's confirmation")
	}
	mixed := *alice
	mixed.cookies = nil
	for _, cookie := range alice.cookies {
		if cookie.Name == "__Host-quince-session" {
			mixed.cookies = append(mixed.cookies, cookie)
		}
	}
	for _, cookie := range bob.cookies {
		if cookie.Name == "__Host-quince-join" {
			mixed.cookies = append(mixed.cookies, cookie)
		}
	}
	do(&mixed, "/setup/", nil, 403)
	for _, c := range customers {
		if c == bob {
			do(bob, "/setup/connect", url.Values{"ticket": {stale}}, 409)
			if reg.installationOwner(114) != nil {
				t.Fatal("partial claim")
			}
		}
		choose := do(c, "/setup/", nil, 200)
		if !strings.Contains(choose.Body.String(), "https://github.com/apps/orchard-review/installations/new") {
			t.Fatal("setup links to the wrong GitHub App")
		}
		connect := do(c, "/setup/connect", url.Values{"ticket": {ticket(choose)}}, 200)
		if strings.Contains(connect.Body.String(), "sgamp_sa_") {
			t.Fatal("offered full access")
		}
		for _, setting := range []string{"Members Can Drive Threads", "Create Access Token", "amp.api:threads:write", "amp.api:threads.meta:read", "amp.api:threads.meta:write", "amp.api:threads.contents:read"} {
			if !strings.Contains(connect.Body.String(), setting) {
				t.Fatalf("missing Amp setup setting %q", setting)
			}
		}
		rejected := do(c, "/setup/token", url.Values{"ticket": {ticket(connect)}, "name": {c.name}, "token": {"sgamp_sa_fixture"}}, 400)
		do(c, "/setup/token", url.Values{"ticket": {ticket(rejected)}, "name": {c.name}, "token": {"amp_pat_" + c.name}}, 200)
		post(c, "/repositories", url.Values{"action": {"enable"}, "step": {"confirm"}, "billing": {"on"}, "repository": {c.name + "/repo"}, "project:" + c.name + "/repo": {reviews.Projectless}})
	}
	if ready != 2 {
		t.Fatalf("got %d connected workers", ready)
	}
	deliver := func(c *customer, n, want int) {
		t.Helper()
		body := fmt.Sprintf(`{"action":"opened","number":%d,"installation":{"id":%d},"repository":{"id":%d,"full_name":"%s/repo"},"pull_request":%s}`, n, c.id+100, c.id+200, c.name, pull(c))
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(body))
		r := httptest.NewRequest("POST", origin+"/webhooks/reviews/"+reg.primary.gateway.Reviews.Route()+"/quince", strings.NewReader(body))
		r.Header.Set("X-Hub-Signature-256", fmt.Sprintf("sha256=%x", mac.Sum(nil)))
		r.Header.Set("X-GitHub-Event", "pull_request")
		r.Header.Set("X-GitHub-Delivery", fmt.Sprint(n))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	run := func(c *customer, n int, status string) {
		t.Helper()
		deliver(c, n, 202)
		must(c.service.Step(ctx))
		if status == "succeeded" {
			call("user_sa_"+c.name, c.thread, "get_review_diff", map[string]string{}, true)
		}
		jobs, err := c.service.History(ctx, reviews.HistoryFilter{Number: n})
		must(err)
		if len(jobs) != 1 || jobs[0].Status != status || jobs[0].ExecutionCredential != c.name {
			t.Fatalf("%s %d: %+v", c.name, n, jobs)
		}
	}
	run(alice, 1, "succeeded")
	run(bob, 1, "succeeded")
	run(alice, 2, "unknown")
	run(alice, 3, "queued")
	run(bob, 2, "succeeded")
	closeAll()
	start()
	for _, c := range customers {
		login(c)
		other := alice
		if c == alice {
			other = bob
		}
		for _, path := range []string{"/connections", "/dashboard"} {
			page := do(c, path, nil, 200).Body.String()
			if !strings.Contains(page, c.name) || strings.Contains(page, other.name) {
				t.Fatal("dashboard crossed customers", path)
			}
		}
	}
	must(alice.service.Step(ctx))
	blocker, err := alice.service.Blocker(ctx)
	must(err)
	if blocker == nil || alice.launches != 2 {
		t.Fatal("lost pause")
	}
	must(alice.service.Cancel(ctx, blocker.ID, true))
	queued, err := alice.service.History(ctx, reviews.HistoryFilter{Status: "queued"})
	must(err)
	if len(queued) != 1 {
		t.Fatal("lost queue")
	}
	must(alice.service.Cancel(ctx, queued[0].ID, false))
	post(alice, "/repositories", url.Values{"step": {"confirm"}, "action": {"disable"}, "repository": {"alice/repo"}})
	post(alice, "/connections?disconnect=alice", url.Values{"disconnect": {"alice"}})
	deliver(alice, 4, 403)
	run(bob, 3, "succeeded")
	if alice.published != 1 || bob.published != 3 || bob.launches != 3 {
		t.Fatal("publication counts", alice.published, bob.published)
	}
	for _, c := range customers {
		days, err := c.service.UsageSummary(ctx, time.Now())
		must(err)
		passed := 0
		for _, day := range days {
			passed += day.Passed
		}
		if passed != c.published {
			t.Fatal("wrong usage", passed)
		}
	}
	must(alice.service.Maintain(ctx))
	post(alice, "/connections?remove=alice", url.Values{"remove": {"alice"}})
	if !strings.Contains(do(alice, "/connections", nil, 200).Body.String(), "Delete Quince account") {
		t.Fatal("missing deletion form")
	}
	post(alice, "/connections", url.Values{"delete": {"DELETE"}})
	do(alice, "/connections", nil, 403)
	closeAll()
	start()
	login(bob)
	run(bob, 4, "succeeded")
	if !reg.lookup("github:13").gateway.Reviews.Deleted() || bob.published != 4 {
		t.Fatal("deletion did not survive restart")
	}
	deliver(bob, 5, 202)
	closeAll()
	start()
	login(bob)
	if reg.lookup("github:14").mcp != "" {
		t.Fatal("signup granted MCP access")
	}

	// Concurrent first logins publish one ledger and start one worker. Removing
	// the account must stop it without waiting for process shutdown.
	done := make(chan error, 2)
	starts := 0
	reg.start = func(a *accountRuntime) { starts++; go func() { done <- a.gateway.Reviews.Run(ctx) }() }
	var group sync.WaitGroup
	for range 4 {
		group.Go(func() {
			if _, err := reg.provision(ctx, "github:15"); err != nil {
				t.Error(err)
			}
		})
	}
	group.Wait()
	if starts != 1 {
		t.Fatalf("started %d workers", starts)
	}
	service := reg.lookup("github:15").gateway.Reviews
	_, rev := service.Snapshot()
	must(service.DeleteCustomer(ctx, rev))
	select {
	case err := <-done:
		must(err)
	case <-time.After(3 * time.Second):
		t.Fatal("deleted customer's worker did not stop")
	}
	// A broken customer must alert without cancelling the server group.
	broken := reg.lookup("github:14")
	failed, err := store.Open(filepath.Join(t.TempDir(), "failed.db"), cfg.EncryptionKey)
	must(err)
	broken.gateway.Reviews, err = reviews.New(ctx, "github:14", failed, reviews.CLI{}, &reviews.GitHub{}, semaphore.NewWeighted(1))
	must(err)
	must(broken.gateway.Reviews.ShareApp(ctx, reg.primary.gateway.Reviews, true))
	must(failed.Close())
	must(broken.run(ctx))
	code, body := checkHealth(ctx, reg.accounts(), "")
	if code != 503 || !strings.Contains(string(body), "customer worker stopped") {
		t.Fatal(code, string(body))
	}
}
