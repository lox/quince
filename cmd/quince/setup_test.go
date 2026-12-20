package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"ampcode.com/lox/quince/internal/browserauth"
	"ampcode.com/lox/quince/internal/gateway"
	"ampcode.com/lox/quince/internal/reviews"
)

type githubTransport func(*http.Request) (*http.Response, error)

func (f githubTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDrainWithdrawsReadinessBeforeClosingHTTP(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	h := accountRouter(ctx, "quince.sh", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	check := func(method, path string, want int) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, "https://quince.sh"+path, nil))
		if w.Code != want {
			t.Fatalf("%s %s: got %d, want %d", method, path, w.Code, want)
		}
	}
	check("GET", "/healthz", 200)
	stop()
	check("GET", "/healthz", 503)
	check("POST", "/webhooks/reviews/owner/app", 202)
}

func TestGitHubOwnerLogin(t *testing.T) {
	const origin = "https://quince.sh"
	t.Setenv("QUINCE_SESSION_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	t.Setenv("QUINCE_GITHUB_CLIENT_ID", "client")
	t.Setenv("QUINCE_GITHUB_CLIENT_SECRET", "fixture")
	t.Setenv("QUINCE_GITHUB_USER_ID", "12")
	cfg := gateway.Config{BaseURL: origin, AmpUserID: "existing-owner"}
	var challenge string
	var duringLookup func()
	id := 12
	exchanges := 0
	client := &http.Client{Transport: githubTransport(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		w.Header().Set("Content-Type", "application/json")
		switch r.Host + r.URL.Path {
		case "github.com/login/oauth/access_token":
			exchanges++
			sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
			if base64.RawURLEncoding.EncodeToString(sum[:]) != challenge || r.FormValue("redirect_uri") != origin+"/setup/callback" {
				t.Fatal("wrong verifier or callback")
			}
			fmt.Fprint(w, `{"access_token":"fixture-token","token_type":"bearer"}`)
		case "api.github.com/user", "api.github.com/user/installations":
			if r.Header.Get("Authorization") != "Bearer fixture-token" {
				t.Fatal("wrong token")
			}
			if r.URL.Path == "/user" {
				if duringLookup != nil {
					duringLookup()
				}
				fmt.Fprintf(w, `{"id":%d,"login":"orchard"}`, id)
			} else {
				fmt.Fprint(w, `{"installations":[]}`)
			}
		default:
			t.Fatalf("unexpected provider %s", r.URL)
		}
		return w.Result(), nil
	})}
	app := func() http.Handler {
		mux := http.NewServeMux()
		invites, err := configuredInvites(cfg)
		if err != nil {
			t.Fatal(err)
		}
		registry := &accountRegistry{users: map[string]*accountRuntime{cfg.AmpUserID: {gateway: &gateway.Gateway{Reviews: &reviews.Service{}}}}}
		auth, err := registerBrowser(mux, cfg, registry, invites, client)
		if err != nil {
			t.Fatal(err)
		}
		auth.RegisterSite(mux, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, browserauth.Subject(r.Context()), "/", browserauth.User(r.Context()).Name)
		}))
		return securityHeaders(accountRouter(t.Context(), "quince.sh", mux))
	}
	h := app()
	do := func(method, path string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, origin+path, nil)
		r.Header.Set("Origin", origin)
		for _, c := range cookies {
			if c.MaxAge > 0 {
				r.AddCookie(c)
			}
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if got := do("GET", "/setup/?installation_id=123").Header().Get("Location"); got != "/login?setup=1" {
		t.Fatal(got)
	}
	if page := do("GET", "/login?setup=1"); !strings.Contains(page.Body.String(), `href="/auth/github/login?setup=1"`) {
		t.Fatal(page.Body.String())
	}
	login := func(query string) []*http.Cookie {
		start := do("GET", "/auth/github/login"+query).Result()
		u, err := start.Location()
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		challenge = q.Get("code_challenge")
		if u.Host != "github.com" || challenge == "" || q.Get("code_challenge_method") != "S256" || q.Get("state") == "" || q.Get("redirect_uri") != origin+"/setup/callback" {
			t.Fatal("invalid OAuth request")
		}
		path := "/setup/callback?code=test&state=" + url.QueryEscape(q.Get("state"))
		for _, bad := range []string{path + "&state=other", path + "other"} {
			if do("GET", bad, start.Cookies()...).Code != 400 {
				t.Fatal("invalid state accepted")
			}
		}
		w := do("GET", path, start.Cookies()...)
		if do("GET", path, start.Cookies()...).Code != 400 {
			t.Fatal("replayed callback")
		}
		if id != 12 {
			if w.Code != 403 || do("GET", "/dashboard", w.Result().Cookies()...).Code != 303 {
				t.Fatal("other user admitted")
			}
			return nil
		}
		want := "/?pr=42&repo=lox%2Fquince"
		if query == "?setup=1" {
			want = "/setup/"
		}
		if w.Code != 303 || w.Header().Get("Location") != want {
			t.Fatalf("%d %s", w.Code, w.Header().Get("Location"))
		}
		for _, c := range w.Result().Cookies() {
			if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || strings.Contains(c.Value, "fixture-token") {
				t.Fatal("unsafe cookie")
			}
		}
		return w.Result().Cookies()
	}
	cookies := login("?setup=1")
	if got := do("GET", "/dashboard", cookies...).Body.String(); got != "existing-owner/orchard" {
		t.Fatal(got)
	}
	if w := do("GET", "/setup/", cookies...); !strings.Contains(w.Body.String(), "Install Quince on GitHub") || exchanges != 1 {
		t.Fatal("setup required another login")
	}
	for _, scenario := range []string{"cancel", "sign out during lookup", "late response", "expired dashboard"} {
		cookies = login("?setup=1")
		start := do("GET", "/auth/github/login?setup=1", cookies...).Result()
		u, err := start.Location()
		if err != nil {
			t.Fatal(err)
		}
		challenge = u.Query().Get("code_challenge")
		browser := append(start.Cookies(), cookies...)
		path := "/setup/callback?state=" + url.QueryEscape(u.Query().Get("state"))
		if scenario == "cancel" {
			w := do("GET", path+"&error=access_denied", browser...)
			if w.Code != 401 || len(w.Result().Cookies()) != 0 {
				t.Error("failed refresh changed an existing session")
			}
			continue
		}
		if scenario == "late response" || scenario == "expired dashboard" {
			if scenario == "expired dashboard" {
				browser = start.Cookies()
			}
			// The callback has returned on the server, but the browser still
			// sends the old cookies and applies the sign-out response first.
			late := do("GET", path+"&code=test", browser...)
			if late.Code != 303 || do("GET", "/dashboard", late.Result().Cookies()...).Code != 200 {
				t.Error("successful callback did not issue a fresh dashboard session")
			}
			if scenario == "late response" {
				if do("GET", "/dashboard", cookies...).Code != 200 {
					t.Error("interrupted refresh invalidated the dashboard")
				}
				browser = cookies // Logout without the pending state cookie.
			} else {
				// A retry must retain the only handle to the delayed grant.
				retry := do("GET", "/auth/github/login", browser...).Result()
				if retry.StatusCode != 303 {
					t.Fatal("sign-in retry failed")
				}
				browser = retry.Cookies()
			}
			if do("POST", "/logout", browser...).Code != 303 {
				t.Fatal("refresh or logout failed")
			}
			if do("GET", "/dashboard", late.Result().Cookies()...).Code != 303 {
				t.Error("late response restored dashboard access")
			}
			var combined []*http.Cookie
			for _, c := range login("?setup=1") {
				if c.Name == "__Host-quince-session" {
					combined = append(combined, c)
				}
			}
			for _, c := range late.Result().Cookies() {
				if c.Name == "__Host-quince-join" {
					combined = append(combined, c)
				}
			}
			if w := do("GET", "/setup/", combined...); !strings.Contains(w.Body.String(), "Continue with GitHub") {
				t.Error("late setup grant still active")
			}
			continue
		}
		duringLookup = func() {
			if do("POST", "/logout", browser...).Code != 303 {
				t.Fatal("logout failed")
			}
		}
		w := do("GET", path+"&code=test", browser...)
		duringLookup = nil
		for _, c := range w.Result().Cookies() {
			if c.MaxAge > 0 {
				t.Errorf("late callback restored %s", c.Name)
			}
		}
	}
	cookies = login("?setup=1")
	logout := do("POST", "/logout", cookies...)
	if logout.Code != 303 {
		t.Fatal(logout.Code)
	}
	for _, issued := range cookies {
		if issued.MaxAge <= 0 {
			continue
		}
		cleared := false
		for _, c := range logout.Result().Cookies() {
			if c.Name == issued.Name && c.MaxAge < 0 {
				cleared = true
			}
		}
		if !cleared {
			t.Fatalf("logout kept %s", issued.Name)
		}
	}
	if w := do("GET", "/setup/", cookies...); strings.Contains(w.Body.String(), "Install Quince on GitHub") {
		t.Fatal("logout kept setup grant")
	}
	cookies = login("?repo=lox%2Fquince&pr=42&next=https://example.org")
	id = 13
	login("?setup=1")
	t.Setenv("QUINCE_GITHUB_USER_ID", "13")
	h = app()
	if do("GET", "/dashboard", cookies...).Code != 303 {
		t.Fatal("old owner session survived remapping")
	}
}
