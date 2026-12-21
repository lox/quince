package browserauth

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func demoAuth(t *testing.T) *Auth {
	t.Helper()
	a, err := New(Config{
		BaseURL:    "https://gateway.example",
		SessionKey: base64.StdEncoding.EncodeToString(make([]byte, 32)),
		Demo:       true, DemoPassword: "correct horse", AmpUserID: "owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestPublicSiteKeepsDashboardPrivate(t *testing.T) {
	a := demoAuth(t)
	mux := http.NewServeMux()
	a.Register(mux)
	a.RegisterSite(mux, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("anonymous request reached the account handler")
	}))
	for _, path := range []string{"/", "/how-it-works", "/benchmarks", "/benchmarks?metric=cost", "/benchmarks?metric=time"} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
			t.Errorf("%s: %d %v", path, w.Code, w.Header())
		}
		for _, tag := range []string{`property="og:image" content="https://quince.sh/assets/quince-social.png`, `name="twitter:card" content="summary_large_image"`} {
			if !strings.Contains(w.Body.String(), tag) {
				t.Errorf("%s: missing %s", path, tag)
			}
		}
	}
	image := httptest.NewRecorder()
	mux.ServeHTTP(image, httptest.NewRequest("GET", "/assets/quince-social.png", nil))
	if image.Code != http.StatusOK || image.Header().Get("Content-Type") != "image/png" {
		t.Errorf("social image: %d %v", image.Code, image.Header())
	}
	for path, login := range map[string]string{
		"/dashboard": "/login", "/dashboard?pr=42": "/login?pr=42",
		"/?app=private": "/login?app=private", "/assets/workspace.js": "/login",
		"/integrations/reviews?status=failed": "/login?status=failed",
	} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != login {
			t.Errorf("%s: %d %v", path, w.Code, w.Header())
		}
	}
}

func TestPublicStylesheetDoesNotExposeAuthenticatedRoutes(t *testing.T) {
	a := demoAuth(t)
	mux := http.NewServeMux()
	a.Register(mux)
	mux.Handle("/", a.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("unauthenticated request reached protected handler")
	})))
	public := map[string]string{"/assets/ui.css": "text/css", "/assets/quince-logo-dark.svg": "image/svg+xml", "/assets/quince-mark.svg": "image/svg+xml", "/favicon.ico": "image/"}
	for _, path := range []string{"/assets/ui.css", "/assets/quince-logo-dark.svg", "/assets/quince-mark.svg", "/favicon.ico", "/assets/workspace.js", "/assets/quince-logo.svg", "/approvals"} {
		t.Run(path, func(t *testing.T) {
			response := httptest.NewRecorder()
			mux.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
			contentType, ok := public[path]
			if !ok {
				if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/login" {
					t.Fatalf("protected route: %d %v", response.Code, response.Header())
				}
				return
			}
			if response.Code != http.StatusOK || !strings.HasPrefix(response.Header().Get("Content-Type"), contentType) || response.Header().Get("Cache-Control") != "no-cache" {
				t.Fatalf("public file: %d %v", response.Code, response.Header())
			}
			if path != "/assets/ui.css" {
				return
			}
			css := response.Body.String()
			for _, selector := range []string{".dashboard", ".login", ".login-brand", ".review-job", ".succeeded", ".failed", ".unknown"} {
				if !strings.Contains(css, selector) {
					t.Errorf("compiled stylesheet missing %s", selector)
				}
			}
			if strings.Contains(css, "@apply") || strings.Contains(css, "@import") {
				t.Error("stylesheet contains uncompiled Tailwind directives")
			}
		})
	}
}

func TestDemoLoginRequireTamperAndLogout(t *testing.T) {
	a := demoAuth(t)
	mux := http.NewServeMux()
	a.Register(mux)
	mux.Handle("GET /private", a.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(Subject(r.Context())))
	})))

	unauthorized := httptest.NewRecorder()
	mux.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, "/private", nil))
	if unauthorized.Code != http.StatusSeeOther || unauthorized.Header().Get("Location") != "/login" {
		t.Fatalf("unauthorized: %d %q", unauthorized.Code, unauthorized.Header().Get("Location"))
	}

	bad := httptest.NewRecorder()
	mux.ServeHTTP(bad, formRequest("/login", "wrong"))
	if bad.Code != http.StatusUnauthorized {
		t.Fatalf("bad password status = %d", bad.Code)
	}

	login := httptest.NewRecorder()
	mux.ServeHTTP(login, formRequest("/login", "correct horse"))
	if login.Code != http.StatusSeeOther {
		t.Fatalf("login status = %d", login.Code)
	}
	cookie := login.Result().Cookies()[0]
	if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("weak cookie: %#v", cookie)
	}

	private := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/private", nil)
	req.AddCookie(cookie)
	mux.ServeHTTP(private, req)
	if private.Code != http.StatusOK || private.Body.String() != "owner" {
		t.Fatalf("private: %d %q", private.Code, private.Body.String())
	}

	tampered := *cookie
	tampered.Value += "x"
	tamperResult := httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/private", nil)
	req.AddCookie(&tampered)
	mux.ServeHTTP(tamperResult, req)
	if tamperResult.Code != http.StatusSeeOther {
		t.Fatalf("tamper status = %d", tamperResult.Code)
	}

	logout := httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/logout", nil)
	req.AddCookie(cookie)
	mux.ServeHTTP(logout, req)
	if logout.Code != http.StatusSeeOther || logout.Result().Cookies()[0].MaxAge >= 0 {
		t.Fatalf("logout response: %#v", logout.Result())
	}
}

func TestDemoLoginPageAndCrossOriginProtection(t *testing.T) {
	a := demoAuth(t)
	mux := http.NewServeMux()
	a.Register(mux)
	page := httptest.NewRecorder()
	mux.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/login", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Enter the configured password to continue.") || strings.Contains(strings.ToLower(page.Body.String()), "demo") || !strings.Contains(page.Body.String(), `type="password"`) {
		t.Fatalf("unexpected page: %d %q", page.Code, page.Body.String())
	}

	cross := formRequest("/login", "correct horse")
	cross.Header.Set("Origin", "https://evil.example")
	cross.Header.Set("Sec-Fetch-Site", "cross-site")
	result := httptest.NewRecorder()
	mux.ServeHTTP(result, cross)
	if result.Code != http.StatusForbidden {
		t.Fatalf("cross-origin status = %d", result.Code)
	}

	getLogout := httptest.NewRecorder()
	mux.ServeHTTP(getLogout, httptest.NewRequest(http.MethodGet, "/logout", nil))
	if getLogout.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET logout status = %d", getLogout.Code)
	}
}

func TestNewRejectsInvalidAndMixedConfiguration(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	tests := []Config{
		{BaseURL: "", SessionKey: key, Demo: true, DemoPassword: "x"},
		{BaseURL: "https://example.com", SessionKey: "bad", Demo: true, DemoPassword: "x"},
		{BaseURL: "https://example.com", SessionKey: key, Demo: true},
		{BaseURL: "https://example.com", SessionKey: key},
		{BaseURL: "https://example.com", SessionKey: key, DemoPassword: "x", ClientID: "c", ClientSecret: "s", AmpUserID: "o"},
		{BaseURL: "https://example.com", SessionKey: key, Demo: true, DemoPassword: "x", ClientID: "client"},
	}
	for i, cfg := range tests {
		if _, err := New(cfg); err == nil {
			t.Errorf("case %d unexpectedly succeeded", i)
		}
	}
}

func formRequest(path, password string) *http.Request {
	form := url.Values{"password": {password}}
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r
}

func TestGitHubLoginCapacityAndExpiry(t *testing.T) {
	a := demoAuth(t)
	a.demo = false
	a.oauth.Endpoint.AuthURL = "https://issuer.example/authorize"
	now := time.Now()
	a.now = func() time.Time { return now }
	mux := http.NewServeMux()
	a.Register(mux)
	attempt := 0
	login := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/auth/github/login", nil)
		r.RemoteAddr = fmt.Sprintf("192.0.%d.%d:1234", attempt/256, attempt%256)
		attempt++
		mux.ServeHTTP(w, r)
		return w
	}
	first := login()
	if first.Code != http.StatusSeeOther {
		t.Fatalf("initial login status = %d", first.Code)
	}
	location, err := url.Parse(first.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	state := location.Query().Get("state")
	pending := a.states[state]
	// A single-owner gateway permits at most 128 simultaneous GitHub flows.
	for i := 1; i < 128; i++ {
		if w := login(); w.Code != http.StatusSeeOther {
			t.Fatalf("login %d status = %d", i, w.Code)
		}
	}
	for range 3 {
		w := login()
		if w.Code != http.StatusServiceUnavailable || w.Header().Get("Location") != "" || len(w.Result().Cookies()) != 0 {
			t.Fatalf("excess login: status=%d redirect=%t cookies=%d", w.Code, w.Header().Get("Location") != "", len(w.Result().Cookies()))
		}
	}
	if len(a.states) != 128 || a.states[state] != pending {
		t.Fatal("excess login changed existing transactions")
	}
	// At the exact expiry boundary, abandoned transactions release capacity.
	now = now.Add(stateTTL)
	if w := login(); w.Code != http.StatusSeeOther {
		t.Fatalf("login after expiry status = %d", w.Code)
	}
	if len(a.states) != 1 {
		t.Fatalf("states after expiry = %d", len(a.states))
	}
}

func TestGitHubLoginConcurrentCapacity(t *testing.T) {
	a := demoAuth(t)
	a.demo = false
	a.oauth.Endpoint.AuthURL = "https://issuer.example/authorize"
	mux := http.NewServeMux()
	a.Register(mux)
	results := make(chan int, 256)
	var workers sync.WaitGroup
	for i := range 256 {
		workers.Go(func() {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, "/auth/github/login", nil)
			r.RemoteAddr = fmt.Sprintf("192.0.2.%d:1234", i)
			mux.ServeHTTP(w, r)
			results <- w.Code
		})
	}
	workers.Wait()
	close(results)
	accepted := 0
	for status := range results {
		switch status {
		case http.StatusSeeOther:
			accepted++
		case http.StatusServiceUnavailable:
		default:
			t.Fatalf("unexpected login status = %d", status)
		}
	}
	if accepted != 128 || len(a.states) != 128 {
		t.Fatalf("accepted=%d states=%d, want 128 each", accepted, len(a.states))
	}
}
