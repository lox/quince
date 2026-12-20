// Package browserauth provides owner-only browser authentication for the
// gateway's approval UI.
package browserauth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"ampcode.com/lox/quince/internal/onboarding"
	"ampcode.com/lox/quince/internal/webui"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/github"
)

const (
	sessionCookie    = "quince-session"
	stateCookie      = "quince-state"
	sessionTTL       = 12 * time.Hour
	stateTTL         = 10 * time.Minute
	maxPendingLogins = 128
	maxSourceLogins  = 8
)

type subjectKey struct{}
type profileKey struct{}

// Profile is display-only identity metadata, never an authorization input.
type Profile struct {
	Name    string `json:"name,omitempty"`
	Picture string `json:"picture,omitempty"`
}

// User returns display metadata from the authenticated session.
func User(ctx context.Context) Profile {
	p, _ := ctx.Value(profileKey{}).(Profile)
	if p.Name == "" {
		p.Name = "Signed in"
	}
	return p
}

// Config configures owner authentication. Demo mode is deliberately separate
// from GitHub mode and requires both Demo and DemoPassword.
type Config struct {
	BaseURL      string
	ClientID     string
	ClientSecret string
	Setup        *onboarding.OwnerSetup
	Client       *http.Client
	AmpUserID    string
	SessionKey   string
	DemoPassword string
	Demo         bool
	// TrustedClientIPHeader requires an ingress that overwrites this header and
	// prevents clients from reaching the listener directly. Empty uses RemoteAddr.
	TrustedClientIPHeader string
	PortalUserID          string // Explicit orb-only trusted-proxy authentication; never a cookie identity.
}

// Auth owns browser authentication state and handlers.
type Auth struct {
	baseURL        *url.URL
	key            []byte
	secure         bool
	demo           bool
	password       string
	owner          string
	clientIPHeader string
	portalUserID   string

	oauth  oauth2.Config
	client *http.Client
	setup  *onboarding.OwnerSetup

	mu     sync.Mutex
	states map[string]pendingState
	grants map[string]time.Time
	now    func() time.Time
}

type pendingState struct {
	grant          string
	inFlight       bool
	dashboardQuery string
	verifier       string
	expires        time.Time
	source         netip.Prefix
}

type cookieValue struct {
	Grant   string   `json:"g,omitempty"`
	Subject string   `json:"s"`
	State   string   `json:"t,omitempty"`
	Expires int64    `json:"e"`
	Profile *Profile `json:"p,omitempty"`
}

// New validates the browser login configuration.
func New(c Config) (*Auth, error) {
	base, err := url.Parse(c.BaseURL)
	if err != nil || base.Scheme == "" || base.Host == "" || base.User != nil || (base.Scheme != "http" && base.Scheme != "https") || (base.Path != "" && base.Path != "/") || base.RawQuery != "" || base.Fragment != "" {
		return nil, errors.New("browserauth: BaseURL must be an HTTP(S) origin URL")
	}
	key, err := base64.StdEncoding.Strict().DecodeString(c.SessionKey)
	if err != nil || len(key) != 32 {
		return nil, errors.New("browserauth: SessionKey must be base64 encoding of exactly 32 bytes")
	}
	a := &Auth{
		baseURL:        base,
		key:            key,
		secure:         base.Scheme == "https",
		demo:           c.Demo,
		password:       c.DemoPassword,
		owner:          c.AmpUserID,
		clientIPHeader: c.TrustedClientIPHeader,
		states:         make(map[string]pendingState),
		grants:         make(map[string]time.Time),
		now:            time.Now,
	}
	configured := c.ClientID != "" || c.ClientSecret != "" || c.Setup != nil || c.Client != nil
	if c.PortalUserID != "" {
		if c.Demo || c.DemoPassword != "" || configured || base.Scheme != "https" || c.AmpUserID != c.PortalUserID {
			return nil, errors.New("browserauth: portal mode requires HTTPS, a matching Amp user ID and no GitHub/demo configuration")
		}
		a.portalUserID = c.PortalUserID
		return a, nil
	}
	if c.Demo {
		if c.DemoPassword == "" {
			return nil, errors.New("browserauth: DemoPassword is required in demo mode")
		}
		if configured {
			return nil, errors.New("browserauth: GitHub configuration is not allowed in demo mode")
		}
		if a.owner == "" {
			a.owner = "demo-owner"
		}
		return a, nil
	}
	if c.DemoPassword != "" {
		return nil, errors.New("browserauth: DemoPassword requires Demo mode")
	}
	if !a.secure || c.ClientID == "" || c.ClientSecret == "" || c.AmpUserID == "" || c.Setup == nil || c.Client == nil {
		return nil, errors.New("browserauth: HTTPS, owner and GitHub configuration required")
	}
	a.client, a.setup = c.Client, c.Setup
	a.oauth = oauth2.Config{ClientID: c.ClientID, ClientSecret: c.ClientSecret, Endpoint: github.Endpoint, RedirectURL: a.endpoint("setup/callback")}
	a.oauth.Endpoint.AuthStyle = oauth2.AuthStyleInParams
	return a, nil
}

// Register registers the authentication endpoints on mux.
func (a *Auth) Register(mux *http.ServeMux) {
	// Sign-in needs styling and brand files before a session exists. Expose
	// only these exact files.
	for _, path := range webui.Public {
		mux.HandleFunc("GET "+path, webui.Asset)
	}
	cop := http.NewCrossOriginProtection()
	if a.portalUserID != "" {
		mux.Handle("GET /login", a.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/", http.StatusSeeOther)
		})))
		mux.Handle("POST /logout", cop.Handler(a.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			a.clearCookie(w, sessionCookie)
			fmt.Fprintln(w, "This development instance uses your Amp portal identity. Sign out of Amp to end browser access.")
		}))))
		mux.HandleFunc("/auth/callback", http.NotFound)
		return
	}
	mux.Handle("/login", cop.Handler(http.HandlerFunc(a.login)))
	mux.Handle("/setup/callback", http.HandlerFunc(a.callback))
	mux.Handle("GET /auth/github/login", http.HandlerFunc(a.login))
	mux.Handle("/logout", cop.Handler(http.HandlerFunc(a.logout)))
}

// RegisterSite keeps existing dashboard bookmarks and signed-in visits to /
// private. Only an anonymous visit without dashboard selections sees the site.
func (a *Auth) RegisterSite(mux *http.ServeMux, dashboard http.Handler) {
	private := a.Require(dashboard)
	mux.Handle("/", private)
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := a.session(r); ok || a.portalUserID != "" || dashboardQuery(r) != "" {
			private.ServeHTTP(w, r)
			return
		}
		webui.Site(w, r)
	})
	mux.HandleFunc("GET /how-it-works", webui.Site)
	mux.HandleFunc("GET /benchmarks", webui.Site)
}

// Require redirects unauthenticated requests to the login page and otherwise
// adds the authenticated subject to the request context.
func (a *Auth) Require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.portalUserID != "" {
			if !a.portalOwner(r) {
				http.Error(w, "This development gateway requires the owner's authenticated Amp portal.", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), subjectKey{}, a.owner)))
			return
		}
		session, ok := a.session(r)
		if !ok || (a.setup == nil && session.Subject != a.owner) {
			if r.Header.Get("HX-Request") == "true" || r.Header.Get("Accept") == "text/event-stream" {
				// Never follow login/GitHub inside a fragment or EventSource request.
				w.Header().Set("HX-Redirect", "/login")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			login := "/login"
			if r.Method == http.MethodGet && r.URL.Path == "/setup/" {
				login += "?setup=1"
			}
			if r.Method == http.MethodGet && (r.URL.Path == "/" || r.URL.Path == "/dashboard" || r.URL.Path == "/integrations/reviews") {
				login += dashboardQuery(r)
			}
			http.Redirect(w, r, login, http.StatusSeeOther)
			return
		}
		if a.setup != nil && strings.HasPrefix(r.URL.Path, "/setup/") && !a.setup.MatchGrant(r, session.Grant) {
			http.Error(w, "Sign in again to connect GitHub", 403)
			return
		}
		ctx := context.WithValue(r.Context(), subjectKey{}, session.Subject)
		if session.Profile != nil {
			ctx = context.WithValue(ctx, profileKey{}, *session.Profile)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// Portal headers are trusted only from the local proxy. Other orb processes are
// inside this trust boundary; this is not suitable for a shared/untrusted host.
func (a *Auth) portalOwner(r *http.Request) bool {
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || !peer.Addr().IsLoopback() || r.Host != a.baseURL.Host || len(r.Header.Values("X-Amp-User-ID")) != 1 || r.Header.Get("X-Amp-User-ID") != a.portalUserID || len(r.Header.Values("X-Amp-Authenticated")) != 1 {
		return false
	}
	seen, authenticated := false, false
	for _, entry := range strings.Split(r.Header.Get("X-Amp-Authenticated"), ",") {
		key, value, _ := strings.Cut(strings.TrimSpace(entry), "=")
		if key == "amp-user" {
			if seen {
				return false
			}
			seen, authenticated = true, value == "yes"
		}
	}
	return authenticated
}

// Subject returns the authenticated subject installed by Require, or an empty
// string outside an authenticated request.
func Subject(ctx context.Context) string {
	s, _ := ctx.Value(subjectKey{}).(string)
	return s
}

func (a *Auth) session(r *http.Request) (cookieValue, bool) {
	value, ok := a.readSignedCookie(r, sessionCookie)
	if !ok || value.Subject == "" || value.State != "" {
		return cookieValue{}, false
	}
	if a.setup != nil {
		a.mu.Lock()
		active := a.grants[value.Grant].After(a.now())
		a.mu.Unlock()
		if !active {
			return cookieValue{}, false
		}
	}
	return value, true
}

// Carry only dashboard selections through sign-in. The destination is always /.
func dashboardQuery(r *http.Request) string {
	if len(r.URL.RawQuery) > 2048 {
		return ""
	}
	query := r.URL.Query()
	for key := range query {
		switch key {
		case "app", "new", "repo", "pr", "status":
		default:
			query.Del(key)
		}
	}
	if len(query) == 0 {
		return ""
	}
	return "?" + query.Encode()
}

func (a *Auth) login(w http.ResponseWriter, r *http.Request) {
	if a.demo {
		a.demoLogin(w, r)
		return
	}
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	query := dashboardQuery(r)
	if r.URL.Query().Get("setup") == "1" {
		query = "?setup=1"
	}
	if r.URL.Path == "/login" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = githubLoginPage.Execute(w, "/auth/github/login"+query)
		return
	}
	state, err := randomString(32)
	if err != nil {
		http.Error(w, "authentication unavailable", http.StatusInternalServerError)
		return
	}
	verifier := oauth2.GenerateVerifier()
	source, err := a.loginSource(r)
	if err != nil {
		http.Error(w, "invalid login source", http.StatusBadRequest)
		return
	}
	previous, signed := a.readSignedCookie(r, stateCookie)
	current, _ := a.readSignedCookie(r, sessionCookie)
	a.mu.Lock()
	now := a.now()
	if pending, ok := a.states[previous.State]; signed && ok && pending.expires.After(now) {
		if pending.inFlight {
			a.mu.Unlock()
			http.Error(w, "GitHub sign-in already in progress", http.StatusConflict)
			return
		}
		pending.dashboardQuery = query
		a.states[previous.State] = pending
		a.mu.Unlock()
		a.redirectLogin(w, r, previous.State, pending)
		return
	}
	// Both source accounting and expiry cleanup examine at most 128 states.
	active := 0
	for k, v := range a.states {
		if !v.expires.After(now) {
			delete(a.states, k)
		} else if v.source == source {
			active++
		}
	}
	if active >= maxSourceLogins {
		a.mu.Unlock()
		w.Header().Set("Retry-After", "600")
		http.Error(w, "too many pending logins from this source; try again later", http.StatusTooManyRequests)
		return
	}
	if len(a.states) >= maxPendingLogins {
		a.mu.Unlock()
		http.Error(w, "too many pending logins; try again later", http.StatusServiceUnavailable)
		return
	}
	expires := now.Add(stateTTL)
	// Refreshes share a revocation ID, but each cookie keeps its own expiry.
	grant := current.Grant
	if !a.grants[grant].After(now) && signed {
		// A previous callback may have issued a session that is still in transit.
		grant = previous.Grant
	}
	if !a.grants[grant].After(now) {
		grant = state
	}
	pending := pendingState{grant: grant, verifier: verifier, expires: expires, source: source, dashboardQuery: query}
	a.states[state] = pending
	a.mu.Unlock()
	// Only the server-side state authorises a callback for ten minutes. Keep
	// the logout handle until even the last possible response has expired.
	a.setSignedCookie(w, stateCookie, cookieValue{State: state, Grant: grant, Expires: expires.Add(sessionTTL).Unix()}, stateTTL+sessionTTL)
	a.redirectLogin(w, r, state, pending)
}

func (a *Auth) redirectLogin(w http.ResponseWriter, r *http.Request, state string, pending pendingState) {
	http.Redirect(w, r, a.oauth.AuthCodeURL(state, oauth2.S256ChallengeOption(pending.verifier)), http.StatusSeeOther)
}

func (a *Auth) loginSource(r *http.Request) (netip.Prefix, error) {
	var addr netip.Addr
	var err error
	if a.clientIPHeader != "" {
		if len(r.Header.Values(a.clientIPHeader)) != 1 {
			return netip.Prefix{}, errors.New("missing or duplicate trusted client IP")
		}
		addr, err = netip.ParseAddr(r.Header.Get(a.clientIPHeader))
	} else {
		var peer netip.AddrPort
		peer, err = netip.ParseAddrPort(r.RemoteAddr)
		addr = peer.Addr()
	}
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.Unmap().WithZone("")
	bits := 32
	if addr.Is6() {
		bits = 64
	}
	return netip.PrefixFrom(addr, bits).Masked(), nil
}

func (a *Auth) demoLogin(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = loginPage.Execute(w, nil)
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if err := r.ParseForm(); err != nil || subtle.ConstantTimeCompare([]byte(r.Form.Get("password")), []byte(a.password)) != 1 {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			_ = loginPage.Execute(w, "Incorrect password")
			return
		}
		a.setSignedCookie(w, sessionCookie, cookieValue{Subject: a.owner, Expires: a.now().Add(sessionTTL).Unix()}, sessionTTL)
		http.Redirect(w, r, "/"+dashboardQuery(r), http.StatusSeeOther)
	default:
		methodNotAllowed(w, http.MethodGet+", "+http.MethodPost)
	}
}

func (a *Auth) callback(w http.ResponseWriter, r *http.Request) {
	if a.demo {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	cv, ok := a.readSignedCookie(r, stateCookie)
	if !ok || cv.State == "" || len(r.URL.Query()["state"]) != 1 || r.URL.Query().Get("state") != cv.State {
		http.Error(w, "invalid authentication state", http.StatusBadRequest)
		return
	}
	a.mu.Lock()
	pending, exists := a.states[cv.State]
	if !exists || pending.inFlight || !pending.expires.After(a.now()) {
		a.mu.Unlock()
		http.Error(w, "invalid authentication state", http.StatusBadRequest)
		return
	}
	// Keep the one-use state cancellable while GitHub is responding.
	pending.inFlight = true
	a.states[cv.State] = pending
	a.mu.Unlock()
	failed := func(status int) {
		a.mu.Lock()
		delete(a.states, cv.State)
		a.mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		_ = githubFailure.Execute(w, status)
	}
	if len(r.URL.Query()["code"]) != 1 || r.URL.Query().Get("code") == "" || len(r.URL.Query()["error"]) != 0 {
		failed(http.StatusUnauthorized)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, oauth2.HTTPClient, a.client)
	token, err := a.oauth.Exchange(ctx, r.URL.Query().Get("code"), oauth2.VerifierOption(pending.verifier))
	if err != nil {
		failed(http.StatusUnauthorized)
		return
	}
	login, status := a.setup.Verify(ctx, token.AccessToken)
	if status != http.StatusOK {
		failed(status)
		return
	}
	a.mu.Lock()
	_, active := a.states[cv.State]
	delete(a.states, cv.State)
	if !active || !pending.expires.After(a.now()) {
		a.mu.Unlock()
		http.Error(w, "sign-in expired or cancelled", http.StatusBadRequest)
		return
	}
	if !a.setup.Login(w, r, login, pending.grant) {
		a.mu.Unlock()
		failed(http.StatusTooManyRequests)
		return
	}
	grant := pending.grant
	expires := a.now().Add(sessionTTL)
	a.grants[grant] = expires
	time.AfterFunc(sessionTTL, func() {
		a.mu.Lock()
		if a.grants[grant] == expires {
			delete(a.grants, grant)
		}
		a.mu.Unlock()
	})
	a.setSignedCookie(w, sessionCookie, cookieValue{Grant: grant, Subject: login.Subject, Profile: &Profile{Name: login.Name}, Expires: expires.Unix()}, sessionTTL)
	a.mu.Unlock()
	target := "/" + pending.dashboardQuery
	if login.NeedsSetup || pending.dashboardQuery == "?setup=1" {
		target = "/setup/"
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (a *Auth) logout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if a.setup != nil {
		cv, _ := a.readSignedCookie(r, stateCookie)
		current, _ := a.readSignedCookie(r, sessionCookie)
		a.mu.Lock()
		for state, pending := range a.states {
			if pending.grant == current.Grant || pending.grant == cv.Grant {
				delete(a.states, state)
			}
		}
		delete(a.grants, cv.Grant)
		delete(a.grants, current.Grant)
		a.mu.Unlock()
		a.setup.Logout(w, r, cv.Grant, current.Grant)
		a.clearCookie(w, stateCookie)
	}
	a.clearCookie(w, sessionCookie)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (a *Auth) endpoint(path string) string {
	u := *a.baseURL
	u.Path = strings.TrimRight(u.Path, "/") + "/" + path
	return u.String()
}

func (a *Auth) cookieName(name string) string {
	if a.secure {
		return "__Host-" + name
	}
	return name
}

func (a *Auth) setSignedCookie(w http.ResponseWriter, name string, value cookieValue, ttl time.Duration) {
	payload, _ := json.Marshal(value)
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, a.key)
	_, _ = mac.Write([]byte(encoded))
	signed := encoded + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	http.SetCookie(w, &http.Cookie{Name: a.cookieName(name), Value: signed, Path: "/", MaxAge: int(ttl.Seconds()), HttpOnly: true, Secure: a.secure, SameSite: http.SameSiteLaxMode})
}

func (a *Auth) readSignedCookie(r *http.Request, name string) (cookieValue, bool) {
	cookie, err := r.Cookie(a.cookieName(name))
	if err != nil || len(cookie.Value) > 4096 {
		return cookieValue{}, false
	}
	parts := strings.Split(cookie.Value, ".")
	if len(parts) != 2 {
		return cookieValue{}, false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return cookieValue{}, false
	}
	mac := hmac.New(sha256.New, a.key)
	_, _ = mac.Write([]byte(parts[0]))
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return cookieValue{}, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return cookieValue{}, false
	}
	var value cookieValue
	if json.Unmarshal(payload, &value) != nil || value.Expires <= a.now().Unix() {
		return cookieValue{}, false
	}
	return value, true
}

func (a *Auth) clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{Name: a.cookieName(name), Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: a.secure, SameSite: http.SameSiteLaxMode})
}

func randomString(bytes int) (string, error) {
	b := make([]byte, bytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

// loginShell frames both sign-in pages: the brand panel, then the form.
var loginShell = `<!doctype html>
<html lang="en" class="login"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Sign in · Quince</title>` + webui.Head + `</head>
<body><div class="login-shell"><header class="login-brand"><img src="/assets/quince-logo-dark.svg" alt="Quince" width="970" height="280"><p>Amp code review for your GitHub pull requests.</p><span class="login-domain">quince.sh</span></header>
<main>{{template "form" .}}</main></div></body></html>`

var loginPage = template.Must(template.Must(template.New("login").Parse(loginShell)).Parse(`{{define "form"}}<h1>Sign in</h1><p>Enter the configured password to continue.</p>{{if .}}<p class="error" role="alert">{{.}}</p>{{end}}<form method="post"><label for="password">Password</label><input id="password" name="password" type="password" required autofocus><button type="submit">Sign in</button></form>{{end}}`))

var githubLoginPage = template.Must(template.Must(template.New("github-login").Parse(loginShell)).Parse(`{{define "form"}}<h1>Sign in to Quince</h1><p>Your review settings and history stay private to you.</p><a class="button primary" href="{{.}}">Continue with GitHub</a>{{end}}`))

var githubFailure = template.Must(template.Must(template.New("github-error").Parse(loginShell)).Parse(`{{define "form"}}{{if eq . 403}}<h1>Account not authorised</h1><p>Switch to the GitHub account configured for this Quince dashboard.</p>{{else}}<h1>Couldn’t sign in</h1><p>Quince couldn’t verify your GitHub account. Please try again.</p>{{end}}<a class="button primary" href="/login">Back to sign in</a>{{end}}`))
