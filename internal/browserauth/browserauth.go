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
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"ampcode.com/lox/quince/internal/webui"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	sessionCookie    = "mcp_gateway_session"
	stateCookie      = "mcp_gateway_oidc"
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
// from OIDC mode and requires both Demo and DemoPassword.
type Config struct {
	BaseURL      string
	Issuer       string
	ClientID     string
	ClientSecret string
	AmpUserID    string
	WorkspaceID  string
	APIBaseURL   string // Defaults to https://ampcode.com/api/v2; custom workspace API origins are supported.
	ActorURL     string // Local fixture override; production uses the Amp actor API.
	Login        func(context.Context, string, *oauth2.Token) error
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
	workspaceID    string
	actorURL       string
	loginAccount   func(context.Context, string, *oauth2.Token) error
	clientIPHeader string
	portalUserID   string

	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
	provider *oidc.Provider
	client   *http.Client

	mu     sync.Mutex
	states map[string]pendingState
	now    func() time.Time
}

type pendingState struct {
	dashboardQuery string
	nonce          string
	verifier       string
	expires        time.Time
	source         netip.Prefix
}

type cookieValue struct {
	Subject string   `json:"s"`
	State   string   `json:"t,omitempty"`
	Expires int64    `json:"e"`
	Profile *Profile `json:"p,omitempty"`
}

// New validates c and initializes OIDC discovery in production mode.
func New(ctx context.Context, c Config) (*Auth, error) {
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
		workspaceID:    c.WorkspaceID,
		actorURL:       c.ActorURL,
		loginAccount:   c.Login,
		clientIPHeader: c.TrustedClientIPHeader,
		states:         make(map[string]pendingState),
		now:            time.Now,
	}
	if c.PortalUserID != "" {
		if c.Demo || c.DemoPassword != "" || c.Issuer != "" || c.ClientID != "" || c.ClientSecret != "" || c.WorkspaceID != "" || base.Scheme != "https" || c.AmpUserID != c.PortalUserID {
			return nil, errors.New("browserauth: portal mode requires HTTPS, a matching Amp user ID and no OIDC/demo configuration")
		}
		a.portalUserID = c.PortalUserID
		return a, nil
	}
	if c.Demo {
		if c.DemoPassword == "" {
			return nil, errors.New("browserauth: DemoPassword is required in demo mode")
		}
		if c.Issuer != "" || c.ClientID != "" || c.ClientSecret != "" || c.WorkspaceID != "" {
			return nil, errors.New("browserauth: OIDC configuration is not allowed in demo mode")
		}
		if a.owner == "" {
			a.owner = "demo-owner"
		}
		return a, nil
	}
	if c.DemoPassword != "" {
		return nil, errors.New("browserauth: DemoPassword requires Demo mode")
	}
	if c.ClientID == "" || c.ClientSecret == "" || c.WorkspaceID == "" || c.Login == nil {
		return nil, errors.New("browserauth: ClientID, ClientSecret, WorkspaceID and Login are required in production")
	}
	if c.Issuer == "" {
		c.Issuer = "https://auth.ampcode.com"
	}
	if a.actorURL == "" {
		if c.APIBaseURL == "" {
			c.APIBaseURL = "https://ampcode.com/api/v2"
		}
		api, err := url.Parse(c.APIBaseURL)
		if err != nil || api.Scheme != "https" || api.Hostname() == "" || api.User != nil || strings.TrimSuffix(api.Path, "/") != "/api/v2" || api.RawPath != "" || api.RawQuery != "" || api.ForceQuery || api.Fragment != "" {
			return nil, errors.New("browserauth: APIBaseURL must be an HTTPS /api/v2 URL without credentials, query or fragment")
		}
		api.Path = "/api/v2/actor"
		a.actorURL = api.String()
	}
	a.client = &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx = oidc.ClientContext(ctx, a.client)
	provider, err := oidc.NewProvider(ctx, c.Issuer)
	if err != nil {
		return nil, fmt.Errorf("browserauth: discover issuer: %w", err)
	}
	a.oauth = oauth2.Config{
		ClientID:     c.ClientID,
		ClientSecret: c.ClientSecret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  a.endpoint("auth/amp/callback"),
		Scopes:       []string{oidc.ScopeOpenID, "profile", "email", "offline_access", "amp.api:projects:read", "amp.api:threads.meta:read", "amp.api:threads.contents:read"},
	}
	a.verifier = provider.Verifier(&oidc.Config{ClientID: c.ClientID})
	a.provider = provider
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
	mux.Handle("/auth/amp/callback", http.HandlerFunc(a.callback))
	mux.Handle("GET /auth/amp/login", http.HandlerFunc(a.login))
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
		if !ok || (a.demo && session.Subject != a.owner) {
			if r.Header.Get("HX-Request") == "true" || r.Header.Get("Accept") == "text/event-stream" {
				// Never follow login/OIDC inside a fragment or EventSource request.
				w.Header().Set("HX-Redirect", "/login")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			login := "/login"
			if r.Method == http.MethodGet && (r.URL.Path == "/" || r.URL.Path == "/dashboard" || r.URL.Path == "/integrations/reviews") {
				login += dashboardQuery(r)
			}
			http.Redirect(w, r, login, http.StatusSeeOther)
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
	if r.URL.Path == "/login" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = ampLoginPage.Execute(w, "/auth/amp/login"+dashboardQuery(r))
		return
	}
	state, err := randomString(32)
	if err != nil {
		http.Error(w, "authentication unavailable", http.StatusInternalServerError)
		return
	}
	nonce, err := randomString(32)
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
	a.mu.Lock()
	now := a.now()
	if pending, ok := a.states[previous.State]; signed && ok && pending.expires.After(now) {
		pending.dashboardQuery = dashboardQuery(r)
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
	pending := pendingState{nonce: nonce, verifier: verifier, expires: expires, source: source, dashboardQuery: dashboardQuery(r)}
	a.states[state] = pending
	a.mu.Unlock()
	a.setSignedCookie(w, stateCookie, cookieValue{State: state, Expires: expires.Unix()}, stateTTL)
	a.redirectLogin(w, r, state, pending)
}

func (a *Auth) redirectLogin(w http.ResponseWriter, r *http.Request, state string, pending pendingState) {
	authOptions := []oauth2.AuthCodeOption{oidc.Nonce(pending.nonce), oauth2.S256ChallengeOption(pending.verifier), oauth2.SetAuthURLParam("resource", "https://ampcode.com/api/v2")}
	http.Redirect(w, r, a.oauth.AuthCodeURL(state, authOptions...), http.StatusSeeOther)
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
	a.clearCookie(w, stateCookie)
	if !ok || cv.State == "" || len(r.URL.Query()["state"]) != 1 || r.URL.Query().Get("state") != cv.State {
		http.Error(w, "invalid authentication state", http.StatusBadRequest)
		return
	}
	a.mu.Lock()
	pending, exists := a.states[cv.State]
	delete(a.states, cv.State)
	a.mu.Unlock()
	if !exists || !pending.expires.After(a.now()) {
		http.Error(w, "invalid authentication state", http.StatusBadRequest)
		return
	}
	if len(r.URL.Query()["code"]) != 1 || r.URL.Query().Get("code") == "" || len(r.URL.Query()["error"]) != 0 {
		http.Error(w, "authentication failed", http.StatusUnauthorized)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, oauth2.HTTPClient, a.client)
	token, err := a.oauth.Exchange(ctx, r.URL.Query().Get("code"), oauth2.VerifierOption(pending.verifier), oauth2.SetAuthURLParam("resource", "https://ampcode.com/api/v2"))
	if err != nil {
		// Never log provider errors: they can include credentials or token responses.
		slog.Warn("browser authentication failed", "reason", "token_exchange")
		http.Error(w, "authentication failed", http.StatusUnauthorized)
		return
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok {
		slog.Warn("browser authentication failed", "reason", "missing_id_token")
		http.Error(w, "authentication failed", http.StatusUnauthorized)
		return
	}
	idToken, err := a.verifier.Verify(ctx, rawIDToken)
	if err != nil {
		slog.Warn("browser authentication failed", "reason", "id_token_verification")
		http.Error(w, "authentication failed", http.StatusUnauthorized)
		return
	}
	if idToken.Nonce != pending.nonce || (idToken.AccessTokenHash != "" && idToken.VerifyAccessToken(token.AccessToken) != nil) {
		slog.Warn("browser authentication failed", "reason", "nonce")
		http.Error(w, "authentication failed", http.StatusUnauthorized)
		return
	}
	ampID, err := a.actor(ctx, token.AccessToken)
	if err == nil && idToken.Subject == "" {
		err = errors.New("missing ID token subject")
	}
	if err != nil {
		// actor returns only gateway-owned diagnostics, never upstream bodies or tokens.
		slog.Warn("browser authentication failed", "reason", "actor", "detail", err)
		http.Error(w, "authentication failed", http.StatusUnauthorized)
		return
	}
	if err := a.loginAccount(ctx, ampID, token); err != nil {
		http.Error(w, "account unavailable", http.StatusServiceUnavailable)
		return
	}
	profile := a.displayProfile(ctx, idToken, token, ampID)
	a.setSignedCookie(w, sessionCookie, cookieValue{Subject: ampID, Profile: &profile, Expires: a.now().Add(sessionTTL).Unix()}, sessionTTL)
	http.Redirect(w, r, "/"+pending.dashboardQuery, http.StatusSeeOther)
}

func (a *Auth) displayProfile(ctx context.Context, id *oidc.IDToken, token *oauth2.Token, ampID string) Profile {
	var claims struct {
		Name, Picture, Email string
	}
	_ = id.Claims(&claims)
	if claims.Name == "" || claims.Picture == "" {
		// Optional profile enrichment must not prevent login. Match the OIDC
		// subject before accepting any UserInfo fields.
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		if info, err := a.provider.UserInfo(ctx, oauth2.StaticTokenSource(token)); err == nil && info.Subject == id.Subject {
			var extra struct{ Name, Picture, Email string }
			if info.Claims(&extra) == nil {
				if claims.Name == "" {
					claims.Name = extra.Name
				}
				if claims.Picture == "" {
					claims.Picture = extra.Picture
				}
				if claims.Email == "" {
					claims.Email = extra.Email
				}
			}
		}
	}
	name := strings.TrimSpace(claims.Name)
	if name == "" {
		name = strings.TrimSpace(claims.Email)
	}
	if name == "" || len(name) > 256 {
		name = ampID
	}
	p := Profile{Name: name}
	u, err := url.Parse(claims.Picture)
	if err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && len(claims.Picture) <= 1024 {
		p.Picture = u.String()
	}
	// Keep the signed cookie below browser limits, even for escaped claims.
	if raw, _ := json.Marshal(p); len(raw) > 1536 {
		p.Picture = ""
	}
	return p
}

func (a *Auth) actor(ctx context.Context, accessToken string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.actorURL, nil)
	if err != nil || accessToken == "" {
		return "", errors.New("missing actor token")
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	res, err := a.client.Do(req)
	if err != nil {
		return "", errors.New("actor unavailable")
	}
	defer res.Body.Close()
	var actor struct {
		Actor struct{ Type, ID string }
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, (64<<10)+1))
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("actor endpoint returned HTTP %d", res.StatusCode)
	}
	if err != nil || len(body) > 64<<10 {
		return "", errors.New("actor response unreadable or too large")
	}
	if json.Unmarshal(body, &actor) != nil {
		return "", errors.New("invalid actor response JSON")
	}
	if actor.Actor.Type != "user" {
		return "", errors.New("actor is not a user")
	}
	if strings.TrimSpace(actor.Actor.ID) == "" {
		return "", errors.New("missing actor ID")
	}
	// /actor identifies the user but no longer returns workspace data. This
	// explicit workspace endpoint verifies the token's workspace and membership
	// using the projects:read scope already requested at login. An empty list is OK.
	endpoint := strings.TrimSuffix(a.actorURL, "/actor") + "/workspaces/" + url.PathEscape(a.workspaceID) + "/projects?limit=1"
	req, err = http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", errors.New("invalid workspace endpoint")
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	res, err = a.client.Do(req)
	if err != nil {
		return "", errors.New("workspace unavailable")
	}
	defer res.Body.Close()
	body, err = io.ReadAll(io.LimitReader(res.Body, (64<<10)+1))
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("workspace endpoint returned HTTP %d", res.StatusCode)
	}
	var page struct{ Projects []json.RawMessage }
	if err != nil || len(body) > 64<<10 || json.Unmarshal(body, &page) != nil || page.Projects == nil {
		return "", errors.New("invalid workspace response")
	}
	return actor.Actor.ID, nil
}

func (a *Auth) logout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	a.clearCookie(w, sessionCookie)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (a *Auth) endpoint(path string) string {
	u := *a.baseURL
	u.Path = strings.TrimRight(u.Path, "/") + "/" + path
	return u.String()
}

func (a *Auth) setSignedCookie(w http.ResponseWriter, name string, value cookieValue, ttl time.Duration) {
	payload, _ := json.Marshal(value)
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, a.key)
	_, _ = mac.Write([]byte(encoded))
	signed := encoded + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	http.SetCookie(w, &http.Cookie{Name: name, Value: signed, Path: "/", MaxAge: int(ttl.Seconds()), HttpOnly: true, Secure: a.secure, SameSite: http.SameSiteLaxMode})
}

func (a *Auth) readSignedCookie(r *http.Request, name string) (cookieValue, bool) {
	cookie, err := r.Cookie(name)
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
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: a.secure, SameSite: http.SameSiteLaxMode})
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
const loginShell = `<!doctype html>
<html lang="en" class="login"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Sign in · Quince</title>` + webui.Head + `</head>
<body><div class="login-shell"><header class="login-brand"><img src="/assets/quince-logo-dark.svg" alt="Quince" width="970" height="280"><p>Amp code review for your GitHub pull requests.</p><span class="login-domain">quince.sh</span></header>
<main>{{template "form" .}}</main></div></body></html>`

var loginPage = template.Must(template.Must(template.New("login").Parse(loginShell)).Parse(`{{define "form"}}<h1>Sign in</h1><p>Enter the configured password to continue.</p>{{if .}}<p class="error" role="alert">{{.}}</p>{{end}}<form method="post"><label for="password">Password</label><input id="password" name="password" type="password" required autofocus><button type="submit">Sign in</button></form>{{end}}`))

var ampLoginPage = template.Must(template.Must(template.New("amp-login").Parse(loginShell)).Parse(`{{define "form"}}<h1>Sign in with your Amp account</h1><p>Your review settings and history stay private to you.</p><a class="button primary" href="{{.}}">Continue with Amp</a>{{end}}`))
