package gateway

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"ampcode.com/lox/quince/internal/reviews"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/net/idna"
)

const ampIssuer = "https://ampcode.com/api/workload-identity"

var ampThreadID = regexp.MustCompile(`^T-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

type ampIdentity struct {
	Subject                    string `json:"sub"`
	UserID                     string `json:"user_id"`
	WorkspaceID                string `json:"workspace_id"`
	ProjectID                  string `json:"project_id"`
	ThreadID                   string `json:"thread_id"`
	ThreadVisibility           string `json:"thread_visibility"`
	ThreadMultiplayer          *bool  `json:"thread_multiplayer"`
	ThreadNonOwnerCanInfluence *bool  `json:"thread_non_owner_can_influence"`
	TokenUse                   string `json:"token_use"`
}
type ampIdentityKey struct{}

const demoThreadID = "T-00000000-0000-0000-0000-000000000001"

func demoIdentity(userID string) ampIdentity {
	return ampIdentity{
		Subject: "demo-fixture-workload", UserID: userID,
		WorkspaceID: "demo-fixture-workspace", ProjectID: "demo-fixture-project",
		ThreadID: demoThreadID, ThreadVisibility: "private",
		ThreadMultiplayer: new(bool), ThreadNonOwnerCanInfluence: new(bool),
	}
}

func withAmpIdentity(ctx context.Context, identity ampIdentity) context.Context {
	return context.WithValue(ctx, ampIdentityKey{}, identity)
}

// agentOf reports whether identity is one of owner's Amp threads. Both login
// paths and every agent-facing entry point admit callers through it.
func (identity ampIdentity) agentOf(owner string) bool {
	return owner != "" && identity.UserID == owner && ampThreadID.MatchString(identity.ThreadID)
}

// agent returns the caller's verified identity, or an error when the request
// did not come from one of the account owner's Amp threads.
func (g *Gateway) agent(ctx context.Context) (ampIdentity, error) {
	identity, _ := ctx.Value(ampIdentityKey{}).(ampIdentity)
	if !identity.agentOf(g.cfg.AmpUserID) {
		return ampIdentity{}, errors.New("verified Amp identity required")
	}
	return identity, nil
}

type AmpVerifier struct {
	audience string
	verifier *oidc.IDTokenVerifier
	source   *oidc.IDTokenVerifier
}

// NewAmpVerifier discovers Amp once for a deployment. Account identity checks
// remain in each handler; the shared verifier only authenticates the token.
func NewAmpVerifier(ctx context.Context, baseURL string) (*AmpVerifier, error) {
	audience, err := CanonicalOrigin(baseURL)
	if err != nil {
		return nil, err
	}
	ctx = oidc.ClientContext(ctx, &http.Client{Timeout: 10 * time.Second})
	provider, err := oidc.NewProvider(ctx, ampIssuer)
	if err != nil {
		return nil, err
	}
	verifier := provider.Verifier(&oidc.Config{ClientID: audience, SupportedSigningAlgs: []string{"RS256"}})
	source := provider.Verifier(&oidc.Config{ClientID: audience + "/review-source", SupportedSigningAlgs: []string{"RS256"}})
	return &AmpVerifier{audience: audience, verifier: verifier, source: source}, nil
}

// RegisterSource keeps exchanged orb tokens separate from MCP credentials.
func (v *AmpVerifier) RegisterSource(mux *http.ServeMux, s *reviews.Service) {
	s.SetSourceURL(v.audience + "/review-source")
	mux.HandleFunc("GET /review-source/{job}", v.sourceHandler(s.ServeSource))
}

func (v *AmpVerifier) sourceHandler(serve func(http.ResponseWriter, *http.Request, string, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if r.Method != "GET" || !ok || len(raw) > 16384 {
			w.WriteHeader(401)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		token, err := v.source.Verify(ctx, raw)
		var c ampIdentity
		if err != nil || token.Subject == "" || len(token.Audience) != 1 || token.IssuedAt.After(time.Now().Add(5*time.Second)) || token.Expiry.Sub(token.IssuedAt) > 90*time.Second || token.Claims(&c) != nil || c.TokenUse != "exchanged" {
			w.WriteHeader(401)
			return
		}
		if !strings.HasPrefix(c.UserID, "user_sa_") || c.WorkspaceID == "" || c.ProjectID != "" || !ampThreadID.MatchString(c.ThreadID) || c.ThreadVisibility != "private" || c.ThreadMultiplayer == nil || *c.ThreadMultiplayer || c.ThreadNonOwnerCanInfluence == nil || *c.ThreadNonOwnerCanInfluence {
			w.WriteHeader(403)
			return
		}
		serve(w, r, c.UserID, c.ThreadID)
	}
}

// CanonicalOrigin returns the HTTPS origin used for Amp audiences and account routing.
func CanonicalOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("Amp workload identity requires an HTTPS origin BaseURL")
	}
	host := u.Hostname()
	addr, addrErr := netip.ParseAddr(host)
	if addrErr == nil {
		if addr.Zone() != "" {
			return "", errors.New("Amp workload identity BaseURL cannot contain an IPv6 zone")
		}
		host = addr.String()
	} else {
		if strings.IndexFunc(host, func(r rune) bool { return r != '.' && (r < '0' || r > '9') }) == -1 {
			return "", errors.New("Amp workload identity BaseURL contains a noncanonical IP address")
		}
		host, err = idna.Lookup.ToASCII(host)
		if err != nil || host == "" {
			return "", errors.New("Amp workload identity BaseURL contains an invalid hostname")
		}
		host = strings.ToLower(host)
	}
	port := u.Port()
	if port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return "", errors.New("Amp workload identity BaseURL contains an invalid port")
		}
		port = strconv.FormatUint(n, 10)
	}
	if port != "" && port != "443" {
		host = net.JoinHostPort(host, port)
	} else if addrErr == nil && addr.Is6() {
		host = "[" + host + "]"
	}
	return "https://" + host, nil
}

func (g *Gateway) ampAuthenticated(verifier *oidc.IDTokenVerifier, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if ok && len(raw) <= 16384 {
			ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
			defer cancel()
			token, err := verifier.Verify(ctx, raw)
			var identity ampIdentity
			if err == nil && token.Subject != "" && token.Claims(&identity) == nil &&
				identity.Subject == token.Subject &&
				identity.agentOf(g.cfg.AmpUserID) &&
				identity.TokenUse == "mcp" {
				next.ServeHTTP(w, r.WithContext(withAmpIdentity(r.Context(), identity)))
				return
			}
		}
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	})
}
