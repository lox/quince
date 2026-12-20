package gateway

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestAmpIdentity(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keys := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "test", Algorithm: "RS256", Use: "sig"}}})
	}))
	defer keys.Close()
	g, _ := fixture(t)
	g.cfg.AmpUserID = "user-owner"
	verifier := oidc.NewVerifier(ampIssuer, oidc.NewRemoteKeySet(t.Context(), keys.URL), &oidc.Config{ClientID: g.cfg.BaseURL, SupportedSigningAlgs: []string{"RS256"}})
	h := g.ampAuthenticated(verifier, g.mcpHandler())
	thread := "T-01a0b6d8-e50f-7723-941c-60bca63723ba"
	mint := func(change func(map[string]any)) string {
		claims := map[string]any{"iss": ampIssuer, "aud": g.cfg.BaseURL, "sub": "workspace:workspace-123:project:project-456:user:user-owner:thread:" + thread, "user_id": "user-owner", "workspace_id": "workspace-123", "project_id": "project-456", "thread_id": thread, "thread_visibility": "private", "thread_multiplayer": false, "thread_non_owner_can_influence": false, "token_use": "mcp", "jti": "token-123", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix()}
		change(claims)
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "test"))
		if err != nil {
			t.Fatal(err)
		}
		payload, _ := json.Marshal(claims)
		signed, err := signer.Sign(payload)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := signed.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for name, change := range map[string]func(map[string]any){
		"other user":      func(c map[string]any) { c["user_id"] = "user-other" },
		"wrong issuer":    func(c map[string]any) { c["iss"] = "https://evil.example" },
		"wrong audience":  func(c map[string]any) { c["aud"] = "another-service" },
		"expired":         func(c map[string]any) { c["exp"] = time.Now().Add(-time.Minute).Unix() },
		"orb token":       func(c map[string]any) { c["token_use"] = "exchanged" },
		"wrong token use": func(c map[string]any) { c["token_use"] = "request" },
		"missing thread":  func(c map[string]any) { delete(c, "thread_id") },
		"unsafe thread":   func(c map[string]any) { c["thread_id"] = "../../evil" },
		"missing subject": func(c map[string]any) { delete(c, "sub") },
		"invalid multiplayer": func(c map[string]any) {
			c["thread_multiplayer"] = "false"
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/mcp", nil)
			r.Header.Set("Authorization", "Bearer "+mint(change))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("got %d", w.Code)
			}
		})
	}
	t.Run("source", func(t *testing.T) {
		aud := g.cfg.BaseURL + "/review-source"
		v := AmpVerifier{source: oidc.NewVerifier(ampIssuer, oidc.NewRemoteKeySet(t.Context(), keys.URL), &oidc.Config{ClientID: aud, SupportedSigningAlgs: []string{"RS256"}})}
		handler := v.sourceHandler(func(w http.ResponseWriter, r *http.Request, user, id string) {
			if user != "user_sa_fixture" || id != thread {
				t.Fatal("wrong source identity")
			}
			w.WriteHeader(204)
		})
		for _, tc := range []struct {
			claim string
			value any
			want  int
		}{
			{"aud", aud, 204}, {"aud", g.cfg.BaseURL, 401}, {"token_use", "mcp", 401},
			{"exp", time.Now().Add(5 * time.Minute).Unix(), 401}, {"workspace_id", "", 403},
			{"project_id", "project", 403}, {"thread_visibility", "workspace", 403},
			{"thread_multiplayer", true, 403}, {"thread_non_owner_can_influence", nil, 403},
		} {
			r := httptest.NewRequest("GET", "/review-source/job", nil)
			r.Header.Set("Authorization", "Bearer "+mint(func(c map[string]any) {
				delete(c, "project_id")
				c["aud"], c["token_use"], c["user_id"] = aud, "exchanged", "user_sa_fixture"
				c[tc.claim] = tc.value
			}))
			w := httptest.NewRecorder()
			handler(w, r)
			if w.Code != tc.want {
				t.Errorf("%s: got %d, want %d", tc.claim, w.Code, tc.want)
			}
		}
	})
	server := httptest.NewServer(h)
	defer server.Close()
	token := mint(func(map[string]any) {})
	parts := strings.Split(token, ".")
	parts[2] = strings.Repeat("A", len(parts[2]))
	for _, raw := range []string{"", "shared-token", strings.Join(parts, ".")} {
		r := httptest.NewRequest("POST", "/mcp", nil)
		r.Header.Set("Authorization", "Bearer "+raw)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatal("invalid signature/token accepted")
		}
	}
	r := httptest.NewRequest("POST", "/mcp", nil)
	r.Header.Set("Authorization", "Bearer "+mint(func(c map[string]any) {
		delete(c, "workspace_id")
		delete(c, "project_id")
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code == http.StatusUnauthorized {
		t.Fatal("optional workspace and project claims were required")
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	session, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: server.URL, HTTPClient: &http.Client{Transport: bearer{token}}, MaxRetries: -1, DisableStandaloneSSE: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	tools, err := session.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, tool := range tools.Tools {
		names[tool.Name] = true
	}
	if len(names) != 2 || !names["list_reviews"] || !names["get_review"] {
		t.Fatalf("unexpected tools %v", names)
	}
}

type bearer struct{ token string }

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(r)
}
