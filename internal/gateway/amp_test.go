package gateway

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"ampcode.com/lox/quince/internal/reviews"
	"ampcode.com/lox/quince/internal/store"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/sync/semaphore"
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
	if len(names) != 4 || !names["list_reviews"] || !names["get_review"] || !names["local_review_policy"] || !names["record_local_review"] {
		t.Fatalf("unexpected tools %v", names)
	}
	t.Run("GitHub signup local reviews", func(t *testing.T) {
		ctx := t.Context()
		primary, st, in := workspaceFixture(t, &reviews.GitHub{})
		repo := &in.Installations[0].Repositories[0]
		repo.Trunk = true
		repo.TrunkRef, repo.TrunkEpoch, repo.TrunkStart = "main", "epoch", strings.Repeat("a", 40)
		repo.Project = reviews.Projectless
		raw, _ := json.Marshal(reviews.Configuration{Version: 4, Integrations: map[string]reviews.Integration{in.ID: in}, Credentials: map[string]string{"old": "fixture"}})
		if err := st.SaveToken(ctx, store.KeyReviewsConfig, raw); err != nil {
			t.Fatal(err)
		}
		service, err := reviews.New(ctx, "github:42", st, reviews.CLI{}, &reviews.GitHub{}, semaphore.NewWeighted(1))
		if err != nil {
			t.Fatal(err)
		}
		if err := service.ShareApp(ctx, primary.Reviews, true); err != nil {
			t.Fatal(err)
		}
		mux := http.NewServeMux()
		v := AmpVerifier{verifier: verifier}
		v.RegisterLocalReviews(mux, func(int64) *reviews.Service { return service })
		local := httptest.NewServer(mux)
		defer local.Close()
		connect := func(installation string, claims map[string]any) *mcp.ClientSession {
			t.Helper()
			raw := mint(func(c map[string]any) {
				c["user_id"] = "user_trusted"
				for k, val := range claims {
					c[k] = val
				}
			})
			s, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: local.URL + "/mcp/local/" + installation, HTTPClient: &http.Client{Transport: bearer{raw}}, MaxRetries: -1, DisableStandaloneSSE: true}, nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { s.Close() })
			return s
		}
		s := connect("11", nil)
		tools, err := s.ListTools(ctx, nil)
		if err != nil || len(tools.Tools) != 3 {
			t.Fatal("expected only pairing, policy and submission", err)
		}
		call := func(s *mcp.ClientSession, name string, args any, wantError bool) string {
			t.Helper()
			res, err := s.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
			if err != nil || res.IsError != wantError {
				t.Fatalf("%s: %+v %v", name, res, err)
			}
			return res.Content[0].(*mcp.TextContent).Text
		}
		snapshot := reviews.LocalSnapshot{Repository: repo.Name, BaseSHA: repo.TrunkStart, HeadSHA: strings.Repeat("b", 40), BaseTree: strings.Repeat("c", 40), HeadTree: strings.Repeat("d", 40)}
		primary.Reviews = service
		primary.cfg.AmpUserID = ""
		ui, cookie := adminUI(t, primary)
		setup := formRequest(ui, cookie, "GET", "/repositories?local="+repo.Name, nil).Body.String()
		if !strings.Contains(setup, primary.cfg.BaseURL+"/mcp/local/11") || !strings.Contains(setup, "workload identity") || !strings.Contains(setup, "pair_local_reviews") {
			t.Fatal("missing installation-specific setup")
		}
		args := map[string]string{"repository": repo.Name}
		call(connect("11", map[string]any{"thread_multiplayer": true}), "pair_local_reviews", args, true)
		pair := func(session *mcp.ClientSession) string {
			var out struct{ Code string }
			if json.Unmarshal([]byte(call(session, "pair_local_reviews", args, false)), &out) != nil || out.Code == "" {
				t.Fatal("missing pairing code")
			}
			return out.Code
		}
		_, rev := service.Snapshot()
		form := url.Values{"revision": {rev}, "repository": {repo.Name}, "local": {"check"}, "code": {pair(connect("22", nil))}}
		post := func(want int) string {
			t.Helper()
			w := formRequest(ui, cookie, "POST", "/repositories?local="+repo.Name, form)
			if w.Code != want {
				t.Fatalf("%s: %d, want %d: %s", form.Get("local"), w.Code, want, w.Body.String())
			}
			return w.Body.String()
		}
		post(400)
		form.Set("code", " "+strings.ToLower(pair(s))+" ")
		form.Set("repository", "lox/other")
		post(400)
		form.Set("repository", repo.Name)
		if page := post(200); !strings.Contains(page, "https://ampcode.com/threads/"+thread) || strings.Contains(page, "user_trusted") {
			t.Fatal("expected private thread confirmation without raw user ID")
		}
		form.Set("local", "approve")
		post(400)
		form.Set("thread", thread)
		form.Set("revision", "stale")
		post(400)
		form.Set("revision", rev)
		if w := formRequest(ui, nil, "POST", "/repositories?local="+repo.Name, form); w.Code != 303 {
			t.Fatal("expected login", w.Code)
		}
		call(s, "local_review_policy", snapshot, true)
		post(303)
		var policy reviews.LocalPolicy
		text := call(s, "local_review_policy", snapshot, false)
		if json.Unmarshal([]byte(text), &policy) != nil || policy.Policy == "" || strings.Contains(policy.Instructions, "sourceReceipt") {
			t.Fatal("missing or unusable local policy")
		}
		inReview := reviews.LocalReview{LocalSnapshot: snapshot, Policy: policy.Policy, ThreadID: "T-00000000-0000-0000-0000-000000000001", Result: `{"summary":"Clean","findings":[]}`}
		for _, claims := range []map[string]any{{"user_id": "user_other"}, {"thread_visibility": "thread_workspace_shared"}, {"thread_multiplayer": true}, {"thread_non_owner_can_influence": true}, {"thread_multiplayer": nil}} {
			other := connect("11", claims)
			call(other, "local_review_policy", snapshot, true)
			call(other, "record_local_review", inReview, true)
		}
		call(connect("22", nil), "record_local_review", inReview, true)
		changed := inReview
		changed.HeadTree = strings.Repeat("e", 40)
		call(s, "record_local_review", changed, true)
		var receipt reviews.LocalReceipt
		text = call(s, "record_local_review", inReview, false)
		if json.Unmarshal([]byte(text), &receipt) != nil || !receipt.Reusable || receipt.Conclusion != "success" {
			t.Fatal(text)
		}
		inReview.ThreadID = "T-00000000-0000-0000-0000-000000000002"
		call(s, "record_local_review", inReview, true)
		j, err := service.Review(ctx, receipt.ID)
		if err != nil || j.Kind != "local" || j.Result.Summary != "Clean" || j.CheckID != 0 || j.OwnerID != "github:42" {
			t.Fatal("receipt was not stored in the GitHub owner's ledger", err)
		}
		_, rev = service.Snapshot()
		form.Set("revision", rev)
		form.Set("local", "disconnect")
		post(303)
		_, rev = service.Snapshot()
		form.Set("revision", rev)
		form.Set("local", "approve")
		post(400)
		call(s, "local_review_policy", snapshot, true)
		text = call(s, "record_local_review", inReview, true)
		if !strings.Contains(text, "Amp identity") {
			t.Fatal(text)
		}
		path := "/integrations/reviews/" + receipt.ID + "/attestation"
		for _, suffix := range []string{"", "?download=json", "?download=key"} {
			if w := formRequest(ui, nil, "GET", path+suffix, nil); w.Code != http.StatusSeeOther {
				t.Fatal("anonymous attestation access", w.Code)
			}
		}
		if w := formRequest(ui, cookie, "GET", path, nil); w.Code != 200 || !strings.Contains(w.Body.String(), "user_trusted") || !strings.Contains(w.Body.String(), "Signature verified") {
			t.Fatal("missing verified local submitter", w.Code)
		}
		w := formRequest(ui, cookie, "GET", path+"?download=json", nil)
		downloaded := j
		downloaded.Attestation = nil
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &downloaded.Attestation) != nil {
			t.Fatal("invalid download", w.Code)
		}
		if _, ok := service.VerifyAttestation(downloaded); !ok {
			t.Fatal("download does not match stored review")
		}
		payload, err := downloaded.Attestation.DecodeB64Payload()
		if err != nil || strings.Contains(string(payload), "Clean") || strings.Contains(string(payload), j.LocalThread) {
			t.Fatal("export exposed report text or private thread")
		}
	})
}

type bearer struct{ token string }

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(r)
}
