package onboarding

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/synctest"

	"ampcode.com/lox/quince/internal/reviews"
	"ampcode.com/lox/quince/internal/store"
	"golang.org/x/sync/semaphore"
)

const (
	registry = "https://join.example.org"
	tenant   = "https://tenant.example.org"
)

func database(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "onboarding.db"), base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestOwnerConnectsEmptyInstallation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/app/installations/55" {
			t.Errorf("unexpected request %s", r.URL.Path)
		}
		fmt.Fprint(w, `{"app_id":42,"id":55,"account":{"id":7,"login":"orchard"}}`)
	}))
	defer server.Close()
	service, err := reviews.New(t.Context(), "owner", database(t), reviews.CLI{Binary: "/nonexistent"}, &reviews.GitHub{BaseURL: server.URL, Client: server.Client()}, semaphore.NewWeighted(1))
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	in := reviews.Integration{ID: "shared", AppID: 42, Enabled: true, WebhookSecret: "fixture-webhook-secret",
		PrivateKey: string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})),
		Settings:   reviews.Settings{FailOn: "high", Visibility: "private", TimeoutMinutes: 30}}
	if err := service.SaveIntegration(t.Context(), in, nil); err != nil {
		t.Fatal(err)
	}
	b := Broker{AppID: 42}
	owners := []claim{{App: 42, Installation: 55, Account: 8, Login: "orchard"}}
	if _, err := b.connectOwners(t.Context(), service, owners); err == nil {
		t.Fatal("accepted changed account ID")
	}
	owners[0].Account = 7
	for range 2 {
		if id, err := b.connectOwners(t.Context(), service, owners); err != nil || id != "shared" {
			t.Fatalf("connect %q: %v", id, err)
		}
	}
	installed := service.Configuration().Integrations["shared"].Installations
	if len(installed) != 1 || installed[0].OwnerID != 7 || installed[0].ExecutionCredential != "" || len(installed[0].Repositories) != 0 {
		t.Fatalf("unexpected grants: %+v", installed)
	}
}

func TestExclusiveReservation(t *testing.T) {
	s := database(t)
	results := make(chan error, 2)
	for _, user := range []int64{12, 34} {
		go func() {
			results <- reserve(t.Context(), s,
				claim{App: 1, Installation: user, Account: user, User: user},
				claim{App: 1, Installation: 2, Account: 3, User: user})
		}()
	}
	if a, b := <-results, <-results; (a == nil) == (b == nil) {
		t.Fatalf("expected one owner: %v %v", a, b)
	}
	for _, user := range []int64{12, 34} {
		shared, err := (claim{App: 1, Installation: 2, Account: 3, User: user}).linked(t.Context(), s)
		if !shared && err != errClaimed {
			t.Fatalf("missing shared installation: %v", err)
		}
		personal, err := (claim{App: 1, Installation: user, Account: user, User: user}).linked(t.Context(), s)
		if err != nil || personal != shared {
			t.Fatalf("partial connection for %d: %v", user, err)
		}
	}
}

func request(h http.Handler, target string, form url.Values, cookie *http.Cookie) *httptest.ResponseRecorder {
	u, _ := url.Parse(target)
	return from(h, target, form, cookie, "https://"+u.Host)
}

func from(h http.Handler, target string, form url.Values, cookie *http.Cookie, origin string) *httptest.ResponseRecorder {
	method := "GET"
	if form != nil {
		method = "POST"
	}
	r := httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", origin)
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestInstallationLookupFailures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
			if err := r.Context().Err(); err != nil {
				return nil, err
			}
			w := httptest.NewRecorder()
			switch r.URL.Path {
			case "/user/installations":
				if r.URL.Query().Get("page") != "1" {
					w.WriteHeader(503)
					break
				}
				fmt.Fprintf(w, `{"installations":[
					{"id":55,"app_id":42,"account":{"type":"Organization","id":7,"login":"slow"}},
					{"id":60,"app_id":42,"account":{"type":"Organization","id":8,"login":"grove"}}%s]}`, strings.Repeat(`,{}`, 98))
			case "/user/memberships/orgs/slow":
				<-r.Context().Done()
				return nil, r.Context().Err()
			case "/user/memberships/orgs/grove":
				fmt.Fprint(w, `{"role":"admin","state":"active","organization":{"id":8}}`)
			default:
				t.Fatalf("unexpected request: %s", r.URL.Path)
			}
			return w.Result(), nil
		})}
		b := Broker{AppID: 42, Client: client}
		s := session{user: 12, token: "fixture"}
		owners, err := b.owners(t.Context(), s, nil)
		if err == nil || len(owners) != 1 || owners[0].Installation != 60 {
			t.Errorf("chooser lost healthy organisation after timeout: %v, %v", owners, err)
		}
		owners, err = b.owners(t.Context(), s, map[int64]claim{60: {}})
		if err != nil || len(owners) != 1 || owners[0].Installation != 60 {
			t.Errorf("verified installation blocked by later page: %v, %v", owners, err)
		}
		for _, id := range []int64{55, 99} {
			if owners, err := b.owners(t.Context(), s, map[int64]claim{id: {}}); err == nil || len(owners) != 0 {
				t.Errorf("expected lookup failure for unverified installation %d: %v, %v", id, owners, err)
			}
		}
	})
}

func TestStagingOnboarding(t *testing.T) {
	role, actor := "admin", "user_bot"
	user, ampCalls := 12, 0
	installed := false
	var outage bool
	secondRole := "admin"
	const required = `["amp.api:threads:write","amp.api:threads.meta:read","amp.api:threads.contents:read"]`
	scopes := required
	var broker http.Handler
	client := &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		w.Header().Set("Content-Type", "application/json")
		switch r.Host + r.URL.Path {
		case "github.com/login/oauth/access_token":
			if r.FormValue("code_verifier") == "" || r.FormValue("code") != "accepted" {
				t.Error("missing PKCE or code")
			}
			fmt.Fprint(w, `{"access_token":"github-fixture","token_type":"bearer"}`)
		case "api.github.com/user":
			fmt.Fprintf(w, `{"id":%d}`, user)
		case "api.github.com/user/installations":
			if !installed {
				fmt.Fprint(w, `{"installations":[]}`)
				break
			}
			fmt.Fprint(w, `{"installations":[
				{"id":55,"app_id":42,"account":{"type":"Organization","id":7,"login":"orchard"}},
				{"id":60,"app_id":42,"account":{"type":"Organization","id":8,"login":"grove"}},
				{"id":56,"app_id":42,"account":{"type":"User","id":34,"login":"hidden"}},
				{"id":57,"app_id":42,"account":{"type":"User","id":12,"login":"paused"},"suspended_at":"today"},
				{"id":58,"app_id":41,"account":{"type":"User","id":12,"login":"foreign"}}
			]}`)
		case "api.github.com/user/memberships/orgs/orchard":
			if outage {
				w.WriteHeader(429)
				break
			}
			fmt.Fprintf(w, `{"role":%q,"state":"active","organization":{"id":7}}`, role)
		case "api.github.com/user/memberships/orgs/grove":
			fmt.Fprintf(w, `{"role":%q,"state":"active","organization":{"id":8}}`, secondRole)
		case "join.example.org/redeem":
			broker.ServeHTTP(w, r)
		case "ampcode.com/api/v2/actor":
			ampCalls++
			if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer amp_pat_fixture" {
				t.Error("unexpected Amp call")
			}
			fmt.Fprintf(w, `{"actor":{"type":"user","id":%q,"scopes":%s}}`, actor, scopes)
		default:
			t.Fatalf("unexpected outbound operation %s %s", r.Method, r.URL.Path)
		}
		return w.Result(), nil
	})}
	central, local := database(t), database(t)
	b := Broker{Origin: registry, AppID: 42, Slug: "quince-test", ClientID: "client", ClientSecret: "fixture", Invites: map[int64]Invite{12: {tenant, "runtime"}}, Store: central, Client: client}
	broker = b.Handler()
	a := Tenant{Origin: tenant, Registry: registry, UserID: 12, RuntimeKey: "runtime", ActorID: "user_bot", Store: local, Client: client}
	h := a.Handler()
	login := func(expected int) *http.Cookie {
		start := request(broker, registry+"/login", nil, nil).Result()
		u, err := start.Location()
		if err != nil {
			t.Fatal(err)
		}
		callback := registry + "/callback?code=accepted&state=" + u.Query().Get("state")
		cookie := start.Cookies()[0]
		if request(broker, callback, nil, nil).Code != 403 {
			t.Fatal("unbound callback accepted")
		}
		w := request(broker, callback, nil, cookie)
		if w.Code != expected || request(broker, callback, nil, cookie).Code != 403 {
			t.Fatalf("callback %d or replay accepted", w.Code)
		}
		if expected == 403 {
			return nil
		}
		return w.Result().Cookies()[0]
	}
	delete(b.Invites, 12)
	login(403)
	b.Invites[12] = Invite{tenant, "runtime"}
	cookie := login(303)
	page := request(broker, registry+"/?installation_id=55", nil, cookie).Body.String()
	if !strings.Contains(page, "Install Quince on GitHub") || !strings.Contains(page, "https://github.com/apps/quince-test/installations/new") || strings.Contains(page, `name="ticket"`) {
		t.Fatal("expected installation prompt, not a claim from the setup URL")
	}
	installed = true
	page = request(broker, registry+"/?installation_id=56", nil, cookie).Body.String()
	if !strings.Contains(page, "orchard") || !strings.Contains(page, "grove") || !strings.Contains(page, "Continue to Amp") || !strings.Contains(page, "Install on another") {
		t.Fatal("missing verified accounts or actions")
	}
	for _, forbidden := range []string{">hidden<", "paused", "foreign", "Reserve", "/reserve"} {
		if strings.Contains(page, forbidden) {
			t.Fatalf("unexpected %q in chooser", forbidden)
		}
	}
	if v, err := central.LoadToken(t.Context(), "reserved/42/55"); err != nil || v != nil {
		t.Fatal("GET bound an installation")
	}
	ticket := func(w *httptest.ResponseRecorder) string {
		t.Helper()
		m := regexp.MustCompile(`name="ticket" value="([^"]+)"`).FindStringSubmatch(w.Body.String())
		if len(m) != 2 {
			t.Fatal("no handoff")
		}
		return m[1]
	}
	begin := func() url.Values {
		w := request(broker, registry+"/", nil, cookie)
		if w.Code != 200 || !strings.Contains(w.Body.String(), tenant+"/connect") {
			t.Fatal(w.Body.String())
		}
		return url.Values{"ticket": {ticket(w)}}
	}
	t.Run("owner setup on the review host", func(t *testing.T) {
		db := database(t)
		if err := db.SaveToken(t.Context(), store.KeyReviewsConfig, []byte(`{"Version":2,"Integrations":{},"Credentials":{"live":"existing"}}`)); err != nil {
			t.Fatal(err)
		}
		load := func() *reviews.Service {
			s, err := reviews.New(t.Context(), "owner", db, reviews.CLI{Binary: "/nonexistent"}, &reviews.GitHub{}, semaphore.NewWeighted(1))
			if err != nil {
				t.Fatal(err)
			}
			return s
		}
		owner := b
		service := load()
		owner.Invites = map[int64]Invite{12: {Origin: registry + "/setup"}}
		owner.Customer = func(context.Context, int64) (string, *reviews.Service, error) { return "owner", service, nil }
		owner.InstallationOwner = func(int64) *reviews.Service { return nil }
		setup := owner.OwnerHandler()
		do := func(path string, form url.Values, c *http.Cookie) *httptest.ResponseRecorder {
			return request(setup, registry+"/setup/"+path, form, c)
		}
		signIn := func() *http.Cookie {
			w := httptest.NewRecorder()
			user, status := setup.Verify(t.Context(), "github-fixture")
			if status != http.StatusOK || !setup.Login(w, httptest.NewRequest("GET", registry+"/setup/callback", nil), user, "fixture-state") {
				t.Fatal("owner login failed")
			}
			return w.Result().Cookies()[0]
		}
		c := signIn()
		start := url.Values{"ticket": {ticket(do("", nil, c))}}
		if ticket(do("", nil, c)) != start.Get("ticket") {
			t.Fatal("refresh allocated another ticket")
		}
		if from(setup, registry+"/setup/connect", start, c, "https://other.example.org").Code != 403 {
			t.Fatal("wrong origin accepted")
		}
		if do("redeem", start, c).Code != 404 || do("connect", start, signIn()).Code != 403 {
			t.Fatal("unbound handoff")
		}
		prompt := do("connect", start, c)
		if !strings.Contains(prompt.Body.String(), `action="/setup/token"`) {
			t.Fatal("token form left setup")
		}
		form := url.Values{"ticket": {ticket(prompt)}, "name": {"quince"}, "token": {"amp_pat_fixture"}}
		w := do("token", form, c)
		if w.Code != 400 || strings.Contains(w.Body.String(), "amp_pat_fixture") {
			t.Fatal("accepted scoped token or echoed secret")
		}
		form.Set("ticket", ticket(w))
		form.Set("token", "sgamp_sa_fixture")
		form.Set("name", "sgamp_sa_fixture")
		w = do("token", form, c)
		if w.Code != 400 || strings.Contains(w.Body.String(), "sgamp_sa_fixture") {
			t.Fatal("accepted or echoed a key pasted as the name")
		}
		form.Set("ticket", ticket(w))
		form.Set("name", "quince")
		if w := do("token", form, c); !strings.Contains(w.Body.String(), "Key saved") || strings.Contains(w.Body.String(), "sgamp_sa_fixture") || do("token", form, c).Code != 403 {
			t.Fatal("expected one successful confirmation")
		}
		if v, ok := service.Configuration().Credentials["quince"]; !ok || v != "" {
			t.Fatal("missing or exposed credential")
		}
		service = load()
		setup = owner.OwnerHandler()
		c = signIn()
		start.Set("ticket", ticket(do("", nil, c)))
		form.Set("ticket", ticket(do("connect", start, c)))
		form.Set("name", "live")
		if do("token", form, c).Code != 400 || ampCalls != 0 {
			t.Fatal("setup replaced an existing key or sent a full-access key to the HTTP API")
		}
		if v, err := db.LoadToken(t.Context(), store.KeyReviewsConfig); err != nil || string(v) != `{"Version":2,"Integrations":{},"Credentials":{"live":"existing","quince":"sgamp_sa_fixture"}}` {
			t.Fatal("setup did not add only the new credential")
		}
	})
	before := begin()
	if from(h, tenant+"/connect", before, nil, "https://unrelated.example.org").Code != 403 {
		t.Fatal("accepted wrong origin")
	}
	secondRole = "member"
	if from(h, tenant+"/connect", before, nil, registry).Code != 403 {
		t.Fatal("accepted revoked second organisation")
	}
	if v, err := central.LoadToken(t.Context(), "reserved/42/55"); err != nil || v != nil {
		t.Fatal("partially linked a stale list")
	}
	connect := func() url.Values {
		start := begin()
		prompt := from(h, tenant+"/connect", start, nil, registry)
		if prompt.Code != 200 || from(h, tenant+"/connect", start, nil, registry).Code != 403 {
			t.Fatal("expected single-use prompt")
		}
		return url.Values{"ticket": {ticket(prompt)}, "token": {"amp_pat_fixture"}}
	}
	stale := connect()
	role = "member"
	if request(h, tenant+"/connect", stale, nil).Code != 403 {
		t.Fatal("accepted revoked ownership")
	}
	role = "admin"
	stale = connect()
	request(broker, registry+"/logout", url.Values{}, cookie)
	if request(h, tenant+"/connect", stale, nil).Code != 403 {
		t.Fatal("accepted logged-out session")
	}
	cookie = login(303)
	wrong := a
	wrong.RuntimeKey = "other"
	if request(wrong.Handler(), tenant+"/connect", connect(), nil).Code != 403 {
		t.Fatal("accepted wrong runtime")
	}
	actor = "user_wrong"
	if request(h, tenant+"/connect", connect(), nil).Code != 403 {
		t.Fatal("wrong actor accepted")
	}
	actor = "user_bot"
	for _, invalid := range []string{`[]`, `["amp.api:threads:write"]`, strings.TrimSuffix(required, "]") + `,"amp.api:threads.meta:write"]`} {
		scopes = invalid
		if request(h, tenant+"/connect", connect(), nil).Code != 403 {
			t.Fatal("accepted incorrect scopes")
		}
	}
	scopes = required
	if v, err := local.LoadToken(t.Context(), credentialKey); err != nil || v != nil {
		t.Fatal("stored invalid token")
	}
	form := connect()
	other := a
	other.UserID = 34
	other.Store = database(t)
	if request(other.Handler(), tenant+"/connect", form, nil).Code != 403 {
		t.Fatal("cross-tenant handoff")
	}
	concurrent := connect()
	form = connect()
	secondRole = "admin"
	outage = true
	partial := request(broker, registry+"/", nil, cookie).Body.String()
	if !strings.Contains(partial, "grove") || strings.Contains(partial, "orchard") || !strings.Contains(partial, "Try again") {
		t.Fatal("failed membership hid verified installations or showed unverified ones")
	}
	retry := request(h, tenant+"/connect", form, nil)
	if retry.Code != 502 || ticket(retry) != form.Get("ticket") || strings.Contains(retry.Body.String(), "amp_pat_") {
		t.Fatal("lost confirmation during outage")
	}
	outage = false
	w := request(h, tenant+"/connect", form, nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Pending verification") || strings.Contains(w.Body.String(), "amp_pat_") {
		t.Fatalf("connect %d: %s", w.Code, w.Body.String())
	}
	if request(h, tenant+"/connect", form, nil).Code != 403 {
		t.Fatal("ticket reused")
	}
	if request(h, tenant+"/connect", concurrent, nil).Code != 409 {
		t.Fatal("replaced pending credential")
	}
	calls := ampCalls
	if v, err := central.LoadToken(t.Context(), "reserved/42/60"); err != nil || v != nil {
		t.Fatal("linked an organisation absent from the confirmed list")
	}
	for range 2 {
		start := begin()
		result := from(h, tenant+"/connect", start, nil, registry)
		if result.Code != 200 || !strings.Contains(result.Body.String(), "Pending verification") || strings.Contains(result.Body.String(), `id="token"`) || ampCalls != calls {
			t.Fatal("expected existing tenant credential")
		}
	}
	for _, key := range []string{"reserved/42/55", "reserved/42/60"} {
		if v, err := central.LoadToken(t.Context(), key); err != nil || v == nil {
			t.Fatalf("missing %s", key)
		}
	}
	user = 34
	b.Invites[34] = Invite{"https://two.example.org", "second"}
	coOwner := login(303)
	page = request(broker, registry+"/", nil, coOwner).Body.String()
	if strings.Contains(page, "orchard") || strings.Contains(page, "grove") || !strings.Contains(page, ">hidden<") {
		t.Fatal("shared installations leaked or personal installation missing")
	}
	b.Invites[12] = Invite{"https://other.example.org", "different"}
	if strings.Contains(request(broker, registry+"/", nil, cookie).Body.String(), `name="ticket"`) {
		t.Fatal("rerouted existing reservation")
	}
	for _, db := range []*store.Store{local, central, other.Store} {
		v, err := db.LoadToken(t.Context(), credentialKey)
		if err != nil || strings.Contains(string(v), "amp_pat_fixture") != (db == local) {
			t.Fatal("credential isolation failed")
		}
	}
}

func TestReservationIdentity(t *testing.T) {
	db := database(t)
	first := claim{App: 1, Installation: 10, Account: 20, User: 30}
	if err := reserve(t.Context(), db, first); err != nil {
		t.Fatal(err)
	}
	first.Login = "renamed"
	if err := reserve(t.Context(), db, first); err != nil {
		t.Fatal("rename", err)
	}
	first.Account++
	if reserve(t.Context(), db, first) == nil {
		t.Fatal("account changed")
	}
}
