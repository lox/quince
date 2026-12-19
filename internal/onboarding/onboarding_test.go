package onboarding

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"ampcode.com/lox/quince/internal/store"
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

func TestExclusiveReservation(t *testing.T) {
	s := database(t)
	results := make(chan error, 2)
	for _, user := range []int64{12, 34} {
		go func() { results <- reserve(t.Context(), s, claim{App: 1, Installation: 2, Account: 3, User: user}) }()
	}
	if a, b := <-results, <-results; (a == nil) == (b == nil) {
		t.Fatalf("expected one owner: %v %v", a, b)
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

func TestStagingOnboarding(t *testing.T) {
	role, actor := "admin", "user_bot"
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
			fmt.Fprint(w, `{"id":12}`)
		case "api.github.com/user/installations":
			fmt.Fprint(w, `{"installations":[
				{"id":55,"app_id":42,"account":{"type":"Organization","id":7,"login":"orchard"}},
				{"id":56,"app_id":42,"account":{"type":"User","id":34,"login":"hidden"}},
				{"id":57,"app_id":42,"account":{"type":"User","id":12,"login":"paused"},"suspended_at":"today"},
				{"id":58,"app_id":41,"account":{"type":"User","id":12,"login":"foreign"}}
			]}`)
		case "api.github.com/user/memberships/orgs/orchard":
			fmt.Fprintf(w, `{"role":%q,"state":"active","organization":{"id":7}}`, role)
		case "join.example.org/redeem":
			broker.ServeHTTP(w, r)
		case "ampcode.com/api/v2/actor":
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
	b := Broker{Origin: registry, AppID: 42, ClientID: "client", ClientSecret: "fixture", Invites: map[int64]Invite{12: {tenant, "runtime"}}, Store: central, Client: client}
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
	page := request(broker, registry+"/", nil, cookie).Body.String()
	if !strings.Contains(page, "orchard") || strings.Contains(page, "hidden") || strings.Contains(page, "paused") {
		t.Fatalf("installation filtering: %s", page)
	}
	claimForm := url.Values{"installation": {"55"}}
	if from(broker, registry+"/reserve", claimForm, cookie, tenant).Code != 403 {
		t.Fatal("cross-origin reservation")
	}
	role = "member"
	if request(broker, registry+"/reserve", claimForm, cookie).Code != 403 {
		t.Fatal("accepted former owner")
	}
	role = "admin"
	for _, id := range []string{"56", "57", "58", "99"} {
		if request(broker, registry+"/reserve", url.Values{"installation": {id}}, cookie).Code != 403 {
			t.Fatal("accepted unavailable installation")
		}
	}
	ticket := func(w *httptest.ResponseRecorder) string {
		t.Helper()
		m := regexp.MustCompile(`name="ticket" value="([^"]+)"`).FindStringSubmatch(w.Body.String())
		if len(m) != 2 {
			t.Fatal("no handoff")
		}
		return m[1]
	}
	connect := func() url.Values {
		w := request(broker, registry+"/reserve", claimForm, cookie)
		if w.Code != 200 || !strings.Contains(w.Body.String(), tenant+"/connect") {
			t.Fatal(w.Body.String())
		}
		start := url.Values{"ticket": {ticket(w)}}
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
	form = connect()
	w := request(h, tenant+"/connect", form, nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Pending verification") || strings.Contains(w.Body.String(), "amp_pat_") {
		t.Fatalf("connect %d: %s", w.Code, w.Body.String())
	}
	if request(h, tenant+"/connect", form, nil).Code != 403 {
		t.Fatal("ticket reused")
	}
	if request(h, tenant+"/connect", connect(), nil).Code != 409 {
		t.Fatal("replaced pending credential")
	}
	b.Invites[12] = Invite{"https://other.example.org", "different"}
	if request(broker, registry+"/reserve", claimForm, cookie).Code != 409 {
		t.Fatal("rerouted existing reservation")
	}
	for _, db := range []*store.Store{local, central, other.Store} {
		v, err := db.LoadToken(t.Context(), credentialKey)
		if err != nil || strings.Contains(string(v), "amp_pat_fixture") != (db == local) {
			t.Fatal("credential isolation failed")
		}
	}
}

func TestReservationRollback(t *testing.T) {
	db := database(t)
	first := claim{App: 1, Installation: 10, Account: 20, User: 30}
	if err := reserve(t.Context(), db, first); err != nil {
		t.Fatal(err)
	}
	second := claim{App: 1, Installation: 11, Account: 21, User: 30}
	if reserve(t.Context(), db, second) == nil {
		t.Fatal("reserved twice")
	}
	second.User = 31
	if err := reserve(t.Context(), db, second); err != nil {
		t.Fatal("partial reservation", err)
	}
}
