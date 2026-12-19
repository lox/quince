package main

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ampcode.com/lox/quince/internal/browserauth"
	"ampcode.com/lox/quince/internal/gateway"
)

func TestOwnerSetup(t *testing.T) {
	const origin = "https://quince.sh"
	t.Setenv("QUINCE_GITHUB_CLIENT_SECRET", "fixture")
	t.Setenv("QUINCE_GITHUB_USER_ID", "12")
	t.Setenv("QUINCE_AMP_SERVICE_ACCOUNT_ID", "user_bot")
	for _, tc := range []struct {
		client, subject string
		status          int
	}{
		{"", "owner", 404}, {"client", "", 403}, {"client", "other", 404}, {"client", "owner", 200},
	} {
		t.Setenv("QUINCE_GITHUB_CLIENT_ID", tc.client)
		id := tc.subject
		if id == "" {
			id = "owner"
		}
		auth, err := browserauth.New(t.Context(), browserauth.Config{BaseURL: origin, AmpUserID: id, PortalUserID: id, SessionKey: base64.StdEncoding.EncodeToString(make([]byte, 32))})
		if err != nil {
			t.Fatal(err)
		}
		mux := http.NewServeMux()
		auth.Register(mux)
		if err := registerSetup(mux, auth, gateway.Config{BaseURL: origin, AmpUserID: "owner"}, nil); err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("GET", origin+"/setup/", nil)
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("X-Amp-Authenticated", "amp-user=yes")
		r.Header.Set("X-Amp-User-ID", tc.subject)
		w := httptest.NewRecorder()
		securityHeaders(accountRouter("quince.sh", mux)).ServeHTTP(w, r)
		if w.Code != tc.status || strings.Contains(w.Body.String(), "Continue with GitHub") != (tc.status == 200) {
			t.Fatalf("%+v: %d %s", tc, w.Code, w.Body.String())
		}
	}
}
