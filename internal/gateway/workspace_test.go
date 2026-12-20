package gateway

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ampcode.com/lox/quince/internal/reviews"
	"ampcode.com/lox/quince/internal/store"
	"golang.org/x/sync/semaphore"
)

func TestWorkspaceConfirmation(t *testing.T) {
	g, st := fixture(t)
	g.cfg.Demo = false
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	in := reviews.Integration{ID: "shared", AppID: 1, Enabled: true, WebhookSecret: "fixture-webhook-secret", PrivateKey: string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})), Settings: reviews.Settings{FailOn: "high", Visibility: "private", TimeoutMinutes: 30}, Installations: []reviews.Installation{
		{ID: 11, Owner: "lox", OwnerID: 111, ExecutionCredential: "old", Repositories: []reviews.Repository{{ID: 44, Name: "lox/repo", Project: "lox/repo", Enabled: true}, {ID: 45, Name: "lox/other", Project: "lox/other", Enabled: true}}},
		{ID: 22, Owner: "sporevm", OwnerID: 222, ExecutionCredential: "old", Repositories: []reviews.Repository{{ID: 55, Name: "sporevm/cli", Project: "lox/cli", Enabled: true}}},
	}}
	raw, _ := json.Marshal(reviews.Configuration{Version: 2, Integrations: map[string]reviews.Integration{"shared": in}, Credentials: map[string]string{"old": "sgamp_sa_old", "family": "sgamp_sa_new"}})
	if err := st.SaveToken(t.Context(), store.KeyReviewsConfig, raw); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "amp")
	if err := os.WriteFile(bin, []byte(`#!/bin/sh
test "$AMP_API_KEY:$1:$2:$3" = sgamp_sa_new:projects:list:--json || exit 1
echo '[{"name":"personal","namespace":"family","repositoryURL":"https://github.com/Lox/repo.git"},
{"name":"cli","namespace":"family","repositoryURL":"https://github.com/sporevm/cli"},
{"name":"archived","namespace":"family","repositoryURL":"https://github.com/lox/repo","archived":true},
{"name":"other","namespace":"family","repositoryURL":"https://example.com/lox/other","remoteURLs":["https://github.com/lox/other"]}]'
`), 0700); err != nil {
		t.Fatal(err)
	}
	g.Reviews, err = reviews.New(t.Context(), g.cfg.AmpUserID, st, reviews.CLI{Binary: bin}, &reviews.GitHub{}, semaphore.NewWeighted(1))
	if err != nil {
		t.Fatal(err)
	}
	h, cookie := adminUI(t, g)
	_, rev := g.Reviews.Snapshot()
	form := url.Values{"step": {"preview"}, "revision": {rev}, "account": {"family"}, "repository": {"lox/repo", "sporevm/cli"}, "action": {"enable"}}
	if w := formRequest(h, nil, "POST", "/repositories", form); w.Code != 303 {
		t.Fatal("anonymous access")
	}
	post := func(want int) string {
		t.Helper()
		w := formRequest(h, cookie, "POST", "/repositories", form)
		if w.Code != want || strings.Contains(w.Body.String(), "sgamp_sa_") {
			t.Fatalf("unexpected response or exposed key: %d", w.Code)
		}
		return w.Body.String()
	}
	if page := post(200); !strings.Contains(page, "Matched · family/personal") || !strings.Contains(page, "Matched · family/cli") {
		t.Fatal("wrong project matches")
	}
	form.Add("repository", "lox/other")
	if !strings.Contains(post(200), "No matching project") {
		t.Fatal("matched secondary remote")
	}
	form["repository"] = form["repository"][:2]
	form.Set("step", "confirm")
	form.Set("project:lox/repo", "family/personal")
	form.Set("project:sporevm/cli", "family/cli")
	post(400)
	form.Set("billing", "on")
	form.Set("project:sporevm/cli", "family/personal")
	post(400)
	if _, now := g.Reviews.Snapshot(); now != rev {
		t.Fatal("preview or failed batch changed policy")
	}
	form.Set("project:sporevm/cli", "family/cli")
	post(303)
	post(400) // A stale confirmation cannot overwrite the new policy.
	saved := g.Reviews.Configuration().Integrations["shared"].Installations
	if saved[0].Repositories[0].ExecutionCredential != "family" || saved[0].Repositories[1].ExecutionCredential != "old" || saved[1].Repositories[0].Project != "family/cli" {
		t.Fatal("wrong bulk assignment")
	}
}
