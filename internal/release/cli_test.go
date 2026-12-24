package release

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"ampcode.com/lox/quince/internal/reviews"
	"ampcode.com/lox/quince/internal/store"
	"golang.org/x/sync/semaphore"
)

func TestRelease(t *testing.T) {
	t.Chdir(t.TempDir())
	write := func(name string, b []byte) {
		t.Helper()
		if err := os.WriteFile(name, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	g := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("git", args...).CombinedOutput()
		if err != nil {
			t.Fatal(err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	g("init", "-q")
	var chain []reviews.PushEvidence
	key := func(name string) ed25519.PrivateKey {
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		write(name, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
		return priv
	}
	reviewer := key("review.pem")
	der, err := x509.MarshalPKCS8PrivateKey(key("builder.pem"))
	if err != nil {
		t.Fatal(err)
	}
	write("private.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	var base, tree string
	var direct reviews.ReviewClaim
	sign := func(p reviews.ReviewClaim) reviews.PushEvidence {
		return reviews.PushEvidence{Push: reviews.SignStatement(reviewer, p.Statement())}
	}
	for i, text := range []string{"base", "change", "change"} {
		write("src", []byte(text))
		g("add", "src")
		g("-c", "user.name=test", "-c", "user.email=test@example.com", "commit", "-qm", text, "--allow-empty", "--no-gpg-sign")
		head, next := g("rev-parse", "HEAD"), g("rev-parse", "HEAD^{tree}")
		p := reviews.ReviewClaim{ID: fmt.Sprint(i), RepositoryID: 42, Scope: "snapshot", BaseCommit: base, MergeBase: base, HeadCommit: head, BaseTree: tree, HeadTree: next, FailOn: "high", PolicyDigest: reviews.SnapshotPolicyDigest("high"), Verdict: "success"}
		switch i {
		case 1:
			p.Claim, p.Reusable = "hosted-review", true
			direct = p
			chain = append(chain, sign(p))
		case 2:
			p.Claim = "no-change"
			chain = append(chain, sign(p))
		}
		base, tree = head, next
	}
	var live atomic.Value
	live.Store(chain)
	token := strings.Repeat("x", 32)
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.URL.Path != path || q.Get("from") != direct.BaseCommit || q.Get("to") != base || r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(403)
			return
		}
		json.NewEncoder(w).Encode(live.Load())
	}))
	defer s.Close()
	t.Setenv("QUINCE_URL", s.URL)
	t.Setenv("QUINCE_RELEASE_TOKEN", token)
	call := func(mode, flags, want string) []byte {
		t.Helper()
		var out, log bytes.Buffer
		err := run(s.Client(), strings.Fields(mode+" -repo 42 -key review.pem "+flags+" HEAD~2..HEAD"), &out, &log)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Fatalf("%s: want %q, got %v: %s %s", mode, want, err, out.String(), log.String())
		}
		return out.Bytes()
	}
	if out := call("verify", "", ""); !bytes.Contains(out, []byte("1 direct, 0 from PRs, 0 reused pushes, 1 unchanged")) {
		t.Fatal(string(out))
	}
	write("image", []byte("built"))
	write("src", []byte("unreviewed"))
	call("attest", "-artifact image -signing-key private.pem", "tracked changes")
	g("restore", "src")
	bundle := call("attest", "-artifact image -signing-key private.pem", "")
	write("release", bundle)
	flags := "-artifact image -builder-key builder.pem -bundle release"
	if out := call("gate", flags, ""); !bytes.Contains(out, []byte(fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("built"))))) {
		t.Fatal(string(out))
	}
	call("gate", "", "requires -bundle")
	call("verify", "-fail-on low", "policy mismatch")
	call("verify", "-key builder.pem", "wrong signing key")
	live.Store(chain[1:])
	call("verify", "", "coverage gap")
	call("gate", flags, "evidence changed")
	for want, change := range map[string]func(*reviews.ReviewClaim){
		"blocking":          func(p *reviews.ReviewClaim) { p.Verdict = "failure" },
		"incomplete":        func(p *reviews.ReviewClaim) { p.Omitted = 1 },
		"snapshot mismatch": func(p *reviews.ReviewClaim) { p.HeadTree = p.BaseTree },
		"wrong repository":  func(p *reviews.ReviewClaim) { p.RepositoryID++ },
	} {
		p := direct
		change(&p)
		live.Store([]reviews.PushEvidence{sign(p), chain[1]})
		call("verify", "", want)
	}
	src, push := direct, direct
	src.Claim, src.ID = "local-submission", "local"
	push.Claim, push.LocalSource, push.SourceID, push.SourceDigest = "coverage", true, src.ID, fmt.Sprintf("sha256:%x", sha256.Sum256(src.Statement()))
	e := sign(push)
	e.Original = sign(src).Push
	live.Store([]reviews.PushEvidence{e, chain[1]})
	call("verify", "", "local report")
	e.Original = chain[0].Push
	live.Store([]reviews.PushEvidence{e, chain[1]})
	call("verify", "", "does not match the original")
	t.Setenv("QUINCE_RELEASE_TOKEN", "")
	call("verify", flags, "")
	call("gate", flags, "QUINCE_RELEASE_TOKEN")
	write("image", []byte("rebuilt"))
	call("verify", flags, "does not match")
	write("release", bytes.Replace(bundle, []byte(`"sig":"`), []byte(`"sig":"AAAA`), 1))
	call("gate", flags, "invalid attestation signature")
}

func TestFeedAccess(t *testing.T) {
	t.Setenv("QUINCE_DEPLOY_TOKEN_SHA256", "")
	t.Setenv("QUINCE_DEPLOYER_ID", "")
	mux := http.NewServeMux()
	check := func(token string, want int) {
		t.Helper()
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	token := strings.Repeat("a", 32)
	if err := Register(mux, nil, "", "", nil); err != nil {
		t.Fatal(err)
	}
	check(token, 404)
	if err := Register(mux, nil, "42", "", nil); err == nil {
		t.Fatal("missing token hash")
	}
	if err := Register(mux, nil, "42", fmt.Sprintf("%x", sha256.Sum256([]byte(token))), nil); err != nil {
		t.Fatal(err)
	}
	check("", 401)
	check(token+"x", 401)
	check(token, 409)
}

func TestDeployed(t *testing.T) {
	ctx := t.Context()
	db, err := store.Open(filepath.Join(t.TempDir(), "pilot.db"), base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	config := `{"Version":4,"Credentials":{},"Integrations":{"pilot":{"ID":"pilot","Enabled":true,"Installations":[{"ID":11,"OwnerID":123,"Repositories":[{"ID":42,"Name":"lox/repo","Enabled":true,"Trunk":true,"TrunkEpoch":"first"}]}]}}}`
	if err := db.SaveToken(ctx, store.KeyReviewsConfig, []byte(config)); err != nil {
		t.Fatal(err)
	}
	read, write := strings.Repeat("r", 32), strings.Repeat("w", 32)
	t.Setenv("QUINCE_DEPLOYER_ID", "")
	t.Setenv("QUINCE_RELEASE_TOKEN", read)
	t.Setenv("QUINCE_DEPLOY_TOKEN_SHA256", fmt.Sprintf("%x", sha256.Sum256([]byte(write))))
	start := func() *httptest.Server {
		s, err := reviews.New(ctx, "owner", db, reviews.CLI{}, &reviews.GitHub{}, semaphore.NewWeighted(1))
		if err != nil {
			t.Fatal(err)
		}
		mux := http.NewServeMux()
		if err := Register(mux, s, "42", fmt.Sprintf("%x", sha256.Sum256([]byte(read))), nil); err != nil {
			t.Fatal(err)
		}
		server := httptest.NewTLSServer(mux)
		t.Setenv("QUINCE_URL", server.URL)
		return server
	}
	server := start()
	call := func(args, want string) {
		t.Helper()
		var out bytes.Buffer
		err := run(server.Client(), strings.Fields("deployed -repo 42 "+args), &out, &out)
		if want == "" && err == nil || want != "" && (err != nil || out.String() != want+"\n") {
			t.Fatalf("%q: %s, %v", args, out.String(), err)
		}
	}
	first, second := strings.Repeat("a", 40), strings.Repeat("b", 40)
	t.Setenv("QUINCE_DEPLOY_TOKEN", read)
	call("-sequence 2 "+first, "")
	call("", "")
	t.Setenv("QUINCE_DEPLOY_TOKEN", write)
	call("-repo 43 -sequence 2 "+first, "")
	call("-sequence 2 "+first, first)
	call("-sequence 2 "+first, first)
	call("-sequence 2 "+second, "")
	call("-sequence 1 "+second, "")
	server.Close()
	server = start()
	defer server.Close()
	call("", first)
	call("-repo 43", "")
	call("-sequence 3 "+second, second)
	call("", second)
}

func TestDashboardReporter(t *testing.T) {
	ctx := t.Context()
	t.Setenv("QUINCE_DEPLOY_TOKEN_SHA256", "")
	t.Setenv("QUINCE_DEPLOYER_ID", "")
	db, err := store.Open(filepath.Join(t.TempDir(), "signup.db"), base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	config := `{"Version":4,"Credentials":{},"Integrations":{"app":{"ID":"app","Enabled":true,"Installations":[{"ID":11,"Owner":"lox","OwnerID":123,"Repositories":[{"ID":42,"Name":"lox/repo","Project":"lox/repo","Enabled":true,"Trunk":true,"TrunkEpoch":"first"},{"ID":43,"Name":"lox/other","Project":"lox/other","Enabled":true,"Trunk":true,"TrunkEpoch":"second"}]}]}}}`
	if err := db.SaveToken(ctx, store.KeyReviewsConfig, []byte(config)); err != nil {
		t.Fatal(err)
	}
	open := func() *reviews.Service {
		s, err := reviews.New(ctx, "signup", db, reviews.CLI{}, &reviews.GitHub{}, semaphore.NewWeighted(1))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	t.Run("OVH without evidence credentials", func(t *testing.T) {
		t.Setenv("QUINCE_OVH_REPOSITORY_ID", "42")
		mux := http.NewServeMux()
		managed := open()
		if err := Register(mux, managed, "", "", nil); err != nil {
			t.Fatal(err)
		}
		if _, ok, err := managed.DeploymentStatus(ctx, 42); err != nil || !ok {
			t.Fatal("missing managed reporter", err)
		}
		if _, ok, err := managed.DeploymentStatus(ctx, 43); err != nil || ok {
			t.Fatal("unrelated repository affected", err)
		}
		for _, endpoint := range []string{path, productionPath} {
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest("GET", endpoint, nil))
			if w.Code != http.StatusNotFound {
				t.Fatal(endpoint, w.Code)
			}
		}
		t.Setenv("QUINCE_DEPLOYER_ID", "77")
		if err := Register(mux, managed, "42", strings.Repeat("a", 64), nil); err == nil {
			t.Fatal("accepted conflicting managed reporters")
		}
	})
	set := func(name string, id int64, choice string) string {
		_, rev := s.Snapshot()
		token, err := s.SetReporter(ctx, name, id, rev, choice)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	token := set("lox/repo", 42, "ci")
	other := set("lox/other", 43, "ci")
	s = open()
	mux := http.NewServeMux()
	if err := Register(mux, nil, "", "", func(id int64) *reviews.Service {
		if id != 11 {
			return nil
		}
		return s
	}); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	t.Setenv("QUINCE_URL", server.URL)
	sha := strings.Repeat("a", 40)
	report := func(key string, want bool) {
		t.Helper()
		t.Setenv("QUINCE_DEPLOY_TOKEN", key)
		var out bytes.Buffer
		err := run(server.Client(), []string{"deployed", "-repo", "42", "-sequence", "1", sha}, &out, &out)
		if (err == nil) != want || want && out.String() != sha+"\n" {
			t.Fatalf("report success expected %t: %v", want, err)
		}
	}
	report(other, false)
	report(token+"x", false)
	report(token, true)
	if d, managed, err := s.DeploymentStatus(ctx, 42); err != nil || managed || d.SHA != sha {
		t.Fatal(d, managed, err)
	}
	set("lox/repo", 42, "off")
	report(token, false)
	newToken := set("lox/repo", 42, "ci")
	if d, _, err := s.DeploymentStatus(ctx, 42); err != nil || d.SHA != "" {
		t.Fatal("reused disconnected baseline", d, err)
	}
	report(token, false)
	report(newToken, true)
}
