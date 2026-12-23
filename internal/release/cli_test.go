package release

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"

	"ampcode.com/lox/quince/internal/reviews"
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
	if err := Register(mux, nil, "", ""); err != nil {
		t.Fatal(err)
	}
	check(token, 404)
	if err := Register(mux, nil, "42", ""); err == nil {
		t.Fatal("missing token hash")
	}
	if err := Register(mux, nil, "42", fmt.Sprintf("%x", sha256.Sum256([]byte(token)))); err != nil {
		t.Fatal(err)
	}
	check("", 401)
	check(token+"x", 401)
	check(token, 409)
}
