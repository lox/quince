package release

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"ampcode.com/lox/quince/internal/reviews"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
)

// Run implements the offline verifier, trusted builder and online deployment gate.
func Run(args []string, stdout, stderr io.Writer) error {
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return run(client, args, stdout, stderr)
}

func run(client *http.Client, args []string, stdout, stderr io.Writer) error {
	mode := args[0]
	f := flag.NewFlagSet("quince "+mode, flag.ContinueOnError)
	f.SetOutput(stderr)
	if mode == "deployed" {
		return deployed(client, f, args[1:], stdout)
	}
	f.Usage = func() {
		fmt.Fprintf(stderr, "Usage: quince %s [flags] FROM..TO\nLive checks require QUINCE_RELEASE_TOKEN. QUINCE_URL defaults to https://quince.sh.\n", mode)
		f.PrintDefaults()
	}
	var c coverage
	f.Int64Var(&c.RepositoryID, "repo", 0, "expected GitHub repository ID (required)")
	f.StringVar(&c.FailOn, "fail-on", "high", "expected Quince severity threshold")
	reviewKey := f.String("key", "", "pinned Quince public key PEM (required)")
	artifact := f.String("artifact", "", "file or OCI manifest to hash")
	var bundle, builder string
	if mode == "attest" {
		f.StringVar(&builder, "signing-key", "", "builder Ed25519 PKCS#8 PEM; writes signed JSON to stdout")
	} else {
		f.StringVar(&builder, "builder-key", "", "pinned builder public key PEM")
		help := "release JSON (required, rechecked against live evidence)"
		if mode == "verify" {
			help = "verify signed release JSON offline instead of querying live coverage"
		}
		f.StringVar(&bundle, "bundle", "", help)
	}
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	from, to, ok := strings.Cut(f.Arg(0), "..")
	if f.NArg() != 1 || !ok || from == "" || to == "" || strings.HasPrefix(to, ".") || strings.Contains(to, "..") || c.RepositoryID <= 0 || *reviewKey == "" {
		f.Usage()
		return errors.New("expected -repo ID -key PEM and FROM..TO")
	}
	if mode == "gate" && bundle == "" {
		return errors.New("gate requires -bundle")
	}
	bind := mode == "attest" || bundle != ""
	if bind && (builder == "" || *artifact == "") || !bind && (builder != "" || *artifact != "") {
		f.Usage()
		return errors.New("artifact and builder key must accompany a release statement")
	}
	key, err := publicKey(*reviewKey)
	if err != nil {
		return err
	}
	c.From, err = resolve(from)
	if err != nil {
		return err
	}
	c.To, err = resolve(to)
	if err != nil {
		return err
	}
	if c.From == c.To {
		return errors.New("empty release range")
	}
	report := stdout
	if mode == "attest" {
		report = stderr
		if head, err := resolve("HEAD"); err != nil || head != c.To {
			return errors.New("build checkout must be at the target commit")
		}
		if status, err := git("status", "--porcelain", "--untracked-files=no", "--ignore-submodules=none"); err != nil || status != "" {
			return errors.New("cannot confirm build checkout is free of tracked changes")
		}
	}
	var signed []byte
	if bundle != "" {
		pub, err := publicKey(builder)
		if err != nil {
			return err
		}
		if pub.Equal(key) {
			return errors.New("use a separate builder key")
		}
		b, err := os.ReadFile(bundle)
		if err != nil {
			return err
		}
		var env dsse.Envelope
		if err := json.Unmarshal(b, &env); err != nil {
			return err
		}
		signed, err = reviews.OpenStatement(pub, &env)
		if err != nil {
			return fmt.Errorf("builder: %w", err)
		}
		var statement struct {
			Predicate coverage `json:"predicate"`
		}
		if err := json.Unmarshal(signed, &statement); err != nil {
			return err
		}
		c.Pushes = statement.Predicate.Pushes
	}
	if bundle == "" {
		c.Pushes, err = fetch(client, c.From, c.To, mode == "attest")
		if err != nil {
			return err
		}
	}
	if err := c.check(key, report); err != nil {
		return err
	}
	if !bind {
		return nil
	}
	file, err := os.Open(*artifact)
	if err != nil {
		return err
	}
	defer file.Close()
	h := sha256.New()
	if _, err := io.Copy(h, file); err != nil {
		return err
	}
	digest := hex.EncodeToString(h.Sum(nil))
	payload := c.statement(digest)
	if mode == "attest" {
		der, err := readPEM(builder)
		if err != nil {
			return err
		}
		parsed, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			return err
		}
		priv, ok := parsed.(ed25519.PrivateKey)
		if !ok || priv.Public().(ed25519.PublicKey).Equal(key) {
			return errors.New("use a separate Ed25519 builder key")
		}
		return json.NewEncoder(stdout).Encode(reviews.SignStatement(priv, payload))
	}
	if !bytes.Equal(payload, signed) {
		return errors.New("release does not match expected artifact, range or policy")
	}
	if mode == "gate" {
		c.Pushes, err = fetch(client, c.From, c.To, true)
		if err != nil {
			return err
		}
		if !bytes.Equal(c.statement(digest), signed) {
			return errors.New("review evidence changed; attest again")
		}
		fmt.Fprintf(stdout, "Deployment allowed: %s sha256:%s\n", c.To, digest)
	} else {
		fmt.Fprintf(stdout, "Verified sha256:%s offline; freshness not checked\n", digest)
	}
	return nil
}

func deployed(client *http.Client, f *flag.FlagSet, args []string, out io.Writer) error {
	f.Usage = func() {
		fmt.Fprintln(f.Output(), `Usage: quince deployed -repo ID [-sequence N SHA]
Read the production SHA with QUINCE_RELEASE_TOKEN.
After a successful rollout, report its full SHA with QUINCE_DEPLOY_TOKEN.`)
		f.PrintDefaults()
	}
	id := f.Int64("repo", 0, "GitHub repository ID")
	seq := f.Int64("sequence", 0, "increasing rollout number, including rollbacks")
	if err := f.Parse(args); err != nil {
		return err
	}
	var report *reviews.Deployment
	if *id <= 0 || f.NArg() > 1 || *seq < 0 || (*seq > 0) != (f.NArg() == 1) || f.NArg() == 1 && !commitID.MatchString(f.Arg(0)) {
		return errors.New("expected -repo ID and optionally -sequence N FULL_SHA")
	}
	if *seq > 0 {
		report = &reviews.Deployment{RepositoryID: *id, Sequence: *seq, SHA: f.Arg(0)}
	}
	var got reviews.Deployment
	if err := request(client, productionPath, url.Values{}, report, &got); err != nil {
		return err
	}
	if got.RepositoryID != *id || !commitID.MatchString(got.SHA) || got.Sequence <= 0 || report != nil && *report != got {
		return errors.New("unexpected production deployment")
	}
	_, err := fmt.Fprintln(out, got.SHA)
	return err
}

func (c coverage) statement(digest string) []byte {
	b, _ := json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       []any{map[string]any{"name": "artifact", "digest": map[string]string{"sha256": digest}}},
		"predicateType": "https://quince.sh/attestations/release/v1", "predicate": c,
	})
	return b
}

func readPEM(file string) ([]byte, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(b)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("expected one PEM key")
	}
	return block.Bytes, nil
}

func publicKey(file string) (ed25519.PublicKey, error) {
	der, err := readPEM(file)
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("expected Ed25519 public key")
	}
	return key, nil
}
