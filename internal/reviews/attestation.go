package reviews

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"ampcode.com/lox/quince/internal/store"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
)

const statementType = "application/vnd.in-toto+json"

// The storage key can rotate independently of the account's signing identity.
func signingKey(ctx context.Context, st *store.Store) (ed25519.PrivateKey, error) {
	seed, err := st.LoadToken(ctx, store.KeyReviewSigning)
	if err != nil {
		return nil, err
	}
	if seed == nil {
		seed = make([]byte, ed25519.SeedSize)
		rand.Read(seed)
		if err := st.SaveToken(ctx, store.KeyReviewSigning, seed); err != nil {
			return nil, err
		}
	}
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("invalid review signing key")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// PublicKeyDER returns the account's Ed25519 SubjectPublicKeyInfo.
func (s *Service) PublicKeyDER() []byte {
	if s.signingKey == nil {
		return nil // Deleted account.
	}
	der, _ := x509.MarshalPKIXPublicKey(s.signingKey.Public())
	return der
}

func fingerprint(b []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }

func (j Job) policyDigest() string {
	if j.Project == Projectless {
		j.Previous = nil // Same inputs as sourcePrompt.
	}
	return "sha256:" + hash([]any{j.PromptVersion, ReviewMode, EscalationMode, localModel, instructions(j)})
}

// ReviewClaim is the private Quince v1 predicate. It discloses neither the
// report text nor the account binding (which includes execution credentials).
type ReviewClaim struct {
	ID           string `json:"reviewId"`
	Claim        string `json:"claim"`
	Repository   string `json:"repository"`
	RepositoryID int64  `json:"repositoryId"`
	PullRequest  int    `json:"pullRequest,omitempty"`
	Scope        string `json:"scope"`
	BaseCommit   string `json:"baseCommit"`
	HeadCommit   string `json:"headCommit"`
	MergeBase    string `json:"mergeBase,omitempty"`
	BaseTree     string `json:"baseTree,omitempty"`
	HeadTree     string `json:"headTree,omitempty"`
	PreviousHead string `json:"previousHead,omitempty"`
	PolicyDigest string `json:"policyDigest"`
	FailOn       string `json:"failOn"`
	ReviewerMode string `json:"reviewerMode,omitempty"`
	LocalSource  bool   `json:"localSource,omitempty"`
	Reusable     bool   `json:"reusable"`
	Submitter    string `json:"submitter,omitempty"`
	SourceID     string `json:"sourceReviewId,omitempty"`
	SourceDigest string `json:"sourceStatementDigest,omitempty"`
	ResultDigest string `json:"resultDigest"`
	Verdict      string `json:"verdict"`
	Findings     int    `json:"findings"`
	Omitted      int    `json:"omitted"`
	Completed    string `json:"completed"`
}

func (j Job) statement() (ReviewClaim, []byte) {
	p := ReviewClaim{
		ID: j.ID, Claim: "hosted-review", Repository: j.Repository, RepositoryID: j.RepositoryID,
		PullRequest: j.Number, Scope: "pull-request", BaseCommit: j.BaseSHA, HeadCommit: j.HeadSHA,
		MergeBase: j.MergeBase, BaseTree: j.BaseTree, HeadTree: j.HeadTree, PolicyDigest: j.PolicyDigest,
		FailOn: j.FailOn, Submitter: j.Submitter, SourceID: j.ReusedFrom, SourceDigest: j.SourceDigest,
		ResultDigest: "sha256:" + hash(j.Result), Verdict: j.Conclusion, Findings: len(j.Result.Findings),
		Omitted: j.Omitted, Completed: time.Unix(j.Completed, 0).UTC().Format(time.RFC3339),
	}
	if j.ContentOnly {
		p.Scope = "snapshot"
	} else if j.Previous != nil && j.Project != Projectless {
		p.PreviousHead = j.Previous.HeadSHA
	}
	switch {
	case j.NoChange:
		p.Claim = "no-change"
	case j.ReusedFrom != "":
		p.Claim = "coverage"
		p.LocalSource = j.LocalThread != ""
	case j.Kind == "local":
		p.Claim = "local-submission"
	default:
		p.ReviewerMode = ReviewMode
	}
	p.Reusable = j.Evidence != "" && j.ResultDigest != ""
	b, _ := json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       []any{map[string]any{"name": "git+https://github.com/" + j.Repository + ".git", "digest": map[string]string{"gitCommit": j.HeadSHA}}},
		"predicateType": "https://quince.sh/attestations/review/v1", "predicate": p,
	})
	return p, b
}

func (s *Service) attest(j *Job) {
	if j.PolicyDigest == "" { // A pre-upgrade attempt recovered without its original policy.
		return
	}
	_, payload := j.statement()
	sig := ed25519.Sign(s.signingKey, dsse.PAE(statementType, payload))
	j.Attestation = &dsse.Envelope{PayloadType: statementType, Payload: base64.StdEncoding.EncodeToString(payload),
		Signatures: []dsse.Signature{{KeyID: fingerprint(s.PublicKeyDER()), Sig: base64.StdEncoding.EncodeToString(sig)}}}
}

// AttestationDigest links coverage to the exact original statement, independent of envelope formatting.
func (j Job) AttestationDigest() string {
	payload, _ := j.Attestation.DecodeB64Payload()
	return fingerprint(payload)
}

// VerifyAttestation checks both the signature and the match to the frozen job.
func (s *Service) VerifyAttestation(j Job) (ReviewClaim, bool) {
	e := j.Attestation
	if e == nil || j.Status != store.ReviewSucceeded || j.OwnerID != s.owner || j.Result == nil || s.signingKey == nil {
		return ReviewClaim{}, false
	}
	if e.PayloadType != statementType || len(e.Signatures) != 1 || e.Signatures[0].KeyID != fingerprint(s.PublicKeyDER()) {
		return ReviewClaim{}, false
	}
	payload, err := e.DecodeB64Payload()
	if err != nil {
		return ReviewClaim{}, false
	}
	sig, err := base64.StdEncoding.DecodeString(e.Signatures[0].Sig)
	if err != nil || !ed25519.Verify(s.signingKey.Public().(ed25519.PublicKey), dsse.PAE(statementType, payload), sig) {
		return ReviewClaim{}, false
	}
	p, expected := j.statement()
	return p, bytes.Equal(payload, expected)
}
