package reviews

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"ampcode.com/lox/quince/internal/store"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
)

// PushEvidence contains no report text, credentials or thread IDs.
type PushEvidence struct {
	Push     *dsse.Envelope `json:"push"`
	Original *dsse.Envelope `json:"original,omitempty"`
}

// ReleaseEvidence walks actual push boundaries, not individual commits. Hold
// admission while reading so a rerun cannot supersede part of the response.
func (s *Service) ReleaseEvidence(ctx context.Context, repoID int64, from, to string, production bool) ([]PushEvidence, error) {
	if repoID <= 0 || !shaPattern.MatchString(from) || !shaPattern.MatchString(to) || from == to {
		return nil, errors.New("expected two distinct full commit IDs")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.releaseApp(repoID)
	if err != nil {
		return nil, err
	}
	if production && s.tracking(a) {
		d, err := s.production(ctx, a)
		if err != nil || d.SHA != from {
			return nil, errors.New("range must start at the reported production commit")
		}
	}
	return s.releaseEvidence(ctx, a, from, to)
}

func (s *Service) releaseApp(repoID int64) (App, error) {
	var a App
	for _, candidate := range s.config.apps() {
		if candidate.Enabled && candidate.Trunk && candidate.RepositoryID == repoID {
			if a.ID != "" {
				return App{}, errors.New("ambiguous repository assignment")
			}
			a = candidate
		}
	}
	if s.deleted || a.ID == "" {
		return App{}, errors.New("trunk reviews unavailable")
	}
	return a, nil
}

func (s *Service) releaseEvidence(ctx context.Context, a App, from, to string) ([]PushEvidence, error) {
	if _, err := s.cursor(ctx, a); err != nil {
		return nil, err
	}
	var chain []PushEvidence
	for to != from {
		if len(chain) >= 256 {
			return nil, errors.New("range exceeds 256 pushes")
		}
		j, e, err := s.pushEvidence(ctx, a, from, to)
		if err != nil {
			return nil, err
		}
		chain = append(chain, e)
		to = j.BaseSHA
	}
	slices.Reverse(chain)
	return chain, nil
}

// Only the report may follow a known boundary after a review error. Release
// evidence always stops at that error and discards the entire chain.
func (s *Service) pushEvidence(ctx context.Context, a App, from, to string) (Job, PushEvidence, error) {
	probe := pushJob(a, "", "trunk", from, to, a.TrunkRef)
	jobs, err := s.decodeAll(s.store.HeadReviews(ctx, a.ID, probe.headKey(), 1))
	if err != nil {
		return Job{}, PushEvidence{}, err
	}
	if len(jobs) == 0 {
		return Job{}, PushEvidence{}, &reviewState{head: to, status: "missing"}
	}
	j := jobs[0]
	if j.Status != store.ReviewSucceeded {
		return j, PushEvidence{}, &reviewState{head: to, status: j.Status, id: j.ID}
	}
	if !shaPattern.MatchString(j.BaseSHA) || j.Binding != a.binding() || j.FailOn != a.FailOn || j.PolicyDigest != j.policyDigest() {
		return j, PushEvidence{}, fmt.Errorf("%s: review pending or configuration changed", to)
	}
	if _, ok := s.VerifyAttestation(j); !ok {
		return j, PushEvidence{}, fmt.Errorf("%s: no valid signed result (%s)", to, j.Status)
	}
	e := PushEvidence{Push: j.Attestation}
	if !j.NoChange {
		r, err := s.store.LatestEvidence(ctx, j.evidenceKey())
		if err != nil {
			return j, PushEvidence{}, fmt.Errorf("%s: original evidence unavailable", to)
		}
		if j.ReusedFrom != "" {
			original, err := s.decode(r)
			if err != nil {
				return j, PushEvidence{}, err
			}
			if _, ok := s.VerifyAttestation(original); !ok || original.ID != j.ReusedFrom || original.AttestationDigest() != j.SourceDigest {
				return j, PushEvidence{}, fmt.Errorf("%s: original review invalid or superseded", to)
			}
			e.Original = original.Attestation
		} else if j.ID != r.ID {
			return j, PushEvidence{}, fmt.Errorf("%s: review superseded", to)
		}
	}
	return j, e, nil
}

type reviewState struct{ head, status, id string }

func (e *reviewState) Error() string { return e.head + ": review " + e.status }

// ReleaseProblem applies the same hosted-review requirement to checks and gates.
func (p ReviewClaim) ReleaseProblem(src ReviewClaim) string {
	switch {
	case src.Claim == "local-submission":
		return "local report is not an independent review"
	case p.Verdict != "success" && p.Verdict != "neutral":
		return "blocking or unknown verdict"
	case p.Omitted != 0 || (p.Claim != "no-change" && !src.Reusable):
		return "incomplete review"
	}
	return ""
}

// SnapshotPolicyDigest identifies this binary's expected full-snapshot policy.
func SnapshotPolicyDigest(failOn string) string {
	return Job{ContentOnly: true, PromptVersion: contentVersion, FailOn: failOn}.policyDigest()
}

// Verify checks the signed comparison and any linked source independently of
// the ledger. The caller still checks Git ancestry, trees and release policy.
func (e PushEvidence) Verify(key ed25519.PublicKey, repoID int64, failOn string) (ReviewClaim, ReviewClaim, error) {
	var zero ReviewClaim
	policy := SnapshotPolicyDigest(failOn)
	read := func(env *dsse.Envelope) (ReviewClaim, string, error) {
		b, err := OpenStatement(key, env)
		if err != nil {
			return zero, "", err
		}
		var stmt struct {
			Predicate ReviewClaim `json:"predicate"`
		}
		if err := json.Unmarshal(b, &stmt); err != nil {
			return zero, "", err
		}
		p := stmt.Predicate
		if !bytes.Equal(b, p.Statement()) || p.RepositoryID != repoID || repoID <= 0 || p.Scope != "snapshot" || p.ID == "" || !shaPattern.MatchString(p.HeadCommit) || !shaPattern.MatchString(p.BaseCommit) {
			return zero, "", errors.New("wrong repository or invalid snapshot statement")
		}
		if severityRank(failOn) < 0 || p.FailOn != failOn || p.PolicyDigest != policy {
			return zero, "", errors.New("review policy mismatch")
		}
		return p, fingerprint(b), nil
	}
	p, _, err := read(e.Push)
	if err != nil {
		return zero, zero, err
	}
	if p.PullRequest != 0 || p.MergeBase != p.BaseCommit || p.BaseCommit == p.HeadCommit {
		return zero, zero, errors.New("expected a trunk push")
	}
	if p.Claim == "coverage" {
		src, digest, err := read(e.Original)
		if err != nil {
			return zero, zero, err
		}
		if !src.Reusable || src.ID != p.SourceID || digest != p.SourceDigest || src.ResultDigest != p.ResultDigest || src.Verdict != p.Verdict || src.BaseTree != p.BaseTree || src.HeadTree != p.HeadTree || src.Omitted != 0 || p.LocalSource != (src.Claim == "local-submission") || (src.Claim != "hosted-review" && src.Claim != "local-submission") {
			return zero, zero, errors.New("coverage does not match the original review")
		}
		return p, src, nil
	}
	if e.Original != nil || p.SourceID != "" || p.LocalSource || (p.Claim != "hosted-review" && p.Claim != "no-change") {
		return zero, zero, errors.New("unexpected push claim")
	}
	return p, p, nil
}
