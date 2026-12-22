package reviews

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"regexp"
	"strings"
	"time"

	"ampcode.com/lox/quince/internal/store"
)

const localModel = "openai/gpt-6.2-sol"

var localUserPattern = regexp.MustCompile(`^user_[a-zA-Z0-9]{1,100}$`)

// LocalCaller comes from verified workload identity, never tool arguments.
type LocalCaller struct {
	UserID, ThreadID string
	InstallationID   int64 // Zero for an Amp-linked account's own MCP endpoint.
}

type LocalSnapshot struct {
	Repository string `json:"repository"`
	BaseSHA    string `json:"base_sha"`
	HeadSHA    string `json:"head_sha"`
	BaseTree   string `json:"base_tree"`
	HeadTree   string `json:"head_tree"`
}

type LocalPolicy struct {
	Policy       string `json:"policy"`
	Instructions string `json:"instructions"`
	Model        string `json:"model"`
	FailOn       string `json:"fail_on"`
}

type LocalReview struct {
	LocalSnapshot
	Policy   string `json:"policy"`
	ThreadID string `json:"thread_id"`
	Result   string `json:"result"`
}

type LocalReceipt struct {
	ID         string `json:"id"`
	Conclusion string `json:"conclusion"`
	Reusable   bool   `json:"reusable"`
}

func (s *Service) LocalReviewPolicy(ctx context.Context, caller LocalCaller, snapshot LocalSnapshot) (LocalPolicy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, policy, err := s.localReview(ctx, caller, snapshot)
	return policy, err
}

// The owner trusts the plugin's report. GitHub confirms both trees and
// the changed lines later, when a protected-branch push actually lands.
func (s *Service) localReview(ctx context.Context, caller LocalCaller, snapshot LocalSnapshot) (Job, LocalPolicy, error) {
	repo := strings.ToLower(snapshot.Repository)
	if !ValidThreadID(caller.ThreadID) || !validRepository(repo) || !shaPattern.MatchString(snapshot.BaseSHA) || !shaPattern.MatchString(snapshot.HeadSHA) || !shaPattern.MatchString(snapshot.BaseTree) || !shaPattern.MatchString(snapshot.HeadTree) || snapshot.BaseSHA == snapshot.HeadSHA || snapshot.BaseTree == snapshot.HeadTree {
		return Job{}, LocalPolicy{}, errors.New("expected distinct committed snapshots from an Amp thread")
	}
	var a App
	for _, app := range s.config.apps() {
		trusted := !s.scopedOnly && caller.InstallationID == 0 && caller.UserID == s.owner
		if s.scopedOnly {
			trusted = caller.InstallationID == app.InstallationID && caller.UserID != "" && caller.UserID == app.LocalUser
		}
		if trusted && app.Enabled && app.Trunk && app.allows(repo) {
			if a.ID != "" {
				return Job{}, LocalPolicy{}, errors.New("multiple local review assignments for this repository")
			}
			a = app
		}
	}
	if a.ID == "" {
		return Job{}, LocalPolicy{}, errors.New("check trunk reviews and the Amp identity for this repository")
	}
	if _, err := s.cursor(ctx, a); err != nil {
		return Job{}, LocalPolicy{}, err
	}
	j := pushJob(a, repo, "local", snapshot.BaseSHA, snapshot.HeadSHA, "HEAD")
	j.OwnerID, j.App, j.InstallationID, j.Binding = s.owner, a.ID, a.InstallationID, a.binding()
	j.ContentOnly, j.FailOn, j.PromptVersion = true, a.FailOn, contentVersion
	j.BaseTree, j.HeadTree, j.MergeBase = snapshot.BaseTree, snapshot.HeadTree, snapshot.BaseSHA
	// Local reviewers already have the source, even on projectless assignments.
	policy := LocalPolicy{Instructions: instructions(j), Model: localModel, FailOn: a.FailOn}
	j.Project = a.Projects[repo]
	j.Evidence = j.evidenceKey()
	latest, err := s.store.LatestEvidence(ctx, j.Evidence)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Job{}, LocalPolicy{}, err
	}
	// A slow local run cannot replace a newer review or a manual rerun.
	policy.Policy = hash([]string{caller.ThreadID, j.BaseSHA, j.HeadSHA, j.Evidence, latest.ID})
	return j, policy, nil
}

func (s *Service) RecordLocalReview(ctx context.Context, caller LocalCaller, in LocalReview) (LocalReceipt, error) {
	if !ValidThreadID(in.ThreadID) || in.ThreadID == caller.ThreadID {
		return LocalReceipt{}, errors.New("expected a separate Amp reviewer thread")
	}
	result, err := ParseResult(in.Result)
	if err != nil {
		return LocalReceipt{}, err
	}
	// GitHub may trim a range that crosses context lines. Sign only the
	// start line, which must still be in the patch when the push lands.
	for i, f := range result.Findings {
		result.Findings[i].EndLine = f.StartLine
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	j, policy, err := s.localReview(ctx, caller, in.LocalSnapshot)
	if err != nil {
		return LocalReceipt{}, err
	}
	if in.Policy != policy.Policy {
		return LocalReceipt{}, errors.New("review policy, snapshot or previous review changed; start a new review")
	}
	now := time.Now()
	j.ID, j.Event, j.Delivery = rand.Text(), "local.review", "local:"+hash(in.ThreadID)
	j.Created, j.Completed, j.Status, j.Phase = now.UnixNano(), now.Unix(), store.ReviewSucceeded, "completed"
	j.LocalThread, j.Result, j.Conclusion = in.ThreadID, &result, result.conclusion(j.FailOn)
	if !Escalate(result) && len(result.Findings) < maxPublished {
		j.ResultDigest = hash(result)
	}
	j.Submitter, j.PolicyDigest = caller.UserID, j.policyDigest()
	s.attest(&j)
	if err := s.store.InsertReview(ctx, j.record(), nil); err != nil {
		return LocalReceipt{}, err
	}
	return LocalReceipt{ID: j.ID, Conclusion: j.Conclusion, Reusable: j.ResultDigest != ""}, nil
}
