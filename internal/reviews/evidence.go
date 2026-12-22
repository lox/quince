package reviews

import (
	"context"
	"database/sql"
	"errors"

	"ampcode.com/lox/quince/internal/store"
)

// Bump for changes to validation, escalation or the deployed reviewer modes.
const contentVersion = "snapshot-v1"

func (j Job) evidenceKey() string {
	return hash([]any{j.OwnerID, j.Binding, "sha1", j.BaseTree, j.HeadTree, contentVersion, ReviewMode, EscalationMode, localModel, instructions(j)})
}

func (g *githubSession) tree(ctx context.Context, sha string) (string, error) {
	var commit struct {
		SHA  string
		Tree struct{ SHA string }
	}
	if err := g.request(ctx, "GET", "/git/commits/"+sha, nil, &commit); err != nil {
		return "", err
	}
	if commit.SHA != sha || !shaPattern.MatchString(commit.Tree.SHA) {
		return "", errors.New("GitHub did not confirm the commit tree")
	}
	return commit.Tree.SHA, nil
}

// Only original runs enter the index. A failed or unfinished rerun masks
// the prior result; a cache hit never turns into new evidence.
func (s *Service) resolveEvidence(ctx context.Context, gh *githubSession, j *Job, changed map[string]map[int]bool) error {
	base, err := gh.tree(ctx, j.MergeBase)
	if err != nil {
		return err
	}
	head, err := gh.tree(ctx, j.HeadSHA)
	if err != nil {
		return err
	}
	j.BaseTree, j.HeadTree = base, head
	if base == head {
		j.NoChange, j.Conclusion = true, "success"
		j.Result = &Result{Summary: "No tracked content changed. No reviewer ran."}
		return nil
	}
	key := j.evidenceKey()
	j.Evidence = key
	if j.Event == "check_run.rerequested" {
		return nil
	}
	r, err := s.store.LatestEvidence(ctx, key)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	old, err := s.decode(r)
	if err != nil {
		return err
	}
	if old.Kind == "local" && j.Kind != "trunk" {
		return nil
	}
	if old.Status != store.ReviewSucceeded || old.Evidence != key || old.Binding != j.Binding || old.Result == nil || old.ResultDigest != hash(old.Result) || old.Conclusion != old.Result.conclusion(j.FailOn) {
		return nil
	}
	claim, ok := s.VerifyAttestation(old)
	if !ok || !claim.Reusable || claim.PolicyDigest != j.PolicyDigest || claim.BaseTree != base || claim.HeadTree != head || claim.SourceID != "" {
		return nil
	}
	anchored, dropped := Anchor(*old.Result, changed)
	if dropped != 0 || hash(anchored) != old.ResultDigest {
		return nil
	}
	j.Evidence = ""
	j.SourceDigest = old.AttestationDigest()
	j.LocalThread = old.LocalThread
	j.Result, j.ResultDigest, j.ReusedFrom, j.Conclusion = old.Result, old.ResultDigest, old.ID, old.Conclusion
	return nil
}
