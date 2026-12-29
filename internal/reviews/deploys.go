package reviews

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"time"

	"ampcode.com/lox/quince/internal/store"
)

// Coverage is the production worker's last observation, never a release input.
type Coverage struct {
	Tip, Incomplete string
	Checked         int64
	Changes         []Change
	Attention       int
	deployment      Deployment
	binding, key    string
}

type Change struct {
	Base, Head, ID, Title, Claim, Status, Problem string
	PR                                            int
	Covered, invalid                              bool
}

type DeployReport struct {
	Name, Branch, Reporter string
	Current                Rollout
	History                []DeploymentEntry
	Coverage
}

type DeploymentEntry struct {
	Rollout
	From, Label string
}

// Deploys reads only this account's current tracking periods. Opening the page
// never calls GitHub, starts a review or changes the production check.
func (s *Service) Deploys(ctx context.Context, repo string) ([]DeployReport, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var reports []DeployReport
	for _, a := range s.config.apps() {
		if s.deleted || !a.Enabled || !a.Trunk || !s.tracking(a) {
			continue
		}
		for name := range a.Projects {
			if repo != "" && name != repo {
				continue
			}
			log, err := s.rollouts(ctx, a)
			if err != nil {
				return nil, err
			}
			r := DeployReport{Name: name, Branch: a.TrunkRef, Current: log.Rollout, Reporter: "CI script"}
			if bot := s.botID(a); bot != 0 {
				r.Reporter = a.reporter.Login
				if a.RepositoryID == s.productionRepo {
					r.Reporter = fmt.Sprintf("GitHub bot %d", bot)
				}
			}
			c := s.coverage[a.RepositoryID]
			if c.deployment == log.Deployment && c.binding == a.binding() && c.key == s.productionKey(a) && time.Since(time.Unix(0, c.Checked)) < 5*time.Minute {
				r.Coverage = c
				r.Changes = slices.Clone(c.Changes)
			}
			if repo != "" && log.Sequence > 0 {
				for i, rollout := range append([]Rollout{log.Rollout}, log.Previous...) {
					entry := DeploymentEntry{Rollout: rollout}
					if i < len(log.Previous) {
						entry.From = log.Previous[i].SHA
						switch {
						case entry.From == rollout.SHA:
							entry.Label = "Redeploy"
						case rollout.Rollback:
							entry.Label = "Rollback"
						case slices.ContainsFunc(log.Previous[i:], func(old Rollout) bool { return old.SHA == rollout.SHA }):
							entry.Label = "Previously deployed"
						}
					}
					r.History = append(r.History, entry)
				}
			}
			reports = append(reports, r)
		}
	}
	return reports, nil
}

// Keep the first error for the check and retry button, while showing the
// remaining known push ranges even if the latest review didn't finish.
func (s *Service) inspectChanges(ctx context.Context, a App, report *Coverage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.cursor(ctx, a); err != nil {
		report.Incomplete = "Trunk history unavailable"
		return err
	}
	var first error
	from := report.deployment.SHA
	for head := report.Tip; head != from; {
		if len(report.Changes) >= 256 {
			report.Incomplete = "Range exceeds 256 pushes"
			return errors.New("range exceeds 256 pushes")
		}
		j, evidence, err := s.pushEvidence(ctx, a, from, head)
		if first == nil {
			first = err
		}
		if !shaPattern.MatchString(j.BaseSHA) || j.BaseSHA == head {
			report.Incomplete = fmt.Sprintf("Missing push history at %.8s", head)
			if first == nil {
				return errors.New("invalid push boundary")
			}
			return first
		}
		change := Change{Base: j.BaseSHA, Head: head, ID: j.ID, Title: j.Context.Title}
		if err != nil {
			switch j.Status {
			case store.ReviewQueued, store.ReviewRunning:
				change.Status = "Pending"
			case store.ReviewFailed:
				change.Status = "Review failed"
			case store.ReviewCancelled:
				change.Status = "Cancelled"
			case store.ReviewUnknown:
				change.Status = "Outcome unknown"
			default:
				change.Status = "Evidence unavailable"
				if j.Binding != report.binding || j.PolicyDigest != j.policyDigest() || j.FailOn != a.FailOn {
					change.Status = "Configuration changed"
				}
			}
		} else {
			p, src, verifyErr := evidence.Verify(s.signingKey.Public().(ed25519.PublicKey), a.RepositoryID, a.FailOn)
			if verifyErr != nil {
				change.invalid, change.Status = true, "Verification failed"
			} else {
				change.PR, change.Claim, change.Problem = src.PullRequest, p.Claim, p.ReleaseProblem(src)
				change.Covered = change.Problem == ""
				switch {
				case !change.Covered:
					change.Status = change.Problem
				case p.Claim == "no-change":
					change.Status = "No change"
				case p.Claim == "coverage":
					change.Status = "Reused review"
				default:
					change.Status = "Reviewed"
				}
			}
		}
		if !change.Covered {
			report.Attention++
		}
		report.Changes = append(report.Changes, change)
		head = j.BaseSHA
	}
	return first
}
