package reviews

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"ampcode.com/lox/quince/internal/store"
)

// Deployment records what actually rolled out, independently of review status.
type Deployment struct {
	RepositoryID int64  `json:"repositoryId"`
	Sequence     int64  `json:"sequence"`
	SHA          string `json:"sha"`
}

// TrackProduction selects one reporter before starting the primary worker.
// A zero deployer ID selects the authenticated CLI instead of GitHub events.
func (s *Service) TrackProduction(repository, deployer int64) {
	s.productionRepo, s.deployerID, s.ovhRelease = repository, deployer, ""
}

// TrackOVH selects the promoter's read-only ConfigMap projection before Run.
func (s *Service) TrackOVH(repository int64, file string) {
	s.productionRepo, s.deployerID, s.ovhRelease = repository, 0, file
}

func (s *Service) syncOVH(ctx context.Context) error {
	raw, err := os.ReadFile(s.ovhRelease)
	if errors.Is(err, os.ErrNotExist) {
		return nil // The first rollout has not reported readiness yet.
	}
	if err != nil {
		return err
	}
	var d Deployment
	if err := json.Unmarshal(raw, &d); err != nil {
		return err
	}
	d.RepositoryID = s.productionRepo
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.releaseApp(d.RepositoryID)
	if err != nil {
		return err
	}
	return s.recordDeployment(ctx, a, d)
}

func (s *Service) productionKey(a App) string {
	if a.RepositoryID != s.productionRepo {
		return fmt.Sprintf("reviews/production/%d/%s/reporter-%s", a.RepositoryID, a.TrunkEpoch, a.reporter.Generation)
	}
	if s.ovhRelease != "" {
		return fmt.Sprintf("reviews/production/%d/%s/ovh", a.RepositoryID, a.TrunkEpoch)
	}
	return fmt.Sprintf("reviews/production/%d/%s/%d", a.RepositoryID, a.TrunkEpoch, s.deployerID)
}

// Production returns the last reported deployment in this tracking period.
func (s *Service) Production(ctx context.Context) (Deployment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.releaseApp(s.productionRepo)
	if err != nil {
		return Deployment{}, err
	}
	return s.production(ctx, a)
}

func (s *Service) production(ctx context.Context, a App) (Deployment, error) {
	var d Deployment
	b, err := s.store.LoadToken(ctx, s.productionKey(a))
	if err != nil || b == nil {
		return d, err
	}
	if json.Unmarshal(b, &d) != nil || d.RepositoryID != a.RepositoryID || d.Sequence <= 0 || !shaPattern.MatchString(d.SHA) {
		return Deployment{}, errors.New("invalid production record")
	}
	return d, nil
}

// ReportDeployment accepts only the CLI reporter for the configured repository.
func (s *Service) ReportDeployment(ctx context.Context, d Deployment) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ovhRelease != "" || s.deployerID != 0 || s.productionRepo <= 0 || d.RepositoryID != s.productionRepo {
		return errors.New("deployment reporter not enabled")
	}
	a, err := s.releaseApp(d.RepositoryID)
	if err != nil {
		return err
	}
	return s.recordDeployment(ctx, a, d)
}

func (s *Service) recordDeployment(ctx context.Context, a App, d Deployment) error {
	if d.Sequence <= 0 || !shaPattern.MatchString(d.SHA) || d.SHA == strings.Repeat("0", 40) {
		return errors.New("expected a positive sequence and full commit SHA")
	}
	old, err := s.production(ctx, a)
	if err != nil || old == d {
		return err
	}
	if d.Sequence <= old.Sequence {
		return errors.New("deployment sequence already used or superseded")
	}
	b, err := json.Marshal(d)
	if err != nil {
		return err
	}
	return s.store.SaveToken(ctx, s.productionKey(a), b)
}

const productionCheck = "Quince / production"

func retryID(d Deployment, tip, job string) string {
	// GitHub limits action identifiers to 20 characters. A rollback, new
	// deployment or subsequent attempt invalidates the previous button.
	return hash([]any{d, tip, job})[:20]
}

// Only the current protected tip gets a source readiness check. The gate still
// needs to verify the actual bytes and live evidence at promotion time.
func (s *Service) refreshProduction(ctx context.Context) error {
	s.mu.Lock()
	config := s.config
	s.mu.Unlock()
	var failures []error
	for _, a := range config.apps() {
		if !a.Enabled || !a.Trunk || !s.tracking(a) {
			continue
		}
		if s.ovhRelease != "" && a.RepositoryID == s.productionRepo {
			if err := s.syncOVH(ctx); err != nil {
				failures = append(failures, fmt.Errorf("sync OVH release: %w", err))
			}
		}
		for repo := range a.Projects {
			attempt, cancel := context.WithTimeout(ctx, 20*time.Second)
			err := s.publishReadiness(attempt, a, repo)
			cancel()
			if err != nil {
				failures = append(failures, err)
			}
		}
	}
	return errors.Join(failures...)
}

func (s *Service) publishReadiness(ctx context.Context, a App, repo string) error {
	gh, err := s.github.session(ctx, a, repo)
	if err != nil {
		return err
	}
	ref, tip, err := gh.protectedTip(ctx, a.RepositoryID)
	if err != nil {
		return err
	}
	if ref != a.TrunkRef {
		return errors.New("default branch changed")
	}
	var existing checkRun
	for page := 1; ; page++ {
		if page > 10 {
			return errors.New("too many checks to identify production check")
		}
		checks, err := gh.checkPage(ctx, "/commits/"+tip, page)
		if err != nil {
			return err
		}
		for _, c := range checks {
			if c.App.ID == a.AppID && c.HeadSHA == tip && c.Name == productionCheck && strings.HasPrefix(c.ExternalID, "production:") && c.ID > existing.ID {
				existing = c
			}
		}
		if len(checks) < 100 {
			break
		}
	}
	d, _, err := s.DeploymentStatus(ctx, a.RepositoryID)
	if err != nil {
		return err
	}
	read, stop := context.WithTimeout(ctx, 5*time.Second)
	title, conclusion, summary, retry := s.readiness(read, a, d, tip, repo)
	stop()
	actions := []map[string]string{}
	if retry != "" {
		actions = append(actions, map[string]string{"label": "Retry review", "description": "Run a new hosted review for this push", "identifier": retryID(d, tip, retry)})
	}
	output := map[string]string{"title": title, "summary": summary}
	external := "production:" + hash([]any{a.TrunkEpoch, tip, conclusion, output, actions})
	if existing.ExternalID == external && existing.Conclusion == conclusion && existing.Status == "completed" {
		return nil
	}
	s.mu.Lock()
	current, configErr := s.releaseApp(a.RepositoryID)
	latest, err := s.production(ctx, a)
	s.mu.Unlock()
	if err != nil || configErr != nil || current.binding() != a.binding() || current.reporter != a.reporter || latest != d || ctx.Err() != nil {
		return errors.New("production check snapshot expired")
	}
	body := map[string]any{"name": productionCheck, "status": "completed", "conclusion": conclusion, "output": output, "external_id": external, "actions": actions}
	if existing.ID > 0 {
		return gh.request(ctx, "PATCH", fmt.Sprintf("/check-runs/%d", existing.ID), body, nil)
	}
	body["head_sha"] = tip
	return gh.request(ctx, "POST", "/check-runs", body, nil)
}

func (s *Service) readiness(ctx context.Context, a App, d Deployment, tip, repo string) (title, conclusion, summary, retry string) {
	if d.SHA == "" {
		return "Production commit unknown", "action_required", "Report the running commit after a successful production deployment.", ""
	}
	if d.SHA == tip {
		return "Already in production", "neutral", fmt.Sprintf("`%.12s` is the reported production commit. No changes to review.", tip), ""
	}
	prefix := fmt.Sprintf("[Changes since production](https://github.com/%s/compare/%s...%s) · `%.8s` → `%.8s`\n\n", repo, d.SHA, tip, d.SHA, tip)
	chain, err := s.ReleaseEvidence(ctx, a.RepositoryID, d.SHA, tip, true)
	if err != nil {
		var state *reviewState
		if errors.As(err, &state) {
			link := fmt.Sprintf("[%.8s](https://github.com/%s/commit/%s)", state.head, repo, state.head)
			switch state.status {
			case store.ReviewQueued, store.ReviewRunning:
				return fmt.Sprintf("Reviewing %.8s", state.head), "neutral", prefix + "Waiting for " + link + ". Quince will check again automatically.", ""
			case store.ReviewFailed:
				return "Review failed", "action_required", prefix + "Retry the failed review for " + link + ".", state.id
			case "missing":
				return "Missing review", "action_required", prefix + "No recorded push ending at " + link + ". Quince checks for missed pushes automatically.", ""
			}
		}
		return "Review coverage incomplete", "action_required", prefix + "Check trunk reviews in Quince. Retry failed reviews or wait for missing pushes to sync.", ""
	}
	var problems []string
	var prs, reused, unchanged int
	for _, e := range chain {
		p, src, err := e.Verify(s.signingKey.Public().(ed25519.PublicKey), a.RepositoryID, a.FailOn)
		if err != nil {
			return "Review verification failed", "failure", prefix + "Check review signatures and policy in Quince.", ""
		}
		if problem := p.ReleaseProblem(src); problem != "" {
			problems = append(problems, fmt.Sprintf("- [%.8s](https://github.com/%s/commit/%s) · %s", p.HeadCommit, repo, p.HeadCommit, problem))
		}
		switch {
		case p.Claim == "no-change":
			unchanged++
		case src.PullRequest > 0:
			prs++
		case p.Claim == "coverage":
			reused++
		}
	}
	if len(problems) > 0 {
		return "Review required before deployment", "failure", prefix + strings.Join(problems, "\n"), ""
	}
	var counts []string
	for _, item := range []struct {
		count int
		label string
	}{{len(chain) - prs - reused - unchanged, "direct"}, {prs, "from PRs"}, {reused, "reused"}, {unchanged, "unchanged"}} {
		if item.count > 0 {
			counts = append(counts, fmt.Sprintf("%d %s", item.count, item.label))
		}
	}
	return "All source changes covered", "success", prefix + strings.Join(counts, " · ") + "\n\nVerify the artifact separately before deployment.", ""
}
